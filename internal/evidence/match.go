package evidence

import (
	"bytes"
	"errors"
	"io"
)

// matcher finds case-insensitive ASCII patterns in a stream, or, in word
// mode, case-sensitive whole words.
type matcher struct {
	patterns [][]byte // lowercase, except in word mode
	maxLen   int      // longest pattern or ignore phrase
	// words: a match must not touch a word character (letter, digit, '_'
	// or '%') on either side, and case matters. ignore lists phrases that
	// contain a pattern without being a use of it.
	words  bool
	ignore [][]byte
}

// newWordMatcher matches patterns as whole, case-sensitive words. An
// occurrence inside one of the ignore phrases does not count.
func newWordMatcher(patterns, ignore []string) *matcher {
	m := &matcher{words: true}
	for _, p := range patterns {
		m.patterns = append(m.patterns, []byte(p))
		m.maxLen = max(m.maxLen, len(p))
	}
	for _, q := range ignore {
		m.ignore = append(m.ignore, []byte(q))
		m.maxLen = max(m.maxLen, len(q))
	}
	return m
}

func newMatcher(patterns ...[]string) *matcher {
	m := &matcher{}
	for _, list := range patterns {
		for _, p := range list {
			lp := bytes.ToLower([]byte(p))
			m.patterns = append(m.patterns, lp)
			m.maxLen = max(m.maxLen, len(lp))
		}
	}
	return m
}

const chunkSize = 64 << 10

// scan reads r to the end and returns the patterns found, in pattern order.
// It reports how many bytes were read.
func (m *matcher) scan(r io.Reader) (found []string, n int64, err error) {
	if len(m.patterns) == 0 {
		n, err = io.Copy(io.Discard, r)
		return nil, n, err
	}
	if m.words {
		return m.scanWords(r)
	}
	hit := make([]bool, len(m.patterns))
	overlap := m.maxLen - 1
	buf := make([]byte, overlap+chunkSize)
	carry := 0
	for {
		k, rerr := io.ReadFull(r, buf[carry:])
		n += int64(k)
		window := buf[:carry+k]
		lowerASCII(window[carry:])
		for i, p := range m.patterns {
			if !hit[i] && bytes.Contains(window, p) {
				hit[i] = true
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
				err = rerr
			}
			break
		}
		// Keep the tail so a pattern spanning two chunks is found.
		carry = min(overlap, len(window))
		copy(buf, window[len(window)-carry:])
	}
	for i, h := range hit {
		if h {
			found = append(found, string(m.patterns[i]))
		}
	}
	return found, n, err
}

// scanWords is scan in word mode. Deciding whether an occurrence is a word
// (and not inside an ignore phrase) needs up to ctx bytes on each side, so an
// occurrence is only judged when that context is in the window, or the
// window starts at the beginning or ends at the end of the stream. The tail
// carried to the next window is long enough that every occurrence is judged
// in some window.
func (m *matcher) scanWords(r io.Reader) (found []string, n int64, err error) {
	hit := make([]bool, len(m.patterns))
	ctx := m.maxLen + 1
	tail := m.maxLen + 2*ctx
	buf := make([]byte, tail+chunkSize)
	carry, first := 0, true
	for {
		k, rerr := io.ReadFull(r, buf[carry:])
		n += int64(k)
		window := buf[:carry+k]
		last := rerr != nil
		for i, p := range m.patterns {
			for off := 0; !hit[i]; {
				j := bytes.Index(window[off:], p)
				if j < 0 {
					break
				}
				j += off
				off = j + 1
				if (j < ctx && !first) || (j+len(p)+ctx > len(window) && !last) {
					continue // judged in the previous or the next window
				}
				if m.isWord(window, j, len(p)) && !m.ignored(window, p, j) {
					hit[i] = true
				}
			}
		}
		if last {
			if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
				err = rerr
			}
			break
		}
		first = false
		carry = min(tail, len(window))
		copy(buf, window[len(window)-carry:])
	}
	for i, h := range hit {
		if h {
			found = append(found, string(m.patterns[i]))
		}
	}
	return found, n, err
}

// wordByte reports whether c continues a word. '%' counts, so a Go format
// verb joined to the next string ("%w" + "get records") is not a word.
func wordByte(c byte) bool {
	return c == '_' || c == '%' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func (m *matcher) isWord(w []byte, j, n int) bool {
	return (j == 0 || !wordByte(w[j-1])) && (j+n == len(w) || !wordByte(w[j+n]))
}

// ignored reports whether the occurrence of p at j lies inside an ignore phrase.
func (m *matcher) ignored(w, p []byte, j int) bool {
	for _, q := range m.ignore {
		for k := 0; k+len(p) <= len(q); k++ {
			if !bytes.Equal(q[k:k+len(p)], p) {
				continue
			}
			if s := j - k; s >= 0 && s+len(q) <= len(w) && bytes.Equal(w[s:s+len(q)], q) {
				return true
			}
		}
	}
	return false
}

func (m *matcher) scanBytes(b []byte) []string {
	found, _, _ := m.scan(bytes.NewReader(b))
	return found
}

func lowerASCII(b []byte) {
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
}
