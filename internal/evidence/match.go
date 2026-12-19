package evidence

import (
	"bytes"
	"errors"
	"io"
)

// matcher finds case-insensitive ASCII patterns in a stream.
type matcher struct {
	patterns [][]byte // lowercase
	maxLen   int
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
