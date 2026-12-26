// Package elfdeps reads what an ELF file says about the shared libraries it
// uses: its own SONAME, the libraries it needs (DT_NEEDED), the dynamic
// symbols it imports, and which of a set of names (library names, entry-point
// symbols, executable names) appear as data outside the string tables. The
// last is the signal for dlopen/dlsym and exec by name.
//
// It is the evidence source for linkage rules: a library or feature that no
// file needs, imports or names cannot be used by the image's own code.
// Anything that cannot be read is an error, never "nothing found".
package elfdeps

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"sort"
)

// ErrNotELF means the file is not an ELF file (the caller skips it).
var ErrNotELF = errors.New("not an ELF file")

// ErrUnreadable means the file is an ELF file whose dynamic linking or
// contents could not be read (packed, truncated, no section table). The
// caller must treat the image as not fully inspected.
var ErrUnreadable = errors.New("unreadable ELF file")

// MaxScanBytes bounds the section data searched for names in one file.
const MaxScanBytes = 512 << 20

// Info is what one ELF file shows.
type Info struct {
	// Soname is DT_SONAME, empty if none.
	Soname string
	// Needed is DT_NEEDED in order.
	Needed []string
	// Imports are the undefined dynamic symbols, sorted and deduplicated.
	Imports []string
	// Executable is true for a file the kernel can run directly: it has a
	// program interpreter or is a non-PIE ET_EXEC.
	Executable bool
	// Static is true when the file has no dynamic section (statically linked).
	Static bool
	// Mentions are the requested terms found in section data other than
	// string and symbol tables.
	Mentions []string
}

// Read parses an ELF file of the given size and searches its data sections
// for terms (matched case-sensitively as raw bytes).
func Read(ra io.ReaderAt, size int64, terms []string) (*Info, error) {
	var magic [4]byte
	if _, err := ra.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return nil, ErrNotELF
	}
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	defer func() { _ = f.Close() }()
	if len(f.Sections) == 0 {
		return nil, fmt.Errorf("%w: no section table (packed?)", ErrUnreadable)
	}
	info := &Info{}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			info.Executable = true
		}
	}
	if f.Type == elf.ET_EXEC {
		info.Executable = true
	}
	if f.Section(".dynamic") == nil {
		info.Static = true
	} else {
		if libs, err := f.ImportedLibraries(); err != nil {
			return nil, fmt.Errorf("%w: needed libraries: %v", ErrUnreadable, err)
		} else {
			info.Needed = libs
		}
		if so, err := f.DynString(elf.DT_SONAME); err == nil && len(so) > 0 {
			info.Soname = so[0]
		}
	}
	syms, err := f.DynamicSymbols()
	switch {
	case errors.Is(err, elf.ErrNoSymbols):
	case err != nil:
		return nil, fmt.Errorf("%w: dynamic symbols: %v", ErrUnreadable, err)
	}
	seen := map[string]bool{}
	for _, s := range syms {
		if s.Section == elf.SHN_UNDEF && s.Name != "" && !seen[s.Name] {
			seen[s.Name] = true
			info.Imports = append(info.Imports, s.Name)
		}
	}
	sort.Strings(info.Imports)
	if len(terms) > 0 {
		m, err := mentions(f, terms)
		if err != nil {
			return nil, err
		}
		info.Mentions = m
	}
	return info, nil
}

// mentions searches PROGBITS sections (code, rodata, data, debug info) for
// terms. String and symbol tables are skipped so that a DT_NEEDED entry or an
// imported symbol is not reported as a runtime reference.
func mentions(f *elf.File, terms []string) ([]string, error) {
	found := map[string]bool{}
	maxTerm := 0
	for _, t := range terms {
		maxTerm = max(maxTerm, len(t))
	}
	var scanned int64
	buf := make([]byte, 1<<20)
	for _, s := range f.Sections {
		if s.Type != elf.SHT_PROGBITS {
			continue
		}
		scanned += int64(s.Size)
		if scanned > MaxScanBytes {
			return nil, fmt.Errorf("%w: more than %d MiB of section data", ErrUnreadable, MaxScanBytes>>20)
		}
		r := s.Open() // transparently decompresses SHF_COMPRESSED sections
		var tail []byte
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := append(tail, buf[:n]...)
				for _, t := range terms {
					if !found[t] && bytes.Contains(chunk, []byte(t)) {
						found[t] = true
					}
				}
				keep := min(maxTerm-1, len(chunk))
				tail = append([]byte(nil), chunk[len(chunk)-keep:]...)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("%w: section %s: %v", ErrUnreadable, s.Name, err)
			}
		}
	}
	out := make([]string, 0, len(found))
	for t := range found {
		out = append(out, t)
	}
	sort.Strings(out)
	return out, nil
}
