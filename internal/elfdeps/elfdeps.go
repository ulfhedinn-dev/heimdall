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
	"cmp"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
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
	var dynProg *elf.Prog
	hasInterp := false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			hasInterp = true
		case elf.PT_DYNAMIC:
			dynProg = p
		}
	}
	hasDynamic := dynProg != nil
	if hasDynamic {
		if err := checkDynamicSections(f, ra, dynProg); err != nil {
			return nil, err
		}
	} else if f.SectionByType(elf.SHT_DYNAMIC) != nil {
		return nil, fmt.Errorf("%w: a dynamic section without a PT_DYNAMIC segment", ErrUnreadable)
	}
	if hasDynamic {
		libs, err := f.ImportedLibraries()
		if err != nil {
			return nil, fmt.Errorf("%w: needed libraries: %v", ErrUnreadable, err)
		}
		info.Needed = libs
		if so, err := f.DynString(elf.DT_SONAME); err == nil && len(so) > 0 {
			info.Soname = so[0]
		}
	}
	// Static: nothing is loaded by the dynamic linker (includes static-PIE).
	info.Static = !hasInterp && len(info.Needed) == 0
	// Executable: run directly by the kernel. A static-PIE is ET_DYN without
	// an interpreter, so also accept DF_1_PIE and, conservatively, any
	// ET_DYN with an entry point and no SONAME. Over-reporting is safe.
	info.Executable = hasInterp || f.Type == elf.ET_EXEC
	if f.Type == elf.ET_DYN && !info.Executable {
		if fl, err := f.DynValue(elf.DT_FLAGS_1); err == nil && len(fl) > 0 && fl[0]&uint64(elf.DF_1_PIE) != 0 {
			info.Executable = true
		} else if f.Entry != 0 && info.Soname == "" {
			info.Executable = true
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
	terms = slices.DeleteFunc(slices.Clone(terms), func(t string) bool { return t == "" })
	if len(terms) > 0 {
		m, err := mentions(f, ra, size, terms)
		if err != nil {
			return nil, err
		}
		info.Mentions = m
	}
	return info, nil
}

// checkDynamicSections verifies that the section headers debug/elf reads the
// dynamic table, its string table and the dynamic symbols from describe the
// same bytes the loader uses: PT_DYNAMIC, and DT_STRTAB and DT_SYMTAB mapped
// through PT_LOAD to file offsets. Section headers are not used by the loader
// and can be edited to hide linkage (a different type, offset or size), so
// any disagreement means the result cannot be trusted. The number of dynamic
// symbols the loader sees comes from DT_HASH or DT_GNU_HASH; the symbol
// section must cover all of them.
func checkDynamicSections(f *elf.File, ra io.ReaderAt, dp *elf.Prog) error {
	bad := func(msg string) error {
		return fmt.Errorf("%w: section headers disagree with PT_DYNAMIC: %s", ErrUnreadable, msg)
	}
	if f.Class != elf.ELFCLASS64 {
		return bad("only 64-bit ELF files are supported")
	}
	var loads []*elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			loads = append(loads, p)
		}
	}
	slices.SortFunc(loads, func(a, b *elf.Prog) int { return cmp.Compare(a.Vaddr, b.Vaddr) })
	for i := 1; i < len(loads); i++ {
		if loads[i-1].Memsz > math.MaxUint64-loads[i-1].Vaddr || loads[i].Vaddr < loads[i-1].Vaddr+loads[i-1].Memsz {
			return bad("overlapping PT_LOAD segments (the loader's mapping would be ambiguous)")
		}
	}
	dyn := f.SectionByType(elf.SHT_DYNAMIC)
	if dyn == nil {
		return bad("no dynamic section")
	}
	if dyn.Offset != dp.Off || dyn.FileSize != dp.Filesz || dyn.FileSize == 0 {
		return bad("the dynamic section is not exactly the PT_DYNAMIC segment")
	}
	if int(dyn.Link) >= len(f.Sections) {
		return bad("dynamic string table index out of range")
	}
	// A tag the loader would act on must appear at most once; a duplicate
	// (the loader takes the last, debug/elf the first) is a hiding attempt.
	var dupTag error
	nTag := func(tag elf.DynTag) int {
		v, err := f.DynValue(tag)
		if err != nil {
			return 0
		}
		return len(v)
	}
	for _, tag := range []elf.DynTag{elf.DT_STRTAB, elf.DT_STRSZ, elf.DT_SYMTAB, elf.DT_HASH, elf.DT_GNU_HASH,
		elf.DT_RELA, elf.DT_RELASZ, elf.DT_REL, elf.DT_RELSZ, elf.DT_JMPREL, elf.DT_PLTRELSZ, elf.DT_PLTREL} {
		if nTag(tag) > 1 {
			dupTag = bad(fmt.Sprintf("dynamic tag %v appears more than once", tag))
		}
	}
	if dupTag != nil {
		return dupTag
	}
	value := func(tag elf.DynTag) (uint64, bool) {
		v, err := f.DynValue(tag)
		if err != nil || len(v) != 1 {
			return 0, false
		}
		return v[0], true
	}
	mapped := func(tag elf.DynTag) (uint64, bool) {
		addr, ok := value(tag)
		if !ok {
			return 0, false
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && addr >= p.Vaddr && addr-p.Vaddr < p.Filesz {
				return p.Off + (addr - p.Vaddr), true
			}
		}
		return 0, false
	}
	strs := f.Sections[dyn.Link]
	if off, ok := mapped(elf.DT_STRTAB); !ok || strs.Type != elf.SHT_STRTAB || strs.Offset != off {
		return bad("DT_STRTAB is not the bytes of the dynamic string table section")
	}
	if sz, ok := value(elf.DT_STRSZ); !ok || sz != strs.FileSize {
		return bad("DT_STRSZ is not the size of the dynamic string table section")
	}
	symOff, hasSymtab := mapped(elf.DT_SYMTAB)
	if present := nTag(elf.DT_SYMTAB) > 0; present && !hasSymtab {
		return bad("DT_SYMTAB is not in a loaded segment")
	}
	sym := f.SectionByType(elf.SHT_DYNSYM)
	switch {
	case sym == nil && !hasSymtab:
		return nil
	case sym == nil || !hasSymtab || sym.Offset != symOff:
		return bad("DT_SYMTAB is not the bytes of the dynamic symbol section")
	case sym.Link != dyn.Link:
		return bad("the dynamic symbol section names its symbols from a different string table than DT_STRTAB")
	}
	count, err := symbolCount(f, ra, value, mapped)
	if err != nil {
		return bad(err.Error())
	}
	const ent = 24
	if sym.FileSize/ent < count {
		return bad(fmt.Sprintf("the dynamic symbol section holds %d symbols but the hash table lists %d", sym.FileSize/ent, count))
	}
	return nil
}

// symbolCount returns how many dynamic symbols the loader can see: the larger
// of what DT_HASH and DT_GNU_HASH list (when present) and one more than the
// highest symbol index any relocation refers to. A file with no hash table at
// all is an error, as the count could not be bounded.
func symbolCount(f *elf.File, ra io.ReaderAt, value func(elf.DynTag) (uint64, bool), mapped func(elf.DynTag) (uint64, bool)) (uint64, error) {
	bo := f.ByteOrder
	word := func(off uint64) (uint32, error) {
		var b [4]byte
		if _, err := ra.ReadAt(b[:], int64(off)); err != nil {
			return 0, fmt.Errorf("hash or relocation table unreadable: %v", err)
		}
		return bo.Uint32(b[:]), nil
	}
	var count uint64
	have := false
	if off, ok := mapped(elf.DT_HASH); ok {
		n, err := word(off + 4)
		if err != nil {
			return 0, err
		}
		count, have = max(count, uint64(n)), true
	}
	if off, ok := mapped(elf.DT_GNU_HASH); ok {
		n, err := gnuHashCount(word, off)
		if err != nil {
			return 0, err
		}
		count, have = max(count, n), true
	}
	if !have {
		return 0, errors.New("no DT_HASH or DT_GNU_HASH to count the dynamic symbols")
	}
	// Relocations index the symbol table directly.
	for _, t := range []struct {
		addr, size elf.DynTag
		ent        uint64
	}{
		{elf.DT_RELA, elf.DT_RELASZ, 24},
		{elf.DT_REL, elf.DT_RELSZ, 16},
	} {
		n, err := maxRelocSym(bo, word, mapped, value, t.addr, t.size, t.ent)
		if err != nil {
			return 0, err
		}
		count = max(count, n)
	}
	ent := uint64(24)
	if k, ok := value(elf.DT_PLTREL); ok && k == uint64(elf.DT_REL) {
		ent = 16
	}
	n, err := maxRelocSym(bo, word, mapped, value, elf.DT_JMPREL, elf.DT_PLTRELSZ, ent)
	if err != nil {
		return 0, err
	}
	return max(count, n), nil
}

// maxRelocSym returns one more than the highest symbol index in a relocation
// table, or 0 if the table is absent.
func maxRelocSym(bo binary.ByteOrder, word func(uint64) (uint32, error), mapped func(elf.DynTag) (uint64, bool), value func(elf.DynTag) (uint64, bool), addr, size elf.DynTag, ent uint64) (uint64, error) {
	off, ok := mapped(addr)
	if !ok {
		return 0, nil
	}
	sz, _ := value(size)
	var top uint64
	for i := uint64(0); i < sz/ent; i++ {
		// r_info is the second 8-byte word; the symbol is its high half.
		hi := uint64(12)
		if bo == binary.BigEndian {
			hi = 8
		}
		sym, err := word(off + i*ent + hi)
		if err != nil {
			return 0, err
		}
		top = max(top, uint64(sym)+1)
	}
	return top, nil
}

// gnuHashCount returns the number of symbols a DT_GNU_HASH table covers.
func gnuHashCount(word func(uint64) (uint32, error), off uint64) (uint64, error) {
	nbuckets, err := word(off)
	if err != nil {
		return 0, err
	}
	symoff, err := word(off + 4)
	if err != nil {
		return 0, err
	}
	bloom, err := word(off + 8)
	if err != nil {
		return 0, err
	}
	buckets := off + 16 + uint64(bloom)*8 // 64-bit bloom words
	chains := buckets + uint64(nbuckets)*4
	var last uint32
	for i := uint32(0); i < nbuckets; i++ {
		v, err := word(buckets + uint64(i)*4)
		if err != nil {
			return 0, err
		}
		last = max(last, v)
	}
	if last < symoff {
		return uint64(symoff), nil
	}
	for i := uint64(last - symoff); ; i++ {
		v, err := word(chains + i*4)
		if err != nil {
			return 0, err
		}
		if v&1 != 0 {
			return uint64(symoff) + i + 1, nil
		}
	}
}

type span struct{ off, end uint64 }

// mentions searches PROGBITS sections (code, rodata, data, debug info) and any
// loaded file range that no section describes (so stripped or edited section
// headers cannot hide data) for terms. String and symbol tables are skipped
// so that a DT_NEEDED entry or an imported symbol is not reported as a
// runtime reference. The budget counts bytes actually read, after
// decompression.
func mentions(f *elf.File, ra io.ReaderAt, size int64, terms []string) ([]string, error) {
	found := map[string]bool{}
	maxTerm := 0
	for _, t := range terms {
		maxTerm = max(maxTerm, len(t))
	}
	budget := int64(MaxScanBytes)
	buf := make([]byte, 1<<20)
	scan := func(r io.Reader, what string) error {
		var tail []byte
		for {
			n, err := r.Read(buf)
			if n > 0 {
				budget -= int64(n)
				if budget < 0 {
					return fmt.Errorf("%w: more than %d MiB of data to search (%s)", ErrUnreadable, MaxScanBytes>>20, what)
				}
				chunk := make([]byte, 0, len(tail)+n)
				chunk = append(chunk, tail...)
				chunk = append(chunk, buf[:n]...)
				for _, t := range terms {
					if !found[t] && bytes.Contains(chunk, []byte(t)) {
						found[t] = true
					}
				}
				keep := min(maxTerm-1, len(chunk))
				tail = append(tail[:0], chunk[len(chunk)-keep:]...)
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return fmt.Errorf("%w: %s: %v", ErrUnreadable, what, err)
			}
		}
	}
	var covered []span
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOBITS || s.Size == 0 {
			continue
		}
		if s.Offset > uint64(size) || s.FileSize > uint64(size)-s.Offset {
			return nil, fmt.Errorf("%w: section %s lies beyond the end of the file", ErrUnreadable, s.Name)
		}
		covered = append(covered, span{s.Offset, s.Offset + s.FileSize})
		if s.Type != elf.SHT_PROGBITS {
			continue
		}
		// Open decompresses SHF_COMPRESSED sections; the stream is capped
		// by the remaining budget, not by the size the header claims.
		if err := scan(io.LimitReader(s.Open(), budget+1), "section "+s.Name); err != nil {
			return nil, err
		}
	}
	// Loaded ranges outside every section.
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Filesz == 0 {
			continue
		}
		if p.Off > uint64(size) || p.Filesz > uint64(size)-p.Off {
			return nil, fmt.Errorf("%w: a loadable segment lies beyond the end of the file", ErrUnreadable)
		}
		for _, g := range subtract(span{p.Off, p.Off + p.Filesz}, covered) {
			if err := scan(io.NewSectionReader(ra, int64(g.off), int64(g.end-g.off)), "unlisted loaded data"); err != nil {
				return nil, err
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

// subtract returns the parts of s not covered by any span in cover.
func subtract(s span, cover []span) []span {
	gaps := []span{s}
	for _, c := range cover {
		var next []span
		for _, g := range gaps {
			if c.end <= g.off || c.off >= g.end {
				next = append(next, g)
				continue
			}
			if c.off > g.off {
				next = append(next, span{g.off, c.off})
			}
			if c.end < g.end {
				next = append(next, span{c.end, g.end})
			}
		}
		gaps = next
	}
	return gaps
}
