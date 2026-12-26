package elfdeps

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"slices"
	"testing"
)

// spec describes a synthetic little-endian ELF64 file.
type spec struct {
	typ                                              elf.Type
	interp                                           bool
	noDyn                                            bool // no .dynamic / .dynsym
	noSect                                           bool // no section table
	soname                                           string
	needed                                           []string
	imports                                          []string
	rodata                                           string
	defined                                          []string // defined (exported) symbols
	truncate                                         int
	trailer                                          string          // bytes after the section table, covered only by a PT_LOAD
	pie                                              bool            // set DF_1_PIE
	noPDyn                                           bool            // omit PT_DYNAMIC although .dynamic exists
	noAddrs                                          bool            // leave DT_STRTAB/DT_SYMTAB out
	retype                                           elf.SectionType // retype the .dynamic section header
	decoy                                            bool            // point the .dynamic section header elsewhere
	badStr                                           bool            // DT_STRTAB does not match the section
	badStrOff, badSymOff, shortDyn, shortSym, noHash bool            // header edits
	gnu                                              bool            // GNU hash table instead of DT_HASH
	gnuNoTerm                                        bool            // GNU hash chain without a terminator
	overlap                                          bool            // a second, overlapping PT_LOAD
	symLink                                          bool            // dynsym names its symbols from another string table
	dupSymtab                                        bool            // a second DT_SYMTAB in place of the hash tag, and dynsym retyped
	relSym                                           int             // add a RELA entry referring to this symbol index (0 = none)
}

type strtab struct{ b []byte }

func (s *strtab) add(x string) uint32 {
	if len(s.b) == 0 {
		s.b = []byte{0}
	}
	off := uint32(len(s.b))
	s.b = append(s.b, x...)
	s.b = append(s.b, 0)
	return off
}

func build(sp spec) []byte {
	le := binary.LittleEndian
	dynstr := &strtab{}
	dynstr.add("")
	var dynamic, dynsym []byte
	dyn := func(tag elf.DynTag, v uint64) {
		dynamic = le.AppendUint64(dynamic, uint64(tag))
		dynamic = le.AppendUint64(dynamic, v)
	}
	sym := func(name uint32, shndx uint16) {
		dynsym = le.AppendUint32(dynsym, name)
		dynsym = append(dynsym, 0x12, 0) // info, other
		dynsym = le.AppendUint16(dynsym, shndx)
		dynsym = le.AppendUint64(dynsym, 0)
		dynsym = le.AppendUint64(dynsym, 0)
	}
	sym(0, 0) // null symbol
	for _, n := range sp.needed {
		dyn(elf.DT_NEEDED, uint64(dynstr.add(n)))
	}
	if sp.soname != "" {
		dyn(elf.DT_SONAME, uint64(dynstr.add(sp.soname)))
	}
	if sp.pie {
		dyn(elf.DT_FLAGS_1, uint64(elf.DF_1_PIE))
	}
	strtabPos, symtabPos, strszPos, hashPos, relaPos := -1, -1, -1, -1, -1
	if !sp.noDyn && !sp.noAddrs {
		strtabPos = len(dynamic)
		dyn(elf.DT_STRTAB, 0)
		symtabPos = len(dynamic)
		dyn(elf.DT_SYMTAB, 0)
		strszPos = len(dynamic)
		dyn(elf.DT_STRSZ, 0)
		if !sp.noHash {
			hashPos = len(dynamic)
			if sp.dupSymtab {
				dyn(elf.DT_SYMTAB, 0)
			} else if sp.gnu {
				dyn(elf.DT_GNU_HASH, 0)
			} else {
				dyn(elf.DT_HASH, 0)
			}
		}
		if sp.relSym > 0 {
			relaPos = len(dynamic)
			dyn(elf.DT_RELA, 0)
			dyn(elf.DT_RELASZ, 24)
		}
	}
	dyn(elf.DT_NULL, 0)
	for _, n := range sp.imports {
		sym(dynstr.add(n), 0)
	}
	for _, n := range sp.defined {
		sym(dynstr.add(n), 1)
	}

	shstr := &strtab{}
	shstr.add("")
	type sec struct {
		name              string
		typ               elf.SectionType
		flags             uint64
		data              []byte
		link, info        uint32
		entsize, addralgn uint64
		addr              uint64
	}
	secs := []sec{{}}
	secs = append(secs, sec{name: ".rodata", typ: elf.SHT_PROGBITS, flags: 2, data: []byte(sp.rodata), addralgn: 1}) // 1
	if !sp.noDyn {
		secs = append(secs,
			sec{name: ".dynstr", typ: elf.SHT_STRTAB, flags: 2, data: dynstr.b, addralgn: 1},                              // 2
			sec{name: ".dynsym", typ: elf.SHT_DYNSYM, flags: 2, data: dynsym, link: 2, info: 1, entsize: 24, addralgn: 8}, // 3
			sec{name: ".dynamic", typ: elf.SHT_DYNAMIC, flags: 3, data: dynamic, link: 2, entsize: 16, addralgn: 8})       // 4
	}
	if !sp.noDyn {
		var hash []byte
		total := len(dynsym) / 24
		htype := elf.SHT_HASH
		if sp.gnu {
			htype = elf.SectionType(0x6ffffff6)
			symoff := 1 + len(sp.imports)
			hash = le.AppendUint32(hash, 1)
			hash = le.AppendUint32(hash, uint32(symoff))
			hash = le.AppendUint32(hash, 1)
			hash = le.AppendUint32(hash, 0)
			hash = le.AppendUint64(hash, 0) // bloom
			if total > symoff {
				hash = le.AppendUint32(hash, uint32(symoff))
				for i := symoff; i < total; i++ {
					v := uint32(0)
					if i == total-1 && !sp.gnuNoTerm {
						v = 1
					}
					hash = le.AppendUint32(hash, v)
				}
			} else {
				hash = le.AppendUint32(hash, 0)
			}
		} else {
			hash = le.AppendUint32(hash, 1)
			hash = le.AppendUint32(hash, uint32(total))
			hash = le.AppendUint32(hash, 0)
			for i := 0; i < total; i++ {
				hash = le.AppendUint32(hash, 0)
			}
		}
		secs = append(secs, sec{name: ".hash", typ: htype, flags: 2, data: hash, link: 3, entsize: 4, addralgn: 4}) // 5
	}
	if !sp.noDyn && sp.relSym > 0 {
		var rela []byte
		rela = le.AppendUint64(rela, 0)
		rela = le.AppendUint64(rela, uint64(sp.relSym)<<32|7)
		rela = le.AppendUint64(rela, 0)
		secs = append(secs, sec{name: ".rela.dyn", typ: elf.SHT_RELA, flags: 2, data: rela, link: 3, entsize: 24, addralgn: 8}) // 6
	}
	secs = append(secs, sec{name: ".shstrtab", typ: elf.SHT_STRTAB, addralgn: 1})
	shIdx := uint16(len(secs) - 1)
	names := make([]uint32, len(secs))
	for i := 1; i < len(secs); i++ {
		names[i] = shstr.add(secs[i].name)
	}
	secs[shIdx].data = shstr.b

	var body bytes.Buffer
	var interpOff, interpLen uint64
	body.Write(make([]byte, 64))
	ph := func(typ elf.ProgType, off, filesz uint64) []byte {
		var h []byte
		h = le.AppendUint32(h, uint32(typ))
		h = le.AppendUint32(h, 4)
		h = le.AppendUint64(h, off)
		h = le.AppendUint64(h, 0)
		h = le.AppendUint64(h, 0)
		h = le.AppendUint64(h, filesz)
		h = le.AppendUint64(h, filesz)
		return le.AppendUint64(h, 1)
	}
	if sp.interp {
		interp := []byte("/lib64/ld-linux-x86-64.so.2\x00")
		interpOff = uint64(body.Len())
		interpLen = uint64(len(interp))
		body.Write(interp)
	}
	phnum := 0
	if sp.interp {
		phnum++
	}
	if !sp.noDyn && !sp.noPDyn {
		phnum++
	}
	phnum++ // PT_LOAD over the whole file, identity mapped
	if sp.overlap {
		phnum++
	}
	phoff := body.Len()
	body.Write(make([]byte, phnum*56))
	offs := make([]int, len(secs))
	for i := 1; i < len(secs); i++ {
		offs[i] = body.Len()
		body.Write(secs[i].data)
	}
	if !sp.noDyn {
		secs[2].addr, secs[3].addr, secs[5].addr = uint64(offs[2]), uint64(offs[3]), uint64(offs[5])
		if strtabPos >= 0 {
			v := uint64(offs[2])
			if sp.badStr {
				v++
			}
			le.PutUint64(secs[4].data[strtabPos+8:], v)
			le.PutUint64(secs[4].data[symtabPos+8:], uint64(offs[3]))
			le.PutUint64(secs[4].data[strszPos+8:], uint64(len(secs[2].data)))
			if relaPos >= 0 {
				le.PutUint64(secs[4].data[relaPos+8:], uint64(offs[6]))
			}
			if hashPos >= 0 {
				v := uint64(offs[5])
				if sp.dupSymtab {
					v = uint64(offs[3])
				}
				le.PutUint64(secs[4].data[hashPos+8:], v)
			}
			copy(out0(&body, offs[4]), secs[4].data)
		}
		if sp.retype != 0 {
			secs[4].typ = sp.retype
		}
	}
	if sp.symLink && !sp.noDyn {
		secs[3].link = uint32(shIdx)
	}
	if sp.dupSymtab && !sp.noDyn {
		secs[3].typ = elf.SHT_PROGBITS
	}
	hoffs := slices.Clone(offs)
	hsize := make([]int, len(secs))
	for i := range secs {
		hsize[i] = len(secs[i].data)
	}
	if sp.decoy {
		hoffs[4] = offs[1]
	}
	if sp.badStrOff {
		hoffs[2] = offs[1]
	}
	if sp.badSymOff {
		hoffs[3] = offs[1]
	}
	if sp.shortDyn {
		hsize[4] -= 16
	}
	if sp.shortSym {
		hsize[3] = 24
	}
	shoff := body.Len()
	if !sp.noSect {
		for i, s := range secs {
			var h []byte
			h = le.AppendUint32(h, names[i])
			h = le.AppendUint32(h, uint32(s.typ))
			h = le.AppendUint64(h, s.flags)
			h = le.AppendUint64(h, s.addr)
			h = le.AppendUint64(h, uint64(hoffs[i]))
			h = le.AppendUint64(h, uint64(hsize[i]))
			h = le.AppendUint32(h, s.link)
			h = le.AppendUint32(h, s.info)
			h = le.AppendUint64(h, s.addralgn)
			h = le.AppendUint64(h, s.entsize)
			body.Write(h)
		}
	}
	body.WriteString(sp.trailer)
	out := body.Bytes()
	var phs []byte
	if sp.interp {
		phs = append(phs, ph(elf.PT_INTERP, interpOff, interpLen)...)
	}
	if !sp.noDyn && !sp.noPDyn {
		phs = append(phs, ph(elf.PT_DYNAMIC, uint64(offs[4]), uint64(len(secs[4].data)))...)
	}
	phs = append(phs, ph(elf.PT_LOAD, 0, uint64(len(out)))...)
	if sp.overlap {
		phs = append(phs, ph(elf.PT_LOAD, 0, uint64(len(out)))...)
	}
	copy(out[phoff:], phs)
	copy(out, "\x7fELF\x02\x01\x01")
	le.PutUint16(out[16:], uint16(sp.typ))
	le.PutUint16(out[18:], 62)
	le.PutUint32(out[20:], 1)
	if phnum > 0 {
		le.PutUint64(out[32:], uint64(phoff))
	}
	if !sp.noSect {
		le.PutUint64(out[40:], uint64(shoff))
	}
	le.PutUint16(out[52:], 64)
	le.PutUint16(out[54:], 56)
	le.PutUint16(out[56:], uint16(phnum))
	le.PutUint16(out[58:], 64)
	if !sp.noSect {
		le.PutUint16(out[60:], uint16(len(secs)))
		le.PutUint16(out[62:], shIdx)
	}
	if sp.truncate > 0 {
		out = out[:sp.truncate]
	}
	return out
}

func read(t *testing.T, sp spec, terms ...string) (*Info, error) {
	t.Helper()
	b := build(sp)
	return Read(bytes.NewReader(b), int64(len(b)), terms)
}

func TestReadDynamicExecutable(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3", "libc.so.6"}, imports: []string{"SSL_new", "SSL_new_stream", "SSL_new"}})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Executable || info.Static {
		t.Errorf("Executable=%v Static=%v", info.Executable, info.Static)
	}
	if !slices.Equal(info.Needed, []string{"libssl.so.3", "libc.so.6"}) {
		t.Errorf("Needed = %v", info.Needed)
	}
	if !slices.Equal(info.Imports, []string{"SSL_new", "SSL_new_stream"}) {
		t.Errorf("Imports = %v", info.Imports)
	}
}

func TestReadLibraryAndExports(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_DYN, soname: "libssl.so.3", needed: []string{"libcrypto.so.3"}, defined: []string{"SSL_new_stream"}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Executable || info.Soname != "libssl.so.3" {
		t.Errorf("Executable=%v Soname=%q", info.Executable, info.Soname)
	}
	if len(info.Imports) != 0 {
		t.Errorf("a defined symbol is not an import: %v", info.Imports)
	}
}

func TestStaticExecutable(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_EXEC, noDyn: true})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Static || !info.Executable || len(info.Needed) != 0 {
		t.Errorf("%+v", info)
	}
}

func TestMentionsOnlyOutsideStringTables(t *testing.T) {
	// "libssl.so.3" is in .dynstr as DT_NEEDED: not a mention. "SSL_new_stream"
	// is imported (.dynstr again): not a mention. The rodata names are.
	info, err := read(t, spec{
		typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3"}, imports: []string{"SSL_new_stream"},
		rodata: "x\x00libldb.so.2\x00y\x00smbclient\x00",
	}, "libssl.so", "SSL_new_stream", "libldb.so", "smbclient", "absent")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"libldb.so", "smbclient"}; !slices.Equal(info.Mentions, want) {
		t.Errorf("Mentions = %v, want %v", info.Mentions, want)
	}
}

func TestMentionAcrossChunkBoundary(t *testing.T) {
	pad := bytes.Repeat([]byte{'a'}, 1<<20-3)
	info, err := read(t, spec{typ: elf.ET_DYN, rodata: string(pad) + "libldb.so.2"}, "libldb.so")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(info.Mentions, []string{"libldb.so"}) {
		t.Errorf("Mentions = %v", info.Mentions)
	}
}

func TestNotELF(t *testing.T) {
	if _, err := Read(bytes.NewReader([]byte("#!/bin/sh\n")), 10, nil); !errors.Is(err, ErrNotELF) {
		t.Errorf("err = %v", err)
	}
}

func TestUnreadable(t *testing.T) {
	for name, sp := range map[string]spec{
		"no section table": {typ: elf.ET_EXEC, noSect: true},
		"truncated":        {typ: elf.ET_DYN, needed: []string{"libc.so.6"}, truncate: 100},
	} {
		if _, err := read(t, sp); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: err = %v, want ErrUnreadable", name, err)
		}
	}
}

func TestEmptyTermsIgnored(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_DYN, rodata: "libldb.so.2"}, "", "")
	if err != nil || len(info.Mentions) != 0 {
		t.Fatalf("%v %v", info, err)
	}
	info, err = read(t, spec{typ: elf.ET_DYN, rodata: "libldb.so.2"}, "", "libldb.so")
	if err != nil || !slices.Equal(info.Mentions, []string{"libldb.so"}) {
		t.Fatalf("%v %v", info, err)
	}
}

func TestStaticPIEIsExecutable(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_DYN, pie: true})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Executable || !info.Static {
		t.Errorf("Executable=%v Static=%v", info.Executable, info.Static)
	}
}

func TestDynamicSectionMissingFromProgramHeaders(t *testing.T) {
	if _, err := read(t, spec{typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3"}, noPDyn: true}); !errors.Is(err, ErrUnreadable) {
		t.Errorf("err = %v, want ErrUnreadable", err)
	}
}

func TestMentionInLoadedDataOutsideSections(t *testing.T) {
	info, err := read(t, spec{typ: elf.ET_DYN, trailer: "..libldb.so.2.."}, "libldb.so")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(info.Mentions, []string{"libldb.so"}) {
		t.Errorf("Mentions = %v", info.Mentions)
	}
}

func TestSectionBeyondEOF(t *testing.T) {
	b := build(spec{typ: elf.ET_DYN, rodata: "abc"})
	if _, err := Read(bytes.NewReader(b), 100, []string{"x"}); !errors.Is(err, ErrUnreadable) {
		t.Errorf("err = %v", err)
	}
}

func out0(b *bytes.Buffer, off int) []byte { return b.Bytes()[off:] }

func TestSectionHeaderTamperingIsUnreadable(t *testing.T) {
	base := spec{typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3"}, imports: []string{"SSL_read"}, rodata: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}
	if _, err := read(t, base); err != nil {
		t.Fatalf("untampered: %v", err)
	}
	for name, mod := range map[string]func(*spec){
		"dynamic section retyped":     func(s *spec) { s.retype = elf.SHT_PROGBITS },
		"decoy dynamic section":       func(s *spec) { s.decoy = true },
		"DT_STRTAB mismatch":          func(s *spec) { s.badStr = true },
		"no DT_STRTAB":                func(s *spec) { s.noAddrs = true },
		"dynstr offset redirected":    func(s *spec) { s.badStrOff = true },
		"dynsym offset redirected":    func(s *spec) { s.badSymOff = true },
		"dynamic section shortened":   func(s *spec) { s.shortDyn = true },
		"dynsym section shortened":    func(s *spec) { s.shortSym = true },
		"no hash table":               func(s *spec) { s.noHash = true },
		"overlapping PT_LOAD":         func(s *spec) { s.overlap = true },
		"relocation beyond dynsym":    func(s *spec) { s.relSym = 9 },
		"gnu hash without terminator": func(s *spec) { s.gnu, s.gnuNoTerm, s.defined = true, true, []string{"f"} },
	} {
		sp := base
		mod(&sp)
		if _, err := read(t, sp); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: err = %v, want ErrUnreadable", name, err)
		}
	}
}

func TestGNUHashAccepted(t *testing.T) {
	for _, sp := range []spec{
		{typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3"}, imports: []string{"SSL_read", "SSL_new"}, defined: []string{"f", "g"}, gnu: true},
		{typ: elf.ET_DYN, interp: true, needed: []string{"libssl.so.3"}, imports: []string{"SSL_read"}, gnu: true}, // no exported symbols
		{typ: elf.ET_DYN, interp: true, imports: []string{"a", "b"}, relSym: 2},                                    // relocation inside the table
	} {
		info, err := read(t, sp)
		if err != nil {
			t.Fatalf("%+v: %v", sp, err)
		}
		if len(info.Imports) != len(sp.imports) {
			t.Errorf("Imports = %v", info.Imports)
		}
	}
}

// A real distro binary must not be rejected: the checks are strict, and a
// bug in them would make every real file Unknown.
func TestRealBinaries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs ELF files from the host")
	}
	found := 0
	for _, p := range []string{"/bin/ls", "/usr/bin/ls", "/bin/sh", "/usr/bin/env", "/lib/x86_64-linux-gnu/libc.so.6", "/lib/aarch64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libz.so.1", "/lib/ld-musl-x86_64.so.1"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		st, _ := f.Stat()
		info, err := Read(f, st.Size(), []string{"libssl.so"})
		_ = f.Close()
		if errors.Is(err, ErrNotELF) {
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		found++
		t.Logf("%s: soname=%q needed=%v imports=%d executable=%v", p, info.Soname, info.Needed, len(info.Imports), info.Executable)
	}
	if found == 0 {
		t.Skip("no ELF files found")
	}
}
