// Package gobin reads what a Go executable contains: the Go version and
// modules it was built with (from its build info) and the names of the
// functions linked into it (from the funcnametab of .gopclntab). It is the
// evidence source for symbol reachability rules: a vulnerable function that
// is not linked into a binary cannot run in it.
//
// The name table also lists functions that were inlined into other
// functions, because their inline trees refer to it. A function that was
// inlined and then optimised away entirely (for example one that only
// returned a constant) leaves no name; it has no behaviour left either.
package gobin

import (
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxNameTab bounds the name table that is read into memory.
const maxNameTab = 64 << 20

// maxNames bounds the number of names indexed, so a hostile table of many
// tiny names cannot exhaust memory.
const maxNames = 1 << 20

// Info is what one Go executable contains.
type Info struct {
	GoVersion string
	// Path is the main package path and Deps the modules by path, as in
	// runtime/debug.BuildInfo. A replaced module is recorded under its
	// original path with Replaced set.
	Path string
	Deps map[string]Module

	// pkgs maps a package path to the normalised names of its functions.
	pkgs map[string]map[string]struct{}
}

// Module is one module linked into the binary.
type Module struct {
	Version  string
	Replaced bool
}

// ErrNotGo means the file is not a Go executable Heimdall can read. The
// reason says why, and the caller treats the binary as not inspected.
var ErrNotGo = errors.New("not a readable Go executable")

// Read parses a Go ELF executable.
func Read(ra io.ReaderAt) (*Info, error) {
	bi, err := buildinfo.Read(ra)
	if err != nil {
		return nil, fmt.Errorf("%w: build info: %v", ErrNotGo, err)
	}
	info := &Info{GoVersion: bi.GoVersion, Path: bi.Path, Deps: map[string]Module{}}
	for _, d := range bi.Deps {
		m := Module{Version: d.Version}
		if d.Replace != nil {
			m.Replaced = true
		}
		info.Deps[d.Path] = m
	}
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotGo, err)
	}
	defer func() { _ = f.Close() }()
	sec := f.Section(".gopclntab")
	if sec == nil || sec.Type == elf.SHT_NOBITS {
		return nil, fmt.Errorf("%w: no .gopclntab section", ErrNotGo)
	}
	names, err := nameTab(io.NewSectionReader(ra, int64(sec.Offset), int64(sec.Size)), f.ByteOrder)
	if err != nil {
		return nil, err
	}
	pkgs, err := indexNames(names)
	if err != nil {
		return nil, err
	}
	info.pkgs = pkgs
	return info, nil
}

// nameTab returns the funcnametab of a Go 1.20+ pclntab.
func nameTab(r *io.SectionReader, bo binary.ByteOrder) ([]byte, error) {
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("%w: pclntab header: %v", ErrNotGo, err)
	}
	if bo.Uint32(hdr[:4]) != 0xfffffff1 || hdr[4] != 0 || hdr[5] != 0 {
		return nil, fmt.Errorf("%w: unsupported pclntab version (want Go 1.20 or newer)", ErrNotGo)
	}
	ptr := int64(hdr[7])
	if ptr != 4 && ptr != 8 {
		return nil, fmt.Errorf("%w: pclntab pointer size %d", ErrNotGo, ptr)
	}
	// Header words after the 8 bytes: nfunc, nfiles, textStart, funcnameOffset, cuOffset.
	words := make([]byte, 5*ptr)
	if _, err := r.ReadAt(words, 8); err != nil {
		return nil, fmt.Errorf("%w: pclntab header: %v", ErrNotGo, err)
	}
	word := func(i int) int64 {
		b := words[int64(i)*ptr : int64(i+1)*ptr]
		if ptr == 4 {
			return int64(bo.Uint32(b))
		}
		return int64(bo.Uint64(b))
	}
	start, end := word(3), word(4)
	if start <= 0 || end <= start || end > r.Size() || end-start > maxNameTab {
		return nil, fmt.Errorf("%w: implausible funcnametab bounds [%d,%d) in a %d byte pclntab", ErrNotGo, start, end, r.Size())
	}
	buf := make([]byte, end-start)
	if _, err := r.ReadAt(buf, start); err != nil {
		return nil, fmt.Errorf("%w: funcnametab: %v", ErrNotGo, err)
	}
	return buf, nil
}

func indexNames(tab []byte) (map[string]map[string]struct{}, error) {
	pkgs := map[string]map[string]struct{}{}
	count := 0
	for len(tab) > 0 {
		var n []byte
		if i := indexNUL(tab); i >= 0 {
			n, tab = tab[:i], tab[i+1:]
		} else {
			n, tab = tab, nil
		}
		pkg, sym, ok := splitName(string(n))
		if !ok {
			continue
		}
		if count++; count > maxNames {
			return nil, fmt.Errorf("%w: more than %d function names", ErrNotGo, maxNames)
		}
		set := pkgs[pkg]
		if set == nil {
			set = map[string]struct{}{}
			pkgs[pkg] = set
		}
		set[sym] = struct{}{}
	}
	return pkgs, nil
}

func indexNUL(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

// splitName splits a linker symbol name into the package path and a
// normalised symbol: "(*T).M" and "(T).M" become "T.M", and generic
// instantiation brackets are dropped. Type arguments can contain slashes,
// dots, parentheses and spaces ("List[go.shape.struct { X a/b.T }]"), so the
// package path is looked for only before the first '[' or '('. It ends at
// the first dot after the last slash of that head (the linker escapes dots
// in the last element).
func splitName(n string) (pkg, sym string, ok bool) {
	head := n
	if i := strings.IndexAny(n, "[("); i >= 0 {
		head = n[:i]
	}
	slash := strings.LastIndexByte(head, '/')
	dot := strings.IndexByte(head[slash+1:], '.')
	if dot < 0 {
		return "", "", false
	}
	end := slash + 1 + dot
	pkg = unescape(n[:end])
	rest := n[end+1:]
	if rest == "" {
		return "", "", false
	}
	if strings.HasPrefix(rest, "(") {
		depth, closeAt := 0, -1
	scan:
		for i, c := range rest {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					closeAt = i
					break scan
				}
			}
		}
		if closeAt < 0 {
			return "", "", false
		}
		rest = strings.TrimPrefix(stripGenerics(rest[1:closeAt]), "*") + rest[closeAt+1:]
	}
	return pkg, stripGenerics(rest), true
}

func unescape(p string) string { return strings.ReplaceAll(p, "%2e", ".") }

func stripGenerics(s string) string {
	if !strings.Contains(s, "[") {
		return s
	}
	var b strings.Builder
	depth := 0
	for _, c := range s {
		switch {
		case c == '[':
			depth++
		case c == ']' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// stdVendor is the prefix the standard library gives its vendored x/ modules.
const stdVendor = "vendor/"

// HasPackage reports whether any function of the package is linked in. The
// standard library's vendored copies ("vendor/golang.org/x/net/...") count
// as the module's package.
func (i *Info) HasPackage(pkg string) bool {
	_, ok := i.pkgs[pkg]
	if !ok {
		_, ok = i.pkgs[stdVendor+pkg]
	}
	return ok
}

// Has reports whether the function or method sym ("Func", "Type.Method") of
// pkg is linked in. Closures and compiler-generated wrappers of the symbol
// ("Func.func1", "Type.Method-fm") count: they are part of its code.
func (i *Info) Has(pkg, sym string) bool {
	for _, p := range []string{pkg, stdVendor + pkg} {
		for name := range i.pkgs[p] {
			if name == sym || strings.HasPrefix(name, sym+".") || strings.HasPrefix(name, sym+"-") {
				return true
			}
		}
	}
	return false
}

// SymbolCount is the number of distinct names read, for evidence lines.
func (i *Info) SymbolCount() int {
	n := 0
	for _, s := range i.pkgs {
		n += len(s)
	}
	return n
}

// Plausible reports whether the name table looks like an unobfuscated Go
// program: runtime.main and main.main are linked in. Tools that rename
// symbols fail this, and then a missing name proves nothing. Callers treat
// absence as evidence only when Plausible is true.
func (i *Info) Plausible() bool {
	return i.Has("runtime", "main") && i.Has("main", "main")
}
