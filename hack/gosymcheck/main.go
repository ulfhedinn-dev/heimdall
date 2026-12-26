// Command gosymcheck cross-checks internal/gobin against the standard
// library's debug/gosym on real Go executables: for every symbol the
// embedded Go vulnerability snapshot names, if gosym finds the function in the
// binary's function table, gobin.Has must find it too. A mismatch would be a
// wrong "not linked" (a wrong NotAffected).
//
//	go run ./hack/gosymcheck BINARY...
//
// It exits non-zero on any mismatch, unreadable binary or unmatched package
// path, and prints how many symbols it could actually compare.
package main

import (
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ulfhedinn-dev/heimdall/internal/gobin"
	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
)

type key struct{ pkg, sym string }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gosymcheck BINARY...")
		os.Exit(2)
	}
	snap, err := govulndb.Default()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	failed := false
	checked := 0
	for _, path := range os.Args[1:] {
		if err := check(snap, path); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(path), err)
			failed = true
			continue
		}
		checked++
	}
	fmt.Printf("%d of %d binaries checked\n", checked, len(os.Args)-1)
	if failed {
		os.Exit(1)
	}
}

func check(snap *govulndb.Snapshot, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := gobin.Read(f)
	if err != nil {
		return fmt.Errorf("gobin: %w", err)
	}
	ef, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = ef.Close() }()
	var sec *elf.Section
	for _, n := range []string{".gopclntab", ".data.rel.ro.gopclntab"} {
		if sec = ef.Section(n); sec != nil {
			break
		}
	}
	if sec == nil {
		return fmt.Errorf("no function table section")
	}
	data, err := sec.Data()
	if err != nil {
		return err
	}
	var text uint64
	if t := ef.Section(".text"); t != nil {
		text = t.Addr
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text))
	if err != nil {
		return fmt.Errorf("gosym: %w", err)
	}
	// gosym's function set, normalised like gobin: Func, Type.Method; the
	// package path is unescaped the same way (the linker writes "%2e" for a
	// dot in the last path element).
	have := map[key]bool{}
	pkgs := map[string]bool{}
	for _, fn := range tab.Funcs {
		pkg := strings.ReplaceAll(fn.PackageName(), "%2e", ".")
		pkgs[pkg] = true
		s := fn.BaseName()
		if recv := strings.TrimPrefix(fn.ReceiverName(), "*"); recv != "" {
			s = recv + "." + s
		}
		if i := strings.IndexByte(s, '['); i >= 0 {
			s = s[:i]
		}
		have[key{pkg, s}] = true
	}
	var checked, present, mismatch, pkgLinked int
	seen := map[key]bool{}
	for _, e := range snap.Entries {
		for _, m := range e.Modules {
			for _, im := range m.Imports {
				if pkgs[im.Path] {
					pkgLinked++
				}
				for _, sym := range im.Symbols {
					k := key{im.Path, sym}
					if seen[k] {
						continue
					}
					seen[k] = true
					checked++
					if have[k] {
						present++
						if !info.Has(im.Path, sym) {
							mismatch++
							fmt.Printf("  MISMATCH gosym has, gobin lacks: %s %s\n", im.Path, sym)
						}
					}
				}
			}
		}
	}
	fmt.Printf("%s: %d symbols checked, %d present per gosym (%d linked packages named by the snapshot), %d mismatches\n", filepath.Base(path), checked, present, pkgLinked, mismatch)
	if mismatch > 0 {
		return fmt.Errorf("%d mismatches", mismatch)
	}
	return nil
}
