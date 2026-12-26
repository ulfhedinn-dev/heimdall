// Command gosymcheck cross-checks internal/gobin against the standard
// library's debug/gosym on real Go executables: for every symbol the
// embedded Go vulnerability snapshot names, if gosym finds the function in the
// binary's function table, gobin.Has must find it too. A mismatch would be a
// wrong "not linked" (a wrong NotAffected), so the command prints it.
//
//	go run ./hack/gosymcheck BINARY...
package main

import (
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"strings"

	"github.com/ulfhedinn-dev/heimdall/internal/gobin"
	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
)

func main() {
	snap, _ := govulndb.Default()
	for _, path := range os.Args[1:] {
		f, _ := os.Open(path)
		info, err := gobin.Read(f)
		if err != nil {
			fmt.Println(path, "ERR", err)
			continue
		}
		ef, _ := elf.Open(path)
		sec := ef.Section(".gopclntab")
		if sec == nil {
			sec = ef.Section(".data.rel.ro.gopclntab")
		}
		data, _ := sec.Data()
		var text uint64
		if t := ef.Section(".text"); t != nil {
			text = t.Addr
		}
		tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text))
		if err != nil {
			fmt.Println(path, "gosym ERR", err)
			continue
		}
		// gosym function set, normalised like gobin: pkg -> set of Type.Method / Func (+ closures by prefix).
		type key struct{ pkg, sym string }
		have := map[key]bool{}
		for _, fn := range tab.Funcs {
			recv := strings.TrimPrefix(fn.ReceiverName(), "*")
			base := fn.BaseName()
			s := base
			if recv != "" {
				s = recv + "." + base
			}
			if i := strings.IndexByte(s, '['); i >= 0 {
				s = s[:i]
			}
			have[key{fn.PackageName(), s}] = true
		}
		checked, mismatch, present := 0, 0, 0
		seen := map[key]bool{}
		for _, e := range snap.Entries {
			for _, m := range e.Modules {
				for _, im := range m.Imports {
					for _, sym := range im.Symbols {
						k := key{im.Path, sym}
						if seen[k] {
							continue
						}
						seen[k] = true
						checked++
						g := have[k]
						mine := info.Has(im.Path, sym)
						if g {
							present++
						}
						if g && !mine {
							mismatch++
							fmt.Println("  MISMATCH gosym has, gobin lacks:", im.Path, sym)
						}
					}
				}
			}
		}
		fmt.Printf("%s: %d symbols checked, %d present per gosym, %d mismatches\n", path[strings.LastIndex(path, "/")+1:], checked, present, mismatch)
	}
}
