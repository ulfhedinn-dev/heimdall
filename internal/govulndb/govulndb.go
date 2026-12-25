// Package govulndb holds a pinned, filtered snapshot of the Go vulnerability
// database (https://vuln.go.dev, OSV format): for each Go advisory its CVE
// aliases and, per affected module, the packages and symbols the advisory
// names. Symbol reachability rules use it to ask which functions a CVE
// involves. The snapshot is embedded in the binary, so the cluster needs no
// extra egress; hack/govulndb regenerates it (CI opens the refresh PR).
//
// The symbols listed by the database include the vulnerable function and the
// exported functions that reach it, which is what govulncheck's binary mode
// matches on, so presence of any of them keeps a finding Affected.
package govulndb

import (
	"bytes"
	"compress/gzip"
	_ "embed" // snapshot.json.gz
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sync"
)

//go:embed snapshot.json.gz
var embedded []byte

// maxSnapshot bounds the decompressed snapshot size.
const maxSnapshot = 256 << 20

// Import is a package of an affected module and the symbols the advisory
// names in it. Empty Symbols means the advisory names the whole package: any
// function of it counts.
type Import struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}

// Module is one affected module of an advisory ("stdlib" for the standard
// library, "toolchain" for the Go command line tools).
type Module struct {
	Name    string   `json:"module"`
	Imports []Import `json:"imports,omitempty"`
}

// Entry is one Go advisory.
type Entry struct {
	ID      string   `json:"id"`
	CVEs    []string `json:"cves,omitempty"`
	Modules []Module `json:"modules"`
}

// Snapshot is the filtered database.
type Snapshot struct {
	// Modified is the database's modification time when it was taken.
	Modified string  `json:"modified"`
	Entries  []Entry `json:"entries"`

	once  sync.Once
	byCVE map[string][]*Entry
}

// Parse reads a gzipped snapshot.
func Parse(gz []byte) (*Snapshot, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("govulndb snapshot: %w", err)
	}
	defer func() { _ = zr.Close() }()
	var s Snapshot
	if err := json.NewDecoder(io.LimitReader(zr, maxSnapshot)).Decode(&s); err != nil {
		return nil, fmt.Errorf("govulndb snapshot: %w", err)
	}
	return &s, nil
}

var (
	defaultOnce sync.Once
	defaultSnap *Snapshot
	defaultErr  error
)

// Default returns the embedded snapshot.
func Default() (*Snapshot, error) {
	defaultOnce.Do(func() { defaultSnap, defaultErr = Parse(embedded) })
	return defaultSnap, defaultErr
}

// Lookup returns the advisories that carry the CVE and affect the module. A
// CVE may map to several advisories (for example a stdlib and an x/net one).
func (s *Snapshot) Lookup(cve, module string) []Entry {
	s.once.Do(func() {
		s.byCVE = map[string][]*Entry{}
		for i := range s.Entries {
			for _, c := range s.Entries[i].CVEs {
				s.byCVE[c] = append(s.byCVE[c], &s.Entries[i])
			}
		}
	})
	var out []Entry
	for _, e := range s.byCVE[cve] {
		if slices.ContainsFunc(e.Modules, func(m Module) bool { return m.Name == module }) {
			out = append(out, *e)
		}
	}
	return out
}

// Known reports whether any advisory carries the CVE.
func (s *Snapshot) Known(cve string) bool {
	s.Lookup(cve, "") // builds the index
	return len(s.byCVE[cve]) > 0
}
