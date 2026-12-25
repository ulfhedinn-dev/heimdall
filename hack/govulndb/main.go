// Command govulndb downloads the Go vulnerability database (OSV format) and
// writes the filtered, gzipped snapshot that internal/govulndb embeds.
//
//	go run ./hack/govulndb -out internal/govulndb/snapshot.json.gz
//
// It needs network access to vuln.go.dev, so it runs in CI or on a
// workstation, never in the cluster.
package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
)

type osv struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		EcosystemSpecific struct {
			Imports []govulndb.Import `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func main() {
	base := flag.String("url", "https://vuln.go.dev", "database base URL")
	out := flag.String("out", "internal/govulndb/snapshot.json.gz", "output file")
	flag.Parse()
	if err := run(context.Background(), *base, *out); err != nil {
		fmt.Fprintln(os.Stderr, "govulndb:", err)
		os.Exit(1)
	}
}

func get(ctx context.Context, url string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v)
}

func run(ctx context.Context, base, out string) error {
	var meta struct {
		Modified string `json:"modified"`
	}
	if err := get(ctx, base+"/index/db.json", &meta); err != nil {
		return err
	}
	var index []struct {
		ID string `json:"id"`
	}
	if err := get(ctx, base+"/index/vulns.json", &index); err != nil {
		return err
	}
	snap := govulndb.Snapshot{Modified: meta.Modified}
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, ix := range index {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			var o osv
			err := get(ctx, base+"/ID/"+id+".json", &o)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			if o.Withdrawn != "" {
				return
			}
			e := govulndb.Entry{ID: o.ID}
			for _, a := range o.Aliases {
				if strings.HasPrefix(a, "CVE-") {
					e.CVEs = append(e.CVEs, a)
				}
			}
			if len(e.CVEs) == 0 {
				return // Trivy reports by CVE ID
			}
			for _, a := range o.Affected {
				e.Modules = append(e.Modules, govulndb.Module{Name: a.Package.Name, Imports: a.EcosystemSpecific.Imports})
			}
			snap.Entries = append(snap.Entries, e)
		}(ix.ID)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	sort.Slice(snap.Entries, func(i, j int) bool { return snap.Entries[i].ID < snap.Entries[j].ID })
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err := json.NewEncoder(zw).Encode(&snap); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}
