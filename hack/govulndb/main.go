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
	"path/filepath"
	"regexp"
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

// minEntries is the fewest advisories a sane download has.
const minEntries = 4000

var idRE = regexp.MustCompile(`^GO-\d{4}-\d+$`)

func main() {
	base := flag.String("url", "https://vuln.go.dev", "database base URL")
	out := flag.String("out", "internal/govulndb/snapshot.json.gz", "output file")
	flag.Parse()
	if !strings.HasPrefix(*base, "https://") {
		fmt.Fprintln(os.Stderr, "govulndb: -url must be https")
		os.Exit(1)
	}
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
		if !idRE.MatchString(ix.ID) {
			return fmt.Errorf("unexpected advisory ID %q in the index", ix.ID)
		}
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
	if err := sanity(&snap, out); err != nil {
		return fmt.Errorf("refusing to write %s: %w", out, err)
	}
	// Write next to the target and rename, so a failure never leaves a
	// truncated snapshot in place of a good one.
	f, err := os.CreateTemp(filepath.Dir(out), ".snapshot-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err := json.NewEncoder(zw).Encode(&snap); err != nil {
		_ = f.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), out)
}

// sanity rejects a download that is implausibly small, or more than 10%
// smaller than the snapshot it would replace.
func sanity(snap *govulndb.Snapshot, out string) error {
	if snap.Modified == "" {
		return fmt.Errorf("database modified time is empty")
	}
	if len(snap.Entries) < minEntries {
		return fmt.Errorf("only %d advisories (want at least %d)", len(snap.Entries), minEntries)
	}
	if b, err := os.ReadFile(out); err == nil {
		if old, err := govulndb.Parse(b); err == nil && len(snap.Entries)*10 < len(old.Entries)*9 {
			return fmt.Errorf("%d advisories, down from %d", len(snap.Entries), len(old.Entries))
		}
	}
	if len(snap.Lookup("CVE-2023-45288", "stdlib")) == 0 {
		return fmt.Errorf("spot-check CVE-2023-45288 missing")
	}
	return nil
}
