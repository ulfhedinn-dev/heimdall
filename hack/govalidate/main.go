// Command govalidate runs the Go symbol rule's image reader on real images
// and prints, per executable and per advisory, what the rule would conclude.
// It is the validation tool for ULF-1202, not part of the operator.
//
//	go run ./hack/govalidate -platform linux/arm64 grafana/loki:3.6.11 ...
//	go run ./hack/govalidate -extract /tmp/bins IMAGE   # also write the Go executables out (for govulncheck -mode=binary)
//
// For each module a binary was built with (and for the standard library),
// every advisory in the embedded snapshot is asked as if the scanner had
// reported it at the binary's own version. That over-counts findings that
// Trivy would not report (fixed versions), but shows which advisories the
// symbol check can settle: "clean" means no listed symbol is linked.
package main

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/ulfhedinn-dev/heimdall/internal/evidence"
	"github.com/ulfhedinn-dev/heimdall/internal/gobin"
	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
)

func main() {
	platform := flag.String("platform", "linux/arm64", "os/arch of the image")
	extract := flag.String("extract", "", "directory to write the Go executables to")
	asJSON := flag.Bool("json", false, "print one JSON object per advisory result")
	flag.Parse()
	osArch := strings.SplitN(*platform, "/", 2)
	if len(osArch) != 2 || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: govalidate [-platform os/arch] [-extract dir] [-json] IMAGE...")
		os.Exit(2)
	}
	snap, err := govulndb.Default()
	if err != nil {
		fatal(err)
	}
	failed := false
	for _, ref := range flag.Args() {
		if err := validate(context.Background(), snap, ref, v1.Platform{OS: osArch[0], Architecture: osArch[1]}, *extract, *asJSON); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", ref, err)
			failed = true
		}
	}
	if n := rangeFailures + versionsNotComparable; n > 0 {
		fmt.Fprintf(os.Stderr, "WARNING: %d advisory range lookups failed and %d versions could not be compared; those advisories are counted as applying, so the totals can be too high\n", rangeFailures, versionsNotComparable)
	}
	if failed {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

type result struct {
	Image, Binary, Module, Version, CVE, Advisory, Verdict string
	Hits                                                   []string `json:",omitempty"`
}

func validate(ctx context.Context, snap *govulndb.Snapshot, ref string, plat v1.Platform, extract string, asJSON bool) error {
	r, err := name.ParseReference(ref, name.WeakValidation)
	if err != nil {
		return err
	}
	img, err := remote.Image(r, remote.WithContext(ctx), remote.WithAuth(authn.Anonymous), remote.WithPlatform(plat))
	if err != nil {
		return err
	}
	d, _ := img.Digest()
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	tr := tar.NewReader(fs)
	tmp, err := os.MkdirTemp("", "govalidate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	var results []result
	nbins, unreadable := 0, 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Mode&0o111 == 0 || hdr.Size < 64 || hdr.Size > 512<<20 {
			continue
		}
		// Zip-slip guard: entry names are untrusted. Skip anything that tries to
		// climb out of the archive root; the name is only ever used as a label and
		// is flattened by extractPath before it touches the filesystem.
		if strings.Contains(hdr.Name, "..") {
			fmt.Fprintf(os.Stderr, "  skipping entry with '..' in name: %q\n", hdr.Name)
			continue
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(tr, head); err != nil || string(head) != "\x7fELF" {
			continue
		}
		f, err := os.CreateTemp(tmp, "bin-*")
		if err != nil {
			return err
		}
		_, _ = f.Write(head)
		_, cerr := io.Copy(f, io.LimitReader(tr, hdr.Size-4))
		info, rerr := gobin.Read(f)
		if cerr != nil || rerr != nil {
			if errors.Is(rerr, gobin.ErrNotGo) {
				unreadable++
				fmt.Fprintf(os.Stderr, "  %s: Go executable not readable: %v\n", hdr.Name, rerr)
				if extract != "" {
					_ = os.MkdirAll(extract, 0o755)
					_ = copyFile(f.Name(), extractPath(extract, "UNREADABLE_", ref, hdr.Name))
				}
			}
			_ = f.Close()
			_ = os.Remove(f.Name())
			continue
		}
		nbins++
		path := "/" + strings.TrimPrefix(hdr.Name, "/")
		if extract != "" {
			if err := os.MkdirAll(extract, 0o755); err != nil {
				return err
			}
			dst := extractPath(extract, "", ref, path)
			if err := copyFile(f.Name(), dst); err != nil {
				return err
			}
		}
		results = append(results, evalAll(snap, ref, path, info)...)
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
	return report(ref, d.String(), nbins, unreadable, results, asJSON)
}

// flatName turns an image reference plus an archive entry name into a single
// safe file name: every character outside [A-Za-z0-9._-] becomes "_", and
// leading dots are replaced so the result can never be "." or "..", contain a
// separator, or be hidden. Archive entry names are untrusted.
func flatName(s string) string {
	b := []byte(strings.Trim(s, "/"))
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok || (i == 0 && c == '.') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "_"
	}
	return string(b)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// evalAll asks every advisory of every module the binary carries.
func evalAll(snap *govulndb.Snapshot, ref, path string, info *gobin.Info) []result {
	mods := map[string]string{"stdlib": strings.TrimPrefix(info.GoVersion, "go")}
	for m, d := range info.Deps {
		mods[m] = d.Version
	}
	var out []result
	for i := range snap.Entries {
		e := snap.Entries[i]
		for module, version := range mods {
			if len(e.Modules) == 0 || !moduleIn(e, module) || !inRange(e.ID, module, version) {
				continue
			}
			q := evidence.GoQuery{Key: "q", Module: module, Version: version, Imports: e.Imports(module)}
			for _, cve := range e.CVEs {
				res := result{Image: ref, Binary: path, Module: module, Version: version, CVE: cve, Advisory: e.ID}
				if !e.HasSymbols(module) {
					res.Verdict = "Unknown (advisory lists no symbols)"
					out = append(out, res)
					continue
				}
				r := evidence.EvalBinary(info, []evidence.GoQuery{q})["q"]
				switch {
				case r.State == evidence.CarryUnknown:
					res.Verdict = "Unknown (" + r.Reason + ")"
				case len(r.Hits) > 0:
					res.Verdict, res.Hits = "Affected", r.Hits
				default:
					res.Verdict = "NotAffected"
				}
				out = append(out, res)
			}
		}
	}
	return out
}

func report(ref, digest string, nbins, unreadable int, results []result, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, r := range results {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	counts := map[string]int{}
	byCVE := map[string]map[string]bool{} // cve -> verdict set across binaries
	for _, r := range results {
		v := strings.SplitN(r.Verdict, " (", 2)[0]
		counts[v]++
		k := r.CVE + " " + r.Module
		if byCVE[k] == nil {
			byCVE[k] = map[string]bool{}
		}
		byCVE[k][v] = true
	}
	fmt.Printf("== %s (%s)\n   %d Go executable(s) read, %d unreadable\n", ref, digest, nbins, unreadable)
	// A finding settles to NotAffected only if no binary says Affected/Unknown.
	settled := map[string]int{}
	for _, vs := range byCVE {
		switch {
		case vs["Affected"]:
			settled["Affected"]++
		case vs["Unknown"]:
			settled["Unknown"]++
		default:
			settled["NotAffected"]++
		}
	}
	keys := make([]string, 0, len(settled))
	for k := range settled {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Printf("   advisories asked (CVE x module, over all binaries that carry the module):")
	for _, k := range keys {
		fmt.Printf(" %s=%d", k, settled[k])
	}
	fmt.Println()
	return nil
}

func moduleIn(e govulndb.Entry, module string) bool {
	for _, m := range e.Modules {
		if m.Name == module {
			return true
		}
	}
	return false
}

// The snapshot drops version ranges on purpose (Trivy decides which version is
// vulnerable). To count only advisories that apply to the binary's version,
// this tool fetches the OSV ranges live.
var (
	rangeMu    sync.Mutex
	rangeCache = map[string][]osvRange{}
	// rangeFailures counts advisories whose OSV range could not be fetched
	// or parsed; versionsNotComparable counts versions that are not valid
	// semver. Both are treated as "applies", which can only inflate counts.
	rangeFailures, versionsNotComparable int
	rangeClient                          = &http.Client{Timeout: 30 * time.Second}
)

type osvRange struct {
	Module string
	Events []struct{ Introduced, Fixed string }
}

func ranges(id string) []osvRange {
	rangeMu.Lock()
	defer rangeMu.Unlock()
	if r, ok := rangeCache[id]; ok {
		return r
	}
	var out []osvRange
	ok := false
	resp, err := rangeClient.Get("https://vuln.go.dev/ID/" + id + ".json")
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		var o struct {
			Affected []struct {
				Package struct{ Name string }
				Ranges  []struct {
					Events []struct{ Introduced, Fixed string }
				}
			}
		}
		if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&o) == nil {
			ok = true
			for _, a := range o.Affected {
				for _, r := range a.Ranges {
					out = append(out, osvRange{Module: a.Package.Name, Events: r.Events})
				}
			}
		}
	}
	if !ok {
		rangeFailures++
	}
	rangeCache[id] = out
	return out
}

func semverOf(v string) string {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	if strings.Count(v, ".") == 1 {
		v += ".0"
	}
	return "v" + v
}

// inRange reports whether version is affected per the advisory's ranges. An
// advisory whose ranges can't be fetched or parsed counts as applying.
func inRange(id, module, version string) bool {
	rs := ranges(id)
	v := semverOf(version)
	if !semver.IsValid(v) {
		rangeMu.Lock()
		versionsNotComparable++
		rangeMu.Unlock()
		return true
	}
	if len(rs) == 0 {
		return true
	}
	any := false
	for _, r := range rs {
		if r.Module != module {
			continue
		}
		any = true
		affected := false
		for _, ev := range r.Events {
			if ev.Introduced != "" {
				if i := semverOf(ev.Introduced); ev.Introduced == "0" || (semver.IsValid(i) && semver.Compare(v, i) >= 0) {
					affected = true
				}
			}
			if ev.Fixed != "" {
				if f := semverOf(ev.Fixed); semver.IsValid(f) && semver.Compare(v, f) >= 0 {
					affected = false
				}
			}
		}
		if affected {
			return true
		}
	}
	return !any
}

// extractPath returns the file to write an extracted executable to. The name
// comes from the image reference and the archive entry name, which are not
// trusted: flatName reduces it to one safe component, a hash of the full name
// keeps distinct entries apart, and filepath.Base guarantees the result is a
// direct child of dir.
func extractPath(dir, prefix, ref, entry string) string {
	sum := sha256.Sum256([]byte(ref + "|" + entry))
	name := flatName(ref + entry)
	if len(name) > 120 {
		name = name[len(name)-120:]
	}
	return filepath.Join(dir, filepath.Base(prefix+name+"-"+hex.EncodeToString(sum[:8])))
}
