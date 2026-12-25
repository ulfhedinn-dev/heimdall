package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	gover "go/version"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"golang.org/x/mod/semver"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/gobin"
	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// GoSymbolRule rules out Go CVEs in a module or the standard library when no
// executable in the image links any of the symbols the Go vulnerability
// database names (govulncheck's binary mode: presence of a listed symbol
// means Affected; there is no call graph). Every doubt is Unknown:
// unreadable binaries, binaries whose names look obfuscated, advisories
// without symbol data, binaries over the size limits, and pods running a
// platform other than the scanned one.
type GoSymbolRule struct {
	ID      string
	Version int
	// Snapshot is the vulnerability database.
	Snapshot      *govulndb.Snapshot
	Justification string
}

// DefaultGoSymbolRule returns the rule backed by the embedded snapshot.
func DefaultGoSymbolRule() (*GoSymbolRule, error) {
	snap, err := govulndb.Default()
	if err != nil {
		return nil, err
	}
	return &GoSymbolRule{ID: "go-symbols", Version: 1, Snapshot: snap, Justification: "vulnerable_code_not_in_execute_path"}, nil
}

// Covers reports whether the rule can assess a finding: the snapshot knows
// the CVE for the module.
func (r *GoSymbolRule) Covers(vulnID, pkg string) bool {
	return r != nil && r.Snapshot != nil && len(r.Snapshot.Lookup(vulnID, pkg)) > 0
}

// GoLimits bound the work done on one image.
type GoLimits struct {
	// MaxBinaryBytes skips (and reports as a gap) executables larger than this.
	MaxBinaryBytes int64
	// MaxImageBytes stops reading binaries once this many bytes were read.
	MaxImageBytes int64
}

// Defaults for GoLimits: sized for a Raspberry Pi (one binary on disk at a time).
const (
	DefaultGoMaxBinaryBytes = 256 << 20
	DefaultGoMaxImageBytes  = 1 << 30
)

// GoQuery asks, for one finding, which listed symbols a binary links.
type GoQuery struct {
	Key     string // vuln|module|version
	Module  string
	Version string
	Imports []govulndb.Import
}

// CarryState says whether a binary was built with the vulnerable module version.
type CarryState int

// Carry states.
const (
	NotCarried CarryState = iota
	Carried
	CarryUnknown
)

// GoQueryResult is what one binary shows for one query.
type GoQueryResult struct {
	State  CarryState
	Reason string   // why CarryUnknown, or why a carried binary can't be trusted
	Hits   []string // symbols (or packages) found, only when Carried
	// Checked is the number of symbols and packages looked for.
	Checked int
}

// GoBinary is one Go executable of the image.
type GoBinary struct {
	Path      string
	Size      int64
	GoVersion string
	Results   map[string]GoQueryResult // by query key
}

// GoImage is what the Go executables of an image show.
type GoImage struct {
	Binaries []GoBinary
	// Gaps are things not inspected that could hide a Go executable or its names.
	Gaps []string
}

// GoBinarySource reads the Go executables of the image for a platform and
// answers the queries for each. It must not keep the binaries.
type GoBinarySource interface {
	InspectGoBinaries(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, queries []GoQuery, limits GoLimits) (GoImage, error)
}

// EvalBinary answers the queries for one binary.
func EvalBinary(info *gobin.Info, queries []GoQuery) map[string]GoQueryResult {
	out := make(map[string]GoQueryResult, len(queries))
	for _, q := range queries {
		st, reason := carries(info, q.Module, q.Version)
		res := GoQueryResult{State: st, Reason: reason}
		if st == Carried {
			if !info.Plausible() {
				res.State, res.Reason = CarryUnknown, "function names look obfuscated or stripped (runtime.main / main.main not found)"
			} else {
				for _, im := range q.Imports {
					if len(im.Symbols) == 0 {
						res.Checked++
						if info.HasPackage(im.Path) {
							res.Hits = append(res.Hits, im.Path+" (package)")
						}
						continue
					}
					for _, sym := range im.Symbols {
						res.Checked++
						if info.Has(im.Path, sym) {
							res.Hits = append(res.Hits, im.Path+"."+sym)
						}
					}
				}
			}
		}
		out[q.Key] = res
	}
	return out
}

// goVersion normalises a Go toolchain version ("go1.25.3", "1.25.3",
// "go1.20") to the form go/version understands, or "" if it is not valid.
func goVersion(v string) string {
	v = strings.TrimSpace(v)
	if f := strings.Fields(v); len(f) > 0 {
		v = f[0]
	}
	v = "go" + strings.TrimPrefix(v, "go")
	if gover.IsValid(v) && strings.Count(strings.SplitN(gover.Lang(v), "rc", 2)[0], ".") == 1 && v == gover.Lang(v) {
		v += ".0" // go1.25 is go1.25.0
	}
	if !gover.IsValid(v) {
		return ""
	}
	return v
}

// moduleVersion returns v as a valid semantic version with a "v" prefix, or "".
func moduleVersion(v string) string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return ""
	}
	return v
}

// carries decides whether a binary was built with the vulnerable version. It
// says NotCarried only when both versions are valid and differ; a version
// that can't be compared (a development toolchain, a form the scanner and
// the build info render differently) is CarryUnknown, never "safe".
func carries(info *gobin.Info, module, version string) (CarryState, string) {
	if module == "stdlib" {
		have, want := goVersion(info.GoVersion), goVersion(version)
		switch {
		case have == "" || want == "":
			return CarryUnknown, fmt.Sprintf("Go version %q or %q can't be compared", info.GoVersion, version)
		case gover.Compare(have, want) == 0:
			return Carried, ""
		}
		return NotCarried, ""
	}
	d, ok := info.Deps[module]
	if !ok {
		if info.Path == module {
			return CarryUnknown, "the binary is built from this module; its version is not recorded"
		}
		return NotCarried, ""
	}
	if d.Replaced {
		return CarryUnknown, "module is replaced in the build"
	}
	have, want := moduleVersion(d.Version), moduleVersion(version)
	switch {
	case have == "" || want == "":
		return CarryUnknown, fmt.Sprintf("module version %q or %q can't be compared", d.Version, version)
	case semver.Compare(have, want) == 0:
		return Carried, ""
	}
	return NotCarried, ""
}

type goGroup struct {
	vulnID, module, version string
	entries                 []govulndb.Entry
	query                   GoQuery
	noData                  bool
	findings                []int
}

// assessGoSymbols assesses every finding the rule covers.
func (e *Engine) assessGoSymbols(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, auth authn.Authenticator) {
	rule := e.GoSymbols
	groups := map[string]*goGroup{}
	var order []string
	for j, f := range rep.Findings {
		if !rule.Covers(f.VulnID, f.PackageName) {
			continue
		}
		key := f.VulnID + "|" + f.PackageName + "|" + f.Version
		g := groups[key]
		if g == nil {
			g = &goGroup{vulnID: f.VulnID, module: f.PackageName, version: f.Version, entries: rule.Snapshot.Lookup(f.VulnID, f.PackageName)}
			g.query = GoQuery{Key: key, Module: f.PackageName, Version: f.Version}
			for _, en := range g.entries {
				if !en.HasSymbols(f.PackageName) {
					g.noData = true
				}
				g.query.Imports = append(g.query.Imports, en.Imports(f.PackageName)...)
			}
			groups[key] = g
			order = append(order, key)
		}
		g.findings = append(g.findings, j)
	}
	if len(order) == 0 {
		return
	}

	// One walk of the image answers every query.
	var queries []GoQuery
	for _, k := range order {
		if !groups[k].noData {
			queries = append(queries, groups[k].query)
		}
	}
	nodes := NodeResult{}
	if e.Pods != nil {
		nodes = e.Pods.Nodes(ctx, inv.Spec.Pods)
	}
	var gaps []string
	gaps = append(gaps, nodes.Gaps...)
	if len(nodes.Nodes) == 0 {
		gaps = append(gaps, "no running pod to inspect")
	}
	for _, n := range nodes.Nodes {
		if n.OS != e.ScanPlatform.OS || n.Arch != e.ScanPlatform.Architecture {
			gaps = append(gaps, fmt.Sprintf("node %s runs %s/%s but the finding was scanned on %s/%s", n.Name, n.OS, n.Arch, e.ScanPlatform.OS, e.ScanPlatform.Architecture))
		}
	}
	var img GoImage
	var imgErr error
	if len(queries) > 0 {
		if e.ScanPlatform.OS == "" || e.ScanPlatform.Architecture == "" {
			imgErr = fmt.Errorf("scan platform unknown")
		} else if e.GoBinaries == nil {
			imgErr = fmt.Errorf("no image source configured")
		} else {
			img, imgErr = e.goImage(ctx, inv, auth, queries)
		}
	}

	for _, k := range order {
		g := groups[k]
		a := e.judgeGo(rule, g, img, imgErr, gaps)
		a.Applied = a.Status == scanner.AssessmentNotAffected && e.applies(rule.ID, nodes.Namespaces)
		for _, j := range g.findings {
			// Keep a verdict another rule already reached, unless this
			// rule found the vulnerable symbols (Affected always wins).
			if old := rep.Findings[j].Assessment; old != nil && old.Status != scanner.AssessmentUnknown && a.Status != scanner.AssessmentAffected {
				continue
			}
			v := a
			v.Evidence = slices.Clone(a.Evidence)
			rep.Findings[j].Assessment = &v
		}
	}
}

const maxListed = 20

func (e *Engine) judgeGo(rule *GoSymbolRule, g *goGroup, img GoImage, imgErr error, gaps []string) scanner.Assessment {
	a := scanner.Assessment{Rule: rule.ID, RuleVersion: rule.Version, AssessedAt: e.now()}
	what := fmt.Sprintf("%s in %s %s", g.vulnID, g.module, g.version)
	snap := fmt.Sprintf("Go vulnerability database snapshot %s", rule.Snapshot.Modified)
	if g.noData {
		a.Status = scanner.AssessmentUnknown
		a.Evidence = []string{fmt.Sprintf("could not rule out %s: the advisory lists no symbols (%s)", what, snap)}
		return a
	}
	var hits, unknown, ok []string
	carried := 0
	for _, b := range img.Binaries {
		r, found := b.Results[g.query.Key]
		if !found {
			continue
		}
		switch r.State {
		case Carried:
			carried++
			if len(r.Hits) > 0 {
				hits = append(hits, fmt.Sprintf("%s links %s", b.Path, strings.Join(limit(r.Hits, 8), ", ")))
			} else {
				ok = append(ok, fmt.Sprintf("%s (%d MiB, %s): none of %d symbols/packages linked", b.Path, b.Size>>20, b.GoVersion, r.Checked))
			}
		case CarryUnknown:
			unknown = append(unknown, fmt.Sprintf("%s: %s", b.Path, r.Reason))
		}
	}
	all := slices.Concat(gaps, img.Gaps)
	if imgErr != nil {
		all = append(all, "image not searched: "+imgErr.Error())
	}
	switch {
	case len(hits) > 0:
		a.Status = scanner.AssessmentAffected
		a.Evidence = append([]string{fmt.Sprintf("%s not ruled out (%s):", what, snap)}, limit(hits, maxListed)...)
	case len(unknown) > 0 || len(all) > 0 || carried == 0:
		a.Status = scanner.AssessmentUnknown
		a.Evidence = []string{fmt.Sprintf("could not rule out %s (%s):", what, snap)}
		if carried == 0 && len(unknown) == 0 && len(all) == 0 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("no Go executable in the image was built with %s %s (%d Go executable(s) read)", g.module, g.version, len(img.Binaries)))
		}
		a.Evidence = append(a.Evidence, limit(unknown, maxListed)...)
		a.Evidence = append(a.Evidence, limit(all, maxListed)...)
	default:
		a.Status = scanner.AssessmentNotAffected
		a.Justification = rule.Justification
		a.Evidence = append([]string{fmt.Sprintf("no executable linking %s %s contains a symbol the advisory names (%s; binary mode, like govulncheck -mode=binary):", g.module, g.version, snap)}, limit(ok, maxListed)...)
		a.Evidence = append(a.Evidence, "not covered: reflection or plugins loading code at runtime, cgo, functions inlined and optimised away entirely, code in other languages; the verdict follows the image at this digest")
	}
	return a
}

func limit(s []string, n int) []string {
	s = slices.Clone(s)
	sort.Strings(s)
	if len(s) > n {
		s = append(s[:n], fmt.Sprintf("... and %d more", len(s)-n))
	}
	return s
}

// goImage inspects the scanned platform's image, with the same caching,
// failure backoff and one-at-a-time limit as the other image searches.
func (e *Engine) goImage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, queries []GoQuery) (GoImage, error) {
	h := sha256.New()
	for _, q := range queries {
		fmt.Fprintln(h, q.Key)
	}
	key := fmt.Sprintf("%s|%s/%s|%s|%d|%s|%s", inv.Spec.ImageDigest, e.ScanPlatform.OS, e.ScanPlatform.Architecture, e.GoSymbols.ID, e.GoSymbols.Version, e.GoSymbols.Snapshot.Modified, hex.EncodeToString(h.Sum(nil)[:8]))
	if res, err, ok := e.gcached(key); ok {
		return res, err
	}
	timeout := e.ImageTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ictx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	e.slotOnce.Do(func() { e.slot = make(chan struct{}, 1) })
	select {
	case e.slot <- struct{}{}:
		defer func() { <-e.slot }()
	case <-ictx.Done():
		return GoImage{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.gcached(key); ok {
		return res, err
	}
	lim := e.GoLimits
	if lim.MaxBinaryBytes <= 0 {
		lim.MaxBinaryBytes = DefaultGoMaxBinaryBytes
	}
	if lim.MaxImageBytes <= 0 {
		lim.MaxImageBytes = DefaultGoMaxImageBytes
	}
	res, err := e.GoBinaries.InspectGoBinaries(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, e.ScanPlatform, queries, lim)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gcache == nil || len(e.gcache) >= maxCachedImages {
		e.gcache = map[string]GoImage{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		if ctx.Err() == nil { // a cancelled run says nothing about the image
			e.failures[key] = e.now()
		}
		return GoImage{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.gcache[key] = res
	return res, nil
}

func (e *Engine) gcached(key string) (GoImage, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.gcache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return GoImage{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return GoImage{}, nil, false
}
