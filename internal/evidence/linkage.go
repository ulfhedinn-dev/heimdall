package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// LinkageRule covers a CVE in a native library (or a feature of one) by what
// the image's own ELF files link and import. The vulnerable code can only run
// when something loads the library, and for a feature-scoped CVE only when
// something calls the feature's entry points.
//
// It is NotAffected when, for the scanner's platform, no executable reaches
// the library through DT_NEEDED (or, for a feature-scoped CVE, no other ELF
// file imports an entry point), nothing names the library or an entry point as
// data (dlopen/dlsym), no package executable is named by a script, the image
// config or a pod, no scripting runtime has bindings to the library, and every
// file could be read. Everything else is Affected (a use was found) or
// Unknown (a use cannot be excluded).
type LinkageRule struct {
	ID      string
	Version int
	// VulnIDs and Packages select the findings the rule covers.
	VulnIDs  []string
	Packages []string
	// Libraries are the shared-object names (SONAME or file name) the
	// vulnerable packages ship. Files with these names are the library; they
	// are not consumers of themselves.
	Libraries []string
	// Stems are the library names without the version ("libssl.so"), searched
	// as data to find dlopen.
	Stems []string
	// Symbols are the entry points of the vulnerable feature. A name ending
	// in "*" is a prefix. With no Symbols the CVE is in the library as a
	// whole and loading it is enough.
	Symbols []string
	// Executables are programs of the vulnerable packages; a pod, script or
	// image config that names one can start the vulnerable code.
	Executables []string
	// StaticUnknown makes a statically linked executable Unknown. Set it
	// when the vulnerable code could be linked into any executable (a C
	// library).
	StaticUnknown bool
	// Condition describes the vulnerable use, for evidence lines.
	Condition string
	// NotCovered says what the evidence cannot see.
	NotCovered []string
	// Source is the advisory the entry was taken from. Verified says that a
	// person checked Libraries and Symbols against it; until then a
	// NotAffected verdict is never applied automatically.
	Source   string
	Verified bool
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
}

// Covers reports whether the rule applies to a finding.
func (r *LinkageRule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

func (r *LinkageRule) isLibrary(f *LinkageFile) bool {
	return (f.Soname != "" && slices.Contains(r.Libraries, f.Soname)) || slices.Contains(r.Libraries, path.Base(f.Path))
}

// matchSymbol reports whether a symbol is one of the rule's entry points.
func (r *LinkageRule) matchSymbol(s string) bool {
	for _, p := range r.Symbols {
		if p == s || (strings.HasSuffix(p, "*") && strings.HasPrefix(s, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

var linkageNotCovered = []string{
	"a statically linked or vendored copy of the library inside an executable",
	"a library name built at runtime, or code loaded through FFI from a name the image does not contain",
	"programs a person starts in the container with a shell, or executables brought in by volumes",
}

var opensslQUIC = LinkageRule{
	ID:       "linkage-openssl-quic",
	Version:  1,
	VulnIDs:  []string{"CVE-2026-124709", "CVE-2026-107494", "CVE-2026-14456"},
	Packages: []string{"libssl3", "libssl3t64", "libopenssl3", "openssl-libs"},
	// The scanner reports the package; its library is libssl.
	Libraries: []string{"libssl.so.3", "libssl.so.4"},
	Stems:     []string{"libssl.so"},
	// The QUIC API of OpenSSL 3.2 and later (doc/man7/openssl-quic.pod).
	Symbols: []string{
		"OSSL_QUIC_*", "SSL_new_listener", "SSL_new_listener_from", "SSL_new_domain", "SSL_new_stream",
		"SSL_accept_stream", "SSL_accept_connection", "SSL_get_accept_stream_queue_len",
		"SSL_stream_conclude", "SSL_inject_net_dgram", "SSL_handle_events", "SSL_get_event_timeout",
		"SSL_get_conn_close_info", "SSL_set_incoming_stream_policy", "SSL_set_default_stream_mode",
		"SSL_get_stream_read_state", "SSL_get_stream_write_state", "SSL_get_stream_type", "SSL_get_stream_id",
		"SSL_is_listener", "SSL_is_domain", "SSL_get0_connection", "SSL_get0_listener", "SSL_get0_domain",
		"SSL_set_blocking_mode", "SSL_get_blocking_mode", "SSL_set1_initial_peer_addr",
	},
	Condition:     "an application using OpenSSL's QUIC stack",
	NotCovered:    linkageNotCovered,
	Source:        "https://openssl-library.org/news/vulnerabilities/",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

var sambaLibs = LinkageRule{
	ID:       "linkage-samba-libldb",
	Version:  1,
	VulnIDs:  []string{"SUSE-SU-2026:6029-1"},
	Packages: []string{"samba", "samba-client-libs", "libldb2"},
	Libraries: []string{
		"libldb.so.2", "libsmbclient.so.0", "libsamba-util.so.0", "libsmbconf.so.0", "libsamba-hostconfig.so.0",
		"libndr.so.4", "libndr-samba.so.4", "libsamba-credentials.so.1", "libsamdb.so.0",
	},
	Stems: []string{"libldb.so", "libsmbclient.so", "libsamba-util.so", "libsmbconf.so", "libsamba-hostconfig.so", "libndr.so", "libndr-samba.so", "libsamba-credentials.so", "libsamdb.so"},
	Executables: []string{
		"smbclient", "rpcclient", "smbtree", "smbget", "smbcacls", "nmblookup", "samba-tool", "winbindd", "smbd", "nmbd",
		"ldbsearch", "ldbadd", "ldbmodify", "ldbdel", "ldbedit", "ldbrename",
	},
	Condition:     "an executable that loads the Samba or ldb libraries, or a Samba program",
	NotCovered:    linkageNotCovered,
	Source:        "https://www.suse.com/support/update/announcement/2026/suse-su-20266029-1/",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

var zlibGz = LinkageRule{
	ID:        "linkage-zlib-gzfile",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-85091"},
	Packages:  []string{"zlib", "zlib1g", "libz1", "zlib-ng-compat"},
	Libraries: []string{"libz.so.1"},
	Stems:     []string{"libz.so"},
	// The gz file API (zlib.h); gz_vacate is internal to it.
	Symbols: []string{
		"gzopen", "gzopen64", "gzdopen", "gzbuffer", "gzsetparams", "gzread", "gzfread", "gzwrite", "gzfwrite",
		"gzprintf", "gzvprintf", "gzputs", "gzputc", "gzgets", "gzgetc", "gzungetc", "gzflush", "gzseek",
		"gzseek64", "gzrewind", "gztell", "gztell64", "gzoffset", "gzoffset64", "gzeof", "gzdirect",
		"gzclose", "gzclose_r", "gzclose_w", "gzerror", "gzclearerr",
	},
	Condition:     "an application using zlib's gz file API",
	NotCovered:    linkageNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-85091",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

var muslRegcomp = LinkageRule{
	ID:        "linkage-musl-regcomp",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-107891"},
	Packages:  []string{"musl"},
	Libraries: []string{"libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1", "ld-musl-x86_64.so.1", "ld-musl-aarch64.so.1"},
	Stems:     []string{"libc.musl-", "ld-musl-"},
	Symbols:   []string{"regcomp"},
	// Any executable can have musl linked in statically.
	StaticUnknown: true,
	Condition:     "a program compiling regular expressions with regcomp",
	NotCovered:    linkageNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-107891",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

// DefaultLinkageRules are the linkage rules shipped with Heimdall. Their
// entries are not yet verified against the advisories, so their verdicts are
// never applied automatically.
func DefaultLinkageRules() []LinkageRule {
	return []LinkageRule{opensslQUIC, sambaLibs, zlibGz, muslRegcomp}
}

// LinkageQuery says what to record about an image's ELF files, so one walk
// answers every rule.
type LinkageQuery struct {
	// Terms are searched as data in ELF sections, scripts and the image config.
	Terms []string
	// Symbols are the entry points whose imports are recorded; a name
	// ending in "*" is a prefix.
	Symbols []string
}

// LinkageFile is one ELF file of an image.
type LinkageFile struct {
	Path       string
	Soname     string
	Needed     []string
	Executable bool
	Static     bool
	Imports    []string // only the symbols of the query
	Mentions   []string // terms found as data
}

// LinkageScript is a script that names one of the terms.
type LinkageScript struct {
	Path     string
	Mentions []string
}

// LinkageImage is what an image's files show for a LinkageQuery.
type LinkageImage struct {
	Files          []LinkageFile
	Scripts        []LinkageScript // only scripts that mention a term
	Interpreters   []string        // distinct script interpreters, sorted
	ConfigMentions []string        // terms found in the image config
	// Unreadable are ELF files that could not be read ("path: reason") and
	// Gaps other things not inspected. Either makes a verdict Unknown.
	Unreadable []string
	Gaps       []string
	Scanned    int // regular files looked at
}

// LinkageLimits bound the work done on one image.
type LinkageLimits struct {
	MaxFileBytes  int64 // larger ELF files are a gap
	MaxImageBytes int64 // reading stops here; the rest is a gap
}

// Defaults for LinkageLimits: sized for a Raspberry Pi (one file on disk at a time).
const (
	DefaultLinkageMaxFileBytes  = 256 << 20
	DefaultLinkageMaxImageBytes = 2 << 30
)

// LinkageSource reads the ELF files of an image for a platform. It must not
// keep the files.
type LinkageSource interface {
	InspectLinkage(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, q LinkageQuery, lim LinkageLimits) (LinkageImage, error)
}

// runtimeName matches the program names of scripting runtimes that can load
// native libraries through bindings or FFI.
var runtimeName = regexp.MustCompile(`^(python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|luajit[0-9.]*|java|dotnet)$`)

// bindingDirs are path fragments of language bindings and their packages.
var bindingDirs = []string{"python", "site-packages", "dist-packages", "perl", "ruby", "gems", "node_modules", "/php", "lua", "jni", "/jvm/", "/java/", "dotnet"}

// linkageVerdict is what an image shows for one rule.
type linkageVerdict struct {
	affected []string // uses found
	unknown  []string // uses that cannot be excluded
	checked  []string // what was searched, for the NotAffected evidence
}

func evalLinkage(rule *LinkageRule, img LinkageImage) linkageVerdict {
	var v linkageVerdict
	var providers []int
	for i := range img.Files {
		if rule.isLibrary(&img.Files[i]) {
			providers = append(providers, i)
		}
	}
	if len(providers) == 0 {
		v.unknown = append(v.unknown, fmt.Sprintf("none of %s was found among the %d ELF files read (the package may install it elsewhere)", strings.Join(rule.Libraries, ", "), len(img.Files)))
		return v
	}
	isProvider := func(i int) bool { return slices.Contains(providers, i) }

	// 1. Use through linking.
	if len(rule.Symbols) > 0 {
		for i := range img.Files {
			f := &img.Files[i]
			if isProvider(i) {
				continue
			}
			var hit []string
			for _, s := range f.Imports {
				if rule.matchSymbol(s) {
					hit = append(hit, s)
				}
			}
			if len(hit) > 0 {
				v.affected = append(v.affected, fmt.Sprintf("%s imports %s", f.Path, strings.Join(limit(hit, 6), ", ")))
			}
		}
		v.checked = append(v.checked, fmt.Sprintf("no ELF file other than the library imports any of its %d entry points (%s)", len(rule.Symbols), strings.Join(limit(rule.Symbols, 4), ", ")+", ..."))
	} else {
		v.affected = append(v.affected, reachedBy(img, providers)...)
		v.checked = append(v.checked, "no executable reaches the library through DT_NEEDED")
	}

	// 2. Names as data: dlopen, dlsym and exec by name.
	seen := map[string]bool{}
	for i := range img.Files {
		f := &img.Files[i]
		if isProvider(i) || len(f.Mentions) == 0 {
			continue
		}
		seen[f.Path] = true
		v.unknown = append(v.unknown, fmt.Sprintf("%s contains %s (dlopen, dlsym or exec by name)", f.Path, strings.Join(limit(f.Mentions, 4), ", ")))
	}
	for _, s := range img.Scripts {
		v.unknown = append(v.unknown, fmt.Sprintf("script %s contains %s", s.Path, strings.Join(limit(s.Mentions, 4), ", ")))
	}
	if len(img.ConfigMentions) > 0 {
		v.unknown = append(v.unknown, "the image config (command, environment or health check) contains "+strings.Join(limit(img.ConfigMentions, 4), ", "))
	}
	v.checked = append(v.checked, "no ELF file, script or image config names the library, an entry point or a package program as data")

	// 3. Scripting runtimes with bindings to the library.
	v.unknown = append(v.unknown, runtimeBindings(rule, img, providers)...)

	// 4. Statically linked executables, when the code could be in any of them.
	if rule.StaticUnknown {
		var static []string
		for _, f := range img.Files {
			if f.Static && f.Executable {
				static = append(static, f.Path)
			}
		}
		if len(static) > 0 {
			v.unknown = append(v.unknown, fmt.Sprintf("%d statically linked executable(s) may contain the code: %s", len(static), strings.Join(limit(static, 5), ", ")))
		}
	}

	// 5. Things that could not be read.
	v.unknown = append(v.unknown, limit(img.Unreadable, 10)...)
	v.unknown = append(v.unknown, limit(img.Gaps, 10)...)
	sort.Strings(v.affected)
	return v
}

// reachedBy lists the executables that load a provider, directly or through
// other libraries ("exe -> lib -> provider").
func reachedBy(img LinkageImage, providers []int) []string {
	byName := map[string][]int{}
	for i, f := range img.Files {
		if f.Soname != "" {
			byName[f.Soname] = append(byName[f.Soname], i)
		}
		byName[path.Base(f.Path)] = append(byName[path.Base(f.Path)], i)
	}
	parent := map[int]int{}
	var queue []int
	for i, f := range img.Files {
		if f.Executable {
			parent[i] = -1
			queue = append(queue, i)
		}
	}
	reached := map[int]bool{}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		for _, n := range img.Files[i].Needed {
			for _, j := range byName[n] {
				if _, ok := parent[j]; ok {
					continue
				}
				parent[j] = i
				queue = append(queue, j)
			}
		}
	}
	var out []string
	for _, p := range providers {
		if _, ok := parent[p]; !ok || reached[p] {
			continue
		}
		reached[p] = true
		var chain []string
		for i := p; i >= 0; i = parent[i] {
			chain = append([]string{img.Files[i].Path}, chain...)
		}
		out = append(out, strings.Join(chain, " -> "))
	}
	return out
}

// runtimeBindings returns why a scripting runtime may use the library: the
// runtime itself needs it, or a binding module for a runtime does.
func runtimeBindings(rule *LinkageRule, img LinkageImage, providers []int) []string {
	var runtimes []string
	for _, f := range img.Files {
		if f.Executable && runtimeName.MatchString(path.Base(f.Path)) {
			runtimes = append(runtimes, f.Path)
		}
	}
	for _, in := range img.Interpreters {
		if runtimeName.MatchString(in) {
			runtimes = append(runtimes, "script interpreter "+in)
		}
	}
	if len(runtimes) == 0 {
		return nil
	}
	var out []string
	for i, f := range img.Files {
		if slices.Contains(providers, i) {
			continue
		}
		needs := slices.ContainsFunc(f.Needed, func(n string) bool { return slices.Contains(rule.Libraries, n) })
		if !needs {
			continue
		}
		lower := strings.ToLower(f.Path)
		if (f.Executable && runtimeName.MatchString(path.Base(f.Path))) || slices.ContainsFunc(bindingDirs, func(d string) bool { return strings.Contains(lower, d) }) {
			out = append(out, fmt.Sprintf("%s links the library and belongs to a scripting runtime (%s)", f.Path, strings.Join(limit(runtimes, 2), ", ")))
		}
	}
	return out
}

// linkageQuery builds the query that answers all rules.
func linkageQuery(rules []*LinkageRule) LinkageQuery {
	var q LinkageQuery
	for _, r := range rules {
		q.Terms = append(q.Terms, r.Stems...)
		q.Terms = append(q.Terms, r.Executables...)
		q.Symbols = append(q.Symbols, r.Symbols...)
		for _, s := range r.Symbols {
			q.Terms = append(q.Terms, strings.TrimSuffix(s, "*"))
		}
	}
	slices.Sort(q.Terms)
	q.Terms = slices.Compact(q.Terms)
	slices.Sort(q.Symbols)
	q.Symbols = slices.Compact(q.Symbols)
	return q
}

// assessLinkage assesses every finding the linkage rules cover.
func (e *Engine) assessLinkage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, auth authn.Authenticator) {
	var rules []*LinkageRule
	covered := map[*LinkageRule][]int{}
	for i := range e.LinkageRules {
		r := &e.LinkageRules[i]
		for j, f := range rep.Findings {
			if r.Covers(f.VulnID, f.PackageName) {
				covered[r] = append(covered[r], j)
			}
		}
		if len(covered[r]) > 0 {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		return
	}
	q := linkageQuery(rules)
	var gaps []string
	nodes := NodeResult{}
	if e.Pods != nil {
		nodes = e.Pods.Nodes(ctx, inv.Spec.Pods)
	}
	gaps = append(gaps, nodes.Gaps...)
	if len(nodes.Nodes) == 0 {
		gaps = append(gaps, "no running pod to inspect")
	}
	for _, n := range nodes.Nodes {
		if n.OS != e.ScanPlatform.OS || n.Arch != e.ScanPlatform.Architecture {
			gaps = append(gaps, fmt.Sprintf("node %s runs %s/%s but the image was read for %s/%s", n.Name, n.OS, n.Arch, e.ScanPlatform.OS, e.ScanPlatform.Architecture))
		}
	}
	var img LinkageImage
	var imgErr error
	switch {
	case e.ScanPlatform.OS == "" || e.ScanPlatform.Architecture == "":
		imgErr = fmt.Errorf("scan platform unknown")
	case e.LinkageImages == nil:
		imgErr = fmt.Errorf("no image source configured")
	default:
		img, imgErr = e.linkageImage(ctx, inv, auth, q)
	}
	for _, r := range rules {
		a := e.judgeLinkage(ctx, inv, r, img, imgErr, gaps, nodes.Namespaces)
		log.FromContext(ctx).Info("linkage rule assessed", "rule", r.ID, "image", inv.Spec.ImageRef, "status", a.Status, "applied", a.Applied)
		for _, j := range covered[r] {
			// Keep a verdict another rule already reached, unless this rule
			// found a use (Affected always wins).
			if old := rep.Findings[j].Assessment; old != nil && old.Status != scanner.AssessmentUnknown && a.Status != scanner.AssessmentAffected {
				continue
			}
			v := a
			v.Evidence = slices.Clone(a.Evidence)
			rep.Findings[j].Assessment = &v
		}
	}
}

func (e *Engine) judgeLinkage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, r *LinkageRule, img LinkageImage, imgErr error, gaps, namespaces []string) scanner.Assessment {
	a := scanner.Assessment{Rule: r.ID, RuleVersion: r.Version, AssessedAt: e.now()}
	var v linkageVerdict
	if imgErr != nil {
		v.unknown = append(v.unknown, "image not read: "+imgErr.Error())
	} else {
		v = evalLinkage(r, img)
	}
	// A pod, its image config or its environment that starts a package program.
	if len(r.Executables) > 0 && e.Pods != nil {
		pr := e.Pods.Inspect(ctx, inv.Spec.Pods, &Rule{ID: r.ID, Condition: r.Condition, Patterns: r.Executables, Words: true})
		for _, h := range pr.Hits {
			v.affected = append(v.affected, fmt.Sprintf("%s names %q", h.Where, h.Pattern))
		}
		v.unknown = append(v.unknown, pr.Gaps...)
	}
	v.unknown = append(v.unknown, gaps...)
	head := fmt.Sprintf("%s (source %s)", r.Condition, r.Source)
	switch {
	case len(v.affected) > 0:
		a.Status = scanner.AssessmentAffected
		a.Evidence = append([]string{head + " not ruled out:"}, limit(v.affected, maxListed)...)
	case len(v.unknown) > 0:
		a.Status = scanner.AssessmentUnknown
		a.Evidence = append([]string{"could not rule out " + head + ":"}, limit(v.unknown, maxListed)...)
	default:
		a.Status = scanner.AssessmentNotAffected
		a.Justification = r.Justification
		a.Evidence = append([]string{fmt.Sprintf("no use of %s found (platform %s/%s, %d ELF files read):", r.Condition, e.ScanPlatform.OS, e.ScanPlatform.Architecture, len(img.Files))}, v.checked...)
		for _, nc := range r.NotCovered {
			a.Evidence = append(a.Evidence, "not covered: "+nc)
		}
		if !r.Verified {
			a.Evidence = append(a.Evidence, "this table entry is not yet verified against the advisory, so the verdict is not applied automatically")
		}
		a.Applied = r.Verified && e.applies(r.ID, namespaces)
	}
	return a
}

// linkageImage reads the image's ELF files, with the same caching, failure
// backoff and one-at-a-time limit as the other image searches.
func (e *Engine) linkageImage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, q LinkageQuery) (LinkageImage, error) {
	h := sha256.New()
	for _, t := range q.Terms {
		fmt.Fprintln(h, "t", t)
	}
	for _, s := range q.Symbols {
		fmt.Fprintln(h, "s", s)
	}
	key := fmt.Sprintf("linkage|%s|%s/%s|%d|%s", inv.Spec.ImageDigest, e.ScanPlatform.OS, e.ScanPlatform.Architecture, linkageEngineVersion, hex.EncodeToString(h.Sum(nil)[:8]))
	if res, err, ok := e.lcached(key); ok {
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
		return LinkageImage{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.lcached(key); ok {
		return res, err
	}
	lim := e.LinkageLimits
	if lim.MaxFileBytes <= 0 {
		lim.MaxFileBytes = DefaultLinkageMaxFileBytes
	}
	if lim.MaxImageBytes <= 0 {
		lim.MaxImageBytes = DefaultLinkageMaxImageBytes
	}
	res, err := e.LinkageImages.InspectLinkage(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, e.ScanPlatform, q, lim)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcache == nil || len(e.lcache) >= maxCachedImages {
		e.lcache = map[string]LinkageImage{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		if ctx.Err() == nil { // a cancelled run says nothing about the image
			e.failures[key] = e.now()
		}
		return LinkageImage{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.lcache[key] = res
	return res, nil
}

// linkageEngineVersion is bumped when the image reading or the evaluation
// changes, so cached results are recomputed.
const linkageEngineVersion = 1

func (e *Engine) lcached(key string) (LinkageImage, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.lcache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return LinkageImage{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return LinkageImage{}, nil, false
}
