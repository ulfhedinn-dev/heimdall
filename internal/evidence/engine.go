package evidence

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// Mode decides what a NotAffected verdict does.
type Mode string

// Modes. Suggest only marks the finding (it is still alerted and counted);
// Auto retires it.
const (
	ModeOff     Mode = "off"
	ModeSuggest Mode = "suggest"
	ModeAuto    Mode = "auto"
)

// ParseMode validates a mode flag.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeOff, ModeSuggest, ModeAuto:
		return m, nil
	}
	return "", fmt.Errorf("unknown false-positive mode %q (want off, suggest or auto)", s)
}

var inspectionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "heimdall_evidence_image_inspections_total",
	Help: "Image filesystem searches for false-positive rules, by result (success|error).",
}, []string{"result"})

func init() {
	metrics.Registry.MustRegister(inspectionsTotal)
	for _, r := range []string{"success", "error"} {
		inspectionsTotal.WithLabelValues(r)
	}
}

// Engine assesses findings against Rules. It implements the image scan
// controller's Assessor.
type Engine struct {
	Rules  []Rule
	Mode   Mode
	Images ImageSource
	Pods   *PodInspector

	// PlatformRules and Platforms assess CVEs that only affect some
	// platforms. ScanPlatform is the platform the scanner scans; a verdict
	// of NotAffected needs the pods to run that platform's image.
	PlatformRules []PlatformRule
	Platforms     PlatformSource
	ScanPlatform  v1.Platform

	// GoSymbols rules out Go CVEs by the symbols the image's executables
	// link. GoBinaries reads the executables; GoLimits bounds the work.
	GoSymbols  *GoSymbolRule
	GoBinaries GoBinarySource
	GoLimits   GoLimits

	// SecureExecRules rule out CVEs that need a program gaining privileges
	// at exec; SecureExecImages lists an image's setuid, setgid and
	// file-capability files for the scanner's platform (ScanPlatform).
	SecureExecRules  []SecureExecRule
	SecureExecImages SecureExecSource

	// LinkageRules rule out CVEs in native libraries by what the image's ELF
	// files link; LinkageImages reads them for the scanner's platform.
	LinkageRules  []LinkageRule
	LinkageImages LinkageSource
	LinkageLimits LinkageLimits

	// AutoRules retire NotAffected findings of these rule IDs even in
	// suggest mode.
	AutoRules map[string]bool
	// AutoNamespaces retire NotAffected findings in suggest mode when every
	// pod running the image is in one of these namespaces.
	AutoNamespaces map[string]bool

	// ImageTimeout bounds one image search, including the wait for an
	// earlier search to finish. Zero means 10 minutes.
	ImageTimeout time.Duration

	// Clock is overridable for tests. Zero means time.Now.
	Clock func() time.Time

	// The image filesystem never changes for a digest, so its result is
	// kept per digest and rule version. A failed search is retried after
	// failureBackoff. Searches run one at a time (slot).
	mu       sync.Mutex
	cache    map[string]ImageResult
	pcache   map[string]PlatformImage
	gcache   map[string]GoImage
	scache   map[string]SecureExecImage
	lcache   map[string]LinkageImage
	failures map[string]time.Time
	slot     chan struct{}
	slotOnce sync.Once
}

// maxCachedImages bounds the image result caches; they are cleared when full.
const maxCachedImages = 512

// failureBackoff is how long a failed image search is not retried, so an
// image that can't be pulled isn't pulled again on every scan.
const failureBackoff = 6 * time.Hour

// Assess sets an Assessment on every finding a rule covers. It never fails:
// evidence it cannot gather makes the verdict Unknown.
func (e *Engine) Assess(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, auth authn.Authenticator) {
	if e == nil || e.Mode == ModeOff || e.Mode == "" {
		return
	}
	for i := range e.Rules {
		rule := &e.Rules[i]
		var covered []int
		for j, f := range rep.Findings {
			if rule.Covers(f.VulnID, f.PackageName) {
				covered = append(covered, j)
			}
		}
		if len(covered) == 0 {
			continue
		}
		a := e.assessRule(ctx, inv, auth, rule)
		log.FromContext(ctx).Info("false-positive rule assessed", "rule", rule.ID, "image", inv.Spec.ImageRef, "status", a.Status, "applied", a.Applied)
		for _, j := range covered {
			v := a
			v.Evidence = append([]string(nil), a.Evidence...)
			rep.Findings[j].Assessment = &v
		}
	}
	for i := range e.PlatformRules {
		rule := &e.PlatformRules[i]
		var covered []int
		for j, f := range rep.Findings {
			if rule.Covers(f.VulnID, f.PackageName) {
				covered = append(covered, j)
			}
		}
		if len(covered) == 0 {
			continue
		}
		a := e.assessPlatformRule(ctx, inv, auth, rule)
		log.FromContext(ctx).Info("platform rule assessed", "rule", rule.ID, "image", inv.Spec.ImageRef, "status", a.Status, "applied", a.Applied)
		for _, j := range covered {
			v := a
			v.Evidence = append([]string(nil), a.Evidence...)
			rep.Findings[j].Assessment = &v
		}
	}
	for i := range e.SecureExecRules {
		rule := &e.SecureExecRules[i]
		var covered []int
		for j, f := range rep.Findings {
			if rule.Covers(f.VulnID, f.PackageName) {
				covered = append(covered, j)
			}
		}
		if len(covered) == 0 {
			continue
		}
		a := e.assessSecureExec(ctx, inv, auth, rule)
		log.FromContext(ctx).Info("secure-exec rule assessed", "rule", rule.ID, "image", inv.Spec.ImageRef, "status", a.Status, "applied", a.Applied)
		for _, j := range covered {
			v := a
			v.Evidence = append([]string(nil), a.Evidence...)
			rep.Findings[j].Assessment = &v
		}
	}
	if e.GoSymbols != nil {
		e.assessGoSymbols(ctx, inv, rep, auth)
	}
	if len(e.LinkageRules) > 0 {
		e.assessLinkage(ctx, inv, rep, auth)
	}
}

func (e *Engine) assessRule(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, rule *Rule) scanner.Assessment {
	a := scanner.Assessment{Rule: rule.ID, RuleVersion: rule.Version, AssessedAt: e.now()}
	img, imgErr := e.image(ctx, inv, auth, rule)
	var pods PodResult
	if e.Pods != nil {
		pods = e.Pods.Inspect(ctx, inv.Spec.Pods, rule)
	}

	// Any reference to the vulnerable setting: not ruled out.
	if hits := slices.Concat(img.Hits, pods.Hits); len(hits) > 0 {
		a.Status = scanner.AssessmentAffected
		a.Evidence = append(a.Evidence, fmt.Sprintf("%s not ruled out:", rule.Condition))
		a.Evidence = append(a.Evidence, describeHits(hits)...)
		return a
	}

	// Anything not inspected: Unknown.
	var gaps []string
	if imgErr != nil {
		gaps = append(gaps, "image not searched: "+imgErr.Error())
	}
	gaps = append(gaps, img.Gaps...)
	gaps = append(gaps, pods.Gaps...)
	for _, h := range slices.Concat(img.UnknownHits, pods.UnknownHits) {
		gaps = append(gaps, fmt.Sprintf("%s: %q suggests config loaded at runtime", h.Where, h.Pattern))
	}
	if len(pods.Pods) == 0 {
		gaps = append(gaps, "no running pod to inspect")
	}
	if len(gaps) > 0 {
		a.Status = scanner.AssessmentUnknown
		a.Evidence = append([]string{fmt.Sprintf("could not rule out %s:", rule.Condition)}, gaps...)
		return a
	}

	a.Status = scanner.AssessmentNotAffected
	a.Justification = rule.Justification
	secrets := "Secrets: none read"
	if pods.Secrets > 0 {
		secrets = fmt.Sprintf("%d Secret(s) searched", pods.Secrets)
	}
	a.Evidence = []string{
		fmt.Sprintf("no reference to %s (patterns %s)", rule.Condition, strings.Join(rule.Patterns, ", ")),
		fmt.Sprintf("image: entrypoint, cmd, env, %d files and %d archive/compressed entries searched; excluded: %s", img.Files, img.Entries, excludedText(rule)),
		fmt.Sprintf("pods: command, args, env, probes, lifecycle hooks and %d ConfigMap(s) of %s; %s", pods.ConfigMaps, strings.Join(pods.Pods, ", "), secrets),
	}
	if rule.NotCovered != "" {
		a.Evidence = append(a.Evidence, "not covered: "+rule.NotCovered)
	}
	a.Applied = e.applies(rule.ID, pods.Namespaces)
	return a
}

// applies reports whether a NotAffected verdict retires the finding.
func (e *Engine) applies(ruleID string, namespaces []string) bool {
	if e.Mode == ModeAuto || e.AutoRules[ruleID] {
		return true
	}
	if len(namespaces) == 0 || len(e.AutoNamespaces) == 0 {
		return false
	}
	for _, ns := range namespaces {
		if !e.AutoNamespaces[ns] {
			return false
		}
	}
	return true
}

func (e *Engine) image(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, rule *Rule) (ImageResult, error) {
	if e.Images == nil {
		return ImageResult{}, fmt.Errorf("no image source configured")
	}
	key := fmt.Sprintf("%s|%s|%d", inv.Spec.ImageDigest, rule.ID, rule.Version)
	if res, err, ok := e.cached(key); ok {
		return res, err
	}
	timeout := e.ImageTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ictx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// One search at a time; the wait counts toward the timeout, so a slow
	// image delays other assessments by at most ImageTimeout.
	e.slotOnce.Do(func() { e.slot = make(chan struct{}, 1) })
	select {
	case e.slot <- struct{}{}:
		defer func() { <-e.slot }()
	case <-ictx.Done():
		return ImageResult{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.cached(key); ok {
		return res, err
	}

	res, err := e.Images.Inspect(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, rule)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache == nil || len(e.cache) >= maxCachedImages {
		e.cache = map[string]ImageResult{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		e.failures[key] = e.now()
		return ImageResult{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.cache[key] = res
	return res, nil
}

// cached returns a cached result, or the error of a recent failed search.
func (e *Engine) cached(key string) (ImageResult, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.cache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return ImageResult{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return ImageResult{}, nil, false
}

func (e *Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

func excludedText(rule *Rule) string {
	parts := slices.Concat(rule.ExcludeFiles, rule.ExcludeDirs)
	for _, c := range rule.ExcludeClasses {
		parts = append(parts, c+"*.class")
	}
	parts = append(parts, rule.ExcludePaths...)
	return strings.Join(parts, ", ")
}

func describeHits(hits []Hit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, fmt.Sprintf("%q in %s", h.Pattern, h.Where))
	}
	return out
}

// platformImage inspects the image for one platform, with the same caching,
// failure backoff and one-at-a-time limit as image searches.
func (e *Engine) platformImage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, rule *PlatformRule, plat v1.Platform, libs []string) (PlatformImage, error) {
	key := fmt.Sprintf("%s|%s/%s|%s|%d", inv.Spec.ImageDigest, plat.OS, plat.Architecture, rule.ID, rule.Version)
	if res, err, ok := e.pcached(key); ok {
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
		return PlatformImage{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.pcached(key); ok {
		return res, err
	}
	res, err := e.Platforms.InspectPlatform(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, plat, libs)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pcache == nil || len(e.pcache) >= maxCachedImages {
		e.pcache = map[string]PlatformImage{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		e.failures[key] = e.now()
		return PlatformImage{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.pcache[key] = res
	return res, nil
}

func (e *Engine) pcached(key string) (PlatformImage, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.pcache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return PlatformImage{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return PlatformImage{}, nil, false
}
