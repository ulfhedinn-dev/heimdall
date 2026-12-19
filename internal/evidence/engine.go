package evidence

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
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

	// AutoRules retire NotAffected findings of these rule IDs even in
	// suggest mode.
	AutoRules map[string]bool
	// AutoNamespaces retire NotAffected findings in suggest mode when every
	// pod running the image is in one of these namespaces.
	AutoNamespaces map[string]bool

	// ImageTimeout bounds one image search. Zero means 10 minutes.
	ImageTimeout time.Duration

	// Clock is overridable for tests. Zero means time.Now.
	Clock func() time.Time

	// The image filesystem never changes for a digest, so its result is
	// kept per digest and rule version. Searches run one at a time.
	mu    sync.Mutex
	cache map[string]ImageResult
}

// maxCachedImages bounds the image result cache; it is cleared when full.
const maxCachedImages = 512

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
		fmt.Sprintf("image: %d files and %d archive entries searched; %s excluded", img.Files, img.Entries, strings.Join(rule.ExcludePaths, ", ")),
		fmt.Sprintf("pods: command, args, env and %d ConfigMap(s) of %s; %s", pods.ConfigMaps, strings.Join(pods.Pods, ", "), secrets),
		"not covered: config built at runtime from other sources, server-side standard_conforming_strings",
	}
	a.Applied = e.applies(rule, pods.Namespaces)
	return a
}

// applies reports whether a NotAffected verdict retires the finding.
func (e *Engine) applies(rule *Rule, namespaces []string) bool {
	if e.Mode == ModeAuto || e.AutoRules[rule.ID] {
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
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.cache[key]; ok {
		return res, nil
	}
	timeout := e.ImageTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ictx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := e.Images.Inspect(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, rule)
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		return ImageResult{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	if e.cache == nil || len(e.cache) >= maxCachedImages {
		e.cache = map[string]ImageResult{}
	}
	e.cache[key] = res
	return res, nil
}

func (e *Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

func describeHits(hits []Hit) []string {
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, fmt.Sprintf("%q in %s", h.Pattern, h.Where))
	}
	return out
}
