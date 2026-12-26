package controller

import (
	"context"
	"fmt"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// overrideRule is the Assessment.Rule recorded when a person's review
// (a VerdictOverride) decided the result. The UI keys on this value.
const overrideRule = "operator-override"

// applyOverrides lets unexpired reviews (VerdictOverrides) for the report's
// digest replace the check result of the matching findings. A decision that
// matches nothing is ignored.
func applyOverrides(findings []scanner.Finding, digest string, overrides []heimdallv1alpha1.VerdictOverride, now time.Time) {
	for i := range findings {
		f := &findings[i]
		var best *heimdallv1alpha1.VerdictOverride
		for j := range overrides {
			o := &overrides[j]
			if o.Spec.ImageDigest != digest || o.Spec.VulnID != f.VulnID {
				continue
			}
			if o.Spec.PackageName != "" && o.Spec.PackageName != f.PackageName {
				continue
			}
			if o.Spec.ExpiresAt != nil && !o.Spec.ExpiresAt.After(now) {
				continue
			}
			if best == nil || moreSpecific(o, best) {
				best = o
			}
		}
		if best != nil {
			applyOverride(f, &best.Spec, now)
		}
	}
}

// moreSpecific reports whether a should win over b: a package-specific
// decision beats a whole-image one, and among equals the newer object wins.
func moreSpecific(a, b *heimdallv1alpha1.VerdictOverride) bool {
	if (a.Spec.PackageName != "") != (b.Spec.PackageName != "") {
		return a.Spec.PackageName != ""
	}
	return a.CreationTimestamp.After(b.CreationTimestamp.Time)
}

func applyOverride(f *scanner.Finding, o *heimdallv1alpha1.VerdictOverrideSpec, now time.Time) {
	evidence := fmt.Sprintf("review %s by %s: %s", o.Decision.Label(), o.Actor, o.Reason)
	switch o.Decision {
	case heimdallv1alpha1.OverrideAccept:
		// Only a suggested NotAffected verdict can be accepted; accepting
		// anything else would retire a finding no evidence supports.
		if f.Assessment == nil || f.Assessment.Status != scanner.AssessmentNotAffected {
			return
		}
		f.Assessment.Applied = true
		f.Assessment.Evidence = append(f.Assessment.Evidence, evidence)
	case heimdallv1alpha1.OverrideReject:
		a := &scanner.Assessment{Status: scanner.AssessmentAffected, Rule: overrideRule, AssessedAt: now}
		if f.Assessment != nil {
			a.Evidence = append(a.Evidence, "check overruled: "+f.Assessment.Rule+" said "+heimdallv1alpha1.AssessmentStatus(f.Assessment.Status).Label())
		}
		a.Evidence = append(a.Evidence, evidence)
		f.Assessment = a
	case heimdallv1alpha1.OverrideNotAffected:
		f.Assessment = &scanner.Assessment{
			Status:        scanner.AssessmentNotAffected,
			Applied:       true,
			Justification: o.Justification,
			Rule:          overrideRule,
			Evidence:      []string{evidence},
			AssessedAt:    now,
		}
	}
}

// listOverrides returns all reviews. A failure to read
// them is logged and treated as none, so a missing CRD never blocks scanning.
func (r *ImageScanReconciler) listOverrides(ctx context.Context) []heimdallv1alpha1.VerdictOverride {
	var list heimdallv1alpha1.VerdictOverrideList
	if err := r.List(ctx, &list); err != nil {
		log.FromContext(ctx).Error(err, "list verdict overrides; scanning without them")
		return nil
	}
	return list.Items
}
