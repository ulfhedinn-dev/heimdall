package controller

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

const testDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func ov(d heimdallv1alpha1.OverrideDecision, mod func(*heimdallv1alpha1.VerdictOverride)) heimdallv1alpha1.VerdictOverride {
	o := heimdallv1alpha1.VerdictOverride{Spec: heimdallv1alpha1.VerdictOverrideSpec{
		ImageDigest: testDigest, VulnID: "CVE-1", Decision: d, Reason: "because", Actor: "octocat",
		Justification: "vulnerable_code_not_in_execute_path",
	}}
	if mod != nil {
		mod(&o)
	}
	return o
}

func suggested() scanner.Finding {
	return scanner.Finding{VulnID: "CVE-1", PackageName: "pkg", Assessment: &scanner.Assessment{
		Status: scanner.AssessmentNotAffected, Rule: "pgjdbc", Evidence: []string{"checked"},
	}}
}

func TestApplyOverrides(t *testing.T) {
	now := time.Now()
	past := metav1.NewTime(now.Add(-time.Hour))
	future := metav1.NewTime(now.Add(time.Hour))

	t.Run("accept retires a suggestion", func(t *testing.T) {
		f := []scanner.Finding{suggested()}
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{ov(heimdallv1alpha1.OverrideAccept, nil)}, now)
		if !f[0].Retired() || len(f[0].Assessment.Evidence) != 2 || f[0].Assessment.Rule != "pgjdbc" {
			t.Fatalf("got %+v", f[0].Assessment)
		}
	})
	t.Run("accept does nothing without a suggestion", func(t *testing.T) {
		for _, f := range []scanner.Finding{
			{VulnID: "CVE-1", PackageName: "pkg"},
			{VulnID: "CVE-1", PackageName: "pkg", Assessment: &scanner.Assessment{Status: scanner.AssessmentUnknown}},
		} {
			fs := []scanner.Finding{f}
			applyOverrides(fs, testDigest, []heimdallv1alpha1.VerdictOverride{ov(heimdallv1alpha1.OverrideAccept, nil)}, now)
			if fs[0].Retired() {
				t.Fatalf("retired without evidence: %+v", fs[0].Assessment)
			}
		}
	})
	t.Run("reject keeps the finding affected", func(t *testing.T) {
		f := []scanner.Finding{suggested()}
		f[0].Assessment.Applied = true
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{ov(heimdallv1alpha1.OverrideReject, nil)}, now)
		a := f[0].Assessment
		if f[0].Retired() || f[0].Suggested() || a.Status != scanner.AssessmentAffected || a.Rule != overrideRule {
			t.Fatalf("got %+v", a)
		}
	})
	t.Run("manual not affected retires without a rule verdict", func(t *testing.T) {
		f := []scanner.Finding{{VulnID: "CVE-1", PackageName: "pkg"}}
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{ov(heimdallv1alpha1.OverrideNotAffected, nil)}, now)
		if !f[0].Retired() || f[0].Assessment.Justification != "vulnerable_code_not_in_execute_path" {
			t.Fatalf("got %+v", f[0].Assessment)
		}
	})
	t.Run("expired, other digest, other vuln and other package are ignored", func(t *testing.T) {
		for name, o := range map[string]heimdallv1alpha1.VerdictOverride{
			"expired": ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.Spec.ExpiresAt = &past }),
			"digest":  ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.Spec.ImageDigest = "sha256:bbbb" }),
			"vuln":    ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.Spec.VulnID = "CVE-2" }),
			"package": ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.Spec.PackageName = "other" }),
		} {
			f := []scanner.Finding{{VulnID: "CVE-1", PackageName: "pkg"}}
			applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{o}, now)
			if f[0].Assessment != nil {
				t.Errorf("%s: applied %+v", name, f[0].Assessment)
			}
		}
	})
	t.Run("unexpired decision applies", func(t *testing.T) {
		f := []scanner.Finding{{VulnID: "CVE-1", PackageName: "pkg"}}
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.Spec.ExpiresAt = &future })}, now)
		if !f[0].Retired() {
			t.Fatal("not applied")
		}
	})
	t.Run("package decision beats image-wide, newer beats older", func(t *testing.T) {
		wide := ov(heimdallv1alpha1.OverrideNotAffected, func(o *heimdallv1alpha1.VerdictOverride) { o.CreationTimestamp = metav1.NewTime(now) })
		pkg := ov(heimdallv1alpha1.OverrideReject, func(o *heimdallv1alpha1.VerdictOverride) {
			o.Spec.PackageName = "pkg"
			o.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
		})
		f := []scanner.Finding{{VulnID: "CVE-1", PackageName: "pkg"}}
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{wide, pkg}, now)
		if f[0].Retired() {
			t.Fatal("image-wide decision beat the package decision")
		}
		old := ov(heimdallv1alpha1.OverrideReject, func(o *heimdallv1alpha1.VerdictOverride) { o.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour)) })
		f = []scanner.Finding{{VulnID: "CVE-1", PackageName: "pkg"}}
		applyOverrides(f, testDigest, []heimdallv1alpha1.VerdictOverride{old, wide}, now)
		if !f[0].Retired() {
			t.Fatal("older decision beat the newer one")
		}
	})
}

func TestReconcileAppliesOperatorDecisions(t *testing.T) {
	ctx := context.Background()
	inv := testInventory(1)
	accept := ov(heimdallv1alpha1.OverrideAccept, func(o *heimdallv1alpha1.VerdictOverride) {
		o.Name = "accept-cve-3"
		o.Spec.ImageDigest = inv.Spec.ImageDigest
		o.Spec.VulnID = "CVE-3"
	})
	c := newClient(t, inv, &accept)
	sc := &fakeScanner{findings: []scanner.Finding{
		{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl"},
		{VulnID: "CVE-3", Severity: scanner.SeverityHigh, PackageName: "zlib"},
	}}
	as := &fakeAssessor{verdicts: map[string]scanner.Assessment{"CVE-3": {Status: scanner.AssessmentNotAffected, Rule: "r2"}}}
	al := &recordingAlerter{}
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: sc, Alerter: al, Assessor: as, Interval: time.Hour}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: inv.Name}}); err != nil {
		t.Fatal(err)
	}
	if len(al.reports) != 1 || len(al.reports[0].Findings) != 1 || al.reports[0].Findings[0].VulnID != "CVE-1" {
		t.Fatalf("alerts = %+v", al.reports)
	}
	var report heimdallv1alpha1.VulnerabilityReport
	if err := c.Get(ctx, types.NamespacedName{Name: reportNameForDigest(inv.Spec.ImageDigest)}, &report); err != nil {
		t.Fatal(err)
	}
	if s := report.Status.Summary; s.NotAffected != 1 || s.SuggestedNotAffected != 0 || s.High != 0 {
		t.Fatalf("summary = %+v", s)
	}
}
