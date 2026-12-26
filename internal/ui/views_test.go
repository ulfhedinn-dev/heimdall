package ui

import (
	"testing"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

func TestStatusAndCheckWords(t *testing.T) {
	for _, c := range []struct {
		a                     *heimdallv1alpha1.Assessment
		status, check, offers string
	}{
		{nil, "To fix", "", "Dismiss"},
		{&heimdallv1alpha1.Assessment{Status: "Affected", Rule: "r"}, "To fix", "Affected", "Dismiss"},
		{&heimdallv1alpha1.Assessment{Status: "Unknown", Rule: "r"}, "To fix", "Inconclusive", "Dismiss"},
		{&heimdallv1alpha1.Assessment{Status: "NotAffected", Rule: "r"}, "To review", "Not affected", "Confirm,Keep open"},
		{&heimdallv1alpha1.Assessment{Status: "NotAffected", Applied: true, Rule: "r"}, "Dismissed", "Not affected", "Keep open"},
		{&heimdallv1alpha1.Assessment{Status: "NotAffected", Applied: true, Rule: reviewRule}, "Dismissed", "Dismissed by review", "Keep open"},
		{&heimdallv1alpha1.Assessment{Status: "Affected", Rule: reviewRule}, "To fix", "Kept open by review", "Dismiss"},
	} {
		r := Row{Verdict: Verdict(c.a), Package: "p", FixedIn: "2"}
		if c.a != nil {
			r.Check, r.Rule = c.a.Status, c.a.Rule
		}
		var offers string
		for i, d := range r.Offers() {
			if i > 0 {
				offers += ","
			}
			offers += d.Label()
		}
		if r.StatusLabel() != c.status || r.CheckLabel() != c.check || offers != c.offers {
			t.Errorf("%+v: status %q check %q offers %q, want %q %q %q", c.a, r.StatusLabel(), r.CheckLabel(), offers, c.status, c.check, c.offers)
		}
		if r.Reviewed() && r.CheckName() != "" {
			t.Error("a review is shown as a check")
		}
	}
	if got := (Row{Package: "openssl", FixedIn: "3.0.15"}).NextStep(); got != "Upgrade openssl to 3.0.15." {
		t.Errorf("next step = %q", got)
	}
}

func TestFixPlanOrder(t *testing.T) {
	row := func(id, sev, pkg, ver, fix, digest string) Row {
		return Row{VulnID: id, Severity: sev, Package: pkg, Version: ver, FixedIn: fix, Digest: digest, sevRank: sevRank[heimdallv1alpha1.Severity(sev)]}
	}
	plan := FixPlan([]Row{
		row("CVE-A", "HIGH", "zlib", "1.3", "1.3.1", "d1"),
		row("CVE-B", "CRITICAL", "busybox", "1.37", "", "d1"),
		row("CVE-C", "HIGH", "openssl", "3.0", "3.1", "d1"),
		row("CVE-D", "HIGH", "openssl", "3.0", "3.1", "d2"),
		row("CVE-D", "HIGH", "openssl", "3.0", "3.1", "d3"),
		row("CVE-E", "CRITICAL", "glibc", "2.39", "2.40", "d2"),
	})
	var got []string
	for _, f := range plan {
		got = append(got, f.Action)
	}
	want := []string{"Upgrade glibc 2.39 → 2.40", "Upgrade openssl 3.0 → 3.1", "Upgrade zlib 1.3 → 1.3.1", "No fix yet: busybox 1.37"}
	if len(got) != len(want) {
		t.Fatalf("plan = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("plan = %v, want %v", got, want)
		}
	}
	if o := plan[1]; o.CVEs != 2 || o.Images != 3 || o.Summary() != "HIGH · 2 vulnerabilities on 3 images" {
		t.Errorf("openssl fix = %+v %q", o, o.Summary())
	}
}
