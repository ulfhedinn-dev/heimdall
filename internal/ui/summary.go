package ui

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// Summary answers "how much has Heimdall eliminated, and how much is left to
// act on?" across the images that still count (not Historical, scanned
// successfully).
type Summary struct {
	GeneratedAt time.Time `json:"generatedAt"`

	Images ImageCounts `json:"images"`

	// Eliminated are findings retired by an applied NotAffected verdict. They
	// are not part of LeftToAct.
	Eliminated Eliminated `json:"eliminated"`

	// LeftToAct are the findings still open, by severity.
	LeftToAct LeftToAct `json:"leftToAct"`
}

// ImageCounts counts inventory records.
type ImageCounts struct {
	// Counted images are in the totals below.
	Counted int `json:"counted"`
	Active  int `json:"active"`
	Idle    int `json:"idle"`
	Stale   int `json:"stale"`
	// Excluded images are Historical, or have no successful scan yet.
	Excluded int `json:"excluded"`
}

// Eliminated is the number of retired findings.
type Eliminated struct {
	Retired int `json:"retired"`
}

// LeftToAct is the open findings. Suggested counts findings that carry a
// suggested (not applied) NotAffected verdict; they are already included in
// the severity counts and Total.
type LeftToAct struct {
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	Unknown   int `json:"unknown"`
	Total     int `json:"total"`
	Suggested int `json:"suggested"`
}

// Summarize computes the summary from inventory and report lists. Reports
// supply the UNKNOWN-severity count (the inventory status does not carry it);
// they are joined by image digest and superseded reports are ignored.
func Summarize(now time.Time, invs []heimdallv1alpha1.ImageInventory, reports []heimdallv1alpha1.VulnerabilityReport) Summary {
	s := Summary{GeneratedAt: now.UTC()}
	latest := latestReports(reports)
	unknownByDigest := map[string]int{}
	for d, r := range latest {
		unknownByDigest[d] = r.Status.Summary.Unknown
	}
	for i := range invs {
		st := &invs[i].Status
		if !counts(st) {
			s.Images.Excluded++
			continue
		}
		s.Images.Counted++
		switch st.State {
		case heimdallv1alpha1.StateActive:
			s.Images.Active++
		case heimdallv1alpha1.StateIdle:
			s.Images.Idle++
		case heimdallv1alpha1.StateStale:
			s.Images.Stale++
		}
		s.Eliminated.Retired += st.NotAffectedCount
		s.LeftToAct.Critical += st.CriticalCount
		s.LeftToAct.High += st.HighCount
		s.LeftToAct.Medium += st.MediumCount
		s.LeftToAct.Low += st.LowCount
		s.LeftToAct.Unknown += unknownByDigest[invs[i].Spec.ImageDigest]
		s.LeftToAct.Suggested += st.SuggestedNotAffectedCount
	}
	l := &s.LeftToAct
	l.Total = l.Critical + l.High + l.Medium + l.Low + l.Unknown
	return s
}

func newerReport(a, b *heimdallv1alpha1.VulnerabilityReport) bool {
	ta, tb := time.Time{}, time.Time{}
	if a.Status.GeneratedAt != nil {
		ta = a.Status.GeneratedAt.Time
	}
	if b.Status.GeneratedAt != nil {
		tb = b.Status.GeneratedAt.Time
	}
	if !ta.Equal(tb) {
		return ta.After(tb)
	}
	return a.Name > b.Name
}

// counts reports whether an inventory record belongs in the totals: it has a
// finished scan and has not aged out as Historical.
func counts(st *heimdallv1alpha1.ImageInventoryStatus) bool {
	if st.LastScannedAt == nil {
		return false
	}
	if st.ScanResult != heimdallv1alpha1.ScanResultClean && st.ScanResult != heimdallv1alpha1.ScanResultVulnerable {
		return false
	}
	return !meta.IsStatusConditionTrue(st.Conditions, "Historical")
}

// SummaryFrom lists both kinds from reader (the informer cache) and summarizes.
func SummaryFrom(ctx context.Context, reader client.Reader, now time.Time) (Summary, error) {
	var invs heimdallv1alpha1.ImageInventoryList
	if err := reader.List(ctx, &invs); err != nil {
		return Summary{}, err
	}
	var reps heimdallv1alpha1.VulnerabilityReportList
	if err := reader.List(ctx, &reps); err != nil {
		return Summary{}, err
	}
	return Summarize(now, invs.Items, reps.Items), nil
}

// latestReports picks one report per digest, ignoring superseded ones. If
// there are several, the most recently generated wins (name breaks ties) so the
// result is deterministic.
func latestReports(reports []heimdallv1alpha1.VulnerabilityReport) map[string]*heimdallv1alpha1.VulnerabilityReport {
	latest := map[string]*heimdallv1alpha1.VulnerabilityReport{}
	for i := range reports {
		r := &reports[i]
		if r.Spec.SupersededBy != "" {
			continue
		}
		if cur, ok := latest[r.Spec.ImageDigest]; !ok || newerReport(r, cur) {
			latest[r.Spec.ImageDigest] = r
		}
	}
	return latest
}
