package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

// DefaultDigestWarning is how far ahead of an SLA deadline the digest lists a
// fixable finding as due soon.
const DefaultDigestWarning = 48 * time.Hour

// DigestRunner posts the daily digest at a fixed time of day. It is a
// manager Runnable, so it only runs on the leader.
//
// The digest is computed from the stored ImageInventories and
// VulnerabilityReports, so it needs no state of its own. The "new" sections
// cover the 24 hours before the digest. If the operator is down at digest
// time, that day's digest is skipped.
type DigestRunner struct {
	Client client.Client
	Slack  *alert.SlackAlerter

	// Hour and Minute of the day, in Location (nil means UTC).
	Hour, Minute int
	Location     *time.Location

	// Staleness provides the SLA durations. Warning is the due-soon window
	// (zero means DefaultDigestWarning).
	Staleness staleness.Config
	Warning   time.Duration

	// Clock is overridable for tests. Nil means time.Now.
	Clock func() time.Time
}

// ParseDigestTime parses "HH:MM". It returns ok=false for "" or "off".
func ParseDigestTime(s string) (hour, minute int, ok bool, err error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "off") {
		return 0, 0, false, nil
	}
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0, false, fmt.Errorf("digest time %q: want HH:MM or off", s)
	}
	return t.Hour(), t.Minute(), true, nil
}

func (d *DigestRunner) now() time.Time {
	if d.Clock != nil {
		return d.Clock()
	}
	return time.Now()
}

func (d *DigestRunner) loc() *time.Location {
	if d.Location == nil {
		return time.UTC
	}
	return d.Location
}

// next returns the first digest time strictly after t.
func (d *DigestRunner) next(t time.Time) time.Time {
	lt := t.In(d.loc())
	at := time.Date(lt.Year(), lt.Month(), lt.Day(), d.Hour, d.Minute, 0, 0, d.loc())
	if !at.After(lt) {
		at = time.Date(lt.Year(), lt.Month(), lt.Day()+1, d.Hour, d.Minute, 0, 0, d.loc())
	}
	return at
}

// Start waits for each digest time and sends the digest.
func (d *DigestRunner) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("digest")
	for {
		at := d.next(d.now())
		timer := time.NewTimer(time.Until(at))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		sent, err := d.Send(ctx)
		switch {
		case err != nil:
			alertsTotal.WithLabelValues("error").Inc()
			logger.Error(err, "send daily digest")
		case sent:
			alertsTotal.WithLabelValues("sent").Inc()
			logger.Info("daily digest sent")
		default:
			logger.Info("daily digest skipped: nothing to report")
		}
	}
}

// Send builds the digest for now and posts it unless it is empty.
func (d *DigestRunner) Send(ctx context.Context) (bool, error) {
	dg, err := d.Build(ctx)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return d.Slack.SendDigest(ctx, dg)
}

// Build collects the digest from the cluster's inventories and reports.
func (d *DigestRunner) Build(ctx context.Context) (alert.Digest, error) {
	now := d.now()
	window := 24 * time.Hour
	since := now.Add(-window)
	warning := d.Warning
	if warning <= 0 {
		warning = DefaultDigestWarning
	}
	cfg := d.Staleness
	if cfg == (staleness.Config{}) {
		cfg = staleness.DefaultConfig()
	}

	var invs heimdallv1alpha1.ImageInventoryList
	if err := d.Client.List(ctx, &invs); err != nil {
		return alert.Digest{}, fmt.Errorf("list inventories: %w", err)
	}
	var reps heimdallv1alpha1.VulnerabilityReportList
	if err := d.Client.List(ctx, &reps); err != nil {
		return alert.Digest{}, fmt.Errorf("list reports: %w", err)
	}
	byName := make(map[string]*heimdallv1alpha1.VulnerabilityReport, len(reps.Items))
	for i := range reps.Items {
		byName[reps.Items[i].Name] = &reps.Items[i]
	}

	dg := alert.Digest{Window: window}
	sort.Slice(invs.Items, func(i, j int) bool { return invs.Items[i].Spec.ImageRef < invs.Items[j].Spec.ImageRef })
	for i := range invs.Items {
		inv := &invs.Items[i]
		if meta.IsStatusConditionTrue(inv.Status.Conditions, "Historical") {
			continue
		}
		rep := byName[reportNameForDigest(inv.Spec.ImageDigest)]
		if rep == nil || rep.Spec.SupersededBy != "" {
			continue // not scanned yet, or replaced by an upgrade that carries its findings
		}
		stale := inv.Status.State == heimdallv1alpha1.StateStale
		var overdue, due, suggested, staleNew []scanner.Finding
		first := map[string]time.Time{}
		open := false
		for j := range rep.Spec.Findings {
			af := &rep.Spec.Findings[j]
			if apiFindingRetired(af) {
				continue
			}
			f := scannerFinding(af)
			if !d.Slack.AtOrAbove(f.Severity) {
				continue
			}
			var seen time.Time
			if af.FirstSeen != nil {
				seen = af.FirstSeen.Time
				first[alert.FindingKey(f.VulnID, f.PackageName)] = seen
			}
			isNew := !seen.IsZero() && seen.After(since)
			switch {
			case stale:
				if isNew {
					staleNew = append(staleNew, f)
				}
				continue
			case f.Suggested() && isNew:
				suggested = append(suggested, f)
			}
			open = true
			if f.FixedIn == "" {
				dg.OpenNoFix++
				continue
			}
			dg.OpenFixable++
			if dl := slaDeadline(cfg, f.Severity, seen); !dl.IsZero() {
				switch {
				case now.After(dl):
					overdue = append(overdue, f)
				case dl.Sub(now) <= warning:
					due = append(due, f)
				}
			}
		}
		if open {
			dg.Images++
		}
		target := alertTarget(inv, first)
		add := func(list *[]alert.DigestImage, fs []scanner.Finding) {
			if len(fs) > 0 {
				*list = append(*list, alert.DigestImage{
					Report:   &scanner.Report{ImageRef: inv.Spec.ImageRef, ImageDigest: inv.Spec.ImageDigest},
					Findings: fs,
					Target:   target,
				})
			}
		}
		add(&dg.Overdue, overdue)
		add(&dg.DueSoon, due)
		add(&dg.LikelyNotAffected, suggested)
		add(&dg.Stale, staleNew)
	}
	return dg, nil
}

// slaDeadline is the fix deadline of a fixable finding first seen at seen,
// or zero when its severity has no SLA or it was never seen.
func slaDeadline(cfg staleness.Config, sev scanner.Severity, seen time.Time) time.Time {
	if seen.IsZero() {
		return time.Time{}
	}
	switch sev {
	case scanner.SeverityCritical:
		return seen.Add(cfg.SLACritical)
	case scanner.SeverityHigh:
		return seen.Add(cfg.SLAHigh)
	}
	return time.Time{}
}

// scannerFinding converts a stored finding for formatting.
func scannerFinding(f *heimdallv1alpha1.Finding) scanner.Finding {
	out := scanner.Finding{
		VulnID: f.VulnID, Severity: scanner.Severity(f.Severity), PackageName: f.PackageName,
		Version: f.Version, FixedIn: f.FixedIn, Title: f.Title, PrimaryURL: f.PrimaryURL, Target: f.Target,
	}
	if a := f.Assessment; a != nil {
		out.Assessment = &scanner.Assessment{Status: scanner.AssessmentStatus(a.Status), Applied: a.Applied, Rule: a.Rule}
	}
	return out
}
