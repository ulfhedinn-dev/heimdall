package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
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
// VulnerabilityReports. Its only state is when the last digest was sent (a
// Lease): the "new" sections cover the time since then, a digest missed
// while the operator was down is sent when it starts again, and a digest is
// never sent twice for the same day (restart, leader change, clock steps).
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

	// State persists when the last digest was sent, as the renewTime of the
	// Lease StateNamespace/StateName (Leases are already granted to the
	// operator). StateReader reads it uncached. Without State the window is
	// the 24 hours before each digest and a missed digest is not caught up.
	State          client.Client
	StateReader    client.Reader
	StateNamespace string
	StateName      string

	// RetryAfter is the wait before the one retry of a failed post. Zero
	// means 5 minutes.
	RetryAfter time.Duration

	// Clock is overridable for tests. Nil means time.Now.
	Clock func() time.Time

	lastSentMem time.Time // this process's last send, in case saving failed
}

// DefaultDigestStateName is the Lease that records the last digest.
const DefaultDigestStateName = "heimdall-digest"

// maxDigestWindow bounds how far back a digest's "new" sections look after a
// long outage.
const maxDigestWindow = 7 * 24 * time.Hour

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

// prev returns the latest digest time at or before t.
func (d *DigestRunner) prev(t time.Time) time.Time {
	n := d.next(t)
	lt := n.In(d.loc())
	return time.Date(lt.Year(), lt.Month(), lt.Day()-1, d.Hour, d.Minute, 0, 0, d.loc())
}

// Start sends each day's digest at its time. A digest that is due but wasn't
// sent (the operator was down at that time) is sent right away. On the very
// first run nothing is caught up.
func (d *DigestRunner) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("digest")
	started := d.now()
	var skipUntil time.Time
	for {
		now := d.now()
		due := d.prev(now)
		last := d.lastSent(ctx)
		eligible := last.Before(due) && (!last.IsZero() || due.After(started)) && !now.Before(skipUntil)
		if eligible {
			if err := d.runOnce(ctx, due, last); err != nil {
				logger.Error(err, "send daily digest; next attempt at the next digest time")
				skipUntil = d.next(d.now())
			}
			continue
		}
		wait := time.Until(d.next(now))
		if wait < time.Second {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// runOnce sends the digest due at due, retrying a failed post once, and
// records it as sent (also when there was nothing to report).
func (d *DigestRunner) runOnce(ctx context.Context, due, last time.Time) error {
	logger := log.FromContext(ctx).WithName("digest")
	since := last
	if since.IsZero() || due.Sub(since) > maxDigestWindow {
		if last.IsZero() {
			since = due.Add(-24 * time.Hour)
		} else {
			since = due.Add(-maxDigestWindow)
		}
	}
	sent, err := d.Send(ctx, since)
	if err != nil {
		retry := d.RetryAfter
		if retry <= 0 {
			retry = 5 * time.Minute
		}
		digestTotal.WithLabelValues("error").Inc()
		logger.Error(err, "send daily digest, retrying once", "in", retry)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retry):
		}
		if sent, err = d.Send(ctx, since); err != nil {
			digestTotal.WithLabelValues("error").Inc()
			return err
		}
	}
	if sent {
		digestTotal.WithLabelValues("sent").Inc()
		logger.Info("daily digest sent")
	} else {
		digestTotal.WithLabelValues("skipped").Inc()
		logger.Info("daily digest skipped: nothing to report")
	}
	d.saveLastSent(ctx, d.now())
	return nil
}

// Send builds the digest of what is new since since and posts it unless it
// is empty.
func (d *DigestRunner) Send(ctx context.Context, since time.Time) (bool, error) {
	dg, err := d.Build(ctx, since)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return d.Slack.SendDigest(ctx, dg)
}

func (d *DigestRunner) stateKey() types.NamespacedName {
	name := d.StateName
	if name == "" {
		name = DefaultDigestStateName
	}
	return types.NamespacedName{Namespace: d.StateNamespace, Name: name}
}

// lastSent is when the last digest was sent (zero if never).
func (d *DigestRunner) lastSent(ctx context.Context) time.Time {
	last := d.lastSentMem
	if d.State == nil || d.StateNamespace == "" {
		return last
	}
	reader := d.StateReader
	if reader == nil {
		reader = d.State
	}
	var lease coordinationv1.Lease
	if err := reader.Get(ctx, d.stateKey(), &lease); err != nil {
		if !apierrors.IsNotFound(err) {
			log.FromContext(ctx).Error(err, "read digest state")
		}
		return last
	}
	if rt := lease.Spec.RenewTime; rt != nil && rt.After(last) {
		return rt.Time
	}
	return last
}

func (d *DigestRunner) saveLastSent(ctx context.Context, t time.Time) {
	d.lastSentMem = t
	if d.State == nil || d.StateNamespace == "" {
		return
	}
	rt := metav1.NewMicroTime(t)
	key := d.stateKey()
	reader := d.StateReader
	if reader == nil {
		reader = d.State
	}
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var lease coordinationv1.Lease
		err := reader.Get(ctx, key, &lease)
		if apierrors.IsNotFound(err) {
			lease = coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}
			lease.Spec.RenewTime = &rt
			return d.State.Create(ctx, &lease)
		}
		if err != nil {
			return err
		}
		lease.Spec.RenewTime = &rt
		return d.State.Update(ctx, &lease)
	})
	if err != nil {
		log.FromContext(ctx).Error(err, "save digest state")
	}
}

// Build collects the digest from the cluster's inventories and reports. The
// "new" sections list findings first seen after since.
func (d *DigestRunner) Build(ctx context.Context, since time.Time) (alert.Digest, error) {
	now := d.now()
	window := now.Sub(since)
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
			case f.Suggested():
				// Not alerted immediately: listed once, when new, for a
				// review of the verdict, and counted until then.
				dg.OpenLikelyNotAffected++
				open = true
				if isNew {
					suggested = append(suggested, f)
				}
				continue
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
