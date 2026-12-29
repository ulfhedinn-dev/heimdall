package controller

import (
	"context"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

// defaultStaleScanInterval is how often an unused image is rescanned.
const defaultStaleScanInterval = 7 * 24 * time.Hour

// maxIdleRecheck bounds how long an image that is not in use goes without its
// staleness being re-evaluated, since SLA breaches change with time alone.
const maxIdleRecheck = 24 * time.Hour

// evaluation is the outcome of evaluating one inventory.
type evaluation struct {
	res        staleness.Result
	historical bool
	// next is the time until the state may change by itself; zero if never.
	next time.Duration
}

// requeue returns the requeue delay: the scan delay, brought forward to the
// next state change and, for images not in use, to the re-evaluation bound.
func (e evaluation) requeue(scan time.Duration) time.Duration {
	if e.res.State == staleness.Active {
		return scan
	}
	d := scan
	if e.next > 0 && e.next < d {
		d = e.next
	}
	if d > maxIdleRecheck {
		d = maxIdleRecheck
	}
	if d < time.Minute {
		d = time.Minute
	}
	return d
}

func (r *ImageScanReconciler) stalenessConfig() staleness.Config {
	if r.Staleness == (staleness.Config{}) {
		return staleness.DefaultConfig()
	}
	return r.Staleness
}

func (r *ImageScanReconciler) staleScanInterval() time.Duration {
	if r.StaleScanInterval > 0 {
		return r.StaleScanInterval
	}
	return defaultStaleScanInterval
}

// evaluate derives the usage state of an inventory from when it was last
// seen, writes it to the status (and to inv) when it changed, and reports it.
// Existing inventories without lastSeen are backfilled from what is known.
func (r *ImageScanReconciler) evaluate(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) (evaluation, error) {
	cfg := r.stalenessConfig()
	now := r.now()
	hasPods := len(inv.Spec.Pods) > 0

	firstSeen := inv.CreationTimestamp.Time
	if inv.Status.FirstSeen != nil {
		firstSeen = inv.Status.FirstSeen.Time
	}
	lastSeen := r.lastSeen(inv, now, hasPods)

	in := staleness.Input{
		Now:           now,
		HasPods:       hasPods,
		LastSeen:      lastSeen,
		OwnerInterval: r.ownerInterval(ctx, inv, now),
		Override:      inv.Status.StaleAfterOverride,
	}
	for _, s := range inv.Status.Sightings {
		in.Sightings = append(in.Sightings, s.Time)
	}
	res := staleness.Evaluate(cfg, in)
	exp := staleness.Exposures(cfg, now, r.findingsFor(ctx, inv))
	historical := staleness.Historical(cfg, now, res, lastSeen, exp)

	ev := evaluation{res: res, historical: historical}
	switch {
	case res.State == staleness.Idle && !res.Never:
		ev.next = lastSeen.Add(res.Grace).Sub(now)
	case res.State == staleness.Stale && !historical:
		ev.next = staleness.HistoricalAt(cfg, res).Sub(now)
	}

	apply := func(st *heimdallv1alpha1.ImageInventoryStatus) {
		st.State = heimdallv1alpha1.InventoryState(res.State)
		if st.FirstSeen == nil {
			st.FirstSeen = &metav1.Time{Time: firstSeen}
		}
		if st.LastSeen == nil || lastSeen.After(st.LastSeen.Time) {
			st.LastSeen = &metav1.Time{Time: lastSeen}
		}
		st.GraceWindow = nil
		if !res.Never {
			st.GraceWindow = &metav1.Duration{Duration: res.Grace}
		}
		st.StaleSince = nil
		if res.State == staleness.Stale {
			st.StaleSince = &metav1.Time{Time: res.StaleSince}
		}
		st.Exposure = nil
		if !exp.SLAStartedAt.IsZero() {
			st.Exposure = &heimdallv1alpha1.Exposure{
				SLAStartedAt: &metav1.Time{Time: exp.SLAStartedAt},
				SLABreached:  exp.Breached,
			}
		}
		st.Conditions = setHistoricalCondition(st.Conditions, historical, exp.Breached)
	}

	before := inv.Status.DeepCopy()
	apply(&inv.Status)
	if apiequality.Semantic.DeepEqual(before, &inv.Status) {
		return ev, nil
	}
	err := r.updateStatus(ctx, inv.Name, func(fresh *heimdallv1alpha1.ImageInventory) { apply(&fresh.Status) })
	if err != nil {
		if apierrors.IsNotFound(err) {
			return ev, nil
		}
		return ev, err
	}
	return ev, nil
}

// lastSeen returns when a pod last used the image. Running pods count as seen
// now (refreshed at most every lastSeenWriteInterval). Inventories from before
// lastSeen existed are backfilled from the last scan, then their creation time.
func (r *ImageScanReconciler) lastSeen(inv *heimdallv1alpha1.ImageInventory, now time.Time, hasPods bool) time.Time {
	if inv.Status.LastSeen == nil {
		switch {
		case hasPods:
			return now
		case inv.Status.LastScannedAt != nil:
			return inv.Status.LastScannedAt.Time
		default:
			return inv.CreationTimestamp.Time
		}
	}
	if hasPods && now.Sub(inv.Status.LastSeen.Time) >= lastSeenWriteInterval {
		return now
	}
	return inv.Status.LastSeen.Time
}

// ownerInterval returns the schedule interval of the CronJob the image runs
// in, and zero when there is none. The workload the image was last seen in is
// tried first; when that is not a CronJob (the Job was garbage collected
// before the CronJob could be read, so only the Job was recorded) the
// CronJobs in status.owners are used, which also hold the name inferred from
// the Job. With several, the longest interval wins, so a CronJob is never
// closed early.
func (r *ImageScanReconciler) ownerInterval(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, now time.Time) time.Duration {
	var cands []heimdallv1alpha1.WorkloadRef
	if w := inv.Status.LastSeenWorkload; w != nil && w.Kind == "CronJob" {
		cands = append(cands, *w)
	}
	for _, o := range inv.Status.Owners {
		if o.Kind == "CronJob" {
			cands = append(cands, o.WorkloadRef)
		}
	}
	var longest time.Duration
	for _, w := range cands {
		var cj batchv1.CronJob
		if err := r.Get(ctx, types.NamespacedName{Namespace: w.Namespace, Name: w.Name}, &cj); err != nil {
			continue
		}
		schedule := cj.Spec.Schedule
		if cj.Spec.TimeZone != nil && *cj.Spec.TimeZone != "" {
			schedule = "CRON_TZ=" + *cj.Spec.TimeZone + " " + schedule
		}
		if d := staleness.ScheduleInterval(schedule, now); d > longest {
			longest = d
		}
	}
	return longest
}

// findingsFor returns the SLA-relevant view of the image's stored report.
func (r *ImageScanReconciler) findingsFor(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) []staleness.Finding {
	var report heimdallv1alpha1.VulnerabilityReport
	if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(inv.Spec.ImageDigest)}, &report); err != nil {
		return nil
	}
	out := make([]staleness.Finding, 0, len(report.Spec.Findings))
	for i := range report.Spec.Findings {
		f := &report.Spec.Findings[i]
		if apiFindingRetired(f) {
			continue // not affected: no exposure, no SLA
		}
		sf := staleness.Finding{Severity: string(f.Severity), Fixable: f.FixedIn != ""}
		if f.FirstSeen != nil {
			sf.FirstSeen = f.FirstSeen.Time
		}
		out = append(out, sf)
	}
	return out
}

func setHistoricalCondition(conds []metav1.Condition, historical, breached bool) []metav1.Condition {
	c := metav1.Condition{Type: "Historical", Status: metav1.ConditionFalse, Reason: "InUseOrExposed", Message: "image is in use or still counts toward exposure"}
	if historical {
		c.Status = metav1.ConditionTrue
		c.Reason = "StaleAgedOut"
		c.Message = "not seen for longer than the age-out window"
		if breached {
			c.Reason = "SLABreachedNotSeen"
			c.Message = "breached the CVE-resolution SLA without being seen since the SLA timer started"
		}
	}
	return setCondition(conds, c)
}
