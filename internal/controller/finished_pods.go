package controller

import (
	"context"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

// sightingDedupe is the window within which two pod starts count as one run
// (parallel pods of one Job).
const sightingDedupe = time.Minute

// isTerminal reports whether the pod has finished for good. Kubernetes keeps
// finished Job pods around as history, so they must not count as running.
func isTerminal(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

// finishedPod is when a finished pod ran.
type finishedPod struct {
	start, end time.Time
}

func newFinishedPod(pod *corev1.Pod, now time.Time) *finishedPod {
	var end time.Time
	for _, group := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses} {
		for _, s := range group {
			if t := s.State.Terminated; t != nil && t.FinishedAt.After(end) {
				end = t.FinishedAt.Time
			}
		}
	}
	var start time.Time
	if pod.Status.StartTime != nil {
		start = pod.Status.StartTime.Time
	}
	if end.IsZero() {
		end = start
	}
	if end.IsZero() || end.After(now) {
		end = now
	}
	if start.IsZero() || start.After(end) {
		start = end
	}
	return &finishedPod{start: start, end: end}
}

// removePodRef drops the ref of a pod container and reports whether it was there.
func removePodRef(existing []heimdallv1alpha1.PodRef, ref heimdallv1alpha1.PodRef) ([]heimdallv1alpha1.PodRef, bool) {
	out := existing[:0]
	found := false
	for _, p := range existing {
		if p.UID == ref.UID && p.ContainerName == ref.ContainerName {
			found = true
			continue
		}
		out = append(out, p)
	}
	return out, found
}

// addSightingSorted adds a run start to the sightings (oldest first), unless a
// run was already recorded within sightingDedupe of it. Finished pods are
// reconciled in any order, so the new time may not be the newest.
func addSightingSorted(sightings []metav1.Time, t time.Time) ([]metav1.Time, bool) {
	for _, s := range sightings {
		if d := s.Sub(t); d < sightingDedupe && d > -sightingDedupe {
			return sightings, false
		}
	}
	times := make([]time.Time, 0, len(sightings)+1)
	for _, s := range sightings {
		times = append(times, s.Time)
	}
	times = append(times, t)
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	if len(times) > staleness.MaxSightings {
		times = times[len(times)-staleness.MaxSightings:]
	}
	out := make([]metav1.Time, len(times))
	for i, s := range times {
		out[i] = metav1.Time{Time: s}
	}
	return out, true
}

// ensureFinishedStatus records the sighting of a pod that has finished and
// stops counting it as running: the pod is already out of spec.pods, so the
// inventory goes inactive (Idle) once no running pod is left. inv holds the
// object as just written.
func (r *PodReconciler) ensureFinishedStatus(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, owner *heimdallv1alpha1.WorkloadRef, ownerComplete bool, legacy []heimdallv1alpha1.WorkloadRef, override string, fin *finishedPod, wasTracked bool) error {
	changed := false
	now := r.now()
	if inv.Status.FirstSeen == nil {
		inv.Status.FirstSeen = &metav1.Time{Time: fin.start}
		changed = true
	}
	// A pod that ran while Heimdall watched already started a run when the
	// image went active; only a pod first seen finished adds one.
	if !wasTracked || !inv.Status.Active {
		var added bool
		if inv.Status.Sightings, added = addSightingSorted(inv.Status.Sightings, fin.start); added {
			changed = true
		}
	}
	seenAgain := false
	if inv.Status.LastSeen == nil || fin.end.After(inv.Status.LastSeen.Time) {
		seenAgain = inv.Status.LastSeen != nil
		inv.Status.LastSeen = &metav1.Time{Time: fin.end}
		changed = true
	}
	if inv.Status.Active && len(inv.Spec.Pods) == 0 {
		inv.Status.Active = false
		inv.Status.Conditions = setCondition(inv.Status.Conditions, metav1.Condition{
			Type:    "Active",
			Status:  metav1.ConditionFalse,
			Reason:  "NoPodsRunningImage",
			Message: "last pod using this image has finished",
		})
		changed = true
	}
	if r.recordOwners(inv, owner, ownerComplete, legacy, now) {
		changed = true
	}
	if override != "" && override != inv.Status.StaleAfterOverride {
		inv.Status.StaleAfterOverride = override
		changed = true
	}
	if inv.Status.ScanResult == "" {
		inv.Status.ScanResult = heimdallv1alpha1.ScanResultPending
		changed = true
	}
	if !changed {
		return nil
	}
	if seenAgain && !wasTracked {
		// The image ran again after what was recorded (a rollback seen only
		// once finished), so an earlier supersede no longer holds.
		if err := r.clearSuperseded(ctx, inv.Spec.ImageDigest); err != nil {
			return err
		}
	}
	if err := r.Status().Update(ctx, inv); err != nil {
		return err
	}
	if !inv.Status.Active {
		// Idle: a newer image of the same workload may already run.
		if inv.Status.State != heimdallv1alpha1.StateStale && !meta.IsStatusConditionTrue(inv.Status.Conditions, "Historical") {
			r.markSupersededIfUpgraded(ctx, inv, knownNamespaces(inv))
		}
		// And this run may be the newer image of an Idle one.
		r.supersedePredecessors(ctx, inv)
	}
	return nil
}

// supersedePredecessors marks the reports of Idle inventories superseded by
// inv, the image that ran after them. It covers CronJobs: the old image went
// Idle when its pod finished, before the next run used the new one.
func (r *PodReconciler) supersedePredecessors(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) {
	if inv.Spec.ImageRepository == "" {
		return
	}
	var all heimdallv1alpha1.ImageInventoryList
	if err := r.List(ctx, &all); err != nil {
		return
	}
	for i := range all.Items {
		old := &all.Items[i]
		if old.Name == inv.Name || old.Status.Active || old.Spec.ImageRepository != inv.Spec.ImageRepository ||
			old.Status.State == heimdallv1alpha1.StateStale || meta.IsStatusConditionTrue(old.Status.Conditions, "Historical") {
			continue
		}
		markSupersededIn(ctx, r.Client, old, knownNamespaces(old), []heimdallv1alpha1.ImageInventory{*inv})
	}
}

// lastRun is when the image last started a run: its newest sighting, or
// lastSeen for an inventory without any. Sightings are used first because the
// scan reconciler refreshes lastSeen while an inventory still lists pods, which
// can make an old image look newer than the one that replaced it.
func lastRun(inv *heimdallv1alpha1.ImageInventory) time.Time {
	var t time.Time
	for _, s := range inv.Status.Sightings {
		if s.After(t) {
			t = s.Time
		}
	}
	if t.IsZero() && inv.Status.LastSeen != nil {
		t = inv.Status.LastSeen.Time
	}
	return t
}

// ranAfterSameWorkload reports whether candidate, which is not running, is the
// image that ran after old in a workload both ran in. It needs a real shared
// workload: a shared namespace is not enough without a running pod.
func ranAfterSameWorkload(old, candidate *heimdallv1alpha1.ImageInventory) bool {
	oldRun, candRun := lastRun(old), lastRun(candidate)
	if oldRun.IsZero() || candRun.IsZero() || !candRun.After(oldRun) {
		return false
	}
	if candidate.Status.State == heimdallv1alpha1.StateStale || meta.IsStatusConditionTrue(candidate.Status.Conditions, "Historical") {
		return false
	}
	oldW, candW := map[string]struct{}{}, map[string]struct{}{}
	for _, o := range old.Status.Owners {
		workloadKeys(oldW, o.WorkloadRef)
	}
	for _, o := range candidate.Status.Owners {
		workloadKeys(candW, o.WorkloadRef)
	}
	if old.Status.LastSeenWorkload != nil {
		workloadKeys(oldW, *old.Status.LastSeenWorkload)
	}
	if candidate.Status.LastSeenWorkload != nil {
		workloadKeys(candW, *candidate.Status.LastSeenWorkload)
	}
	for k := range oldW {
		if _, ok := candW[k]; ok {
			return true
		}
	}
	return false
}
