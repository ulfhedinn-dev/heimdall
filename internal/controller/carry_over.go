package controller

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// priorFindings returns the findings that were already announced for earlier
// versions of the same image running in the same place, keyed by findingKey,
// with the earliest first detection seen for each.
//
// An image upgrade produces a new digest and so a new VulnerabilityReport.
// Without this, every finding the upgrade did not fix would be announced
// again and its SLA timer would restart. A predecessor is another
// ImageInventory with the same image repository that ran in the same
// top-level workload (a Deployment keeps its UID across rollouts) or, when
// either side has no known top-level owner, in a shared namespace.
//
// Findings retired, or suggested as not affected, in the predecessor were
// never announced and are left out. A predecessor whose own alert is still pending is
// skipped entirely, because its findings have not been delivered.
func (r *ImageScanReconciler) priorFindings(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) map[string]*metav1.Time {
	if inv.Spec.ImageRepository == "" {
		return nil
	}
	var list heimdallv1alpha1.ImageInventoryList
	if err := r.List(ctx, &list, client.MatchingLabels{"heimdall.ulfhedinn.dev/image-repo": safeRepoLabel(inv.Spec.ImageRepository)}); err != nil {
		log.FromContext(ctx).Error(err, "list inventories for upgrade carry-over")
		return nil
	}
	var prior map[string]*metav1.Time
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name == inv.Name || other.Spec.ImageDigest == inv.Spec.ImageDigest ||
			other.Spec.ImageRepository != inv.Spec.ImageRepository || !samePlace(inv, other) {
			continue
		}
		var report heimdallv1alpha1.VulnerabilityReport
		if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(other.Spec.ImageDigest)}, &report); err != nil {
			continue // not scanned yet, or gone
		}
		if report.Annotations[alertPendingAnnotation] == "true" {
			continue
		}
		for j := range report.Spec.Findings {
			f := &report.Spec.Findings[j]
			if apiFindingRetired(f) || apiFindingSuggested(f) {
				continue // never announced
			}
			if prior == nil {
				prior = map[string]*metav1.Time{}
			}
			k := findingKey(f.VulnID, f.PackageName)
			cur, seen := prior[k]
			switch {
			case !seen:
				prior[k] = f.FirstSeen
			case f.FirstSeen != nil && (cur == nil || f.FirstSeen.Before(cur)):
				prior[k] = f.FirstSeen
			}
		}
	}
	return prior
}

// samePlace reports whether two inventories of the same repository ran in the
// same workload: the same top-level owner when both know theirs, otherwise a
// shared namespace.
func samePlace(a, b *heimdallv1alpha1.ImageInventory) bool {
	if wa, wb := a.Status.LastSeenWorkload, b.Status.LastSeenWorkload; wa != nil && wb != nil {
		if wa.UID != "" && wb.UID != "" {
			return wa.UID == wb.UID
		}
		return wa.Kind == wb.Kind && wa.Namespace == wb.Namespace && wa.Name == wb.Name
	}
	ns := inventoryNamespaces(a)
	for n := range inventoryNamespaces(b) {
		if ns[n] {
			return true
		}
	}
	return false
}

func inventoryNamespaces(inv *heimdallv1alpha1.ImageInventory) map[string]bool {
	out := map[string]bool{}
	for _, p := range inv.Spec.Pods {
		out[p.Namespace] = true
	}
	for _, w := range inv.Spec.Workloads {
		out[w.Namespace] = true
	}
	if w := inv.Status.LastSeenWorkload; w != nil {
		out[w.Namespace] = true
	}
	delete(out, "")
	return out
}
