package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// SupersedeBackfill runs once at startup and marks the reports of inventories
// that were replaced by an upgrade before the deactivation path recorded it.
// Those inventories never pass through deactivation again, so nothing else
// would mark them. A candidate is Idle and not Historical, and has an
// Active inventory of the same image repository that shares a namespace with
// one of its owners. Reports that are already superseded are left alone.
type SupersedeBackfill struct {
	Client client.Client
}

// SetupWithManager registers the backfill with the manager.
func (b *SupersedeBackfill) SetupWithManager(mgr ctrl.Manager) error { return mgr.Add(b) }

// NeedLeaderElection makes only the leader write.
func (b *SupersedeBackfill) NeedLeaderElection() bool { return true }

// Start runs the backfill once and returns, which the manager treats as done.
func (b *SupersedeBackfill) Start(ctx context.Context) error {
	n, err := b.Run(ctx)
	if err != nil {
		log.FromContext(ctx).Error(err, "supersede backfill failed")
		return nil // best effort: never take the operator down
	}
	log.FromContext(ctx).Info("supersede backfill done", "inventoriesWithSuccessor", n)
	return nil
}

// Run returns the number of inactive inventories that had a successor.
func (b *SupersedeBackfill) Run(ctx context.Context) (int, error) {
	if n, err := b.dropGonePods(ctx); err != nil {
		return 0, err
	} else if n > 0 {
		log.FromContext(ctx).Info("dropped references to pods that no longer exist", "inventories", n)
	}
	var all heimdallv1alpha1.ImageInventoryList
	if err := b.Client.List(ctx, &all); err != nil {
		return 0, err
	}
	found := 0
	for i := range all.Items {
		inv := &all.Items[i]
		// Idle only: a Stale image has not been seen for a while, which does
		// not show it was replaced, and silencing it would hide its exposure.
		if inv.Status.Active || inv.Status.State != heimdallv1alpha1.StateIdle || inv.Spec.ImageRepository == "" {
			continue
		}
		if meta.IsStatusConditionTrue(inv.Status.Conditions, "Historical") {
			continue
		}
		if markSupersededIn(ctx, b.Client, inv, knownNamespaces(inv), all.Items) {
			found++
		}
	}
	return found, nil
}

// dropGonePods removes pod references to pods that no longer exist. A pod
// deleted while the operator was not watching never produced the delete event
// that prunes its reference, and the image would stay Active for good. It
// returns the number of inventories that were changed.
func (b *SupersedeBackfill) dropGonePods(ctx context.Context) (int, error) {
	var pods corev1.PodList
	if err := b.Client.List(ctx, &pods); err != nil {
		return 0, err
	}
	uids := make(map[types.UID]struct{}, len(pods.Items))
	current := make(map[types.NamespacedName]string, len(pods.Items))
	for i := range pods.Items {
		uids[pods.Items[i].UID] = struct{}{}
		current[client.ObjectKeyFromObject(&pods.Items[i])] = string(pods.Items[i].UID)
	}
	var all heimdallv1alpha1.ImageInventoryList
	if err := b.Client.List(ctx, &all); err != nil {
		return 0, err
	}
	r := &PodReconciler{Client: b.Client}
	changed := 0
	for i := range all.Items {
		inv := &all.Items[i]
		touched := false
		for _, p := range inv.Spec.Pods {
			if _, ok := uids[types.UID(p.UID)]; ok {
				continue
			}
			key := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
			// A pod re-created under the same name keeps its own reference.
			uid := current[key] // empty when no pod has the name: removes the reference
			if err := r.removePodFromInventory(ctx, inv.Name, key, uid); err != nil {
				return changed, err
			}
			touched = true
		}
		if touched {
			changed++
		}
	}
	return changed, nil
}
