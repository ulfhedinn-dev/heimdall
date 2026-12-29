package controller

import (
	"context"

	"k8s.io/apimachinery/pkg/api/meta"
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
