package controller

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// GCReconciler periodically deletes ImageInventory records that have been
// inactive for longer than InactiveTTL. Deletion cascades to the owned
// VulnerabilityReport via Kubernetes garbage collection.
//
// If InactiveTTL is zero, the GC is disabled entirely.
type GCReconciler struct {
	client.Client

	// InactiveTTL is how long an inactive ImageInventory is retained before
	// deletion. Zero disables GC.
	InactiveTTL time.Duration

	// Interval controls how often the sweep runs. Defaults to 1 hour.
	Interval time.Duration

	// Clock is overridable for tests.
	Clock func() time.Time
}

// SetupWithManager registers the GC reconciler as a manager-managed background
// runnable. If InactiveTTL is zero the GC is disabled and this is a no-op.
func (r *GCReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.InactiveTTL == 0 {
		return nil
	}
	if r.Interval <= 0 {
		r.Interval = time.Hour
	}
	return mgr.Add(r)
}

// Start implements manager.Runnable. It runs GC sweeps on a fixed interval
// until ctx is cancelled, respecting leader election when enabled.
func (r *GCReconciler) Start(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("gc")
	logger.Info("starting inactive inventory GC", "inactiveTTL", r.InactiveTTL, "interval", r.Interval)

	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()

	// Run once at startup so the cluster is clean immediately after a deploy.
	r.sweep(ctx)
	for {
		select {
		case <-ticker.C:
			r.sweep(ctx)
		case <-ctx.Done():
			return nil
		}
	}
}

func (r *GCReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

// sweep lists all ImageInventory records, finds inactive ones whose transition
// time exceeds InactiveTTL, and deletes them. The owning VulnerabilityReport
// is garbage-collected automatically by Kubernetes.
func (r *GCReconciler) sweep(ctx context.Context) {
	logger := log.FromContext(ctx).WithName("gc")

	var list heimdallv1alpha1.ImageInventoryList
	if err := r.List(ctx, &list); err != nil {
		logger.Error(err, "list ImageInventory for GC sweep")
		return
	}

	cutoff := r.now().Add(-r.InactiveTTL)
	deleted := 0
	for i := range list.Items {
		inv := &list.Items[i]
		if inv.Status.Active {
			continue
		}
		t := inactiveTransitionTime(inv)
		if t == nil || !t.Before(cutoff) {
			continue
		}
		if err := r.Delete(ctx, inv, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
			logger.Error(err, "delete inactive ImageInventory", "name", inv.Name, "image", inv.Spec.ImageRef)
			continue
		}
		gcDeletedTotal.Inc()
		deleted++
		logger.Info("deleted inactive ImageInventory",
			"name", inv.Name,
			"image", inv.Spec.ImageRef,
			"inactiveSince", t,
		)
	}
	if deleted > 0 {
		logger.Info("GC sweep complete", "deleted", deleted)
	}
}

// inactiveTransitionTime returns the time the inventory's Active condition
// last transitioned to False, or nil if no such condition is present.
func inactiveTransitionTime(inv *heimdallv1alpha1.ImageInventory) *time.Time {
	for _, c := range inv.Status.Conditions {
		if c.Type == "Active" && c.Status == metav1.ConditionFalse {
			t := c.LastTransitionTime.Time
			return &t
		}
	}
	return nil
}
