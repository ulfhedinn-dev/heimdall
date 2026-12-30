package controller

import (
	"context"
	"testing"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A pod deleted while no delete event was handled must still be pruned, and
// the image deactivated, by the sweep.
func TestPodSweepPrunesMissedDeletion(t *testing.T) {
	ctx := context.Background()
	gone := testPod("web", "old", "uid-old", map[string]string{"nginx": digestA})
	kept := testPod("web", "new", "uid-new", map[string]string{"nginx": digestB})
	c := newClient(t, gone, kept)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	for _, p := range []client.Object{gone, kept} {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(p)}); err != nil {
			t.Fatal(err)
		}
	}
	// Delete without reconciling: the event is "missed".
	if err := c.Delete(ctx, gone); err != nil {
		t.Fatal(err)
	}

	n, err := (&PodSweep{Reconciler: r}).Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("cleaned %d pods, want 1", n)
	}
	var inv heimdallv1alpha1.ImageInventory
	if err := c.Get(ctx, types.NamespacedName{Name: r.inventoryNameForDigest(digestA)}, &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.Spec.Pods) != 0 || inv.Status.Active {
		t.Fatalf("deleted pod's inventory: pods=%v active=%v, want none/false", inv.Spec.Pods, inv.Status.Active)
	}
	if err := c.Get(ctx, types.NamespacedName{Name: r.inventoryNameForDigest(digestB)}, &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.Spec.Pods) != 1 || !inv.Status.Active {
		t.Fatalf("live pod's inventory touched: pods=%v active=%v", inv.Spec.Pods, inv.Status.Active)
	}
	if n, _ := (&PodSweep{Reconciler: r}).Run(ctx); n != 0 {
		t.Fatalf("second sweep cleaned %d, want 0", n)
	}
}
