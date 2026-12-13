package controller

import (
	"context"
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// TestCleanupRetriesOnConflict makes the first spec update and the first
// status update on an inventory fail with a conflict, as happens when the scan
// reconciler writes the same object. The inventory must still end up
// inactive without the reconcile returning an error.
func TestCleanupRetriesOnConflict(t *testing.T) {
	ctx := context.Background()
	pod := testPod("web", "frontend", "uid-a", map[string]string{"nginx": digestA})
	base := newClient(t, pod)
	r := &PodReconciler{Client: base, InventoryNamePrefix: "img-"}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pod)}); err != nil {
		t.Fatal(err)
	}

	conflict := func(obj client.Object) error {
		return apierrors.NewConflict(schema.GroupResource{Group: "heimdall.ulfhedinn.dev", Resource: "imageinventories"}, obj.GetName(), errors.New("object has been modified"))
	}
	var updateConflicts, statusConflicts int
	wrapped := interceptor.NewClient(base.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if updateConflicts < 2 {
				updateConflicts++
				return conflict(obj)
			}
			return c.Update(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if statusConflicts < 2 {
				statusConflicts++
				return conflict(obj)
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	r.Client = wrapped

	if err := base.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pod)}); err != nil {
		t.Fatalf("reconcile returned error despite retries: %v", err)
	}
	if updateConflicts != 2 || statusConflicts != 2 {
		t.Fatalf("conflicts injected: update=%d status=%d, want 2 and 2", updateConflicts, statusConflicts)
	}
	var list heimdallv1alpha1.ImageInventoryList
	if err := base.List(ctx, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || len(list.Items[0].Spec.Pods) != 0 || list.Items[0].Status.Active {
		t.Fatalf("inventory not deactivated: %+v", list.Items)
	}
}

// TestCleanupRepairsActiveInventoryWithNoPods covers an inventory whose pod
// list was emptied by an earlier run whose status write was lost.
func TestCleanupRepairsActiveInventoryWithNoPods(t *testing.T) {
	ctx := context.Background()
	pod := testPod("web", "frontend", "uid-a", map[string]string{"nginx": digestA})
	c := newClient(t, pod)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pod)}); err != nil {
		t.Fatal(err)
	}
	var inv heimdallv1alpha1.ImageInventory
	if err := c.Get(ctx, types.NamespacedName{Name: r.inventoryNameForDigest(digestA)}, &inv); err != nil {
		t.Fatal(err)
	}
	inv.Spec.Pods = nil
	if err := c.Update(ctx, &inv); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pod)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(&inv), &inv); err != nil {
		t.Fatal(err)
	}
	if inv.Status.Active {
		t.Fatal("inventory with no pods should have been deactivated")
	}
}
