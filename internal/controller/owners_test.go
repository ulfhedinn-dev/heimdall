package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

func wref(kind, ns, name string) heimdallv1alpha1.WorkloadRef {
	return heimdallv1alpha1.WorkloadRef{Kind: kind, Namespace: ns, Name: name}
}

func TestInferTopOwner(t *testing.T) {
	for _, tc := range []struct {
		in, want heimdallv1alpha1.WorkloadRef
		changed  bool
	}{
		{wref("Job", "monitoring", "owner-alerts-heartbeat-29966320"), wref("CronJob", "monitoring", "owner-alerts-heartbeat"), true},
		{wref("ReplicaSet", "web", "api-5d9f8c7b6"), wref("Deployment", "web", "api"), true},
		{wref("Job", "kube-system", "helm-install-traefik"), wref("Job", "kube-system", "helm-install-traefik"), false},
		{wref("StatefulSet", "clickhouse", "clickhouse"), wref("StatefulSet", "clickhouse", "clickhouse"), false},
		// A name that merely ends in a word is not a pod-template hash.
		{wref("ReplicaSet", "web", "api-server"), wref("ReplicaSet", "web", "api-server"), false},
	} {
		got, changed := inferTopOwner(tc.in)
		if got != tc.want || changed != tc.changed {
			t.Errorf("inferTopOwner(%v) = %v, %v; want %v, %v", tc.in, got, changed, tc.want, tc.changed)
		}
	}
}

func TestRecordOwnerDedupesThrottlesAndCaps(t *testing.T) {
	t0 := clock0
	owners, changed := recordOwner(nil, wref("CronJob", "b", "nightly"), false, t0, t0)
	if !changed || len(owners) != 1 {
		t.Fatalf("first record: %v %v", owners, changed)
	}
	// Churn inside the write interval changes nothing.
	owners, changed = recordOwner(owners, wref("CronJob", "b", "nightly"), false, t0.Add(time.Minute), t0.Add(time.Minute))
	if changed {
		t.Error("refresh inside the interval should not write")
	}
	owners, changed = recordOwner(owners, wref("CronJob", "b", "nightly"), false, t0.Add(time.Hour), t0.Add(time.Hour))
	if !changed || len(owners) != 1 || !owners[0].FirstSeen.Time.Equal(t0) || !owners[0].LastSeen.Time.Equal(t0.Add(time.Hour)) {
		t.Errorf("refresh: %+v", owners)
	}
	// A real owner read replaces an inferred one.
	owners, _ = recordOwner(nil, wref("Deployment", "w", "api"), true, t0, t0)
	owners, changed = recordOwner(owners, wref("Deployment", "w", "api"), false, t0, t0)
	if !changed || owners[0].Inferred {
		t.Errorf("inferred flag not cleared: %+v", owners)
	}
	// The cap evicts the least recently seen.
	owners = nil
	for i := 0; i < maxOwners+5; i++ {
		ts := t0.Add(time.Duration(i) * time.Hour)
		owners, _ = recordOwner(owners, wref("Deployment", "w", fmt.Sprintf("d%02d", i)), false, ts, ts)
	}
	if len(owners) != maxOwners || owners[0].Name != fmt.Sprintf("d%02d", maxOwners+4) {
		t.Errorf("cap: %d owners, newest %s", len(owners), owners[0].Name)
	}
}

func TestBackfillOwners(t *testing.T) {
	inv := idleInventory(clock0)
	inv.Status.FirstSeen = &metav1.Time{Time: clock0.Add(-48 * time.Hour)}
	inv.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{
		wref("Job", "monitoring", "owner-alerts-heartbeat-29966320"),
		wref("Job", "monitoring", "owner-alerts-heartbeat-29966350"),
		wref("ReplicaSet", "web", "api-5d9f8c7b6"),
		wref("Job", "kube-system", "helm-install-traefik"),
	}
	spec, status := backfillOwners(inv, clock0)
	if !spec || !status {
		t.Fatalf("spec=%v status=%v", spec, status)
	}
	if len(inv.Spec.Workloads) != 3 {
		t.Errorf("spec.workloads = %v, want 3 rolled-up owners", inv.Spec.Workloads)
	}
	if len(inv.Status.Owners) != 3 {
		t.Fatalf("owners = %+v", inv.Status.Owners)
	}
	for _, o := range inv.Status.Owners {
		wantInferred := o.Kind != "Job"
		if o.Inferred != wantInferred || !o.FirstSeen.Time.Equal(clock0.Add(-48*time.Hour)) {
			t.Errorf("owner %+v", o)
		}
	}
	// Idempotent.
	if spec, status := backfillOwners(inv, clock0); spec || status {
		t.Errorf("second run changed something: spec=%v status=%v", spec, status)
	}
	// Nothing recorded, nothing to recover.
	empty := idleInventory(clock0)
	if spec, status := backfillOwners(empty, clock0); spec || status || len(empty.Status.Owners) != 0 {
		t.Errorf("empty inventory: %+v", empty.Status.Owners)
	}
}

func TestOwnerBackfillRunnable(t *testing.T) {
	inv := idleInventory(clock0)
	inv.Status.LastSeenWorkload = &heimdallv1alpha1.WorkloadRef{Kind: "StatefulSet", Namespace: "clickhouse", Name: "clickhouse", UID: "u"}
	inv.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{wref("ReplicaSet", "web", "api-5d9f8c7b6")}
	c := newClient(t, inv)
	if err := (&OwnerBackfill{Client: c, Clock: func() time.Time { return clock0 }}).Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := getInv(t, c, inv.Name)
	if len(got.Status.Owners) != 2 {
		t.Fatalf("owners = %+v", got.Status.Owners)
	}
	if len(got.Spec.Workloads) != 1 || got.Spec.Workloads[0].Kind != "Deployment" {
		t.Errorf("spec.workloads = %v", got.Spec.Workloads)
	}
}

func TestOwnersRolledUpAndKeptAfterIdle(t *testing.T) {
	ctx := context.Background()
	yes := true
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "api-5d9f8c7b6", UID: "rs-uid",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "api", UID: "dep-uid", Controller: &yes}}}}
	pod := testPod("web", "api-5d9f8c7b6-x", "pod-uid", map[string]string{"main": digestA})
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: "rs-uid", Controller: &yes}}
	c := newClient(t, rs, pod)
	now := clock0
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return now }}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "web", Name: pod.Name}}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	name := r.inventoryNameForDigest(digestA)
	got := getInv(t, c, name)
	if len(got.Spec.Workloads) != 1 || got.Spec.Workloads[0].Kind != "Deployment" || got.Spec.Workloads[0].Name != "api" {
		t.Errorf("spec.workloads = %+v, want the Deployment", got.Spec.Workloads)
	}
	if len(got.Status.Owners) != 1 || got.Status.Owners[0].Kind != "Deployment" || got.Status.Owners[0].Inferred ||
		!got.Status.Owners[0].FirstSeen.Time.Equal(clock0) {
		t.Errorf("owners = %+v", got.Status.Owners)
	}

	// The pod goes away: the image is Idle but still attributed.
	now = clock0.Add(time.Hour)
	if err := c.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	got = getInv(t, c, name)
	if got.Status.Active || len(got.Spec.Pods) != 0 {
		t.Fatalf("image should be inactive: %+v", got.Status)
	}
	if len(got.Status.Owners) != 1 || got.Status.Owners[0].Name != "api" {
		t.Errorf("owners lost on idle: %+v", got.Status.Owners)
	}
}

func TestOwnerInferredWhenParentGone(t *testing.T) {
	ctx := context.Background()
	// The Job was garbage collected, so only its name is left.
	pod := jobPod("batch", "hb-29966320-abc", "pod-uid", "hb-29966320", "job-uid")
	c := newClient(t, pod)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return clock0 }}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "batch", Name: pod.Name}}); err != nil {
		t.Fatal(err)
	}
	got := getInv(t, c, r.inventoryNameForDigest(digestA))
	if len(got.Status.Owners) != 1 || got.Status.Owners[0].Kind != "CronJob" || got.Status.Owners[0].Name != "hb" || !got.Status.Owners[0].Inferred {
		t.Errorf("owners = %+v", got.Status.Owners)
	}
}

func TestBarePodIsItsOwnOwner(t *testing.T) {
	ctx := context.Background()
	pod := testPod("scratch", "debug-shell", "pod-uid", map[string]string{"main": digestA})
	c := newClient(t, pod)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return clock0 }}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "scratch", Name: pod.Name}}); err != nil {
		t.Fatal(err)
	}
	got := getInv(t, c, r.inventoryNameForDigest(digestA))
	if len(got.Status.Owners) != 1 || got.Status.Owners[0].Kind != "Pod" || got.Status.Owners[0].Name != "debug-shell" || got.Status.Owners[0].Namespace != "scratch" {
		t.Errorf("owners = %+v", got.Status.Owners)
	}
	// Gone a minute later: the record stays.
	if err := c.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "scratch", Name: pod.Name}}); err != nil {
		t.Fatal(err)
	}
	if got := getInv(t, c, r.inventoryNameForDigest(digestA)); got.Status.Active || len(got.Status.Owners) != 1 {
		t.Errorf("after delete: active=%v owners=%+v", got.Status.Active, got.Status.Owners)
	}
}

func TestNonControllerOwnerReferenceIsUsed(t *testing.T) {
	ctx := context.Background()
	pod := testPod("ns", "p", "pod-uid", map[string]string{"main": digestA})
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "example.io/v1", Kind: "Widget", Name: "w1", UID: "w-uid"}}
	c := newClient(t, pod)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return clock0 }}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "ns", Name: "p"}}); err != nil {
		t.Fatal(err)
	}
	got := getInv(t, c, r.inventoryNameForDigest(digestA))
	if len(got.Status.Owners) != 1 || got.Status.Owners[0].Kind != "Widget" {
		t.Errorf("owners = %+v", got.Status.Owners)
	}
}
