package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

func versionPod(ns, name, uid, tag, digest string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "reg.example/app:" + tag}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name: "c", ImageID: "reg.example/app@" + digest,
		}}},
	}
}

func reportFor(digest string) *heimdallv1alpha1.VulnerabilityReport {
	return &heimdallv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: reportNameForDigest(digest)}}
}

func supersededBy(t *testing.T, c client.Client, digest string) string {
	t.Helper()
	var r heimdallv1alpha1.VulnerabilityReport
	if err := c.Get(context.Background(), types.NamespacedName{Name: reportNameForDigest(digest)}, &r); err != nil {
		t.Fatal(err)
	}
	return r.Spec.SupersededBy
}

// runUpgrade starts v1 in oldNS, starts v2 in newNS, then deletes v1, going
// through the real reconcile path (prune, deactivate, supersede).
func runUpgrade(t *testing.T, oldNS, newNS string) client.Client {
	t.Helper()
	ctx := context.Background()
	v1 := versionPod(oldNS, "app-v1", "u1", "v1", digestA)
	v2 := versionPod(newNS, "app-v2", "u2", "v2", digestB)
	c := newClient(t, v1, v2, reportFor(digestA), reportFor(digestB))
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	for _, p := range []*corev1.Pod{v1, v2} {
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(p)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Delete(ctx, v1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(v1)}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUpgradeSupersedesOldReportAfterLastPodDeleted(t *testing.T) {
	c := runUpgrade(t, "apps", "apps")
	if got := supersededBy(t, c, digestA); got != "reg.example/app:v2" {
		t.Fatalf("supersededBy = %q, want reg.example/app:v2", got)
	}
	if got := supersededBy(t, c, digestB); got != "" {
		t.Fatalf("running image must not be superseded, got %q", got)
	}
}

func TestUnrelatedNamespaceDoesNotSupersede(t *testing.T) {
	c := runUpgrade(t, "team-a", "team-b")
	if got := supersededBy(t, c, digestA); got != "" {
		t.Fatalf("different-namespace workload must not supersede, got %q", got)
	}
}

func TestSupersedeBackfill(t *testing.T) {
	ctx := context.Background()
	mk := func(name, digest, tag string, active bool, ns string, historical bool, wl string, state heimdallv1alpha1.InventoryState) *heimdallv1alpha1.ImageInventory {
		inv := &heimdallv1alpha1.ImageInventory{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: heimdallv1alpha1.ImageInventorySpec{
				ImageRef: "reg.example/app:" + tag, ImageRepository: "reg.example/app", ImageDigest: digest,
			},
			Status: heimdallv1alpha1.ImageInventoryStatus{
				Active: active,
				State:  state,
				Owners: []heimdallv1alpha1.OwnerRecord{{WorkloadRef: heimdallv1alpha1.WorkloadRef{Namespace: ns, Kind: "Deployment", Name: wl}}},
			},
		}
		if active {
			inv.Spec.Pods = []heimdallv1alpha1.PodRef{{Namespace: ns, Name: name}}
			inv.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{{Namespace: ns, Kind: "Deployment", Name: wl}}
		}
		if historical {
			inv.Status.Conditions = []metav1.Condition{{Type: "Historical", Status: metav1.ConditionTrue}}
		}
		return inv
	}
	const digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	const digestE = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	const digestF = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	const digestD = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	c := newClient(t,
		mk("old", digestA, "v1", false, "apps", false, "app", heimdallv1alpha1.StateIdle),
		mk("new", digestB, "v2", true, "apps", false, "app", heimdallv1alpha1.StateActive),
		mk("elsewhere", digestC, "v0", false, "other", false, "app", heimdallv1alpha1.StateIdle),
		mk("hist", digestD, "v-1", false, "apps", true, "app", heimdallv1alpha1.StateIdle),
		mk("worker", digestE, "w1", false, "apps", false, "worker", heimdallv1alpha1.StateIdle),
		mk("stale", digestF, "s1", false, "apps", false, "app", heimdallv1alpha1.StateStale),
		reportFor(digestA), reportFor(digestB), reportFor(digestC), reportFor(digestD), reportFor(digestE), reportFor(digestF),
		// The pod the "new" inventory lists is still there.
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "new"}},
	)
	b := &SupersedeBackfill{Client: c}
	for i := 0; i < 2; i++ { // second run must be a no-op
		if _, err := b.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for digest, want := range map[string]string{digestA: "reg.example/app:v2", digestB: "", digestC: "", digestD: "", digestE: "", digestF: ""} {
		if got := supersededBy(t, c, digest); got != want {
			t.Errorf("digest %s supersededBy = %q, want %q", digest[:12], got, want)
		}
	}
}

// TestRollbackClearsSupersede: v1 is superseded by v2, then the team rolls
// back and v1 runs again. Its report must be live again, or its overdue
// findings would never be alerted.
func TestRollbackClearsSupersede(t *testing.T) {
	ctx := context.Background()
	c := runUpgrade(t, "apps", "apps")
	if got := supersededBy(t, c, digestA); got == "" {
		t.Fatal("precondition: v1 should be superseded")
	}
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	back := versionPod("apps", "app-v1-again", "u3", "v1", digestA)
	if err := c.Create(ctx, back); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(back)}); err != nil {
		t.Fatal(err)
	}
	if got := supersededBy(t, c, digestA); got != "" {
		t.Fatalf("rolled-back image still superseded by %q", got)
	}
}
