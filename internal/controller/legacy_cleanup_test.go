package controller

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

const digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func legacyInv(name, digest string, state heimdallv1alpha1.InventoryState) *heimdallv1alpha1.ImageInventory {
	return &heimdallv1alpha1.ImageInventory{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       heimdallv1alpha1.ImageInventorySpec{ImageRef: "r/" + name + ":1", ImageDigest: digest},
		Status:     heimdallv1alpha1.ImageInventoryStatus{State: state},
	}
}

func TestIsLegacyCandidate(t *testing.T) {
	owned := legacyInv("owned", digestA, heimdallv1alpha1.StateStale)
	owned.Status.Owners = []heimdallv1alpha1.OwnerRecord{{WorkloadRef: wref("Deployment", "n", "d")}}
	lastSeen := legacyInv("lastseen", digestA, heimdallv1alpha1.StateStale)
	lastSeen.Status.LastSeenWorkload = &heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Name: "j", Namespace: "n"}
	withSpec := legacyInv("spec", digestA, heimdallv1alpha1.StateStale)
	withSpec.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{wref("Deployment", "n", "d")}
	running := legacyInv("running", digestA, heimdallv1alpha1.StateStale)
	running.Spec.Pods = []heimdallv1alpha1.PodRef{{Namespace: "n", Name: "p"}}
	hist := legacyInv("hist", digestA, heimdallv1alpha1.StateIdle)
	hist.Status.Conditions = []metav1.Condition{{Type: "Historical", Status: metav1.ConditionTrue, Reason: "x"}}

	for _, tc := range []struct {
		name        string
		inv         *heimdallv1alpha1.ImageInventory
		includeIdle bool
		want        bool
	}{
		{"stale and unattributed", legacyInv("a", digestA, heimdallv1alpha1.StateStale), false, true},
		{"historical", hist, false, true},
		{"idle within grace is kept by default", legacyInv("b", digestA, heimdallv1alpha1.StateIdle), false, false},
		{"idle within grace with includeIdle", legacyInv("c", digestA, heimdallv1alpha1.StateIdle), true, true},
		{"active", legacyInv("d", digestA, heimdallv1alpha1.StateActive), true, false},
		{"has owners", owned, true, false},
		{"has lastSeenWorkload", lastSeen, true, false},
		{"has spec.workloads", withSpec, true, false},
		{"has pods", running, true, false},
	} {
		if got := IsLegacyCandidate(tc.inv, tc.includeIdle); got != tc.want {
			t.Errorf("%s: candidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestLegacyCleanupDryRunDeletesNothingAndDeleteHonoursOverrides(t *testing.T) {
	ctx := context.Background()
	stale := legacyInv("stale", digestA, heimdallv1alpha1.StateStale)
	pinned := legacyInv("pinned", digestB, heimdallv1alpha1.StateStale) // has an override
	keep := legacyInv("keep", digestC, heimdallv1alpha1.StateIdle)
	rep := &heimdallv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: "rep-stale"}, Spec: heimdallv1alpha1.VulnerabilityReportSpec{ImageDigest: digestA}}
	otherRep := &heimdallv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: "rep-keep"}, Spec: heimdallv1alpha1.VulnerabilityReportSpec{ImageDigest: digestC}}
	ov := &heimdallv1alpha1.VerdictOverride{ObjectMeta: metav1.ObjectMeta{Name: "ov"}, Spec: heimdallv1alpha1.VerdictOverrideSpec{ImageDigest: digestB, VulnID: "CVE-1"}}
	c := newClient(t, stale, pinned, keep, rep, otherRep, ov)

	if err := (&LegacyCleanup{Client: c, Mode: CleanupDryRun}).Start(ctx); err != nil {
		t.Fatal(err)
	}
	var list heimdallv1alpha1.ImageInventoryList
	if err := c.List(ctx, &list); err != nil || len(list.Items) != 3 {
		t.Fatalf("dry run changed inventories: %d %v", len(list.Items), err)
	}

	if err := (&LegacyCleanup{Client: c, Reader: c, Mode: CleanupDelete, MaxDelete: 5}).Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.List(ctx, &list); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, i := range list.Items {
		names[i.Name] = true
	}
	if names["stale"] || !names["pinned"] || !names["keep"] {
		t.Errorf("remaining inventories = %v, want pinned and keep only", names)
	}
	var reports heimdallv1alpha1.VulnerabilityReportList
	if err := c.List(ctx, &reports); err != nil {
		t.Fatal(err)
	}
	if len(reports.Items) != 1 || reports.Items[0].Name != "rep-keep" {
		t.Errorf("reports = %+v, want only rep-keep", reports.Items)
	}
}

func listNames(t *testing.T, c client.Client) map[string]bool {
	t.Helper()
	var list heimdallv1alpha1.ImageInventoryList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, i := range list.Items {
		out[i.Name] = true
	}
	return out
}

func reportCount(t *testing.T, c client.Client) int {
	t.Helper()
	var reps heimdallv1alpha1.VulnerabilityReportList
	if err := c.List(context.Background(), &reps); err != nil {
		t.Fatal(err)
	}
	return len(reps.Items)
}

// A stale inventory sharing a digest with an Active one must not take the
// shared report with it.
func TestLegacyCleanupKeepsReportOfSurvivingSibling(t *testing.T) {
	stale := legacyInv("stale", digestA, heimdallv1alpha1.StateStale)
	sibling := legacyInv("sibling", digestA, heimdallv1alpha1.StateActive)
	sibling.Status.Active = true
	rep := &heimdallv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: "rep"}, Spec: heimdallv1alpha1.VulnerabilityReportSpec{ImageDigest: digestA}}
	c := newClient(t, stale, sibling, rep)
	if err := (&LegacyCleanup{Client: c, Reader: c, Mode: CleanupDelete, MaxDelete: 5}).Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := listNames(t, c); n["stale"] || !n["sibling"] {
		t.Errorf("inventories = %v", n)
	}
	if reportCount(t, c) != 1 {
		t.Error("the report of a digest that is still in use was deleted")
	}
}

// Delete refuses when there are more candidates than reviewed.
func TestLegacyCleanupRefusesOverMaxDelete(t *testing.T) {
	a := legacyInv("a", digestA, heimdallv1alpha1.StateStale)
	b := legacyInv("b", digestB, heimdallv1alpha1.StateStale)
	for _, max := range []int{0, 1} {
		c := newClient(t, a.DeepCopy(), b.DeepCopy())
		if err := (&LegacyCleanup{Client: c, Reader: c, Mode: CleanupDelete, MaxDelete: max}).Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := listNames(t, c); !n["a"] || !n["b"] {
			t.Errorf("maxDelete=%d with 2 candidates deleted something: %v", max, n)
		}
	}
	c := newClient(t, a.DeepCopy(), b.DeepCopy())
	if err := (&LegacyCleanup{Client: c, Reader: c, Mode: CleanupDelete, MaxDelete: 2}).Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := listNames(t, c); len(n) != 0 {
		t.Errorf("maxDelete=2 should delete both: %v", n)
	}
}

// An image a live pod runs is kept even if its inventory looks unattributed.
func TestLegacyCleanupKeepsImageOfLivePod(t *testing.T) {
	stale := legacyInv("stale", digestA, heimdallv1alpha1.StateStale)
	pod := testPod("ns", "p", "uid", map[string]string{"main": digestA})
	c := newClient(t, stale, pod)
	if err := (&LegacyCleanup{Client: c, Reader: c, Mode: CleanupDelete, MaxDelete: 5}).Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := listNames(t, c); !n["stale"] {
		t.Error("deleted the inventory of an image a live pod runs")
	}
}
