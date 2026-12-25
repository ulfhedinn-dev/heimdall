package ui

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

func ownedInv(name, ref string, state heimdallv1alpha1.InventoryState, owners ...heimdallv1alpha1.WorkloadRef) *heimdallv1alpha1.ImageInventory {
	i := inv(name, digest(name[:1]), state, 1, 0, 0, 0, 0, 0)
	i.Spec.ImageRef = ref
	i.Spec.ImageRepository = ref[:strings.LastIndex(ref, ":")]
	t := metav1.NewTime(testNow)
	for _, o := range owners {
		i.Status.Owners = append(i.Status.Owners, heimdallv1alpha1.OwnerRecord{WorkloadRef: o, FirstSeen: t, LastSeen: t})
	}
	return i
}

func TestSupersededAndOwners(t *testing.T) {
	ch := heimdallv1alpha1.WorkloadRef{Kind: "StatefulSet", Namespace: "clickhouse", Name: "clickhouse"}
	other := heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "x", Name: "y"}
	invs := []heimdallv1alpha1.ImageInventory{
		*ownedInv("a", "ch/server:26.8", heimdallv1alpha1.StateActive, ch),
		*ownedInv("b", "ch/server:26.11", heimdallv1alpha1.StateIdle, ch),
		*ownedInv("c", "ch/server:26.12", heimdallv1alpha1.StateIdle, ch),
		// Same repository but run by another workload: not superseded.
		*ownedInv("d", "ch/server:25.1", heimdallv1alpha1.StateIdle, other),
		// No owner recorded: cannot be judged.
		*ownedInv("e", "ch/server:24.1", heimdallv1alpha1.StateIdle),
	}
	m := BuildModel(invs, nil)
	got := map[string]string{}
	for _, v := range m.Images {
		got[v.Inv.Spec.ImageRef] = v.SupersededBy
	}
	for ref, want := range map[string]string{"ch/server:26.8": "", "ch/server:26.11": "ch/server:26.8", "ch/server:26.12": "ch/server:26.8", "ch/server:25.1": "", "ch/server:24.1": ""} {
		if got[ref] != want {
			t.Errorf("%s superseded by %q, want %q", ref, got[ref], want)
		}
	}
	for _, v := range m.Images {
		if v.Inv.Spec.ImageRef == "ch/server:26.11" && (len(v.Owners) != 1 || v.Owners[0].Key != "clickhouse/StatefulSet/clickhouse" || v.Owners[0].LastSeen == nil) {
			t.Errorf("owners = %+v", v.Owners)
		}
	}
}

func TestPlacementFallsBackToLegacyAndDedupes(t *testing.T) {
	i := ownedInv("a", "r/x:1", heimdallv1alpha1.StateIdle, heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Namespace: "b", Name: "j"})
	i.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{{Kind: "CronJob", Namespace: "b", Name: "j"}}
	i.Spec.Workloads = append(i.Spec.Workloads, heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "w", Name: "api"})
	_, ws, owners := placement(i)
	if len(ws) != 2 || len(owners) != 2 {
		t.Errorf("workloads = %v owners = %+v", ws, owners)
	}
}

func TestWorkloadCountCountsTopLevelOwners(t *testing.T) {
	rows := []Row{{Workloads: []string{"a/CronJob/j"}}, {Workloads: []string{"a/CronJob/j", "b/Deployment/d"}}, {}}
	if n := WorkloadCount(rows); n != 2 {
		t.Errorf("WorkloadCount = %d, want 2", n)
	}
}

func TestOverviewDefaultsToActive(t *testing.T) {
	e := newPageEnv(t)
	def := e.get("/", true).Body.String()
	all := e.get("/?idle=1", true).Body.String()
	// pageObjects: reg/app:1 is Active, reg/job:2 is Idle.
	if !strings.Contains(def, "reg/app:1") || strings.Contains(def, "reg/job:2") {
		t.Errorf("default overview should list only Active images:\n%s", def)
	}
	if !strings.Contains(def, "Include idle / within grace window") || !strings.Contains(def, "prod/Deployment/web") {
		t.Errorf("toggle or owner missing:\n%s", def)
	}
	if !strings.Contains(all, "reg/job:2") || !strings.Contains(all, "batch/CronJob/j") {
		t.Errorf("idle=1 should list Idle images with owners:\n%s", all)
	}
}

// A workload that once ran an Active image but no longer does must not make
// that image supersede its older ones, nor be counted as affected.
func TestSupersededUsesCurrentOwnersOfActiveImage(t *testing.T) {
	a := heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "n", Name: "a"}
	b := heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "n", Name: "b"}
	active := ownedInv("a", "r/x:2", heimdallv1alpha1.StateActive, a, b) // a ran it once; only b runs it now
	active.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{b}
	idle := ownedInv("b", "r/x:1", heimdallv1alpha1.StateIdle, a)
	m := BuildModel([]heimdallv1alpha1.ImageInventory{*active, *idle}, nil)
	for _, v := range m.Images {
		switch v.Inv.Spec.ImageRef {
		case "r/x:1":
			if v.SupersededBy != "" {
				t.Errorf("idle image superseded by %q via a historical owner", v.SupersededBy)
			}
		case "r/x:2":
			if len(v.Workloads) != 1 || v.Workloads[0] != "n/Deployment/b" || len(v.Owners) != 2 {
				t.Errorf("workloads = %v owners = %+v", v.Workloads, v.Owners)
			}
		}
	}
}

func TestLastSeenWorkloadOnlyWhenNothingElse(t *testing.T) {
	i := ownedInv("a", "r/x:1", heimdallv1alpha1.StateIdle, heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Namespace: "b", Name: "j"})
	i.Status.LastSeenWorkload = &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "w", Name: "stale"}
	if _, ws, _ := placement(i); len(ws) != 1 {
		t.Errorf("workloads = %v, want only the recorded owner", ws)
	}
}
