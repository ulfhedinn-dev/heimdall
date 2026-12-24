package controller

import (
	"reflect"
	"testing"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
)

func TestAlertTarget(t *testing.T) {
	first := map[string]time.Time{"CVE-1|openssl": time.Unix(100, 0)}
	inv := &heimdallv1alpha1.ImageInventory{
		Spec: heimdallv1alpha1.ImageInventorySpec{
			Pods: []heimdallv1alpha1.PodRef{
				{Namespace: "web", Name: "api-5d9f8c-abcde"},
				{Namespace: "other", Name: "bare"},
			},
			Workloads: []heimdallv1alpha1.WorkloadRef{
				{Kind: "ReplicaSet", Namespace: "web", Name: "api-5d9f8c"},   // owned by the top owner: hidden
				{Kind: "ReplicaSet", Namespace: "web", Name: "worker-77b6f"}, // another Deployment: kept
				{Kind: "StatefulSet", Namespace: "db", Name: "pg"},
			},
		},
		Status: heimdallv1alpha1.ImageInventoryStatus{
			State:            heimdallv1alpha1.StateActive,
			LastSeenWorkload: &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "web", Name: "api"},
		},
	}
	got := alertTarget(inv, first)
	want := alert.Target{
		Workloads: []alert.Workload{
			{Kind: "Deployment", Namespace: "web", Name: "api"},
			{Kind: "StatefulSet", Namespace: "db", Name: "pg"},
			{Kind: "ReplicaSet", Namespace: "web", Name: "worker-77b6f"},
		},
		Namespaces: []string{"db", "other", "web"},
		State:      "Active",
		FirstSeen:  first,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("alertTarget =\n%+v\nwant\n%+v", got, want)
	}

	// A ReplicaSet of a different Deployment whose name merely starts with
	// the top owner's name is kept.
	if ownedBy(heimdallv1alpha1.WorkloadRef{Namespace: "web", Name: "api-worker-7d9f"}, inv.Status.LastSeenWorkload) {
		t.Error("api-worker-7d9f must not count as owned by api")
	}
	for _, name := range []string{"api", "api-", "api-5d9f8c"} {
		w := heimdallv1alpha1.WorkloadRef{Namespace: "web", Name: name}
		if got, want := ownedBy(w, inv.Status.LastSeenWorkload), name == "api-5d9f8c"; got != want {
			t.Errorf("ownedBy(%q) = %v, want %v", name, got, want)
		}
	}
	if ownedBy(heimdallv1alpha1.WorkloadRef{Namespace: "other", Name: "api-5d9f8c"}, inv.Status.LastSeenWorkload) {
		t.Error("a ReplicaSet in another namespace is not owned")
	}

	// Without a top-level owner, direct owners are listed as they are.
	inv.Status.LastSeenWorkload = nil
	got = alertTarget(inv, nil)
	if len(got.Workloads) != 3 || got.Workloads[1].Name != "api-5d9f8c" {
		t.Errorf("workloads = %+v", got.Workloads)
	}
}
