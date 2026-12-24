package controller

import (
	"sort"
	"strings"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
)

// intermediateOwners are owner kinds that are normally managed by another
// workload. The top-level owner's own ReplicaSet or Job is not listed
// separately (see ownedBy).
var intermediateOwners = map[string]bool{"ReplicaSet": true, "Job": true}

// alertTarget describes where the inventoried image runs, for the alerter.
// The top-level owner seen last (a Deployment rather than its ReplicaSet, a
// CronJob rather than its Job) comes first. Other directly owning workloads
// follow, skipping the ReplicaSet or Job that belongs to that owner.
func alertTarget(inv *heimdallv1alpha1.ImageInventory, firstSeen map[string]time.Time) alert.Target {
	t := alert.Target{State: string(inv.Status.State), FirstSeen: firstSeen}

	seen := map[string]bool{}
	add := func(kind, ns, name string) {
		k := kind + "/" + ns + "/" + name
		if name == "" || seen[k] {
			return
		}
		seen[k] = true
		t.Workloads = append(t.Workloads, alert.Workload{Kind: kind, Namespace: ns, Name: name})
	}
	top := inv.Status.LastSeenWorkload
	if top != nil {
		add(top.Kind, top.Namespace, top.Name)
	}
	others := append([]heimdallv1alpha1.WorkloadRef(nil), inv.Spec.Workloads...)
	sort.SliceStable(others, func(i, j int) bool {
		if others[i].Namespace != others[j].Namespace {
			return others[i].Namespace < others[j].Namespace
		}
		return others[i].Name < others[j].Name
	})
	for _, w := range others {
		if intermediateOwners[w.Kind] && top != nil && ownedBy(w, top) {
			continue // the top owner's own ReplicaSet or Job
		}
		add(w.Kind, w.Namespace, w.Name)
	}

	nss := map[string]bool{}
	for _, p := range inv.Spec.Pods {
		nss[p.Namespace] = true
	}
	for _, w := range t.Workloads {
		nss[w.Namespace] = true
	}
	for ns := range nss {
		if ns != "" {
			t.Namespaces = append(t.Namespaces, ns)
		}
	}
	sort.Strings(t.Namespaces)
	return t
}

// ownedBy reports whether w is named like a ReplicaSet or Job generated for
// top: "<top>-<suffix>" in the same namespace, where the suffix is a single
// token (a pod-template hash or a CronJob's scheduled time) with no further
// "-". So Deployment "api" owns "api-5d9f8c" but not "api-worker-7d9f", the
// ReplicaSet of Deployment "api-worker".
func ownedBy(w heimdallv1alpha1.WorkloadRef, top *heimdallv1alpha1.WorkloadRef) bool {
	if w.Namespace != top.Namespace {
		return false
	}
	suffix, ok := strings.CutPrefix(w.Name, top.Name+"-")
	return ok && suffix != "" && !strings.Contains(suffix, "-")
}
