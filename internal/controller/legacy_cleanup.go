package controller

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// Legacy cleanup modes.
const (
	CleanupOff    = "off"
	CleanupDryRun = "dry-run"
	CleanupDelete = "delete"
)

// LegacyCleanup removes ImageInventory records (and their VulnerabilityReports)
// from before owners were recorded: images that are not running, have no
// recorded owner of any kind, and so cannot be attributed to a workload. It
// runs once at startup. The default mode is off; dry-run only logs what delete
// would remove.
//
// A candidate must be all of:
//   - not Active, with no pods;
//   - no status.owners, no status.lastSeenWorkload and an empty spec.workloads;
//   - Stale or Historical, unless IncludeIdle is set (then Idle images still
//     inside the grace window qualify too, which removes their findings from
//     the exposure totals);
//   - not the subject of any VerdictOverride.
type LegacyCleanup struct {
	Client client.Client
	Reader client.Reader
	Mode   string
	// IncludeIdle also removes Idle images within the grace window.
	IncludeIdle bool
}

// SetupWithManager registers the cleanup with the manager.
func (c *LegacyCleanup) SetupWithManager(mgr ctrl.Manager) error {
	if c.Mode == "" || c.Mode == CleanupOff {
		return nil
	}
	return mgr.Add(c)
}

// NeedLeaderElection makes only the leader delete.
func (c *LegacyCleanup) NeedLeaderElection() bool { return true }

// Candidate is an inventory the cleanup would remove, and why.
type Candidate struct {
	Name, Image, Digest, State string
}

// IsLegacyCandidate reports whether inv qualifies, without looking at overrides.
func IsLegacyCandidate(inv *heimdallv1alpha1.ImageInventory, includeIdle bool) bool {
	st := &inv.Status
	if st.Active || st.State == heimdallv1alpha1.StateActive || len(inv.Spec.Pods) > 0 {
		return false
	}
	if len(st.Owners) > 0 || st.LastSeenWorkload != nil || len(inv.Spec.Workloads) > 0 {
		return false
	}
	if st.State == heimdallv1alpha1.StateStale || meta.IsStatusConditionTrue(st.Conditions, "Historical") {
		return true
	}
	return includeIdle
}

// Candidates lists what the cleanup would remove from invs.
func Candidates(invs []heimdallv1alpha1.ImageInventory, overridden map[string]bool, includeIdle bool) []Candidate {
	var out []Candidate
	for i := range invs {
		inv := &invs[i]
		if !IsLegacyCandidate(inv, includeIdle) || overridden[inv.Spec.ImageDigest] {
			continue
		}
		out = append(out, Candidate{Name: inv.Name, Image: inv.Spec.ImageRef, Digest: inv.Spec.ImageDigest, State: string(inv.Status.State)})
	}
	return out
}

// Start runs the cleanup once.
func (c *LegacyCleanup) Start(ctx context.Context) error {
	log := ctrl.Log.WithName("legacy-cleanup")
	var invs heimdallv1alpha1.ImageInventoryList
	if err := c.Client.List(ctx, &invs); err != nil {
		return err
	}
	var ovs heimdallv1alpha1.VerdictOverrideList
	if err := c.Client.List(ctx, &ovs); err != nil {
		return err
	}
	overridden := map[string]bool{}
	for _, o := range ovs.Items {
		overridden[o.Spec.ImageDigest] = true
	}
	cands := Candidates(invs.Items, overridden, c.IncludeIdle)
	log.Info("scan done", "mode", c.Mode, "inventories", len(invs.Items), "candidates", len(cands), "includeIdle", c.IncludeIdle)
	for _, cand := range cands {
		log.Info("candidate", "mode", c.Mode, "name", cand.Name, "image", cand.Image, "digest", cand.Digest, "state", cand.State)
	}
	if c.Mode != CleanupDelete {
		log.Info("dry run: nothing deleted; set the mode to delete to remove the candidates above")
		return nil
	}
	deleted := 0
	for _, cand := range cands {
		if err := c.remove(ctx, cand); err != nil {
			log.Error(err, "remove", "name", cand.Name, "image", cand.Image)
			continue
		}
		deleted++
		log.Info("removed", "name", cand.Name, "image", cand.Image, "digest", cand.Digest)
	}
	log.Info("done", "deleted", deleted, "candidates", len(cands))
	return nil
}

// remove deletes one candidate, re-reading it first so an image that came back
// since the scan is kept.
func (c *LegacyCleanup) remove(ctx context.Context, cand Candidate) error {
	var inv heimdallv1alpha1.ImageInventory
	if err := c.Client.Get(ctx, client.ObjectKey{Name: cand.Name}, &inv); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !IsLegacyCandidate(&inv, c.IncludeIdle) {
		return nil
	}
	var reports heimdallv1alpha1.VulnerabilityReportList
	if err := c.Client.List(ctx, &reports); err != nil {
		return fmt.Errorf("list reports: %w", err)
	}
	for i := range reports.Items {
		r := &reports.Items[i]
		if r.Spec.ImageDigest == inv.Spec.ImageDigest {
			if err := c.Client.Delete(ctx, r); client.IgnoreNotFound(err) != nil {
				return fmt.Errorf("delete report %s: %w", r.Name, err)
			}
		}
	}
	return client.IgnoreNotFound(c.Client.Delete(ctx, &inv, client.Preconditions{UID: &inv.UID}))
}

// ValidCleanupMode reports whether s is a known mode.
func ValidCleanupMode(s string) bool {
	switch strings.ToLower(s) {
	case CleanupOff, CleanupDryRun, CleanupDelete:
		return true
	}
	return false
}
