package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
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
//   - not the subject of any VerdictOverride;
//   - not the image of any live pod (checked against the API server, not the
//     cache, right before deleting).
//
// Delete mode also needs MaxDelete: if there are more candidates than that,
// nothing is deleted. Set it to the dry-run candidate count, so a restart that
// finds more than was reviewed deletes nothing.
type LegacyCleanup struct {
	Client client.Client
	// Reader reads straight from the API server. Nil means Client.
	Reader client.Reader
	Mode   string
	// IncludeIdle also removes Idle images within the grace window.
	IncludeIdle bool
	// MaxDelete is the most inventories one run may delete. Zero deletes none.
	MaxDelete int
}

func (c *LegacyCleanup) reader() client.Reader {
	if c.Reader != nil {
		return c.Reader
	}
	return c.Client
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
	if err := c.reader().List(ctx, &invs); err != nil {
		return err
	}
	overridden, err := c.overriddenDigests(ctx)
	if err != nil {
		return err
	}
	cands := Candidates(invs.Items, overridden, c.IncludeIdle)
	log.Info("scan done", "mode", c.Mode, "inventories", len(invs.Items), "candidates", len(cands), "includeIdle", c.IncludeIdle, "maxDelete", c.MaxDelete)
	for _, cand := range cands {
		log.Info("candidate", "mode", c.Mode, "name", cand.Name, "image", cand.Image, "digest", cand.Digest, "state", cand.State)
	}
	if c.Mode != CleanupDelete {
		log.Info("dry run: nothing deleted; to delete, set the mode to delete and maxDelete to the candidate count above")
		return nil
	}
	if len(cands) > c.MaxDelete {
		log.Info("refusing to delete: more candidates than maxDelete", "candidates", len(cands), "maxDelete", c.MaxDelete)
		return nil
	}
	live, err := c.liveDigests(ctx)
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	deleted := 0
	for _, cand := range cands {
		if live[cand.Digest] {
			log.Info("kept: a live pod runs this image", "name", cand.Name, "image", cand.Image)
			continue
		}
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

func (c *LegacyCleanup) overriddenDigests(ctx context.Context) (map[string]bool, error) {
	var ovs heimdallv1alpha1.VerdictOverrideList
	if err := c.reader().List(ctx, &ovs); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, o := range ovs.Items {
		out[o.Spec.ImageDigest] = true
	}
	return out, nil
}

// liveDigests are the image digests of every pod that exists right now.
func (c *LegacyCleanup) liveDigests(ctx context.Context) (map[string]bool, error) {
	var pods corev1.PodList
	if err := c.reader().List(ctx, &pods); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for i := range pods.Items {
		for _, ct := range ExtractContainers(&pods.Items[i]) {
			if ct.Digest != "" {
				out[ct.Digest] = true
			}
		}
	}
	return out, nil
}

// remove deletes one candidate. It re-reads the inventory and the overrides
// from the API server first, so an image that came back since the scan is
// kept, and deletes with a resourceVersion precondition. The digest's report is
// deleted only once no other inventory shares the digest.
func (c *LegacyCleanup) remove(ctx context.Context, cand Candidate) error {
	var inv heimdallv1alpha1.ImageInventory
	if err := c.reader().Get(ctx, client.ObjectKey{Name: cand.Name}, &inv); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !IsLegacyCandidate(&inv, c.IncludeIdle) {
		return nil
	}
	overridden, err := c.overriddenDigests(ctx)
	if err != nil {
		return err
	}
	if overridden[inv.Spec.ImageDigest] {
		return nil
	}
	if err := c.Client.Delete(ctx, &inv, client.Preconditions{UID: &inv.UID, ResourceVersion: &inv.ResourceVersion}); client.IgnoreNotFound(err) != nil {
		return err
	}
	var all heimdallv1alpha1.ImageInventoryList
	if err := c.reader().List(ctx, &all); err != nil {
		return fmt.Errorf("list inventories: %w", err)
	}
	for i := range all.Items {
		if all.Items[i].Name != inv.Name && all.Items[i].Spec.ImageDigest == inv.Spec.ImageDigest {
			return nil // another inventory still uses this digest's report
		}
	}
	var reports heimdallv1alpha1.VulnerabilityReportList
	if err := c.reader().List(ctx, &reports); err != nil {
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
	return nil
}

// ValidCleanupMode reports whether s is a known mode.
func ValidCleanupMode(s string) bool {
	switch strings.ToLower(s) {
	case CleanupOff, CleanupDryRun, CleanupDelete:
		return true
	}
	return false
}
