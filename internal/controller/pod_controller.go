// Package controller contains the reconcilers that maintain Heimdall's CRDs.
package controller

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

// PodReconciler watches Pod objects cluster-wide, extracts the unique image
// references in use (including init, ephemeral, and sidecar containers),
// resolves their digests from container statuses, and reconciles
// ImageInventory records.
type PodReconciler struct {
	client.Client

	// InventoryNamePrefix prefixes the generated ImageInventory name. Defaults
	// to "img-".
	InventoryNamePrefix string

	// Clock is overridable for tests. Nil means time.Now.
	Clock func() time.Time
}

func (r *PodReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

// ContainerSpec is an internal projection of a pod's container entries
// (regardless of their location in the pod spec).
type ContainerSpec struct {
	Name   string
	Image  string
	Digest string
	Kind   string // "container" | "initContainer" | "ephemeralContainer"
}

// +kubebuilder:rbac:groups=core,resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=core,resources=secrets,verbs=get
// +kubebuilder:rbac:groups=core,resources=configmaps,verbs=get
// +kubebuilder:rbac:groups=core,resources=nodes,verbs=get
// +kubebuilder:rbac:groups=batch,resources=jobs;cronjobs,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups=heimdall.ulfhedinn.dev,resources=imageinventories,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=heimdall.ulfhedinn.dev,resources=imageinventories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=heimdall.ulfhedinn.dev,resources=vulnerabilityreports,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=heimdall.ulfhedinn.dev,resources=vulnerabilityreports/status,verbs=get;update;patch

// Reconcile implements reconcile.Reconciler.
func (r *PodReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("pod", req.String())

	var pod corev1.Pod
	err := r.Get(ctx, req.NamespacedName, &pod)
	if apierrors.IsNotFound(err) {
		// Pod was deleted: remove its reference from every inventory record.
		if cleanupErr := r.cleanupDeletedPod(ctx, req.NamespacedName); cleanupErr != nil {
			return ctrl.Result{}, cleanupErr
		}
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	// Collect all containers with resolved digests. Containers whose image
	// has not yet been pulled will have an empty digest; we skip them for now
	// — the controller will reconcile again when the status changes.
	containers := ExtractContainers(&pod)
	var fin *finishedPod
	if isTerminal(&pod) {
		fin = newFinishedPod(&pod, r.now())
	}
	var owner *heimdallv1alpha1.WorkloadRef
	ownerResolved := false
	ownerComplete := true
	for _, c := range containers {
		if c.Digest == "" {
			continue
		}
		if !ownerResolved {
			owner, ownerComplete = r.topOwner(ctx, &pod)
			ownerResolved = true
		}
		if err := r.upsertInventory(ctx, &pod, c, owner, ownerComplete, fin); err != nil {
			if apierrors.IsConflict(err) {
				// Another writer (usually the scanner updating status) got
				// there first; retry with fresh data.
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			logger.Error(err, "upsert inventory", "image", c.Image, "digest", c.Digest)
			return ctrl.Result{}, err
		}
	}

	return ctrl.Result{}, nil
}

// SetupWithManager wires the reconciler to the manager.
func (r *PodReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.InventoryNamePrefix == "" {
		r.InventoryNamePrefix = "img-"
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("pod-inventory").
		For(&corev1.Pod{}).
		Complete(r)
}

// ExtractContainers returns a flat list of all containers (including init,
// sidecar, and ephemeral) referenced by the pod, pairing each with the
// resolved image digest from the matching container status entry (if any).
func ExtractContainers(pod *corev1.Pod) []ContainerSpec {
	out := make([]ContainerSpec, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers)+len(pod.Spec.EphemeralContainers))

	statusMap := func(statuses []corev1.ContainerStatus) map[string]string {
		m := make(map[string]string, len(statuses))
		for _, s := range statuses {
			m[s.Name] = extractDigest(s.ImageID)
		}
		return m
	}

	containerStatuses := statusMap(pod.Status.ContainerStatuses)
	initStatuses := statusMap(pod.Status.InitContainerStatuses)
	ephemeralStatuses := statusMap(pod.Status.EphemeralContainerStatuses)

	for _, c := range pod.Spec.Containers {
		out = append(out, ContainerSpec{
			Name:   c.Name,
			Image:  c.Image,
			Digest: containerStatuses[c.Name],
			Kind:   "container",
		})
	}
	for _, c := range pod.Spec.InitContainers {
		out = append(out, ContainerSpec{
			Name:   c.Name,
			Image:  c.Image,
			Digest: initStatuses[c.Name],
			Kind:   "initContainer",
		})
	}
	for _, c := range pod.Spec.EphemeralContainers {
		out = append(out, ContainerSpec{
			Name:   c.Name,
			Image:  c.Image,
			Digest: ephemeralStatuses[c.Name],
			Kind:   "ephemeralContainer",
		})
	}
	return out
}

// extractDigest extracts the sha256 digest from a container status ImageID,
// which typically looks like `docker-pullable://repo@sha256:…` or
// `repo@sha256:…`.
func extractDigest(imageID string) string {
	idx := strings.LastIndex(imageID, "sha256:")
	if idx < 0 {
		return ""
	}
	digest := imageID[idx:]
	// Trim anything after whitespace just in case.
	if sp := strings.IndexAny(digest, " \t\n"); sp > 0 {
		digest = digest[:sp]
	}
	return digest
}

// inventoryNameForDigest returns a stable, DNS-1123-safe name for an
// ImageInventory keyed by digest.
func (r *PodReconciler) inventoryNameForDigest(digest string) string {
	trimmed := strings.TrimPrefix(digest, "sha256:")
	sum := sha1.Sum([]byte(trimmed))
	return r.InventoryNamePrefix + hex.EncodeToString(sum[:10])
}

func (r *PodReconciler) upsertInventory(ctx context.Context, pod *corev1.Pod, c ContainerSpec, owner *heimdallv1alpha1.WorkloadRef, ownerComplete bool, fin *finishedPod) error {
	name := r.inventoryNameForDigest(c.Digest)
	inv := &heimdallv1alpha1.ImageInventory{}
	inv.Name = name

	podRef := heimdallv1alpha1.PodRef{
		Namespace:     pod.Namespace,
		Name:          pod.Name,
		UID:           string(pod.UID),
		ContainerName: c.Name,
		ContainerKind: c.Kind,
	}

	var legacy []heimdallv1alpha1.WorkloadRef
	wasTracked := false
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, inv, func() error {
		if inv.Labels == nil {
			inv.Labels = map[string]string{}
		}
		inv.Labels["heimdall.ulfhedinn.dev/digest-prefix"] = safeDigestLabel(c.Digest)
		inv.Spec.ImageRef = c.Image
		inv.Spec.ImageDigest = c.Digest
		inv.Spec.ImageRepository = imageRepository(c.Image)
		legacy = inv.Spec.Workloads
		if fin != nil {
			// A finished pod no longer runs the image: it leaves spec.pods
			// (and the workloads that only it explained) but is still a
			// sighting, recorded below.
			inv.Spec.Pods, wasTracked = removePodRef(inv.Spec.Pods, podRef)
			inv.Spec.Workloads = pruneWorkloads(inv.Spec.Workloads, inv.Spec.Pods)
			inv.Labels["heimdall.ulfhedinn.dev/image-repo"] = safeRepoLabel(inv.Spec.ImageRepository)
			return nil
		}
		inv.Spec.Pods = upsertPodRef(inv.Spec.Pods, podRef)
		// spec.workloads lists the top-level owners running the image now,
		// not the Jobs and ReplicaSets under them.
		if owner != nil && !isBarePod(*owner) {
			inv.Spec.Workloads = upsertWorkloadRef(inv.Spec.Workloads, *owner)
		}
		inv.Spec.Workloads, _ = collapseWorkloads(inv.Spec.Workloads)
		inv.Labels["heimdall.ulfhedinn.dev/image-repo"] = safeRepoLabel(inv.Spec.ImageRepository)
		return nil
	})
	if err != nil {
		return fmt.Errorf("create/update ImageInventory %s: %w", name, err)
	}

	if fin != nil {
		return r.ensureFinishedStatus(ctx, inv, owner, ownerComplete, legacy, pod.Annotations[staleness.OverrideAnnotation], fin, wasTracked)
	}

	// Status subresource: mark active, preserve scan counts, ensure Pending is
	// set on first write. inv holds the object as just written, which the
	// informer cache may not have caught up with yet.
	return r.ensureInventoryStatus(ctx, inv, owner, ownerComplete, legacy, pod.Annotations[staleness.OverrideAnnotation])
}

// lastSeenWriteInterval throttles lastSeen writes so pod status churn does not
// turn into a write per event. The scan reconciler also refreshes lastSeen for
// images with running pods, and deactivation stamps it exactly.
const lastSeenWriteInterval = 5 * time.Minute

func (r *PodReconciler) ensureInventoryStatus(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, owner *heimdallv1alpha1.WorkloadRef, ownerComplete bool, legacy []heimdallv1alpha1.WorkloadRef, override string) error {
	changed := false
	reactivated := false
	now := r.now()
	if !inv.Status.Active {
		inv.Status.Active = true
		changed = true
		reactivated = true
		// Going from no pods to a pod starts a run; the gaps between runs give
		// the observed cadence of periodic workloads.
		sightings := make([]time.Time, 0, len(inv.Status.Sightings)+1)
		for _, s := range inv.Status.Sightings {
			sightings = append(sightings, s.Time)
		}
		sightings = staleness.AddSighting(sightings, now)
		inv.Status.Sightings = make([]metav1.Time, len(sightings))
		for i, s := range sightings {
			inv.Status.Sightings[i] = metav1.Time{Time: s}
		}
		inv.Status.LastSeen = &metav1.Time{Time: now}
		// A new run starts from its own annotation; within the run only
		// annotated pods set it, so pods of other workloads sharing the digest
		// cannot flip it back and forth.
		inv.Status.StaleAfterOverride = override
	}
	if inv.Status.FirstSeen == nil {
		inv.Status.FirstSeen = &metav1.Time{Time: now}
		changed = true
	}
	if inv.Status.LastSeen == nil || now.Sub(inv.Status.LastSeen.Time) >= lastSeenWriteInterval {
		inv.Status.LastSeen = &metav1.Time{Time: now}
		changed = true
	}
	if r.recordOwners(inv, owner, ownerComplete, legacy, now) {
		changed = true
	}
	if override != "" && override != inv.Status.StaleAfterOverride {
		inv.Status.StaleAfterOverride = override
		changed = true
	}
	if inv.Status.ScanResult == "" {
		inv.Status.ScanResult = heimdallv1alpha1.ScanResultPending
		changed = true
	}
	if !changed {
		return nil
	}
	if reactivated {
		// The image runs again (a rollback), so an earlier supersede no longer
		// holds. Clear it before the status write: on failure the status stays
		// inactive and the next reconcile retries.
		if err := r.clearSuperseded(ctx, inv.Spec.ImageDigest); err != nil {
			return err
		}
	}
	if err := r.Status().Update(ctx, inv); err != nil {
		return err
	}
	if reactivated {
		// A CronJob's earlier image went Idle when its pod finished, before
		// this run started with a newer one.
		r.supersedePredecessors(ctx, inv)
	}
	return nil
}

// recordOwners updates lastSeenWorkload and status.owners from the owner of a
// pod that was just seen, and carries over the workloads of an inventory from
// before owners were kept. It reports whether the status changed.
func (r *PodReconciler) recordOwners(inv *heimdallv1alpha1.ImageInventory, owner *heimdallv1alpha1.WorkloadRef, ownerComplete bool, legacy []heimdallv1alpha1.WorkloadRef, now time.Time) bool {
	changed := false
	// A less specific owner (the parent could not be read, for example because
	// the Job was already garbage collected) must not replace a recorded one.
	if owner != nil && !isBarePod(*owner) && (inv.Status.LastSeenWorkload == nil || (ownerComplete && *inv.Status.LastSeenWorkload != *owner)) {
		inv.Status.LastSeenWorkload = owner
		changed = true
	}
	// Keep the owners: they outlive the pods, so an Idle image can still be
	// traced to the workload responsible for it. An owner whose parent could
	// not be read is rolled up by name and marked inferred.
	if owner != nil {
		ref, inferred := *owner, false
		if !ownerComplete {
			ref, inferred = inferTopOwner(ref)
		}
		if !isBarePod(ref) || !hasRealOwner(inv.Status.Owners) {
			var c bool
			inv.Status.Owners, c = recordOwner(inv.Status.Owners, ref, inferred, now, now)
			changed = changed || c
			if !isBarePod(ref) {
				// A real owner explains the image; drop the stand-ins.
				var d bool
				inv.Status.Owners, d = dropBarePods(inv.Status.Owners)
				changed = changed || d
			}
		}
	}
	if len(legacy) > 0 {
		// An inventory from before owners were kept: carry over what it recorded.
		saved := inv.Spec.Workloads
		inv.Spec.Workloads = legacy
		_, c := backfillOwners(inv, now)
		inv.Spec.Workloads = saved
		changed = changed || c
	}
	return changed
}

// clearSuperseded removes the supersede mark from the report of digest.
func (r *PodReconciler) clearSuperseded(ctx context.Context, digest string) error {
	if digest == "" {
		return nil
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var report heimdallv1alpha1.VulnerabilityReport
		if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(digest)}, &report); err != nil {
			return client.IgnoreNotFound(err)
		}
		if report.Spec.SupersededBy == "" && report.Spec.SupersededAt == nil {
			return nil
		}
		report.Spec.SupersededBy = ""
		report.Spec.SupersededAt = nil
		return r.Update(ctx, &report)
	})
}

func upsertPodRef(existing []heimdallv1alpha1.PodRef, ref heimdallv1alpha1.PodRef) []heimdallv1alpha1.PodRef {
	for i := range existing {
		if existing[i].UID == ref.UID && existing[i].ContainerName == ref.ContainerName {
			existing[i] = ref
			return existing
		}
	}
	return append(existing, ref)
}

// cleanupDeletedPod removes stale pod references from ImageInventory objects
// when a pod is deleted. An image digest can be shared by pods in many
// namespaces, so every inventory is checked (the list is served from the
// informer cache). Each ref's UID is validated against the current pod so a
// re-created pod with the same name is never mistakenly removed.
func (r *PodReconciler) cleanupDeletedPod(ctx context.Context, key types.NamespacedName) error {
	// Determine the UID of any pod currently running with this namespace/name.
	// If the pod was immediately re-created it will have a different UID from
	// the stale refs we want to remove.
	var currentPod corev1.Pod
	currentUID := ""
	if err := r.Get(ctx, key, &currentPod); err == nil {
		currentUID = string(currentPod.UID)
	} else if !apierrors.IsNotFound(err) {
		return err
	}

	var list heimdallv1alpha1.ImageInventoryList
	if err := r.List(ctx, &list); err != nil {
		return err
	}
	for i := range list.Items {
		inv := &list.Items[i]
		stale := len(inv.Spec.Pods) == 0 && inv.Status.Active // earlier deactivation lost a conflict
		for _, p := range inv.Spec.Pods {
			if p.Namespace == key.Namespace && p.Name == key.Name && (currentUID == "" || p.UID != currentUID) {
				stale = true
			}
		}
		if !stale {
			continue
		}
		if err := r.removePodFromInventory(ctx, inv.Name, key, currentUID); err != nil {
			return err
		}
	}
	return nil
}

// cleanupBackoff allows enough attempts (~1s total) for a lagging informer
// cache to catch up with our own writes.
var cleanupBackoff = wait.Backoff{Steps: 8, Duration: 10 * time.Millisecond, Factor: 2, Jitter: 0.1}

// removePodFromInventory drops the refs for key from one inventory and marks
// it inactive when no pods are left. The scan reconciler updates the same
// object, so any conflict re-reads and starts over. The status write reuses the
// object returned by the spec update rather than re-reading it: a cached read
// right after the update can still show the old pod list and skip deactivation.
// An inventory that is active with no pods is repaired here too.
func (r *PodReconciler) removePodFromInventory(ctx context.Context, name string, key types.NamespacedName, currentUID string) error {
	var deactivatedInv heimdallv1alpha1.ImageInventory
	var deactivatedNS map[string]struct{}
	wasDeactivated := false

	err := retry.RetryOnConflict(cleanupBackoff, func() error {
		var inv heimdallv1alpha1.ImageInventory
		if err := r.Get(ctx, types.NamespacedName{Name: name}, &inv); err != nil {
			return client.IgnoreNotFound(err)
		}
		// Take the namespaces before pruning: once the last pod is gone, the
		// pod and workload lists are empty and only status.owners is left.
		preNS := knownNamespaces(&inv)
		filtered := make([]heimdallv1alpha1.PodRef, 0, len(inv.Spec.Pods))
		for _, p := range inv.Spec.Pods {
			if p.Namespace == key.Namespace && p.Name == key.Name && (currentUID == "" || p.UID != currentUID) {
				continue
			}
			filtered = append(filtered, p)
		}
		if len(filtered) != len(inv.Spec.Pods) {
			inv.Spec.Pods = filtered
			inv.Spec.Workloads = pruneWorkloads(inv.Spec.Workloads, inv.Spec.Pods)
			if err := r.Update(ctx, &inv); err != nil {
				return err
			}
		}
		if len(inv.Spec.Pods) != 0 || !inv.Status.Active {
			return nil
		}
		inv.Status.Active = false
		// The last pod was just seen; this is the moment the grace window
		// starts counting from.
		inv.Status.LastSeen = &metav1.Time{Time: r.now()}
		inv.Status.Conditions = setCondition(inv.Status.Conditions, metav1.Condition{
			Type:    "Active",
			Status:  metav1.ConditionFalse,
			Reason:  "NoPodsRunningImage",
			Message: "last pod using this image was deleted",
		})
		if err := r.Status().Update(ctx, &inv); err != nil {
			return err
		}
		// Capture in-memory copy before the informer cache can diverge.
		deactivatedInv = inv
		deactivatedNS = preNS
		wasDeactivated = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("update inventory %s on pod delete: %w", name, err)
	}
	if wasDeactivated {
		r.markSupersededIfUpgraded(ctx, &deactivatedInv, deactivatedNS)
	}
	return nil
}

// pruneWorkloads removes WorkloadRef entries that are no longer referenced by
// any of the remaining pods. When pods is empty all workloads are cleared.
// When pods remain, workloads whose namespace has no remaining pod are removed
// (conservative: accepts minor staleness for entries within active namespaces).
func pruneWorkloads(workloads []heimdallv1alpha1.WorkloadRef, pods []heimdallv1alpha1.PodRef) []heimdallv1alpha1.WorkloadRef {
	if len(workloads) == 0 {
		return workloads
	}
	if len(pods) == 0 {
		return nil
	}
	activeNS := make(map[string]struct{}, len(pods))
	for _, p := range pods {
		activeNS[p.Namespace] = struct{}{}
	}
	out := workloads[:0]
	for _, w := range workloads {
		if _, ok := activeNS[w.Namespace]; ok {
			out = append(out, w)
		}
	}
	return out
}

func setCondition(existing []metav1.Condition, c metav1.Condition) []metav1.Condition {
	if c.LastTransitionTime.IsZero() {
		c.LastTransitionTime = metav1.Now()
	}
	for i := range existing {
		if existing[i].Type == c.Type {
			if existing[i].Status != c.Status {
				existing[i] = c
			} else {
				existing[i].Reason = c.Reason
				existing[i].Message = c.Message
			}
			return existing
		}
	}
	return append(existing, c)
}

func safeDigestLabel(digest string) string {
	// Labels are 63 chars max; use the first 12 hex of the digest.
	d := strings.TrimPrefix(digest, "sha256:")
	if len(d) > 12 {
		d = d[:12]
	}
	return d
}

func safeRepoLabel(repo string) string {
	// Label values: max 63 chars, must match [a-z0-9A-Z][a-z0-9A-Z._-]*.
	// Use a short hash to keep it DNS-safe.
	sum := sha1.Sum([]byte(repo))
	return hex.EncodeToString(sum[:])
}

// imageRepository returns the registry+repo component of an image reference,
// stripping any tag (":tag") or digest ("@sha256:…") suffix.
func imageRepository(imageRef string) string {
	// Strip digest first so "@sha256:…" doesn't confuse the tag split.
	if idx := strings.Index(imageRef, "@"); idx >= 0 {
		imageRef = imageRef[:idx]
	}
	// Strip tag. Only strip after the last "/", so a port ("host:5000/repo") is preserved.
	if slash := strings.LastIndex(imageRef, "/"); slash >= 0 {
		after := imageRef[slash+1:]
		if colon := strings.Index(after, ":"); colon >= 0 {
			imageRef = imageRef[:slash+1+colon]
		}
	} else {
		// No slash: plain "nginx:1.25" or "nginx"
		if colon := strings.Index(imageRef, ":"); colon >= 0 {
			imageRef = imageRef[:colon]
		}
	}
	return imageRef
}

func upsertWorkloadRef(existing []heimdallv1alpha1.WorkloadRef, ref heimdallv1alpha1.WorkloadRef) []heimdallv1alpha1.WorkloadRef {
	for i := range existing {
		if sameWorkload(existing[i], ref) {
			existing[i] = ref
			return existing
		}
	}
	return append(existing, ref)
}

// knownNamespaces returns every namespace an inventory is known to have run
// in: its pods, its workloads and status.owners. The owners are what remains
// after the last pod is deleted and the spec lists are pruned.
func knownNamespaces(inv *heimdallv1alpha1.ImageInventory) map[string]struct{} {
	ns := make(map[string]struct{})
	for _, p := range inv.Spec.Pods {
		ns[p.Namespace] = struct{}{}
	}
	for _, w := range inv.Spec.Workloads {
		ns[w.Namespace] = struct{}{}
	}
	for _, o := range inv.Status.Owners {
		ns[o.Namespace] = struct{}{}
	}
	return ns
}

// workloadKeys returns the real (non bare pod) workloads in refs, by kind,
// namespace and name.
func workloadKeys(m map[string]struct{}, refs ...heimdallv1alpha1.WorkloadRef) {
	for _, w := range refs {
		if w.Name == "" || isBarePod(w) {
			continue
		}
		m[w.Kind+"/"+w.Namespace+"/"+w.Name] = struct{}{}
	}
}

// sameUpgradePlace reports whether candidate can be the successor of old. When
// both know the workloads that run them, they must share one: two unrelated
// workloads in a namespace (an app and its worker, a canary and a stable) must
// not supersede each other. The old side uses its owners, which outlive its
// pods. The candidate side uses live workloads only. When either side has no
// real workload (bare pods, legacy records) it falls back to a shared
// namespace.
func sameUpgradePlace(old, candidate *heimdallv1alpha1.ImageInventory, oldNS map[string]struct{}) bool {
	oldW := map[string]struct{}{}
	for _, o := range old.Status.Owners {
		workloadKeys(oldW, o.WorkloadRef)
	}
	if old.Status.LastSeenWorkload != nil {
		workloadKeys(oldW, *old.Status.LastSeenWorkload)
	}
	candW := map[string]struct{}{}
	workloadKeys(candW, candidate.Spec.Workloads...)
	if candidate.Status.LastSeenWorkload != nil {
		workloadKeys(candW, *candidate.Status.LastSeenWorkload)
	}
	if len(oldW) > 0 && len(candW) > 0 {
		for k := range oldW {
			if _, ok := candW[k]; ok {
				return true
			}
		}
		return false
	}
	for _, p := range candidate.Spec.Pods {
		if _, ok := oldNS[p.Namespace]; ok {
			return true
		}
	}
	for _, w := range candidate.Spec.Workloads {
		if _, ok := oldNS[w.Namespace]; ok {
			return true
		}
	}
	return false
}

// markSupersededIfUpgraded looks for another active ImageInventory with the
// same image repository and, if found, records the upgrade on the
// VulnerabilityReport for the now-inactive inventory. namespaces is where the
// deactivated image ran, captured before its pod list was pruned.
func (r *PodReconciler) markSupersededIfUpgraded(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, namespaces map[string]struct{}) {
	var all heimdallv1alpha1.ImageInventoryList
	if err := r.List(ctx, &all); err != nil {
		log.FromContext(ctx).Error(err, "list inventories for upgrade detection")
		return
	}
	markSupersededIn(ctx, r.Client, inv, namespaces, all.Items)
}

// markSupersededIn marks the report of inv superseded by an Active inventory
// in all that has the same image repository and shares a namespace. It reports
// whether a successor was found.
func markSupersededIn(ctx context.Context, c client.Client, inv *heimdallv1alpha1.ImageInventory, activeNS map[string]struct{}, all []heimdallv1alpha1.ImageInventory) bool {
	if inv.Spec.ImageRepository == "" || len(activeNS) == 0 {
		return false
	}
	logger := log.FromContext(ctx)

	var successorRef string
	for i := range all {
		candidate := &all[i]
		if candidate.Name == inv.Name {
			continue
		}
		if candidate.Spec.ImageRepository != inv.Spec.ImageRepository {
			continue
		}
		// A running image qualifies by place. One that is not running (a
		// CronJob run that already finished) must have run after inv in a
		// workload they share.
		if candidate.Status.Active {
			if !sameUpgradePlace(inv, candidate, activeNS) {
				continue
			}
		} else if !ranAfterSameWorkload(inv, candidate) {
			continue
		}
		successorRef = candidate.Spec.ImageRef
		break
	}
	if successorRef == "" {
		return false
	}

	reportName := reportNameForDigest(inv.Spec.ImageDigest)
	if retryErr := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		var report heimdallv1alpha1.VulnerabilityReport
		if err := c.Get(ctx, types.NamespacedName{Name: reportName}, &report); err != nil {
			return client.IgnoreNotFound(err)
		}
		if report.Spec.SupersededBy != "" {
			return nil // already marked; treat as success
		}
		now := metav1.Now()
		report.Spec.SupersededBy = successorRef
		report.Spec.SupersededAt = &now
		return c.Update(ctx, &report)
	}); retryErr != nil {
		logger.Error(retryErr, "mark vuln report superseded", "report", reportName)
		return false
	}
	logger.Info("marked report superseded by upgrade", "report", reportName, "supersededBy", successorRef)
	return true
}

// ownerKinds are the kinds worth following to a parent: pods of a CronJob are
// owned by a Job, pods of a Deployment by a ReplicaSet.
var ownerKinds = map[string]schema.GroupVersionKind{
	"Job":        {Group: "batch", Version: "v1", Kind: "Job"},
	"ReplicaSet": {Group: "apps", Version: "v1", Kind: "ReplicaSet"},
}

// podKind is the owner kind recorded for a pod that has no controller.
const podKind = "Pod"

// isBarePod reports whether an owner is a pod standing in for a missing
// controller. Such owners only fill status.owners when the image has no real
// owner: they never replace lastSeenWorkload, never enter spec.workloads, and
// are evicted first at the owners cap, so a debug pod cannot displace the
// Deployment or StatefulSet that runs the image.
func isBarePod(w heimdallv1alpha1.WorkloadRef) bool { return w.Kind == podKind }

func controllerRef(refs []metav1.OwnerReference) *metav1.OwnerReference {
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			return &refs[i]
		}
	}
	return nil
}

// topOwner returns the top-level workload that owns the pod (a CronJob rather
// than its Job, a Deployment rather than its ReplicaSet). When a parent cannot
// be read it returns the deepest owner found. A pod with no controller (a
// bare pod from kubectl run, a debug or test pod) is attributed to itself
// (Kind Pod), so a short-lived pod still leaves a record of where its image
// ran. That is a last resort: see isBarePod for how it is kept out of the way
// of real owners.
//
// resolved is false when following a parent failed (for example the Job was
// already garbage collected), so the result may be less specific than a
// previously recorded owner.
func (r *PodReconciler) topOwner(ctx context.Context, pod *corev1.Pod) (owner *heimdallv1alpha1.WorkloadRef, resolved bool) {
	ref := controllerRef(pod.OwnerReferences)
	if ref == nil {
		return &heimdallv1alpha1.WorkloadRef{Kind: podKind, Name: pod.Name, Namespace: pod.Namespace, UID: string(pod.UID)}, true
	}
	cur := heimdallv1alpha1.WorkloadRef{Kind: ref.Kind, Name: ref.Name, Namespace: pod.Namespace, UID: string(ref.UID)}
	for depth := 0; depth < 3; depth++ {
		gvk, ok := ownerKinds[cur.Kind]
		if !ok {
			break
		}
		meta := &metav1.PartialObjectMetadata{}
		meta.SetGroupVersionKind(gvk)
		if err := r.Get(ctx, types.NamespacedName{Namespace: cur.Namespace, Name: cur.Name}, meta); err != nil {
			return &cur, false
		}
		parent := controllerRef(meta.OwnerReferences)
		if parent == nil {
			break
		}
		cur = heimdallv1alpha1.WorkloadRef{Kind: parent.Kind, Name: parent.Name, Namespace: pod.Namespace, UID: string(parent.UID)}
	}
	return &cur, true
}
