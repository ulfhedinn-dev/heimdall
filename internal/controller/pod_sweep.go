package controller

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// podSweepInterval is how often missed pod deletions are reconciled.
const podSweepInterval = 10 * time.Minute

// PodSweep prunes spec.pods entries whose pod no longer exists. Pod removal is
// otherwise driven only by the delete event; an event missed while the operator
// was down, restarting or between leaders (for example the old operator pod
// itself during a rollout) leaves the reference behind forever, which keeps the
// image Active and blocks superseding. It runs at startup and then
// periodically, on the leader only.
type PodSweep struct {
	Reconciler *PodReconciler
	Interval   time.Duration // zero means podSweepInterval
}

// SetupWithManager registers the sweep with the manager.
func (s *PodSweep) SetupWithManager(mgr ctrl.Manager) error { return mgr.Add(s) }

// NeedLeaderElection makes only the leader write.
func (s *PodSweep) NeedLeaderElection() bool { return true }

// Start sweeps once, then on every interval until ctx ends.
func (s *PodSweep) Start(ctx context.Context) error {
	interval := s.Interval
	if interval <= 0 {
		interval = podSweepInterval
	}
	log := ctrl.Log.WithName("pod-sweep")
	for {
		n, err := s.Run(ctx)
		if err != nil {
			log.Error(err, "pod sweep failed")
		} else if n > 0 {
			log.Info("pruned references to deleted pods", "pods", n)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// Run cleans up every distinct pod referenced by an inventory that is gone or
// has been replaced by a pod of the same name with another UID. It returns the
// number of pods cleaned up.
func (s *PodSweep) Run(ctx context.Context) (int, error) {
	var list heimdallv1alpha1.ImageInventoryList
	if err := s.Reconciler.List(ctx, &list); err != nil {
		return 0, err
	}
	// Map each referenced pod to the UIDs recorded for it.
	refs := map[types.NamespacedName]map[string]struct{}{}
	for i := range list.Items {
		for _, p := range list.Items[i].Spec.Pods {
			k := types.NamespacedName{Namespace: p.Namespace, Name: p.Name}
			if refs[k] == nil {
				refs[k] = map[string]struct{}{}
			}
			refs[k][p.UID] = struct{}{}
		}
	}
	cleaned := 0
	for key, uids := range refs {
		var pod corev1.Pod
		err := s.Reconciler.Get(ctx, key, &pod)
		if err != nil && !apierrors.IsNotFound(err) {
			return cleaned, err
		}
		if err == nil {
			if _, recorded := uids[string(pod.UID)]; len(uids) == 1 && recorded {
				continue // the recorded pod still exists
			}
		}
		if err := s.Reconciler.cleanupDeletedPod(ctx, key); err != nil {
			return cleaned, err
		}
		cleaned++
	}
	return cleaned, nil
}
