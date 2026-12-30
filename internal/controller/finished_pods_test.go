package controller

import (
	"context"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

func monthlyCronJob() *batchv1.CronJob {
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "restore-test", UID: "cj-uid"},
		Spec:       batchv1.CronJobSpec{Schedule: "0 3 1 * *"},
	}
}

func jobOf(name string) *batchv1.Job {
	return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: name, UID: types.UID("job-" + name),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "restore-test", UID: "cj-uid", Controller: ptr.To(true)}}}}
}

// runPod is a pod of the restore-test CronJob in the given phase that ended at end.
func runPod(job, tag, digest string, phase corev1.PodPhase, end time.Time) *corev1.Pod {
	p := versionPod("ops", job+"-pod", "uid-"+job, tag, digest)
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job, UID: types.UID("job-" + job), Controller: ptr.To(true)}}
	p.Status.Phase = phase
	st := metav1.NewTime(end.Add(-10 * time.Minute))
	p.Status.StartTime = &st
	if phase == corev1.PodSucceeded || phase == corev1.PodFailed {
		p.Status.ContainerStatuses[0].State.Terminated = &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(end)}
	}
	return p
}

func setPodStatus(t *testing.T, c client.Client, p *corev1.Pod) {
	t.Helper()
	var cur corev1.Pod
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(p), &cur); err != nil {
		t.Fatal(err)
	}
	cur.Status = p.Status
	if err := c.Status().Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
}

func reconcilePods(t *testing.T, c client.Client, now time.Time, pods ...*corev1.Pod) {
	t.Helper()
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return now }}
	for _, p := range pods {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(p)}); err != nil {
			t.Fatal(err)
		}
	}
}

func invFor(t *testing.T, c client.Client, digest string) heimdallv1alpha1.ImageInventory {
	t.Helper()
	return getInv(t, c, (&PodReconciler{InventoryNamePrefix: "img-"}).inventoryNameForDigest(digest))
}

func stateAt(t *testing.T, c client.Client, digest string, now time.Time) heimdallv1alpha1.ImageInventory {
	t.Helper()
	inv := invFor(t, c, digest)
	reconcileInv(t, scanReconciler(c, &fakeScanner{}, &now), inv.Name)
	return invFor(t, c, digest)
}

var phases = []corev1.PodPhase{corev1.PodSucceeded, corev1.PodFailed}

func TestFinishedCronJobPodIsIdleNotActive(t *testing.T) {
	for _, phase := range phases {
		t.Run(string(phase), func(t *testing.T) {
			now := clock0
			pod := runPod("restore-test-1", "v1", digestA, phase, now.Add(-10*testDay))
			c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), pod, reportFor(digestA))
			reconcilePods(t, c, now, pod)

			inv := invFor(t, c, digestA)
			if inv.Status.Active || len(inv.Spec.Pods) != 0 {
				t.Fatalf("finished pod must not hold the image: active=%v pods=%v", inv.Status.Active, inv.Spec.Pods)
			}
			if inv.Status.LastSeen == nil || !inv.Status.LastSeen.Time.Equal(now.Add(-10*testDay)) {
				t.Fatalf("lastSeen = %v, want the pod's finish time", inv.Status.LastSeen)
			}
			if len(inv.Status.Sightings) != 1 {
				t.Fatalf("sightings = %v, want 1", inv.Status.Sightings)
			}
			if inv.Status.LastSeenWorkload == nil || inv.Status.LastSeenWorkload.Kind != "CronJob" {
				t.Fatalf("owner = %+v, want the CronJob", inv.Status.LastSeenWorkload)
			}

			// Monthly CronJob (~31d interval): Idle with a grace of ~2 intervals.
			got := stateAt(t, c, digestA, now)
			if got.Status.State != heimdallv1alpha1.StateIdle {
				t.Fatalf("state = %v, want Idle", got.Status.State)
			}
			if g := got.Status.GraceWindow.Duration; g < 60*testDay {
				t.Fatalf("grace = %v, want about 2x the monthly interval", g)
			}
			if got := stateAt(t, c, digestA, now.Add(45*testDay)); got.Status.State != heimdallv1alpha1.StateIdle {
				t.Fatalf("55d after the run the monthly CronJob must still be Idle, got %v", got.Status.State)
			}
			if got := stateAt(t, c, digestA, now.Add(60*testDay)); got.Status.State != heimdallv1alpha1.StateStale {
				t.Fatalf("70d after the run without another one: state = %v, want Stale", got.Status.State)
			}

			// Reconciling the same finished pod again changes nothing.
			reconcilePods(t, c, now.Add(time.Hour), pod)
			if again := invFor(t, c, digestA); len(again.Status.Sightings) != 1 {
				t.Fatalf("sightings after resync = %v", again.Status.Sightings)
			}
		})
	}
}

func TestFinishedCronJobPodSameImageNextRun(t *testing.T) {
	now := clock0
	old := runPod("restore-test-1", "v1", digestA, corev1.PodSucceeded, now.Add(-30*testDay))
	c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), jobOf("restore-test-2"), old, reportFor(digestA))
	reconcilePods(t, c, now, old)

	next := runPod("restore-test-2", "v1", digestA, corev1.PodRunning, now)
	if err := c.Create(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	reconcilePods(t, c, now, next)
	inv := invFor(t, c, digestA)
	if !inv.Status.Active || len(inv.Spec.Pods) != 1 || len(inv.Status.Sightings) != 2 {
		t.Fatalf("next run: active=%v pods=%v sightings=%v", inv.Status.Active, inv.Spec.Pods, inv.Status.Sightings)
	}
	if supersededBy(t, c, digestA) != "" {
		t.Fatal("the image that runs again must not be superseded")
	}

	// It finishes: back to Idle, with the second sighting kept as one run.
	done := runPod("restore-test-2", "v1", digestA, corev1.PodSucceeded, now.Add(10*time.Minute))
	setPodStatus(t, c, done)
	reconcilePods(t, c, now.Add(10*time.Minute), done)
	inv = invFor(t, c, digestA)
	if inv.Status.Active || len(inv.Spec.Pods) != 0 || len(inv.Status.Sightings) != 2 {
		t.Fatalf("finished: active=%v pods=%v sightings=%v", inv.Status.Active, inv.Spec.Pods, inv.Status.Sightings)
	}
}

func TestFinishedCronJobPodSupersededByNewerImage(t *testing.T) {
	for _, newPhase := range []corev1.PodPhase{corev1.PodRunning, corev1.PodSucceeded} {
		for _, newestFirst := range []bool{false, true} {
			name := string(newPhase)
			if newestFirst {
				name += "-newest-reconciled-first"
			}
			t.Run(name, func(t *testing.T) {
				now := clock0
				old := runPod("restore-test-1", "v1", digestA, corev1.PodFailed, now.Add(-28*testDay))
				newer := runPod("restore-test-2", "v2", digestB, newPhase, now.Add(-time.Hour))
				c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), jobOf("restore-test-2"), old, newer, reportFor(digestA), reportFor(digestB))
				if newestFirst {
					reconcilePods(t, c, now, newer, old)
				} else {
					reconcilePods(t, c, now, old, newer)
				}
				if got := supersededBy(t, c, digestA); got != "reg.example/app:v2" {
					t.Fatalf("supersededBy = %q, want reg.example/app:v2", got)
				}
				if got := supersededBy(t, c, digestB); got != "" {
					t.Fatalf("the newer image must not be superseded, got %q", got)
				}
				if invFor(t, c, digestA).Status.Active {
					t.Fatal("old image still active")
				}
			})
		}
	}
}

func TestFinishedOneOffPodGoesStaleAfterBaseGrace(t *testing.T) {
	for _, phase := range phases {
		t.Run(string(phase), func(t *testing.T) {
			now := clock0
			pod := versionPod("ops", "debug", "u-debug", "v1", digestA)
			pod.Status.Phase = phase
			pod.Status.ContainerStatuses[0].State.Terminated = &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(now)}
			c := newClient(t, pod, reportFor(digestA))
			reconcilePods(t, c, now, pod)

			if inv := invFor(t, c, digestA); inv.Status.Active || len(inv.Spec.Pods) != 0 {
				t.Fatalf("finished bare pod holds the image: %+v", inv.Status)
			}
			if got := stateAt(t, c, digestA, now.Add(29*testDay)); got.Status.State != heimdallv1alpha1.StateIdle {
				t.Fatalf("29d: state = %v, want Idle", got.Status.State)
			}
			if got := stateAt(t, c, digestA, now.Add(31*testDay)); got.Status.State != heimdallv1alpha1.StateStale {
				t.Fatalf("31d: state = %v, want Stale", got.Status.State)
			}
		})
	}
}

func TestRunningAndPendingPodsStillHoldTheImage(t *testing.T) {
	for _, phase := range []corev1.PodPhase{corev1.PodRunning, corev1.PodPending} {
		pod := versionPod("ops", "app", "u-app", "v1", digestA)
		pod.Status.Phase = phase
		// A restarting container reports its last terminated state, but the pod is still running.
		pod.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(clock0)}
		c := newClient(t, pod, reportFor(digestA))
		reconcilePods(t, c, clock0, pod)
		inv := invFor(t, c, digestA)
		if !inv.Status.Active || len(inv.Spec.Pods) != 1 {
			t.Fatalf("%s: active=%v pods=%v", phase, inv.Status.Active, inv.Spec.Pods)
		}
		if got := stateAt(t, c, digestA, clock0.Add(100*testDay)); got.Status.State != heimdallv1alpha1.StateActive {
			t.Fatalf("%s: state = %v, want Active", phase, got.Status.State)
		}
	}
}

func TestRunningPodThatFinishesIsReleased(t *testing.T) {
	now := clock0
	pod := runPod("restore-test-1", "v1", digestA, corev1.PodRunning, now)
	c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), pod, reportFor(digestA))
	reconcilePods(t, c, now, pod)
	if inv := invFor(t, c, digestA); !inv.Status.Active || len(inv.Status.Sightings) != 1 {
		t.Fatalf("running: %+v", inv.Status)
	}
	done := runPod("restore-test-1", "v1", digestA, corev1.PodSucceeded, now.Add(time.Hour))
	setPodStatus(t, c, done)
	reconcilePods(t, c, now.Add(time.Hour), done)
	inv := invFor(t, c, digestA)
	if inv.Status.Active || len(inv.Spec.Pods) != 0 || len(inv.Status.Sightings) != 1 {
		t.Fatalf("finished: active=%v pods=%v sightings=%v", inv.Status.Active, inv.Spec.Pods, inv.Status.Sightings)
	}
	if !inv.Status.LastSeen.Time.Equal(now.Add(time.Hour)) {
		t.Fatalf("lastSeen = %v", inv.Status.LastSeen)
	}
}

// With the Job garbage collected the pod's owner cannot be followed to the
// CronJob, but the name still gives it away, so the monthly grace applies.
func TestFinishedPodOfGarbageCollectedJobKeepsCronJobGrace(t *testing.T) {
	now := clock0
	pod := runPod("restore-test-29000000", "v1", digestA, corev1.PodSucceeded, now.Add(-5*testDay))
	c := newClient(t, monthlyCronJob(), pod, reportFor(digestA)) // no Job object
	reconcilePods(t, c, now, pod)
	if got := stateAt(t, c, digestA, now); got.Status.GraceWindow == nil || got.Status.GraceWindow.Duration < 60*testDay {
		t.Fatalf("grace = %v, want the CronJob's 2x interval", got.Status.GraceWindow)
	}
	if got := stateAt(t, c, digestA, now.Add(40*testDay)); got.Status.State != heimdallv1alpha1.StateIdle {
		t.Fatalf("state = %v, want Idle", got.Status.State)
	}
}

// A Deployment's pod in a terminal phase (evicted) does not hold the image
// while another pod of the same image still runs.
func TestFinishedPodDoesNotDeactivateImageWithRunningPod(t *testing.T) {
	running := versionPod("apps", "app-1", "u1", "v1", digestA)
	running.Status.Phase = corev1.PodRunning
	evicted := versionPod("apps", "app-2", "u2", "v1", digestA)
	evicted.Status.Phase = corev1.PodFailed
	c := newClient(t, running, evicted, reportFor(digestA))
	reconcilePods(t, c, clock0, running, evicted)
	inv := invFor(t, c, digestA)
	if !inv.Status.Active || len(inv.Spec.Pods) != 1 || inv.Spec.Pods[0].Name != "app-1" {
		t.Fatalf("active=%v pods=%v", inv.Status.Active, inv.Spec.Pods)
	}
}

// Inventories held only by finished pods from before this change become Idle
// on the next reconcile of those pods, which the manager does at startup.
func TestExistingInventoryHeldByFinishedPodBecomesIdle(t *testing.T) {
	now := clock0
	pod := runPod("restore-test-1", "v1", digestA, corev1.PodSucceeded, now.Add(-28*testDay))
	newer := runPod("restore-test-2", "v2", digestB, corev1.PodSucceeded, now.Add(-time.Hour))
	c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), jobOf("restore-test-2"), pod, newer, reportFor(digestA), reportFor(digestB))
	held := func(d string, p *corev1.Pod) *heimdallv1alpha1.ImageInventory {
		return &heimdallv1alpha1.ImageInventory{
			ObjectMeta: metav1.ObjectMeta{Name: (&PodReconciler{InventoryNamePrefix: "img-"}).inventoryNameForDigest(d)},
			Spec: heimdallv1alpha1.ImageInventorySpec{ImageRef: "reg.example/app:" + map[string]string{digestA: "v1", digestB: "v2"}[d], ImageRepository: "reg.example/app", ImageDigest: d,
				Pods: []heimdallv1alpha1.PodRef{{Namespace: "ops", Name: p.Name, UID: string(p.UID), ContainerName: "c", ContainerKind: "container"}}},
			Status: heimdallv1alpha1.ImageInventoryStatus{Active: true, State: heimdallv1alpha1.StateActive,
				LastSeen: &metav1.Time{Time: now.Add(-28 * testDay)}, Sightings: []metav1.Time{{Time: now.Add(-28 * testDay)}}},
		}
	}
	for _, inv := range []*heimdallv1alpha1.ImageInventory{held(digestA, pod), held(digestB, newer)} {
		if err := c.Create(context.Background(), inv); err != nil {
			t.Fatal(err)
		}
		if err := c.Status().Update(context.Background(), inv); err != nil {
			t.Fatal(err)
		}
	}
	reconcilePods(t, c, now, pod, newer)
	for _, d := range []string{digestA, digestB} {
		if inv := invFor(t, c, d); inv.Status.Active || len(inv.Spec.Pods) != 0 {
			t.Fatalf("%s still held: %+v", d, inv.Status)
		}
	}
	if got := supersededBy(t, c, digestA); got != "reg.example/app:v2" {
		t.Fatalf("supersededBy = %q", got)
	}
	if inv := invFor(t, c, digestA); len(inv.Status.Sightings) != 1 {
		t.Fatalf("existing sighting must not be duplicated: %v", inv.Status.Sightings)
	}
}

// A rollback first seen already finished clears the supersede mark of the
// image that ran again, and the image it rolled back from is superseded.
func TestFinishedPodOfRolledBackImageClearsSupersede(t *testing.T) {
	now := clock0
	a1 := runPod("restore-test-1", "v1", digestA, corev1.PodSucceeded, now.Add(-30*testDay))
	b := runPod("restore-test-2", "v2", digestB, corev1.PodSucceeded, now.Add(-15*testDay))
	c := newClient(t, monthlyCronJob(), jobOf("restore-test-1"), jobOf("restore-test-2"), jobOf("restore-test-3"), a1, b, reportFor(digestA), reportFor(digestB))
	reconcilePods(t, c, now, a1, b)
	if got := supersededBy(t, c, digestA); got != "reg.example/app:v2" {
		t.Fatalf("setup: supersededBy = %q", got)
	}
	a2 := runPod("restore-test-3", "v1", digestA, corev1.PodSucceeded, now.Add(-time.Hour))
	if err := c.Create(context.Background(), a2); err != nil {
		t.Fatal(err)
	}
	reconcilePods(t, c, now, a2)
	if got := supersededBy(t, c, digestA); got != "" {
		t.Fatalf("rolled-back image still superseded by %q", got)
	}
	if got := supersededBy(t, c, digestB); got != "reg.example/app:v1" {
		t.Fatalf("image rolled back from: supersededBy = %q", got)
	}
}

func ghostInventory(d, tag string, podName, podUID string, lastRun time.Time) *heimdallv1alpha1.ImageInventory {
	return &heimdallv1alpha1.ImageInventory{
		ObjectMeta: metav1.ObjectMeta{Name: (&PodReconciler{InventoryNamePrefix: "img-"}).inventoryNameForDigest(d)},
		Spec: heimdallv1alpha1.ImageInventorySpec{ImageRef: "reg.example/app:" + tag, ImageRepository: "reg.example/app", ImageDigest: d,
			Pods: []heimdallv1alpha1.PodRef{{Namespace: "ops", Name: podName, UID: podUID, ContainerName: "c", ContainerKind: "container"}}},
		Status: heimdallv1alpha1.ImageInventoryStatus{Active: true, State: heimdallv1alpha1.StateActive,
			LastSeen:         &metav1.Time{Time: clock0},
			Sightings:        []metav1.Time{{Time: lastRun}},
			Owners:           []heimdallv1alpha1.OwnerRecord{{WorkloadRef: heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Name: "restore-test", Namespace: "ops"}}},
			LastSeenWorkload: &heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Name: "restore-test", Namespace: "ops"}},
	}
}

// A pod deleted while the operator was down never sent the delete event, so
// the inventory kept it. The startup pass drops it, and the sightings (not
// the lastSeen both inventories got refreshed to) decide which run came last.
func TestStartupDropsGonePodsAndSupersedesByRunOrder(t *testing.T) {
	ctx := context.Background()
	live := runPod("restore-test-3", "v3", digestC, corev1.PodRunning, clock0)
	c := newClient(t, live,
		ghostInventory(digestA, "v1", "restore-test-1-pod", "uid-restore-test-1", clock0.Add(-60*testDay)),
		ghostInventory(digestB, "v2", "restore-test-2-pod", "uid-restore-test-2", clock0.Add(-30*testDay)),
		reportFor(digestA), reportFor(digestB), reportFor(digestC))
	for _, d := range []string{digestA, digestB} {
		inv := invFor(t, c, d)
		if err := c.Status().Update(ctx, &inv); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (&SupersedeBackfill{Client: c}).Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{digestA, digestB} {
		if inv := invFor(t, c, d); inv.Status.Active || len(inv.Spec.Pods) != 0 {
			t.Fatalf("%s still held by a pod that does not exist: %+v", d, inv.Status)
		}
	}
	// v1 ran before v2, so only v1 is superseded.
	if got := supersededBy(t, c, digestA); got != "reg.example/app:v2" {
		t.Fatalf("v1 supersededBy = %q, want v2", got)
	}
	if got := supersededBy(t, c, digestB); got != "" {
		t.Fatalf("v2 supersededBy = %q, want none yet", got)
	}
}

func TestStartupKeepsPodRecreatedUnderSameName(t *testing.T) {
	ctx := context.Background()
	live := versionPod("ops", "app-0", "new-uid", "v1", digestA)
	live.Status.Phase = corev1.PodRunning
	inv := ghostInventory(digestA, "v1", "app-0", "old-uid", clock0)
	inv.Spec.Pods = append(inv.Spec.Pods, heimdallv1alpha1.PodRef{Namespace: "ops", Name: "app-0", UID: "new-uid", ContainerName: "c", ContainerKind: "container"})
	c := newClient(t, live, inv, reportFor(digestA))
	if _, err := (&SupersedeBackfill{Client: c}).Run(ctx); err != nil {
		t.Fatal(err)
	}
	got := invFor(t, c, digestA)
	if !got.Status.Active || len(got.Spec.Pods) != 1 || got.Spec.Pods[0].UID != "new-uid" {
		t.Fatalf("pods = %+v active=%v", got.Spec.Pods, got.Status.Active)
	}
}
