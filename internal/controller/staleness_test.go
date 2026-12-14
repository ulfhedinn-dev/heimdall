package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

const testDay = 24 * time.Hour

var clock0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// idleInventory is an image whose pods are gone, last seen lastSeen.
func idleInventory(lastSeen time.Time) *heimdallv1alpha1.ImageInventory {
	inv := testInventory(0)
	inv.CreationTimestamp = metav1.Time{Time: lastSeen.Add(-testDay)}
	inv.Status.LastSeen = &metav1.Time{Time: lastSeen}
	inv.Status.ScanResult = heimdallv1alpha1.ScanResultClean
	return inv
}

func scanReconciler(c client.Client, sc scanner.Scanner, now *time.Time) *ImageScanReconciler {
	return &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: sc, Interval: time.Hour,
		Clock: func() time.Time { return *now }}
}

func reconcileInv(t *testing.T, r *ImageScanReconciler, name string) ctrl.Result {
	t.Helper()
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func getInv(t *testing.T, c client.Client, name string) heimdallv1alpha1.ImageInventory {
	t.Helper()
	var inv heimdallv1alpha1.ImageInventory
	if err := c.Get(context.Background(), types.NamespacedName{Name: name}, &inv); err != nil {
		t.Fatal(err)
	}
	return inv
}

func TestIdleImageIsScannedAndCounted(t *testing.T) {
	now := clock0
	inv := idleInventory(now.Add(-3 * testDay))
	c := newClient(t, inv)
	sc := &fakeScanner{}
	r := scanReconciler(c, sc, &now)

	before := testutil.ToFloat64(scansTotal.WithLabelValues("success"))
	staleBefore := testutil.ToFloat64(staleScansTotal.WithLabelValues("success"))
	reconcileInv(t, r, inv.Name)

	if sc.calls != 1 {
		t.Fatalf("idle image scanned %d times, want 1", sc.calls)
	}
	if got := testutil.ToFloat64(scansTotal.WithLabelValues("success")) - before; got != 1 {
		t.Errorf("heimdall_scans_total grew by %v, want 1", got)
	}
	if got := testutil.ToFloat64(staleScansTotal.WithLabelValues("success")) - staleBefore; got != 0 {
		t.Errorf("stale scan counter grew by %v for an idle image", got)
	}
	got := getInv(t, c, inv.Name)
	if got.Status.State != heimdallv1alpha1.StateIdle || got.Status.StaleSince != nil || got.Status.GraceWindow == nil {
		t.Fatalf("status = %+v", got.Status)
	}
	if got.Status.GraceWindow.Duration != 30*testDay {
		t.Errorf("grace = %v, want 30d", got.Status.GraceWindow.Duration)
	}
}

func TestStaleImageStaysVisibleScansRarelyAndStaysOutOfScanMetrics(t *testing.T) {
	now := clock0
	inv := idleInventory(now.Add(-40 * testDay)) // 10 days past the 30d grace
	inv.Status.CriticalCount = 2
	inv.Status.LastScannedAt = &metav1.Time{Time: now.Add(-2 * time.Hour)}
	c := newClient(t, inv)
	sc := &fakeScanner{err: context.DeadlineExceeded}
	r := scanReconciler(c, sc, &now)

	res := reconcileInv(t, r, inv.Name)
	got := getInv(t, c, inv.Name)
	if got.Status.State != heimdallv1alpha1.StateStale || got.Status.StaleSince == nil {
		t.Fatalf("status = %+v", got.Status)
	}
	if sc.calls != 0 {
		t.Fatalf("stale image rescanned after 2h; stale interval is 7d")
	}
	if res.RequeueAfter <= 0 || res.RequeueAfter > maxIdleRecheck {
		t.Errorf("requeue = %v, want within (0, %v]", res.RequeueAfter, maxIdleRecheck)
	}

	// Due for the weekly scan: a failure is recorded on the inventory but not
	// counted toward the scan error ratio behind HeimdallScansFailing.
	now = now.Add(8 * testDay)
	inv2 := getInv(t, c, inv.Name)
	inv2.Status.LastSeen = &metav1.Time{Time: now.Add(-40 * testDay)} // keep it stale but not historical
	if err := c.Status().Update(context.Background(), &inv2); err != nil {
		t.Fatal(err)
	}
	errBefore := testutil.ToFloat64(scansTotal.WithLabelValues("error"))
	staleErrBefore := testutil.ToFloat64(staleScansTotal.WithLabelValues("error"))
	reconcileInv(t, r, inv.Name)
	if sc.calls != 1 {
		t.Fatalf("stale image not scanned when due, calls=%d", sc.calls)
	}
	if d := testutil.ToFloat64(scansTotal.WithLabelValues("error")) - errBefore; d != 0 {
		t.Errorf("stale scan failure counted in heimdall_scans_total (+%v)", d)
	}
	if d := testutil.ToFloat64(staleScansTotal.WithLabelValues("error")) - staleErrBefore; d != 1 {
		t.Errorf("stale scan failure counter +%v, want 1", d)
	}
	got = getInv(t, c, inv.Name)
	if got.Status.ScanResult != heimdallv1alpha1.ScanResultError || got.Status.LastError == "" {
		t.Fatalf("failure not recorded: %+v", got.Status)
	}
}

func TestCronJobScheduleExtendsGrace(t *testing.T) {
	now := clock0
	// Yearly job: the grace window is twice its interval, capped at a year.
	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "yearly"},
		Spec:       batchv1.CronJobSpec{Schedule: "0 0 1 1 *"},
	}
	inv := idleInventory(now.Add(-200 * testDay))
	inv.Status.LastSeenWorkload = &heimdallv1alpha1.WorkloadRef{Kind: "CronJob", Name: "yearly", Namespace: "batch"}
	c := newClient(t, inv, cj)
	r := scanReconciler(c, &fakeScanner{}, &now)
	r.Staleness = staleness.DefaultConfig()
	r.Staleness.MaxGrace = 1000 * testDay

	reconcileInv(t, r, inv.Name)
	got := getInv(t, c, inv.Name)
	if got.Status.State != heimdallv1alpha1.StateIdle {
		t.Fatalf("200 days after the last run of a yearly CronJob the image is %s, want Idle", got.Status.State)
	}
	if g := got.Status.GraceWindow.Duration; g < 700*testDay {
		t.Errorf("grace = %v, want about two years", g)
	}
}

func TestOverrideAndObservedCadence(t *testing.T) {
	now := clock0
	// Spark-like job, no CronJob: runs every ~100 days, seen by three sightings.
	a := idleInventory(now.Add(-150 * testDay))
	a.Name = "img-cadence"
	for _, d := range []int{400, 300, 150} {
		a.Status.Sightings = append(a.Status.Sightings, metav1.Time{Time: now.Add(-time.Duration(d) * testDay)})
	}
	// Same age, with a "never" override.
	b := idleInventory(now.Add(-900 * testDay))
	b.Name = "img-never"
	b.Spec.ImageDigest = digestB
	b.Status.StaleAfterOverride = "never"
	c := newClient(t, a, b)
	r := scanReconciler(c, &fakeScanner{}, &now)

	reconcileInv(t, r, a.Name)
	reconcileInv(t, r, b.Name)
	if got := getInv(t, c, a.Name); got.Status.State != heimdallv1alpha1.StateIdle {
		t.Errorf("image with ~150d cadence unseen 150d is %s, want Idle (grace 300d)", got.Status.State)
	}
	got := getInv(t, c, b.Name)
	if got.Status.State != heimdallv1alpha1.StateIdle || got.Status.GraceWindow != nil {
		t.Errorf("never override: state=%s grace=%v", got.Status.State, got.Status.GraceWindow)
	}
}

func TestSLABreachWithoutSightingAgesOutButSeenImageDoesNot(t *testing.T) {
	now := clock0
	// Both images are stale (last seen 40d ago) with a fixable CRITICAL older
	// than the 7d SLA. For "unseen" the finding was first detected after the
	// image was last seen; for "seen" the image was running when it appeared.
	unseen := idleInventory(now.Add(-40 * testDay))
	unseen.Name = "img-unseen"
	unseen.Spec.ImageDigest = digestA
	seen := idleInventory(now.Add(-40 * testDay))
	seen.Name = "img-seen"
	seen.Spec.ImageDigest = digestB

	report := func(digest string, firstSeen time.Time) *heimdallv1alpha1.VulnerabilityReport {
		rep := &heimdallv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: reportNameForDigest(digest)}}
		rep.Spec.Findings = []heimdallv1alpha1.Finding{{VulnID: "CVE-1", Severity: "CRITICAL", PackageName: "p", FixedIn: "2", FirstSeen: &metav1.Time{Time: firstSeen}}}
		return rep
	}
	c := newClient(t, unseen, seen,
		report(digestA, now.Add(-20*testDay)), // after lastSeen (-40d)
		report(digestB, now.Add(-45*testDay)), // before lastSeen
	)
	// Rescans keep reporting the same finding (and keep its firstSeen).
	sc := &fakeScanner{findings: []scanner.Finding{{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "p", FixedIn: "2"}}}
	r := scanReconciler(c, sc, &now)
	reconcileInv(t, r, unseen.Name)
	reconcileInv(t, r, seen.Name)

	u := getInv(t, c, unseen.Name)
	s := getInv(t, c, seen.Name)
	if u.Status.Exposure == nil || !u.Status.Exposure.SLABreached {
		t.Fatalf("unseen exposure = %+v", u.Status.Exposure)
	}
	if !isHistorical(u) {
		t.Errorf("breached image that was never seen since the SLA timer started should be historical: %+v", u.Status.Conditions)
	}
	if s.Status.Exposure == nil || !s.Status.Exposure.SLABreached || s.Status.Exposure.SLAStartedAt.After(now.Add(-44*testDay)) {
		t.Fatalf("seen exposure = %+v", s.Status.Exposure)
	}
	if isHistorical(s) {
		t.Errorf("breached image seen after the SLA timer started must stay in the exposure metrics")
	}

	// 90 days after it went stale the seen image ages out too, SLA timer untouched.
	now = now.Add(90 * testDay)
	reconcileInv(t, r, seen.Name)
	s = getInv(t, c, seen.Name)
	if !isHistorical(s) {
		t.Errorf("seen image should age out 90d after going stale")
	}
	if !s.Status.Exposure.SLAStartedAt.Time.Equal(now.Add(-135 * testDay)) {
		t.Errorf("SLA timer moved: %v", s.Status.Exposure.SLAStartedAt)
	}
}

func isHistorical(inv heimdallv1alpha1.ImageInventory) bool {
	for _, c := range inv.Status.Conditions {
		if c.Type == "Historical" {
			return c.Status == metav1.ConditionTrue
		}
	}
	return false
}

func TestLegacyInventoryIsBackfilled(t *testing.T) {
	now := clock0
	// Written by an older operator: no pods, inactive, scanned 5 days ago.
	inv := testInventory(0)
	inv.CreationTimestamp = metav1.Time{Time: now.Add(-100 * testDay)}
	inv.Status.LastScannedAt = &metav1.Time{Time: now.Add(-5 * testDay)}
	inv.Status.ScanResult = heimdallv1alpha1.ScanResultClean
	c := newClient(t, inv)
	r := scanReconciler(c, &fakeScanner{}, &now)

	reconcileInv(t, r, inv.Name)
	got := getInv(t, c, inv.Name)
	if got.Status.State != heimdallv1alpha1.StateIdle {
		t.Errorf("state = %s, want Idle (last scanned 5d ago, inside grace)", got.Status.State)
	}
	if got.Status.FirstSeen == nil || !got.Status.FirstSeen.Time.Equal(inv.CreationTimestamp.Time) {
		t.Errorf("firstSeen = %v, want creation time", got.Status.FirstSeen)
	}
	if got.Status.LastSeen == nil || !got.Status.LastSeen.Time.Equal(now.Add(-5*testDay)) {
		t.Errorf("lastSeen = %v, want last scan time", got.Status.LastSeen)
	}
}

func TestRunningImageRefreshesLastSeen(t *testing.T) {
	now := clock0
	inv := testInventory(1)
	inv.Status.Active = true
	inv.Status.LastSeen = &metav1.Time{Time: now.Add(-2 * testDay)}
	inv.Status.LastScannedAt = &metav1.Time{Time: now}
	c := newClient(t, inv)
	r := scanReconciler(c, &fakeScanner{}, &now)
	reconcileInv(t, r, inv.Name)
	got := getInv(t, c, inv.Name)
	if got.Status.State != heimdallv1alpha1.StateActive || !got.Status.LastSeen.Time.Equal(now) {
		t.Fatalf("state=%s lastSeen=%v", got.Status.State, got.Status.LastSeen)
	}
}

func jobPod(ns, name, uid string, job string, jobUID types.UID) *corev1.Pod {
	pod := testPod(ns, name, uid, map[string]string{"main": digestA})
	yes := true
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: job, UID: jobUID, Controller: &yes}}
	return pod
}

func TestPodReconcilerRecordsSightingsAndTopOwner(t *testing.T) {
	ctx := context.Background()
	yes := true
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "nightly-1", UID: "job-uid",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "nightly", UID: "cj-uid", Controller: &yes}}}}
	pod := jobPod("batch", "nightly-1-abc", "pod-uid", "nightly-1", "job-uid")
	pod.Annotations = map[string]string{staleness.OverrideAnnotation: "90d"}
	c := newClient(t, job, pod)
	now := clock0
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-", Clock: func() time.Time { return now }}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "batch", Name: pod.Name}}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	name := r.inventoryNameForDigest(digestA)
	got := getInv(t, c, name)
	if got.Status.FirstSeen == nil || got.Status.LastSeen == nil || len(got.Status.Sightings) != 1 {
		t.Fatalf("status after first run = %+v", got.Status)
	}
	if w := got.Status.LastSeenWorkload; w == nil || w.Kind != "CronJob" || w.Name != "nightly" {
		t.Errorf("lastSeenWorkload = %+v, want the CronJob", w)
	}
	if got.Status.StaleAfterOverride != "90d" {
		t.Errorf("override = %q", got.Status.StaleAfterOverride)
	}

	// More pod churn inside the same run adds no sighting and, within the
	// throttle window, no lastSeen write.
	now = now.Add(time.Minute)
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	got2 := getInv(t, c, name)
	if len(got2.Status.Sightings) != 1 || !got2.Status.LastSeen.Equal(got.Status.LastSeen) {
		t.Errorf("churn changed sightings/lastSeen: %+v", got2.Status)
	}

	// The pod goes away: the image is stamped as last seen now and goes inactive.
	now = now.Add(10 * time.Minute)
	if err := c.Delete(ctx, pod); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	got3 := getInv(t, c, name)
	if got3.Status.Active || !got3.Status.LastSeen.Time.Equal(now) {
		t.Errorf("after delete: active=%v lastSeen=%v want %v", got3.Status.Active, got3.Status.LastSeen, now)
	}

	// The next night's pod is a new run.
	now = now.Add(24 * time.Hour)
	pod2 := jobPod("batch", "nightly-2-abc", "pod-uid-2", "nightly-1", "job-uid")
	if err := c.Create(ctx, pod2); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: "batch", Name: pod2.Name}}); err != nil {
		t.Fatal(err)
	}
	if got4 := getInv(t, c, name); len(got4.Status.Sightings) != 2 || !got4.Status.FirstSeen.Equal(got.Status.FirstSeen) {
		t.Errorf("second run: sightings=%d firstSeen=%v", len(got4.Status.Sightings), got4.Status.FirstSeen)
	}
}

func TestInventoryStateCollector(t *testing.T) {
	mk := func(name string, st heimdallv1alpha1.InventoryState, historical bool) *heimdallv1alpha1.ImageInventory {
		inv := &heimdallv1alpha1.ImageInventory{ObjectMeta: metav1.ObjectMeta{Name: name}}
		inv.Status.State = st
		if historical {
			inv.Status.Conditions = setHistoricalCondition(nil, true, false)
		}
		return inv
	}
	c := newClient(t,
		mk("a", heimdallv1alpha1.StateActive, false), mk("b", heimdallv1alpha1.StateIdle, false),
		mk("c", heimdallv1alpha1.StateStale, false), mk("d", heimdallv1alpha1.StateStale, true),
		mk("e", "", false),
	)
	col := newInventoryStateCollector(c)
	want := `
# HELP heimdall_images Image inventory records by state (active|idle|stale|historical).
# TYPE heimdall_images gauge
heimdall_images{state="active"} 1
heimdall_images{state="historical"} 1
heimdall_images{state="idle"} 1
heimdall_images{state="stale"} 1
`
	if err := testutil.CollectAndCompare(col, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

func TestResolvedOwnerIsNotReplacedByLessSpecificOne(t *testing.T) {
	ctx := context.Background()
	yes := true
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "yearly-1", UID: "job-uid",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "yearly", UID: "cj-uid", Controller: &yes}}}}
	pod := jobPod("batch", "yearly-1-a", "pod-1", "yearly-1", "job-uid")
	c := newClient(t, job, pod)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	reconcilePod := func(p *corev1.Pod) {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}}); err != nil {
			t.Fatal(err)
		}
	}
	reconcilePod(pod)
	name := r.inventoryNameForDigest(digestA)
	if w := getInv(t, c, name).Status.LastSeenWorkload; w == nil || w.Kind != "CronJob" {
		t.Fatalf("workload = %+v, want the CronJob", w)
	}

	// The Job is garbage collected (TTL) while a retry pod of it still runs: the
	// parent can no longer be read, which must not downgrade the owner to Job.
	if err := c.Delete(ctx, job); err != nil {
		t.Fatal(err)
	}
	pod2 := jobPod("batch", "yearly-1-b", "pod-2", "yearly-1", "job-uid")
	if err := c.Create(ctx, pod2); err != nil {
		t.Fatal(err)
	}
	reconcilePod(pod2)
	if w := getInv(t, c, name).Status.LastSeenWorkload; w == nil || w.Kind != "CronJob" || w.Name != "yearly" {
		t.Fatalf("workload = %+v after the Job was deleted, want the CronJob kept", w)
	}

	// With no earlier record the less specific owner is still better than none.
	other := jobPod("batch", "x-a", "pod-3", "gone", "gone-uid")
	other.Spec.Containers[0].Name = "other"
	other.Status.ContainerStatuses[0].Name = "other"
	other.Status.ContainerStatuses[0].ImageID = "docker.io/library/nginx@" + digestB
	if err := c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	reconcilePod(other)
	if w := getInv(t, c, r.inventoryNameForDigest(digestB)).Status.LastSeenWorkload; w == nil || w.Kind != "Job" {
		t.Fatalf("first sighting workload = %+v, want the Job", w)
	}
}

func TestOverrideDoesNotFlapBetweenPodsSharingADigest(t *testing.T) {
	ctx := context.Background()
	a := jobPod("batch", "a", "uid-a", "j", "j-uid")
	a.Annotations = map[string]string{staleness.OverrideAnnotation: "never"}
	b := jobPod("batch", "b", "uid-b", "j", "j-uid") // same image, no annotation
	c := newClient(t, a, b)
	r := &PodReconciler{Client: c, InventoryNamePrefix: "img-"}
	name := r.inventoryNameForDigest(digestA)
	reconcile := func(p *corev1.Pod) {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}}); err != nil {
			t.Fatal(err)
		}
	}
	// Any order of events within one run ends with the annotated pod's value.
	for _, order := range [][]*corev1.Pod{{a, b, b, a, b}, {b, a, b, b}} {
		if err := c.Delete(ctx, &heimdallv1alpha1.ImageInventory{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil && client.IgnoreNotFound(err) != nil {
			t.Fatal(err)
		}
		for _, p := range order {
			reconcile(p)
		}
		if got := getInv(t, c, name).Status.StaleAfterOverride; got != "never" {
			t.Errorf("override after %d events = %q, want never", len(order), got)
		}
	}
}
