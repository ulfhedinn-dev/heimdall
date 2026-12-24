package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

const nginxRepo = "docker.io/library/nginx"

func repoInventory(name, digest string, owner *heimdallv1alpha1.WorkloadRef, ns string) *heimdallv1alpha1.ImageInventory {
	inv := &heimdallv1alpha1.ImageInventory{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"heimdall.ulfhedinn.dev/image-repo": safeRepoLabel(nginxRepo)}},
		Spec: heimdallv1alpha1.ImageInventorySpec{
			ImageRef: "nginx:1.27", ImageDigest: digest, ImageRepository: nginxRepo,
			Pods: []heimdallv1alpha1.PodRef{{Namespace: ns, Name: name + "-pod", UID: name, ContainerName: "c"}},
		},
	}
	inv.Status.LastSeenWorkload = owner
	return inv
}

func priorReport(digest string, pending bool, findings ...heimdallv1alpha1.Finding) *heimdallv1alpha1.VulnerabilityReport {
	r := &heimdallv1alpha1.VulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Name: reportNameForDigest(digest)},
		Spec:       heimdallv1alpha1.VulnerabilityReportSpec{ImageDigest: digest, Findings: findings},
	}
	if pending {
		r.Annotations = map[string]string{alertPendingAnnotation: "true"}
	}
	return r
}

func alertedIDs(al *recordingAlerter) []string {
	al.mu.Lock()
	defer al.mu.Unlock()
	var ids []string
	for _, r := range al.reports {
		for _, f := range r.Findings {
			ids = append(ids, f.VulnID)
		}
	}
	sort.Strings(ids)
	return ids
}

func TestUpgradeCarriesOverAnnouncedFindings(t *testing.T) {
	old := metav1.NewTime(time.Now().Add(-20 * 24 * time.Hour).Truncate(time.Second))
	deploy := &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "web", Name: "api", UID: "d1"}
	otherDeploy := &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "web", Name: "other", UID: "d2"}
	retired := &heimdallv1alpha1.Assessment{Status: heimdallv1alpha1.AssessmentNotAffected, Applied: true, Rule: "r"}
	prevFindings := []heimdallv1alpha1.Finding{
		{VulnID: "CVE-1", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "openssl", FixedIn: "3.0.2", FirstSeen: &old},
		{VulnID: "CVE-R", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "zlib", FirstSeen: &old, Assessment: retired},
	}
	scanned := []scanner.Finding{
		{VulnID: "CVE-1", Severity: scanner.SeverityHigh, PackageName: "openssl", FixedIn: "3.0.2"},
		{VulnID: "CVE-R", Severity: scanner.SeverityHigh, PackageName: "zlib"},
		{VulnID: "CVE-3", Severity: scanner.SeverityCritical, PackageName: "libxml2"},
	}

	cases := []struct {
		name        string
		prevOwner   *heimdallv1alpha1.WorkloadRef
		newOwner    *heimdallv1alpha1.WorkloadRef
		prevNS      string
		prevPending bool
		want        []string
		carried     bool
	}{
		// Same Deployment after a rollout: CVE-1 was announced for the old
		// digest and is not announced again. CVE-R was retired there, so it
		// was never announced.
		{name: "same workload", prevOwner: deploy, newOwner: deploy, prevNS: "web", want: []string{"CVE-3", "CVE-R"}, carried: true},
		{name: "different workload in the same namespace", prevOwner: otherDeploy, newOwner: deploy, prevNS: "web", want: []string{"CVE-1", "CVE-3", "CVE-R"}},
		{name: "no known owner, shared namespace", prevNS: "web", want: []string{"CVE-3", "CVE-R"}, carried: true},
		{name: "no known owner, other namespace", prevNS: "batch", want: []string{"CVE-1", "CVE-3", "CVE-R"}},
		{name: "predecessor alert never delivered", prevOwner: deploy, newOwner: deploy, prevNS: "web", prevPending: true, want: []string{"CVE-1", "CVE-3", "CVE-R"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			prev := repoInventory("img-old", digestA, tc.prevOwner, tc.prevNS)
			cur := repoInventory("img-new", digestB, tc.newOwner, "web")
			c := newClient(t, prev, cur, priorReport(digestA, tc.prevPending, prevFindings...))
			al := &recordingAlerter{}
			r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: &fakeScanner{findings: scanned}, Alerter: al, Interval: time.Hour}
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: cur.Name}}); err != nil {
				t.Fatal(err)
			}
			got := alertedIDs(al)
			if len(got) != len(tc.want) {
				t.Fatalf("alerted %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("alerted %v, want %v", got, tc.want)
				}
			}

			var report heimdallv1alpha1.VulnerabilityReport
			if err := c.Get(ctx, types.NamespacedName{Name: reportNameForDigest(digestB)}, &report); err != nil {
				t.Fatal(err)
			}
			for _, f := range report.Spec.Findings {
				if f.VulnID != "CVE-1" {
					continue
				}
				// A carried finding keeps its SLA start; otherwise it starts now.
				if keeps := f.FirstSeen != nil && f.FirstSeen.Equal(&old); keeps != tc.carried {
					t.Errorf("CVE-1 firstSeen = %v, carried = %v", f.FirstSeen, tc.carried)
				}
			}
			if tc.carried {
				al.mu.Lock()
				first := al.targets[0].FirstSeen["CVE-1|openssl"]
				al.mu.Unlock()
				if !first.Equal(old.Time) {
					t.Errorf("alert target firstSeen for CVE-1 = %v, want %v", first, old.Time)
				}
			}

			// A rescan of the new digest still announces nothing old.
			al.mu.Lock()
			al.reports = nil
			al.mu.Unlock()
			r.Clock = func() time.Time { return time.Now().Add(2 * time.Hour) }
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: cur.Name}}); err != nil {
				t.Fatal(err)
			}
			if got := alertedIDs(al); len(got) != 0 {
				t.Errorf("rescan alerted %v", got)
			}
		})
	}
}

func TestPriorFindingsKeepsEarliestFirstSeen(t *testing.T) {
	early := metav1.NewTime(time.Now().Add(-40 * 24 * time.Hour).Truncate(time.Second))
	late := metav1.NewTime(time.Now().Add(-5 * 24 * time.Hour).Truncate(time.Second))
	f := func(ts *metav1.Time) heimdallv1alpha1.Finding {
		return heimdallv1alpha1.Finding{VulnID: "CVE-1", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "openssl", FirstSeen: ts}
	}
	const digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	cur := repoInventory("img-cur", digestC, nil, "web")
	c := newClient(t,
		repoInventory("img-a", digestA, nil, "web"), priorReport(digestA, false, f(&late)),
		repoInventory("img-b", digestB, nil, "web"), priorReport(digestB, false, f(nil), f(&early)),
		cur,
	)
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme()}
	prior := r.priorFindings(context.Background(), cur)
	if got := prior["CVE-1|openssl"]; got == nil || !got.Equal(&early) {
		t.Errorf("prior = %v, want %v", got, early)
	}
	cur.Spec.ImageRepository = ""
	if prior := r.priorFindings(context.Background(), cur); prior != nil {
		t.Errorf("no repository: prior = %v", prior)
	}
}

// A Slack outage during an upgrade must not turn the retry into a re-alert
// of the carried findings. A finding retired on the new digest whose verdict
// is later withdrawn is still announced again.
func TestUpgradeCarryOverSurvivesAlertRetry(t *testing.T) {
	ctx := context.Background()
	old := metav1.NewTime(time.Now().Add(-20 * 24 * time.Hour).Truncate(time.Second))
	deploy := &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "web", Name: "api", UID: "d1"}
	prev := repoInventory("img-old", digestA, deploy, "web")
	cur := repoInventory("img-new", digestB, deploy, "web")
	c := newClient(t, prev, cur, priorReport(digestA, false,
		heimdallv1alpha1.Finding{VulnID: "CVE-1", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "openssl", FirstSeen: &old},
		heimdallv1alpha1.Finding{VulnID: "CVE-2", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "zlib", FirstSeen: &old},
	))
	sc := &fakeScanner{findings: []scanner.Finding{
		{VulnID: "CVE-1", Severity: scanner.SeverityHigh, PackageName: "openssl"},
		{VulnID: "CVE-2", Severity: scanner.SeverityHigh, PackageName: "zlib"},
		{VulnID: "CVE-3", Severity: scanner.SeverityCritical, PackageName: "libxml2"},
	}}
	as := &fakeAssessor{verdicts: map[string]scanner.Assessment{}}
	al := &flakyAlerter{fail: true}
	now := time.Now()
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: sc, Assessor: as, Alerter: al, Interval: time.Hour, Clock: func() time.Time { return now }}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: cur.Name}}
	reconcile := func() {
		t.Helper()
		now = now.Add(2 * time.Hour) // past the scan interval and any backoff
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	last := func() []string {
		al.mu.Lock()
		defer al.mu.Unlock()
		if len(al.reports) == 0 {
			return nil
		}
		var ids []string
		for _, f := range al.reports[len(al.reports)-1].Findings {
			ids = append(ids, f.VulnID)
		}
		sort.Strings(ids)
		return ids
	}

	// CVE-2 is retired on the new digest from the start.
	as.verdicts["CVE-2"] = scanner.Assessment{Status: scanner.AssessmentNotAffected, Applied: true, Rule: "r"}
	reconcile() // Slack down: only CVE-3 was attempted
	if got := last(); len(got) != 1 || got[0] != "CVE-3" {
		t.Fatalf("first attempt = %v, want [CVE-3]", got)
	}
	al.mu.Lock()
	al.fail = false
	al.mu.Unlock()
	reconcile() // retry: still only CVE-3
	if got := last(); len(got) != 1 || got[0] != "CVE-3" {
		t.Fatalf("retry = %v, want [CVE-3]", got)
	}

	// Withdrawing CVE-2's verdict on the new digest announces it, even
	// though the old digest announced it.
	delete(as.verdicts, "CVE-2")
	reconcile()
	if got := last(); len(got) != 1 || got[0] != "CVE-2" {
		t.Fatalf("after withdrawn verdict = %v, want [CVE-2]", got)
	}
	reconcile()
	al.mu.Lock()
	n := len(al.reports)
	al.mu.Unlock()
	if n != 3 {
		t.Fatalf("alerts = %d, want 3 (failed, retry, withdrawn verdict)", n)
	}
}

// With a batching alerter the report stays alert-pending until the batch is
// delivered, the reconciler doesn't rescan to retry while it is queued, and
// delivery clears the marker.
func TestBatchedAlertClearsPendingOnDelivery(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		posts++
		mu.Unlock()
	}))
	defer srv.Close()

	inv := testInventory(1)
	c := newClient(t, inv)
	sc := &fakeScanner{findings: []scanner.Finding{{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl"}}}
	b := alert.NewBatcher(alert.NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter))
	now := time.Now()
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: sc, Alerter: b, Interval: time.Hour, Clock: func() time.Time { return now }}
	b.OnDelivered = r.MarkDelivered
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: inv.Name}}

	pending := func() bool {
		t.Helper()
		var rep heimdallv1alpha1.VulnerabilityReport
		if err := c.Get(ctx, types.NamespacedName{Name: reportNameForDigest(digestA)}, &rep); err != nil {
			t.Fatal(err)
		}
		return rep.Annotations[alertPendingAnnotation] == "true"
	}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if !pending() || !b.Queued(digestA) {
		t.Fatalf("pending=%v queued=%v, want both", pending(), b.Queued(digestA))
	}
	// Queued: a reconcile before the scan interval doesn't rescan.
	now = now.Add(5 * time.Minute)
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if sc.calls != 1 {
		t.Fatalf("rescanned while queued: calls=%d", sc.calls)
	}

	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n := posts
	mu.Unlock()
	if n != 1 || pending() || b.Queued(digestA) {
		t.Fatalf("posts=%d pending=%v queued=%v", n, pending(), b.Queued(digestA))
	}

	// Next interval: the same finding is not queued again, and no marker
	// is left behind.
	now = now.Add(2 * time.Hour)
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if sc.calls != 2 || pending() || b.Queued(digestA) {
		t.Fatalf("calls=%d pending=%v queued=%v", sc.calls, pending(), b.Queued(digestA))
	}
}

// Review of #54, finding 1: delivery of an older batch must not clear the
// pending marker that a newer scan of the same digest set in the meantime.
func TestBatchedDeliveryKeepsNewerScansMarker(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	inv := testInventory(1)
	c := newClient(t, inv)
	sc := &fakeScanner{findings: []scanner.Finding{{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl"}}}
	b := alert.NewBatcher(alert.NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter))
	now := time.Now()
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Scanner: sc, Alerter: b, Interval: time.Hour, Clock: func() time.Time { return now }}
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: inv.Name}}
	pending := func() bool {
		t.Helper()
		var rep heimdallv1alpha1.VulnerabilityReport
		if err := c.Get(ctx, types.NamespacedName{Name: reportNameForDigest(digestA)}, &rep); err != nil {
			t.Fatal(err)
		}
		return rep.Annotations[alertPendingAnnotation] == "true"
	}

	raced := false
	b.OnDelivered = func(ctx context.Context, dl []alert.Delivery) {
		if !raced {
			// The gap between the batcher dropping the item and clearing
			// the marker: a rescan finds a new CVE and queues it.
			raced = true
			now = now.Add(2 * time.Hour)
			sc.findings = append(sc.findings, scanner.Finding{VulnID: "CVE-2", Severity: scanner.SeverityHigh, PackageName: "zlib"})
			time.Sleep(time.Millisecond) // a distinct scan time
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
		}
		r.MarkDelivered(ctx, dl)
	}

	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if !pending() || !b.Queued(digestA) {
		t.Fatalf("newer scan's marker cleared: pending=%v queued=%v", pending(), b.Queued(digestA))
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if pending() || b.Queued(digestA) {
		t.Fatalf("after delivering the newer scan: pending=%v queued=%v", pending(), b.Queued(digestA))
	}
}
