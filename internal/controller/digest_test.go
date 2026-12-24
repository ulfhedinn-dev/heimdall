package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

func TestParseDigestTimeAndNext(t *testing.T) {
	for _, off := range []string{"", "off", " OFF "} {
		if _, _, ok, err := ParseDigestTime(off); ok || err != nil {
			t.Errorf("ParseDigestTime(%q) = ok %v, err %v", off, ok, err)
		}
	}
	if _, _, _, err := ParseDigestTime("8am"); err == nil {
		t.Error("want an error for 8am")
	}
	h, m, ok, err := ParseDigestTime("08:00")
	if !ok || err != nil || h != 8 || m != 0 {
		t.Fatalf("08:00 = %d:%d ok=%v err=%v", h, m, ok, err)
	}

	oslo, err := time.LoadLocation("Europe/Oslo")
	if err != nil {
		t.Skip("no tzdata")
	}
	d := &DigestRunner{Hour: 8, Location: oslo}
	// 06:30 UTC is 07:30 in Oslo (winter): today at 08:00 Oslo.
	got := d.next(time.Date(2026, 12, 24, 6, 30, 0, 0, time.UTC))
	if want := time.Date(2026, 12, 24, 8, 0, 0, 0, oslo); !got.Equal(want) {
		t.Errorf("next = %v, want %v", got, want)
	}
	// Exactly at digest time: the next one is tomorrow (no double send).
	got = d.next(time.Date(2026, 12, 24, 8, 0, 0, 0, oslo))
	if want := time.Date(2026, 12, 25, 8, 0, 0, 0, oslo); !got.Equal(want) {
		t.Errorf("next at digest time = %v, want %v", got, want)
	}
}

func TestImmediateFindings(t *testing.T) {
	fs := []scanner.Finding{
		{VulnID: "A"},
		{VulnID: "R", Assessment: &scanner.Assessment{Status: scanner.AssessmentNotAffected, Applied: true}},
		{VulnID: "S", Assessment: &scanner.Assessment{Status: scanner.AssessmentNotAffected}},
		{VulnID: "U", Assessment: &scanner.Assessment{Status: scanner.AssessmentUnknown}},
	}
	got := immediateFindings(fs, false)
	if len(got) != 2 || got[0].VulnID != "A" || got[1].VulnID != "U" {
		t.Errorf("immediate = %+v", got)
	}
	if len(immediateFindings(fs, true)) != 0 {
		t.Error("a stale image alerts nothing immediately")
	}
}

func digestFixture(now time.Time) []heimdallv1alpha1.Finding {
	ago := func(d time.Duration) *metav1.Time { t := metav1.NewTime(now.Add(-d)); return &t }
	day := 24 * time.Hour
	return []heimdallv1alpha1.Finding{
		{VulnID: "CVE-OVERDUE", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "openssl", Version: "1", FixedIn: "2", FirstSeen: ago(10 * day)},
		{VulnID: "CVE-DUE", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "zlib", Version: "1", FixedIn: "2", FirstSeen: ago(29 * day)},
		{VulnID: "CVE-LATER", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "curl", Version: "1", FixedIn: "2", FirstSeen: ago(day)},
		{VulnID: "CVE-NOFIX", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "libxml2", Version: "1", FirstSeen: ago(40 * day)},
		{VulnID: "CVE-SUG", Severity: heimdallv1alpha1.SeverityHigh, PackageName: "pgjdbc", Version: "1", FirstSeen: ago(2 * time.Hour),
			Assessment: &heimdallv1alpha1.Assessment{Status: heimdallv1alpha1.AssessmentNotAffected, Rule: "r"}},
		{VulnID: "CVE-RET", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "x", Version: "1", FixedIn: "2", FirstSeen: ago(20 * day),
			Assessment: &heimdallv1alpha1.Assessment{Status: heimdallv1alpha1.AssessmentNotAffected, Applied: true, Rule: "r"}},
		{VulnID: "CVE-LOW", Severity: heimdallv1alpha1.SeverityLow, PackageName: "y", Version: "1", FixedIn: "2", FirstSeen: ago(90 * day)},
	}
}

func digestInventory(name, digest string, state heimdallv1alpha1.InventoryState) *heimdallv1alpha1.ImageInventory {
	inv := &heimdallv1alpha1.ImageInventory{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       heimdallv1alpha1.ImageInventorySpec{ImageRef: name + ":1", ImageDigest: digest},
	}
	inv.Status.State = state
	inv.Status.LastSeenWorkload = &heimdallv1alpha1.WorkloadRef{Kind: "Deployment", Namespace: "web", Name: name, UID: name}
	return inv
}

func ids(imgs []alert.DigestImage) []string {
	var out []string
	for _, im := range imgs {
		for _, f := range im.Findings {
			out = append(out, im.Report.ImageRef+"/"+f.VulnID)
		}
	}
	return out
}

func TestDigestBuild(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	const (
		dStale = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		dSup   = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
		dHist  = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	active := digestInventory("app", digestA, heimdallv1alpha1.StateActive)
	stale := digestInventory("old", dStale, heimdallv1alpha1.StateStale)
	sup := digestInventory("sup", dSup, heimdallv1alpha1.StateIdle)
	hist := digestInventory("hist", dHist, heimdallv1alpha1.StateStale)
	hist.Status.Conditions = []metav1.Condition{{Type: "Historical", Status: metav1.ConditionTrue, Reason: "StaleAgedOut", LastTransitionTime: metav1.Now()}}
	staleFindings := []heimdallv1alpha1.Finding{
		{VulnID: "CVE-STALE-NEW", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "a", Version: "1", FixedIn: "2", FirstSeen: &metav1.Time{Time: now.Add(-time.Hour)}},
		{VulnID: "CVE-STALE-OLD", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "b", Version: "1", FixedIn: "2", FirstSeen: &metav1.Time{Time: now.Add(-50 * 24 * time.Hour)}},
	}
	supRep := priorReport(dSup, false, digestFixture(now)...)
	supRep.Spec.SupersededBy = "app:2"
	c := newClient(t, active, stale, sup, hist,
		priorReport(digestA, false, digestFixture(now)...),
		priorReport(dStale, false, staleFindings...),
		supRep,
		priorReport(dHist, false, digestFixture(now)...),
	)
	slack := alert.NewSlackAlerter("http://unused", heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter)
	d := &DigestRunner{Client: c, Slack: slack, Clock: func() time.Time { return now }}
	dg, err := d.Build(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("overdue", ids(dg.Overdue), "app:1/CVE-OVERDUE")
	check("due soon", ids(dg.DueSoon), "app:1/CVE-DUE")
	check("likely not affected", ids(dg.LikelyNotAffected), "app:1/CVE-SUG")
	check("stale", ids(dg.Stale), "old:1/CVE-STALE-NEW")
	// In use: app only (superseded and historical are skipped, stale isn't
	// in use). LOW is below the minimum severity, the retired one doesn't
	// count.
	if dg.OpenFixable != 3 || dg.OpenNoFix != 1 || dg.OpenLikelyNotAffected != 1 || dg.Images != 1 {
		t.Errorf("totals fixable=%d nofix=%d likely=%d images=%d", dg.OpenFixable, dg.OpenNoFix, dg.OpenLikelyNotAffected, dg.Images)
	}
	if first := dg.Overdue[0].Target.FirstSeen["CVE-OVERDUE|openssl"]; !first.Equal(now.Add(-10 * 24 * time.Hour)) {
		t.Errorf("SLA start not passed to the formatter: %v", first)
	}
}

func TestDigestSendPostsOrSkips(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
	}))
	defer srv.Close()
	slack := alert.NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter)
	slack.SLACritical, slack.SLAHigh = 7*24*time.Hour, 30*24*time.Hour
	slack.UIBaseURL = "https://heimdall.example.com"
	slack.Now = func() time.Time { return now }

	// Nothing to act on: no message.
	quiet := newClient(t, digestInventory("app", digestA, heimdallv1alpha1.StateActive), priorReport(digestA, false))
	if sent, err := (&DigestRunner{Client: quiet, Slack: slack, Clock: func() time.Time { return now }}).Send(ctx, now.Add(-24*time.Hour)); sent || err != nil {
		t.Fatalf("empty digest: sent=%v err=%v", sent, err)
	}

	c := newClient(t, digestInventory("app", digestA, heimdallv1alpha1.StateActive), priorReport(digestA, false, digestFixture(now)...))
	sent, err := (&DigestRunner{Client: c, Slack: slack, Clock: func() time.Time { return now }}).Send(ctx, now.Add(-24*time.Hour))
	if !sent || err != nil {
		t.Fatalf("sent=%v err=%v", sent, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("posts = %d", len(bodies))
	}
	var p struct {
		Text   string `json:"text"`
		Blocks []struct {
			Text *struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &p); err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, b := range p.Blocks {
		if b.Text != nil {
			all = append(all, b.Text.Text)
		}
	}
	msg := p.Text + "\n" + strings.Join(all, "\n")
	for _, want := range []string{
		"1 overdue, 1 due soon, 1 likely not affected",
		"*Overdue*", "CVE-OVERDUE", "*Overdue by 3 days*",
		"*Due soon*", "CVE-DUE", "Fix by Dec 25",
		"*New, likely not affected* in the last day", "CVE-SUG likely not affected",
		"Open on images in use: 3 fixable, 1 no fix yet, 1 likely not affected, across 1 image.",
		"Deployment `web/app`",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("digest missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "CVE-LATER") || strings.Contains(msg, "CVE-RET") || strings.Contains(msg, "CVE-LOW") {
		t.Errorf("digest lists findings that need no action yet:\n%s", msg)
	}
}

// Review of #55, finding 1: findings first stored while the image is Stale
// are announced once it is in use again, and only then.
func TestStaleFindingsAnnouncedWhenBackInUse(t *testing.T) {
	ctx := context.Background()
	inv := testInventory(1)
	c := newClient(t, inv)
	r := &ImageScanReconciler{Client: c, Scheme: c.Scheme(), Alerter: &recordingAlerter{}}
	scan := func(stale bool, ids ...string) []string {
		t.Helper()
		rep := &scanner.Report{ImageRef: inv.Spec.ImageRef, ImageDigest: digestA, GeneratedAt: time.Now()}
		for _, id := range ids {
			rep.Findings = append(rep.Findings, scanner.Finding{VulnID: id, Severity: scanner.SeverityCritical, PackageName: "openssl", FixedIn: "2"})
		}
		got, _, err := r.upsertReport(ctx, inv, rep, stale)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range got {
			out = append(out, f.VulnID)
		}
		return out
	}
	annotation := func() string {
		t.Helper()
		var rep heimdallv1alpha1.VulnerabilityReport
		if err := c.Get(ctx, client.ObjectKey{Name: reportNameForDigest(digestA)}, &rep); err != nil {
			t.Fatal(err)
		}
		return rep.Annotations[staleDeferredAnnotation]
	}

	if got := scan(true, "CVE-1"); len(got) != 0 {
		t.Fatalf("stale scan announced %v", got)
	}
	if got := scan(true, "CVE-1", "CVE-2"); len(got) != 0 {
		t.Fatalf("stale rescan announced %v", got)
	}
	if a := annotation(); a != "CVE-1|openssl\nCVE-2|openssl" {
		t.Fatalf("deferred = %q", a)
	}
	if got := scan(false, "CVE-1", "CVE-2"); strings.Join(got, ",") != "CVE-1,CVE-2" {
		t.Fatalf("back in use announced %v, want CVE-1,CVE-2", got)
	}
	if a := annotation(); a != "" {
		t.Fatalf("deferred list not cleared: %q", a)
	}
	// Delivered (pending cleared by the sync path): nothing new afterwards.
	if err := r.clearAlertPending(ctx, inv); err != nil {
		t.Fatal(err)
	}
	if got := scan(false, "CVE-1", "CVE-2"); len(got) != 0 {
		t.Fatalf("rescan announced %v", got)
	}
}

func TestDeferredSetOverflow(t *testing.T) {
	d := parseDeferred("")
	for i := 0; i <= maxDeferredKeys; i++ {
		d.add(fmt.Sprintf("CVE-%d|p", i))
	}
	if d.String() != "*" {
		t.Fatal("an overlong list must become *")
	}
	all := parseDeferred("*")
	if !all.has("anything") || !all.any() {
		t.Error("* must match every key")
	}
	if parseDeferred("").any() {
		t.Error("empty set")
	}
}

type digestHook struct {
	mu     sync.Mutex
	posts  int
	failN  int // fail this many posts first
	posted chan struct{}
}

func (h *digestHook) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.mu.Lock()
	h.posts++
	fail := h.failN > 0
	if fail {
		h.failN--
	}
	h.mu.Unlock()
	if fail {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	select {
	case h.posted <- struct{}{}:
	default:
	}
}

func (h *digestHook) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.posts
}

func digestRunnerFixture(t *testing.T, now *time.Time, hook *digestHook) (*DigestRunner, client.Client) {
	t.Helper()
	srv := httptest.NewServer(hook)
	t.Cleanup(srv.Close)
	slack := alert.NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter)
	c := newClient(t, digestInventory("app", digestA, heimdallv1alpha1.StateActive), priorReport(digestA, false, digestFixture(*now)...))
	d := &DigestRunner{
		Client: c, Slack: slack, Hour: 8,
		State: c, StateNamespace: "heimdall",
		RetryAfter: 10 * time.Millisecond,
		Clock:      func() time.Time { return *now },
	}
	return d, c
}

// Review of #55, findings 3 and 4: the last send is persisted, a missed
// digest is caught up, and a restart or leader change doesn't send twice.
func TestDigestRunnerCatchesUpOnceAndPersists(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC) // today's 08:00 has passed
	hook := &digestHook{posted: make(chan struct{}, 4)}
	d, c := digestRunnerFixture(t, &now, hook)

	// Sent yesterday at 08:00, then the operator was down at 08:00 today.
	d.saveLastSent(context.Background(), time.Date(2026, 12, 23, 8, 0, 1, 0, time.UTC))
	d.lastSentMem = time.Time{}
	if got := d.lastSent(context.Background()); !got.Equal(time.Date(2026, 12, 23, 8, 0, 1, 0, time.UTC)) {
		t.Fatalf("lastSent from the Lease = %v", got)
	}

	run := func(d *DigestRunner) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = d.Start(ctx); close(done) }()
		time.Sleep(150 * time.Millisecond)
		cancel()
		<-done
	}
	run(d)
	if n := hook.count(); n != 1 {
		t.Fatalf("catch-up posts = %d, want 1", n)
	}

	// A new process (restart or new leader) reads the Lease: no second send.
	d2 := &DigestRunner{Client: c, Slack: d.Slack, Hour: 8, State: c, StateNamespace: "heimdall", Clock: d.Clock}
	run(d2)
	if n := hook.count(); n != 1 {
		t.Fatalf("posts after restart = %d, want still 1", n)
	}
	var lease coordinationv1.Lease
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "heimdall", Name: DefaultDigestStateName}, &lease); err != nil || lease.Spec.RenewTime == nil || !lease.Spec.RenewTime.Equal(&metav1.MicroTime{Time: now}) {
		t.Fatalf("lease = %+v err=%v", lease.Spec, err)
	}
}

func TestDigestRunnerFirstRunDoesNotCatchUp(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	hook := &digestHook{posted: make(chan struct{}, 1)}
	d, _ := digestRunnerFixture(t, &now, hook)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Start(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if n := hook.count(); n != 0 {
		t.Fatalf("first run posted %d, want 0 (wait for the next 08:00)", n)
	}
}

func TestDigestRunnerRetriesOnce(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	due := now

	hook := &digestHook{failN: 1, posted: make(chan struct{}, 1)}
	d, _ := digestRunnerFixture(t, &now, hook)
	if err := d.runOnce(ctx, due, time.Time{}); err != nil {
		t.Fatalf("runOnce after one failure: %v", err)
	}
	if hook.count() != 2 || !d.lastSent(ctx).Equal(now) {
		t.Fatalf("posts=%d lastSent=%v", hook.count(), d.lastSent(ctx))
	}

	hook2 := &digestHook{failN: 2, posted: make(chan struct{}, 1)}
	d2, _ := digestRunnerFixture(t, &now, hook2)
	if err := d2.runOnce(ctx, due, time.Time{}); err == nil {
		t.Fatal("want an error after two failures")
	}
	if hook2.count() != 2 || !d2.lastSent(ctx).IsZero() {
		t.Fatalf("posts=%d lastSent=%v: a failed digest must not be recorded as sent", hook2.count(), d2.lastSent(ctx))
	}
}

// Review of #55, finding 2: a likely-not-affected finding is only in its own
// section, never in overdue or due soon.
func TestDigestSuggestedNotListedAsOverdue(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	old := metav1.NewTime(now.Add(-20 * 24 * time.Hour))
	fresh := metav1.NewTime(now.Add(-time.Hour))
	sug := &heimdallv1alpha1.Assessment{Status: heimdallv1alpha1.AssessmentNotAffected, Rule: "r"}
	c := newClient(t, digestInventory("app", digestA, heimdallv1alpha1.StateActive), priorReport(digestA, false,
		heimdallv1alpha1.Finding{VulnID: "CVE-OLD-SUG", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "a", Version: "1", FixedIn: "2", FirstSeen: &old, Assessment: sug},
		heimdallv1alpha1.Finding{VulnID: "CVE-NEW-SUG", Severity: heimdallv1alpha1.SeverityCritical, PackageName: "b", Version: "1", FixedIn: "2", FirstSeen: &fresh, Assessment: sug},
	))
	slack := alert.NewSlackAlerter("http://unused", heimdallv1alpha1.SeverityHigh).(*alert.SlackAlerter)
	dg, err := (&DigestRunner{Client: c, Slack: slack, Clock: func() time.Time { return now }}).Build(context.Background(), now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(dg.Overdue) != 0 || len(dg.DueSoon) != 0 {
		t.Errorf("suggested findings in overdue/due: %v %v", ids(dg.Overdue), ids(dg.DueSoon))
	}
	if got := ids(dg.LikelyNotAffected); strings.Join(got, ",") != "app:1/CVE-NEW-SUG" {
		t.Errorf("likely not affected = %v", got)
	}
	if dg.OpenLikelyNotAffected != 2 || dg.OpenFixable != 0 {
		t.Errorf("totals likely=%d fixable=%d", dg.OpenLikelyNotAffected, dg.OpenFixable)
	}
}
