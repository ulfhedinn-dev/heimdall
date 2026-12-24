package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

func reportFor(ref, digest string, findings ...scanner.Finding) *scanner.Report {
	r := testReport(findings...)
	r.ImageRef, r.ImageDigest = ref, digest
	return r
}

type deliveries struct {
	mu        sync.Mutex
	delivered [][]string
	failed    [][]string
	done      chan struct{}
}

func (d *deliveries) attach(b *Batcher) {
	d.done = make(chan struct{}, 10)
	b.OnDelivered = func(_ context.Context, dl []Delivery) {
		var ds []string
		for _, x := range dl {
			ds = append(ds, x.Digest)
		}
		d.mu.Lock()
		d.delivered = append(d.delivered, ds)
		d.mu.Unlock()
		d.done <- struct{}{}
	}
	b.OnFailed = func(_ error, ds []string) {
		d.mu.Lock()
		d.failed = append(d.failed, ds)
		d.mu.Unlock()
	}
}

func newTestBatcher(t *testing.T, hook *webhook) (*Batcher, *deliveries) {
	t.Helper()
	srv := httptest.NewServer(hook)
	t.Cleanup(srv.Close)
	b := NewBatcher(NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh).(*SlackAlerter))
	d := &deliveries{}
	d.attach(b)
	return b, d
}

var (
	opensslCrit = scanner.Finding{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl", Version: "3.0.1", FixedIn: "3.0.2"}
	zlibHigh    = scanner.Finding{VulnID: "CVE-2", Severity: scanner.SeverityHigh, PackageName: "zlib", Version: "1.2"}
)

func TestBatcherSendsOneMessageForManyImages(t *testing.T) {
	hook := &webhook{}
	b, d := newTestBatcher(t, hook)
	ctx := context.Background()
	for _, r := range []*scanner.Report{
		reportFor("web:1", "sha256:a", opensslCrit),
		reportFor("api:2", "sha256:b", opensslCrit, zlibHigh),
	} {
		if q, err := b.Enqueue(ctx, r, Target{}); err != nil || !q {
			t.Fatalf("Enqueue = %v, %v", q, err)
		}
	}
	if !b.Queued("sha256:a") || !b.Queued("sha256:b") || len(hook.payloads) != 0 {
		t.Fatal("nothing must be sent before the flush")
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 1 {
		t.Fatalf("payloads = %d, want 1", len(hook.payloads))
	}
	msg := messageText(hook.payloads[0])
	if !strings.Contains(msg, "3 new findings in 2 images") {
		t.Errorf("header: %q", msg)
	}
	// The same fix in two images is one group naming both.
	if strings.Count(msg, "*Bump `openssl` 3.0.1 → 3.0.2*") != 1 || !strings.Contains(msg, "in api:2, web:1") {
		t.Errorf("fix group: %q", msg)
	}
	if len(d.delivered) != 1 || strings.Join(d.delivered[0], ",") != "sha256:a,sha256:b" {
		t.Errorf("delivered = %v", d.delivered)
	}
	if b.Queued("sha256:a") || b.Queued("sha256:b") {
		t.Error("delivered items must leave the queue")
	}

	// Already announced: not queued again.
	if q, _ := b.Enqueue(ctx, reportFor("web:1", "sha256:a", opensslCrit), Target{}); q {
		t.Error("an announced finding was queued again")
	}
}

func TestBatcherRetriesFailedPost(t *testing.T) {
	hook := &webhook{status: http.StatusInternalServerError}
	b, d := newTestBatcher(t, hook)
	ctx := context.Background()
	_, _ = b.Enqueue(ctx, reportFor("web:1", "sha256:a", opensslCrit), Target{})
	before := time.Now()
	if err := b.Flush(ctx); err == nil {
		t.Fatal("expected an error")
	}
	if len(d.failed) != 1 || len(d.delivered) != 0 || !b.Queued("sha256:a") {
		t.Fatalf("failed=%v delivered=%v queued=%v", d.failed, d.delivered, b.Queued("sha256:a"))
	}
	b.mu.Lock()
	due := b.dueAt()
	b.mu.Unlock()
	if due.Before(before.Add(batchMinBackoff)) {
		t.Errorf("retry due %v, want backoff of at least %v", due, batchMinBackoff)
	}

	hook.mu.Lock()
	hook.status = 0
	hook.mu.Unlock()
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(d.delivered) != 1 || b.Queued("sha256:a") {
		t.Fatalf("delivered=%v", d.delivered)
	}
	b.mu.Lock()
	failures := b.failures
	b.mu.Unlock()
	if failures != 0 {
		t.Errorf("failures not reset: %d", failures)
	}
}

func TestBatcherWithdrawsSupersededAlert(t *testing.T) {
	hook := &webhook{}
	b, d := newTestBatcher(t, hook)
	ctx := context.Background()
	_, _ = b.Enqueue(ctx, reportFor("web:1", "sha256:a", opensslCrit), Target{})
	// A newer scan of the digest has nothing to announce (e.g. a verdict
	// retired the finding): the queued alert is dropped.
	if q, _ := b.Enqueue(ctx, reportFor("web:1", "sha256:a"), Target{}); q || b.Queued("sha256:a") {
		t.Fatal("empty enqueue must withdraw the queued alert")
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 0 || len(d.delivered) != 0 {
		t.Fatalf("payloads=%d delivered=%v", len(hook.payloads), d.delivered)
	}
}

func TestBatcherFlushesAfterQuietWindow(t *testing.T) {
	hook := &webhook{}
	b, d := newTestBatcher(t, hook)
	b.Quiet, b.MaxWait = 30*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { _ = b.Start(ctx); close(stopped) }()

	_, _ = b.Enqueue(ctx, reportFor("web:1", "sha256:a", opensslCrit), Target{})
	time.Sleep(10 * time.Millisecond)
	_, _ = b.Enqueue(ctx, reportFor("api:1", "sha256:b", zlibHigh), Target{})
	select {
	case <-d.done:
	case <-time.After(2 * time.Second):
		t.Fatal("batch was not flushed")
	}
	hook.mu.Lock()
	n := len(hook.payloads)
	hook.mu.Unlock()
	if n != 1 {
		t.Errorf("payloads = %d, want 1 batched message", n)
	}

	// Queued at shutdown: delivered on the way out.
	_, _ = b.Enqueue(ctx, reportFor("db:1", "sha256:c", zlibHigh), Target{})
	cancel()
	<-stopped
	if b.Queued("sha256:c") {
		t.Error("queued alert not flushed on shutdown")
	}
}

func TestBatcherMaxWaitBoundsTheDelay(t *testing.T) {
	b := &Batcher{Slack: &SlackAlerter{}, Quiet: time.Minute, MaxWait: 3 * time.Minute}
	b.init()
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	b.queue["a"] = batchItem{}
	b.first, b.last = t0, t0.Add(150*time.Second)
	if got := b.dueAt(); !got.Equal(t0.Add(3 * time.Minute)) {
		t.Errorf("dueAt = %v, want first+MaxWait", got)
	}
	b.last = t0
	if got := b.dueAt(); !got.Equal(t0.Add(time.Minute)) {
		t.Errorf("dueAt = %v, want last+Quiet", got)
	}
	if got := backoff(3); got != 4*time.Minute {
		t.Errorf("backoff(3) = %v", got)
	}
	if got := backoff(20); got != batchMaxBackoff {
		t.Errorf("backoff(20) = %v", got)
	}
}

func TestBuildBatchPayloadNamesWorkloadsAndCapsImages(t *testing.T) {
	var items []batchItem
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		items = append(items, batchItem{
			report:   reportFor("img-"+name+":1", "sha256:"+name, opensslCrit),
			findings: []scanner.Finding{opensslCrit},
			target:   Target{Workloads: []Workload{{Kind: "Deployment", Namespace: "ns", Name: name}}},
		})
		if i == 0 {
			items[0].target.State = "Idle"
		}
	}
	p := buildBatchPayload(items, format{UIBaseURL: "https://heimdall.example.com"})
	msg := messageText(p)
	if !strings.Contains(msg, "Deployment `ns/a` (<https://heimdall.example.com/images/sha256:a|img-a:1>) · Idle") {
		t.Errorf("image label: %q", msg)
	}
	if !strings.Contains(msg, "and 2 more images") {
		t.Errorf("image cap: %q", msg)
	}
	if !strings.Contains(msg, "<https://heimdall.example.com/vulnerabilities|Open vulnerabilities in Heimdall>") {
		t.Errorf("UI link: %q", msg)
	}
	// A CVE in several images is listed once.
	if strings.Count(msg, "CVE-1 (CRITICAL)") != 1 {
		t.Errorf("CVE repeated: %q", msg)
	}

	// Likely-not-affected is only marked when it holds in every image.
	sug := opensslCrit
	sug.Assessment = &scanner.Assessment{Status: scanner.AssessmentNotAffected, Rule: "r"}
	mixed := []batchItem{
		{report: reportFor("x:1", "sha256:x", sug), findings: []scanner.Finding{sug}},
		{report: reportFor("y:1", "sha256:y", opensslCrit), findings: []scanner.Finding{opensslCrit}},
	}
	if strings.Contains(messageText(buildBatchPayload(mixed, format{})), "likely not affected") {
		t.Error("suggestion shown although one image is affected")
	}
}
