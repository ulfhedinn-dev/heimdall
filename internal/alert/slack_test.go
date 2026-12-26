package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

type webhook struct {
	mu       sync.Mutex
	payloads []slackPayload
	status   int
}

func (w *webhook) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var p slackPayload
	_ = json.Unmarshal(body, &p)
	w.mu.Lock()
	w.payloads = append(w.payloads, p)
	w.mu.Unlock()
	if w.status != 0 {
		rw.WriteHeader(w.status)
	}
}

// messageText joins the fallback text and every block's text, which is what
// a reader sees.
func messageText(p slackPayload) string {
	parts := []string{p.Text}
	for _, b := range p.Blocks {
		if b.Text != nil {
			parts = append(parts, b.Text.Text)
		}
		for _, e := range b.Elements {
			parts = append(parts, e.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func testReport(findings ...scanner.Finding) *scanner.Report {
	return &scanner.Report{
		ImageRef:       "nginx:1.27",
		ImageDigest:    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Scanner:        "trivy",
		ScannerVersion: "v0.76.2",
		GeneratedAt:    time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC),
		Findings:       findings,
	}
}

func TestNewSlackAlerterNoopWithoutURL(t *testing.T) {
	if _, ok := NewSlackAlerter("", heimdallv1alpha1.SeverityHigh).(Noop); !ok {
		t.Fatal("expected Noop alerter for empty URL")
	}
	if err := (Noop{}).Notify(context.Background(), testReport(), Target{}); err != nil {
		t.Fatal(err)
	}
}

func TestNotifyFiltersAndDeduplicates(t *testing.T) {
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	a := NewSlackAlerter(srv.URL, "")
	rep := testReport(
		scanner.Finding{VulnID: "CVE-LOW", Severity: scanner.SeverityLow},
		scanner.Finding{VulnID: "CVE-HIGH", Severity: scanner.SeverityHigh, PackageName: "zlib", Version: "1.2"},
		scanner.Finding{VulnID: "CVE-CRIT", Severity: scanner.SeverityCritical, PackageName: "openssl", Version: "3.0.1", FixedIn: "3.0.2"},
	)
	if err := a.Notify(context.Background(), rep, Target{}); err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 1 {
		t.Fatalf("payloads = %d, want 1", len(hook.payloads))
	}
	p := hook.payloads[0]
	if !strings.Contains(p.Text, "nginx:1.27") || !strings.Contains(p.Text, "2 new findings") ||
		!strings.Contains(p.Text, "1 fixable, 1 no fix yet") || !strings.HasPrefix(p.Text, ":red_circle:") {
		t.Errorf("text = %q", p.Text)
	}
	msg := messageText(p)
	if strings.Contains(msg, "CVE-LOW") {
		t.Error("LOW finding must be filtered at default HIGH threshold")
	}
	// The fix comes first, the finding without a fix after it.
	if !strings.Contains(msg, "*Bump `openssl` 3.0.1 → 3.0.2* · fixes CVE-CRIT (CRITICAL)") {
		t.Errorf("fix group missing: %q", msg)
	}
	if !strings.Contains(msg, "*No fix yet:* `zlib` 1.2 · CVE-HIGH (HIGH)") {
		t.Errorf("no-fix group missing: %q", msg)
	}
	if strings.Index(msg, "CVE-CRIT") > strings.Index(msg, "CVE-HIGH") {
		t.Error("fixable findings must be listed first")
	}
	for _, noise := range []string{"trivy", "v0.76.2", "Scanned at", "Image digest"} {
		if strings.Contains(msg, noise) {
			t.Errorf("message still contains footer noise %q: %q", noise, msg)
		}
	}

	// Same findings again: suppressed.
	if err := a.Notify(context.Background(), rep, Target{}); err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 1 {
		t.Fatalf("duplicate alert sent: %d payloads", len(hook.payloads))
	}

	// Only LOW findings: nothing sent.
	if err := a.Notify(context.Background(), testReport(scanner.Finding{VulnID: "CVE-L2", Severity: scanner.SeverityLow}), Target{}); err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 1 {
		t.Fatalf("below-threshold alert sent")
	}
}

func TestNotifyReportsHTTPErrors(t *testing.T) {
	srv := httptest.NewServer(&webhook{status: http.StatusInternalServerError})
	defer srv.Close()
	a := NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityCritical)
	err := a.Notify(context.Background(), testReport(scanner.Finding{VulnID: "CVE-1", Severity: scanner.SeverityCritical}), Target{})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want HTTP 500 error", err)
	}
	if err := a.Notify(context.Background(), nil, Target{}); err != nil {
		t.Fatalf("nil report: %v", err)
	}
}

// One package bump that fixes several CVEs is one line, not one per CVE.
func TestBuildPayloadGroupsByFix(t *testing.T) {
	findings := []scanner.Finding{
		{VulnID: "CVE-B", Severity: scanner.SeverityHigh, PackageName: "openssl", Version: "3.0.1", FixedIn: "3.0.2"},
		{VulnID: "CVE-A", Severity: scanner.SeverityCritical, PackageName: "openssl", Version: "3.0.1", FixedIn: "3.0.2"},
		{VulnID: "CVE-C", Severity: scanner.SeverityHigh, PackageName: "zlib", Version: "1.2", FixedIn: "1.3"},
	}
	p := buildPayload(testReport(), findings, Target{}, format{})
	// Header plus one section per package.
	if len(p.Blocks) != 3 {
		t.Fatalf("blocks = %d, want 3: %+v", len(p.Blocks), p.Blocks)
	}
	if got := p.Blocks[1].Text.Text; !strings.Contains(got, "openssl") || !strings.Contains(got, "fixes CVE-A (CRITICAL), CVE-B (HIGH)") {
		t.Errorf("openssl group = %q", got)
	}
	if got := p.Blocks[2].Text.Text; !strings.Contains(got, "zlib") {
		t.Errorf("second group = %q", got)
	}
}

func TestBuildPayloadTruncates(t *testing.T) {
	var findings []scanner.Finding
	for i := 0; i < 12; i++ {
		findings = append(findings, scanner.Finding{
			VulnID: "CVE-" + string(rune('A'+i)), Severity: scanner.SeverityHigh,
			PackageName: "pkg" + string(rune('a'+i)), Version: "1", FixedIn: "2",
		})
	}
	for i := 0; i < 7; i++ {
		findings = append(findings, scanner.Finding{
			VulnID: "CVE-Z" + string(rune('A'+i)), Severity: scanner.SeverityHigh,
			PackageName: "big", Version: "1", FixedIn: "2",
		})
	}
	p := buildPayload(testReport(), findings, Target{}, format{Channel: "#sec", Username: "heimdall", UIBaseURL: "https://heimdall.example.com"})
	// Header + maxGroups sections + context.
	if len(p.Blocks) != 1+maxGroups+1 {
		t.Fatalf("blocks = %d", len(p.Blocks))
	}
	msg := messageText(p)
	if !strings.Contains(msg, "+5 more packages in Heimdall") {
		t.Errorf("missing overflow note: %q", msg)
	}
	if !strings.Contains(msg, "+2 more") {
		t.Errorf("CVE list of the big group is not capped: %q", msg)
	}
	if p.Channel != "#sec" || p.Username != "heimdall" {
		t.Errorf("payload = %+v", p)
	}
}

func TestBuildPayloadWhereAndLinks(t *testing.T) {
	r := testReport()
	findings := []scanner.Finding{{
		VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl", Version: "3.0.1", FixedIn: "3.0.2",
		PrimaryURL: "https://avd.aquasec.com/nvd/cve-1",
	}}
	target := Target{
		Workloads: []Workload{
			{Kind: "CronJob", Namespace: "batch", Name: "nightly"},
			{Kind: "Deployment", Namespace: "web", Name: "api"},
			{Kind: "Deployment", Namespace: "web", Name: "worker"},
			{Kind: "StatefulSet", Namespace: "db", Name: "pg"},
		},
		State: "Idle",
	}
	p := buildPayload(r, findings, target, format{UIBaseURL: "https://heimdall.example.com/"})
	head := p.Blocks[0].Text.Text
	wantLink := "<https://heimdall.example.com/images/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|nginx:1.27>"
	if !strings.Contains(head, wantLink) {
		t.Errorf("header has no UI link: %q", head)
	}
	if !strings.Contains(head, "CronJob `batch/nightly` · Deployment `web/api` · Deployment `web/worker` · +1 more · Idle (no running pod)") {
		t.Errorf("header where = %q", head)
	}
	if !strings.Contains(p.Blocks[1].Text.Text, "<https://avd.aquasec.com/nvd/cve-1|CVE-1>") {
		t.Errorf("CVE link missing: %q", p.Blocks[1].Text.Text)
	}

	// Without a UI URL there are no UI links, and namespaces stand in for
	// unknown workloads.
	p = buildPayload(r, findings, Target{Namespaces: []string{"a", "b"}}, format{})
	msg := messageText(p)
	if strings.Contains(msg, "Heimdall>") || strings.Contains(msg, "/images/") {
		t.Errorf("unexpected UI link: %q", msg)
	}
	if !strings.Contains(p.Blocks[0].Text.Text, "namespace a, b") {
		t.Errorf("namespaces missing: %q", p.Blocks[0].Text.Text)
	}
}

func TestBuildPayloadDeadlines(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f := format{SLACritical: 7 * 24 * time.Hour, SLAHigh: 30 * 24 * time.Hour, Now: now}
	findings := []scanner.Finding{
		{VulnID: "CVE-NEW", Severity: scanner.SeverityHigh, PackageName: "a", Version: "1", FixedIn: "2"},
		{VulnID: "CVE-OLD", Severity: scanner.SeverityCritical, PackageName: "b", Version: "1", FixedIn: "2"},
		{VulnID: "CVE-NOFIX", Severity: scanner.SeverityCritical, PackageName: "c", Version: "1"},
	}
	// CVE-OLD was first seen 10 days ago (re-announced after a verdict was
	// withdrawn): its 7-day SLA is 3 days overdue.
	target := Target{FirstSeen: map[string]time.Time{FindingKey("CVE-OLD", "b"): now.Add(-10 * 24 * time.Hour)}}
	p := buildPayload(testReport(), findings, target, f)
	var groups []string
	for _, b := range p.Blocks[1:] {
		groups = append(groups, b.Text.Text)
	}
	if len(groups) != 3 {
		t.Fatalf("groups = %q", groups)
	}
	if !strings.Contains(groups[0], "CVE-OLD") || !strings.Contains(groups[0], "*Overdue by 3 days*") {
		t.Errorf("overdue group = %q", groups[0])
	}
	if !strings.Contains(groups[1], "CVE-NEW") || !strings.Contains(groups[1], "Fix by Jan 23, 2027") {
		t.Errorf("new group = %q", groups[1])
	}
	if !strings.Contains(groups[2], "No fix yet") || strings.Contains(groups[2], "Fix by") {
		t.Errorf("no-fix group must have no deadline: %q", groups[2])
	}

	// No SLA configured: no deadline line.
	p = buildPayload(testReport(), findings[:1], Target{}, format{Now: now})
	if strings.Contains(messageText(p), "Fix by") {
		t.Errorf("deadline without SLA: %q", messageText(p))
	}
}

// Text from images, packages and the vulnerability DB must not inject Slack
// markup (mentions, fake links).
func TestBuildPayloadEscapesUntrustedText(t *testing.T) {
	r := testReport()
	r.ImageRef = "evil/<!channel>:1"
	findings := []scanner.Finding{{
		VulnID: "CVE-<x>", Severity: scanner.SeverityHigh, PackageName: "p&q", Version: "1",
		PrimaryURL: "https://x.example/a|<!here>",
	}, {
		VulnID: "CVE-2", Severity: scanner.SeverityHigh, PackageName: "p2", Version: "1",
		PrimaryURL: "javascript:alert(1)",
	}}
	msg := messageText(buildPayload(r, findings, Target{Workloads: []Workload{{Kind: "Deployment", Namespace: "n", Name: "<@U1>"}}}, format{UIBaseURL: "javascript:x"}))
	for _, bad := range []string{"<!channel>", "<!here>", "<@U1>", "javascript:", "CVE-<x>", "p&q"} {
		if strings.Contains(msg, bad) {
			t.Errorf("unescaped %q in %q", bad, msg)
		}
	}
	if !strings.Contains(msg, "evil/&lt;!channel&gt;:1") || !strings.Contains(msg, "CVE-&lt;x&gt;") {
		t.Errorf("escaped text missing: %q", msg)
	}
}

func TestNotifyKeepsSameCVEInDifferentPackages(t *testing.T) {
	hook := &webhook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	a := NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityHigh)
	err := a.Notify(context.Background(), testReport(
		scanner.Finding{VulnID: "CVE-1", Severity: scanner.SeverityHigh, PackageName: "libssl3"},
		scanner.Finding{VulnID: "CVE-1", Severity: scanner.SeverityHigh, PackageName: "openssl"},
	), Target{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hook.payloads) != 1 || !strings.Contains(hook.payloads[0].Text, "2 new findings") {
		t.Fatalf("payloads = %+v", hook.payloads)
	}
}

// A failed POST must not mark findings as announced, otherwise the retry is
// silently deduplicated and the alert is lost.
func TestNotifyRetriesAfterFailedSend(t *testing.T) {
	hook := &webhook{status: http.StatusInternalServerError}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	a := NewSlackAlerter(srv.URL, heimdallv1alpha1.SeverityCritical)
	rep := testReport(scanner.Finding{VulnID: "CVE-1", Severity: scanner.SeverityCritical, PackageName: "openssl"})

	if err := a.Notify(context.Background(), rep, Target{}); err == nil {
		t.Fatal("expected error from failing webhook")
	}
	hook.mu.Lock()
	hook.status = 0
	hook.mu.Unlock()
	if err := a.Notify(context.Background(), rep, Target{}); err != nil {
		t.Fatal(err)
	}
	hook.mu.Lock()
	defer hook.mu.Unlock()
	if len(hook.payloads) != 2 {
		t.Fatalf("payloads = %d, want 2 (retry after failure)", len(hook.payloads))
	}
	// And a successful send is still deduplicated.
	hook.mu.Unlock()
	_ = a.Notify(context.Background(), rep, Target{})
	hook.mu.Lock()
	if len(hook.payloads) != 2 {
		t.Fatalf("payloads = %d after success, want dedup", len(hook.payloads))
	}
}

func TestBuildPayloadMarksSuggestedNotAffected(t *testing.T) {
	findings := []scanner.Finding{
		{VulnID: "CVE-1", Severity: scanner.SeverityHigh, PackageName: "pgjdbc",
			Assessment: &scanner.Assessment{Status: scanner.AssessmentNotAffected, Rule: "pgjdbc-CVE-1"}},
		{VulnID: "CVE-2", Severity: scanner.SeverityHigh, PackageName: "zlib",
			Assessment: &scanner.Assessment{Status: scanner.AssessmentUnknown, Rule: "zlib-CVE-2"}},
	}
	text := messageText(buildPayload(testReport(), findings, Target{}, format{}))
	if !strings.Contains(text, "_CVE-1 to review: the check says not affected_ (pgjdbc-CVE-1)") {
		t.Errorf("suggested verdict missing: %q", text)
	}
	if strings.Count(text, "to review") != 1 {
		t.Errorf("only the NotAffected suggestion should be marked: %q", text)
	}
}

func TestSectionTruncatesLongText(t *testing.T) {
	b := section(strings.Repeat("é", 2000)) // 4000 bytes
	if len(b.Text.Text) > maxSectionText+len("…") || !strings.HasSuffix(b.Text.Text, "…") {
		t.Errorf("len = %d", len(b.Text.Text))
	}
	if !utf8.ValidString(b.Text.Text) {
		t.Error("truncation split a rune")
	}
}

func TestBuildPayloadCapsSuggestedLines(t *testing.T) {
	var findings []scanner.Finding
	for i := 0; i < 8; i++ {
		findings = append(findings, scanner.Finding{
			VulnID: "CVE-" + string(rune('A'+i)), Severity: scanner.SeverityHigh, PackageName: "pgjdbc", Version: "1",
			Assessment: &scanner.Assessment{Status: scanner.AssessmentNotAffected, Rule: "r"},
		})
	}
	text := messageText(buildPayload(testReport(), findings, Target{}, format{}))
	if n := strings.Count(text, " to review: the check says not affected_ (r)"); n != maxCVEsPerGroup {
		t.Errorf("suggested lines = %d, want %d: %q", n, maxCVEsPerGroup, text)
	}
	if !strings.Contains(text, "_+3 more to review_") {
		t.Errorf("missing overflow: %q", text)
	}
}

func TestDescribeDeadlineYearInUTC(t *testing.T) {
	// 23:30 on Dec 31 in UTC-5 is already Jan 1 in UTC: same year as a
	// January deadline, so no year is shown.
	now := time.Date(2026, 12, 31, 23, 30, 0, 0, time.FixedZone("EST", -5*3600))
	d := time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC)
	if got := describeDeadline(d, now); got != "Fix by Jan 20" {
		t.Errorf("got %q", got)
	}
	if got := describeDeadline(d, now.Add(-24*time.Hour)); got != "Fix by Jan 20, 2027" {
		t.Errorf("got %q", got)
	}
}
