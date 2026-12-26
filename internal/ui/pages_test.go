package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

const xss = `<script>alert(1)</script>`

func finding(id string, sev heimdallv1alpha1.Severity, fixed string, a *heimdallv1alpha1.Assessment) heimdallv1alpha1.Finding {
	return heimdallv1alpha1.Finding{VulnID: id, Severity: sev, PackageName: "pkg", Version: "1.0", FixedIn: fixed, Assessment: a,
		FirstSeen: &metav1.Time{Time: testNow}}
}

func pageObjects() []client.Object {
	a := inv("a", digest("a"), heimdallv1alpha1.StateActive, 1, 1, 0, 0, 1, 1)
	a.Spec.ImageRef = "reg/app:1"
	a.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{{Kind: "Deployment", Name: "web", Namespace: "prod"}}
	a.Status.Exposure = &heimdallv1alpha1.Exposure{SLABreached: true}
	b := inv("b", digest("b"), heimdallv1alpha1.StateIdle, 0, 1, 0, 0, 0, 0)
	b.Spec.ImageRef = "reg/job:2"
	b.Spec.Workloads = []heimdallv1alpha1.WorkloadRef{{Kind: "CronJob", Name: "j", Namespace: "batch"}}
	ra := report("a", digest("a"), 0, "")
	ra.Spec.Findings = []heimdallv1alpha1.Finding{
		finding("CVE-1", "CRITICAL", "1.1", nil),
		finding("CVE-2", "HIGH", "", &heimdallv1alpha1.Assessment{Status: "NotAffected", Applied: true, Rule: "r1", Justification: "vulnerable_code_not_present", Evidence: []string{"retired-evidence"}}),
		finding("CVE-3", "HIGH", "2.0", &heimdallv1alpha1.Assessment{Status: "NotAffected", Rule: "r2", Evidence: []string{"suggested-evidence"}}),
		finding("CVE-4", "MEDIUM", "", &heimdallv1alpha1.Assessment{Status: "Unknown", Rule: "r3", Evidence: []string{"blocked: " + xss}}),
	}
	ra.Spec.Findings[0].PrimaryURL = "javascript:alert(1)"
	ra.Spec.Findings[0].Title = xss
	ra.Spec.Findings[2].PrimaryURL = "https://example.com/CVE-3"
	rb := report("b", digest("b"), 0, "")
	rb.Spec.Findings = []heimdallv1alpha1.Finding{finding("CVE-5", "HIGH", "", nil)}
	return []client.Object{a, b, ra, rb}
}

type pageEnv struct {
	h     http.Handler
	token string
}

func newPageEnv(t *testing.T) pageEnv {
	t.Helper()
	f := newFixture(t)
	s := runtime.NewScheme()
	if err := heimdallv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(pageObjects()...).Build()
	srv := &Server{Reader: c, Now: func() time.Time { return testNow }}
	return pageEnv{Middleware(f.v, nil, srv.Routes()), sign(t, jwt.SigningMethodRS256, f.key, f.kid, f.claims())}
}

func (e pageEnv) get(path string, authed bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if authed {
		r.Header.Set(AccessHeader, e.token)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func TestPagesRequireAuth(t *testing.T) {
	e := newPageEnv(t)
	for _, p := range []string{"/", "/vulnerabilities", "/to-review", "/review-log", "/images/" + digest("a"), "/static/app.css"} {
		if w := e.get(p, false); w.Code != http.StatusUnauthorized {
			t.Errorf("%s unauthenticated = %d", p, w.Code)
		}
		if w := e.get(p, true); w.Code != http.StatusOK {
			t.Errorf("%s authenticated = %d", p, w.Code)
		}
	}
}

func TestPagesEscapeUntrustedText(t *testing.T) {
	e := newPageEnv(t)
	for _, p := range []string{"/vulnerabilities", "/to-review?tab=inconclusive", "/images/" + digest("a")} {
		body := e.get(p, true).Body.String()
		if strings.Contains(body, xss) || strings.Contains(body, "javascript:") {
			t.Errorf("%s contains unescaped untrusted text", p)
		}
		if !strings.Contains(body, "&lt;script&gt;") {
			t.Errorf("%s: escaped evidence/title missing", p)
		}
	}
	if body := e.get("/to-review", true).Body.String(); !strings.Contains(body, `href="https://example.com/CVE-3"`) {
		t.Error("https reference link missing")
	}
	w := e.get("/", true)
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Errorf("csp = %q", csp)
	}
}

func TestOpenVulnerabilitiesFilters(t *testing.T) {
	e := newPageEnv(t)
	has := func(body string, ids ...string) {
		t.Helper()
		for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"} {
			want := false
			for _, w := range ids {
				want = want || w == id
			}
			if got := strings.Contains(body, ">"+id+"<") || strings.Contains(body, ">"+id+"</a>"); got != want {
				t.Errorf("%s present=%v want %v", id, got, want)
			}
		}
	}
	// The page lists To fix: CVE-2 is dismissed, CVE-3 is to review.
	// Inconclusive CVE-4 stays To fix.
	has(e.get("/vulnerabilities", true).Body.String(), "CVE-1", "CVE-4", "CVE-5")
	has(e.get("/vulnerabilities?status=open", true).Body.String(), "CVE-1", "CVE-3", "CVE-4", "CVE-5")
	has(e.get("/vulnerabilities?status=to-review", true).Body.String(), "CVE-3")
	has(e.get("/vulnerabilities?verdict=suggested", true).Body.String(), "CVE-3") // old links
	has(e.get("/vulnerabilities?status=open&severity=high", true).Body.String(), "CVE-3", "CVE-5")
	has(e.get("/vulnerabilities?fixable=yes", true).Body.String(), "CVE-1")
	has(e.get("/vulnerabilities?fixable=no", true).Body.String(), "CVE-4", "CVE-5")
	has(e.get("/vulnerabilities?status=open&sla=breached", true).Body.String(), "CVE-1", "CVE-3", "CVE-4")
	has(e.get("/vulnerabilities?state=Idle", true).Body.String(), "CVE-5")
	has(e.get("/vulnerabilities?severity=CRITICAL&state=Idle", true).Body.String())
	// Grouped by fix by default: upgrades first, then no fix yet.
	body := e.get("/vulnerabilities", true).Body.String()
	up, nofix := strings.Index(body, "<h2>Upgrade pkg 1.0 → 1.1 (1)</h2>"), strings.Index(body, "<h2>No fix yet: pkg 1.0 (2)</h2>")
	if up < 0 || nofix < up || !strings.Contains(body, "CRITICAL · 1 vulnerability on 1 image") {
		t.Errorf("fix grouping: %s", body)
	}
	if body := e.get("/vulnerabilities?group=none", true).Body.String(); strings.Contains(body, "<h2>") {
		t.Error("group=none still groups")
	}
	if body := e.get("/vulnerabilities?status=open&group=namespace", true).Body.String(); !strings.Contains(body, "<h2>prod (3)</h2>") || !strings.Contains(body, "<h2>batch (1)</h2>") {
		t.Errorf("namespace grouping: %s", body)
	}
	for _, g := range []string{"image", "workload"} {
		if w := e.get("/vulnerabilities?group="+g, true); w.Code != 200 {
			t.Errorf("group %s = %d", g, w.Code)
		}
	}
	for _, bad := range []string{"severity=bogus", "fixable=maybe", "state=x", "group=<x>", "sla=1", "status=x", "status=dismissed"} {
		if w := e.get("/vulnerabilities?"+bad, true); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, w.Code)
		}
	}
}

func TestToReviewAndImageDetail(t *testing.T) {
	e := newPageEnv(t)
	body := e.get("/to-review", true).Body.String()
	for _, want := range []string{"suggested-evidence", "<b>To review (1)</b>", "Inconclusive (1)", "Dismissed (1)", "Not affected", "check r2"} {
		if !strings.Contains(body, want) {
			t.Errorf("to-review missing %q", want)
		}
	}
	if strings.Contains(body, "retired-evidence") || strings.Contains(body, "blocked: ") || strings.Contains(body, "CVE-1<") || strings.Contains(body, "CVE-5") {
		t.Error("to-review tab lists findings that are not to review")
	}
	if b := e.get("/to-review?tab=inconclusive", true).Body.String(); strings.Contains(b, "suggested-evidence") || !strings.Contains(b, "blocked: ") || !strings.Contains(b, "Inconclusive</span>") {
		t.Error("inconclusive tab wrong")
	}
	if b := e.get("/to-review?tab=dismissed", true).Body.String(); !strings.Contains(b, "retired-evidence") || !strings.Contains(b, "vulnerable_code_not_present") || !strings.Contains(b, "Dismissed by the check") {
		t.Error("dismissed tab wrong")
	}
	if w := e.get("/to-review?tab=x", true); w.Code != 400 {
		t.Errorf("bad tab = %d", w.Code)
	}
	// Old page names redirect to the new ones.
	for old, want := range map[string]string{
		"/verdicts": "/to-review", "/verdicts?kind=unknown": "/to-review?tab=inconclusive",
		"/verdicts?kind=retired": "/to-review?tab=dismissed", "/verdicts?kind=suggested": "/to-review", "/overrides": "/review-log",
	} {
		if w := e.get(old, true); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != want {
			t.Errorf("%s -> %d %s, want %s", old, w.Code, w.Header().Get("Location"), want)
		}
	}
	img := e.get("/images/"+digest("a"), true).Body.String()
	for _, want := range []string{"reg/app:1", "prod/Deployment/web", "CVE-2", "retired-evidence", "breached"} {
		if !strings.Contains(img, want) {
			t.Errorf("image detail missing %q", want)
		}
	}
	for _, p := range []string{"/images/" + digest("f"), "/images/nope", "/images/" + url.PathEscape("sha256:<x>")} {
		if w := e.get(p, true); w.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, w.Code)
		}
	}
	ov := e.get("/", true).Body.String()
	for _, want := range []string{"reg/app:1", "What to do now", "<b>1</b>to review", "<b>3</b>to fix", "<b>1</b>dismissed", "<td>Upgrade pkg 1.0 → 1.1</td>"} {
		if !strings.Contains(ov, want) {
			t.Errorf("overview missing %q", want)
		}
	}
}

func TestPostNotRouted(t *testing.T) {
	e := newPageEnv(t)
	r := httptest.NewRequest(http.MethodPost, "/vulnerabilities", nil)
	r.Header.Set(AccessHeader, e.token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d", w.Code)
	}
}
