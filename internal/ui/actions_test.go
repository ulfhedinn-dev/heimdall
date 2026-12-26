package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

type actEnv struct {
	pageEnv
	c      client.Client
	events *record.FakeRecorder
	f      *fixture
}

func newActEnv(t *testing.T) actEnv {
	t.Helper()
	f := newFixture(t)
	s := runtime.NewScheme()
	if err := heimdallv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(pageObjects()...).Build()
	ev := record.NewFakeRecorder(10)
	csrf := NewCSRF()
	csrf.Now = func() time.Time { return testNow }
	srv := &Server{Reader: c, Now: func() time.Time { return testNow }, Actions: &Actions{Writer: c, Recorder: ev, CSRF: csrf}}
	return actEnv{pageEnv{Middleware(f.v, nil, srv.Routes()), sign(t, jwt.SigningMethodRS256, f.key, f.kid, f.claims())}, c, ev, f}
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e actEnv) csrfToken(t *testing.T, q url.Values) string {
	t.Helper()
	w := e.get("/override?"+q.Encode(), true)
	if w.Code != 200 {
		t.Fatalf("form = %d %s", w.Code, w.Body.String())
	}
	m := csrfRE.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("no csrf token in form")
	}
	return m[1]
}

func (e actEnv) post(form url.Values, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "http://ui.example/override", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://ui.example")
	r.Header.Set(AccessHeader, e.token)
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e actEnv) list(t *testing.T) []heimdallv1alpha1.VerdictOverride {
	t.Helper()
	var l heimdallv1alpha1.VerdictOverrideList
	if err := e.c.List(t.Context(), &l); err != nil {
		t.Fatal(err)
	}
	return l.Items
}

// CVE-3 is suggested, CVE-1 affected, CVE-2 retired, CVE-4 unknown.
func target(vuln string, d heimdallv1alpha1.OverrideDecision) url.Values {
	return url.Values{"digest": {digest("a")}, "vuln": {vuln}, "package": {"pkg"}, "decision": {string(d)}}
}

func submitForm(t *testing.T, e actEnv, vuln string, d heimdallv1alpha1.OverrideDecision, extra url.Values) url.Values {
	t.Helper()
	f := target(vuln, d)
	f.Set("csrf", e.csrfToken(t, target(vuln, d)))
	f.Set("reason", "checked by hand")
	f.Set("expiresInDays", "30")
	for k, v := range extra {
		f[k] = v
	}
	return f
}

func TestOverrideRequiresAuth(t *testing.T) {
	e := newActEnv(t)
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		r := httptest.NewRequest(m, "http://ui.example/override?"+target("CVE-3", "Accept").Encode(), strings.NewReader("x=1"))
		r.Header.Set("Origin", "http://ui.example")
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s without token = %d", m, w.Code)
		}
	}
	if n := len(e.list(t)); n != 0 {
		t.Fatalf("%d overrides created", n)
	}
}

func TestAcceptCreatesOverrideWithVerifiedActor(t *testing.T) {
	e := newActEnv(t)
	f := submitForm(t, e, "CVE-3", "Accept", url.Values{"actor": {"mallory@evil.test"}})
	w := e.post(f, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/review-log" {
		t.Fatalf("submit = %d %s", w.Code, w.Body.String())
	}
	items := e.list(t)
	if len(items) != 1 {
		t.Fatalf("overrides = %d", len(items))
	}
	s := items[0].Spec
	if s.Decision != "Accept" || s.VulnID != "CVE-3" || s.PackageName != "pkg" || s.ImageDigest != digest("a") || s.Reason != "checked by hand" {
		t.Errorf("spec = %+v", s)
	}
	id, _ := e.f.v.Verify(t.Context(), e.token)
	if s.Actor != id.String() {
		t.Errorf("actor = %q want %q", s.Actor, id.String())
	}
	if s.ExpiresAt == nil || !s.ExpiresAt.Time.Equal(testNow.Add(30*24*time.Hour)) {
		t.Errorf("expiresAt = %v", s.ExpiresAt)
	}
	select {
	case ev := <-e.events.Events:
		if !strings.Contains(ev, "VerdictOverrideCreated") || !strings.Contains(ev, id.String()) {
			t.Errorf("event = %s", ev)
		}
	default:
		t.Error("no audit event")
	}
	// The review log shows it, with its expiry, in the new words.
	body := e.get("/review-log", true).Body.String()
	if !strings.Contains(body, "CVE-3") || !strings.Contains(body, id.Subject) || !strings.Contains(body, "(in 720h0m0s)") || !strings.Contains(body, "<td>Confirm</td>") {
		t.Errorf("overrides page: %s", body)
	}
}

func TestNotAffectedAndReject(t *testing.T) {
	e := newActEnv(t)
	f := submitForm(t, e, "CVE-1", "NotAffected", url.Values{"justification": {"vulnerable_code_not_present"}})
	if w := e.post(f, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("NotAffected = %d %s", w.Code, w.Body.String())
	}
	// Reject may be open ended (it keeps the finding visible).
	f = submitForm(t, e, "CVE-2", "Reject", url.Values{"expiresInDays": {"0"}})
	if w := e.post(f, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("Reject = %d %s", w.Code, w.Body.String())
	}
	if n := len(e.list(t)); n != 2 {
		t.Fatalf("overrides = %d", n)
	}
}

func TestValidationRejects(t *testing.T) {
	e := newActEnv(t)
	cases := map[string]struct {
		vuln  string
		d     heimdallv1alpha1.OverrideDecision
		extra url.Values
		want  int
	}{
		"notaffected without justification":      {"CVE-1", "NotAffected", nil, 400},
		"bad justification":                      {"CVE-1", "NotAffected", url.Values{"justification": {"because"}}, 400},
		"retiring without expiry":                {"CVE-1", "NotAffected", url.Values{"justification": {"component_not_present"}, "expiresInDays": {"0"}}, 400},
		"expiry too long":                        {"CVE-1", "NotAffected", url.Values{"justification": {"component_not_present"}, "expiresInDays": {"9999"}}, 400},
		"negative expiry":                        {"CVE-3", "Accept", url.Values{"expiresInDays": {"-1"}}, 400},
		"empty reason":                           {"CVE-3", "Accept", url.Values{"reason": {"  "}}, 400},
		"long reason":                            {"CVE-3", "Accept", url.Values{"reason": {strings.Repeat("x", 1025)}}, 400},
		"missing package":                        {"CVE-3", "Accept", url.Values{"package": {""}}, 400},
		"unknown decision":                       {"CVE-3", "Delete", nil, 400},
		"bad digest":                             {"CVE-3", "Accept", url.Values{"digest": {"sha256:zz"}}, 400},
		"accept a finding that is not suggested": {"CVE-1", "Accept", nil, 409},
		"accept an unknown-verdict finding":      {"CVE-4", "Accept", nil, 409},
		"re-retire a retired finding":            {"CVE-2", "NotAffected", url.Values{"justification": {"component_not_present"}}, 409},
		"reject an affected finding":             {"CVE-1", "Reject", nil, 409},
		"finding does not exist":                 {"CVE-999", "NotAffected", url.Values{"justification": {"component_not_present"}, "csrf": {e.csrfToken(t, target("CVE-1", "NotAffected"))}}, 404},
		"package not on finding":                 {"CVE-1", "NotAffected", url.Values{"justification": {"component_not_present"}, "package": {"other"}, "csrf": {e.csrfToken(t, target("CVE-1", "NotAffected"))}}, 404},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// Obtain the token from a valid form for a different (renderable) finding when needed.
			f := target(c.vuln, c.d)
			f.Set("csrf", e.csrfToken(t, target("CVE-1", "NotAffected")))
			f.Set("reason", "r")
			f.Set("expiresInDays", "30")
			for k, v := range c.extra {
				f[k] = v
			}
			if w := e.post(f, nil); w.Code != c.want {
				t.Errorf("code = %d want %d: %s", w.Code, c.want, w.Body.String())
			}
		})
	}
	if n := len(e.list(t)); n != 0 {
		t.Fatalf("%d overrides created by invalid requests", n)
	}
}

func TestCSRFAndOriginProtection(t *testing.T) {
	e := newActEnv(t)
	good := submitForm(t, e, "CVE-3", "Accept", nil)
	bad := map[string]func(url.Values, *http.Request){
		"no token":      func(f url.Values, _ *http.Request) { f.Del("csrf") },
		"garbage token": func(f url.Values, _ *http.Request) { f.Set("csrf", "1.abc") },
		"tampered expiry": func(f url.Values, _ *http.Request) {
			f.Set("csrf", "99999999999."+strings.SplitN(f.Get("csrf"), ".", 2)[1])
		},
		"token in query only": func(f url.Values, r *http.Request) {
			r.URL.RawQuery = "csrf=" + url.QueryEscape(f.Get("csrf"))
			f.Del("csrf")
		},
		"foreign origin": func(_ url.Values, r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"null origin":    func(_ url.Values, r *http.Request) { r.Header.Set("Origin", "null") },
		"no origin":      func(_ url.Values, r *http.Request) { r.Header.Del("Origin") },
		"foreign referer": func(_ url.Values, r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Referer", "https://evil.test/x")
		},
		"cross-site fetch": func(_ url.Values, r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same-site fetch":  func(_ url.Values, r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"json body":        func(_ url.Values, r *http.Request) { r.Header.Set("Content-Type", "application/json") },
	}
	for name, mod := range bad {
		t.Run(name, func(t *testing.T) {
			f := url.Values{}
			for k, v := range good {
				f[k] = v
			}
			var m func(*http.Request)
			e2 := e
			m = func(r *http.Request) {
				mod(f, r)
				r.Body = http.NoBody
				r.Body = nopCloser(strings.NewReader(f.Encode()))
			}
			if w := e2.post(f, m); w.Code != http.StatusForbidden && w.Code != http.StatusUnsupportedMediaType {
				t.Errorf("code = %d: %s", w.Code, w.Body.String())
			}
		})
	}
	if n := len(e.list(t)); n != 0 {
		t.Fatalf("%d overrides created despite CSRF failure", n)
	}
}

func TestCSRFTokenBoundToIdentityAndExpires(t *testing.T) {
	c := NewCSRF()
	now := testNow
	c.Now = func() time.Time { return now }
	a, b := Identity{Subject: "a"}, Identity{Subject: "b"}
	tok := c.Token(a)
	if err := c.Check(a, tok); err != nil {
		t.Fatal(err)
	}
	if c.Check(b, tok) == nil {
		t.Error("token valid for another identity")
	}
	if NewCSRF().Check(a, tok) == nil {
		t.Error("token valid under another key")
	}
	now = now.Add(csrfTTL + time.Second)
	if c.Check(a, tok) == nil {
		t.Error("expired token accepted")
	}
}

func TestGetCannotWriteAndReadOnlyWithoutActions(t *testing.T) {
	e := newActEnv(t)
	if w := e.get("/override?"+target("CVE-3", "Accept").Encode(), true); w.Code != 200 {
		t.Fatalf("form = %d", w.Code)
	}
	if n := len(e.list(t)); n != 0 {
		t.Fatal("GET created an override")
	}
	ro := newPageEnv(t)
	if w := ro.get("/override?"+target("CVE-3", "Accept").Encode(), true); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("read-only server exposes /override: %d", w.Code)
	}
}

func TestRowsOfferOnlyApplicableDecisions(t *testing.T) {
	e := newActEnv(t)
	// To review offers Confirm and Keep open, and nothing else.
	body := e.get("/to-review", true).Body.String()
	for _, d := range []string{"decision=Accept", "decision=Reject", ">Confirm</a>", ">Keep open</a>"} {
		if !strings.Contains(body, d) {
			t.Errorf("to-review page lacks %s", d)
		}
	}
	if strings.Contains(body, "decision=NotAffected") {
		t.Error("to-review page offers Dismiss next to Confirm")
	}
	// To fix offers Dismiss only; Dismissed offers Keep open only.
	if b := e.get("/vulnerabilities", true).Body.String(); !strings.Contains(b, ">Dismiss</a>") || strings.Contains(b, "decision=Accept") || strings.Contains(b, "decision=Reject") {
		t.Error("to-fix page offers the wrong reviews")
	}
	if b := e.get("/to-review?tab=dismissed", true).Body.String(); !strings.Contains(b, ">Keep open</a>") || strings.Contains(b, "decision=Accept") || strings.Contains(b, "decision=NotAffected") {
		t.Error("dismissed tab offers the wrong reviews")
	}
	// The form names the review and what it does.
	if b := e.get("/override?"+target("CVE-3", "Reject").Encode(), true).Body.String(); !strings.Contains(b, "<b>Keep open</b>: You overrule the check") || !strings.Contains(b, `<button type="submit">Keep open</button>`) {
		t.Errorf("form does not explain the review: %s", b)
	}
	if strings.Contains(e.get("/override?"+target("CVE-1", "Accept").Encode(), true).Body.String(), "csrf") {
		t.Error("form rendered for an Accept on a non-suggested finding")
	}
}

func TestFormEscapesAndShowsExpiredOverrides(t *testing.T) {
	e := newActEnv(t)
	past := metaTime(testNow.Add(-time.Hour))
	_ = e.c.Create(t.Context(), &heimdallv1alpha1.VerdictOverride{
		ObjectMeta: metaName("old"),
		Spec: heimdallv1alpha1.VerdictOverrideSpec{ImageDigest: digest("a"), VulnID: "CVE-1", Decision: "NotAffected", Justification: "component_not_present",
			Reason: xss, Actor: "x", ExpiresAt: &past},
	})
	body := e.get("/review-log", true).Body.String()
	if strings.Contains(body, xss) || !strings.Contains(body, "<b>expired</b>") {
		t.Errorf("overrides page: %s", body)
	}
}

type rc struct{ *strings.Reader }

func (rc) Close() error { return nil }

func nopCloser(r *strings.Reader) rc { return rc{r} }

func metaTime(t time.Time) metav1.Time { return metav1.NewTime(t) }

func metaName(n string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: n} }
