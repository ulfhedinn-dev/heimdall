package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func inv(name, dg string, state heimdallv1alpha1.InventoryState, crit, high, med, low, retired, suggested int) *heimdallv1alpha1.ImageInventory {
	scanned := metav1.NewTime(testNow)
	return &heimdallv1alpha1.ImageInventory{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       heimdallv1alpha1.ImageInventorySpec{ImageDigest: dg},
		Status: heimdallv1alpha1.ImageInventoryStatus{
			LastScannedAt: &scanned, ScanResult: heimdallv1alpha1.ScanResultVulnerable, State: state,
			CriticalCount: crit, HighCount: high, MediumCount: med, LowCount: low,
			NotAffectedCount: retired, SuggestedNotAffectedCount: suggested,
		},
	}
}

func report(name, dg string, unknown int, supersededBy string) *heimdallv1alpha1.VulnerabilityReport {
	return &heimdallv1alpha1.VulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       heimdallv1alpha1.VulnerabilityReportSpec{ImageDigest: dg, SupersededBy: supersededBy},
		Status:     heimdallv1alpha1.VulnerabilityReportStatus{Summary: heimdallv1alpha1.SeveritySummary{Unknown: unknown}},
	}
}

func testObjects() []client.Object {
	historical := inv("hist", digest("c"), heimdallv1alpha1.StateStale, 50, 50, 0, 0, 9, 0)
	historical.Status.Conditions = []metav1.Condition{{Type: "Historical", Status: metav1.ConditionTrue, Reason: "AgedOut", LastTransitionTime: metav1.NewTime(testNow)}}
	pending := inv("pending", digest("d"), heimdallv1alpha1.StateActive, 7, 7, 0, 0, 0, 0)
	pending.Status.ScanResult = heimdallv1alpha1.ScanResultPending
	pending.Status.LastScannedAt = nil
	errored := inv("errored", digest("e"), heimdallv1alpha1.StateActive, 3, 0, 0, 0, 0, 0)
	errored.Status.ScanResult = heimdallv1alpha1.ScanResultError
	return []client.Object{
		inv("a", digest("a"), heimdallv1alpha1.StateActive, 1, 2, 3, 4, 5, 2),
		inv("b", digest("b"), heimdallv1alpha1.StateIdle, 0, 1, 0, 0, 1, 0),
		historical, pending, errored,
		report("a", digest("a"), 2, ""),
		report("b", digest("b"), 1, ""),
		report("old-a", digest("a"), 99, "registry/app:2"), // superseded: ignored
		report("hist", digest("c"), 40, ""),
	}
}

func testClient(t *testing.T) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := heimdallv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(testObjects()...).Build()
}

func TestSummaryFrom(t *testing.T) {
	got, err := SummaryFrom(t.Context(), testClient(t), testNow)
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{
		GeneratedAt: testNow,
		Images:      ImageCounts{Counted: 2, Active: 1, Idle: 1, Excluded: 3},
		Eliminated:  Eliminated{Retired: 6},
		LeftToAct:   LeftToAct{Critical: 1, High: 3, Medium: 3, Low: 4, Unknown: 3, Total: 14, Suggested: 2},
	}
	if got != want {
		t.Fatalf("summary\n got %+v\nwant %+v", got, want)
	}
}

func TestSummaryEmpty(t *testing.T) {
	got := Summarize(testNow, nil, nil)
	if got.LeftToAct.Total != 0 || got.Eliminated.Retired != 0 || got.Images.Counted != 0 {
		t.Fatalf("empty cluster summary = %+v", got)
	}
}

func TestSummaryEndpointBehindAuth(t *testing.T) {
	f := newFixture(t)
	ready := true
	srv := &Server{Reader: testClient(t), Ready: func() bool { return ready }, Now: func() time.Time { return testNow }}
	h := Middleware(f.v, nil, srv.Routes())
	good := sign(t, jwt.SigningMethodRS256, f.key, f.kid, f.claims())

	get := func(method, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/summary", nil)
		if token != "" {
			r.Header.Set(AccessHeader, token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := get(http.MethodGet, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d", w.Code)
	}
	w := get(http.MethodGet, good)
	if w.Code != 200 {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q", ct)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing security headers: %v", w.Header())
	}
	var got Summary
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.LeftToAct.Total != 14 || got.Eliminated.Retired != 6 {
		t.Fatalf("summary = %+v", got)
	}
	// Writes are not routed at all.
	if w := get(http.MethodPost, good); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", w.Code)
	}
	// Until the cache has synced, answer 503 rather than a misleading zero.
	ready = false
	if w := get(http.MethodGet, good); w.Code != http.StatusServiceUnavailable {
		t.Errorf("unsynced = %d, want 503", w.Code)
	}
}

func TestSummaryDuplicateReportsAreDeterministic(t *testing.T) {
	older := report("z-older", digest("a"), 50, "")
	older.Status.GeneratedAt = &metav1.Time{Time: testNow.Add(-time.Hour)}
	newer := report("a-newer", digest("a"), 2, "")
	newer.Status.GeneratedAt = &metav1.Time{Time: testNow}
	invs := []heimdallv1alpha1.ImageInventory{*inv("a", digest("a"), heimdallv1alpha1.StateActive, 0, 0, 0, 0, 0, 0)}
	for _, reps := range [][]heimdallv1alpha1.VulnerabilityReport{{*older, *newer}, {*newer, *older}} {
		if got := Summarize(testNow, invs, reps).LeftToAct.Unknown; got != 2 {
			t.Fatalf("unknown = %d, want 2 (newest report)", got)
		}
	}
}
