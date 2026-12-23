package ui

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "https://team.cloudflareaccess.com"
	testAudience = "app-aud-tag"
)

var testNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

type fixture struct {
	key  *rsa.PrivateKey
	kid  string
	jwks *httptest.Server
	hits atomic.Int32
	v    *Verifier
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwksJSON(kid string, pub *rsa.PublicKey) []byte {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}}})
	return b
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{key: newKey(t), kid: "kid-1"}
	f.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		_, _ = w.Write(jwksJSON(f.kid, &f.key.PublicKey))
	}))
	t.Cleanup(f.jwks.Close)
	cache := &JWKSCache{URL: f.jwks.URL, Client: f.jwks.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour, Now: func() time.Time { return testNow }}
	f.v = &Verifier{Issuer: testIssuer, Audiences: []string{testAudience}, Keys: cache, Leeway: 5 * time.Second, Now: func() time.Time { return testNow }}
	return f
}

func (f *fixture) claims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":   testIssuer,
		"aud":   []string{testAudience},
		"sub":   "user-123",
		"email": "octocat@example.com",
		"iat":   testNow.Add(-time.Minute).Unix(),
		"exp":   testNow.Add(time.Hour).Unix(),
	}
}

func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, c)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerify(t *testing.T) {
	f := newFixture(t)
	other := newKey(t)
	with := func(mut func(jwt.MapClaims)) jwt.MapClaims {
		c := f.claims()
		mut(c)
		return c
	}
	unsigned := func() string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodNone, f.claims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Algorithm confusion: HS256 keyed with the (public) RSA modulus bytes.
	hs := sign(t, jwt.SigningMethodHS256, f.key.N.Bytes(), f.kid, f.claims())

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"valid", sign(t, jwt.SigningMethodRS256, f.key, f.kid, f.claims()), false},
		{"missing", "", true},
		{"garbage", "not-a-jwt", true},
		{"unsigned alg none", unsigned(), true},
		{"hs256 alg confusion", hs, true},
		{"signed by another key", sign(t, jwt.SigningMethodRS256, other, f.kid, f.claims()), true},
		{"unknown kid", sign(t, jwt.SigningMethodRS256, f.key, "nope", f.claims()), true},
		{"no kid", sign(t, jwt.SigningMethodRS256, f.key, "", f.claims()), true},
		{"expired", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { c["exp"] = testNow.Add(-time.Minute).Unix() })), true},
		{"no exp", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { delete(c, "exp") })), true},
		{"wrong audience", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { c["aud"] = []string{"other-app"} })), true},
		{"no audience", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { delete(c, "aud") })), true},
		{"wrong issuer", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { c["iss"] = "https://evil.cloudflareaccess.com" })), true},
		{"not yet valid", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { c["nbf"] = testNow.Add(time.Hour).Unix() })), true},
		{"no subject", sign(t, jwt.SigningMethodRS256, f.key, f.kid, with(func(c jwt.MapClaims) { delete(c, "sub") })), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := f.v.Verify(t.Context(), tt.token)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && (id.Subject != "user-123" || id.Email != "octocat@example.com") {
				t.Fatalf("identity = %+v", id)
			}
		})
	}
}

func TestVerifyEmptyAudienceConfigRejectsAll(t *testing.T) {
	f := newFixture(t)
	f.v.Audiences = []string{""}
	c := f.claims()
	c["aud"] = []string{""}
	if _, err := f.v.Verify(t.Context(), sign(t, jwt.SigningMethodRS256, f.key, f.kid, c)); err == nil {
		t.Fatal("empty configured audience must not match anything")
	}
}

func TestMiddleware(t *testing.T) {
	f := newFixture(t)
	var served atomic.Int32
	var gotID Identity
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		gotID, _ = IdentityFrom(r.Context())
		_, _ = w.Write([]byte("ok"))
	})
	var rejected atomic.Int32
	h := Middleware(f.v, func(*http.Request, error) { rejected.Add(1) }, next)
	good := sign(t, jwt.SigningMethodRS256, f.key, f.kid, f.claims())

	do := func(path, token string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set(AccessHeader, token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	// The skip route needs no token and never reaches the verifier.
	if code := do("/healthz", ""); code != 200 {
		t.Fatalf("/healthz = %d", code)
	}
	if rejected.Load() != 0 {
		t.Fatal("/healthz went through verification")
	}
	// Every other path, including look-alikes, needs a valid token.
	for _, p := range []string{"/", "/api/v1/summary", "/healthz/", "//healthz", "/healthz/x", "/HEALTHZ", "/api/v1/../healthz"} {
		before := served.Load()
		if code := do(p, ""); code != http.StatusUnauthorized {
			t.Errorf("%s without token = %d, want 401", p, code)
		}
		if served.Load() != before {
			t.Errorf("%s reached the handler without a token", p)
		}
	}
	// A cookie is not accepted in place of the header.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/summary", nil)
	r.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: good})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("cookie-only request = %d, want 401", w.Code)
	}
	// Bad token: 401, no detail leaked.
	r = httptest.NewRequest(http.MethodGet, "/api/v1/summary", nil)
	r.Header.Set(AccessHeader, "garbage")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || w.Body.String() != "unauthorized\n" {
		t.Errorf("bad token = %d %q", w.Code, w.Body.String())
	}
	// Good token reaches the handler with the identity attached.
	if code := do("/api/v1/summary", good); code != 200 {
		t.Fatalf("valid token = %d", code)
	}
	if gotID.Subject != "user-123" || gotID.Email != "octocat@example.com" {
		t.Fatalf("identity in context = %+v", gotID)
	}
}

func TestJWKSCacheRefreshIsRateLimited(t *testing.T) {
	f := newFixture(t)
	now := testNow
	cache := &JWKSCache{URL: f.jwks.URL, Client: f.jwks.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour, Now: func() time.Time { return now }}
	if _, err := cache.Key(t.Context(), f.kid); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Key(t.Context(), f.kid); err != nil || f.hits.Load() != 1 {
		t.Fatalf("known kid should hit the cache: err=%v hits=%d", err, f.hits.Load())
	}
	// A flood of unknown kids must not refetch inside MinRefresh.
	for range 20 {
		if _, err := cache.Key(t.Context(), "forged"); err == nil {
			t.Fatal("forged kid accepted")
		}
	}
	if f.hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1 (rate limited)", f.hits.Load())
	}
	// After MinRefresh a rotated key is picked up.
	now = now.Add(2 * time.Minute)
	f.kid = "kid-2"
	if _, err := cache.Key(t.Context(), "kid-2"); err != nil {
		t.Fatalf("rotated key not picked up: %v", err)
	}
}

func TestJWKSCacheFailsClosedWhenEndpointDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", 500) }))
	defer srv.Close()
	cache := &JWKSCache{URL: srv.URL, Client: srv.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour}
	if _, err := cache.Key(t.Context(), "any"); err == nil {
		t.Fatal("expected error with no keys available")
	}
}

func TestJWKSCacheOutage(t *testing.T) {
	f := newFixture(t)
	var down atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "boom", 500)
			return
		}
		_, _ = w.Write(jwksJSON(f.kid, &f.key.PublicKey))
	}))
	defer srv.Close()
	now := testNow
	cache := &JWKSCache{URL: srv.URL, Client: srv.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour, Now: func() time.Time { return now }}
	if _, err := cache.Key(t.Context(), f.kid); err != nil {
		t.Fatal(err)
	}
	down.Store(true)

	// Past TTL with the endpoint down: the known key still works, and failed
	// attempts are rate limited to one per MinRefresh.
	now = now.Add(2 * time.Hour)
	before := hits.Load()
	for range 50 {
		if _, err := cache.Key(t.Context(), f.kid); err != nil {
			t.Fatalf("known key within MaxStale rejected: %v", err)
		}
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("fetch attempts during outage = %d, want 1", got)
	}
	// Forged kids fail fast without hammering the endpoint.
	for range 50 {
		if _, err := cache.Key(t.Context(), "forged"); err == nil {
			t.Fatal("forged kid accepted")
		}
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("fetch attempts after forged kids = %d, want 1", got)
	}
	// Beyond MaxStale the stale key is no longer trusted.
	now = now.Add(25 * time.Hour)
	if _, err := cache.Key(t.Context(), f.kid); err == nil {
		t.Fatal("key older than MaxStale still trusted during outage")
	}
	// Recovery.
	down.Store(false)
	now = now.Add(2 * time.Minute)
	if _, err := cache.Key(t.Context(), f.kid); err != nil {
		t.Fatalf("no recovery after outage: %v", err)
	}
}

func TestJWKSCacheColdBurstAllSucceed(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		<-release // hold the first fetch open so the burst piles up behind it
		_, _ = w.Write(jwksJSON(f.kid, &f.key.PublicKey))
	}))
	defer srv.Close()
	cache := &JWKSCache{URL: srv.URL, Client: srv.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour}

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cache.Key(t.Context(), f.kid)
			errs <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("valid request rejected during cold start: %v", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", hits.Load())
	}
}

func TestJWKSCacheClientDisconnectDoesNotBurnFetch(t *testing.T) {
	f := newFixture(t)
	cache := &JWKSCache{URL: f.jwks.URL, Client: f.jwks.Client(), TTL: time.Hour, MinRefresh: time.Minute, MaxStale: 24 * time.Hour}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // caller already gone
	if _, err := cache.Key(ctx, f.kid); err != nil {
		t.Fatalf("fetch should be detached from the caller context: %v", err)
	}
	if _, err := cache.Key(t.Context(), f.kid); err != nil {
		t.Fatal(err)
	}
}
