// Package ui is the Heimdall operator UI server: Cloudflare Access JWT
// authentication, a read-only informer cache and the JSON API.
package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AccessHeader carries the Cloudflare Access JWT, set by Cloudflare's edge on
// every request that passed the Access policy.
const AccessHeader = "Cf-Access-Jwt-Assertion"

// HealthPath is the only route that skips authentication.
const HealthPath = "/healthz"

// Identity is the verified caller. It is the only source of "who did this" for
// audit records; nothing else in the request is trusted for that.
type Identity struct {
	// Subject is the stable Cloudflare Access user ID (the `sub` claim).
	Subject string
	// Email is the identity provider email (the GitHub account email).
	Email string
}

// String is a log/audit friendly label.
func (i Identity) String() string {
	if i.Email != "" {
		return i.Email + " (" + i.Subject + ")"
	}
	return i.Subject
}

type identityKey struct{}

// IdentityFrom returns the verified identity stored by Middleware.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// Verifier validates Cloudflare Access JWTs.
type Verifier struct {
	// Issuer is the Access team domain URL, e.g. https://example.cloudflareaccess.com.
	Issuer string
	// Audiences are the Access application AUD tags that are accepted.
	Audiences []string
	// Keys resolves signing keys by key ID.
	Keys KeyProvider
	// Leeway tolerates small clock skew on exp/nbf/iat.
	Leeway time.Duration
	// Now overrides the clock in tests.
	Now func() time.Time
}

type accessClaims struct {
	jwt.RegisteredClaims
	Email string `json:"email"`
}

// Verify checks signature (RS256 only), issuer, audience and expiry, and
// returns the caller's identity.
func (v *Verifier) Verify(ctx context.Context, raw string) (Identity, error) {
	if raw == "" {
		return Identity{}, errors.New("missing token")
	}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(v.Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(v.Leeway),
	}
	if v.Now != nil {
		opts = append(opts, jwt.WithTimeFunc(v.Now))
	}
	var claims accessClaims
	_, err := jwt.NewParser(opts...).ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token has no kid")
		}
		return v.Keys.Key(ctx, kid)
	})
	if err != nil {
		return Identity{}, fmt.Errorf("invalid token: %w", err)
	}
	if !v.audienceOK(claims.Audience) {
		return Identity{}, errors.New("invalid token: audience not accepted")
	}
	if claims.Subject == "" {
		return Identity{}, errors.New("invalid token: no subject")
	}
	return Identity{Subject: claims.Subject, Email: claims.Email}, nil
}

func (v *Verifier) audienceOK(got jwt.ClaimStrings) bool {
	for _, g := range got {
		for _, want := range v.Audiences {
			if want != "" && g == want {
				return true
			}
		}
	}
	return false
}

// Middleware authenticates every request except exactly
// HealthPath. Anything it cannot verify is rejected with 401; the reason is
// logged through onReject but never sent to the client.
func Middleware(v *Verifier, onReject func(r *http.Request, err error), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == HealthPath {
			next.ServeHTTP(w, r)
			return
		}
		id, err := v.Verify(r.Context(), strings.TrimSpace(r.Header.Get(AccessHeader)))
		if err != nil {
			if onReject != nil {
				onReject(r, err)
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}
