package ui

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// KeyProvider resolves a JWT signing key by key ID.
type KeyProvider interface {
	Key(ctx context.Context, kid string) (*rsa.PublicKey, error)
}

// JWKSCache fetches the Cloudflare Access team keys and caches them.
//
//   - Keys are refreshed after TTL, and when an unknown kid shows up (keys
//     rotate). Every fetch attempt, successful or not, is rate limited to one
//     per MinRefresh, so a flood of forged kids or an unreachable endpoint
//     cannot turn the UI into a request amplifier or pile requests up.
//   - Only one fetch runs at a time and no lock is held during the network
//     call. A request whose key is already cached never waits. A request
//     without a usable key (cold cache, rotated kid) waits for the in-flight
//     fetch (bounded by its own context and the client timeout) and then
//     re-checks the cache, so a burst after a restart is not rejected.
//   - The fetch is detached from the caller's context: a client that
//     disconnects cannot burn the attempt for everyone else.
//   - Known keys keep working through an outage, but only for MaxStale after
//     the last successful fetch; after that verification fails closed.
type JWKSCache struct {
	URL        string
	Client     *http.Client
	TTL        time.Duration
	MinRefresh time.Duration
	MaxStale   time.Duration
	Now        func() time.Time

	mu       sync.Mutex    // guards the fields below
	inflight chan struct{} // non-nil while a fetch runs; closed when it ends
	keys     map[string]*rsa.PublicKey
	fetched  time.Time // last successful fetch
	attempt  time.Time // last fetch attempt
}

// NewJWKSCache returns a cache for the team's certs endpoint.
func NewJWKSCache(teamDomain string) *JWKSCache {
	return &JWKSCache{
		URL:        teamDomain + "/cdn-cgi/access/certs",
		Client:     &http.Client{Timeout: 10 * time.Second},
		TTL:        time.Hour,
		MinRefresh: time.Minute,
		MaxStale:   24 * time.Hour,
	}
}

func (c *JWKSCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

var errUnknownKey = errors.New("unknown signing key")

// lookup returns the key if it is cached and not older than MaxStale, and
// whether the cache is due for a refresh.
func (c *JWKSCache) lookup(kid string, now time.Time) (key *rsa.PublicKey, refresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && now.Sub(c.fetched) < c.MaxStale {
		key = c.keys[kid]
	}
	stale := c.keys == nil || now.Sub(c.fetched) >= c.TTL
	canTry := c.attempt.IsZero() || now.Sub(c.attempt) >= c.MinRefresh
	return key, (key == nil || stale) && canTry
}

// acquire claims the single fetch slot. If another fetch is running it either
// returns false at once (block=false) or waits for it to end and returns
// false so the caller re-checks the cache (block=true).
func (c *JWKSCache) acquire(ctx context.Context, block bool) (release func(), ok bool, err error) {
	c.mu.Lock()
	if c.inflight == nil {
		// Re-check the rate limit under the same lock that claims the slot,
		// and record the attempt here, so two callers cannot both fetch
		// inside MinRefresh.
		now := c.now()
		if !c.attempt.IsZero() && now.Sub(c.attempt) < c.MinRefresh {
			c.mu.Unlock()
			return nil, false, nil
		}
		c.attempt = now
		ch := make(chan struct{})
		c.inflight = ch
		c.mu.Unlock()
		return func() {
			c.mu.Lock()
			c.inflight = nil
			c.mu.Unlock()
			close(ch)
		}, true, nil
	}
	ch := c.inflight
	c.mu.Unlock()
	if !block {
		return nil, false, nil
	}
	select {
	case <-ch:
		return nil, false, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (c *JWKSCache) running() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inflight
}

// Key implements KeyProvider.
func (c *JWKSCache) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	for {
		key, refresh := c.lookup(kid, c.now())
		if !refresh {
			if key != nil {
				return key, nil
			}
			// No key and no new fetch allowed. If one is running, its result
			// may contain the key, so wait for it.
			if ch := c.running(); ch != nil {
				select {
				case <-ch:
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, errUnknownKey
		}
		release, ok, err := c.acquire(ctx, key == nil)
		if err != nil {
			return nil, err
		}
		if !ok {
			if key != nil {
				return key, nil // a refresh is running; the known key is fine
			}
			continue // a fetch just ended: re-check the cache
		}
		defer release()
		return c.refresh(ctx, kid, key)
	}
}

// refresh performs the fetch. The caller holds the fetch slot.
func (c *JWKSCache) refresh(ctx context.Context, kid string, known *rsa.PublicKey) (*rsa.PublicKey, error) {
	now := c.now()
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	keys, err := c.fetch(fctx)
	if err != nil {
		if known != nil {
			return known, nil // within MaxStale: keep serving the known key
		}
		return nil, fmt.Errorf("fetch signing keys: %w", err)
	}
	c.mu.Lock()
	c.keys, c.fetched = keys, now
	c.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errUnknownKey
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (c *JWKSCache) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certs endpoint returned %s", resp.Status)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pub, err := k.rsaKey()
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable RSA keys in certs response")
	}
	return keys, nil
}

func (k jwk) rsaKey() (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if pub.N.BitLen() < 2048 || pub.E < 3 {
		return nil, errors.New("weak RSA key")
	}
	return pub, nil
}
