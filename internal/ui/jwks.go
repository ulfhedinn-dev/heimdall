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
//     call; a request that cannot be answered from the cache while a fetch is
//     running fails fast instead of waiting.
//   - Known keys keep working through an outage, but only for MaxStale after
//     the last successful fetch; after that verification fails closed.
type JWKSCache struct {
	URL        string
	Client     *http.Client
	TTL        time.Duration
	MinRefresh time.Duration
	MaxStale   time.Duration
	Now        func() time.Time

	fetching sync.Mutex // held for the duration of a fetch
	mu       sync.Mutex // guards the fields below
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

// Key implements KeyProvider.
func (c *JWKSCache) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	key, refresh := c.lookup(kid, c.now())
	if !refresh {
		if key == nil {
			return nil, errUnknownKey
		}
		return key, nil
	}
	if !c.fetching.TryLock() {
		// Another request is already fetching: use what we have.
		if key == nil {
			return nil, errUnknownKey
		}
		return key, nil
	}
	defer c.fetching.Unlock()

	now := c.now()
	c.mu.Lock()
	c.attempt = now
	c.mu.Unlock()
	keys, err := c.fetch(ctx)
	if err != nil {
		if key != nil {
			return key, nil // within MaxStale: keep serving the known key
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
