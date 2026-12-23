package ui

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// csrfTTL is how long a rendered form stays submittable.
const csrfTTL = 2 * time.Hour

// CSRF issues and checks tokens for state-changing requests. A token is
// "<expiry unix>.<HMAC-SHA256(key, subject|expiry)>", bound to the verified
// Access identity, so a token copied from one operator is useless for another.
// The key is random per process: tokens stop working after a restart, which is
// fine because a form is re-rendered on every visit.
type CSRF struct {
	key []byte
	Now func() time.Time
}

// NewCSRF returns a CSRF with a fresh random key.
func NewCSRF() *CSRF {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("csrf: no randomness: " + err.Error())
	}
	return &CSRF{key: k}
}

func (c *CSRF) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *CSRF) mac(subject string, exp int64) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(subject))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatInt(exp, 10)))
	return m.Sum(nil)
}

// Token returns a token for the identity.
func (c *CSRF) Token(id Identity) string {
	exp := c.now().Add(csrfTTL).Unix()
	return strconv.FormatInt(exp, 10) + "." + base64.RawURLEncoding.EncodeToString(c.mac(id.Subject, exp))
}

// Check validates a token for the identity.
func (c *CSRF) Check(id Identity, tok string) error {
	if id.Subject == "" {
		return errors.New("no identity")
	}
	expS, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return errors.New("malformed token")
	}
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil {
		return errors.New("malformed token")
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, c.mac(id.Subject, exp)) {
		return errors.New("bad token")
	}
	if !c.now().Before(time.Unix(exp, 0)) {
		return errors.New("expired token")
	}
	return nil
}

// sameOrigin enforces the same-origin rule for a state-changing request. A
// browser always sends Origin on a cross-origin or POST request; a request
// with neither a matching Origin nor (as fallback) a matching Referer is
// refused, and Sec-Fetch-Site, when present, must say same-origin.
func sameOrigin(r *http.Request) error {
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
		return errors.New("cross-site request (Sec-Fetch-Site=" + s + ")")
	}
	src := r.Header.Get("Origin")
	if src == "" || src == "null" {
		src = r.Header.Get("Referer")
	}
	if src == "" || src == "null" {
		return errors.New("no Origin or Referer")
	}
	u, err := url.Parse(src)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
		return errors.New("origin does not match host")
	}
	return nil
}
