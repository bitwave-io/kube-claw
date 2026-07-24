package adminauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// sessionCookie is the payload of the admin session cookie. It is stateless: the
// server keeps no session store, so any controller replica can verify it. Signed
// (HMAC-SHA256) with a per-process key — a restart invalidates live sessions and
// forces re-login, which is acceptable for an admin surface.
type sessionCookie struct {
	Subject string `json:"sub"`
	Email   string `json:"email"`
	Exp     int64  `json:"exp"` // unix seconds
}

// cookieSigner signs and verifies session cookies. Mirrors identity.Signer's
// approach (random per-process HMAC key) but is independent so adminauth carries
// no dependency on the run-token signer's private key.
type cookieSigner struct{ key []byte }

func newCookieSigner(key []byte) *cookieSigner {
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key) // a failed read leaves a zero key; sessions still work within the process
	}
	return &cookieSigner{key: key}
}

// sign returns "<b64url payload>.<b64url mac>".
func (c *cookieSigner) sign(sc sessionCookie) string {
	payload, _ := json.Marshal(sc)
	b := base64.RawURLEncoding.EncodeToString(payload)
	mac := c.mac(b)
	return b + "." + mac
}

// verify checks the signature and expiry, returning the payload on success.
func (c *cookieSigner) verify(token string) (sessionCookie, error) {
	b, sig, ok := strings.Cut(token, ".")
	if !ok {
		return sessionCookie{}, fmt.Errorf("malformed session cookie")
	}
	if !hmac.Equal([]byte(c.mac(b)), []byte(sig)) {
		return sessionCookie{}, fmt.Errorf("bad session signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(b)
	if err != nil {
		return sessionCookie{}, fmt.Errorf("bad session payload: %w", err)
	}
	var sc sessionCookie
	if err := json.Unmarshal(raw, &sc); err != nil {
		return sessionCookie{}, fmt.Errorf("bad session json: %w", err)
	}
	if time.Now().Unix() >= sc.Exp {
		return sessionCookie{}, fmt.Errorf("session expired")
	}
	return sc, nil
}

func (c *cookieSigner) mac(b string) string {
	h := hmac.New(sha256.New, c.key)
	h.Write([]byte(b))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// newSessionCookie builds a signed-value session cookie (HttpOnly, Lax, and
// Secure in TLS deployments). Shared by the account and OIDC mechanisms.
func newSessionCookie(name, value string, ttl time.Duration, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(ttl),
		MaxAge:   int(ttl.Seconds()),
	}
}

// expireSessionCookie returns a cookie that clears name.
func expireSessionCookie(name string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
}
