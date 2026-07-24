package adminauth

import (
	"crypto/subtle"
	"net/http"
)

// basicAuthenticator authenticates the admin CLI / CI / curl via HTTP Basic
// (user "admin"). This preserves the historical CLAW_ADMIN_PASSWORD credential
// so tooling keeps working alongside OIDC. It is never Interactive: a browser's
// own Basic dialog handles the challenge.
type basicAuthenticator struct{ password string }

func (b *basicAuthenticator) Name() string { return "basic" }

func (b *basicAuthenticator) Authenticate(r *http.Request) (*Identity, bool) {
	u, p, ok := r.BasicAuth()
	if !ok {
		return nil, false
	}
	// Constant-time compare on both fields to avoid leaking the username or
	// password length via timing.
	userOK := subtle.ConstantTimeCompare([]byte(u), []byte("admin")) == 1
	passOK := subtle.ConstantTimeCompare([]byte(p), []byte(b.password)) == 1
	if !userOK || !passOK {
		return nil, false
	}
	return &Identity{Subject: "admin", Via: "basic"}, true
}
