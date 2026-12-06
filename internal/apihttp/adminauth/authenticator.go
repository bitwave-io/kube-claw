// Package adminauth gates kube-claw's administrative surface (the /ui dashboard
// and privileged /v1 routes). It is deliberately small but pluggable: one
// Authenticator implementation per mechanism, composed into a chain so an
// install can run OIDC for humans and HTTP basic for the CLI/CI at the same time.
//
// Security posture: the chain FAILS CLOSED. When nothing is configured, no
// request is authorized — the opposite of the historical fail-open behavior
// where an empty admin password meant "no auth". A dev escape hatch
// (AllowInsecure) restores open access for local work and tests.
package adminauth

import (
	"context"
	"net/http"
)

type ctxKey struct{}

// WithIdentity attaches an authenticated admin Identity to the context.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// IdentityFrom returns the admin Identity attached to the context, if any.
func IdentityFrom(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(*Identity)
	return id, ok
}

// Identity is the authenticated admin principal, attached to the request context
// for handlers and audit.
type Identity struct {
	Subject string // stable principal id (OIDC sub, or "admin" for basic)
	Email   string // email claim, when the mechanism provides one
	Via     string // which authenticator accepted the request: "account" | "apitoken" | "oidc"
	// Role is the console role ("admin" | "member"), resolved by the admin gate
	// after authentication — authenticators leave it empty.
	Role string
}

// Authenticator decides whether an incoming admin request carries a valid
// credential. Authenticate returns (nil, false) when the request is
// unauthenticated or the credential is invalid — it never writes a response; the
// caller (the admin middleware) decides between a 401 challenge and a browser
// redirect.
type Authenticator interface {
	// Name identifies the mechanism, for logs.
	Name() string
	// Authenticate reports the principal, or (nil, false) if unauthenticated.
	Authenticate(r *http.Request) (*Identity, bool)
}

// Interactive is the optional browser-login extension. Basic auth does not
// implement it (the browser's own Basic dialog handles the challenge); OIDC
// does, so the middleware can redirect an unauthenticated browser to the IdP and
// register the callback route. Adding a new redirect-based mechanism (GitHub,
// SAML) later means implementing this — no middleware changes.
type Interactive interface {
	Authenticator
	// LoginRedirect starts the interactive login (e.g. 302 to the IdP).
	LoginRedirect(w http.ResponseWriter, r *http.Request)
	// Callback completes the login and establishes the session (sets a cookie).
	Callback(w http.ResponseWriter, r *http.Request)
	// Logout clears the session.
	Logout(w http.ResponseWriter, r *http.Request)
	// LoginPath / CallbackPath / LogoutPath are the routes the admin mux must
	// register for this mechanism.
	LoginPath() string
	CallbackPath() string
	LogoutPath() string
}

// Chain tries each authenticator in order and returns the first success. An
// empty Chain authorizes nothing (fail closed). The primary Interactive member
// is the account sign-in page; oidc (when present) contributes its own
// login/callback routes as an alternative.
type Chain struct {
	members     []Authenticator
	interactive Interactive
	oidc        Interactive // OIDC routes (nil when OIDC isn't wired)
}

// OIDC returns the OIDC interactive routes, or nil when OIDC isn't configured in
// the deployment. Used by the router to register the callback endpoints.
func (c *Chain) OIDC() Interactive { return c.oidc }

// Authenticate returns the first member that accepts the request.
func (c *Chain) Authenticate(r *http.Request) (*Identity, bool) {
	for _, a := range c.members {
		if id, ok := a.Authenticate(r); ok {
			return id, true
		}
	}
	return nil, false
}

// Configured reports whether any authenticator is present. False = fail closed:
// the admin surface must refuse every request.
func (c *Chain) Configured() bool { return len(c.members) > 0 }

// Interactive returns the browser-login mechanism, or nil if none is configured.
func (c *Chain) Interactive() Interactive { return c.interactive }
