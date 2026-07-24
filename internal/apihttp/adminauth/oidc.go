package adminauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookieName = "claw_admin_session"
	stateCookieName   = "claw_admin_state"
	sessionTTL        = 8 * time.Hour
	loginFlowTTL      = 10 * time.Minute

	oidcLoginPath    = "/admin/auth/login"
	oidcCallbackPath = "/admin/auth/callback"
	oidcLogoutPath   = "/admin/auth/logout"
)

// oidcAuthenticator implements Authorization Code + PKCE against a
// bring-your-own OIDC provider. Verified logins set a stateless signed session
// cookie; every request re-verifies the cookie (signature, expiry, and the
// allowed-domain rule, so removing a domain invalidates live sessions).
type oidcAuthenticator struct {
	verifier       *oidc.IDTokenVerifier
	oauth          oauth2.Config
	allowedDomains []string
	cookies        *cookieSigner
	secureCookies  bool
}

// oidcParams configures the OIDC authenticator.
type oidcParams struct {
	Issuer         string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	AllowedDomains []string
	CookieKey      []byte
	SecureCookies  bool
}

func newOIDC(ctx context.Context, p oidcParams) (*oidcAuthenticator, error) {
	provider, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %q: %w", p.Issuer, err)
	}
	return &oidcAuthenticator{
		verifier: provider.Verifier(&oidc.Config{ClientID: p.ClientID}),
		oauth: oauth2.Config{
			ClientID:     p.ClientID,
			ClientSecret: p.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  p.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		allowedDomains: p.AllowedDomains,
		cookies:        newCookieSigner(p.CookieKey),
		secureCookies:  p.SecureCookies,
	}, nil
}

func (o *oidcAuthenticator) Name() string         { return "oidc" }
func (o *oidcAuthenticator) LoginPath() string    { return oidcLoginPath }
func (o *oidcAuthenticator) CallbackPath() string { return oidcCallbackPath }
func (o *oidcAuthenticator) LogoutPath() string   { return oidcLogoutPath }

// Authenticate verifies the session cookie. No cookie / bad / expired → not
// authenticated (the middleware redirects browsers to LoginRedirect).
func (o *oidcAuthenticator) Authenticate(r *http.Request) (*Identity, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, false
	}
	sc, err := o.cookies.verify(c.Value)
	if err != nil {
		return nil, false
	}
	// Re-check the domain rule on every request so removing an allowed domain
	// invalidates already-issued sessions.
	if !o.domainAllowed(sc.Email) {
		return nil, false
	}
	return &Identity{Subject: sc.Subject, Email: sc.Email, Via: "oidc"}, true
}

// LoginRedirect starts Authorization Code + PKCE: it stashes state + PKCE
// verifier + nonce in a short-lived signed cookie and 302s to the IdP.
func (o *oidcAuthenticator) LoginRedirect(w http.ResponseWriter, r *http.Request) {
	state := randToken()
	nonce := randToken()
	verifier := oauth2.GenerateVerifier()

	// state|nonce|verifier, signed, short TTL. Reuse the session cookie signer.
	flow := o.cookies.sign(sessionCookie{
		Subject: state,
		Email:   nonce + "|" + verifier,
		Exp:     time.Now().Add(loginFlowTTL).Unix(),
	})
	http.SetCookie(w, o.newCookie(stateCookieName, flow, loginFlowTTL))

	url := o.oauth.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, url, http.StatusFound)
}

// Callback validates state, exchanges the code (with the PKCE verifier),
// verifies the ID token + nonce, enforces the domain rule, and sets the session
// cookie.
func (o *oidcAuthenticator) Callback(w http.ResponseWriter, r *http.Request) {
	flowCookie, err := r.Cookie(stateCookieName)
	if err != nil {
		http.Error(w, "no login in progress", http.StatusBadRequest)
		return
	}
	flow, err := o.cookies.verify(flowCookie.Value)
	if err != nil {
		http.Error(w, "login expired, try again", http.StatusBadRequest)
		return
	}
	nonce, verifier, ok := strings.Cut(flow.Email, "|")
	if !ok {
		http.Error(w, "bad login state", http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("state") != flow.Subject {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	// Clear the flow cookie regardless of outcome.
	http.SetCookie(w, o.expireCookie(stateCookieName))

	oauth2Token, err := o.oauth.Exchange(r.Context(), r.URL.Query().Get("code"),
		oauth2.VerifierOption(verifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawID, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		http.Error(w, "no id_token in response", http.StatusBadGateway)
		return
	}
	idToken, err := o.verifier.Verify(r.Context(), rawID)
	if err != nil {
		http.Error(w, "id_token verification failed", http.StatusUnauthorized)
		return
	}
	if idToken.Nonce != nonce {
		http.Error(w, "nonce mismatch", http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
		Subject  string `json:"sub"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "bad id_token claims", http.StatusUnauthorized)
		return
	}
	if !o.domainAllowed(claims.Email) {
		http.Error(w, "your account's domain is not allowed for this admin console", http.StatusForbidden)
		return
	}

	session := o.cookies.sign(sessionCookie{
		Subject: claims.Subject,
		Email:   claims.Email,
		Exp:     time.Now().Add(sessionTTL).Unix(),
	})
	http.SetCookie(w, o.newCookie(sessionCookieName, session, sessionTTL))
	http.Redirect(w, r, "/ui", http.StatusFound)
}

// Logout clears the session cookie.
func (o *oidcAuthenticator) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, o.expireCookie(sessionCookieName))
	http.Redirect(w, r, "/ui", http.StatusFound)
}

// domainAllowed enforces the allowed-domain rule. An empty allow-list permits
// any authenticated account (issuer trust is the only gate); a non-empty list
// requires the email's domain to match.
func (o *oidcAuthenticator) domainAllowed(email string) bool {
	if len(o.allowedDomains) == 0 {
		return true
	}
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false
	}
	for _, d := range o.allowedDomains {
		if strings.EqualFold(strings.TrimSpace(d), domain) {
			return true
		}
	}
	return false
}

func (o *oidcAuthenticator) newCookie(name, value string, ttl time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   o.secureCookies,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(ttl),
		MaxAge:   int(ttl.Seconds()),
	}
}

func (o *oidcAuthenticator) expireCookie(name string) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   o.secureCookies,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
}

func randToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
