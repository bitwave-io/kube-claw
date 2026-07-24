package adminauth

import (
	"context"
	"net/http"
	"sync"
)

// ResolvedOIDC is the OIDC config with the client secret already decrypted by
// the service layer (adminauth never touches the cipher).
type ResolvedOIDC struct {
	Enabled        bool
	Issuer         string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	AllowedDomains []string
	// Version changes whenever the stored config changes (e.g. updated_at), so
	// the lazy builder knows to rebuild. Empty when no config exists.
	Version string
}

// OIDCConfigSource returns the current OIDC config from the DB.
type OIDCConfigSource interface {
	CurrentOIDC(ctx context.Context) (ResolvedOIDC, bool)
}

// lazyOIDC builds (and caches) an oidcAuthenticator from DB config, rebuilding
// only when the stored config version changes. OIDC discovery does network I/O,
// so we don't rebuild per request. When OIDC is disabled/unset, Authenticate is
// a no-op (returns false) and the interactive routes are inert.
type lazyOIDC struct {
	src           OIDCConfigSource
	cookieKey     []byte
	secureCookies bool

	mu          sync.Mutex
	builtVer    string
	built       *oidcAuthenticator
	buildErr    error
	lastEnabled bool
}

func newLazyOIDC(src OIDCConfigSource, cookieKey []byte, secure bool) *lazyOIDC {
	return &lazyOIDC{src: src, cookieKey: cookieKey, secureCookies: secure}
}

func (l *lazyOIDC) Name() string { return "oidc" }

// current returns the built authenticator for the current config, or nil if OIDC
// is disabled/unset/failed-to-build.
func (l *lazyOIDC) current(ctx context.Context) *oidcAuthenticator {
	cfg, ok := l.src.CurrentOIDC(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastEnabled = ok && cfg.Enabled
	if !ok || !cfg.Enabled || cfg.Issuer == "" || cfg.ClientID == "" {
		l.built, l.builtVer, l.buildErr = nil, "", nil
		return nil
	}
	if l.built != nil && l.builtVer == cfg.Version {
		return l.built // unchanged
	}
	// Rebuild (discovery). A failure leaves OIDC unavailable until fixed; the
	// account login still works, so admins aren't locked out.
	o, err := newOIDC(ctx, oidcParams{
		Issuer:         cfg.Issuer,
		ClientID:       cfg.ClientID,
		ClientSecret:   cfg.ClientSecret,
		RedirectURL:    cfg.RedirectURL,
		AllowedDomains: cfg.AllowedDomains,
		CookieKey:      l.cookieKey,
		SecureCookies:  l.secureCookies,
	})
	l.built, l.builtVer, l.buildErr = o, cfg.Version, err
	if err != nil {
		return nil
	}
	return o
}

// enabled reports whether OIDC is configured & enabled (drives the "Sign in with
// SSO" link on the account login page).
func (l *lazyOIDC) enabled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastEnabled
}

func (l *lazyOIDC) Authenticate(r *http.Request) (*Identity, bool) {
	o := l.current(r.Context())
	if o == nil {
		return nil, false
	}
	return o.Authenticate(r)
}

// The interactive OIDC routes delegate to the currently-built authenticator.
func (l *lazyOIDC) LoginRedirect(w http.ResponseWriter, r *http.Request) {
	if o := l.current(r.Context()); o != nil {
		o.LoginRedirect(w, r)
		return
	}
	http.Error(w, "OIDC is not enabled", http.StatusNotFound)
}

func (l *lazyOIDC) Callback(w http.ResponseWriter, r *http.Request) {
	if o := l.current(r.Context()); o != nil {
		o.Callback(w, r)
		return
	}
	http.Error(w, "OIDC is not enabled", http.StatusNotFound)
}

func (l *lazyOIDC) Logout(w http.ResponseWriter, r *http.Request) {
	if o := l.current(r.Context()); o != nil {
		o.Logout(w, r)
		return
	}
	http.SetCookie(w, expireSessionCookie(sessionCookieName, l.secureCookies))
	http.Redirect(w, r, loginPath, http.StatusFound)
}

func (l *lazyOIDC) LoginPath() string    { return oidcLoginPath }
func (l *lazyOIDC) CallbackPath() string { return oidcCallbackPath }
func (l *lazyOIDC) LogoutPath() string   { return oidcLogoutPath }
