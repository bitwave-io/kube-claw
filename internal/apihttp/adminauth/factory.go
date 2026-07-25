package adminauth

// Config wires the authenticator chain to the store + cipher at controller
// startup. All runtime auth config (accounts, tokens, OIDC settings) lives in the
// DB — this struct only carries process-level knobs.
type Config struct {
	Accounts AccountStore     // user lookup for the sign-in page
	Tokens   TokenStore       // API-token lookup for the CLI/CI
	OIDC     OIDCConfigSource // DB-backed OIDC config (lazy-built authenticator)

	// CookieKey signs admin session cookies. Empty = random per process
	// (sessions die on restart, forcing re-login).
	CookieKey []byte
	// SecureCookies sets the Secure flag (true for any TLS deployment).
	SecureCookies bool
}

// New builds the admin authenticator chain: OIDC (when DB-configured & enabled) →
// account session cookie → API token. The account mechanism is the interactive
// member (its HTML sign-in page is the browser login; OIDC is offered as a link
// on it when enabled). Fails closed when nothing authenticates (an empty chain is
// impossible here — account + token members are always present — but a request
// with no cookie/token still gets rejected, which is the desired closed state).
func New(cfg Config) *Chain {
	ch := &Chain{}

	var oidc *lazyOIDC
	if cfg.OIDC != nil {
		oidc = newLazyOIDC(cfg.OIDC, cfg.CookieKey, cfg.SecureCookies)
		ch.members = append(ch.members, oidc)
	}

	acct := newAccountAuthenticator(cfg.Accounts, cfg.CookieKey, cfg.SecureCookies,
		func() bool { return oidc != nil && oidc.enabled() })
	ch.members = append(ch.members, acct)
	ch.interactive = acct // the sign-in page is the primary browser login

	if cfg.Tokens != nil {
		ch.members = append(ch.members, &tokenAuthenticator{store: cfg.Tokens})
	}

	ch.oidc = oidc // so adminHandler can register the OIDC callback routes
	return ch
}
