package adminauth

import (
	"context"
	"fmt"
)

// Config is the full admin-auth configuration, sourced from env/flags at
// controller startup.
type Config struct {
	// Basic auth (legacy CLAW_ADMIN_PASSWORD). Empty disables the basic member.
	BasicPassword string

	// OIDC. All four required fields must be set to enable OIDC.
	OIDCIssuer         string
	OIDCClientID       string
	OIDCClientSecret   string
	OIDCRedirectURL    string
	OIDCAllowedDomains []string

	// CookieKey signs admin session cookies. Empty = random per process
	// (sessions die on restart).
	CookieKey []byte

	// SecureCookies sets the Secure flag on session cookies. Should be true in
	// any TLS deployment; false is tolerated for local HTTP dev.
	SecureCookies bool
}

func (c Config) oidcEnabled() bool {
	return c.OIDCIssuer != "" && c.OIDCClientID != "" && c.OIDCClientSecret != ""
}

// New builds the authenticator chain. Selection:
//   - OIDC configured  → OIDC (browser) is added; basic is ALSO added if a
//     password is set (so the CLI/CI keep working).
//   - basic only       → basic.
//   - neither          → empty chain (Configured() == false) → the admin surface
//     must fail closed.
//
// New returns an error only if OIDC is configured but discovery fails — an
// install that asked for OIDC should not silently fall back to open/basic.
func New(ctx context.Context, cfg Config) (*Chain, error) {
	ch := &Chain{}
	if cfg.oidcEnabled() {
		o, err := newOIDC(ctx, oidcParams{
			Issuer:         cfg.OIDCIssuer,
			ClientID:       cfg.OIDCClientID,
			ClientSecret:   cfg.OIDCClientSecret,
			RedirectURL:    cfg.OIDCRedirectURL,
			AllowedDomains: cfg.OIDCAllowedDomains,
			CookieKey:      cfg.CookieKey,
			SecureCookies:  cfg.SecureCookies,
		})
		if err != nil {
			return nil, fmt.Errorf("admin OIDC: %w", err)
		}
		ch.members = append(ch.members, o)
		ch.interactive = o
	}
	if cfg.BasicPassword != "" {
		ch.members = append(ch.members, &basicAuthenticator{password: cfg.BasicPassword})
	}
	return ch, nil
}
