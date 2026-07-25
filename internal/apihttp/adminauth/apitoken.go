package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// TokenInfo is a validated API token's owner (as seen by the authenticator).
type TokenInfo struct {
	ID       string
	UserName string
}

// TokenStore is the minimal token-lookup adminauth needs (satisfied by the
// service/store layer). LookupToken verifies the SHA-256 hash and that the token
// is live and its owning account is enabled; ok=false otherwise. It should also
// record last-used (fire-and-forget) — kept inside the impl so the authenticator
// stays pure.
type TokenStore interface {
	LookupToken(ctx context.Context, tokenHash string) (TokenInfo, bool)
}

// tokenAuthenticator authenticates the CLI/CI via a bearer API token. Not
// Interactive (no browser flow).
type tokenAuthenticator struct{ store TokenStore }

func (t *tokenAuthenticator) Name() string { return "apitoken" }

func (t *tokenAuthenticator) Authenticate(r *http.Request) (*Identity, bool) {
	tok := bearerToken(r)
	if tok == "" {
		return nil, false
	}
	sum := sha256.Sum256([]byte(tok))
	info, ok := t.store.LookupToken(r.Context(), hex.EncodeToString(sum[:]))
	if !ok {
		return nil, false
	}
	return &Identity{Subject: info.UserName, Via: "apitoken"}, true
}

// bearerToken extracts a Bearer credential, but only a kube-claw API token
// (prefix "claw_") — so a runner's claw session token (also Bearer, on the agent
// listener) can never be mistaken for an admin credential here.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if !strings.HasPrefix(h, p) {
		return ""
	}
	tok := strings.TrimSpace(h[len(p):])
	if !strings.HasPrefix(tok, APITokenPrefix) {
		return ""
	}
	return tok
}

// APITokenPrefix marks a kube-claw admin API token.
const APITokenPrefix = "claw_"
