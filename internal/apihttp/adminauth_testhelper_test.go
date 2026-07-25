package apihttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"golang.org/x/crypto/bcrypt"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
)

// fakeAdminStore is an in-memory AccountStore + TokenStore for the apihttp admin
// tests (avoids standing up the full accounts.Service + sqlite for auth wiring
// tests). The account layer itself is unit-tested in internal/accounts and
// internal/apihttp/adminauth.
type fakeAdminStore struct {
	pwHash    string // for user "admin"
	tokenHash string // SHA-256 hex of a valid token, "" = none
}

func (f *fakeAdminStore) LookupUser(_ context.Context, name string) (adminauth.Account, bool) {
	if name != "admin" {
		return adminauth.Account{}, false
	}
	return adminauth.Account{Name: "admin", PasswordHash: f.pwHash}, true
}

func (f *fakeAdminStore) LookupToken(_ context.Context, hash string) (adminauth.TokenInfo, bool) {
	if f.tokenHash != "" && hash == f.tokenHash {
		return adminauth.TokenInfo{ID: "t1", UserName: "admin"}, true
	}
	return adminauth.TokenInfo{}, false
}

const testCookieKey = "0123456789abcdef0123456789abcdef"

// newTestAdminChain returns an admin chain backed by a fake store with a known
// admin password and a known API token, plus that raw token for use in requests.
func newTestAdminChain() (*adminauth.Chain, string) {
	h, _ := bcrypt.GenerateFromPassword([]byte("pw12345678"), bcrypt.MinCost)
	rawToken := adminauth.APITokenPrefix + "testtoken"
	sum := sha256.Sum256([]byte(rawToken))
	fs := &fakeAdminStore{pwHash: string(h), tokenHash: hex.EncodeToString(sum[:])}
	ch := adminauth.New(adminauth.Config{
		Accounts:  fs,
		Tokens:    fs,
		CookieKey: []byte(testCookieKey),
	})
	return ch, rawToken
}

// withToken adds the admin bearer token to a request.
func withToken(r *http.Request, token string) *http.Request {
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}
