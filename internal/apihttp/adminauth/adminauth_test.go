package adminauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestCookieRoundTrip(t *testing.T) {
	cs := newCookieSigner([]byte("0123456789abcdef0123456789abcdef"))
	tok := cs.sign(sessionCookie{Subject: "sub-1", Email: "a@example.com", Exp: time.Now().Add(time.Hour).Unix()})

	sc, err := cs.verify(tok)
	if err != nil {
		t.Fatalf("verify valid cookie: %v", err)
	}
	if sc.Subject != "sub-1" || sc.Email != "a@example.com" {
		t.Fatalf("round-trip lost data: %+v", sc)
	}
}

func TestCookieRejectsTamperAndExpiry(t *testing.T) {
	cs := newCookieSigner([]byte("0123456789abcdef0123456789abcdef"))

	t.Run("tampered payload", func(t *testing.T) {
		tok := cs.sign(sessionCookie{Subject: "sub", Exp: time.Now().Add(time.Hour).Unix()})
		if _, err := cs.verify(tok + "x"); err == nil {
			t.Fatal("tampered cookie must be rejected")
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		other := newCookieSigner([]byte("ffffffffffffffffffffffffffffffff"))
		tok := cs.sign(sessionCookie{Subject: "sub", Exp: time.Now().Add(time.Hour).Unix()})
		if _, err := other.verify(tok); err == nil {
			t.Fatal("cookie signed with a different key must be rejected")
		}
	})

	t.Run("expired", func(t *testing.T) {
		tok := cs.sign(sessionCookie{Subject: "sub", Exp: time.Now().Add(-time.Second).Unix()})
		if _, err := cs.verify(tok); err == nil {
			t.Fatal("expired cookie must be rejected")
		}
	})

	t.Run("malformed", func(t *testing.T) {
		if _, err := cs.verify("not-a-cookie"); err == nil {
			t.Fatal("malformed cookie must be rejected")
		}
	})
}

// fakeStore is an in-memory AccountStore + TokenStore for adminauth tests.
type fakeStore struct {
	users  map[string]Account
	tokens map[string]TokenInfo // by SHA-256 hex
}

func (f *fakeStore) LookupUser(_ context.Context, name string) (Account, bool) {
	a, ok := f.users[name]
	return a, ok
}
func (f *fakeStore) LookupToken(_ context.Context, hash string) (TokenInfo, bool) {
	t, ok := f.tokens[hash]
	return t, ok
}

func bcryptHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestAccountLoginFlow(t *testing.T) {
	fs := &fakeStore{users: map[string]Account{"admin": {Name: "admin", PasswordHash: bcryptHash(t, "s3cretpw")}}}
	a := newAccountAuthenticator(fs, []byte("0123456789abcdef0123456789abcdef"), false, nil)

	// Bad password → login page (401), no cookie.
	bad := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader("username=admin&password=wrong"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRR := httptest.NewRecorder()
	a.Callback(badRR, bad)
	if badRR.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d, want 401", badRR.Code)
	}

	// Good password → 302 + session cookie that authenticates.
	good := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader("username=admin&password=s3cretpw"))
	good.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	a.Callback(rr, good)
	if rr.Code != http.StatusFound {
		t.Fatalf("good login = %d, want 302", rr.Code)
	}
	var session *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c
		}
	}
	if session == nil {
		t.Fatal("login set no session cookie")
	}
	authed := httptest.NewRequest(http.MethodGet, "/ui", nil)
	authed.AddCookie(session)
	if id, ok := a.Authenticate(authed); !ok || id.Subject != "admin" || id.Via != "account" {
		t.Fatalf("session must authenticate: id=%+v ok=%v", id, ok)
	}

	// Disabling the account invalidates the live session.
	fs.users["admin"] = Account{Name: "admin", Disabled: true}
	if _, ok := a.Authenticate(authed); ok {
		t.Fatal("disabled account's session must be rejected")
	}
}

func TestTokenAuthenticator(t *testing.T) {
	raw := APITokenPrefix + "abc123"
	sum := sha256.Sum256([]byte(raw))
	fs := &fakeStore{tokens: map[string]TokenInfo{hex.EncodeToString(sum[:]): {ID: "t1", UserName: "ci"}}}
	ta := &tokenAuthenticator{store: fs}

	valid := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
	valid.Header.Set("Authorization", "Bearer "+raw)
	if id, ok := ta.Authenticate(valid); !ok || id.Subject != "ci" || id.Via != "apitoken" {
		t.Fatalf("valid token must authenticate: id=%+v ok=%v", id, ok)
	}

	// A bearer without the claw_ prefix (e.g. a runner session token) is ignored.
	notClaw := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
	notClaw.Header.Set("Authorization", "Bearer eyJ.some.jwt")
	if _, ok := ta.Authenticate(notClaw); ok {
		t.Fatal("non-claw bearer must not authenticate as an admin token")
	}

	// Unknown token → rejected.
	unknown := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
	unknown.Header.Set("Authorization", "Bearer "+APITokenPrefix+"nope")
	if _, ok := ta.Authenticate(unknown); ok {
		t.Fatal("unknown token must be rejected")
	}
}

func TestChainOrderAndInteractive(t *testing.T) {
	fs := &fakeStore{
		users:  map[string]Account{"admin": {Name: "admin", PasswordHash: bcryptHash(t, "pw12345678")}},
		tokens: map[string]TokenInfo{},
	}
	ch := New(Config{Accounts: fs, Tokens: fs, CookieKey: []byte("0123456789abcdef0123456789abcdef")})
	if ch.Interactive() == nil {
		t.Fatal("chain must have an interactive (account) member")
	}
	// No credential → not authenticated (fail closed at the request level).
	if _, ok := ch.Authenticate(httptest.NewRequest(http.MethodGet, "/ui", nil)); ok {
		t.Fatal("no credential must not authenticate")
	}
}

func TestDomainAllowed(t *testing.T) {
	o := &oidcAuthenticator{allowedDomains: []string{"bitwave.io", "Example.COM"}}
	cases := []struct {
		email string
		want  bool
	}{
		{"pat@bitwave.io", true},
		{"pat@example.com", true}, // case-insensitive
		{"pat@evil.com", false},
		{"no-at-sign", false},
		{"", false},
	}
	for _, c := range cases {
		if got := o.domainAllowed(c.email); got != c.want {
			t.Errorf("domainAllowed(%q) = %v, want %v", c.email, got, c.want)
		}
	}

	// Empty allow-list permits any authenticated account.
	open := &oidcAuthenticator{}
	if !open.domainAllowed("anyone@anywhere.test") {
		t.Fatal("empty allowed-domains must permit any account")
	}
}

func TestOIDCSessionAuthenticate(t *testing.T) {
	cs := newCookieSigner([]byte("0123456789abcdef0123456789abcdef"))
	o := &oidcAuthenticator{cookies: cs, allowedDomains: []string{"bitwave.io"}}

	// Valid session cookie for an allowed domain authenticates.
	good := cs.sign(sessionCookie{Subject: "sub", Email: "pat@bitwave.io", Exp: time.Now().Add(time.Hour).Unix()})
	r := httptest.NewRequest(http.MethodGet, "/ui", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: good})
	if id, ok := o.Authenticate(r); !ok || id.Via != "oidc" || id.Email != "pat@bitwave.io" {
		t.Fatalf("valid session must authenticate: id=%+v ok=%v", id, ok)
	}

	// A session for a now-disallowed domain is rejected on verify (domain rule
	// re-checked every request).
	stale := cs.sign(sessionCookie{Subject: "sub", Email: "pat@evil.com", Exp: time.Now().Add(time.Hour).Unix()})
	r2 := httptest.NewRequest(http.MethodGet, "/ui", nil)
	r2.AddCookie(&http.Cookie{Name: sessionCookieName, Value: stale})
	if _, ok := o.Authenticate(r2); ok {
		t.Fatal("session for a disallowed domain must be rejected")
	}

	// No cookie → not authenticated.
	if _, ok := o.Authenticate(httptest.NewRequest(http.MethodGet, "/ui", nil)); ok {
		t.Fatal("no cookie must not authenticate")
	}
}
