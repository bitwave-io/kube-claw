package adminauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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

func TestBasicAuthenticator(t *testing.T) {
	b := &basicAuthenticator{password: "s3cret"}

	req := func(user, pass string, set bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/ui", nil)
		if set {
			r.SetBasicAuth(user, pass)
		}
		return r
	}

	if _, ok := b.Authenticate(req("admin", "s3cret", true)); !ok {
		t.Fatal("correct creds must pass")
	}
	if _, ok := b.Authenticate(req("admin", "wrong", true)); ok {
		t.Fatal("wrong password must fail")
	}
	if _, ok := b.Authenticate(req("root", "s3cret", true)); ok {
		t.Fatal("wrong user must fail")
	}
	if _, ok := b.Authenticate(req("", "", false)); ok {
		t.Fatal("missing header must fail")
	}
	if id, ok := b.Authenticate(req("admin", "s3cret", true)); ok && id.Via != "basic" {
		t.Fatalf("identity.Via = %q, want basic", id.Via)
	}
}

func TestChainFailClosed(t *testing.T) {
	// Neither OIDC nor basic configured → empty chain, authorizes nothing.
	ch, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if ch.Configured() {
		t.Fatal("empty config must not be Configured (fail closed)")
	}
	if _, ok := ch.Authenticate(httptest.NewRequest(http.MethodGet, "/ui", nil)); ok {
		t.Fatal("empty chain must authorize nothing")
	}
	if ch.Interactive() != nil {
		t.Fatal("no OIDC → no interactive member")
	}
}

func TestChainBasicOnly(t *testing.T) {
	ch, err := New(context.Background(), Config{BasicPassword: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !ch.Configured() {
		t.Fatal("basic password must make the chain Configured")
	}
	r := httptest.NewRequest(http.MethodGet, "/ui", nil)
	r.SetBasicAuth("admin", "pw")
	if _, ok := ch.Authenticate(r); !ok {
		t.Fatal("basic creds must authenticate through the chain")
	}
	if ch.Interactive() != nil {
		t.Fatal("basic-only chain must have no interactive member")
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
