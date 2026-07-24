package adminauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// mockIDP is a minimal OIDC issuer: discovery, JWKS, and a token endpoint that
// mints a signed ID token for a fixed email. Enough to exercise the callback.
type mockIDP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	signer jose.Signer
	email  string
	nonce  string // set by the test to the nonce it expects echoed back
}

func newMockIDP(t *testing.T, email string) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"))
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIDP{key: key, signer: sig, email: email}
	mux := http.NewServeMux()
	m.srv = httptest.NewServer(mux)

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.srv.URL,
			"authorization_endpoint":                m.srv.URL + "/auth",
			"token_endpoint":                        m.srv.URL + "/token",
			"jwks_uri":                              m.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: key.Public(), KeyID: "test-key", Algorithm: "RS256", Use: "sig",
		}}}
		_ = json.NewEncoder(w).Encode(jwks)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		idt := m.mintIDToken(t, m.srv.URL)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "token_type": "Bearer", "id_token": idt,
		})
	})
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIDP) mintIDToken(t *testing.T, issuer string) string {
	t.Helper()
	claims := map[string]any{
		"iss":            issuer,
		"aud":            "client-1",
		"sub":            "user-sub-1",
		"email":          m.email,
		"email_verified": true,
		"nonce":          m.nonce,
		"exp":            time.Now().Add(time.Hour).Unix(),
		"iat":            time.Now().Unix(),
	}
	raw, err := jwt.Signed(m.signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// driveCallback runs LoginRedirect to capture the state/nonce cookie, mirrors the
// IdP's redirect back to Callback, and returns the recorder.
func TestOIDCFullFlow(t *testing.T) {
	idp := newMockIDP(t, "pat@bitwave.io")
	o, err := newOIDC(context.Background(), oidcParams{
		Issuer:         idp.srv.URL,
		ClientID:       "client-1",
		ClientSecret:   "secret",
		RedirectURL:    "https://claw.example/admin/auth/callback",
		AllowedDomains: []string{"bitwave.io"},
		CookieKey:      []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step 1: LoginRedirect sets the flow cookie and 302s with a state param.
	lr := httptest.NewRecorder()
	o.LoginRedirect(lr, httptest.NewRequest("GET", "/admin/auth/login", nil))
	if lr.Code != http.StatusFound {
		t.Fatalf("login redirect = %d, want 302", lr.Code)
	}
	loc, _ := url.Parse(lr.Header().Get("Location"))
	state := loc.Query().Get("state")
	nonce := loc.Query().Get("nonce")
	if state == "" || nonce == "" {
		t.Fatalf("auth URL missing state/nonce: %s", lr.Header().Get("Location"))
	}
	idp.nonce = nonce // the IdP echoes the nonce into the ID token
	flowCookie := lr.Result().Cookies()[0]

	// Step 2: Callback with matching state + the flow cookie completes the login.
	cb := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/auth/callback?state="+state+"&code=abc", nil)
	req.AddCookie(flowCookie)
	o.Callback(cb, req)
	if cb.Code != http.StatusFound {
		t.Fatalf("callback = %d, want 302 (body: %s)", cb.Code, cb.Body)
	}
	// A session cookie must be set and then authenticate a subsequent request.
	var session *http.Cookie
	for _, c := range cb.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("callback did not set a session cookie")
	}
	authed := httptest.NewRequest("GET", "/ui", nil)
	authed.AddCookie(session)
	if id, ok := o.Authenticate(authed); !ok || id.Email != "pat@bitwave.io" {
		t.Fatalf("session cookie must authenticate: id=%+v ok=%v", id, ok)
	}
}

func TestOIDCCallbackRejectsStateMismatch(t *testing.T) {
	idp := newMockIDP(t, "pat@bitwave.io")
	o, err := newOIDC(context.Background(), oidcParams{
		Issuer: idp.srv.URL, ClientID: "client-1", ClientSecret: "secret",
		CookieKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	lr := httptest.NewRecorder()
	o.LoginRedirect(lr, httptest.NewRequest("GET", "/admin/auth/login", nil))
	flowCookie := lr.Result().Cookies()[0]

	cb := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/auth/callback?state=WRONG&code=abc", nil)
	req.AddCookie(flowCookie)
	o.Callback(cb, req)
	if cb.Code != http.StatusBadRequest {
		t.Fatalf("state mismatch = %d, want 400", cb.Code)
	}
}

func TestOIDCCallbackRejectsDisallowedDomain(t *testing.T) {
	idp := newMockIDP(t, "intruder@evil.com")
	o, err := newOIDC(context.Background(), oidcParams{
		Issuer: idp.srv.URL, ClientID: "client-1", ClientSecret: "secret",
		AllowedDomains: []string{"bitwave.io"},
		CookieKey:      []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	lr := httptest.NewRecorder()
	o.LoginRedirect(lr, httptest.NewRequest("GET", "/admin/auth/login", nil))
	loc, _ := url.Parse(lr.Header().Get("Location"))
	idp.nonce = loc.Query().Get("nonce")
	flowCookie := lr.Result().Cookies()[0]

	cb := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/auth/callback?state="+loc.Query().Get("state")+"&code=abc", nil)
	req.AddCookie(flowCookie)
	o.Callback(cb, req)
	if cb.Code != http.StatusForbidden {
		t.Fatalf("disallowed domain = %d, want 403 (body: %s)", cb.Code, strings.TrimSpace(cb.Body.String()))
	}
}
