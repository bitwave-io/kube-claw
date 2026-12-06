package oidcissuer

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

func newTestIssuer(t *testing.T) (*Issuer, func() *Issuer) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(dir, "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := secrets.NewLocalCipher(filepath.Join(dir, "master.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	iss, err := New(ctx, st, cipher, "https://claw.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	reopen := func() *Issuer {
		again, err := New(ctx, st, cipher, "https://claw.example.com")
		if err != nil {
			t.Fatal(err)
		}
		return again
	}
	return iss, reopen
}

// verify parses raw against the issuer's published JWKS, like a relying party.
func verify(t *testing.T, iss *Issuer, raw, aud string) (jwt.Claims, Claims) {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	set := iss.JWKS()
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatalf("kid %q not in JWKS", tok.Headers[0].KeyID)
	}
	var std jwt.Claims
	var custom Claims
	if err := tok.Claims(keys[0].Key, &std, &custom); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if err := std.Validate(jwt.Expected{Issuer: iss.URL(), AnyAudience: jwt.Audience{aud}, Time: time.Now()}); err != nil {
		t.Fatalf("claims: %v", err)
	}
	return std, custom
}

func TestMintVerifiesAgainstJWKS(t *testing.T) {
	iss, _ := newTestIssuer(t)
	if iss.URL() != "https://claw.example.com" {
		t.Fatalf("trailing slash not trimmed: %q", iss.URL())
	}
	raw, exp, err := iss.MintAgent(Claims{
		Audience:       "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
		AgentNamespace: "claw-agents", Agent: "gcp-ops", RunID: "run-1", Credential: "gcp", ApprovedBy: "U1",
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(exp); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("default TTL off: %v", d)
	}
	std, c := verify(t, iss, raw, "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x")
	if std.Subject != "agent:claw-agents:gcp-ops" {
		t.Fatalf("sub = %q", std.Subject)
	}
	if c.RunID != "run-1" || c.Credential != "gcp" || c.ApprovedBy != "U1" || c.Agent != "gcp-ops" {
		t.Fatalf("custom claims = %+v", c)
	}
	if std.ID == "" {
		t.Fatal("no jti")
	}
}

func TestMintRequiresAudienceAndAgent(t *testing.T) {
	iss, _ := newTestIssuer(t)
	if _, _, err := iss.MintAgent(Claims{AgentNamespace: "ns", Agent: "a"}, 0); err == nil {
		t.Fatal("minted without an audience")
	}
	if _, _, err := iss.MintAgent(Claims{Audience: "x", AgentNamespace: "ns"}, 0); err == nil {
		t.Fatal("minted without an agent")
	}
}

// The keyring must survive a restart: a relying party holding the JWKS (GCP
// with an uploaded JWKS especially) would otherwise reject every new token.
func TestKeyringPersistsAcrossRestart(t *testing.T) {
	iss, reopen := newTestIssuer(t)
	raw, _, err := iss.MintAgent(Claims{Audience: "aud", AgentNamespace: "ns", Agent: "a"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	again := reopen()
	if a, b := iss.Keys()[0].KID, again.Keys()[0].KID; a != b {
		t.Fatalf("restart generated a new key: %s → %s", a, b)
	}
	verify(t, again, raw, "aud")
}

func TestRotateKeepsOldTokensVerifiable(t *testing.T) {
	iss, reopen := newTestIssuer(t)
	old, _, _ := iss.MintAgent(Claims{Audience: "aud", AgentNamespace: "ns", Agent: "a"}, time.Minute)
	for n := 0; n < maxKeys+2; n++ {
		if _, err := iss.Rotate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			verify(t, iss, old, "aud") // one rotation later the old kid is still published
		}
	}
	if got := len(iss.JWKS().Keys); got != maxKeys {
		t.Fatalf("ring = %d keys, want %d", got, maxKeys)
	}
	ks := iss.Keys()
	if !ks[len(ks)-1].Active || ks[0].Active {
		t.Fatalf("newest key should be the only active one: %+v", ks)
	}
	fresh, _, _ := iss.MintAgent(Claims{Audience: "aud", AgentNamespace: "ns", Agent: "a"}, time.Minute)
	tok, _ := jwt.ParseSigned(fresh, []jose.SignatureAlgorithm{jose.RS256})
	if tok.Headers[0].KeyID != ks[len(ks)-1].KID {
		t.Fatal("new tokens are not signed by the newest key")
	}
	// Persisted, too.
	if got := reopen().Keys(); got[len(got)-1].KID != ks[len(ks)-1].KID {
		t.Fatal("rotation not persisted")
	}
}

func TestJWKSHasNoPrivateMaterial(t *testing.T) {
	iss, _ := newTestIssuer(t)
	b, err := json.Marshal(iss.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	for _, priv := range []string{`"d":`, `"p":`, `"q":`, `"dp":`, `"dq":`, `"qi":`} {
		if strings.Contains(string(b), priv) {
			t.Fatalf("JWKS leaks private field %s: %s", priv, b)
		}
	}
	d := iss.Discovery()
	if d["issuer"] != "https://claw.example.com" || d["jwks_uri"] != "https://claw.example.com/.well-known/jwks.json" {
		t.Fatalf("discovery = %v", d)
	}
}

// tokenMinter is the interface the Streams integration codes against; *Issuer
// must keep satisfying it.
type tokenMinter interface {
	Issuer() string
	Mint(ctx context.Context, subject, audience string, extra map[string]any, ttl time.Duration) (string, time.Time, error)
}

var _ tokenMinter = (*Issuer)(nil)

func TestGenericMintForController(t *testing.T) {
	iss, _ := newTestIssuer(t)
	aud := "https://streams.example.com/api/agent-runtimes/rt_1"
	raw, exp, err := iss.Mint(context.Background(), SystemControllerSubject, aud,
		map[string]any{"nonce": "n-1", "sub": "agent:x:y", "iss": "https://evil", "exp": 9999999999}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	std, _ := verify(t, iss, raw, aud)
	if std.Subject != SystemControllerSubject || std.Issuer != iss.Issuer() {
		t.Fatalf("extra claims overrode registered ones: sub=%q iss=%q", std.Subject, std.Issuer)
	}
	if d := std.Expiry.Time().Sub(std.IssuedAt.Time()); d > 15*time.Minute {
		t.Fatalf("exp-iat = %v, want ≤ 15m (Streams rejects > 900s)", d)
	}
	if time.Until(exp) > MaxTTL {
		t.Fatal("returned expiry exceeds MaxTTL")
	}
	tok, _ := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	var extra map[string]any
	_ = tok.UnsafeClaimsWithoutVerification(&extra)
	if extra["nonce"] != "n-1" {
		t.Fatalf("nonce missing: %v", extra)
	}
	if _, _, err := iss.Mint(context.Background(), "", aud, nil, 0); err == nil {
		t.Fatal("minted without a subject")
	}
}
