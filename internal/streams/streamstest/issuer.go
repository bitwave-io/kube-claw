// Package streamstest provides test doubles for the Streams runtime
// connection (DESIGN.md §30): an OIDC issuer that behaves like the
// controller's real one, and a fake Streams server that verifies runtime
// tokens the way Streams' contract says. Standard library only; it does not
// import the streams package, so both it and apihttp can use these in tests.
package streamstest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

// Issuer is a test OIDC issuer: an RSA key, a discovery document, and a JWKS,
// served over HTTP. It has the same Issuer/Mint shape and token layout as the
// controller's issuer (RS256, `kid` + `typ: JWT` header, iss/sub/aud/iat/
// nbf = iat-30s/exp/jti; extra claims cannot override registered ones; ttl
// <= 0 means 10 minutes and anything over 15 minutes is capped).
type Issuer struct {
	mu    sync.Mutex
	key   *rsa.PrivateKey
	kid   string
	url   string
	srv   *http.Server
	ln    net.Listener
	Mints []Minted // every token minted, in order
	// Now overrides the clock (tests of expiry).
	Now func() time.Time
}

// Minted records one Mint call.
type Minted struct {
	Subject, Audience string
	Extra             map[string]any
	TTL               time.Duration
}

// IssuerPath is where the test issuer lives on its listener. Like the real
// one, the issuer URL has a path: discovery is at
// <issuer>/.well-known/openid-configuration and there is nothing at the
// root /.well-known.
const IssuerPath = "/d/oidc"

// StartIssuer serves a new issuer on addr ("127.0.0.1:0" for any free port).
// Its URL is http://<listen address>/d/oidc. Call Close when done.
func StartIssuer(addr string) (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	i := &Issuer{key: key, ln: ln, url: "http://" + ln.Addr().String() + IssuerPath}
	i.kid = thumb(key)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+IssuerPath+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"issuer": i.Issuer(), "jwks_uri": i.Issuer() + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET "+IssuerPath+"/jwks", func(w http.ResponseWriter, _ *http.Request) {
		i.mu.Lock()
		defer i.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": i.kid,
			"n": b64.EncodeToString(i.key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(i.key.E)).Bytes()),
		}}})
	})
	i.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = i.srv.Serve(ln) }()
	return i, nil
}

func thumb(key *rsa.PrivateKey) string {
	sum := sha256.Sum256(key.N.Bytes())
	return b64.EncodeToString(sum[:8])
}

// Close stops serving.
func (i *Issuer) Close() { _ = i.srv.Close() }

// Issuer is the issuer URL.
func (i *Issuer) Issuer() string { return i.url }

// Rotate replaces the signing key (the JWKS then serves only the new one).
func (i *Issuer) Rotate() error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.key, i.kid = key, thumb(key)
	i.mu.Unlock()
	return nil
}

func (i *Issuer) clock() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

// Mint signs a token (see the type comment for its layout).
func (i *Issuer) Mint(_ context.Context, subject, audience string, extra map[string]any, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	now := i.clock()
	exp := now.Add(ttl)
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", time.Time{}, err
	}
	claims := map[string]any{}
	for k, v := range extra {
		claims[k] = v
	}
	claims["iss"], claims["sub"], claims["aud"] = i.url, subject, audience
	claims["iat"], claims["nbf"], claims["exp"] = now.Unix(), now.Add(-30*time.Second).Unix(), exp.Unix()
	claims["jti"] = b64.EncodeToString(jti)
	i.mu.Lock()
	key, kid := i.key, i.kid
	i.Mints = append(i.Mints, Minted{Subject: subject, Audience: audience, Extra: extra, TTL: ttl})
	i.mu.Unlock()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", time.Time{}, err
	}
	return input + "." + b64.EncodeToString(sig), exp, nil
}

// MintCount is how many tokens have been minted for a subject ("" = all).
func (i *Issuer) MintCount(subject string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	n := 0
	for _, m := range i.Mints {
		if subject == "" || m.Subject == subject {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
