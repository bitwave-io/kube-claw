// Package oidcissuer makes kube-claw an OpenID Connect token issuer for its
// agents (DESIGN.md §28). The controller holds a persistent RS256 keyring
// (encrypted at rest with the secret-authority cipher), publishes the standard
// discovery document + JWKS, and mints short-lived JWTs that name an agent run.
//
// Anything that trusts an external OIDC issuer can then accept those tokens in
// place of a long-lived credential: GCP Workload Identity Federation, AWS
// AssumeRoleWithWebIdentity, Azure federated credentials, Vault JWT auth, or
// another service that verifies JWTs against a JWKS (e.g. Streams).
//
// Token minting is NOT exposed to agents directly. A run gets a token only for
// a federated credential it holds a valid grant on, and the audience comes from
// that credential's admin-set config, never from the agent (see federation.go).
package oidcissuer

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	neturl "net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

const (
	// settingKey holds the encrypted keyring (base64 of the AEAD ciphertext).
	settingKey = "oidc.signing_keys"
	// keyringAD binds the ciphertext to its purpose so it can't be swapped with
	// another AEAD blob (a secret value, a model key).
	keyringAD = "claw-oidc-signing-keys"
	// maxKeys bounds the published ring. GCP accepts at most 8 uploaded keys;
	// 3 gives two rotations of overlap for verifiers that cache the JWKS.
	maxKeys = 3
	// rsaBits for new signing keys. RS256 is the one algorithm every relying
	// party we target (GCP, AWS, Azure, Vault, go-oidc) accepts.
	rsaBits = 2048

	// DefaultTTL is how long a minted token lives. Relying parties exchange it
	// once for their own (≤1h) credential; the runner rewrites the token file
	// well before this so the next exchange always reads a live token.
	DefaultTTL = 10 * time.Minute
)

// storedKey is one keyring entry as persisted (inside the encrypted blob).
type storedKey struct {
	KID       string `json:"kid"`
	PKCS8     []byte `json:"pkcs8"`
	CreatedAt string `json:"createdAt"`
}

type signingKey struct {
	kid       string
	priv      *rsa.PrivateKey
	createdAt string
}

// Issuer mints and publishes kube-claw OIDC tokens.
type Issuer struct {
	url    string
	store  store.Store
	cipher secrets.Cipher

	mu   sync.RWMutex
	keys []signingKey // oldest → newest; the newest signs
}

// New loads the keyring from the store, creating one on first start. url is the
// issuer identifier (the `iss` claim): the install's public base URL, with the
// discovery doc served at url + "/.well-known/openid-configuration".
func New(ctx context.Context, st store.Store, cipher secrets.Cipher, url string) (*Issuer, error) {
	url = strings.TrimRight(strings.TrimSpace(url), "/")
	if url == "" {
		return nil, errors.New("oidc issuer URL is empty")
	}
	i := &Issuer{url: url, store: st, cipher: cipher}
	keys, err := i.load(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		k, err := newKey()
		if err != nil {
			return nil, err
		}
		blob, err := i.seal([]signingKey{k})
		if err != nil {
			return nil, err
		}
		// First-writer-wins so a racing second instance can't clobber the ring
		// a verifier may already have fetched; reload whatever won.
		if err := st.Tx(ctx, func(tx store.Tx) error {
			_, e := tx.SetSettingIfUnset(settingKey, blob)
			return e
		}); err != nil {
			return nil, fmt.Errorf("store oidc keyring: %w", err)
		}
		if keys, err = i.load(ctx); err != nil {
			return nil, err
		}
	}
	i.keys = keys
	return i, nil
}

// URL is the issuer identifier (`iss`).
func (i *Issuer) URL() string { return i.url }

// DiscoveryPath and JWKSPath are appended to the issuer URL (OIDC Discovery
// §4: <issuer>/.well-known/openid-configuration — an issuer may have a path).
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/.well-known/jwks.json"
)

// RoutePrefix is the URL path of the issuer ("" for a bare host): the public
// listener serves RoutePrefix()+DiscoveryPath and RoutePrefix()+JWKSPath.
func (i *Issuer) RoutePrefix() string {
	if u, err := neturl.Parse(i.url); err == nil {
		return strings.TrimRight(u.Path, "/")
	}
	return ""
}

// Claims are the kube-claw-specific claims on a minted token. The registered
// claims (iss/sub/aud/iat/nbf/exp/jti) are filled in by Mint.
type Claims struct {
	Audience       string `json:"-"`
	AgentNamespace string `json:"agent_namespace"`
	Agent          string `json:"agent"`
	RunID          string `json:"run_id,omitempty"`
	ImageDigest    string `json:"image_digest,omitempty"`
	// Credential is the federated credential (secret name) the token was
	// minted for — lets a relying party pin a binding to one credential.
	Credential  string `json:"credential,omitempty"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	RequestedBy string `json:"requested_by,omitempty"`
}

// Subject is the `sub` for an agent: "agent:<namespace>:<name>". Colon-
// separated (like Kubernetes' system:serviceaccount:<ns>:<sa>) so it can sit in
// a GCP principal:// URI path, which a "/" would break.
func Subject(namespace, agent string) string { return "agent:" + namespace + ":" + agent }

// SystemControllerSubject is the `sub` for tokens the controller mints for
// itself (Streams agent sync, the queue dispatcher) — never for a pod.
const SystemControllerSubject = "system:controller"

// MaxTTL caps every token. Streams rejects exp-iat > 900s; nothing we mint for
// needs longer, since relying parties exchange tokens rather than hold them.
const MaxTTL = 15 * time.Minute

// MintAgent signs a token naming an agent run (sub = agent:<ns>:<name>) for
// c.Audience. This is the ONLY path pod-facing handlers use: the subject is
// derived from the run, so a pod can never choose it.
func (i *Issuer) MintAgent(c Claims, ttl time.Duration) (string, time.Time, error) {
	if c.Audience == "" || c.Agent == "" || c.AgentNamespace == "" {
		return "", time.Time{}, errors.New("audience, agent and agent namespace are required")
	}
	b, _ := json.Marshal(c)
	extra := map[string]any{}
	_ = json.Unmarshal(b, &extra)
	return i.mint(Subject(c.AgentNamespace, c.Agent), c.Audience, extra, ttl)
}

// Mint signs a token for an arbitrary subject and audience with optional extra
// claims. For IN-CONTROLLER callers only (e.g. sub=SystemControllerSubject for
// Streams sync); never wire it to a pod-reachable endpoint. Extra claims cannot
// override the registered ones (iss/sub/aud/iat/nbf/exp/jti). ttl ≤ 0 means
// DefaultTTL; ttl is capped at MaxTTL. Returns the compact JWT and its expiry.
func (i *Issuer) Mint(_ context.Context, subject, audience string, extra map[string]any, ttl time.Duration) (string, time.Time, error) {
	if subject == "" || audience == "" {
		return "", time.Time{}, errors.New("subject and audience are required")
	}
	return i.mint(subject, audience, extra, ttl)
}

// Issuer is the issuer identifier (`iss`); same as URL.
func (i *Issuer) Issuer() string { return i.url }

var registeredClaims = map[string]bool{"iss": true, "sub": true, "aud": true, "iat": true, "nbf": true, "exp": true, "jti": true}

func (i *Issuer) mint(subject, audience string, extra map[string]any, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	i.mu.RLock()
	k := i.keys[len(i.keys)-1]
	i.mu.RUnlock()

	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: k.priv, KeyID: k.kid}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return "", time.Time{}, err
	}
	custom := map[string]any{}
	for key, v := range extra {
		if !registeredClaims[key] {
			custom[key] = v
		}
	}
	now := time.Now()
	exp := now.Add(ttl)
	std := jwt.Claims{
		Issuer:    i.url,
		Subject:   subject,
		Audience:  jwt.Audience{audience},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now.Add(-30 * time.Second)), // tolerate verifier clock skew
		Expiry:    jwt.NewNumericDate(exp),
		ID:        secrets.NewID("jti"),
	}
	raw, err := jwt.Signed(sig).Claims(custom).Claims(std).Serialize()
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, exp, nil
}

// JWKS returns the public half of every key in the ring.
func (i *Issuer) JWKS() jose.JSONWebKeySet {
	i.mu.RLock()
	defer i.mu.RUnlock()
	set := jose.JSONWebKeySet{}
	for _, k := range i.keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key: &k.priv.PublicKey, KeyID: k.kid, Algorithm: string(jose.RS256), Use: "sig",
		})
	}
	return set
}

// Discovery is the OpenID Provider metadata document. kube-claw only issues
// tokens (no authorization endpoint), which is all workload-identity verifiers
// read: issuer + jwks_uri + the signing algorithm.
func (i *Issuer) Discovery() map[string]any {
	return map[string]any{
		"issuer":                                i.url,
		"jwks_uri":                              i.url + JWKSPath,
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{string(jose.RS256)},
		"claims_supported": []string{
			"iss", "sub", "aud", "iat", "nbf", "exp", "jti",
			"agent", "agent_namespace", "run_id", "image_digest", "credential", "approved_by", "requested_by",
		},
	}
}

// Rotate adds a fresh signing key (it signs from now on) and drops the oldest
// beyond maxKeys. Tokens signed by retained keys keep verifying. Verifiers that
// were given an UPLOADED JWKS (rather than fetching jwks_uri) must be re-sent it.
func (i *Issuer) Rotate(ctx context.Context) (string, error) {
	k, err := newKey()
	if err != nil {
		return "", err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	next := append(append([]signingKey{}, i.keys...), k)
	if len(next) > maxKeys {
		next = next[len(next)-maxKeys:]
	}
	blob, err := i.seal(next)
	if err != nil {
		return "", err
	}
	if err := i.store.Tx(ctx, func(tx store.Tx) error {
		if e := tx.SetSetting(settingKey, blob); e != nil {
			return e
		}
		return tx.AppendAudit(store.AuditEvent{Type: "oidc.key_rotated", Actor: "ui", Detail: map[string]any{"kid": k.kid}})
	}); err != nil {
		return "", err
	}
	i.keys = next
	return k.kid, nil
}

// KeyInfo describes a ring entry for display (never the private key).
type KeyInfo struct {
	KID       string
	CreatedAt string
	Active    bool
}

// Keys lists the ring, oldest first.
func (i *Issuer) Keys() []KeyInfo {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]KeyInfo, len(i.keys))
	for n, k := range i.keys {
		out[n] = KeyInfo{KID: k.kid, CreatedAt: k.createdAt, Active: n == len(i.keys)-1}
	}
	return out
}

func newKey() (signingKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return signingKey{}, err
	}
	tp, err := (&jose.JSONWebKey{Key: &priv.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		return signingKey{}, err
	}
	return signingKey{
		// RFC 7638 thumbprint: stable, derived from the key, no registry needed.
		kid:       base64.RawURLEncoding.EncodeToString(tp),
		priv:      priv,
		createdAt: store.NowRFC3339(),
	}, nil
}

func (i *Issuer) seal(keys []signingKey) (string, error) {
	stored := make([]storedKey, 0, len(keys))
	for _, k := range keys {
		der, err := x509.MarshalPKCS8PrivateKey(k.priv)
		if err != nil {
			return "", err
		}
		stored = append(stored, storedKey{KID: k.kid, PKCS8: der, CreatedAt: k.createdAt})
	}
	pt, err := json.Marshal(stored)
	if err != nil {
		return "", err
	}
	ct, err := i.cipher.Encrypt(pt, []byte(keyringAD))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (i *Issuer) load(ctx context.Context) ([]signingKey, error) {
	var blob string
	err := i.store.Tx(ctx, func(tx store.Tx) error {
		v, e := tx.GetSetting(settingKey)
		if errors.Is(e, store.ErrNotFound) {
			return nil
		}
		blob = v
		return e
	})
	if err != nil || blob == "" {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, fmt.Errorf("decode oidc keyring: %w", err)
	}
	pt, err := i.cipher.Decrypt(ct, []byte(keyringAD))
	if err != nil {
		return nil, fmt.Errorf("decrypt oidc keyring: %w", err)
	}
	var stored []storedKey
	if err := json.Unmarshal(pt, &stored); err != nil {
		return nil, fmt.Errorf("parse oidc keyring: %w", err)
	}
	keys := make([]signingKey, 0, len(stored))
	for _, s := range stored {
		k, err := x509.ParsePKCS8PrivateKey(s.PKCS8)
		if err != nil {
			return nil, fmt.Errorf("parse oidc key %s: %w", s.KID, err)
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("oidc key %s is not RSA", s.KID)
		}
		keys = append(keys, signingKey{kid: s.KID, priv: rk, createdAt: s.CreatedAt})
	}
	return keys, nil
}
