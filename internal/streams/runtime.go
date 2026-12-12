package streams

// runtime.go is the wire client for a Streams *runtime connection* (DESIGN.md
// §30; the contract is Streams' docs/agent-runtimes.md). The connection is
// OIDC federation: this install is an OIDC issuer, Streams trusts the issuer
// URL an administrator approved and fetches its public keys, and every call
// carries a short-lived JWT minted by that issuer. There is no shared secret
// and no Streams-specific key. Standard library only, same transport rules as
// client.go.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// TokenMinter is this install's OIDC issuer, as far as Streams is concerned:
// it signs JWTs whose public keys Streams can fetch from Issuer()'s discovery
// document. It is the only thing in this package that touches a signing key,
// and it is optional — without one, the connection features are off and
// pasted-credential bindings keep working.
//
// Mint is controller-internal: nothing an agent pod can reach may call it or
// choose its subject. Subjects are always ControlSubject or AgentSubject(...)
// computed here from server-side state.
type TokenMinter interface {
	// Issuer is the issuer URL (the `iss` of every token, and where
	// /.well-known/openid-configuration is served).
	Issuer() string
	// Mint signs a JWT with the given `sub` and `aud`, `iat` = now, `exp` =
	// now + ttl, a `kid` header present in the issuer's JWKS, and the extra
	// claims merged in (extra never overrides registered claims).
	Mint(ctx context.Context, subject, audience string, extra map[string]any, ttl time.Duration) (string, time.Time, error)
}

// ErrNoIssuer: the controller has no OIDC issuer, so it cannot prove its
// identity to Streams.
var ErrNoIssuer = errors.New("this install has no OIDC issuer configured")

// Runtime endpoint paths (fixed by the contract).
const (
	runtimeConnectPath   = "/api/agent-runtime/connect"
	runtimeSyncPath      = "/api/agent-runtime/sync"
	runtimeTokenPath     = "/api/agents/oauth/token"
	runtimeAuthorizePath = "/oauth/runtime/authorize"
	// audiencePath precedes the runtime ID in a connection's audience.
	audiencePath = "/api/agent-runtimes/"

	jwtBearerGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	// runtimeTokenTTL is the lifetime of each token minted for Streams (the
	// contract allows 900s; every call mints its own, so keep them short).
	runtimeTokenTTL = 5 * time.Minute

	// ControlSubject is the `sub` of this install's control-plane tokens
	// (connect proof, sync).
	ControlSubject = "system:controller"

	// Contract limits.
	maxSyncAgents     = 500
	maxAgentNameBytes = 160
	maxAgentDescBytes = 2000
	maxExternalID     = 256
	maxRuntimeField   = 200
	maxIssuerBytes    = 255
)

var b64url = base64.RawURLEncoding

// AgentSubject is the `sub` this install's issuer puts in a kube-claw agent's
// tokens. It is derived from the agent, never from anything Streams says, so
// a token can only ever be exchanged for that agent's own Streams identity.
func AgentSubject(namespace, name string) string {
	return "agent:" + namespace + ":" + name
}

// proofNonce binds a connect proof to the authorization code it accompanies:
// base64url(SHA-256(code)).
func proofNonce(code string) string {
	sum := sha256.Sum256([]byte(code))
	return b64url.EncodeToString(sum[:])
}

// RuntimeInfo describes this install to Streams (descriptive only).
type RuntimeInfo struct {
	Kind     string `json:"kind"`
	Version  string `json:"version,omitempty"`
	Instance string `json:"instance,omitempty"`
	URL      string `json:"url,omitempty"`
}

func (i RuntimeInfo) bounded() RuntimeInfo {
	if i.Kind == "" {
		i.Kind = "kube-claw"
	}
	return RuntimeInfo{Kind: CleanText(i.Kind, maxRuntimeField), Version: CleanText(i.Version, maxRuntimeField),
		Instance: CleanText(i.Instance, maxRuntimeField), URL: CleanText(i.URL, maxRuntimeField)}
}

// Workspace is a Streams workspace this runtime is allowed.
type Workspace struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Connected is Streams' answer to a successful connect.
type Connected struct {
	RuntimeID      string      `json:"runtimeId"`
	Audience       string      `json:"audience"`
	Name           string      `json:"name"`
	OrganizationID string      `json:"organizationId"`
	Workspaces     []Workspace `json:"workspaces"`
	Scopes         []string    `json:"scopes"`
	ControlSubject string      `json:"controlSubject"`
	Issuer         string      `json:"issuer"` // the Streams origin
}

// ConnectInput redeems an authorization code from the browser connect.
type ConnectInput struct {
	BaseURL      string
	Code         string
	CodeVerifier string
	RedirectURI  string
	Minter       TokenMinter
	// ControlSubject is the `sub` of the proof; it becomes the runtime's
	// control subject in Streams.
	ControlSubject string
	Info           RuntimeInfo
	HTTPClient     *http.Client
}

// ConnectRuntime redeems the code at POST /api/agent-runtime/connect. The
// proof is a token from our issuer for that exact endpoint, bound (nonce) to
// this code: Streams verifies it against the keys published at the approved
// issuer URL, which proves this install controls that issuer.
func ConnectRuntime(ctx context.Context, in ConnectInput) (*Connected, error) {
	base, err := ParseBaseURL(BaseURLOrDefault(in.BaseURL))
	if err != nil {
		return nil, err
	}
	code := strings.TrimSpace(in.Code)
	if code == "" || in.CodeVerifier == "" || in.RedirectURI == "" {
		return nil, errors.New("streams: connect needs a code, its PKCE verifier, and the redirect URI")
	}
	if in.Minter == nil {
		return nil, ErrNoIssuer
	}
	if in.ControlSubject == "" {
		return nil, errors.New("streams: connect needs a control subject")
	}
	endpoint := base.String() + runtimeConnectPath
	proof, _, err := in.Minter.Mint(ctx, in.ControlSubject, endpoint, map[string]any{"nonce": proofNonce(code)}, runtimeTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("streams: mint connect proof: %w", err)
	}
	raw, _ := json.Marshal(map[string]any{"code": code, "codeVerifier": in.CodeVerifier, "redirectUri": in.RedirectURI,
		"proof": proof, "runtime": in.Info.bounded()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	var out Connected
	if err := sendJSON(hardenedHTTP(in.HTTPClient, 0), req, &out); err != nil {
		return nil, err
	}
	// The audience is what every later token is minted for: it must name a
	// runtime on the Streams we just talked to, not wherever a response says.
	audBase, id, err := ParseAudience(out.Audience)
	if err != nil || audBase != base.String() || (out.RuntimeID != "" && out.RuntimeID != id) {
		return nil, errors.New("streams: connect returned an audience that does not belong to this Streams")
	}
	out.RuntimeID = id
	if out.ControlSubject == "" {
		out.ControlSubject = in.ControlSubject
	}
	return &out, nil
}

// ParseAudience splits a connection audience
// (<Streams origin>/api/agent-runtimes/<runtime ID>) into the Streams origin
// and the runtime ID. The origin obeys the same rules as any Streams URL.
func ParseAudience(audience string) (baseURL, runtimeID string, err error) {
	bad := errors.New("the audience must look like https://app.streams.team/api/agent-runtimes/app_… (copy it from Streams)")
	audience = strings.TrimSpace(audience)
	u, perr := url.Parse(audience)
	if perr != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || len(audience) > 2048 {
		return "", "", bad
	}
	id, ok := strings.CutPrefix(u.Path, audiencePath)
	if !ok || id == "" || strings.ContainsAny(id, "/ ") {
		return "", "", bad
	}
	base, perr := ParseBaseURL(u.Scheme + "://" + u.Host)
	if perr != nil {
		return "", "", perr
	}
	return base.String(), id, nil
}

// AuthorizeURL builds the browser redirect that starts an OAuth connect
// (GET /oauth/runtime/authorize). verifier is the PKCE verifier; only its
// S256 challenge leaves the install.
func AuthorizeURL(baseURL, issuer, redirectURI, state, verifier string, info RuntimeInfo, name string) (string, error) {
	base, err := ParseBaseURL(BaseURLOrDefault(baseURL))
	if err != nil {
		return "", err
	}
	if err := ValidIssuerURL(issuer); err != nil {
		return "", err
	}
	info = info.bounded()
	q := url.Values{
		"response_type":         {"code"},
		"issuer":                {issuer},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge":        {PKCEChallenge(verifier)},
		"code_challenge_method": {"S256"},
		"runtime_kind":          {info.Kind},
	}
	if n := CleanText(name, maxAgentNameBytes); n != "" {
		q.Set("runtime_name", n)
	}
	if info.Instance != "" {
		q.Set("runtime_instance", info.Instance)
	}
	return base.String() + runtimeAuthorizePath + "?" + q.Encode(), nil
}

// ValidIssuerURL checks an issuer URL against what Streams accepts in the
// connect flow: no query, fragment, or userinfo; at most 255 bytes; HTTPS
// (plain HTTP only on loopback, which only a development Streams allows).
func ValidIssuerURL(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || len(issuer) > maxIssuerBytes {
		return errors.New("this install's OIDC issuer URL must be a plain URL of at most 255 bytes (no query, fragment, or credentials)")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil
	}
	return errors.New("this install's OIDC issuer URL must be https, and Streams must be able to reach it")
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// PKCEChallenge is the S256 code challenge for a verifier (43 base64url chars).
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64url.EncodeToString(sum[:])
}

// RandomURLToken returns n random bytes, base64url (PKCE verifiers, state).
func RandomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64url.EncodeToString(b), nil
}

// RuntimeConfig identifies a connection to Streams.
type RuntimeConfig struct {
	BaseURL string
	// Audience is the `aud` of every token (from connect, or pasted).
	Audience string
	// ControlSubject is the `sub` of control-plane tokens.
	ControlSubject string
	Minter         TokenMinter
	HTTPClient     *http.Client
}

// Runtime calls Streams as a connected runtime.
type Runtime struct {
	base     *url.URL
	audience string
	control  string
	minter   TokenMinter
	http     *http.Client
}

// NewRuntime builds the runtime client for a connection.
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	base, err := ParseBaseURL(BaseURLOrDefault(cfg.BaseURL))
	if err != nil {
		return nil, err
	}
	if cfg.Minter == nil {
		return nil, ErrNoIssuer
	}
	if cfg.Audience == "" || cfg.ControlSubject == "" {
		return nil, errors.New("streams: an audience and a control subject are required")
	}
	return &Runtime{base: base, audience: cfg.Audience, control: cfg.ControlSubject, minter: cfg.Minter,
		http: hardenedHTTP(cfg.HTTPClient, 0)}, nil
}

// SyncAgent is one hosted agent as reported to Streams.
type SyncAgent struct {
	ExternalID string `json:"externalId"`
	// Subject is the `sub` our issuer puts in this agent's tokens.
	Subject     string `json:"subject"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	WorkspaceID string `json:"workspaceId,omitempty"`
	Disabled    bool   `json:"disabled"`
}

// SyncRequest is the body of POST /api/agent-runtime/sync.
type SyncRequest struct {
	Runtime RuntimeInfo `json:"runtime"`
	Full    bool        `json:"full"`
	Agents  []SyncAgent `json:"agents"`
}

// RemoteAgent is an agent of this runtime as Streams sees it.
type RemoteAgent struct {
	ID           string `json:"id"`
	ExternalID   string `json:"externalId"`
	Subject      string `json:"subject"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Scope        string `json:"scope"`
	WorkspaceID  string `json:"workspaceId"`
	Origin       string `json:"origin"`
	RuntimeState string `json:"runtimeState"`
	Disabled     bool   `json:"disabled"`
}

// SyncError is one agent Streams could not apply; the rest of the sync commits.
type SyncError struct {
	ExternalID string `json:"externalId"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

// RemoteRuntime is the connection as Streams has it.
type RemoteRuntime struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	OrganizationID string      `json:"organizationId"`
	Audience       string      `json:"audience"`
	Issuer         string      `json:"issuer"`
	ControlSubject string      `json:"controlSubject"`
	Scopes         []string    `json:"scopes"`
	Workspaces     []Workspace `json:"workspaces"`
}

// SyncResponse is Streams' reconciled view of the connection.
type SyncResponse struct {
	Runtime  RemoteRuntime `json:"runtime"`
	Agents   []RemoteAgent `json:"agents"`
	Errors   []SyncError   `json:"errors"`
	SyncedAt string        `json:"syncedAt"`
}

// Origins and runtime states (contract values).
const (
	OriginRuntime = "runtime"
	OriginStreams = "streams"

	StateUnlinked  = "unlinked"
	StateActive    = "active"
	StateSuspended = "suspended"
	StateMissing   = "missing"
)

// Sync reports the hosted agents and returns the reconciled list.
func (r *Runtime) Sync(ctx context.Context, in SyncRequest) (*SyncResponse, error) {
	if len(in.Agents) > maxSyncAgents {
		return nil, fmt.Errorf("streams: a sync carries at most %d agents (have %d)", maxSyncAgents, len(in.Agents))
	}
	in.Runtime = in.Runtime.bounded()
	if in.Agents == nil {
		in.Agents = []SyncAgent{}
	}
	token, _, err := r.minter.Mint(ctx, r.control, r.audience, nil, runtimeTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("streams: mint runtime token: %w", err)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.base.String()+runtimeSyncPath, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	var out SyncResponse
	if err := sendJSON(r.http, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AgentToken is a short-lived Streams agent bearer (`str_agt_…`).
type AgentToken struct {
	AccessToken string    `json:"-"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Scopes      []string  `json:"scopes"`
	SessionID   string    `json:"sessionId"`
	AgentID     string    `json:"agentId"`
	WorkspaceID string    `json:"workspaceId"`
}

// ExchangeAgentToken mints a runtime token whose `sub` is the agent's subject
// and exchanges it for that agent's Streams token, bound to one workspace and
// explicit scopes. extra carries informational claims (e.g. run_id).
func (r *Runtime) ExchangeAgentToken(ctx context.Context, subject, workspaceID string, scopes []string, extra map[string]any) (*AgentToken, error) {
	if subject == "" || subject == r.control || len(scopes) == 0 {
		return nil, errors.New("streams: an agent subject and explicit scopes are required")
	}
	assertion, _, err := r.minter.Mint(ctx, subject, r.audience, extra, runtimeTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("streams: mint agent assertion: %w", err)
	}
	form := url.Values{
		"grant_type": {jwtBearerGrant},
		"assertion":  {assertion},
		"scope":      {strings.Join(scopes, " ")},
	}
	if workspaceID != "" {
		form.Set("workspace_id", workspaceID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.base.String()+runtimeTokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
		SessionID   string `json:"session_id"`
		AgentID     string `json:"agent_id"`
		WorkspaceID string `json:"workspace_id"`
	}
	now := time.Now()
	if err := sendJSON(r.http, req, &out); err != nil {
		return nil, err
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 {
		return nil, errors.New("streams: token response carried no usable access token")
	}
	tok := &AgentToken{AccessToken: out.AccessToken, ExpiresAt: now.Add(time.Duration(out.ExpiresIn) * time.Second),
		Scopes: strings.Fields(out.Scope), SessionID: out.SessionID, AgentID: out.AgentID, WorkspaceID: out.WorkspaceID}
	if tok.WorkspaceID == "" {
		tok.WorkspaceID = workspaceID
	}
	if len(tok.Scopes) == 0 {
		tok.Scopes = append([]string(nil), scopes...)
	}
	return tok, nil
}

// CleanText makes s safe for a Streams text field: control characters
// (newlines and tabs included) and runs of whitespace collapse to one space,
// and the result is cut to at most limit bytes on a UTF-8 boundary.
func CleanText(s string, limit int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) <= limit {
		return out
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return strings.TrimRight(out[:cut], " ")
}

// runtimeFriendly turns a runtime-endpoint failure into something an operator
// can act on. Streams deliberately answers every token failure with the same
// 401, so the hint lists the usual causes.
func runtimeFriendly(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) {
		if errors.Is(err, ErrNoIssuer) {
			return err
		}
		return fmt.Errorf("couldn't reach Streams: %w", err)
	}
	switch ae.StatusCode {
	case http.StatusUnauthorized:
		return errors.New("Streams didn't accept this install's token (HTTP 401). The runtime may have been revoked in Streams, the audience or this install's issuer URL may not match what Streams has registered, or this install's clock may be off by more than a minute")
	case http.StatusForbidden:
		return fmt.Errorf("Streams refused the request (HTTP 403%s): the token is valid but not allowed this operation. Check that the runtime's control subject in Streams is %q", codeSuffix(ae), ControlSubject)
	case http.StatusTooManyRequests:
		return errors.New("Streams is rate-limiting this runtime (HTTP 429). It will retry")
	case http.StatusServiceUnavailable:
		return errors.New("Streams could not load this install's OIDC keys (HTTP 503). Streams must be able to reach the issuer URL from the internet over HTTPS")
	}
	return err
}

func codeSuffix(ae *APIError) string {
	if ae.Code == "" {
		return ""
	}
	return ", " + ae.Code
}
