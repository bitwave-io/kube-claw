package streamstest

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Workspace is a Streams workspace.
type Workspace struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Agent is one agent of a runtime, as the fake Streams holds it.
type Agent struct {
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

// Runtime is one connection in the fake Streams.
type Runtime struct {
	ID             string
	Name           string
	OrganizationID string
	Issuer         string
	ControlSubject string
	Workspaces     []Workspace
	Scopes         []string
	Revoked        bool
	Agents         map[string]*Agent // by externalId
	Info           map[string]string // last reported runtime block
}

// IssuedToken is an agent token the fake handed out.
type IssuedToken struct {
	AgentID, WorkspaceID, SessionID string
	Scopes                          []string
	Claims                          map[string]any // claims of the assertion it was exchanged for
}

type pendingCode struct {
	issuer, redirectURI, challenge, name string
	used                                 bool
}

// Server is a fake Streams implementing the runtime contract
// (docs/agent-runtimes.md in Streams): /oauth/runtime/authorize,
// /api/agent-runtime/connect, /api/agent-runtime/sync, and the jwt-bearer
// grant at /api/agents/oauth/token. It verifies runtime tokens for real: it
// fetches the issuer's discovery document and JWKS and checks the signature,
// iss, aud, sub, and lifetime.
type Server struct {
	*httptest.Server
	mu sync.Mutex

	// Approve* are what the "administrator" approves in the OAuth connect.
	ApproveWorkspaces []Workspace
	ApproveScopes     []string
	// Deny makes the approval page answer error=access_denied.
	Deny bool
	// AgentLimit caps active runtime-origin agents (0 = unlimited); further
	// additions come back in errors with code agent_limit.
	AgentLimit int
	// OnToken is called with every agent token issued (so another fake can
	// accept it). Fallback serves every path this fake does not.
	OnToken  func(token string)
	Fallback http.Handler
	// HTTP fetches issuer documents (default: http.DefaultClient).
	HTTP *http.Client

	runtimes map[string]*Runtime
	codes    map[string]*pendingCode
	tokens   map[string]IssuedToken
	seq      int

	// LastAuthorize is the query of the most recent authorize request.
	LastAuthorize url.Values
	// Syncs counts accepted sync calls; LastSync is the last request body.
	Syncs    int
	LastSync json.RawMessage
}

// NewServer starts a fake Streams. Close it when done.
func NewServer() *Server {
	s := &Server{runtimes: map[string]*Runtime{}, codes: map[string]*pendingCode{}, tokens: map[string]IssuedToken{},
		ApproveWorkspaces: []Workspace{{ID: "ws-eng", Name: "Engineering"}},
		ApproveScopes: []string{"conversations:read", "conversations:create", "messages:write",
			"work:read", "work:enqueue", "work:claim", "work:submit"}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// AddRuntime registers a runtime for an issuer (the "From Streams" path) and
// returns its audience.
func (s *Server) AddRuntime(issuer, name string, workspaces []Workspace, scopes []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audience(s.addRuntime(issuer, name, "system:controller", workspaces, scopes).ID)
}

func (s *Server) addRuntime(issuer, name, control string, workspaces []Workspace, scopes []string) *Runtime {
	s.seq++
	rt := &Runtime{ID: fmt.Sprintf("app_%d", s.seq), Name: name, OrganizationID: "org-1", Issuer: issuer,
		ControlSubject: control, Workspaces: workspaces, Scopes: scopes, Agents: map[string]*Agent{}}
	s.runtimes[rt.ID] = rt
	return rt
}

func (s *Server) audience(id string) string { return s.URL + "/api/agent-runtimes/" + id }

// Runtime returns a copy of the (only, or named) runtime; nil when unknown.
func (s *Server) Runtime(id string) *Runtime {
	s.mu.Lock()
	defer s.mu.Unlock()
	for rid, rt := range s.runtimes {
		if id == "" || id == rid {
			cp := *rt
			cp.Agents = map[string]*Agent{}
			for k, a := range rt.Agents {
				ac := *a
				cp.Agents[k] = &ac
			}
			return &cp
		}
	}
	return nil
}

func (s *Server) only() *Runtime {
	for _, rt := range s.runtimes {
		return rt
	}
	return nil
}

// CreateAgent adds an agent created in Streams and assigned to the runtime
// (origin "streams", state "unlinked").
func (s *Server) CreateAgent(externalID, name, description string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := s.only()
	s.seq++
	rt.Agents[externalID] = &Agent{ID: fmt.Sprintf("agt_%d", s.seq), ExternalID: externalID, Name: name,
		Description: description, Scope: "organization", Origin: "streams", RuntimeState: "unlinked"}
}

// SetAgentDisabled flips the Streams administrator's switch for an agent.
func (s *Server) SetAgentDisabled(externalID string, disabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.only().Agents[externalID]; a != nil {
		a.Disabled = disabled
	}
}

// SetScopes changes the runtime's approved scopes.
func (s *Server) SetScopes(scopes []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.only().Scopes = scopes
}

// Revoke revokes the runtime: every later token is refused.
func (s *Server) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.only().Revoked = true
}

// Token describes an issued agent token.
func (s *Server) Token(token string) (IssuedToken, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[token]
	return t, ok
}

// TokenCount is how many agent tokens were issued.
func (s *Server) TokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tokens)
}

func fail(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]string{"code": errCode, "error": msg})
}

func oauthFail(w http.ResponseWriter, code int, errCode string) {
	writeJSON(w, code, map[string]string{"error": errCode, "error_description": "refused"})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/oauth/runtime/authorize":
		s.authorize(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/agent-runtime/connect":
		s.connect(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/agent-runtime/sync":
		s.sync(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/agents/oauth/token" &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") && s.isJWTBearer(r):
		s.exchange(w, r)
	case s.Fallback != nil:
		s.Fallback.ServeHTTP(w, r)
	default:
		fail(w, http.StatusNotFound, "not_found", "no route")
	}
}

func (s *Server) isJWTBearer(r *http.Request) bool {
	_ = r.ParseForm()
	return r.PostForm.Get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer"
}

// authorize plays the approval page: it validates the request the way the
// contract requires and redirects straight back as an approving administrator.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastAuthorize = q
	bad := func(msg string) { http.Error(w, "invalid authorize request: "+msg, http.StatusBadRequest) }
	iss, err := url.Parse(q.Get("issuer"))
	redirect, rerr := url.Parse(q.Get("redirect_uri"))
	switch {
	case q.Get("response_type") != "code":
		bad("response_type")
		return
	case err != nil || iss.Host == "" || iss.RawQuery != "" || iss.Fragment != "" || iss.User != nil || len(q.Get("issuer")) > 255:
		bad("issuer")
		return
	case rerr != nil || redirect.Host == "" || redirect.Fragment != "" || redirect.User != nil:
		bad("redirect_uri")
		return
	case q.Get("state") == "" || len(q.Get("state")) > 512:
		bad("state")
		return
	case len(q.Get("code_challenge")) != 43 || q.Get("code_challenge_method") != "S256":
		bad("pkce")
		return
	case q.Get("runtime_kind") == "":
		bad("runtime_kind")
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	back.Set("iss", s.URL)
	if s.Deny {
		back.Set("error", "access_denied")
	} else {
		s.seq++
		code := fmt.Sprintf("code-%d", s.seq)
		s.codes[code] = &pendingCode{issuer: q.Get("issuer"), redirectURI: q.Get("redirect_uri"),
			challenge: q.Get("code_challenge"), name: q.Get("runtime_name")}
		back.Set("code", code)
	}
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		fail(w, http.StatusBadRequest, "invalid_request", "connect takes no Authorization header")
		return
	}
	var in struct {
		Code         string            `json:"code"`
		CodeVerifier string            `json:"codeVerifier"`
		RedirectURI  string            `json:"redirectUri"`
		Proof        string            `json:"proof"`
		Runtime      map[string]string `json:"runtime"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid_json", "bad json")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pc := s.codes[in.Code]
	sum := sha256.Sum256([]byte(in.CodeVerifier))
	if pc == nil || pc.used || pc.redirectURI != in.RedirectURI || b64.EncodeToString(sum[:]) != pc.challenge || in.Runtime["kind"] == "" {
		fail(w, http.StatusUnauthorized, "invalid_credential", "refused")
		return
	}
	pc.used = true
	claims, err := s.verify(in.Proof, pc.issuer, s.URL+"/api/agent-runtime/connect")
	nonce := sha256.Sum256([]byte(in.Code))
	if err != nil || claims["nonce"] != b64.EncodeToString(nonce[:]) || claims["sub"] == "" {
		fail(w, http.StatusUnauthorized, "invalid_credential", "refused")
		return
	}
	control, _ := claims["sub"].(string)
	var rt *Runtime
	for _, cand := range s.runtimes {
		if cand.Issuer == pc.issuer && !cand.Revoked {
			rt = cand // reconnect: same ID, audience, and agents
		}
	}
	if rt == nil {
		name := pc.name
		if name == "" {
			name = "Runtime"
		}
		rt = s.addRuntime(pc.issuer, name, control, nil, nil)
	}
	rt.ControlSubject, rt.Workspaces, rt.Scopes, rt.Info = control, s.ApproveWorkspaces, s.ApproveScopes, in.Runtime
	writeJSON(w, http.StatusOK, map[string]any{
		"runtimeId": rt.ID, "audience": s.audience(rt.ID), "name": rt.Name, "organizationId": rt.OrganizationID,
		"workspaces": rt.Workspaces, "scopes": rt.Scopes, "controlSubject": rt.ControlSubject, "issuer": s.URL,
		"tokenEndpoint": s.URL + "/api/agents/oauth/token", "syncEndpoint": s.URL + "/api/agent-runtime/sync",
	})
}

// runtimeOf authenticates a runtime token: it finds the runtime named by the
// (unverified) audience, then verifies the token against that runtime's
// issuer.
func (s *Server) runtimeOf(token string) (*Runtime, map[string]any, error) {
	raw, err := payloadOf(token)
	if err != nil {
		return nil, nil, err
	}
	aud := audOf(raw)
	id, ok := strings.CutPrefix(aud, s.URL+"/api/agent-runtimes/")
	rt := s.runtimes[id]
	if !ok || rt == nil || rt.Revoked {
		return nil, nil, errors.New("unknown runtime")
	}
	claims, err := s.verify(token, rt.Issuer, aud)
	return rt, claims, err
}

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, claims, err := s.runtimeOf(token)
	if !ok || err != nil {
		fail(w, http.StatusUnauthorized, "invalid_credential", "refused")
		return
	}
	if claims["sub"] != rt.ControlSubject {
		fail(w, http.StatusForbidden, "forbidden", "not the control subject")
		return
	}
	var in struct {
		Runtime map[string]string `json:"runtime"`
		Full    bool              `json:"full"`
		Agents  []struct {
			ExternalID  string `json:"externalId"`
			Subject     string `json:"subject"`
			Name        string `json:"name"`
			Description string `json:"description"`
			WorkspaceID string `json:"workspaceId"`
			Disabled    bool   `json:"disabled"`
		} `json:"agents"`
	}
	if len(body) > 1<<20 || json.Unmarshal(body, &in) != nil || len(in.Agents) > 500 {
		fail(w, http.StatusBadRequest, "invalid_request", "bad sync body")
		return
	}
	s.Syncs++
	s.LastSync = body
	rt.Info = in.Runtime
	type syncErr struct {
		ExternalID string `json:"externalId"`
		Code       string `json:"code"`
		Message    string `json:"message"`
	}
	errs := []syncErr{}
	seen := map[string]bool{}
	// Subjects are validated for the whole request: a duplicate, or the
	// control subject, refuses the sync outright.
	subjects := map[string]bool{}
	for _, a := range in.Agents {
		if a.Subject == "" {
			continue
		}
		if subjects[a.Subject] || a.Subject == rt.ControlSubject || len(a.Subject) > 256 {
			fail(w, http.StatusBadRequest, "invalid_request", "agent subjects must be unique and different from the control subject")
			return
		}
		subjects[a.Subject] = true
	}
	active := func() int {
		n := 0
		for _, a := range rt.Agents {
			if a.RuntimeState == "active" {
				n++
			}
		}
		return n
	}
	for _, a := range in.Agents {
		seen[a.ExternalID] = true
		cur := rt.Agents[a.ExternalID]
		switch {
		case a.ExternalID == "" || len(a.ExternalID) > 256 || strings.TrimSpace(a.ExternalID) != a.ExternalID:
			errs = append(errs, syncErr{a.ExternalID, "invalid_agent", "externalId is invalid"})
			continue
		case hasControl(a.Name) || hasControl(a.Description) || len(a.Name) > 160 || len(a.Description) > 2000:
			errs = append(errs, syncErr{a.ExternalID, "invalid_agent", "name or description is invalid"})
			continue
		}
		// A subject names exactly one agent of the runtime, whatever that
		// agent's state: a missing agent still holds its subject until the
		// runtime reports it with another one (or none).
		conflict := false
		for ext, other := range rt.Agents {
			if a.Subject != "" && ext != a.ExternalID && other.Subject == a.Subject {
				conflict = true
			}
		}
		if conflict {
			errs = append(errs, syncErr{a.ExternalID, "subject_conflict", "Another agent of this runtime already uses that subject"})
			continue
		}
		state := "active"
		if a.Disabled {
			state = "suspended"
		}
		if cur == nil {
			if a.Name == "" {
				errs = append(errs, syncErr{a.ExternalID, "invalid_agent", "name is required for a new agent"})
				continue
			}
			if state == "active" && s.AgentLimit > 0 && active() >= s.AgentLimit {
				errs = append(errs, syncErr{a.ExternalID, "agent_limit", "included agent count reached"})
				continue
			}
			s.seq++
			scope := "organization"
			if a.WorkspaceID != "" {
				scope = "workspace"
			}
			rt.Agents[a.ExternalID] = &Agent{ID: fmt.Sprintf("agt_%d", s.seq), ExternalID: a.ExternalID, Subject: a.Subject,
				Name: a.Name, Description: a.Description, Scope: scope, WorkspaceID: a.WorkspaceID,
				Origin: "runtime", RuntimeState: state}
			continue
		}
		if state == "active" && cur.RuntimeState != "active" && s.AgentLimit > 0 && active() >= s.AgentLimit {
			errs = append(errs, syncErr{a.ExternalID, "agent_limit", "included agent count reached"})
			continue
		}
		cur.Subject, cur.RuntimeState = a.Subject, state
		if cur.Origin == "runtime" { // Streams owns the text of agents it created
			cur.Name, cur.Description = a.Name, a.Description
		}
	}
	if in.Full {
		for ext, a := range rt.Agents {
			if !seen[ext] && a.RuntimeState != "unlinked" {
				a.RuntimeState = "missing"
			}
		}
	}
	agents := make([]*Agent, 0, len(rt.Agents))
	for _, a := range rt.Agents {
		agents = append(agents, a)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].ExternalID < agents[j].ExternalID })
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime": map[string]any{"id": rt.ID, "name": rt.Name, "organizationId": rt.OrganizationID,
			"audience": s.audience(rt.ID), "issuer": rt.Issuer, "controlSubject": rt.ControlSubject,
			"scopes": rt.Scopes, "workspaces": rt.Workspaces},
		"agents": agents, "errors": errs, "syncedAt": time.Now().UTC().Format(time.RFC3339),
	})
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (s *Server) exchange(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		oauthFail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, claims, err := s.runtimeOf(r.PostForm.Get("assertion"))
	if err != nil {
		oauthFail(w, http.StatusUnauthorized, "invalid_grant")
		return
	}
	sub, _ := claims["sub"].(string)
	var agent *Agent
	for _, a := range rt.Agents {
		if a.Subject == sub && sub != "" {
			agent = a
		}
	}
	if sub == rt.ControlSubject || agent == nil || agent.Disabled || agent.RuntimeState != "active" {
		oauthFail(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	ws := r.PostForm.Get("workspace_id")
	if agent.Scope == "workspace" {
		ws = agent.WorkspaceID
	}
	wsOK := false
	for _, w := range rt.Workspaces {
		wsOK = wsOK || w.ID == ws
	}
	scopes := strings.Fields(r.PostForm.Get("scope"))
	allowed := map[string]bool{}
	for _, sc := range rt.Scopes {
		allowed[sc] = true
	}
	for _, sc := range scopes {
		if !allowed[sc] {
			oauthFail(w, http.StatusBadRequest, "invalid_scope")
			return
		}
	}
	if !wsOK || len(scopes) == 0 {
		oauthFail(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	s.seq++
	tok := fmt.Sprintf("str_agt_rt_%d", s.seq)
	session := fmt.Sprintf("sess_%d", s.seq)
	s.tokens[tok] = IssuedToken{AgentID: agent.ID, WorkspaceID: ws, SessionID: session, Scopes: scopes, Claims: claims}
	if s.OnToken != nil {
		s.OnToken(tok)
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 900,
		"scope": strings.Join(scopes, " "), "agent_id": agent.ID, "workspace_id": ws, "organization_id": rt.OrganizationID,
		"audience": s.URL, "authority_mode": "agent", "session_id": session})
}

// --- token verification (the contract's "Runtime tokens" + "Key discovery") ---

func payloadOf(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	return claims, json.Unmarshal(raw, &claims)
}

// audOf accepts a string or a one-element array.
func audOf(claims map[string]any) string {
	switch v := claims["aud"].(type) {
	case string:
		return v
	case []any:
		if len(v) == 1 {
			s, _ := v[0].(string)
			return s
		}
	}
	return ""
}

func num(claims map[string]any, k string) (int64, bool) {
	f, ok := claims[k].(float64)
	return int64(f), ok
}

// verify checks a runtime token against the issuer's published keys and
// returns its claims.
func (s *Server) verify(token, issuer, audience string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	hraw, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header map[string]any
	if err := json.Unmarshal(hraw, &header); err != nil {
		return nil, err
	}
	for _, banned := range []string{"crit", "jku", "jwk", "x5u", "x5c"} {
		if _, ok := header[banned]; ok {
			return nil, errors.New("forbidden header " + banned)
		}
	}
	kid, _ := header["kid"].(string)
	if header["alg"] != "RS256" || kid == "" {
		return nil, errors.New("unsupported alg or missing kid")
	}
	key, err := s.issuerKey(issuer, kid)
	if err != nil {
		return nil, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("bad signature")
	}
	claims, err := payloadOf(token)
	if err != nil {
		return nil, err
	}
	iat, ok1 := num(claims, "iat")
	exp, ok2 := num(claims, "exp")
	now := time.Now().Unix()
	switch {
	case claims["iss"] != issuer:
		return nil, errors.New("wrong issuer")
	case audOf(claims) != audience:
		return nil, errors.New("wrong audience")
	case !ok1 || !ok2 || exp-iat > 900 || exp-iat <= 0:
		return nil, errors.New("bad lifetime")
	case now > exp+60 || now < iat-60:
		return nil, errors.New("expired or not yet valid")
	}
	if nbf, ok := num(claims, "nbf"); ok && now < nbf-60 {
		return nil, errors.New("not yet valid")
	}
	if sub, _ := claims["sub"].(string); sub == "" {
		return nil, errors.New("no subject")
	}
	return claims, nil
}

// issuerKey loads <issuer>/.well-known/openid-configuration, requires its
// issuer member to match, and returns the JWKS key with this kid.
func (s *Server) issuerKey(issuer, kid string) (*rsa.PublicKey, error) {
	hc := s.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(hc, issuer+"/.well-known/openid-configuration", &disc); err != nil {
		return nil, err
	}
	if disc.Issuer != issuer || disc.JWKSURI == "" {
		return nil, errors.New("discovery issuer mismatch")
	}
	var set struct {
		Keys []struct {
			Kty, Kid, N, E string
		} `json:"keys"`
	}
	if err := getJSON(hc, disc.JWKSURI, &set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kid != kid || k.Kty != "RSA" {
			continue
		}
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			return nil, errors.New("bad JWK")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("RSA key too small")
		}
		return pub, nil
	}
	return nil, errors.New("kid not in JWKS")
}

func getJSON(hc *http.Client, u string, out any) error {
	resp, err := hc.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
