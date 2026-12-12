package streams

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams/streamstest"
)

// rtEnv is a Streams runtime connection test rig: a real store, a test OIDC
// issuer (RSA key + discovery + JWKS over HTTP), and a fake Streams that
// verifies every token against that issuer's published keys.
type rtEnv struct {
	t      *testing.T
	svc    *Service
	rt     *RuntimeService
	st     store.Store
	iss    *streamstest.Issuer
	fs     *streamstest.Server
	work   *fakeStreams
	ctx    context.Context
	k8s    client.Client
	nowFn  func() time.Time
	offset time.Duration
}

func agentObj(name, display, prompt string) *clawv1alpha1.Agent {
	a := &clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "claw-agents"}}
	a.Spec.DisplayName = display
	if prompt != "" {
		a.Spec.Model = &clawv1alpha1.ModelSpec{SystemPrompt: prompt}
	}
	return a
}

func newRTEnv(t *testing.T, agents ...*clawv1alpha1.Agent) *rtEnv {
	t.Helper()
	svc, st := newTestService(t)
	iss, err := streamstest.StartIssuer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(iss.Close)
	fs := streamstest.NewServer()
	t.Cleanup(fs.Close)
	// The work API (streams, claim/submit) is the existing fake; it accepts the
	// agent tokens the runtime fake issues.
	work := &fakeStreams{t: t, issued: map[string]bool{},
		stream: Stream{ID: "q-1", Name: "Ticker mapping", LeaseSeconds: 120, ApprovalPolicy: "automatic"}}
	fs.Fallback = work
	fs.OnToken = func(tok string) {
		work.mu.Lock()
		work.issued[tok] = true
		work.mu.Unlock()
	}
	scheme := runtime.NewScheme()
	_ = clawv1alpha1.AddToScheme(scheme)
	b := fake.NewClientBuilder().WithScheme(scheme)
	for _, a := range agents {
		b = b.WithObjects(a)
	}
	e := &rtEnv{t: t, svc: svc, st: st, iss: iss, fs: fs, work: work, ctx: context.Background(), k8s: b.Build()}
	svc.K8s = e.k8s
	e.rt = &RuntimeService{Store: st, Cipher: svc.Cipher, K8s: e.k8s, Minter: iss,
		Info: RuntimeInfo{Kind: "kube-claw", Version: "test", Instance: "ci"}}
	e.rt.now = func() time.Time { return time.Now().UTC().Add(e.offset) }
	svc.Runtime = e.rt
	return e
}

// connect runs the whole browser flow against the fake: authorize redirect,
// callback parameters, code redemption.
func (e *rtEnv) connect() store.StreamsConnection {
	e.t.Helper()
	pc, err := e.rt.BeginConnect(e.ctx, e.fs.URL, "https://claw.example.com/ui/streams/connection/callback", "alice")
	if err != nil {
		e.t.Fatalf("begin connect: %v", err)
	}
	back := e.approve(pc.AuthorizeURL)
	conn, err := e.rt.CompleteConnect(e.ctx, back.Get("state"), back.Get("code"), back.Get("iss"), "alice", "alice")
	if err != nil {
		e.t.Fatalf("complete connect: %v", err)
	}
	return conn
}

// approve plays the admin's browser: GET the authorize URL and return the
// query Streams redirects back with.
func (e *rtEnv) approve(authorizeURL string) url.Values {
	e.t.Helper()
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(authorizeURL)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("authorize: status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	return loc.Query()
}

func (e *rtEnv) sync() SyncSummary {
	e.t.Helper()
	sum, err := e.rt.Sync(e.ctx)
	if err != nil {
		e.t.Fatalf("sync: %v", err)
	}
	return sum
}

func (e *rtEnv) link(ext string) store.StreamsAgentLink {
	e.t.Helper()
	var l store.StreamsAgentLink
	if err := e.st.Tx(e.ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamsAgentLink(ext)
		l = got
		return err
	}); err != nil {
		e.t.Fatalf("link %s: %v", ext, err)
	}
	return l
}

func (e *rtEnv) run(id, agent string) {
	e.t.Helper()
	if err := e.st.Tx(e.ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: id, AgentNamespace: "claw-agents", AgentName: agent, Phase: "Running", Input: "hi"})
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestSubjectsAudienceAndText(t *testing.T) {
	if got := AgentSubject("claw-agents", "gcp-ops"); got != "agent:claw-agents:gcp-ops" {
		t.Fatalf("agent subject = %q", got)
	}
	base, id, err := ParseAudience(" https://app.streams.team/api/agent-runtimes/app_123 ")
	if err != nil || base != "https://app.streams.team" || id != "app_123" {
		t.Fatalf("ParseAudience = %q %q %v", base, id, err)
	}
	for _, bad := range []string{"", "app_123", "https://app.streams.team", "https://app.streams.team/api/agent-runtimes/",
		"https://app.streams.team/api/agent-runtimes/a/b", "https://app.streams.team/api/agent-runtimes/app_1?x=1",
		"http://evil.example.com/api/agent-runtimes/app_1", "https://u:p@app.streams.team/api/agent-runtimes/app_1"} {
		if _, _, err := ParseAudience(bad); err == nil {
			t.Errorf("ParseAudience(%q) should fail", bad)
		}
	}
	if got := CleanText("  GCP\tOps\r\n\x00 bot  ", 160); got != "GCP Ops bot" {
		t.Fatalf("CleanText collapse = %q", got)
	}
	// Truncation lands on a UTF-8 boundary and never exceeds the limit.
	if got := CleanText(strings.Repeat("é", 100), 161); len(got) != 160 || !strings.HasSuffix(got, "é") {
		t.Fatalf("CleanText truncate: len=%d", len(got))
	}
	for _, ok := range []string{"https://claw.example.com", "https://claw.example.com/d/oidc", "http://127.0.0.1:18787/d/oidc", "http://localhost:8090"} {
		if err := ValidIssuerURL(ok); err != nil {
			t.Errorf("ValidIssuerURL(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"http://claw.example.com", "https://claw.example.com?x=1", "https://u@claw.example.com", "https://" + strings.Repeat("a", 260) + ".com"} {
		if err := ValidIssuerURL(bad); err == nil {
			t.Errorf("ValidIssuerURL(%q) should fail", bad)
		}
	}
}

func TestOAuthConnect(t *testing.T) {
	e := newRTEnv(t)
	pc, err := e.rt.BeginConnect(e.ctx, e.fs.URL, "https://claw.example.com/ui/streams/connection/callback", "alice")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(pc.AuthorizeURL)
	q := u.Query()
	// The issuer has a path and travels verbatim, exactly as the minter states it.
	if !strings.HasSuffix(e.iss.Issuer(), streamstest.IssuerPath) {
		t.Fatalf("test issuer should live under a path, got %s", e.iss.Issuer())
	}
	if resp, err := http.Get(strings.TrimSuffix(e.iss.Issuer(), streamstest.IssuerPath) + "/.well-known/openid-configuration"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatal("nothing should be served at the root /.well-known")
		}
	}
	if u.Path != "/oauth/runtime/authorize" || q.Get("response_type") != "code" || q.Get("issuer") != e.iss.Issuer() ||
		q.Get("redirect_uri") != "https://claw.example.com/ui/streams/connection/callback" ||
		q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 ||
		q.Get("runtime_kind") != "kube-claw" || q.Get("runtime_instance") != "ci" || q.Get("state") != pc.State {
		t.Fatalf("authorize URL parameters wrong: %s", pc.AuthorizeURL)
	}
	if q.Has("key_id") || pc.State != PKCEChallenge(pc.Binder) || pc.Issuer != e.iss.Issuer() {
		t.Fatal("state must be the binder's hash, and no key travels in the authorize request")
	}
	back := e.approve(pc.AuthorizeURL)
	if back.Get("state") != pc.State || back.Get("iss") != e.fs.URL || back.Get("code") == "" {
		t.Fatalf("callback parameters wrong: %v", back)
	}
	// Wrong admin, wrong iss: refused, and the attempt is consumed either way.
	if _, err := e.rt.CompleteConnect(e.ctx, pc.State, back.Get("code"), back.Get("iss"), "mallory", "mallory"); !errors.Is(err, ErrConnectExpired) {
		t.Fatalf("another admin must not finish the connect, got %v", err)
	}
	if _, err := e.rt.CompleteConnect(e.ctx, pc.State, back.Get("code"), back.Get("iss"), "alice", "alice"); !errors.Is(err, ErrConnectExpired) {
		t.Fatalf("a consumed attempt must not be reusable, got %v", err)
	}
	if e.rt.Connected(e.ctx) {
		t.Fatal("nothing should be connected yet")
	}

	pc, _ = e.rt.BeginConnect(e.ctx, e.fs.URL, "https://claw.example.com/ui/streams/connection/callback", "alice")
	back = e.approve(pc.AuthorizeURL)
	if _, err := e.rt.CompleteConnect(e.ctx, pc.State, back.Get("code"), "https://evil.example.com", "alice", "alice"); err == nil || !strings.Contains(err.Error(), "not the Streams") {
		t.Fatalf("a callback from another issuer must be refused, got %v", err)
	}

	conn := e.connect()
	rt := e.fs.Runtime("")
	if rt == nil || rt.Issuer != e.iss.Issuer() || rt.ControlSubject != "system:controller" {
		t.Fatalf("Streams should have a runtime for our issuer with the control subject, got %+v", rt)
	}
	if conn.Audience != e.fs.URL+"/api/agent-runtimes/"+rt.ID || conn.RuntimeID != rt.ID || conn.BaseURL != e.fs.URL ||
		conn.ControlSubject != ControlSubject || conn.Issuer != e.iss.Issuer() || conn.DefaultWorkspaceID != "ws-eng" ||
		!strings.Contains(conn.Scopes, "work:claim") {
		t.Fatalf("stored connection wrong: %+v", conn)
	}
	// The proof was minted for the connect endpoint, with the code's nonce.
	var proof *streamstest.Minted
	for i := range e.iss.Mints {
		if e.iss.Mints[i].Audience == e.fs.URL+"/api/agent-runtime/connect" {
			proof = &e.iss.Mints[i]
		}
	}
	if proof == nil || proof.Subject != ControlSubject || proof.Extra["nonce"] == "" || proof.TTL != 5*time.Minute {
		t.Fatalf("connect proof wrong: %+v", proof)
	}
	// The connection row holds no secret at all.
	raw, _ := json.Marshal(conn)
	if strings.Contains(string(raw), "cipher") || strings.Contains(strings.ToLower(string(raw)), "key") {
		t.Fatalf("connection must not carry key material: %s", raw)
	}
}

func TestOAuthConnect_DeniedAndBadProof(t *testing.T) {
	e := newRTEnv(t)
	e.fs.Deny = true
	pc, _ := e.rt.BeginConnect(e.ctx, e.fs.URL, "https://claw.example.com/ui/streams/connection/callback", "alice")
	back := e.approve(pc.AuthorizeURL)
	if back.Get("error") != "access_denied" || back.Get("code") != "" {
		t.Fatalf("expected access_denied, got %v", back)
	}
	e.fs.Deny = false

	// PKCE: the code is useless without the verifier.
	pc, _ = e.rt.BeginConnect(e.ctx, e.fs.URL, "https://claw.example.com/cb", "alice")
	back = e.approve(pc.AuthorizeURL)
	_, err := ConnectRuntime(e.ctx, ConnectInput{BaseURL: e.fs.URL, Code: back.Get("code"), CodeVerifier: "wrong-verifier",
		RedirectURI: "https://claw.example.com/cb", Minter: e.iss, ControlSubject: ControlSubject})
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong PKCE verifier must be refused with 401, got %v", err)
	}

	// The proof must come from the approved issuer: another issuer's token for
	// the same code is refused (it cannot publish keys at the approved URL).
	other, err := streamstest.StartIssuer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	verifier, _ := RandomURLToken(48)
	au, _ := AuthorizeURL(e.fs.URL, e.iss.Issuer(), "https://claw.example.com/cb", "st", verifier, RuntimeInfo{}, "")
	back = e.approve(au)
	_, err = ConnectRuntime(e.ctx, ConnectInput{BaseURL: e.fs.URL, Code: back.Get("code"), CodeVerifier: verifier,
		RedirectURI: "https://claw.example.com/cb", Minter: other, ControlSubject: ControlSubject})
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a proof from another issuer must be refused, got %v", err)
	}
	if e.fs.Runtime("") != nil {
		t.Fatal("no runtime should exist after refused connects")
	}
	// Non-HTTPS console URLs are refused before anything is stored.
	if _, err := e.rt.BeginConnect(e.ctx, e.fs.URL, "http://claw.example.com/cb", "alice"); err == nil {
		t.Fatal("a plain-http non-loopback redirect URI must be refused")
	}
}

func TestConnectWithAudience(t *testing.T) {
	e := newRTEnv(t, agentObj("gcp-ops", "GCP Ops", "Answers GCP billing questions"))
	aud := e.fs.AddRuntime(e.iss.Issuer(), "Prod cluster", []streamstest.Workspace{{ID: "ws-1", Name: "One"}, {ID: "ws-2", Name: "Two"}},
		[]string{"conversations:read", "messages:write"})
	if _, err := e.rt.ConnectWithAudience(e.ctx, "not-an-audience", "admin"); err == nil {
		t.Fatal("a malformed audience must be refused")
	}
	conn, err := e.rt.ConnectWithAudience(e.ctx, aud, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if conn.BaseURL != e.fs.URL || conn.Audience != aud || conn.RuntimeName != "Prod cluster" || conn.Scopes != "conversations:read messages:write" {
		t.Fatalf("connection wrong: %+v", conn)
	}
	if conn.DefaultWorkspaceID != "" {
		t.Fatal("with two workspaces the operator must choose the default")
	}
	// The confirming sync was additive and empty: it must not have marked or
	// created anything.
	if n := len(e.fs.Runtime("").Agents); n != 0 {
		t.Fatalf("confirming sync created %d agents", n)
	}
	e.sync()
	if a := e.fs.Runtime("").Agents["claw-agents/gcp-ops"]; a == nil || a.Subject != "agent:claw-agents:gcp-ops" {
		t.Fatalf("first full sync should push the agent with its subject, got %+v", a)
	}

	// A runtime registered for someone else's issuer: our token is refused and
	// nothing replaces the working connection.
	e2 := newRTEnv(t)
	aud2 := e2.fs.AddRuntime("https://someone-else.example.com", "Other", nil, nil)
	if _, err := e2.rt.ConnectWithAudience(e2.ctx, aud2, "admin"); err == nil || e2.rt.Connected(e2.ctx) {
		t.Fatalf("an audience for another issuer must not connect, got %v", err)
	}
}

func TestSync_PushPullAdoptMissing(t *testing.T) {
	off := agentObj("retired", "", "Old agent")
	off.SetDisabled(true)
	e := newRTEnv(t, agentObj("gcp-ops", "GCP\tOps\n", "Answers GCP billing questions.\n\nLong details follow…"), off)
	e.connect()
	sum := e.sync()
	if sum.Reported != 2 || len(sum.Errors) != 0 {
		t.Fatalf("summary = %+v", sum)
	}
	rt := e.fs.Runtime("")
	a := rt.Agents["claw-agents/gcp-ops"]
	if a == nil || a.Name != "GCP Ops" || a.Description != "Answers GCP billing questions." || a.Subject != "agent:claw-agents:gcp-ops" ||
		a.Origin != "runtime" || a.RuntimeState != "active" {
		t.Fatalf("pushed agent wrong: %+v", a)
	}
	if r := rt.Agents["claw-agents/retired"]; r == nil || r.RuntimeState != "suspended" || r.Name != "retired" {
		t.Fatalf("a locally disabled agent should be reported disabled (suspended): %+v", r)
	}
	l := e.link("claw-agents/gcp-ops")
	if l.AgentName != "gcp-ops" || l.StreamsAgentID != a.ID || l.RuntimeState != StateActive || l.Subject != a.Subject {
		t.Fatalf("link row wrong: %+v", l)
	}
	var body struct {
		Full   bool `json:"full"`
		Agents []struct {
			ExternalID, Subject string
		} `json:"agents"`
		Runtime map[string]string `json:"runtime"`
	}
	_ = json.Unmarshal(e.fs.LastSync, &body)
	if !body.Full || body.Runtime["kind"] != "kube-claw" || len(body.Agents) != 2 || body.Agents[0].Subject == "" {
		t.Fatalf("sync body wrong: %s", e.fs.LastSync)
	}
	// Sync tokens: control subject, the connection's audience, 5-minute TTL.
	last := e.iss.Mints[len(e.iss.Mints)-1]
	if last.Subject != ControlSubject || last.Audience != e.fs.URL+"/api/agent-runtimes/"+rt.ID || last.TTL != 5*time.Minute {
		t.Fatalf("sync token wrong: %+v", last)
	}

	// Pull-down: an agent created in Streams appears as an adoption candidate.
	e.fs.CreateAgent("st-helper", "Helper", "Created in Streams")
	if sum = e.sync(); sum.Adopt != 1 {
		t.Fatalf("expected one adoptable agent, got %+v", sum)
	}
	st, _ := e.rt.Status(e.ctx)
	var cand *AgentLinkView
	for i := range st.Agents {
		if st.Agents[i].ExternalID == "st-helper" {
			cand = &st.Agents[i]
		}
	}
	if cand == nil || !cand.Adoptable || cand.Hosted || cand.Origin != OriginStreams || cand.RuntimeState != StateUnlinked {
		t.Fatalf("candidate wrong: %+v", cand)
	}
	// Until adopted it has no subject, so nobody here can get its token.
	if err := e.rt.Adopt(e.ctx, "st-helper", "claw-agents", "nope", "admin"); err == nil {
		t.Fatal("adopting for a missing kube-claw agent must fail")
	}
	if err := e.k8s.Create(e.ctx, agentObj("helper", "Local name", "local prompt")); err != nil {
		t.Fatal(err)
	}
	if err := e.rt.Adopt(e.ctx, "st-helper", "claw-agents", "helper", "admin"); err != nil {
		t.Fatal(err)
	}
	h := e.fs.Runtime("").Agents["st-helper"]
	if h.RuntimeState != "active" || h.Subject != "agent:claw-agents:helper" || h.Name != "Helper" || h.Origin != "streams" {
		t.Fatalf("adopted agent should be active under the Streams-chosen id, with Streams' name: %+v", h)
	}
	if _, dup := e.fs.Runtime("").Agents["claw-agents/helper"]; dup {
		t.Fatal("an adopted agent must not also be pushed under its default externalId")
	}
	if l := e.link("st-helper"); l.AgentName != "helper" || l.Name != "Helper" || l.RuntimeState != StateActive {
		t.Fatalf("adopted link wrong: %+v", l)
	}
	e.sync()
	if l := e.link("st-helper"); l.AgentName != "helper" {
		t.Fatal("the adoption must survive later syncs")
	}

	// Deleting the kube-claw agent: the next full sync omits it → missing.
	var del clawv1alpha1.Agent
	_ = e.k8s.Get(e.ctx, client.ObjectKey{Namespace: "claw-agents", Name: "gcp-ops"}, &del)
	if err := e.k8s.Delete(e.ctx, &del); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if got := e.fs.Runtime("").Agents["claw-agents/gcp-ops"].RuntimeState; got != "missing" {
		t.Fatalf("deleted agent should be missing in Streams, got %s", got)
	}
	if l := e.link("claw-agents/gcp-ops"); l.AgentName != "" || l.RuntimeState != StateMissing {
		t.Fatalf("link of a deleted agent should be unhosted + missing: %+v", l)
	}
}

func TestSync_PartialFailureIsNotAFailedSync(t *testing.T) {
	e := newRTEnv(t, agentObj("a-one", "", "x"), agentObj("b-two", "", "y"))
	e.fs.AgentLimit = 1
	e.connect()
	sum := e.sync()
	if len(sum.Errors) != 1 || sum.Errors[0].Code != "agent_limit" || sum.Errors[0].ExternalID != "claw-agents/b-two" {
		t.Fatalf("expected one agent_limit error, got %+v", sum.Errors)
	}
	l := e.link("claw-agents/b-two")
	if l.StreamsAgentID != "" || !strings.Contains(l.LastError, "agent_limit") || l.AgentName != "b-two" {
		t.Fatalf("the refused agent should carry its reason: %+v", l)
	}
	st, _ := e.rt.Status(e.ctx)
	if st.LastError != "" || st.LastSyncAt == "" {
		t.Fatalf("a partial failure must not mark the sync failed: %+v", st.StreamsConnection)
	}
	// No token for an agent Streams did not register.
	e.run("run-b", "b-two")
	if _, err := e.rt.PodToken(e.ctx, "run-b"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("expected no access, got %v", err)
	}
}

func TestSync_RevokedAndIssuerKeyRotation(t *testing.T) {
	e := newRTEnv(t, agentObj("gcp-ops", "", "x"))
	e.connect()
	e.sync()
	// The issuer rotates its key: Streams finds the new kid in the JWKS.
	if err := e.iss.Rotate(); err != nil {
		t.Fatal(err)
	}
	e.sync()
	e.fs.Revoke()
	if _, err := e.rt.Sync(e.ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("a revoked runtime should fail the sync with the 401 hint, got %v", err)
	}
	st, _ := e.rt.Status(e.ctx)
	if !strings.Contains(st.LastError, "revoked") || st.LastSyncAt == "" {
		t.Fatalf("the failure should be recorded and the last good sync time kept: %+v", st.StreamsConnection)
	}
	if err := e.rt.Disconnect(e.ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.rt.Status(e.ctx); st.Connected || len(st.Agents) != 0 {
		t.Fatal("disconnect removes the connection and its links")
	}
	if err := e.rt.Disconnect(e.ctx, "admin"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("second disconnect: %v", err)
	}
}

func TestPodToken(t *testing.T) {
	e := newRTEnv(t, agentObj("gcp-ops", "GCP Ops", "x"))
	e.fs.ApproveWorkspaces = []streamstest.Workspace{{ID: "ws-1", Name: "One"}, {ID: "ws-2", Name: "Two"}}
	e.fs.ApproveScopes = []string{"conversations:read", "messages:write", "work:read", "work:claim", "work:submit"}
	e.connect()
	e.sync()
	e.run("run-1", "gcp-ops")

	// Two workspaces and no default chosen: no token.
	if _, err := e.rt.PodToken(e.ctx, "run-1"); !errors.Is(err, ErrNoStreamsAccess) || !strings.Contains(err.Error(), "default workspace") {
		t.Fatalf("expected a default-workspace refusal, got %v", err)
	}
	ws := "ws-2"
	bad := "messages:write work:enqueue"
	if err := e.rt.SetSettings(e.ctx, &ws, &bad, "admin"); err == nil || !strings.Contains(err.Error(), "work:enqueue") {
		t.Fatalf("pod scopes outside the approved set must be rejected, got %v", err)
	}
	if err := e.rt.SetSettings(e.ctx, &ws, nil, "admin"); err != nil {
		t.Fatal(err)
	}

	tok, err := e.rt.PodToken(e.ctx, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	agentID := e.fs.Runtime("").Agents["claw-agents/gcp-ops"].ID
	// Defaults narrowed to what Streams approved (no conversations:create, no work:enqueue).
	if tok.BaseURL != e.fs.URL || tok.WorkspaceID != "ws-2" || tok.AgentID != agentID ||
		strings.Join(tok.Scopes, " ") != "conversations:read messages:write work:read" || !strings.HasPrefix(tok.Token, "str_agt_") {
		t.Fatalf("pod token wrong: %+v", tok)
	}
	issued, ok := e.fs.Token(tok.Token)
	if !ok || issued.AgentID != agentID || issued.Claims["sub"] != "agent:claw-agents:gcp-ops" || issued.Claims["run_id"] != "run-1" {
		t.Fatalf("the exchange should be for the run's own agent: %+v", issued)
	}
	// Cached per run until under five minutes remain.
	again, _ := e.rt.PodToken(e.ctx, "run-1")
	if again.Token != tok.Token || e.fs.TokenCount() != 1 {
		t.Fatal("a fresh token should be reused for the same run")
	}
	e.offset = 11 * time.Minute // 4 minutes left of 15
	renewed, err := e.rt.PodToken(e.ctx, "run-1")
	if err != nil || renewed.Token == tok.Token || e.fs.TokenCount() != 2 {
		t.Fatalf("a token with under five minutes left must be replaced (err=%v)", err)
	}
	e.offset = 0

	// The mint is audited by session id; the token itself is nowhere.
	var audit []store.AuditRecord
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error {
		got, err := tx.ListAudit(50)
		audit = got
		return err
	})
	found := false
	for _, a := range audit {
		raw, _ := json.Marshal(a)
		if strings.Contains(string(raw), tok.Token) || strings.Contains(string(raw), renewed.Token) {
			t.Fatalf("the audit log must never contain a token: %s", raw)
		}
		if a.Type == "streams.pod_token_minted" && a.RunID == "run-1" && strings.Contains(a.Detail, issued.SessionID) {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a streams.pod_token_minted audit row with the Streams session id")
	}
	var run store.Run
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error { r, err := tx.GetRun("run-1"); run = r; return err })
	if strings.Contains(run.Input+run.Source, "str_agt_") {
		t.Fatal("the token must not be written to the run")
	}

	// Opt-out annotation: no token, even though one is cached.
	var a clawv1alpha1.Agent
	_ = e.k8s.Get(e.ctx, client.ObjectKey{Namespace: "claw-agents", Name: "gcp-ops"}, &a)
	a.Annotations = map[string]string{AnnotationStreamsAccess: "false"}
	_ = e.k8s.Update(e.ctx, &a)
	if _, err := e.rt.PodToken(e.ctx, "run-1"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("an opted-out agent gets no token, got %v", err)
	}
	delete(a.Annotations, AnnotationStreamsAccess)
	a.SetDisabled(true)
	_ = e.k8s.Update(e.ctx, &a)
	if _, err := e.rt.PodToken(e.ctx, "run-1"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("a locally disabled agent gets no token, got %v", err)
	}
	a.SetDisabled(false)
	_ = e.k8s.Update(e.ctx, &a)

	// Streams narrows the approved scopes: the next sync narrows pod tokens.
	e.fs.SetScopes([]string{"conversations:read"})
	e.sync()
	narrowed, err := e.rt.PodToken(e.ctx, "run-1")
	if err != nil || strings.Join(narrowed.Scopes, " ") != "conversations:read" {
		t.Fatalf("pod scopes should follow the approved set, got %+v err=%v", narrowed, err)
	}

	// Unknown and finished runs.
	if _, err := e.rt.PodToken(e.ctx, "nope"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("unknown run: %v", err)
	}
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error { return tx.MarkRunSucceeded("run-1") })
	if _, err := e.rt.PodToken(e.ctx, "run-1"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("finished run: %v", err)
	}
}

func TestStreamsSideDisable(t *testing.T) {
	e := newRTEnv(t, agentObj("mapper", "Mapper", "Maps tickers"))
	e.connect()
	e.sync()
	e.run("run-1", "mapper")
	b, err := e.svc.CreateBinding(e.ctx, BindingInput{AgentName: "mapper", MaxConcurrency: 2}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.rt.PodToken(e.ctx, "run-1"); err != nil {
		t.Fatal(err)
	}

	e.fs.SetAgentDisabled("claw-agents/mapper", true)
	e.sync()
	if l := e.link("claw-agents/mapper"); !l.StreamsDisabled {
		t.Fatal("the Streams-side disable should be recorded")
	}
	// Shown; tokens stop (even the cached one); claiming stops.
	st, _ := e.rt.Status(e.ctx)
	if len(st.Agents) != 1 || !st.Agents[0].StreamsDisabled || st.Agents[0].LocalDisabled {
		t.Fatalf("status should show disabled-in-Streams only: %+v", st.Agents)
	}
	if _, err := e.rt.PodToken(e.ctx, "run-1"); !errors.Is(err, ErrNoStreamsAccess) || !strings.Contains(err.Error(), "disabled in Streams") {
		t.Fatalf("expected a disabled-in-Streams refusal, got %v", err)
	}
	e.work.addItem("w-1", "One", `{}`)
	e.svc.Poke(b.ID)
	e.svc.Tick(e.ctx)
	if e.work.status("w-1") != "queued" {
		t.Fatal("must not claim work for an agent disabled in Streams")
	}
	var got store.StreamBinding
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error { g, err := tx.GetStreamBinding(b.ID); got = g; return err })
	if !strings.Contains(got.LastError, "disabled in Streams") {
		t.Fatalf("the binding should say why it is not claiming, got %q", got.LastError)
	}
	// The local disable annotation is NOT flipped: Streams' switch is Streams'.
	var a clawv1alpha1.Agent
	_ = e.k8s.Get(e.ctx, client.ObjectKey{Namespace: "claw-agents", Name: "mapper"}, &a)
	if a.IsDisabled() {
		t.Fatal("a Streams-side disable must not disable the kube-claw agent")
	}
	if e.fs.Runtime("").Agents["claw-agents/mapper"].RuntimeState != "active" {
		t.Fatal("kube-claw must keep reporting the agent as in service (not suspended)")
	}
	// Re-enabled in Streams: claiming resumes.
	e.fs.SetAgentDisabled("claw-agents/mapper", false)
	e.sync()
	e.svc.Poke(b.ID)
	e.svc.Tick(e.ctx)
	if e.work.status("w-1") != "claimed" {
		t.Fatal("expected a claim once Streams re-enables the agent")
	}
}

func TestBindingViaConnection(t *testing.T) {
	e := newRTEnv(t, agentObj("mapper", "Mapper", "Maps tickers"))
	// Not connected: a blank credential is an error that says what to do.
	if _, err := e.svc.CreateBinding(e.ctx, BindingInput{AgentName: "mapper"}, "test"); !errors.Is(err, ErrNeedsCredential) {
		t.Fatalf("expected ErrNeedsCredential, got %v", err)
	}
	e.connect()
	// Connected but the agent is not synced yet.
	if _, err := e.svc.CreateBinding(e.ctx, BindingInput{AgentName: "mapper"}, "test"); !errors.Is(err, ErrNoStreamsAccess) {
		t.Fatalf("expected a not-synced refusal, got %v", err)
	}
	e.sync()
	streamsSeen, err := e.svc.DiscoverStreamsForAgent(e.ctx, "", "mapper", "")
	if err != nil || len(streamsSeen) != 1 || streamsSeen[0].ID != "q-1" {
		t.Fatalf("the stream picker should work through the connection: %v %v", streamsSeen, err)
	}
	b, err := e.svc.CreateBinding(e.ctx, BindingInput{AgentName: "mapper", MaxConcurrency: 2}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if b.AuthMode != store.StreamAuthRuntime || len(b.SecretCiphertext) != 0 || b.ClientID != "" ||
		b.BaseURL != e.fs.URL || b.StreamID != "q-1" || b.Name != "Ticker mapping" || b.WorkspaceID != "ws-eng" {
		t.Fatalf("connection-backed binding wrong: %+v", b)
	}
	e.work.addItem("w-1", "One", `{"ticker":"AAPL"}`)
	e.work.addItem("w-2", "Two", `{"ticker":"MSFT"}`)
	before := e.fs.TokenCount()
	e.svc.Tick(e.ctx)
	e.svc.Poke(b.ID)
	e.svc.Tick(e.ctx)
	if e.work.status("w-1") != "claimed" || e.work.status("w-2") != "claimed" {
		t.Fatal("expected both items claimed through the connection")
	}
	if n := e.fs.TokenCount() - before; n != 1 {
		t.Fatalf("the dispatcher's token should be cached across calls, minted %d", n)
	}
	// The dispatcher's token: the binding's own agent, work scopes only.
	var tok streamstest.IssuedToken
	e.work.mu.Lock()
	for t2 := range e.work.issued {
		if it, ok := e.fs.Token(t2); ok && strings.Join(it.Scopes, " ") == "work:read work:claim work:submit" {
			tok = it
		}
	}
	e.work.mu.Unlock()
	if tok.Claims["sub"] != "agent:claw-agents:mapper" || tok.WorkspaceID != "ws-eng" {
		t.Fatalf("binding token wrong: %+v", tok)
	}
	// Streams drops the token (401): the client re-exchanges once and carries on.
	e.work.mu.Lock()
	e.work.issued = map[string]bool{}
	e.work.mu.Unlock()
	before = e.fs.TokenCount()
	if _, err := e.svc.DiscoverStreamsForAgent(e.ctx, "", "mapper", ""); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.client(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListStreams(e.ctx); err != nil {
		t.Fatalf("a 401 should trigger one re-exchange, got %v", err)
	}
	if e.fs.TokenCount() == before {
		t.Fatal("expected a fresh exchange after the 401")
	}

	// The approved scopes no longer cover claiming: the binding says so.
	e.fs.SetScopes([]string{"conversations:read"})
	e.sync()
	if _, err := e.svc.CreateBinding(e.ctx, BindingInput{Name: "second", AgentName: "mapper"}, "test"); err == nil || !strings.Contains(err.Error(), "work:claim") {
		t.Fatalf("expected a not-approved-scope error, got %v", err)
	}

	// Switching an existing pasted-credential binding to the connection, and
	// back, never leaves a stale credential behind.
	e.fs.SetScopes([]string{"work:read", "work:claim", "work:submit"})
	e.sync()
	secret := "fixed-token"
	e.work.mu.Lock()
	e.work.fixedToken = secret
	e.work.mu.Unlock()
	pasted, err := e.svc.UpdateBinding(e.ctx, b.ID, BindingPatch{Secret: &secret}, "test")
	if err != nil || pasted.AuthMode != "" || len(pasted.SecretCiphertext) == 0 {
		t.Fatalf("a pasted credential should take over: %+v err=%v", pasted, err)
	}
	yes := true
	viaConn, err := e.svc.UpdateBinding(e.ctx, b.ID, BindingPatch{UseConnection: &yes}, "test")
	if err != nil || viaConn.AuthMode != store.StreamAuthRuntime || len(viaConn.SecretCiphertext) != 0 {
		t.Fatalf("useConnection should drop the stored credential: %+v err=%v", viaConn, err)
	}

	// Disconnecting stops connection-backed bindings with a clear reason.
	_ = e.rt.Disconnect(e.ctx, "admin")
	e.svc.Poke(b.ID)
	e.svc.Tick(e.ctx)
	var got store.StreamBinding
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error { g, err := tx.GetStreamBinding(b.ID); got = g; return err })
	if !strings.Contains(got.LastError, "not connected") {
		t.Fatalf("a disconnected binding should say so, got %q", got.LastError)
	}
}

// Without an OIDC issuer the connection features are off, with one clear
// message, and pasted-credential bindings are untouched.
func TestNoIssuerConfigured(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	rt := &RuntimeService{Store: st, Cipher: svc.Cipher}
	svc.Runtime = rt
	ctx := context.Background()
	if _, err := rt.BeginConnect(ctx, "", "https://claw.example.com/cb", "a"); !errors.Is(err, ErrNoIssuer) {
		t.Fatalf("BeginConnect: %v", err)
	}
	if _, err := rt.ConnectWithAudience(ctx, "https://app.streams.team/api/agent-runtimes/app_1", "a"); !errors.Is(err, ErrNoIssuer) {
		t.Fatalf("ConnectWithAudience: %v", err)
	}
	if st, err := rt.Status(ctx); err != nil || st.Connected || st.LocalIssuer != "" {
		t.Fatalf("status: %+v %v", st, err)
	}
	if _, err := svc.CreateBinding(ctx, BindingInput{AgentName: "mapper"}, "test"); !errors.Is(err, ErrNeedsCredential) {
		t.Fatalf("blank credential without a connection: %v", err)
	}
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "One", `{}`)
	svc.Tick(ctx)
	if f.status("w-1") != "claimed" || b.AuthMode != "" {
		t.Fatal("pasted-credential bindings must keep working without an issuer")
	}
	// A connection row that outlives the issuer (it was removed): sync and
	// tokens report the missing issuer rather than failing obscurely.
	_ = st.Tx(ctx, func(tx store.Tx) error {
		return tx.SetStreamsConnection(store.StreamsConnection{BaseURL: srv.URL, RuntimeID: "app_1",
			Audience: srv.URL + "/api/agent-runtimes/app_1", ControlSubject: ControlSubject})
	})
	if _, err := rt.Sync(ctx); !errors.Is(err, ErrNoIssuer) {
		t.Fatalf("Sync: %v", err)
	}
}

// The sync loop is a leader-elected Runnable that reacts to triggers.
func TestSyncLoopTrigger(t *testing.T) {
	e := newRTEnv(t, agentObj("gcp-ops", "", "x"))
	e.connect()
	if !e.rt.NeedLeaderElection() {
		t.Fatal("the sync loop must be leader-elected")
	}
	e.rt.Interval = time.Hour
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() { _ = e.rt.Start(ctx); close(done) }()
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if rt := e.fs.Runtime(""); rt != nil && len(rt.Agents) == n {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %d agents in Streams", n)
	}
	waitFor(1) // the initial tick
	_ = e.k8s.Create(e.ctx, agentObj("second", "", "y"))
	e.rt.TriggerSync()
	waitFor(2)
	cancel()
	<-done
}

// Streams lets a subject name exactly one agent of the runtime, and a missing
// entry keeps its subject. Adopting for an agent that was already pushed
// therefore moves the subject: the old entry gives it up, then the adopted one
// takes it. Deleting and re-creating the agent goes back to the adopted entry.
func TestAdopt_MovesTheSubject(t *testing.T) {
	e := newRTEnv(t, agentObj("helper", "Local helper", "Does local things"))
	e.connect()
	e.sync()
	e.fs.CreateAgent("st-helper", "Helper", "Created in Streams")
	e.sync()
	entry := func(ext string) *streamstest.Agent { return e.fs.Runtime("").Agents[ext] }
	if entry("claw-agents/helper").Subject != "agent:claw-agents:helper" {
		t.Fatal("the agent should have been pushed first")
	}
	if err := e.rt.Adopt(e.ctx, "st-helper", "claw-agents", "helper", "admin"); err != nil {
		t.Fatal(err)
	}
	old, adopted := entry("claw-agents/helper"), entry("st-helper")
	if adopted.Subject != "agent:claw-agents:helper" || adopted.RuntimeState != "active" {
		t.Fatalf("the adopted entry should hold the subject and be active: %+v", adopted)
	}
	if old.Subject != "" || old.RuntimeState != "missing" || old.Name != "Local helper" || old.Description != "Does local things" {
		t.Fatalf("the old entry should have given up the subject (only) and gone missing: %+v", old)
	}
	if l := e.link("st-helper"); l.AgentName != "helper" || l.LastError != "" {
		t.Fatalf("adopted link wrong: %+v", l)
	}
	if l := e.link("claw-agents/helper"); l.AgentName != "" || l.Subject != "" {
		t.Fatalf("the old entry must no longer be hosted: %+v", l)
	}
	// Tokens now come out as the adopted Streams agent.
	e.run("run-1", "helper")
	tok, err := e.rt.PodToken(e.ctx, "run-1")
	if err != nil || tok.AgentID != adopted.ID {
		t.Fatalf("expected a token for the adopted agent, got %+v err=%v", tok, err)
	}

	// Delete and re-create the kube-claw agent: it returns to the adopted
	// entry rather than colliding with it under its default externalId.
	var a clawv1alpha1.Agent
	_ = e.k8s.Get(e.ctx, client.ObjectKey{Namespace: "claw-agents", Name: "helper"}, &a)
	_ = e.k8s.Delete(e.ctx, &a)
	e.sync()
	if got := entry("st-helper"); got.RuntimeState != "missing" || got.Subject == "" {
		t.Fatalf("a deleted agent's entry goes missing and keeps its subject: %+v", got)
	}
	if err := e.k8s.Create(e.ctx, agentObj("helper", "Again", "x")); err != nil {
		t.Fatal(err)
	}
	if sum := e.sync(); len(sum.Errors) != 0 {
		t.Fatalf("re-creating the agent must not conflict: %+v", sum.Errors)
	}
	if entry("st-helper").RuntimeState != "active" || e.link("st-helper").AgentName != "helper" || entry("claw-agents/helper").RuntimeState != "missing" {
		t.Fatalf("the agent should be back on its adopted entry: %+v", entry("st-helper"))
	}

	// The local link rows are lost (say the store was restored from before the
	// adoption): the push under the default id is refused for that agent with
	// what to do, and the next sync re-attaches to the entry holding its subject.
	_ = e.st.Tx(e.ctx, func(tx store.Tx) error {
		_ = tx.DeleteStreamsAgentLink("st-helper")
		return tx.DeleteStreamsAgentLink("claw-agents/helper")
	})
	sum := e.sync()
	if len(sum.Errors) != 1 || sum.Errors[0].Code != "subject_conflict" {
		t.Fatalf("expected a subject_conflict, got %+v", sum.Errors)
	}
	if l := e.link("claw-agents/helper"); !strings.Contains(l.LastError, "adopt that entry") {
		t.Fatalf("the conflict should say what to do, got %q", l.LastError)
	}
	if st, _ := e.rt.Status(e.ctx); st.LastError != "" {
		t.Fatal("one agent's conflict is not a failed sync")
	}
	if sum = e.sync(); len(sum.Errors) != 0 || e.link("st-helper").AgentName != "helper" || entry("st-helper").RuntimeState != "active" {
		t.Fatalf("the agent should re-attach to the entry holding its subject: %+v", sum.Errors)
	}
}
