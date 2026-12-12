package streams

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/streams/streamstest"
)

// TestLiveRuntime drives the runtime client against a running Streams server:
// sync one agent, then exchange for that agent's token. Opt-in.
//
// Register the test issuer in Streams first (Settings → Developer →
// Applications, or POST /api/agent-applications with authMethod
// "oidc_federation"), using the issuer URL this test serves:
//
//	http://127.0.0.1:18787/d/oidc      (CLAW_STREAMS_LIVE_ISSUER_ADDR + /d/oidc)
//
// then pass the audience Streams shows:
//
//	CLAW_STREAMS_LIVE_AUDIENCE=http://localhost:8091/api/agent-runtimes/app_… \
//	go test ./internal/streams -run TestLiveRuntime -v
//
// The issuer's key is generated per run, so Streams must fetch the JWKS from
// the address above while the test runs (a Streams that only accepts HTTPS,
// publicly resolvable issuers cannot be tested this way). Optional:
// CLAW_STREAMS_LIVE_WORKSPACE picks the workspace for the exchange (default:
// the runtime's first allowed workspace).
func TestLiveRuntime(t *testing.T) {
	audience := strings.TrimSpace(os.Getenv("CLAW_STREAMS_LIVE_AUDIENCE"))
	if audience == "" {
		t.Skip("set CLAW_STREAMS_LIVE_AUDIENCE to run against a live Streams server")
	}
	addr := os.Getenv("CLAW_STREAMS_LIVE_ISSUER_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18787"
	}
	iss, err := streamstest.StartIssuer(addr)
	if err != nil {
		t.Fatalf("serve the test issuer on %s: %v", addr, err)
	}
	defer iss.Close()
	t.Logf("issuer %s", iss.Issuer())

	base, runtimeID, err := ParseAudience(audience)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(RuntimeConfig{BaseURL: base, Audience: audience, ControlSubject: ControlSubject, Minter: iss})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	ext, subject := "claw-live/runtime-probe", AgentSubject("claw-live", "runtime-probe")
	resp, err := rt.Sync(ctx, SyncRequest{Runtime: RuntimeInfo{Kind: "kube-claw", Version: "live-test", Instance: "TestLiveRuntime"},
		Full: false, Agents: []SyncAgent{{ExternalID: ext, Subject: subject, Name: "Runtime probe", Description: "Created by kube-claw's TestLiveRuntime"}}})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if resp.Runtime.ID != runtimeID || resp.Runtime.Issuer != iss.Issuer() {
		t.Fatalf("Streams describes another runtime: id=%q issuer=%q", resp.Runtime.ID, resp.Runtime.Issuer)
	}
	for _, e := range resp.Errors {
		t.Fatalf("sync refused %s: %s %s", e.ExternalID, e.Code, e.Message)
	}
	var agent *RemoteAgent
	for i := range resp.Agents {
		if resp.Agents[i].ExternalID == ext {
			agent = &resp.Agents[i]
		}
	}
	if agent == nil || agent.RuntimeState != StateActive || agent.Subject != subject || agent.ID == "" {
		t.Fatalf("the probe agent should be active with its subject: %+v", agent)
	}
	t.Logf("synced %d agent(s); probe is %s (%s)", len(resp.Agents), agent.ID, agent.Origin)
	if agent.Disabled {
		t.Skip("the probe agent is disabled in Streams; enable it to test the exchange")
	}
	if len(resp.Runtime.Scopes) == 0 {
		t.Fatal("the runtime has no approved scopes, so no token can be exchanged")
	}
	workspace := os.Getenv("CLAW_STREAMS_LIVE_WORKSPACE")
	if workspace == "" && agent.WorkspaceID == "" {
		if len(resp.Runtime.Workspaces) == 0 {
			t.Fatal("the runtime has no allowed workspace")
		}
		workspace = resp.Runtime.Workspaces[0].ID
	}
	tok, err := rt.ExchangeAgentToken(ctx, subject, workspace, resp.Runtime.Scopes[:1], map[string]any{"run_id": "live-test"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, "str_agt_") || tok.AgentID != agent.ID || !tok.ExpiresAt.After(time.Now()) || tok.SessionID == "" {
		t.Fatalf("agent token wrong: agent=%q session=%q expires=%s", tok.AgentID, tok.SessionID, tok.ExpiresAt)
	}
	t.Logf("exchanged for agent %s in workspace %s, scopes %v, session %s, expires %s",
		tok.AgentID, tok.WorkspaceID, tok.Scopes, tok.SessionID, tok.ExpiresAt.Format(time.RFC3339))

	// The control subject can never be exchanged, and an unknown subject gets nothing.
	if _, err := rt.ExchangeAgentToken(ctx, ControlSubject, workspace, resp.Runtime.Scopes[:1], nil); err == nil {
		t.Fatal("the control subject must not be exchangeable")
	}
	if _, err := rt.ExchangeAgentToken(ctx, AgentSubject("claw-live", "nobody"), workspace, resp.Runtime.Scopes[:1], nil); err == nil {
		t.Fatal("an unknown subject must be refused")
	}
}
