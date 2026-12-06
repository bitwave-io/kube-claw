package apihttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/identity"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

func getAgent(t *testing.T, s *Server, name string) clawv1alpha1.Agent {
	t.Helper()
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(context.Background(), client.ObjectKey{Namespace: agentsNS, Name: name}, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func sendJSON(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// Disabling keeps an agent but takes it out of service: only its creator or an
// admin can do it, the default (Slack fallback) agent is protected, the console
// and API show the state, new workflows can't pick it, and it toggles back.
func TestAgents_DisableEnable(t *testing.T) {
	s := dashboardServer(t)
	s.K8s = s.Reader.(client.Client)
	s.DefaultAgent = "general"
	ctx := context.Background()
	for _, a := range []*clawv1alpha1.Agent{
		{ObjectMeta: metav1.ObjectMeta{Name: "aws-ops", Namespace: agentsNS, Annotations: map[string]string{annCreatedBy: "alice"}},
			Spec: clawv1alpha1.AgentSpec{DisplayName: "AWS Operations"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "general", Namespace: agentsNS}},
	} {
		if err := s.K8s.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	specBefore := getAgent(t, s, "aws-ops").Spec
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	off := url.Values{"name": {"aws-ops"}, "enabled": {"false"}}

	// Bob doesn't own it.
	if rr := send(t, bob, http.MethodPost, "/ui/agents/enabled", off, false); rr.Code != http.StatusForbidden {
		t.Fatalf("non-owner disable = %d", rr.Code)
	}
	if a := getAgent(t, s, "aws-ops"); a.IsDisabled() {
		t.Fatal("a refused disable must not apply")
	}

	// Alice (the creator) disables it.
	rr := send(t, alice, http.MethodPost, "/ui/agents/enabled", off, false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Location"), "notice=") {
		t.Fatalf("owner disable = %d %s", rr.Code, rr.Header().Get("Location"))
	}
	a := getAgent(t, s, "aws-ops")
	if !a.IsDisabled() {
		t.Fatal("agent should be disabled")
	}
	if a.Annotations[annCreatedBy] != "alice" {
		t.Fatal("disabling must keep the other annotations")
	}
	// The spec (which secret grants are bound to via its hash) is untouched.
	if b, _ := json.Marshal(a.Spec); string(b) != mustJSON(specBefore) {
		t.Fatalf("disable changed the spec: %s", b)
	}

	// The console shows it.
	body := send(t, alice, http.MethodGet, "/ui/agents/edit?name=aws-ops", nil, true).Body.String()
	if !strings.Contains(body, "This agent is disabled") || !strings.Contains(body, "Enable agent") {
		t.Fatal("edit page should say the agent is disabled and offer Enable")
	}
	body = send(t, alice, http.MethodGet, "/ui/agents", nil, true).Body.String()
	if !strings.Contains(body, "agent-card is-disabled") || !strings.Contains(body, `data-state="disabled"`) {
		t.Fatal("agents page should mark the card disabled")
	}
	// A new workflow can't target it (it would never run).
	body = send(t, alice, http.MethodGet, "/ui/workflows/new?kind=schedule", nil, true).Body.String()
	if strings.Contains(body, `<option value="aws-ops"`) || !strings.Contains(body, `<option value="gcp-cost"`) {
		t.Fatal("workflow agent picker should list enabled agents only")
	}

	// The API reports it.
	var views []agentView
	if err := json.Unmarshal(sendJSON(t, admin, http.MethodGet, "/v1/agents", "").Body.Bytes(), &views); err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if want := v.Name == "aws-ops"; v.Disabled != want {
			t.Fatalf("GET /v1/agents %s disabled=%v, want %v", v.Name, v.Disabled, want)
		}
	}

	// The default agent can't be disabled — from the console or the API.
	rr = send(t, admin, http.MethodPost, "/ui/agents/enabled", url.Values{"name": {"general"}, "enabled": {"false"}}, false)
	if !strings.Contains(rr.Header().Get("Location"), "error=") {
		t.Fatalf("disabling the default agent should be refused, got %s", rr.Header().Get("Location"))
	}
	if rr := sendJSON(t, admin, http.MethodPost, "/v1/agents/claw-agents/general/enabled", `{"enabled":false}`); rr.Code != http.StatusConflict {
		t.Fatalf("API disable of the default agent = %d, want 409", rr.Code)
	}
	if g := getAgent(t, s, "general"); g.IsDisabled() {
		t.Fatal("the default agent must stay enabled")
	}
	body = send(t, admin, http.MethodGet, "/ui/agents/edit?name=general", nil, true).Body.String()
	if strings.Contains(body, "Disable agent") {
		t.Fatal("the default agent's page should not offer Disable")
	}

	// API validation: a body is required, and a missing agent is a 404.
	if rr := sendJSON(t, admin, http.MethodPost, "/v1/agents/claw-agents/aws-ops/enabled", `{}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing enabled = %d, want 400", rr.Code)
	}
	if rr := sendJSON(t, admin, http.MethodPost, "/v1/agents/claw-agents/ghost/enabled", `{"enabled":true}`); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown agent = %d, want 404", rr.Code)
	}
	// Members can't use the JSON API.
	if rr := sendJSON(t, alice, http.MethodPost, "/v1/agents/claw-agents/aws-ops/enabled", `{"enabled":true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("member API toggle = %d, want 403", rr.Code)
	}

	// An admin re-enables it through the API (what `claw agents enable` calls).
	if rr := sendJSON(t, admin, http.MethodPost, "/v1/agents/claw-agents/aws-ops/enabled", `{"enabled":true}`); rr.Code != http.StatusOK {
		t.Fatalf("API enable = %d: %s", rr.Code, rr.Body.String())
	}
	if a := getAgent(t, s, "aws-ops"); a.IsDisabled() || a.Annotations[annCreatedBy] != "alice" {
		t.Fatalf("re-enable: annotations = %v", a.Annotations)
	}

	// Both changes are audited, attributed to who made them.
	var audit []store.AuditRecord
	_ = s.Store.Tx(ctx, func(tx store.Tx) error { audit, _ = tx.ListAudit(50); return nil })
	got := map[string]string{}
	for _, ev := range audit {
		if strings.Contains(ev.Detail, "claw-agents/aws-ops") {
			got[ev.Type] = ev.Actor
		}
	}
	if got["agent.disabled"] != "alice" || got["agent.enabled"] != "boss" {
		t.Fatalf("audit = %v", got)
	}
}

// A warm session pod must not serve a follow-up turn for an agent that was
// disabled mid-conversation: the turn fails and the pod is told nothing is pending.
func TestClaimNextTurn_DisabledAgent(t *testing.T) {
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := st.Tx(context.Background(), func(tx store.Tx) error {
		// run-1 is the warm pod's login run; run-2 the follow-up turn.
		if e := tx.CreateRun(store.Run{ID: "run-1", AgentNamespace: "claw-agents", AgentName: "aws-ops",
			SessionID: "sess-1", Phase: "Running"}); e != nil {
			return e
		}
		return tx.CreateRun(store.Run{ID: "run-2", AgentNamespace: "claw-agents", AgentName: "aws-ops",
			SessionID: "sess-1", Phase: "Pending", Input: `{"text":"and S3?"}`})
	}); err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	agent := &clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "aws-ops", Namespace: "claw-agents"}}
	agent.SetDisabled(true)
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()
	signer, _ := identity.NewSigner()
	srv := &Server{Store: st, Reader: reader, Signer: signer}

	tok, _ := signer.Issue("run-1", nil, accessTokenTTL)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/sess-1/claim-next?pod=run-1-abcde", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	srv.handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("claim-next for a disabled agent = %d, want 204 (%s)", rr.Code, rr.Body.String())
	}
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		r, err := tx.GetRun("run-2")
		if err != nil || r.Phase != "Failed" {
			t.Fatalf("turn should be failed, got %+v %v", r, err)
		}
		return nil
	})
}
