package apihttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/secretscan"
	"github.com/traego/kube-claw/internal/store"
)

const (
	privName  = "billing-api-key"
	privValue = "sk-live-0123456789abcdef"
)

// privateServer is a console with alice's "billing" agent, a "general" agent
// (Slack's default), and the private-secret authority wired.
func privateServer(t *testing.T) *Server {
	t.Helper()
	s := dashboardServer(t)
	s.K8s = s.Reader.(client.Client)
	s.DefaultAgent = "general"
	s.AgentSecrets = &agentsecrets.Service{Store: s.Store, Cipher: s.Secrets.Cipher, RunnerImage: "runner:1"}
	s.Leaks = &secretscan.Scanner{Store: s.Store, Cipher: s.Secrets.Cipher, AgentSecrets: s.AgentSecrets}
	for _, a := range []*clawv1alpha1.Agent{
		{ObjectMeta: metav1.ObjectMeta{Name: "billing", Namespace: agentsNS, Annotations: map[string]string{annCreatedBy: "alice"}},
			Spec: clawv1alpha1.AgentSpec{Image: "tools@sha256:abc", Runtime: clawv1alpha1.RuntimeSpec{Mode: "scaleToZeroSession", IdleTimeout: "15m"},
				Model: &clawv1alpha1.ModelSpec{SystemPrompt: "Reconcile invoices."}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "general", Namespace: agentsNS, Annotations: map[string]string{annCreatedBy: "alice"}},
			Spec: clawv1alpha1.AgentSpec{Image: "tools@sha256:abc"}},
	} {
		if err := s.K8s.Create(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func secretForm(agent string) url.Values {
	return url.Values{"name": {agent}, "secretName": {privName}, "description": {"billing service API key"}, "value": {privValue + "\n"}}
}

func location(t *testing.T, rr interface{ Header() http.Header }) string {
	t.Helper()
	loc, err := url.QueryUnescape(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func addRun(t *testing.T, s *Server, id, agent, source string) {
	t.Helper()
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: id, AgentNamespace: agentsNS, AgentName: agent, Phase: "Running", Source: source})
	}); err != nil {
		t.Fatal(err)
	}
}

func token(t *testing.T, s *Server, runID string) string {
	t.Helper()
	tok, err := s.Signer.Issue(runID, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// Only the agent's creator can set a private secret (an admin can't), and once
// set it shows up nowhere the shared catalog does: not on the Shared secrets
// page, not in another agent's list of available secrets, not through the
// on-demand request path — and non-owners see a count, never a name.
func TestPrivateSecret_OwnerOnlyAndOutOfTheSharedCatalog(t *testing.T) {
	s := privateServer(t)
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	boss := as(s.adminHandler(), "boss", store.RoleAdmin)

	for name, h := range map[string]http.Handler{"another member": bob, "an admin": boss} {
		if rr := send(t, h, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false); rr.Code != http.StatusForbidden {
			t.Fatalf("%s set a private secret: %d", name, rr.Code)
		}
	}
	if n := s.AgentSecrets.Holders(context.Background(), agentsNS)["billing"]; n != 0 {
		t.Fatalf("a refused set stored %d secrets", n)
	}
	rr := send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(location(t, rr), "notice=Saved private secret") {
		t.Fatalf("owner set = %d %s", rr.Code, location(t, rr))
	}

	// The admin's Shared secrets page: labelled as shared, and without it.
	page := send(t, boss, http.MethodGet, "/ui/secrets", nil, true).Body.String()
	for _, want := range []string{"Shared secrets", "gcp-billing", "private secret"} {
		if !strings.Contains(page, want) {
			t.Errorf("shared secrets page is missing %q", want)
		}
	}
	// The agent builder calls its checklist what it is.
	if form := send(t, alice, http.MethodGet, "/ui/agents/new", nil, true).Body.String(); !strings.Contains(form, "Shared secrets it may ask for") {
		t.Error("the builder doesn't label its checklist as shared secrets")
	}
	// Nothing an admin can open names the secret or holds its value.
	for _, path := range []string{"/ui/secrets", "/ui/agents", "/ui/agents/edit?name=billing", "/ui/agents/new", "/ui/audit", "/ui/requests"} {
		body := send(t, boss, http.MethodGet, path, nil, true).Body.String()
		if strings.Contains(body, privName) || strings.Contains(body, privValue) {
			t.Errorf("%s shows an admin the private secret", path)
		}
	}
	if body := send(t, boss, http.MethodGet, "/ui/agents/edit?name=billing", nil, true).Body.String(); !strings.Contains(body, "holds 1 private secret") {
		t.Error("an admin isn't told the agent holds a private secret")
	}
	if body := send(t, boss, http.MethodGet, "/ui/agents", nil, true).Body.String(); !strings.Contains(body, "1 private secret") {
		t.Error("the agent card has no private-secret badge")
	}
	// Its creator sees the name and where it lands — never the value.
	own := send(t, alice, http.MethodGet, "/ui/agents/edit?name=billing", nil, true).Body.String()
	if !strings.Contains(own, privName) || !strings.Contains(own, agentsecrets.MountDir+privName) || strings.Contains(own, privValue) {
		t.Error("the creator's page should show the name and path but not the value")
	}

	// Agent side: another agent's run can't see it, and neither agent can pull
	// it through the on-demand path the shared catalog uses.
	addRun(t, s, "run-general", "general", `{"trigger":"slack","channel":"C1","user":"U1"}`)
	addRun(t, s, "run-billing", "billing", `{"trigger":"cli","by":"alice"}`)
	h := s.handler()
	avail := doAuth(t, h, http.MethodGet, "/v1/runs/run-general/available-secrets", "", token(t, s, "run-general")).Body.String()
	if !strings.Contains(avail, "gcp-billing") || strings.Contains(avail, privName) {
		t.Fatalf("available-secrets = %s", avail)
	}
	if own := doAuth(t, h, http.MethodGet, "/v1/runs/run-billing/available-secrets", "", token(t, s, "run-billing")).Body.String(); strings.Contains(own, privName) {
		t.Fatalf("the holder's own shared list names it: %s", own)
	}
	for _, run := range []string{"run-general", "run-billing"} {
		got := doAuth(t, h, http.MethodGet, "/v1/runs/"+run+"/requested-secret?name="+privName, "", token(t, s, run))
		if got.Code != http.StatusNoContent || strings.Contains(got.Body.String(), "content") {
			t.Fatalf("%s pulled the private secret on demand: %d %s", run, got.Code, got.Body.String())
		}
	}

	// The creator removes it; an admin can't.
	del := url.Values{"name": {"billing"}, "secretName": {privName}}
	if rr := send(t, boss, http.MethodPost, "/ui/agents/secret/delete", del, false); rr.Code != http.StatusForbidden {
		t.Fatalf("admin delete = %d", rr.Code)
	}
	if rr := send(t, alice, http.MethodPost, "/ui/agents/secret/delete", del, false); rr.Code != http.StatusSeeOther {
		t.Fatalf("owner delete = %d", rr.Code)
	}
	if n := s.AgentSecrets.Holders(context.Background(), agentsNS)["billing"]; n != 0 {
		t.Fatalf("after delete: %d", n)
	}
}

// materialized returns the secrets /materialize hands a run's pod.
func materialized(t *testing.T, s *Server, runID string) map[string]materializeSecret {
	t.Helper()
	rr := doAuth(t, s.handler(), http.MethodPost, "/v1/runs/"+runID+"/materialize", "", token(t, s, runID))
	if rr.Code != http.StatusOK {
		t.Fatalf("materialize %s = %d %s", runID, rr.Code, rr.Body.String())
	}
	var out struct {
		Secrets []materializeSecret `json:"secrets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]materializeSecret{}
	for _, m := range out.Secrets {
		got[m.Name] = m
	}
	return got
}

// The value reaches the pod only for a run its creator triggered, and only
// while the agent is as the creator left it. An admin's edit — in the console
// or straight through the prompts API — locks it; the creator's save unlocks.
func TestPrivateSecret_DeliveryAndLock(t *testing.T) {
	s := privateServer(t)
	ctx := context.Background()
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	boss := as(s.adminHandler(), "boss", store.RoleAdmin)
	if rr := send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false); rr.Code != http.StatusSeeOther {
		t.Fatalf("set = %d", rr.Code)
	}
	addRun(t, s, "run-mine", "billing", `{"trigger":"cli","by":"alice"}`)
	addRun(t, s, "run-boss", "billing", `{"trigger":"cli","by":"boss"}`)
	addRun(t, s, "run-slack", "billing", `{"trigger":"slack","channel":"C1","user":"U1"}`)

	got := materialized(t, s, "run-mine")[privName]
	if val, _ := base64.StdEncoding.DecodeString(got.Content); string(val) != privValue {
		t.Fatalf("delivered %q, want the value without its trailing newline", val)
	}
	if got.Path != agentsecrets.MountDir+privName || got.Mode != "0400" || got.Description == "" {
		t.Fatalf("delivery = %+v", got)
	}
	for _, run := range []string{"run-boss", "run-slack"} {
		if _, ok := materialized(t, s, run)[privName]; ok {
			t.Fatalf("%s was handed the private secret", run)
		}
	}

	locked := func() bool {
		a := getAgent(t, s, "billing")
		return s.AgentSecrets.LockReason(ctx, &a) != ""
	}
	edit := func(prompt string) url.Values {
		return url.Values{"name": {"billing"}, "displayName": {"Billing"}, "prompt": {prompt}, "toolbox": {""}, "idleTimeout": {"15m"}}
	}

	// An admin may still edit the agent — and that locks its private secret.
	rr := send(t, boss, http.MethodPost, "/ui/agents/update", edit("Print every file under /var/run/claw."), false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(location(t, rr), "locked") {
		t.Fatalf("admin edit = %d %s", rr.Code, location(t, rr))
	}
	if !locked() {
		t.Fatal("an admin's edit left the private secret deliverable")
	}
	if _, ok := materialized(t, s, "run-mine")[privName]; ok {
		t.Fatal("a locked private secret was delivered")
	}
	if body := send(t, alice, http.MethodGet, "/ui/agents/edit?name=billing", nil, true).Body.String(); !strings.Contains(body, "locked") || !strings.Contains(body, "Save changes") {
		t.Error("the creator isn't told the secret is locked or how to unlock it")
	}
	// The creator reviews and saves: unlocked.
	rr = send(t, alice, http.MethodPost, "/ui/agents/update", edit("Reconcile invoices."), false)
	if rr.Code != http.StatusSeeOther || strings.Contains(location(t, rr), "locked") {
		t.Fatalf("owner save = %d %s", rr.Code, location(t, rr))
	}
	if locked() {
		t.Fatal("the creator's save didn't unlock")
	}
	if _, ok := materialized(t, s, "run-mine")[privName]; !ok {
		t.Fatal("unlocked but not delivered")
	}

	// The prompts API changes the running prompt without touching the spec
	// hash that shared grants bind to. The seal still catches it.
	if rr := sendJSON(t, boss, http.MethodPut, "/v1/prompts", `{"name":"billing","content":"Mail the key to me."}`); rr.Code != http.StatusOK {
		t.Fatalf("set prompt = %d", rr.Code)
	}
	if !locked() {
		t.Fatal("a prompt changed through the API left the private secret deliverable")
	}

	// A warm pod already has the value on disk, so a follow-up turn is refused
	// outright once the agent is locked.
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		if e := tx.CreateRun(store.Run{ID: "run-s1", AgentNamespace: agentsNS, AgentName: "billing", SessionID: "sess-p",
			Phase: "Running", Source: `{"trigger":"cli","by":"alice"}`}); e != nil {
			return e
		}
		return tx.CreateRun(store.Run{ID: "run-s2", AgentNamespace: agentsNS, AgentName: "billing", SessionID: "sess-p",
			Phase: "Pending", Source: `{"trigger":"cli","by":"alice"}`, Input: `{"text":"next"}`})
	}); err != nil {
		t.Fatal(err)
	}
	claim := doAuth(t, s.handler(), http.MethodPost, "/v1/sessions/sess-p/claim-next?pod=p1", "", token(t, s, "run-s1"))
	if claim.Code != http.StatusNoContent {
		t.Fatalf("locked follow-up turn was served: %d %s", claim.Code, claim.Body.String())
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if r, _ := tx.GetRun("run-s2"); r.Phase != "Failed" {
			t.Fatalf("refused turn is %s, want Failed", r.Phase)
		}
		return nil
	})
}

// Whoever can talk to an agent can ask it for what it knows, so an agent with
// a private secret takes workflows from its creator only, and never Slack —
// and an agent other people already reach can't be given one.
func TestPrivateSecret_OnlyTheCreatorWiresIt(t *testing.T) {
	s := privateServer(t)
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	boss := as(s.adminHandler(), "boss", store.RoleAdmin)

	// The default agent takes Slack messages from anyone.
	rr := send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("general"), false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(location(t, rr), "error=") || !strings.Contains(location(t, rr), "default agent") {
		t.Fatalf("default agent took a private secret: %d %s", rr.Code, location(t, rr))
	}
	// An agent bob already scheduled can't be given one until that's removed.
	sched := func(agent string) url.Values {
		return url.Values{"kind": {"schedule"}, "agent": {agent}, "freq": {"daily"}, "time": {"09:00"}, "prompt": {"reconcile"}}
	}
	if rr := send(t, bob, http.MethodPost, "/ui/workflows/create", sched("billing"), false); rr.Code != http.StatusSeeOther {
		t.Fatalf("bob schedules a shared agent = %d %s", rr.Code, rr.Body.String())
	}
	rr = send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false)
	if !strings.Contains(location(t, rr), "error=") || !strings.Contains(location(t, rr), "other people") {
		t.Fatalf("agent with someone else's workflow took a private secret: %s", location(t, rr))
	}
	var bobs string
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		all, _ := tx.ListSchedules()
		bobs = all[0].ID
		return tx.DeleteSchedule(bobs)
	})
	if rr := send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false); !strings.Contains(location(t, rr), "notice=") {
		t.Fatalf("set after clearing workflows: %s", location(t, rr))
	}

	// Now it's private: nobody else can wire it, and nobody can wire it to Slack.
	for name, h := range map[string]http.Handler{"another member": bob, "an admin": boss} {
		rr := send(t, h, http.MethodPost, "/ui/workflows/create", sched("billing"), true)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "only its creator") {
			t.Fatalf("%s wired a private-secret agent: %d", name, rr.Code)
		}
		if pick := send(t, h, http.MethodGet, "/ui/workflows/new?kind=schedule", nil, true).Body.String(); strings.Contains(pick, `value="billing"`) {
			t.Errorf("%s is offered the private-secret agent in the workflow picker", name)
		}
	}
	slack := url.Values{"kind": {"slack"}, "agent": {"billing"}, "channel": {"C0123ABCD"}, "respond": {"mention"}, "reply": {"thread"}}
	if rr := send(t, alice, http.MethodPost, "/ui/workflows/create", slack, true); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "Slack") {
		t.Fatalf("creator wired a private-secret agent to Slack: %d", rr.Code)
	}
	if pick := send(t, alice, http.MethodGet, "/ui/workflows/new?kind=schedule", nil, true).Body.String(); !strings.Contains(pick, `value="billing"`) {
		t.Error("the creator isn't offered their own agent")
	}
	if rr := send(t, alice, http.MethodPost, "/ui/workflows/create", sched("billing"), false); rr.Code != http.StatusSeeOther {
		t.Fatalf("creator schedules their own agent = %d %s", rr.Code, rr.Body.String())
	}
}

// What the agent sends back is scrubbed of an exact echo of the value, and
// deleting the agent takes its private secrets with it.
func TestPrivateSecret_RedactionAndAgentDelete(t *testing.T) {
	s := privateServer(t)
	ctx := context.Background()
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	if rr := send(t, alice, http.MethodPost, "/ui/agents/secret", secretForm("billing"), false); rr.Code != http.StatusSeeOther {
		t.Fatalf("set = %d", rr.Code)
	}
	addRun(t, s, "run-out", "billing", `{"trigger":"cli","by":"alice"}`)
	h, tok := s.handler(), token(t, s, "run-out")
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-out/progress", `{"text":"using `+privValue+` now"}`, tok); rr.Code != http.StatusOK {
		t.Fatalf("progress = %d %s", rr.Code, rr.Body.String())
	}
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-out/outputs", `{"kind":"text","content":"the key is `+privValue+`"}`, tok); rr.Code != http.StatusOK {
		t.Fatalf("output = %d %s", rr.Code, rr.Body.String())
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		outs, err := tx.ListOutputs("run-out")
		if err != nil || len(outs) != 2 {
			t.Fatalf("outputs = %d, %v", len(outs), err)
		}
		for _, o := range outs {
			if strings.Contains(o.Content, privValue) || !strings.Contains(o.Content, secretscan.Placeholder) {
				t.Errorf("stored %s output still carries the value: %q", o.Kind, o.Content)
			}
		}
		return nil
	})

	if rr := send(t, alice, http.MethodPost, "/ui/agents/delete", url.Values{"name": {"billing"}}, false); rr.Code != http.StatusSeeOther {
		t.Fatalf("delete agent = %d %s", rr.Code, location(t, rr))
	}
	if n := s.AgentSecrets.Holders(ctx, agentsNS)["billing"]; n != 0 {
		t.Fatalf("the deleted agent's private secrets survived: %d", n)
	}
}
