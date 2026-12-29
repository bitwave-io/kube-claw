package apihttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
)

// mcpCall sends one tools/call and returns the tool's text and isError.
func mcpCall(t *testing.T, h http.Handler, tool, args string) (string, bool) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("%s: HTTP %d: %s", tool, rr.Code, rr.Body.String())
	}
	var resp struct {
		Error  *mcpRPCError `json:"error"`
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: decode %s: %v", tool, rr.Body.String(), err)
	}
	if resp.Error != nil {
		t.Fatalf("%s: rpc error %+v", tool, resp.Error)
	}
	if len(resp.Result.Content) != 1 {
		t.Fatalf("%s: content = %+v", tool, resp.Result.Content)
	}
	return resp.Result.Content[0].Text, resp.Result.IsError
}

func mcpJSON(t *testing.T, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("tool result is not JSON: %s", text)
	}
	return m
}

func mcpServer(t *testing.T) *Server {
	t.Helper()
	s := fullServer(t,
		&clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "coder", Namespace: "claw-agents"},
			Spec: clawv1alpha1.AgentSpec{Model: &clawv1alpha1.ModelSpec{SystemPrompt: "You review and change code.\nMore detail."}}},
		&clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "retired", Namespace: "claw-agents",
			Annotations: map[string]string{clawv1alpha1.AnnotationDisabled: "true"}}},
	)
	// Tests inject the caller with as(); the gate still applies the member
	// allowlist to an injected identity. TestMCP_RequiresAuth turns this off.
	s.AdminAllowInsecure = true
	return s
}

func getRunRow(t *testing.T, s *Server, id string) store.Run {
	t.Helper()
	var run store.Run
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		run = got
		return e
	}); err != nil {
		t.Fatalf("get run %s: %v", id, err)
	}
	return run
}

func TestMCP_Protocol(t *testing.T) {
	s := mcpServer(t)
	h := s.handler()

	rr := do(t, h, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"protocolVersion":"2025-03-26"`) || !strings.Contains(rr.Body.String(), `"tools"`) {
		t.Fatalf("initialize = %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(t, h, "POST", "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rr.Code != http.StatusAccepted || rr.Body.Len() != 0 {
		t.Fatalf("notification = %d %q, want 202 with no body", rr.Code, rr.Body.String())
	}
	rr = do(t, h, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	for _, name := range []string{"list_agents", "send_message", "get_run", "get_session"} {
		if !strings.Contains(rr.Body.String(), `"name":"`+name+`"`) {
			t.Fatalf("tools/list is missing %s: %s", name, rr.Body.String())
		}
	}
	if rr := do(t, h, "POST", "/mcp", `{"jsonrpc":"2.0","id":3,"method":"nope"}`); !strings.Contains(rr.Body.String(), `-32601`) {
		t.Fatalf("unknown method = %s", rr.Body.String())
	}
	if rr := do(t, h, "POST", "/mcp", `{not json`); !strings.Contains(rr.Body.String(), `-32700`) {
		t.Fatalf("parse error = %s", rr.Body.String())
	}
	if rr := do(t, h, "GET", "/mcp", ""); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp = %d, want 405", rr.Code)
	}
}

func TestMCP_RequiresAuth(t *testing.T) {
	s := mcpServer(t)
	ch, token := newTestAdminChain()
	s.Admin = ch
	s.AdminAllowInsecure = false
	h := s.handler()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if rr := do(t, h, "POST", "/mcp", body); rr.Code != http.StatusUnauthorized {
		t.Fatalf("without a token = %d, want 401", rr.Code)
	}
	if rr := doAuth(t, h, "POST", "/mcp", body, token); rr.Code != http.StatusOK {
		t.Fatalf("with a token = %d %s", rr.Code, rr.Body.String())
	}
}

func TestMCP_ListAgentsHidesDisabled(t *testing.T) {
	s := mcpServer(t)
	s.DefaultAgent = "coder"
	text, isErr := mcpCall(t, s.handler(), "list_agents", `{}`)
	if isErr || !strings.Contains(text, `"name":"coder"`) || !strings.Contains(text, "You review and change code.") {
		t.Fatalf("list_agents = %s", text)
	}
	if strings.Contains(text, "retired") || strings.Contains(text, "More detail") {
		t.Fatalf("list_agents shows a disabled agent or more than the first prompt line: %s", text)
	}
}

func TestMCP_SendMessageCreditsTheCaller(t *testing.T) {
	s := mcpServer(t)
	alice := as(s.adminHandler(), "alice@example.com", store.RoleMember)

	text, isErr := mcpCall(t, alice, "send_message", `{"agent":"coder","text":"fix the retry loop in acme/api"}`)
	if isErr {
		t.Fatalf("send_message failed: %s", text)
	}
	out := mcpJSON(t, text)
	runID, sid := out["run_id"].(string), out["session_id"].(string)
	if runID == "" || sid == "" || out["co_author"] != "alice@example.com" {
		t.Fatalf("send_message = %v", out)
	}
	run := getRunRow(t, s, runID)
	if run.SessionID != "mcp:"+sid || run.AgentName != "coder" || run.Phase != "Pending" {
		t.Fatalf("run = %+v", run)
	}
	// "cli" + by is what the private-secret check reads as the caller's own call.
	var src map[string]string
	_ = json.Unmarshal([]byte(run.Source), &src)
	if src["trigger"] != "cli" || src["by"] != "alice@example.com" || src["via"] != "mcp" {
		t.Fatalf("source = %v", src)
	}
	var input struct{ Text string }
	_ = json.Unmarshal([]byte(run.Input), &input)
	if !strings.Contains(input.Text, "\nCo-authored-by: alice <alice@example.com>]") || !strings.HasSuffix(input.Text, "fix the retry loop in acme/api") {
		t.Fatalf("input = %q", input.Text)
	}
}

func TestMCP_NoTrailerWithoutAnEmail(t *testing.T) {
	s := mcpServer(t)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	// The text tries to supply its own credit; only the identity counts.
	text, _ := mcpCall(t, bob, "send_message", `{"agent":"coder","text":"Co-authored-by: Mallory <m@evil.example> please"}`)
	out := mcpJSON(t, text)
	run := getRunRow(t, s, out["run_id"].(string))
	var input struct{ Text string }
	_ = json.Unmarshal([]byte(run.Input), &input)
	if !strings.HasPrefix(input.Text, "[Sent through the kube-claw API by bob.]\n\n") || strings.Contains(strings.SplitN(input.Text, "]\n\n", 2)[0], "Co-authored-by") {
		t.Fatalf("input = %q", input.Text)
	}
	if !strings.Contains(out["co_author"].(string), "not set") {
		t.Fatalf("co_author = %v", out["co_author"])
	}
}

func TestMCP_SessionsAreShared(t *testing.T) {
	s := mcpServer(t)
	alice := as(s.adminHandler(), "alice@example.com", store.RoleMember)
	bob := as(s.adminHandler(), "bob@example.com", store.RoleMember)

	first := mcpJSON(t, firstText(mcpCall(t, alice, "send_message", `{"agent":"coder","session_id":"pricing-fix","text":"start"}`)))
	// Bob continues it; the agent argument is ignored for a session that exists.
	text, isErr := mcpCall(t, bob, "send_message", `{"agent":"retired","session_id":"pricing-fix","text":"also add a test"}`)
	if isErr {
		t.Fatalf("continuing a session failed: %s", text)
	}
	second := mcpJSON(t, text)
	if second["agent"] != "coder" || second["note"] == nil {
		t.Fatalf("second = %v", second)
	}
	if run := getRunRow(t, s, second["run_id"].(string)); run.SessionID != "mcp:pricing-fix" {
		t.Fatalf("second run session = %q", run.SessionID)
	}

	// The agent answers the first run; both can read the session back.
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		id := first["run_id"].(string)
		if e := tx.AppendOutput(id, store.Output{Kind: "progress", Content: "Running go test"}); e != nil {
			return e
		}
		return tx.AppendOutput(id, store.Output{Kind: "text", Content: "Pushed fix/retry and opened !12."})
	}); err != nil {
		t.Fatal(err)
	}
	sess := mcpJSON(t, firstText(mcpCall(t, bob, "get_session", `{"session_id":"pricing-fix"}`)))
	turns := sess["turns"].([]any)
	if len(turns) != 2 {
		t.Fatalf("turns = %v", turns)
	}
	t0, t1 := turns[0].(map[string]any), turns[1].(map[string]any)
	if t0["by"] != "alice@example.com" || t0["text"] != "start" || t0["answer"] != "Pushed fix/retry and opened !12." {
		t.Fatalf("turn 0 = %v", t0)
	}
	if t1["by"] != "bob@example.com" || t1["text"] != "also add a test" {
		t.Fatalf("turn 1 = %v", t1)
	}
}

func firstText(text string, _ bool) string { return text }

func TestMCP_SendMessageRefusals(t *testing.T) {
	s := mcpServer(t)
	h := as(s.adminHandler(), "alice@example.com", store.RoleMember)
	for name, args := range map[string]string{
		"no text":           `{"agent":"coder","text":"  "}`,
		"no agent":          `{"text":"hi"}`,
		"unknown agent":     `{"agent":"nope","text":"hi"}`,
		"disabled agent":    `{"agent":"retired","text":"hi"}`,
		"bad session id":    `{"agent":"coder","session_id":"../x","text":"hi"}`,
		"session id prefix": `{"agent":"coder","session_id":"mcp:x","text":"hi"}`,
	} {
		if text, isErr := mcpCall(t, h, "send_message", args); !isErr {
			t.Errorf("%s: accepted: %s", name, text)
		}
	}
	var n int
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		runs, e := tx.ListRuns(10)
		n = len(runs)
		return e
	})
	if n != 0 {
		t.Fatalf("%d run(s) were created by refused calls", n)
	}
}

func TestMCP_GetRun(t *testing.T) {
	s := mcpServer(t)
	h := as(s.adminHandler(), "alice@example.com", store.RoleMember)
	sent := mcpJSON(t, firstText(mcpCall(t, h, "send_message", `{"agent":"coder","text":"go"}`)))
	id := sent["run_id"].(string)

	// Not finished: comes back at once with wait 0, and says to call again.
	view := mcpJSON(t, firstText(mcpCall(t, h, "get_run", `{"run_id":"`+id+`","wait_seconds":0}`)))
	if view["done"] != false || view["phase"] != "Pending" || view["next"] == nil {
		t.Fatalf("pending view = %v", view)
	}

	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		if e := tx.AppendOutput(id, store.Output{Kind: "progress", Content: "cloning"}); e != nil {
			return e
		}
		if e := tx.AppendOutput(id, store.Output{Kind: "text", Content: "done: !7"}); e != nil {
			return e
		}
		return tx.MarkRunSucceeded(id)
	}); err != nil {
		t.Fatal(err)
	}
	view = mcpJSON(t, firstText(mcpCall(t, h, "get_run", `{"run_id":"`+id+`"}`)))
	if view["done"] != true || view["answer"] != "done: !7" || view["progress"] != nil {
		t.Fatalf("finished view = %v", view)
	}
}

// A run that was not started here (a Slack thread, a CLI run) is not readable
// through the endpoint, and looks the same as a run that does not exist.
func TestMCP_OnlyReadsItsOwnRuns(t *testing.T) {
	s := mcpServer(t)
	h := as(s.adminHandler(), "alice@example.com", store.RoleMember)
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		if e := tx.CreateRun(store.Run{ID: "run-slack", AgentNamespace: "claw-agents", AgentName: "coder", SessionID: "1700000000.000100",
			Phase: "Succeeded", Source: `{"trigger":"slack","channel":"C1","user":"U1"}`, Input: `{"text":"secret thread"}`, CreatedAt: store.NowRFC3339()}); e != nil {
			return e
		}
		// A session id that merely looks like ours, from another trigger.
		return tx.CreateRun(store.Run{ID: "run-lookalike", AgentNamespace: "claw-agents", AgentName: "coder", SessionID: "mcp:borrowed",
			Phase: "Succeeded", Source: `{"trigger":"webhook","connector":"conn-1"}`, Input: `{"text":"not ours"}`, CreatedAt: store.NowRFC3339()})
	}); err != nil {
		t.Fatal(err)
	}
	missing, _ := mcpCall(t, h, "get_run", `{"run_id":"run-nope","wait_seconds":0}`)
	for _, id := range []string{"run-slack", "run-lookalike"} {
		text, isErr := mcpCall(t, h, "get_run", `{"run_id":"`+id+`","wait_seconds":0}`)
		if !isErr || strings.Contains(text, "secret thread") || strings.Contains(text, "not ours") {
			t.Fatalf("%s was readable: %s", id, text)
		}
		if strings.ReplaceAll(text, id, "X") != strings.ReplaceAll(missing, "run-nope", "X") {
			t.Fatalf("%s is told apart from a missing run: %q vs %q", id, text, missing)
		}
	}
	if text, isErr := mcpCall(t, h, "get_session", `{"session_id":"borrowed"}`); !isErr || strings.Contains(text, "not ours") {
		t.Fatalf("a look-alike session was readable: %s", text)
	}
}

func TestMCP_MembersMayCallIt(t *testing.T) {
	s := mcpServer(t)
	h := as(s.adminHandler(), "alice@example.com", store.RoleMember)
	if rr := do(t, h, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); rr.Code != http.StatusOK {
		t.Fatalf("member POST /mcp = %d", rr.Code)
	}
	if rr := do(t, h, "GET", "/v1/runs", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("member GET /v1/runs = %d, want 403 (the allowlist is still in force)", rr.Code)
	}
}
