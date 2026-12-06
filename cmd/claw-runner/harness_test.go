package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
)

// fakeClaude is a stand-in for the Claude Code CLI: it logs how it was invoked
// (args, the env that matters, the prompt on stdin) and prints a scripted
// stream-json conversation, chosen by FAKE_SCENARIO. The event shapes are the
// ones the real CLI (2.1.x) emits.
const fakeClaude = `#!/usr/bin/env bash
log="$FAKE_LOG"
n=$(( $(cat "$log.count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$log.count"
prompt="$(cat)"
{
  echo "=== call $n"
  echo "args: $*"
  echo "base_url: ${ANTHROPIC_BASE_URL:-}"
  echo "api_key: ${ANTHROPIC_API_KEY:-}"
  echo "claw_token: ${CLAW_TOKEN:-<unset>}"
  echo "refresh: ${CLAW_REFRESH_TOKEN:-<unset>}"
  echo "inbox: ${CLAW_INBOX_DIR:-}"
  echo "cwd: $PWD"
  echo "prompt: $prompt"
} >> "$log"

sid="sess-fake-1"
init() { echo '{"type":"system","subtype":"init","session_id":"'$sid'","model":"claude-test-1"}'; }
say() { echo '{"type":"assistant","message":{"model":"claude-test-1","content":[{"type":"text","text":"'"$1"'"}]}}'; }
tool() { echo '{"type":"assistant","message":{"model":"claude-test-1","content":[{"type":"tool_use","name":"Bash","input":{"command":"'"$1"'"}}]}}'; }
toolres() { echo '{"type":"user","message":{"content":[{"type":"tool_result","content":"ok"}]}}'; }
result() { echo '{"type":"result","subtype":"success","is_error":false,"result":"'"$1"'","session_id":"'$sid'","usage":{"input_tokens":10,"cache_creation_input_tokens":200,"cache_read_input_tokens":3000,"output_tokens":45}}'; }

case "${FAKE_SCENARIO:-plain}" in
  plain)
    init; say "Cloning the repo."; tool "git clone https://gitlab.com/g/p"; toolres
    echo 'this line is not json and must be ignored'
    echo '{"type":"rate_limit_event"}'
    say "Reviewed: 2 findings."; result "Reviewed: 2 findings."
    ;;
  stophook)
    # The agent finishes, the Stop hook sends it back, it pushes and adds a line.
    init; say "Here is the full review."
    : > "$CLAW_INBOX_DIR/.stop-blocked"
    echo '{"type":"user","message":{"content":[{"type":"text","text":"Stop hook feedback: unsaved work"}]}}'
    tool "git push -u origin fix/x"; toolres
    say "Pushed fix/x."; result "Pushed fix/x."
    ;;
  nothing)
    init; say "Here is the full review."
    : > "$CLAW_INBOX_DIR/.stop-blocked"
    echo '{"type":"user","message":{"content":[{"type":"text","text":"Stop hook feedback: unsaved work"}]}}'
    say "NOTHING_TO_SAVE"; result "NOTHING_TO_SAVE"
    ;;
  late)
    # A Slack message lands in the inbox that no hook delivered before the end.
    if [ "$n" = 1 ]; then printf 'actually use the release branch' > "$CLAW_INBOX_DIR/000009.msg"; fi
    init; say "answer $n"; result "answer $n"
    ;;
  apierror)
    init
    echo '{"type":"result","subtype":"success","is_error":true,"result":"API Error: 401 invalid x-api-key","session_id":"'$sid'","usage":{}}'
    exit 1
    ;;
  noresume)
    # Like the real CLI when the session file is gone: fail before any output.
    case " $* " in *" --resume "*) echo "No conversation found with session ID" >&2; exit 1 ;; esac
    init; say "fresh start"; result "fresh start"
    ;;
  linger)
    # Like the real CLI with a background task still running: the result is
    # printed, but the process stays — and reports the interrupt that ends it.
    init; say "Started the dev server."; result "Started the dev server."
    trap 'echo "{\"type\":\"result\",\"subtype\":\"error_during_execution\",\"is_error\":true,\"errors\":[\"interrupted\"],\"session_id\":\"$sid\",\"usage\":{}}"; exit 130' INT
    sleep 300 &
    echo "$!" > "$log.child"
    wait
    ;;
  hang)
    init; say "working"
    sleep 300 &
    echo "$!" > "$log.child"
    wait
    ;;
esac
`

// harnessedSession builds a session on the fake CLI, with no controller.
func harnessedSession(t *testing.T, scenario string) (*agentSession, string) {
	t.Helper()
	return harnessedSessionEnv(t, scenario, nil)
}

// harnessedSessionEnv is harnessedSession with extra environment (a trigger, a
// controller) set before the session is built.
func harnessedSessionEnv(t *testing.T, scenario string, env map[string]string) (*agentSession, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "claude")
	if err := os.WriteFile(bin, []byte(fakeClaude), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "calls.log")
	t.Setenv("CLAW_HARNESS", harnessClaudeCode)
	t.Setenv("CLAW_CLAUDE_BIN", bin)
	t.Setenv("CLAW_WORKDIR", t.TempDir())
	t.Setenv("FAKE_LOG", log)
	t.Setenv("FAKE_SCENARIO", scenario)
	t.Setenv("ANTHROPIC_API_KEY", "sk-real-platform-key")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	t.Setenv("CLAW_TOKEN", "sess-token")
	t.Setenv("CLAW_REFRESH_TOKEN", "refresh-token")
	t.Setenv("CLAW_CONTROLLER_URL", "")
	t.Setenv("CLAW_RUN_ID", "")
	t.Setenv("CLAW_TRIGGER", "")
	t.Setenv("CLAW_MODEL", "claude-test-1")
	for k, v := range env {
		t.Setenv(k, v)
	}
	s := newAgentSession("You are the coder.")
	if err := s.enableHarness(); err != nil {
		t.Fatalf("enableHarness: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(s.harness.stateDir) })
	return s, log
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("fake claude was never invoked: %v", err)
	}
	return string(b)
}

func TestHarnessTurn(t *testing.T) {
	s, log := harnessedSession(t, "plain")
	ans, err := s.turn(context.Background(), "review MR 42")
	if err != nil {
		t.Fatalf("turn: %v", err)
	}
	// The reply is the CLI's result, with the usual footer: served model on the
	// pod's first reply, and tokens = input + cache writes + cache reads.
	if !strings.HasPrefix(ans, "Reviewed: 2 findings.") {
		t.Errorf("answer = %q", ans)
	}
	if !strings.Contains(ans, "model: claude-test-1") || !strings.Contains(ans, "tokens: 3.2k in · 45 out") {
		t.Errorf("footer missing model/usage: %q", ans)
	}
	// The tool call became the live progress step (what the heartbeat posts).
	if _, done := s.activitySummary(); !strings.Contains(strings.Join(done, "|"), "Running `git clone https://gitlab.com/g/p`…") {
		t.Errorf("tool call not recorded as progress: %v", done)
	}

	got := readLog(t, log)
	workdir, _ := filepath.EvalSymlinks(s.harness.workdir) // macOS: /var → /private/var
	for _, want := range []string{
		"-p --output-format stream-json --verbose",
		"--permission-mode bypassPermissions",
		"--model claude-test-1",
		"--strict-mcp-config",
		"--append-system-prompt You are the coder.",
		"prompt: review MR 42",
		"cwd: " + workdir,
		"inbox: " + s.harness.inboxDir,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("first invocation missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "--resume") {
		t.Errorf("first invocation must not resume:\n%s", got)
	}
	// The harness system prompt replaces the built-in bash-tool notes.
	if !strings.Contains(s.sys, "mcp__claw__request_secret") || strings.Contains(s.sys, "killed after 90 seconds") {
		t.Errorf("system prompt is not the harness one:\n%s", s.sys)
	}

	// A follow-up turn resumes the same Claude Code session.
	if _, err := s.turn(context.Background(), "and fix them"); err != nil {
		t.Fatalf("second turn: %v", err)
	}
	second := readLog(t, log)[len(got):]
	if !strings.Contains(second, "--resume sess-fake-1") || !strings.Contains(second, "prompt: and fix them") {
		t.Errorf("follow-up did not resume the session:\n%s", second)
	}
}

// The model key and the runner's session tokens must never reach the harness
// process — every command the agent runs inherits its environment (Finding #4).
func TestHarnessEnvCarriesNoCredentials(t *testing.T) {
	s, log := harnessedSession(t, "plain")
	if _, err := s.turn(context.Background(), "hi"); err != nil {
		t.Fatal(err)
	}
	got := readLog(t, log)
	if strings.Contains(got, "sk-real-platform-key") || strings.Contains(got, "sess-token") || strings.Contains(got, "refresh-token") {
		t.Fatalf("a real credential reached the harness process:\n%s", got)
	}
	for _, want := range []string{
		"api_key: " + proxyPlaceholderKey,
		"base_url: " + s.harness.baseURL,
		"claw_token: <unset>",
		"refresh: <unset>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if !strings.HasPrefix(s.harness.baseURL, "http://127.0.0.1:") {
		t.Errorf("loopback listener is not on 127.0.0.1: %s", s.harness.baseURL)
	}
}

// When the Stop hook interrupts a finished reply to get work pushed, the reply
// must not be lost: it is posted with what the agent added afterwards.
func TestHarnessKeepsReplyAcrossStopHook(t *testing.T) {
	s, _ := harnessedSession(t, "stophook")
	ans, err := s.turn(context.Background(), "review and fix")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans, "Here is the full review.\n\nPushed fix/x.") {
		t.Errorf("answer = %q, want the review followed by the push line", ans)
	}

	s, _ = harnessedSession(t, "nothing")
	ans, err = s.turn(context.Background(), "review only")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans, "Here is the full review.") || strings.Contains(ans, nothingToSave) {
		t.Errorf("answer = %q, want the review alone, without the sentinel", ans)
	}
}

// A message nobody delivered before the harness exited is replayed as a
// follow-up invocation, so the posted reply is never stale.
func TestHarnessReplaysUndeliveredMessages(t *testing.T) {
	s, log := harnessedSession(t, "late")
	ans, err := s.turn(context.Background(), "open the MR")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans, "answer 2") {
		t.Errorf("answer = %q, want the second (current) reply", ans)
	}
	got := readLog(t, log)
	if strings.Count(got, "=== call") != 2 {
		t.Fatalf("want 2 invocations, got:\n%s", got)
	}
	if !strings.Contains(got, "it was NOT posted") || !strings.Contains(got, "actually use the release branch") ||
		!strings.Contains(got, "--resume sess-fake-1") {
		t.Errorf("follow-up did not carry the missed message on the same session:\n%s", got)
	}
	if s.harness.inboxPending() {
		t.Error("inbox should be empty after the replay")
	}
}

func TestHarnessErrors(t *testing.T) {
	s, log := harnessedSession(t, "apierror")
	if _, err := s.turn(context.Background(), "hi"); err == nil || !strings.Contains(err.Error(), "401 invalid x-api-key") {
		t.Errorf("an error result must surface its message, got %v", err)
	}
	// Not a resume failure (nothing was resumed), so it must not be retried.
	if n := strings.Count(readLog(t, log), "=== call"); n != 1 {
		t.Errorf("a failing first invocation ran %d times, want 1", n)
	}

	// A --resume that fails outright (session file gone) starts a new session
	// instead of failing the turn.
	s, log = harnessedSession(t, "noresume")
	s.harness.sessionID = "sess-lost"
	ans, err := s.turn(context.Background(), "continue")
	if err != nil || !strings.HasPrefix(ans, "fresh start") {
		t.Fatalf("resume fallback: ans=%q err=%v", ans, err)
	}
	if got := readLog(t, log); strings.Count(got, "=== call") != 2 || !strings.Contains(got, "--resume sess-lost") {
		t.Errorf("want a failed resume then a fresh start:\n%s", got)
	}
	if s.harness.sessionID != "sess-fake-1" {
		t.Errorf("session id = %q, want the new session", s.harness.sessionID)
	}
}

// Cancelling the turn (a user "stop", or the turn deadline) must take down the
// harness AND whatever it started — it runs in its own process group.
func TestHarnessStopKillsProcessGroup(t *testing.T) {
	s, log := harnessedSession(t, "hang")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for i := 0; i < 100; i++ { // wait for the child to exist, then stop
			if _, err := os.Stat(log + ".child"); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
	}()
	start := time.Now()
	_, err := s.harness.run(ctx, s, "long task")
	if err == nil {
		t.Fatal("a cancelled run must return an error")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("stop took %s — the harness was not interrupted", d)
	}
	pid, _ := os.ReadFile(log + ".child")
	time.Sleep(200 * time.Millisecond)
	if processAlive(strings.TrimSpace(string(pid))) {
		t.Errorf("child process %s survived the stop", strings.TrimSpace(string(pid)))
	}
}

func processAlive(pid string) bool {
	n, err := strconv.Atoi(pid)
	return err == nil && syscall.Kill(n, 0) == nil
}

func TestOpeningPromptReplaysThread(t *testing.T) {
	h := &claudeHarness{}
	s := &agentSession{}
	if got := h.openingPrompt(s, "hello"); got != "hello" {
		t.Errorf("new thread: prompt = %q", got)
	}

	h = &claudeHarness{}
	s.messages = []anthropic.MessageParam{
		anthropic.NewUserMessage(anthropic.NewTextBlock("review MR 42")),
		anthropic.NewAssistantMessage(anthropic.NewTextBlock("2 findings; pushed fix/x")),
	}
	got := h.openingPrompt(s, "did CI pass?")
	for _, want := range []string{"FRESH container", "User: review MR 42", "You: 2 findings; pushed fix/x", "did CI pass?"} {
		if !strings.Contains(got, want) {
			t.Errorf("cold-start prompt missing %q:\n%s", want, got)
		}
	}
	// Only once per pod: later turns resume the Claude Code session instead.
	if got := h.openingPrompt(s, "next"); got != "next" {
		t.Errorf("history replayed twice: %q", got)
	}
}

func TestSetUpstream(t *testing.T) {
	h := &claudeHarness{}
	t.Setenv("ANTHROPIC_BASE_URL", "")

	// Legacy install: the platform key from the pod env.
	t.Setenv("ANTHROPIC_API_KEY", "env-key")
	if msg := h.setUpstream(&agentSession{}); msg != "" {
		t.Fatalf("env key should be usable: %s", msg)
	}
	if u, k := h.upstream(); u != "https://api.anthropic.com" || k != "env-key" {
		t.Errorf("upstream = %s / %s", u, k)
	}
	// A registry Anthropic model wins, endpoint included.
	s := &agentSession{modelName: "opus", modelProvider: "anthropic", modelID: "claude-x", modelAPIKey: "reg-key", modelBaseURL: "https://gw.example/anthropic", envModel: "claude-env"}
	h.setUpstream(s)
	if u, k := h.upstream(); u != "https://gw.example/anthropic" || k != "reg-key" {
		t.Errorf("registry upstream = %s / %s", u, k)
	}
	if h.model(s) != "claude-x" {
		t.Errorf("model = %s, want the registry model", h.model(s))
	}
	// A thread switched to an OpenAI-wire model: fall back to the env key…
	oa := &agentSession{modelName: "gpt5", modelProvider: "openai", modelID: "gpt-5", modelAPIKey: "oa-key", envModel: "claude-env"}
	if msg := h.setUpstream(oa); msg != "" {
		t.Errorf("should fall back to the env Anthropic key: %s", msg)
	}
	if _, k := h.upstream(); k != "env-key" || h.model(oa) != "claude-env" {
		t.Errorf("fallback used key %q model %q", k, h.model(oa))
	}
	// …and with no Anthropic key at all, say so instead of failing obscurely.
	t.Setenv("ANTHROPIC_API_KEY", "")
	if msg := h.setUpstream(oa); !strings.Contains(msg, "needs an Anthropic model") || !strings.Contains(msg, "gpt5") {
		t.Errorf("message = %q", msg)
	}
	if msg := h.setUpstream(&agentSession{}); !strings.Contains(msg, "needs an Anthropic API key") {
		t.Errorf("message = %q", msg)
	}
}

func TestEnableHarnessFailsLoudly(t *testing.T) {
	t.Setenv("CLAW_HARNESS", "")
	s := &agentSession{}
	if err := s.enableHarness(); err != nil || s.harness != nil {
		t.Fatalf("no harness requested: err=%v harness=%v", err, s.harness)
	}
	t.Setenv("CLAW_HARNESS", "strands")
	if err := s.enableHarness(); err == nil || !strings.Contains(err.Error(), "unknown CLAW_HARNESS") {
		t.Errorf("unknown harness: %v", err)
	}
	t.Setenv("CLAW_HARNESS", harnessClaudeCode)
	t.Setenv("CLAW_CLAUDE_BIN", filepath.Join(t.TempDir(), "no-such-claude"))
	if err := s.enableHarness(); err == nil || s.harness != nil {
		t.Errorf("a missing CLI must be an error, not a silent fallback: %v", err)
	}
}

// The loopback proxy swaps Claude Code's placeholder for the real key and
// forwards path, query and body untouched.
func TestModelProxyInjectsKey(t *testing.T) {
	var gotKey, gotAuth, gotPath, gotBody, gotBeta string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotAuth, gotBeta = r.Header.Get("X-Api-Key"), r.Header.Get("Authorization"), r.Header.Get("Anthropic-Beta")
		gotPath = r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_stop\ndata: {}\n\n")
	}))
	defer upstream.Close()

	h := &claudeHarness{}
	h.upstreamURL, h.upstreamKey = upstream.URL+"/gateway", "sk-real"
	proxy := httptest.NewServer(h.modelProxy())
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/messages?beta=true", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("X-Api-Key", proxyPlaceholderKey)
	req.Header.Set("Authorization", "Bearer something-else")
	req.Header.Set("Anthropic-Beta", "x-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if gotKey != "sk-real" {
		t.Errorf("upstream x-api-key = %q, want the real key", gotKey)
	}
	if gotAuth != "" {
		t.Errorf("inbound Authorization must be dropped, upstream got %q", gotAuth)
	}
	if gotPath != "/gateway/v1/messages?beta=true" || gotBody != `{"model":"m"}` || gotBeta != "x-1" {
		t.Errorf("request not forwarded intact: path=%q body=%q beta=%q", gotPath, gotBody, gotBeta)
	}
	if !strings.Contains(string(body), "message_stop") {
		t.Errorf("response not relayed: %q", body)
	}
}

func rpc(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(bytes.TrimSpace(raw), &out)
	return resp.StatusCode, out
}

func TestMCPEndpoint(t *testing.T) {
	t.Setenv("CLAW_TRIGGER", "")
	t.Setenv("CLAW_CONTROLLER_URL", "")
	t.Setenv("CLAW_RUN_ID", "")
	s := newAgentSession("x")
	srv := httptest.NewServer(http.HandlerFunc(s.serveMCP))
	defer srv.Close()

	_, init := rpc(t, srv.URL, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}`)
	res, _ := init["result"].(map[string]any)
	if res["protocolVersion"] != "2025-03-26" || res["capabilities"] == nil {
		t.Fatalf("initialize result = %v", init)
	}
	if code, _ := rpc(t, srv.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != http.StatusAccepted {
		t.Errorf("notification status = %d, want 202", code)
	}

	_, list := rpc(t, srv.URL, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	names := map[string]bool{}
	for _, tl := range list["result"].(map[string]any)["tools"].([]any) {
		m := tl.(map[string]any)
		names[m["name"].(string)] = true
		if schema, _ := m["inputSchema"].(map[string]any); schema["type"] != "object" {
			t.Errorf("tool %v has no object inputSchema", m["name"])
		}
	}
	for _, want := range []string{"request_secret", "register_secret", "publish_document", "list_documents", "create_schedule", "list_schedules"} {
		if !names[want] {
			t.Errorf("MCP is missing %s", want)
		}
	}
	// The harness has its own shell; bash must never be reachable over MCP.
	if names["bash"] || names["switch_model"] {
		t.Errorf("MCP must not offer bash/switch_model: %v", names)
	}

	_, call := rpc(t, srv.URL, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_documents","arguments":{}}}`)
	content := call["result"].(map[string]any)["content"].([]any)[0].(map[string]any)
	if content["type"] != "text" || !strings.Contains(content["text"].(string), "list_documents is unavailable") {
		t.Errorf("tools/call result = %v", call)
	}

	// An unknown tool name must NOT fall through to dispatchTool's bash default.
	marker := filepath.Join(t.TempDir(), "ran")
	_, bad := rpc(t, srv.URL, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bash","arguments":{"command":"touch `+marker+`"}}}`)
	if bad["error"] == nil {
		t.Errorf("calling bash over MCP should be an error, got %v", bad)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a bash command was executed through the MCP endpoint")
	}

	if _, unknown := rpc(t, srv.URL, `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`); unknown["error"] == nil {
		t.Errorf("unknown method should be an error, got %v", unknown)
	}
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", resp.StatusCode)
	}

	// Task mode swaps the chat-only tools for submit_result, over MCP too.
	t.Setenv("CLAW_TRIGGER", "streams")
	task := map[string]bool{}
	for _, tl := range newAgentSession("x").mcpTools() {
		task[tl.Name] = true
	}
	if !task["submit_result"] || task["create_schedule"] || task["bash"] {
		t.Errorf("task-mode MCP tools = %v", task)
	}
}

func TestStreamAnswer(t *testing.T) {
	cases := []struct{ held, result, want string }{
		{"", "plain reply", "plain reply"},
		{"review", "Pushed fix/x.", "review\n\nPushed fix/x."},
		{"review", nothingToSave, "review"},
		{"review", "review", "review"},                  // the agent repeated itself: post once
		{"review", "", "review"},                        // nothing added after the hook
		{"", "done. " + nothingToSave, "done."},         // sentinel never reaches the thread
		{"review", " " + nothingToSave + " ", "review"}, // tolerant of whitespace
	}
	for _, c := range cases {
		st := streamState{held: c.held, result: c.result}
		if got := st.answer(); got != c.want {
			t.Errorf("answer(held=%q, result=%q) = %q, want %q", c.held, c.result, got, c.want)
		}
	}
}

func TestToolStep(t *testing.T) {
	cases := map[string]string{
		`Bash|{"command":"go test ./...\necho done"}`: "Running `go test ./...`…",
		`Edit|{"file_path":"/workspace/r/main.go"}`:   "Editing `/workspace/r/main.go`…",
		`Read|{"file_path":"/workspace/r/main.go"}`:   "", // reads would drown the real steps
		`mcp__claw__request_secret|{"name":"x"}`:      "", // the tool reports its own step
	}
	for in, want := range cases {
		name, input, _ := strings.Cut(in, "|")
		if got := toolStep(name, json.RawMessage(input)); got != want {
			t.Errorf("toolStep(%s) = %q, want %q", in, got, want)
		}
	}
}

// Messages are delivered whole, in order, exactly once.
func TestInbox(t *testing.T) {
	h := &claudeHarness{inboxDir: t.TempDir()}
	if h.inboxPending() {
		t.Fatal("new inbox should be empty")
	}
	h.deliver([]string{"first", "second"})
	h.deliver([]string{"third"})
	if !h.inboxPending() {
		t.Fatal("delivered messages should be pending")
	}
	if tmp, _ := filepath.Glob(filepath.Join(h.inboxDir, "*.tmp")); len(tmp) != 0 {
		t.Errorf("half-written files left behind: %v", tmp)
	}
	if got := h.drainInbox(); strings.Join(got, ",") != "first,second,third" {
		t.Errorf("drained %v", got)
	}
	if h.inboxPending() || len(h.drainInbox()) != 0 {
		t.Error("drain must consume the messages")
	}
}

// A code-host credential is used by git and the CLIs on their own, so the model
// is not pointed at the file; any other secret still gets its path.
func TestInstalledMessage(t *testing.T) {
	path := "/var/run/claw/secrets/gitlab-token.json"
	harnessed := &agentSession{harness: &claudeHarness{}}
	if got := harnessed.installedMessage("gitlab-token", path, ""); strings.Contains(got, path) || !strings.Contains(got, "claw-auth-status") {
		t.Errorf("code-host credential on the harness: %q", got)
	}
	if got := harnessed.installedMessage("npm-token", "/var/run/claw/secrets/npm-token.json", ""); !strings.Contains(got, "npm-token.json") {
		t.Errorf("other secrets keep their path: %q", got)
	}
	builtin := &agentSession{}
	if got := builtin.installedMessage("gitlab-token", path, " $X points to it."); !strings.Contains(got, path) || !strings.Contains(got, "$X points to it.") {
		t.Errorf("the built-in loop's message must not change: %q", got)
	}
}

// With a background task still running, the real CLI prints its result and then
// stays alive until that task ends. The reply must not wait for it, the task
// must not outlive the turn, and the CLI's "I was interrupted" must not replace
// the reply.
func TestHarnessDoesNotWaitForLingeringCLI(t *testing.T) {
	old := lingerGrace
	lingerGrace = 200 * time.Millisecond
	t.Cleanup(func() { lingerGrace = old })

	s, log := harnessedSession(t, "linger")
	start := time.Now()
	ans, err := s.turn(context.Background(), "start the dev server")
	if err != nil || !strings.HasPrefix(ans, "Started the dev server.") {
		t.Fatalf("ans=%q err=%v, want the reply printed before the CLI lingered", ans, err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("the turn waited %s for a lingering CLI", d)
	}
	pid, _ := os.ReadFile(log + ".child")
	time.Sleep(200 * time.Millisecond)
	if processAlive(strings.TrimSpace(string(pid))) {
		t.Errorf("background process %s outlived the turn", strings.TrimSpace(string(pid)))
	}
}

// sweep finds what the harness started by the session marker in its
// environment — including a process in a session of its own, which a signal to
// the CLI's process group never reaches — and leaves everything else alone.
func TestSweepKillsMarkedProcesses(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("needs /proc (Linux)")
	}
	h := &claudeHarness{marker: "claw-harness-test-" + strconv.Itoa(os.Getpid())}
	start := func(env ...string) *exec.Cmd {
		cmd := exec.Command("sleep", "120")
		cmd.Env = append(os.Environ(), env...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		return cmd
	}
	ours := start(harnessMarkerEnv + "=" + h.marker)
	other := start(harnessMarkerEnv + "=some-other-session")
	h.sweep()

	done := make(chan struct{})
	go func() { _ = ours.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweep did not kill the marked process")
	}
	if !processAlive(strconv.Itoa(other.Process.Pid)) {
		t.Error("sweep killed a process from another session")
	}
}

// The first complete reply is final: whatever a lingering CLI prints afterwards
// (a turn about its background task ending, an interrupted-error) is ignored.
func TestFirstResultIsFinal(t *testing.T) {
	h := &claudeHarness{inboxDir: t.TempDir()}
	s := &agentSession{}
	var st streamState
	for _, line := range []string{
		`{"type":"system","subtype":"init","session_id":"s1"}`,
		`{"type":"assistant","message":{"model":"m","content":[{"type":"text","text":"The review."}]}}`,
		`{"type":"result","subtype":"success","is_error":false,"result":"The review.","session_id":"s1","usage":{"input_tokens":100,"output_tokens":7}}`,
		`{"type":"assistant","message":{"model":"m","content":[{"type":"text","text":"The dev server stopped."}]}}`,
		`{"type":"result","subtype":"success","is_error":false,"result":"The dev server stopped.","session_id":"s1","usage":{"input_tokens":900,"output_tokens":70}}`,
		`{"type":"result","subtype":"error_during_execution","is_error":true,"errors":["interrupted"],"session_id":"s1","usage":{}}`,
	} {
		h.handleEvent(s, &st, []byte(line))
	}
	if st.isError || st.answer() != "The review." || st.inTokens != 100 {
		t.Errorf("answer=%q isError=%v inTokens=%d, want the first result untouched", st.answer(), st.isError, st.inTokens)
	}

	// An error result with nothing before it is still an error.
	var failed streamState
	h.handleEvent(s, &failed, []byte(`{"type":"result","subtype":"error_max_turns","is_error":true,"errors":["too many turns"],"session_id":"s1","usage":{}}`))
	if !failed.isError || failed.errText != "too many turns" {
		t.Errorf("error result: isError=%v errText=%q", failed.isError, failed.errText)
	}
}

// A Streams work item (task mode) runs through the harness like a chat turn:
// submit_result is reachable over the loopback MCP endpoint and reaches the
// controller, and a turn that ends without a result gets the one reminder —
// on the same Claude Code session, not a fresh one.
func TestHarnessTaskMode(t *testing.T) {
	submits := make(chan string, 4)
	ctl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/runs/run-1/task/submit" {
			b, _ := io.ReadAll(r.Body)
			submits <- string(b)
			_, _ = w.Write([]byte(`{"itemStatus":"completed"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ctl.Close()
	env := map[string]string{"CLAW_TRIGGER": "streams", "CLAW_CONTROLLER_URL": ctl.URL, "CLAW_RUN_ID": "run-1"}

	// The agent finishes without submitting: one reminder, then the turn ends.
	s, log := harnessedSessionEnv(t, "plain", env)
	if !s.taskMode || !strings.Contains(s.sys, "ONE work item") || !strings.Contains(s.sys, "mcp__claw__") {
		t.Fatalf("not a harnessed task session:\n%s", s.sys)
	}
	if strings.Contains(s.sys, "killed after 90 seconds") {
		t.Errorf("task notes carry the built-in bash limits under the harness:\n%s", s.sys)
	}
	if _, err := s.turn(context.Background(), "Work item 7: fix the retry loop"); err != nil {
		t.Fatalf("turn: %v", err)
	}
	got := readLog(t, log)
	if n := strings.Count(got, "=== call "); n != 2 {
		t.Fatalf("want the turn plus one reminder, got %d invocations:\n%s", n, got)
	}
	reminder := got[strings.Index(got, "=== call 2"):]
	if !strings.Contains(reminder, "--resume sess-fake-1") || !strings.Contains(reminder, "prompt: [kube-claw] You finished without calling submit_result") {
		t.Errorf("reminder was not a resumed turn carrying the nudge:\n%s", reminder)
	}
	select {
	case b := <-submits:
		t.Fatalf("nothing was submitted, but the controller got %s", b)
	default:
	}

	// The agent submits over MCP: the controller records it, and no reminder.
	s, log = harnessedSessionEnv(t, "plain", env)
	_, call := rpc(t, s.harness.baseURL+"/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_result","arguments":{"output":"{\"branch\":\"fix/retry\",\"mr\":7}","outcome":""}}}`)
	res, _ := call["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) != 1 || !strings.Contains(content[0].(map[string]any)["text"].(string), "Result submitted") {
		t.Fatalf("submit_result over MCP = %v", call)
	}
	select {
	case b := <-submits:
		// A stringified object is unwrapped to the object Streams validates.
		if !strings.Contains(b, `"output":{"branch":"fix/retry","mr":7}`) {
			t.Errorf("controller received %s", b)
		}
	default:
		t.Fatal("submit_result never reached the controller")
	}
	if _, err := s.turn(context.Background(), "Work item 8"); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if got := readLog(t, log); strings.Count(got, "=== call ") != 1 {
		t.Errorf("a submitted task must not be reminded:\n%s", got)
	}
}
