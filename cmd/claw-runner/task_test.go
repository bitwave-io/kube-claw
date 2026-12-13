package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
)

func TestNormalizeOutput(t *testing.T) {
	cases := map[string]string{
		`{"a":1}`:           `{"a":1}`,
		`"{\"a\":1}"`:       `{"a":1}`, // stringified object → unwrapped
		`"[1,2]"`:           `[1,2]`,
		`"just a sentence"`: `"just a sentence"`, // a real string result stays a string
		`"{not json"`:       `"{not json"`,
		``:                  `null`,
		` 42 `:              `42`,
	}
	for in, want := range cases {
		if got := string(normalizeOutput(json.RawMessage(in))); got != want {
			t.Errorf("normalizeOutput(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestTaskToolsDropChatOnlyTools(t *testing.T) {
	var all []anthropic.ToolUnionParam
	for _, n := range []string{"bash", "request_secret", "publish_document", "list_documents", "register_secret",
		"set_release_announce_channel", "create_schedule", "list_schedules", "switch_model"} {
		tp := anthropic.ToolParam{Name: n}
		all = append(all, anthropic.ToolUnionParam{OfTool: &tp})
	}
	got := map[string]bool{}
	for _, tl := range taskTools(all) {
		got[tl.OfTool.Name] = true
	}
	for _, want := range []string{"bash", "request_secret", "publish_document", "list_documents", "submit_result"} {
		if !got[want] {
			t.Errorf("task mode is missing %s", want)
		}
	}
	for _, chatOnly := range []string{"register_secret", "set_release_announce_channel", "create_schedule", "list_schedules", "switch_model"} {
		if got[chatOnly] {
			t.Errorf("task mode must not offer chat-only tool %s", chatOnly)
		}
	}
}

func TestTaskTrigger(t *testing.T) {
	t.Setenv("CLAW_TRIGGER", "streams")
	if taskTrigger() != "streams" {
		t.Fatal("streams trigger not detected")
	}
	t.Setenv("CLAW_TRIGGER", "slack")
	if taskTrigger() != "" {
		t.Fatal("chat triggers must not enable task mode")
	}
	t.Setenv("CLAW_TURN_TIMEOUT", "30m")
	if turnTimeout().Minutes() != 30 {
		t.Fatal("CLAW_TURN_TIMEOUT not honored")
	}
}

func taskSession(t *testing.T, ctl string) *agentSession {
	t.Helper()
	t.Setenv("CLAW_TRIGGER", "streams")
	t.Setenv("CLAW_CONTROLLER_URL", ctl)
	t.Setenv("CLAW_RUN_ID", "run-1")
	t.Setenv("CLAW_TOKEN", "tok")
	return newAgentSession("You map tickers.")
}

// Each controller answer to submit_result tells the model the right thing:
// fix the output only for a validation error, resend the same output after a
// rate limit (waited out automatically when short), and stop when the
// reservation is gone.
func TestSubmitResultResponses(t *testing.T) {
	var mu sync.Mutex
	var replies []func(http.ResponseWriter)
	var bodies []string
	ctl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		bodies = append(bodies, string(b))
		next := replies[0]
		replies = replies[1:]
		next(w)
	}))
	defer ctl.Close()
	reply := func(code int, body string, hdr ...string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			if len(hdr) == 2 {
				w.Header().Set(hdr[0], hdr[1])
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	s := taskSession(t, ctl.URL)
	ctx := context.Background()

	replies = []func(http.ResponseWriter){reply(422, `{"error":"Output does not match its schema","code":"invalid_output"}`)}
	if got := s.submitResult(ctx, json.RawMessage(`{"x":1}`), ""); !strings.Contains(got, "Fix the output") {
		t.Errorf("validation error should ask for a fix, got %q", got)
	}
	replies = []func(http.ResponseWriter){reply(502, `{"error":"Streams refused the request","code":"streams_refused"}`)}
	if got := s.submitResult(ctx, json.RawMessage(`{"x":1}`), ""); strings.Contains(got, "Fix the output") || !strings.Contains(got, "not a problem with your output") {
		t.Errorf("a non-validation refusal must not ask for a fix, got %q", got)
	}
	// A short rate limit is waited out and the SAME body is resent.
	replies = []func(http.ResponseWriter){
		reply(429, `{"error":"Streams rate limit reached","code":"rate_limited","retryAfter":1}`, "Retry-After", "1"),
		reply(200, `{"status":"submitted","itemStatus":"completed"}`),
	}
	bodies = nil
	if got := s.submitResult(ctx, json.RawMessage(`{"mic":"XNAS"}`), ""); !strings.Contains(got, "Result submitted") {
		t.Errorf("rate-limited submit should succeed after waiting, got %q", got)
	}
	if len(bodies) != 2 || bodies[0] != bodies[1] {
		t.Errorf("the retry must resend the same body: %q", bodies)
	}
	// A long rate limit goes back to the model: same output, later.
	s = taskSession(t, ctl.URL)
	replies = []func(http.ResponseWriter){reply(429, `{"error":"limit","code":"rate_limited","retryAfter":300}`)}
	if got := s.submitResult(ctx, json.RawMessage(`{"mic":"XNAS"}`), ""); !strings.Contains(got, "300 seconds") || !strings.Contains(got, "exactly the same output") {
		t.Errorf("a long rate limit should say wait and resend the same output, got %q", got)
	}
	replies = []func(http.ResponseWriter){reply(410, `{"error":"reservation gone","code":"reservation_lost"}`)}
	if got := s.submitResult(ctx, json.RawMessage(`{"mic":"XNAS"}`), ""); !strings.Contains(got, "Stop working") || strings.Contains(got, "Fix the output") {
		t.Errorf("a lost reservation should say stop, got %q", got)
	}
	if !s.taskDone() {
		t.Error("a lost reservation must end the submit nudging")
	}
	if got := s.submitResult(ctx, json.RawMessage(`{}`), ""); !strings.Contains(got, "reservation is gone") {
		t.Errorf("after a loss, submit_result should not call the controller again, got %q", got)
	}
}

// With a usable thread, the run gets the thread tools and a persona that
// allows a question; ask_question posts once and returns a person's reply.
func TestTaskThreadTools(t *testing.T) {
	var mu sync.Mutex
	var posts []string
	msgs := []map[string]any{{"id": "m1", "body": "Prefer primary listings", "sender": map[string]any{"kind": "human", "name": "Maya"}}}
	available := true
	ctl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/runs/run-1/task":
			if available {
				_, _ = w.Write([]byte(`{"itemId":"w-1","thread":{"available":true}}`))
			} else {
				_, _ = w.Write([]byte(`{"itemId":"w-1","thread":{"available":false,"reason":"no scopes"}}`))
			}
		case r.Method == "POST" && r.URL.Path == "/v1/runs/run-1/task/thread":
			var in struct{ Body, Key string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			posts = append(posts, in.Key+"|"+in.Body)
			msgs = append(msgs, map[string]any{"id": "m2", "body": in.Body, "sender": map[string]any{"kind": "agent", "name": "kc"}},
				map[string]any{"id": "m3", "body": "Yes, XNAS", "sender": map[string]any{"kind": "human", "name": "Maya"}})
			_, _ = w.Write([]byte(`{"status":"posted","id":"m2"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/runs/run-1/task/thread":
			after, _ := strconv.Atoi(r.URL.Query().Get("after"))
			if after > len(msgs) {
				after = len(msgs)
			}
			out, _ := json.Marshal(map[string]any{"messages": msgs[after:], "nextCursor": len(msgs), "hasMore": false})
			_, _ = w.Write(out)
		default:
			w.WriteHeader(404)
		}
	}))
	defer ctl.Close()

	s := taskSession(t, ctl.URL)
	s.loadTaskThread(context.Background())
	names := map[string]bool{}
	for _, tl := range s.tools {
		names[tl.OfTool.Name] = true
	}
	if !names["post_update"] || !names["ask_question"] || !names["read_thread"] {
		t.Fatalf("thread tools missing: %v", names)
	}
	if strings.Contains(s.sys, taskNoThreadNote) || !strings.Contains(s.sys, "ask_question") {
		t.Fatalf("persona should allow a question when there is a thread:\n%s", s.sys)
	}
	got := s.dispatchTool(context.Background(), "ask_question", []byte(`{"question":"Which venue?"}`))
	if !strings.Contains(got, "Yes, XNAS") || !strings.Contains(got, "Prefer primary listings") {
		t.Fatalf("ask_question should return the reply (and earlier context), got %q", got)
	}
	if len(posts) != 1 || !strings.HasPrefix(posts[0], "question-") {
		t.Fatalf("the question should be posted once with a stable key: %v", posts)
	}
	if got := s.dispatchTool(context.Background(), "read_thread", nil); got != "No new messages in the thread." {
		t.Fatalf("read_thread after catching up = %q", got)
	}

	// No usable thread: no tools, the no-questions persona stays.
	available = false
	s = taskSession(t, ctl.URL)
	s.loadTaskThread(context.Background())
	for _, tl := range s.tools {
		if tl.OfTool.Name == "ask_question" {
			t.Fatal("no thread tools without a usable thread")
		}
	}
	if !strings.Contains(s.sys, taskNoThreadNote) {
		t.Fatal("the no-questions persona must stay without a thread")
	}
	if got := s.dispatchTool(context.Background(), "post_update", []byte(`{"text":"hi"}`)); !strings.Contains(got, "no discussion thread") {
		t.Fatalf("post_update without a thread = %q", got)
	}
}
