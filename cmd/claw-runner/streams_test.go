package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStreamsCreds_RefreshBackoffAndRunChange(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	calls, status, n := 0, http.StatusOK, 0
	var ferr error
	c := &streamsCreds{now: func() time.Time { return now }}
	c.fetch = func(_ context.Context, _, runID string) (*streamsToken, int, error) {
		calls++
		if ferr != nil || status != http.StatusOK {
			return nil, status, ferr
		}
		n++
		return &streamsToken{Token: "str_agt_" + runID + "_" + string(rune('0'+n)), ExpiresAt: now.Add(15 * time.Minute).Unix(),
			BaseURL: "https://app.streams.team", WorkspaceID: "ws-1", AgentID: "agt_1", Scopes: []string{"messages:write"}}, http.StatusOK, nil
	}
	ctx := context.Background()

	if c.current(ctx, "", "run-1") != nil || c.current(ctx, "http://ctl", "") != nil || calls != 0 {
		t.Fatal("no controller or no run means no token and no call")
	}
	first := c.current(ctx, "http://ctl", "run-1")
	if first == nil || first.Token != "str_agt_run-1_1" || calls != 1 {
		t.Fatalf("first fetch: %+v calls=%d", first, calls)
	}
	// Reused while at least four minutes remain.
	now = now.Add(10 * time.Minute)
	if got := c.current(ctx, "http://ctl", "run-1"); got != first || calls != 1 {
		t.Fatal("a token with enough lifetime left must be reused")
	}
	// Under four minutes: refreshed.
	now = now.Add(2 * time.Minute)
	second := c.current(ctx, "http://ctl", "run-1")
	if second == nil || second.Token == first.Token || calls != 2 {
		t.Fatalf("expected a refresh, got %+v calls=%d", second, calls)
	}

	// A transient controller failure near expiry: keep using the held token
	// while it is still valid, and do not hammer the controller.
	now = now.Add(12 * time.Minute)
	ferr = errors.New("connection refused")
	if got := c.current(ctx, "http://ctl", "run-1"); got != second || calls != 3 {
		t.Fatalf("a still-valid token should survive a transient failure (calls=%d)", calls)
	}
	if c.current(ctx, "http://ctl", "run-1"); calls != 3 {
		t.Fatal("failures must back off")
	}
	// Once it has expired it is never handed out.
	now = now.Add(4 * time.Minute)
	if got := c.current(ctx, "http://ctl", "run-1"); got != nil {
		t.Fatal("an expired token must not be exported")
	}
	ferr = nil
	now = now.Add(time.Minute)
	third := c.current(ctx, "http://ctl", "run-1")
	if third == nil {
		t.Fatal("expected recovery after the backoff")
	}

	// The controller withdraws access (404): the held token is dropped at
	// once, and the runner asks again only after the backoff.
	now = now.Add(12 * time.Minute)
	status = http.StatusNotFound
	before := calls
	if got := c.current(ctx, "http://ctl", "run-1"); got != nil || calls != before+1 {
		t.Fatal("a 404 must drop the held token")
	}
	if c.current(ctx, "http://ctl", "run-1"); calls != before+1 {
		t.Fatal("no-access must back off")
	}
	status = http.StatusOK
	now = now.Add(streamsNoAccessBackoff + time.Second)
	if got := c.current(ctx, "http://ctl", "run-1"); got == nil {
		t.Fatal("access granted again should be picked up after the backoff")
	}

	// A warm pod moves to another run: the previous run's token is never
	// reused, even though it is still fresh.
	other := c.current(ctx, "http://ctl", "run-2")
	if other == nil || !strings.HasPrefix(other.Token, "str_agt_run-2_") {
		t.Fatalf("a new run needs its own token, got %+v", other)
	}
}

// Only the built-in loop is offered Streams access: it can hand each bash
// command a fresh token. A harnessed agent is neither told about access nor
// has a token fetched for it.
func TestStreamsAccessIsOfferedOnlyToTheBuiltInLoop(t *testing.T) {
	calls := 0
	prev := streamsState
	streamsState = &streamsCreds{fetch: func(context.Context, string, string) (*streamsToken, int, error) {
		calls++
		return &streamsToken{Token: "str_agt_secret", ExpiresAt: time.Now().Add(15 * time.Minute).Unix(),
			BaseURL: "https://app.streams.team", WorkspaceID: "ws-1", AgentID: "agt_1", Scopes: []string{"messages:write"}}, http.StatusOK, nil
	}}
	t.Cleanup(func() { streamsState = prev })
	ctx := context.Background()

	h, _ := harnessedSession(t, "plain")
	h.controllerURL, h.runID = "http://ctl", "run-1"
	before := h.sys
	h.loadStreamsAccess(ctx)
	if h.sys != before || calls != 0 {
		t.Fatalf("a harnessed agent must not be offered Streams access (calls=%d)", calls)
	}

	t.Setenv("CLAW_HARNESS", "")
	n := newAgentSession("You are an agent.")
	n.controllerURL, n.runID = "http://ctl", "run-1"
	n.loadStreamsAccess(ctx)
	if calls != 1 || !strings.Contains(n.sys, "$STREAMS_TOKEN") || strings.Contains(n.sys, "str_agt_secret") {
		t.Fatalf("the built-in loop should be told how to use its access, without the token (calls=%d)", calls)
	}
}

func TestStreamsEnvAndNote(t *testing.T) {
	if streamsEnvOf(nil) != nil {
		t.Fatal("no token, no environment")
	}
	tok := &streamsToken{Token: "str_agt_secret", ExpiresAt: 1, BaseURL: "https://app.streams.team", WorkspaceID: "ws-1",
		AgentID: "agt_1", Scopes: []string{"conversations:read", "messages:write"}}
	env := strings.Join(streamsEnvOf(tok), "\n")
	for _, want := range []string{"STREAMS_URL=https://app.streams.team", "STREAMS_TOKEN=str_agt_secret", "STREAMS_WORKSPACE_ID=ws-1", "STREAMS_AGENT_ID=agt_1"} {
		if !strings.Contains(env, want) {
			t.Errorf("environment is missing %s", want)
		}
	}
	note := streamsNote(tok)
	if strings.Contains(note, "str_agt_secret") {
		t.Fatal("the token must never enter the prompt")
	}
	if !strings.Contains(note, "$STREAMS_TOKEN") || !strings.Contains(note, "conversations:read, messages:write") {
		t.Fatalf("the note should say how to use the access and what it allows: %s", note)
	}
	// The run token the runner authenticates with still never reaches tools.
	t.Setenv("CLAW_TOKEN", "run-token")
	for _, kv := range toolEnv() {
		if strings.HasPrefix(kv, "CLAW_TOKEN=") {
			t.Fatal("CLAW_TOKEN must stay out of the tool environment")
		}
	}
}
