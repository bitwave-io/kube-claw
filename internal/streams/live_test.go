package streams

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/store"
)

// TestLiveStreams drives the real dispatcher + client against a running
// Streams server. Opt-in: it needs a stream granted to an agent whose client
// credentials have work:read work:claim work:submit, with at least TWO queued
// items, and an output schema requiring {"mic": string}:
//
//	STREAMS_E2E_URL=http://localhost:8091 STREAMS_E2E_STREAM=queue_… \
//	STREAMS_E2E_CLIENT_ID=ac_… STREAMS_E2E_CLIENT_SECRET=… \
//	go test ./internal/streams -run TestLiveStreams -v
func TestLiveStreams(t *testing.T) {
	base, stream := os.Getenv("STREAMS_E2E_URL"), os.Getenv("STREAMS_E2E_STREAM")
	cid, secret := os.Getenv("STREAMS_E2E_CLIENT_ID"), os.Getenv("STREAMS_E2E_CLIENT_SECRET")
	if base == "" || stream == "" || cid == "" || secret == "" {
		t.Skip("set STREAMS_E2E_URL/STREAM/CLIENT_ID/CLIENT_SECRET to run against a live Streams server")
	}
	ctx := context.Background()
	svc, st := newTestService(t)
	b, err := svc.CreateBinding(ctx, BindingInput{Name: "live", BaseURL: base, StreamID: stream, ClientID: cid,
		Secret: secret, AgentName: "mapper", MaxConcurrency: 2, MaxAttempts: 3}, "e2e")
	if err != nil {
		t.Fatalf("create binding against live Streams: %v", err)
	}
	t.Logf("bound stream %q (%s)", b.StreamName, b.StreamID)

	svc.Tick(ctx)
	claimed := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(claimed) != 2 {
		t.Fatalf("want 2 claimed items, got %d (lastError=%q)", len(claimed), bindingErr(st, b.ID))
	}
	for _, tk := range claimed {
		t.Logf("claimed %s %q gen=%d lease=%ds expires=%s", tk.ItemID, tk.Title, tk.Generation, tk.LeaseSeconds, tk.LeaseExpiresAt)
		if tk.OutputSchema == "" {
			t.Fatal("expected the item's pinned output schema")
		}
	}
	first, second := claimed[0], claimed[1]

	// Renewal: jump past half the lease.
	before := first.LeaseExpiresAt
	svc.now = func() time.Time {
		return time.Now().UTC().Add(time.Duration(first.LeaseSeconds) * time.Second * 6 / 10)
	}
	svc.Tick(ctx)
	svc.now = nil
	after := tasks(t, st, b.ID, store.StreamTaskClaimed)
	for _, tk := range after {
		if tk.RunID == first.RunID {
			if tk.LeaseExpiresAt == before {
				t.Fatalf("lease was not renewed (still %s)", before)
			}
			t.Logf("renewed lease: %s → %s", before, tk.LeaseExpiresAt)
		}
	}

	// Schema rejection surfaces verbatim; a valid result completes the item.
	_, err = svc.Submit(ctx, first.RunID, json.RawMessage(`{"wrong":true}`), "")
	if !IsValidation(err) || !strings.Contains(err.Error(), "mic") {
		t.Fatalf("want the live schema error (naming the missing field) surfaced, got %v", err)
	}
	t.Logf("schema rejection as the agent sees it: %v", err)
	res, err := svc.Submit(ctx, first.RunID, json.RawMessage(`{"mic":"XNAS"}`), "")
	if err != nil {
		t.Fatalf("live submit: %v", err)
	}
	t.Logf("submitted → item status %q", res.ItemStatus)
	if got := liveItemStatus(t, base, cid, secret, stream, first.ItemID); got != "completed" {
		t.Fatalf("item %s should be completed, is %q", first.ItemID, got)
	}

	// A run that ends without a result is released back to the queue.
	if err := st.Tx(ctx, func(tx store.Tx) error { return tx.MarkRunSucceeded(second.RunID) }); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetEnabled(ctx, b.ID, false, "e2e"); err != nil { // don't immediately re-claim it
		t.Fatal(err)
	}
	svc.Tick(ctx)
	if got := liveItemStatus(t, base, cid, secret, stream, second.ItemID); got != "queued" {
		t.Fatalf("unsubmitted item %s should be released to queued, is %q", second.ItemID, got)
	}
	t.Logf("unsubmitted item released back to the queue")
}

func bindingErr(st store.Store, id string) string {
	var msg string
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		b, err := tx.GetStreamBinding(id)
		msg = b.LastError
		return err
	})
	return msg
}

// liveItemStatus reads an item's status with the agent's own credential.
func liveItemStatus(t *testing.T, base, cid, secret, stream, itemID string) string {
	t.Helper()
	c, err := NewClient(Config{BaseURL: base, ClientID: cid, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Items []Item `json:"items"`
	}
	q := url.Values{"queueId": {stream}, "itemId": {itemID}}
	if err := c.authed(context.Background(), http.MethodGet, "/api/work", q, nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, it := range out.Items {
		if strings.EqualFold(it.ID, itemID) {
			return it.Status
		}
	}
	return "<missing>"
}

// --- reliability against a live Streams (opt-in) ---
//
// The tests below also need to act as a person in Streams — enqueue items,
// pause and resume the stream, answer in a task thread. They do that as the
// demo administrator of a local development server (AUTH_MODE=demo treats
// localhost requests without a session as the administrator), so they run only
// with STREAMS_E2E_DEMO_ADMIN=1 against such a server:
//
//	APP_ENV=development AUTH_MODE=demo STORE=file DATA_FILE=/tmp/streams-e2e.json \
//	PORT=18080 APP_URL=http://localhost:18080 WORK_ENABLED=true TASK_THREADS_ENABLED=true \
//	go run ./cmd/server                                    # in the Streams repo
//
// The agent credential needs work:read work:claim work:submit, plus
// conversations:read messages:write for the thread checks, and a grant on the
// stream; the stream's output schema must require {"mic": string}. Optional:
// STREAMS_E2E_WORKONLY_CLIENT_ID/SECRET (same agent, work scopes only) checks
// that threads degrade cleanly. TestLiveStreamsRateLimit additionally needs
// the server started with a low AGENT_WORK_COMMANDS_PER_MINUTE, passed as
// STREAMS_E2E_RATE_LIMIT.

type liveEnv struct {
	base, stream, cid, secret string
	workspace                 string
}

func liveReliability(t *testing.T) liveEnv {
	t.Helper()
	e := liveEnv{base: os.Getenv("STREAMS_E2E_URL"), stream: os.Getenv("STREAMS_E2E_STREAM"),
		cid: os.Getenv("STREAMS_E2E_CLIENT_ID"), secret: os.Getenv("STREAMS_E2E_CLIENT_SECRET")}
	if e.base == "" || e.stream == "" || e.cid == "" || e.secret == "" || os.Getenv("STREAMS_E2E_DEMO_ADMIN") != "1" {
		t.Skip("set STREAMS_E2E_URL/STREAM/CLIENT_ID/CLIENT_SECRET and STREAMS_E2E_DEMO_ADMIN=1 (a local demo-mode Streams) to run")
	}
	c, err := NewClient(Config{BaseURL: e.base, ClientID: e.cid, Secret: e.secret})
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.GetStream(context.Background(), e.stream)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	e.workspace = st.WorkspaceID
	return e
}

// asAdmin calls Streams as the demo administrator (no credential, same origin).
func (e liveEnv) asAdmin(t *testing.T, method, path string, body any) map[string]any {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.base+path, rdr)
	req.Header.Set("Origin", e.base)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Streams-Workspace", e.workspace)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode > 299 {
		t.Fatalf("%s %s as admin = %d %v", method, path, resp.StatusCode, out)
	}
	return out
}

func (e liveEnv) command(t *testing.T, typ string, data map[string]any) map[string]any {
	t.Helper()
	cmd := map[string]any{"type": typ, "workspaceId": e.workspace, "queueId": e.stream,
		"idempotencyKey": "kc-e2e-" + typ + "-" + randHex(6), "data": data}
	if typ == "queue.create" {
		delete(cmd, "queueId")
	}
	return e.asAdmin(t, http.MethodPost, "/api/work/commands", cmd)
}

func (e liveEnv) enqueue(t *testing.T, n int) []string {
	t.Helper()
	var ids []string
	for i := 0; i < n; i++ {
		out := e.command(t, "item.enqueue", map[string]any{"title": fmt.Sprintf("e2e %d", i), "input": map[string]any{"ticker": "T" + randHex(2)}})
		item, _ := out["item"].(map[string]any)
		ids = append(ids, fmt.Sprint(item["id"]))
	}
	return ids
}

// drain releases whatever an earlier run left claimed and removes the binding.
func cleanupBinding(t *testing.T, svc *Service, id string) {
	t.Cleanup(func() { _ = svc.DeleteBinding(context.Background(), id, "e2e") })
}

// Claim → thread post/read (with a person's reply) → progress → renew →
// submit; then pause the stream in Streams: nothing is claimed, the binding
// shows the pause, and claiming resumes after it is resumed.
func TestLiveStreamsThreadsAndPause(t *testing.T) {
	e := liveReliability(t)
	ctx := context.Background()
	e.enqueue(t, 3)
	svc, st := newTestService(t)
	b, err := svc.CreateBinding(ctx, BindingInput{Name: "live-reliability", BaseURL: e.base, StreamID: e.stream, ClientID: e.cid,
		Secret: e.secret, AgentName: "mapper", MaxConcurrency: 1, MaxAttempts: 3}, "e2e")
	if err != nil {
		t.Fatalf("create binding: %v", err)
	}
	cleanupBinding(t, svc, b.ID)

	// Claim, with the task's thread.
	svc.Tick(ctx)
	claimed := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(claimed) != 1 {
		t.Fatalf("want 1 claimed item, got %d (lastError=%q)", len(claimed), bindingErr(st, b.ID))
	}
	tk := claimed[0]
	t.Logf("claimed %s gen=%d lease=%ds threadId=%s", tk.ItemID, tk.Generation, tk.LeaseSeconds, tk.ThreadID)
	if tk.ThreadID == "" {
		t.Fatal("the claimed task should carry its threadId (TASK_THREADS_ENABLED=true)")
	}
	tc, err := svc.Task(ctx, tk.RunID)
	if err != nil || !tc.Thread.Available {
		t.Fatalf("thread should be available to the run: %+v %v", tc.Thread, err)
	}
	m, err := svc.PostThread(ctx, tk.RunID, "Which venue should I map to?", "q1")
	if err != nil {
		t.Fatalf("post to thread: %v", err)
	}
	again, err := svc.PostThread(ctx, tk.RunID, "Which venue should I map to?", "q1")
	if err != nil || again.ID != m.ID {
		t.Fatalf("a retry with the same key must return the same message: %v %v", again, err)
	}
	e.asAdmin(t, http.MethodPost, "/api/conversations/"+url.PathEscape(tk.ThreadID)+"/messages",
		map[string]any{"body": "Use the primary listing (XNAS).", "idempotencyKey": "e2e-reply-" + randHex(4)})
	svc.PostProgress(ctx, tk.RunID, "⏳ Looking up the listing…")
	page, err := svc.ThreadMessages(ctx, tk.RunID, 0)
	if err != nil {
		t.Fatalf("read thread: %v", err)
	}
	for _, msg := range page.Messages {
		t.Logf("thread: [%s %s] %s", msg.Sender.Kind, msg.Sender.Name, msg.Body)
	}
	if len(page.Messages) != 3 || page.Messages[1].Sender.Kind != "human" || !strings.Contains(page.Messages[2].Body, "Looking up") {
		t.Fatalf("want question, person's reply, progress; got %d messages", len(page.Messages))
	}

	// Renew past half the lease, then submit.
	before := tk.LeaseExpiresAt
	svc.now = func() time.Time { return time.Now().UTC().Add(time.Duration(tk.LeaseSeconds) * time.Second * 6 / 10) }
	svc.Tick(ctx)
	svc.now = nil
	if got := tasks(t, st, b.ID, store.StreamTaskClaimed); len(got) != 1 || got[0].LeaseExpiresAt == before {
		t.Fatalf("lease was not renewed (still %s)", before)
	} else {
		t.Logf("renewed lease: %s → %s", before, got[0].LeaseExpiresAt)
	}
	if res, err := svc.Submit(ctx, tk.RunID, json.RawMessage(`{"mic":"XNAS"}`), ""); err != nil {
		t.Fatalf("submit: %v", err)
	} else {
		t.Logf("submitted → item status %q", res.ItemStatus)
	}
	if err := st.Tx(ctx, func(tx store.Tx) error { return tx.MarkRunSucceeded(tk.RunID) }); err != nil {
		t.Fatal(err)
	}

	// Pause in Streams.
	e.command(t, "queue.pause", map[string]any{"reason": "kube-claw e2e pause"})
	svc.Poke(b.ID)
	svc.Tick(ctx)
	got := binding(t, st, b.ID)
	if !got.StreamPaused || got.StreamPause == nil || got.StreamPause.Reason != "kube-claw e2e pause" || got.LastError != "" {
		t.Fatalf("binding should show the Streams pause (not an error): paused=%v pause=%+v lastError=%q", got.StreamPaused, got.StreamPause, got.LastError)
	}
	t.Logf("paused in Streams by %q at %s: %q (lastError=%q)", got.StreamPause.By, got.StreamPause.At, got.StreamPause.Reason, got.LastError)
	if n := len(tasks(t, st, b.ID, store.StreamTaskClaimed)); n != 0 {
		t.Fatalf("nothing may be claimed while paused, got %d", n)
	}
	svc.Tick(ctx) // inside the back-off: no request at all
	svc.now = func() time.Time { return time.Now().UTC().Add(61 * time.Second) }
	svc.Tick(ctx) // re-reads the stream: still paused
	svc.now = nil
	if n := len(tasks(t, st, b.ID, store.StreamTaskClaimed)); n != 0 || !binding(t, st, b.ID).StreamPaused {
		t.Fatal("still paused: still nothing claimed")
	}

	// Resume in Streams: claiming continues.
	e.command(t, "queue.resume", map[string]any{"reason": "kube-claw e2e resume"})
	svc.now = func() time.Time { return time.Now().UTC().Add(122 * time.Second) }
	svc.Tick(ctx)
	svc.now = nil
	if got := binding(t, st, b.ID); got.StreamPaused {
		t.Fatal("resume should clear the pause")
	}
	if n := len(tasks(t, st, b.ID, store.StreamTaskClaimed)); n != 1 {
		t.Fatalf("claiming should continue after resume, got %d claimed (lastError=%q)", n, bindingErr(st, b.ID))
	}
	t.Log("resumed in Streams → claimed the next item")

	// A work-only credential: the run works without a thread, with one note.
	wid, wsecret := os.Getenv("STREAMS_E2E_WORKONLY_CLIENT_ID"), os.Getenv("STREAMS_E2E_WORKONLY_CLIENT_SECRET")
	if wid == "" {
		return
	}
	if err := svc.DeleteBinding(ctx, b.ID, "e2e"); err != nil {
		t.Fatal(err)
	}
	wb, err := svc.CreateBinding(ctx, BindingInput{Name: "live-workonly", BaseURL: e.base, StreamID: e.stream, ClientID: wid,
		Secret: wsecret, AgentName: "mapper", MaxConcurrency: 1, MaxAttempts: 3}, "e2e")
	if err != nil {
		t.Fatal(err)
	}
	cleanupBinding(t, svc, wb.ID)
	svc.Tick(ctx)
	wt := tasks(t, st, wb.ID, store.StreamTaskClaimed)
	if len(wt) != 1 {
		t.Fatalf("work-only binding should claim, got %d (lastError=%q)", len(wt), bindingErr(st, wb.ID))
	}
	tc, _ = svc.Task(ctx, wt[0].RunID)
	note := binding(t, st, wb.ID).ThreadNote
	t.Logf("work-only credential: thread available=%v reason=%q; binding note=%q", tc.Thread.Available, tc.Thread.Reason, note)
	if tc.Thread.Available || note != ThreadScopeNote {
		t.Fatal("a work-only credential must degrade to no thread with the binding note")
	}
	if _, err := svc.Submit(ctx, wt[0].RunID, json.RawMessage(`{"mic":"XNYS"}`), ""); err != nil {
		t.Fatalf("the task itself must still submit: %v", err)
	}
}

// With the server's AGENT_WORK_COMMANDS_PER_MINUTE set low, claiming runs
// into 429 rate_limited: the dispatcher waits out Retry-After (no request in
// between) and then carries on; a rate-limited submit succeeds when retried
// with the same output.
func TestLiveStreamsRateLimit(t *testing.T) {
	e := liveReliability(t)
	limit, _ := strconv.Atoi(os.Getenv("STREAMS_E2E_RATE_LIMIT"))
	if limit <= 0 {
		t.Skip("set STREAMS_E2E_RATE_LIMIT to the server's AGENT_WORK_COMMANDS_PER_MINUTE (small, e.g. 4)")
	}
	ctx := context.Background()
	// A stream of its own with a long lease, so no renewal falls due during
	// the test and the small budget is spent on claims and submits only.
	snap := e.asAdmin(t, http.MethodGet, "/api/work?queueId="+url.QueryEscape(e.stream)+"&limit=1", nil)
	queues, _ := snap["queues"].([]any)
	var src map[string]any
	for _, q := range queues {
		if m, _ := q.(map[string]any); m != nil && m["id"] == e.stream {
			src = m
		}
	}
	if src == nil {
		t.Fatal("admin can't read the stream")
	}
	created := e.command(t, "queue.create", map[string]any{"name": "kc e2e rate limit " + randHex(3),
		"outputSchema": json.RawMessage(`{"type":"object","required":["mic"],"properties":{"mic":{"type":"string"}}}`),
		"leaseSeconds": 600, "approvalPolicy": "automatic", "agentIds": src["agentIds"]})
	q, _ := created["queue"].(map[string]any)
	e.stream = fmt.Sprint(q["id"])
	t.Logf("rate-limit stream %s (lease %vs, agents %v)", e.stream, q["leaseSeconds"], q["agentIds"])
	e.enqueue(t, limit+3)
	svc, st := newTestService(t)
	b, err := svc.CreateBinding(ctx, BindingInput{Name: "live-ratelimit", BaseURL: e.base, StreamID: e.stream, ClientID: e.cid,
		Secret: e.secret, AgentName: "mapper", MaxConcurrency: limit + 3, MaxAttempts: 3}, "e2e")
	if err != nil {
		t.Fatalf("create binding: %v", err)
	}
	cleanupBinding(t, svc, b.ID)

	probe, _ := NewClient(Config{BaseURL: e.base, ClientID: e.cid, Secret: e.secret})
	svc.Tick(ctx)
	claimed := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(claimed) == 0 {
		// The credential's window was already spent (by an earlier run in the
		// same minute — Streams keeps the count across restarts). Wait it out.
		_, perr := probe.ClaimNext(ctx, e.stream, "kc-e2e-probe-"+randHex(4))
		ra, _ := RateLimited(perr)
		t.Logf("window already spent (%v); waiting %s", perr, ra+time.Second)
		time.Sleep(ra + time.Second)
		svc.Poke(b.ID)
		svc.Tick(ctx)
		claimed = tasks(t, st, b.ID, store.StreamTaskClaimed)
	}
	status := bindingErr(st, b.ID)
	t.Logf("first pass: claimed %d of %d; binding status %q", len(claimed), limit+3, status)
	if len(claimed) == 0 || len(claimed) > limit || !strings.Contains(status, "rate limit") {
		t.Fatalf("want at most %d claims and a rate-limit status, got %d / %q", limit, len(claimed), status)
	}
	// What Streams itself answers (a separate client: the dispatcher's is holding back).
	_, perr := probe.ClaimNext(ctx, e.stream, "kc-e2e-probe-"+randHex(4))
	ra, limited := RateLimited(perr)
	t.Logf("Streams answer to one more claim: %v (Retry-After %s)", perr, ra)
	if !limited || ra <= 0 || ra > time.Minute {
		t.Fatalf("want 429 rate_limited with a Retry-After within the minute, got %v", perr)
	}
	// A submit inside the window is refused, with the delay, and leaves the task claimed.
	first := claimed[0]
	_, serr := svc.Submit(ctx, first.RunID, json.RawMessage(`{"mic":"XNAS"}`), "")
	if sra, ok := RateLimited(serr); !ok {
		t.Fatalf("submit inside the window should be rate limited, got %v", serr)
	} else {
		t.Logf("submit while limited: %v (retry after %s)", serr, sra)
	}
	// Immediately again: the dispatcher sends nothing (its own gate).
	svc.Poke(b.ID)
	svc.Tick(ctx)
	if n := len(tasks(t, st, b.ID, store.StreamTaskClaimed)); n != len(claimed) {
		t.Fatalf("nothing should be claimed inside Retry-After, got %d", n)
	}
	wait := ra + time.Second
	t.Logf("waiting %s for the window to pass…", wait)
	time.Sleep(wait)
	if _, err := svc.Submit(ctx, first.RunID, json.RawMessage(`{"mic":"XNAS"}`), ""); err != nil {
		t.Fatalf("submit retried with the same output after Retry-After: %v", err)
	}
	if got := liveItemStatus(t, e.base, e.cid, e.secret, e.stream, first.ItemID); got != "completed" {
		t.Fatalf("item should be completed after the retried submit, is %q", got)
	}
	svc.Poke(b.ID)
	svc.Tick(ctx)
	after := tasks(t, st, b.ID, store.StreamTaskClaimed)
	t.Logf("after Retry-After: %d claimed (was %d before the submit), binding status %q", len(after), len(claimed)-1, bindingErr(st, b.ID))
	if len(after) <= len(claimed)-1 {
		t.Fatal("claiming should continue once Retry-After has passed")
	}
}
