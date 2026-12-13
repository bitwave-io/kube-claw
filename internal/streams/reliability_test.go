package streams

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/store"
)

// Rate limits, paused streams, task threads and settle output (DESIGN.md
// §25.3–25.4) against the strict fake Streams.

func pinClock(svc *Service, f *fakeStreams) (*time.Time, func(time.Duration)) {
	now := time.Now().UTC()
	svc.now = func() time.Time { return now }
	f.clock = svc.now
	return &now, func(d time.Duration) { now = now.Add(d) }
}

func binding(t *testing.T, st store.Store, id string) store.StreamBinding {
	t.Helper()
	var b store.StreamBinding
	if err := st.Tx(context.Background(), func(tx store.Tx) error {
		got, err := tx.GetStreamBinding(id)
		b = got
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return b
}

func task(t *testing.T, st store.Store, runID string) store.StreamTask {
	t.Helper()
	var tk store.StreamTask
	if err := st.Tx(context.Background(), func(tx store.Tx) error {
		got, err := tx.GetStreamTask(runID)
		tk = got
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return tk
}

// A 429 on a claim holds every further work command until Retry-After has
// passed — no request is sent meanwhile, even when someone pokes the binding.
func TestClaimHonoursRetryAfter(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	_, advance := pinClock(svc, f)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 })
	f.addItem("w-1", "One", `{}`)
	f.refuseWork, f.retryAfter = 1, 40

	svc.Tick(context.Background())
	if f.status("w-1") != "queued" || len(f.commands) != 0 || len(f.refusedKeys) != 1 {
		t.Fatalf("the refused claim must leave the item queued (commands=%v refused=%v)", f.commands, f.refusedKeys)
	}
	if got := binding(t, st, b.ID).LastError; !strings.Contains(got, "rate limit") || !strings.Contains(got, "40s") {
		t.Fatalf("binding status should say it is rate limited and for how long, got %q", got)
	}
	advance(20 * time.Second)
	svc.Poke(b.ID)
	svc.Tick(context.Background())
	if len(f.commands) != 0 || len(f.refusedKeys) != 1 {
		t.Fatalf("no work command may reach Streams before Retry-After (commands=%v refused=%v)", f.commands, f.refusedKeys)
	}
	advance(21 * time.Second)
	svc.Tick(context.Background())
	if f.status("w-1") != "claimed" {
		t.Fatalf("after Retry-After the claim should go through, w-1 is %s", f.status("w-1"))
	}
	if got := binding(t, st, b.ID).LastError; got != "" {
		t.Fatalf("a successful poll clears the rate-limit status, got %q", got)
	}
}

// Streams budgets per credential, so one binding's 429 holds back every
// binding using the same credential.
func TestRateLimitIsSharedPerCredential(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	pinClock(svc, f)
	b1 := createBinding(t, svc, srv.URL, nil)
	b2 := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.Name = "second" })
	f.addItem("w-1", "One", `{}`)
	f.refuseWork, f.retryAfter = 1, 30

	svc.Tick(context.Background())
	if len(f.refusedKeys) != 1 || len(f.commands) != 0 {
		t.Fatalf("the second binding must not send a claim after the first was refused (commands=%v refused=%v)", f.commands, f.refusedKeys)
	}
	for _, id := range []string{b1.ID, b2.ID} {
		if got := binding(t, st, id).LastError; !strings.Contains(got, "rate limit") {
			t.Fatalf("binding %s should report the shared rate limit, got %q", id, got)
		}
	}
	if f.tokenExchanges != 3 { // two creates verify with their own client; the dispatcher shares one
		t.Fatalf("bindings with one credential should share one access token, exchanges=%d", f.tokenExchanges)
	}
}

// A rate-limited renew that can't be retried before the lease runs out is
// flagged on the task; once the lease has run out the task is marked lost and
// its run stopped — never left looking healthy.
func TestRateLimitedRenewNeverLapsesSilently(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	_, advance := pinClock(svc, f)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 })
	f.addItem("w-1", "Long", `{}`)
	svc.Tick(context.Background())
	tk := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	setRunPhase(t, st, tk.RunID, "Running")

	// A refusal whose retry still fits inside the lease: just retried.
	advance(61 * time.Second) // 59s of 120s left → renew due
	f.refuseWork, f.retryAfter = 1, 10
	svc.Tick(context.Background())
	if got := task(t, st, tk.RunID); got.Status != store.StreamTaskClaimed || got.Error != "" {
		t.Fatalf("a renew retry that fits the lease needs no note, got %+v", got)
	}
	advance(11 * time.Second)
	svc.Tick(context.Background())
	renewed := task(t, st, tk.RunID)
	if renewed.LeaseExpiresAt == tk.LeaseExpiresAt {
		t.Fatal("the renew should have gone through once Retry-After passed")
	}

	// A refusal whose retry lands after the lease expires: flagged, then lost.
	advance(61 * time.Second)
	f.refuseWork, f.retryAfter = 1, 90
	svc.Tick(context.Background())
	got := task(t, st, tk.RunID)
	if got.Status != store.StreamTaskClaimed || !strings.Contains(got.Error, "rate-limited") {
		t.Fatalf("a lease at risk must be noted on the task, got %+v", got)
	}
	advance(60 * time.Second) // past the lease, still inside Retry-After
	svc.Tick(context.Background())
	got = task(t, st, tk.RunID)
	if got.Status != store.StreamTaskLost || !strings.Contains(got.Error, "rate-limited renewals") {
		t.Fatalf("a lease that ran out under a rate limit must be marked lost, got %+v", got)
	}
	var run store.Run
	_ = st.Tx(context.Background(), func(tx store.Tx) error { run, _ = tx.GetRun(tk.RunID); return nil })
	if run.Phase != "Failed" {
		t.Fatalf("its run must be stopped, phase=%s", run.Phase)
	}
}

// A submit refused with 429 keeps the task claimed and reports the delay; the
// agent's retry of the same output uses the same idempotency key.
func TestSubmitRateLimitedKeepsKey(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	_, advance := pinClock(svc, f)
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	runID := tasks(t, st, b.ID, store.StreamTaskClaimed)[0].RunID

	f.refuseWork, f.retryAfter = 1, 12
	_, err := svc.Submit(context.Background(), runID, json.RawMessage(`{"mic":"XNAS"}`), "")
	ra, limited := RateLimited(err)
	if !limited || ra != 12*time.Second {
		t.Fatalf("want a rate-limit error carrying Retry-After 12s, got %v (%v)", err, ra)
	}
	if task(t, st, runID).Status != store.StreamTaskClaimed {
		t.Fatal("a rate-limited submit must leave the task claimed")
	}
	advance(13 * time.Second)
	if _, err := svc.Submit(context.Background(), runID, json.RawMessage(`{ "mic" : "XNAS" }`), ""); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if last := f.keys[len(f.keys)-1]; last != f.refusedKeys[0] {
		t.Fatalf("the retry must reuse the refused submit's idempotency key: %q vs %q", last, f.refusedKeys[0])
	}
}

// A paused stream is a state, not an error: one refused claim, then the
// binding reads the stream (free) about once a minute instead of claiming,
// in-flight work keeps renewing and submitting, and claiming resumes when
// Streams resumes the stream.
func TestPausedStreamBacksOffAndResumes(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	_, advance := pinClock(svc, f)
	b := createBinding(t, svc, srv.URL, nil) // max 2
	for _, id := range []string{"w-1", "w-2", "w-3"} {
		f.addItem(id, id, `{}`)
	}
	svc.Tick(context.Background())
	inflight := tasks(t, st, b.ID, store.StreamTaskClaimed)
	for _, tk := range inflight {
		setRunPhase(t, st, tk.RunID, "Running")
	}

	f.mu.Lock()
	f.stream.Paused = true
	f.stream.Pause = &StreamPause{At: "2026-12-12T10:00:00Z", Reason: "Checking recent results"}
	f.stream.Pause.Actor.Name = "Maya"
	f.mu.Unlock()

	// In flight: renew and submit still work while paused.
	advance(61 * time.Second)
	svc.Tick(context.Background())
	if n := strings.Count(strings.Join(f.commands, ","), "item.renew"); n != 2 {
		t.Fatalf("in-flight leases must keep renewing while paused, commands=%v", f.commands)
	}
	if _, err := svc.Submit(context.Background(), inflight[0].RunID, json.RawMessage(`{"ok":1}`), ""); err != nil {
		t.Fatalf("submit while paused: %v", err)
	}
	setRunPhase(t, st, inflight[0].RunID, "Succeeded")

	// Capacity frees: the claim is refused once and recorded as a pause.
	svc.Tick(context.Background())
	got := binding(t, st, b.ID)
	if !got.StreamPaused || got.StreamPause == nil || got.StreamPause.By != "Maya" || got.StreamPause.Reason != "Checking recent results" {
		t.Fatalf("binding should show the Streams pause with who and why, got %+v / %+v", got.StreamPaused, got.StreamPause)
	}
	if got.LastError != "" {
		t.Fatalf("a paused stream is not an error, lastError=%q", got.LastError)
	}
	if f.status("w-3") != "queued" {
		t.Fatal("nothing may be claimed from a paused stream")
	}
	claims := strings.Count(strings.Join(f.commands, ","), "item.claim")
	reads := f.workReads

	advance(30 * time.Second)
	svc.Tick(context.Background())
	if c := strings.Count(strings.Join(f.commands, ","), "item.claim"); c != claims || f.workReads != reads {
		t.Fatalf("within the back-off nothing is sent (claims %d→%d, reads %d→%d)", claims, c, reads, f.workReads)
	}
	advance(31 * time.Second)
	svc.Tick(context.Background())
	if c := strings.Count(strings.Join(f.commands, ","), "item.claim"); c != claims || f.workReads != reads+1 {
		t.Fatalf("after a minute the stream is read, not claimed (claims %d→%d, reads %d→%d)", claims, c, reads, f.workReads)
	}

	f.mu.Lock()
	f.stream.Paused, f.stream.Pause = false, nil
	f.mu.Unlock()
	advance(61 * time.Second)
	svc.Tick(context.Background())
	if f.status("w-3") != "claimed" {
		t.Fatalf("claiming must resume once the stream is resumed, w-3 is %s", f.status("w-3"))
	}
	if got := binding(t, st, b.ID); got.StreamPaused || got.StreamPause != nil {
		t.Fatalf("resume must clear the pause, got %+v", got.StreamPause)
	}
}

// Creating a binding on a stream that is already paused records the pause
// (read from the same stream lookup) and doesn't claim.
func TestCreateBindingOnPausedStream(t *testing.T) {
	f, srv := newFakeStreams(t)
	f.stream.Paused = true
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, nil)
	if !b.StreamPaused || !binding(t, st, b.ID).StreamPaused {
		t.Fatal("the binding should record that its stream is paused")
	}
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	if len(f.commands) != 0 || f.status("w-1") != "queued" {
		t.Fatalf("a binding on a paused stream reads it instead of claiming, commands=%v", f.commands)
	}
}

// Task threads: the item's threadId is kept, the run learns the thread is
// usable, posts are idempotent per key and masked upstream, reads page, and the
// heartbeat lands in the thread.
func TestTaskThread(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 })
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	tk := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	thread := "thread_task_q-1.w-1"
	if tk.ThreadID != thread {
		t.Fatalf("task should keep the item's threadId, got %q", tk.ThreadID)
	}
	tc, err := svc.Task(context.Background(), tk.RunID)
	if err != nil || !tc.Thread.Available {
		t.Fatalf("thread should be available, got %+v %v", tc.Thread, err)
	}

	m1, err := svc.PostThread(context.Background(), tk.RunID, "Starting on it", "k1")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := svc.PostThread(context.Background(), tk.RunID, "Starting on it", "k1")
	if err != nil || m2.ID != m1.ID || len(f.messages[thread]) != 1 {
		t.Fatalf("a retry with the same key must not post twice (%v, %d messages)", err, len(f.messages[thread]))
	}
	f.say(thread, "human", "Maya", "Use the primary listing")
	page, err := svc.ThreadMessages(context.Background(), tk.RunID, 0)
	if err != nil || len(page.Messages) != 2 || page.Messages[1].Sender.Kind != "human" || page.NextCursor != 2 {
		t.Fatalf("read thread = %+v, %v", page, err)
	}
	svc.PostProgress(context.Background(), tk.RunID, "⏳ Running `lookup`…")
	if n := len(f.messages[thread]); n != 3 || !strings.Contains(f.messages[thread][2].Body, "lookup") {
		t.Fatalf("progress should be mirrored into the thread, got %d messages", n)
	}
	f.refuseMessages, f.retryAfter = 1, 7
	if _, err := svc.PostThread(context.Background(), tk.RunID, "another", ""); err == nil {
		t.Fatal("want a rate-limit error")
	} else if ra, ok := RateLimited(err); !ok || ra != 7*time.Second {
		t.Fatalf("want Retry-After 7s, got %v", err)
	}
}

// Without the thread scopes, or without a threadId, the run works exactly as
// before: the thread is reported unavailable, the binding gets one standing
// note, and progress isn't posted.
func TestTaskThreadDegrades(t *testing.T) {
	f, srv := newFakeStreams(t)
	f.noThreadScopes = true
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 })
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	tk := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	tc, err := svc.Task(context.Background(), tk.RunID)
	if err != nil || tc.Thread.Available || !strings.Contains(tc.Thread.Reason, "scopes") {
		t.Fatalf("thread must be unavailable for a work-only credential, got %+v %v", tc.Thread, err)
	}
	if got := binding(t, st, b.ID).ThreadNote; got != ThreadScopeNote {
		t.Fatalf("binding should carry the thread note, got %q", got)
	}
	_, _ = svc.Task(context.Background(), tk.RunID)
	svc.PostProgress(context.Background(), tk.RunID, "⏳ working")
	var audits int
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		evs, err := tx.ListAuditByType("streams.threads_unavailable", 100)
		audits = len(evs)
		return err
	})
	if audits != 1 || len(f.messages) != 0 {
		t.Fatalf("one note, no posts: audits=%d messages=%d", audits, len(f.messages))
	}
	if _, err := svc.Submit(context.Background(), tk.RunID, json.RawMessage(`{}`), ""); err != nil {
		t.Fatalf("the task itself must still work: %v", err)
	}

	// Task threads off in Streams: no threadId at all.
	f2, srv2 := newFakeStreams(t)
	f2.threads = false
	b2 := createBinding(t, svc, srv2.URL, func(in *BindingInput) { in.Name = "nothreads" })
	f2.addItem("w-9", "Nine", `{}`)
	svc.Tick(context.Background())
	tk2 := tasks(t, st, b2.ID, store.StreamTaskClaimed)[0]
	if tc, _ := svc.Task(context.Background(), tk2.RunID); tc.Thread.Available || !strings.Contains(tc.Thread.Reason, "no discussion thread") {
		t.Fatalf("a task without a threadId has no thread, got %+v", tc.Thread)
	}
	if _, err := svc.PostThread(context.Background(), tk2.RunID, "hi", ""); err != ErrNoThread {
		t.Fatalf("want ErrNoThread, got %v", err)
	}
}

// The failure result's agentOutput is the agent's last real output, not a
// progress heartbeat posted after it.
func TestSettleSkipsProgressOutputs(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1; in.MaxAttempts = 1 })
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	tk := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		_ = tx.AppendOutput(tk.RunID, store.Output{Kind: "text", Content: "Could not find the listing"})
		return tx.AppendOutput(tk.RunID, store.Output{Kind: "progress", Content: "⏳ Still working on it…"})
	})
	setRunPhase(t, st, tk.RunID, "Failed")
	svc.Tick(context.Background())
	var out struct {
		AgentOutput string `json:"agentOutput"`
	}
	_ = json.Unmarshal(f.item("w-1").submitted, &out)
	if out.AgentOutput != "Could not find the listing" {
		t.Fatalf("agentOutput = %q, want the last non-progress output", out.AgentOutput)
	}
}

func TestRetryAfterHeader(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"17": 17 * time.Second, "0": time.Second, "": DefaultRetryAfter, "soon": DefaultRetryAfter,
		now.Add(45 * time.Second).Format(http.TimeFormat): 45 * time.Second,
	}
	for in, want := range cases {
		if got := retryAfter(in, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}
