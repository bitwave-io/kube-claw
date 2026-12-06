package streams

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

func newTestService(t *testing.T) (*Service, store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := sqlite.Open(context.Background(), filepath.Join(dir, "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := secrets.NewLocalCipher(filepath.Join(dir, "master.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Cipher: c}, st
}

func createBinding(t *testing.T, svc *Service, baseURL string, mutate func(*BindingInput)) store.StreamBinding {
	t.Helper()
	in := BindingInput{Name: "tickers", BaseURL: baseURL, StreamID: "q-1", ClientID: "ac_test",
		Secret: "str_client_secret", AgentName: "mapper", MaxConcurrency: 2, MaxAttempts: 2,
		Instructions: "Map tickers to ISO codes."}
	if mutate != nil {
		mutate(&in)
	}
	b, err := svc.CreateBinding(context.Background(), in, "test")
	if err != nil {
		t.Fatalf("create binding: %v", err)
	}
	return b
}

func tasks(t *testing.T, st store.Store, bindingID, status string) []store.StreamTask {
	t.Helper()
	var out []store.StreamTask
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		got, err := tx.ListStreamTasks(bindingID, status, 100)
		out = got
		return err
	})
	return out
}

func setRunPhase(t *testing.T, st store.Store, runID, phase string) {
	t.Helper()
	if err := st.Tx(context.Background(), func(tx store.Tx) error {
		switch phase {
		case "Succeeded":
			return tx.MarkRunSucceeded(runID)
		case "Failed":
			return tx.MarkRunFailed(runID)
		case "Running":
			return tx.MarkRunRunning(runID, "pod")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateBinding_VerifiesCredentialAndEncrypts(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, nil)
	if b.StreamName != "Ticker mapping" {
		t.Fatalf("stream name not read from Streams: %q", b.StreamName)
	}
	if strings.Contains(string(b.SecretCiphertext), "str_client_secret") || len(b.SecretCiphertext) == 0 {
		t.Fatal("credential must be stored encrypted")
	}
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "secret") && strings.Contains(string(raw), "str_client") {
		t.Fatal("credential must never serialize")
	}
	if f.tokenExchanges != 1 {
		t.Fatalf("expected one client-credentials exchange, got %d", f.tokenExchanges)
	}
	// A wrong secret is rejected up front.
	_, err := svc.CreateBinding(context.Background(), BindingInput{Name: "bad", BaseURL: srv.URL, StreamID: "q-1",
		ClientID: "ac_test", Secret: "wrong", AgentName: "mapper"}, "test")
	if err == nil {
		t.Fatal("expected a bad credential to fail binding creation")
	}
	// An http:// origin that isn't loopback/in-cluster is refused.
	if _, err := ParseBaseURL("http://streams.example.com"); err == nil {
		t.Fatal("expected plain http to a public host to be refused")
	}
	_ = st
}

func TestTick_ClaimsUpToConcurrencyAndCreatesRuns(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, nil) // max 2
	f.addItem("w-1", "Map AAPL", `{"ticker":"AAPL"}`)
	f.addItem("w-2", "Map MSFT", `{"ticker":"MSFT"}`)
	f.addItem("w-3", "Map GOOG", `{"ticker":"GOOG"}`)

	svc.Tick(context.Background())

	got := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(got) != 2 {
		t.Fatalf("want 2 in-flight tasks (maxConcurrency), got %d", len(got))
	}
	if f.status("w-3") != "queued" {
		t.Fatal("third item must stay queued while the binding is at capacity")
	}
	var run store.Run
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		r, err := tx.GetRun(got[0].RunID)
		run = r
		return err
	})
	if run.Phase != "Pending" || run.AgentName != "mapper" || run.AgentNamespace != "claw-agents" {
		t.Fatalf("unexpected run: %+v", run)
	}
	if SourceBindingID(run.Source) != b.ID {
		t.Fatalf("run source must carry the binding: %s", run.Source)
	}
	var in struct{ Text string }
	_ = json.Unmarshal([]byte(run.Input), &in)
	for _, want := range []string{"Ticker mapping", "submit_result", "Map tickers to ISO codes.", `"ticker"`} {
		if !strings.Contains(in.Text, want) {
			t.Fatalf("task prompt missing %q:\n%s", want, in.Text)
		}
	}
	if strings.Contains(run.Input, "lease-") || strings.Contains(run.Source, "lease-") {
		t.Fatal("the lease token must never reach the run (pod env)")
	}
	// Capacity frees when a task is submitted → the next tick claims the third.
	if _, err := svc.Submit(context.Background(), got[0].RunID, json.RawMessage(`{"iso":"US0378331005"}`), ""); err != nil {
		t.Fatalf("submit: %v", err)
	}
	setRunPhase(t, st, got[0].RunID, "Succeeded")
	svc.Tick(context.Background())
	if f.status("w-3") != "claimed" {
		t.Fatalf("freed capacity should claim the next item, w-3 is %s", f.status("w-3"))
	}
}

func TestSubmit_ForwardsOutputAndSurfacesSchemaErrors(t *testing.T) {
	f, srv := newFakeStreams(t)
	f.outputSchema = `{"type":"object","required":["summary"]}`
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "Summarize", `{"doc":"x"}`)
	svc.Tick(context.Background())
	runID := tasks(t, st, b.ID, store.StreamTaskClaimed)[0].RunID

	_, err := svc.Submit(context.Background(), runID, json.RawMessage(`{"wrong":1}`), "")
	if err == nil || !IsValidation(err) || !strings.Contains(err.Error(), "summary is required") {
		t.Fatalf("want the schema error surfaced to the agent, got %v", err)
	}
	res, err := svc.Submit(context.Background(), runID, json.RawMessage(`{"summary":"done"}`), "")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if res.ItemStatus != "completed" || string(f.item("w-1").submitted) != `{"summary":"done"}` {
		t.Fatalf("unexpected submit result %+v / %s", res, f.item("w-1").submitted)
	}
	if _, err := svc.Submit(context.Background(), runID, json.RawMessage(`{"summary":"again"}`), ""); err != ErrAlreadySubmitted {
		t.Fatalf("second submit must be refused, got %v", err)
	}
	if tk := tasks(t, st, b.ID, store.StreamTaskSubmitted); len(tk) != 1 || len(tk[0].LeaseCiphertext) != 0 {
		t.Fatal("submitted task must be marked and its lease token wiped")
	}
	if _, err := svc.Submit(context.Background(), "run-not-a-task", json.RawMessage(`{}`), ""); err != ErrNotStreamsRun {
		t.Fatalf("want ErrNotStreamsRun, got %v", err)
	}
}

func TestSettle_ReleasesThenFailsAfterMaxAttempts(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 }) // maxAttempts 2
	f.addItem("w-1", "Flaky", `null`)

	// Attempt 1: the run ends without submitting → released for a retry.
	svc.Tick(context.Background())
	first := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	setRunPhase(t, st, first.RunID, "Succeeded")
	svc.Poke(b.ID)
	svc.Tick(context.Background()) // settles attempt 1, then re-claims (attempt 2)
	if got := tasks(t, st, b.ID, store.StreamTaskReleased); len(got) != 1 || got[0].RunID != first.RunID {
		t.Fatalf("attempt 1 should be released, got %+v", got)
	}
	second := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(second) != 1 || second[0].Generation != 2 {
		t.Fatalf("expected the item re-claimed as attempt 2, got %+v", second)
	}
	// Attempt 2 (== maxAttempts): the run fails → a failure result is submitted.
	setRunPhase(t, st, second[0].RunID, "Failed")
	svc.Tick(context.Background())
	if f.status("w-1") != "completed" || f.item("w-1").outcome != FailedOutcome {
		t.Fatalf("exhausted item should be submitted with outcome %q, got status=%s outcome=%q",
			FailedOutcome, f.status("w-1"), f.item("w-1").outcome)
	}
	if !strings.Contains(string(f.item("w-1").submitted), "the agent run failed") {
		t.Fatalf("failure output should explain why: %s", f.item("w-1").submitted)
	}
	if got := tasks(t, st, b.ID, store.StreamTaskFailed); len(got) != 1 {
		t.Fatalf("expected one failed task, got %+v", got)
	}
}

func TestRenew_KeepsLeaseAliveAndStopsRunWhenLost(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1 })
	f.addItem("w-1", "Long task", `{}`)
	svc.Tick(context.Background())
	task := tasks(t, st, b.ID, store.StreamTaskClaimed)[0]
	setRunPhase(t, st, task.RunID, "Running")

	// Jump ahead past half the lease: the tick renews.
	svc.now = func() time.Time { return time.Now().UTC().Add(90 * time.Second) }
	before := len(f.commands)
	svc.Tick(context.Background())
	if f.commands[len(f.commands)-1] != "item.renew" || len(f.commands) == before {
		t.Fatalf("expected a renew, commands: %v", f.commands)
	}
	// The next renew is refused (expired while we were away) → lost, run failed.
	f.failNextRenew = "stale_lease"
	svc.Tick(context.Background())
	if got := tasks(t, st, b.ID, store.StreamTaskLost); len(got) != 1 {
		t.Fatalf("expected the task marked lost, got %+v", tasks(t, st, b.ID, ""))
	}
	var run store.Run
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		r, err := tx.GetRun(task.RunID)
		run = r
		return err
	})
	if run.Phase != "Failed" {
		t.Fatalf("a run whose lease is lost must be stopped, phase=%s", run.Phase)
	}
	if _, err := svc.Submit(context.Background(), task.RunID, json.RawMessage(`{}`), ""); err == nil {
		t.Fatal("submitting after the lease is lost must fail")
	}
}

func TestDisabledBindingDoesNotClaimAndDeleteReleases(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	if f.status("w-1") != "claimed" {
		t.Fatal("expected a claim")
	}
	if err := svc.SetEnabled(context.Background(), b.ID, false, "test"); err != nil {
		t.Fatal(err)
	}
	f.addItem("w-2", "Two", `{}`)
	svc.Poke(b.ID)
	svc.Tick(context.Background())
	if f.status("w-2") != "queued" {
		t.Fatal("a paused binding must not claim new work")
	}
	if err := svc.DeleteBinding(context.Background(), b.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if f.status("w-1") != "queued" {
		t.Fatalf("deleting a binding must release its in-flight leases, w-1 is %s", f.status("w-1"))
	}
	if got := tasks(t, st, b.ID, store.StreamTaskReleased); len(got) != 1 {
		t.Fatalf("expected the in-flight task recorded as released, got %+v", got)
	}
}

func TestFixedTokenAndReexchangeOn401(t *testing.T) {
	f, srv := newFakeStreams(t)
	f.fixedToken = "str_agt_fixed"
	c, err := NewClient(Config{BaseURL: srv.URL, Secret: "str_agt_fixed"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetStream(context.Background(), "q-1"); err != nil {
		t.Fatalf("fixed token: %v", err)
	}
	cc, err := NewClient(Config{BaseURL: srv.URL, ClientID: "ac_test", Secret: "str_client_secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cc.GetStream(context.Background(), "q-1"); err != nil {
		t.Fatal(err)
	}
	// Revoke the cached access token server-side: the client re-exchanges once.
	f.mu.Lock()
	f.issued = map[string]bool{}
	f.mu.Unlock()
	if _, err := cc.GetStream(context.Background(), "q-1"); err != nil {
		t.Fatalf("expected a transparent re-exchange after 401, got %v", err)
	}
	if f.tokenExchanges != 2 {
		t.Fatalf("want 2 exchanges, got %d", f.tokenExchanges)
	}
}

func TestTaskPrompt_NoSchemaAndTruncation(t *testing.T) {
	b := store.StreamBinding{StreamID: "q-9", MaxAttempts: 3}
	big := `{"blob":"` + strings.Repeat("x", maxInputBytes+10) + `"}`
	p := TaskPrompt(b, Item{ID: "w", Title: "T", Input: json.RawMessage(big), Lease: &Lease{Generation: 2}})
	if !strings.Contains(p, `"q-9"`) || !strings.Contains(p, "attempt 2 of 3") ||
		!strings.Contains(p, "no output schema") || !strings.Contains(p, "truncated") {
		t.Fatalf("unexpected prompt:\n%s", p[:400])
	}
}

func TestUpdateBinding_PartialPatchKeepsSettings(t *testing.T) {
	_, srv := newFakeStreams(t)
	svc, _ := newTestService(t)
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 7; in.TimeoutMinutes = 40 })
	off := false
	got, err := svc.UpdateBinding(context.Background(), b.ID, BindingPatch{Enabled: &off}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.MaxConcurrency != 7 || got.TimeoutMinutes != 40 || got.Instructions != b.Instructions {
		t.Fatalf("a pause must not reset other settings: %+v", got)
	}
	five := 5
	got, err = svc.UpdateBinding(context.Background(), b.ID, BindingPatch{MaxConcurrency: &five}, "test")
	if err != nil || got.MaxConcurrency != 5 || got.Enabled {
		t.Fatalf("concurrency patch = %+v, %v", got, err)
	}
	bad := "wrong-secret"
	if _, err := svc.UpdateBinding(context.Background(), b.ID, BindingPatch{Secret: &bad, ClientID: &b.ClientID}, "test"); err == nil {
		t.Fatal("rotating to a bad credential must be refused")
	}
}

func TestAutoPauseAfterFailureStreak(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	// maxAttempts 10 so every settle is a release (the streak counts those too).
	b := createBinding(t, svc, srv.URL, func(in *BindingInput) { in.MaxConcurrency = 1; in.MaxAttempts = 10 })
	f.addItem("w-1", "Always fails", `{}`)
	for i := 0; i < FailureStreak; i++ {
		svc.Poke(b.ID)
		svc.Tick(context.Background())
		claimed := tasks(t, st, b.ID, store.StreamTaskClaimed)
		if len(claimed) != 1 {
			t.Fatalf("iteration %d: want 1 claimed task, got %d", i, len(claimed))
		}
		setRunPhase(t, st, claimed[0].RunID, "Failed")
	}
	svc.Poke(b.ID)
	svc.Tick(context.Background()) // settles the 5th failure → auto-pause, no new claim
	var got store.StreamBinding
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		g, err := tx.GetStreamBinding(b.ID)
		got = g
		return err
	})
	if got.Enabled || !strings.Contains(got.LastError, "auto-paused") {
		t.Fatalf("binding should auto-pause with a reason, got enabled=%v lastError=%q", got.Enabled, got.LastError)
	}
	if n := len(tasks(t, st, b.ID, store.StreamTaskClaimed)); n != 0 || f.status("w-1") != "queued" {
		t.Fatalf("a paused binding must not re-claim (claimed=%d, item=%s)", n, f.status("w-1"))
	}
}

func TestNoClaimWhenAgentMissing(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	scheme := runtime.NewScheme()
	_ = clawv1alpha1.AddToScheme(scheme)
	svc.K8s = fake.NewClientBuilder().WithScheme(scheme).Build() // no Agent objects
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	if f.status("w-1") != "queued" || len(tasks(t, st, b.ID, "")) != 0 {
		t.Fatal("must not claim work for a missing agent")
	}
	var got store.StreamBinding
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		g, err := tx.GetStreamBinding(b.ID)
		got = g
		return err
	})
	if !strings.Contains(got.LastError, "not found") {
		t.Fatalf("the missing agent should surface as the binding's error, got %q", got.LastError)
	}
	// Once the agent exists, claiming proceeds.
	if err := svc.K8s.Create(context.Background(), &clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "mapper", Namespace: "claw-agents"}}); err != nil {
		t.Fatal(err)
	}
	svc.Poke(b.ID)
	svc.Tick(context.Background())
	if f.status("w-1") != "claimed" {
		t.Fatal("expected a claim once the agent exists")
	}
}

// A binding whose agent is disabled leaves work queued (claiming it would only
// fail every item at launch) and says why; re-enabling resumes claiming.
func TestNoClaimWhenAgentDisabled(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, st := newTestService(t)
	scheme := runtime.NewScheme()
	_ = clawv1alpha1.AddToScheme(scheme)
	agent := &clawv1alpha1.Agent{ObjectMeta: metav1.ObjectMeta{Name: "mapper", Namespace: "claw-agents"}}
	agent.SetDisabled(true)
	svc.K8s = fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()
	b := createBinding(t, svc, srv.URL, nil)
	f.addItem("w-1", "One", `{}`)
	svc.Tick(context.Background())
	if f.status("w-1") != "queued" || len(tasks(t, st, b.ID, "")) != 0 {
		t.Fatal("must not claim work for a disabled agent")
	}
	var got store.StreamBinding
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		g, err := tx.GetStreamBinding(b.ID)
		got = g
		return err
	})
	if !strings.Contains(got.LastError, "disabled") {
		t.Fatalf("the disabled agent should surface as the binding's error, got %q", got.LastError)
	}
	var cur clawv1alpha1.Agent
	if err := svc.K8s.Get(context.Background(), client.ObjectKey{Namespace: "claw-agents", Name: "mapper"}, &cur); err != nil {
		t.Fatal(err)
	}
	cur.SetDisabled(false)
	if err := svc.K8s.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	svc.Poke(b.ID)
	svc.Tick(context.Background())
	if f.status("w-1") != "claimed" {
		t.Fatal("expected a claim once the agent is re-enabled")
	}
}

func TestDiscoverAndAutoPickStream(t *testing.T) {
	f, srv := newFakeStreams(t)
	svc, _ := newTestService(t)
	ctx := context.Background()

	// One stream: no id or name needed — the binding takes the stream's.
	b, err := svc.CreateBinding(ctx, BindingInput{BaseURL: srv.URL, ClientID: "ac_test",
		Secret: "str_client_secret", AgentName: "mapper"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if b.StreamID != f.stream.ID || b.Name != "Ticker mapping" {
		t.Fatalf("auto-picked binding = %+v", b)
	}

	// Several streams across pages: discovery lists them all, sorted by name;
	// a create without a pick asks for one.
	f.extra = []Stream{{ID: "q-2", Name: "Address cleanup"}, {ID: "q-3", Name: "Vendor dedupe"}}
	all, err := svc.DiscoverStreams(ctx, srv.URL, "ac_test", "str_client_secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].Name != "Address cleanup" || all[2].Name != "Vendor dedupe" {
		t.Fatalf("discovered = %+v", all)
	}
	_, err = svc.CreateBinding(ctx, BindingInput{BaseURL: srv.URL, ClientID: "ac_test",
		Secret: "str_client_secret", AgentName: "mapper"}, "test")
	var choose *ChooseStreamError
	if !errors.As(err, &choose) || len(choose.Streams) != 3 {
		t.Fatalf("expected a choose-a-stream error, got %v", err)
	}
	// Picking one from a later page works.
	b, err = svc.CreateBinding(ctx, BindingInput{BaseURL: srv.URL, StreamID: "q-3", ClientID: "ac_test",
		Secret: "str_client_secret", AgentName: "mapper"}, "test")
	if err != nil || b.StreamName != "Vendor dedupe" {
		t.Fatalf("pick q-3 = %+v, %v", b, err)
	}

	// A stream the agent wasn't granted, a bad secret, and no streams at all
	// each say what to do.
	_, err = svc.CreateBinding(ctx, BindingInput{BaseURL: srv.URL, StreamID: "q-nope", ClientID: "ac_test",
		Secret: "str_client_secret", AgentName: "mapper"}, "test")
	if err == nil || !strings.Contains(err.Error(), "Agent access") {
		t.Fatalf("ungranted stream err = %v", err)
	}
	if _, err := svc.DiscoverStreams(ctx, srv.URL, "ac_test", "wrong"); err == nil || !strings.Contains(err.Error(), "didn't accept this credential") {
		t.Fatalf("bad secret err = %v", err)
	}
	f.stream, f.extra = Stream{}, nil
	if _, err := svc.DiscoverStreams(ctx, srv.URL, "ac_test", "str_client_secret"); !errors.Is(err, ErrNoStreams) {
		t.Fatalf("no streams err = %v", err)
	}
}

func TestBlankBaseURLMeansStreamsCloud(t *testing.T) {
	in := BindingInput{AgentName: "a"}
	if err := normalize(&in); err != nil || in.BaseURL != DefaultBaseURL {
		t.Fatalf("normalize base = %q, %v", in.BaseURL, err)
	}
	c, err := NewClient(Config{Secret: "tok"})
	if err != nil || c.base.String() != DefaultBaseURL {
		t.Fatalf("NewClient default = %v, %v", c, err)
	}
}
