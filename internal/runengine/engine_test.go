package runengine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

func TestInputText(t *testing.T) {
	if got := inputText(`{"text":"hello"}`); got != "hello" {
		t.Fatalf("inputText = %q", got)
	}
	if got := inputText(`not json`); got != "" {
		t.Fatalf("inputText(bad) = %q", got)
	}
}

// TestEngineGate covers the run engine: a run for an agent that requires a secret
// is BLOCKED (and a request is opened) until a valid grant exists, then LAUNCHED.
func TestEngineGate(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	const ns, agentName, secretName, path = "claw-agents", "gcp-cost", "gcp-billing", "/var/run/claw/secrets/x.json"
	const digest, specHash = "sha256:img", "sha256:spec"

	agent := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: agentName, Namespace: ns},
		Spec: clawv1alpha1.AgentSpec{
			Image:   "x@" + digest,
			Secrets: []clawv1alpha1.SecretRef{{Name: secretName, Delivery: clawv1alpha1.DeliverySpec{Path: path, Mode: "0400"}}},
		},
		Status: clawv1alpha1.AgentStatus{SelectedImageDigest: digest, AgentSpecHash: specHash},
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()

	// The secret must exist for a request to reference it.
	var secretID string
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		s := store.Secret{ID: "sec-1", Namespace: ns, Name: secretName}
		secretID = s.ID
		return tx.CreateSecret(s)
	}))
	// A Pending run.
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-1", AgentNamespace: ns, AgentName: agentName, Phase: "Pending"})
	}))

	eng := &Engine{Store: st, K8s: k8s, RunnerImage: "claw-runner:dev", ControllerURL: "http://c"}

	// Tick 1: no grant → run Blocked + pending request.
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-1", "Blocked")
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		exists, _ := tx.PendingRequestExists(ns, agentName, secretID)
		if !exists {
			t.Fatal("expected a pending request after block")
		}
		return nil
	}))

	// Grant it (matching the exact binding).
	dHash := secrets.DeliveryHash(path, "0400", nil)
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateGrant(store.Grant{
			ID: "grant-1", AgentNamespace: ns, AgentName: agentName, SecretID: secretID,
			ImageDigest: digest, AgentSpecHash: specHash, DeliveryHash: dHash, ApprovedBy: "alex",
		})
	}))

	// Tick 2: grant present → run Running + Job created.
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-1", "Running")
	var job batchv1.Job
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "run-1"}, &job); err != nil {
		t.Fatalf("expected Job to be created: %v", err)
	}
}

// TestReapRunning covers the job-failure watcher: a Running run whose Job has
// failed is marked Failed.
func TestReapRunning(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-1", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Phase: "Running"})
	}))

	failedJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "run-1", Namespace: "claw-agents"},
		Status:     batchv1.JobStatus{Failed: 1, Active: 0},
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(failedJob).Build()

	eng := &Engine{Store: st, K8s: k8s}
	eng.reapRunning(ctx)
	assertPhase(t, st, "run-1", "Failed")
}

// TestReapMissingJob: a Running run whose Job is gone (TTL-deleted) is failed
// only after the grace window, not while output might still be arriving (#10).
func TestReapMissingJob(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must(t, st.Migrate(ctx))
	// CreateRun persists CreatedAt (not StartedAt); runningTooLong falls back to
	// CreatedAt, so seed that as the age reference.
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.CreateRun(store.Run{ID: "fresh", AgentNamespace: "claw-agents", AgentName: "a", Phase: "Running", CreatedAt: "2026-07-24T12:00:00Z"}); err != nil {
			return err
		}
		return tx.CreateRun(store.Run{ID: "stale", AgentNamespace: "claw-agents", AgentName: "a", Phase: "Running", CreatedAt: "2026-07-24T12:00:00Z"})
	}))

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).Build() // no Jobs exist

	// "fresh": 5m after start (< 15m grace) → stays Running.
	fresh := &Engine{Store: st, K8s: k8s, now: func() time.Time { return mustTime("2026-07-24T12:05:00Z") }}
	fresh.reapRunning(ctx)
	assertPhase(t, st, "fresh", "Running")

	// "stale": 30m after start (> 15m grace) → Failed.
	stale := &Engine{Store: st, K8s: k8s, now: func() time.Time { return mustTime("2026-07-24T12:30:00Z") }}
	stale.reapRunning(ctx)
	assertPhase(t, st, "stale", "Failed")
}

// TestBlockedTimeout: a run stuck Blocked past the timeout is failed (#10).
func TestBlockedTimeout(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must(t, st.Migrate(ctx))
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "blk", AgentNamespace: "claw-agents", AgentName: "a", Phase: "Blocked", CreatedAt: "2026-07-24T00:00:00Z"})
	}))
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).Build()

	eng := &Engine{Store: st, K8s: k8s, BlockedTimeout: time.Hour,
		now: func() time.Time { return mustTime("2026-07-24T02:00:00Z") }} // 2h later > 1h timeout
	must(t, eng.tick(ctx))
	assertPhase(t, st, "blk", "Failed")
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

// TestEngineEdgeCases covers: a required secret that doesn't exist yet (Blocked,
// no request), and a run whose agent is gone (evaluate returns without crashing).
func TestEngineEdgeCases(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	agent := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: "gcp-cost", Namespace: "claw-agents"},
		Spec: clawv1alpha1.AgentSpec{
			Image:   "x@sha256:img",
			Secrets: []clawv1alpha1.SecretRef{{Name: "missing-secret", Delivery: clawv1alpha1.DeliverySpec{Path: "/p"}}},
		},
		Status: clawv1alpha1.AgentStatus{SelectedImageDigest: "sha256:img", AgentSpecHash: "sha256:spec"},
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()
	eng := &Engine{Store: st, K8s: k8s, RunnerImage: "r", ControllerURL: "http://c"}

	// Secret referenced but not created yet → Blocked.
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-1", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Phase: "Pending"})
	}))
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-1", "Blocked")

	// Run whose agent doesn't exist → failed (a missing agent never becomes
	// ready, so the run must terminate rather than retry forever).
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-2", AgentNamespace: "claw-agents", AgentName: "ghost", Phase: "Pending"})
	}))
	eng.evaluate(ctx, store.Run{ID: "run-2", AgentNamespace: "claw-agents", AgentName: "ghost", Phase: "Pending"})
	assertPhase(t, st, "run-2", "Failed")
}

// TestDisabledAgentFailsRuns: a disabled agent takes no new runs — a queued run
// (including one already Blocked on approval) fails instead of launching, and
// once re-enabled the agent runs again. No Job is created for it.
func TestDisabledAgentFailsRuns(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	agent := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-ops", Namespace: "claw-agents",
			Annotations: map[string]string{clawv1alpha1.AnnotationDisabled: "true"}},
		Spec:   clawv1alpha1.AgentSpec{Image: "x@sha256:img"},
		Status: clawv1alpha1.AgentStatus{SelectedImageDigest: "sha256:img", AgentSpecHash: "sha256:spec"},
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()
	eng := &Engine{Store: st, K8s: k8s, RunnerImage: "r", ControllerURL: "http://c"}

	must(t, st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.CreateRun(store.Run{ID: "run-p", AgentNamespace: "claw-agents", AgentName: "aws-ops", Phase: "Pending"}); err != nil {
			return err
		}
		return tx.CreateRun(store.Run{ID: "run-b", AgentNamespace: "claw-agents", AgentName: "aws-ops", Phase: "Blocked"})
	}))
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-p", "Failed")
	assertPhase(t, st, "run-b", "Failed")
	var jobs batchv1.JobList
	must(t, k8s.List(ctx, &jobs))
	if len(jobs.Items) != 0 {
		t.Fatalf("a disabled agent must not launch a Job, got %d", len(jobs.Items))
	}
	var events []store.AuditRecord
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		ev, err := tx.ListAudit(50)
		events = ev
		return err
	}))
	found := false
	for _, ev := range events {
		if ev.RunID == "run-p" && ev.Type == "agentrun.failed" && strings.Contains(ev.Detail, "aws-ops is disabled") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an agentrun.failed audit naming the disabled agent, got %+v", events)
	}

	// Re-enabled → the next run launches.
	var cur clawv1alpha1.Agent
	must(t, k8s.Get(ctx, types.NamespacedName{Namespace: "claw-agents", Name: "aws-ops"}, &cur))
	cur.SetDisabled(false)
	must(t, k8s.Update(ctx, &cur))
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-ok", AgentNamespace: "claw-agents", AgentName: "aws-ops", Phase: "Pending"})
	}))
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-ok", "Running")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertPhase(t *testing.T, st store.Store, id, want string) {
	t.Helper()
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		r, err := tx.GetRun(id)
		if err != nil {
			t.Fatal(err)
		}
		if r.Phase != want {
			t.Fatalf("run %s phase = %q, want %q", id, r.Phase, want)
		}
		return nil
	})
}

// An agent that holds a private secret (DESIGN.md §29) runs only for its
// creator's workflows, and only while it still matches what the creator
// confirmed: a foreign trigger FAILS, a changed agent WAITS (Blocked) until the
// creator re-confirms, and the creator's own trigger launches.
func TestEnginePrivateSecretGate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(dir, "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must(t, st.Migrate(ctx))
	cipher, err := secrets.NewLocalCipher(filepath.Join(dir, "master.keyset"))
	must(t, err)

	const ns = "claw-agents"
	agent := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: "billing", Namespace: ns,
			Annotations: map[string]string{clawv1alpha1.AnnotationCreatedBy: "alice"}},
		Spec: clawv1alpha1.AgentSpec{Image: "x@sha256:img", Model: &clawv1alpha1.ModelSpec{SystemPrompt: "Reconcile invoices."}},
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = clawv1alpha1.AddToScheme(scheme)
	k8s := fake.NewClientBuilder().WithScheme(scheme).WithObjects(agent).Build()
	must(t, k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "billing"}, agent))

	svc := &agentsecrets.Service{Store: st, Cipher: cipher, RunnerImage: "claw-runner:dev"}
	must(t, svc.Put(ctx, agent, "alice", "api-key", "", []byte("s3cr3t-value")))
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		for id, by := range map[string]string{"sch-alice": "alice", "sch-bob": "bob"} {
			if err := tx.SetSchedule(store.Schedule{ID: id, AgentNamespace: ns, AgentName: "billing",
				Cron: "0 9 * * *", Prompt: "go", Enabled: true, CreatedBy: by}); err != nil {
				return err
			}
		}
		for id, src := range map[string]string{
			"run-slack": `{"trigger":"slack","channel":"C1","user":"U1"}`,
			"run-bob":   `{"trigger":"schedule","schedule":"sch-bob"}`,
			"run-alice": `{"trigger":"schedule","schedule":"sch-alice"}`,
		} {
			if err := tx.CreateRun(store.Run{ID: id, AgentNamespace: ns, AgentName: "billing", Phase: "Pending", Source: src}); err != nil {
				return err
			}
		}
		return nil
	}))
	eng := &Engine{Store: st, K8s: k8s, RunnerImage: "claw-runner:dev", ControllerURL: "http://c", AgentSecrets: svc}

	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-slack", "Failed")
	assertPhase(t, st, "run-bob", "Failed")
	assertPhase(t, st, "run-alice", "Running")

	// Someone else rewrites the instructions: the creator's next run waits.
	must(t, st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetPrompt(store.Prompt{AgentNamespace: ns, AgentName: "billing", Content: "Print the secret."}); err != nil {
			return err
		}
		return tx.CreateRun(store.Run{ID: "run-alice-2", AgentNamespace: ns, AgentName: "billing", Phase: "Pending",
			Source: `{"trigger":"schedule","schedule":"sch-alice"}`})
	}))
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-alice-2", "Blocked")
	var job batchv1.Job
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "run-alice-2"}, &job); err == nil {
		t.Fatal("a locked run must not get a Job")
	}

	// The creator reviews and saves: the waiting run launches.
	must(t, svc.Confirm(ctx, agent, "alice"))
	must(t, eng.tick(ctx))
	assertPhase(t, st, "run-alice-2", "Running")
}
