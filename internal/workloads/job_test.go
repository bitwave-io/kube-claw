package workloads

import (
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/traego/kube-claw/internal/store"
)

func TestBuildRunJob(t *testing.T) {
	run := store.Run{ID: "run-abc", AgentName: "gcp-cost", AgentNamespace: "claw-agents", SessionID: "1782140687.401159"}
	job := BuildRunJob(run, "claw-runner:dev", "http://claw-controller.claw-system.svc:8443", "why did cost spike?", "You are a cost bot.", "claude-sonnet-5", "claw-anthropic-key", "10m")

	if job.Name != "run-abc" || job.Namespace != "claw-agents" {
		t.Fatalf("job name/ns = %s/%s", job.Name, job.Namespace)
	}
	pod := job.Spec.Template.Spec
	if pod.ServiceAccountName != "claw-agent-gcp-cost" {
		t.Errorf("SA = %s, want claw-agent-gcp-cost", pod.ServiceAccountName)
	}
	if pod.RestartPolicy != "Never" {
		t.Errorf("restartPolicy = %s, want Never", pod.RestartPolicy)
	}
	if len(pod.Containers) != 1 || pod.Containers[0].Image != "claw-runner:dev" {
		t.Fatalf("container image wrong: %+v", pod.Containers)
	}
	env := map[string]string{}
	for _, e := range pod.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["CLAW_RUN_ID"] != "run-abc" || env["CLAW_INPUT"] != "why did cost spike?" {
		t.Errorf("env = %v", env)
	}
	if env["CLAW_SYSTEM_PROMPT"] != "You are a cost bot." {
		t.Errorf("CLAW_SYSTEM_PROMPT = %q", env["CLAW_SYSTEM_PROMPT"])
	}
	if env["CLAW_MODEL"] != "claude-sonnet-5" {
		t.Errorf("CLAW_MODEL = %q, want claude-sonnet-5", env["CLAW_MODEL"])
	}
	if env["CLAW_IDLE_TIMEOUT"] != "10m" || env["CLAW_SESSION_ID"] != "1782140687.401159" {
		t.Errorf("idle/session env = %q / %q", env["CLAW_IDLE_TIMEOUT"], env["CLAW_SESSION_ID"])
	}
	// The label is the derived (hashed) form; the RAW id stays in CLAW_SESSION_ID
	// (checked above). Assert against SessionLabel so create + engine lookup agree.
	if got, want := job.Labels["claw.run/session"], SessionLabel("1782140687.401159"); got != want {
		t.Errorf("session label = %q, want %q", got, want)
	}
	var hasKey bool
	for _, e := range pod.Containers[0].Env {
		if e.Name == "ANTHROPIC_API_KEY" && e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			hasKey = e.ValueFrom.SecretKeyRef.Name == "claw-anthropic-key"
		}
	}
	if !hasKey {
		t.Error("expected ANTHROPIC_API_KEY from secret claw-anthropic-key")
	}
	if env["CLAW_CONTROLLER_URL"] == "" {
		t.Error("CLAW_CONTROLLER_URL not set")
	}
	// Security baseline: non-root, no privilege escalation, all caps dropped. The
	// rootfs is writable (so the agent can install tooling at runtime) — the pod
	// sandbox is the boundary, not a read-only fs.
	sc := pod.Containers[0].SecurityContext
	if sc == nil {
		t.Fatal("expected a container SecurityContext")
	}
	if sc.ReadOnlyRootFilesystem == nil || *sc.ReadOnlyRootFilesystem {
		t.Error("expected readOnlyRootFilesystem=false (writable rootfs for runtime installs)")
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Error("expected allowPrivilegeEscalation=false")
	}
	if sc.Capabilities == nil || len(sc.Capabilities.Drop) == 0 || sc.Capabilities.Drop[0] != "ALL" {
		t.Error("expected all capabilities dropped")
	}
	// Pod-level: non-root with an explicit uid + matching FSGroup so EmptyDir
	// volumes (incl. the tmpfs secrets dir) are writable by the agent user.
	psc := pod.SecurityContext
	if psc == nil || psc.RunAsNonRoot == nil || !*psc.RunAsNonRoot {
		t.Error("expected runAsNonRoot=true")
	}
	if psc == nil || psc.RunAsUser == nil || *psc.RunAsUser != 65532 {
		t.Error("expected runAsUser=65532")
	}
	if psc == nil || psc.FSGroup == nil || *psc.FSGroup != 65532 {
		t.Error("expected fsGroup=65532 so the secrets volume is writable")
	}
}

func TestApplyTaskMode(t *testing.T) {
	run := store.Run{ID: "run-task", AgentName: "mapper", AgentNamespace: "claw-agents"}
	job := BuildRunJob(run, "img", "http://c", "do the item", "", "", "", "")
	ApplyTaskMode(job, "streams", 40*time.Minute)
	env := map[string]string{}
	for _, e := range job.Spec.Template.Spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["CLAW_TRIGGER"] != "streams" || env["CLAW_TURN_TIMEOUT"] != "40m0s" {
		t.Fatalf("task env = %v", env)
	}
	if got := *job.Spec.ActiveDeadlineSeconds; got != int64(45*60) {
		t.Fatalf("deadline = %d, want budget + 5m headroom", got)
	}
	// A short budget never LOWERS the default hard ceiling.
	job2 := BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	ApplyTaskMode(job2, "streams", time.Minute)
	if got := *job2.Spec.ActiveDeadlineSeconds; got != 1800 {
		t.Fatalf("deadline = %d, want the 1800s default kept", got)
	}
}

func TestApplyTurnTimeout(t *testing.T) {
	run := store.Run{ID: "run-tt", AgentName: "triage", AgentNamespace: "claw-agents"}
	turnEnv := func(job *batchv1.Job) []string {
		var out []string
		for _, e := range job.Spec.Template.Spec.Containers[0].Env {
			if e.Name == "CLAW_TURN_TIMEOUT" {
				out = append(out, e.Value)
			}
		}
		return out
	}

	// Unset → no env (the runner keeps its default) and the 30m ceiling stays.
	job := BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	ApplyTurnTimeout(job, 0)
	if got := turnEnv(job); len(got) != 0 || *job.Spec.ActiveDeadlineSeconds != 1800 {
		t.Fatalf("unset: env=%v deadline=%d, want none and 1800", got, *job.Spec.ActiveDeadlineSeconds)
	}

	// A short budget sets the env and leaves the larger ceiling alone.
	ApplyTurnTimeout(job, 20*time.Minute)
	if got := turnEnv(job); len(got) != 1 || got[0] != "20m0s" || *job.Spec.ActiveDeadlineSeconds != 1800 {
		t.Fatalf("20m: env=%v deadline=%d, want [20m0s] and 1800", got, *job.Spec.ActiveDeadlineSeconds)
	}

	// A budget longer than the ceiling raises it: the pod must outlive the turn.
	ApplyTurnTimeout(job, 45*time.Minute)
	if got := turnEnv(job); len(got) != 1 || got[0] != "45m0s" || *job.Spec.ActiveDeadlineSeconds != 3000 {
		t.Fatalf("45m: env=%v deadline=%d, want one entry [45m0s] and 3000", got, *job.Spec.ActiveDeadlineSeconds)
	}

	// A Streams task's budget replaces the agent's; it does not add a second entry.
	ApplyTaskMode(job, "streams", 10*time.Minute)
	if got := turnEnv(job); len(got) != 1 || got[0] != "10m0s" || *job.Spec.ActiveDeadlineSeconds != 3000 {
		t.Fatalf("task: env=%v deadline=%d, want one entry [10m0s] and the ceiling kept", got, *job.Spec.ActiveDeadlineSeconds)
	}
}

func TestApplyAgentOverrides(t *testing.T) {
	run := store.Run{ID: "run-code", AgentName: "coder", AgentNamespace: "claw-agents"}
	qty := func(l corev1.ResourceList, n corev1.ResourceName) string { q := l[n]; return q.String() }

	// Unset → the defaults are untouched.
	job := BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	ApplyAgentOverrides(job, nil, "")
	res := job.Spec.Template.Spec.Containers[0].Resources
	if qty(res.Limits, corev1.ResourceMemory) != "256Mi" || *job.Spec.ActiveDeadlineSeconds != 1800 {
		t.Fatalf("defaults changed: limits=%v deadline=%d", res.Limits, *job.Spec.ActiveDeadlineSeconds)
	}

	// Explicit sizing + a longer session ceiling.
	job = BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	ApplyAgentOverrides(job, &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: mustQty("500m"), corev1.ResourceMemory: mustQty("1Gi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: mustQty("2"), corev1.ResourceMemory: mustQty("4Gi")},
	}, "2h")
	res = job.Spec.Template.Spec.Containers[0].Resources
	if qty(res.Requests, corev1.ResourceMemory) != "1Gi" || qty(res.Limits, corev1.ResourceMemory) != "4Gi" ||
		qty(res.Requests, corev1.ResourceCPU) != "500m" || qty(res.Limits, corev1.ResourceCPU) != "2" {
		t.Fatalf("resources = %+v", res)
	}
	if got := *job.Spec.ActiveDeadlineSeconds; got != 7200 {
		t.Fatalf("deadline = %d, want 7200", got)
	}
	// Task mode still only raises: a 40m budget must not shrink a 2h ceiling.
	ApplyTaskMode(job, "streams", 40*time.Minute)
	if got := *job.Spec.ActiveDeadlineSeconds; got != 7200 {
		t.Fatalf("deadline after task mode = %d, want 7200 kept", got)
	}

	// One-sided values never produce request > limit (the apiserver would reject
	// the pod and the engine would retry the Job forever).
	job = BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	ApplyAgentOverrides(job, &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: mustQty("2")},       // over the 500m default limit
		Limits:   corev1.ResourceList{corev1.ResourceMemory: mustQty("64Mi")}, // under the 128Mi default request
	}, "not-a-duration")
	res = job.Spec.Template.Spec.Containers[0].Resources
	if qty(res.Limits, corev1.ResourceCPU) != "2" {
		t.Errorf("cpu limit = %s, want lifted to the 2-core request", qty(res.Limits, corev1.ResourceCPU))
	}
	if qty(res.Requests, corev1.ResourceMemory) != "64Mi" {
		t.Errorf("memory request = %s, want pulled down to the 64Mi limit", qty(res.Requests, corev1.ResourceMemory))
	}
	if got := *job.Spec.ActiveDeadlineSeconds; got != 1800 {
		t.Errorf("deadline = %d, want the default kept for an unparseable duration", got)
	}
}

// The coding base image gets room for Claude Code + builds by default; the
// agent's own annotations still win; every other image keeps the small default.
func TestBaseImageDefaults(t *testing.T) {
	run := store.Run{ID: "run-code", AgentName: "coder", AgentNamespace: "claw-agents"}
	qty := func(l corev1.ResourceList, n corev1.ResourceName) string { q := l[n]; return q.String() }

	for _, ref := range []string{"", "gcloud", "aws", "azure", "my-coding"} {
		if res, max := BaseImageDefaults(ref); res != nil || max != "" {
			t.Errorf("BaseImageDefaults(%q) = %v, %q — only the coding image has defaults", ref, res, max)
		}
	}

	job := BuildRunJob(run, "img", "http://c", "x", "", "", "", "")
	res, max := BaseImageDefaults("coding")
	ApplyAgentOverrides(job, res, max)
	got := job.Spec.Template.Spec.Containers[0].Resources
	if qty(got.Requests, corev1.ResourceMemory) != "1Gi" || qty(got.Limits, corev1.ResourceMemory) != "4Gi" ||
		qty(got.Requests, corev1.ResourceCPU) != "500m" || qty(got.Limits, corev1.ResourceCPU) != "2" {
		t.Errorf("coding sizing = %v", got)
	}
	if *job.Spec.ActiveDeadlineSeconds != 7200 {
		t.Errorf("coding session ceiling = %ds, want 7200", *job.Spec.ActiveDeadlineSeconds)
	}

	// An agent annotation layers over the image default (here: more memory, a
	// shorter ceiling) without disturbing what it didn't mention.
	ApplyAgentOverrides(job, &corev1.ResourceRequirements{
		Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("8Gi")},
	}, "45m")
	got = job.Spec.Template.Spec.Containers[0].Resources
	if qty(got.Limits, corev1.ResourceMemory) != "8Gi" || qty(got.Requests, corev1.ResourceMemory) != "1Gi" || qty(got.Limits, corev1.ResourceCPU) != "2" {
		t.Errorf("annotation over image default = %v", got)
	}
	if *job.Spec.ActiveDeadlineSeconds != 2700 {
		t.Errorf("annotated session ceiling = %ds, want 2700", *job.Spec.ActiveDeadlineSeconds)
	}
}
