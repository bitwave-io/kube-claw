// Package workloads builds the Kubernetes objects that execute agent runs.
//
// Phase 5 (demo slice): a one-shot Job runs the generic claw-runner, which posts
// a response back to the controller. The full path (agent image + claw-bootstrap
// + /login + secret materialization) layers on top in later work — this proves
// the trigger→pod→response loop without secrets.
package workloads

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/traego/kube-claw/internal/store"
)

func mustQty(s string) resource.Quantity { return resource.MustParse(s) }

// RunJobName is the deterministic Job name for a run (idempotent creation).
func RunJobName(run store.Run) string { return run.ID }

// BuildRunJob builds the one-shot Job for a run. It runs as the agent's
// ServiceAccount (claw-agent-<name>) with a locked-down pod security context.
func BuildRunJob(run store.Run, runnerImage, controllerURL, inputText, systemPrompt, model, anthropicSecret, idleTimeout string) *batchv1.Job {
	if idleTimeout == "" {
		idleTimeout = "5m"
	}
	env := []corev1.EnvVar{
		{Name: "CLAW_RUN_ID", Value: run.ID},
		{Name: "CLAW_AGENT_NAME", Value: run.AgentName},
		{Name: "CLAW_AGENT_NAMESPACE", Value: run.AgentNamespace},
		{Name: "CLAW_SESSION_ID", Value: run.SessionID},
		{Name: "CLAW_CONTROLLER_URL", Value: controllerURL},
		{Name: "CLAW_INPUT", Value: inputText},
		{Name: "CLAW_SYSTEM_PROMPT", Value: systemPrompt},
		// Per-agent model override for the runner's agent loop ("" = runner default).
		{Name: "CLAW_MODEL", Value: model},
		// Warm-session idle timeout: the pod waits this long for a follow-up turn
		// after answering, resetting on each new turn, before scaling to zero.
		{Name: "CLAW_IDLE_TIMEOUT", Value: idleTimeout},
		{Name: "CLAW_SECRETS_DIR", Value: "/var/run/claw/secrets"},
		{Name: "CLAW_SA_TOKEN_FILE", Value: "/var/run/claw/sa-token/token"},
		{Name: "HOME", Value: "/workspace"},
	}
	// Anthropic key is platform infrastructure injected into every run pod (not a
	// PAM secret). Optional so the Job still runs where the key isn't installed.
	if anthropicSecret != "" {
		env = append(env, corev1.EnvVar{Name: "ANTHROPIC_API_KEY", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: anthropicSecret},
				Key:                  "api-key", Optional: ptr(true),
			},
		}})
	}
	return buildJob(run, runnerImage, env)
}

// ApplyTaskMode configures a Job for an autonomous queue task (DESIGN.md §25):
// the runner is told its trigger (it swaps the Slack chat persona for a task
// persona with a submit_result tool), its turn budget, and the Job's hard
// deadline is raised to cover that budget plus startup/settle headroom.
func ApplyTaskMode(job *batchv1.Job, trigger string, turnTimeout time.Duration) {
	if turnTimeout <= 0 {
		turnTimeout = 25 * time.Minute
	}
	c := &job.Spec.Template.Spec.Containers[0]
	c.Env = append(c.Env, corev1.EnvVar{Name: "CLAW_TRIGGER", Value: trigger})
	ApplyTurnTimeout(job, turnTimeout)
}

// ApplyTurnTimeout sets the runner's time budget for one turn
// (CLAW_TURN_TIMEOUT, which overrides the image's own value) and raises the
// Job's hard deadline to cover it plus startup/settle headroom, so the pod is
// not killed in the middle of a turn it was allowed to take. It never lowers
// the deadline. No-op for d <= 0: the runner keeps its default (8m, or what the
// image sets). Call it AFTER ApplyAgentOverrides, which sets the deadline
// outright.
func ApplyTurnTimeout(job *batchv1.Job, d time.Duration) {
	if d <= 0 {
		return
	}
	c := &job.Spec.Template.Spec.Containers[0]
	set := false
	for i := range c.Env {
		if c.Env[i].Name == "CLAW_TURN_TIMEOUT" {
			c.Env[i].Value, set = d.String(), true
		}
	}
	if !set {
		c.Env = append(c.Env, corev1.EnvVar{Name: "CLAW_TURN_TIMEOUT", Value: d.String()})
	}
	deadline := int64((d + 5*time.Minute) / time.Second)
	if job.Spec.ActiveDeadlineSeconds == nil || *job.Spec.ActiveDeadlineSeconds < deadline {
		job.Spec.ActiveDeadlineSeconds = &deadline
	}
}

// BaseImageDefaults returns the pod sizing and session ceiling a seeded base
// image needs when they differ from the small defaults below (nil and "" for
// every image that fits them).
//
// The "coding" image runs Claude Code plus the project's own builds and tests:
// that does not fit in 256Mi, and a change is rarely done in the default 30
// minutes. Keying this on the base image — rather than stamping it on the
// seeded agent — means any agent pointed at that image works, and the numbers
// can change in a release (seeded agents are create-only and never updated).
// An agent on a custom image built FROM it sets the claw.run/* annotations.
func BaseImageDefaults(baseImageRef string) (*corev1.ResourceRequirements, string) {
	if baseImageRef != "coding" {
		return nil, ""
	}
	return &corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m"), corev1.ResourceMemory: resource.MustParse("1Gi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2"), corev1.ResourceMemory: resource.MustParse("4Gi")},
	}, "2h"
}

// ApplyAgentOverrides applies optional pod sizing to a run Job: a CPU/memory
// override and a session ceiling (the pod's hard lifetime limit). It is called
// with the base image's defaults (BaseImageDefaults) and then with the agent's
// own claw.run/* annotations, so the agent's values win. No-ops when unset, so
// agents that set neither keep the small defaults below. Call it BEFORE
// ApplyTaskMode — task mode only ever raises the deadline, so a queue task's
// budget still wins.
func ApplyAgentOverrides(job *batchv1.Job, res *corev1.ResourceRequirements, maxSession string) {
	if res != nil {
		c := &job.Spec.Template.Spec.Containers[0]
		c.Resources = mergeResources(c.Resources, *res)
	}
	if d, err := time.ParseDuration(maxSession); err == nil && d >= time.Minute {
		deadline := int64(d / time.Second)
		job.Spec.ActiveDeadlineSeconds = &deadline
	}
}

// mergeResources layers an agent's explicit requests/limits over the defaults,
// per resource. A value set on only one side can cross the default on the
// other (limits.memory=64Mi under the 128Mi default request, or requests.cpu=2
// over the 500m default limit) — the apiserver rejects a pod whose request
// exceeds its limit, and a rejected Job would be retried forever. So the side
// the agent did NOT set follows the side it did.
func mergeResources(def, over corev1.ResourceRequirements) corev1.ResourceRequirements {
	out := corev1.ResourceRequirements{Requests: corev1.ResourceList{}, Limits: corev1.ResourceList{}}
	for k, v := range def.Requests {
		out.Requests[k] = v
	}
	for k, v := range def.Limits {
		out.Limits[k] = v
	}
	for k, v := range over.Requests {
		out.Requests[k] = v
	}
	for k, v := range over.Limits {
		out.Limits[k] = v
	}
	for name, req := range out.Requests {
		lim, ok := out.Limits[name]
		if !ok || req.Cmp(lim) <= 0 {
			continue
		}
		if _, limitSet := over.Limits[name]; limitSet {
			out.Requests[name] = lim // explicit limit wins; pull the request down to it
		} else {
			out.Limits[name] = req // only the request was set; lift the default limit
		}
	}
	return out
}

func buildJob(run store.Run, runnerImage string, env []corev1.EnvVar) *batchv1.Job {
	backoff := int32(1)
	ttl := int32(600)
	// Max session lifetime cap (the runner's idle timeout is the real control;
	// this is a hard ceiling so a wedged pod can't live forever).
	deadline := int64(1800)
	labels := map[string]string{
		"app.kubernetes.io/managed-by": "kube-claw",
		"claw.run/agent":               run.AgentName,
		"claw.run/run-id":              run.ID,
	}
	// Session label lets the engine find the warm pod for a Slack thread and
	// avoid launching a second one for follow-up turns.
	if run.SessionID != "" {
		labels["claw.run/session"] = SessionLabel(run.SessionID)
	}
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      RunJobName(run),
			Namespace: run.AgentNamespace,
			Labels:    labels,
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoff,
			TTLSecondsAfterFinished: &ttl,
			ActiveDeadlineSeconds:   &deadline,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: "claw-agent-" + run.AgentName,
					// Disable the default full-privilege SA token automount (review
					// Finding #12). The pod still gets the explicit, audience-scoped
					// controller token via the projected volume below; this only
					// suppresses the ambient kube-apiserver token the agent code
					// would otherwise find at the default mount path.
					AutomountServiceAccountToken: ptr(false),
					RestartPolicy:                corev1.RestartPolicyNever,
					// Run as the non-root agent user (uid 65532). FSGroup makes the
					// EmptyDir volumes (incl. the tmpfs secrets dir) group-owned by
					// that user so the runner can write materialized secrets into
					// them — without it, the volumes are root-owned and the non-root
					// process gets "permission denied" writing a fetched secret.
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr(true),
						RunAsUser:      ptr(int64(65532)),
						RunAsGroup:     ptr(int64(65532)),
						FSGroup:        ptr(int64(65532)),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{{
						Name:  "agent",
						Image: runnerImage,
						// bootstrap performs /login + materialize, then execs the runner.
						Command: []string{"/claw/bootstrap", "/claw/runner"},
						Env:     env,
						// The pod is the security boundary (non-root, dropped caps,
						// seccomp, NetworkPolicy, ephemeral). The rootfs is writable so
						// the agent's bash tool can install tooling into its home at
						// runtime (pip --user, ~/.local/bin, …); apt still needs root
						// and is unavailable.
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: ptr(false),
							ReadOnlyRootFilesystem:   ptr(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
						},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    mustQty("100m"),
								corev1.ResourceMemory: mustQty("128Mi"),
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    mustQty("500m"),
								corev1.ResourceMemory: mustQty("256Mi"),
							},
						},
						VolumeMounts: []corev1.VolumeMount{
							{Name: "claw-secrets", MountPath: "/var/run/claw/secrets"},
							{Name: "sa-token", MountPath: "/var/run/claw/sa-token", ReadOnly: true},
							{Name: "workspace", MountPath: "/workspace"},
							{Name: "tmp", MountPath: "/tmp"},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "claw-secrets", VolumeSource: corev1.VolumeSource{
							EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory},
						}},
						{Name: "workspace", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
						{Name: "sa-token", VolumeSource: corev1.VolumeSource{
							Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{
								ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
									Audience:          "claw-controller",
									ExpirationSeconds: ptr(int64(3600)),
									Path:              "token",
								},
							}}},
						}},
					},
				},
			},
		},
	}
}

func ptr[T any](v T) *T { return &v }

// SessionLabel turns an arbitrary session id into a valid, collision-resistant
// k8s label value. A raw id can contain characters invalid in a label (connector
// session keys are "connectorID:sessionID" — the colon is illegal) and can
// exceed 63 chars, where naive truncation would collide two distinct sessions
// sharing a long prefix. So the label is a fixed-length base32(SHA-256) digest,
// prefixed "s-" so it always begins with an alphanumeric and reads as a claw
// session label. Deterministic: the Job builder and the engine's lookup both go
// through here, so they always agree (review Finding #7). The raw id stays in the
// DB/env; only this derived form is a label.
func SessionLabel(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	// 26 base32 chars ≈ 130 bits — well under the 63-char cap, no truncation.
	return "s-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16]))
}
