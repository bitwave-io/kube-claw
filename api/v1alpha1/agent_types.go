package v1alpha1

import (
	"encoding/json"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AgentSpec is the desired state of an Agent.
//
// The Agent is the only kube-claw CRD: base image, storage, and secret refs are
// inline fields here rather than separate CRDs (DESIGN.md §6).
type AgentSpec struct {
	// DisplayName is a human-friendly label shown in status and Slack.
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// Image is the agent runtime image. When set it MUST be pinned to a digest
	// (contains "@sha256:") so secret grants bind to immutable code — a tag is
	// rejected at apply time. Optional when BaseImageRef is used instead
	// (DESIGN.md §6, §9, §23).
	// +optional
	// +kubebuilder:validation:XValidation:rule="self == '' || self.contains('@sha256:')",message="image must be empty or pinned to a digest (@sha256:)"
	Image string `json:"image,omitempty"`

	// BaseImageRef names a registered base image (BaseImage registry) the
	// controller resolves to a concrete image. Takes precedence over Image.
	// +optional
	BaseImageRef string `json:"baseImageRef,omitempty"`

	// Runtime controls scale-to-zero session behavior.
	// +optional
	Runtime RuntimeSpec `json:"runtime,omitempty"`

	// Storage declares workspace/memory/cache volumes (inline; no StorageProfile CRD).
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`

	// Secrets are the secret references and delivery specs this agent may request.
	// Values never live here — only names + delivery (DESIGN.md §6, §8).
	// +optional
	Secrets []SecretRef `json:"secrets,omitempty"`

	// Model configures the LLM provider and system prompt.
	// +optional
	Model *ModelSpec `json:"model,omitempty"`

	// Network restricts agent pod egress.
	// +optional
	Network NetworkSpec `json:"network,omitempty"`

	// Command overrides the pod entrypoint. Defaults to the bootstrap+runner
	// contract (DESIGN.md §11).
	// +optional
	Command []string `json:"command,omitempty"`
}

// RuntimeSpec controls the agent runtime mode and idle behavior.
type RuntimeSpec struct {
	// Mode is the runtime mode. Only scaleToZeroSession is supported in v0.
	// +kubebuilder:validation:Enum=scaleToZeroSession
	// +kubebuilder:default=scaleToZeroSession
	// +optional
	Mode string `json:"mode,omitempty"`

	// IdleTimeout is how long a session pod stays warm before scaling to zero.
	// +kubebuilder:default="15m"
	// +optional
	IdleTimeout string `json:"idleTimeout,omitempty"`

	// ColdStartReply is the message posted to Slack while a sleeping agent wakes.
	// +optional
	ColdStartReply string `json:"coldStartReply,omitempty"`
}

// StorageSpec declares the agent's persistent and ephemeral volumes.
type StorageSpec struct {
	// +optional
	Workspace *VolumeSpec `json:"workspace,omitempty"`
	// +optional
	Memory *VolumeSpec `json:"memory,omitempty"`
	// +optional
	Cache *VolumeSpec `json:"cache,omitempty"`
}

// VolumeSpec is one mounted volume.
type VolumeSpec struct {
	// Type is "pvc" (default) or "emptyDir".
	// +kubebuilder:validation:Enum=pvc;emptyDir
	// +kubebuilder:default=pvc
	// +optional
	Type string `json:"type,omitempty"`

	// Size is the requested size for pvc volumes (e.g. "10Gi").
	// +optional
	Size string `json:"size,omitempty"`

	// MountPath is where the volume is mounted in the agent pod.
	MountPath string `json:"mountPath"`
}

// SecretRef names a secret this agent may request, with its delivery spec.
type SecretRef struct {
	// Name is the kube-claw secret name (metadata in the store, value encrypted).
	Name string `json:"name"`

	// Delivery is how the secret is materialized into the pod. Defined ONCE here;
	// grants store only a content hash of it (DESIGN.md §6 DRY note).
	Delivery DeliverySpec `json:"delivery"`
}

// DeliverySpec is how a secret reaches the agent pod.
type DeliverySpec struct {
	// Type is the delivery mechanism. Only "file" (tmpfs) is supported in v0.
	// +kubebuilder:validation:Enum=file
	// +kubebuilder:default=file
	// +optional
	Type string `json:"type,omitempty"`

	// Path is the in-pod tmpfs path the secret file is written to.
	Path string `json:"path"`

	// Mode is the file mode (octal string).
	// +kubebuilder:default="0400"
	// +optional
	Mode string `json:"mode,omitempty"`

	// Env are environment variables the bootstrap sets pointing at the secret.
	// +optional
	Env map[string]string `json:"env,omitempty"`
}

// ModelSpec configures the LLM the agent runner uses.
type ModelSpec struct {
	// +optional
	ProviderRef string `json:"providerRef,omitempty"`
	// Model overrides the Anthropic model the runner's agent loop uses
	// (e.g. "claude-sonnet-5" for cheaper routine agents). Empty → the
	// runner's default (Opus).
	// +optional
	Model string `json:"model,omitempty"`
	// +optional
	SystemPrompt string `json:"systemPrompt,omitempty"`
}

// NetworkSpec restricts agent egress.
type NetworkSpec struct {
	// +optional
	EgressAllowHosts []string `json:"egressAllowHosts,omitempty"`
}

// AgentStatus is the observed state of an Agent.
type AgentStatus struct {
	// Phase is the high-level lifecycle phase.
	// +kubebuilder:validation:Enum=Sleeping;Waking;Running;Blocked;Failed
	// +optional
	Phase string `json:"phase,omitempty"`

	// SelectedImageDigest is the resolved, digest-pinned image in use.
	// +optional
	SelectedImageDigest string `json:"selectedImageDigest,omitempty"`

	// AgentSpecHash binds grants to the current spec (re-approve on change).
	// +optional
	AgentSpecHash string `json:"agentSpecHash,omitempty"`

	// Conditions follow the standard Kubernetes condition convention.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ag
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Image",type=string,JSONPath=`.status.selectedImageDigest`

// Agent is the single user-facing kube-claw runtime resource.
type Agent struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentSpec   `json:"spec,omitempty"`
	Status AgentStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AgentList contains a list of Agent.
type AgentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Agent `json:"items"`
}

// AnnotationDisabled marks an Agent disabled when set to "true". A disabled
// agent keeps its configuration, workflows, grants and history but takes no new
// runs: the Slack router stops offering it, the run engine fails runs queued
// for it, warm sessions stop claiming turns, and Streams bindings stop claiming
// work. Runs already in flight finish.
//
// It is an annotation rather than a spec field on purpose: toggling it must not
// change the spec hash secret grants are bound to (re-enabling shouldn't force
// re-approval), and it needs no CRD upgrade — Helm never upgrades CRDs, so a new
// spec field would be silently pruned on installs that only self-update.
const AnnotationDisabled = "claw.run/disabled"

// AnnotationCreatedBy records the console principal that created an Agent (the
// account name, or the lowercased email for SSO). It decides who may change the
// agent, and it is the only identity that may set — or trigger runs that use —
// the agent's private secrets (DESIGN.md §29).
const AnnotationCreatedBy = "claw.run/created-by"

// IsDisabled reports whether the agent is disabled (see AnnotationDisabled).
func (a *Agent) IsDisabled() bool {
	return a.Annotations[AnnotationDisabled] == "true"
}

// SetDisabled sets or clears AnnotationDisabled.
func (a *Agent) SetDisabled(disabled bool) {
	if !disabled {
		delete(a.Annotations, AnnotationDisabled)
		return
	}
	if a.Annotations == nil {
		a.Annotations = map[string]string{}
	}
	a.Annotations[AnnotationDisabled] = "true"
}

// AnnotationResources overrides the run pod's CPU/memory requests and limits.
// Its value is a JSON core/v1 ResourceRequirements, e.g.
//
//	claw.run/resources: '{"requests":{"cpu":"500m","memory":"1Gi"},"limits":{"cpu":"2","memory":"4Gi"}}'
//
// Values given here are layered per resource over the agent's defaults: the
// small sizing meant for the built-in tool loop (100m/128Mi requests, 500m/256Mi
// limits), or what its base image asks for — the "coding" base image runs
// Claude Code plus builds and tests and defaults to 500m/1Gi requests, 2/4Gi
// limits (workloads.BaseImageDefaults).
//
// AnnotationMaxSessionDuration raises (or lowers) the hard ceiling on one
// session pod's lifetime: a Go duration such as "2h". The idle timeout is the
// normal control; this only stops a wedged pod living forever. Unset → 30m
// (2h on the "coding" base image).
//
// AnnotationTurnTimeout sets how long the agent may work on ONE message before
// it is stopped with "that took too long": a Go duration such as "20m". Unset →
// the runner's default (8m; 20m in the "coding" base image). A log search or a
// build regularly needs more than 8 minutes, and a turn that is cut off loses
// the work it had not yet reported. The session ceiling is raised to cover it.
//
// All three are annotations for the reasons AnnotationDisabled is: pod sizing
// must not change the spec hash secret grants are bound to, and a new spec field
// would be silently pruned on installs that self-update without a CRD upgrade.
const (
	AnnotationResources          = "claw.run/resources"
	AnnotationMaxSessionDuration = "claw.run/max-session-duration"
	AnnotationTurnTimeout        = "claw.run/turn-timeout"
)

// MaxTurnTimeout bounds AnnotationTurnTimeout: a turn is one model
// conversation holding one pod, so a typo ("200h") must not pin a pod for days.
const MaxTurnTimeout = 2 * time.Hour

// Resources returns the agent's pod sizing override, or nil when none is set.
// A malformed annotation returns an error (and nil) so the caller can log it
// and launch with the defaults rather than fail the run.
func (a *Agent) Resources() (*corev1.ResourceRequirements, error) {
	raw := a.Annotations[AnnotationResources]
	if raw == "" {
		return nil, nil
	}
	var res corev1.ResourceRequirements
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return nil, fmt.Errorf("annotation %s: %w", AnnotationResources, err)
	}
	return &res, nil
}

// SetResources stores a pod sizing override in AnnotationResources.
func (a *Agent) SetResources(res corev1.ResourceRequirements) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	if a.Annotations == nil {
		a.Annotations = map[string]string{}
	}
	a.Annotations[AnnotationResources] = string(b)
	return nil
}

// MaxSessionDuration returns the raw AnnotationMaxSessionDuration value ("" when
// unset); the Job builder parses it.
func (a *Agent) MaxSessionDuration() string {
	return a.Annotations[AnnotationMaxSessionDuration]
}

// TurnTimeout returns the agent's per-message time budget from
// AnnotationTurnTimeout, or 0 when it is unset. A value that does not parse, is
// under a minute or is over MaxTurnTimeout returns an error (and 0) so the
// caller can log it and launch with the default rather than fail the run.
func (a *Agent) TurnTimeout() (time.Duration, error) {
	raw := a.Annotations[AnnotationTurnTimeout]
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("annotation %s: %w", AnnotationTurnTimeout, err)
	}
	if d < time.Minute || d > MaxTurnTimeout {
		return 0, fmt.Errorf("annotation %s: %s is outside 1m to %s", AnnotationTurnTimeout, raw, MaxTurnTimeout)
	}
	return d, nil
}

func init() {
	SchemeBuilder.Register(&Agent{}, &AgentList{})
}
