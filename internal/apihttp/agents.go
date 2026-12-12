package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
)

// createAgentReq is the friendly agent-registration shape. The handler builds
// the Agent CRD from it so callers never hand-write YAML.
type createAgentReq struct {
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	BaseImageRef string `json:"baseImageRef"`
	Image        string `json:"image"`
	SystemPrompt string `json:"systemPrompt"`
	Model        string `json:"model"` // optional Anthropic model override for the agent loop
	IdleTimeout  string `json:"idleTimeout"`
	Secrets      []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Env  string `json:"env"`
	} `json:"secrets"`
}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	var req createAgentReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Namespace == "" {
		req.Namespace = "claw-agents"
	}
	if req.BaseImageRef == "" && req.Image == "" {
		writeErr(w, http.StatusBadRequest, "baseImageRef or image is required")
		return
	}

	agent := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: req.Name, Namespace: req.Namespace},
		Spec: clawv1alpha1.AgentSpec{
			BaseImageRef: req.BaseImageRef,
			Image:        req.Image,
			Runtime:      clawv1alpha1.RuntimeSpec{Mode: "scaleToZeroSession", IdleTimeout: orDefault(req.IdleTimeout, "15m")},
		},
	}
	if req.SystemPrompt != "" || req.Model != "" {
		agent.Spec.Model = &clawv1alpha1.ModelSpec{SystemPrompt: req.SystemPrompt, Model: req.Model}
	}
	for _, sec := range req.Secrets {
		d := clawv1alpha1.DeliverySpec{Type: "file", Path: sec.Path, Mode: "0400"}
		if sec.Env != "" && sec.Path != "" {
			d.Env = map[string]string{sec.Env: sec.Path}
		}
		agent.Spec.Secrets = append(agent.Spec.Secrets, clawv1alpha1.SecretRef{Name: sec.Name, Delivery: d})
	}

	if err := s.K8s.Create(r.Context(), agent); apierrors.IsAlreadyExists(err) {
		writeErr(w, http.StatusConflict, "agent already exists")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.syncStreamsAgents()
	writeJSON(w, http.StatusCreated, map[string]string{"name": req.Name, "namespace": req.Namespace, "status": "created"})
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// apiSetAgentEnabled enables or disables an agent (`claw agents enable|disable`).
// Body: {"enabled": bool}.
func (s *Server) apiSetAgentEnabled(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, `body must be {"enabled": true|false}`)
		return
	}
	ns, name := r.PathValue("ns"), r.PathValue("name")
	var a clawv1alpha1.Agent
	if err := s.K8s.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &a); apierrors.IsNotFound(err) {
		writeErr(w, http.StatusNotFound, "agent "+ns+"/"+name+" not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.setAgentEnabled(r.Context(), &a, *in.Enabled, streamsActor(r)); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errDefaultAgent) {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespace": ns, "name": name, "disabled": !*in.Enabled})
}

// errDefaultAgent refuses disabling the agent Slack falls back to.
var errDefaultAgent = errors.New("can't disable the default agent")

// setAgentEnabled sets or clears an agent's disabled annotation and audits the
// change. Callers authorize first. A merge patch (not an Update) so a status
// write by the reconciler between our Get and this call can't conflict it.
func (s *Server) setAgentEnabled(ctx context.Context, a *clawv1alpha1.Agent, enabled bool, actor string) error {
	if a.IsDisabled() == !enabled {
		return nil // already in that state
	}
	if !enabled && s.DefaultAgent != "" && a.Namespace == agentsNS && a.Name == s.DefaultAgent {
		return fmt.Errorf("%w: %s is where Slack sends onboarded channels and DMs no other agent fits", errDefaultAgent, a.Name)
	}
	base := a.DeepCopy()
	a.SetDisabled(!enabled)
	if err := s.K8s.Patch(ctx, a, client.MergeFrom(base)); err != nil {
		return err
	}
	s.syncStreamsAgents() // Streams learns of the disable (suspended) at once
	event := "agent.enabled"
	if !enabled {
		event = "agent.disabled"
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: event, Actor: actor,
			Detail: map[string]any{"agent": a.Namespace + "/" + a.Name}})
	})
	return nil
}

// agentDisabled reports whether an agent exists and is disabled. Lookup errors
// read as "not disabled": callers fall through to their usual handling.
func (s *Server) agentDisabled(ctx context.Context, ns, name string) bool {
	if s.Reader == nil {
		return false
	}
	var a clawv1alpha1.Agent
	return s.Reader.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &a) == nil && a.IsDisabled()
}
