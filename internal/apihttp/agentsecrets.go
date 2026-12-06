package apihttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/store"
)

// Agent-private secrets in the console (DESIGN.md §29). Everything here is
// owner-only — the agent's creator, not "creator or admin": an admin who could
// set, see or re-point a private secret would be exactly the someone-else the
// feature exists to keep out.

// maxPrivateSecretBytes bounds one private secret value (a service-account
// key file is a few KiB).
const maxPrivateSecretBytes = 64 << 10

// privateSecretView is one private secret as its owner sees it. Never a value.
type privateSecretView struct {
	Name, Description, Path, UpdatedAt string
}

// isAgentOwner reports whether the requester created the agent. Unlike
// canManage, being an admin is not enough.
func isAgentOwner(r *http.Request, a *clawv1alpha1.Agent) bool {
	p := principal(r)
	return p != "" && agentsecrets.Owner(a) == p
}

// privateSecretState fills the builder's private-secret fields for an agent:
// the list for its owner, only a count for everyone else.
func (s *Server) privateSecretState(r *http.Request, a *clawv1alpha1.Agent, d *agentFormData) {
	d.IsOwner = isAgentOwner(r, a)
	d.PrivateOn = s.AgentSecrets != nil
	if s.AgentSecrets == nil {
		return
	}
	var rows []store.AgentSecret
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListAgentSecrets(a.Namespace, a.Name)
		rows = got
		return e
	})
	d.PrivateCount = len(rows)
	if len(rows) == 0 {
		return
	}
	d.PrivateLock = s.AgentSecrets.LockReason(r.Context(), a)
	if d.IsOwner {
		for _, row := range rows {
			d.Private = append(d.Private, privateSecretView{Name: row.Name, Description: row.Description,
				Path: agentsecrets.MountDir + row.Name, UpdatedAt: row.UpdatedAt})
		}
	}
}

// uiSetAgentSecret sets (or replaces) one of an agent's private secrets.
func (s *Server) uiSetAgentSecret(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPrivateSecretBytes+16<<10)
	_ = r.ParseForm()
	agent := r.FormValue("name")
	back := "/ui/agents/edit?name=" + agent + "#private-secrets"
	var a clawv1alpha1.Agent
	if s.AgentSecrets == nil || s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: agent}, &a) != nil {
		redirectError(w, r, "/ui/agents", "agent "+agent+" was not found")
		return
	}
	if !isAgentOwner(r, &a) {
		s.forbidden(w, r)
		return
	}
	name := strings.TrimSpace(r.FormValue("secretName"))
	// The value is used exactly as pasted except for the trailing newline a
	// paste or a textarea adds.
	value := strings.TrimRight(r.PostForm.Get("value"), "\r\n")
	switch {
	case !validSecretName(name):
		redirectError(w, r, back, "name the secret with letters, numbers, dashes, dots or underscores")
		return
	case value == "":
		redirectError(w, r, back, "paste the secret's value")
		return
	case len(value) > maxPrivateSecretBytes:
		redirectError(w, r, back, "that value is too large (64 KiB at most)")
		return
	}
	if err := s.privateSecretConflicts(r, &a); err != nil {
		redirectError(w, r, back, err.Error())
		return
	}
	err := s.AgentSecrets.Put(r.Context(), &a, principal(r), name, strings.TrimSpace(r.FormValue("description")), []byte(value))
	if err != nil {
		redirectError(w, r, back, err.Error())
		return
	}
	redirectNotice(w, r, back, "Saved private secret "+name+". Only this agent can use it, starting with its next run.")
}

// uiDeleteAgentSecret removes one of an agent's private secrets.
func (s *Server) uiDeleteAgentSecret(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	agent, name := r.FormValue("name"), r.FormValue("secretName")
	back := "/ui/agents/edit?name=" + agent + "#private-secrets"
	var a clawv1alpha1.Agent
	if s.AgentSecrets == nil || s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: agent}, &a) != nil {
		redirectError(w, r, "/ui/agents", "agent "+agent+" was not found")
		return
	}
	if !isAgentOwner(r, &a) {
		s.forbidden(w, r)
		return
	}
	if err := s.AgentSecrets.Delete(r.Context(), &a, principal(r), name); err != nil && !errors.Is(err, store.ErrNotFound) {
		redirectError(w, r, back, err.Error())
		return
	}
	redirectNotice(w, r, back, "Removed private secret "+name+".")
}

// privateSecretConflicts refuses a private secret on an agent that other
// people can already reach. The run engine would refuse those runs anyway;
// saying so up front beats workflows that silently start failing.
func (s *Server) privateSecretConflicts(r *http.Request, a *clawv1alpha1.Agent) error {
	if s.DefaultAgent != "" && a.Name == s.DefaultAgent {
		return fmt.Errorf("%s is the default agent — Slack sends it messages from anyone, so it can't hold a private secret", a.Name)
	}
	var slack, others int
	for _, wf := range workflowsFor(s.listWorkflows(r), a.Name) {
		switch {
		case wf.Kind == "slack":
			slack++
		case wf.Owner != "you":
			others++
		}
	}
	switch {
	case slack > 0:
		return fmt.Errorf("%s answers in %s — anyone there could ask it to reveal the secret. Delete that workflow first", a.Name, plural(slack, "Slack channel"))
	case others > 0:
		return fmt.Errorf("%s made by other people run %s. An agent with a private secret only runs from its creator's workflows — have those removed first", plural(others, "workflow"), a.Name)
	}
	return nil
}

// privateWorkflowCheck refuses wiring a workflow to an agent that holds a
// private secret unless the agent's creator is doing it, and never to Slack.
// The run engine enforces the same rule on every run; this is the up-front
// explanation.
func (s *Server) privateWorkflowCheck(r *http.Request, agent, kind string) error {
	if s.AgentSecrets == nil || s.AgentSecrets.Holders(r.Context(), agentsNS)[agent] == 0 {
		return nil
	}
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: agent}, &a); err != nil {
		return err
	}
	if !isAgentOwner(r, &a) {
		return fmt.Errorf("%s holds a private secret, so only its creator can connect it to a workflow", agent)
	}
	if kind == "slack" {
		return fmt.Errorf("%s holds a private secret, so it can't answer in Slack — anyone in the channel could ask it to reveal the secret. Use a schedule, a queue or a webhook", agent)
	}
	return nil
}

// privateVerdict judges a run of an agent that may hold private secrets
// (agentsecrets.Judge). An agent that can't be loaded is treated as holding
// none: the caller's own handling of a missing agent applies.
func (s *Server) privateVerdict(ctx context.Context, run store.Run) ([]store.AgentSecret, *clawv1alpha1.Agent, agentsecrets.Verdict, error) {
	if s.AgentSecrets == nil || s.Reader == nil {
		return nil, nil, agentsecrets.Verdict{}, nil
	}
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: run.AgentNamespace, Name: run.AgentName}, &a); err != nil {
		return nil, nil, agentsecrets.Verdict{}, nil
	}
	rows, v, err := s.AgentSecrets.Judge(ctx, &a, run)
	return rows, &a, v, err
}
