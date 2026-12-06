// Package agentsecrets implements agent-private secrets (DESIGN.md §29): a
// credential that belongs to exactly one agent and that nobody else — no other
// agent, no member, no admin — can be given.
//
// Three rules carry that, all enforced here so every caller shares them:
//
//  1. Storage is separate from the shared catalog (store.AgentSecret, not
//     store.Secret). There are no granters, requests or grants, so there is no
//     approval — break-glass included — that could hand the value elsewhere.
//  2. The value is sealed to the agent its owner last confirmed (spec,
//     instructions, container image). If anyone else changes any of those, the
//     secret is LOCKED: withheld until the owner reviews and saves the agent.
//     The check happens at delivery, so it covers every way to change an agent
//     (console, admin API, kubectl, re-pointing a toolbox image) without each
//     of those paths having to remember to do anything.
//  3. Only the owner decides what reaches the agent: a run is served only when
//     its trigger (schedule, webhook, Streams queue, API call) was created by
//     the agent's owner. Slack is never such a trigger — anyone in a channel
//     could simply ask the agent to print the value.
//
// Honest bound: this protects against other console users and other agents. It
// does not protect against whoever operates the cluster (pod exec, the master
// keyset), nor against the agent itself being talked into leaking the value by
// content it reads — the model holds the raw credential.
package agentsecrets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// MountDir is where private secrets are written in the pod: a subdirectory of
// the tmpfs secrets dir, so a private name can never collide with a shared
// secret's file.
const MountDir = "/var/run/claw/secrets/private/"

// runnerImageSetting remembers the fallback runner image across restarts so a
// release that moves it can carry seals along (see TrackRunnerImage).
const runnerImageSetting = "agentsecrets.runner_image"

// ErrNotOwner is returned when someone other than the agent's owner tries to
// set or remove a private secret.
var ErrNotOwner = errors.New("only the agent's creator can manage its private secrets")

// Service is the private-secret authority.
type Service struct {
	Store  store.Store
	Cipher secrets.Cipher
	// RunnerImage is the image an agent with neither a toolbox nor its own
	// image runs in (the run engine's fallback).
	RunnerImage string
}

// Owner returns the console principal that created the agent ("" = none: such
// an agent is admin-managed and can't hold a private secret).
func Owner(a *clawv1alpha1.Agent) string {
	return a.Annotations[clawv1alpha1.AnnotationCreatedBy]
}

// EffectivePrompt is the system prompt a run of this agent gets: the editable
// stored prompt when set, else the Agent's seed prompt. The run engine launches
// with exactly this, so it is what a seal covers.
func EffectivePrompt(tx store.Tx, a *clawv1alpha1.Agent) string {
	if p, err := tx.GetPrompt(a.Namespace, a.Name); err == nil && p.Content != "" {
		return p.Content
	}
	if a.Spec.Model != nil {
		return a.Spec.Model.SystemPrompt
	}
	return ""
}

// EffectiveImage is the container image a run of this agent gets: its
// registered toolbox, then its inline image, then the fallback runner image.
func EffectiveImage(tx store.Tx, a *clawv1alpha1.Agent, fallback string) string {
	if a.Spec.BaseImageRef != "" {
		if b, err := tx.GetBaseImage(a.Spec.BaseImageRef); err == nil && b.Image != "" {
			return b.Image
		}
	}
	if a.Spec.Image != "" {
		return a.Spec.Image
	}
	return fallback
}

// Seal fingerprints what the owner confirmed: the whole Agent spec plus the
// effective instructions. (The image is tracked beside it, not inside, so a
// release that moves a built-in image can carry seals along.)
func Seal(spec *clawv1alpha1.AgentSpec, prompt string) string {
	b, _ := json.Marshal(spec)
	h := sha256.New()
	h.Write(b)
	h.Write([]byte{0})
	h.Write([]byte(prompt))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// aad binds a ciphertext to its row's identity: a row re-pointed at another
// agent, another owner, or a re-created agent of the same name won't decrypt.
func aad(s store.AgentSecret) []byte {
	return []byte(strings.Join([]string{"agent-secret", s.ID, s.AgentNamespace, s.AgentName, s.AgentUID, s.Owner, s.Name}, "\x00"))
}

// Put sets (or replaces) one of the agent's private secrets. Only the agent's
// owner may. Because it is the owner acting on the agent as it is now, it also
// re-confirms the agent: every private secret is sealed to the current state.
func (s *Service) Put(ctx context.Context, a *clawv1alpha1.Agent, by, name, description string, value []byte) error {
	owner := Owner(a)
	if owner == "" || by != owner {
		return ErrNotOwner
	}
	if len(value) == 0 {
		return errors.New("the secret value is empty")
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		row := store.AgentSecret{ID: newID(), AgentNamespace: a.Namespace, AgentName: a.Name, Name: name}
		if prev, err := tx.GetAgentSecret(a.Namespace, a.Name, name); err == nil {
			row.ID, row.CreatedAt = prev.ID, prev.CreatedAt
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		row.AgentUID, row.Owner, row.Description = string(a.UID), owner, description
		row.Seal = Seal(&a.Spec, EffectivePrompt(tx, a))
		row.Image = EffectiveImage(tx, a, s.RunnerImage)
		ct, err := s.Cipher.Encrypt(value, aad(row))
		if err != nil {
			return fmt.Errorf("encrypt: %w", err)
		}
		row.Ciphertext = ct
		if err := tx.SetAgentSecret(row); err != nil {
			return err
		}
		if err := tx.SealAgentSecrets(a.Namespace, a.Name, row.Seal, row.Image); err != nil {
			return err
		}
		// The secret's name stays out of the audit log: admins read it.
		return tx.AppendAudit(store.AuditEvent{Type: "agentsecret.set", Actor: by,
			Detail: map[string]any{"agent": a.Namespace + "/" + a.Name}})
	})
}

// Confirm records that the owner has just saved the agent: its private secrets
// are sealed to the agent as it is now. A no-op for anyone but the owner, and
// for an agent with no private secrets.
func (s *Service) Confirm(ctx context.Context, a *clawv1alpha1.Agent, by string) error {
	owner := Owner(a)
	if owner == "" || by != owner {
		return nil
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		rows, err := tx.ListAgentSecrets(a.Namespace, a.Name)
		if err != nil || len(rows) == 0 {
			return err
		}
		seal, image := Seal(&a.Spec, EffectivePrompt(tx, a)), EffectiveImage(tx, a, s.RunnerImage)
		if rows[0].Seal == seal && rows[0].Image == image {
			return nil
		}
		if err := tx.SealAgentSecrets(a.Namespace, a.Name, seal, image); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentsecret.confirmed", Actor: by,
			Detail: map[string]any{"agent": a.Namespace + "/" + a.Name}})
	})
}

// Delete removes one private secret. Only the agent's owner may.
func (s *Service) Delete(ctx context.Context, a *clawv1alpha1.Agent, by, name string) error {
	owner := Owner(a)
	if owner == "" || by != owner {
		return ErrNotOwner
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		row, err := tx.GetAgentSecret(a.Namespace, a.Name, name)
		if err != nil {
			return err
		}
		if err := tx.DeleteAgentSecret(row.ID); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentsecret.deleted", Actor: by,
			Detail: map[string]any{"agent": a.Namespace + "/" + a.Name}})
	})
}

// DeleteAll removes every private secret of an agent that is being deleted, so
// a later agent of the same name starts with none.
func (s *Service) DeleteAll(ctx context.Context, ns, agent, actor string) error {
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		n, err := tx.DeleteAgentSecrets(ns, agent)
		if err != nil || n == 0 {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentsecret.deleted", Actor: actor,
			Detail: map[string]any{"agent": ns + "/" + agent, "reason": "agent deleted", "count": n}})
	})
}

// Holders reports how many private secrets each agent in ns holds.
func (s *Service) Holders(ctx context.Context, ns string) map[string]int {
	out := map[string]int{}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		rows, err := tx.ListAgentSecrets(ns, "")
		for _, r := range rows {
			out[r.AgentName]++
		}
		return err
	})
	return out
}

// Verdict is the decision for one run of an agent.
type Verdict struct {
	// Private: the agent holds at least one private secret. When false the
	// other fields are empty and the run is unaffected.
	Private bool
	// Denied is a permanent refusal: this run's trigger wasn't set up by the
	// agent's owner. Such a run must not start.
	Denied string
	// Locked is a refusal the owner can lift: the agent no longer matches what
	// they confirmed. Runs wait until the owner reviews and saves the agent.
	Locked string
}

// OK reports whether the run may be served (with its private secrets).
func (v Verdict) OK() bool { return v.Denied == "" && v.Locked == "" }

// Judge decides whether a run of the agent may be served, and returns the
// private secrets it would be given. It is the single gate behind the run
// engine, the warm-session claim and delivery.
func (s *Service) Judge(ctx context.Context, a *clawv1alpha1.Agent, run store.Run) ([]store.AgentSecret, Verdict, error) {
	var rows []store.AgentSecret
	var v Verdict
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ListAgentSecrets(a.Namespace, a.Name)
		if err != nil || len(got) == 0 {
			return err
		}
		rows, v.Private = got, true
		owner := Owner(a)
		if !ownerTriggered(tx, run.Source, owner) {
			v.Denied = "agent " + a.Namespace + "/" + a.Name + " holds a private secret, so it only runs from workflows its creator set up (never from Slack)"
			return nil
		}
		v.Locked = lockReason(rows, a, owner, Seal(&a.Spec, EffectivePrompt(tx, a)), EffectiveImage(tx, a, s.RunnerImage))
		return nil
	})
	return rows, v, err
}

// LockReason reports why an agent's private secrets are currently withheld
// ("" = they aren't, or it has none). For display.
func (s *Service) LockReason(ctx context.Context, a *clawv1alpha1.Agent) string {
	var reason string
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		rows, err := tx.ListAgentSecrets(a.Namespace, a.Name)
		if err != nil || len(rows) == 0 {
			return err
		}
		reason = lockReason(rows, a, Owner(a), Seal(&a.Spec, EffectivePrompt(tx, a)), EffectiveImage(tx, a, s.RunnerImage))
		return nil
	})
	return reason
}

func lockReason(rows []store.AgentSecret, a *clawv1alpha1.Agent, owner, seal, image string) string {
	for _, r := range rows {
		switch {
		case r.AgentUID != string(a.UID):
			return "the agent was deleted and re-created"
		case owner == "" || r.Owner != owner:
			return "the agent's creator changed"
		case r.Seal != seal:
			return "its instructions or settings were changed by someone else"
		case r.Image != image:
			return "its toolbox image was changed"
		}
	}
	return ""
}

// source is the union of the fields the trigger kinds put in a run's Source.
type source struct {
	Trigger   string `json:"trigger"`
	Schedule  string `json:"schedule"`
	Connector string `json:"connector"`
	Binding   string `json:"binding"`
	By        string `json:"by"`
}

// ownerTriggered reports whether the run's trigger was created by owner. Any
// trigger that isn't positively the owner's — Slack, an unknown kind, a
// workflow someone else made, a deleted workflow — is not.
func ownerTriggered(tx store.Tx, src, owner string) bool {
	if owner == "" {
		return false
	}
	var s source
	if json.Unmarshal([]byte(src), &s) != nil {
		return false
	}
	switch s.Trigger {
	case "schedule":
		sc, err := tx.GetSchedule(s.Schedule)
		return err == nil && sc.CreatedBy == owner
	case "webhook":
		c, err := tx.GetConnector(s.Connector)
		return err == nil && c.CreatedBy == owner
	case "streams":
		b, err := tx.GetStreamBinding(s.Binding)
		return err == nil && b.CreatedBy == owner
	case "cli":
		return s.By == owner
	}
	return false
}

// Opened is a private secret ready for delivery to the agent's pod.
type Opened struct {
	Name, Description, Path string
	Value                   []byte
}

// Open decrypts rows for delivery. Callers must have a Verdict that is OK for
// the run, and must never log the result.
func (s *Service) Open(rows []store.AgentSecret) ([]Opened, error) {
	out := make([]Opened, 0, len(rows))
	for _, r := range rows {
		pt, err := s.Cipher.Decrypt(r.Ciphertext, aad(r))
		if err != nil {
			return nil, fmt.Errorf("decrypt private secret: %w", err)
		}
		out = append(out, Opened{Name: r.Name, Description: r.Description, Path: MountDir + r.Name, Value: pt})
	}
	return out, nil
}

// Plaintext is one private secret's value and the agent that owns it.
type Plaintext struct {
	Agent string // namespace/name
	Value []byte
}

// Plaintexts decrypts every agent's private secrets. It exists for the output
// scanner (internal/secretscan), which checks what agents send out against
// every secret kube-claw holds; nothing else may call it, and the result must
// never be logged, stored or returned to a caller.
func (s *Service) Plaintexts(ctx context.Context) []Plaintext {
	var rows []store.AgentSecret
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ListAgentSecrets("", "")
		rows = got
		return err
	})
	out := make([]Plaintext, 0, len(rows))
	for _, r := range rows {
		if pt, err := s.Cipher.Decrypt(r.Ciphertext, aad(r)); err == nil {
			out = append(out, Plaintext{Agent: r.AgentNamespace + "/" + r.AgentName, Value: pt})
		}
	}
	return out
}

// TrackRunnerImage carries seals across a release that changes the fallback
// runner image. Called once at boot, with the image from the controller's own
// flags — the deployment, not a console user, decides what it moves to.
func (s *Service) TrackRunnerImage(ctx context.Context) error {
	if s.RunnerImage == "" {
		return nil
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		prev, err := tx.GetSetting(runnerImageSetting)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if prev == s.RunnerImage {
			return nil
		}
		if _, err := tx.RetargetAgentSecretImages(prev, s.RunnerImage); err != nil {
			return err
		}
		return tx.SetSetting(runnerImageSetting, s.RunnerImage)
	})
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "asec-" + hex.EncodeToString(b)
}
