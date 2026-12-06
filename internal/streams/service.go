package streams

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// Associated data for the AEAD envelopes, so a ciphertext from one column can
// never be swapped into (and decrypt as) another.
const (
	credentialAD = "claw-streams-credential"
	leaseAD      = "claw-streams-lease"
)

// Defaults for binding knobs left at zero.
const (
	DefaultMaxConcurrency = 2
	DefaultPollSeconds    = 15
	DefaultMaxAttempts    = 3
	DefaultTimeoutMinutes = 25
	// MaxTimeoutMinutes caps a task's agent time budget (the Job deadline adds
	// headroom on top).
	MaxTimeoutMinutes = 180
	// FailedOutcome is the outcome submitted when a task exhausts its attempts.
	// Configure a Streams outcome override (failed → manual) to route these to
	// a human reviewer.
	FailedOutcome = "failed"
)

// Service owns Streams bindings and their in-flight tasks. It is also the
// dispatcher Runnable (dispatcher.go).
type Service struct {
	Store  store.Store
	Cipher secrets.Cipher
	// K8s deletes a run's Job when its lease is lost (optional).
	K8s client.Client
	// HTTPClient overrides the Streams transport (tests).
	HTTPClient *http.Client
	// Interval is the dispatcher tick (default 5s).
	Interval time.Duration

	now func() time.Time

	mu       sync.Mutex
	clients  map[string]cachedClient // binding id → client (rebuilt when the binding changes)
	nextPoll map[string]time.Time    // binding id → earliest next claim poll
	locks    map[string]*sync.Mutex  // run id → task transition lock
}

type cachedClient struct {
	version string // binding UpdatedAt the client was built from
	c       *Client
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now().UTC()
}

// taskLock serializes state transitions for one task between the dispatcher
// (renew/finish) and the agent's submit callback.
func (s *Service) taskLock(runID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks == nil {
		s.locks = map[string]*sync.Mutex{}
	}
	l, ok := s.locks[runID]
	if !ok {
		l = &sync.Mutex{}
		s.locks[runID] = l
	}
	return l
}

func (s *Service) dropLock(runID string) {
	s.mu.Lock()
	delete(s.locks, runID)
	s.mu.Unlock()
}

// client returns the (cached) Streams client for a binding.
func (s *Service) client(b store.StreamBinding) (*Client, error) {
	s.mu.Lock()
	if cc, ok := s.clients[b.ID]; ok && cc.version == b.UpdatedAt {
		s.mu.Unlock()
		return cc.c, nil
	}
	s.mu.Unlock()
	secret, err := s.Cipher.Decrypt(b.SecretCiphertext, []byte(credentialAD))
	if err != nil {
		return nil, fmt.Errorf("decrypt streams credential: %w", err)
	}
	c, err := NewClient(Config{BaseURL: b.BaseURL, ClientID: b.ClientID, Secret: string(secret),
		WorkspaceID: b.WorkspaceID, HTTPClient: s.HTTPClient})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.clients == nil {
		s.clients = map[string]cachedClient{}
	}
	s.clients[b.ID] = cachedClient{version: b.UpdatedAt, c: c}
	s.mu.Unlock()
	return c, nil
}

// BindingInput is the operator-supplied part of a binding.
type BindingInput struct {
	Name           string `json:"name"`
	BaseURL        string `json:"baseUrl"`
	StreamID       string `json:"streamId"`
	WorkspaceID    string `json:"workspaceId"`
	ClientID       string `json:"clientId"`
	Secret         string `json:"secret"` // client secret, or a fixed agent token when clientId is empty
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	Instructions   string `json:"instructions"`
	MaxConcurrency int    `json:"maxConcurrency"`
	PollSeconds    int    `json:"pollSeconds"`
	MaxAttempts    int    `json:"maxAttempts"`
	TimeoutMinutes int    `json:"timeoutMinutes"`
	Enabled        *bool  `json:"enabled"`
	// CreatedBy is the console user creating it — set by the server from the
	// authenticated identity, never from request JSON.
	CreatedBy string `json:"-"`
}

func normalize(in *BindingInput) error {
	in.Name = strings.TrimSpace(in.Name)
	in.StreamID = strings.TrimSpace(in.StreamID)
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.Secret = strings.TrimSpace(in.Secret)
	in.WorkspaceID = strings.TrimSpace(in.WorkspaceID)
	in.BaseURL = BaseURLOrDefault(in.BaseURL)
	if in.AgentNamespace == "" {
		in.AgentNamespace = "claw-agents"
	}
	// Name and stream may be blank on create: the stream is discovered from
	// the credential and names the binding (see resolveStream).
	if in.AgentName == "" {
		return errors.New("agent is required")
	}
	if in.MaxConcurrency <= 0 {
		in.MaxConcurrency = DefaultMaxConcurrency
	}
	if in.MaxConcurrency > 50 {
		return errors.New("maxConcurrency must be between 1 and 50")
	}
	if in.PollSeconds <= 0 {
		in.PollSeconds = DefaultPollSeconds
	}
	if in.PollSeconds < 5 {
		in.PollSeconds = 5
	}
	if in.MaxAttempts <= 0 {
		in.MaxAttempts = DefaultMaxAttempts
	}
	if in.TimeoutMinutes <= 0 {
		in.TimeoutMinutes = DefaultTimeoutMinutes
	}
	if in.TimeoutMinutes > MaxTimeoutMinutes {
		return fmt.Errorf("timeoutMinutes must be at most %d", MaxTimeoutMinutes)
	}
	return nil
}

// CreateBinding validates the credential against Streams (it must see the
// stream), encrypts it, and stores the binding.
func (s *Service) CreateBinding(ctx context.Context, in BindingInput, actor string) (store.StreamBinding, error) {
	if err := normalize(&in); err != nil {
		return store.StreamBinding{}, err
	}
	if in.Secret == "" {
		return store.StreamBinding{}, errors.New("a credential (client secret or agent token) is required")
	}
	c, err := NewClient(Config{BaseURL: in.BaseURL, ClientID: in.ClientID, Secret: in.Secret,
		WorkspaceID: in.WorkspaceID, HTTPClient: s.HTTPClient})
	if err != nil {
		return store.StreamBinding{}, err
	}
	vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stream, err := resolveStream(vctx, c, in.StreamID)
	if err != nil {
		return store.StreamBinding{}, err
	}
	in.StreamID = stream.ID
	if in.Name == "" {
		in.Name = stream.Name
	}
	ct, err := s.Cipher.Encrypt([]byte(in.Secret), []byte(credentialAD))
	if err != nil {
		return store.StreamBinding{}, err
	}
	base, _ := ParseBaseURL(in.BaseURL)
	b := store.StreamBinding{
		ID: "sb-" + randHex(8), Name: in.Name, BaseURL: base.String(), StreamID: in.StreamID,
		StreamName: stream.Name, WorkspaceID: in.WorkspaceID, ClientID: in.ClientID, SecretCiphertext: ct,
		AgentNamespace: in.AgentNamespace, AgentName: in.AgentName, Instructions: in.Instructions,
		MaxConcurrency: in.MaxConcurrency, PollSeconds: in.PollSeconds, MaxAttempts: in.MaxAttempts,
		TimeoutMinutes: in.TimeoutMinutes, Enabled: in.Enabled == nil || *in.Enabled,
		CreatedBy: in.CreatedBy,
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBinding(b); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_created", Actor: actor,
			Detail: map[string]any{"binding": b.ID, "name": b.Name, "stream": b.StreamID,
				"agent": b.AgentNamespace + "/" + b.AgentName}})
	})
	if err != nil {
		return store.StreamBinding{}, err
	}
	return b, nil
}

// ErrNoStreams: the credential works but its agent hasn't been granted any
// stream yet.
var ErrNoStreams = errors.New("this agent can't see any streams yet. In Streams, open the stream's settings → Agent access and add the agent")

// ChooseStreamError: the credential's agent can see several streams and none
// was picked. Streams lists them (by name) so a caller can offer a choice.
type ChooseStreamError struct{ Streams []Stream }

func (e *ChooseStreamError) Error() string {
	names := make([]string, 0, len(e.Streams))
	for _, s := range e.Streams {
		names = append(names, s.Name)
	}
	return fmt.Sprintf("this agent can see %d streams (%s) — pick one", len(e.Streams), strings.Join(names, ", "))
}

// friendly turns transport/auth failures into something a person can act on.
func friendly(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && (ae.StatusCode == 401 || ae.StatusCode == 403) {
		return errors.New("Streams didn't accept this credential — check the client ID and secret (or agent token)")
	}
	return fmt.Errorf("couldn't reach Streams with this credential: %w", err)
}

// resolveStream finds the binding's stream: the named one (which the agent
// must be able to see), or — when none is named — the agent's only stream.
func resolveStream(ctx context.Context, c *Client, streamID string) (*Stream, error) {
	if streamID != "" {
		st, err := c.GetStream(ctx, streamID)
		if err != nil {
			if IsCode(err, "not_found") {
				return nil, fmt.Errorf("this agent can't see stream %s. In Streams, open the stream's settings → Agent access and add the agent", streamID)
			}
			return nil, friendly(err)
		}
		return st, nil
	}
	all, err := c.ListStreams(ctx)
	if err != nil {
		return nil, friendly(err)
	}
	switch len(all) {
	case 0:
		return nil, ErrNoStreams
	case 1:
		return &all[0], nil
	}
	return nil, &ChooseStreamError{Streams: all}
}

// DiscoverStreams lists the streams a credential can work — what the console
// shows after someone pastes an agent credential. Blank baseURL = Streams cloud.
func (s *Service) DiscoverStreams(ctx context.Context, baseURL, clientID, secret string) ([]Stream, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("paste the agent's client secret (or agent token) first")
	}
	c, err := NewClient(Config{BaseURL: baseURL, ClientID: strings.TrimSpace(clientID), Secret: secret, HTTPClient: s.HTTPClient})
	if err != nil {
		return nil, err
	}
	vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	all, err := c.ListStreams(vctx)
	if err != nil {
		return nil, friendly(err)
	}
	if len(all) == 0 {
		return nil, ErrNoStreams
	}
	return all, nil
}

// BindingPatch is a partial update: nil fields keep their current value.
type BindingPatch struct {
	Name           *string `json:"name"`
	BaseURL        *string `json:"baseUrl"`
	StreamID       *string `json:"streamId"`
	WorkspaceID    *string `json:"workspaceId"`
	ClientID       *string `json:"clientId"`
	Secret         *string `json:"secret"` // set together with clientId to rotate the credential
	AgentNamespace *string `json:"agentNamespace"`
	AgentName      *string `json:"agentName"`
	Instructions   *string `json:"instructions"`
	MaxConcurrency *int    `json:"maxConcurrency"`
	PollSeconds    *int    `json:"pollSeconds"`
	MaxAttempts    *int    `json:"maxAttempts"`
	TimeoutMinutes *int    `json:"timeoutMinutes"`
	Enabled        *bool   `json:"enabled"`
}

// UpdateBinding applies a partial update. Changing the credential, origin,
// stream, or workspace re-verifies access against Streams before saving.
func (s *Service) UpdateBinding(ctx context.Context, id string, p BindingPatch, actor string) (store.StreamBinding, error) {
	var cur store.StreamBinding
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, e := tx.GetStreamBinding(id)
		cur = got
		return e
	}); err != nil {
		return cur, err
	}
	in := BindingInput{Name: cur.Name, BaseURL: cur.BaseURL, StreamID: cur.StreamID, WorkspaceID: cur.WorkspaceID,
		ClientID: cur.ClientID, AgentNamespace: cur.AgentNamespace, AgentName: cur.AgentName,
		Instructions: cur.Instructions, MaxConcurrency: cur.MaxConcurrency, PollSeconds: cur.PollSeconds,
		MaxAttempts: cur.MaxAttempts, TimeoutMinutes: cur.TimeoutMinutes}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	setInt := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	set(&in.Name, p.Name)
	set(&in.BaseURL, p.BaseURL)
	set(&in.StreamID, p.StreamID)
	set(&in.WorkspaceID, p.WorkspaceID)
	set(&in.AgentNamespace, p.AgentNamespace)
	set(&in.AgentName, p.AgentName)
	set(&in.Instructions, p.Instructions)
	setInt(&in.MaxConcurrency, p.MaxConcurrency)
	setInt(&in.PollSeconds, p.PollSeconds)
	setInt(&in.MaxAttempts, p.MaxAttempts)
	setInt(&in.TimeoutMinutes, p.TimeoutMinutes)
	rotate := p.Secret != nil && strings.TrimSpace(*p.Secret) != ""
	if rotate {
		in.Secret = *p.Secret
		in.ClientID = ""
		set(&in.ClientID, p.ClientID)
	}
	if err := normalize(&in); err != nil {
		return cur, err
	}
	if in.Name == "" {
		in.Name = cur.Name
	}
	b := cur
	b.Name, b.Instructions = in.Name, in.Instructions
	b.AgentNamespace, b.AgentName = in.AgentNamespace, in.AgentName
	b.MaxConcurrency, b.PollSeconds, b.MaxAttempts, b.TimeoutMinutes = in.MaxConcurrency, in.PollSeconds, in.MaxAttempts, in.TimeoutMinutes
	if p.Enabled != nil {
		b.Enabled = *p.Enabled
	}
	base, err := ParseBaseURL(in.BaseURL)
	if err != nil {
		return cur, err
	}
	if rotate || base.String() != cur.BaseURL || in.StreamID != cur.StreamID || in.WorkspaceID != cur.WorkspaceID {
		secret, clientID := in.Secret, in.ClientID
		if !rotate {
			pt, err := s.Cipher.Decrypt(cur.SecretCiphertext, []byte(credentialAD))
			if err != nil {
				return cur, err
			}
			secret, clientID = string(pt), cur.ClientID
		}
		c, err := NewClient(Config{BaseURL: base.String(), ClientID: clientID, Secret: secret, WorkspaceID: in.WorkspaceID, HTTPClient: s.HTTPClient})
		if err != nil {
			return cur, err
		}
		vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		stream, err := resolveStream(vctx, c, in.StreamID)
		if err != nil {
			return cur, err
		}
		ct, err := s.Cipher.Encrypt([]byte(secret), []byte(credentialAD))
		if err != nil {
			return cur, err
		}
		b.BaseURL, b.StreamID, b.StreamName, b.WorkspaceID = base.String(), stream.ID, stream.Name, in.WorkspaceID
		b.ClientID, b.SecretCiphertext = clientID, ct
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBinding(b); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_updated", Actor: actor,
			Detail: map[string]any{"binding": b.ID, "enabled": b.Enabled, "maxConcurrency": b.MaxConcurrency,
				"credentialRotated": rotate}})
	})
	return b, err
}

// SetEnabled pauses or resumes claiming. In-flight tasks keep running either way.
func (s *Service) SetEnabled(ctx context.Context, id string, enabled bool, actor string) error {
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		b, err := tx.GetStreamBinding(id)
		if err != nil {
			return err
		}
		b.Enabled = enabled
		if err := tx.SetStreamBinding(b); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_updated", Actor: actor,
			Detail: map[string]any{"binding": id, "enabled": enabled}})
	})
}

// DeleteBinding releases the binding's in-flight leases (so the items return
// to the queue at once instead of after lease expiry), fails their runs, and
// removes the binding.
func (s *Service) DeleteBinding(ctx context.Context, id, actor string) error {
	var b store.StreamBinding
	var inflight []store.StreamTask
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamBinding(id)
		if err != nil {
			return err
		}
		b = got
		inflight, err = tx.ListStreamTasks(id, store.StreamTaskClaimed, 500)
		return err
	}); err != nil {
		return err
	}
	for _, t := range inflight {
		s.abandon(ctx, b, t, "binding deleted")
	}
	s.mu.Lock()
	delete(s.clients, id)
	delete(s.nextPoll, id)
	s.mu.Unlock()
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.DeleteStreamBinding(id); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_deleted", Actor: actor,
			Detail: map[string]any{"binding": id, "name": b.Name, "released": len(inflight)}})
	})
}

// abandon releases a task's lease (best-effort), fails its run, and stops its Job.
func (s *Service) abandon(ctx context.Context, b store.StreamBinding, t store.StreamTask, reason string) {
	l := s.taskLock(t.RunID)
	l.Lock()
	defer l.Unlock()
	if c, err := s.client(b); err == nil {
		if tok, err := s.Cipher.Decrypt(t.LeaseCiphertext, []byte(leaseAD)); err == nil {
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_ = c.Release(rctx, b.StreamID, t.ItemID, string(tok), t.Generation, "kc-release-"+t.RunID)
			cancel()
		}
	}
	t.Status, t.Error, t.LeaseCiphertext = store.StreamTaskReleased, reason, nil
	s.stopRun(ctx, t, reason)
	_ = s.Store.Tx(ctx, func(tx store.Tx) error { return tx.UpdateStreamTask(t) })
}

// stopRun fails a task's run (if still live) and deletes its Job.
func (s *Service) stopRun(ctx context.Context, t store.StreamTask, reason string) {
	var run store.Run
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetRun(t.RunID)
		if err != nil {
			return err
		}
		run = got
		if run.Phase == "Succeeded" || run.Phase == "Failed" {
			return nil
		}
		if err := tx.MarkRunFailed(t.RunID); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentrun.failed", RunID: t.RunID, Actor: "streams",
			Detail: map[string]any{"reason": reason}})
	})
	if s.K8s != nil && run.AgentNamespace != "" {
		job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: run.ID, Namespace: run.AgentNamespace}}
		_ = s.K8s.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground))
	}
}

// TaskContext is what a run learns about the work item it serves.
type TaskContext struct {
	ItemID       string          `json:"itemId"`
	Title        string          `json:"title"`
	Status       string          `json:"status"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

// SubmitResult is the agent's submit_result outcome.
type SubmitResult struct {
	ItemStatus string `json:"itemStatus"` // e.g. completed | pending_review
}

// ErrNotStreamsRun is returned when a run is not serving a Streams task.
var ErrNotStreamsRun = errors.New("this run is not serving a Streams work item")

// ErrAlreadySubmitted is returned for a second submission on the same task.
var ErrAlreadySubmitted = errors.New("a result was already submitted for this work item")

// Submit records the agent's result for the work item its run is serving. The
// controller holds the lease token; the agent only supplies output + outcome.
// Validation errors from Streams (output schema) come back verbatim so the
// agent can correct its output and call again.
func (s *Service) Submit(ctx context.Context, runID string, output json.RawMessage, outcome string) (SubmitResult, error) {
	if !json.Valid(output) {
		return SubmitResult{}, &APIError{StatusCode: http.StatusBadRequest, Code: "invalid_work", Message: "output must be valid JSON"}
	}
	outcome = strings.TrimSpace(outcome)
	if len(outcome) > 80 {
		return SubmitResult{}, &APIError{StatusCode: http.StatusBadRequest, Code: "invalid_work", Message: "outcome must be at most 80 characters"}
	}
	l := s.taskLock(runID)
	l.Lock()
	defer l.Unlock()
	var t store.StreamTask
	var b store.StreamBinding
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamTask(runID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotStreamsRun
		}
		if err != nil {
			return err
		}
		t = got
		b, err = tx.GetStreamBinding(t.BindingID)
		return err
	})
	if err != nil {
		return SubmitResult{}, err
	}
	switch t.Status {
	case store.StreamTaskClaimed:
	case store.StreamTaskSubmitted:
		return SubmitResult{}, ErrAlreadySubmitted
	default:
		return SubmitResult{}, fmt.Errorf("this work item's reservation is no longer held (%s): the result can't be submitted", t.Status)
	}
	c, err := s.client(b)
	if err != nil {
		return SubmitResult{}, err
	}
	tok, err := s.Cipher.Decrypt(t.LeaseCiphertext, []byte(leaseAD))
	if err != nil {
		return SubmitResult{}, err
	}
	compact := new(bytes.Buffer)
	_ = json.Compact(compact, output)
	sum := sha256.Sum256(append(compact.Bytes(), []byte("\x00"+outcome)...))
	key := "kc-submit-" + runID + "-" + hex.EncodeToString(sum[:8])
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	item, err := c.Submit(sctx, b.StreamID, t.ItemID, string(tok), t.Generation, compact.Bytes(), outcome, key)
	if err != nil {
		if IsCode(err, "stale_lease", "lease_expired") {
			t.Status, t.Error, t.LeaseCiphertext = store.StreamTaskLost, "lease lost before submit", nil
			_ = s.Store.Tx(ctx, func(tx store.Tx) error { return tx.UpdateStreamTask(t) })
		}
		return SubmitResult{}, err
	}
	t.Status, t.Outcome, t.Error, t.LeaseCiphertext = store.StreamTaskSubmitted, outcome, "", nil
	res := SubmitResult{}
	if item != nil {
		res.ItemStatus = item.Status
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpdateStreamTask(t); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.result_submitted", RunID: runID, Actor: "agent",
			Detail: map[string]any{"binding": b.ID, "item": t.ItemID, "outcome": outcome, "itemStatus": res.ItemStatus}})
	})
	return res, err
}

// Task returns the task context for a run (ErrNotStreamsRun if none).
func (s *Service) Task(ctx context.Context, runID string) (TaskContext, error) {
	var t store.StreamTask
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamTask(runID)
		t = got
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return TaskContext{}, ErrNotStreamsRun
	}
	if err != nil {
		return TaskContext{}, err
	}
	tc := TaskContext{ItemID: t.ItemID, Title: t.Title, Status: t.Status}
	if t.OutputSchema != "" {
		tc.OutputSchema = json.RawMessage(t.OutputSchema)
	}
	return tc, nil
}

// --- run Source helpers ---

type runSource struct {
	Trigger string `json:"trigger"` // always "streams"
	Binding string `json:"binding"`
	Stream  string `json:"stream"`
	Item    string `json:"item"`
}

// SourceBindingID returns the binding id of a Streams-triggered run's Source
// JSON, or "" for any other run.
func SourceBindingID(src string) string {
	var s runSource
	if json.Unmarshal([]byte(src), &s) != nil || s.Trigger != "streams" {
		return ""
	}
	return s.Binding
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("streams: rand: %v", err))
	}
	return hex.EncodeToString(b)
}
