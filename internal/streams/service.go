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
	// Runtime is the install's Streams connection (optional). With it, a
	// binding needs no pasted credential: tokens for its agent are minted
	// through the runtime key (DESIGN.md §30).
	Runtime *RuntimeService

	now func() time.Time

	mu       sync.Mutex
	clients  map[string]cachedClient // binding id → client (rebuilt when the binding changes)
	shared   map[string]*Client      // credential fingerprint → the one client for it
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

// client returns the (cached) Streams client for a binding. Bindings that use
// the same credential share one client — and so one access-token cache and
// one view of the credential's rate limits, which Streams counts per
// credential, not per binding.
func (s *Service) client(b store.StreamBinding) (*Client, error) {
	version, audience := b.UpdatedAt, ""
	if b.AuthMode == store.StreamAuthRuntime {
		// A connection-backed client is also tied to the connection it was
		// built for: re-enrolling elsewhere must not reuse it.
		conn, err := s.runtimeConn(context.Background())
		if err != nil {
			return nil, err
		}
		audience = conn.Audience
		version += "|" + audience
	}
	s.mu.Lock()
	if cc, ok := s.clients[b.ID]; ok && cc.version == version {
		s.mu.Unlock()
		return cc.c, nil
	}
	s.mu.Unlock()
	// Bindings that act as the same identity share one client: the same
	// pasted credential, or the same agent through the same connection.
	var fp string
	var build func() (*Client, error)
	if b.AuthMode == store.StreamAuthRuntime {
		fp = strings.Join([]string{"runtime", audience, b.AgentNamespace, b.AgentName, b.WorkspaceID}, "\x00")
		build = func() (*Client, error) {
			c, _, err := s.Runtime.AgentClient(context.Background(), b.AgentNamespace, b.AgentName, b.WorkspaceID)
			return c, err
		}
	} else {
		secret, err := s.Cipher.Decrypt(b.SecretCiphertext, []byte(credentialAD))
		if err != nil {
			return nil, fmt.Errorf("decrypt streams credential: %w", err)
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{b.BaseURL, b.WorkspaceID, b.ClientID, string(secret)}, "\x00")))
		fp = hex.EncodeToString(sum[:])
		build = func() (*Client, error) {
			return NewClient(Config{BaseURL: b.BaseURL, ClientID: b.ClientID, Secret: string(secret),
				WorkspaceID: b.WorkspaceID, HTTPClient: s.HTTPClient})
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.shared[fp]
	if c == nil {
		var err error
		c, err = build()
		if err != nil {
			return nil, err
		}
		c.now = s.clock
		if s.shared == nil {
			s.shared = map[string]*Client{}
		}
		s.shared[fp] = c
	}
	if s.clients == nil {
		s.clients = map[string]cachedClient{}
	}
	s.clients[b.ID] = cachedClient{version: version, c: c}
	return c, nil
}

// ErrNeedsCredential: no credential was given and there is no Streams
// connection to act through.
var ErrNeedsCredential = errors.New("a credential (client secret or agent token) is required — or connect this install to Streams and leave it blank")

// runtimeConn returns the Streams connection, or ErrNeedsCredential-style
// guidance when a connection-backed binding has nothing to act through.
func (s *Service) runtimeConn(ctx context.Context) (store.StreamsConnection, error) {
	if s.Runtime == nil {
		return store.StreamsConnection{}, ErrNotConnected
	}
	return s.Runtime.connection(ctx)
}

// runtimeClient verifies a kube-claw agent can act through the connection and
// returns its client plus the connection origin and the workspace its tokens
// will target.
func (s *Service) runtimeClient(ctx context.Context, namespace, name, workspaceID string) (*Client, string, string, error) {
	if s.Runtime == nil || !s.Runtime.Connected(ctx) {
		return nil, "", "", ErrNeedsCredential
	}
	conn, _, ws, err := s.Runtime.agentAccess(ctx, namespace, name, workspaceID, false)
	if err != nil {
		return nil, "", "", err
	}
	c, _, err := s.Runtime.AgentClient(ctx, namespace, name, ws)
	if err != nil {
		return nil, "", "", err
	}
	return c, conn.BaseURL, ws, nil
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
	// No credential → act through the Streams connection as the binding's
	// own (synced) agent. A pasted credential keeps working exactly as before.
	viaRuntime := in.Secret == ""
	var c *Client
	var ct []byte
	var err error
	authMode := ""
	if viaRuntime {
		var base, ws string
		c, base, ws, err = s.runtimeClient(ctx, in.AgentNamespace, in.AgentName, in.WorkspaceID)
		if err != nil {
			return store.StreamBinding{}, err
		}
		in.BaseURL, in.WorkspaceID, in.ClientID, authMode = base, ws, "", store.StreamAuthRuntime
	} else {
		c, err = NewClient(Config{BaseURL: in.BaseURL, ClientID: in.ClientID, Secret: in.Secret,
			WorkspaceID: in.WorkspaceID, HTTPClient: s.HTTPClient})
		if err != nil {
			return store.StreamBinding{}, err
		}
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
	if !viaRuntime {
		ct, err = s.Cipher.Encrypt([]byte(in.Secret), []byte(credentialAD))
		if err != nil {
			return store.StreamBinding{}, err
		}
	}
	base, _ := ParseBaseURL(in.BaseURL)
	b := store.StreamBinding{
		ID: "sb-" + randHex(8), Name: in.Name, BaseURL: base.String(), StreamID: in.StreamID,
		StreamName: stream.Name, WorkspaceID: in.WorkspaceID, ClientID: in.ClientID, SecretCiphertext: ct,
		AuthMode: authMode, AgentNamespace: in.AgentNamespace, AgentName: in.AgentName, Instructions: in.Instructions,
		MaxConcurrency: in.MaxConcurrency, PollSeconds: in.PollSeconds, MaxAttempts: in.MaxAttempts,
		TimeoutMinutes: in.TimeoutMinutes, Enabled: in.Enabled == nil || *in.Enabled,
		CreatedBy: in.CreatedBy,
	}
	b.StreamPause = s.pauseOf(stream, nil)
	b.StreamPaused = b.StreamPause != nil
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBinding(b); err != nil {
			return err
		}
		if err := tx.SetStreamBindingPause(b.ID, b.StreamPause); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_created", Actor: actor,
			Detail: map[string]any{"binding": b.ID, "name": b.Name, "stream": b.StreamID,
				"agent": b.AgentNamespace + "/" + b.AgentName, "viaConnection": viaRuntime}})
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
	// Connection-backed clients explain themselves (not connected, agent not
	// synced, disabled in Streams, …).
	if errors.Is(err, ErrNoStreamsAccess) || errors.Is(err, ErrNotConnected) || errors.Is(err, ErrNoIssuer) {
		return err
	}
	var re runtimeMintError
	if errors.As(err, &re) {
		return err
	}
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

// DiscoverStreamsForAgent lists the streams a kube-claw agent can work through
// the Streams connection — the picker when no credential is pasted.
func (s *Service) DiscoverStreamsForAgent(ctx context.Context, namespace, name, workspaceID string) ([]Stream, error) {
	if namespace == "" {
		namespace = "claw-agents"
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("pick the agent first")
	}
	c, _, _, err := s.runtimeClient(ctx, namespace, name, strings.TrimSpace(workspaceID))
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
	// UseConnection true drops the binding's pasted credential and acts
	// through the Streams connection instead.
	UseConnection *bool `json:"useConnection"`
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
	// A pasted credential always wins; otherwise the binding stays (or, when
	// asked, becomes) connection-backed.
	verified := false
	viaRuntime := !rotate && (cur.AuthMode == store.StreamAuthRuntime || (p.UseConnection != nil && *p.UseConnection))
	switch {
	case viaRuntime:
		agentChanged := in.AgentNamespace != cur.AgentNamespace || in.AgentName != cur.AgentName
		if cur.AuthMode != store.StreamAuthRuntime || agentChanged || in.StreamID != cur.StreamID || in.WorkspaceID != cur.WorkspaceID {
			// The connection acts as the binding's agent, so a different agent
			// is a different identity: re-verify it sees the stream.
			c, connBase, ws, err := s.runtimeClient(ctx, in.AgentNamespace, in.AgentName, in.WorkspaceID)
			if err != nil {
				return cur, err
			}
			vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			stream, err := resolveStream(vctx, c, in.StreamID)
			if err != nil {
				return cur, err
			}
			b.BaseURL, b.StreamID, b.StreamName, b.WorkspaceID = connBase, stream.ID, stream.Name, ws
			b.ClientID, b.SecretCiphertext, b.AuthMode = "", nil, store.StreamAuthRuntime
			b.StreamPause = s.pauseOf(stream, cur.StreamPause)
			b.StreamPaused, verified = b.StreamPause != nil, true
			b.ThreadNote = "" // a different identity may have the thread scopes
		}
	case rotate || base.String() != cur.BaseURL || in.StreamID != cur.StreamID || in.WorkspaceID != cur.WorkspaceID:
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
		b.ClientID, b.SecretCiphertext, b.AuthMode = clientID, ct, ""
		b.StreamPause = s.pauseOf(stream, cur.StreamPause)
		b.StreamPaused, verified = b.StreamPause != nil, true
		if rotate {
			b.ThreadNote = "" // a new credential may have the thread scopes
		}
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBinding(b); err != nil {
			return err
		}
		if verified {
			if err := tx.SetStreamBindingPause(b.ID, b.StreamPause); err != nil {
				return err
			}
			if err := tx.SetStreamBindingThreadNote(b.ID, b.ThreadNote); err != nil {
				return err
			}
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_updated", Actor: actor,
			Detail: map[string]any{"binding": b.ID, "enabled": b.Enabled, "maxConcurrency": b.MaxConcurrency,
				"credentialRotated": rotate, "viaConnection": b.AuthMode == store.StreamAuthRuntime}})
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
	Thread       ThreadStatus    `json:"thread"`
}

// ThreadStatus says whether the run can use its work item's discussion thread
// (through the controller — the pod never holds the Streams credential).
type ThreadStatus struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"` // why not, when unavailable
}

// SubmitResult is the agent's submit_result outcome.
type SubmitResult struct {
	ItemStatus string `json:"itemStatus"` // e.g. completed | pending_review
}

// ErrNotStreamsRun is returned when a run is not serving a Streams task.
var ErrNotStreamsRun = errors.New("this run is not serving a Streams work item")

// ErrAlreadySubmitted is returned for a second submission on the same task.
var ErrAlreadySubmitted = errors.New("a result was already submitted for this work item")

// ErrReservationLost is returned when the task's Streams reservation is gone
// (expired, taken over by another worker, or the item deleted): nothing the
// agent submits can be recorded any more.
var ErrReservationLost = errors.New("this work item's reservation is no longer held, so the result can't be recorded")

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
		return SubmitResult{}, fmt.Errorf("%w (%s)", ErrReservationLost, t.Status)
	}
	c, err := s.client(b)
	if err != nil {
		return SubmitResult{}, err
	}
	tok, err := s.Cipher.Decrypt(t.LeaseCiphertext, []byte(leaseAD))
	if err != nil {
		return SubmitResult{}, err
	}
	// The key is derived from the output, so an agent retrying the same result
	// (after a 429 or a lost response) replays one submission, never two.
	compact := new(bytes.Buffer)
	_ = json.Compact(compact, output)
	sum := sha256.Sum256(append(compact.Bytes(), []byte("\x00"+outcome)...))
	key := "kc-submit-" + runID + "-" + hex.EncodeToString(sum[:8])
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	item, err := c.Submit(sctx, b.StreamID, t.ItemID, string(tok), t.Generation, compact.Bytes(), outcome, key)
	if err != nil {
		if IsCode(err, "stale_lease", "not_found") {
			t.Status, t.Error, t.LeaseCiphertext = store.StreamTaskLost, "lease lost before submit: "+err.Error(), nil
			_ = s.Store.Tx(ctx, func(tx store.Tx) error { return tx.UpdateStreamTask(t) })
			return SubmitResult{}, fmt.Errorf("%w: %v", ErrReservationLost, err)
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
	tc.Thread = s.probeThread(ctx, t)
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
