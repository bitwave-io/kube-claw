package streams

// connection.go is the install's Streams *runtime connection* (DESIGN.md §30):
// connecting (browser OAuth connect, or an audience pasted from Streams), the
// agent sync loop and adoption, and exchanging this install's OIDC tokens for
// short-lived Streams agent tokens for bindings and agent pods. It stores no
// secret: Streams trusts tokens signed by this install's OIDC issuer
// (TokenMinter), and the connection row only records which Streams runtime
// (audience) those tokens are for.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

const (
	// verifierAD is the AEAD associated data of a pending connect's PKCE verifier.
	verifierAD = "claw-streams-pkce-verifier"

	// DefaultSyncInterval is how often the agent list is reconciled.
	DefaultSyncInterval = 60 * time.Second
	// EnrollmentTTL bounds a pending browser connect (Streams' code lasts 5m).
	EnrollmentTTL = 10 * time.Minute
	// podTokenReuse: a run's cached token is handed out again until less than
	// this remains.
	podTokenReuse = 5 * time.Minute
	// descriptionSummaryBytes bounds the prompt summary sent as an agent's
	// description (the contract allows 2000; a summary, not the whole prompt).
	descriptionSummaryBytes = 300

	// AnnotationStreamsAccess, set to "false", opts an agent's pods out of
	// receiving Streams tokens. An annotation (not a spec field) so toggling it
	// never changes the spec hash secret grants bind to.
	AnnotationStreamsAccess = "claw.run/streams-access"
)

// DefaultPodScopes are the scopes of tokens handed to agent pods unless the
// connection says otherwise: chat, plus reading and enqueueing work. Claiming
// and submitting stay with the dispatcher, which holds the leases. Always
// narrowed to what the Streams administrator approved for the runtime.
var DefaultPodScopes = []string{"conversations:read", "conversations:create", "messages:write", "work:read", "work:enqueue"}

// bindingScopes are what the dispatcher needs to work a queue.
var bindingScopes = []string{"work:read", "work:claim", "work:submit"}

// AllScopes are the agent scopes Streams defines, in display order.
var AllScopes = []string{"conversations:read", "conversations:create", "messages:write",
	"work:read", "work:enqueue", "work:claim", "work:submit"}

// Errors callers branch on.
var (
	// ErrNotConnected: the install has no Streams connection.
	ErrNotConnected = errors.New("this install is not connected to Streams")
	// ErrNoStreamsAccess: this agent (or run) gets no Streams token. The reason
	// is wrapped for operators; pods just see "no access".
	ErrNoStreamsAccess = errors.New("no Streams access")
	// ErrConnectExpired: the pending connect is unknown, used, expired, or was
	// started by someone else.
	ErrConnectExpired = errors.New("this connect attempt has expired or was already used — start again")
)

// RuntimeService owns the Streams connection. It is also the sync Runnable.
type RuntimeService struct {
	Store  store.Store
	Cipher secrets.Cipher
	// K8s lists Agents for sync and checks them before minting (nil = no agents).
	K8s client.Client
	// HTTPClient overrides the Streams transport (tests).
	HTTPClient *http.Client
	// Minter is this install's OIDC issuer. Nil = no issuer: connecting,
	// syncing, and minting all report ErrNoIssuer, and nothing else changes.
	Minter TokenMinter
	// Info describes this install to Streams.
	Info RuntimeInfo
	// Interval is the sync period (default 60s).
	Interval time.Duration

	now func() time.Time

	// syncMu serializes sync and connect: both read-modify-write the
	// connection row around a network call.
	syncMu sync.Mutex

	mu        sync.Mutex
	wake      chan struct{}
	podTokens map[string]*AgentToken // run id → cached pod token
}

func (s *RuntimeService) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now().UTC()
}

func (s *RuntimeService) info() RuntimeInfo { return s.Info.bounded() }

// IssuerURL is this install's OIDC issuer URL ("" when it has none).
func (s *RuntimeService) IssuerURL() string {
	if s == nil || s.Minter == nil {
		return ""
	}
	return s.Minter.Issuer()
}

// --- connect ---

// PendingConnect is what the console shows before sending the admin to
// Streams: where they are going and the issuer they should see there.
type PendingConnect struct {
	AuthorizeURL string
	// Binder is a secret for the browser that started the connect (kept in an
	// HttpOnly cookie). The OAuth state is its SHA-256, so only that browser
	// can finish the attempt.
	Binder      string
	State       string
	Issuer      string
	BaseURL     string
	RedirectURI string
	ExpiresAt   time.Time
}

// BeginConnect starts a browser (OAuth) connect: it persists a PKCE verifier
// and a random state, and returns the Streams approval URL. redirectURI must
// come from the install's configured console URL. createdBy binds the attempt
// to the admin who started it.
func (s *RuntimeService) BeginConnect(ctx context.Context, baseURL, redirectURI, createdBy string) (PendingConnect, error) {
	if s.Minter == nil {
		return PendingConnect{}, ErrNoIssuer
	}
	issuer := s.Minter.Issuer()
	if err := ValidIssuerURL(issuer); err != nil {
		return PendingConnect{}, err
	}
	base, err := ParseBaseURL(BaseURLOrDefault(baseURL))
	if err != nil {
		return PendingConnect{}, err
	}
	if err := ValidRedirectURI(redirectURI); err != nil {
		return PendingConnect{}, err
	}
	verifier, err := RandomURLToken(48)
	if err != nil {
		return PendingConnect{}, err
	}
	binder, err := RandomURLToken(32)
	if err != nil {
		return PendingConnect{}, err
	}
	state := PKCEChallenge(binder) // base64url(SHA-256(binder))
	verCT, err := s.Cipher.Encrypt([]byte(verifier), []byte(verifierAD))
	if err != nil {
		return PendingConnect{}, err
	}
	expires := s.clock().Add(EnrollmentTTL)
	e := store.StreamsEnrollment{State: state, BaseURL: base.String(), RedirectURI: redirectURI, VerifierCiphertext: verCT,
		CreatedBy: createdBy, ExpiresAt: expires.UTC().Format(time.RFC3339Nano)}
	if err := s.Store.Tx(ctx, func(tx store.Tx) error { return tx.CreateStreamsEnrollment(e) }); err != nil {
		return PendingConnect{}, err
	}
	info := s.info()
	u, err := AuthorizeURL(base.String(), issuer, redirectURI, state, verifier, info, info.Instance)
	if err != nil {
		return PendingConnect{}, err
	}
	return PendingConnect{AuthorizeURL: u, Binder: binder, State: state, Issuer: issuer, BaseURL: base.String(),
		RedirectURI: redirectURI, ExpiresAt: expires}, nil
}

// CancelConnect discards a pending browser connect (the admin declined).
func (s *RuntimeService) CancelConnect(ctx context.Context, state string) {
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		_, err := tx.ConsumeStreamsEnrollment(state)
		return err
	})
}

// CompleteConnect finishes a browser connect from the callback: state must
// match a pending attempt started by the same admin, and iss must be the
// Streams origin the admin was sent to. The pending attempt is consumed
// whatever happens next.
func (s *RuntimeService) CompleteConnect(ctx context.Context, state, code, iss, principal, actor string) (store.StreamsConnection, error) {
	if s.Minter == nil {
		return store.StreamsConnection{}, ErrNoIssuer
	}
	if state == "" || code == "" {
		return store.StreamsConnection{}, errors.New("the Streams callback carried no code")
	}
	var e store.StreamsEnrollment
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ConsumeStreamsEnrollment(state)
		e = got
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return store.StreamsConnection{}, ErrConnectExpired
	}
	if err != nil {
		return store.StreamsConnection{}, err
	}
	if exp, perr := time.Parse(time.RFC3339Nano, e.ExpiresAt); perr != nil || !s.clock().Before(exp) || e.CreatedBy != principal {
		return store.StreamsConnection{}, ErrConnectExpired
	}
	if strings.TrimRight(iss, "/") != e.BaseURL {
		return store.StreamsConnection{}, fmt.Errorf("the callback came from %q, not the Streams this install was connecting to (%s) — nothing was connected", iss, e.BaseURL)
	}
	verifier, err := s.Cipher.Decrypt(e.VerifierCiphertext, []byte(verifierAD))
	if err != nil {
		return store.StreamsConnection{}, fmt.Errorf("decrypt pending verifier: %w", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	got, err := ConnectRuntime(cctx, ConnectInput{BaseURL: e.BaseURL, Code: code, CodeVerifier: string(verifier),
		RedirectURI: e.RedirectURI, Minter: s.Minter, ControlSubject: ControlSubject, Info: s.info(), HTTPClient: s.HTTPClient})
	if err != nil {
		return store.StreamsConnection{}, connectFriendly(err)
	}
	ws, _ := json.Marshal(got.Workspaces)
	conn := store.StreamsConnection{BaseURL: e.BaseURL, RuntimeID: got.RuntimeID, Audience: got.Audience,
		RuntimeName: got.Name, OrganizationID: got.OrganizationID, Issuer: s.Minter.Issuer(),
		ControlSubject: got.ControlSubject, Workspaces: string(ws), Scopes: strings.Join(got.Scopes, " ")}
	return s.saveConnection(ctx, conn, got.Workspaces, actor, "oauth")
}

// ConnectWithAudience is the "From Streams" path: an administrator registered
// this install's issuer in Streams and pasted the audience Streams showed.
// The Streams origin is derived from the audience, and a first (additive,
// empty) sync confirms Streams accepts this install's tokens before anything
// is stored.
func (s *RuntimeService) ConnectWithAudience(ctx context.Context, audience, actor string) (store.StreamsConnection, error) {
	if s.Minter == nil {
		return store.StreamsConnection{}, ErrNoIssuer
	}
	base, id, err := ParseAudience(audience)
	if err != nil {
		return store.StreamsConnection{}, err
	}
	audience = strings.TrimSpace(audience)
	rt, err := NewRuntime(RuntimeConfig{BaseURL: base, Audience: audience, ControlSubject: ControlSubject,
		Minter: s.Minter, HTTPClient: s.HTTPClient})
	if err != nil {
		return store.StreamsConnection{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := rt.Sync(cctx, SyncRequest{Runtime: s.info(), Full: false})
	if err != nil {
		return store.StreamsConnection{}, runtimeFriendly(err)
	}
	if resp.Runtime.Audience != "" && resp.Runtime.Audience != audience {
		return store.StreamsConnection{}, errors.New("Streams answered for a different runtime than the audience names — nothing was connected")
	}
	ws, _ := json.Marshal(resp.Runtime.Workspaces)
	conn := store.StreamsConnection{BaseURL: base, RuntimeID: id, Audience: audience, RuntimeName: resp.Runtime.Name,
		OrganizationID: resp.Runtime.OrganizationID, Issuer: s.Minter.Issuer(), ControlSubject: ControlSubject,
		Workspaces: string(ws), Scopes: strings.Join(resp.Runtime.Scopes, " ")}
	return s.saveConnection(ctx, conn, resp.Runtime.Workspaces, actor, "audience")
}

// ValidRedirectURI enforces the contract's callback rules: HTTPS, or HTTP on
// loopback; no fragment or userinfo; at most 2048 bytes.
func ValidRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 2048 {
		return errors.New("the console URL must be an absolute URL without credentials or a fragment")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil
	}
	return errors.New("the console URL must use https (http is allowed only on localhost)")
}

func connectFriendly(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) {
		if errors.Is(err, ErrNoIssuer) {
			return err
		}
		return fmt.Errorf("couldn't reach Streams: %w", err)
	}
	switch ae.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest:
		return fmt.Errorf("Streams didn't accept this approval (HTTP %d%s). It may have expired or been used already, or Streams could not verify this install's token against the keys published at its issuer URL", ae.StatusCode, codeSuffix(ae))
	case http.StatusServiceUnavailable:
		return errors.New("Streams could not load this install's OIDC keys (HTTP 503). Streams must be able to reach the issuer URL from the internet over HTTPS")
	}
	return err
}

// saveConnection persists a new connection. Settings survive a reconnect to
// the same runtime; agent links do not survive a different one.
func (s *RuntimeService) saveConnection(ctx context.Context, conn store.StreamsConnection, workspaces []Workspace, actor, via string) (store.StreamsConnection, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if conn.ControlSubject == "" {
		conn.ControlSubject = ControlSubject
	}
	conn.ConnectedBy = actor
	conn.ConnectedAt = s.clock().UTC().Format(time.RFC3339Nano)
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		prev, perr := tx.GetStreamsConnection()
		switch {
		case perr == nil && prev.Audience == conn.Audience:
			conn.PodScopes, conn.DefaultWorkspaceID = prev.PodScopes, prev.DefaultWorkspaceID
		case perr == nil:
			// A different runtime: the old agent identities mean nothing here.
			if err := tx.DeleteStreamsConnection(); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		case !errors.Is(perr, store.ErrNotFound):
			return perr
		}
		conn.DefaultWorkspaceID = pickWorkspace(conn.DefaultWorkspaceID, workspaces)
		conn.PodScopes = strings.Join(intersect(strings.Fields(conn.PodScopes), strings.Fields(conn.Scopes)), " ")
		if err := tx.SetStreamsConnection(conn); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.connected", Actor: actor,
			Detail: map[string]any{"streams": conn.BaseURL, "runtime": conn.RuntimeID, "organization": conn.OrganizationID,
				"issuer": conn.Issuer, "scopes": conn.Scopes, "via": via}})
	})
	if err != nil {
		return store.StreamsConnection{}, err
	}
	s.dropPodTokens()
	s.TriggerSync()
	return conn, nil
}

// pickWorkspace keeps cur when the runtime still has it, else chooses the
// only workspace, else nothing (the operator must choose).
func pickWorkspace(cur string, all []Workspace) string {
	for _, w := range all {
		if w.ID == cur {
			return cur
		}
	}
	if len(all) == 1 {
		return all[0].ID
	}
	return ""
}

// intersect returns the members of want that are in allowed, in want's order.
func intersect(want, allowed []string) []string {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	var out []string
	for _, w := range want {
		if ok[w] {
			out = append(out, w)
		}
	}
	return out
}

// Disconnect removes the local connection and agent links. It cannot revoke
// the runtime in Streams — the operator does that there.
func (s *RuntimeService) Disconnect(ctx context.Context, actor string) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		conn, err := tx.GetStreamsConnection()
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotConnected
		}
		if err != nil {
			return err
		}
		if err := tx.DeleteStreamsConnection(); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.disconnected", Actor: actor,
			Detail: map[string]any{"streams": conn.BaseURL, "runtime": conn.RuntimeID}})
	})
	s.dropPodTokens()
	return err
}

// --- status + settings ---

// AgentLinkView is a link row plus what the console needs to act on it.
type AgentLinkView struct {
	store.StreamsAgentLink
	// Hosted: mapped to a kube-claw agent that exists.
	Hosted bool `json:"hosted"`
	// Adoptable: created in Streams and waiting for a kube-claw agent.
	Adoptable bool `json:"adoptable"`
	// LocalDisabled / PodAccess reflect the kube-claw agent's annotations.
	LocalDisabled bool `json:"localDisabled"`
	PodAccess     bool `json:"podAccess"`
}

// ConnectionStatus is everything an operator sees about the connection.
type ConnectionStatus struct {
	Connected bool `json:"connected"`
	// LocalIssuer is this install's OIDC issuer URL ("" = none configured, so
	// the connection cannot be made or used).
	LocalIssuer string `json:"localIssuer"`
	// IssuerChanged: this install's issuer URL is no longer the one Streams
	// has registered, so Streams will reject its tokens until it reconnects.
	IssuerChanged bool `json:"issuerChanged,omitempty"`
	store.StreamsConnection
	WorkspaceList   []Workspace     `json:"workspaces,omitempty"`
	ApprovedScopes  []string        `json:"approvedScopes,omitempty"`
	EffectiveScopes []string        `json:"effectivePodScopes,omitempty"`
	Agents          []AgentLinkView `json:"agents,omitempty"`
}

// Status reports the connection and its synced agents.
func (s *RuntimeService) Status(ctx context.Context) (ConnectionStatus, error) {
	st := ConnectionStatus{LocalIssuer: s.IssuerURL()}
	var conn store.StreamsConnection
	var links []store.StreamsAgentLink
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamsConnection()
		if err != nil {
			return err
		}
		conn = got
		links, err = tx.ListStreamsAgentLinks()
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Connected, st.StreamsConnection = true, conn
	st.WorkspaceList, st.ApprovedScopes, st.EffectiveScopes = workspacesOf(conn), strings.Fields(conn.Scopes), podScopesOf(conn)
	st.IssuerChanged = st.LocalIssuer != "" && conn.Issuer != "" && st.LocalIssuer != conn.Issuer
	local := s.localAgents(ctx)
	for _, l := range links {
		v := AgentLinkView{StreamsAgentLink: l, PodAccess: true}
		if a, ok := local[l.AgentNamespace+"/"+l.AgentName]; ok && l.AgentName != "" {
			v.Hosted, v.LocalDisabled, v.PodAccess = true, a.IsDisabled(), podAccessAllowed(&a)
		}
		v.Adoptable = !v.Hosted && l.Origin == OriginStreams && l.RuntimeState == StateUnlinked && !l.StreamsDisabled
		st.Agents = append(st.Agents, v)
	}
	return st, nil
}

func workspacesOf(c store.StreamsConnection) []Workspace {
	var out []Workspace
	_ = json.Unmarshal([]byte(c.Workspaces), &out)
	return out
}

// podScopesOf is what an agent pod's token carries: the operator's choice (or
// the defaults), never more than Streams approved for the runtime.
func podScopesOf(c store.StreamsConnection) []string {
	want := strings.Fields(c.PodScopes)
	if len(want) == 0 {
		want = DefaultPodScopes
	}
	return intersect(want, strings.Fields(c.Scopes))
}

// notApproved lists the members of want the connection is not approved for.
func notApproved(c store.StreamsConnection, want []string) []string {
	ok := map[string]bool{}
	for _, a := range strings.Fields(c.Scopes) {
		ok[a] = true
	}
	var missing []string
	for _, w := range want {
		if !ok[w] {
			missing = append(missing, w)
		}
	}
	return missing
}

// Connected reports whether the install has a connection.
func (s *RuntimeService) Connected(ctx context.Context) bool {
	if s == nil {
		return false
	}
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		_, err := tx.GetStreamsConnection()
		return err
	})
	return err == nil
}

// SetSettings changes the default workspace and/or the pod token scopes (nil
// keeps the current value). Pod scopes must be within the scopes the Streams
// administrator approved for the runtime.
func (s *RuntimeService) SetSettings(ctx context.Context, defaultWorkspaceID, podScopes *string, actor string) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		conn, err := tx.GetStreamsConnection()
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotConnected
		}
		if err != nil {
			return err
		}
		if defaultWorkspaceID != nil {
			id := strings.TrimSpace(*defaultWorkspaceID)
			ok := id == ""
			for _, w := range workspacesOf(conn) {
				ok = ok || w.ID == id
			}
			if !ok {
				return fmt.Errorf("workspace %q is not one this runtime is allowed in Streams", id)
			}
			conn.DefaultWorkspaceID = id
		}
		if podScopes != nil {
			scopes := strings.Fields(*podScopes)
			if missing := notApproved(conn, scopes); len(missing) > 0 {
				return fmt.Errorf("Streams has not approved this runtime for: %s. Approved scopes are: %s", strings.Join(missing, ", "), orNone(conn.Scopes))
			}
			sort.Strings(scopes)
			conn.PodScopes = strings.Join(scopes, " ")
		}
		if err := tx.SetStreamsConnection(conn); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.connection_settings", Actor: actor,
			Detail: map[string]any{"defaultWorkspace": conn.DefaultWorkspaceID, "podScopes": conn.PodScopes}})
	})
	if err == nil {
		s.dropPodTokens() // scope/workspace changes apply to the next token
	}
	return err
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}

func (s *RuntimeService) connection(ctx context.Context) (store.StreamsConnection, error) {
	var conn store.StreamsConnection
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamsConnection()
		conn = got
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return conn, ErrNotConnected
	}
	return conn, err
}

// runtimeFor builds the Streams client for the stored connection. This is the
// one place the token identity is chosen: iss is the minter's, aud is the
// connection's audience, and the control subject is the one Streams recorded.
func (s *RuntimeService) runtimeFor(conn store.StreamsConnection) (*Runtime, error) {
	if s.Minter == nil {
		return nil, ErrNoIssuer
	}
	control := conn.ControlSubject
	if control == "" {
		control = ControlSubject
	}
	return NewRuntime(RuntimeConfig{BaseURL: conn.BaseURL, Audience: conn.Audience, ControlSubject: control,
		Minter: s.Minter, HTTPClient: s.HTTPClient})
}

// --- sync ---

// SyncSummary is what one sync did.
type SyncSummary struct {
	Reported int         `json:"reported"`
	Agents   int         `json:"agents"`
	Adopt    int         `json:"adoptable"`
	Errors   []SyncError `json:"errors,omitempty"`
	SyncedAt string      `json:"syncedAt"`
}

// NeedLeaderElection: one replica syncs.
func (s *RuntimeService) NeedLeaderElection() bool { return true }

func (s *RuntimeService) wakeCh() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	return s.wake
}

// TriggerSync asks the loop to sync soon (after an agent changes). Never blocks.
func (s *RuntimeService) TriggerSync() {
	if s == nil {
		return
	}
	select {
	case s.wakeCh() <- struct{}{}:
	default:
	}
}

// Start runs the sync loop until ctx is cancelled.
func (s *RuntimeService) Start(ctx context.Context) error {
	iv := s.Interval
	if iv <= 0 {
		iv = DefaultSyncInterval
	}
	lg := logf.Log.WithName("streams-runtime")
	lg.Info("starting streams runtime sync", "interval", iv.String(), "issuer", s.IssuerURL())
	t := time.NewTicker(iv)
	defer t.Stop()
	wake := s.wakeCh()
	s.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-wake:
		}
		s.tick(ctx)
	}
}

func (s *RuntimeService) tick(ctx context.Context) {
	if !s.Connected(ctx) {
		return
	}
	if _, err := s.Sync(ctx); err != nil {
		logf.Log.WithName("streams-runtime").Error(err, "agent sync failed")
	}
}

// localAgents lists the kube-claw Agents, keyed "namespace/name".
func (s *RuntimeService) localAgents(ctx context.Context) map[string]clawv1alpha1.Agent {
	out := map[string]clawv1alpha1.Agent{}
	if s.K8s == nil {
		return out
	}
	var list clawv1alpha1.AgentList
	if err := s.K8s.List(ctx, &list); err != nil {
		return out
	}
	for _, a := range list.Items {
		out[a.Namespace+"/"+a.Name] = a
	}
	return out
}

// Sync pushes every kube-claw Agent to Streams (a full list) and records the
// reconciled view, including agents created in Streams that are waiting to be
// adopted here.
func (s *RuntimeService) Sync(ctx context.Context) (SyncSummary, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	sum, err := s.syncLocked(ctx)
	if err != nil && !errors.Is(err, ErrNotConnected) {
		msg := err.Error()
		if len(msg) > 400 {
			msg = msg[:400] + "…"
		}
		_ = s.Store.Tx(ctx, func(tx store.Tx) error {
			cur, gerr := tx.GetStreamsConnection()
			if gerr != nil {
				return gerr
			}
			return tx.SetStreamsConnectionStatus(cur.LastSyncAt, msg)
		})
	}
	return sum, err
}

func (s *RuntimeService) syncLocked(ctx context.Context) (SyncSummary, error) {
	conn, err := s.connection(ctx)
	if err != nil {
		return SyncSummary{}, err
	}
	rt, err := s.runtimeFor(conn)
	if err != nil {
		return SyncSummary{}, err
	}
	// A full sync marks everything we omit as missing, so never send one built
	// from a failed listing.
	var list clawv1alpha1.AgentList
	if s.K8s != nil {
		if err := s.K8s.List(ctx, &list); err != nil {
			return SyncSummary{}, fmt.Errorf("list agents: %w", err)
		}
	}
	if len(list.Items) > maxSyncAgents {
		return SyncSummary{}, fmt.Errorf("this install has %d agents; a Streams sync carries at most %d", len(list.Items), maxSyncAgents)
	}
	var links []store.StreamsAgentLink
	prompts := map[string]string{}
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ListStreamsAgentLinks()
		links = got
		if err != nil {
			return err
		}
		for _, a := range list.Items {
			if p, perr := tx.GetPrompt(a.Namespace, a.Name); perr == nil {
				prompts[a.Namespace+"/"+a.Name] = p.Content
			}
		}
		return nil
	}); err != nil {
		return SyncSummary{}, err
	}
	extOf := map[string]string{}  // "ns/name" → externalId
	heldBy := map[string]string{} // subject → externalId of an entry nothing here runs
	for _, l := range links {
		if l.AgentName != "" {
			extOf[l.AgentNamespace+"/"+l.AgentName] = l.ExternalID
		} else if l.Subject != "" {
			heldBy[l.Subject] = l.ExternalID
		}
	}
	req := SyncRequest{Runtime: s.info(), Full: true}
	sent := map[string]*clawv1alpha1.Agent{} // externalId → local agent
	for i := range list.Items {
		a := &list.Items[i]
		key := a.Namespace + "/" + a.Name
		// Streams keeps an agent's subject on its entry even after the agent
		// goes missing, and a subject names one entry only. So an entry that
		// already holds this agent's subject is the agent's entry: an agent
		// deleted and created again goes back to it (which matters when it
		// was adopted and so is not named <namespace>/<name>).
		ext := heldBy[AgentSubject(a.Namespace, a.Name)]
		if ext == "" {
			ext = extOf[key]
		}
		if ext == "" {
			ext = key
		}
		if len(ext) > maxExternalID {
			continue // can't happen with DNS-1123 names; never send an invalid id
		}
		if _, dup := sent[ext]; dup {
			continue
		}
		prompt := prompts[key]
		if prompt == "" && a.Spec.Model != nil {
			prompt = a.Spec.Model.SystemPrompt
		}
		sent[ext] = a
		req.Agents = append(req.Agents, SyncAgent{ExternalID: ext, Subject: AgentSubject(a.Namespace, a.Name),
			Name: agentDisplay(a), Description: CleanText(firstParagraph(prompt), descriptionSummaryBytes),
			Disabled: a.IsDisabled()})
	}
	sort.Slice(req.Agents, func(i, j int) bool { return req.Agents[i].ExternalID < req.Agents[j].ExternalID })
	sctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	resp, err := rt.Sync(sctx, req)
	cancel()
	if err != nil {
		return SyncSummary{}, runtimeFriendly(err)
	}
	now := s.clock().UTC().Format(time.RFC3339Nano)
	errOf := map[string]SyncError{}
	for _, e := range resp.Errors {
		errOf[e.ExternalID] = e
	}
	sum := SyncSummary{Reported: len(req.Agents), Agents: len(resp.Agents), Errors: resp.Errors, SyncedAt: now}
	scopesChanged := false
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		keep := map[string]bool{}
		for _, ra := range resp.Agents {
			l := store.StreamsAgentLink{ExternalID: ra.ExternalID, StreamsAgentID: ra.ID, Subject: ra.Subject, Origin: ra.Origin,
				RuntimeState: ra.RuntimeState, StreamsDisabled: ra.Disabled, Name: ra.Name, Description: ra.Description,
				Scope: ra.Scope, WorkspaceID: ra.WorkspaceID, SyncedAt: now}
			if a, ok := sent[ra.ExternalID]; ok {
				l.AgentNamespace, l.AgentName = a.Namespace, a.Name
			}
			if e, ok := errOf[ra.ExternalID]; ok {
				l.LastError = syncErrorText(e)
			}
			if l.AgentName == "" && l.Origin == OriginStreams && l.RuntimeState == StateUnlinked && !l.StreamsDisabled {
				sum.Adopt++
			}
			keep[l.ExternalID] = true
			if err := tx.SetStreamsAgentLink(l); err != nil {
				return err
			}
		}
		// Agents we reported that Streams did not take (e.g. over the plan's
		// agent count): keep a row so the reason shows next to the agent.
		for ext, a := range sent {
			if keep[ext] {
				continue
			}
			l := store.StreamsAgentLink{ExternalID: ext, AgentNamespace: a.Namespace, AgentName: a.Name,
				Origin: OriginRuntime, Name: agentDisplay(a), SyncedAt: now, LastError: "Streams did not register this agent"}
			if e, ok := errOf[ext]; ok {
				l.LastError = syncErrorText(e)
			}
			keep[ext] = true
			if err := tx.SetStreamsAgentLink(l); err != nil {
				return err
			}
		}
		for _, l := range links {
			if !keep[l.ExternalID] {
				if err := tx.DeleteStreamsAgentLink(l.ExternalID); err != nil {
					return err
				}
			}
		}
		cur, err := tx.GetStreamsConnection()
		if err != nil {
			return err
		}
		if cur.Audience != conn.Audience {
			return nil // reconnected elsewhere mid-sync: leave the new row alone
		}
		r := resp.Runtime
		if r.Name != "" {
			cur.RuntimeName = r.Name
		}
		if r.OrganizationID != "" {
			cur.OrganizationID = r.OrganizationID
		}
		if r.Issuer != "" {
			cur.Issuer = r.Issuer
		}
		if r.ControlSubject != "" {
			cur.ControlSubject = r.ControlSubject
		}
		if r.Scopes != nil {
			next := strings.Join(r.Scopes, " ")
			scopesChanged = next != cur.Scopes
			cur.Scopes = next
		}
		if r.Workspaces != nil {
			ws, _ := json.Marshal(r.Workspaces)
			cur.Workspaces = string(ws)
			cur.DefaultWorkspaceID = pickWorkspace(cur.DefaultWorkspaceID, r.Workspaces)
		}
		cur.LastSyncAt, cur.LastError = now, ""
		return tx.SetStreamsConnection(cur)
	})
	if scopesChanged {
		s.dropPodTokens()
	}
	return sum, err
}

func syncErrorText(e SyncError) string {
	msg := CleanText(e.Message, 300)
	switch e.Code {
	case "subject_conflict":
		msg = "another Streams entry of this runtime already has this agent's identity; adopt that entry for this agent" + suffix(msg)
	case "agent_limit":
		msg = "over the organization's included agent count in Streams" + suffix(msg)
	case "usage_budget_exhausted":
		msg = "the organization's Streams usage budget is exhausted" + suffix(msg)
	}
	if e.Code == "" {
		return msg
	}
	return e.Code + ": " + msg
}

func suffix(msg string) string {
	if msg == "" {
		return ""
	}
	return " (" + msg + ")"
}

func agentDisplay(a *clawv1alpha1.Agent) string {
	if n := CleanText(a.Spec.DisplayName, maxAgentNameBytes); n != "" {
		return n
	}
	return a.Name
}

// firstParagraph is the first non-empty line of a prompt: a short summary to
// show in the Streams directory without publishing the whole prompt.
func firstParagraph(prompt string) string {
	for _, line := range strings.Split(prompt, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

// --- adoption ---

// Adopt links an agent created in Streams (an unlinked row) to a kube-claw
// agent, then syncs so Streams learns the agent's subject. From then on the
// agent is reported under the Streams-chosen externalId. If the kube-claw
// agent already had its own pushed identity, that one is dropped from the
// report and Streams marks it missing.
func (s *RuntimeService) Adopt(ctx context.Context, externalID, namespace, name, actor string) error {
	if namespace == "" {
		namespace = "claw-agents"
	}
	if externalID == "" || name == "" {
		return errors.New("an externalId and a kube-claw agent are required")
	}
	if s.K8s != nil {
		var a clawv1alpha1.Agent
		if err := s.K8s.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &a); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("agent %s/%s not found", namespace, name)
			}
			return err
		}
	}
	// Held across release → link → report, so the loop cannot re-report the
	// agent's old entry in between.
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	released, err := s.releaseSubject(ctx, externalID, namespace, name)
	if err != nil {
		return err
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if _, err := tx.GetStreamsConnection(); errors.Is(err, store.ErrNotFound) {
			return ErrNotConnected
		} else if err != nil {
			return err
		}
		// Entries that just gave the subject up no longer run here.
		for _, ext := range released {
			old, err := tx.GetStreamsAgentLink(ext)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			old.Subject, old.AgentNamespace, old.AgentName, old.RuntimeState = "", "", "", StateSuspended
			if err := tx.SetStreamsAgentLink(old); err != nil {
				return err
			}
		}
		l, err := tx.GetStreamsAgentLink(externalID)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("Streams has no agent %q for this runtime — sync, then try again", externalID)
		}
		if err != nil {
			return err
		}
		if l.AgentName != "" && (l.AgentNamespace != namespace || l.AgentName != name) {
			return fmt.Errorf("%q is already linked to agent %s/%s", externalID, l.AgentNamespace, l.AgentName)
		}
		if l.StreamsDisabled {
			return fmt.Errorf("%q is disabled in Streams", externalID)
		}
		if prev, err := tx.GetStreamsAgentLinkByAgent(namespace, name); err == nil && prev.ExternalID != externalID {
			if err := tx.DeleteStreamsAgentLink(prev.ExternalID); err != nil {
				return err
			}
		}
		l.AgentNamespace, l.AgentName = namespace, name
		if err := tx.SetStreamsAgentLink(l); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.agent_adopted", Actor: actor,
			Detail: map[string]any{"externalId": externalID, "streamsAgent": l.StreamsAgentID, "agent": namespace + "/" + name}})
	})
	if err != nil {
		return err
	}
	// Report it now so the agent is active (and can get tokens) at once; if
	// Streams is unreachable the loop does it within a minute.
	if _, serr := s.syncLocked(ctx); serr != nil {
		s.TriggerSync()
	}
	return nil
}

// releaseSubject frees the agent's subject from any other Streams entry of
// this runtime before an adoption. Streams lets a subject name exactly one
// agent and keeps it on an entry even once that entry is missing, so an agent
// that was already pushed (or had adopted something else) must give its
// subject up there first: the old entry is reported once more, out of service
// and with no subject, and the next full sync omits it.
func (s *RuntimeService) releaseSubject(ctx context.Context, externalID, namespace, name string) ([]string, error) {
	conn, err := s.connection(ctx)
	if err != nil {
		return nil, err
	}
	subject := AgentSubject(namespace, name)
	var release []SyncAgent
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		target, err := tx.GetStreamsAgentLink(externalID)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("Streams has no agent %q for this runtime — sync, then try again", externalID)
		}
		if err != nil {
			return err
		}
		if target.AgentName != "" && (target.AgentNamespace != namespace || target.AgentName != name) {
			return fmt.Errorf("%q is already linked to agent %s/%s", externalID, target.AgentNamespace, target.AgentName)
		}
		if target.StreamsDisabled {
			return fmt.Errorf("%q is disabled in Streams", externalID)
		}
		links, err := tx.ListStreamsAgentLinks()
		for _, l := range links {
			if l.ExternalID != externalID && l.Subject == subject && l.StreamsAgentID != "" {
				release = append(release, SyncAgent{ExternalID: l.ExternalID, Name: CleanText(l.Name, maxAgentNameBytes),
					Description: CleanText(l.Description, maxAgentDescBytes), Disabled: true})
			}
		}
		return err
	}); err != nil {
		return nil, err
	}
	if len(release) == 0 {
		return nil, nil
	}
	rt, err := s.runtimeFor(conn)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	resp, err := rt.Sync(sctx, SyncRequest{Runtime: s.info(), Full: false, Agents: release})
	if err != nil {
		return nil, runtimeFriendly(err)
	}
	var released []string
	for _, r := range release {
		for _, e := range resp.Errors {
			if e.ExternalID == r.ExternalID {
				return nil, fmt.Errorf("Streams would not release this agent's identity from %q: %s", r.ExternalID, syncErrorText(e))
			}
		}
		released = append(released, r.ExternalID)
	}
	return released, nil
}

// --- tokens ---

func podAccessAllowed(a *clawv1alpha1.Agent) bool {
	return !strings.EqualFold(strings.TrimSpace(a.Annotations[AnnotationStreamsAccess]), "false")
}

// agentAccess decides whether a kube-claw agent may get a Streams token now,
// and for which workspace. forPod additionally honors the per-agent opt-out.
// Every refusal wraps ErrNoStreamsAccess (or is ErrNotConnected / ErrNoIssuer)
// with a reason an operator can read.
func (s *RuntimeService) agentAccess(ctx context.Context, namespace, name, workspaceHint string, forPod bool) (store.StreamsConnection, store.StreamsAgentLink, string, error) {
	var conn store.StreamsConnection
	var link store.StreamsAgentLink
	if s.Minter == nil {
		return conn, link, "", ErrNoIssuer
	}
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamsConnection()
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotConnected
		}
		if err != nil {
			return err
		}
		conn = got
		link, err = tx.GetStreamsAgentLinkByAgent(namespace, name)
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: agent %s/%s is not synced to Streams yet", ErrNoStreamsAccess, namespace, name)
		}
		return err
	})
	if err != nil {
		return conn, link, "", err
	}
	deny := func(why string) (store.StreamsConnection, store.StreamsAgentLink, string, error) {
		return conn, link, "", fmt.Errorf("%w: agent %s/%s %s", ErrNoStreamsAccess, namespace, name, why)
	}
	switch {
	case link.StreamsAgentID == "":
		return deny("is not registered in Streams (" + link.LastError + ")")
	case link.StreamsDisabled:
		return deny("is disabled in Streams")
	case link.RuntimeState != StateActive:
		return deny("is " + orNone(link.RuntimeState) + " in Streams")
	}
	if s.K8s != nil {
		var a clawv1alpha1.Agent
		if err := s.K8s.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &a); err != nil {
			if apierrors.IsNotFound(err) {
				return deny("no longer exists")
			}
			return conn, link, "", err
		}
		if a.IsDisabled() {
			return deny("is disabled")
		}
		if forPod && !podAccessAllowed(&a) {
			return deny("has opted out of Streams access (" + AnnotationStreamsAccess + "=false)")
		}
	}
	ws := conn.DefaultWorkspaceID
	if workspaceHint != "" {
		ws = workspaceHint
	}
	if link.Scope == "workspace" && link.WorkspaceID != "" {
		ws = link.WorkspaceID
	}
	if ws == "" {
		return deny("has no workspace: choose the connection's default workspace")
	}
	return conn, link, ws, nil
}

// exchangeFor obtains a Streams token for a kube-claw agent. The subject is
// always computed here from the agent — callers cannot choose one.
func (s *RuntimeService) exchangeFor(ctx context.Context, namespace, name, workspaceHint string, scopes []string, forPod bool, extra map[string]any) (*AgentToken, store.StreamsConnection, error) {
	conn, _, ws, err := s.agentAccess(ctx, namespace, name, workspaceHint, forPod)
	if err != nil {
		return nil, conn, err
	}
	if missing := notApproved(conn, scopes); len(missing) > 0 {
		return nil, conn, fmt.Errorf("%w: Streams has not approved this runtime for %s (approved: %s). Reconnect and approve them in Streams", ErrNoStreamsAccess, strings.Join(missing, ", "), orNone(conn.Scopes))
	}
	if len(scopes) == 0 {
		return nil, conn, fmt.Errorf("%w: no scopes are approved for agent pods", ErrNoStreamsAccess)
	}
	rt, err := s.runtimeFor(conn)
	if err != nil {
		return nil, conn, err
	}
	mctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tok, err := rt.ExchangeAgentToken(mctx, AgentSubject(namespace, name), ws, scopes, extra)
	if err != nil {
		return nil, conn, runtimeMintError{mintFriendly(err, namespace+"/"+name)}
	}
	return tok, conn, nil
}

// runtimeMintError marks a token-exchange failure that already reads well to
// an operator (so callers don't wrap it as a bad pasted credential).
type runtimeMintError struct{ error }

func (e runtimeMintError) Unwrap() error { return e.error }

// mintFriendly explains a refused exchange. Streams answers invalid_grant for
// every token failure without saying which.
func mintFriendly(err error, agent string) error {
	var ae *APIError
	if errors.As(err, &ae) && (ae.StatusCode == http.StatusBadRequest || ae.StatusCode == http.StatusUnauthorized) {
		return fmt.Errorf("Streams refused a token for agent %s (HTTP %d%s). The agent may be disabled or not active there, the workspace or scopes may not be approved for this runtime, or the runtime was revoked", agent, ae.StatusCode, codeSuffix(ae))
	}
	return runtimeFriendly(err)
}

// PodToken is what an agent pod receives: its own agent's short-lived token.
type PodToken struct {
	Token       string   `json:"token"`
	ExpiresAt   int64    `json:"expiresAt"` // unix seconds
	BaseURL     string   `json:"baseUrl"`
	WorkspaceID string   `json:"workspaceId"`
	AgentID     string   `json:"agentId"`
	Scopes      []string `json:"scopes"`
}

// PodToken returns the Streams token for a run's agent, exchanging for a new
// one when the run has none with at least five minutes left. The controller
// does the exchange: the pod never holds a token from this install's issuer,
// only the resulting Streams agent token. It returns an error wrapping
// ErrNoStreamsAccess (or ErrNotConnected / ErrNoIssuer) when the run gets
// none. The token is never stored or logged; each mint is audited with the
// Streams session id.
func (s *RuntimeService) PodToken(ctx context.Context, runID string) (PodToken, error) {
	var run store.Run
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetRun(runID)
		run = got
		return err
	}); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return PodToken{}, fmt.Errorf("%w: unknown run", ErrNoStreamsAccess)
		}
		return PodToken{}, err
	}
	if run.Phase == "Succeeded" || run.Phase == "Failed" {
		s.forgetPodToken(runID)
		return PodToken{}, fmt.Errorf("%w: the run has finished", ErrNoStreamsAccess)
	}
	// Access is re-checked on every call, so a disable, opt-out, or disconnect
	// stops handing out even a cached token.
	conn, link, ws, err := s.agentAccess(ctx, run.AgentNamespace, run.AgentName, "", true)
	if err != nil {
		s.forgetPodToken(runID)
		return PodToken{}, err
	}
	now := s.clock()
	s.mu.Lock()
	cached := s.podTokens[runID]
	s.mu.Unlock()
	if cached != nil && cached.AgentID == link.StreamsAgentID && cached.WorkspaceID == ws && cached.ExpiresAt.Sub(now) >= podTokenReuse {
		return podTokenOf(cached, conn), nil
	}
	tok, conn, err := s.exchangeFor(ctx, run.AgentNamespace, run.AgentName, "", podScopesOf(conn), true,
		map[string]any{"run_id": runID})
	if err != nil {
		return PodToken{}, err
	}
	if tok.AgentID == "" {
		tok.AgentID = link.StreamsAgentID
	}
	s.mu.Lock()
	if s.podTokens == nil {
		s.podTokens = map[string]*AgentToken{}
	}
	for id, t := range s.podTokens {
		if !t.ExpiresAt.After(now) {
			delete(s.podTokens, id)
		}
	}
	s.podTokens[runID] = tok
	s.mu.Unlock()
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "streams.pod_token_minted", RunID: runID, Actor: "controller",
			Detail: map[string]any{"agent": run.AgentNamespace + "/" + run.AgentName, "streamsAgent": tok.AgentID,
				"workspace": tok.WorkspaceID, "session": tok.SessionID, "scopes": strings.Join(tok.Scopes, " "),
				"expiresAt": tok.ExpiresAt.UTC().Format(time.RFC3339)}})
	})
	return podTokenOf(tok, conn), nil
}

func podTokenOf(t *AgentToken, conn store.StreamsConnection) PodToken {
	return PodToken{Token: t.AccessToken, ExpiresAt: t.ExpiresAt.Unix(), BaseURL: conn.BaseURL,
		WorkspaceID: t.WorkspaceID, AgentID: t.AgentID, Scopes: t.Scopes}
}

func (s *RuntimeService) forgetPodToken(runID string) {
	s.mu.Lock()
	delete(s.podTokens, runID)
	s.mu.Unlock()
}

func (s *RuntimeService) dropPodTokens() {
	s.mu.Lock()
	s.podTokens = nil
	s.mu.Unlock()
}

// runtimeTokens is the tokenSource of a binding that has no credential of its
// own: tokens for the binding's agent come from the connection, cached until
// shortly before expiry, and re-obtained once after a 401.
type runtimeTokens struct {
	svc             *RuntimeService
	namespace, name string
	workspace       string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (t *runtimeTokens) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && time.Now().Before(t.expires) {
		return t.token, nil
	}
	tok, _, err := t.svc.exchangeFor(ctx, t.namespace, t.name, t.workspace, bindingScopes, false, nil)
	if err != nil {
		return "", err
	}
	life := time.Until(tok.ExpiresAt)
	margin := life / 10
	if margin > 30*time.Second {
		margin = 30 * time.Second
	}
	t.token, t.expires = tok.AccessToken, tok.ExpiresAt.Add(-margin)
	return t.token, nil
}

func (t *runtimeTokens) invalidate() {
	t.mu.Lock()
	t.token = ""
	t.mu.Unlock()
}

// AgentClient builds a Streams work client that acts as a kube-claw agent
// through the connection (no pasted credential).
func (s *RuntimeService) AgentClient(ctx context.Context, namespace, name, workspaceID string) (*Client, store.StreamsConnection, error) {
	conn, err := s.connection(ctx)
	if err != nil {
		return nil, conn, err
	}
	if s.Minter == nil {
		return nil, conn, ErrNoIssuer
	}
	c, err := newClientWithTokens(conn.BaseURL, workspaceID, s.HTTPClient,
		&runtimeTokens{svc: s, namespace: namespace, name: name, workspace: workspaceID})
	return c, conn, err
}
