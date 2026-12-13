// Package streams integrates kube-claw with Streams work queues (DESIGN.md
// §25): a binding connects one Streams stream to a kube-claw agent, and the
// dispatcher claims queued work items with the binding's agent credential and
// launches one sandboxed run per item.
//
// client.go is a small, standard-library REST client for the Streams agent Work
// API (claim / renew / release / submit + credential exchange) and task-thread
// messages. It mirrors the
// official Go SDK's safety rules — HTTPS only (except loopback and in-cluster
// service hosts), no redirects, no cookies, bounded responses, no automatic
// retries of writes — without importing it (the SDK is a private module; this
// repo is public).
package streams

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxResponseBytes = 8 << 20

// Stream is the subset of a Streams stream ("queue" on the wire) we use.
type Stream struct {
	ID             string          `json:"id"`
	WorkspaceID    string          `json:"workspaceId"`
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	OutputSchema   json.RawMessage `json:"outputSchema,omitempty"`
	LeaseSeconds   int             `json:"leaseSeconds"`
	ApprovalPolicy string          `json:"approvalPolicy"`
	// Paused: an editor stopped agents taking work from the stream. Claims are
	// refused (409 stream_paused); renew, release and submit keep working.
	Paused bool         `json:"paused"`
	Pause  *StreamPause `json:"pause,omitempty"`
}

// StreamPause says who paused a stream, when, and why (present while paused).
type StreamPause struct {
	Actor struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"actor"`
	At     string `json:"at"`
	Reason string `json:"reason,omitempty"`
}

// Lease is a reservation's public metadata (the token is returned separately).
type Lease struct {
	Generation int    `json:"generation"`
	ExpiresAt  string `json:"expiresAt"`
}

// Item is the subset of a Streams work item ("task") we use.
type Item struct {
	ID           string          `json:"id"`
	QueueID      string          `json:"queueId"`
	Title        string          `json:"title"`
	ExternalKey  string          `json:"externalKey,omitempty"`
	Status       string          `json:"status"`
	Input        json.RawMessage `json:"input"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	// ThreadID names the task's discussion thread when Streams has task threads
	// on. Opaque: always taken from the task, never built.
	ThreadID string `json:"threadId,omitempty"`
	Lease    *Lease `json:"lease,omitempty"`
	Attempts []struct {
		Generation int `json:"generation"`
	} `json:"attempts"`
}

// Claim is a successful reservation: the item plus its secret lease token.
type Claim struct {
	Item       Item
	LeaseToken string
}

// APIError is a non-2xx Streams response. Message is kept ONLY for the
// validation codes an agent can act on (invalid_work — Streams' code for
// schema/command validation — plus invalid_output/input/command) — other
// bodies may echo sensitive data and are dropped. RetryAfter carries a 429's
// Retry-After delay.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("streams: HTTP %d", e.StatusCode)
	if e.Code != "" {
		msg += " (" + e.Code + ")"
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// IsValidation reports whether err is Streams rejecting the payload itself
// (e.g. output that fails the item's schema) — fixable by the caller.
func IsValidation(err error) bool {
	return IsCode(err, "invalid_work", "invalid_output", "invalid_input")
}

// RateLimited reports whether err is a Streams rate-limit refusal (HTTP 429
// rate_limited, or this client holding back until an earlier one's
// Retry-After passes) and how long to wait before trying again.
func RateLimited(err error) (time.Duration, bool) {
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	return ae.RetryAfter, true
}

// IsCode reports whether err is a Streams APIError with one of the codes.
func IsCode(err error, codes ...string) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	for _, c := range codes {
		if ae.Code == c {
			return true
		}
	}
	return false
}

// Client calls one Streams origin with one agent credential.
//
// Streams budgets agent traffic per credential (work commands and thread
// posts separately; reads are free) and answers 429 with Retry-After once a
// budget is spent. A Client remembers that answer: until the delay passes it
// refuses the same kind of call itself, without a request, so every binding
// sharing the Client (the Service shares one per credential) backs off
// together instead of each finding out separately.
type Client struct {
	base      *url.URL
	http      *http.Client
	tokens    tokenSource
	workspace string

	// now is the clock for the rate-limit gates (the Service's clock in tests).
	now func() time.Time

	mu           sync.Mutex
	gates        map[budget]time.Time // budget → no call before this time
	threadDenied time.Time            // insufficient_scope on a thread: don't probe again before this
}

// budget is a Streams per-credential traffic budget.
type budget string

const (
	workBudget    budget = "work commands"
	messageBudget budget = "thread messages"
)

// DefaultRetryAfter is used when a 429 carries no usable Retry-After.
const DefaultRetryAfter = 30 * time.Second

func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// held returns a local refusal while a budget is waiting out a 429.
func (c *Client) held(b budget) error {
	c.mu.Lock()
	until := c.gates[b]
	c.mu.Unlock()
	now := c.clock()
	if until.IsZero() || !now.Before(until) {
		return nil
	}
	wait := until.Sub(now).Round(time.Second)
	if wait < time.Second {
		wait = time.Second
	}
	return &APIError{StatusCode: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: wait,
		Message: fmt.Sprintf("waiting out the Streams %s rate limit", b)}
}

// noteLimit records a 429 on a budget so later calls wait it out.
func (c *Client) noteLimit(b budget, err error) {
	ra, ok := RateLimited(err)
	if !ok {
		return
	}
	until := c.clock().Add(ra)
	c.mu.Lock()
	if c.gates == nil {
		c.gates = map[budget]time.Time{}
	}
	if until.After(c.gates[b]) {
		c.gates[b] = until
	}
	c.mu.Unlock()
}

type tokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Config builds a Client. ClientID "" means Secret is a fixed agent bearer
// token; otherwise Secret is the OAuth client secret for ClientID and access
// tokens are exchanged (and cached) via client credentials.
type Config struct {
	BaseURL     string
	ClientID    string
	Secret      string
	WorkspaceID string        // optional constraint; must match the credential
	HTTPClient  *http.Client  // optional (tests); redirects are always refused
	Timeout     time.Duration // per-request timeout (default 30s)
}

// DefaultBaseURL is Streams cloud. Only self-hosted Streams needs another origin.
const DefaultBaseURL = "https://app.streams.team"

// BaseURLOrDefault returns raw, or Streams cloud when raw is blank.
func BaseURLOrDefault(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return DefaultBaseURL
	}
	return raw
}

// NewClient validates the origin (blank = Streams cloud) and builds a client.
func NewClient(cfg Config) (*Client, error) {
	base, err := ParseBaseURL(BaseURLOrDefault(cfg.BaseURL))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Secret) == "" {
		return nil, errors.New("streams: a credential is required")
	}
	c := &Client{base: base, http: hardenedHTTP(cfg.HTTPClient, cfg.Timeout), workspace: cfg.WorkspaceID}
	if cfg.ClientID == "" {
		c.tokens = fixedToken(cfg.Secret)
	} else {
		c.tokens = &clientCredentials{c: c, id: cfg.ClientID, secret: cfg.Secret}
	}
	return c, nil
}

// newClientWithTokens builds a Client whose bearer tokens come from src (the
// runtime connection mints them — runtime_tokens.go) instead of a pasted
// credential.
func newClientWithTokens(baseURL, workspaceID string, hc *http.Client, src tokenSource) (*Client, error) {
	base, err := ParseBaseURL(BaseURLOrDefault(baseURL))
	if err != nil {
		return nil, err
	}
	return &Client{base: base, http: hardenedHTTP(hc, 0), workspace: workspaceID, tokens: src}, nil
}

// hardenedHTTP copies hc (or starts fresh) with the transport rules every
// Streams call follows: no cookie jar, no redirects, a request timeout.
func hardenedHTTP(in *http.Client, timeout time.Duration) *http.Client {
	hc := &http.Client{}
	if in != nil {
		*hc = *in
	}
	hc.Jar = nil
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if hc.Timeout == 0 {
		hc.Timeout = timeout
		if hc.Timeout == 0 {
			hc.Timeout = 30 * time.Second
		}
	}
	return hc
}

// ParseBaseURL accepts a bare origin. HTTPS is required except for loopback
// and in-cluster service hosts (*.svc, *.svc.cluster.local), where TLS is
// typically terminated elsewhere.
func ParseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("streams: base URL must be an origin like https://app.streams.team")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("streams: base URL must be a bare origin (no path, credentials, or query)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !insecureOK(u.Hostname()) {
			return nil, errors.New("streams: base URL must use https (http is allowed only for localhost and in-cluster .svc hosts)")
		}
	default:
		return nil, errors.New("streams: base URL must use https")
	}
	u.Path = ""
	return u, nil
}

func insecureOK(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type fixedToken string

func (t fixedToken) Token(context.Context) (string, error) { return string(t), nil }

// clientCredentials exchanges an agent's OAuth client credentials for short
// access tokens, caching each until shortly before expiry.
type clientCredentials struct {
	c          *Client
	id, secret string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (s *clientCredentials) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && time.Now().Before(s.expires) {
		return s.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.base.String()+"/api/agents/oauth/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	pair := url.QueryEscape(s.id) + ":" + url.QueryEscape(s.secret)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(pair)))
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := s.c.send(req, &out); err != nil {
		return "", fmt.Errorf("streams token exchange: %w", err)
	}
	if out.AccessToken == "" {
		return "", errors.New("streams token exchange: empty access token")
	}
	life := time.Duration(out.ExpiresIn) * time.Second
	margin := life / 10
	if margin > 30*time.Second {
		margin = 30 * time.Second
	}
	s.token, s.expires = out.AccessToken, time.Now().Add(life-margin)
	return s.token, nil
}

// invalidator is a tokenSource whose cached token can be dropped after a 401.
type invalidator interface{ invalidate() }

// invalidate drops a cached access token (after a 401) so the next call
// re-exchanges instead of reusing a revoked token until its stated expiry.
func (s *clientCredentials) invalidate() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// command is the Streams Work command envelope.
type command struct {
	Type           string         `json:"type"`
	WorkspaceID    string         `json:"workspaceId,omitempty"`
	QueueID        string         `json:"queueId"`
	ItemID         string         `json:"itemId,omitempty"`
	IdempotencyKey string         `json:"idempotencyKey,omitempty"`
	Data           map[string]any `json:"data"`
}

type commandResult struct {
	Item       *Item  `json:"item"`
	LeaseToken string `json:"leaseToken"`
	Message    string `json:"message"`
}

func (c *Client) execute(ctx context.Context, cmd command) (*commandResult, error) {
	if err := c.held(workBudget); err != nil {
		return nil, err
	}
	if cmd.Data == nil {
		cmd.Data = map[string]any{}
	}
	cmd.WorkspaceID = c.workspace
	body, err := json.Marshal(cmd)
	if err != nil {
		return nil, err
	}
	var out commandResult
	if err := c.authed(ctx, http.MethodPost, "/api/work/commands", nil, body, &out); err != nil {
		c.noteLimit(workBudget, err)
		return nil, err
	}
	return &out, nil
}

// ClaimNext reserves the next eligible item in a stream. It returns (nil, nil)
// when no work is available. Reuse idemKey to retry a claim whose response was
// lost — Streams replays the same reservation instead of taking a second item.
func (c *Client) ClaimNext(ctx context.Context, streamID, idemKey string) (*Claim, error) {
	res, err := c.execute(ctx, command{Type: "item.claim", QueueID: streamID, IdempotencyKey: idemKey})
	if err != nil {
		return nil, err
	}
	if res.Item == nil {
		return nil, nil
	}
	if res.LeaseToken == "" || res.Item.Lease == nil {
		return nil, errors.New("streams: claim returned no lease")
	}
	return &Claim{Item: *res.Item, LeaseToken: res.LeaseToken}, nil
}

// Renew extends an active reservation by the stream's lease duration.
func (c *Client) Renew(ctx context.Context, streamID, itemID, leaseToken string, generation int) (*Item, error) {
	res, err := c.execute(ctx, command{Type: "item.renew", QueueID: streamID, ItemID: itemID,
		Data: map[string]any{"leaseToken": leaseToken, "generation": generation}})
	if err != nil {
		return nil, err
	}
	return res.Item, nil
}

// Release returns a reserved item to the queue.
func (c *Client) Release(ctx context.Context, streamID, itemID, leaseToken string, generation int, idemKey string) error {
	_, err := c.execute(ctx, command{Type: "item.release", QueueID: streamID, ItemID: itemID, IdempotencyKey: idemKey,
		Data: map[string]any{"leaseToken": leaseToken, "generation": generation}})
	return err
}

// Submit records a result for a reserved item, releasing the reservation.
// Streams validates output against the item's pinned output schema.
func (c *Client) Submit(ctx context.Context, streamID, itemID, leaseToken string, generation int,
	output json.RawMessage, outcome, idemKey string) (*Item, error) {
	data := map[string]any{"leaseToken": leaseToken, "generation": generation, "output": output}
	if outcome != "" {
		data["outcome"] = outcome
	}
	res, err := c.execute(ctx, command{Type: "item.submit", QueueID: streamID, ItemID: itemID, IdempotencyKey: idemKey, Data: data})
	if err != nil {
		return nil, err
	}
	return res.Item, nil
}

// GetStream reads a stream's metadata (name, schema, lease duration). Used to
// validate a binding's credential and stream grant when it's created.
func (c *Client) GetStream(ctx context.Context, streamID string) (*Stream, error) {
	q := url.Values{"queueId": {streamID}, "limit": {"1"}}
	var out struct {
		Queues []Stream `json:"queues"`
	}
	if err := c.authed(ctx, http.MethodGet, "/api/work", q, nil, &out); err != nil {
		return nil, err
	}
	for i := range out.Queues {
		if out.Queues[i].ID == streamID {
			return &out.Queues[i], nil
		}
	}
	return nil, &APIError{StatusCode: http.StatusNotFound, Code: "not_found",
		Message: "stream not visible to this agent (check the stream's agent grants)"}
}

// ThreadMessage is one message in a task thread.
type ThreadMessage struct {
	ID        string `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"createdAt"`
	Sender    struct {
		ID   string `json:"id"`
		Kind string `json:"kind"` // human | agent
		Name string `json:"name"`
	} `json:"sender"`
}

// ThreadPage is a page of thread messages. Pass NextCursor as after to read on.
type ThreadPage struct {
	Messages   []ThreadMessage `json:"messages"`
	NextCursor int             `json:"nextCursor"`
	HasMore    bool            `json:"hasMore"`
}

// ThreadMessages reads a task thread after a cursor (0 = from the start).
// Needs conversations:read; reads are not rate limited. A thread nobody has
// posted to reads as an empty page.
func (c *Client) ThreadMessages(ctx context.Context, threadID string, after, limit int) (*ThreadPage, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	q := url.Values{"after": {fmt.Sprint(after)}, "limit": {fmt.Sprint(limit)}}
	var out ThreadPage
	if err := c.authed(ctx, http.MethodGet, "/api/conversations/"+url.PathEscape(threadID)+"/messages", q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PostThreadMessage posts to a task thread. Needs messages:write and counts
// against the credential's message budget. Retrying with the same
// idempotencyKey returns the original message instead of posting twice.
func (c *Client) PostThreadMessage(ctx context.Context, threadID, body, idemKey string) (*ThreadMessage, error) {
	if err := c.held(messageBudget); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(map[string]string{"body": body, "idempotencyKey": idemKey})
	if err != nil {
		return nil, err
	}
	var out ThreadMessage
	if err := c.authed(ctx, http.MethodPost, "/api/conversations/"+url.PathEscape(threadID)+"/messages", nil, raw, &out); err != nil {
		c.noteLimit(messageBudget, err)
		return nil, err
	}
	return &out, nil
}

// threadScopeMissing reports (and remembers for a while) that this credential
// can't use task threads, so callers stop probing on every task.
func (c *Client) threadScopeMissing(err error) bool {
	if !IsCode(err, "insufficient_scope") {
		return false
	}
	c.mu.Lock()
	c.threadDenied = c.clock().Add(10 * time.Minute)
	c.mu.Unlock()
	return true
}

// threadsDenied reports whether a recent call found the thread scopes missing.
func (c *Client) threadsDenied() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clock().Before(c.threadDenied)
}

// maxStreamPages bounds ListStreams; an agent with more streams than this is
// asked to pick by id.
const maxStreamPages = 20

// ListStreams returns every stream this credential's agent has been granted
// (Streams scopes GET /api/work to the token's agent and workspace), sorted by
// name. It follows the stream cursor; items are not needed, so the item page
// is kept to one.
func (c *Client) ListStreams(ctx context.Context) ([]Stream, error) {
	seen := map[string]bool{}
	var all []Stream
	cursor := ""
	for page := 0; page < maxStreamPages; page++ {
		q := url.Values{"limit": {"1"}}
		if cursor != "" {
			q.Set("queueCursor", cursor)
		}
		var out struct {
			Queues          []Stream `json:"queues"`
			NextQueueCursor string   `json:"nextQueueCursor"`
		}
		if err := c.authed(ctx, http.MethodGet, "/api/work", q, nil, &out); err != nil {
			return nil, err
		}
		for _, s := range out.Queues {
			if s.ID != "" && !seen[s.ID] {
				seen[s.ID] = true
				all = append(all, s)
			}
		}
		if out.NextQueueCursor == "" || out.NextQueueCursor == cursor {
			break
		}
		cursor = out.NextQueueCursor
	}
	sort.SliceStable(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	return all, nil
}

func (c *Client) authed(ctx context.Context, method, path string, q url.Values, body []byte, out any) error {
	for attempt := 0; ; attempt++ {
		tok, err := c.tokens.Token(ctx)
		if err != nil {
			return err
		}
		u := c.base.String() + path
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		var rdr io.Reader
		if body != nil {
			rdr = strings.NewReader(string(body))
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rdr)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		err = c.send(req, out)
		// A cached exchanged token can be revoked/rotated before its
		// stated expiry: re-exchange once. (Safe for writes — a 401 means the
		// request was rejected before any state change.)
		var ae *APIError
		if cc, ok := c.tokens.(invalidator); ok && attempt == 0 && errors.As(err, &ae) && ae.StatusCode == http.StatusUnauthorized {
			cc.invalidate()
			continue
		}
		return err
	}
}

func (c *Client) send(req *http.Request, out any) error { return sendJSON(c.http, req, out) }

// sendJSON performs one request with a bounded response and decodes a 2xx
// body into out. Non-2xx responses become *APIError (bodies mostly dropped).
func sendJSON(hc *http.Client, req *http.Request, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("streams: response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := apiError(resp.StatusCode, data)
		if resp.StatusCode == http.StatusTooManyRequests {
			e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), time.Now())
			if e.Code == "" {
				e.Code = "rate_limited"
			}
		}
		return e
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("streams: decode response: %w", err)
	}
	return nil
}

func apiError(status int, body []byte) *APIError {
	var env struct {
		Code    string `json:"code"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &env)
	e := &APIError{StatusCode: status, Code: env.Code}
	if e.Code == "" && validOAuthCode(env.Error) {
		e.Code = env.Error // OAuth error shape: {"error":"invalid_client"}
	}
	switch e.Code {
	case "invalid_work", "invalid_output", "invalid_input", "invalid_command":
		msg := env.Error
		if msg == "" {
			msg = env.Message
		}
		if len(msg) > 500 {
			msg = msg[:500] + "…"
		}
		e.Message = msg
	}
	return e
}

// retryAfter parses a Retry-After header (delay seconds or an HTTP date).
func retryAfter(h string, now time.Time) time.Duration {
	h = strings.TrimSpace(h)
	if n, err := strconv.Atoi(h); err == nil && n >= 0 {
		if n == 0 {
			return time.Second
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		if d := t.Sub(now); d > 0 {
			return d.Round(time.Second)
		}
		return time.Second
	}
	return DefaultRetryAfter
}

func validOAuthCode(s string) bool {
	switch s {
	case "invalid_client", "invalid_grant", "invalid_scope", "invalid_request", "unauthorized_client",
		"unsupported_grant_type", "temporarily_unavailable":
		return true
	}
	return false
}
