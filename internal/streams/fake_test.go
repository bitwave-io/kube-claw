package streams

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStreams is an in-memory stand-in for the Streams agent Work API: OAuth
// client credentials, GET /api/work (stream metadata), and the item.claim /
// renew / release / submit commands with lease tokens and generations. Like
// Streams it decodes strictly (unknown fields are refused), refuses claims on a
// paused stream (409 stream_paused, still charged), answers 429 rate_limited
// with Retry-After, and serves task threads (threadId on items, message reads
// and posts, 403 insufficient_scope for a work-only credential).
type fakeStreams struct {
	t  *testing.T
	mu sync.Mutex

	clientID, clientSecret string
	fixedToken             string
	issued                 map[string]bool // access tokens issued
	tokenExchanges         int

	stream        Stream
	extra         []Stream // more streams the agent can see, served on a second page
	outputSchema  string   // when set, submit output must be an object with a "summary" string
	items         []*fakeItem
	commands      []string // command types received, in order
	keys          []string // idempotency keys received, in order ("" = none)
	failNextRenew string   // error code to return on the next renew
	workReads     int      // GET /api/work requests

	// Rate limits: the next refuseWork work commands (refuseMessages thread
	// posts) get 429 with Retry-After: retryAfter seconds. Refused calls are
	// not recorded in commands.
	refuseWork, refuseMessages, retryAfter int

	// Task threads. threads=false: Streams has them off (no threadId).
	// noThreadScopes: the credential is work-only.
	refusedKeys []string // idempotency keys of refused (429) work commands

	// clock drives lease expiry (default: wall clock); tests share the
	// Service's clock with it.
	clock func() time.Time

	threads        bool
	noThreadScopes bool
	messages       map[string][]fakeMessage // thread id → messages
	posted         map[string]string        // thread id + key → message id
}

type fakeMessage struct {
	ID        string `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"createdAt"`
	Sender    struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"sender"`
}

type fakeItem struct {
	Item
	leaseToken string
	submitted  json.RawMessage
	outcome    string
}

func newFakeStreams(t *testing.T) (*fakeStreams, *httptest.Server) {
	f := &fakeStreams{t: t, clientID: "ac_test", clientSecret: "str_client_secret", issued: map[string]bool{},
		stream:  Stream{ID: "q-1", Name: "Ticker mapping", LeaseSeconds: 120, ApprovalPolicy: "automatic"},
		threads: true, messages: map[string][]fakeMessage{}, posted: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeStreams) addItem(id, title string, input string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it := &fakeItem{Item: Item{ID: id, QueueID: f.stream.ID, Title: title, Status: "queued", Input: json.RawMessage(input)}}
	if f.threads {
		it.ThreadID = "thread_task_" + f.stream.ID + "." + id
	}
	if f.outputSchema != "" {
		it.OutputSchema = json.RawMessage(f.outputSchema)
	}
	f.items = append(f.items, it)
}

func (f *fakeStreams) item(id string) *fakeItem {
	for _, it := range f.items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]string{"code": errCode, "error": msg})
}

// strict decodes like Streams: one JSON object, no unknown fields.
func strict(r *http.Request, out any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func (f *fakeStreams) limited(w http.ResponseWriter, n *int) bool {
	if *n <= 0 {
		return false
	}
	*n--
	w.Header().Set("Retry-After", fmt.Sprint(f.retryAfter))
	fail(w, http.StatusTooManyRequests, "rate_limited", "Agent request limit reached; retry after the cooldown")
	return true
}

// say adds a message to a thread as someone else (kind human or agent).
func (f *fakeStreams) say(threadID, kind, name, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := fakeMessage{ID: fmt.Sprintf("msg-%d", len(f.messages[threadID])+1), Body: body, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	m.Sender.ID, m.Sender.Kind, m.Sender.Name = name, kind, name
	f.messages[threadID] = append(f.messages[threadID], m)
}

func (f *fakeStreams) thread(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/conversations/"), "/messages")
	known := false
	for _, it := range f.items {
		known = known || (f.threads && it.ThreadID == id)
	}
	if !known {
		fail(w, http.StatusNotFound, "not_found", "Conversation not found")
		return
	}
	if f.noThreadScopes {
		fail(w, http.StatusForbidden, "insufficient_scope", "Agent token requires conversations:read")
		return
	}
	if r.Method == http.MethodGet {
		after, _ := strconv.Atoi(r.URL.Query().Get("after"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		all := f.messages[id]
		if after > len(all) {
			after = len(all)
		}
		end := after + limit
		if limit <= 0 || end > len(all) {
			end = len(all)
		}
		writeJSON(w, 200, map[string]any{"messages": append([]fakeMessage{}, all[after:end]...), "nextCursor": end, "hasMore": end < len(all), "version": len(all)})
		return
	}
	var in struct {
		Body           string `json:"body"`
		Audience       string `json:"audience"`
		IdempotencyKey string `json:"idempotencyKey"`
	}
	if err := strict(r, &in); err != nil || in.IdempotencyKey == "" || in.Body == "" {
		fail(w, 400, "invalid_json", "Invalid request JSON")
		return
	}
	if f.limited(w, &f.refuseMessages) {
		return
	}
	if mid, ok := f.posted[id+"\x00"+in.IdempotencyKey]; ok {
		for _, m := range f.messages[id] {
			if m.ID == mid {
				writeJSON(w, 201, m)
				return
			}
		}
	}
	m := fakeMessage{ID: fmt.Sprintf("msg-%d", len(f.messages[id])+1), Body: in.Body, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	m.Sender.ID, m.Sender.Kind, m.Sender.Name = "agt_kc", "agent", "kube-claw"
	f.messages[id] = append(f.messages[id], m)
	f.posted[id+"\x00"+in.IdempotencyKey] = m.ID
	writeJSON(w, 201, m)
}

func (f *fakeStreams) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/agents/oauth/token":
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
		raw, _ := base64.StdEncoding.DecodeString(auth)
		if string(raw) != f.clientID+":"+f.clientSecret || r.FormValue("grant_type") != "client_credentials" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
			return
		}
		f.tokenExchanges++
		tok := fmt.Sprintf("str_agt_%d", f.tokenExchanges)
		f.issued[tok] = true
		writeJSON(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 899})
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !f.issued[tok] && (f.fixedToken == "" || tok != f.fixedToken) {
		fail(w, http.StatusUnauthorized, "unauthenticated", "bad token")
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/conversations/") && strings.HasSuffix(r.URL.Path, "/messages"):
		f.thread(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/work":
		f.workReads++
		q := r.URL.Query()
		if id := q.Get("queueId"); id != "" {
			out := []Stream{}
			for _, s := range append([]Stream{f.stream}, f.extra...) {
				if s.ID == id {
					out = append(out, s)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"queues": out, "items": []Item{}})
			return
		}
		if q.Get("queueCursor") == "p2" {
			writeJSON(w, http.StatusOK, map[string]any{"queues": f.extra, "items": []Item{}})
			return
		}
		page := map[string]any{"queues": []Stream{}, "items": []Item{}}
		if f.stream.ID != "" {
			page["queues"] = []Stream{f.stream}
		}
		if len(f.extra) > 0 {
			page["nextQueueCursor"] = "p2"
		}
		writeJSON(w, http.StatusOK, page)
	case r.Method == http.MethodPost && r.URL.Path == "/api/work/commands":
		var cmd struct {
			Type            string         `json:"type"`
			WorkspaceID     string         `json:"workspaceId"`
			OrganizationID  string         `json:"organizationId"`
			StreamID        string         `json:"streamId"`
			QueueID         string         `json:"queueId"`
			ItemID          string         `json:"itemId"`
			ExpectedVersion *int           `json:"expectedVersion"`
			IdempotencyKey  string         `json:"idempotencyKey"`
			Data            map[string]any `json:"data"`
		}
		if err := strict(r, &cmd); err != nil {
			fail(w, 400, "invalid_json", "Invalid or unknown request fields")
			return
		}
		allowed := map[string][]string{"item.claim": {"pickupToken"}, "item.renew": {"leaseToken", "generation"},
			"item.release": {"leaseToken", "generation"}, "item.submit": {"leaseToken", "generation", "output", "outcome"}}
		for k := range cmd.Data {
			ok := false
			for _, a := range allowed[cmd.Type] {
				ok = ok || a == k
			}
			if !ok {
				fail(w, 400, "invalid_work", "Unknown command data field "+k)
				return
			}
		}
		if f.limited(w, &f.refuseWork) {
			f.refusedKeys = append(f.refusedKeys, cmd.IdempotencyKey)
			return
		}
		f.commands = append(f.commands, cmd.Type)
		f.keys = append(f.keys, cmd.IdempotencyKey)
		f.command(w, cmd.Type, cmd.QueueID, cmd.ItemID, cmd.Data)
	default:
		fail(w, http.StatusNotFound, "not_found", "no route")
	}
}

func (f *fakeStreams) command(w http.ResponseWriter, typ, queueID, itemID string, data map[string]any) {
	if queueID != f.stream.ID {
		fail(w, 404, "not_found", "no such stream")
		return
	}
	now := time.Now().UTC()
	if f.clock != nil {
		now = f.clock().UTC()
	}
	expires := now.Add(time.Duration(f.stream.LeaseSeconds) * time.Second).Format(time.RFC3339Nano)
	if typ == "item.claim" {
		if f.stream.Paused {
			fail(w, http.StatusConflict, "stream_paused", "This stream is paused; claims are refused until it is resumed")
			return
		}
		for _, it := range f.items {
			if it.Status != "queued" {
				continue
			}
			it.Status = "claimed"
			gen := len(it.Attempts) + 1
			it.Attempts = append(it.Attempts, struct {
				Generation int `json:"generation"`
			}{gen})
			it.leaseToken = fmt.Sprintf("lease-%s-%d", it.ID, gen)
			it.Lease = &Lease{Generation: gen, ExpiresAt: expires}
			writeJSON(w, 200, map[string]any{"item": it.Item, "leaseToken": it.leaseToken})
			return
		}
		writeJSON(w, 200, map[string]any{"message": "No work is currently available"})
		return
	}
	it := f.item(itemID)
	if it == nil {
		fail(w, 404, "not_found", "no such item")
		return
	}
	gen, _ := data["generation"].(float64)
	expired := false
	if it.Lease != nil {
		if exp, err := time.Parse(time.RFC3339Nano, it.Lease.ExpiresAt); err == nil && !now.Before(exp) {
			expired = true
		}
	}
	if expired || it.Status != "claimed" || data["leaseToken"] != it.leaseToken || it.Lease == nil || int(gen) != it.Lease.Generation {
		fail(w, 409, "stale_lease", "Reservation is expired, replaced, or owned by another worker")
		return
	}
	switch typ {
	case "item.renew":
		if f.failNextRenew != "" {
			code := f.failNextRenew
			f.failNextRenew = ""
			fail(w, 409, code, "renew refused")
			return
		}
		it.Lease.ExpiresAt = expires
	case "item.release":
		it.Status, it.Lease, it.leaseToken = "queued", nil, ""
	case "item.submit":
		out, _ := json.Marshal(data["output"])
		if f.outputSchema != "" {
			var obj map[string]any
			if json.Unmarshal(out, &obj) != nil || obj["summary"] == nil {
				fail(w, 400, "invalid_work", "Output.summary is required")
				return
			}
		}
		it.Status, it.Lease, it.leaseToken = "completed", nil, ""
		it.submitted = out
		it.outcome, _ = data["outcome"].(string)
	default:
		fail(w, 400, "invalid_command", "unknown command")
		return
	}
	writeJSON(w, 200, map[string]any{"item": it.Item})
}

func (f *fakeStreams) status(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.item(id).Status
}
