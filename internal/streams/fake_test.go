package streams

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStreams is an in-memory stand-in for the Streams agent Work API: OAuth
// client credentials, GET /api/work (stream metadata), and the item.claim /
// renew / release / submit commands with lease tokens and generations.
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
	failNextRenew string   // error code to return on the next renew
}

type fakeItem struct {
	Item
	leaseToken string
	submitted  json.RawMessage
	outcome    string
}

func newFakeStreams(t *testing.T) (*fakeStreams, *httptest.Server) {
	f := &fakeStreams{t: t, clientID: "ac_test", clientSecret: "str_client_secret", issued: map[string]bool{},
		stream: Stream{ID: "q-1", Name: "Ticker mapping", LeaseSeconds: 120, ApprovalPolicy: "automatic"}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeStreams) addItem(id, title string, input string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it := &fakeItem{Item: Item{ID: id, QueueID: f.stream.ID, Title: title, Status: "queued", Input: json.RawMessage(input)}}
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
	case r.Method == http.MethodGet && r.URL.Path == "/api/work":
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
			Type    string         `json:"type"`
			QueueID string         `json:"queueId"`
			ItemID  string         `json:"itemId"`
			Data    map[string]any `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			fail(w, 400, "invalid_json", "bad json")
			return
		}
		f.commands = append(f.commands, cmd.Type)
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
	expires := now.Add(time.Duration(f.stream.LeaseSeconds) * time.Second).Format(time.RFC3339Nano)
	if typ == "item.claim" {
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
	if it.Status != "claimed" || data["leaseToken"] != it.leaseToken || it.Lease == nil || int(gen) != it.Lease.Generation {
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
