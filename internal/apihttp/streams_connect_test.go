package apihttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/traego/kube-claw/internal/store"
)

// fakeStreamsAPI serves just enough of Streams for connecting a queue
// workflow: a fixed agent token and GET /api/work listing two streams.
func fakeStreamsAPI(t *testing.T) *httptest.Server {
	t.Helper()
	queues := []map[string]any{
		{"id": "queue_vendors", "name": "Vendor dedupe", "leaseSeconds": 300},
		{"id": "queue_addr", "name": "Address cleanup", "leaseSeconds": 300},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthenticated","message":"bad token"}}`))
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/api/work" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := queues
		if id := r.URL.Query().Get("queueId"); id != "" {
			out = nil
			for _, q := range queues {
				if q["id"] == id {
					out = append(out, q)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"queues": out, "items": []any{}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStreamsLookup_ListsTheAgentsStreams(t *testing.T) {
	s := dashboardServer(t)
	srv := fakeStreamsAPI(t)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	member := as(s.adminHandler(), "dev", store.RoleMember)

	rr := send(t, admin, http.MethodPost, "/ui/workflows/streams-lookup",
		url.Values{"secret": {"good-token"}, "baseUrl": {srv.URL}}, false)
	var got struct {
		Streams []struct{ ID, Name string } `json:"streams"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
		t.Fatalf("lookup = %d %s", rr.Code, rr.Body.String())
	}
	if len(got.Streams) != 2 || got.Streams[0].Name != "Address cleanup" || got.Streams[1].ID != "queue_vendors" {
		t.Fatalf("streams = %+v", got.Streams)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("lookup responses must not be cached")
	}

	rr = send(t, admin, http.MethodPost, "/ui/workflows/streams-lookup",
		url.Values{"secret": {"wrong"}, "baseUrl": {srv.URL}}, false)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "didn't accept this credential") {
		t.Fatalf("bad credential = %d %s", rr.Code, rr.Body.String())
	}

	// Members can use the lookup, but only against Streams cloud: the
	// controller won't call an arbitrary host on a member's behalf.
	rr = send(t, member, http.MethodPost, "/ui/workflows/streams-lookup",
		url.Values{"secret": {"good-token"}, "baseUrl": {srv.URL}}, false)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "only admins") {
		t.Fatalf("member custom URL = %d %s", rr.Code, rr.Body.String())
	}
	// Members don't even see the self-hosted field.
	if body := send(t, member, http.MethodGet, "/ui/workflows/new?kind=queue", nil, true).Body.String(); strings.Contains(body, `name=baseUrl`) {
		t.Fatal("members should not get the Streams URL field")
	}
	if body := send(t, admin, http.MethodGet, "/ui/workflows/new?kind=queue", nil, true).Body.String(); !strings.Contains(body, `name=baseUrl`) {
		t.Fatal("admins should get the self-hosted Streams URL field")
	}
}

func TestQueueWorkflow_PicksOrAsksForTheStream(t *testing.T) {
	s := dashboardServer(t)
	srv := fakeStreamsAPI(t)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	member := as(s.adminHandler(), "dev", store.RoleMember)
	form := url.Values{"kind": {"queue"}, "agent": {"gcp-cost"}, "secret": {"good-token"}, "baseUrl": {srv.URL}}

	// Two streams and none picked: the form comes back with them to choose
	// from — and never echoes the credential.
	rr := send(t, admin, http.MethodPost, "/ui/workflows/create", form, false)
	body := rr.Body.String()
	if rr.Code != http.StatusBadRequest || !strings.Contains(body, `<option value="queue_addr"`) ||
		!strings.Contains(body, "Vendor dedupe") || !strings.Contains(body, "pick one") {
		t.Fatalf("no pick = %d", rr.Code)
	}
	if strings.Contains(body, "good-token") {
		t.Fatal("the credential must never be echoed into the page")
	}

	// Picking one connects; the name defaults to the stream's.
	form.Set("streamId", "queue_vendors")
	rr = send(t, admin, http.MethodPost, "/ui/workflows/create", form, false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Location"), "notice=") {
		t.Fatalf("pick = %d %s %s", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
	var bs []store.StreamBinding
	err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		all, e := tx.ListStreamBindings()
		for _, b := range all {
			if b.StreamID == "queue_vendors" {
				bs = append(bs, b)
			}
		}
		return e
	})
	if err != nil || len(bs) != 1 || bs[0].StreamID != "queue_vendors" || bs[0].Name != "Vendor dedupe" ||
		bs[0].BaseURL != srv.URL || bs[0].CreatedBy != "boss" {
		t.Fatalf("binding = %+v, %v", bs, err)
	}

	// A member can't point the controller at a self-hosted Streams.
	rr = send(t, member, http.MethodPost, "/ui/workflows/create", form, false)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "only admins can connect to a self-hosted Streams") {
		t.Fatalf("member custom URL = %d", rr.Code)
	}
}
