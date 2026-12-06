package streams

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/store"
)

// TestLiveStreams drives the real dispatcher + client against a running
// Streams server. Opt-in: it needs a stream granted to an agent whose client
// credentials have work:read work:claim work:submit, with at least TWO queued
// items, and an output schema requiring {"mic": string}:
//
//	STREAMS_E2E_URL=http://localhost:8091 STREAMS_E2E_STREAM=queue_… \
//	STREAMS_E2E_CLIENT_ID=ac_… STREAMS_E2E_CLIENT_SECRET=… \
//	go test ./internal/streams -run TestLiveStreams -v
func TestLiveStreams(t *testing.T) {
	base, stream := os.Getenv("STREAMS_E2E_URL"), os.Getenv("STREAMS_E2E_STREAM")
	cid, secret := os.Getenv("STREAMS_E2E_CLIENT_ID"), os.Getenv("STREAMS_E2E_CLIENT_SECRET")
	if base == "" || stream == "" || cid == "" || secret == "" {
		t.Skip("set STREAMS_E2E_URL/STREAM/CLIENT_ID/CLIENT_SECRET to run against a live Streams server")
	}
	ctx := context.Background()
	svc, st := newTestService(t)
	b, err := svc.CreateBinding(ctx, BindingInput{Name: "live", BaseURL: base, StreamID: stream, ClientID: cid,
		Secret: secret, AgentName: "mapper", MaxConcurrency: 2, MaxAttempts: 3}, "e2e")
	if err != nil {
		t.Fatalf("create binding against live Streams: %v", err)
	}
	t.Logf("bound stream %q (%s)", b.StreamName, b.StreamID)

	svc.Tick(ctx)
	claimed := tasks(t, st, b.ID, store.StreamTaskClaimed)
	if len(claimed) != 2 {
		t.Fatalf("want 2 claimed items, got %d (lastError=%q)", len(claimed), bindingErr(st, b.ID))
	}
	for _, tk := range claimed {
		t.Logf("claimed %s %q gen=%d lease=%ds expires=%s", tk.ItemID, tk.Title, tk.Generation, tk.LeaseSeconds, tk.LeaseExpiresAt)
		if tk.OutputSchema == "" {
			t.Fatal("expected the item's pinned output schema")
		}
	}
	first, second := claimed[0], claimed[1]

	// Renewal: jump past half the lease.
	before := first.LeaseExpiresAt
	svc.now = func() time.Time {
		return time.Now().UTC().Add(time.Duration(first.LeaseSeconds) * time.Second * 6 / 10)
	}
	svc.Tick(ctx)
	svc.now = nil
	after := tasks(t, st, b.ID, store.StreamTaskClaimed)
	for _, tk := range after {
		if tk.RunID == first.RunID {
			if tk.LeaseExpiresAt == before {
				t.Fatalf("lease was not renewed (still %s)", before)
			}
			t.Logf("renewed lease: %s → %s", before, tk.LeaseExpiresAt)
		}
	}

	// Schema rejection surfaces verbatim; a valid result completes the item.
	_, err = svc.Submit(ctx, first.RunID, json.RawMessage(`{"wrong":true}`), "")
	if !IsValidation(err) || !strings.Contains(err.Error(), "mic") {
		t.Fatalf("want the live schema error (naming the missing field) surfaced, got %v", err)
	}
	t.Logf("schema rejection as the agent sees it: %v", err)
	res, err := svc.Submit(ctx, first.RunID, json.RawMessage(`{"mic":"XNAS"}`), "")
	if err != nil {
		t.Fatalf("live submit: %v", err)
	}
	t.Logf("submitted → item status %q", res.ItemStatus)
	if got := liveItemStatus(t, base, cid, secret, stream, first.ItemID); got != "completed" {
		t.Fatalf("item %s should be completed, is %q", first.ItemID, got)
	}

	// A run that ends without a result is released back to the queue.
	if err := st.Tx(ctx, func(tx store.Tx) error { return tx.MarkRunSucceeded(second.RunID) }); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetEnabled(ctx, b.ID, false, "e2e"); err != nil { // don't immediately re-claim it
		t.Fatal(err)
	}
	svc.Tick(ctx)
	if got := liveItemStatus(t, base, cid, secret, stream, second.ItemID); got != "queued" {
		t.Fatalf("unsubmitted item %s should be released to queued, is %q", second.ItemID, got)
	}
	t.Logf("unsubmitted item released back to the queue")
}

func bindingErr(st store.Store, id string) string {
	var msg string
	_ = st.Tx(context.Background(), func(tx store.Tx) error {
		b, err := tx.GetStreamBinding(id)
		msg = b.LastError
		return err
	})
	return msg
}

// liveItemStatus reads an item's status with the agent's own credential.
func liveItemStatus(t *testing.T, base, cid, secret, stream, itemID string) string {
	t.Helper()
	c, err := NewClient(Config{BaseURL: base, ClientID: cid, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Items []Item `json:"items"`
	}
	q := url.Values{"queueId": {stream}, "itemId": {itemID}}
	if err := c.authed(context.Background(), http.MethodGet, "/api/work", q, nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, it := range out.Items {
		if strings.EqualFold(it.ID, itemID) {
			return it.Status
		}
	}
	return "<missing>"
}
