package apihttp

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// The submit_result callback is run-token gated with an EXACT run match: a
// pod can only submit for the work item its own run serves.
func TestSubmitTaskResult_Auth(t *testing.T) {
	s := fullServer(t)
	c, err := secrets.NewLocalCipher(filepath.Join(t.TempDir(), "k.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	if err := s.Store.Tx(t.Context(), func(tx store.Tx) error {
		if err := tx.CreateRun(store.Run{ID: "run-a", AgentNamespace: "claw-agents", AgentName: "general", Phase: "Running"}); err != nil {
			return err
		}
		return tx.CreateRun(store.Run{ID: "run-b", AgentNamespace: "claw-agents", AgentName: "general", Phase: "Running"})
	}); err != nil {
		t.Fatal(err)
	}
	tokA, _ := s.Signer.Issue("run-a", nil, time.Hour)
	tokB, _ := s.Signer.Issue("run-b", nil, time.Hour)
	body := `{"output":{"ok":true}}`

	if rr := do(t, h, "POST", "/v1/runs/run-a/task/submit", body); rr.Code != 401 {
		t.Fatalf("unauthenticated = %d, want 401", rr.Code)
	}
	if rr := doAuth(t, h, "POST", "/v1/runs/run-a/task/submit", body, tokB); rr.Code != 401 {
		t.Fatalf("another run's token = %d, want 401", rr.Code)
	}
	// Integration off → 503 (after auth).
	if rr := doAuth(t, h, "POST", "/v1/runs/run-a/task/submit", body, tokA); rr.Code != 503 {
		t.Fatalf("streams disabled = %d, want 503", rr.Code)
	}
	s.Streams = &streams.Service{Store: s.Store, Cipher: c}
	h = s.handler()
	// A run that isn't serving a work item → 404 with a clear message.
	rr := doAuth(t, h, "POST", "/v1/runs/run-a/task/submit", body, tokA)
	if rr.Code != 404 || !strings.Contains(rr.Body.String(), "not serving a Streams work item") {
		t.Fatalf("non-task run = %d %s", rr.Code, rr.Body)
	}
	if rr := doAuth(t, h, "POST", "/v1/runs/run-a/task/submit", `{"outcome":"x"}`, tokA); rr.Code != 400 {
		t.Fatalf("missing output = %d, want 400", rr.Code)
	}
	if rr := doAuth(t, h, "GET", "/v1/runs/run-a/task", "", tokA); rr.Code != 404 {
		t.Fatalf("task context for non-task run = %d, want 404", rr.Code)
	}
	// Binding management is admin-only and never on the agent listener.
	if _, pattern := s.agentHandler().(*http.ServeMux).Handler(httptest.NewRequest("GET", "/v1/streams/bindings", nil)); pattern != "" {
		t.Fatal("binding management must not be served on the agent listener")
	}
	if rr := do(t, h, "GET", "/v1/streams/bindings", ""); rr.Code != 200 || strings.TrimSpace(rr.Body.String()) != "[]" {
		t.Fatalf("list bindings = %d %s", rr.Code, rr.Body)
	}
}
