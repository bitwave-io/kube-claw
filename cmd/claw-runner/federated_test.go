package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClawToken builds a token shaped like the controller's (payload.sig) whose
// payload names run — enough for currentRunIDForRefresh, which never verifies.
func fakeClawToken(run string) string {
	p, _ := json.Marshal(map[string]any{"run": run})
	return base64.RawURLEncoding.EncodeToString(p) + ".sig"
}

func TestCurrentRunIDFollowsTheSessionToken(t *testing.T) {
	t.Setenv("CLAW_RUN_ID", "run-login")
	setTokens(t, fakeClawToken("run-turn-3"), "", time.Now().Add(time.Hour))
	if got := currentRunIDForRefresh(); got != "run-turn-3" {
		t.Fatalf("run = %q, want the token's run (warm pods move turns)", got)
	}
	setTokens(t, "garbage", "", time.Now().Add(time.Hour))
	if got := currentRunIDForRefresh(); got != "run-login" {
		t.Fatalf("fallback run = %q", got)
	}
}

func TestWriteAtomicReplacesReadOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "gcp.token")
	for _, v := range []string{"one", "two"} {
		if err := writeAtomic(path, []byte(v)); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != v {
			t.Fatalf("content = %q, want %q", b, v)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o400 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

// The refresher renews only tokens near expiry, rewrites the file, and stops
// (removing the file) once the controller says the grant is gone.
func TestFederatedRefresher(t *testing.T) {
	var calls atomic.Int32
	revoked := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/runs/run-7/oidc-token" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var in struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Name != "gcp" {
			t.Errorf("name = %q", in.Name)
		}
		calls.Add(1)
		if revoked.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "jwt-fresh", "tokenExpiresAt": time.Now().Add(10 * time.Minute).Unix()})
	}))
	defer srv.Close()
	t.Setenv("CLAW_CONTROLLER_URL", srv.URL)
	setTokens(t, fakeClawToken("run-7"), "", time.Now().Add(time.Hour))

	dir := t.TempDir()
	path := filepath.Join(dir, "gcp.token")
	_ = writeAtomic(path, []byte("jwt-old"))
	reg := &fedRegistry{tokens: map[string]*fedToken{}}
	reg.tokens["gcp"] = &fedToken{path: path, exp: time.Now().Add(9 * time.Minute)}

	reg.refreshDue(context.Background()) // 9m left > 4m margin → untouched
	if calls.Load() != 0 {
		t.Fatal("refreshed a token that wasn't due")
	}
	reg.tokens["gcp"].exp = time.Now().Add(2 * time.Minute)
	reg.refreshDue(context.Background())
	if b, _ := os.ReadFile(path); string(b) != "jwt-fresh" || calls.Load() != 1 {
		t.Fatalf("after refresh: file=%q calls=%d", b, calls.Load())
	}
	if time.Until(reg.tokens["gcp"].exp) < 9*time.Minute {
		t.Fatal("expiry not advanced")
	}

	revoked.Store(true)
	reg.tokens["gcp"].exp = time.Now()
	reg.refreshDue(context.Background())
	if _, ok := reg.tokens["gcp"]; ok {
		t.Fatal("still tracking a revoked credential")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("revoked credential's token file not removed")
	}
}

func TestInstallFederatedGCP(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", "") // no gcloud: install must still succeed
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	f := fetchedSecret{
		Kind: kindGCP, Path: filepath.Join(dir, "gcp.json"), value: []byte(`{"type":"external_account"}`),
		TokenPath: filepath.Join(dir, "gcp.token"), Token: "jwt-1", TokenExpiresAt: time.Now().Add(10 * time.Minute).Unix(),
		Env:     map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": filepath.Join(dir, "gcp.json")},
		Subject: "agent:claw-agents:gcp-ops", ServiceAccount: "billing@p.iam.gserviceaccount.com",
	}
	s := &agentSession{}
	msg := s.install(context.Background(), "gcp", f, "IGNORED_FOR_FEDERATED")
	if !strings.Contains(msg, "federated credential") || !strings.Contains(msg, "billing@p.iam.gserviceaccount.com") {
		t.Fatalf("message = %q", msg)
	}
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") != f.Path {
		t.Fatal("GOOGLE_APPLICATION_CREDENTIALS not set")
	}
	if b, _ := os.ReadFile(f.TokenPath); string(b) != "jwt-1" {
		t.Fatalf("token file = %q", b)
	}
	if b, _ := os.ReadFile(f.Path); !strings.Contains(string(b), "external_account") {
		t.Fatalf("config file = %q", b)
	}
	fedTokens.mu.Lock()
	_, tracked := fedTokens.tokens["gcp"]
	delete(fedTokens.tokens, "gcp")
	fedTokens.mu.Unlock()
	if !tracked {
		t.Fatal("token not registered for refresh")
	}
}
