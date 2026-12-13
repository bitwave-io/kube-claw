package apihttp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/accounts"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/apihttp/uiassets"
	"github.com/traego/kube-claw/internal/models"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// dashboardServer is fullServer plus the services the dashboard pages need
// (models, accounts, an admin chain so /ui/users is routed), seeded with a bit
// of everything so each page renders its populated branches.
func dashboardServer(t *testing.T) *Server {
	t.Helper()
	s := fullServer(t)
	ctx := context.Background()
	cipher, err := secrets.NewLocalCipher(filepath.Join(t.TempDir(), "k.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	s.Models = &models.Service{Store: s.Store, Cipher: cipher}
	s.Accounts = &accounts.Service{Store: s.Store, Cipher: cipher}
	s.Streams = &streams.Service{Store: s.Store, Cipher: cipher}
	s.Admin = adminauth.New(adminauth.Config{Accounts: s.Accounts, Tokens: s.Accounts, OIDC: s.Accounts, CookieKey: []byte(testCookieKey)})
	s.AdminAllowInsecure = true
	if err := s.Accounts.CreateUser(ctx, "admin", "pw12345678", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accounts.MintToken(ctx, "admin", "ci", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Secrets.CreateSecret(ctx, "claw-agents", "gcp-billing", "generic", "billing export reader", []string{"U_ALEX"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		runs := []store.Run{
			{ID: "run-a", AgentNamespace: "claw-agents", AgentName: "gcp-cost", SessionID: "1712.0001", Phase: "Succeeded",
				Source: `{"trigger":"slack","channel":"C123","event":"e1","user":"U1"}`, Input: `{"text":"what did we spend <b>yesterday</b>?"}`, CreatedAt: at(3 * time.Hour)},
			{ID: "run-b", AgentNamespace: "claw-agents", AgentName: "gcp-cost", SessionID: "1712.0001", Phase: "Running",
				Source: `{"trigger":"slack","channel":"C123","event":"e2","user":"U1"}`, Input: `{"text":"and last week?"}`, CreatedAt: at(2 * time.Minute)},
			{ID: "run-c", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Phase: "Failed",
				Source: `{"trigger":"schedule","channel":"C123","schedule":"s1"}`, Input: `{"text":"daily digest"}`, CreatedAt: at(5 * time.Hour)},
			{ID: "run-d", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Phase: "Blocked",
				Source: `{"trigger":"cli"}`, Input: `{"text":"pull the billing export"}`, CreatedAt: at(time.Hour)},
		}
		for _, r := range runs {
			if e := tx.CreateRun(r); e != nil {
				return e
			}
		}
		if e := tx.AppendOutput("run-a", store.Output{Kind: "text", Content: "About $412."}); e != nil {
			return e
		}
		if e := tx.CreateSecretRequest(store.SecretRequest{ID: "req-1", Status: "Pending", AgentNamespace: "claw-agents",
			AgentName: "gcp-cost", RunID: "run-d", SecretName: "gcp-billing", Context: "needs the billing export", RequestedBy: "U1"}); e != nil {
			return e
		}
		if e := tx.CreateBaseImage(store.BaseImage{Name: "default", Image: "example/runner@sha256:abc", Description: "generic shell"}); e != nil {
			return e
		}
		if e := tx.SetPrompt(store.Prompt{AgentNamespace: "claw-agents", AgentName: "gcp-cost", Content: "You are a cost assistant."}); e != nil {
			return e
		}
		if e := tx.SetChannelConfig(store.ChannelConfig{Channel: "C123", AgentNamespace: "claw-agents", AgentName: "gcp-cost", MentionRequired: true}); e != nil {
			return e
		}
		if e := tx.SetSchedule(store.Schedule{ID: "s1", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Cron: "0 9 * * *",
			Channel: "C123", Prompt: "daily digest", NextRunAt: now.Add(time.Hour).Format(time.RFC3339)}); e != nil {
			return e
		}
		if e := tx.SetStreamBinding(store.StreamBinding{ID: "sb-1", Name: "ticker-mapping", BaseURL: "https://app.streams.team",
			StreamID: "queue_1", StreamName: "Ticker <b>mapping</b>", ClientID: "ac_123", AgentNamespace: "claw-agents",
			AgentName: "gcp-cost", Instructions: "Map tickers.", MaxConcurrency: 4, PollSeconds: 15, MaxAttempts: 3,
			TimeoutMinutes: 25, Enabled: true, LastPollAt: now.Add(-time.Minute).Format(time.RFC3339Nano),
			LastError: "streams: HTTP 403 (forbidden)"}); e != nil {
			return e
		}
		if e := tx.SetStreamBindingPause("sb-1", &store.StreamPause{By: "Maya", At: now.Format(time.RFC3339), Reason: "Checking <u>results</u>"}); e != nil {
			return e
		}
		if e := tx.SetStreamBindingThreadNote("sb-1", "task threads are off for this binding"); e != nil {
			return e
		}
		for i, st := range []string{store.StreamTaskClaimed, store.StreamTaskSubmitted, store.StreamTaskReleased, store.StreamTaskFailed, store.StreamTaskLost} {
			if e := tx.CreateStreamTask(store.StreamTask{RunID: fmt.Sprintf("run-s%d", i), BindingID: "sb-1",
				ItemID: fmt.Sprintf("work_%d", i), Title: "Map <i>AAPL</i>", Status: st, Generation: i + 1,
				Error: "the agent finished without submitting a result"}); e != nil {
				return e
			}
		}
		return tx.AppendAudit(store.AuditEvent{Type: "secret.created", Actor: "test", Detail: map[string]any{"secret": "gcp-billing"}})
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// Every dashboard page renders inside the chrome without a template error, and
// nothing html/template flagged as unsafe leaks into the output.
func TestDashboardPagesRender(t *testing.T) {
	s := dashboardServer(t)
	h := s.adminHandler()
	pages := []string{
		"/ui", "/ui/dashboard", "/ui/secrets", "/ui/code-hosts", "/ui/requests", "/ui/audit", "/ui/conversations",
		"/ui/agents", "/ui/agents/new", "/ui/agents/edit?name=gcp-cost", "/ui/agents/edit?name=gcp-cost&notice=saved",
		"/ui/workflows", "/ui/workflows?error=x", "/ui/workflows/new", "/ui/workflows/new?agent=gcp-cost",
		"/ui/workflows/new?kind=schedule", "/ui/workflows/new?kind=slack", "/ui/workflows/new?kind=queue",
		"/ui/workflows/new?kind=webhook",
		"/ui/models", "/ui/base-images", "/ui/settings", "/ui/users", "/ui/users?token=claw_tok_once",
		"/ui/streams", "/ui/streams?error=bad+%3Cscript%3E", "/ui/streams?notice=ok",
	}
	for _, p := range pages {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		body := rr.Body.String()
		if rr.Code != http.StatusOK {
			t.Errorf("GET %s = %d: %s", p, rr.Code, body)
			continue
		}
		for _, want := range []string{`class="sidebar"`, "/ui/static/app.css?v=" + uiassets.Version, `aria-current="page"`} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: missing %q", p, want)
			}
		}
		if strings.Contains(body, "ZgotmplZ") {
			t.Errorf("GET %s: html/template rejected an unsafe value (ZgotmplZ)", p)
		}
		if strings.Contains(body, `style="`) || strings.Contains(body, "style=") {
			t.Errorf("GET %s: inline style attribute in dashboard markup", p)
		}
	}

	// Streams page: binding/task fields and query-string messages are escaped.
	srr := httptest.NewRecorder()
	h.ServeHTTP(srr, httptest.NewRequest(http.MethodGet, "/ui/streams?error=bad+%3Cscript%3E", nil))
	sb := srr.Body.String()
	if strings.Contains(sb, "<b>mapping</b>") || strings.Contains(sb, "<i>AAPL</i>") || strings.Contains(sb, "bad <script>") {
		t.Fatal("streams page rendered user input as HTML")
	}
	if !strings.Contains(sb, "bad &lt;script&gt;") {
		t.Fatal("streams page should show the (escaped) error message")
	}
	// A stream paused in Streams reads as a state with who/why, not an error.
	for _, want := range []string{"paused in Streams", "Paused in Streams", "by Maya", "Checking &lt;u&gt;results&lt;/u&gt;", "Task threads not in use"} {
		if !strings.Contains(sb, want) {
			t.Fatalf("streams page should show %q", want)
		}
	}
	if strings.Contains(sb, "Streams integration is off") || !strings.Contains(sb, "ticker-mapping") {
		t.Fatal("streams page with the dispatcher wired should list bindings without the disabled callout")
	}
	s.Streams = nil
	srr = httptest.NewRecorder()
	h.ServeHTTP(srr, httptest.NewRequest(http.MethodGet, "/ui/streams", nil))
	if srr.Code != http.StatusOK || !strings.Contains(srr.Body.String(), "Streams integration is off") {
		t.Fatalf("streams page without a dispatcher should say so (code %d)", srr.Code)
	}

	// Seeded user input is escaped, not interpreted.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/ui/conversations", nil))
	if strings.Contains(rr.Body.String(), "<b>yesterday</b>") {
		t.Fatal("conversation input rendered as HTML")
	}
}

func TestDashboardStaticAssets(t *testing.T) {
	s := dashboardServer(t)
	h := s.adminHandler()
	for path, ct := range map[string]string{"/ui/static/app.css": "text/css", "/ui/static/mark.png": "image/png"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path+"?v="+uiassets.Version, nil))
		if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), ct) || rr.Body.Len() == 0 {
			t.Errorf("GET %s = %d %q (%d bytes)", path, rr.Code, rr.Header().Get("Content-Type"), rr.Body.Len())
		}
		if !strings.Contains(rr.Header().Get("Cache-Control"), "max-age") {
			t.Errorf("GET %s: not cacheable: %q", path, rr.Header().Get("Cache-Control"))
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/ui/static/../server.go", nil))
	if rr.Code == http.StatusOK {
		t.Fatal("static handler served a non-allowlisted path")
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/ui/static/secret.txt", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown static asset = %d, want 404", rr.Code)
	}
}

// The sidebar shows who is signed in and a sign-out control for session logins.
func TestDashboardSidebarIdentity(t *testing.T) {
	s := dashboardServer(t)
	h := s.adminHandler()
	r := httptest.NewRequest(http.MethodGet, "/ui/dashboard", nil)
	r = r.WithContext(adminauth.WithIdentity(r.Context(), &adminauth.Identity{Subject: "alice", Via: "account"}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	body := rr.Body.String()
	if !strings.Contains(body, "alice") || !strings.Contains(body, `action="/ui/logout"`) {
		t.Fatalf("sidebar missing signed-in user / logout: %s", body)
	}
}

func TestRelTime(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cases := map[time.Duration]string{
		10 * time.Second:                   "just now",
		5 * time.Minute:                    "5m ago",
		3 * time.Hour:                      "3h ago",
		2 * 24 * time.Hour:                 "2d ago",
		-90 * time.Minute:                  "in 2h",
		-20 * time.Minute:                  "in 20m",
		-(59*time.Minute + 50*time.Second): "in 1h",
		40 * 24 * time.Hour:                "Oct 26",
		400 * 24 * time.Hour:               "Oct 31, 2025",
	}
	for d, want := range cases {
		if got := relTime(now.Add(-d), now); got != want {
			t.Errorf("relTime(-%v) = %q, want %q", d, got, want)
		}
	}
	if got := humanAgo("not a time"); got != "not a time" {
		t.Errorf("unparseable timestamp should pass through, got %q", got)
	}
}

// The code-host guide shows which conventional secrets exist (names only), is
// linked from the places someone sets a coding agent up, and is readable by
// members — who reach it from the agent form — without admin-only links.
func TestCodeHostsGuide(t *testing.T) {
	s := dashboardServer(t)
	ctx := context.Background()
	h := s.adminHandler()
	get := func(h http.Handler, p string) string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", p, rr.Code)
		}
		return rr.Body.String()
	}

	body := get(h, "/ui/code-hosts")
	for _, want := range []string{"gitlab-token", "github-token", "Developer", "write_repository", "fine-grained", "Protected", `href=/ui/secrets`, `href=/ui/requests`} {
		if !strings.Contains(body, want) {
			t.Errorf("guide is missing %q", want)
		}
	}
	if strings.Contains(body, "badge-ok") {
		t.Error("no code-host secret exists yet, but one is shown as registered")
	}
	if _, err := s.Secrets.CreateSecret(ctx, "claw-agents", "gitlab-token", "generic", "", []string{"U_ALEX"}); err != nil {
		t.Fatal(err)
	}
	if body = get(h, "/ui/code-hosts"); strings.Count(body, "badge-ok") != 1 {
		t.Errorf("want exactly gitlab-token shown as registered:\n%s", body)
	}

	// Linked from Secrets, and from the agent form once the coding toolbox exists.
	if !strings.Contains(get(h, "/ui/secrets"), `href=/ui/code-hosts`) {
		t.Error("Secrets page does not link to the guide")
	}
	if strings.Contains(get(h, "/ui/agents/new"), "/ui/code-hosts") {
		t.Error("agent form offers the guide without a coding toolbox")
	}
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateBaseImage(store.BaseImage{Name: "coding", Image: "example/coding@sha256:def", Description: "Claude Code"})
	}); err != nil {
		t.Fatal(err)
	}
	if form := get(h, "/ui/agents/new"); !strings.Contains(form, `data-show-when="toolbox=coding"`) || !strings.Contains(form, `href=/ui/code-hosts`) {
		t.Error("agent form does not offer the guide for the coding toolbox")
	}

	// Members can read it, but are not sent to pages they cannot open.
	member := get(as(h, "dev", store.RoleMember), "/ui/code-hosts")
	if !strings.Contains(member, "gitlab-token") || strings.Contains(member, `href=/ui/secrets`) || strings.Contains(member, `href=/ui/requests`) {
		t.Error("member view of the guide is wrong (missing content, or links to admin pages)")
	}
}
