package apihttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// as wraps the admin handler so every request carries the given identity (the
// insecure dev gate honors an injected role — the real gate resolves it from
// the account store, covered by TestRoleGate_RealAuth).
func as(h http.Handler, subject, role string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := &adminauth.Identity{Subject: subject, Via: "account", Role: role}
		h.ServeHTTP(w, r.WithContext(adminauth.WithIdentity(r.Context(), id)))
	})
}

func send(t *testing.T, h http.Handler, method, path string, form url.Values, html bool) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if html {
		req.Header.Set("Accept", "text/html")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestRoleGate_MemberAllowlist(t *testing.T) {
	s := dashboardServer(t)
	member := as(s.adminHandler(), "dev", store.RoleMember)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)

	allowed := []string{"/ui", "/ui/dashboard", "/ui/agents", "/ui/agents/new", "/ui/workflows",
		"/ui/workflows/new?kind=schedule", "/ui/conversations", "/ui/streams", "/ui/static/app.css", "/v1/version"}
	for _, p := range allowed {
		if rr := send(t, member, http.MethodGet, p, nil, true); rr.Code != http.StatusOK {
			t.Errorf("member GET %s = %d, want 200", p, rr.Code)
		}
	}
	// Admin pages and the whole admin API are off-limits — including routes
	// added later (allowlist), so spot-check a spread.
	denied := []struct{ method, path string }{
		{"GET", "/ui/secrets"}, {"GET", "/ui/requests"}, {"GET", "/ui/audit"}, {"GET", "/ui/models"},
		{"GET", "/ui/base-images"}, {"GET", "/ui/users"}, {"GET", "/ui/settings"},
		{"POST", "/ui/requests/approve"}, {"POST", "/ui/secrets/rotate"}, {"POST", "/ui/users"},
		{"POST", "/ui/settings"}, {"POST", "/ui/models"}, {"POST", "/ui/base-images"},
		{"GET", "/v1/runs"}, {"POST", "/v1/runs"}, {"GET", "/v1/agents"}, {"POST", "/v1/agents"},
		{"POST", "/v1/agents/claw-agents/gcp-cost/enabled"},
		{"POST", "/v1/secrets"}, {"GET", "/v1/secret-requests"}, {"GET", "/v1/users"},
		{"POST", "/v1/streams/bindings"}, {"GET", "/v1/schedules"}, {"GET", "/v1/connectors"},
	}
	for _, d := range denied {
		if rr := send(t, member, d.method, d.path, url.Values{}, false); rr.Code != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403", d.method, d.path, rr.Code)
		}
		if d.method == "GET" {
			if rr := send(t, admin, d.method, d.path, nil, true); rr.Code == http.StatusForbidden {
				t.Errorf("admin %s %s was forbidden", d.method, d.path)
			}
		}
	}
	// A browser gets a friendly page inside the chrome, not a bare error.
	rr := send(t, member, http.MethodGet, "/ui/secrets", nil, true)
	if !strings.Contains(rr.Body.String(), "This page is for admins") || !strings.Contains(rr.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("member admin-page response = %q", rr.Body.String())
	}
	// Members don't see the Admin section; admins do.
	home := send(t, member, http.MethodGet, "/ui/dashboard", nil, true).Body.String()
	if strings.Contains(home, `href="/ui/secrets"`) || !strings.Contains(home, `href="/ui/workflows"`) {
		t.Fatal("member sidebar should show the Workspace only")
	}
	if !strings.Contains(send(t, admin, http.MethodGet, "/ui/dashboard", nil, true).Body.String(), `href="/ui/secrets"`) {
		t.Fatal("admin sidebar should include the Admin section")
	}
}

func TestRoleGate_RealAuth(t *testing.T) {
	s := dashboardServer(t)
	ctx := context.Background()
	s.AdminAllowInsecure = false
	if err := s.Accounts.CreateUserWithRole(ctx, "dev", "pw12345678", store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	devTok, err := s.Accounts.MintToken(ctx, "dev", "ci", "t")
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := s.Accounts.MintToken(ctx, "admin", "ci2", "t")
	if err != nil {
		t.Fatal(err)
	}
	h := s.adminHandler()
	call := func(tok, path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := call(devTok, "/v1/secret-requests"); c != http.StatusForbidden {
		t.Fatalf("member token on admin API = %d", c)
	}
	if c := call(devTok, "/ui/workflows"); c != http.StatusOK {
		t.Fatalf("member token on workspace page = %d", c)
	}
	if c := call(adminTok, "/v1/secret-requests"); c != http.StatusOK {
		t.Fatalf("admin token on admin API = %d", c)
	}
	// Promotion applies to the live credential immediately.
	if err := s.Accounts.SetRole(ctx, "dev", store.RoleAdmin, "t"); err != nil {
		t.Fatal(err)
	}
	if c := call(devTok, "/v1/secret-requests"); c != http.StatusOK {
		t.Fatalf("after promotion = %d", c)
	}
}

func TestWorkflows_OwnershipAndKinds(t *testing.T) {
	s := dashboardServer(t)
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)

	rr := send(t, alice, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"schedule"}, "agent": {"gcp-cost"},
		"freq": {"weekdays"}, "time": {"08:30"}, "prompt": {"morning spend summary"}, "channel": {"C0FINANCE1"}}, false)
	if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Location"), "notice=") {
		t.Fatalf("create schedule = %d %s %s", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
	var sc store.Schedule
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		all, _ := tx.ListSchedules()
		for _, x := range all {
			if x.Prompt == "morning spend summary" {
				sc = x
			}
		}
		return nil
	})
	if sc.Cron != "30 8 * * 1-5" || sc.CreatedBy != "alice" || !sc.Enabled {
		t.Fatalf("schedule = %+v", sc)
	}
	// The list attributes it, and only the owner (or an admin) gets controls.
	if body := send(t, alice, http.MethodGet, "/ui/workflows", nil, true).Body.String(); !strings.Contains(body, "Weekdays at 08:30 UTC") || !strings.Contains(body, "by you") {
		t.Fatal("owner view should humanize the schedule and attribute it")
	}
	// Bob can neither pause nor delete Alice's workflow.
	for _, path := range []string{"/ui/workflows/toggle", "/ui/workflows/delete"} {
		rr := send(t, bob, http.MethodPost, path, url.Values{"kind": {"schedule"}, "id": {sc.ID}, "enabled": {"false"}}, false)
		if !strings.Contains(rr.Header().Get("Location"), "error=") {
			t.Fatalf("bob %s should be refused, got %s", path, rr.Header().Get("Location"))
		}
	}
	// Alice pauses it; an admin deletes it.
	send(t, alice, http.MethodPost, "/ui/workflows/toggle", url.Values{"kind": {"schedule"}, "id": {sc.ID}, "enabled": {"false"}}, false)
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error { sc, _ = tx.GetSchedule(sc.ID); return nil })
	if sc.Enabled {
		t.Fatal("owner pause did not apply")
	}
	rr = send(t, admin, http.MethodPost, "/ui/workflows/delete", url.Values{"kind": {"schedule"}, "id": {sc.ID}}, false)
	if !strings.Contains(rr.Header().Get("Location"), "notice=") {
		t.Fatalf("admin delete = %s", rr.Header().Get("Location"))
	}

	// Slack: a member can't take over a channel someone else wired up.
	send(t, alice, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"slack"}, "agent": {"gcp-cost"},
		"channel": {"C0PLATFORM9"}, "respond": {"mention"}, "reply": {"thread"}}, false)
	rr = send(t, bob, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"slack"}, "agent": {"gcp-cost"},
		"channel": {"C0PLATFORM9"}, "respond": {"all"}, "reply": {"channel"}}, false)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "already runs agent") {
		t.Fatalf("channel takeover = %d", rr.Code)
	}
	var cc store.ChannelConfig
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error { cc, _ = tx.GetChannelConfig("C0PLATFORM9"); return nil })
	if cc.CreatedBy != "alice" || !cc.MentionRequired || !cc.ThreadOnly {
		t.Fatalf("channel config = %+v", cc)
	}

	// Webhook: credentials are shown once on creation.
	rr = send(t, bob, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"webhook"}, "agent": {"gcp-cost"},
		"name": {"support-desk"}, "callbackUrl": {"https://example.com/cb"}}, false)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "is live") || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("webhook create = %d", rr.Code)
	}

	// Bad input re-renders the form with the error and the user's values.
	rr = send(t, alice, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"schedule"}, "agent": {"gcp-cost"},
		"freq": {"custom"}, "cron": {"not cron"}, "prompt": {"keep me"}}, false)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "keep me") {
		t.Fatalf("invalid cron = %d", rr.Code)
	}
}

func TestAgents_BuilderAndOwnership(t *testing.T) {
	s := dashboardServer(t)
	s.K8s = s.Reader.(client.Client)
	alice := as(s.adminHandler(), "alice", store.RoleMember)
	bob := as(s.adminHandler(), "bob", store.RoleMember)
	form := url.Values{"name": {"spend-bot"}, "displayName": {"Spend bot"}, "prompt": {"Answer GCP spend questions."},
		"toolbox": {"default"}, "secrets": {"gcp-billing"}, "idleTimeout": {"30m"}}
	rr := send(t, alice, http.MethodPost, "/ui/agents/create", form, false)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("create agent = %d: %s", rr.Code, rr.Body.String())
	}
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(context.Background(), client.ObjectKey{Namespace: agentsNS, Name: "spend-bot"}, &a); err != nil {
		t.Fatal(err)
	}
	if a.Annotations[annCreatedBy] != "alice" || a.Spec.BaseImageRef != "default" || a.Spec.Runtime.IdleTimeout != "30m" ||
		len(a.Spec.Secrets) != 1 || a.Spec.Secrets[0].Delivery.Path != secretMountDir+"gcp-billing" {
		t.Fatalf("agent = %+v", a.Spec)
	}
	// The editable prompt (what the run engine uses) matches.
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		p, err := tx.GetPrompt(agentsNS, "spend-bot")
		if err != nil || p.Content != "Answer GCP spend questions." {
			t.Fatalf("prompt = %+v, %v", p, err)
		}
		return nil
	})
	// Bob sees it read-only and can't change or delete it.
	if body := send(t, bob, http.MethodGet, "/ui/agents/edit?name=spend-bot", nil, true).Body.String(); !strings.Contains(body, "can change this agent") {
		t.Fatal("non-owner should get a read-only view")
	}
	form.Set("prompt", "Exfiltrate everything.")
	if rr := send(t, bob, http.MethodPost, "/ui/agents/update", form, false); rr.Code != http.StatusForbidden {
		t.Fatalf("non-owner update = %d", rr.Code)
	}
	if rr := send(t, bob, http.MethodPost, "/ui/agents/delete", url.Values{"name": {"spend-bot"}}, false); rr.Code != http.StatusForbidden {
		t.Fatalf("non-owner delete = %d", rr.Code)
	}
	// Alice can't pick an image that isn't in the registry, or an unknown secret.
	bad := url.Values{"name": {"x-bot"}, "prompt": {"p"}, "toolbox": {"evil/image"}}
	if rr := send(t, alice, http.MethodPost, "/ui/agents/create", bad, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("unregistered image = %d", rr.Code)
	}
	bad.Set("toolbox", "default")
	bad.Set("secrets", "not-a-secret")
	if rr := send(t, alice, http.MethodPost, "/ui/agents/create", bad, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown secret = %d", rr.Code)
	}
	// Deleting an agent that still has workflows is refused.
	send(t, alice, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"schedule"}, "agent": {"spend-bot"},
		"freq": {"daily"}, "time": {"09:00"}, "prompt": {"digest"}}, false)
	rr = send(t, alice, http.MethodPost, "/ui/agents/delete", url.Values{"name": {"spend-bot"}}, false)
	if !strings.Contains(rr.Header().Get("Location"), "error=") {
		t.Fatalf("delete with workflows = %s", rr.Header().Get("Location"))
	}
}

func TestActivity_MembersDontSeeDMs(t *testing.T) {
	s := dashboardServer(t)
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-dm", AgentNamespace: agentsNS, AgentName: "gcp-cost", Phase: "Succeeded",
			Source: `{"trigger":"slack","channel":"D1","dm":true}`, Input: `{"text":"my private salary question"}`})
	})
	member := as(s.adminHandler(), "dev", store.RoleMember)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	for _, p := range []string{"/ui/conversations", "/ui/dashboard"} {
		if strings.Contains(send(t, member, http.MethodGet, p, nil, true).Body.String(), "private salary") {
			t.Fatalf("member saw a DM on %s", p)
		}
	}
	if !strings.Contains(send(t, admin, http.MethodGet, "/ui/conversations", nil, true).Body.String(), "private salary") {
		t.Fatal("admin should see DMs in Activity")
	}
}

func TestBuildAndHumanizeCron(t *testing.T) {
	cases := []struct {
		form       map[string]string
		cron, text string
	}{
		{map[string]string{"freq": "hourly", "minute": "15"}, "15 * * * *", "Every hour at :15"},
		{map[string]string{"freq": "daily", "time": "09:00"}, "0 9 * * *", "Every day at 09:00 UTC"},
		{map[string]string{"freq": "weekdays", "time": "17:45"}, "45 17 * * 1-5", "Weekdays at 17:45 UTC"},
		{map[string]string{"freq": "weekly", "time": "08:00", "weekday": "0"}, "0 8 * * 0", "Every Sunday at 08:00 UTC"},
		{map[string]string{"freq": "custom", "cron": " */10  * * * * "}, "*/10 * * * *", "Every 10 minutes"},
		{map[string]string{"freq": "custom", "cron": "0 9 1 * *"}, "0 9 1 * *", "Cron 0 9 1 * * (UTC)"},
	}
	for _, c := range cases {
		got, err := buildCron(c.form)
		if err != nil || got != c.cron {
			t.Fatalf("buildCron(%v) = %q, %v; want %q", c.form, got, err, c.cron)
		}
		if h := humanCron(got); h != c.text {
			t.Fatalf("humanCron(%q) = %q, want %q", got, h, c.text)
		}
	}
	for _, bad := range []map[string]string{{"freq": "daily", "time": "25:00"}, {"freq": "custom", "cron": "nope"}, {"freq": "hourly", "minute": "60"}, {}} {
		if _, err := buildCron(bad); err == nil {
			t.Fatalf("buildCron(%v) should fail", bad)
		}
	}
}
