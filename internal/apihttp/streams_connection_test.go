package apihttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
	"github.com/traego/kube-claw/internal/streams/streamstest"
)

// connectionServer is a dashboard server whose Streams integration has a
// runtime connection service, a test OIDC issuer, and a fake Streams that
// verifies tokens against that issuer's published keys.
func connectionServer(t *testing.T) (*Server, *streamstest.Issuer, *streamstest.Server) {
	t.Helper()
	s := dashboardServer(t)
	s.K8s = s.Reader.(client.Client)
	iss, err := streamstest.StartIssuer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(iss.Close)
	fs := streamstest.NewServer()
	t.Cleanup(fs.Close)
	s.Streams.K8s = s.K8s
	s.Streams.Runtime = &streams.RuntimeService{Store: s.Store, Cipher: s.Streams.Cipher, K8s: s.K8s, Minter: iss,
		Info: streams.RuntimeInfo{Kind: "kube-claw", Version: "test"}}
	return s, iss, fs
}

func sendJSONBody(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// browser plays an admin's browser against the console: it keeps cookies.
type browser struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]string
}

func (b *browser) do(method, target string, form url.Values) *httptest.ResponseRecorder {
	b.t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Header.Set("Accept", "text/html")
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rr := httptest.NewRecorder()
	b.h.ServeHTTP(rr, req)
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return rr
}

// approveAtStreams follows the console's "Continue to Streams" link and
// returns the callback path+query Streams redirects the browser to.
func approveAtStreams(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `<a class=btn href="http`)
	if i < 0 {
		t.Fatalf("no link on to Streams in the page:\n%s", page)
	}
	link := page[i+len(`<a class=btn href="`):]
	link = strings.ReplaceAll(link[:strings.Index(link, `"`)], "&amp;", "&")
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize did not redirect: %d %v", resp.StatusCode, err)
	}
	return loc.RequestURI()
}

func TestStreamsConnection_ConsoleOAuthConnect(t *testing.T) {
	s, iss, fs := connectionServer(t)
	alice := &browser{t: t, h: as(s.adminHandler(), "alice", store.RoleAdmin), cookies: map[string]string{}}

	// Not connected: the page offers both paths and shows this install's issuer.
	rr := alice.do(http.MethodGet, "/ui/streams/connection", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Connect to Streams") ||
		!strings.Contains(rr.Body.String(), iss.Issuer()) || !strings.Contains(rr.Body.String(), "Paste its audience") {
		t.Fatalf("connection page = %d\n%s", rr.Code, rr.Body.String())
	}
	// No configured console URL: explain, and point at the other path.
	rr = alice.do(http.MethodPost, "/ui/streams/connection/start", url.Values{"baseUrl": {fs.URL}})
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); rr.Code != http.StatusSeeOther || !strings.Contains(loc, "console's address") || !strings.Contains(loc, "paste the audience") {
		t.Fatalf("missing console URL should be explained, got %d %q", rr.Code, loc)
	}
	// A Host header never becomes the redirect URI; a plain-http public
	// console URL is refused.
	rr = alice.do(http.MethodPost, "/ui/streams/connection/start", url.Values{"baseUrl": {fs.URL}, "consoleUrl": {"http://claw.example.com"}})
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "https") {
		t.Fatalf("an http console URL must be refused, got %q", loc)
	}

	rr = alice.do(http.MethodPost, "/ui/streams/connection/start", url.Values{"baseUrl": {fs.URL}, "consoleUrl": {"https://claw.example.com/"}})
	page := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(page, "Continue to Streams") || !strings.Contains(page, iss.Issuer()) {
		t.Fatalf("start should show the issuer before redirecting: %d\n%s", rr.Code, page)
	}
	if alice.cookies[connectCookie] == "" || strings.Contains(page, alice.cookies[connectCookie]) {
		t.Fatal("the browser binder must be set as a cookie and never rendered")
	}
	callback := approveAtStreams(t, page)
	q := fs.LastAuthorize
	if q.Get("redirect_uri") != "https://claw.example.com"+connectCallbackPath || q.Get("issuer") != iss.Issuer() ||
		q.Get("runtime_kind") != "kube-claw" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize request wrong: %v", q)
	}
	if !strings.HasPrefix(callback, connectCallbackPath+"?") {
		t.Fatalf("Streams should send the browser to the console callback, got %s", callback)
	}

	// Another browser (no cookie) with the same callback URL cannot finish it,
	// and neither can a member.
	mallory := &browser{t: t, h: as(s.adminHandler(), "alice", store.RoleAdmin), cookies: map[string]string{}}
	rr = mallory.do(http.MethodGet, callback, nil)
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "expired or was already used") {
		t.Fatalf("a browser without the binder cookie must be refused, got %q", loc)
	}
	member := &browser{t: t, h: as(s.adminHandler(), "dev", store.RoleMember), cookies: alice.cookies}
	if rr = member.do(http.MethodGet, callback, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("a member must not reach the callback, got %d", rr.Code)
	}
	if s.Streams.Runtime.Connected(context.Background()) {
		t.Fatal("nothing should be connected yet")
	}
	// Tampered iss: refused, attempt consumed.
	tampered := strings.Replace(callback, "iss="+url.QueryEscape(fs.URL), "iss="+url.QueryEscape("https://evil.example.com"), 1)
	cookies := map[string]string{}
	for k, v := range alice.cookies {
		cookies[k] = v
	}
	rr = alice.do(http.MethodGet, tampered, nil)
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "not the Streams") {
		t.Fatalf("a callback naming another issuer must be refused, got %q", loc)
	}
	alice.cookies = cookies
	rr = alice.do(http.MethodGet, callback, nil)
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "expired or was already used") {
		t.Fatalf("a consumed attempt must not complete, got %q", loc)
	}

	// The real thing.
	rr = alice.do(http.MethodPost, "/ui/streams/connection/start", url.Values{"baseUrl": {fs.URL}})
	rr = alice.do(http.MethodGet, approveAtStreams(t, rr.Body.String()), nil)
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); rr.Code != http.StatusSeeOther || !strings.Contains(loc, "Connected to") {
		t.Fatalf("callback should connect, got %d %q", rr.Code, loc)
	}
	if _, held := alice.cookies[connectCookie]; held {
		t.Fatal("the binder cookie should be cleared after the callback")
	}
	rt := fs.Runtime("")
	if rt == nil || rt.Issuer != iss.Issuer() || rt.ControlSubject != "system:controller" {
		t.Fatalf("Streams should have the runtime: %+v", rt)
	}

	// Sync now, then the page shows the connection and its agents.
	if rr = alice.do(http.MethodPost, "/ui/streams/connection/sync", url.Values{}); rr.Code != http.StatusSeeOther {
		t.Fatalf("sync = %d", rr.Code)
	}
	rr = alice.do(http.MethodGet, "/ui/streams/connection", nil)
	page = rr.Body.String()
	for _, want := range []string{rt.ID, "Approved scopes", "claw-agents/gcp-cost", "pushed from here", "Sync now", "Disconnect", "Turn pod access off"} {
		if !strings.Contains(page, want) {
			t.Errorf("connected page is missing %q", want)
		}
	}
	if strings.Contains(page, "Rotate key") {
		t.Error("there is no Streams key to rotate under federation")
	}

	// Pod access toggle writes the opt-out annotation.
	alice.do(http.MethodPost, "/ui/streams/connection/access", url.Values{"agent": {"gcp-cost"}, "access": {"false"}})
	var a clawv1alpha1.Agent
	_ = s.K8s.Get(context.Background(), client.ObjectKey{Namespace: "claw-agents", Name: "gcp-cost"}, &a)
	if a.Annotations[streams.AnnotationStreamsAccess] != "false" {
		t.Fatalf("expected the opt-out annotation, got %v", a.Annotations)
	}

	// Disconnect tells the operator to revoke in Streams.
	rr = alice.do(http.MethodPost, "/ui/streams/connection/disconnect", url.Values{})
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "Revoke the runtime in Streams") {
		t.Fatalf("disconnect notice = %q", loc)
	}
}

func TestStreamsConnection_AdminAPIAndAdoption(t *testing.T) {
	s, iss, fs := connectionServer(t)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	member := as(s.adminHandler(), "dev", store.RoleMember)

	// Admin-only: every connection route is off the member allowlist.
	for _, rt := range []struct{ method, path string }{
		{"GET", "/v1/streams/connection"}, {"POST", "/v1/streams/connection"}, {"PATCH", "/v1/streams/connection"},
		{"DELETE", "/v1/streams/connection"}, {"POST", "/v1/streams/connection/sync"}, {"POST", "/v1/streams/connection/adopt"},
		{"GET", "/ui/streams/connection"}, {"POST", "/ui/streams/connection/start"}, {"GET", "/ui/streams/connection/callback"},
		{"POST", "/ui/streams/connection/audience"}, {"POST", "/ui/streams/connection/sync"},
		{"POST", "/ui/streams/connection/disconnect"}, {"POST", "/ui/streams/connection/settings"},
		{"POST", "/ui/streams/connection/adopt"}, {"POST", "/ui/streams/connection/access"},
	} {
		if rr := send(t, member, rt.method, rt.path, url.Values{}, false); rr.Code != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403", rt.method, rt.path, rr.Code)
		}
	}

	rr := send(t, admin, http.MethodGet, "/v1/streams/connection", nil, false)
	var st streams.ConnectionStatus
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &st) != nil || st.Connected || st.LocalIssuer != iss.Issuer() {
		t.Fatalf("status before connect = %d %s", rr.Code, rr.Body.String())
	}
	if rr = send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false); rr.Code != http.StatusNotFound {
		t.Fatalf("sync without a connection = %d, want 404", rr.Code)
	}

	// From Streams: the admin registered our issuer there and pastes the audience.
	aud := fs.AddRuntime(iss.Issuer(), "Prod cluster", []streamstest.Workspace{{ID: "ws-1", Name: "One"}, {ID: "ws-2", Name: "Two"}},
		[]string{"conversations:read", "messages:write", "work:read"})
	if rr = sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection", `{"audience":"nope"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad audience = %d", rr.Code)
	}
	rr = sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection", `{"audience":"`+aud+`"}`)
	if rr.Code != http.StatusCreated || json.Unmarshal(rr.Body.Bytes(), &st) != nil || !st.Connected || st.Audience != aud || st.RuntimeName != "Prod cluster" {
		t.Fatalf("connect by audience = %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(strings.ToLower(rr.Body.String()), "cipher") || strings.Contains(rr.Body.String(), "eyJ") {
		t.Fatalf("status must carry no key material or token: %s", rr.Body.String())
	}

	// Settings: the default workspace must be chosen; pod scopes stay within
	// what Streams approved.
	if rr = sendJSONBody(t, admin, http.MethodPatch, "/v1/streams/connection", `{"podScopes":"work:claim"}`); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "work:claim") {
		t.Fatalf("unapproved pod scope = %d %s", rr.Code, rr.Body.String())
	}
	if rr = sendJSONBody(t, admin, http.MethodPatch, "/v1/streams/connection", `{"defaultWorkspaceId":"ws-9"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown workspace = %d", rr.Code)
	}
	if rr = sendJSONBody(t, admin, http.MethodPatch, "/v1/streams/connection", `{"defaultWorkspaceId":"ws-2","podScopes":"messages:write conversations:read"}`); rr.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rr.Code, rr.Body.String())
	}

	// Sync pushes the seeded agent; an agent created in Streams is adoptable.
	fs.CreateAgent("st-helper", "Helper", "Created in Streams")
	rr = send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)
	var sum streams.SyncSummary
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &sum) != nil || sum.Reported != 1 || sum.Adopt != 1 {
		t.Fatalf("sync = %d %s", rr.Code, rr.Body.String())
	}

	// Adopt into a NEW agent through the builder: the form is prefilled from
	// Streams, and creating it links before the agent is ever pushed.
	rr = send(t, admin, http.MethodPost, "/ui/streams/connection/adopt", url.Values{"externalId": {"st-helper"}}, false)
	if loc := rr.Header().Get("Location"); rr.Code != http.StatusSeeOther || loc != "/ui/agents/new?adopt=st-helper" {
		t.Fatalf("adopt without an agent should open the builder, got %d %q", rr.Code, loc)
	}
	rr = send(t, admin, http.MethodGet, "/ui/agents/new?adopt=st-helper", nil, true)
	if !strings.Contains(rr.Body.String(), `name=adopt value="st-helper"`) || !strings.Contains(rr.Body.String(), "Created in Streams") {
		t.Fatalf("the builder should be prefilled for adoption:\n%s", rr.Body.String())
	}
	rr = send(t, admin, http.MethodPost, "/ui/agents/create", url.Values{"name": {"helper"}, "displayName": {"Helper"},
		"prompt": {"Help people."}, "toolbox": {"default"}, "adopt": {"st-helper"}}, false)
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); rr.Code != http.StatusSeeOther || !strings.Contains(loc, "linked it to the Streams agent") {
		t.Fatalf("create+adopt = %d %q %s", rr.Code, loc, rr.Body.String())
	}
	got := fs.Runtime("").Agents
	if got["st-helper"].RuntimeState != "active" || got["st-helper"].Subject != "agent:claw-agents:helper" || got["claw-agents/helper"] != nil {
		t.Fatalf("the new agent should run the Streams agent, and only that: %+v", got)
	}
	// A member cannot smuggle an adoption through the agent builder.
	fs.CreateAgent("st-other", "Other", "x")
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)
	send(t, member, http.MethodPost, "/ui/agents/create", url.Values{"name": {"sneaky"}, "prompt": {"x"}, "toolbox": {"default"}, "adopt": {"st-other"}}, false)
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)
	if fs.Runtime("").Agents["st-other"].RuntimeState != "unlinked" {
		t.Fatal("only an admin may adopt a Streams agent")
	}
	// Adopt into an existing agent by API.
	rr = sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection/adopt", `{"externalId":"st-other","agentName":"sneaky"}`)
	if rr.Code != http.StatusOK || fs.Runtime("").Agents["st-other"].Subject != "agent:claw-agents:sneaky" {
		t.Fatalf("adopt by API = %d %s", rr.Code, rr.Body.String())
	}

	if rr = send(t, admin, http.MethodDelete, "/v1/streams/connection", nil, false); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Revoke the runtime in Streams") {
		t.Fatalf("disconnect = %d %s", rr.Code, rr.Body.String())
	}
}

// The run's Streams token endpoint lives on the AGENT listener, is gated by an
// exact run-token match, and answers 404 whenever the run gets no token.
func TestRunStreamsToken(t *testing.T) {
	s, iss, fs := connectionServer(t)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	agent := s.agentHandler()
	ctx := context.Background()
	tok := func(run string) string {
		v, _ := s.Signer.Issue(run, nil, time.Hour)
		return v
	}
	call := func(run, bearer string) *httptest.ResponseRecorder {
		return doAuth(t, agent, http.MethodPost, "/v1/runs/"+run+"/streams/token", "", bearer)
	}
	// run-b is a Running run of gcp-cost (seeded); run-x belongs to another agent.
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-x", AgentNamespace: "claw-agents", AgentName: "other", Phase: "Running"})
	})

	if rr := call("run-b", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", rr.Code)
	}
	if rr := call("run-b", tok("run-x")); rr.Code != http.StatusUnauthorized {
		t.Fatalf("another run's token = %d, want 401", rr.Code)
	}
	// run-a shares run-b's session but is a different run: still refused
	// (exact match, unlike the session-scoped callbacks).
	if rr := call("run-b", tok("run-a")); rr.Code != http.StatusUnauthorized {
		t.Fatalf("same-session run's token = %d, want 401", rr.Code)
	}
	// Not connected → 404 with no detail.
	if rr := call("run-b", tok("run-b")); rr.Code != http.StatusNotFound {
		t.Fatalf("not connected = %d, want 404", rr.Code)
	}

	aud := fs.AddRuntime(iss.Issuer(), "Prod", []streamstest.Workspace{{ID: "ws-1", Name: "One"}}, streams.DefaultPodScopes)
	if rr := sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection", `{"audience":"`+aud+`"}`); rr.Code != http.StatusCreated {
		t.Fatalf("connect = %d %s", rr.Code, rr.Body.String())
	}
	// Connected but the agent is not synced yet → 404.
	if rr := call("run-b", tok("run-b")); rr.Code != http.StatusNotFound {
		t.Fatalf("not linked = %d, want 404", rr.Code)
	}
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)

	rr := call("run-b", tok("run-b"))
	var got streams.PodToken
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
		t.Fatalf("token = %d %s", rr.Code, rr.Body.String())
	}
	agentID := fs.Runtime("").Agents["claw-agents/gcp-cost"].ID
	if got.BaseURL != fs.URL || got.WorkspaceID != "ws-1" || got.AgentID != agentID || !strings.HasPrefix(got.Token, "str_agt_") ||
		got.ExpiresAt <= time.Now().Unix() || strings.Join(got.Scopes, " ") != strings.Join(streams.DefaultPodScopes, " ") {
		t.Fatalf("pod token wrong: %+v", got)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token responses must not be cached")
	}
	// The pod only ever gets the Streams agent token, never one of ours.
	if strings.Contains(rr.Body.String(), "eyJ") {
		t.Fatal("no issuer JWT may be handed to a pod")
	}
	issued, _ := fs.Token(got.Token)
	if issued.Claims["sub"] != "agent:claw-agents:gcp-cost" {
		t.Fatalf("the exchange must be for the run's own agent, got %v", issued.Claims["sub"])
	}
	// A run whose agent has no link gets nothing — it cannot pick a subject.
	if rr := call("run-x", tok("run-x")); rr.Code != http.StatusNotFound {
		t.Fatalf("unlinked agent's run = %d, want 404", rr.Code)
	}
	// A finished run gets nothing.
	if rr := call("run-a", tok("run-a")); rr.Code != http.StatusNotFound {
		t.Fatalf("finished run = %d, want 404", rr.Code)
	}

	// The endpoint is not on the admin listener, and admin connection routes
	// are not on the agent listener.
	if rr := doAuth(t, s.adminHandler(), http.MethodPost, "/v1/runs/run-b/streams/token", "", tok("run-b")); rr.Code == http.StatusOK {
		t.Fatal("the pod token endpoint must not be served by the admin listener")
	}
	if rr := doAuth(t, agent, http.MethodGet, "/v1/streams/connection", "", tok("run-b")); rr.Code != http.StatusNotFound {
		t.Fatalf("connection status on the agent listener = %d, want 404", rr.Code)
	}

	// Streams disables the agent → 404; the opt-out annotation → 404.
	fs.SetAgentDisabled("claw-agents/gcp-cost", true)
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)
	if rr := call("run-b", tok("run-b")); rr.Code != http.StatusNotFound {
		t.Fatalf("disabled in Streams = %d, want 404", rr.Code)
	}
	fs.SetAgentDisabled("claw-agents/gcp-cost", false)
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)
	send(t, admin, http.MethodPost, "/ui/streams/connection/access", url.Values{"agent": {"gcp-cost"}, "access": {"false"}}, false)
	if rr := call("run-b", tok("run-b")); rr.Code != http.StatusNotFound {
		t.Fatalf("opted out = %d, want 404", rr.Code)
	}
}

// With no OIDC issuer the page says so and nothing can be connected.
func TestStreamsConnection_NoIssuer(t *testing.T) {
	s := dashboardServer(t)
	s.Streams.Runtime = &streams.RuntimeService{Store: s.Store, Cipher: s.Streams.Cipher}
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	rr := send(t, admin, http.MethodGet, "/ui/streams/connection", nil, true)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "no OIDC issuer configured") || strings.Contains(rr.Body.String(), "action=/ui/streams/connection/start") {
		t.Fatalf("no-issuer page = %d\n%s", rr.Code, rr.Body.String())
	}
	rr = sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection", `{"audience":"https://app.streams.team/api/agent-runtimes/app_1"}`)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "no OIDC issuer configured") {
		t.Fatalf("connect without an issuer = %d %s", rr.Code, rr.Body.String())
	}
}

// A queue workflow needs no credential once the install is connected, but a
// member may only use the connection as an agent they manage.
func TestQueueWorkflowViaConnection(t *testing.T) {
	s, iss, fs := connectionServer(t)
	fs.Fallback = fakeStreamsWork(t, fs)
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)
	member := as(s.adminHandler(), "dev", store.RoleMember)
	aud := fs.AddRuntime(iss.Issuer(), "Prod", []streamstest.Workspace{{ID: "ws-1", Name: "One"}}, streams.AllScopes)
	sendJSONBody(t, admin, http.MethodPost, "/v1/streams/connection", `{"audience":"`+aud+`"}`)
	send(t, admin, http.MethodPost, "/v1/streams/connection/sync", url.Values{}, false)

	rr := send(t, admin, http.MethodGet, "/ui/workflows/new?kind=queue", nil, true)
	if !strings.Contains(rr.Body.String(), "Connected to Streams: Prod") || strings.Contains(rr.Body.String(), "type=password required") {
		t.Fatalf("the queue form should not require a credential when connected:\n%s", rr.Body.String())
	}
	rr = send(t, admin, http.MethodPost, "/ui/workflows/streams-lookup", url.Values{"agent": {"gcp-cost"}}, false)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "queue_vendors") {
		t.Fatalf("lookup through the connection = %d %s", rr.Code, rr.Body.String())
	}
	// gcp-cost has no creator annotation: a member does not manage it.
	rr = send(t, member, http.MethodPost, "/ui/workflows/streams-lookup", url.Values{"agent": {"gcp-cost"}}, false)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("member lookup as someone else's agent = %d, want 403", rr.Code)
	}
	rr = send(t, member, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"queue"}, "agent": {"gcp-cost"}, "streamId": {"queue_vendors"}}, true)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "only an admin or the agent") {
		t.Fatalf("member create via connection = %d", rr.Code)
	}
	rr = send(t, admin, http.MethodPost, "/ui/workflows/create", url.Values{"kind": {"queue"}, "agent": {"gcp-cost"}, "streamId": {"queue_vendors"}}, true)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("admin create via connection = %d\n%s", rr.Code, rr.Body.String())
	}
	var bs []store.StreamBinding
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error { got, err := tx.ListStreamBindings(); bs = got; return err })
	var made *store.StreamBinding
	for i := range bs {
		if bs[i].StreamID == "queue_vendors" {
			made = &bs[i]
		}
	}
	if made == nil || made.AuthMode != store.StreamAuthRuntime || len(made.SecretCiphertext) != 0 {
		t.Fatalf("expected a connection-backed binding, got %+v", bs)
	}
	rr = send(t, admin, http.MethodGet, "/ui/streams", nil, true)
	if !strings.Contains(rr.Body.String(), "Streams connection") {
		t.Fatal("the queue page should say the binding uses the connection")
	}
	// The JSON API: a blank secret works the same way.
	rr = sendJSONBody(t, admin, http.MethodPost, "/v1/streams/bindings", `{"agentName":"gcp-cost","streamId":"queue_addr","name":"addr"}`)
	if rr.Code != http.StatusCreated || !strings.Contains(rr.Body.String(), `"authMode":"runtime"`) {
		t.Fatalf("API create via connection = %d %s", rr.Code, rr.Body.String())
	}
}

// fakeStreamsWork serves GET /api/work for agent tokens the runtime fake issued.
func fakeStreamsWork(t *testing.T, fs *streamstest.Server) http.Handler {
	t.Helper()
	queues := []map[string]any{
		{"id": "queue_vendors", "name": "Vendor dedupe", "leaseSeconds": 300},
		{"id": "queue_addr", "name": "Address cleanup", "leaseSeconds": 300},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if _, ok := fs.Token(tok); !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthenticated"}`))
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
	})
}
