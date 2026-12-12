package apihttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// adminRoutes is the privileged surface. Each must be refused without admin
// credentials (Finding #1: these used to be served with no auth at all).
var adminRoutes = []struct{ method, path string }{
	{"GET", "/v1/agents"},
	{"POST", "/v1/agents"},
	{"POST", "/v1/runs"},
	{"GET", "/v1/runs"},
	{"GET", "/v1/runs/r1"},
	{"POST", "/v1/secrets"},
	{"GET", "/v1/secrets/foo/metadata"},
	{"PUT", "/v1/secrets/foo/versions"},
	{"GET", "/v1/secret-requests"},
	{"POST", "/v1/secret-requests/req1/approve"},
	{"POST", "/v1/secret-requests/req1/deny"},
	{"GET", "/v1/secret-grants"},
	{"POST", "/v1/secret-grants/g1/revoke"},
	{"POST", "/v1/base-images"},
	{"GET", "/v1/base-images"},
	{"POST", "/v1/connectors"},
	{"GET", "/v1/connectors"},
	{"DELETE", "/v1/connectors/c1"},
	{"POST", "/v1/connectors/c1/rotate-key"},
	{"GET", "/v1/models"},
	{"POST", "/v1/models"},
	{"DELETE", "/v1/models/m1"},
	{"GET", "/v1/providers"},
	{"POST", "/v1/providers"},
	{"POST", "/v1/providers/p1/sync"},
	{"GET", "/v1/prompts"},
	{"PUT", "/v1/prompts"},
	{"GET", "/v1/version"},
	{"GET", "/v1/upgrade/status"},
	{"POST", "/v1/upgrade/approve"},
	{"GET", "/v1/settings"},
	{"PUT", "/v1/settings/k1"},
	{"GET", "/v1/schedules"},
	{"POST", "/v1/schedules"},
	{"DELETE", "/v1/schedules/s1"},
	{"GET", "/v1/users"},
	{"POST", "/v1/users"},
	{"DELETE", "/v1/users/alice"},
	{"POST", "/v1/users/alice/password"},
	{"GET", "/v1/users/alice/tokens"},
	{"POST", "/v1/users/alice/tokens"},
	{"DELETE", "/v1/tokens/t1"},
	{"GET", "/v1/streams/connection"},
	{"POST", "/v1/streams/connection"},
	{"PATCH", "/v1/streams/connection"},
	{"DELETE", "/v1/streams/connection"},
	{"POST", "/v1/streams/connection/sync"},
	{"POST", "/v1/streams/connection/adopt"},
	{"GET", "/ui/streams/connection"},
	{"POST", "/ui/streams/connection/start"},
	{"GET", "/ui/streams/connection/callback"},
	{"POST", "/ui/streams/connection/audience"},
	{"POST", "/ui/streams/connection/settings"},
	{"POST", "/ui/streams/connection/disconnect"},
	{"GET", "/ui"},
	{"GET", "/ui/static/app.css"},
	{"GET", "/ui/secrets"},
	{"POST", "/ui/secrets/delete"},
	{"GET", "/ui/requests"},
	{"POST", "/ui/requests/approve"},
}

// TestAdminRoutesRejectUnauthenticated is the core Finding #1 regression guard:
// with a configured admin credential, EVERY privileged route refuses a caller
// that presents none.
func TestAdminRoutesRejectUnauthenticated(t *testing.T) {
	s := fullServer(t)
	ch, token := newTestAdminChain()
	s.Admin = ch
	s.AdminAllowInsecure = false
	h := s.adminHandler()

	for _, rt := range adminRoutes {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(rt.method, rt.path, nil))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: unauthenticated = %d, want 401", rt.method, rt.path, rr.Code)
		}
	}

	// With a valid API token the gate lets the request through to the handler
	// (which may then 404/400 on missing data — anything but 401 proves auth
	// passed). Spot-check a representative route.
	rr := httptest.NewRecorder()
	r := withToken(httptest.NewRequest("GET", "/v1/secret-grants", nil), token)
	h.ServeHTTP(rr, r)
	if rr.Code == http.StatusUnauthorized {
		t.Fatalf("valid admin token still 401 on /v1/secret-grants")
	}
}

// TestAdminFailsClosed: no authenticator configured and no insecure escape hatch
// → every admin route is refused (503), reversing the historical fail-open.
func TestAdminFailsClosed(t *testing.T) {
	s := fullServer(t)
	s.Admin = nil
	s.AdminAllowInsecure = false
	h := s.adminHandler()

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/v1/secret-requests/req1/approve", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured admin approve = %d, want 503 (fail closed)", rr.Code)
	}

	// The admin health probe stays open so the pod's readiness check works.
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/admin/healthz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("/admin/healthz = %d, want 200 (probe exempt)", rr.Code)
	}
}

// TestListenerIsolation: no privileged admin route is reachable on the
// agent-facing listener. This is the L7 half of the isolation guarantee (the
// NetworkPolicy is the L3 half). An admin path on the agent mux must 404.
func TestListenerIsolation(t *testing.T) {
	s := fullServer(t)
	agent := s.agentHandler()
	for _, rt := range adminRoutes {
		rr := httptest.NewRecorder()
		agent.ServeHTTP(rr, httptest.NewRequest(rt.method, rt.path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("admin route %s %s is reachable on the AGENT listener (code %d) — must be 404", rt.method, rt.path, rr.Code)
		}
	}

	// Conversely, agent routes must be present on the agent listener (healthz is
	// the simplest unauthenticated proof).
	rr := httptest.NewRecorder()
	agent.ServeHTTP(rr, httptest.NewRequest("GET", "/healthz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("/healthz on agent listener = %d, want 200", rr.Code)
	}
}

// TestAdminBrowserRedirectVsChallenge: the account mechanism is always
// interactive, so an unauthenticated browser navigation (Accept: text/html) is
// redirected to the sign-in page, while a programmatic client gets a 401 with a
// Bearer challenge.
func TestAdminBrowserRedirectVsChallenge(t *testing.T) {
	s := fullServer(t)
	ch, _ := newTestAdminChain()
	s.Admin = ch
	s.AdminAllowInsecure = false
	h := s.adminHandler()

	// Browser nav → 302 to the sign-in page.
	r := httptest.NewRequest("GET", "/v1/settings", nil)
	r.Header.Set("Accept", "text/html")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusFound || !strings.HasPrefix(rr.Header().Get("Location"), "/ui/login") {
		t.Fatalf("browser GET = %d loc=%q, want 302 → /ui/login", rr.Code, rr.Header().Get("Location"))
	}

	// Programmatic client (no text/html) → 401 + Bearer challenge.
	r2 := httptest.NewRequest("GET", "/v1/settings", nil)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, r2)
	if rr2.Code != http.StatusUnauthorized || !strings.Contains(rr2.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("programmatic GET = %d hdr=%q, want 401 + Bearer challenge", rr2.Code, rr2.Header().Get("WWW-Authenticate"))
	}
}

// TestAdminRootRedirectsToConsole: the bare host lands on /ui without auth
// (the redirect reveals nothing), and the exemption covers exactly "/" — an
// unknown path must still hit the admin gate, not fall through to a redirect.
func TestAdminRootRedirectsToConsole(t *testing.T) {
	s := fullServer(t)
	ch, _ := newTestAdminChain()
	s.Admin = ch
	s.AdminAllowInsecure = false
	h := s.adminHandler()

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/ui" {
		t.Fatalf("GET / = %d Location=%q, want 302 → /ui", rr.Code, rr.Header().Get("Location"))
	}

	for _, rt := range []struct{ method, path string }{{"POST", "/"}, {"GET", "/nope"}, {"GET", "/v1"}} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(rt.method, rt.path, nil))
		if rr.Code != http.StatusUnauthorized && rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: unauthenticated = %d, want 401 (or 405 for POST /)", rt.method, rt.path, rr.Code)
		}
	}
}
