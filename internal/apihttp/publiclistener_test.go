package apihttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The Ingress routes all of "/" to the public listener. With the console
// exposed it must serve the console's pages and sign-in — but never a
// privileged /v1/* route, which stays on the admin listener only.
func TestPublicListenerFrontsConsoleButNeverV1(t *testing.T) {
	s := fullServer(t)
	ch, _ := newTestAdminChain()
	s.Admin = ch
	s.AdminAllowInsecure = false
	pub := (&UIServer{Secrets: s.Secrets, Console: s.ConsoleHandler()}).handler()

	for _, rt := range adminRoutes {
		if !strings.HasPrefix(rt.path, "/v1/") {
			continue
		}
		rr := httptest.NewRecorder()
		pub.ServeHTTP(rr, httptest.NewRequest(rt.method, rt.path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("privileged %s %s reachable on the PUBLIC listener (code %d) — must be 404", rt.method, rt.path, rr.Code)
		}
	}

	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Accept", "text/html")
		rr := httptest.NewRecorder()
		pub.ServeHTTP(rr, r)
		return rr
	}
	// Bare host → console.
	if rr := get("/"); rr.Code != http.StatusFound || rr.Header().Get("Location") != "/ui" {
		t.Fatalf("/ = %d → %q", rr.Code, rr.Header().Get("Location"))
	}
	// Console pages are still sign-in gated here.
	if rr := get("/ui/secrets"); rr.Code != http.StatusFound || !strings.HasPrefix(rr.Header().Get("Location"), "/ui/login") {
		t.Fatalf("/ui/secrets unauthenticated = %d → %q, want sign-in redirect", rr.Code, rr.Header().Get("Location"))
	}
	if rr := get("/ui/login"); rr.Code != http.StatusOK {
		t.Fatalf("/ui/login = %d", rr.Code)
	}
	// Intake links keep going to the intake handler, not the console.
	if rr := get("/ui/secret-intake/healthz"); rr.Code == http.StatusFound {
		t.Fatal("intake link was captured by the console")
	}
}

// Without the console exposed, the public listener serves only its own pages.
func TestPublicListenerWithoutConsole(t *testing.T) {
	s := fullServer(t)
	pub := (&UIServer{Secrets: s.Secrets}).handler()
	for _, p := range []string{"/", "/ui", "/ui/secrets", "/admin/auth/login", "/v1/secrets"} {
		rr := httptest.NewRecorder()
		pub.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d without the console, want 404", p, rr.Code)
		}
	}
}
