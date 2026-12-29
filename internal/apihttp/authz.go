package apihttp

import (
	"context"
	"net/http"
	"strings"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// Console roles (DESIGN.md §26). The admin listener authenticates everyone;
// this file decides what a signed-in person may do:
//
//   - admins: everything (as before roles existed);
//   - members: the Workspace — build and run agents and workflows — and
//     nothing else. memberRoutes is an ALLOWLIST: a route not listed is
//     admin-only, so a new admin page is protected by default.
//
// Inside member routes, changing an existing agent or workflow additionally
// requires owning it (canManage): members change only what they created.

// annCreatedBy records which console user created an Agent.
const annCreatedBy = clawv1alpha1.AnnotationCreatedBy

// memberRoutes are the (method, path) pairs members may call. Paths are exact
// (query strings are ignored); memberPrefixes cover asset trees.
var memberRoutes = map[string]bool{
	"GET /ui":                           true,
	"GET /ui/dashboard":                 true,
	"GET /ui/logo.png":                  true,
	"GET /ui/conversations":             true,
	"GET /ui/agents":                    true,
	"GET /ui/agents/new":                true,
	"GET /ui/agents/edit":               true,
	"POST /ui/agents/create":            true,
	"POST /ui/agents/update":            true,
	"POST /ui/agents/delete":            true,
	"POST /ui/agents/enabled":           true,
	"GET /ui/code-hosts":                true,
	"POST /ui/agents/secret":            true,
	"POST /ui/agents/secret/delete":     true,
	"GET /ui/workflows":                 true,
	"GET /ui/workflows/new":             true,
	"POST /ui/workflows/create":         true,
	"POST /ui/workflows/streams-lookup": true,
	"POST /ui/workflows/toggle":         true,
	"POST /ui/workflows/delete":         true,
	"GET /ui/streams":                   true,
	"POST /ui/streams/update":           true,
	"POST /ui/streams/toggle":           true,
	"POST /ui/streams/poll":             true,
	"POST /ui/streams/delete":           true,
	"GET /v1/version":                   true,
	// The MCP endpoint (mcp.go): running agents is what members are for. It
	// reads only runs that were started through it.
	"POST /mcp": true,
}

var memberPrefixes = []string{"GET /ui/static/"}

// memberAllowed reports whether a member may call this route.
func memberAllowed(r *http.Request) bool {
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	key := method + " " + strings.TrimSuffix(r.URL.Path, "/")
	if r.URL.Path == "/ui/" {
		key = method + " /ui"
	}
	if memberRoutes[key] {
		return true
	}
	for _, p := range memberPrefixes {
		if strings.HasPrefix(method+" "+r.URL.Path, p) {
			return true
		}
	}
	return false
}

// roleFor resolves an authenticated identity's console role. Without an
// accounts service (no role store) everyone is an admin, as before roles.
func (s *Server) roleFor(ctx context.Context, id *adminauth.Identity) string {
	if s.Accounts == nil {
		return store.RoleAdmin
	}
	return s.Accounts.ResolveRole(ctx, id)
}

// isAdminReq reports whether the request comes from an admin. Requests that
// reach a handler without an identity only exist in insecure dev mode (no
// auth), where everyone is an admin.
func isAdminReq(r *http.Request) bool {
	id, ok := adminauth.IdentityFrom(r.Context())
	return !ok || id == nil || id.Role != store.RoleMember
}

// principal is the stable owner key for things a person creates: the
// lowercased email for SSO, the account name otherwise ("" without an
// identity — such items are admin-managed).
func principal(r *http.Request) string {
	id, ok := adminauth.IdentityFrom(r.Context())
	if !ok || id == nil {
		return ""
	}
	if id.Via == "oidc" {
		if e := strings.TrimSpace(id.Email); e != "" {
			return strings.ToLower(e)
		}
		return "sub:" + id.Subject
	}
	return id.Subject
}

// canManage reports whether the requester may change an item created by
// owner: admins always; members only their own.
func canManage(r *http.Request, owner string) bool {
	if isAdminReq(r) {
		return true
	}
	p := principal(r)
	return p != "" && owner == p
}

// ownerLabel renders an owner for display ("you" for the viewer's own).
func ownerLabel(r *http.Request, owner string) string {
	switch {
	case owner == "":
		return ""
	case owner == principal(r):
		return "you"
	default:
		return owner
	}
}

// forbidden answers a member who reached an admin-only route: a friendly page
// for browsers, JSON for programmatic clients.
func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	if isBrowserNav(r) && strings.HasPrefix(r.URL.Path, "/ui") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		s.renderDash(w, r, "", "Admins only", `<div class=empty-state>
<div class=empty-state-title>This page is for admins</div>
<p>Your account can build and run agents and workflows. Ask an admin if you need access to shared secrets, models, images, people or settings.</p>
<p><a class="btn btn-sm" href="/ui/dashboard">Go home</a></p></div>`, nil)
		return
	}
	writeErr(w, http.StatusForbidden, "this action needs the admin role")
}
