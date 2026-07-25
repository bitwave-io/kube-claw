package apihttp

import (
	"net/http"
)

// handler returns a combined agent+admin handler for tests that exercise routes
// across both listeners through a single mux. Production serves the two handlers
// on separate listeners (Server.agentHandler / AdminServer.adminHandler); this
// helper preserves the pre-split test ergonomics.
//
// It dispatches each request to whichever listener actually has a matching
// route: the admin mux is consulted first, and if it has no pattern for the
// request the agent mux handles it. This avoids hard-coding the /v1 split in
// tests and keeps agent/admin routes that share prefixes (e.g. /v1/connectors)
// correctly separated.
//
// By default tests run with the admin surface open (AdminAllowInsecure), matching
// the historical no-auth test behavior. A test that wants to exercise admin auth
// sets s.Admin to a configured chain and leaves AdminAllowInsecure false.
func (s *Server) handler() http.Handler {
	if s.Admin == nil && !s.AdminAllowInsecure {
		s.AdminAllowInsecure = true
	}
	agent := s.agentHandler().(*http.ServeMux)
	admin := s.adminHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// If the agent mux has a concrete match for this request, use it;
		// otherwise fall through to the admin listener (which is gated by
		// withAdmin). ServeMux.Handler returns pattern=="" when nothing matches.
		if _, pattern := agent.Handler(r); pattern != "" {
			agent.ServeHTTP(w, r)
			return
		}
		admin.ServeHTTP(w, r)
	})
}
