// Package apihttp serves the controller's HTTP API (DESIGN.md §13).
//
// Phase 2 testability slice: enough to smoke-test a deployed controller —
//
//	GET  /healthz        liveness
//	GET  /v1/agents      list Agents (proves the k8s client + reconciler)
//	POST /v1/runs        create a run (proves the SQLite write path + audit)
//	GET  /v1/runs/{id}   read it back (proves persistence on the PVC)
//
// Auth (SA-token / claw session token) and TLS are layered in later phases; for
// now this is a cluster-internal, port-forwarded surface.
package apihttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/accounts"
	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/approvals"
	"github.com/traego/kube-claw/internal/artifacts"
	"github.com/traego/kube-claw/internal/connector"
	"github.com/traego/kube-claw/internal/identity"
	"github.com/traego/kube-claw/internal/models"
	"github.com/traego/kube-claw/internal/oidcissuer"
	slackrouter "github.com/traego/kube-claw/internal/router/slack"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/secretscan"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// Server is a controller-runtime Runnable that serves the HTTP API.
type Server struct {
	Addr      string
	Store     store.Store
	Reader    client.Reader         // uncached k8s reader (mgr.GetAPIReader)
	K8s       client.Client         // writer, for creating Agent CRs from the API
	Secrets   *secrets.Service      // secret authority
	UIBase    string                // base URL of the intake UI (for returned links)
	Identity  identity.Provider     // /login credential verifier
	Signer    *identity.Signer      // claw session token signer
	Approvals *approvals.Service    // shared approval path
	Artifacts *artifacts.Service    // published documents + share links
	Models    *models.Service       // LLM registry (multi-model support)
	Router    *slackrouter.Router   // connector routing (nil if no routes configured)
	Notifier  *slackrouter.Notifier // posts replies/approvals to Slack (nil if no bot token)
	Deliverer *connector.Deliverer  // pushes run events to connector callbacks (nil = default)
	// Admin gates the administrative surface (the /ui dashboard + privileged /v1
	// routes served on the admin listener): OIDC (UI-configured) → account
	// session → API token. See withAdmin.
	Admin *adminauth.Chain
	// Accounts is the admin identity service (local users, API tokens, OIDC
	// config) backing the sign-in page and the /ui/users management page.
	Accounts *accounts.Service
	// AdminAllowInsecure is the dev escape hatch: with no admin credential
	// configured, allow the admin surface open (local/dev/tests) instead of
	// failing closed. Sourced from CLAW_ADMIN_ALLOW_INSECURE.
	AdminAllowInsecure bool
	// EnableFakeSlackEvents registers the test-only POST /v1/connectors/slack/events
	// endpoint. Off in prod so callers can't simulate Slack-triggered runs.
	EnableFakeSlackEvents bool
	// Upgrades exposes the self-update coordinator (nil = self-update off).
	Upgrades UpgradeAPI
	// Streams is the work-queue integration (bindings + dispatcher; nil = off).
	Streams *streams.Service
	// OIDC is the kube-claw token issuer for workload identity federation
	// (DESIGN.md §28). nil = federated credentials are unavailable.
	OIDC *oidcissuer.Issuer
	// DefaultAgent is the agent Slack falls back to (channel onboarding, DMs the
	// router can't place). It can't be disabled — that would silently drop those
	// messages. Empty = no guard.
	DefaultAgent string
	// AgentSecrets is the agent-private secret authority (DESIGN.md §29): one
	// agent's own credentials, outside the shared catalog. nil = feature off.
	AgentSecrets *agentsecrets.Service
	// Leaks checks everything agents send out for secrets and masks them
	// (DESIGN.md §8.4). nil = no masking.
	Leaks *secretscan.Scanner
	// leakTold remembers which runs the management channel has already been
	// told about (one Slack message per run, however many outputs it masks).
	leakTold sync.Map
}

// NeedLeaderElection lets the API run on every replica (false = not gated).
func (s *Server) NeedLeaderElection() bool { return false }

// Start runs the AGENT-facing HTTP listener until ctx is cancelled. Admin routes
// live on a separate listener (see AdminServer) that agent pods cannot reach.
func (s *Server) Start(ctx context.Context) error {
	return serveHTTP(ctx, s.Addr, "apihttp", s.agentHandler())
}

// serveHTTP runs an http.Server with graceful shutdown on ctx cancel.
func serveHTTP(ctx context.Context, addr, name string, h http.Handler) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	logf.Log.WithName(name).Info("serving HTTP", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// AdminServer is the controller-runtime Runnable for the ADMIN listener: the
// /ui dashboard and privileged /v1 routes, gated by the authenticator chain and
// isolated from agent pods at the network layer (NetworkPolicy). It reuses the
// Server's handlers and services via an embedded pointer.
type AdminServer struct {
	Addr string
	*Server
}

// NeedLeaderElection lets the admin API run on every replica.
func (a *AdminServer) NeedLeaderElection() bool { return false }

// ConsoleHandler is the admin console handler (the admin listener's routes,
// behind the same admin authentication), for the public listener to delegate
// /ui, /admin/auth and the bare host to (UIServer.Console).
func (s *Server) ConsoleHandler() http.Handler { return s.adminHandler() }

// Start runs the admin listener until ctx is cancelled.
func (a *AdminServer) Start(ctx context.Context) error {
	return serveHTTP(ctx, a.Addr, "apihttp-admin", a.adminHandler())
}

// agentHandler builds the AGENT-facing listener: routes agent pods legitimately
// call, each with its own auth (run-session token, connector API key, or SA
// attestation on /login). These are reachable from the claw-agents namespace by
// NetworkPolicy. No privileged/admin route is registered here — that is the
// listener-isolation guarantee, checked by TestListenerIsolation.
func (s *Server) agentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Token exchange (SA attestation).
	mux.HandleFunc("POST /v1/login", s.login)
	mux.HandleFunc("POST /v1/token/refresh", s.refreshToken)
	// Runner callbacks + agent self-service (run-session token gated in-handler).
	mux.HandleFunc("POST /v1/runs/{id}/outputs", s.postOutput)
	mux.HandleFunc("POST /v1/runs/{id}/artifacts", s.publishArtifact)
	mux.HandleFunc("GET /v1/runs/{id}/artifacts", s.listArtifacts)
	mux.HandleFunc("POST /v1/runs/{id}/register-secret", s.agentRegisterSecret)
	mux.HandleFunc("POST /v1/runs/{id}/announce-channel", s.agentSetAnnounceChannel)
	mux.HandleFunc("POST /v1/runs/{id}/progress", s.postProgress)
	mux.HandleFunc("POST /v1/runs/{id}/materialize", s.materialize)
	mux.HandleFunc("GET /v1/runs/{id}/available-secrets", s.availableSecrets)
	mux.HandleFunc("POST /v1/runs/{id}/request-secret", s.requestSecret)
	mux.HandleFunc("GET /v1/runs/{id}/requested-secret", s.requestedSecret)
	mux.HandleFunc("POST /v1/runs/{id}/oidc-token", s.oidcToken)
	mux.HandleFunc("POST /v1/runs/{id}/request-schedule", s.requestSchedule)
	mux.HandleFunc("GET /v1/runs/{id}/schedules", s.runSchedules)
	mux.HandleFunc("GET /v1/runs/{id}/model", s.runModel)
	mux.HandleFunc("POST /v1/runs/{id}/model", s.switchRunModel)
	// Streams work item callbacks (run-token gated, exact run match).
	mux.HandleFunc("GET /v1/runs/{id}/task", s.getRunTask)
	mux.HandleFunc("POST /v1/runs/{id}/task/submit", s.submitTaskResult)
	// The run's own short-lived Streams agent token (run-token gated, exact
	// run match; DESIGN.md §30.5).
	mux.HandleFunc("POST /v1/runs/{id}/streams/token", s.runStreamsToken)
	mux.HandleFunc("GET /v1/runs/{id}/task/thread", s.getTaskThread)
	mux.HandleFunc("POST /v1/runs/{id}/task/thread", s.postTaskThread)
	// Session (warm-pod) routes.
	mux.HandleFunc("GET /v1/sessions/{id}/history", s.sessionHistory)
	mux.HandleFunc("POST /v1/sessions/{id}/claim-next", s.claimNextTurn)
	mux.HandleFunc("POST /v1/sessions/{id}/sleep", s.sessionSleep)
	// Agent reads its own prompt (authSession gated in-handler).
	mux.HandleFunc("GET /v1/prompts/{ns}/{name}", s.getPrompt)
	// Connector ingest — API-key gated; the one /v1 surface meant for public
	// exposure. Connector MANAGEMENT lives on the admin listener.
	mux.HandleFunc("POST /v1/connectors/{id}/messages", s.connectorIngest)
	// Fake Slack event endpoint — test-only; off unless explicitly enabled.
	if s.EnableFakeSlackEvents {
		mux.HandleFunc("POST /v1/connectors/slack/events", s.slackEvent)
	}
	return mux
}

// adminHandler builds the ADMIN listener: the /ui dashboard and every privileged
// /v1 route, wrapped in the authenticator chain (withAdmin). This listener must
// NOT be reachable from agent pods (NetworkPolicy) — the auth chain is the L7
// gate, network isolation the L3 backstop.
func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	// Admin listener has its own health endpoint so its probe never touches a
	// gated route.
	mux.HandleFunc("GET /admin/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Bare host → console. The ingress routes exactly "/" here so visiting the
	// domain lands on /ui (which then sends unauthenticated browsers to sign-in)
	// instead of the load balancer's "no service rules" 404. Auth-exempt: the
	// redirect reveals nothing, and {$} matches "/" only — every other path
	// still goes through the admin gate.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui", http.StatusFound)
	})
	// Sign-in page (account mechanism): GET renders the form, POST verifies
	// credentials and sets the session cookie. Logout clears it.
	if s.Admin != nil {
		if it := s.Admin.Interactive(); it != nil {
			mux.HandleFunc("GET "+it.LoginPath(), it.Callback)  // Callback renders on GET
			mux.HandleFunc("POST "+it.LoginPath(), it.Callback) // and verifies on POST
			mux.HandleFunc("POST "+it.LogoutPath(), it.Logout)
		}
		// OIDC login/callback/logout, when OIDC is wired for this deployment.
		if o := s.Admin.OIDC(); o != nil {
			mux.HandleFunc("GET "+o.LoginPath(), o.LoginRedirect)
			mux.HandleFunc("GET "+o.CallbackPath(), o.Callback)
			mux.HandleFunc("POST "+o.LogoutPath(), o.Logout)
		}
		// Users + OIDC config management pages.
		mux.HandleFunc("GET /ui/users", s.usersPage)
		mux.HandleFunc("POST /ui/users", s.usersSubmit)
	}
	// Account + token JSON API (the `claw users` / `claw tokens` CLI).
	mux.HandleFunc("GET /v1/users", s.apiListUsers)
	mux.HandleFunc("POST /v1/users", s.apiCreateUser)
	mux.HandleFunc("DELETE /v1/users/{name}", s.apiDeleteUser)
	mux.HandleFunc("POST /v1/users/{name}/password", s.apiSetPassword)
	mux.HandleFunc("GET /v1/users/{name}/tokens", s.apiListTokens)
	mux.HandleFunc("POST /v1/users/{name}/tokens", s.apiCreateToken)
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.apiRevokeToken)

	// Agents.
	mux.HandleFunc("GET /v1/agents", s.listAgents)
	mux.HandleFunc("POST /v1/agents", s.createAgent)
	mux.HandleFunc("POST /v1/agents/{ns}/{name}/enabled", s.apiSetAgentEnabled)
	// Runs (operator/CLI visibility — agents use the /runs/{id}/* sub-paths on
	// the agent listener, not these).
	mux.HandleFunc("POST /v1/runs", s.createRun)
	mux.HandleFunc("GET /v1/runs", s.listRuns)
	mux.HandleFunc("GET /v1/runs/{id}", s.getRun)
	// MCP endpoint: kube-claw as a tool for another agent (mcp.go).
	mux.HandleFunc("POST /mcp", s.serveMCP)
	mux.HandleFunc("GET /mcp", s.mcpNoStream)
	mux.HandleFunc("DELETE /mcp", s.mcpNoStream)
	// Secrets.
	mux.HandleFunc("POST /v1/secrets", s.createSecret)
	mux.HandleFunc("GET /v1/secrets/{name}/metadata", s.secretMetadata)
	mux.HandleFunc("PUT /v1/secrets/{name}/versions", s.putSecretVersion)
	// Secret requests + grants (the break-glass approval surface — Finding #1).
	mux.HandleFunc("GET /v1/secret-requests", s.listRequests)
	mux.HandleFunc("POST /v1/secret-requests/{id}/approve", s.approveRequest)
	mux.HandleFunc("POST /v1/secret-requests/{id}/deny", s.denyRequest)
	mux.HandleFunc("GET /v1/secret-grants", s.listGrants)
	mux.HandleFunc("POST /v1/secret-grants/{id}/revoke", s.revokeGrant)
	// Base images.
	mux.HandleFunc("POST /v1/base-images", s.createBaseImage)
	mux.HandleFunc("GET /v1/base-images", s.listBaseImages)
	// Connector management.
	mux.HandleFunc("POST /v1/connectors", s.createConnector)
	mux.HandleFunc("GET /v1/connectors", s.listConnectors)
	mux.HandleFunc("DELETE /v1/connectors/{id}", s.deleteConnector)
	mux.HandleFunc("POST /v1/connectors/{id}/rotate-key", s.rotateConnectorKey)
	// Models + providers.
	mux.HandleFunc("GET /v1/models", s.listModels)
	mux.HandleFunc("POST /v1/models", s.upsertModel)
	mux.HandleFunc("DELETE /v1/models/{name}", s.deleteModel)
	mux.HandleFunc("POST /v1/models/{name}/default", s.setDefaultModel)
	mux.HandleFunc("POST /v1/models/{name}/enabled", s.setModelEnabled)
	mux.HandleFunc("GET /v1/providers", s.listProviders)
	mux.HandleFunc("POST /v1/providers", s.upsertProvider)
	mux.HandleFunc("DELETE /v1/providers/{name}", s.deleteProvider)
	mux.HandleFunc("POST /v1/providers/{name}/sync", s.syncProvider)
	// Prompts collection.
	mux.HandleFunc("GET /v1/prompts", s.listPrompts)
	mux.HandleFunc("PUT /v1/prompts", s.setPrompt)
	// Version + upgrade (CLI).
	mux.HandleFunc("GET /v1/version", s.getVersion)
	mux.HandleFunc("GET /v1/upgrade/status", s.upgradeStatus)
	mux.HandleFunc("POST /v1/upgrade/approve", s.upgradeApprove)
	mux.HandleFunc("POST /v1/upgrade/check", s.upgradeCheck)
	// Settings.
	mux.HandleFunc("GET /v1/settings", s.listSettings)
	mux.HandleFunc("PUT /v1/settings/{key}", s.setSetting)
	// Streams work-queue bindings.
	mux.HandleFunc("GET /v1/streams/bindings", s.apiListStreamBindings)
	mux.HandleFunc("POST /v1/streams/bindings", s.apiCreateStreamBinding)
	mux.HandleFunc("PATCH /v1/streams/bindings/{id}", s.apiUpdateStreamBinding)
	mux.HandleFunc("DELETE /v1/streams/bindings/{id}", s.apiDeleteStreamBinding)
	mux.HandleFunc("POST /v1/streams/bindings/{id}/poll", s.apiPollStreamBinding)
	mux.HandleFunc("GET /v1/streams/bindings/{id}/tasks", s.apiListStreamTasks)
	// Streams runtime connection (admin-only: not in memberRoutes).
	mux.HandleFunc("GET /v1/streams/connection", s.apiStreamsConnection)
	mux.HandleFunc("POST /v1/streams/connection", s.apiStreamsConnect)
	mux.HandleFunc("PATCH /v1/streams/connection", s.apiStreamsConnectionSettings)
	mux.HandleFunc("DELETE /v1/streams/connection", s.apiStreamsDisconnect)
	mux.HandleFunc("POST /v1/streams/connection/sync", s.apiStreamsSync)
	mux.HandleFunc("POST /v1/streams/connection/adopt", s.apiStreamsAdopt)
	// Schedules management.
	mux.HandleFunc("GET /v1/schedules", s.listSchedules)
	mux.HandleFunc("POST /v1/schedules", s.createSchedule)
	mux.HandleFunc("DELETE /v1/schedules/{id}", s.deleteScheduleAPI)

	// /ui dashboard pages.
	mux.HandleFunc("GET /ui/base-images", s.baseImagesPage)
	mux.HandleFunc("POST /ui/base-images", s.baseImagesSubmit)
	mux.HandleFunc("GET /ui/logo.png", s.logo)
	mux.HandleFunc("GET /ui/static/{file}", s.staticAsset)
	mux.HandleFunc("GET /ui", s.dashboardHome)
	mux.HandleFunc("GET /ui/dashboard", s.dashboardHome)
	mux.HandleFunc("GET /ui/secrets", s.secretsPage)
	mux.HandleFunc("POST /ui/secrets/rotate", s.rotateSecret)
	mux.HandleFunc("POST /ui/secrets/delete", s.deleteSecret)
	mux.HandleFunc("GET /ui/code-hosts", s.codeHostsPage)
	mux.HandleFunc("GET /ui/federation", s.federationPage)
	mux.HandleFunc("POST /ui/federation", s.federationSave)
	mux.HandleFunc("POST /ui/federation/rotate", s.federationRotate)
	mux.HandleFunc("GET /ui/federation/jwks.json", s.federationJWKS)
	mux.HandleFunc("GET /ui/requests", s.requestsPage)
	mux.HandleFunc("POST /ui/requests/approve", s.uiApproveRequest)
	mux.HandleFunc("POST /ui/requests/deny", s.uiDenyRequest)
	mux.HandleFunc("GET /ui/audit", s.auditPage)
	mux.HandleFunc("GET /ui/conversations", s.conversationsPage)
	mux.HandleFunc("GET /ui/settings", s.settingsPage)
	mux.HandleFunc("POST /ui/settings", s.uiSetSettings)
	mux.HandleFunc("POST /ui/settings/check-upgrades", s.uiCheckUpgrades)
	mux.HandleFunc("GET /ui/models", s.modelsPage)
	mux.HandleFunc("POST /ui/models", s.modelsSubmit)
	// Workspace: agents + workflows (members too — see memberRoutes).
	mux.HandleFunc("GET /ui/agents", s.agentsPage)
	mux.HandleFunc("GET /ui/agents/new", s.agentNewPage)
	mux.HandleFunc("GET /ui/agents/edit", s.agentEditPage)
	mux.HandleFunc("POST /ui/agents/create", s.uiCreateAgent)
	mux.HandleFunc("POST /ui/agents/update", s.agentUpdate)
	mux.HandleFunc("POST /ui/agents/delete", s.uiDeleteAgent)
	mux.HandleFunc("POST /ui/agents/enabled", s.uiSetAgentEnabled)
	mux.HandleFunc("POST /ui/agents/secret", s.uiSetAgentSecret)
	mux.HandleFunc("POST /ui/agents/secret/delete", s.uiDeleteAgentSecret)
	mux.HandleFunc("GET /ui/workflows", s.workflowsPage)
	mux.HandleFunc("GET /ui/workflows/new", s.workflowNewPage)
	mux.HandleFunc("POST /ui/workflows/create", s.uiCreateWorkflow)
	mux.HandleFunc("POST /ui/workflows/streams-lookup", s.uiStreamsLookup)
	mux.HandleFunc("POST /ui/workflows/toggle", s.uiToggleWorkflow)
	mux.HandleFunc("POST /ui/workflows/delete", s.uiDeleteWorkflow)
	// Pages folded into Agents/Workflows keep their old links working.
	mux.Handle("GET /ui/schedules", http.RedirectHandler("/ui/workflows", http.StatusMovedPermanently))
	mux.Handle("GET /ui/channels", http.RedirectHandler("/ui/workflows", http.StatusMovedPermanently))
	mux.Handle("GET /ui/prompts", http.RedirectHandler("/ui/agents", http.StatusMovedPermanently))
	mux.HandleFunc("GET /ui/streams", s.streamsPage)
	mux.HandleFunc("POST /ui/streams/update", s.uiUpdateStreamBinding)
	mux.HandleFunc("POST /ui/streams/toggle", s.uiToggleStreamBinding)
	mux.HandleFunc("POST /ui/streams/poll", s.uiPollStreamBinding)
	mux.HandleFunc("POST /ui/streams/delete", s.uiDeleteStreamBinding)
	mux.HandleFunc("GET /ui/streams/connection", s.connectionPage)
	mux.HandleFunc("POST /ui/streams/connection/start", s.uiStreamsConnectStart)
	mux.HandleFunc("GET /ui/streams/connection/callback", s.uiStreamsConnectCallback)
	mux.HandleFunc("POST /ui/streams/connection/audience", s.uiStreamsConnectAudience)
	mux.HandleFunc("POST /ui/streams/connection/sync", s.uiStreamsSync)
	mux.HandleFunc("POST /ui/streams/connection/disconnect", s.uiStreamsDisconnect)
	mux.HandleFunc("POST /ui/streams/connection/settings", s.uiStreamsConnectionSettings)
	mux.HandleFunc("POST /ui/streams/connection/adopt", s.uiStreamsAdopt)
	mux.HandleFunc("POST /ui/streams/connection/access", s.uiStreamsAgentAccess)
	return s.withAdmin(mux)
}

// authRunInSession verifies the caller's run session token and that runID is the
// token's run OR a run in the same session (warm-session pods reuse one token
// across follow-up turns). Used to authenticate runner callbacks.
func (s *Server) authRunInSession(r *http.Request, runID string) bool {
	claims, err := s.Signer.Verify(bearer(r))
	if err != nil {
		return false
	}
	if claims.RunID == runID {
		return true
	}
	ok := false
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		caller, e := tx.GetRun(claims.RunID)
		if e != nil {
			return nil
		}
		target, e := tx.GetRun(runID)
		if e != nil {
			return nil
		}
		if caller.SessionID != "" && caller.SessionID == target.SessionID {
			ok = true
		}
		return nil
	})
	return ok
}

// authSession verifies the caller's token belongs to a run in the given session.
func (s *Server) authSession(r *http.Request, sessionID string) bool {
	claims, err := s.Signer.Verify(bearer(r))
	if err != nil {
		return false
	}
	ok := false
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		caller, e := tx.GetRun(claims.RunID)
		if e == nil && caller.SessionID == sessionID {
			ok = true
		}
		return nil
	})
	return ok
}

// withAdmin gates the admin listener with the authenticator chain. It FAILS
// CLOSED: when no authenticator is configured (and the dev escape hatch is off)
// every admin request is refused. Authenticated requests carry their Identity in
// the context for handlers/audit.
//
// The OIDC login/callback/logout routes and /admin/healthz are exempt (they are
// the mechanism by which one authenticates, or an unauthenticated probe).
func (s *Server) withAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAdminAuthExempt(s.Admin, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		// Dev escape hatch: open the admin surface without auth (local/dev/tests).
		// Everyone is an admin unless a test injected a member identity.
		if s.AdminAllowInsecure {
			if id, ok := adminauth.IdentityFrom(r.Context()); ok && id != nil {
				if id.Role == "" {
					id.Role = store.RoleAdmin
				}
				if id.Role != store.RoleAdmin && !memberAllowed(r) {
					s.forbidden(w, r)
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		if s.Admin == nil { // no chain wired → fail closed
			http.Error(w, "admin surface is not configured; refusing to serve", http.StatusServiceUnavailable)
			return
		}
		id, ok := s.Admin.Authenticate(r)
		if !ok {
			// Redirect browser navigations to the interactive sign-in page;
			// challenge programmatic clients (CLI/curl) with a Bearer hint.
			if it := s.Admin.Interactive(); it != nil && isBrowserNav(r) {
				it.LoginRedirect(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="kube-claw admin"`)
			http.Error(w, "unauthorized — sign in at /ui/login or present a CLAW_API_TOKEN", http.StatusUnauthorized)
			return
		}
		// Console role: resolved per request (role changes apply to live
		// sessions), then the member allowlist gates everything else.
		id.Role = s.roleFor(r.Context(), id)
		r = r.WithContext(adminauth.WithIdentity(r.Context(), id))
		if id.Role != store.RoleAdmin && !memberAllowed(r) {
			s.forbidden(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isAdminAuthExempt reports whether a path bypasses the admin auth gate: the
// admin health probe, the account sign-in page, and the OIDC login/callback/
// logout endpoints (the means by which one authenticates).
func isAdminAuthExempt(ch *adminauth.Chain, path string) bool {
	if path == "/admin/healthz" || path == "/" {
		return true
	}
	if ch == nil {
		return false
	}
	for _, it := range []adminauth.Interactive{ch.Interactive(), ch.OIDC()} {
		if it != nil {
			switch path {
			case it.LoginPath(), it.CallbackPath(), it.LogoutPath():
				return true
			}
		}
	}
	return false
}

// isBrowserNav heuristically detects a top-level browser navigation (so we
// redirect to the IdP) vs a programmatic client (which gets a 401 challenge).
func isBrowserNav(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

type agentView struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Digest    string `json:"digest"`
	Disabled  bool   `json:"disabled"`
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	var list clawv1alpha1.AgentList
	if err := s.Reader.List(r.Context(), &list); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]agentView, 0, len(list.Items))
	for i := range list.Items {
		a := &list.Items[i]
		out = append(out, agentView{a.Namespace, a.Name, a.Status.Phase, a.Status.SelectedImageDigest, a.IsDisabled()})
	}
	writeJSON(w, http.StatusOK, out)
}

type createRunReq struct {
	Namespace string `json:"namespace"`
	Agent     string `json:"agent"`
	Input     string `json:"input"`
}

func (s *Server) createRun(w http.ResponseWriter, r *http.Request) {
	var req createRunReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Agent == "" || req.Namespace == "" {
		writeErr(w, http.StatusBadRequest, "namespace and agent are required")
		return
	}
	run := store.Run{
		ID:             newRunID(),
		AgentNamespace: req.Namespace,
		AgentName:      req.Agent,
		Phase:          "Pending",
		Input:          mustJSON(map[string]string{"text": req.Input}),
		// "by" lets an agent that holds a private secret tell its creator's own
		// API call from anyone else's (DESIGN.md §29).
		Source:    mustJSON(map[string]string{"trigger": "cli", "by": principal(r)}),
		CreatedAt: store.NowRFC3339(),
	}
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if err := tx.CreateRun(run); err != nil {
			return err
		}
		// Audit in the same tx (the store invariant).
		return tx.AppendAudit(store.AuditEvent{
			Type:  "agentrun.created",
			RunID: run.ID,
			Actor: "cli",
			Detail: map[string]any{
				"agent":     req.Agent,
				"namespace": req.Namespace,
			},
		})
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": run.ID, "phase": run.Phase})
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	var runs []store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListRuns(100)
		runs = got
		return e
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if runs == nil {
		runs = []store.Run{}
	}
	writeJSON(w, http.StatusOK, runs)
}

type runView struct {
	store.Run
	Outputs []store.Output `json:"outputs"`
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var view runView
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		run, e := tx.GetRun(id)
		if e != nil {
			return e
		}
		outs, e := tx.ListOutputs(id)
		if e != nil {
			return e
		}
		view = runView{Run: run, Outputs: outs}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if view.Outputs == nil {
		view.Outputs = []store.Output{}
	}
	writeJSON(w, http.StatusOK, view)
}

type postOutputReq struct {
	Kind    string `json:"kind"`
	Content string `json:"content"`
}

// postProgress posts an intermediate, in-thread status update for a running turn
// (run not completed) so long operations report progress. The update is also
// recorded as a "progress" output row: it marks the Slack thread as in-use (so
// postOutput keeps the final reply there) and shows in the run view mid-turn.
func (s *Server) postProgress(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeErr(w, http.StatusBadRequest, "text required")
		return
	}
	s.maskOutgoing(r.Context(), id, "progress update", &req.Text)
	var run store.Run
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		if e != nil {
			return e
		}
		run = got
		return tx.AppendOutput(id, store.Output{Kind: "progress", Content: req.Text})
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Notifier != nil {
		if ch := slackrouter.SlackChannel(run.Source); ch != "" {
			sessTS := run.SessionID
			if slackrouter.SlackIsDM(run.Source) {
				sessTS = "" // a DM session id is the IM channel, not a thread ts
			}
			if e := s.Notifier.PostReply(r.Context(), ch, sessTS, req.Text); e != nil {
				logf.Log.WithName("apihttp").Error(e, "post slack progress", "run", id)
			}
		}
	}
	if cid := connector.SourceConnectorID(run.Source); cid != "" {
		s.deliverToConnector(cid, run, "progress", req.Text)
	}
	// A Streams work item's progress also goes to its task thread, when it
	// has one the binding's credential can post to (best-effort).
	if s.Streams != nil && streams.SourceBindingID(run.Source) != "" {
		pctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 15*time.Second)
		s.Streams.PostProgress(pctx, id, req.Text)
		cancel()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "posted"})
}

// postOutput records a runner's output and marks the run Succeeded. This is the
// runner→controller callback (DESIGN.md §36). Auth (claw session token) lands in
// Phase 5; for now it is unauthenticated on the cluster-internal API.
func (s *Server) postOutput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req postOutputReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Kind == "" {
		req.Kind = "text"
	}
	s.maskOutgoing(r.Context(), id, "reply", &req.Content)
	var run store.Run
	alreadyDone := false
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		if e != nil {
			return e
		}
		run = got
		// Idempotency: a completed run's reply must not post to Slack twice
		// (runner retry after a timed-out-but-delivered POST, Job backoff
		// replacement pods, claim/launch races all re-send outputs).
		if run.Phase == "Succeeded" {
			alreadyDone = true
			return nil
		}
		if e := tx.AppendOutput(id, store.Output{Kind: req.Kind, Content: req.Content}); e != nil {
			return e
		}
		if e := tx.MarkRunSucceeded(id); e != nil {
			return e
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentrun.completed", RunID: id, Actor: "runner"})
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if alreadyDone {
		logf.Log.WithName("apihttp").Info("duplicate output ignored — run already succeeded", "run", id)
		writeJSON(w, http.StatusOK, map[string]string{"status": "already recorded"})
		return
	}
	// A "none" output is the agent declining to reply (the message wasn't for
	// it, or the run was coalesced into a newer turn): the run is completed and
	// the 👀 marker cleared above/below, but nothing is posted anywhere.
	if req.Kind == "none" {
		if s.Notifier != nil {
			if ch := slackrouter.SlackChannel(run.Source); ch != "" {
				if ts := slackrouter.SlackEventTS(run.Source); ts != "" {
					_ = s.Notifier.RemoveReaction(r.Context(), ch, ts, "eyes")
				}
			}
		}
		// A connector accepted this run with 202 {runId} — it must still get a
		// terminal event, or a coalesced/declined run looks stuck forever from
		// the outside. "none" = the run completed with no reply (absorbed into a
		// newer turn's answer, or the agent judged no reply was needed).
		if cid := connector.SourceConnectorID(run.Source); cid != "" {
			s.deliverToConnector(cid, run, "none", "")
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
		return
	}
	// #2: post the agent's reply back to Slack, and clear the 👀 on the
	// triggering message. Channel config decides thread vs in-channel, but an
	// already-threaded conversation always stays in its thread.
	if s.Notifier != nil {
		if ch := slackrouter.SlackChannel(run.Source); ch != "" {
			threadTS := run.SessionID // default: reply in-thread
			if slackrouter.SlackIsDM(run.Source) {
				threadTS = "" // DM replies post straight to the IM channel
			} else {
				_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
					if replyTopLevel(tx, run, ch) {
						threadTS = ""
					}
					return nil
				})
			}
			if e := s.Notifier.PostReply(r.Context(), ch, threadTS, req.Content); e != nil {
				logf.Log.WithName("apihttp").Error(e, "post slack reply", "run", id)
			}
			if ts := slackrouter.SlackEventTS(run.Source); ts != "" {
				_ = s.Notifier.RemoveReaction(r.Context(), ch, ts, "eyes")
			}
		}
	}
	// Connector-triggered runs push the answer to the registered callback URL
	// (the webhook twin of the Slack reply above).
	if cid := connector.SourceConnectorID(run.Source); cid != "" {
		s.deliverToConnector(cid, run, "output", req.Content)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// replyTopLevel reports whether a run's final answer may post to the channel
// top-level instead of its thread. The channel config must allow in-channel
// replies AND the conversation must not already be threaded — once anything
// lives in the thread (the trigger was itself a thread reply, earlier turns ran
// in this session, or this run posted progress there), the answer stays with
// it. Splitting one conversation between a thread and the channel is worse
// than either mode alone.
func replyTopLevel(tx store.Tx, run store.Run, channel string) bool {
	if run.SessionID == "" {
		return true // no thread to reply into
	}
	cfg, err := tx.GetChannelConfig(channel)
	if err != nil || cfg.ThreadOnly {
		return false
	}
	if ts := slackrouter.SlackEventTS(run.Source); ts != "" && ts != run.SessionID {
		return false // triggered from inside an existing thread
	}
	if runs, err := tx.ListRunsBySession(run.SessionID, 2); err != nil || len(runs) > 1 {
		return false // multi-turn conversation — it lives in the thread
	}
	outs, err := tx.ListOutputs(run.ID)
	if err != nil {
		return false
	}
	for _, o := range outs {
		if o.Kind == "progress" {
			return false // progress updates already went to the thread
		}
	}
	return true
}

type publishArtifactReq struct {
	ArtifactID string `json:"artifactId"` // set to reshare an existing document
	ShareURL   string `json:"shareUrl"`   // reshare alternative: a previous share link (or bare token), accepted even expired
	Title      string `json:"title"`
	Content    string `json:"content"` // markdown
	TTL        string `json:"ttl"`     // Go duration, e.g. "24h"; empty = default
}

// shareURLToken extracts the raw share token from however the agent quotes a
// previous link: a bare token, a full URL, or Slack's decorated forms
// (<https://…/d/tok> or <https://…/d/tok|label>).
func shareURLToken(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "<>")
	if i := strings.IndexAny(s, "|?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, "/")
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// publishArtifact is the runner→controller callback behind the agent's
// publish_document tool: it stores a document (or reuses one on reshare) and
// returns a time-bound public share link. Authenticated like the other runner
// callbacks — this does NOT widen the public surface; only GET /d/{token} on
// the separate UI listener is public.
func (s *Server) publishArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req publishArtifactReq
	// The wire form is JSON: escaping can expand content up to 6x (\uXXXX for
	// control chars; \\n, \" for the common cases), so the raw-body cap must be
	// 6*MaxContentBytes or a legal document gets truncated into invalid JSON.
	// The DECODED content is still held to MaxContentBytes by Publish.
	if err := json.NewDecoder(io.LimitReader(r.Body, 6*artifacts.MaxContentBytes+64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.maskOutgoing(r.Context(), id, "document", &req.Title, &req.Content)
	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid ttl (use a Go duration, e.g. \"24h\")")
			return
		}
		ttl = d
	}
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		run = got
		return e
	}); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var shareToken string
	if req.ShareURL != "" {
		shareToken = shareURLToken(req.ShareURL)
	}
	pub, err := s.Artifacts.Publish(r.Context(), id, run.SessionID, req.ArtifactID, shareToken, req.Title, req.Content, ttl)
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, artifacts.ErrWrongSession):
		// One 404 for unknown id, unknown link, and wrong session alike — an
		// agent probing other sessions' artifacts learns nothing.
		writeErr(w, http.StatusNotFound, "artifact not found")
		return
	case errors.Is(err, artifacts.ErrContentTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"artifactId": pub.ArtifactID,
		"url":        s.UIBase + "/d/" + pub.Token,
		"expiresAt":  pub.ExpiresAt.Format(time.RFC3339),
	})
}

// listArtifacts is the runner→controller callback behind the agent's
// list_documents tool: the session's published documents (id + title, never
// content), so an agent whose pod was recycled can still find the artifact_id
// it needs to reshare.
func (s *Server) listArtifacts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		run = got
		return e
	}); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	docs, err := s.Artifacts.List(r.Context(), run.SessionID, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]string, 0, len(docs))
	for _, d := range docs {
		out = append(out, map[string]string{
			"artifactId": d.ID,
			"title":      d.Title,
			"createdAt":  d.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"documents": out})
}

// agentRegisterSecret is the runner→controller callback behind the agent's
// register_secret tool — the conversational successor to the deterministic
// "register secret" DM command (which still works). It creates the secret with
// the REQUESTING SLACK USER as granter and mints a one-time intake link; the
// agent (and the controller) never see the value. Slack-originated runs only:
// the human in the conversation is the authority the grant hangs off.
func (s *Server) agentRegisterSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req struct{ Name, Description string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	s.maskOutgoing(r.Context(), id, "secret description", &req.Description)
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		run = got
		return e
	}); err != nil {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	user := slackrouter.SlackUser(run.Source)
	if user == "" {
		writeErr(w, http.StatusForbidden, "only Slack-originated runs can register secrets (the requesting user becomes the approver)")
		return
	}
	if s.Secrets == nil {
		writeErr(w, http.StatusServiceUnavailable, "secret registration isn't configured on this controller")
		return
	}
	const ns = "claw-agents" // parity with the DM command
	_, _ = s.Secrets.CreateSecret(r.Context(), ns, req.Name, "", req.Description, []string{user})
	tok, err := s.Secrets.MintIntakeToken(r.Context(), ns, req.Name, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"name": req.Name, "granter": user,
		"url": s.UIBase + "/ui/secret-intake/" + tok,
	})
}

// slackChannelID validates an encoded Slack channel id for the
// announce-channel tool.
var slackChannelID = regexp.MustCompile(`^C[A-Z0-9]+$`)

// agentSetAnnounceChannel is the runner→controller callback behind the agent's
// set_release_announce_channel tool. Same authority rule as the DM command:
// once an upgrade admin is claimed, only the admin may move it.
func (s *Server) agentSetAnnounceChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.authRunInSession(r, id) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req struct{ Channel string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Channel != "" && !slackChannelID.MatchString(req.Channel) {
		writeErr(w, http.StatusBadRequest, "not a Slack channel id (want C…; extract it from the <#C…|name> reference)")
		return
	}
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		run = got
		return e
	}); err != nil {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	user := slackrouter.SlackUser(run.Source)
	if user == "" {
		writeErr(w, http.StatusForbidden, "only Slack-originated runs can change the management channel")
		return
	}
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		admin, e := tx.GetSetting(store.SettingUpgradeAdmin)
		if e != nil && !errors.Is(e, store.ErrNotFound) {
			return e
		}
		if admin != "" && admin != user {
			return fmt.Errorf("only the upgrade admin (<@%s>) can change where releases are announced", admin)
		}
		return tx.SetSetting(store.SettingMgmtChannel, req.Channel)
	})
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	status := "set"
	if req.Channel == "" {
		status = "cleared"
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status, "channel": req.Channel})
}

// --- secrets (Phase 3) ---

type createSecretReq struct {
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Granters    []string `json:"granters"`
}

// createSecret records metadata + granters and mints a one-time intake link.
func (s *Server) createSecret(w http.ResponseWriter, r *http.Request) {
	var req createSecretReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Namespace == "" || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "namespace and name are required")
		return
	}
	sec, err := s.Secrets.CreateSecret(r.Context(), req.Namespace, req.Name, req.Type, req.Description, req.Granters)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok, err := s.Secrets.MintIntakeToken(r.Context(), req.Namespace, req.Name, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	path := "/ui/secret-intake/" + tok
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":         sec.ID,
		"intakePath": path,
		"intakeURL":  s.UIBase + path,
	})
}

func (s *Server) secretMetadata(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("namespace")
	name := r.PathValue("name")
	var sec store.Secret
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetSecret(ns, name)
		sec = got
		return e
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sec) // metadata only — never the value
}

// putSecretVersion is the break-glass / CI value upload (DESIGN.md §8.3).
func (s *Server) putSecretVersion(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("namespace")
	name := r.PathValue("name")
	value, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB cap
	if err != nil {
		writeErr(w, http.StatusBadRequest, "could not read body")
		return
	}
	if len(value) == 0 {
		writeErr(w, http.StatusBadRequest, "empty value")
		return
	}
	// A federated credential's value is its config: reject a bad one now
	// rather than at the agent's first token mint.
	var sec store.Secret
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		sec, _ = tx.GetSecret(ns, name)
		return nil
	})
	if oidcissuer.IsFederated(sec.Type) {
		if _, err := oidcissuer.ParseConfig(sec.Type, value); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.Secrets.PutValue(r.Context(), ns, name, value, "cli"); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "secret not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stored"})
}

// slackEventReq simulates a Slack message (the fake event-ingestion endpoint,
// DESIGN.md §32). The real Socket Mode transport drives the same Router path.
type slackEventReq struct {
	EventID   string `json:"eventId"`
	Channel   string `json:"channel"`
	SessionID string `json:"sessionId"`
	Text      string `json:"text"`
	Mentioned bool   `json:"mentioned"`
	User      string `json:"user"`
}

func (s *Server) slackEvent(w http.ResponseWriter, r *http.Request) {
	if s.Router == nil {
		writeErr(w, http.StatusServiceUnavailable, "no slack routes configured")
		return
	}
	var req slackEventReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Channel == "" || req.EventID == "" {
		writeErr(w, http.StatusBadRequest, "eventId and channel are required")
		return
	}
	runID, err := s.Router.HandleMessage(r.Context(), req.EventID, req.Channel, req.SessionID, req.Text, req.Mentioned, req.User)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if runID == "" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored (no route match or duplicate)"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"runId": runID})
}

// --- approval (Phase 4) ---

func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	var reqs []store.SecretRequest
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListSecretRequests(status)
		reqs = got
		return e
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reqs == nil {
		reqs = []store.SecretRequest{}
	}
	writeJSON(w, http.StatusOK, reqs)
}

type approveReq struct {
	Approver string `json:"approver"`
	Reason   string `json:"reason"`
}

func (s *Server) approveRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body approveReq
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Approver == "" {
		body.Approver = "cli"
	}

	// Break-glass approval (the API/CLI caller is already trusted).
	grant, err := s.Approvals.Approve(r.Context(), id, body.Approver, body.Reason)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "request not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"grant": grant.ID, "status": "approved"})
}

func (s *Server) denyRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body approveReq
	_ = json.NewDecoder(r.Body).Decode(&body)
	if err := s.Secrets.DenyRequest(r.Context(), id, body.Approver, body.Reason); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "request not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
}

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("namespace")
	agent := r.URL.Query().Get("agent")
	var grants []store.Grant
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListGrants(ns, agent)
		grants = got
		return e
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if grants == nil {
		grants = []store.Grant{}
	}
	writeJSON(w, http.StatusOK, grants)
}

func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body approveReq
	_ = json.NewDecoder(r.Body).Decode(&body)
	if err := s.Secrets.RevokeGrant(r.Context(), id, body.Approver, body.Reason); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "grant not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// --- helpers ---

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "run-" + hex.EncodeToString(b)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
