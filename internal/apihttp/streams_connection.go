package apihttp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// Streams runtime connection (DESIGN.md §30).
//
// Admin listener: connect / status / sync / disconnect / adopt, as a JSON API
// (the CLI) and the /ui/streams/connection page. None of these are in
// memberRoutes, so they are admin-only.
// Agent listener: POST /v1/runs/{id}/streams/token hands a run its own agent's
// short-lived Streams token. The controller does the token exchange; a pod
// never holds a token from this install's OIDC issuer for Streams and can
// never choose whose token it gets.

// settingConsoleURL is the admin-configured external URL of this console —
// what the OAuth connect's redirect_uri is built from (never the Host header).
const settingConsoleURL = "streams.console_url"

// connectCallbackPath receives the browser back from Streams.
const connectCallbackPath = "/ui/streams/connection/callback"

// connectCookie binds a pending browser connect to the browser that started it.
const connectCookie = "claw_streams_connect"

func (s *Server) runtime() *streams.RuntimeService {
	if s.Streams == nil {
		return nil
	}
	return s.Streams.Runtime
}

func (s *Server) runtimeEnabled(w http.ResponseWriter) *streams.RuntimeService {
	rt := s.runtime()
	if rt == nil {
		writeErr(w, http.StatusServiceUnavailable, "the Streams integration is not enabled on this controller")
	}
	return rt
}

// syncStreamsAgents asks the sync loop to reconcile soon; call after any agent
// create / update / disable / delete.
func (s *Server) syncStreamsAgents() {
	if rt := s.runtime(); rt != nil {
		rt.TriggerSync()
	}
}

// consoleURL is the configured external origin of this console: the saved
// setting, else the origin of the configured OIDC redirect URL. "" = unknown.
func (s *Server) consoleURL(r *http.Request) string {
	var out string
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if v, err := tx.GetSetting(settingConsoleURL); err == nil && v != "" {
			out = v
			return nil
		}
		if c, err := tx.GetOIDCConfig(); err == nil && c.RedirectURL != "" {
			if u, err := url.Parse(c.RedirectURL); err == nil && u.Host != "" {
				out = u.Scheme + "://" + u.Host
			}
		}
		return nil
	})
	return out
}

// normalizeConsoleURL validates an admin-entered console origin.
func normalizeConsoleURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("enter this console's address as an origin, like https://claw.example.com")
	}
	origin := u.Scheme + "://" + u.Host
	if err := streams.ValidRedirectURI(origin + connectCallbackPath); err != nil {
		return "", err
	}
	return origin, nil
}

// --- JSON API (admin) ---

func (s *Server) apiStreamsConnection(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	st, err := rt.Status(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// apiStreamsConnect is the "From Streams" path (the CLI): an administrator
// registered this install's issuer in Streams and pastes the audience.
func (s *Server) apiStreamsConnect(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	var in struct {
		Audience string `json:"audience"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if _, err := rt.ConnectWithAudience(r.Context(), in.Audience, streamsActor(r)); err != nil {
		s.runtimeErr(w, err)
		return
	}
	st, _ := rt.Status(r.Context())
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) apiStreamsConnectionSettings(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	var in struct {
		DefaultWorkspaceID *string `json:"defaultWorkspaceId"`
		PodScopes          *string `json:"podScopes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := rt.SetSettings(r.Context(), in.DefaultWorkspaceID, in.PodScopes, streamsActor(r)); err != nil {
		s.runtimeErr(w, err)
		return
	}
	st, _ := rt.Status(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) runtimeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, streams.ErrNotConnected):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, streams.ErrNoIssuer):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) apiStreamsDisconnect(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	if err := rt.Disconnect(r.Context(), streamsActor(r)); err != nil {
		s.runtimeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "disconnected",
		"note": "This removed the connection and agent links from this install only. Revoke the runtime in Streams (Settings → Developer → Applications) to end its access there."})
}

func (s *Server) apiStreamsSync(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	sum, err := rt.Sync(r.Context())
	if errors.Is(err, streams.ErrNotConnected) || errors.Is(err, streams.ErrNoIssuer) {
		s.runtimeErr(w, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) apiStreamsAdopt(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	rt := s.runtimeEnabled(w)
	if rt == nil {
		return
	}
	var in struct {
		ExternalID     string `json:"externalId"`
		AgentNamespace string `json:"agentNamespace"`
		AgentName      string `json:"agentName"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := rt.Adopt(r.Context(), in.ExternalID, in.AgentNamespace, in.AgentName, streamsActor(r)); err != nil {
		s.runtimeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "adopted", "externalId": in.ExternalID, "agent": in.AgentName})
}

// --- agent listener ---

// runStreamsToken hands a run its own agent's short-lived Streams token.
// Exact run-token match: a run can only ever get its own agent's token. 404
// (with no detail) whenever the run gets none: not connected, agent not
// linked, disabled on either side, or opted out. The token is returned once
// per call and never stored, logged, or audited (the mint is, by session id).
func (s *Server) runStreamsToken(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if claims, err := s.Signer.Verify(bearer(r)); err != nil || claims.RunID != runID {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	rt := s.runtime()
	if rt == nil {
		writeErr(w, http.StatusNotFound, "Streams access is not available for this run")
		return
	}
	tok, err := rt.PodToken(r.Context(), runID)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, tok)
	case errors.Is(err, streams.ErrNotConnected), errors.Is(err, streams.ErrNoStreamsAccess), errors.Is(err, streams.ErrNoIssuer):
		writeErr(w, http.StatusNotFound, "Streams access is not available for this run")
	default:
		writeErr(w, http.StatusBadGateway, "Streams did not issue a token; try again shortly")
	}
}

// --- console ---

type connectionPageData struct {
	Enabled    bool
	Status     streams.ConnectionStatus
	ConsoleURL string
	CloudURL   string
	Pending    *streams.PendingConnect
	Scopes     []scopeOption
	LocalFree  []string // kube-claw agents an adoption can link to
	Error      string
	Notice     string
}

type scopeOption struct {
	Name string
	On   bool
}

func connRedirect(w http.ResponseWriter, r *http.Request, key, msg string) {
	http.Redirect(w, r, "/ui/streams/connection?"+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (s *Server) connectionPage(w http.ResponseWriter, r *http.Request) {
	s.renderConnection(w, r, connectionPageData{Error: r.URL.Query().Get("error"), Notice: r.URL.Query().Get("notice")})
}

func (s *Server) renderConnection(w http.ResponseWriter, r *http.Request, d connectionPageData) {
	rt := s.runtime()
	d.Enabled = rt != nil
	d.CloudURL = streams.DefaultBaseURL
	d.ConsoleURL = s.consoleURL(r)
	if rt != nil {
		st, err := rt.Status(r.Context())
		if err != nil && d.Error == "" {
			d.Error = err.Error()
		}
		d.Status = st
		on := map[string]bool{}
		for _, sc := range st.EffectiveScopes {
			on[sc] = true
		}
		// Only scopes the Streams administrator approved can be given to pods.
		for _, sc := range st.ApprovedScopes {
			d.Scopes = append(d.Scopes, scopeOption{Name: sc, On: on[sc]})
		}
		linked := map[string]bool{}
		for _, a := range st.Agents {
			if a.Hosted && a.Origin == streams.OriginStreams {
				linked[a.AgentName] = true
			}
		}
		if s.Reader != nil {
			var list clawv1alpha1.AgentList
			if err := s.Reader.List(r.Context(), &list, client.InNamespace(agentsNS)); err == nil {
				for _, a := range list.Items {
					if !linked[a.Name] {
						d.LocalFree = append(d.LocalFree, a.Name)
					}
				}
				sort.Strings(d.LocalFree)
			}
		}
	}
	s.renderDash(w, r, "streams-connection", "Streams connection", connectionBody, d)
}

// uiStreamsConnectStart begins the browser (OAuth) connect: it stores the
// pending attempt, then shows this install's issuer URL and a link on to
// Streams, so the admin can compare it with the one on Streams' approval page.
func (s *Server) uiStreamsConnectStart(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	console := s.consoleURL(r)
	if v := strings.TrimSpace(r.FormValue("consoleUrl")); v != "" {
		origin, err := normalizeConsoleURL(v)
		if err != nil {
			connRedirect(w, r, "error", err.Error()+" Or register this install in Streams and paste the audience instead.")
			return
		}
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error { return tx.SetSetting(settingConsoleURL, origin) })
		console = origin
	}
	if console == "" {
		connRedirect(w, r, "error", "Enter this console's address first (https, or http on localhost) so Streams can send you back. Or register this install in Streams and paste the audience instead.")
		return
	}
	redirectURI := console + connectCallbackPath
	if err := streams.ValidRedirectURI(redirectURI); err != nil {
		connRedirect(w, r, "error", err.Error()+" Or register this install in Streams and paste the audience instead.")
		return
	}
	pc, err := rt.BeginConnect(r.Context(), r.FormValue("baseUrl"), redirectURI, principal(r))
	if err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: connectCookie, Value: pc.Binder, Path: "/ui/streams/connection",
		HttpOnly: true, Secure: strings.HasPrefix(console, "https://"), SameSite: http.SameSiteLaxMode,
		MaxAge: int(streams.EnrollmentTTL.Seconds())})
	pc.Binder = ""
	s.renderConnection(w, r, connectionPageData{Pending: &pc})
}

// uiStreamsConnectCallback receives the admin back from Streams. state must
// match a pending attempt started by this admin in this browser, and iss must
// be the Streams origin they were sent to.
func (s *Server) uiStreamsConnectCallback(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	q := r.URL.Query()
	binder := ""
	if c, err := r.Cookie(connectCookie); err == nil {
		binder = c.Value
	}
	http.SetCookie(w, &http.Cookie{Name: connectCookie, Value: "", Path: "/ui/streams/connection", MaxAge: -1, HttpOnly: true})
	state := q.Get("state")
	// The cookie's hash is the state: only the browser that started this
	// connect can finish it.
	sum := sha256.Sum256([]byte(binder))
	if binder == "" || state == "" ||
		subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(state)) != 1 {
		connRedirect(w, r, "error", streams.ErrConnectExpired.Error())
		return
	}
	if e := q.Get("error"); e != "" {
		rt.CancelConnect(r.Context(), state)
		msg := "Streams did not approve the connection."
		if e == "access_denied" {
			msg = "The connection was not approved in Streams. Nothing was connected."
		}
		connRedirect(w, r, "error", msg)
		return
	}
	conn, err := rt.CompleteConnect(r.Context(), state, q.Get("code"), q.Get("iss"), principal(r), streamsActor(r))
	if err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	connRedirect(w, r, "notice", "Connected to "+conn.RuntimeName+" in Streams. Agents sync within a minute.")
}

// uiStreamsConnectAudience is the "From Streams" path: a pasted audience.
func (s *Server) uiStreamsConnectAudience(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	conn, err := rt.ConnectWithAudience(r.Context(), r.FormValue("audience"), streamsActor(r))
	if err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	connRedirect(w, r, "notice", "Connected to "+conn.RuntimeName+" in Streams. Agents sync within a minute.")
}

func (s *Server) uiStreamsSync(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	sum, err := rt.Sync(r.Context())
	if err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	msg := "Synced " + plural(sum.Reported, "agent") + " with Streams."
	if n := len(sum.Errors); n > 0 {
		msg += " " + plural(n, "agent") + " could not be applied — see the table."
	}
	if sum.Adopt > 0 {
		msg += " " + plural(sum.Adopt, "agent") + " created in Streams can be adopted."
	}
	connRedirect(w, r, "notice", msg)
}

func (s *Server) uiStreamsDisconnect(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	if err := rt.Disconnect(r.Context(), streamsActor(r)); err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	connRedirect(w, r, "notice", "Disconnected: the connection and agent links were removed from this install. Revoke the runtime in Streams (Settings → Developer → Applications) to end its access there.")
}

func (s *Server) uiStreamsConnectionSettings(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	ws := r.FormValue("defaultWorkspaceId")
	scopes := strings.Join(r.Form["podScopes"], " ")
	if scopes == "" {
		connRedirect(w, r, "error", "Choose at least one scope for agent pods (or turn Streams access off per agent).")
		return
	}
	if err := rt.SetSettings(r.Context(), &ws, &scopes, streamsActor(r)); err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	connRedirect(w, r, "notice", "Saved. New tokens use these settings.")
}

func (s *Server) uiStreamsAdopt(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	rt := s.runtime()
	if rt == nil {
		connRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	ext, agent := r.FormValue("externalId"), r.FormValue("agent")
	if agent == "" {
		// No existing agent chosen: build a new one, prefilled from Streams.
		http.Redirect(w, r, "/ui/agents/new?adopt="+url.QueryEscape(ext), http.StatusSeeOther)
		return
	}
	if err := rt.Adopt(r.Context(), ext, agentsNS, agent, streamsActor(r)); err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	connRedirect(w, r, "notice", "Linked "+agent+" to the Streams agent. It is reported under that identity from the next sync.")
}

// uiStreamsAgentAccess turns Streams tokens for one agent's pods on or off
// (the claw.run/streams-access annotation).
func (s *Server) uiStreamsAgentAccess(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name, allow := r.FormValue("agent"), r.FormValue("access") == "true"
	var a clawv1alpha1.Agent
	if err := s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: name}, &a); err != nil {
		connRedirect(w, r, "error", "agent "+name+" was not found")
		return
	}
	base := a.DeepCopy()
	if a.Annotations == nil {
		a.Annotations = map[string]string{}
	}
	if allow {
		delete(a.Annotations, streams.AnnotationStreamsAccess)
	} else {
		a.Annotations[streams.AnnotationStreamsAccess] = "false"
	}
	if err := s.K8s.Patch(r.Context(), &a, client.MergeFrom(base)); err != nil {
		connRedirect(w, r, "error", err.Error())
		return
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "streams.agent_access", Actor: streamsActor(r),
			Detail: map[string]any{"agent": agentsNS + "/" + name, "podAccess": allow}})
	})
	msg := "Pods of " + name + " no longer receive Streams tokens."
	if allow {
		msg = "Pods of " + name + " receive Streams tokens again."
	}
	connRedirect(w, r, "notice", msg)
}

// adoptPrefill fills the agent builder from a Streams-created agent.
func (s *Server) adoptPrefill(r *http.Request, f *agentForm) {
	ext := r.URL.Query().Get("adopt")
	rt := s.runtime()
	if ext == "" || rt == nil || !isAdminReq(r) {
		return
	}
	st, err := rt.Status(r.Context())
	if err != nil {
		return
	}
	for _, a := range st.Agents {
		if a.ExternalID == ext && a.Adoptable {
			f.Adopt, f.DisplayName, f.Prompt = ext, a.Name, a.Description
			f.Name = slugHandle(a.Name)
			return
		}
	}
}

// slugHandle suggests an agent handle (DNS-1123, ≤40) from a display name.
func slugHandle(name string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(name) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(c)
		default:
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

const connectionBody = `<p class=lede>A Streams connection makes this install a trusted <em>runtime</em> of your <a href="https://app.streams.team">Streams</a> organization. Agents here appear in the Streams agent directory, agents created in Streams can be adopted here, and each agent pod gets its own short-lived Streams token. No secret is shared or stored: Streams trusts tokens signed by this install's OIDC issuer and checks them against the public keys the issuer publishes.</p>
{{if not .D.Enabled}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>Streams integration is off</div>This controller was started without the Streams integration.</div></div>{{end}}
{{if .D.Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.D.Error}}</div></div>{{end}}
{{if .D.Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.D.Notice}}</div></div>{{end}}
{{if and .D.Enabled (not .D.Status.LocalIssuer)}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>This install has no OIDC issuer configured</div>A Streams connection needs this install's OIDC issuer, at an https address Streams can reach. Queue workflows with a pasted Streams credential keep working without it.</div></div>{{end}}

{{if .D.Pending}}<div class="panel panel-narrow">
<div class=panel-head><span class=panel-title>Approve this install in Streams</span></div>
<dl class=kv>
<dt>Issuer</dt><dd><code id=pending-issuer>{{.D.Pending.Issuer}}</code></dd>
<dt>Streams</dt><dd class=mono>{{.D.Pending.BaseURL}}</dd>
<dt>Returns to</dt><dd class=mono>{{.D.Pending.RedirectURI}}</dd>
</dl>
<p>Streams will show this same issuer on its approval page. Approve only if they match: whoever controls that address can act as this install's agents in Streams.</p>
<div class=form-actions><a class=btn href="{{.D.Pending.AuthorizeURL}}">Continue to Streams</a><a class="btn btn-ghost" href="/ui/streams/connection">Cancel</a></div>
<p class="faint small">This attempt expires in 10 minutes and works once, in this browser.</p>
</div>
{{else if and .D.Enabled .D.Status.LocalIssuer (not .D.Status.Connected)}}
<form method=post action=/ui/streams/connection/start class="panel panel-narrow form">
<div class=panel-head><span class=panel-title>Connect to Streams</span></div>
<p>You approve the connection in Streams as an organization administrator and choose which workspaces and scopes this install's agents may use. Nothing is copied by hand.</p>
<dl class=kv><dt>This install's issuer</dt><dd><code>{{.D.Status.LocalIssuer}}</code></dd></dl>
<div class=field><label for=c-console>This console's address</label><input id=c-console name=consoleUrl value="{{.D.ConsoleURL}}" placeholder="https://claw.example.com" class=mono>
<div class=help>Where Streams sends your browser back. It must be https, or http on localhost.</div></div>
<details class=disclosure><summary>Self-hosted Streams?</summary><div class=disclosure-body>
<div class=field><label for=c-base>Streams URL</label><input id=c-base name=baseUrl placeholder="{{.D.CloudURL}}" class=mono></div></div></details>
<div class=form-actions><button>Connect to Streams</button></div>
</form>
<details class="disclosure panel-narrow"><summary>Already registered this install in Streams? Paste its audience</summary>
<form method=post action=/ui/streams/connection/audience class="disclosure-body form">
<p>In Streams, open <b>Settings → Developer → Applications</b>, add a runtime with the issuer above, and paste the audience Streams shows.</p>
<div class=field><label for=a-aud>Audience</label><input id=a-aud name=audience class=mono autocomplete=off placeholder="{{.D.CloudURL}}/api/agent-runtimes/app_…"></div>
<div class=form-actions><button class=btn-secondary>Connect</button></div>
</form></details>
{{end}}

{{if .D.Status.Connected}}{{with .D.Status}}
<div class=panel>
<div class=panel-head>
<div class=cell-stack><span class=panel-title>{{if .RuntimeName}}{{.RuntimeName}}{{else}}Connected{{end}}</span><span class="cell-sub mono">{{.BaseURL}} · {{.RuntimeID}}</span></div>
<div class=cell-actions>
{{if .LastError}}<span class=pill data-state=failed>sync failing</span>{{else}}<span class=pill data-state=enabled>connected</span>{{end}}
<form method=post action=/ui/streams/connection/sync><button class="btn-secondary btn-sm">Sync now</button></form>
<form method=post action=/ui/streams/connection/disconnect onsubmit="return confirm('Disconnect from Streams? This removes the connection and agent links from this install. Queue workflows that use the connection stop claiming. Revoke the runtime in Streams as well.')"><button class="btn-danger btn-sm">Disconnect</button></form>
</div></div>
<dl class=kv>
<dt>Organization</dt><dd class=mono>{{.OrganizationID}}</dd>
<dt>Workspaces</dt><dd>{{range $i, $w := .WorkspaceList}}{{if $i}}, {{end}}{{$w.Name}} <span class="faint mono">{{$w.ID}}</span>{{else}}<span class=faint>none allowed yet</span>{{end}}</dd>
<dt>Approved scopes</dt><dd>{{range .ApprovedScopes}}<code>{{.}}</code> {{else}}<span class=faint>none</span>{{end}}</dd>
<dt>Issuer</dt><dd><code>{{.Issuer}}</code> <span class=faint>(this install; Streams fetches its public keys from here)</span></dd>
<dt>Audience</dt><dd class=mono>{{.Audience}}</dd>
<dt>Last sync</dt><dd>{{if .LastSyncAt}}{{template "ts" .LastSyncAt}}{{else}}<span class=faint>not yet</span>{{end}}</dd>
<dt>Connected</dt><dd>{{template "ts" .ConnectedAt}}{{if .ConnectedBy}} by {{.ConnectedBy}}{{end}}</dd>
</dl>
{{if not .LocalIssuer}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>This install has no OIDC issuer configured</div>The connection cannot sync or obtain tokens until the issuer is available again.</div></div>{{end}}
{{if .IssuerChanged}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>This install's issuer URL changed</div>Streams has <code>{{.Issuer}}</code> registered, but this install now issues tokens as <code>{{.LocalIssuer}}</code>. Streams rejects them until you disconnect and connect again.</div></div>{{end}}
{{if .LastError}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>Last sync error</div><span class=mono>{{.LastError}}</span></div></div>{{end}}
{{if and (not .DefaultWorkspaceID) .WorkspaceList}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>Choose a default workspace</div>This runtime is allowed several workspaces. Agent pods get no Streams token until you choose which one they act in.</div></div>{{end}}
<details class="disclosure"{{if and (not .DefaultWorkspaceID) .WorkspaceList}} open{{end}}><summary>Agent pod access</summary>
<form method=post action=/ui/streams/connection/settings class="disclosure-body form">
<div class=field><label for=s-ws>Default workspace</label><select id=s-ws name=defaultWorkspaceId>
{{if not .DefaultWorkspaceID}}<option value="">Choose…</option>{{end}}
{{$cur := .DefaultWorkspaceID}}{{range .WorkspaceList}}<option value="{{.ID}}"{{if eq .ID $cur}} selected{{end}}>{{.Name}}</option>{{end}}</select>
<div class=help>The workspace agent tokens act in.</div></div>
<div class=field><label>What agent pods may do in Streams</label>
<div class=check-list>{{range $.D.Scopes}}<label class=check><input type=checkbox name=podScopes value="{{.Name}}"{{if .On}} checked{{end}}> <code>{{.Name}}</code></label>{{else}}<span class=faint>Streams has approved no scopes for this runtime.</span>{{end}}</div>
<div class=help>Each pod gets a 15-minute token for its own agent with these scopes, as <code>STREAMS_TOKEN</code> in its shell. Only scopes approved in Streams are offered. Stream grants and chat membership still decide what the agent can reach.</div></div>
<div class=form-actions><button>Save</button></div>
</form></details>
</div>

<div class=section-head><h2>Agents</h2></div>
<div class="table-wrap tall"><table>
<thead><tr><th>Agent in Streams</th><th>kube-claw agent</th><th>Origin</th><th>State</th><th>Pod access</th><th></th></tr></thead>
<tbody>{{range .Agents}}<tr>
<td><div class=cell-stack><span>{{if .Name}}{{.Name}}{{else}}<span class=faint>unnamed</span>{{end}}</span><span class="cell-sub mono">{{.ExternalID}}{{if .StreamsAgentID}} · {{.StreamsAgentID}}{{end}}</span></div></td>
<td class=nowrap>{{if .Hosted}}<a class=mono href="/ui/agents/edit?name={{.AgentName}}">{{.AgentName}}</a>{{else if .AgentName}}<span class="mono faint">{{.AgentName}} (deleted)</span>{{else}}<span class=faint>none</span>{{end}}</td>
<td class=nowrap>{{if eq .Origin "streams"}}<span class=badge>created in Streams</span>{{else}}<span class=badge>pushed from here</span>{{end}}</td>
<td><div class=cell-stack><span>{{if .StreamsDisabled}}<span class=pill data-state=failed>disabled in Streams</span>{{else if .Adoptable}}<span class=pill data-state=paused>waiting to be adopted</span>{{else if .RuntimeState}}<span class=pill data-state={{if eq .RuntimeState "active"}}enabled{{else}}paused{{end}}>{{.RuntimeState}}</span>{{else}}<span class=pill data-state=failed>not registered</span>{{end}}</span>{{if .LastError}}<span class="cell-sub">{{.LastError}}</span>{{end}}</div></td>
<td class=nowrap>{{if .Hosted}}{{if .PodAccess}}on{{else}}<span class=faint>off</span>{{end}}{{end}}</td>
<td><div class=cell-actions>
{{if .Adoptable}}<form method=post action=/ui/streams/connection/adopt><input type=hidden name=externalId value="{{.ExternalID}}">
<select name=agent aria-label="kube-claw agent"><option value="">New agent…</option>{{range $.D.LocalFree}}<option value="{{.}}">{{.}}</option>{{end}}</select>
<button class=btn-sm>Adopt</button></form>{{end}}
{{if .Hosted}}<form method=post action=/ui/streams/connection/access><input type=hidden name=agent value="{{.AgentName}}">
{{if .PodAccess}}<input type=hidden name=access value=false><button class="btn-secondary btn-sm">Turn pod access off</button>{{else}}<input type=hidden name=access value=true><button class="btn-secondary btn-sm">Turn pod access on</button>{{end}}</form>{{end}}
</div></td>
</tr>{{else}}<tr><td colspan=6 class=empty>No agents synced yet. Agents sync within a minute of connecting.</td></tr>{{end}}</tbody></table></div>
{{end}}{{end}}
`
