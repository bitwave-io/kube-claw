package apihttp

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// /ui/streams: bind Streams work queues to agents (DESIGN.md §25), watch the
// dispatcher's in-flight work, pause/resume/poll/delete bindings.

type streamsPageData struct {
	Enabled  bool
	Bindings []bindingView
	Tasks    []streamTaskRow
	Error    string
	Notice   string
}

type streamTaskRow struct {
	store.StreamTask
	BindingName string
	RunPhase    string
}

func (s *Server) streamsPage(w http.ResponseWriter, r *http.Request) {
	s.renderStreams(w, r, streamsPageData{Error: r.URL.Query().Get("error"), Notice: r.URL.Query().Get("notice")})
}

func (s *Server) renderStreams(w http.ResponseWriter, r *http.Request, d streamsPageData) {
	d.Enabled = s.Streams != nil
	d.Bindings, _ = s.listBindingViews(r)
	names := map[string]string{}
	for _, b := range d.Bindings {
		names[b.ID] = b.Name
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		ts, err := tx.ListStreamTasks("", "", 50)
		if err != nil {
			return err
		}
		for _, t := range ts {
			row := streamTaskRow{StreamTask: t, BindingName: names[t.BindingID]}
			if run, err := tx.GetRun(t.RunID); err == nil {
				row.RunPhase = run.Phase
			}
			if row.BindingName == "" {
				row.BindingName = t.BindingID + " (deleted)"
			}
			d.Tasks = append(d.Tasks, row)
		}
		return nil
	})
	for i := range d.Bindings {
		d.Bindings[i].CanManage = canManage(r, d.Bindings[i].CreatedBy)
		d.Bindings[i].Owner = ownerLabel(r, d.Bindings[i].CreatedBy)
	}
	s.renderDash(w, r, "workflows", "Streams queues", streamsBody, d)
}

// bindingViaConnection reports whether a binding acts through the install's
// Streams connection (so its agent IS its Streams identity).
func (s *Server) bindingViaConnection(r *http.Request, id string) bool {
	via := false
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		b, err := tx.GetStreamBinding(id)
		via = err == nil && b.AuthMode == store.StreamAuthRuntime
		return nil
	})
	return via
}

func formInt(r *http.Request, key string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(r.FormValue(key)))
	return n
}

func streamsRedirect(w http.ResponseWriter, r *http.Request, key, msg string) {
	http.Redirect(w, r, "/ui/streams?"+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (s *Server) uiUpdateStreamBinding(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if s.Streams == nil {
		streamsRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	if !s.queueManageable(r, r.FormValue("id")) {
		streamsRedirect(w, r, "error", errNotYours.Error())
		return
	}
	id := r.FormValue("id")
	instr := r.FormValue("instructions")
	conc, poll, att, tmo := formInt(r, "maxConcurrency"), formInt(r, "pollSeconds"), formInt(r, "maxAttempts"), formInt(r, "timeoutMinutes")
	p := streams.BindingPatch{Instructions: &instr, MaxConcurrency: &conc, PollSeconds: &poll, MaxAttempts: &att, TimeoutMinutes: &tmo}
	if agent := r.FormValue("agent"); agent != "" {
		if !s.agentExists(r, "claw-agents", agent) {
			streamsRedirect(w, r, "error", "Agent not found: "+agent)
			return
		}
		if s.bindingViaConnection(r, id) && !s.mayActAsAgent(r, agent) {
			streamsRedirect(w, r, "error", errActAsAgent.Error())
			return
		}
		p.AgentName = &agent
	}
	if secret := strings.TrimSpace(r.FormValue("secret")); secret != "" {
		cid := r.FormValue("clientId")
		p.Secret, p.ClientID = &secret, &cid
	}
	b, err := s.Streams.UpdateBinding(r.Context(), id, p, streamsActor(r))
	if err != nil {
		streamsRedirect(w, r, "error", err.Error())
		return
	}
	streamsRedirect(w, r, "notice", "Saved “"+b.Name+"”.")
}

func (s *Server) uiToggleStreamBinding(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if s.Streams == nil {
		streamsRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	if !s.queueManageable(r, r.FormValue("id")) {
		streamsRedirect(w, r, "error", errNotYours.Error())
		return
	}
	enabled := r.FormValue("enabled") == "true"
	if err := s.Streams.SetEnabled(r.Context(), r.FormValue("id"), enabled, streamsActor(r)); err != nil {
		streamsRedirect(w, r, "error", err.Error())
		return
	}
	msg := "Paused — in-flight items finish; nothing new is claimed."
	if enabled {
		msg = "Resumed."
		s.Streams.Poke(r.FormValue("id"))
	}
	streamsRedirect(w, r, "notice", msg)
}

func (s *Server) uiPollStreamBinding(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if !s.queueManageable(r, r.FormValue("id")) {
		streamsRedirect(w, r, "error", errNotYours.Error())
		return
	}
	if s.Streams != nil {
		s.Streams.Poke(r.FormValue("id"))
	}
	streamsRedirect(w, r, "notice", "Polling the queue on the next dispatcher tick (≤5s).")
}

func (s *Server) uiDeleteStreamBinding(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if s.Streams == nil {
		streamsRedirect(w, r, "error", "The Streams integration is not enabled on this controller.")
		return
	}
	if !s.queueManageable(r, r.FormValue("id")) {
		streamsRedirect(w, r, "error", errNotYours.Error())
		return
	}
	if err := s.Streams.DeleteBinding(r.Context(), r.FormValue("id"), streamsActor(r)); err != nil {
		streamsRedirect(w, r, "error", err.Error())
		return
	}
	streamsRedirect(w, r, "notice", "Binding deleted; its in-flight items were released back to the queue.")
}

// streamsBody renders /ui/streams with the dashboard design system.
const streamsBody = `{{define "actions"}}<div class=page-actions><a class="btn btn-ghost btn-sm" href="/ui/workflows">All workflows</a><a class="btn btn-sm" href="/ui/workflows/new?kind=queue">{{icon "plus"}}New queue workflow</a></div>{{end}}
<p class=lede>Queue workflows point an agent at a <a href="https://app.streams.team">Streams</a> work queue. kube-claw claims each queued item, runs the agent on it in its own sandboxed pod — up to the binding's concurrency — keeps the lease alive while it works, and submits the agent's structured result. An empty queue costs nothing.</p>
{{if not .D.Enabled}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>Streams integration is off</div>This controller was started without the Streams dispatcher.</div></div>{{end}}
{{if .D.Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.D.Error}}</div></div>{{end}}
{{if .D.Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.D.Notice}}</div></div>{{end}}

{{range .D.Bindings}}<div class="panel stream-binding" id="b-{{.ID}}">
<div class=panel-head>
<div class=cell-stack><span class=panel-title>{{.Name}}</span>
<span class=cell-sub>{{if .StreamName}}{{.StreamName}} · {{end}}<code>{{.StreamID}}</code> → agent <code>{{.AgentName}}</code>{{if .Owner}} · by {{.Owner}}{{end}}</span></div>
<div class=cell-actions>
{{if not .Enabled}}<span class=pill data-state=paused>paused</span>{{else if .StreamPaused}}<span class=pill data-state=paused title="The stream is paused in Streams">paused in Streams</span>{{else}}<span class=pill data-state=enabled>claiming</span>{{end}}
{{if .CanManage}}<form method=post action=/ui/streams/poll><input type=hidden name=id value="{{.ID}}"><button class="btn-secondary btn-sm">Poll now</button></form>
<form method=post action=/ui/streams/toggle><input type=hidden name=id value="{{.ID}}">
{{if .Enabled}}<input type=hidden name=enabled value=false><button class="btn-secondary btn-sm">Pause</button>{{else}}<input type=hidden name=enabled value=true><button class=btn-sm>Resume</button>{{end}}</form>
<form method=post action=/ui/streams/delete onsubmit="return confirm('Delete binding {{.Name}}? In-flight items are released back to the queue and their runs stopped.')">
<input type=hidden name=id value="{{.ID}}"><button class="btn-danger btn-sm">Delete</button></form>{{end}}
</div></div>
<div class=stream-meter><span class=stream-meter-label><b>{{.InFlight}}</b> / {{.MaxConcurrency}} in flight</span>
<meter min=0 max="{{.MaxConcurrency}}" value="{{.InFlight}}" title="{{.InFlight}} of {{.MaxConcurrency}} concurrent runs in use">{{.InFlight}}/{{.MaxConcurrency}}</meter></div>
<dl class=kv>
<dt>Polls</dt><dd>every {{.PollSeconds}}s when idle · last {{template "ts" .LastPollAt}}</dd>
<dt>Attempts</dt><dd>{{.MaxAttempts}} per item, then submitted with outcome <code>failed</code></dd>
<dt>Time budget</dt><dd>{{.TimeoutMinutes}} min per item</dd>
<dt>Streams</dt><dd class=mono>{{.BaseURL}}{{if .WorkspaceID}} · {{.WorkspaceID}}{{end}}</dd>
<dt>Credential</dt><dd>{{if eq .AuthMode "runtime"}}Streams connection <span class=faint>(tokens minted for agent <code>{{.AgentName}}</code>; nothing stored)</span>{{else}}{{if .ClientID}}OAuth client <code>{{.ClientID}}</code>{{else}}fixed agent token{{end}} <span class=faint>(encrypted, write-only)</span>{{end}}</dd>
</dl>
{{if .StreamPaused}}<div class="callout callout-info">{{icon "info"}}<div class=callout-body><div class=callout-title>Paused in Streams</div>The stream is paused in Streams{{with .StreamPause}}{{if .By}} by {{.By}}{{end}}{{if .At}} at {{template "ts" .At}}{{end}}{{if .Reason}}: “{{.Reason}}”{{end}}{{end}}. Nothing new is claimed until it is resumed there; kube-claw checks about once a minute. Items already in flight keep their leases and can still submit.</div></div>{{end}}
{{if .ThreadNote}}<div class="callout callout-info">{{icon "info"}}<div class=callout-body><div class=callout-title>Task threads not in use</div>{{.ThreadNote}}.</div></div>{{end}}
{{if .LastError}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>Last dispatcher error</div><span class=mono>{{.LastError}}</span></div></div>{{end}}
{{if .CanManage}}<details class=disclosure><summary>Edit settings</summary>
<form method=post action=/ui/streams/update class="disclosure-body form">
<input type=hidden name=id value="{{.ID}}">
<div class=form-grid>
<div class=field><label>Agent</label><input name=agent value="{{.AgentName}}" class=mono></div>
<div class=field><label>Max concurrency</label><input name=maxConcurrency type=number min=1 max=50 value="{{.MaxConcurrency}}"></div>
<div class=field><label>Poll interval (seconds)</label><input name=pollSeconds type=number min=5 value="{{.PollSeconds}}"></div>
<div class=field><label>Max attempts</label><input name=maxAttempts type=number min=1 value="{{.MaxAttempts}}"></div>
<div class=field><label>Time budget (minutes)</label><input name=timeoutMinutes type=number min=1 max=180 value="{{.TimeoutMinutes}}"></div>
</div>
<div class=field><label>Queue instructions</label><textarea name=instructions>{{.Instructions}}</textarea>
<div class=help>Appended to every work item's prompt for this queue.</div></div>
<div class=form-grid>
<div class=field><label>{{if eq .AuthMode "runtime"}}Use a pasted credential instead: client id{{else}}Rotate credential: client id{{end}}</label><input name=clientId value="{{.ClientID}}" class=mono autocomplete=off></div>
<div class=field><label>New client secret or agent token</label><input name=secret type=password class=mono autocomplete=new-password placeholder="leave blank to keep"></div>
</div>
<div class=form-actions><button>Save</button></div>
</form></details>{{end}}
</div>{{else}}{{if .D.Enabled}}<div class=empty-state><div class=empty-state-title>No queue workflows yet</div>
<p>In Streams, create an agent with a client-credentials credential scoped to <code>work:read work:claim work:submit</code> (add <code>conversations:read messages:write</code> to let agents use each task's discussion thread) and grant it the stream. Then <a href="/ui/workflows/new?kind=queue">add a queue workflow</a>.</p></div>{{end}}{{end}}

<div class=section-head><h2>Recent work items</h2></div>
<div class="table-wrap tall"><table>
<thead><tr><th>Claimed</th><th>Item</th><th>Binding</th><th>Attempt</th><th>Status</th><th>Run</th><th>Note</th></tr></thead>
<tbody>{{range .D.Tasks}}<tr>
<td class=nowrap>{{template "ts" .CreatedAt}}</td>
<td><div class=cell-stack><span class=clamp-2>{{if .Title}}{{.Title}}{{else}}<span class=faint>untitled</span>{{end}}</span><span class="cell-sub mono">{{.ItemID}}{{if .ExternalKey}} · {{.ExternalKey}}{{end}}</span></div></td>
<td class=nowrap>{{.BindingName}}</td>
<td class=num>{{.Generation}}</td>
<td class=nowrap><span class=pill data-state={{.Status}}>{{.Status}}</span>{{if .Outcome}} <span class=badge>{{.Outcome}}</span>{{end}}</td>
<td class=nowrap><div class=cell-stack><a class=mono href="/ui/conversations#c-{{.RunID}}">{{.RunID}}</a>{{if .RunPhase}}<span class=cell-sub>{{.RunPhase}}</span>{{end}}</div></td>
<td class="muted small"><span class=clamp-2>{{.Error}}</span></td>
</tr>{{else}}<tr><td colspan=7 class=empty>No work items claimed yet.</td></tr>{{end}}</tbody></table></div>
`
