package apihttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/robfig/cron/v3"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/connector"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// Workflows (DESIGN.md §26): one user-facing idea — "when <trigger>, <agent>
// does <task>, and the result goes <there>" — over the four trigger mechanisms
// kube-claw already has: schedules, Slack channels, Streams work queues, and
// webhook connectors. Each kind keeps its own storage; this file presents them
// as one list and one "new workflow" flow, and enforces ownership on changes.

// workflowKind describes one trigger type for the UI.
type workflowKind struct {
	Key, Label, Icon, Blurb string
}

var workflowKinds = []workflowKind{
	{"schedule", "On a schedule", "calendar", "Run a task every hour, day or week — a digest, a report, a check."},
	{"slack", "In a Slack channel", "hash", "Answer questions in a channel when someone mentions the bot (or on every message)."},
	{"queue", "From a Streams queue", "waves", "Work items from a Streams queue one by one and submit structured results."},
	{"webhook", "From your app (webhook)", "webhook", "Your app POSTs a message; the agent's answer is POSTed back to your callback URL."},
}

func kindByKey(k string) (workflowKind, bool) {
	for _, wk := range workflowKinds {
		if wk.Key == k {
			return wk, true
		}
	}
	return workflowKind{}, false
}

// workflowRow is one workflow in the unified list.
type workflowRow struct {
	Kind, KindLabel, Icon string
	ID                    string
	Title                 string
	When, Then            string
	Agent                 string
	Status, StatusLabel   string // pill data-state + text
	Enabled, CanToggle    bool
	Awaiting              bool // agent-requested schedule waiting for an admin
	Owner                 string
	CanManage             bool
	Detail                string // link to a richer page, if any
	LastAt, NextAt        string
	Note                  string // last error etc.
}

// listWorkflows gathers every workflow, newest kinds first within each group.
func (s *Server) listWorkflows(r *http.Request) []workflowRow {
	var rows []workflowRow
	var scheds []store.Schedule
	var chans []store.ChannelConfig
	var conns []store.Connector
	var binds []store.StreamBinding
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		scheds, _ = tx.ListSchedules()
		chans, _ = tx.ListChannelConfigs()
		conns, _ = tx.ListConnectors()
		binds, _ = tx.ListStreamBindings()
		return nil
	})
	meta := func(k string) workflowKind { wk, _ := kindByKey(k); return wk }
	for _, sc := range scheds {
		wk := meta("schedule")
		row := workflowRow{Kind: wk.Key, KindLabel: "Schedule", Icon: wk.Icon, ID: sc.ID,
			Title: firstLine(sc.Prompt, 90), When: humanCron(sc.Cron), Agent: sc.AgentName,
			Then: "Saved to Activity", Enabled: sc.Enabled, CanToggle: true,
			Owner: ownerLabel(r, sc.CreatedBy), CanManage: canManage(r, sc.CreatedBy),
			LastAt: sc.LastRunAt}
		if sc.Channel != "" {
			row.Then = "Posts to " + s.slackChannel(r.Context(), sc.Channel)
		}
		switch {
		case sc.Enabled:
			row.Status, row.StatusLabel, row.NextAt = "enabled", "active", sc.NextRunAt
		case sc.CreatedBy == "":
			row.Status, row.StatusLabel, row.Awaiting = "awaiting", "awaiting approval", true
		default:
			row.Status, row.StatusLabel = "paused", "paused"
		}
		rows = append(rows, row)
	}
	for _, c := range chans {
		wk := meta("slack")
		ch := s.slackChannel(r.Context(), c.Channel)
		row := workflowRow{Kind: wk.Key, KindLabel: "Slack channel", Icon: wk.Icon, ID: c.Channel,
			Title: "Answers in " + ch, Agent: c.AgentName, Status: "enabled", StatusLabel: "live", Enabled: true,
			Owner: ownerLabel(r, c.CreatedBy), CanManage: canManage(r, c.CreatedBy)}
		if c.MentionRequired {
			row.When = "Someone @mentions the bot in " + ch
		} else {
			row.When = "Any message in " + ch
		}
		if c.ThreadOnly {
			row.Then = "Replies in the thread"
		} else {
			row.Then = "Replies in the channel"
		}
		rows = append(rows, row)
	}
	for _, b := range binds {
		wk := meta("queue")
		q := b.StreamName
		if q == "" {
			q = b.StreamID
		}
		row := workflowRow{Kind: wk.Key, KindLabel: "Streams queue", Icon: wk.Icon, ID: b.ID, Title: b.Name,
			When: "Work arrives in " + q, Then: "Submits a structured result to Streams", Agent: b.AgentName,
			Enabled: b.Enabled, CanToggle: true, Owner: ownerLabel(r, b.CreatedBy),
			CanManage: canManage(r, b.CreatedBy), Detail: "/ui/streams#b-" + b.ID, LastAt: b.LastPollAt,
			Note: b.LastError}
		if b.Enabled {
			row.Status, row.StatusLabel = "enabled", "active"
		} else {
			row.Status, row.StatusLabel = "paused", "paused"
		}
		rows = append(rows, row)
	}
	for _, c := range conns {
		wk := meta("webhook")
		row := workflowRow{Kind: wk.Key, KindLabel: "Webhook", Icon: wk.Icon, ID: c.ID, Title: c.Name,
			When: "Your app POSTs to /v1/connectors/" + c.ID + "/messages", Agent: c.AgentName,
			Then: "Answer POSTed to " + hostOf(c.CallbackURL), Enabled: !c.Disabled,
			Owner: ownerLabel(r, c.CreatedBy), CanManage: canManage(r, c.CreatedBy)}
		if c.Disabled {
			row.Status, row.StatusLabel = "disabled", "disabled"
		} else {
			row.Status, row.StatusLabel = "enabled", "live"
		}
		rows = append(rows, row)
	}
	return rows
}

// workflowsFor returns the workflows that run a given agent.
func workflowsFor(rows []workflowRow, agent string) []workflowRow {
	var out []workflowRow
	for _, w := range rows {
		if w.Agent == agent {
			out = append(out, w)
		}
	}
	return out
}

// agentNames lists the enabled agents in the agents namespace, sorted — the
// choices for a new workflow (one for a disabled agent would never run).
func (s *Server) agentNames(r *http.Request) []string {
	var list clawv1alpha1.AgentList
	if s.Reader == nil || s.Reader.List(r.Context(), &list, client.InNamespace("claw-agents")) != nil {
		return nil
	}
	// An agent that holds a private secret is only offered to its creator —
	// nobody else's workflow may run it (DESIGN.md §29).
	private := map[string]int{}
	if s.AgentSecrets != nil {
		private = s.AgentSecrets.Holders(r.Context(), "claw-agents")
	}
	out := make([]string, 0, len(list.Items))
	for i := range list.Items {
		if list.Items[i].IsDisabled() {
			continue
		}
		if private[list.Items[i].Name] > 0 && !isAgentOwner(r, &list.Items[i]) {
			continue
		}
		out = append(out, list.Items[i].Name)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Pages

func (s *Server) workflowsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := map[string]any{
		"Rows":   s.listWorkflows(r),
		"Kinds":  workflowKinds,
		"Notice": q.Get("notice"),
		"Error":  q.Get("error"),
	}
	s.renderDash(w, r, "workflows", "Workflows", workflowsBody, d)
}

const workflowsBody = `{{define "actions"}}<div class=page-actions><a class="btn btn-sm" href="/ui/workflows/new">{{icon "plus"}}New workflow</a></div>{{end}}
<p class=lede>A workflow runs an agent when something happens — on a schedule, in a Slack channel, when work lands in a Streams queue, or when your app calls a webhook.</p>
{{if .D.Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.D.Error}}</div></div>{{end}}
{{if .D.Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.D.Notice}}</div></div>{{end}}
{{if .D.Rows}}<div class=wf-list>
{{range .D.Rows}}<article class="panel wf-item" id="wf-{{.Kind}}-{{.ID}}">
<div class=wf-icon data-kind="{{.Kind}}">{{icon .Icon}}</div>
<div class=wf-main>
<div class=wf-title>{{if .Title}}{{.Title}}{{else}}<span class=faint>untitled</span>{{end}}</div>
<div class=wf-flow><span>{{.When}}</span><span class=wf-arrow>{{icon "arrow"}}</span><span><code>{{.Agent}}</code></span><span class=wf-arrow>{{icon "arrow"}}</span><span>{{.Then}}</span></div>
<div class="wf-meta small muted">{{.KindLabel}}{{if .Owner}} · by {{.Owner}}{{end}}{{if .LastAt}} · last ran {{template "ts" .LastAt}}{{end}}{{if .NextAt}} · next {{template "ts" .NextAt}}{{end}}</div>
{{if .Note}}<div class="small text-bad wf-note">{{.Note}}</div>{{end}}
</div>
<div class=wf-side>
<span class=pill data-state="{{.Status}}">{{.StatusLabel}}</span>
<div class=cell-actions>
{{if .Detail}}<a class="btn btn-ghost btn-xs" href="{{.Detail}}">Details</a>{{end}}
{{if .CanManage}}{{if .CanToggle}}<form method=post action=/ui/workflows/toggle>
<input type=hidden name=kind value="{{.Kind}}"><input type=hidden name=id value="{{.ID}}">
{{if .Enabled}}<input type=hidden name=enabled value=false><button class="btn-secondary btn-xs">Pause</button>{{else}}<input type=hidden name=enabled value=true><button class=btn-xs>{{if .Awaiting}}Approve{{else}}Resume{{end}}</button>{{end}}</form>{{end}}
<form method=post action=/ui/workflows/delete onsubmit="return confirm('Delete this workflow?')">
<input type=hidden name=kind value="{{.Kind}}"><input type=hidden name=id value="{{.ID}}"><button class="btn-danger btn-xs">Delete</button></form>{{end}}
</div></div>
</article>
{{end}}</div>
{{else}}<div class=empty-state>{{icon "zap"}}<div class=empty-state-title>No workflows yet</div>
<p>Pick what should start your agent:</p></div>
<div class=choice-grid>{{range .D.Kinds}}<a class="panel choice-card" href="/ui/workflows/new?kind={{.Key}}">
<span class=choice-icon>{{icon .Icon}}</span><span class=choice-title>{{.Label}}</span><span class="choice-blurb small muted">{{.Blurb}}</span></a>{{end}}</div>{{end}}`

// workflowNewData backs the new-workflow page (chooser or a kind's form).
type workflowNewData struct {
	Kind   workflowKind
	Kinds  []workflowKind
	Agents []string
	Form   map[string]string
	Error  string
	// Webhook creation shows its credentials exactly once.
	Created *webhookCreated
	// StreamsOff: the controller runs without the Streams dispatcher.
	StreamsOff bool
	// Queue workflows: admins may point at a self-hosted Streams; Streams
	// lists the agent's streams when a create needs a pick (no-JS fallback).
	IsAdmin      bool
	StreamsCloud string
	Streams      []streams.Stream
	// Connected: the install has a Streams connection, so a queue workflow
	// needs no pasted credential (ConnectedTo names the runtime).
	Connected   bool
	ConnectedTo string
}

// Weekdays are the weekly-schedule day choices, Monday first.
func (workflowNewData) Weekdays() []struct{ Value, Label string } {
	out := []struct{ Value, Label string }{}
	for _, d := range []int{1, 2, 3, 4, 5, 6, 0} {
		out = append(out, struct{ Value, Label string }{strconv.Itoa(d), weekdayNames[d]})
	}
	return out
}

type webhookCreated struct {
	Name, IngestPath, APIKey, SigningSecret, Agent string
}

func (s *Server) workflowNewPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := workflowNewData{Kinds: workflowKinds, Agents: s.agentNames(r), StreamsOff: s.Streams == nil,
		IsAdmin: isAdminReq(r), StreamsCloud: streams.DefaultBaseURL,
		Form: map[string]string{"agent": q.Get("agent"), "freq": "daily", "time": "09:00", "weekday": "1",
			"minute": "0", "respond": "mention", "reply": "thread"}}
	if k, ok := kindByKey(q.Get("kind")); ok {
		d.Kind = k
	}
	s.renderWorkflowNew(w, r, http.StatusOK, d)
}

func (s *Server) renderWorkflowNew(w http.ResponseWriter, r *http.Request, code int, d workflowNewData) {
	if rt := s.runtime(); rt != nil && d.Kind.Key == "queue" {
		if st, err := rt.Status(r.Context()); err == nil && st.Connected {
			d.Connected, d.ConnectedTo = true, st.RuntimeName
			if d.ConnectedTo == "" {
				d.ConnectedTo = st.BaseURL
			}
		}
	}
	title := "New workflow"
	if d.Kind.Key != "" {
		title = "New workflow · " + d.Kind.Label
	}
	if code != http.StatusOK {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
	}
	s.renderDash(w, r, "workflows", title, workflowNewBody, d)
}

const workflowNewBody = `{{with .D}}
{{if .Created}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body><div class=callout-title>Webhook “{{.Created.Name}}” is live</div>
Copy these now — the key and signing secret are never shown again.</div></div>
<div class="panel panel-narrow">
<dl class=kv>
<dt>Endpoint</dt><dd><code id=wh-path>{{.Created.IngestPath}}</code> <button type=button class="btn-ghost btn-xs" data-copy=wh-path>Copy</button></dd>
<dt>API key</dt><dd><code id=wh-key>{{.Created.APIKey}}</code> <button type=button class="btn-ghost btn-xs" data-copy=wh-key>Copy</button></dd>
<dt>Signing secret</dt><dd><code id=wh-sig>{{.Created.SigningSecret}}</code> <button type=button class="btn-ghost btn-xs" data-copy=wh-sig>Copy</button></dd>
</dl>
<p class="small muted">Send a message: <code>POST {{.Created.IngestPath}}</code> on the controller's agent API with header <code>Authorization: Bearer &lt;API key&gt;</code> and a JSON body like <code>{"text": "…"}</code>. Answers are POSTed to your callback URL, signed with the signing secret.</p>
<div class=form-actions><a class="btn btn-sm" href="/ui/workflows">Done</a></div>
</div>
{{else if not .Kind.Key}}<p class=lede>What should start your agent?</p>
<div class=choice-grid>{{range .Kinds}}<a class="panel choice-card" href="/ui/workflows/new?kind={{.Key}}{{with $.D.Form.agent}}&amp;agent={{.}}{{end}}">
<span class=choice-icon>{{icon .Icon}}</span><span class=choice-title>{{.Label}}</span><span class="choice-blurb small muted">{{.Blurb}}</span></a>{{end}}</div>
{{else if not .Agents}}<div class=empty-state>{{icon "bot"}}<div class=empty-state-title>Create an agent first</div>
<p>A workflow runs an agent, and there are none yet.</p><p><a class="btn btn-sm" href="/ui/agents/new">New agent</a></p></div>
{{else}}
<p class=lede><a class=back-link href="/ui/workflows/new">{{icon "arrow"}}Choose a different trigger</a> · {{.Kind.Blurb}}</p>
{{if .Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.Error}}</div></div>{{end}}
<form method=post action=/ui/workflows/create class="panel panel-narrow form">
<input type=hidden name=kind value="{{.Kind.Key}}">
<div class=wf-step><span class=wf-step-n>1</span><h3>When</h3></div>
{{if eq .Kind.Key "schedule"}}
<div class=form-grid>
<div class=field><label for=wf-freq>How often</label><select id=wf-freq name=freq>
{{$f := index .Form "freq"}}<option value="hourly"{{if eq $f "hourly"}} selected{{end}}>Every hour</option>
<option value="daily"{{if eq $f "daily"}} selected{{end}}>Every day</option>
<option value="weekdays"{{if eq $f "weekdays"}} selected{{end}}>Every weekday (Mon–Fri)</option>
<option value="weekly"{{if eq $f "weekly"}} selected{{end}}>Every week</option>
<option value="custom"{{if eq $f "custom"}} selected{{end}}>Custom (cron)</option></select></div>
<div class=field data-show-when="freq=daily,weekdays,weekly"><label for=wf-time>At (UTC)</label><input id=wf-time name=time type=time value="{{index .Form "time"}}"></div>
<div class=field data-show-when="freq=weekly"><label for=wf-day>On</label><select id=wf-day name=weekday>
{{$d := index .Form "weekday"}}{{range .Weekdays}}<option value="{{.Value}}"{{if eq .Value $d}} selected{{end}}>{{.Label}}</option>{{end}}</select></div>
<div class=field data-show-when="freq=hourly"><label for=wf-min>Minutes past the hour</label><input id=wf-min name=minute type=number min=0 max=59 value="{{index .Form "minute"}}"></div>
<div class="field span-2" data-show-when="freq=custom"><label for=wf-cron>Cron expression (5-field, UTC)</label><input id=wf-cron name=cron class=mono value="{{index .Form "cron"}}" placeholder="0 9 * * 1-5"></div>
</div>
{{else if eq .Kind.Key "slack"}}
<div class=form-grid>
<div class=field><label for=wf-ch>Slack channel id</label><input id=wf-ch name=channel required class=mono value="{{index .Form "channel"}}" placeholder="C0123ABCD">
<div class=help>In Slack: channel name → <i>View channel details</i> → the id at the bottom. Invite the bot to the channel too.</div></div>
<div class=field><label for=wf-resp>Respond to</label><select id=wf-resp name=respond>
<option value="mention"{{if eq (index .Form "respond") "mention"}} selected{{end}}>Only @mentions of the bot</option>
<option value="all"{{if eq (index .Form "respond") "all"}} selected{{end}}>Every message in the channel</option></select></div>
</div>
{{else if eq .Kind.Key "queue"}}
{{if .StreamsOff}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body>This controller runs without the Streams dispatcher, so queue workflows can't be created.</div></div>{{end}}
{{if .Connected}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body><div class=callout-title>Connected to Streams: {{.ConnectedTo}}</div>
No credential needed. The agent you pick below works the queue as itself. In Streams, open your stream's <b>settings → Agent access</b> and add that agent, then find its streams here.</div></div>
{{else}}<div class=callout>{{icon "info"}}<div class=callout-body><div class=callout-title>Connect a Streams agent</div>
In Streams, open <b>Agents</b>, pick (or create) the agent that should do this work and create a credential for it with <code>work:read work:claim work:submit</code>, plus <code>conversations:read messages:write</code> if agents should use each work item's discussion thread.
Then open your stream's <b>settings → Agent access</b> and add that agent. The agent's <b>kube-claw</b> tab in Streams walks through it.</div></div>{{end}}
<div class=form-grid>
{{if .Connected}}<details class="disclosure span-2"><summary>Use a pasted credential instead</summary><div class="disclosure-body form-grid">{{end}}
<div class=field><label for=wf-cid>Client ID</label><input id=wf-cid name=clientId class=mono autocomplete=off value="{{index .Form "clientId"}}" placeholder="ac_…">
<div class=help>Leave blank if you're pasting a fixed agent token.</div></div>
<div class=field><label for=wf-sec>Client secret or agent token</label><input id=wf-sec name=secret type="password"{{if not .Connected}} required{{end}} class=mono autocomplete=new-password>
<div class=help>Checked against Streams, then stored encrypted.</div></div>
{{if .Connected}}</div></details>{{end}}
<div class="field span-2"><label for=wf-stream>Stream</label>
<div class=input-row><select id=wf-stream name=streamId>
{{if .Streams}}{{range .Streams}}<option value="{{.ID}}"{{if eq .ID (index $.D.Form "streamId")}} selected{{end}}>{{.Name}}</option>{{end}}
{{else}}<option value="">The agent's stream (if it can see just one)</option>{{end}}</select>
<button type=button class=btn-secondary data-streams-lookup=wf-stream-status>{{icon "search"}}Find streams</button></div>
<div class=help id=wf-stream-status aria-live=polite>{{if .Streams}}Choose which stream this workflow works.{{else if .Connected}}Pick the agent below, then find the streams it can work.{{else}}Paste the credential, then find the streams this agent can work.{{end}}</div></div>
{{if .IsAdmin}}<details class="disclosure span-2"{{if index .Form "baseUrl"}} open{{end}}><summary>Self-hosted Streams?</summary><div class=disclosure-body>
<div class=field><label for=wf-url>Streams URL</label><input id=wf-url name=baseUrl class=mono value="{{index .Form "baseUrl"}}" placeholder="{{.StreamsCloud}}">
<div class=help>Leave blank for Streams cloud. Only admins can change this.</div></div></div></details>{{end}}
</div>
{{else if eq .Kind.Key "webhook"}}
<div class=help>Your app POSTs a message to a webhook URL kube-claw gives you (with an API key shown once after you create it).</div>
{{end}}

<div class=wf-step><span class=wf-step-n>2</span><h3>Who</h3></div>
<div class=field><label for=wf-agent>Agent</label><select id=wf-agent name=agent required>
{{range .Agents}}<option value="{{.}}"{{if eq . (index $.D.Form "agent")}} selected{{end}}>{{.}}</option>{{end}}</select></div>
{{if eq .Kind.Key "schedule"}}
<div class=field><label for=wf-task>Task</label><textarea id=wf-task name=prompt required placeholder="Summarize yesterday's GCP spend by project and flag anything 20% above its weekly average.">{{index .Form "prompt"}}</textarea>
<div class=help>What the agent should do each time. Write it like a request to a colleague.</div></div>
{{else if eq .Kind.Key "queue"}}
<div class=field><label for=wf-name>Name <span class=faint>(optional)</span></label><input id=wf-name name=name value="{{index .Form "name"}}" placeholder="Defaults to the stream's name"></div>
<div class=field><label for=wf-instr>Instructions for every item <span class=faint>(optional)</span></label><textarea id=wf-instr name=instructions placeholder="Map each ticker to its ISO 10383 MIC using the exchange's official listing data.">{{index .Form "instructions"}}</textarea>
<div class=help>Each item's input and required output schema are included automatically.</div></div>
{{else if eq .Kind.Key "webhook"}}
<div class=field><label for=wf-name>Name</label><input id=wf-name name=name required value="{{index .Form "name"}}" placeholder="support-desk"></div>
{{end}}

<div class=wf-step><span class=wf-step-n>3</span><h3>Then</h3></div>
{{if eq .Kind.Key "schedule"}}
<div class=field><label for=wf-post>Post the result to a Slack channel <span class=faint>(optional)</span></label><input id=wf-post name=channel class=mono value="{{index .Form "channel"}}" placeholder="C0123ABCD">
<div class=help>Leave blank to keep results in Activity only.</div></div>
{{else if eq .Kind.Key "slack"}}
<div class=field><label for=wf-reply>Reply</label><select id=wf-reply name=reply>
<option value="thread"{{if eq (index .Form "reply") "thread"}} selected{{end}}>In a thread under the message</option>
<option value="channel"{{if eq (index .Form "reply") "channel"}} selected{{end}}>In the channel</option></select></div>
{{else if eq .Kind.Key "queue"}}
<p class="small muted">The agent submits its result to Streams with a <code>submit_result</code> tool; Streams validates it against the item's output schema. Items without a result are retried, then marked <code>failed</code>.</p>
<details class=disclosure><summary>Capacity &amp; retries</summary><div class="disclosure-body form-grid">
<div class=field><label for=wf-conc>Items at once</label><input id=wf-conc name=maxConcurrency type=number min=1 max=50 value="{{or (index .Form "maxConcurrency") "2"}}"></div>
<div class=field><label for=wf-att>Attempts per item</label><input id=wf-att name=maxAttempts type=number min=1 value="{{or (index .Form "maxAttempts") "3"}}"></div>
<div class=field><label for=wf-poll>Check every (seconds)</label><input id=wf-poll name=pollSeconds type=number min=5 value="{{or (index .Form "pollSeconds") "15"}}"></div>
<div class=field><label for=wf-tmo>Time budget (minutes)</label><input id=wf-tmo name=timeoutMinutes type=number min=1 max=180 value="{{or (index .Form "timeoutMinutes") "25"}}"></div>
</div></details>
{{else if eq .Kind.Key "webhook"}}
<div class=field><label for=wf-cb>Callback URL</label><input id=wf-cb name=callbackUrl required class=mono value="{{index .Form "callbackUrl"}}" placeholder="https://example.com/claw/callback">
<div class=help>kube-claw POSTs the agent's answer here, signed with a secret you'll get after creating it.</div></div>
{{end}}
<div class=form-actions><button>Create workflow</button><a class="btn btn-ghost" href="/ui/workflows">Cancel</a></div>
</form>
{{end}}{{end}}`

// ---------------------------------------------------------------------------
// Mutations

// uiCreateWorkflow creates a workflow of the posted kind, owned by the caller.
func (s *Server) uiCreateWorkflow(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	kind, ok := kindByKey(r.FormValue("kind"))
	if !ok {
		http.Redirect(w, r, "/ui/workflows/new", http.StatusSeeOther)
		return
	}
	form := map[string]string{}
	for k := range r.PostForm {
		if k != "secret" { // never echo credentials back into the page
			form[k] = strings.TrimSpace(r.PostForm.Get(k))
		}
	}
	agent := form["agent"]
	fail := func(err error) {
		d := workflowNewData{Kind: kind, Kinds: workflowKinds, Agents: s.agentNames(r), Form: form,
			Error: err.Error(), StreamsOff: s.Streams == nil, IsAdmin: isAdminReq(r), StreamsCloud: streams.DefaultBaseURL}
		var choose *streams.ChooseStreamError
		if errors.As(err, &choose) {
			d.Streams = choose.Streams
			if r.PostForm.Get("secret") == "" {
				d.Error += ". Choose the stream."
			} else {
				d.Error += ". Paste the secret again and choose the stream."
			}
		}
		s.renderWorkflowNew(w, r, http.StatusBadRequest, d)
	}
	if agent == "" || !s.agentExists(r, "claw-agents", agent) {
		fail(fmt.Errorf("pick an existing agent"))
		return
	}
	if err := s.privateWorkflowCheck(r, agent, kind.Key); err != nil {
		fail(err)
		return
	}
	owner, actor := principal(r), streamsActor(r)
	switch kind.Key {
	case "schedule":
		expr, err := buildCron(form)
		if err != nil {
			fail(err)
			return
		}
		if form["prompt"] == "" {
			fail(errors.New("describe the task the agent should do"))
			return
		}
		if form["channel"] != "" && !workflowChannelID.MatchString(form["channel"]) {
			fail(errors.New("the Slack channel must be a channel id like C0123ABCD"))
			return
		}
		sc := store.Schedule{ID: schedID(), AgentNamespace: "claw-agents", AgentName: agent, Cron: expr,
			Prompt: form["prompt"], Channel: form["channel"], Enabled: true, CreatedBy: owner}
		if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if e := tx.SetSchedule(sc); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "schedule.created", Actor: actor,
				Detail: map[string]any{"schedule": sc.ID, "agent": agent, "cron": expr}})
		}); err != nil {
			fail(err)
			return
		}
		redirectNotice(w, r, "/ui/workflows", "Scheduled: "+humanCron(expr)+".")
	case "slack":
		ch := strings.ToUpper(form["channel"])
		if !workflowChannelID.MatchString(ch) {
			fail(errors.New("enter the channel id (like C0123ABCD), not its name"))
			return
		}
		err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if existing, e := tx.GetChannelConfig(ch); e == nil {
				if !canManage(r, existing.CreatedBy) {
					return fmt.Errorf("%s already runs agent %s — ask its owner or an admin to change it", s.slackChannel(r.Context(), ch), existing.AgentName)
				}
				owner = existing.CreatedBy // replacing keeps the original owner
				if owner == "" {
					owner = principal(r)
				}
				if e := tx.DeleteChannelConfig(ch); e != nil {
					return e
				}
			}
			if e := tx.SetChannelConfig(store.ChannelConfig{Channel: ch, AgentNamespace: "claw-agents", AgentName: agent,
				MentionRequired: form["respond"] != "all", ThreadOnly: form["reply"] != "channel", CreatedBy: owner}); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "channel.configured", Actor: actor,
				Detail: map[string]any{"channel": ch, "agent": agent}})
		})
		if err != nil {
			fail(err)
			return
		}
		redirectNotice(w, r, "/ui/workflows", "Agent "+agent+" now answers in "+s.slackChannel(r.Context(), ch)+". Make sure the bot is invited there.")
	case "queue":
		if s.Streams == nil {
			fail(errors.New("this controller runs without the Streams dispatcher"))
			return
		}
		baseURL, err := streamsBaseFor(r, form["baseUrl"])
		if err != nil {
			fail(err)
			return
		}
		if strings.TrimSpace(r.PostForm.Get("secret")) == "" && !s.mayActAsAgent(r, agent) {
			fail(errActAsAgent)
			return
		}
		in := streams.BindingInput{Name: form["name"], BaseURL: baseURL, StreamID: form["streamId"],
			ClientID: form["clientId"], Secret: r.PostForm.Get("secret"),
			AgentNamespace: "claw-agents", AgentName: agent, Instructions: r.PostForm.Get("instructions"),
			MaxConcurrency: atoiOr(form["maxConcurrency"], 0), MaxAttempts: atoiOr(form["maxAttempts"], 0),
			PollSeconds: atoiOr(form["pollSeconds"], 0), TimeoutMinutes: atoiOr(form["timeoutMinutes"], 0),
			CreatedBy: owner}
		b, err := s.Streams.CreateBinding(r.Context(), in, actor)
		if err != nil {
			fail(err)
			return
		}
		redirectNotice(w, r, "/ui/workflows", "Connected to “"+b.StreamName+"”. Items will start within a few seconds.")
	case "webhook":
		cb := form["callbackUrl"]
		if u, err := url.Parse(cb); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			fail(errors.New("the callback URL must be an http(s) URL"))
			return
		}
		if form["name"] == "" {
			fail(errors.New("give the webhook a name"))
			return
		}
		key, hash := connector.NewAPIKey()
		conn := store.Connector{ID: connector.NewConnectorID(), Name: form["name"], CallbackURL: cb, APIKeyHash: hash,
			SigningSecret: connector.NewSigningSecret(), AgentNamespace: "claw-agents", AgentName: agent, CreatedBy: owner}
		if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if e := tx.CreateConnector(conn); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "connector.created", Actor: actor,
				Detail: map[string]any{"connector": conn.ID, "name": conn.Name, "agent": "claw-agents/" + agent}})
		}); err != nil {
			fail(err)
			return
		}
		w.Header().Set("Cache-Control", "no-store") // the page carries a one-time credential
		s.renderWorkflowNew(w, r, http.StatusOK, workflowNewData{Kind: kind, Kinds: workflowKinds, Agents: s.agentNames(r),
			Created: &webhookCreated{Name: conn.Name, IngestPath: "/v1/connectors/" + conn.ID + "/messages",
				APIKey: key, SigningSecret: conn.SigningSecret, Agent: agent}})
	}
}

// streamsBaseFor picks the Streams origin for a console request: Streams cloud,
// unless an admin names a self-hosted one. Members can't aim the controller at
// arbitrary hosts (it calls the origin with the credential they paste).
func streamsBaseFor(r *http.Request, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.TrimRight(raw, "/") == streams.DefaultBaseURL {
		return streams.DefaultBaseURL, nil
	}
	if !isAdminReq(r) {
		return "", errors.New("only admins can connect to a self-hosted Streams")
	}
	return raw, nil
}

// errActAsAgent: a member tried to use the Streams connection as an agent
// they do not manage.
var errActAsAgent = errors.New("only an admin or the agent's creator can connect this agent to Streams without a credential")

// mayActAsAgent reports whether the requester may use the install's Streams
// connection as this agent. A pasted credential proves access by itself; the
// connection can act as ANY synced agent, so it is limited to people who
// manage that agent.
func (s *Server) mayActAsAgent(r *http.Request, agent string) bool {
	if isAdminReq(r) {
		return true
	}
	if s.Reader == nil {
		return false
	}
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: agent}, &a); err != nil {
		return false
	}
	return canManage(r, a.Annotations[annCreatedBy])
}

// uiStreamsLookup lists the streams a pasted agent credential can work, so the
// queue form offers a picker instead of asking for ids. JSON in the page's
// fetch; the credential is used for this one call and not stored.
func (s *Server) uiStreamsLookup(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	w.Header().Set("Cache-Control", "no-store")
	if s.Streams == nil {
		writeErr(w, http.StatusServiceUnavailable, "this controller runs without the Streams dispatcher")
		return
	}
	base, err := streamsBaseFor(r, r.PostForm.Get("baseUrl"))
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	var all []streams.Stream
	if strings.TrimSpace(r.PostForm.Get("secret")) == "" && s.runtime() != nil && s.runtime().Connected(r.Context()) {
		// No pasted credential: list what the chosen agent can work through
		// the install's Streams connection.
		agent := strings.TrimSpace(r.PostForm.Get("agent"))
		if agent == "" || !s.agentExists(r, agentsNS, agent) {
			writeErr(w, http.StatusBadRequest, "pick the agent first")
			return
		}
		if !s.mayActAsAgent(r, agent) {
			writeErr(w, http.StatusForbidden, errActAsAgent.Error())
			return
		}
		all, err = s.Streams.DiscoverStreamsForAgent(r.Context(), agentsNS, agent, "")
	} else {
		all, err = s.Streams.DiscoverStreams(r.Context(), base, r.PostForm.Get("clientId"), r.PostForm.Get("secret"))
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	type row struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description,omitempty"`
	}
	out := make([]row, 0, len(all))
	for _, st := range all {
		out = append(out, row{st.ID, st.Name, st.Description})
	}
	writeJSON(w, http.StatusOK, map[string]any{"streams": out})
}

// uiToggleWorkflow pauses/resumes a schedule or queue (and lets an admin
// approve an agent-requested schedule).
func (s *Server) uiToggleWorkflow(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	kind, id, enabled := r.FormValue("kind"), r.FormValue("id"), r.FormValue("enabled") == "true"
	verb := map[bool]string{true: "Resumed", false: "Paused"}[enabled]
	switch kind {
	case "schedule":
		err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
			sc, e := tx.GetSchedule(id)
			if e != nil {
				return e
			}
			if !canManage(r, sc.CreatedBy) {
				return errNotYours
			}
			sc.Enabled = enabled
			if e := tx.SetSchedule(sc); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "schedule." + map[bool]string{true: "enabled", false: "disabled"}[enabled],
				Actor: streamsActor(r), Detail: map[string]any{"schedule": id, "agent": sc.AgentName}})
		})
		finishMutation(w, r, err, verb+" the schedule.")
	case "queue":
		if !s.queueManageable(r, id) {
			finishMutation(w, r, errNotYours, "")
			return
		}
		finishMutation(w, r, s.Streams.SetEnabled(r.Context(), id, enabled, streamsActor(r)), verb+" the queue workflow.")
	default:
		finishMutation(w, r, errors.New("this workflow can't be paused — delete it instead"), "")
	}
}

// uiDeleteWorkflow deletes a workflow the caller may manage.
func (s *Server) uiDeleteWorkflow(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	kind, id, actor := r.FormValue("kind"), r.FormValue("id"), streamsActor(r)
	var err error
	switch kind {
	case "schedule":
		err = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			sc, e := tx.GetSchedule(id)
			if e != nil {
				return e
			}
			if !canManage(r, sc.CreatedBy) {
				return errNotYours
			}
			if e := tx.DeleteSchedule(id); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "schedule.deleted", Actor: actor,
				Detail: map[string]any{"schedule": id, "agent": sc.AgentName}})
		})
	case "slack":
		err = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			c, e := tx.GetChannelConfig(id)
			if e != nil {
				return e
			}
			if !canManage(r, c.CreatedBy) {
				return errNotYours
			}
			if e := tx.DeleteChannelConfig(id); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "channel.unconfigured", Actor: actor,
				Detail: map[string]any{"channel": id, "agent": c.AgentName}})
		})
	case "queue":
		if s.Streams == nil {
			err = errors.New("the Streams dispatcher is off")
		} else if !s.queueManageable(r, id) {
			err = errNotYours
		} else {
			err = s.Streams.DeleteBinding(r.Context(), id, actor)
		}
	case "webhook":
		err = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			c, e := tx.GetConnector(id)
			if e != nil {
				return e
			}
			if !canManage(r, c.CreatedBy) {
				return errNotYours
			}
			if e := tx.DeleteConnector(id); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "connector.deleted", Actor: actor,
				Detail: map[string]any{"connector": id, "name": c.Name}})
		})
	default:
		err = errors.New("unknown workflow kind")
	}
	finishMutation(w, r, err, "Deleted the workflow.")
}

var errNotYours = errors.New("only its creator or an admin can change this workflow")

// queueManageable reports whether the caller may change a queue binding.
func (s *Server) queueManageable(r *http.Request, id string) bool {
	var owner string
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		b, e := tx.GetStreamBinding(id)
		owner = b.CreatedBy
		return e
	})
	return err == nil && canManage(r, owner)
}

// finishMutation redirects back to the workflows list with a notice or error.
func finishMutation(w http.ResponseWriter, r *http.Request, err error, notice string) {
	back := "/ui/workflows"
	if strings.HasPrefix(r.FormValue("return"), "/ui/") {
		back = r.FormValue("return")
	}
	if err != nil {
		msg := err.Error()
		if errors.Is(err, store.ErrNotFound) {
			msg = "that workflow no longer exists"
		}
		http.Redirect(w, r, withQuery(back, "error", msg), http.StatusSeeOther)
		return
	}
	redirectNotice(w, r, back, notice)
}

func redirectNotice(w http.ResponseWriter, r *http.Request, path, notice string) {
	http.Redirect(w, r, withQuery(path, "notice", notice), http.StatusSeeOther)
}

// withQuery appends key=value to a path that may already carry a query.
func withQuery(path, key, value string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + key + "=" + url.QueryEscape(value)
}

// ---------------------------------------------------------------------------
// Helpers

// workflowChannelID accepts public (C…) and private (G…) Slack channel ids.
var workflowChannelID = regexp.MustCompile(`^[CG][A-Z0-9]{6,}$`)

// buildCron turns the friendly schedule fields into a 5-field cron (UTC).
func buildCron(f map[string]string) (string, error) {
	hm := func() (int, int, error) {
		t := f["time"]
		if t == "" {
			t = "09:00"
		}
		var h, m int
		if _, err := fmt.Sscanf(t, "%d:%d", &h, &m); err != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			return 0, 0, fmt.Errorf("the time must look like 09:30")
		}
		return h, m, nil
	}
	var expr string
	switch f["freq"] {
	case "hourly":
		m := atoiOr(f["minute"], 0)
		if m < 0 || m > 59 {
			return "", errors.New("minutes past the hour must be 0–59")
		}
		expr = fmt.Sprintf("%d * * * *", m)
	case "daily", "weekdays", "weekly":
		h, m, err := hm()
		if err != nil {
			return "", err
		}
		dow := "*"
		if f["freq"] == "weekdays" {
			dow = "1-5"
		} else if f["freq"] == "weekly" {
			d := atoiOr(f["weekday"], 1)
			if d < 0 || d > 6 {
				return "", errors.New("pick a day of the week")
			}
			dow = strconv.Itoa(d)
		}
		expr = fmt.Sprintf("%d %d * * %s", m, h, dow)
	case "custom":
		expr = strings.Join(strings.Fields(f["cron"]), " ")
	default:
		return "", errors.New("choose how often it should run")
	}
	if _, err := cron.ParseStandard(expr); err != nil {
		return "", fmt.Errorf("that schedule isn't valid cron: %v", err)
	}
	return expr, nil
}

var weekdayNames = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// humanCron describes common cron shapes in words (falls back to the raw
// expression). Times are UTC, which the scheduler uses.
func humanCron(expr string) string {
	f := strings.Fields(expr)
	if len(f) != 5 {
		return "Cron " + expr
	}
	min, hour, dom, mon, dow := f[0], f[1], f[2], f[3], f[4]
	mi, errM := strconv.Atoi(min)
	hi, errH := strconv.Atoi(hour)
	at := fmt.Sprintf("%02d:%02d UTC", hi, mi)
	switch {
	case dom != "*" || mon != "*":
	case strings.HasPrefix(min, "*/") && hour == "*" && dow == "*":
		return "Every " + strings.TrimPrefix(min, "*/") + " minutes"
	case errM == nil && hour == "*" && dow == "*":
		return fmt.Sprintf("Every hour at :%02d", mi)
	case errM == nil && errH == nil && dow == "*":
		return "Every day at " + at
	case errM == nil && errH == nil && dow == "1-5":
		return "Weekdays at " + at
	case errM == nil && errH == nil:
		if d, err := strconv.Atoi(dow); err == nil && d >= 0 && d <= 7 {
			return "Every " + weekdayNames[d%7] + " at " + at
		}
	}
	return "Cron " + expr + " (UTC)"
}

// firstLine returns the first non-empty line of s, cut to n runes.
func firstLine(s string, n int) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if r := []rune(l); len(r) > n {
				return string(r[:n-1]) + "…"
			}
			return l
		}
	}
	return ""
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

// isDMRun reports whether a run came from a Slack direct message — private to
// the person who sent it, so members don't see other people's DMs.
func isDMRun(source string) bool {
	var m struct {
		DM bool `json:"dm"`
	}
	return json.Unmarshal([]byte(source), &m) == nil && m.DM
}
