package apihttp

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// dashHomeScan bounds the home page's run scan: stats cover the last 24h but
// never read more than this many rows.
const dashHomeScan = 500

// recentRun is one row of a runs table.
type recentRun struct {
	ID, Agent, Phase, Source, Input, CreatedAt, Conv string
	Leak                                             bool // a secret was removed from its output
}

// runVisible reports whether the viewer may see a run: members don't see
// other people's Slack DMs (we can't map Slack users to console users, so
// members see no DMs at all).
func runVisible(r *http.Request, run store.Run) bool {
	return isAdminReq(r) || !isDMRun(run.Source)
}

// recentRuns returns up to n of the newest visible runs matching keep.
func (s *Server) recentRuns(r *http.Request, n int, keep func(store.Run) bool) []recentRun {
	var runs []store.Run
	leaked := map[string]bool{}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		runs, _ = tx.ListRuns(dashHomeScan)
		leaked = leakedRuns(tx)
		return nil
	})
	var out []recentRun
	for _, run := range runs {
		if len(out) == n {
			break
		}
		if !runVisible(r, run) || (keep != nil && !keep(run)) {
			continue
		}
		conv := run.SessionID
		if conv == "" {
			conv = run.ID
		}
		out = append(out, recentRun{ID: run.ID, Agent: run.AgentName, Phase: run.Phase, CreatedAt: run.CreatedAt, Leak: leaked[run.ID],
			Source: s.runSourceLabel(r.Context(), run.Source),
			Input:  s.resolveMentions(r.Context(), jsonField(run.Input, "text")), Conv: conv})
	}
	return out
}

// runsTableTmpl is the shared runs table; append it to a page body and call
// {{template "runs" <[]recentRun>}}.
const runsTableTmpl = `{{define "runs"}}{{if .}}<div class=table-wrap><table>
<thead><tr><th>When</th><th>Agent</th><th>From</th><th>Request</th><th>Status</th><th></th></tr></thead>
<tbody>{{range .}}<tr>
<td class=nowrap>{{template "ts" .CreatedAt}}</td>
<td class=nowrap><code>{{.Agent}}</code></td>
<td class="nowrap muted">{{if .Source}}{{.Source}}{{else}}<span class=faint>—</span>{{end}}</td>
<td><span class="snip snip-wide">{{if .Input}}{{.Input}}{{else}}<span class=faint>(no text)</span>{{end}}</span></td>
<td class=nowrap>{{template "pill" .Phase}}{{if .Leak}} {{template "leak"}}{{end}}</td>
<td class=actions><a class="btn btn-ghost btn-xs" href="/ui/conversations#c-{{.Conv}}">View</a></td>
</tr>{{end}}</tbody></table></div>
{{else}}<div class=empty-state>{{icon "chat"}}<div class=empty-state-title>No runs yet</div>
<div>Runs show up here when someone messages an agent in Slack or a workflow fires.</div></div>{{end}}{{end}}`

type homeAgent struct {
	Name, Title, Initial, Summary string
}

type homeData struct {
	Name                             string
	Runs24h, Succeeded24h, Failed24h int
	RunsCapped                       bool
	SuccessRate                      string
	Running, Queued, Blocked         int
	Requests, Secrets                int
	Leaks                            int // outputs with a secret removed, last 24h (admins)
	AgentCount, WorkflowCount        int
	Mine                             bool // the lists below are the viewer's own
	Agents                           []homeAgent
	Workflows                        []workflowRow
	Recent                           []recentRun
	Onboarding                       bool
}

// dashboardHome is the landing page for everyone: a getting-started strip on
// an empty install, 24h activity, the viewer's agents and workflows, recent
// runs, and (admins) what needs a decision.
func (s *Server) dashboardHome(w http.ResponseWriter, r *http.Request) {
	admin := isAdminReq(r)
	d := homeData{Name: greetingName(r)}
	var runs []store.Run
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		runs, _ = tx.ListRuns(dashHomeScan)
		for _, ph := range []string{"Running", "Waking"} {
			if rs, e := tx.ListRunsByPhase(ph, dashHomeScan); e == nil {
				d.Running += len(rs)
			}
		}
		if rs, e := tx.ListRunsByPhase("Pending", dashHomeScan); e == nil {
			d.Queued = len(rs)
		}
		if admin {
			if rs, e := tx.ListRunsByPhase("Blocked", dashHomeScan); e == nil {
				d.Blocked = len(rs)
			}
			if rq, e := tx.ListSecretRequests("Pending"); e == nil {
				d.Requests = len(rq)
			}
			if ss, e := tx.ListSecrets(); e == nil {
				d.Secrets = len(ss)
			}
			d.Leaks = recentLeaks(tx)
		}
		return nil
	})
	cutoff := time.Now().Add(-24 * time.Hour)
	for _, run := range runs {
		if !runVisible(r, run) {
			continue
		}
		if t, ok := parseStamp(run.CreatedAt); ok && t.After(cutoff) {
			d.Runs24h++
			switch run.Phase {
			case "Succeeded":
				d.Succeeded24h++
			case "Failed":
				d.Failed24h++
			}
		}
	}
	d.RunsCapped = len(runs) == dashHomeScan
	if done := d.Succeeded24h + d.Failed24h; done > 0 {
		d.SuccessRate = fmt.Sprintf("%d%%", (d.Succeeded24h*100+done/2)/done)
	}

	// Agents + workflows: the viewer's own when they have any, else everyone's.
	me := principal(r)
	var list clawv1alpha1.AgentList
	if s.Reader != nil {
		_ = s.Reader.List(r.Context(), &list, client.InNamespace(agentsNS))
	}
	d.AgentCount = len(list.Items)
	var mineA, allA []homeAgent
	for i := range list.Items {
		a := &list.Items[i]
		h := homeAgent{Name: a.Name, Title: agentTitle(a), Summary: firstLine(s.agentInstructions(r, a), 120)}
		for _, ch := range h.Title {
			h.Initial = strings.ToUpper(string(ch))
			break
		}
		allA = append(allA, h)
		if me != "" && a.Annotations[annCreatedBy] == me {
			mineA = append(mineA, h)
		}
	}
	wfs := s.listWorkflows(r)
	d.WorkflowCount = len(wfs)
	var mineW []workflowRow
	for _, w := range wfs {
		if w.Owner == "you" {
			mineW = append(mineW, w)
		}
	}
	if len(mineA) > 0 || len(mineW) > 0 {
		d.Mine, d.Agents, d.Workflows = true, mineA, mineW
	} else {
		d.Agents, d.Workflows = allA, wfs
	}
	if len(d.Agents) > 6 {
		d.Agents = d.Agents[:6]
	}
	if len(d.Workflows) > 6 {
		d.Workflows = d.Workflows[:6]
	}
	d.Onboarding = d.AgentCount == 0 || d.WorkflowCount == 0
	d.Recent = s.recentRuns(r, 10, nil)
	s.renderDash(w, r, "dashboard", "Home", homeBody+runsTableTmpl, d)
}

// greetingName is a short name for the welcome line.
func greetingName(r *http.Request) string {
	id, ok := adminauth.IdentityFrom(r.Context())
	if !ok || id == nil {
		return ""
	}
	n := id.Subject
	if id.Email != "" {
		n = id.Email
	}
	if i := strings.IndexByte(n, '@'); i > 0 {
		n = n[:i]
	}
	if strings.HasPrefix(n, "sub:") || len(n) > 32 {
		return ""
	}
	return n
}

const homeBody = `<p class=lede>{{if .D.Name}}Welcome back, {{.D.Name}}. {{end}}Build agents, connect them to where work happens, and see what they did.</p>
{{if .D.Requests}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body>
<div class=callout-title>{{plural .D.Requests "access request"}} waiting for a decision</div>
<div class=muted>{{if .D.Blocked}}{{plural .D.Blocked "run"}} blocked until approved or denied.{{else}}Agents asked for secrets they don't have yet.{{end}}</div></div>
<a class="btn btn-sm actions" href=/ui/requests>Review</a></div>{{end}}
{{if .D.Leaks}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body>
<div class=callout-title>{{plural .D.Leaks "secret"}} blocked in the last 24 hours</div>
<div class=muted>An agent tried to send a secret in a reply, a document or a result. It was removed before delivery — check why the agent had it in its output.</div></div>
<a class="btn btn-sm actions" href="/ui/audit?show=blocked">Review</a></div>{{end}}

{{if .D.Onboarding}}<ol class=steps>
<li class="step{{if .D.AgentCount}} is-done{{end}}"><span class=step-n>{{if .D.AgentCount}}{{icon "check"}}{{else}}1{{end}}</span>
<div><div class=step-title>Create an agent</div><div class="small muted">Describe a job and pick a toolbox.</div>
{{if not .D.AgentCount}}<a class="btn btn-sm" href="/ui/agents/new">New agent</a>{{end}}</div></li>
<li class="step{{if .D.WorkflowCount}} is-done{{end}}"><span class=step-n>{{if .D.WorkflowCount}}{{icon "check"}}{{else}}2{{end}}</span>
<div><div class=step-title>Add a workflow</div><div class="small muted">Run it on a schedule, in Slack, from a queue or your app.</div>
{{if and .D.AgentCount (not .D.WorkflowCount)}}<a class="btn btn-sm" href="/ui/workflows/new">New workflow</a>{{end}}</div></li>
<li class=step><span class=step-n>3</span>
<div><div class=step-title>Watch it work</div><div class="small muted">Every run lands in Activity with the full conversation.</div></div></li>
</ol>{{end}}

<div class=stats>
<a class=stat href=/ui/conversations><div class=stat-label>{{icon "activity"}}Runs · 24h</div>
<div class=stat-value>{{.D.Runs24h}}{{if .D.RunsCapped}}+{{end}}</div>
<div class=stat-meta>{{.D.Succeeded24h}} succeeded · {{.D.Failed24h}} failed</div></a>
<a class="stat{{if .D.Running}} is-info{{end}}" href=/ui/conversations><div class=stat-label>{{icon "clock"}}Running now</div>
<div class=stat-value>{{.D.Running}}</div><div class=stat-meta>{{.D.Queued}} queued</div></a>
<a class="stat{{if .D.Failed24h}} is-bad{{end}}" href=/ui/conversations><div class=stat-label>{{icon "alert"}}Failed · 24h</div>
<div class=stat-value>{{.D.Failed24h}}</div>
<div class=stat-meta>{{if .D.SuccessRate}}{{.D.SuccessRate}} success rate{{else}}no finished runs{{end}}</div></a>
<a class=stat href=/ui/agents><div class=stat-label>{{icon "bot"}}Agents</div>
<div class=stat-value>{{.D.AgentCount}}</div><div class=stat-meta>sandboxed, on demand</div></a>
<a class=stat href=/ui/workflows><div class=stat-label>{{icon "zap"}}Workflows</div>
<div class=stat-value>{{.D.WorkflowCount}}</div><div class=stat-meta>schedules, Slack, queues, webhooks</div></a>
{{if .IsAdmin}}<a class="stat{{if .D.Requests}} is-warn{{end}}" href=/ui/requests><div class=stat-label>{{icon "inbox"}}Awaiting approval</div>
<div class=stat-value>{{.D.Requests}}</div><div class=stat-meta>{{plural .D.Secrets "secret"}} stored</div></a>{{end}}
</div>

<div class=grid-2>
<section class="panel home-list"><div class=panel-head><h3>{{if .D.Mine}}Your agents{{else}}Agents{{end}}</h3><a class="btn btn-ghost btn-xs" href="/ui/agents/new">{{icon "plus"}}New</a></div>
{{range .D.Agents}}<a class=home-row href="/ui/agents/edit?name={{.Name}}"><span class=agent-avatar aria-hidden=true>{{.Initial}}</span>
<span class="cell-stack grow"><span class=home-row-title>{{.Title}}</span><span class="cell-sub snip snip-wide">{{.Summary}}</span></span></a>
{{else}}<p class="muted small">No agents yet. <a href="/ui/agents/new">Create one</a> — it takes a minute.</p>{{end}}
{{if .D.Agents}}<a class="small home-more" href=/ui/agents>All agents {{icon "arrow"}}</a>{{end}}
</section>
<section class="panel home-list"><div class=panel-head><h3>{{if .D.Mine}}Your workflows{{else}}Workflows{{end}}</h3><a class="btn btn-ghost btn-xs" href="/ui/workflows/new">{{icon "plus"}}New</a></div>
{{range .D.Workflows}}<a class=home-row href="/ui/workflows#wf-{{.Kind}}-{{.ID}}"><span class=wf-icon data-kind="{{.Kind}}">{{icon .Icon}}</span>
<span class="cell-stack grow"><span class=home-row-title>{{.Title}}</span><span class=cell-sub>{{.When}} → <code>{{.Agent}}</code></span></span>
<span class=pill data-state="{{.Status}}">{{.StatusLabel}}</span></a>
{{else}}<p class="muted small">Nothing is automated yet. <a href="/ui/workflows/new">Add a workflow</a> to run an agent on a schedule, in Slack, from a queue or your app.</p>{{end}}
{{if .D.Workflows}}<a class="small home-more" href=/ui/workflows>All workflows {{icon "arrow"}}</a>{{end}}
</section>
</div>

<div class=section-head><h2>Recent runs</h2><a class="btn btn-ghost btn-sm" href=/ui/conversations>All activity {{icon "arrow"}}</a></div>
{{template "runs" .D.Recent}}`
