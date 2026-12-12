package apihttp

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
)

// Agent builder (DESIGN.md §26). Anyone signed in can create an agent from the
// building blocks admins curate — a registered base image ("toolbox") and the
// SHARED secrets it may *ask* for (each grant still needs a granter's approval).
// Changing or deleting an agent needs its creator or an admin, because an
// agent's instructions decide what it does with any secrets it holds.
//
// An agent can also hold PRIVATE secrets (DESIGN.md §29, agentsecrets.go):
// its creator's alone to set, outside the shared catalog, and locked whenever
// anyone else changes the agent.

const agentsNS = "claw-agents"

// agentNameRE is a DNS-1123 label, kept short because Job/pod names embed it.
var agentNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$`)

// secretMountDir is where a requested secret is materialized in the pod.
const secretMountDir = "/var/run/claw/secrets/"

type agentCard struct {
	Name, Title, Initial, Summary, Toolbox, Phase, Owner string
	Workflows, Secrets, Private                          int
	CanManage, Disabled                                  bool
}

func (s *Server) agentsPage(w http.ResponseWriter, r *http.Request) {
	var list clawv1alpha1.AgentList
	_ = s.Reader.List(r.Context(), &list, client.InNamespace(agentsNS))
	wfs := s.listWorkflows(r)
	private := map[string]int{}
	if s.AgentSecrets != nil {
		private = s.AgentSecrets.Holders(r.Context(), agentsNS)
	}
	var cards []agentCard
	for _, a := range list.Items {
		owner := a.Annotations[annCreatedBy]
		c := agentCard{Name: a.Name, Title: agentTitle(&a), Summary: firstLine(s.agentInstructions(r, &a), 220),
			Toolbox: a.Spec.BaseImageRef, Phase: a.Status.Phase, Owner: ownerLabel(r, owner),
			Workflows: len(workflowsFor(wfs, a.Name)), Secrets: len(a.Spec.Secrets), Private: private[a.Name],
			CanManage: canManage(r, owner), Disabled: a.IsDisabled()}
		if c.Toolbox == "" && a.Spec.Image != "" {
			c.Toolbox = "custom image"
		}
		for _, ch := range c.Title {
			c.Initial = strings.ToUpper(string(ch))
			break
		}
		cards = append(cards, c)
	}
	// Enabled before disabled; the viewer's own agents first; then by name.
	sort.SliceStable(cards, func(i, j int) bool {
		if cards[i].Disabled != cards[j].Disabled {
			return !cards[i].Disabled
		}
		if (cards[i].Owner == "you") != (cards[j].Owner == "you") {
			return cards[i].Owner == "you"
		}
		return cards[i].Name < cards[j].Name
	})
	q := r.URL.Query()
	s.renderDash(w, r, "agents", "Agents", agentsBody, map[string]any{
		"Agents": cards, "Notice": q.Get("notice"), "Error": q.Get("error")})
}

const agentsBody = `{{define "actions"}}<div class=page-actions><a class="btn btn-sm" href="/ui/agents/new">{{icon "plus"}}New agent</a></div>{{end}}
<p class=lede>An agent is a job description plus a toolbox. Each request runs in its own sandboxed pod; connect an agent to a schedule, a Slack channel, a queue or your app with a workflow.</p>
{{if .D.Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body>{{.D.Error}}</div></div>{{end}}
{{if .D.Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.D.Notice}}</div></div>{{end}}
{{if .D.Agents}}<div class=card-grid>
{{range .D.Agents}}<article class="panel agent-card{{if .Disabled}} is-disabled{{end}}">
<div class=agent-card-head><span class=agent-avatar aria-hidden=true>{{.Initial}}</span>
<div class="cell-stack grow"><a class=agent-card-title href="/ui/agents/edit?name={{.Name}}">{{.Title}}</a><span class="cell-sub mono">{{.Name}}</span></div>
{{if .Disabled}}{{template "pill" "disabled"}}{{else if .Phase}}{{template "pill" .Phase}}{{end}}</div>
<p class="agent-card-desc clamp-3">{{if .Summary}}{{.Summary}}{{else}}<span class=faint>No instructions yet.</span>{{end}}</p>
<div class=agent-card-meta>{{if .Toolbox}}<span class=badge>{{icon "layers"}}{{.Toolbox}}</span>{{end}}
<span class="badge{{if .Workflows}} badge-accent{{end}}">{{icon "zap"}}{{plural .Workflows "workflow"}}</span>
{{if .Secrets}}<span class=badge>{{icon "key"}}{{plural .Secrets "shared secret"}}</span>{{end}}
{{if .Private}}<span class=badge title="Only this agent can use it; only its creator's workflows can run it">{{icon "lock"}}{{plural .Private "private secret"}}</span>{{end}}</div>
<div class=agent-card-foot><span class="small muted">{{if .Owner}}by {{.Owner}}{{else}}managed by admins{{end}}</span>
<div class=cell-actions>{{if or (not .Private) (eq .Owner "you")}}<a class="btn btn-ghost btn-xs" href="/ui/workflows/new?agent={{.Name}}">{{icon "zap"}}Add workflow</a>{{end}}
<a class="btn btn-secondary btn-xs" href="/ui/agents/edit?name={{.Name}}">{{if .CanManage}}Edit{{else}}View{{end}}</a></div></div>
</article>{{end}}</div>
{{else}}<div class=empty-state>{{icon "bot"}}<div class=empty-state-title>No agents yet</div>
<p>Describe a job, pick a toolbox, and kube-claw runs it in a sandbox whenever it's needed.</p>
<p><a class="btn btn-sm" href="/ui/agents/new">{{icon "plus"}}Create your first agent</a></p></div>{{end}}`

// agentForm is the builder's state (new, edit, or a failed submit).
type agentForm struct {
	Edit        bool
	Name        string
	DisplayName string
	Prompt      string
	Toolbox     string
	CustomImage string // spec.image of a CLI-made agent with no toolbox
	Secrets     map[string]bool
	IdleTimeout string
	// Adopt is the Streams externalId this new agent is being built to adopt
	// (admin-only; DESIGN.md §30.4).
	Adopt string
}

type agentFormData struct {
	Form      agentForm
	Images    []store.BaseImage
	SecretsAv []store.Secret
	Error     string
	Notice    string
	CanManage bool
	Owner     string
	Workflows []workflowRow
	Runs      []recentRun
	Phase     string
	Disabled  bool
	IsDefault bool // Slack's fallback agent — can't be disabled
	HasCoding bool // the "coding" toolbox is registered: offer the code-host guide

	// Private secrets (DESIGN.md §29). Private is filled for the agent's
	// creator only; everyone else gets the count and nothing more.
	PrivateOn    bool
	IsOwner      bool
	Private      []privateSecretView
	PrivateCount int
	PrivateLock  string // why delivery is withheld ("" = it isn't)
}

func (s *Server) agentNewPage(w http.ResponseWriter, r *http.Request) {
	d := s.agentFormBase(r)
	d.CanManage = true
	d.Form = agentForm{IdleTimeout: "15m", Secrets: map[string]bool{}}
	if len(d.Images) == 1 {
		d.Form.Toolbox = d.Images[0].Name
	}
	s.adoptPrefill(r, &d.Form)
	s.renderAgentForm(w, r, http.StatusOK, d)
}

func (s *Server) agentEditPage(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	var a clawv1alpha1.Agent
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: name}, &a); err != nil {
		redirectError(w, r, "/ui/agents", "agent "+name+" was not found")
		return
	}
	d := s.agentFormBase(r)
	owner := a.Annotations[annCreatedBy]
	d.CanManage, d.Owner, d.Phase = canManage(r, owner), ownerLabel(r, owner), a.Status.Phase
	d.Disabled, d.IsDefault = a.IsDisabled(), s.DefaultAgent != "" && a.Name == s.DefaultAgent
	d.Form = agentForm{Edit: true, Name: a.Name, DisplayName: a.Spec.DisplayName, Prompt: s.agentInstructions(r, &a),
		Toolbox: a.Spec.BaseImageRef, IdleTimeout: a.Spec.Runtime.IdleTimeout, Secrets: map[string]bool{}}
	if a.Spec.BaseImageRef == "" {
		d.Form.CustomImage = a.Spec.Image
	}
	for _, sr := range a.Spec.Secrets {
		d.Form.Secrets[sr.Name] = true
	}
	d.Workflows = workflowsFor(s.listWorkflows(r), a.Name)
	d.Runs = s.recentRuns(r, 8, func(run store.Run) bool { return run.AgentName == a.Name })
	s.privateSecretState(r, &a, &d)
	s.renderAgentForm(w, r, http.StatusOK, d)
}

// agentFormBase loads the building blocks the builder offers.
func (s *Server) agentFormBase(r *http.Request) agentFormData {
	var d agentFormData
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		d.Images, _ = tx.ListBaseImages()
		d.SecretsAv, _ = tx.ListSecrets()
		return nil
	})
	d.HasCoding = hasImage(d.Images, "coding")
	d.Error, d.Notice = r.URL.Query().Get("error"), r.URL.Query().Get("notice")
	return d
}

func (s *Server) renderAgentForm(w http.ResponseWriter, r *http.Request, code int, d agentFormData) {
	title := "New agent"
	if d.Form.Edit {
		title = d.Form.Name
		if d.Form.DisplayName != "" {
			title = d.Form.DisplayName
		}
	}
	if code != http.StatusOK {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
	}
	s.renderDash(w, r, "agents", title, agentFormBody+runsTableTmpl, d)
}

const agentFormBody = `{{define "actions"}}{{if and .D.Form.Edit (or .D.IsOwner (not .D.PrivateCount))}}<div class=page-actions><a class="btn btn-secondary btn-sm" href="/ui/workflows/new?agent={{.D.Form.Name}}">{{icon "zap"}}Add workflow</a></div>{{end}}{{end}}{{with .D}}
<p class=lede>{{if .Form.Edit}}<code>{{.Form.Name}}</code>{{if .Disabled}} · {{template "pill" "disabled"}}{{else if .Phase}} · {{template "pill" .Phase}}{{end}}{{if .Owner}} · created by {{.Owner}}{{end}}{{else}}Describe the job, pick a toolbox, and you're done. You can connect it to Slack, a schedule, a queue or your app afterwards.{{end}}</p>
{{if .Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.Error}}</div></div>{{end}}
{{if .Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.Notice}}</div></div>{{end}}
{{if .Disabled}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>This agent is disabled</div>It takes no new runs: Slack won't route to it, and its workflows don't start it. Its settings, workflows and history are kept{{if .CanManage}} — <a href="#availability">enable it</a> to bring it back{{end}}.</div></div>{{end}}
{{if and .Form.Edit (not .CanManage)}}<div class="callout callout-info">{{icon "info"}}<div class=callout-body>Only {{if .Owner}}{{.Owner}}{{else}}an admin{{end}} or an admin can change this agent.{{if .PrivateCount}} It holds a private secret, so only its creator can connect it to workflows.{{else}} You can still use it in your own workflows.{{end}}</div></div>{{end}}
{{if and .PrivateCount .PrivateLock}}<div class="callout callout-warn">{{icon "lock"}}<div class=callout-body><div class=callout-title>Private {{if eq .PrivateCount 1}}secret{{else}}secrets{{end}} locked</div>This agent isn't being given its private {{if eq .PrivateCount 1}}secret{{else}}secrets{{end}} because {{.PrivateLock}}. Its runs wait until {{if .IsOwner}}you review the instructions, toolbox and settings below and press <b>Save changes</b>{{else}}{{.Owner}} reviews and saves it{{end}}.</div></div>
{{else if and .PrivateCount .CanManage (not .IsOwner)}}<div class="callout callout-warn">{{icon "lock"}}<div class=callout-body><div class=callout-title>This agent holds {{plural .PrivateCount "private secret"}}</div>Only {{.Owner}} can use or change {{if eq .PrivateCount 1}}it{{else}}them{{end}}. If you save a change here, the agent stops receiving {{if eq .PrivateCount 1}}it{{else}}them{{end}} — and its runs wait — until {{.Owner}} reviews your change.</div></div>{{end}}
{{if not .Images}}<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>No toolboxes yet</div>An admin needs to register a base image (on the Images page) before agents can be created.</div></div>{{end}}
<form method=post action="{{if .Form.Edit}}/ui/agents/update{{else}}/ui/agents/create{{end}}" class="panel panel-narrow form agent-form">{{if .Form.Adopt}}<input type=hidden name=adopt value="{{.Form.Adopt}}">
<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>This agent will run the Streams agent <code>{{.Form.Adopt}}</code>. Its name and description stay managed in Streams.</div></div>{{end}}
<fieldset class="bare"{{if not .CanManage}} disabled{{end}}>
<div class=form-grid>
<div class=field><label for=ag-display>Display name</label><input id=ag-display name=displayName value="{{.Form.DisplayName}}" placeholder="GCP cost helper" maxlength=80></div>
<div class=field><label for=ag-name>Handle</label>{{if .Form.Edit}}<input id=ag-name value="{{.Form.Name}}" class=mono disabled><input type=hidden name=name value="{{.Form.Name}}">{{else}}<input id=ag-name name=name required class=mono value="{{.Form.Name}}" placeholder="gcp-cost" pattern="[a-z0-9]([-a-z0-9]*[a-z0-9])?" maxlength=40>{{end}}
<div class=help>Lowercase letters, numbers and dashes. Used in Slack and the CLI.</div></div>
</div>
<div class=field><label for=ag-prompt>What should it do?</label>
<textarea id=ag-prompt name=prompt required class=tall placeholder="You help the platform team understand GCP spend. Use gcloud and bq to answer questions about billing by project, service and label. Show numbers in a small table, call out anything unusual, and never change resources.">{{.Form.Prompt}}</textarea>
<div class=help>Write it like a job description: what it's for, how to work, what to avoid. kube-claw also uses this to send Slack requests to the right agent.</div></div>

<div class=field><span class=label>Toolbox</span>
<div class=choice-list>
{{range .Images}}<label class=choice><input type=radio name=toolbox value="{{.Name}}"{{if eq .Name $.D.Form.Toolbox}} checked{{end}} required>
<span class=choice-body><span class=choice-title>{{.Name}}</span><span class="small muted">{{if .Description}}{{.Description}}{{else}}<span class=faint>no description</span>{{end}}</span></span></label>{{end}}
{{if .Form.CustomImage}}<label class=choice><input type=radio name=toolbox value=""{{if not .Form.Toolbox}} checked{{end}}>
<span class=choice-body><span class=choice-title>Keep its custom image</span><span class="small muted mono">{{.Form.CustomImage}}</span></span></label>{{end}}
</div>
<div class=help>The container the agent works in — which CLIs and runtimes it has. Admins manage this list.</div></div>
{{if .HasCoding}}<div class="callout callout-info" data-show-when="toolbox=coding">{{icon "info"}}<div class=callout-body>This toolbox reads and pushes code with a GitLab or GitHub token. <a href=/ui/code-hosts>Set one up securely</a> before its first task.</div></div>{{end}}

<div class=field><span class=label>Shared secrets it may ask for</span>
{{if .SecretsAv}}<div class=check-list>{{range .SecretsAv}}<label class=check><input type=checkbox name=secrets value="{{.Name}}"{{if index $.D.Form.Secrets .Name}} checked{{end}}>
<span><code>{{.Name}}</code>{{if .Description}} <span class="small muted">— {{.Description}}</span>{{end}}</span></label>{{end}}</div>
<div class=help>These come from the install's shared list, which every agent can see. The agent can request the ones you tick while it works; every grant still needs approval from the secret's approvers.{{if .Form.Edit}} A secret meant for this agent alone goes under <a href="#private-secrets">Private secrets</a> instead.{{else}} A secret meant for this agent alone is a private secret — add it on the agent's page once it's created.{{end}}</div>
{{else}}<div class="help">No shared secrets are registered yet.</div>{{end}}</div>

<details class=disclosure><summary>Advanced</summary><div class="disclosure-body form-grid">
<div class=field><label for=ag-idle>Keep warm after a reply</label><select id=ag-idle name=idleTimeout>
{{$i := .Form.IdleTimeout}}<option value="5m"{{if eq $i "5m"}} selected{{end}}>5 minutes</option>
<option value="15m"{{if or (eq $i "15m") (eq $i "")}} selected{{end}}>15 minutes</option>
<option value="30m"{{if eq $i "30m"}} selected{{end}}>30 minutes</option>
<option value="1h"{{if eq $i "1h"}} selected{{end}}>1 hour</option></select>
<div class=help>How long the pod stays up for follow-up messages in the same thread.</div></div>
</div></details>
</fieldset>
{{if .CanManage}}<div class=form-actions><button>{{if .Form.Edit}}Save changes{{else}}Create agent{{end}}</button><a class="btn btn-ghost" href="/ui/agents">Cancel</a></div>{{end}}
</form>

{{if and .Form.Edit .PrivateOn (or .IsOwner .PrivateCount)}}
<div class=section-head id=private-secrets><h2>Private secrets</h2></div>
{{if .IsOwner}}
<p class="small muted">A private secret belongs to this agent alone. It is not in the shared secrets list, no other agent can ask for it, and nobody — admins included — can view, grant or copy it. Only you can set or remove it.</p>
{{if .Private}}<div class=table-wrap><table><thead><tr><th>Name</th><th>What it's for</th><th>In the agent's container</th><th>Updated</th><th></th></tr></thead><tbody>
{{range .Private}}<tr><td class=nowrap><code>{{.Name}}</code></td><td class=muted>{{if .Description}}{{.Description}}{{else}}<span class=faint>—</span>{{end}}</td>
<td><code>{{.Path}}</code></td><td class=nowrap>{{template "ts" .UpdatedAt}}</td>
<td class=actions><form method=post action=/ui/agents/secret/delete onsubmit="return confirm('Remove private secret {{.Name}}? The agent loses it from its next run and the value cannot be recovered.')">
<input type=hidden name=name value="{{$.D.Form.Name}}"><input type=hidden name=secretName value="{{.Name}}">
<button class="btn-danger btn-sm">Remove</button></form></td></tr>{{end}}
</tbody></table></div>{{end}}
<form method=post action=/ui/agents/secret class="panel panel-narrow form private-secret-form" autocomplete=off>
<input type=hidden name=name value="{{.Form.Name}}">
<div class=form-grid>
<div class=field><label for=ps-name>Name</label><input id=ps-name name=secretName required class=mono placeholder="billing-api-key" pattern="[A-Za-z0-9._-]+" maxlength=128>
<div class=help>Saving a name that already exists replaces its value.</div></div>
<div class=field><label for=ps-desc>What it's for <span class=faint>(optional)</span></label><input id=ps-desc name=description maxlength=300 placeholder="API key for the billing service; send it as a Bearer token">
<div class=help>The agent reads this, so say how to use it. Never put the value here.</div></div>
</div>
<div class=field><label for=ps-value>Value</label><textarea id=ps-value name=value required class=mono rows=4 spellcheck=false autocomplete=off placeholder="Paste the secret"></textarea>
<div class=help>Stored encrypted and never shown again — not to you either. The agent finds it as a file at <code>/var/run/claw/secrets/private/&lt;name&gt;</code>.</div></div>
<div class="callout callout-info">{{icon "info"}}<div class=callout-body>While it holds a private secret, this agent only runs from workflows <b>you</b> created — a schedule, a queue or a webhook. It can't answer in Slack and other people can't add it to their workflows, because whoever can talk to an agent can ask it for what it knows. If anyone else changes the agent, the secret locks until you review the change.</div></div>
<div class=form-actions><button>Save private secret</button></div>
</form>
{{else}}<p class="small muted">{{icon "lock"}} This agent holds {{plural .PrivateCount "private secret"}} set by {{if .Owner}}{{.Owner}}{{else}}its creator{{end}}. Only they can see or change {{if eq .PrivateCount 1}}it{{else}}them{{end}}, and the agent only runs from workflows they created.</p>{{end}}
{{end}}

{{if .Form.Edit}}
<div class=section-head><h2>Workflows</h2>{{if or .IsOwner (not .PrivateCount)}}<a class="btn btn-ghost btn-sm" href="/ui/workflows/new?agent={{.Form.Name}}">{{icon "plus"}}Add</a>{{end}}</div>
{{if .Workflows}}<div class=table-wrap><table><thead><tr><th>Workflow</th><th>When</th><th>Then</th><th>Status</th></tr></thead><tbody>
{{range .Workflows}}<tr><td><div class=cell-stack><span>{{.Title}}</span><span class=cell-sub>{{.KindLabel}}{{if .Owner}} · by {{.Owner}}{{end}}</span></div></td>
<td class=muted>{{.When}}</td><td class=muted>{{.Then}}</td><td class=nowrap><span class=pill data-state="{{.Status}}">{{.StatusLabel}}</span></td></tr>{{end}}
</tbody></table></div>{{else if .PrivateCount}}<p class="muted small">Not connected to anything yet, so it never runs — an agent with a private secret doesn't take Slack messages.{{if .IsOwner}} <a href="/ui/workflows/new?agent={{.Form.Name}}">Add a workflow</a>.{{end}}</p>
{{else}}<p class="muted small">Not connected to anything yet — it only runs when someone messages it in Slack. <a href="/ui/workflows/new?agent={{.Form.Name}}">Add a workflow</a>.</p>{{end}}

<div class=section-head><h2>Recent runs</h2></div>
{{template "runs" .Runs}}

{{if .CanManage}}<div class=section-head id=availability><h2>{{if .Disabled}}Enable{{else}}Disable{{end}}</h2></div>
<form method=post action=/ui/agents/enabled class="panel panel-narrow">
<input type=hidden name=name value="{{.Form.Name}}"><input type=hidden name=enabled value="{{if .Disabled}}true{{else}}false{{end}}">
{{if .Disabled}}<p class=small>Turn it back on: Slack can route to it again and its workflows resume. Secret grants it already holds still apply.</p>
<button class="btn-secondary btn-sm">Enable agent</button>
{{else if .IsDefault}}<p class="small muted">This is the default agent — Slack sends onboarded channels and DMs no other agent fits here, so it can't be disabled.</p>
{{else}}<p class=small>Keep the agent but stop it taking new runs — Slack stops routing to it and its workflows stop starting it. Runs already going finish. You can turn it back on any time.</p>
<button class="btn-secondary btn-sm">Disable agent</button>{{end}}</form>
<div class=section-head><h2>Delete</h2></div>
<form method=post action=/ui/agents/delete class="panel panel-narrow danger-zone" onsubmit="return confirm('Delete this agent? Its conversations stay in Activity.')">
<input type=hidden name=name value="{{.Form.Name}}">
<p class=small>Deleting removes the agent. Remove its workflows first.</p>
<button class="btn-danger btn-sm">Delete agent</button></form>{{end}}
{{end}}{{end}}`

// ---------------------------------------------------------------------------
// Mutations

func (s *Server) uiCreateAgent(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := formAgent(r)
	d := s.agentFormBase(r)
	d.CanManage = true
	d.Form = f
	fail := func(msg string) {
		d.Error = msg
		s.renderAgentForm(w, r, http.StatusBadRequest, d)
	}
	if !agentNameRE.MatchString(f.Name) {
		fail("the handle must be lowercase letters, numbers and dashes (max 40), starting and ending with a letter or number")
		return
	}
	if strings.TrimSpace(f.Prompt) == "" {
		fail("describe what the agent should do")
		return
	}
	if !hasImage(d.Images, f.Toolbox) {
		fail("pick a toolbox")
		return
	}
	refs, err := secretRefs(d.SecretsAv, f.Secrets, nil)
	if err != nil {
		fail(err.Error())
		return
	}
	a := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: f.Name, Namespace: agentsNS},
		Spec: clawv1alpha1.AgentSpec{
			DisplayName:  strings.TrimSpace(f.DisplayName),
			BaseImageRef: f.Toolbox,
			Runtime:      clawv1alpha1.RuntimeSpec{Mode: "scaleToZeroSession", IdleTimeout: idleOr(f.IdleTimeout)},
			Secrets:      refs,
			Model:        &clawv1alpha1.ModelSpec{SystemPrompt: f.Prompt},
		},
	}
	if owner := principal(r); owner != "" {
		a.Annotations = map[string]string{annCreatedBy: owner}
	}
	if err := s.K8s.Create(r.Context(), a); err != nil {
		if apierrors.IsAlreadyExists(err) {
			fail("an agent called " + f.Name + " already exists — pick another handle")
			return
		}
		fail(err.Error())
		return
	}
	s.saveAgentPrompt(r, f.Name, f.Prompt, "agent.created")
	if rt := s.runtime(); rt != nil && f.Adopt != "" && isAdminReq(r) {
		// Built to adopt an agent created in Streams: link it before the first
		// sync so it is never pushed up as a second identity.
		if err := rt.Adopt(r.Context(), f.Adopt, agentsNS, f.Name, streamsActor(r)); err != nil {
			redirectError(w, r, "/ui/streams/connection", "Created "+f.Name+", but linking it to the Streams agent failed: "+err.Error())
			return
		}
		redirectNotice(w, r, "/ui/streams/connection", "Created "+f.Name+" and linked it to the Streams agent.")
		return
	}
	s.syncStreamsAgents()
	redirectNotice(w, r, "/ui/agents/edit?name="+f.Name, "Created "+f.Name+". Connect it to something with a workflow.")
}

func (s *Server) agentUpdate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := formAgent(r)
	var a clawv1alpha1.Agent
	if err := s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: f.Name}, &a); err != nil {
		redirectError(w, r, "/ui/agents", "agent "+f.Name+" was not found")
		return
	}
	if !canManage(r, a.Annotations[annCreatedBy]) {
		s.forbidden(w, r)
		return
	}
	d := s.agentFormBase(r)
	d.CanManage, d.Form = true, f
	d.Form.Edit = true
	d.Form.CustomImage = a.Spec.Image
	d.Owner = ownerLabel(r, a.Annotations[annCreatedBy])
	s.privateSecretState(r, &a, &d)
	fail := func(msg string) {
		d.Error = msg
		s.renderAgentForm(w, r, http.StatusBadRequest, d)
	}
	if strings.TrimSpace(f.Prompt) == "" {
		fail("describe what the agent should do")
		return
	}
	switch {
	case f.Toolbox != "" && hasImage(d.Images, f.Toolbox):
		a.Spec.BaseImageRef = f.Toolbox
	case f.Toolbox == "" && a.Spec.Image != "" && a.Spec.BaseImageRef == "":
		// keep the custom image
	default:
		fail("pick a toolbox")
		return
	}
	refs, err := secretRefs(d.SecretsAv, f.Secrets, a.Spec.Secrets)
	if err != nil {
		fail(err.Error())
		return
	}
	a.Spec.DisplayName = strings.TrimSpace(f.DisplayName)
	a.Spec.Secrets = refs
	a.Spec.Runtime.IdleTimeout = idleOr(f.IdleTimeout)
	if a.Spec.Model == nil {
		a.Spec.Model = &clawv1alpha1.ModelSpec{}
	}
	a.Spec.Model.SystemPrompt = f.Prompt
	if err := s.K8s.Update(r.Context(), &a); err != nil {
		fail(err.Error())
		return
	}
	s.saveAgentPrompt(r, f.Name, f.Prompt, "agent.updated")
	s.syncStreamsAgents()
	notice := "Saved. Changes apply from the next run."
	if s.AgentSecrets != nil && d.PrivateCount > 0 {
		// The creator saving is them confirming the agent as it now stands (a
		// no-op for anyone else, whose change leaves the private secrets locked).
		if err := s.AgentSecrets.Confirm(r.Context(), &a, principal(r)); err != nil {
			fail("saved, but confirming the private secrets failed: " + err.Error())
			return
		}
		if !d.IsOwner && s.AgentSecrets.LockReason(r.Context(), &a) != "" {
			notice = "Saved. The agent's private secrets are now locked, and its runs wait, until " + d.Owner + " reviews your change."
		}
	}
	redirectNotice(w, r, "/ui/agents/edit?name="+f.Name, notice)
}

func (s *Server) uiDeleteAgent(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("name")
	var a clawv1alpha1.Agent
	if err := s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: name}, &a); err != nil {
		redirectError(w, r, "/ui/agents", "agent "+name+" was not found")
		return
	}
	if !canManage(r, a.Annotations[annCreatedBy]) {
		s.forbidden(w, r)
		return
	}
	if n := len(workflowsFor(s.listWorkflows(r), name)); n > 0 {
		redirectError(w, r, "/ui/agents/edit?name="+name, fmt.Sprintf("%s still runs %s — delete those first", name, plural(n, "workflow")))
		return
	}
	if err := s.K8s.Delete(r.Context(), &a); err != nil && !apierrors.IsNotFound(err) {
		redirectError(w, r, "/ui/agents/edit?name="+name, err.Error())
		return
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "agent.deleted", Actor: streamsActor(r),
			Detail: map[string]any{"agent": agentsNS + "/" + name}})
	})
	// Its private secrets go with it, so a later agent of the same name can't
	// inherit them (the agent-UID binding refuses that too).
	if s.AgentSecrets != nil {
		_ = s.AgentSecrets.DeleteAll(r.Context(), agentsNS, name, streamsActor(r))
	}
	s.syncStreamsAgents()
	redirectNotice(w, r, "/ui/agents", "Deleted "+name+".")
}

// uiSetAgentEnabled disables or re-enables an agent (creator or admin).
func (s *Server) uiSetAgentEnabled(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("name")
	var a clawv1alpha1.Agent
	if err := s.K8s.Get(r.Context(), client.ObjectKey{Namespace: agentsNS, Name: name}, &a); err != nil {
		redirectError(w, r, "/ui/agents", "agent "+name+" was not found")
		return
	}
	if !canManage(r, a.Annotations[annCreatedBy]) {
		s.forbidden(w, r)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	if err := s.setAgentEnabled(r.Context(), &a, enabled, streamsActor(r)); err != nil {
		redirectError(w, r, "/ui/agents/edit?name="+name, err.Error())
		return
	}
	msg := "Disabled " + name + ". It won't take new runs until you enable it."
	if enabled {
		msg = "Enabled " + name + "."
	}
	redirectNotice(w, r, "/ui/agents/edit?name="+name, msg)
}

// saveAgentPrompt writes the editable prompt (which the run engine prefers
// over the CRD's seed prompt) so builder edits apply on the next run, and
// audits the change.
func (s *Server) saveAgentPrompt(r *http.Request, name, prompt, event string) {
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if e := tx.SetPrompt(store.Prompt{AgentNamespace: agentsNS, AgentName: name, Content: prompt}); e != nil {
			return e
		}
		return tx.AppendAudit(store.AuditEvent{Type: event, Actor: streamsActor(r),
			Detail: map[string]any{"agent": agentsNS + "/" + name}})
	})
}

// agentInstructions returns the effective instructions: the editable prompt
// when set (the run engine uses it first), else the CRD's seed prompt.
func (s *Server) agentInstructions(r *http.Request, a *clawv1alpha1.Agent) string {
	var p string
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if got, e := tx.GetPrompt(a.Namespace, a.Name); e == nil {
			p = got.Content
		}
		return nil
	})
	if p == "" && a.Spec.Model != nil {
		p = a.Spec.Model.SystemPrompt
	}
	return p
}

func agentTitle(a *clawv1alpha1.Agent) string {
	if t := strings.TrimSpace(a.Spec.DisplayName); t != "" {
		return t
	}
	return a.Name
}

func formAgent(r *http.Request) agentForm {
	f := agentForm{Name: strings.TrimSpace(r.FormValue("name")), DisplayName: r.FormValue("displayName"),
		Prompt: strings.TrimSpace(r.FormValue("prompt")), Toolbox: r.FormValue("toolbox"),
		IdleTimeout: r.FormValue("idleTimeout"), Secrets: map[string]bool{}, Adopt: r.FormValue("adopt")}
	for _, n := range r.Form["secrets"] {
		f.Secrets[n] = true
	}
	return f
}

func hasImage(imgs []store.BaseImage, name string) bool {
	for _, i := range imgs {
		if i.Name == name {
			return true
		}
	}
	return false
}

// secretRefs builds the agent's secret list from the chosen names, keeping
// existing refs unchanged (their delivery hash backs existing grants) and
// giving new ones the standard file path.
func secretRefs(avail []store.Secret, chosen map[string]bool, existing []clawv1alpha1.SecretRef) ([]clawv1alpha1.SecretRef, error) {
	known := map[string]bool{}
	for _, sc := range avail {
		known[sc.Name] = true
	}
	var out []clawv1alpha1.SecretRef
	kept := map[string]bool{}
	for _, sr := range existing {
		if chosen[sr.Name] {
			out = append(out, sr)
			kept[sr.Name] = true
		}
	}
	names := make([]string, 0, len(chosen))
	for n := range chosen {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if kept[n] {
			continue
		}
		if !known[n] {
			return nil, errors.New("unknown secret " + n)
		}
		out = append(out, clawv1alpha1.SecretRef{Name: n,
			Delivery: clawv1alpha1.DeliverySpec{Type: "file", Path: secretMountDir + n}})
	}
	return out, nil
}

func idleOr(v string) string {
	switch v {
	case "5m", "15m", "30m", "1h":
		return v
	}
	return "15m"
}

func redirectError(w http.ResponseWriter, r *http.Request, path, msg string) {
	http.Redirect(w, r, withQuery(path, "error", msg), http.StatusSeeOther)
}
