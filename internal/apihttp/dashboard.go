package apihttp

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/traego/kube-claw/internal/secretscan"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/version"
)

// The self-hosted admin dashboard (DESIGN.md §UI): secrets (rotate, never view),
// recent conversations for audit, agents, base images, and channel routing.
// Server-rendered html/template — no build step, no JS framework. The chrome
// (sidebar, styles, shared partials) lives in dashboard_layout.go.

// logoPNG is the full-size mascot, embedded so the binary stays self-contained
// (no static-asset volume). Served at GET /ui/logo.png; the dashboard chrome
// itself uses the small copy in uiassets.
//
//go:embed logo.png
var logoPNG []byte

// logo serves the embedded mascot for the dashboard nav.
func (s *Server) logo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(logoPNG)
}

func (s *Server) secretsPage(w http.ResponseWriter, r *http.Request) {
	var secs []store.Secret
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListSecrets()
		secs = got
		return e
	})
	body := `{{define "actions"}}<div class=page-actions><a class="btn btn-secondary btn-sm" href=/ui/federation>{{icon "key"}}Cloud federation (OIDC)</a> <a class="btn btn-secondary btn-sm" href=/ui/code-hosts>{{icon "info"}}GitLab &amp; GitHub tokens</a></div>{{end}}
<p class=lede>Shared secrets are the install's catalog: every agent can see these names and ask for one, and each secret's approvers decide who gets it. Values are write-only — you can rotate a secret (provide a new value via a one-time link) but never view it.</p>
<div class="callout callout-info">{{icon "lock"}}<div class=callout-body>A secret that belongs to one agent alone is a <b>private secret</b>. Its creator sets it on the agent's own page; it is never listed here, and nobody can request or grant it.</div></div>
<div class=table-wrap><table>
<thead><tr><th>Name</th><th>Namespace</th><th>Type</th><th>Description</th><th>Approvers</th><th>Created</th><th></th></tr></thead>
<tbody>{{range .D}}<tr>
<td class=nowrap><code>{{.Name}}</code></td><td class="nowrap muted">{{.Namespace}}</td>
<td>{{if .Type}}<span class=badge>{{.Type}}</span>{{end}}</td>
<td class=muted><span class=clamp-2>{{.Description}}</span></td>
<td>{{range .Granters}}<code>{{.}}</code> {{else}}<span class=faint>—</span>{{end}}</td>
<td class=nowrap>{{template "ts" .CreatedAt}}</td>
<td class=actions><div class=cell-actions>
{{if or (eq .Type "gcp-wif") (eq .Type "oidc-token")}}<a class="btn btn-secondary btn-sm" href="/ui/federation?edit={{.Name}}&namespace={{.Namespace}}#form">Edit</a>{{else}}<form method=post action=/ui/secrets/rotate>
<input type=hidden name=namespace value="{{.Namespace}}"><input type=hidden name=name value="{{.Name}}">
<button class="btn-secondary btn-sm">Rotate</button></form>{{end}}
<form method=post action=/ui/secrets/delete onsubmit="return confirm('Delete secret {{.Name}}? This removes its value, grants, and history and cannot be undone.')">
<input type=hidden name=namespace value="{{.Namespace}}"><input type=hidden name=name value="{{.Name}}">
<button class="btn-danger btn-sm">Delete</button></form>
</div></td>
</tr>{{else}}<tr><td colspan=7 class=empty>No shared secrets yet. Agents request them in Slack, or run <code>claw secret create</code>.</td></tr>{{end}}</tbody></table></div>`
	s.renderDash(w, r, "secrets", "Shared secrets", body, secs)
}

// rotateSecret mints a one-time intake link to provide a NEW value (rotation).
// It never reveals the current value.
func (s *Server) rotateSecret(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ns, name := r.FormValue("namespace"), r.FormValue("name")
	if ns == "" || name == "" {
		writeErr(w, http.StatusBadRequest, "namespace and name required")
		return
	}
	tok, err := s.Secrets.MintIntakeToken(r.Context(), ns, name, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	link := fmt.Sprintf("%s/ui/secret-intake/%s", s.UIBase, tok)
	body := `<p class=lede>One-time link to set a new value for <code>{{.D.Name}}</code>. Open it and submit the new secret; it expires after use.</p>
<div class="panel panel-narrow">
<div class=label>Intake link</div>
<div class=code-block><a class=code-text id=intake-link href="{{.D.Link}}">{{.D.Link}}</a>
<button type=button class="btn-secondary btn-sm" data-copy=intake-link>Copy</button></div>
<div class=form-actions><a class="btn btn-secondary btn-sm" href=/ui/secrets>Back to secrets</a></div>
</div>`
	s.renderDash(w, r, "secrets", "Rotate "+name, body, map[string]string{"Name": name, "Link": link})
}

// deleteSecret removes a secret (and its versions/grants) from the UI.
func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ns, name := r.FormValue("namespace"), r.FormValue("name")
	if ns == "" || name == "" {
		writeErr(w, http.StatusBadRequest, "namespace and name required")
		return
	}
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if e := tx.DeleteSecret(ns, name); e != nil {
			return e
		}
		return tx.AppendAudit(store.AuditEvent{Type: "secret.deleted", Actor: "ui",
			Detail: map[string]any{"namespace": ns, "secret": name}})
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/ui/secrets", http.StatusSeeOther)
}

// requestsPage lists pending on-demand access requests with the agent's reason
// ("why") and who it's for, plus Approve/Deny (break-glass: the authenticated UI
// operator is trusted, so it bypasses the Slack granter check).
func (s *Server) requestsPage(w http.ResponseWriter, r *http.Request) {
	type reqRow struct {
		store.SecretRequest
		SecretName string
		ByDisplay  string
	}
	var rows []reqRow
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		reqs, e := tx.ListSecretRequests("Pending")
		if e != nil {
			return e
		}
		for _, rq := range reqs {
			name := rq.SecretName
			if name == "" {
				if sec, e := tx.GetSecret(rq.AgentNamespace, rq.SecretName); e == nil {
					name = sec.Name
				}
			}
			rows = append(rows, reqRow{SecretRequest: rq, SecretName: name,
				ByDisplay: s.slackUser(r.Context(), rq.RequestedBy)})
		}
		return nil
	})
	data := struct {
		Secrets []reqRow
	}{rows}
	body := `<p class=lede>Pending access requests, with the agent's reason and who it's for so you can make an informed call.</p>
<div class="callout callout-info">{{icon "info"}}<div class=callout-body>Approving here is <b>break-glass</b>: it bypasses the Slack granter check, and every decision is audited.</div></div>
<div class=section-head><h2 class=mt-0>Secrets</h2></div>
<div class=table-wrap><table>
<thead><tr><th>When</th><th>Agent</th><th>Secret</th><th>For (who)</th><th>Reason (why)</th><th></th></tr></thead>
<tbody>{{range .D.Secrets}}<tr>
<td class=nowrap>{{template "ts" .CreatedAt}}</td><td class=nowrap><code>{{.AgentName}}</code></td><td class=nowrap><code>{{.SecretName}}</code></td>
<td class=nowrap>{{if .ByDisplay}}{{.ByDisplay}}{{else}}<span class=faint>—</span>{{end}}</td>
<td>{{if .Context}}{{.Context}}{{else}}<span class=faint>(none given)</span>{{end}}</td>
<td class=actions><div class=cell-actions>
<form method=post action=/ui/requests/approve><input type=hidden name=id value="{{.ID}}"><button class=btn-sm>Approve</button></form>
<form method=post action=/ui/requests/deny><input type=hidden name=id value="{{.ID}}"><button class="btn-danger btn-sm">Deny</button></form>
</div></td>
</tr>{{else}}<tr><td colspan=6 class=empty>No pending secret requests. You're all caught up.</td></tr>{{end}}</tbody></table></div>`
	s.renderDash(w, r, "requests", "Access requests", body, data)
}

// uiApproveRequest approves a pending request from the dashboard (break-glass).
func (s *Server) uiApproveRequest(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := r.FormValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	if _, err := s.Approvals.Approve(r.Context(), id, "ui", "approved via dashboard"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/ui/requests", http.StatusSeeOther)
}

// uiDenyRequest denies a pending request from the dashboard.
func (s *Server) uiDenyRequest(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id := r.FormValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	if err := s.Approvals.Deny(r.Context(), id, "ui", "denied via dashboard"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/ui/requests", http.StatusSeeOther)
}

// auditPage shows the recent hash-chained audit log (value-free).
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	type row struct {
		store.AuditRecord
		Leak *leakView // set on a "secret blocked" event
	}
	data := struct {
		Rows    []row
		Blocked bool // showing only blocked secrets
		Leaks   int  // blocked in the last 24h
	}{Blocked: r.URL.Query().Get("show") == "blocked"}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		var recs []store.AuditRecord
		var e error
		if data.Blocked {
			recs, e = tx.ListAuditByType(secretscan.AuditType, 200)
		} else {
			recs, e = tx.ListAudit(200)
		}
		for _, rec := range recs {
			rw := row{AuditRecord: rec}
			if rec.Type == secretscan.AuditType {
				lv := parseLeak(rec.Detail)
				rw.Leak = &lv
			}
			data.Rows = append(data.Rows, rw)
		}
		data.Leaks = recentLeaks(tx)
		return e
	})
	body := `<p class=lede>The most recent 200 audit events: append-only and hash-chained (tamper-evident). Secret values never appear here.</p>
<div class=tabs><a class="tab{{if not .D.Blocked}} is-active{{end}}" href=/ui/audit>Everything</a><a class="tab{{if .D.Blocked}} is-active{{end}}" href="/ui/audit?show=blocked">Blocked secrets{{if .D.Leaks}} <span class="badge badge-warn">{{.D.Leaks}} today</span>{{end}}</a></div>
{{if .D.Blocked}}<p class="muted small">Each row is something an agent tried to send that contained a secret. The secret was replaced with <code>[secret removed]</code> before the text was stored or delivered; the rest went through.</p>{{end}}
<div class="table-wrap tall"><table>
<thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Detail</th></tr></thead>
<tbody>{{range .D.Rows}}<tr class="{{if .Leak}}row-flag{{end}}">
<td class=nowrap>{{template "ts" .TS}}</td><td class=nowrap>{{if .Leak}}{{template "leak"}}{{else}}<code>{{.Type}}</code>{{end}}</td><td class=nowrap>{{if .Leak}}<code>{{.Leak.Agent}}</code>{{else}}{{.Actor}}{{end}}</td>
<td class="muted{{if not .Leak}} mono{{end}}">{{if .Leak}}Removed {{.Leak.What}} from a {{.Leak.Sink}}{{if .RunID}} · <a href="/ui/conversations#c-{{.RunID}}">run <code>{{.RunID}}</code></a>{{end}}{{else}}<span class="snip snip-wide" title="{{.Detail}}">{{.Detail}}</span>{{end}}</td>
</tr>{{else}}<tr><td colspan=4 class=empty>{{if .D.Blocked}}No secrets have been blocked.{{else}}No audit events yet.{{end}}</td></tr>{{end}}</tbody></table></div>`
	s.renderDash(w, r, "audit", "Audit log", body, data)
}

func (s *Server) conversationsPage(w http.ResponseWriter, r *http.Request) {
	type turn struct {
		When, Input, Output, Phase string
		Leak                       bool // a secret was removed from this turn's output
	}
	type conv struct {
		Key, Channel, Agent, When string
		Turns                     []turn
	}
	var order []string
	byKey := map[string]*conv{}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		runs, e := tx.ListRuns(300) // newest-first; grouped into threads below
		if e != nil {
			return e
		}
		leaked := leakedRuns(tx)
		for _, run := range runs {
			if !runVisible(r, run) { // members don't see Slack DMs
				continue
			}
			// A conversation = a Slack thread (SessionID). Non-session (CLI) runs
			// stand alone, keyed by their own id.
			key := run.SessionID
			if key == "" {
				key = run.ID
			}
			c, ok := byKey[key]
			if !ok {
				c = &conv{Key: key, Channel: s.runSourceLabel(r.Context(), run.Source),
					Agent: run.AgentName, When: run.CreatedAt}
				byKey[key] = c
				order = append(order, key) // first-seen = most recent activity
			}
			out := ""
			if outs, e := tx.ListOutputs(run.ID); e == nil && len(outs) > 0 {
				out = outs[len(outs)-1].Content
			}
			t := turn{When: run.CreatedAt,
				Input:  s.resolveMentions(r.Context(), jsonField(run.Input, "text")),
				Output: s.resolveMentions(r.Context(), out), Phase: run.Phase, Leak: leaked[run.ID]}
			c.Turns = append([]turn{t}, c.Turns...) // prepend → chronological within the thread
		}
		return nil
	})
	convs := make([]*conv, 0, len(order))
	for _, k := range order {
		convs = append(convs, byKey[k])
	}
	body := `<p class=lede>Everything your agents did, one conversation per block — a Slack thread, a workflow run or a webhook session — turns in order.{{if not .IsAdmin}} Direct messages with the bot are private and not shown here.{{end}} Everything an agent sends is checked for secrets: one found in its output is replaced with <code>[secret removed]</code> and the turn is marked.</p>
{{range .D}}<section class=conv id="c-{{.Key}}">
<div class=conv-head><div class=conv-title>{{icon "chat"}}<span>{{if .Channel}}{{.Channel}}{{else}}Direct{{end}}</span><span class=sep>·</span><code>{{.Agent}}</code></div>
<div class=conv-meta>{{plural (len .Turns) "turn"}} · {{template "ts" .When}}</div></div>
{{range .Turns}}
<div class="turn u"><div class=turn-role>User</div><div class=turn-body>{{.Input}}</div></div>
<div class="turn a"><div class=turn-role>kube-claw{{if .Leak}} {{template "leak"}}{{end}}</div><div class=turn-body>{{if .Output}}{{.Output}}{{else}}{{template "pill" .Phase}}{{end}}</div></div>
{{end}}
</section>{{else}}<div class=empty-state>{{icon "chat"}}<div class=empty-state-title>No conversations yet</div>
<div>Runs show up here as soon as an agent is triggered.</div></div>{{end}}`
	s.renderDash(w, r, "conversations", "Activity", body, convs)
}

// settingsPage shows install-wide settings: the running version and the
// upgrade admin (DESIGN.md §24.6), with a form to override the admin.
func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	data := struct{ Version, Admin, AdminName, Skipped, Mgmt, MgmtName string }{Version: version.Get()}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		data.Admin, _ = tx.GetSetting(store.SettingUpgradeAdmin)
		data.Skipped, _ = tx.GetSetting(store.SettingSkippedVersion)
		data.Mgmt, _ = tx.GetSetting(store.SettingMgmtChannel)
		return nil
	})
	data.AdminName = s.Notifier.UserName(r.Context(), data.Admin)
	data.MgmtName = s.Notifier.ChannelName(r.Context(), data.Mgmt)
	body := `<p class=lede>Install-wide settings: who approves upgrades, where release news goes, and the running version.</p>
<div class="panel panel-narrow">
<dl class=kv>
<dt>Controller version</dt><dd><code>{{.D.Version}}</code></dd>
{{if .D.Skipped}}<dt>Skipped release</dt><dd><code>{{.D.Skipped}}</code></dd>{{end}}
</dl>
</div>

<div class=section-head><h2>Upgrades &amp; announcements</h2></div>
<form method=post action=/ui/settings class="panel panel-narrow form">
<div class=field><label for=upgrade-admin>Upgrade admin (Slack user id)</label>
<input id=upgrade-admin name=upgradeAdmin value="{{.D.Admin}}" placeholder="U0123456789" class=mono>
<div class=help>{{if .D.AdminName}}Currently <b>{{.D.AdminName}}</b>. {{end}}The Slack user asked to approve kube-claw upgrades. Claimed during channel onboarding; also settable with <code>claw settings set upgrade-admin U…</code>.</div></div>
<div class=field><label for=mgmt-channel>Management channel</label>
<input id=mgmt-channel name=mgmtChannel value="{{.D.Mgmt}}" placeholder="C0123456789" class=mono>
<div class=help>{{if .D.MgmtName}}Currently <b>#{{.D.MgmtName}}</b>. {{end}}Gets release announcements and upgrade lifecycle events (available, applied, rolled back). The bot must be a member. Also settable by DMing the bot <code>announce releases in #channel</code>.</div></div>
<div class=form-actions><button type=submit>Save settings</button></div>
</form>

<div class=section-head><h2>Releases</h2></div>
<div class="panel panel-narrow">
<p class=muted>Request an immediate release check from the supervisor instead of waiting for the next scheduled poll. New releases surface as usual: a prompt to the upgrade admin and an announcement in the management channel. Also: DM the bot <code>check for updates</code> or run <code>claw upgrade check</code>.</p>
<form method=post action=/ui/settings/check-upgrades>
<button type=submit class=btn-secondary>Check for updates now</button>
</form>
</div>`
	s.renderDash(w, r, "settings", "Settings", body, data)
}

// uiCheckUpgrades requests an immediate release check (settings-page button).
func (s *Server) uiCheckUpgrades(w http.ResponseWriter, r *http.Request) {
	if s.Upgrades != nil {
		if err := s.Upgrades.CheckNow(r.Context()); err != nil {
			logf.Log.WithName("apihttp").Error(err, "ui check-upgrades")
		}
	}
	http.Redirect(w, r, "/ui/settings", http.StatusSeeOther)
}

// uiSetSettings applies the settings form (upgrade admin + management channel).
func (s *Server) uiSetSettings(w http.ResponseWriter, r *http.Request) {
	admin := strings.TrimSpace(r.FormValue("upgradeAdmin"))
	mgmt := strings.TrimSpace(r.FormValue("mgmtChannel"))
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if err := tx.SetSetting(store.SettingUpgradeAdmin, admin); err != nil {
			return err
		}
		return tx.SetSetting(store.SettingMgmtChannel, mgmt)
	})
	http.Redirect(w, r, "/ui/settings", http.StatusSeeOther)
}

// slackMention matches an encoded Slack user mention in message text.
var slackMention = regexp.MustCompile(`<@[UW][A-Z0-9]+>`)

// slackUser renders a user id as "@name", falling back to the raw id when
// Slack is off or the lookup fails (Notifier resolution is nil-safe + cached).
func (s *Server) slackUser(ctx context.Context, id string) string {
	if id == "" {
		return ""
	}
	if name := s.Notifier.UserName(ctx, id); name != "" {
		return "@" + name
	}
	return id
}

// slackChannel renders a channel id as "#name", falling back to the raw id.
func (s *Server) slackChannel(ctx context.Context, id string) string {
	if id == "" {
		return ""
	}
	if name := s.Notifier.ChannelName(ctx, id); name != "" {
		return "#" + name
	}
	return id
}

// resolveMentions replaces encoded <@U…> mentions inside message text with
// @name so conversations read naturally; unresolvable ids stay as-is.
func (s *Server) resolveMentions(ctx context.Context, text string) string {
	return slackMention.ReplaceAllStringFunc(text, func(m string) string {
		if name := s.Notifier.UserName(ctx, m[2:len(m)-1]); name != "" {
			return "@" + name
		}
		return m
	})
}

// jsonField pulls a string field out of an opaque JSON blob (run Source/Input).
func jsonField(blob, key string) string {
	m := map[string]any{}
	if json.Unmarshal([]byte(blob), &m) != nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
