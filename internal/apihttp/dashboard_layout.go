package apihttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
	"unicode"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/apihttp/uiassets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/version"
)

// Dashboard chrome: the sidebar layout every /ui page renders inside, the
// navigation model, shared template helpers, and the embedded static assets.
// Page handlers supply only a body template (see renderDash).

// navItem is one sidebar link. Key is the page's active key (the `active`
// argument a handler passes to renderDash); Icon names an entry in dashIcons.
type navItem struct {
	Key, Label, Path, Icon string
}

// navGroup is a labelled section of the sidebar. Admin groups are hidden from
// members (the routes behind them are gated server-side regardless).
type navGroup struct {
	Label string
	Admin bool
	Items []navItem
}

// dashNav is the sidebar. Adding a page = one navItem line here plus its route
// (and, for a page members may use, a memberRoutes entry in authz.go).
var dashNav = []navGroup{
	{"Workspace", false, []navItem{
		{"dashboard", "Home", "/ui/dashboard", "grid"},
		{"agents", "Agents", "/ui/agents", "bot"},
		{"workflows", "Workflows", "/ui/workflows", "zap"},
		{"conversations", "Activity", "/ui/conversations", "chat"},
	}},
	{"Admin", true, []navItem{
		{"requests", "Approvals", "/ui/requests", "inbox"},
		{"secrets", "Shared secrets", "/ui/secrets", "key"},
		{"models", "Models", "/ui/models", "chip"},
		{"images", "Images", "/ui/base-images", "layers"},
		{"streams-connection", "Streams", "/ui/streams/connection", "waves"},
		{"users", "People", "/ui/users", "users"},
		{"audit", "Audit log", "/ui/audit", "list"},
		{"settings", "Settings", "/ui/settings", "sliders"},
	}},
}

// navFor returns the sidebar groups a viewer sees.
func navFor(admin bool) []navGroup {
	if admin {
		return dashNav
	}
	var out []navGroup
	for _, g := range dashNav {
		if !g.Admin {
			out = append(out, g)
		}
	}
	return out
}

// dashIcons are 24x24 stroke icons (drawn with currentColor). Constant markup,
// never user input — safe to emit as template.HTML.
var dashIcons = map[string]string{
	"zap":      `<path d="M13 2.5 4.5 13.5h6.5l-1 8 8.5-11h-6.5l1-8z"/>`,
	"play":     `<path d="M7 4.5v15l12-7.5-12-7.5z"/>`,
	"calendar": `<rect x="3.5" y="5" width="17" height="15" rx="2"/><path d="M3.5 10h17M8 3v4M16 3v4"/>`,
	"webhook":  `<path d="M9 7.5a3.5 3.5 0 1 1 5.2 3L17 15.5"/><path d="M6.6 13.4 4 18a3.5 3.5 0 1 0 6.3 1.5H17"/><circle cx="17.5" cy="17.5" r="3"/>`,
	"grid":     `<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>`,
	"chat":     `<path d="M5 4.5h14a1.5 1.5 0 0 1 1.5 1.5v9a1.5 1.5 0 0 1-1.5 1.5H10l-5 4v-4H5A1.5 1.5 0 0 1 3.5 15V6A1.5 1.5 0 0 1 5 4.5z"/>`,
	"inbox":    `<path d="M3.5 13.5 6 6.2a1 1 0 0 1 .95-.7h10.1a1 1 0 0 1 .95.7l2.5 7.3V18a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 18z"/><path d="M3.5 13.5H8l1.5 2.5h5l1.5-2.5h4.5"/>`,
	"list":     `<path d="M9 6.5h11M9 12h11M9 17.5h11"/><path d="M4.5 6.5h.01M4.5 12h.01M4.5 17.5h.01"/>`,
	"bot":      `<rect x="4" y="8" width="16" height="12" rx="2.5"/><path d="M12 8V4.5M9.5 4.5h5"/><path d="M9 13.5v1M15 13.5v1"/>`,
	"clock":    `<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>`,
	"file":     `<path d="M14 3.5H7A1.5 1.5 0 0 0 5.5 5v14A1.5 1.5 0 0 0 7 20.5h10a1.5 1.5 0 0 0 1.5-1.5V8z"/><path d="M14 3.5V8h4.5M9 13h6M9 16.5h4"/>`,
	"chip":     `<rect x="6.5" y="6.5" width="11" height="11" rx="2"/><path d="M10 10h4v4h-4z"/><path d="M9.5 3v3.5M14.5 3v3.5M9.5 17.5V21M14.5 17.5V21M3 9.5h3.5M3 14.5h3.5M17.5 9.5H21M17.5 14.5H21"/>`,
	"layers":   `<path d="m12 3.5 8.5 4.5-8.5 4.5L3.5 8z"/><path d="m3.5 12.5 8.5 4.5 8.5-4.5"/><path d="m3.5 16.5 8.5 4 8.5-4"/>`,
	"key":      `<circle cx="8" cy="15" r="4"/><path d="m10.9 12.1 8.6-8.6M16 7l2.5 2.5M13.5 9.5l2 2"/>`,
	"users":    `<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 5a3.5 3.5 0 0 1 0 7M18 14.6a6.5 6.5 0 0 1 3.5 5.4"/>`,
	"hash":     `<path d="M4.5 9h15M4.5 15h15M10 3.5 8.5 20.5M15.5 3.5 14 20.5"/>`,
	"waves":    `<path d="M3 7.5c3 0 3-2 6-2s3 2 6 2 3-2 6-2"/><path d="M3 12.5c3 0 3-2 6-2s3 2 6 2 3-2 6-2"/><path d="M3 17.5c3 0 3-2 6-2s3 2 6 2 3-2 6-2"/>`,
	"sliders":  `<path d="M4 6.5h9M17 6.5h3M4 12h3M11 12h9M4 17.5h11M19 17.5h1"/><circle cx="15" cy="6.5" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="17.5" r="2"/>`,
	"menu":     `<path d="M4 7h16M4 12h16M4 17h16"/>`,
	"logout":   `<path d="M9.5 4.5H6A1.5 1.5 0 0 0 4.5 6v12A1.5 1.5 0 0 0 6 19.5h3.5"/><path d="m15 16.5 4.5-4.5L15 7.5M19.5 12H9"/>`,
	"arrow":    `<path d="M5 12h14M13 6l6 6-6 6"/>`,
	"copy":     `<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5.5 15H5a1.5 1.5 0 0 1-1.5-1.5V5A1.5 1.5 0 0 1 5 3.5h8.5A1.5 1.5 0 0 1 15 5v.5"/>`,
	"alert":    `<path d="M10.3 4.2 2.8 17.5A2 2 0 0 0 4.5 20.5h15a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z"/><path d="M12 9.5v4M12 17h.01"/>`,
	"search":   `<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>`,
	"info":     `<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 8h.01"/>`,
	"check":    `<path d="m5 12.5 4.5 4.5L19 7.5"/>`,
	"plus":     `<path d="M12 5v14M5 12h14"/>`,
	"activity": `<path d="M3 12h4l3-7.5 4 15 3-7.5h4"/>`,
	"x":        `<path d="M6 6l12 12M18 6 6 18"/>`,
	"lock":     `<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/>`,
}

func iconHTML(name string) template.HTML {
	paths, ok := dashIcons[name]
	if !ok {
		return ""
	}
	return template.HTML(`<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + paths + `</svg>`)
}

// parseStamp parses the store's timestamp strings (RFC 3339, or SQLite's
// "YYYY-MM-DD HH:MM:SS").
func parseStamp(ts string) (time.Time, bool) {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// humanAgo renders a timestamp relative to now ("5m ago", "in 2h", "Mar 4").
// Unparseable input is returned unchanged so nothing is ever hidden.
func humanAgo(ts string) string {
	t, ok := parseStamp(ts)
	if !ok {
		return ts
	}
	return relTime(t, time.Now())
}

func relTime(t, now time.Time) string {
	d := now.Sub(t)
	future := d < 0
	if future {
		d = -d
	}
	// Round at each unit, and promote once rounding reaches the next unit
	// (59.9 minutes reads "1h", not "60m").
	mins := int((d + 30*time.Second) / time.Minute)
	hours := int((d + 30*time.Minute) / time.Hour)
	days := int((d + 12*time.Hour) / (24 * time.Hour))
	var s string
	switch {
	case d < 45*time.Second:
		if future {
			return "in a moment"
		}
		return "just now"
	case mins < 60:
		s = fmt.Sprintf("%dm", mins)
	case hours < 24:
		s = fmt.Sprintf("%dh", hours)
	case days < 7:
		s = fmt.Sprintf("%dd", days)
	default:
		if t.Year() == now.Year() {
			return t.UTC().Format("Jan 2")
		}
		return t.UTC().Format("Jan 2, 2006")
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

// absTime renders a timestamp as "2006-01-02 15:04 UTC" (raw on parse failure).
func absTime(ts string) string {
	t, ok := parseStamp(ts)
	if !ok {
		return ts
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// dashFuncs are available to every page body.
var dashFuncs = template.FuncMap{
	"icon":   iconHTML,
	"ago":    humanAgo,
	"abs":    absTime,
	"plural": plural,
}

// dashLayout is the page chrome. Bodies render via {{template "body" .}} and can
// define:
//
//	{{define "actions"}}…{{end}}  buttons/links shown right of the page title
//
// Shared partials for bodies:
//
//	{{template "ts" .SomeTimestamp}}   relative time with the absolute one on hover
//	{{template "pill" .Phase}}         status pill (colored by state name)
//	{{template "leak"}}                "secret removed" marker for a masked output
const dashLayoutHTML = `{{define "actions"}}{{end}}
{{- define "ts"}}{{if .}}<time datetime="{{.}}" title="{{abs .}}">{{ago .}}</time>{{else}}<span class="faint">—</span>{{end}}{{end}}
{{- define "pill"}}{{if .}}<span class="pill" data-state="{{.}}">{{.}}</span>{{else}}<span class="faint">—</span>{{end}}{{end}}
{{- define "leak"}}<span class="badge badge-warn" title="A secret was found in what the agent sent and removed before it was delivered">{{icon "alert"}}secret removed</span>{{end}}
{{- define "layout"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.Title}} · kube-claw</title>
<link rel="icon" type="image/png" href="/ui/static/mark.png?v={{.AssetVersion}}">
<link rel="stylesheet" href="/ui/static/app.css?v={{.AssetVersion}}">
</head><body>
<div class="shell" id="shell">
<aside class="sidebar">
<div class="sb-head">
<a class="brand" href="/ui/dashboard"><img src="/ui/static/mark.png?v={{.AssetVersion}}" alt="" width="28" height="28"><span>kube-claw</span></a>
<button type="button" class="sb-toggle" aria-label="Toggle navigation" aria-expanded="false" aria-controls="sb-nav">{{icon "menu"}}</button>
</div>
<nav class="sb-nav" id="sb-nav" aria-label="Primary">
{{range .Nav}}<div class="nav-group"><div class="nav-label">{{.Label}}</div>
{{range .Items}}<a class="nav-item{{if eq .Key $.Active}} is-active{{end}}" href="{{.Path}}"{{if eq .Key $.Active}} aria-current="page"{{end}}>{{icon .Icon}}<span class="grow">{{.Label}}</span>{{with index $.Badges .Key}}<span class="badge badge-warn">{{.}}</span>{{end}}</a>
{{end}}</div>
{{end}}</nav>
<div class="sb-foot">
{{if .User}}<div class="sb-user"><span class="avatar" aria-hidden="true">{{.Initial}}</span>
<div class="sb-user-text"><div class="sb-user-name" title="{{.User}}">{{.User}}</div><div class="sb-user-via">{{.Via}}</div></div>
{{if .LogoutPath}}<form method="post" action="{{.LogoutPath}}"><button type="submit" class="btn-ghost btn-xs" title="Sign out" aria-label="Sign out">{{icon "logout"}}</button></form>{{end}}
</div>{{end}}
<div class="sb-version">kube-claw <code>{{.Version}}</code></div>
</div>
</aside>
<main class="main"><div class="page">
<header class="page-head"><h1>{{.Title}}</h1>{{template "actions" .}}</header>
{{template "body" .}}
</div></main>
</div>
<script>
(function () {
  var shell = document.getElementById("shell"), btn = document.querySelector(".sb-toggle");
  if (btn) btn.addEventListener("click", function () {
    var open = shell.classList.toggle("nav-open");
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  });
  // [data-show-when="name=a,b"]: shown only while the form control <name>
  // has one of the listed values (everything stays visible without JS).
  function syncShowWhen() {
    document.querySelectorAll("[data-show-when]").forEach(function (el) {
      var spec = el.getAttribute("data-show-when").split("="), form = el.closest("form");
      var ctl = form && form.elements[spec[0]];
      if (!ctl) return;
      el.hidden = spec[1].split(",").indexOf(ctl.value) < 0;
    });
  }
  document.addEventListener("change", syncShowWhen);
  syncShowWhen();
  // [data-streams-lookup=<status id>]: list the streams a pasted Streams
  // credential can work and fill the form's streamId select (the form still
  // works without this: the server picks the agent's only stream, or asks).
  document.addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("[data-streams-lookup]") : null;
    if (!b) return;
    var form = b.closest("form"), sel = form && form.elements.streamId;
    var status = document.getElementById(b.getAttribute("data-streams-lookup"));
    if (!sel || !status) return;
    var body = new URLSearchParams();
    ["clientId", "secret", "baseUrl", "agent"].forEach(function (n) { if (form.elements[n]) body.set(n, form.elements[n].value); });
    function say(text, bad) { status.textContent = text; status.classList.toggle("help-bad", !!bad); }
    b.disabled = true;
    say("Asking Streams…");
    fetch("/ui/workflows/streams-lookup", { method: "POST", body: body, credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        if (!res.ok) { say(res.j.error || "Couldn't reach Streams.", true); return; }
        var list = res.j.streams || [], keep = sel.value;
        while (sel.firstChild) sel.removeChild(sel.firstChild);
        list.forEach(function (s) {
          var o = document.createElement("option");
          o.value = s.id; o.textContent = s.name; o.selected = s.id === keep;
          sel.appendChild(o);
        });
        say(list.length === 1 ? "Found 1 stream: " + list[0].name + "." : "Found " + list.length + " streams — choose one.");
      })
      .catch(function () { say("Couldn't reach Streams.", true); })
      .then(function () { b.disabled = false; });
  });
  document.addEventListener("click", function (e) {
    var b = e.target.closest ? e.target.closest("[data-copy]") : null;
    if (!b || !navigator.clipboard) return;
    var el = document.getElementById(b.getAttribute("data-copy"));
    if (!el) return;
    navigator.clipboard.writeText(el.textContent.trim()).then(function () {
      var label = b.textContent;
      b.textContent = "Copied";
      setTimeout(function () { b.textContent = label; }, 1400);
    });
  });
})();
</script>
</body></html>{{end}}`

// dashLayout is parsed once; renderDash clones it per request and adds the
// page body (a clone never executed can still have templates added/redefined).
var dashLayout = template.Must(template.New("dash").Funcs(dashFuncs).Parse(dashLayoutHTML))

// dashPage is the data every page template sees. Bodies use .D (their own
// data), .Title and .Active.
type dashPage struct {
	Title, Active string
	D             any

	Nav          []navGroup
	Badges       map[string]int
	Version      string
	AssetVersion string
	User         string // signed-in person ("" in insecure dev mode)
	Initial      string
	Via          string
	LogoutPath   string
	IsAdmin      bool // gates admin-only links/sections in page bodies too
}

// renderDash renders a dashboard page: body (an html/template string using
// .D/.Title/.Active, optionally {{define "actions"}}) inside the sidebar chrome.
func (s *Server) renderDash(w http.ResponseWriter, r *http.Request, active, title, body string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	t := template.Must(template.Must(dashLayout.Clone()).New("body").Parse(body))
	page := dashPage{
		Title: title, Active: active, D: data,
		IsAdmin:      isAdminReq(r),
		Badges:       s.navBadges(r.Context()),
		Version:      version.Get(),
		AssetVersion: uiassets.Version,
	}
	page.Nav = navFor(page.IsAdmin)
	if id, ok := adminauth.IdentityFrom(r.Context()); ok && id != nil {
		page.User = id.Subject
		if id.Email != "" {
			page.User = id.Email
		}
		for _, c := range page.User {
			page.Initial = string(unicode.ToUpper(c))
			break
		}
		switch id.Via {
		case "account":
			page.Via = "Local account"
			if s.Admin != nil && s.Admin.Interactive() != nil {
				page.LogoutPath = s.Admin.Interactive().LogoutPath()
			}
		case "oidc":
			page.Via = "Single sign-on"
			if s.Admin != nil && s.Admin.OIDC() != nil {
				page.LogoutPath = s.Admin.OIDC().LogoutPath()
			}
		case "apitoken":
			page.Via = "API token"
		default:
			page.Via = id.Via
		}
		if page.IsAdmin {
			page.Via = "Admin · " + page.Via
		}
	}
	// Render to a buffer so a template error yields a clean 500 instead of a
	// half-written page.
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", page); err != nil {
		logf.Log.WithName("apihttp").Error(err, "render dashboard page", "page", active)
		http.Error(w, "internal error rendering page", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(buf.Bytes())
}

// navBadges returns attention counts shown beside sidebar items (pending access
// requests). Best-effort: a store error just hides the badge.
func (s *Server) navBadges(ctx context.Context) map[string]int {
	b := map[string]int{}
	if s.Store == nil {
		return b
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if reqs, e := tx.ListSecretRequests("Pending"); e == nil {
			b["requests"] = len(reqs)
		}
		return nil
	})
	return b
}

// staticAsset serves the embedded dashboard assets (admin listener, behind the
// auth gate like every /ui path). URLs carry ?v=<content hash>, so they can be
// cached for a long time.
func (s *Server) staticAsset(w http.ResponseWriter, r *http.Request) {
	var body []byte
	switch r.PathValue("file") {
	case "app.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		body = uiassets.AppCSS()
	case "mark.png":
		w.Header().Set("Content-Type", "image/png")
		body = uiassets.Mark()
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

// runSourceLabel describes what triggered a run, for display: a Slack channel
// (resolved to #name), a DM, a schedule, a connector, the CLI/API, or the raw
// trigger name for anything newer.
func (s *Server) runSourceLabel(ctx context.Context, source string) string {
	m := map[string]any{}
	if json.Unmarshal([]byte(source), &m) != nil {
		return ""
	}
	trigger, _ := m["trigger"].(string)
	switch trigger {
	case "slack":
		if dm, _ := m["dm"].(bool); dm {
			return "Slack DM"
		}
		if ch, _ := m["channel"].(string); ch != "" {
			return s.slackChannel(ctx, ch)
		}
		return "Slack"
	case "schedule":
		if ch, _ := m["channel"].(string); ch != "" {
			return "Schedule → " + s.slackChannel(ctx, ch)
		}
		return "Schedule"
	case "webhook":
		return "Connector"
	case "cli":
		return "CLI / API"
	case "":
		return ""
	default:
		r := []rune(trigger)
		r[0] = unicode.ToUpper(r[0])
		return string(r)
	}
}
