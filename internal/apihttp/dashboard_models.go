package apihttp

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/traego/kube-claw/internal/store"
)

// modelsPage: the LLM registry — add/edit models (Anthropic, OpenAI, or any
// OpenAI-compatible endpoint), pick the install default, delete. API keys are
// write-only: the form never echoes them, blank on edit keeps the stored key.
func (s *Server) modelsPage(w http.ResponseWriter, r *http.Request) {
	type modelRow struct {
		store.Model
		HasKey bool
	}
	var models []modelRow
	if list, err := s.Models.List(r.Context()); err == nil {
		for _, m := range list {
			models = append(models, modelRow{Model: m, HasKey: len(m.APIKeyCiphertext) > 0})
		}
	}
	// The three known providers are always shown as fixed rows (singletons keyed
	// by kind), whether or not they've been set up yet. Merge any stored provider
	// state onto the canonical list so a row shows "set / last synced" once a key
	// is added.
	type knownProv struct {
		Kind    string // canonical name + kind, e.g. "openai"
		Label   string // display name
		KeyHint string // where to get a key
	}
	known := []knownProv{
		{"openai", "OpenAI", "platform.openai.com/api-keys"},
		{"anthropic", "Anthropic", "console.anthropic.com/settings/keys"},
		{"gemini", "Gemini", "aistudio.google.com/apikey"},
	}
	stored := map[string]store.Provider{}
	if list, err := s.Models.ListProviders(r.Context()); err == nil {
		for _, p := range list {
			stored[p.Name] = p
		}
	}
	type provRowV struct {
		knownProv
		Configured    bool
		HasKey        bool
		BaseURL       string
		LastSyncedAt  string
		LastSyncError string
		Enabled       bool
	}
	var providers []provRowV
	for _, k := range known {
		row := provRowV{knownProv: k}
		if p, ok := stored[k.Kind]; ok {
			row.Configured = true
			row.HasKey = len(p.APIKeyCiphertext) > 0
			row.BaseURL = p.BaseURL
			row.LastSyncedAt = p.LastSyncedAt
			row.LastSyncError = p.LastSyncError
			row.Enabled = p.Enabled
		}
		providers = append(providers, row)
	}
	data := struct {
		Models    []modelRow
		Providers []provRowV
	}{models, providers}
	body := `{{define "actions"}}<div class=page-actions><a class="btn btn-secondary btn-sm" href="#add-model">{{icon "plus"}}Add model</a></div>{{end}}
<p class=lede>The models agents can run on. The <b>default</b> serves every conversation
unless a thread switches ("use gpt5 for this") via the agent's <code>switch_model</code> tool;
only <b>enabled</b> models are reachable from chat. Register a <b>provider</b> to pull its whole
catalog automatically, then disable the individual models you don't want.
Add a model by hand for local/self-hosted endpoints.</p>

<div class=section-head><h2>Providers</h2></div>
<p class=section-note>Connect a provider by pasting its API key. kube-claw pulls its model catalog
automatically (refreshed periodically) and encrypts the key at rest. Keys are write-only and never shown again.</p>
<div class=table-wrap><table>
<thead><tr><th>Provider</th><th>Key</th><th>Last synced</th><th>Status</th><th></th></tr></thead>
<tbody>{{range .D.Providers}}<tr>
<td class=nowrap><div class=cell-stack><span><b>{{.Label}}</b>{{if and .Configured (not .Enabled)}} <span class=badge>disabled</span>{{end}}</span>{{if .BaseURL}}<span class="cell-sub mono">{{.BaseURL}}</span>{{end}}</div></td>
<td>{{if .HasKey}}<span class=pill data-state=set>set</span>{{else}}<span class=faint>—</span>{{end}}</td>
<td class=nowrap>{{if .LastSyncedAt}}{{template "ts" .LastSyncedAt}}{{else}}<span class=faint>never</span>{{end}}</td>
<td>{{if .LastSyncError}}<span class="text-bad small">{{.LastSyncError}}</span>{{else if .Configured}}<span class=pill data-state=ok>ok</span>{{else}}<span class=faint>not set up</span>{{end}}</td>
<td class=actions><div class=cell-actions>
{{if .Configured}}
<form method=post action=/ui/models>
<input type=hidden name=action value=provider-sync><input type=hidden name=name value="{{.Kind}}">
<button class="btn-secondary btn-sm">Refresh now</button></form>
<form method=post action=/ui/models onsubmit="return confirm('Remove the {{.Label}} key and all its models?')">
<input type=hidden name=action value=provider-delete><input type=hidden name=name value="{{.Kind}}">
<button class="btn-danger btn-sm">Remove</button></form>
{{end}}
<details class=disclosure><summary>{{if .Configured}}Update key{{else}}Set up{{end}}</summary>
<form method=post action=/ui/models class="disclosure-body form">
<input type=hidden name=action value=provider-upsert>
<input type=hidden name=name value="{{.Kind}}"><input type=hidden name=kind value="{{.Kind}}">
<input type=hidden name=enabled value=1>
<div class=field><label>API key</label><input name=apiKey type=password placeholder="paste key" required autocomplete=off>
<div class=help>Get one at {{.KeyHint}}</div></div>
<div class=field><label>Gateway URL</label><input name=baseUrl placeholder="blank = {{.Label}} default" value="{{.BaseURL}}">
<div class=help>Only for a self-hosted proxy / gateway.</div></div>
<div class=form-actions><button type=submit class=btn-sm>{{if .Configured}}Update{{else}}Connect{{end}} {{.Label}}</button></div>
</form></details>
</div></td>
</tr>{{end}}</tbody></table></div>

<div class=section-head><h2>Models</h2></div>
<div class="table-wrap tall"><table>
<thead><tr><th>Name</th><th>Enabled</th><th>Provider</th><th>Model id</th><th>Endpoint / key</th><th class=num>Max out</th><th>Notes</th><th></th></tr></thead>
<tbody>{{range .D.Models}}<tr>
<td class=nowrap><code>{{.Name}}</code>{{if .IsDefault}} <span class="badge badge-accent">default</span>{{end}}</td>
<td>{{if .Enabled}}<span class=pill data-state=enabled>yes</span>{{else}}<span class=faint>no</span>{{end}}</td>
<td class=nowrap><div class=cell-stack><span>{{.Provider}}</span><span class=cell-sub>{{if .ProviderName}}synced from {{.ProviderName}}{{else}}manual{{end}}</span></div></td>
<td class=nowrap><code>{{.ModelID}}</code></td>
<td><div class=cell-stack>{{if .BaseURL}}<span class="mono small">{{.BaseURL}}</span>{{else}}<span class="muted small">provider default</span>{{end}}
<span class=cell-sub>key: {{if .HasKey}}set{{else if .ProviderName}}via provider{{else}}none{{end}}</span></div></td>
<td class="num muted">{{if .MaxTokens}}{{.MaxTokens}}{{else}}<span class=faint>—</span>{{end}}</td>
<td class="muted small"><span class="clamp-2 notes">{{.Notes}}</span></td>
<td class="actions actions-wrap"><div class=cell-actions>
{{if not .IsDefault}}<form method=post action=/ui/models>
<input type=hidden name=action value=default><input type=hidden name=name value="{{.Name}}">
<button class="btn-secondary btn-sm">Make default</button></form>{{end}}
<form method=post action=/ui/models>
<input type=hidden name=action value=enabled><input type=hidden name=name value="{{.Name}}">
<input type=hidden name=enabled value="{{if .Enabled}}0{{else}}1{{end}}">
<button class="btn-secondary btn-sm">{{if .Enabled}}Disable{{else}}Enable{{end}}</button></form>
<form method=post action=/ui/models onsubmit="return confirm('Delete model {{.Name}}?')">
<input type=hidden name=action value=delete><input type=hidden name=name value="{{.Name}}">
<button class="btn-danger btn-sm">Delete</button></form>
</div></td>
</tr>{{else}}<tr><td colspan=8 class=empty>No models registered. Agents run on the legacy env config
(<code>ANTHROPIC_API_KEY</code> / <code>CLAW_MODEL</code>) until a provider is synced or a model is added here.</td></tr>{{end}}</tbody></table></div>

<div class=section-head id=add-model><h2>Add or update a model</h2></div>
<p class=section-note>For local and self-hosted endpoints (vLLM, Ollama, a gateway), or to override a synced model.</p>
<form method=post action=/ui/models class="panel panel-narrow form">
<input type=hidden name=action value=upsert>
<div class=form-grid>
<div class=field><label for=m-name>Name</label><input id=m-name name=name placeholder="local-llama" required>
<div class=help>The handle users type in chat. No spaces.</div></div>
<div class=field><label for=m-provider>Provider</label><select id=m-provider name=provider><option value=anthropic>anthropic</option><option value=openai>openai (or compatible)</option></select></div>
<div class=field><label for=m-id>Model id</label><input id=m-id name=modelId placeholder="llama-3.3-70b" required class=mono></div>
<div class=field><label for=m-max>Max output tokens</label><input id=m-max name=maxTokens placeholder="8192" inputmode=numeric>
<div class=help>Blank = provider default. Set when the model's context is smaller than 32k.</div></div>
<div class="field span-2"><label for=m-url>Base URL</label><input id=m-url name=baseUrl placeholder="https://my-vllm.internal/v1" class=mono>
<div class=help>Blank = provider default; self-hosted endpoints go here.</div></div>
<div class="field span-2"><label for=m-key>API key</label><input id=m-key name=apiKey type=password placeholder="write-only" autocomplete=off>
<div class=help>Blank keeps the existing key (or keyless).</div></div>
<div class="field span-2"><label for=m-notes>Notes</label><input id=m-notes name=notes placeholder="when to use this model (shown to agents when listing)"></div>
</div>
<label class=check><input type=checkbox name=default value=1> Make this the default</label>
<div class=form-actions><button type=submit>Save model</button></div>
</form>`
	s.renderDash(w, r, "models", "Models", body, data)
}

func (s *Server) modelsSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	switch r.FormValue("action") {
	case "default":
		if err := s.Models.SetDefault(r.Context(), r.FormValue("name")); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "delete":
		if err := s.Models.Delete(r.Context(), r.FormValue("name")); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "enabled":
		if err := s.Models.SetModelEnabled(r.Context(), r.FormValue("name"), r.FormValue("enabled") == "1"); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "provider-upsert":
		p := store.Provider{
			Name:        r.FormValue("name"),
			Kind:        r.FormValue("kind"),
			BaseURL:     r.FormValue("baseUrl"),
			ModelPrefix: r.FormValue("modelPrefix"),
			Enabled:     r.FormValue("enabled") == "1",
		}
		if err := s.Models.UpsertProvider(r.Context(), p, r.FormValue("apiKey")); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// Pull the catalog immediately so models appear right after connecting a
		// key (instead of waiting for the periodic sync). A sync failure (e.g. a
		// bad key) is surfaced on the provider row via LastSyncError, so don't
		// fail the whole request on it.
		if p.Enabled {
			_ = s.Models.SyncProvider(r.Context(), p.Name)
		}
	case "provider-delete":
		if err := s.Models.DeleteProvider(r.Context(), r.FormValue("name")); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "provider-sync":
		if err := s.Models.SyncProvider(r.Context(), r.FormValue("name")); err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
	case "upsert":
		maxTokens := 0
		if v := strings.TrimSpace(r.FormValue("maxTokens")); v != "" {
			var err error
			if maxTokens, err = strconv.Atoi(v); err != nil {
				writeErr(w, http.StatusBadRequest, "max output tokens must be a number")
				return
			}
		}
		m := store.Model{
			Name:      r.FormValue("name"),
			Provider:  r.FormValue("provider"),
			ModelID:   r.FormValue("modelId"),
			BaseURL:   r.FormValue("baseUrl"),
			MaxTokens: maxTokens,
			Notes:     r.FormValue("notes"),
		}
		if err := s.Models.Upsert(r.Context(), m, r.FormValue("apiKey"), r.FormValue("default") == "1"); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	http.Redirect(w, r, "/ui/models", http.StatusSeeOther)
}
