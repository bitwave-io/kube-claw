package apihttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/approvals"
	"github.com/traego/kube-claw/internal/oidcissuer"
	slackrouter "github.com/traego/kube-claw/internal/router/slack"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// Workload identity federation (DESIGN.md §28). A federated credential is a
// secret whose type is gcp-wif / oidc-token and whose value is CONFIG (which
// relying party to mint for). Access still goes through the normal grant flow;
// once granted, the pod receives a short-lived token from the kube-claw OIDC
// issuer instead of a long-lived key, and refreshes it via /oidc-token.

const secretsDir = "/var/run/claw/secrets"

// federatedPayload is a federated credential as delivered to a pod. It rides
// along the existing materialize / requested-secret responses.
type federatedPayload struct {
	Kind        string            `json:"kind"`               // gcp-wif | oidc-token
	ConfigPath  string            `json:"path,omitempty"`     // credential-config file (gcp-wif)
	Config      string            `json:"content,omitempty"`  // base64 of that file
	TokenPath   string            `json:"tokenPath"`          // token file to write + keep fresh
	Token       string            `json:"token"`              // the minted JWT
	ExpiresAt   int64             `json:"tokenExpiresAt"`     // unix seconds
	Env         map[string]string `json:"env,omitempty"`      // env for the agent's tools
	Audience    string            `json:"audience,omitempty"` // informational (not secret)
	Subject     string            `json:"subject,omitempty"`  // informational: the token's sub
	Impersonate string            `json:"serviceAccount,omitempty"`
}

// validGrant returns the run's live grant on sec, checking the agent-spec
// delivery binding first (a secret declared in Agent.spec.secrets) and then the
// on-demand binding (request_secret). Live = re-checked against the agent's
// CURRENT digest/spec hash, so a revoke or image change stops minting at once.
func (s *Server) validGrant(ctx context.Context, run store.Run, sec store.Secret) (store.Grant, bool) {
	var agent clawv1alpha1.Agent
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: run.AgentNamespace, Name: run.AgentName}, &agent); err != nil {
		return store.Grant{}, false
	}
	digest, specHash := agent.Status.SelectedImageDigest, agent.Status.AgentSpecHash
	hashes := []string{}
	for _, sref := range agent.Spec.Secrets {
		if sref.Name == sec.Name {
			hashes = append(hashes, secrets.DeliveryHash(sref.Delivery.Path, sref.Delivery.Mode, sref.Delivery.Env))
		}
	}
	hashes = append(hashes, approvals.OnDemandDeliveryHash)
	var g store.Grant
	found := false
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		for _, h := range hashes {
			if got, e := tx.FindValidGrant(run.AgentNamespace, run.AgentName, sec.ID, digest, specHash, h); e == nil {
				g, found = got, true
				return nil
			}
		}
		return nil
	})
	return g, found
}

// federatedFor builds the payload for a granted federated credential: lays out
// the files and mints a fresh token whose audience comes from the credential's
// admin-set config — never from the agent.
func (s *Server) federatedFor(ctx context.Context, run store.Run, sec store.Secret, grant store.Grant) (federatedPayload, error) {
	if s.OIDC == nil {
		return federatedPayload{}, errors.New("the OIDC issuer is not enabled on this install")
	}
	raw, err := s.Secrets.GetValue(ctx, sec.Namespace, sec.Name)
	if err != nil {
		return federatedPayload{}, fmt.Errorf("load config: %w", err)
	}
	cfg, err := oidcissuer.ParseConfig(sec.Type, raw)
	if err != nil {
		return federatedPayload{}, fmt.Errorf("federated credential %s is misconfigured: %w", sec.Name, err)
	}
	d, err := cfg.Deliver(sec.Type, secretsDir, sec.Name)
	if err != nil {
		return federatedPayload{}, err
	}
	aud := cfg.TokenAudience(sec.Type)
	tok, exp, err := s.OIDC.MintAgent(oidcissuer.Claims{
		Audience:       aud,
		AgentNamespace: run.AgentNamespace,
		Agent:          run.AgentName,
		RunID:          run.ID,
		ImageDigest:    grant.ImageDigest,
		Credential:     sec.Name,
		ApprovedBy:     grant.ApprovedBy,
		RequestedBy:    slackrouter.SlackUser(run.Source),
	}, 0)
	if err != nil {
		return federatedPayload{}, fmt.Errorf("mint token: %w", err)
	}
	p := federatedPayload{
		Kind: sec.Type, ConfigPath: d.ConfigPath, TokenPath: d.TokenPath, Token: tok, ExpiresAt: exp.Unix(),
		Env: d.Env, Audience: aud, Subject: oidcissuer.Subject(run.AgentNamespace, run.AgentName),
		Impersonate: cfg.ServiceAccount,
	}
	if len(d.ConfigFile) > 0 {
		p.Config = base64.StdEncoding.EncodeToString(d.ConfigFile)
	}
	return p, nil
}

func (s *Server) auditMint(ctx context.Context, runID string, sec store.Secret, p federatedPayload, how string) {
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "oidc.token_minted", RunID: runID, SecretID: sec.ID,
			Detail: map[string]any{"secret": sec.Name, "audience": p.Audience, "via": how}})
	})
}

// oidcToken re-mints the token for a federated credential the run is granted.
// The runner calls it to keep the token file fresh for the life of the pod.
func (s *Server) oidcToken(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if claims, err := s.Signer.Verify(bearer(r)); err != nil || claims.RunID != runID {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validSecretName(req.Name) {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	var run store.Run
	var sec store.Secret
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(runID)
		if e != nil {
			return e
		}
		run = got
		sec, e = tx.GetSecret(run.AgentNamespace, req.Name)
		return e
	}); err != nil || !oidcissuer.IsFederated(sec.Type) {
		writeErr(w, http.StatusNotFound, "no such federated credential")
		return
	}
	grant, ok := s.validGrant(r.Context(), run, sec)
	if !ok {
		// Revoked, or the agent's image/spec changed: stop minting. The pod's
		// current token dies within its TTL; the relying party's own access
		// token within its lifetime (≤1h on GCP).
		writeErr(w, http.StatusForbidden, "no valid grant for "+req.Name)
		return
	}
	p, err := s.federatedFor(r.Context(), run, sec, grant)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditMint(r.Context(), runID, sec, p, "refresh")
	writeJSON(w, http.StatusOK, map[string]any{"token": p.Token, "tokenExpiresAt": p.ExpiresAt, "tokenPath": p.TokenPath})
}

// --- public discovery (served on the public UI listener) ---

func (s *UIServer) oidcDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.OIDC.Discovery())
}

func (s *UIServer) oidcJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.OIDC.JWKS())
}

// --- admin page: issuer details, key ring, federated credentials ---

type fedCredRow struct {
	store.Secret
	Cfg oidcissuer.Config
	Err string
}

func (s *Server) federationRows(ctx context.Context) []fedCredRow {
	var rows []fedCredRow
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		all, e := tx.ListSecrets()
		for _, sec := range all {
			if oidcissuer.IsFederated(sec.Type) {
				rows = append(rows, fedCredRow{Secret: sec})
			}
		}
		return e
	})
	for i := range rows {
		raw, err := s.Secrets.GetValue(ctx, rows[i].Namespace, rows[i].Name)
		if err != nil {
			rows[i].Err = "no config stored"
			continue
		}
		cfg, err := oidcissuer.ParseConfig(rows[i].Type, raw)
		rows[i].Cfg = cfg
		if err != nil {
			rows[i].Err = err.Error()
		}
	}
	return rows
}

func (s *Server) federationPage(w http.ResponseWriter, r *http.Request) {
	s.renderFederation(w, r, "", nil)
}

func (s *Server) renderFederation(w http.ResponseWriter, r *http.Request, flash string, formErr error) {
	type data struct {
		Enabled     bool
		Issuer      string
		Public      bool
		Discovery   string
		JWKS        string
		Keys        []oidcissuer.KeyInfo
		Creds       []fedCredRow
		Flash       string
		FormErr     string
		Form        map[string]string
		Edit        bool
		Host        string
		DefaultNS   string
		TypeGCP     string
		TypeOIDC    string
		ExampleSub  string
		ExampleProv string
	}
	d := data{TypeGCP: oidcissuer.TypeGCP, TypeOIDC: oidcissuer.TypeOIDC, DefaultNS: agentsNS, Flash: flash,
		ExampleSub: oidcissuer.Subject(agentsNS, "gcp-ops")}
	if formErr != nil {
		d.FormErr = formErr.Error()
		_ = r.ParseForm()
		d.Form = map[string]string{}
		for k := range r.PostForm {
			d.Form[k] = r.PostForm.Get(k)
		}
	}
	if q := r.URL.Query().Get("edit"); q != "" && formErr == nil {
		for _, c := range s.federationRows(r.Context()) {
			if c.Name == q && c.Namespace == r.URL.Query().Get("namespace") {
				d.Edit = true
				d.Form = map[string]string{"namespace": c.Namespace, "name": c.Name, "type": c.Type,
					"description": c.Description, "granters": strings.Join(c.Granters, ","),
					"provider": c.Cfg.Provider, "serviceAccount": c.Cfg.ServiceAccount, "audience": c.Cfg.Audience,
					"tokenEnv": c.Cfg.TokenEnv, "env": envLines(c.Cfg.Env)}
			}
		}
	}
	if s.OIDC != nil {
		d.Enabled = true
		d.Issuer = s.OIDC.URL()
		d.Discovery = d.Issuer + oidcissuer.DiscoveryPath
		d.JWKS = d.Issuer + oidcissuer.JWKSPath
		d.Keys = s.OIDC.Keys()
		if u, err := url.Parse(d.Issuer); err == nil {
			d.Host = u.Host
			d.Public = u.Scheme == "https" && !strings.HasPrefix(u.Hostname(), "localhost") && u.Hostname() != "127.0.0.1"
		}
	}
	d.Creds = s.federationRows(r.Context())
	s.renderDash(w, r, "secrets", "Cloud federation (OIDC)", federationBody, d)
}

func envLines(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString(k + "=" + v + "\n")
	}
	return strings.TrimSpace(b.String())
}

// federationSave creates or updates a federated credential: the secret row
// (type + approvers) and its config as the secret's value.
func (s *Server) federationSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeErr(w, http.StatusBadRequest, "bad form")
		return
	}
	f := r.PostForm.Get
	ns, name, typ := strings.TrimSpace(f("namespace")), strings.TrimSpace(f("name")), f("type")
	if ns == "" {
		ns = agentsNS
	}
	fail := func(err error) { s.renderFederation(w, r, "", err) }
	if !validSecretName(name) {
		fail(errors.New("name may use letters, digits, '-', '_' and '.'"))
		return
	}
	if !oidcissuer.IsFederated(typ) {
		fail(errors.New("pick a credential type"))
		return
	}
	cfg := oidcissuer.Config{Provider: f("provider"), ServiceAccount: f("serviceAccount"), Audience: f("audience"), TokenEnv: f("tokenEnv")}
	if typ == oidcissuer.TypeOIDC {
		cfg.Provider, cfg.ServiceAccount = "", ""
		for _, line := range strings.Split(f("env"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				fail(fmt.Errorf("env line %q is not NAME=value", line))
				return
			}
			if cfg.Env == nil {
				cfg.Env = map[string]string{}
			}
			cfg.Env[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	} else {
		cfg.TokenEnv, cfg.Env = "", nil
	}
	if err := cfg.Validate(typ); err != nil {
		fail(err)
		return
	}
	var granters []string
	for _, g := range strings.Split(f("granters"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			granters = append(granters, g)
		}
	}
	if len(granters) == 0 {
		fail(errors.New("add at least one approver (a Slack user id like U0123ABCD) — agents need their approval to use this credential"))
		return
	}
	raw, _ := json.Marshal(cfg)
	actor := "ui"
	if p := principal(r); p != "" {
		actor = p
	}

	var existing store.Secret
	exists := false
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if got, e := tx.GetSecret(ns, name); e == nil {
			existing, exists = got, true
		}
		return nil
	})
	switch {
	case exists && existing.Type != typ:
		fail(fmt.Errorf("a %s secret named %s already exists in %s — pick another name", orNone(existing.Type), name, ns))
		return
	case exists:
		if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
			return tx.UpdateSecretMeta(ns, name, f("description"), granters)
		}); err != nil {
			fail(err)
			return
		}
	default:
		if _, err := s.Secrets.CreateSecret(r.Context(), ns, name, typ, f("description"), granters); err != nil {
			fail(err)
			return
		}
	}
	if err := s.Secrets.PutValue(r.Context(), ns, name, raw, actor); err != nil {
		fail(err)
		return
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "oidc.credential_saved", Actor: actor,
			Detail: map[string]any{"namespace": ns, "secret": name, "type": typ, "audience": cfg.TokenAudience(typ)}})
	})
	http.Redirect(w, r, "/ui/federation?saved="+url.QueryEscape(name), http.StatusSeeOther)
}

func orNone(s string) string {
	if s == "" {
		return "plain"
	}
	return s
}

func (s *Server) federationRotate(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeErr(w, http.StatusNotFound, "OIDC issuer not enabled")
		return
	}
	if _, err := s.OIDC.Rotate(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/ui/federation?rotated=1", http.StatusSeeOther)
}

// federationJWKS serves the JWKS from the admin listener as a download, for
// installs whose issuer URL is not publicly reachable (upload it to GCP with
// --jwk-json-path instead).
func (s *Server) federationJWKS(w http.ResponseWriter, _ *http.Request) {
	if s.OIDC == nil {
		writeErr(w, http.StatusNotFound, "OIDC issuer not enabled")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="kube-claw-jwks.json"`)
	writeJSON(w, http.StatusOK, s.OIDC.JWKS())
}

const federationBody = `{{define "actions"}}<div class=page-actions><a class="btn btn-secondary btn-sm" href=/ui/secrets>Back to secrets</a></div>{{end}}
<p class=lede>Let agents reach Google Cloud (and other clouds) without a long-lived key. kube-claw is an OpenID Connect issuer: once an approver grants an agent a federated credential, the agent's pod gets a 10-minute token that the cloud trusts and exchanges for its own short-lived access. Nothing long-lived ever enters the pod.</p>
{{if not .D.Enabled}}<div class="callout callout-warn">{{icon "info"}}<div class=callout-body>The OIDC issuer is not running on this install — check the controller logs for <code>oidc issuer</code>.</div></div>{{else}}
{{if .D.FormErr}}<div class="callout callout-warn">{{icon "info"}}<div class=callout-body>{{.D.FormErr}}</div></div>{{end}}

<div class=section-head><h2 class=mt-0>Issuer</h2></div>
<div class=panel>
<dl class=kv>
<dt>Issuer URL</dt><dd><code>{{.D.Issuer}}</code></dd>
<dt>Discovery</dt><dd>{{if .D.Public}}<a href="{{.D.Discovery}}" target=_blank rel=noopener><code>{{.D.Discovery}}</code></a>{{else}}<code>{{.D.Discovery}}</code>{{end}}</dd>
<dt>Keys (JWKS)</dt><dd>{{if .D.Public}}<a href="{{.D.JWKS}}" target=_blank rel=noopener><code>{{.D.JWKS}}</code></a> · {{end}}<a href=/ui/federation/jwks.json>Download</a></dd>
<dt>Token subject</dt><dd><code>agent:&lt;namespace&gt;:&lt;agent&gt;</code> — e.g. <code>{{.D.ExampleSub}}</code></dd>
</dl>
{{if not .D.Public}}<p class="small muted">This issuer URL isn't a public https address, so clouds can't fetch the keys from it. Download the JWKS and upload it instead (<code>--jwk-json-path</code> below), and re-upload after rotating.</p>{{end}}
</div>

<div class=section-head><h2>Signing keys</h2></div>
<div class=table-wrap><table>
<thead><tr><th>Key id</th><th>Created</th><th></th></tr></thead>
<tbody>{{range .D.Keys}}<tr><td><code>{{.KID}}</code></td><td class=nowrap>{{template "ts" .CreatedAt}}</td><td>{{if .Active}}<span class="badge badge-ok">Signing</span>{{else}}<span class=badge>Verify only</span>{{end}}</td></tr>{{end}}</tbody></table></div>
<form method=post action=/ui/federation/rotate onsubmit="return confirm('Rotate the signing key? New tokens are signed with a new key; the last 3 keys stay published. If you uploaded the JWKS to a cloud, upload it again.')">
<div class=form-actions><button class="btn-secondary btn-sm">Rotate signing key</button></div></form>

<div class=section-head><h2>Federated credentials</h2></div>
<p class=section-note>Agents request these by name with <code>request_secret</code>, exactly like a secret. Approvers get the usual Approve/Deny in Slack; once granted, the agent receives tokens instead of a key.</p>
<div class=table-wrap><table>
<thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Approvers</th><th></th></tr></thead>
<tbody>{{range .D.Creds}}<tr>
<td class=nowrap><code>{{.Name}}</code><div class="small muted">{{.Namespace}}</div></td>
<td><span class=badge>{{.Type}}</span></td>
<td>{{if .Err}}<span class=badge>misconfigured</span> <span class="small muted">{{.Err}}</span>{{else if .Cfg.Provider}}<code class=small>{{.Cfg.Provider}}</code>{{if .Cfg.ServiceAccount}}<div class="small muted">as {{.Cfg.ServiceAccount}}</div>{{end}}{{else}}<code class=small>aud {{.Cfg.Audience}}</code>{{end}}</td>
<td>{{range .Granters}}<code>{{.}}</code> {{end}}</td>
<td class=actions><a class="btn btn-secondary btn-sm" href="/ui/federation?edit={{.Name}}&namespace={{.Namespace}}#form">Edit</a></td>
</tr>{{else}}<tr><td colspan=5 class=empty>No federated credentials yet. Add one below.</td></tr>{{end}}</tbody></table></div>

<div class=section-head id=form><h2>{{if .D.Edit}}Edit {{index .D.Form "name"}}{{else}}Add a federated credential{{end}}</h2></div>
<form method=post action=/ui/federation class="panel">
<div class=field><label for=f-type>Type</label><select id=f-type name=type>
<option value="{{.D.TypeGCP}}" {{if eq (index .D.Form "type") .D.TypeOIDC}}{{else}}selected{{end}}>Google Cloud (Workload Identity Federation)</option>
<option value="{{.D.TypeOIDC}}" {{if eq (index .D.Form "type") .D.TypeOIDC}}selected{{end}}>Other — token file (AWS, Azure, Vault, …)</option></select></div>
<div class=field><label for=f-name>Name</label><input id=f-name name=name required value="{{index .D.Form "name"}}" placeholder="gcp-billing" {{if .D.Edit}}readonly{{end}}></div>
<input type=hidden name=namespace value="{{with index .D.Form "namespace"}}{{.}}{{else}}{{.D.DefaultNS}}{{end}}">
<div class=field><label for=f-desc>What it's for (shown to the agent)</label><input id=f-desc name=description value="{{index .D.Form "description"}}" placeholder="Read-only BigQuery billing export in traego-infra"></div>
<div class=field><label for=f-gr>Approvers</label><input id=f-gr name=granters required value="{{index .D.Form "granters"}}" placeholder="Slack user ids, comma-separated (U0123ABCD)"></div>
<div class=field><label for=f-prov>GCP: workload identity provider</label><input id=f-prov name=provider value="{{index .D.Form "provider"}}" placeholder="projects/123456789/locations/global/workloadIdentityPools/kube-claw/providers/claw"></div>
<div class=field><label for=f-sa>GCP: service account to impersonate (optional)</label><input id=f-sa name=serviceAccount value="{{index .D.Form "serviceAccount"}}" placeholder="billing-reader@my-project.iam.gserviceaccount.com"></div>
<div class=field><label for=f-aud>Audience (optional for GCP)</label><input id=f-aud name=audience value="{{index .D.Form "audience"}}" placeholder="GCP default: https://iam.googleapis.com/&lt;provider&gt; · AWS: sts.amazonaws.com"></div>
<div class=field><label for=f-tenv>Other: env var for the token file</label><input id=f-tenv name=tokenEnv value="{{index .D.Form "tokenEnv"}}" placeholder="AWS_WEB_IDENTITY_TOKEN_FILE (default CLAW_OIDC_TOKEN_FILE)"></div>
<div class=field><label for=f-env>Other: extra env vars (NAME=value per line)</label><textarea id=f-env name=env rows=2 placeholder="AWS_ROLE_ARN=arn:aws:iam::123456789012:role/claw-agent">{{index .D.Form "env"}}</textarea></div>
{{if .D.Edit}}<p class="small muted">Saving applies to agents that already hold a grant on this credential — they are not asked again.</p>{{end}}
<div class=form-actions><button>{{if .D.Edit}}Save changes{{else}}Add credential{{end}}</button>{{if .D.Edit}} <a class="btn btn-secondary" href=/ui/federation>Cancel</a>{{end}}</div>
</form>

<div class=section-head><h2>Set up Google Cloud</h2></div>
<div class=panel>
<p>Run once per GCP project (Cloud Shell works). Replace <code>PROJECT</code>; the pool and provider ids are yours to pick.</p>
<pre class=code-block><code>PROJECT=my-project
PROJECT_NUMBER=$(gcloud projects describe $PROJECT --format='value(projectNumber)')

gcloud iam workload-identity-pools create kube-claw \
  --project=$PROJECT --location=global --display-name="kube-claw agents"

gcloud iam workload-identity-pools providers create-oidc claw \
  --project=$PROJECT --location=global --workload-identity-pool=kube-claw \
  --issuer-uri="{{.D.Issuer}}" \
  --attribute-mapping="google.subject=assertion.sub,attribute.agent=assertion.agent,attribute.namespace=assertion.agent_namespace,attribute.credential=assertion.credential" \
  --attribute-condition="assertion.agent_namespace == '{{.D.DefaultNS}}'"{{if not .D.Public}} \
  --jwk-json-path=kube-claw-jwks.json   # the Download link above{{end}}

# Either grant roles straight to one agent…
gcloud projects add-iam-policy-binding $PROJECT --role=roles/billing.viewer \
  --member="principal://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/kube-claw/subject/{{.D.ExampleSub}}"

# …or let it impersonate a service account (set it on the credential above).
gcloud iam service-accounts add-iam-policy-binding billing-reader@$PROJECT.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/kube-claw/subject/{{.D.ExampleSub}}"</code></pre>
<p class="small muted">Then add a credential above with provider <code>projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/kube-claw/providers/claw</code>. Access is per agent: the <code>subject</code> names exactly one agent, and the kube-claw grant still decides which runs of it get tokens. Full guide: docs/oidc-federation.md.</p>
</div>
{{end}}`
