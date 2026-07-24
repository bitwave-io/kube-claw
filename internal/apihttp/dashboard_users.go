package apihttp

import (
	"net/http"
	"strings"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// adminActor returns the signed-in admin's subject for audit/display ("" when
// running in the insecure dev mode with no identity).
func adminActor(r *http.Request) string {
	if id, ok := adminauth.IdentityFrom(r.Context()); ok {
		return id.Subject
	}
	return ""
}

// usersPage: manage local admin accounts, their API tokens, and OIDC SSO config.
// A freshly-minted API token is shown ONCE (via ?token= after creation) and never
// stored in the clear.
func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	type userRow struct {
		store.User
		Tokens []store.APIToken
	}
	var users []userRow
	if list, err := s.Accounts.ListUsers(r.Context()); err == nil {
		for _, u := range list {
			toks, _ := s.Accounts.ListTokens(r.Context(), u.Name)
			users = append(users, userRow{User: u, Tokens: toks})
		}
	}
	oidc, oidcSet := s.Accounts.GetOIDCConfig(r.Context())
	data := struct {
		Users    []userRow
		OIDC     store.OIDCConfig
		OIDCSet  bool
		NewToken string
		Me       string
	}{
		Users:    users,
		OIDC:     oidc,
		OIDCSet:  oidcSet,
		NewToken: r.URL.Query().Get("token"),
		Me:       adminActor(r),
	}

	body := `<p class=mut>Local admin accounts sign in at <code>/ui/login</code>. The <b>admin</b> account
is seeded at install and can't be deleted or disabled. API tokens authenticate the <code>claw</code>
CLI / CI (<code>CLAW_API_TOKEN</code>) and are shown once at creation.</p>

{{if .D.NewToken}}<div style="background:#e6f4ea;border:1px solid #b7dfc0;padding:.8rem;border-radius:6px;margin:.6rem 0">
<b>New API token — copy it now, it won't be shown again:</b><br><code style="word-break:break-all">{{.D.NewToken}}</code></div>{{end}}

<h2>Accounts</h2>
<table><tr><th>User</th><th>Status</th><th>API tokens</th><th></th></tr>
{{range .D.Users}}<tr>
<td><code>{{.Name}}</code>{{if eq .Name $.D.Me}} <span class=mut>(you)</span>{{end}}</td>
<td class=mut>{{if .Disabled}}<span style="color:#c5221f">disabled</span>{{else}}active{{end}}</td>
<td class=mut>{{range .Tokens}}{{if not .RevokedAt}}<div>{{if .Label}}{{.Label}}{{else}}(unlabeled){{end}}
<form method=post action=/ui/users style="display:inline;margin:0">
<input type=hidden name=action value=token-revoke><input type=hidden name=tokenId value="{{.ID}}">
<button style="padding:0 .4rem">revoke</button></form></div>{{end}}{{else}}—{{end}}
<form method=post action=/ui/users style="display:flex;gap:.3rem;margin:.3rem 0">
<input type=hidden name=action value=token-create><input type=hidden name=user value="{{.Name}}">
<input name=label placeholder="label (e.g. ci)" style="padding:.2rem">
<button>Mint token</button></form>
</td>
<td style="display:flex;gap:.4rem;flex-wrap:wrap">
<form method=post action=/ui/users style=margin:0>
<input type=hidden name=action value=passwd><input type=hidden name=user value="{{.Name}}">
<input name=password type=password placeholder="new password" style="padding:.2rem">
<button>Reset pw</button></form>
{{if ne .Name "admin"}}
<form method=post action=/ui/users style=margin:0>
<input type=hidden name=action value=disable><input type=hidden name=user value="{{.Name}}">
<input type=hidden name=disabled value="{{if .Disabled}}0{{else}}1{{end}}">
<button>{{if .Disabled}}Enable{{else}}Disable{{end}}</button></form>
<form method=post action=/ui/users style=margin:0 onsubmit="return confirm('Delete {{.Name}}?')">
<input type=hidden name=action value=delete><input type=hidden name=user value="{{.Name}}">
<button style="background:#c5221f;border-color:#c5221f">Delete</button></form>
{{end}}
</td>
</tr>{{else}}<tr><td colspan=4 class=mut>No accounts.</td></tr>{{end}}</table>
<h3>Add account</h3>
<form method=post action=/ui/users>
<input type=hidden name=action value=create>
<label>Username <input name=user placeholder="alice" required></label>
<label>Password <input name=password type=password placeholder="min 8 chars" required></label>
<button type=submit>Create</button>
</form>

<h2>Single sign-on (OIDC)</h2>
<p class=mut>Optional. When enabled, the sign-in page offers "Sign in with SSO". Local accounts always
remain available as a fallback. The client secret is write-only (encrypted at rest); leave it blank to
keep the stored secret.</p>
<form method=post action=/ui/users>
<input type=hidden name=action value=oidc>
<label>Issuer URL <input name=issuer value="{{.D.OIDC.Issuer}}" placeholder="https://accounts.google.com" style="width:24rem"></label><br>
<label>Client ID <input name=clientID value="{{.D.OIDC.ClientID}}" style="width:24rem"></label><br>
<label>Client secret <input name=clientSecret type=password placeholder="blank = keep existing"></label><br>
<label>Redirect URL <input name=redirectURL value="{{.D.OIDC.RedirectURL}}" placeholder="https://<admin-host>/admin/auth/callback" style="width:24rem"></label><br>
<label>Allowed email domains <input name=allowedDomains value="{{range $i,$d := .D.OIDC.AllowedDomains}}{{if $i}},{{end}}{{$d}}{{end}}" placeholder="comma-separated, blank = any"></label><br>
<label><input type=checkbox name=enabled value=1 {{if .D.OIDC.Enabled}}checked{{end}}> enable OIDC sign-in</label><br>
<button type=submit>Save SSO settings</button>
</form>`
	s.renderDash(w, "users", "Users", body, data)
}

func (s *Server) usersSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor := adminActor(r)
	redirect := "/ui/users"
	switch r.FormValue("action") {
	case "create":
		if err := s.Accounts.CreateUser(r.Context(), r.FormValue("user"), r.FormValue("password"), actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "passwd":
		if err := s.Accounts.SetPassword(r.Context(), r.FormValue("user"), r.FormValue("password"), actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "disable":
		if err := s.Accounts.SetDisabled(r.Context(), r.FormValue("user"), r.FormValue("disabled") == "1", actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "delete":
		if err := s.Accounts.DeleteUser(r.Context(), r.FormValue("user"), actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "token-create":
		raw, err := s.Accounts.MintToken(r.Context(), r.FormValue("user"), r.FormValue("label"), actor)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		redirect = "/ui/users?token=" + raw
	case "token-revoke":
		if err := s.Accounts.RevokeToken(r.Context(), r.FormValue("tokenId"), actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case "oidc":
		var domains []string
		for _, d := range strings.Split(r.FormValue("allowedDomains"), ",") {
			if d = strings.TrimSpace(d); d != "" {
				domains = append(domains, d)
			}
		}
		if err := s.Accounts.SetOIDCConfig(r.Context(), r.FormValue("issuer"), r.FormValue("clientID"),
			r.FormValue("clientSecret"), r.FormValue("redirectURL"), domains, r.FormValue("enabled") == "1", actor); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}
