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
	sso, _ := s.Accounts.ListSSOUsers(r.Context())
	data := struct {
		Users      []userRow
		SSO        []store.SSOUser
		SSODefault string
		OIDC       store.OIDCConfig
		OIDCSet    bool
		NewToken   string
		Me         string
		MeKey      string
		Error      string
		Notice     string
	}{
		Users:      users,
		SSO:        sso,
		SSODefault: s.Accounts.SSODefaultRole(r.Context()),
		OIDC:       oidc,
		OIDCSet:    oidcSet,
		NewToken:   r.URL.Query().Get("token"),
		Me:         adminActor(r),
		MeKey:      principal(r),
		Error:      r.URL.Query().Get("error"),
		Notice:     r.URL.Query().Get("notice"),
	}

	body := `<p class=lede>Everyone who can sign in, and what they can do. <b>Members</b> build and run agents and
workflows and change only what they created. <b>Admins</b> also manage secrets, models, images, people, approvals and
settings. The built-in <b>admin</b> account can't be deleted, disabled or demoted.</p>
{{if .D.Error}}<div class="callout callout-bad">{{icon "alert"}}<div class=callout-body><div class=callout-title>That didn't work</div>{{.D.Error}}</div></div>{{end}}
{{if .D.Notice}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>{{.D.Notice}}</div></div>{{end}}

{{if .D.NewToken}}<div class="callout callout-ok">{{icon "check"}}<div class=callout-body>
<div class=callout-title>New API token. Copy it now; it won't be shown again.</div>
<div class=code-block><span class=code-text id=new-token>{{.D.NewToken}}</span>
<button type=button class="btn-secondary btn-sm" data-copy=new-token>Copy</button></div></div></div>{{end}}

<div class=section-head><h2>Local accounts</h2><a class="btn btn-secondary btn-sm" href="#add-account">{{icon "plus"}}Add account</a></div>
<div class=table-wrap><table>
<thead><tr><th>User</th><th>Role</th><th>Status</th><th>API tokens</th><th>Password</th><th></th></tr></thead>
<tbody>{{range .D.Users}}<tr>
<td class=nowrap><code>{{.Name}}</code>{{if eq .Name $.D.Me}} <span class="badge badge-accent">you</span>{{end}}</td>
<td class=nowrap>{{if eq .Name "admin"}}<span class="badge badge-accent">admin</span>{{else}}<form method=post action=/ui/users class=inline-form>
<input type=hidden name=action value=role><input type=hidden name=user value="{{.Name}}">
<select name=role aria-label="Role for {{.Name}}">{{$r := or .Role "admin"}}<option value="member"{{if eq $r "member"}} selected{{end}}>Member</option><option value="admin"{{if eq $r "admin"}} selected{{end}}>Admin</option></select>
<button class="btn-secondary btn-xs">Set</button></form>{{end}}</td>
<td>{{if .Disabled}}<span class=pill data-state=disabled>disabled</span>{{else}}<span class=pill data-state=active>active</span>{{end}}</td>
<td><div class=token-list>{{range .Tokens}}{{if not .RevokedAt}}<div class=token-item><span class=small>{{if .Label}}{{.Label}}{{else}}<span class=faint>(unlabeled)</span>{{end}}</span>
<form method=post action=/ui/users>
<input type=hidden name=action value=token-revoke><input type=hidden name=tokenId value="{{.ID}}">
<button class="btn-danger btn-xs">Revoke</button></form></div>{{end}}{{end}}</div>
<form method=post action=/ui/users class=inline-form>
<input type=hidden name=action value=token-create><input type=hidden name=user value="{{.Name}}">
<input name=label placeholder="label (e.g. ci)" aria-label="Token label">
<button class="btn-secondary btn-sm">Mint token</button></form>
</td>
<td><form method=post action=/ui/users class=inline-form>
<input type=hidden name=action value=passwd><input type=hidden name=user value="{{.Name}}">
<input name=password type=password placeholder="new password" aria-label="New password" autocomplete=new-password>
<button class="btn-secondary btn-sm">Reset</button></form></td>
<td class=actions><div class=cell-actions>
{{if ne .Name "admin"}}
<form method=post action=/ui/users>
<input type=hidden name=action value=disable><input type=hidden name=user value="{{.Name}}">
<input type=hidden name=disabled value="{{if .Disabled}}0{{else}}1{{end}}">
<button class="btn-secondary btn-sm">{{if .Disabled}}Enable{{else}}Disable{{end}}</button></form>
<form method=post action=/ui/users onsubmit="return confirm('Delete {{.Name}}?')">
<input type=hidden name=action value=delete><input type=hidden name=user value="{{.Name}}">
<button class="btn-danger btn-sm">Delete</button></form>
{{else}}<span class="faint small">built-in</span>{{end}}
</div></td>
</tr>{{else}}<tr><td colspan=6 class=empty>No accounts.</td></tr>{{end}}</tbody></table></div>
<p class="small muted table-note">API tokens act as their account: a member's token can't use the admin API.</p>

<div class=section-head><h2>Single sign-on people</h2>
<form method=post action=/ui/users class=inline-form><input type=hidden name=action value=sso-default>
<label for=sso-def class="small muted nowrap">New SSO sign-ins join as</label>
<select id=sso-def name=role><option value="member"{{if eq .D.SSODefault "member"}} selected{{end}}>Member</option><option value="admin"{{if eq .D.SSODefault "admin"}} selected{{end}}>Admin</option></select>
<button class="btn-secondary btn-xs">Save</button></form></div>
<div class=table-wrap><table>
<thead><tr><th>Person</th><th>Role</th><th>First signed in</th><th>Last seen</th><th></th></tr></thead>
<tbody>{{range .D.SSO}}<tr>
<td class=nowrap>{{.Email}}{{if eq .Email $.D.MeKey}} <span class="badge badge-accent">you</span>{{end}}</td>
<td class=nowrap><form method=post action=/ui/users class=inline-form>
<input type=hidden name=action value=sso-role><input type=hidden name=email value="{{.Email}}">
<select name=role aria-label="Role for {{.Email}}"><option value="member"{{if eq .Role "member"}} selected{{end}}>Member</option><option value="admin"{{if eq .Role "admin"}} selected{{end}}>Admin</option></select>
<button class="btn-secondary btn-xs">Set</button></form></td>
<td class=nowrap>{{template "ts" .FirstSeen}}</td>
<td class=nowrap>{{template "ts" .LastSeen}}</td>
<td class=actions><form method=post action=/ui/users onsubmit="return confirm('Forget {{.Email}}? They get the default role if they sign in again.')">
<input type=hidden name=action value=sso-forget><input type=hidden name=email value="{{.Email}}">
<button class="btn-ghost btn-xs">Forget</button></form></td>
</tr>{{else}}<tr><td colspan=5 class=empty>{{if .D.OIDC.Enabled}}Nobody has signed in with SSO yet.{{else}}SSO is off — set it up below to let your team sign in with their work accounts.{{end}}</td></tr>{{end}}</tbody></table></div>

<div class=grid-2 id=add-account>
<div>
<div class=section-head><h2>Add account</h2></div>
<form method=post action=/ui/users class="panel form">
<input type=hidden name=action value=create>
<div class=field><label for=u-name>Username</label><input id=u-name name=user placeholder="alice" required autocomplete=off></div>
<div class=field><label for=u-pw>Password</label><input id=u-pw name=password type=password placeholder="min 8 chars" required autocomplete=new-password></div>
<div class=field><label for=u-role>Role</label><select id=u-role name=role><option value=member selected>Member — builds agents and workflows</option><option value=admin>Admin — runs the install</option></select></div>
<div class=form-actions><button type=submit>Create account</button></div>
</form>
</div>
<div>
<div class=section-head><h2>Single sign-on (OIDC)</h2>{{if .D.OIDC.Enabled}}<span class=pill data-state=enabled>enabled</span>{{else}}<span class=pill>off</span>{{end}}</div>
<form method=post action=/ui/users class="panel form">
<input type=hidden name=action value=oidc>
<p class="muted small mb-0">Optional. When enabled, the sign-in page offers "Sign in with SSO"; local accounts remain available as a fallback.</p>
<div class=field><label for=o-issuer>Issuer URL</label><input id=o-issuer name=issuer value="{{.D.OIDC.Issuer}}" placeholder="https://accounts.google.com"></div>
<div class=field><label for=o-client>Client ID</label><input id=o-client name=clientID value="{{.D.OIDC.ClientID}}"></div>
<div class=field><label for=o-secret>Client secret</label><input id=o-secret name=clientSecret type=password placeholder="blank = keep existing" autocomplete=off>
<div class=help>Write-only, encrypted at rest. Leave blank to keep the stored secret.</div></div>
<div class=field><label for=o-redirect>Redirect URL</label><input id=o-redirect name=redirectURL value="{{.D.OIDC.RedirectURL}}" placeholder="https://<admin-host>/admin/auth/callback"></div>
<div class=field><label for=o-domains>Allowed email domains</label><input id=o-domains name=allowedDomains value="{{range $i,$d := .D.OIDC.AllowedDomains}}{{if $i}},{{end}}{{$d}}{{end}}" placeholder="comma-separated, blank = any"></div>
<label class=check><input type=checkbox name=enabled value=1 {{if .D.OIDC.Enabled}}checked{{end}}> Enable OIDC sign-in</label>
<div class=form-actions><button type=submit>Save SSO settings</button></div>
</form>
</div>
</div>`
	s.renderDash(w, r, "users", "People", body, data)
}

func (s *Server) usersSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor := adminActor(r)
	ctx := r.Context()
	redirect, notice := "/ui/users", ""
	var err error
	switch r.FormValue("action") {
	case "create":
		role := r.FormValue("role")
		if role == "" {
			role = store.RoleAdmin
		}
		err = s.Accounts.CreateUserWithRole(ctx, r.FormValue("user"), r.FormValue("password"), role, actor)
		notice = "Created " + r.FormValue("user") + " (" + role + ")."
	case "passwd":
		err = s.Accounts.SetPassword(ctx, r.FormValue("user"), r.FormValue("password"), actor)
		notice = "Password reset."
	case "disable":
		err = s.Accounts.SetDisabled(ctx, r.FormValue("user"), r.FormValue("disabled") == "1", actor)
	case "delete":
		err = s.Accounts.DeleteUser(ctx, r.FormValue("user"), actor)
		notice = "Deleted " + r.FormValue("user") + "."
	case "role":
		err = s.Accounts.SetRole(ctx, r.FormValue("user"), r.FormValue("role"), actor)
		notice = r.FormValue("user") + " is now " + r.FormValue("role") + "."
	case "sso-role":
		err = s.Accounts.SetSSORole(ctx, r.FormValue("email"), r.FormValue("role"), actor)
		notice = r.FormValue("email") + " is now " + r.FormValue("role") + "."
	case "sso-forget":
		err = s.Accounts.ForgetSSOUser(ctx, r.FormValue("email"), actor)
	case "sso-default":
		err = s.Accounts.SetSSODefaultRole(ctx, r.FormValue("role"), actor)
		notice = "New SSO sign-ins now join as " + r.FormValue("role") + "."
	case "token-create":
		var raw string
		raw, err = s.Accounts.MintToken(ctx, r.FormValue("user"), r.FormValue("label"), actor)
		if err == nil {
			http.Redirect(w, r, "/ui/users?token="+raw, http.StatusSeeOther)
			return
		}
	case "token-revoke":
		err = s.Accounts.RevokeToken(ctx, r.FormValue("tokenId"), actor)
	case "oidc":
		var domains []string
		for _, d := range strings.Split(r.FormValue("allowedDomains"), ",") {
			if d = strings.TrimSpace(d); d != "" {
				domains = append(domains, d)
			}
		}
		err = s.Accounts.SetOIDCConfig(ctx, r.FormValue("issuer"), r.FormValue("clientID"),
			r.FormValue("clientSecret"), r.FormValue("redirectURL"), domains, r.FormValue("enabled") == "1", actor)
		notice = "Saved SSO settings."
	}
	if err != nil {
		redirectError(w, r, redirect, err.Error())
		return
	}
	if notice != "" {
		redirectNotice(w, r, redirect, notice)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}
