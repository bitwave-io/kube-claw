package adminauth

import (
	"context"
	"html/template"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/traego/kube-claw/internal/apihttp/uiassets"
)

const (
	loginPath  = "/ui/login"
	logoutPath = "/ui/logout"
)

// Account is a local admin user as seen by the authenticator.
type Account struct {
	Name         string
	PasswordHash string // bcrypt
	Disabled     bool
}

// AccountStore is the minimal user-lookup adminauth needs (satisfied by the
// service/store layer; defined here to avoid an import cycle).
type AccountStore interface {
	// LookupUser returns the account by name, or ok=false if it doesn't exist.
	LookupUser(ctx context.Context, name string) (Account, bool)
}

// accountAuthenticator authenticates admins by a session cookie set from an HTML
// sign-in form (username + bcrypt password). It is Interactive: unauthenticated
// browser navigations are redirected to the login page.
type accountAuthenticator struct {
	store         AccountStore
	cookies       *cookieSigner
	secureCookies bool
	oidcEnabled   func() bool // shown on the login page as an alternative, when set
}

func newAccountAuthenticator(store AccountStore, cookieKey []byte, secure bool, oidcEnabled func() bool) *accountAuthenticator {
	if oidcEnabled == nil {
		oidcEnabled = func() bool { return false }
	}
	return &accountAuthenticator{
		store:         store,
		cookies:       newCookieSigner(cookieKey),
		secureCookies: secure,
		oidcEnabled:   oidcEnabled,
	}
}

func (a *accountAuthenticator) Name() string         { return "account" }
func (a *accountAuthenticator) LoginPath() string    { return loginPath }
func (a *accountAuthenticator) CallbackPath() string { return loginPath } // POST target == login page
func (a *accountAuthenticator) LogoutPath() string   { return logoutPath }

// Authenticate verifies the session cookie and that the account still exists and
// is enabled (so disabling/deleting a user invalidates live sessions).
func (a *accountAuthenticator) Authenticate(r *http.Request) (*Identity, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, false
	}
	sc, err := a.cookies.verify(c.Value)
	if err != nil {
		return nil, false
	}
	acct, ok := a.store.LookupUser(r.Context(), sc.Subject)
	if !ok || acct.Disabled {
		return nil, false
	}
	return &Identity{Subject: sc.Subject, Via: "account"}, true
}

// LoginRedirect sends the browser to the sign-in page (preserving where it was
// headed via ?next=).
func (a *accountAuthenticator) LoginRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, loginPath+"?next="+urlQueryEscape(r.URL.Path), http.StatusFound)
}

// Callback here is the login-form POST handler: verify credentials → set cookie.
// (Named Callback to satisfy Interactive; the account flow has no external IdP.)
func (a *accountAuthenticator) Callback(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.renderLogin(w, r, "")
		return
	}
	_ = r.ParseForm()
	user := r.FormValue("username")
	pw := r.FormValue("password")
	acct, ok := a.store.LookupUser(r.Context(), user)
	// bcrypt.CompareHashAndPassword is constant-time-ish; run it even for a
	// missing user against a dummy hash to blunt username enumeration by timing.
	hash := dummyHash
	if ok {
		hash = acct.PasswordHash
	}
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw))
	if !ok || acct.Disabled || err != nil {
		a.renderLogin(w, r, "Invalid username or password.")
		return
	}
	session := a.cookies.sign(sessionCookie{Subject: user, Exp: time.Now().Add(sessionTTL).Unix()})
	http.SetCookie(w, newSessionCookie(sessionCookieName, session, sessionTTL, a.secureCookies))
	next := r.FormValue("next")
	if next == "" || next[0] != '/' {
		next = "/ui"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

// Logout clears the session cookie.
func (a *accountAuthenticator) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, expireSessionCookie(sessionCookieName, a.secureCookies))
	http.Redirect(w, r, loginPath, http.StatusFound)
}

func (a *accountAuthenticator) renderLogin(w http.ResponseWriter, r *http.Request, errMsg string) {
	if errMsg != "" {
		w.WriteHeader(http.StatusUnauthorized)
	}
	_ = loginTmpl.Execute(w, struct {
		Next  string
		Error string
		OIDC  bool
	}{Next: r.URL.Query().Get("next"), Error: errMsg, OIDC: a.oidcEnabled()})
}

// dummyHash is a valid bcrypt hash of a random string, compared against when the
// user doesn't exist so the timing profile matches a real (failed) login.
const dummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// loginTmpl is served before any session exists, so it can't load the gated
// dashboard stylesheet: the shared standalone sheet and the mascot are inlined
// (embedded assets, never user input).
var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=color-scheme content="light dark"><meta name=robots content="noindex,nofollow">
<title>Sign in · kube-claw</title>
<style>` + uiassets.StandaloneCSS() + `</style></head><body>
<div class=sa-wrap>
<div class=sa-brand><img src="` + uiassets.MarkDataURI + `" alt="" width=32 height=32>kube-claw</div>
<form class=sa-card method=post action="/ui/login">
<h1>Sign in</h1>
<p class=sa-sub>Admin console for this kube-claw install.</p>
{{if .Error}}<div class=sa-err role=alert>{{.Error}}</div>{{end}}
<input type=hidden name=next value="{{.Next}}">
<label for=username>Username</label><input id=username name=username autofocus autocomplete=username>
<label for=password>Password</label><input id=password name=password type=password autocomplete=current-password>
<button type=submit>Sign in</button>
{{if .OIDC}}<div class=sa-alt>or</div><a class=sa-sso href="/admin/auth/login">Sign in with SSO</a>{{end}}
</form>
</div></body></html>`))

func urlQueryEscape(s string) string {
	// tiny inline escape for the next= path (avoids importing net/url just here)
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '/' || c == '-' || c == '_' || c == '.' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out = append(out, c)
		} else {
			out = append(out, '%', "0123456789ABCDEF"[c>>4], "0123456789ABCDEF"[c&0xf])
		}
	}
	return string(out)
}
