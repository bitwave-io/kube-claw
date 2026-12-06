package apihttp

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/traego/kube-claw/internal/apihttp/uiassets"
	"github.com/traego/kube-claw/internal/artifacts"
	"github.com/traego/kube-claw/internal/oidcissuer"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// UIServer serves ONLY the token-gated public pages — the one-time secret-intake
// form (DESIGN.md §8.3) and time-bound artifact share links. It runs on a
// SEPARATE listener from the internal API so an Ingress misconfig can never
// reach /v1/* — this mux has no other routes registered.
type UIServer struct {
	Addr      string
	Secrets   *secrets.Service
	Artifacts *artifacts.Service
	// OIDC, when set, publishes the issuer's discovery doc + JWKS here — the
	// public listener — so clouds can verify kube-claw tokens. Public keys only.
	// The Ingress routes all of "/" here, so the issuer's /.well-known/* is
	// reachable at the root with no chart change.
	OIDC *oidcissuer.Issuer
	// Console, when set, is the admin console handler (Server.ConsoleHandler):
	// this listener then also serves /ui/*, /admin/auth/* and the bare host, so
	// the Ingress can send EVERYTHING here with one "/" rule and the controller
	// decides what is public. Privileged /v1/* is never mounted here. Set only
	// when the install exposes its console (chart ui.ingress.adminUI).
	Console http.Handler
}

func (s *UIServer) NeedLeaderElection() bool { return false }

func (s *UIServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ui/secret-intake/{token}", s.form)
	mux.HandleFunc("POST /ui/secret-intake/{token}", s.submit)
	mux.HandleFunc("GET /d/{token}", s.artifact)
	if s.Console != nil {
		// The console's own routes, delegated to the same auth-gated handler the
		// admin listener serves. The more specific /ui/secret-intake/{token}
		// patterns above still win for intake links.
		mux.Handle("/ui", s.Console)
		mux.Handle("/ui/", s.Console)
		mux.Handle("/admin/auth/", s.Console)
		mux.Handle("GET /{$}", s.Console) // bare host → /ui redirect
	}
	if s.OIDC != nil {
		// At <issuer path>/.well-known/* — the root for a bare-host issuer.
		prefix := s.OIDC.RoutePrefix()
		mux.HandleFunc("GET "+prefix+oidcissuer.DiscoveryPath, s.oidcDiscovery)
		mux.HandleFunc("GET "+prefix+oidcissuer.JWKSPath, s.oidcJWKS)
	}
	return mux
}

func (s *UIServer) Start(ctx context.Context) error {
	// This listener is the public secret-intake / artifact surface, so it gets
	// full timeouts (not just ReadHeaderTimeout) to blunt slowloris and idle
	// resource exhaustion (review Finding #12).
	srv := &http.Server{
		Addr:              s.Addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	logf.Log.WithName("ui").Info("serving secret-intake UI", "addr", s.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// standaloneHead opens a session-less page (this listener has no stylesheet
// route): the shared standalone sheet and the mascot are inlined. Both are
// compile-time embedded assets, never user input.
func standaloneHead(title string) string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex,nofollow">
<title>` + title + ` · kube-claw</title>
<style>` + uiassets.StandaloneCSS() + `</style></head><body>
<div class="sa-wrap wide"><div class="sa-brand"><img src="` + uiassets.MarkDataURI + `" alt="" width="32" height="32">kube-claw</div>`
}

var intakeForm = template.Must(template.New("intake").Parse(standaloneHead("Submit a secret") + `
<form class="sa-card" method="POST" action="/ui/secret-intake/{{.Token}}">
<h1>Submit secret value</h1>
<p class="sa-sub">This is a one-time link. The value is encrypted and never echoed back.</p>
<label for="value">Secret value</label>
<textarea id="value" name="value" rows="10" placeholder="paste secret value" autocomplete="off" spellcheck="false" autofocus></textarea>
<button type="submit">Submit securely</button>
</form>
<p class="sa-note">After submitting, this link stops working.</p>
</div></body></html>`))

var intakeStored = standaloneHead("Secret stored") + `
<div class="sa-card sa-center">
<div class="sa-ok"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg></div>
<h1>Stored.</h1>
<p class="sa-sub">The secret was encrypted and saved. This link is now spent.</p>
</div>
</div></body></html>`

func (s *UIServer) form(w http.ResponseWriter, r *http.Request) {
	// Do not validate the token on GET (avoid consuming it / leaking validity to
	// URL-preview bots). Just render the form.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = intakeForm.Execute(w, map[string]string{"Token": r.PathValue("token")})
}

func (s *UIServer) submit(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	// Bound the request body before parsing so a huge upload can't exhaust memory
	// (review Finding #12). A secret value comfortably fits in 1 MiB.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	value := r.PostFormValue("value")
	if value == "" {
		http.Error(w, "value is required", http.StatusBadRequest)
		return
	}

	err := s.Secrets.SubmitIntake(r.Context(), token, []byte(value))
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, intakeStored)
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrTokenUsed), errors.Is(err, store.ErrTokenExpired):
		// Generic 404 for all three — no oracle distinguishing unknown/used/expired.
		http.Error(w, "invalid or expired link", http.StatusNotFound)
	default:
		logf.Log.WithName("ui").Error(err, "intake submit failed") // never logs the value
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// artifact serves a published document behind its time-bound share token, as raw
// markdown — the link is made to be handed to another tool (curl, an agent's URL
// fetch), and serving text keeps this listener free of rendered-HTML/XSS surface.
// Tokens are multi-read until expiry; an expired or reshared link gets a 410
// telling the reader how to get a fresh one.
func (s *UIServer) artifact(w http.ResponseWriter, r *http.Request) {
	a, expires, err := s.Artifacts.Resolve(r.Context(), r.PathValue("token"))
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store") // the link outlives caches, not vice versa
		w.Header().Set("Expires", expires.UTC().Format(http.TimeFormat))
		fmt.Fprint(w, a.Content)
	case errors.Is(err, store.ErrTokenExpired):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusGone)
		fmt.Fprintf(w, "This share link expired at %s or was replaced by a newer one.\n"+
			"Ask the bot to reshare the document in the original Slack thread to get a fresh link.\n",
			expires.UTC().Format(time.RFC3339))
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "invalid link", http.StatusNotFound)
	default:
		logf.Log.WithName("ui").Error(err, "artifact resolve failed")
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
