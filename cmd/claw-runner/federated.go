// Federated credentials (DESIGN.md §28): instead of a long-lived key, the pod
// holds a short-lived kube-claw OIDC token in a file that a cloud's client
// libraries read on every exchange (GCP's external_account config points at it;
// AWS reads AWS_WEB_IDENTITY_TOKEN_FILE). Tokens last ~10 minutes, so the runner
// rewrites each file well before it expires, for as long as the pod lives and
// the grant stays valid.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	kindGCP = "gcp-wif"
	// fedRefreshBefore: renew a token this long before it expires. Comfortably
	// more than a tick, so one failed attempt still leaves time to retry.
	fedRefreshBefore = 4 * time.Minute
	fedTick          = 30 * time.Second
)

type fedToken struct {
	path string
	exp  time.Time
}

type fedRegistry struct {
	mu     sync.Mutex
	tokens map[string]*fedToken // credential name → token file
	start  sync.Once
}

var fedTokens = &fedRegistry{tokens: map[string]*fedToken{}}

// track registers a token file to keep fresh and starts the refresh loop once.
func (f *fedRegistry) track(name, path string, exp time.Time) {
	f.mu.Lock()
	f.tokens[name] = &fedToken{path: path, exp: exp}
	f.mu.Unlock()
	f.start.Do(func() { go f.loop(context.Background()) })
}

func (f *fedRegistry) loop(ctx context.Context) {
	t := time.NewTicker(fedTick)
	defer t.Stop()
	for {
		f.refreshDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (f *fedRegistry) refreshDue(ctx context.Context) {
	f.mu.Lock()
	due := map[string]string{}
	for name, tk := range f.tokens {
		if time.Until(tk.exp) < fedRefreshBefore {
			due[name] = tk.path
		}
	}
	f.mu.Unlock()
	for name, path := range due {
		exp, revoked, err := refreshFederatedToken(ctx, name, path)
		f.mu.Lock()
		switch {
		case revoked:
			// The grant is gone (revoked, or the agent's image/spec changed).
			// Stop refreshing and remove the token so tools fail fast with a
			// clear "no token" instead of using one that is about to lapse.
			delete(f.tokens, name)
			_ = os.Remove(path)
			fmt.Fprintf(os.Stderr, "claw-runner: federated credential %s is no longer granted; token removed\n", name)
		case err != nil:
			fmt.Fprintf(os.Stderr, "claw-runner: refresh federated token %s: %v\n", name, err)
		default:
			if tk, ok := f.tokens[name]; ok {
				tk.exp = exp
			}
		}
		f.mu.Unlock()
	}
}

// refreshFederatedToken asks the controller for a fresh token and swaps it into
// place atomically (a reader never sees a half-written file).
func refreshFederatedToken(ctx context.Context, name, path string) (exp time.Time, revoked bool, err error) {
	ctrl, runID := os.Getenv("CLAW_CONTROLLER_URL"), currentRunIDForRefresh()
	if ctrl == "" || runID == "" {
		return exp, false, fmt.Errorf("no controller binding")
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, fmt.Sprintf("%s/v1/runs/%s/oidc-token", ctrl, runID), body)
	if err != nil {
		return exp, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return exp, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return exp, false, fmt.Errorf("controller returned %s", resp.Status)
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"tokenExpiresAt"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Token == "" {
		return exp, false, fmt.Errorf("bad token response")
	}
	if err := writeAtomic(path, []byte(out.Token)); err != nil {
		return exp, false, err
	}
	return time.Unix(out.ExpiresAt, 0), false, nil
}

// currentRunIDForRefresh is the run the pod's session token is scoped to right
// now. A warm pod's token moves to each new turn's run (installClaimedToken),
// and the controller requires the path's run to match the token's, so read it
// from the token itself (its payload is plain base64url JSON; the controller
// verifies the signature).
var currentRunIDForRefresh = func() string {
	clawTokens.mu.Lock()
	tok := clawTokens.token
	clawTokens.mu.Unlock()
	if p, _, ok := strings.Cut(tok, "."); ok {
		if raw, err := base64.RawURLEncoding.DecodeString(p); err == nil {
			var c struct {
				Run string `json:"run"`
			}
			if json.Unmarshal(raw, &c) == nil && c.Run != "" {
				return c.Run
			}
		}
	}
	return os.Getenv("CLAW_RUN_ID")
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Chmod(0o400); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// gcloudLoginCredFile points the gcloud CLI at a workload-identity credential
// config (the external_account equivalent of activate-service-account).
func gcloudLoginCredFile(ctx context.Context, configPath string) string {
	if !haveCLI("gcloud") {
		return ""
	}
	actx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(actx, "gcloud", "auth", "login", "--cred-file="+configPath, "--quiet").CombinedOutput()
	if err != nil {
		return " (gcloud auth login --cred-file said: " + firstLine(out) + ")"
	}
	return " I've also signed the gcloud CLI in with it."
}

// trackManifestFederated picks up federated credentials the bootstrap
// materialized at startup (Agent.spec.secrets) and starts keeping them fresh.
func trackManifestFederated(ctx context.Context) {
	dir := os.Getenv("CLAW_SECRETS_DIR")
	if dir == "" {
		dir = "/var/run/claw/secrets"
	}
	b, err := os.ReadFile(filepath.Join(dir, ".claw-manifest.json"))
	if err != nil {
		return
	}
	var entries []struct {
		Name, Path, Kind, TokenPath string
		TokenExpiresAt              int64
	}
	if json.Unmarshal(b, &entries) != nil {
		return
	}
	for _, e := range entries {
		if e.TokenPath == "" {
			continue
		}
		fedTokens.track(e.Name, e.TokenPath, time.Unix(e.TokenExpiresAt, 0))
		if e.Kind == kindGCP && e.Path != "" {
			if msg := gcloudLoginCredFile(ctx, e.Path); strings.Contains(msg, "said") {
				fmt.Fprintf(os.Stderr, "claw-runner: %s:%s\n", e.Name, msg)
			}
		}
	}
}

// fetchedSecret is a requested-secret response: an ordinary value, or a
// federated credential (Kind set) with a token and an optional config file.
type fetchedSecret struct {
	Path           string            `json:"path"`
	Content        string            `json:"content"` // base64
	Kind           string            `json:"kind"`
	TokenPath      string            `json:"tokenPath"`
	Token          string            `json:"token"`
	TokenExpiresAt int64             `json:"tokenExpiresAt"`
	Env            map[string]string `json:"env"`
	Subject        string            `json:"subject"`
	ServiceAccount string            `json:"serviceAccount"`
	value          []byte
}

// installFederated writes a federated credential's token (+ config) and wires
// its env for the agent's tools.
func (s *agentSession) installFederated(ctx context.Context, name string, f fetchedSecret) string {
	if err := writeAtomic(f.TokenPath, []byte(f.Token)); err != nil {
		return "Received the credential but failed to write its token: " + err.Error()
	}
	if f.Path != "" && len(f.value) > 0 {
		if err := writeAtomic(f.Path, f.value); err != nil {
			return "Received the credential but failed to write its config: " + err.Error()
		}
	}
	var envs []string
	for k, v := range f.Env {
		_ = os.Setenv(k, v)
		envs = append(envs, "$"+k)
	}
	fedTokens.track(name, f.TokenPath, time.Unix(f.TokenExpiresAt, 0))

	var b bytes.Buffer
	fmt.Fprintf(&b, "Got it — *%s* is installed as a federated credential: no key, just short-lived tokens for `%s` that I refresh automatically.", name, f.Subject)
	if f.Kind == kindGCP {
		fmt.Fprintf(&b, " $GOOGLE_APPLICATION_CREDENTIALS points to its config (%s), which every Google client library and `gcloud` understand.", f.Path)
		if f.ServiceAccount != "" {
			fmt.Fprintf(&b, " Calls run as %s.", f.ServiceAccount)
		}
		b.WriteString(gcloudLoginCredFile(ctx, f.Path))
	} else if len(envs) > 0 {
		fmt.Fprintf(&b, " Set %s (token file: %s).", strings.Join(envs, ", "), f.TokenPath)
	}
	b.WriteString(" Retry your task now.")
	return b.String()
}
