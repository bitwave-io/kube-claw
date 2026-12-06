package apihttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/oidcissuer"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

type loginReq struct {
	Token string `json:"token"`
	RunID string `json:"runId"`
}

// Access tokens must outlive any gap between runner→controller calls but stay
// short enough that a leaked token ages out fast; the refresh token lets a warm
// session pod renew indefinitely (it re-derives secret scopes each time), so the
// access TTL no longer has to exceed the session idle timeout.
const (
	accessTokenTTL  = 30 * time.Minute
	refreshTokenTTL = 24 * time.Hour
)

// login is the /login token exchange (DESIGN.md §9). It verifies the platform
// credential, confirms the calling pod is a kube-claw pod for this run (pod
// identity from the token's bound claims), and issues a scoped claw session token.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" || req.RunID == "" {
		writeErr(w, http.StatusBadRequest, "token and runId are required")
		return
	}
	lg := logf.Log.WithName("login").WithValues("run", req.RunID)

	principal, err := s.Identity.Verify(r.Context(), req.Token)
	if err != nil {
		s.auditLoginFail(r.Context(), req.RunID, "verify: "+err.Error())
		writeErr(w, http.StatusUnauthorized, "credential verification failed")
		return
	}

	// Load the run and the pod the token is bound to, and check they line up.
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(req.RunID)
		run = got
		return e
	}); err != nil {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}

	var pod corev1.Pod
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: principal.Namespace, Name: principal.PodName}, &pod); err != nil {
		s.auditLoginFail(r.Context(), req.RunID, "pod load: "+err.Error())
		writeErr(w, http.StatusUnauthorized, "attestation failed")
		return
	}
	if reason := attestPod(&pod, principal.PodUID, run); reason != "" {
		s.auditLoginFail(r.Context(), req.RunID, reason)
		writeErr(w, http.StatusUnauthorized, "attestation failed")
		return
	}

	// Which secrets does this run currently have valid grants for?
	allowed, err := s.grantedSecretNames(r.Context(), run)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	expiresAt := time.Now().Add(accessTokenTTL).Unix()
	tok, err := s.Signer.Issue(req.RunID, allowed, accessTokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	refresh, err := s.Signer.IssueRefresh(req.RunID, principal.PodName, principal.PodUID, refreshTokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "workload.login", RunID: req.RunID, Actor: principal.ServiceAccount})
	})
	lg.Info("login ok", "pod", principal.PodName, "secrets", len(allowed))
	writeJSON(w, http.StatusOK, map[string]any{
		"token": tok, "refreshToken": refresh, "expiresAt": expiresAt, "secrets": allowed,
	})
}

// refreshToken exchanges a valid refresh token for a fresh access token. Secret
// scopes are re-derived from the run's CURRENT grants, so a mid-session
// approval or revocation is reflected in the next refreshed token. The refresh
// token itself is returned unchanged — it is bounded by refreshTokenTTL and
// dies with the signer key on controller restart (the runner then falls back to
// a full /login with its projected SA token).
//
// The signature alone is NOT sufficient: the token is bound to the pod that
// logged in, and the same attestation as /login re-runs here — that exact pod
// (by name AND uid) must still exist, in the run's namespace, labelled for the
// run, under the agent's ServiceAccount. A refresh token copied off a pod stops
// minting access tokens the moment the pod is gone.
func (s *Server) refreshToken(w http.ResponseWriter, r *http.Request) {
	claims, err := s.Signer.VerifyRefresh(bearer(r))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(claims.RunID)
		run = got
		return e
	}); err != nil {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	var pod corev1.Pod
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: run.AgentNamespace, Name: claims.PodName}, &pod); err != nil {
		s.auditRefreshFail(r.Context(), claims.RunID, "pod load: "+err.Error())
		writeErr(w, http.StatusUnauthorized, "attestation failed")
		return
	}
	if reason := attestPod(&pod, claims.PodUID, run); reason != "" {
		s.auditRefreshFail(r.Context(), claims.RunID, reason)
		writeErr(w, http.StatusUnauthorized, "attestation failed")
		return
	}
	allowed, err := s.grantedSecretNames(r.Context(), run)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	expiresAt := time.Now().Add(accessTokenTTL).Unix()
	tok, err := s.Signer.Issue(claims.RunID, allowed, accessTokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "workload.token_refreshed", RunID: claims.RunID, Actor: "runner"})
	})
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expiresAt": expiresAt, "secrets": allowed})
}

// attestPod verifies the pod is a kube-claw run pod for this run. Returns "" on
// success or a reason string on failure (DESIGN.md §9 checks).
func attestPod(pod *corev1.Pod, tokenPodUID string, run store.Run) string {
	if string(pod.UID) != tokenPodUID {
		return "pod uid mismatch (token vs pod)"
	}
	if pod.Namespace != run.AgentNamespace {
		return "pod namespace mismatch"
	}
	if pod.Labels["claw.run/run-id"] != run.ID {
		return "pod is not labelled for this run"
	}
	if pod.Spec.ServiceAccountName != "claw-agent-"+run.AgentName {
		return "pod service account mismatch"
	}
	return ""
}

func (s *Server) grantedSecretNames(ctx context.Context, run store.Run) ([]string, error) {
	var agent clawv1alpha1.Agent
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: run.AgentNamespace, Name: run.AgentName}, &agent); err != nil {
		return nil, fmt.Errorf("load agent: %w", err)
	}
	var allowed []string
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		for _, sref := range agent.Spec.Secrets {
			sec, err := tx.GetSecret(agent.Namespace, sref.Name)
			if err != nil {
				continue
			}
			dHash := secrets.DeliveryHash(sref.Delivery.Path, sref.Delivery.Mode, sref.Delivery.Env)
			if _, gerr := tx.FindValidGrant(agent.Namespace, agent.Name, sec.ID,
				agent.Status.SelectedImageDigest, agent.Status.AgentSpecHash, dHash); gerr == nil {
				allowed = append(allowed, sref.Name)
			}
		}
		return nil
	})
	return allowed, err
}

func (s *Server) auditLoginFail(ctx context.Context, runID, reason string) {
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "workload.login_failed", RunID: runID, Detail: map[string]any{"reason": reason}})
	})
}

func (s *Server) auditRefreshFail(ctx context.Context, runID, reason string) {
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.AppendAudit(store.AuditEvent{Type: "workload.token_refresh_failed", RunID: runID, Detail: map[string]any{"reason": reason}})
	})
}

// materializeSecret is one secret payload returned to the bootstrap.
type materializeSecret struct {
	Name        string            `json:"name"`
	Description string            `json:"description"` // usage context for the agent (not the value)
	Path        string            `json:"path"`
	Mode        string            `json:"mode"`
	Env         map[string]string `json:"env"`
	Content     string            `json:"content"` // base64 of plaintext
	// Federated credentials (DESIGN.md §28) also carry a minted token the
	// bootstrap writes to TokenPath; the runner keeps it fresh. Kind is the
	// secret type ("" for an ordinary secret).
	Kind           string `json:"kind,omitempty"`
	TokenPath      string `json:"tokenPath,omitempty"`
	Token          string `json:"token,omitempty"`
	TokenExpiresAt int64  `json:"tokenExpiresAt,omitempty"`
}

// materialize returns the approved, decrypted secret payloads for a run. Authn
// is the claw session token issued by /login (bearer), scoped to this run.
func (s *Server) materialize(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	claims, err := s.Signer.Verify(bearer(r))
	if err != nil || claims.RunID != runID {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}

	var run store.Run
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetRun(runID)
		run = got
		return e
	}); err != nil {
		writeErr(w, http.StatusNotFound, "run not found")
		return
	}
	var agent clawv1alpha1.Agent
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: run.AgentNamespace, Name: run.AgentName}, &agent); err != nil {
		writeErr(w, http.StatusInternalServerError, "load agent")
		return
	}

	// Re-check the LIVE grants, not just the token's cached scope. A token stays
	// valid for its full TTL, but a grant revoked mid-flight must stop working on
	// the next materialize — otherwise revocation is ineffective for up to the
	// token lifetime (review Finding #3). This is lifetime-neutral: we do NOT
	// shorten the token or invalidate it (that reintroduces the warm-session
	// 401-deaf failure mode), we just intersect the token scope with the grants
	// that are still valid right now.
	live, err := s.grantedSecretNames(r.Context(), run)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "check grants")
		return
	}
	granted := make(map[string]bool, len(live))
	for _, n := range live {
		granted[n] = true
	}

	out := []materializeSecret{}
	for _, sref := range agent.Spec.Secrets {
		if !claims.Allows(sref.Name) {
			continue // token not scoped to this secret
		}
		if !granted[sref.Name] {
			continue // grant revoked/no-longer-valid since the token was issued
		}
		var sec store.Secret
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if got, e := tx.GetSecret(agent.Namespace, sref.Name); e == nil {
				sec = got
			}
			return nil
		})
		desc := sec.Description
		if oidcissuer.IsFederated(sec.Type) {
			grant, ok := s.validGrant(r.Context(), run, sec)
			if !ok {
				continue
			}
			p, err := s.federatedFor(r.Context(), run, sec, grant)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "materialize "+sref.Name+": "+err.Error())
				return
			}
			env := map[string]string{}
			for k, v := range sref.Delivery.Env {
				env[k] = v
			}
			for k, v := range p.Env {
				env[k] = v // the federated layout wins: it knows where the files are
			}
			out = append(out, materializeSecret{
				Name: sref.Name, Description: desc, Path: p.ConfigPath, Mode: "0400", Env: env, Content: p.Config,
				Kind: p.Kind, TokenPath: p.TokenPath, Token: p.Token, TokenExpiresAt: p.ExpiresAt,
			})
			s.auditMint(r.Context(), runID, sec, p, "materialize")
			continue
		}
		val, err := s.Secrets.GetValue(r.Context(), agent.Namespace, sref.Name)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "materialize "+sref.Name)
			return
		}
		out = append(out, materializeSecret{
			Name: sref.Name, Description: desc, Path: sref.Delivery.Path, Mode: sref.Delivery.Mode,
			Env: sref.Delivery.Env, Content: base64.StdEncoding.EncodeToString(val),
		})
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			return tx.AppendAudit(store.AuditEvent{Type: "secret.materialized", RunID: runID, Detail: map[string]any{"secret": sref.Name}})
		})
	}
	// The agent's own private secrets (DESIGN.md §29). These need no grant and
	// no token scope: holding them is a property of the agent, decided here from
	// the run the session token was issued for — never from anything the pod
	// says. They are withheld (not an error) when the run's trigger isn't the
	// owner's or the agent no longer matches what the owner confirmed; the run
	// engine already refuses to start such a run, so this is the second lock.
	if s.AgentSecrets != nil {
		rows, v, err := s.AgentSecrets.Judge(r.Context(), &agent, run)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "check private secrets")
			return
		}
		if v.Private && v.OK() {
			opened, err := s.AgentSecrets.Open(rows)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "materialize private secrets")
				return
			}
			for _, o := range opened {
				out = append(out, materializeSecret{Name: o.Name, Description: o.Description, Path: o.Path,
					Mode: "0400", Content: base64.StdEncoding.EncodeToString(o.Value)})
			}
			_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
				return tx.AppendAudit(store.AuditEvent{Type: "agentsecret.materialized", RunID: runID,
					Detail: map[string]any{"agent": agent.Namespace + "/" + agent.Name, "count": len(opened)}})
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	return strings.TrimPrefix(h, "Bearer ")
}
