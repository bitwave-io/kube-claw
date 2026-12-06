package apihttp

import (
	"encoding/json"
	"net/http"
	"time"

	slackrouter "github.com/traego/kube-claw/internal/router/slack"
	"github.com/traego/kube-claw/internal/store"
)

// claimNextTurn lets a warm session pod claim the next pending turn (Slack
// follow-up message) in its thread. 204 when there's nothing pending.
func (s *Server) claimNextTurn(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	if !s.authSession(r, sid) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	pod := r.URL.Query().Get("pod")
	var run store.Run
	var ok bool
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, claimed, e := tx.ClaimNextPendingTurn(sid, pod)
		run, ok = got, claimed
		return e
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// The agent was disabled while this session was warm: don't serve the turn
	// (the run engine would have failed it had it got there first). The pod
	// sees nothing pending and idles out as usual.
	if s.agentDisabled(r.Context(), run.AgentNamespace, run.AgentName) {
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if e := tx.MarkRunFailed(run.ID); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "agentrun.failed", RunID: run.ID, Actor: "apihttp",
				Detail: map[string]any{"reason": "agent " + run.AgentNamespace + "/" + run.AgentName + " is disabled"}})
		})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// A warm pod of an agent that holds a private secret already has the value
	// on its tmpfs, so a follow-up turn gets the same check a new run does: the
	// trigger must be the owner's and the agent must still match what the owner
	// confirmed (DESIGN.md §29). Otherwise the turn is refused, not served.
	if _, _, v, verr := s.privateVerdict(r.Context(), run); verr != nil || !v.OK() {
		reason := v.Denied
		if reason == "" && v.Locked != "" {
			reason = "private secret locked: " + v.Locked
		}
		if verr != nil {
			reason = "private secret check failed"
		}
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			if e := tx.MarkRunFailed(run.ID); e != nil {
				return e
			}
			return tx.AppendAudit(store.AuditEvent{Type: "agentrun.failed", RunID: run.ID, Actor: "apihttp",
				Detail: map[string]any{"reason": reason}})
		})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// A warm pod's access token is bound to the run it logged in for; every later
	// turn is a DIFFERENT run, so run-scoped calls (request_secret, outputs) would
	// 401 with the login-run token. Hand back a fresh token scoped to THIS run so
	// the pod can install it before serving the turn. The pod already proved its
	// identity via the session token (authSession) and ClaimNextPendingTurn only
	// returns a run for this session+pod, so no re-attestation is needed here.
	allowed, err := s.grantedSecretNames(r.Context(), run)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	expiresAt := time.Now().Add(accessTokenTTL).Unix()
	tok, err := s.Signer.Issue(run.ID, allowed, accessTokenTTL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var in struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal([]byte(run.Input), &in)
	writeJSON(w, http.StatusOK, map[string]any{
		"runId": run.ID, "input": in.Text,
		"token": tok, "expiresAt": expiresAt, "secrets": allowed,
	})
}

// sessionSleep is called by a warm pod when it idles out — it adds a 💤 to the
// thread's top-level message (the session id IS that message's ts) so the channel
// sees the agent went to sleep.
func (s *Server) sessionSleep(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	if !s.authSession(r, sid) {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	if s.Notifier != nil {
		var channel string
		_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
			runs, e := tx.ListRunsBySession(sid, 1)
			if e == nil && len(runs) > 0 {
				channel = slackrouter.SlackChannel(runs[0].Source)
			}
			return e
		})
		if channel != "" {
			_ = s.Notifier.AddReaction(r.Context(), channel, sid, "zzz")
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type setPromptReq struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Content   string `json:"content"`
}

func (s *Server) setPrompt(w http.ResponseWriter, r *http.Request) {
	var req setPromptReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.Content == "" {
		writeErr(w, http.StatusBadRequest, "name and content are required")
		return
	}
	if req.Namespace == "" {
		req.Namespace = "claw-agents"
	}
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		return tx.SetPrompt(store.Prompt{AgentNamespace: req.Namespace, AgentName: req.Name, Content: req.Content})
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"namespace": req.Namespace, "name": req.Name, "status": "saved"})
}

func (s *Server) getPrompt(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("ns"), r.PathValue("name")
	var p store.Prompt
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.GetPrompt(ns, name)
		p = got
		return e
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "prompt not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) listPrompts(w http.ResponseWriter, r *http.Request) {
	var ps []store.Prompt
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListPrompts()
		ps = got
		return e
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ps)
}
