package apihttp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/robfig/cron/v3"

	"github.com/traego/kube-claw/internal/store"
)

func schedID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "sch-" + hex.EncodeToString(b)
}

type scheduleReq struct {
	Namespace string `json:"namespace"`
	Agent     string `json:"agent"`
	Cron      string `json:"cron"`
	Prompt    string `json:"prompt"`
	Channel   string `json:"channel"`
	Enabled   *bool  `json:"enabled"`
}

// createSchedule (POST /v1/schedules) registers a cron-triggered agent invocation.
func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request) {
	var req scheduleReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := s.saveSchedule(r, req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "scheduled"})
}

func (s *Server) saveSchedule(r *http.Request, req scheduleReq) error {
	if req.Agent == "" || req.Cron == "" || req.Prompt == "" {
		return fmt.Errorf("agent, cron and prompt are required")
	}
	if _, err := cron.ParseStandard(req.Cron); err != nil {
		return fmt.Errorf("invalid cron expression: %w", err)
	}
	ns := req.Namespace
	if ns == "" {
		ns = "claw-agents"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if e := tx.SetSchedule(store.Schedule{
			ID: schedID(), AgentNamespace: ns, AgentName: req.Agent, Cron: req.Cron,
			Prompt: req.Prompt, Channel: req.Channel, Enabled: enabled,
		}); e != nil {
			return e
		}
		return tx.AppendAudit(store.AuditEvent{Type: "schedule.created", Actor: "api",
			Detail: map[string]any{"agent": req.Agent, "cron": req.Cron}})
	})
}

// listSchedules (GET /v1/schedules).
func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	var out []store.Schedule
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListSchedules()
		out = got
		return e
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if out == nil {
		out = []store.Schedule{}
	}
	writeJSON(w, http.StatusOK, out)
}

// deleteScheduleAPI (DELETE /v1/schedules/{id}).
func (s *Server) deleteScheduleAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error { return tx.DeleteSchedule(id) }); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- admin UI ---
