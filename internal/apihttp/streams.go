package apihttp

import (
	"encoding/json"
	"errors"
	"net/http"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/streams"
)

// Streams work-queue integration endpoints (DESIGN.md §25).
//
// Admin listener: binding management (JSON API + the /ui/streams page).
// Agent listener: the run-token-gated submit_result callback. The agent only
// ever sends output + outcome; the controller holds the Streams credential
// and the lease token and performs the submit itself.

// streamsActor names the authenticated operator for audit records.
func streamsActor(r *http.Request) string {
	if a := adminActor(r); a != "" {
		return a
	}
	return "admin"
}

// bindingView is a binding plus its live in-flight count (no credential).
type bindingView struct {
	store.StreamBinding
	InFlight  int    `json:"inFlight"`
	CanManage bool   `json:"-"` // dashboard only
	Owner     string `json:"-"` // dashboard only ("you" for the viewer's own)
}

func (s *Server) listBindingViews(r *http.Request) ([]bindingView, error) {
	var out []bindingView
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		bs, err := tx.ListStreamBindings()
		if err != nil {
			return err
		}
		for _, b := range bs {
			n, _ := tx.CountStreamTasks(b.ID, store.StreamTaskClaimed)
			out = append(out, bindingView{StreamBinding: b, InFlight: n})
		}
		return nil
	})
	if out == nil {
		out = []bindingView{}
	}
	return out, err
}

func (s *Server) streamsEnabled(w http.ResponseWriter) bool {
	if s.Streams == nil {
		writeErr(w, http.StatusServiceUnavailable, "the Streams integration is not enabled on this controller")
		return false
	}
	return true
}

// agentExists checks a binding's target agent, so a typo fails at creation
// instead of as every claimed item failing on a missing Agent CR.
func (s *Server) agentExists(r *http.Request, ns, name string) bool {
	if s.Reader == nil {
		return true
	}
	if ns == "" {
		ns = "claw-agents"
	}
	var a clawv1alpha1.Agent
	return s.Reader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &a) == nil
}

func (s *Server) apiListStreamBindings(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	views, err := s.listBindingViews(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) apiCreateStreamBinding(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	var in streams.BindingInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if in.AgentName != "" && !s.agentExists(r, in.AgentNamespace, in.AgentName) {
		writeErr(w, http.StatusBadRequest, "agent not found: "+in.AgentNamespace+"/"+in.AgentName)
		return
	}
	in.CreatedBy = principal(r)
	b, err := s.Streams.CreateBinding(r.Context(), in, streamsActor(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, b)
}

func (s *Server) apiUpdateStreamBinding(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	var in streams.BindingPatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if in.AgentName != nil {
		ns := ""
		if in.AgentNamespace != nil {
			ns = *in.AgentNamespace
		}
		if !s.agentExists(r, ns, *in.AgentName) {
			writeErr(w, http.StatusBadRequest, "agent not found: "+*in.AgentName)
			return
		}
	}
	b, err := s.Streams.UpdateBinding(r.Context(), r.PathValue("id"), in, streamsActor(r))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "binding not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) apiDeleteStreamBinding(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	err := s.Streams.DeleteBinding(r.Context(), r.PathValue("id"), streamsActor(r))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "binding not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) apiPollStreamBinding(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	s.Streams.Poke(r.PathValue("id"))
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "poll scheduled"})
}

func (s *Server) apiListStreamTasks(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeErr(w, http.StatusUnauthorized, "admin credentials required")
		return
	}
	var tasks []store.StreamTask
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, err := tx.ListStreamTasks(r.PathValue("id"), r.URL.Query().Get("status"), 200)
		tasks = got
		return err
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tasks == nil {
		tasks = []store.StreamTask{}
	}
	writeJSON(w, http.StatusOK, tasks)
}

// --- agent listener ---

type submitTaskReq struct {
	Output  json.RawMessage `json:"output"`
	Outcome string          `json:"outcome"`
}

// submitTaskResult is the runner's submit_result tool. Exact run-token match:
// only the run serving the item can submit for it.
func (s *Server) submitTaskResult(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if claims, err := s.Signer.Verify(bearer(r)); err != nil || claims.RunID != runID {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	var req submitTaskReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "body must be JSON {\"output\": <json>, \"outcome\": \"...\"} under 256 KiB")
		return
	}
	if len(req.Output) == 0 {
		writeErr(w, http.StatusBadRequest, "output is required (JSON null is allowed)")
		return
	}
	output := string(req.Output)
	s.maskOutgoing(r.Context(), runID, "queue result", &output, &req.Outcome)
	if output != string(req.Output) {
		// Masking inside a JSON string keeps the document valid. Masking a secret
		// that was itself embedded as JSON (a key file as an object) doesn't, so
		// that result goes out as a string rather than as broken JSON.
		if !json.Valid([]byte(output)) {
			quoted, _ := json.Marshal(output)
			output = string(quoted)
		}
		req.Output = json.RawMessage(output)
	}
	res, err := s.Streams.Submit(r.Context(), runID, req.Output, req.Outcome)
	var ae *streams.APIError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"status": "submitted", "itemStatus": res.ItemStatus})
	case errors.Is(err, streams.ErrNotStreamsRun):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, streams.ErrAlreadySubmitted):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.As(err, &ae) && ae.StatusCode >= 400 && ae.StatusCode < 500:
		// Validation (schema) and lease errors go back to the agent verbatim so it
		// can fix its output; nothing sensitive is retained in APIError.
		writeErr(w, http.StatusUnprocessableEntity, ae.Error())
	default:
		writeErr(w, http.StatusBadGateway, "submitting to Streams failed: "+err.Error())
	}
}

// getRunTask returns the work item context for the calling run.
func (s *Server) getRunTask(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if claims, err := s.Signer.Verify(bearer(r)); err != nil || claims.RunID != runID {
		writeErr(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	if !s.streamsEnabled(w) {
		return
	}
	tc, err := s.Streams.Task(r.Context(), runID)
	if errors.Is(err, streams.ErrNotStreamsRun) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tc)
}
