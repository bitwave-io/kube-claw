package apihttp

import (
	"encoding/json"
	"net/http"
)

// JSON admin API for account + token management (the `claw users` / `claw tokens`
// CLI). All live on the admin listener behind withAdmin. The management logic +
// audit live in accounts.Service; these are thin HTTP adapters.

func (s *Server) apiListUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.Accounts.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, us)
}

func (s *Server) apiCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct{ Name, Password string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	if err := s.Accounts.CreateUser(r.Context(), body.Name, body.Password, adminActor(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"user": body.Name})
}

func (s *Server) apiDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.Accounts.DeleteUser(r.Context(), r.PathValue("name"), adminActor(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) apiSetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct{ Password string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	if err := s.Accounts.SetPassword(r.Context(), r.PathValue("name"), body.Password, adminActor(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) apiListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.Accounts.ListTokens(r.Context(), r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toks)
}

func (s *Server) apiCreateToken(w http.ResponseWriter, r *http.Request) {
	var body struct{ Label string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	raw, err := s.Accounts.MintToken(r.Context(), r.PathValue("name"), body.Label, adminActor(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// The raw token is returned ONCE here and never again.
	writeJSON(w, http.StatusCreated, map[string]string{"token": raw})
}

func (s *Server) apiRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.Accounts.RevokeToken(r.Context(), r.PathValue("id"), adminActor(r)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}
