package apihttp

import (
	"encoding/json"
	"net/http"

	"github.com/traego/kube-claw/internal/store"
)

type createBaseImageReq struct {
	Name        string `json:"name"`
	Image       string `json:"image"`
	Description string `json:"description"`
}

func (s *Server) createBaseImage(w http.ResponseWriter, r *http.Request) {
	var req createBaseImageReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" || req.Image == "" {
		writeErr(w, http.StatusBadRequest, "name and image are required")
		return
	}
	if err := s.saveBaseImage(r, req); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"name": req.Name, "status": "registered"})
}

func (s *Server) listBaseImages(w http.ResponseWriter, r *http.Request) {
	imgs, err := s.allBaseImages(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, imgs)
}

func (s *Server) saveBaseImage(r *http.Request, req createBaseImageReq) error {
	return s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if err := tx.CreateBaseImage(store.BaseImage{Name: req.Name, Image: req.Image, Description: req.Description}); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "baseimage.registered", Actor: "api", Detail: map[string]any{"name": req.Name, "image": req.Image}})
	})
}

func (s *Server) allBaseImages(r *http.Request) ([]store.BaseImage, error) {
	var out []store.BaseImage
	err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		got, e := tx.ListBaseImages()
		out = got
		return e
	})
	if out == nil {
		out = []store.BaseImage{}
	}
	return out, err
}

// --- admin UI for registering base images (rendered in the dashboard chrome) ---

func (s *Server) baseImagesPage(w http.ResponseWriter, r *http.Request) {
	imgs, err := s.allBaseImages(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	body := `{{define "actions"}}<div class=page-actions><a class="btn btn-secondary btn-sm" href="#register-image">{{icon "plus"}}Register image</a></div>{{end}}
<p class=lede>Base images are the containers agents run in. Register a generic shell base for general agents and specialized images (a cloud SDK, etc.) for specialized ones; an agent references one by name. The "when to use" text helps the router pick the right agent.</p>
<div class=table-wrap><table>
<thead><tr><th>Name</th><th>Image</th><th>When to use</th></tr></thead>
<tbody>{{range .D}}<tr>
<td class=nowrap><code>{{.Name}}</code></td><td><code>{{.Image}}</code></td><td class=muted>{{.Description}}</td>
</tr>{{else}}<tr><td colspan=3 class=empty>No base images yet. Register one below.</td></tr>{{end}}</tbody></table></div>

<div class=section-head id=register-image><h2>Register a base image</h2></div>
<form method=post action=/ui/base-images class="panel panel-narrow form">
<div class=field><label for=bi-name>Name</label><input id=bi-name name=name required placeholder="e.g. default, gcloud, aws"></div>
<div class=field><label for=bi-image>Image</label><input id=bi-image name=image required class=mono placeholder="REGION-docker.pkg.dev/PROJECT/REPO/kube-claw-runner-bash:TAG"></div>
<div class=field><label for=bi-desc>When to use</label><input id=bi-desc name=description placeholder="generic shell base (bash, curl); or 'Google Cloud SDK — GCP/billing queries'"></div>
<div class=form-actions><button>Register</button></div>
</form>`
	s.renderDash(w, r, "images", "Base images", body, imgs)
}

func (s *Server) baseImagesSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeErr(w, http.StatusBadRequest, "bad form")
		return
	}
	req := createBaseImageReq{Name: r.PostFormValue("name"), Image: r.PostFormValue("image"), Description: r.PostFormValue("description")}
	if req.Name == "" || req.Image == "" {
		writeErr(w, http.StatusBadRequest, "name and image are required")
		return
	}
	if err := s.saveBaseImage(r, req); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, "/ui/base-images", http.StatusSeeOther)
}
