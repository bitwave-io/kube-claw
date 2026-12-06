package apihttp

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/traego/kube-claw/internal/artifacts"
	"github.com/traego/kube-claw/internal/secretscan"
	"github.com/traego/kube-claw/internal/store"
)

const sharedValue = "export-reader-pw-9Xk2LmQ7"

// leakServer is privateServer with a value stored for the shared secret
// gcp-billing and a run of the "general" agent, which was never given it.
func leakServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := privateServer(t)
	if err := s.Secrets.PutValue(context.Background(), "claw-agents", "gcp-billing", []byte(sharedValue), "test"); err != nil {
		t.Fatal(err)
	}
	s.Artifacts = &artifacts.Service{Store: s.Store}
	addRun(t, s, "run-leak", "general", `{"trigger":"cli","by":"alice"}`)
	return s, token(t, s, "run-leak")
}

func leakEvents(t *testing.T, s *Server) []store.AuditRecord {
	t.Helper()
	var recs []store.AuditRecord
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		got, err := tx.ListAuditByType(secretscan.AuditType, 50)
		recs = got
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return recs
}

// A shared secret in a reply is removed before the reply is stored, and the
// event is recorded against the run and the secret — without the value.
func TestLeakGuard_MasksAndFlagsAReply(t *testing.T) {
	s, tok := leakServer(t)
	h := s.handler()
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-leak/outputs",
		`{"kind":"text","content":"Connected with password `+sharedValue+` — 3 rows."}`, tok); rr.Code != http.StatusOK {
		t.Fatalf("output = %d %s", rr.Code, rr.Body.String())
	}
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		outs, _ := tx.ListOutputs("run-leak")
		if len(outs) != 1 || outs[0].Content != "Connected with password "+secretscan.Placeholder+" — 3 rows." {
			t.Errorf("stored reply = %+v", outs)
		}
		return nil
	})
	recs := leakEvents(t, s)
	if len(recs) != 1 {
		t.Fatalf("want one flag, got %d", len(recs))
	}
	rec := recs[0]
	if rec.RunID != "run-leak" || rec.SecretID == "" {
		t.Errorf("flag isn't tied to the run and secret: %+v", rec)
	}
	for _, want := range []string{`"sink":"reply"`, `"gcp-billing"`, `"shared-secret"`, `claw-agents/general`} {
		if !strings.Contains(rec.Detail, want) {
			t.Errorf("flag detail is missing %s: %s", want, rec.Detail)
		}
	}
	if strings.Contains(rec.Detail, sharedValue) {
		t.Errorf("the audit log now holds the secret: %s", rec.Detail)
	}

	// Clean output raises no flag.
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-leak/progress", `{"text":"still working"}`, tok); rr.Code != http.StatusOK {
		t.Fatalf("progress = %d", rr.Code)
	}
	if n := len(leakEvents(t, s)); n != 1 {
		t.Errorf("clean progress raised a flag (%d events)", n)
	}
}

// Every other way text leaves a run is checked too.
func TestLeakGuard_CoversEverySink(t *testing.T) {
	s, tok := leakServer(t)
	h := s.handler()
	for sink, call := range map[string][2]string{
		"progress update":  {"/v1/runs/run-leak/progress", `{"text":"trying ` + sharedValue + `"}`},
		"document":         {"/v1/runs/run-leak/artifacts", `{"title":"Report","content":"# Creds\n` + sharedValue + `"}`},
		"access request":   {"/v1/runs/run-leak/request-secret", `{"name":"gcp-billing","reason":"the old one was ` + sharedValue + `"}`},
		"schedule request": {"/v1/runs/run-leak/request-schedule", `{"cron":"0 9 * * *","prompt":"log in with ` + sharedValue + `"}`},
	} {
		before := len(leakEvents(t, s))
		rr := doAuth(t, h, http.MethodPost, call[0], call[1], tok)
		if rr.Code >= 500 {
			t.Fatalf("%s = %d %s", sink, rr.Code, rr.Body.String())
		}
		recs := leakEvents(t, s)
		if len(recs) != before+1 || !strings.Contains(recs[0].Detail, `"sink":"`+sink+`"`) {
			t.Errorf("%s: no flag (events %d → %d)", sink, before, len(recs))
		}
		if strings.Contains(rr.Body.String(), sharedValue) {
			t.Errorf("%s: the response echoes the secret", sink)
		}
	}
	// Nothing the controller kept still carries the value.
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		outs, _ := tx.ListOutputs("run-leak")
		for _, o := range outs {
			if strings.Contains(o.Content, sharedValue) {
				t.Errorf("stored %s still carries the value", o.Kind)
			}
		}
		scheds, _ := tx.ListSchedules()
		for _, sc := range scheds {
			if strings.Contains(sc.Prompt, sharedValue) {
				t.Errorf("a requested schedule's prompt carries the value")
			}
		}
		reqs, _ := tx.ListSecretRequests("")
		for _, rq := range reqs {
			if strings.Contains(rq.Context, sharedValue) {
				t.Errorf("an access request's reason carries the value")
			}
		}
		audit, _ := tx.ListAudit(200)
		for _, a := range audit {
			if strings.Contains(a.Detail, sharedValue) {
				t.Errorf("audit event %s carries the value", a.Type)
			}
		}
		return nil
	})
}

// The console marks the run, lists the event for admins, and never shows the
// value.
func TestLeakGuard_ConsoleFlags(t *testing.T) {
	s, tok := leakServer(t)
	if rr := doAuth(t, s.handler(), http.MethodPost, "/v1/runs/run-leak/outputs",
		`{"kind":"text","content":"pw `+sharedValue+`"}`, tok); rr.Code != http.StatusOK {
		t.Fatalf("output = %d", rr.Code)
	}
	boss := as(s.adminHandler(), "boss", store.RoleAdmin)
	for path, wants := range map[string][]string{
		"/ui":                    {"1 secret blocked in the last 24 hours", "/ui/audit?show=blocked"},
		"/ui/conversations":      {"secret removed", secretscan.Placeholder},
		"/ui/audit":              {"Blocked secrets", "Removed the shared secret gcp-billing from a reply"},
		"/ui/audit?show=blocked": {"claw-agents/general", "run-leak"},
	} {
		page := send(t, boss, http.MethodGet, path, nil, true).Body.String()
		for _, want := range wants {
			if !strings.Contains(page, want) {
				t.Errorf("%s is missing %q", path, want)
			}
		}
		if strings.Contains(page, sharedValue) {
			t.Errorf("%s shows the secret", path)
		}
	}
	// With nothing blocked, the filter says so.
	clean := as(privateServer(t).adminHandler(), "boss", store.RoleAdmin)
	if page := send(t, clean, http.MethodGet, "/ui/audit?show=blocked", nil, true).Body.String(); !strings.Contains(page, "No secrets have been blocked") {
		t.Error("empty blocked view has no empty state")
	}
}
