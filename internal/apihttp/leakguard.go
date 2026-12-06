package apihttp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/traego/kube-claw/internal/secretscan"
	"github.com/traego/kube-claw/internal/store"
)

// Output masking (DESIGN.md §8.4). Every piece of text an agent sends out of its
// pod through the controller — a reply, a progress update, a document, a queue
// result, the free text on a request it files — passes through maskOutgoing
// before it is stored, posted to Slack, or delivered anywhere else.

// leakScan bounds how many masking events the console reads to mark runs.
const leakScan = 1000

// maskOutgoing removes secrets from the texts in place and, if it removed any,
// records one audit event for the run saying where they were headed (sink) and
// which secrets they were — never the values.
func (s *Server) maskOutgoing(ctx context.Context, runID, sink string, texts ...*string) {
	if s.Leaks == nil {
		return
	}
	var found []secretscan.Finding
	for _, t := range texts {
		if t == nil || *t == "" {
			continue
		}
		masked, f := s.Leaks.Scan(ctx, *t)
		*t = masked
		found = append(found, f...)
	}
	if len(found) == 0 {
		return
	}
	ev := store.AuditEvent{Type: secretscan.AuditType, RunID: runID, Actor: "controller",
		Detail: map[string]any{"sink": sink, "findings": found}}
	for _, f := range found {
		if f.SecretID != "" {
			ev.SecretID = f.SecretID
			break
		}
	}
	agent, mgmt := "", ""
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if run, err := tx.GetRun(runID); err == nil {
			agent = run.AgentName
			ev.Detail["agent"] = run.AgentNamespace + "/" + run.AgentName
		}
		mgmt, _ = tx.GetSetting(store.SettingMgmtChannel)
		return tx.AppendAudit(ev)
	})
	// Tell the management channel, once per run: a run that leaks in every
	// progress update shouldn't flood it. The audit log has every event.
	if s.Notifier == nil || mgmt == "" {
		return
	}
	if _, told := s.leakTold.LoadOrStore(runID, true); told {
		return
	}
	_ = s.Notifier.PostReply(ctx, mgmt, "", fmt.Sprintf(
		":warning: *Secret blocked* — agent `%s` tried to send %s in a %s. It was removed before anything was delivered. Run `%s`; details are in the audit log.",
		agent, describeFindings(found), sink, runID))
}

// describeFindings names what was found, for people: never a value, and never
// a private secret's name.
func describeFindings(found []secretscan.Finding) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range found {
		var p string
		switch f.Kind {
		case secretscan.KindShared:
			p = "the shared secret `" + f.Name + "`"
		case secretscan.KindPrivate:
			p = "a private secret of `" + f.Name + "`"
		case secretscan.KindModel:
			p = "the API key for model `" + f.Name + "`"
		default:
			p = "something that looks like a " + f.Name
		}
		if !seen[p] {
			seen[p] = true
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

// leakView is one masking event for the audit page.
type leakView struct{ Agent, Sink, What string }

// parseLeak reads a masking event's audit detail.
func parseLeak(detail string) leakView {
	var d struct {
		Agent, Sink string
		Findings    []secretscan.Finding
	}
	_ = json.Unmarshal([]byte(detail), &d)
	// describeFindings writes Slack markup; the console shows plain text.
	return leakView{Agent: d.Agent, Sink: d.Sink, What: strings.ReplaceAll(describeFindings(d.Findings), "`", "")}
}

// recentLeaks counts masking events in the last 24 hours.
func recentLeaks(tx store.Tx) int {
	cutoff, n := time.Now().Add(-24*time.Hour), 0
	recs, _ := tx.ListAuditByType(secretscan.AuditType, leakScan)
	for _, rec := range recs {
		if t, ok := parseStamp(rec.TS); ok && t.After(cutoff) {
			n++
		}
	}
	return n
}

// leakedRuns returns the runs whose output had a secret removed, for marking
// them in the console.
func leakedRuns(tx store.Tx) map[string]bool {
	out := map[string]bool{}
	recs, _ := tx.ListAuditByType(secretscan.AuditType, leakScan)
	for _, rec := range recs {
		if rec.RunID != "" {
			out[rec.RunID] = true
		}
	}
	return out
}
