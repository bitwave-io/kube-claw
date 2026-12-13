package streams

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/store"
)

// The dispatcher is the long-running half of the integration: a leader-elected
// loop in the controller that, per enabled binding,
//
//  1. keeps every in-flight task's Streams lease alive while its run works,
//  2. settles tasks whose run ended without a submitted result (release for a
//     retry, or — after MaxAttempts — submit a failure result),
//  3. claims new items while the binding is under MaxConcurrency, creating one
//     Pending run per item for the run engine to launch as a sandboxed Job.
//
// Scale-out is therefore "one pod per work item, up to N at a time", and
// scale-to-zero is free: an empty queue costs one claim poll per PollSeconds.

// NeedLeaderElection: exactly one replica claims work.
func (s *Service) NeedLeaderElection() bool { return true }

// Start runs the dispatcher until ctx is cancelled.
func (s *Service) Start(ctx context.Context) error {
	iv := s.Interval
	if iv <= 0 {
		iv = 5 * time.Second
	}
	lg := logf.Log.WithName("streams")
	lg.Info("starting streams dispatcher", "interval", iv.String())
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			s.Tick(ctx)
		}
	}
}

// Poke makes the next tick poll a binding immediately (UI "poll now").
func (s *Service) Poke(bindingID string) {
	s.mu.Lock()
	if s.nextPoll != nil {
		delete(s.nextPoll, bindingID)
	}
	s.mu.Unlock()
}

// Tick runs one dispatcher pass over every binding.
func (s *Service) Tick(ctx context.Context) {
	lg := logf.Log.WithName("streams")
	var bindings []store.StreamBinding
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ListStreamBindings()
		bindings = got
		return err
	}); err != nil {
		lg.Error(err, "list stream bindings")
		return
	}
	for _, b := range bindings {
		s.tickBinding(ctx, b, lg.WithValues("binding", b.ID))
	}
}

func (s *Service) tickBinding(ctx context.Context, b store.StreamBinding, lg logr.Logger) {
	var inflight []store.StreamTask
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.ListStreamTasks(b.ID, store.StreamTaskClaimed, 500)
		inflight = got
		return err
	})
	c, err := s.client(b)
	if err != nil {
		s.recordStatus(ctx, b.ID, err)
		lg.Error(err, "build streams client")
		return
	}
	live := 0
	for _, t := range inflight {
		if s.reconcileTask(ctx, c, b, t, lg) {
			live++
		}
	}
	if len(inflight) > 0 {
		// Settling may have auto-paused the binding — re-read before claiming.
		_ = s.Store.Tx(ctx, func(tx store.Tx) error {
			if cur, err := tx.GetStreamBinding(b.ID); err == nil {
				b = cur
			}
			return nil
		})
	}
	if !b.Enabled || live >= b.MaxConcurrency {
		return
	}
	now := s.clock()
	s.mu.Lock()
	due := s.nextPoll[b.ID]
	s.mu.Unlock()
	if now.Before(due) {
		return
	}
	// Never claim for an agent that doesn't exist: every item would fail at
	// launch and burn through its attempts.
	if err := s.agentReady(ctx, b); err != nil {
		s.recordStatus(ctx, b.ID, err)
		s.deferPoll(b, now)
		return
	}
	if err := s.runtimeReady(ctx, b); err != nil {
		s.recordStatus(ctx, b.ID, err)
		s.deferPoll(b, now)
		return
	}
	// Paused in Streams: every claim would be refused (and still charged to
	// the credential's budget), so read the stream instead — reads are free —
	// and claim again only once it is resumed.
	if b.StreamPaused {
		if still := s.refreshPause(ctx, c, b, lg); still {
			return
		}
	}
	var pollErr error
	var wait time.Duration // a longer wait than the poll interval (rate limit)
	for live < b.MaxConcurrency {
		key := "kc-claim-" + b.ID + "-" + randHex(8)
		claim, err := s.claimWithRetry(ctx, c, b.StreamID, key)
		if IsCode(err, "stream_paused") {
			s.notePaused(ctx, c, b, lg)
			return
		}
		if ra, limited := RateLimited(err); limited {
			wait = ra
			pollErr = fmt.Errorf("Streams rate limit reached for this credential — claiming again in %s", ra.Round(time.Second))
			lg.Info("claim rate-limited by Streams", "retryAfter", ra.String())
			break
		}
		if err != nil {
			pollErr = err
			lg.Error(err, "claim work")
			break
		}
		if claim == nil {
			break // queue drained
		}
		if err := s.start(ctx, c, b, *claim); err != nil {
			pollErr = err
			lg.Error(err, "start run for claimed item", "item", claim.Item.ID)
			break
		}
		live++
		lg.Info("claimed work item", "item", claim.Item.ID, "inflight", live)
	}
	// Full → re-check as soon as capacity frees (next tick). Drained or erroring
	// → wait the poll interval (errors back off the same way); rate-limited →
	// at least Retry-After.
	next := now
	if live < b.MaxConcurrency || pollErr != nil {
		next = now.Add(time.Duration(b.PollSeconds) * time.Second)
	}
	if w := now.Add(wait); w.After(next) {
		next = w
	}
	s.mu.Lock()
	if s.nextPoll == nil {
		s.nextPoll = map[string]time.Time{}
	}
	s.nextPoll[b.ID] = next
	s.mu.Unlock()
	s.recordStatus(ctx, b.ID, pollErr)
}

// PausedRecheck is how often a binding whose stream is paused in Streams
// re-reads the stream (at least; a longer poll interval wins).
const PausedRecheck = 60 * time.Second

func (s *Service) deferPaused(b store.StreamBinding) {
	wait := time.Duration(b.PollSeconds) * time.Second
	if wait < PausedRecheck {
		wait = PausedRecheck
	}
	s.mu.Lock()
	if s.nextPoll == nil {
		s.nextPoll = map[string]time.Time{}
	}
	s.nextPoll[b.ID] = s.clock().Add(wait)
	s.mu.Unlock()
}

// notePaused handles a claim refused with stream_paused: read who paused the
// stream and why (best-effort), record it on the binding — a state, not an
// error — and back off.
func (s *Service) notePaused(ctx context.Context, c *Client, b store.StreamBinding, lg logr.Logger) {
	st := &Stream{ID: b.StreamID, Paused: true}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	if got, err := c.GetStream(rctx, b.StreamID); err == nil && got.Paused {
		st = got
	}
	cancel()
	pause := s.pauseOf(st, b.StreamPause)
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBindingPause(b.ID, pause); err != nil {
			return err
		}
		if err := tx.SetStreamBindingStatus(b.ID, store.NowRFC3339(), ""); err != nil {
			return err
		}
		if b.StreamPaused {
			return nil
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.stream_paused", Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "stream": b.StreamID, "by": pause.By, "reason": pause.Reason}})
	})
	if !b.StreamPaused {
		lg.Info("stream is paused in Streams — not claiming until it is resumed", "stream", b.StreamID, "by", pause.By, "reason", pause.Reason)
	}
	s.deferPaused(b)
}

// refreshPause re-reads a paused stream. It reports whether the stream is
// still paused (and the claim should wait); on resume it clears the state.
func (s *Service) refreshPause(ctx context.Context, c *Client, b store.StreamBinding, lg logr.Logger) bool {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	st, err := c.GetStream(rctx, b.StreamID)
	cancel()
	if err != nil {
		s.recordStatus(ctx, b.ID, fmt.Errorf("read paused stream: %w", err))
		s.deferPaused(b)
		return true
	}
	if st.Paused {
		pause := s.pauseOf(st, b.StreamPause)
		_ = s.Store.Tx(ctx, func(tx store.Tx) error {
			if err := tx.SetStreamBindingPause(b.ID, pause); err != nil {
				return err
			}
			return tx.SetStreamBindingStatus(b.ID, store.NowRFC3339(), "")
		})
		s.deferPaused(b)
		return true
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBindingPause(b.ID, nil); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.stream_resumed", Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "stream": b.StreamID}})
	})
	lg.Info("stream resumed in Streams — claiming again", "stream", b.StreamID)
	return false
}

func (s *Service) deferPoll(b store.StreamBinding, now time.Time) {
	s.mu.Lock()
	if s.nextPoll == nil {
		s.nextPoll = map[string]time.Time{}
	}
	s.nextPoll[b.ID] = now.Add(time.Duration(b.PollSeconds) * time.Second)
	s.mu.Unlock()
}

// agentReady checks the binding's agent exists and is enabled (when a k8s
// client is wired). Work claimed for a disabled agent would only fail at launch
// and burn its attempts, so leave it in the queue instead.
func (s *Service) agentReady(ctx context.Context, b store.StreamBinding) error {
	if s.K8s == nil {
		return nil
	}
	var a clawv1alpha1.Agent
	err := s.K8s.Get(ctx, client.ObjectKey{Namespace: b.AgentNamespace, Name: b.AgentName}, &a)
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("agent %s/%s not found — not claiming work", b.AgentNamespace, b.AgentName)
	}
	if err == nil && a.IsDisabled() {
		return fmt.Errorf("agent %s/%s is disabled — not claiming work", b.AgentNamespace, b.AgentName)
	}
	return err
}

// runtimeReady refuses to claim for a connection-backed binding whose agent
// may not act in Streams right now (disconnected, not synced, disabled or
// suspended there). Checked every poll so a Streams-side disable stops
// claiming at once rather than when the cached token expires.
func (s *Service) runtimeReady(ctx context.Context, b store.StreamBinding) error {
	if b.AuthMode != store.StreamAuthRuntime {
		return nil
	}
	if s.Runtime == nil {
		return ErrNotConnected
	}
	if _, _, _, err := s.Runtime.agentAccess(ctx, b.AgentNamespace, b.AgentName, b.WorkspaceID, false); err != nil {
		return fmt.Errorf("%w — not claiming work", err)
	}
	return nil
}

// FailureStreak is how many consecutive items may end without a result before
// a binding auto-pauses (a broken agent/image/prompt would otherwise fail
// every item in the queue through its attempts).
const FailureStreak = 5

// maybeAutoPause pauses a binding whose most recent settled items all ended
// without a result. Lost leases (e.g. after controller downtime) don't count.
func (s *Service) maybeAutoPause(ctx context.Context, b store.StreamBinding, lg logr.Logger) {
	paused := false
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		recent, err := tx.ListStreamTasks(b.ID, "", 50)
		if err != nil {
			return err
		}
		streak := 0
		for _, t := range recent {
			switch t.Status {
			case store.StreamTaskReleased, store.StreamTaskFailed:
				streak++
			case store.StreamTaskSubmitted:
				return nil // a recent success breaks the streak
			default:
				continue // claimed / lost: not a signal either way
			}
			if streak >= FailureStreak {
				break
			}
		}
		if streak < FailureStreak {
			return nil
		}
		cur, err := tx.GetStreamBinding(b.ID)
		if err != nil || !cur.Enabled {
			return err
		}
		cur.Enabled = false
		if err := tx.SetStreamBinding(cur); err != nil {
			return err
		}
		msg := fmt.Sprintf("auto-paused: the last %d items ended without a result — check the agent's runs, then resume", FailureStreak)
		if err := tx.SetStreamBindingStatus(b.ID, store.NowRFC3339(), msg); err != nil {
			return err
		}
		paused = true
		return tx.AppendAudit(store.AuditEvent{Type: "streams.binding_auto_paused", Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "streak": FailureStreak}})
	})
	if paused {
		lg.Info("binding auto-paused after consecutive failures", "streak", FailureStreak)
	}
}

// claimWithRetry retries a claim once with the SAME idempotency key on a
// transport error, so a lost response replays the reservation instead of
// stranding it until lease expiry.
func (s *Service) claimWithRetry(ctx context.Context, c *Client, streamID, key string) (*Claim, error) {
	var lastErr error
	for i := 0; i < 2; i++ {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		claim, err := c.ClaimNext(cctx, streamID, key)
		cancel()
		if err == nil {
			return claim, nil
		}
		lastErr = err
		var ae *APIError
		if errors.As(err, &ae) {
			return nil, err // a definite answer from Streams — don't retry
		}
	}
	return nil, lastErr
}

func (s *Service) recordStatus(ctx context.Context, bindingID string, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.SetStreamBindingStatus(bindingID, store.NowRFC3339(), msg)
	})
}

// start turns a claimed item into a Pending run + an in-flight task row. If
// recording fails, the reservation is released so the item isn't stranded.
func (s *Service) start(ctx context.Context, c *Client, b store.StreamBinding, claim Claim) error {
	item := claim.Item
	runID := "run-" + randHex(8)
	leaseCT, err := s.Cipher.Encrypt([]byte(claim.LeaseToken), []byte(leaseAD))
	if err != nil {
		s.releaseQuietly(ctx, c, b, item.ID, claim.LeaseToken, item.Lease.Generation, runID)
		return err
	}
	leaseSecs := 0
	if exp, err := time.Parse(time.RFC3339Nano, item.Lease.ExpiresAt); err == nil {
		leaseSecs = int(exp.Sub(s.clock()).Round(time.Second) / time.Second)
	}
	if leaseSecs <= 0 {
		leaseSecs = 300
	}
	src, _ := json.Marshal(runSource{Trigger: "streams", Binding: b.ID, Stream: b.StreamID, Item: item.ID})
	in, _ := json.Marshal(map[string]string{"text": TaskPrompt(b, item)})
	task := store.StreamTask{
		RunID: runID, BindingID: b.ID, ItemID: item.ID, Title: item.Title, ExternalKey: item.ExternalKey,
		Status: store.StreamTaskClaimed, LeaseCiphertext: leaseCT, Generation: item.Lease.Generation,
		LeaseExpiresAt: item.Lease.ExpiresAt, LeaseSeconds: leaseSecs, OutputSchema: string(item.OutputSchema),
		ThreadID: item.ThreadID,
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.CreateRun(store.Run{ID: runID, AgentNamespace: b.AgentNamespace, AgentName: b.AgentName,
			Phase: "Pending", Source: string(src), Input: string(in)}); err != nil {
			return err
		}
		if err := tx.CreateStreamTask(task); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.task_claimed", RunID: runID, Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "stream": b.StreamID, "item": item.ID, "attempt": item.Lease.Generation}})
	})
	if err != nil {
		s.releaseQuietly(ctx, c, b, item.ID, claim.LeaseToken, item.Lease.Generation, runID)
		return err
	}
	return nil
}

func (s *Service) releaseQuietly(ctx context.Context, c *Client, b store.StreamBinding, itemID, token string, gen int, runID string) {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_ = c.Release(rctx, b.StreamID, itemID, token, gen, "kc-release-"+runID)
}

// reconcileTask renews a live task's lease or settles a finished one. It
// reports whether the task still occupies a concurrency slot.
func (s *Service) reconcileTask(ctx context.Context, c *Client, b store.StreamBinding, t store.StreamTask, lg logr.Logger) bool {
	l := s.taskLock(t.RunID)
	l.Lock()
	defer l.Unlock()
	// Re-read under the lock: the agent may have submitted since we listed.
	var run store.Run
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamTask(t.RunID)
		if err != nil {
			return err
		}
		t = got
		run, err = tx.GetRun(t.RunID)
		return err
	}); err != nil {
		return true // transient — count it as live, retry next tick
	}
	if t.Status != store.StreamTaskClaimed {
		s.dropLockLater(t.RunID)
		return false
	}
	tok, err := s.Cipher.Decrypt(t.LeaseCiphertext, []byte(leaseAD))
	if err != nil {
		lg.Error(err, "decrypt lease", "run", t.RunID)
		return true
	}
	if run.Phase == "Succeeded" || run.Phase == "Failed" {
		s.settle(ctx, c, b, t, run, string(tok), lg)
		return false
	}
	s.maybeRenew(ctx, c, b, &t, string(tok), lg)
	return t.Status == store.StreamTaskClaimed
}

// dropLockLater forgets a settled task's lock. (Called with the lock held;
// a later taskLock call simply mints a fresh one.)
func (s *Service) dropLockLater(runID string) { go s.dropLock(runID) }

// leaseAtRisk prefixes the task note set while renewals are rate-limited.
const leaseAtRisk = "lease renewal rate-limited by Streams"

func (s *Service) maybeRenew(ctx context.Context, c *Client, b store.StreamBinding, t *store.StreamTask, tok string, lg logr.Logger) {
	now := s.clock()
	exp, perr := time.Parse(time.RFC3339Nano, t.LeaseExpiresAt)
	if perr == nil && exp.Sub(now) > time.Duration(t.LeaseSeconds)*time.Second/2 {
		return // more than half the lease left
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	item, err := c.Renew(rctx, b.StreamID, t.ItemID, tok, t.Generation)
	cancel()
	ra, limited := RateLimited(err)
	switch {
	case err == nil && item != nil && item.Lease != nil:
		t.LeaseExpiresAt = item.Lease.ExpiresAt
		if strings.HasPrefix(t.Error, leaseAtRisk) {
			t.Error = ""
		}
		_ = s.Store.Tx(ctx, func(tx store.Tx) error { return tx.UpdateStreamTask(*t) })
	case IsCode(err, "stale_lease", "not_found", "forbidden"):
		// The reservation is gone (expired while we were down, revoked grant,
		// deleted item): someone else may already be working on it. Stop ours.
		s.loseLease(ctx, b, t, "lease lost: "+err.Error(), lg)
	case limited && perr == nil && !now.Before(exp):
		// Renewals were refused until after the lease ran out: Streams has let
		// the item go (another worker may claim it), so stop the run rather
		// than let it work on — its submit would be refused.
		s.loseLease(ctx, b, t, fmt.Sprintf("lease expired while Streams rate-limited renewals (retry after %s)", ra.Round(time.Second)), lg)
	case limited:
		// Retried once the gate opens (every tick checks). When the retry can't
		// land before the lease runs out, say so on the task.
		lg.Info("lease renewal rate-limited by Streams (will retry)", "run", t.RunID, "retryAfter", ra.String())
		if perr == nil && !now.Add(ra).Before(exp) {
			note := fmt.Sprintf("%s: the lease expires at %s, before the retry at %s", leaseAtRisk,
				exp.UTC().Format(time.RFC3339), now.Add(ra).UTC().Format(time.RFC3339))
			if !strings.HasPrefix(t.Error, leaseAtRisk) {
				t.Error = note
				_ = s.Store.Tx(ctx, func(tx store.Tx) error { return tx.UpdateStreamTask(*t) })
			}
		}
	case err != nil:
		lg.Error(err, "renew lease (will retry)", "run", t.RunID)
	}
}

// loseLease marks a task lost, fails its run and deletes its Job.
func (s *Service) loseLease(ctx context.Context, b store.StreamBinding, t *store.StreamTask, reason string, lg logr.Logger) {
	lg.Info("lease lost — stopping run", "run", t.RunID, "item", t.ItemID, "reason", reason)
	t.Status, t.Error, t.LeaseCiphertext = store.StreamTaskLost, reason, nil
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpdateStreamTask(*t); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.lease_lost", RunID: t.RunID, Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "item": t.ItemID, "reason": reason}})
	})
	s.stopRun(ctx, *t, "streams lease lost")
}

// settle handles a run that finished WITHOUT a submitted result: release the
// item for another attempt, or — once attempts are exhausted — submit a
// failure result (outcome "failed") so it lands with a human instead of
// cycling forever.
func (s *Service) settle(ctx context.Context, c *Client, b store.StreamBinding, t store.StreamTask, run store.Run, tok string, lg logr.Logger) {
	reason := "the agent finished without submitting a result"
	if run.Phase == "Failed" {
		reason = "the agent run failed"
	}
	// The agent's last real output (its final reply), not a progress heartbeat.
	var lastOutput string
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		outs, err := tx.ListOutputs(run.ID)
		for i := len(outs) - 1; err == nil && i >= 0; i-- {
			if outs[i].Kind != "progress" {
				lastOutput = outs[i].Content
				break
			}
		}
		return nil
	})
	if len(lastOutput) > 2000 {
		lastOutput = lastOutput[:2000] + "…"
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	auditType := "streams.task_released"
	var err error
	if t.Generation < b.MaxAttempts {
		err = c.Release(sctx, b.StreamID, t.ItemID, tok, t.Generation, "kc-release-"+t.RunID)
		t.Status = store.StreamTaskReleased
	} else {
		out, _ := json.Marshal(map[string]any{"error": reason, "attempts": t.Generation, "runId": run.ID, "agentOutput": lastOutput})
		_, err = c.Submit(sctx, b.StreamID, t.ItemID, tok, t.Generation, out, FailedOutcome, "kc-fail-"+t.RunID)
		t.Status, t.Outcome, auditType = store.StreamTaskFailed, FailedOutcome, "streams.task_failed"
		if IsValidation(err) {
			// The stream's output schema rejects a failure payload: hand the item
			// back instead. (Add an outcome override + permissive schema branch to
			// route exhausted items to a human.)
			reason += "; failure result rejected by the stream's output schema"
			err = c.Release(sctx, b.StreamID, t.ItemID, tok, t.Generation, "kc-release-"+t.RunID)
			t.Status, t.Outcome, auditType = store.StreamTaskReleased, "", "streams.task_released"
		}
	}
	_, limited := RateLimited(err)
	switch {
	case err == nil:
	case IsCode(err, "stale_lease", "not_found"):
		t.Status, auditType = store.StreamTaskLost, "streams.lease_lost"
	case limited:
		lg.Info("settle rate-limited by Streams (will retry)", "run", t.RunID)
		return // stays claimed; retried once the rate limit passes (or the lease expires → lost)
	default:
		lg.Error(err, "settle task (will retry)", "run", t.RunID)
		return // stays claimed; retried next tick (or the lease expires → lost)
	}
	t.Error, t.LeaseCiphertext = reason, nil
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpdateStreamTask(t); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: auditType, RunID: t.RunID, Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "item": t.ItemID, "attempt": t.Generation, "reason": reason}})
	})
	s.dropLockLater(t.RunID)
	lg.Info("settled unsubmitted task", "run", t.RunID, "item", t.ItemID, "status", t.Status)
	if t.Status != store.StreamTaskLost {
		s.maybeAutoPause(ctx, b, lg)
	}
}

// maxInputBytes caps the task input inlined into the prompt (and the pod env).
const maxInputBytes = 96 << 10

// TaskPrompt renders a work item as the run's first message.
func TaskPrompt(b store.StreamBinding, item Item) string {
	var sb strings.Builder
	queue := b.StreamName
	if queue == "" {
		queue = b.StreamID
	}
	fmt.Fprintf(&sb, "You've been assigned a work item from the Streams queue %q.\n\n", queue)
	fmt.Fprintf(&sb, "Title: %s\n", item.Title)
	fmt.Fprintf(&sb, "Item ID: %s", item.ID)
	if item.Lease != nil && item.Lease.Generation > 1 {
		fmt.Fprintf(&sb, " (attempt %d of %d — earlier attempts ended without a result)", item.Lease.Generation, b.MaxAttempts)
	}
	sb.WriteString("\n")
	if item.ExternalKey != "" {
		fmt.Fprintf(&sb, "External key: %s\n", item.ExternalKey)
	}
	sb.WriteString("\nInput:\n```json\n")
	sb.WriteString(prettyJSON(item.Input, maxInputBytes))
	sb.WriteString("\n```\n")
	if strings.TrimSpace(b.Instructions) != "" {
		sb.WriteString("\nInstructions for this queue:\n")
		sb.WriteString(strings.TrimSpace(b.Instructions))
		sb.WriteString("\n")
	}
	sb.WriteString("\nWhen you're done, call `submit_result` with the result as JSON")
	if len(bytes.TrimSpace(item.OutputSchema)) > 0 && string(bytes.TrimSpace(item.OutputSchema)) != "null" {
		sb.WriteString(" matching this JSON Schema:\n```json\n")
		sb.WriteString(prettyJSON(item.OutputSchema, 32<<10))
		sb.WriteString("\n```\n")
	} else {
		sb.WriteString(" (any JSON value — this queue has no output schema).\n")
	}
	return sb.String()
}

func prettyJSON(raw json.RawMessage, limit int) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "null"
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		buf.Reset()
		buf.Write(raw)
	}
	out := buf.String()
	if len(out) > limit {
		out = out[:limit] + "\n… (truncated: the input is larger than the prompt limit)"
	}
	return out
}
