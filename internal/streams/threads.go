package streams

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/traego/kube-claw/internal/store"
)

// Task threads (DESIGN.md §25.4): every Streams task can carry a discussion
// thread. A run reads and posts to its task's thread through the controller,
// the same way submit_result works — the pod never sees the Streams
// credential. Threads are optional on both sides: a task without a threadId
// (task threads off in Streams) or a credential without conversations:read +
// messages:write simply runs without one, as before.

// ThreadScopeNote is the binding note shown when the credential can't use
// task threads.
const ThreadScopeNote = "task threads are off for this binding: its Streams credential lacks conversations:read and messages:write, " +
	"so agents work without the task's discussion thread. Add those scopes (a new credential) to let agents post progress and ask questions there"

// ErrNoThread is returned when the run's work item has no usable thread.
var ErrNoThread = errors.New("this work item has no discussion thread")

// MaxThreadMessageBytes caps one thread post (Streams refuses over 64,000).
const MaxThreadMessageBytes = 64000

// pauseOf converts a stream's pause into the stored form (nil = not paused),
// keeping when kube-claw first saw it from prev.
func (s *Service) pauseOf(st *Stream, prev *store.StreamPause) *store.StreamPause {
	if st == nil || !st.Paused {
		return nil
	}
	p := &store.StreamPause{SeenAt: s.clock().Format(time.RFC3339)}
	if prev != nil && prev.SeenAt != "" {
		p.SeenAt = prev.SeenAt
	}
	if st.Pause != nil {
		p.By, p.At, p.Reason = st.Pause.Actor.Name, st.Pause.At, st.Pause.Reason
	}
	return p
}

var errThreadScope = &APIError{StatusCode: 403, Code: "insufficient_scope",
	Message: "the Streams credential lacks conversations:read and messages:write"}

// threadTarget loads what a run needs to use its task's thread.
func (s *Service) threadTarget(ctx context.Context, runID string) (store.StreamTask, store.StreamBinding, *Client, error) {
	var t store.StreamTask
	var b store.StreamBinding
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamTask(runID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotStreamsRun
		}
		if err != nil {
			return err
		}
		t = got
		b, err = tx.GetStreamBinding(t.BindingID)
		return err
	})
	if err != nil {
		return t, b, nil, err
	}
	if t.ThreadID == "" {
		return t, b, nil, ErrNoThread
	}
	c, err := s.client(b)
	if err == nil && c.threadsDenied() {
		err = errThreadScope
	}
	return t, b, c, err
}

// probeThread reports whether a run can use its task's thread. It reads one
// message (reads are free) to learn whether the credential has the scopes,
// and remembers a missing scope per credential so it isn't probed per task.
func (s *Service) probeThread(ctx context.Context, t store.StreamTask) ThreadStatus {
	if t.ThreadID == "" {
		return ThreadStatus{Reason: "this work item has no discussion thread (task threads are off in Streams)"}
	}
	if t.Status != store.StreamTaskClaimed && t.Status != store.StreamTaskSubmitted {
		return ThreadStatus{Reason: "this work item's reservation is no longer held"}
	}
	var b store.StreamBinding
	if err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamBinding(t.BindingID)
		b = got
		return err
	}); err != nil {
		return ThreadStatus{Reason: "the binding is gone"}
	}
	c, err := s.client(b)
	if err != nil {
		return ThreadStatus{Reason: "the Streams client is unavailable"}
	}
	if c.threadsDenied() {
		return ThreadStatus{Reason: "the Streams credential lacks the thread scopes (conversations:read, messages:write)"}
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = c.ThreadMessages(pctx, t.ThreadID, 0, 1)
	if err != nil {
		if s.noteThreadErr(ctx, b, c, err) {
			return ThreadStatus{Reason: "the Streams credential lacks the thread scopes (conversations:read, messages:write)"}
		}
		return ThreadStatus{Reason: "Streams didn't serve the thread: " + err.Error()}
	}
	if b.ThreadNote != "" {
		s.setThreadNote(ctx, b, "")
	}
	return ThreadStatus{Available: true}
}

// noteThreadErr records a missing thread scope on the binding (once) and
// reports whether that was the error.
func (s *Service) noteThreadErr(ctx context.Context, b store.StreamBinding, c *Client, err error) bool {
	if !c.threadScopeMissing(err) {
		return false
	}
	if b.ThreadNote != ThreadScopeNote {
		s.setThreadNote(ctx, b, ThreadScopeNote)
	}
	return true
}

func (s *Service) setThreadNote(ctx context.Context, b store.StreamBinding, note string) {
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBindingThreadNote(b.ID, note); err != nil {
			return err
		}
		if note == "" {
			return nil
		}
		return tx.AppendAudit(store.AuditEvent{Type: "streams.threads_unavailable", Actor: "streams",
			Detail: map[string]any{"binding": b.ID, "reason": "insufficient_scope"}})
	})
	if note != "" {
		logf.Log.WithName("streams").Info("task threads unavailable for binding: credential lacks the thread scopes", "binding", b.ID)
	}
}

// ThreadMessages reads the run's task thread after a cursor.
func (s *Service) ThreadMessages(ctx context.Context, runID string, after int) (*ThreadPage, error) {
	t, b, c, err := s.threadTarget(ctx, runID)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	page, err := c.ThreadMessages(rctx, t.ThreadID, after, 100)
	if err != nil {
		s.noteThreadErr(ctx, b, c, err)
		return nil, err
	}
	return page, nil
}

func (s *Service) threadTask(ctx context.Context, runID string) (store.StreamTask, error) {
	var t store.StreamTask
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, err := tx.GetStreamTask(runID)
		t = got
		return err
	})
	return t, err
}

// PostThread posts a message from the run to its task's thread. key makes a
// retry (after a 429 or a lost response) return the original message; it is
// namespaced to the run so two runs never collide.
func (s *Service) PostThread(ctx context.Context, runID, body, key string) (*ThreadMessage, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, &APIError{StatusCode: 400, Code: "invalid_input", Message: "the message is empty"}
	}
	if len(body) > MaxThreadMessageBytes {
		return nil, &APIError{StatusCode: 400, Code: "invalid_input", Message: fmt.Sprintf("the message is over %d bytes", MaxThreadMessageBytes)}
	}
	t, b, c, err := s.threadTarget(ctx, runID)
	if err != nil {
		return nil, err
	}
	if t.Status != store.StreamTaskClaimed && t.Status != store.StreamTaskSubmitted {
		return nil, fmt.Errorf("%w (%s)", ErrReservationLost, t.Status)
	}
	if key == "" {
		sum := sha256.Sum256([]byte(body))
		key = hex.EncodeToString(sum[:8])
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	msg, err := c.PostThreadMessage(pctx, t.ThreadID, body, "kc-"+runID+"-"+key)
	if err != nil {
		s.noteThreadErr(ctx, b, c, err)
		return nil, err
	}
	return msg, nil
}

// PostProgress mirrors a run's progress heartbeat into its task's thread,
// best-effort: no thread, no scope, a rate limit or an error just skip it.
func (s *Service) PostProgress(ctx context.Context, runID, text string) {
	t, err := s.threadTask(ctx, runID)
	if err != nil || t.ThreadID == "" || t.Status != store.StreamTaskClaimed {
		return
	}
	if len(text) > 4000 {
		text = text[:4000] + "…"
	}
	sum := sha256.Sum256([]byte(text))
	_, _ = s.PostThread(ctx, runID, text, "progress-"+hex.EncodeToString(sum[:8]))
}
