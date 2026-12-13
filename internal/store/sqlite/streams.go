package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/traego/kube-claw/internal/store"
)

const bindingCols = `id, name, base_url, stream_id, stream_name, workspace_id, client_id, secret_cipher, agent_ns, agent_name,
	instructions, max_concurrency, poll_seconds, max_attempts, timeout_minutes, enabled, last_poll_at, last_error,
	created_at, updated_at, created_by, auth_mode`

// bindingReadCols adds the dispatcher-owned columns, which SetStreamBinding
// never writes (so an operator edit can't overwrite a pause the dispatcher saw).
const bindingReadCols = bindingCols + `, stream_pause, thread_note`

// SetStreamBinding creates or replaces a Streams binding.
func (t *tx) SetStreamBinding(b store.StreamBinding) error {
	now := store.NowRFC3339()
	if b.CreatedAt == "" {
		b.CreatedAt = now
	}
	b.UpdatedAt = now
	_, err := t.tx.Exec(
		`INSERT INTO stream_bindings (`+bindingCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET
		   name=excluded.name, base_url=excluded.base_url, stream_id=excluded.stream_id, stream_name=excluded.stream_name,
		   workspace_id=excluded.workspace_id, client_id=excluded.client_id, secret_cipher=excluded.secret_cipher,
		   agent_ns=excluded.agent_ns, agent_name=excluded.agent_name, instructions=excluded.instructions,
		   max_concurrency=excluded.max_concurrency, poll_seconds=excluded.poll_seconds,
		   max_attempts=excluded.max_attempts, timeout_minutes=excluded.timeout_minutes,
		   enabled=excluded.enabled, last_poll_at=excluded.last_poll_at, last_error=excluded.last_error,
		   updated_at=excluded.updated_at, auth_mode=excluded.auth_mode`,
		b.ID, b.Name, b.BaseURL, b.StreamID, b.StreamName, b.WorkspaceID, b.ClientID, b.SecretCiphertext,
		b.AgentNamespace, b.AgentName, b.Instructions, b.MaxConcurrency, b.PollSeconds, b.MaxAttempts,
		b.TimeoutMinutes, boolInt(b.Enabled), b.LastPollAt, b.LastError, b.CreatedAt, b.UpdatedAt, b.CreatedBy, b.AuthMode,
	)
	if err != nil {
		return fmt.Errorf("set stream binding: %w", err)
	}
	return nil
}

func scanBinding(s interface{ Scan(...any) error }) (store.StreamBinding, error) {
	var b store.StreamBinding
	var sname, ws, cid, instr, lastPoll, lastErr, createdBy, authMode, pause, threadNote sql.NullString
	var enabled int
	err := s.Scan(&b.ID, &b.Name, &b.BaseURL, &b.StreamID, &sname, &ws, &cid, &b.SecretCiphertext,
		&b.AgentNamespace, &b.AgentName, &instr, &b.MaxConcurrency, &b.PollSeconds, &b.MaxAttempts,
		&b.TimeoutMinutes, &enabled, &lastPoll, &lastErr, &b.CreatedAt, &b.UpdatedAt, &createdBy, &authMode, &pause, &threadNote)
	if err != nil {
		return b, err
	}
	if pause.String != "" {
		var p store.StreamPause
		if json.Unmarshal([]byte(pause.String), &p) == nil {
			b.StreamPaused, b.StreamPause = true, &p
		}
	}
	b.ThreadNote = threadNote.String
	b.StreamName, b.WorkspaceID, b.ClientID, b.Instructions = sname.String, ws.String, cid.String, instr.String
	b.LastPollAt, b.LastError, b.CreatedBy = lastPoll.String, lastErr.String, createdBy.String
	b.AuthMode = authMode.String
	b.Enabled = enabled != 0
	return b, nil
}

// GetStreamBinding returns a binding by id.
func (t *tx) GetStreamBinding(id string) (store.StreamBinding, error) {
	b, err := scanBinding(t.tx.QueryRow(`SELECT `+bindingReadCols+` FROM stream_bindings WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return store.StreamBinding{}, store.ErrNotFound
	}
	return b, err
}

// ListStreamBindings returns all bindings, newest first.
func (t *tx) ListStreamBindings() ([]store.StreamBinding, error) {
	rows, err := t.tx.Query(`SELECT ` + bindingReadCols + ` FROM stream_bindings ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.StreamBinding
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteStreamBinding removes a binding. Task rows stay for audit history.
func (t *tx) DeleteStreamBinding(id string) error {
	res, err := t.tx.Exec(`DELETE FROM stream_bindings WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetStreamBindingStatus records dispatcher health on a binding.
func (t *tx) SetStreamBindingStatus(id, lastPollAt, lastError string) error {
	_, err := t.tx.Exec(`UPDATE stream_bindings SET last_poll_at=?, last_error=? WHERE id=?`, lastPollAt, lastError, id)
	return err
}

// SetStreamBindingPause records the stream's pause (nil = not paused).
func (t *tx) SetStreamBindingPause(id string, pause *store.StreamPause) error {
	var v any
	if pause != nil {
		raw, err := json.Marshal(pause)
		if err != nil {
			return err
		}
		v = string(raw)
	}
	_, err := t.tx.Exec(`UPDATE stream_bindings SET stream_pause=? WHERE id=?`, v, id)
	return err
}

// SetStreamBindingThreadNote records a standing note about task threads.
func (t *tx) SetStreamBindingThreadNote(id, note string) error {
	_, err := t.tx.Exec(`UPDATE stream_bindings SET thread_note=? WHERE id=?`, note, id)
	return err
}

const streamTaskCols = `run_id, binding_id, item_id, title, external_key, status, lease_cipher, generation,
	lease_expires_at, lease_seconds, output_schema, outcome, error, created_at, updated_at, thread_id`

// CreateStreamTask records a claimed item and its run.
func (t *tx) CreateStreamTask(st store.StreamTask) error {
	now := store.NowRFC3339()
	if st.CreatedAt == "" {
		st.CreatedAt = now
	}
	st.UpdatedAt = now
	_, err := t.tx.Exec(`INSERT INTO stream_tasks (`+streamTaskCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		st.RunID, st.BindingID, st.ItemID, st.Title, st.ExternalKey, st.Status, st.LeaseCiphertext, st.Generation,
		st.LeaseExpiresAt, st.LeaseSeconds, st.OutputSchema, st.Outcome, st.Error, st.CreatedAt, st.UpdatedAt, st.ThreadID)
	if err != nil {
		return fmt.Errorf("create stream task: %w", err)
	}
	return nil
}

func scanStreamTask(s interface{ Scan(...any) error }) (store.StreamTask, error) {
	var st store.StreamTask
	var title, ext, leaseExp, schema, outcome, errStr, thread sql.NullString
	err := s.Scan(&st.RunID, &st.BindingID, &st.ItemID, &title, &ext, &st.Status, &st.LeaseCiphertext,
		&st.Generation, &leaseExp, &st.LeaseSeconds, &schema, &outcome, &errStr, &st.CreatedAt, &st.UpdatedAt, &thread)
	if err != nil {
		return st, err
	}
	st.Title, st.ExternalKey, st.LeaseExpiresAt = title.String, ext.String, leaseExp.String
	st.OutputSchema, st.Outcome, st.Error = schema.String, outcome.String, errStr.String
	st.ThreadID = thread.String
	return st, nil
}

// GetStreamTask returns the task served by a run.
func (t *tx) GetStreamTask(runID string) (store.StreamTask, error) {
	st, err := scanStreamTask(t.tx.QueryRow(`SELECT `+streamTaskCols+` FROM stream_tasks WHERE run_id=?`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return store.StreamTask{}, store.ErrNotFound
	}
	return st, err
}

// UpdateStreamTask replaces a task's mutable columns.
func (t *tx) UpdateStreamTask(st store.StreamTask) error {
	res, err := t.tx.Exec(`UPDATE stream_tasks SET status=?, lease_cipher=?, generation=?, lease_expires_at=?,
		lease_seconds=?, outcome=?, error=?, updated_at=? WHERE run_id=?`,
		st.Status, st.LeaseCiphertext, st.Generation, st.LeaseExpiresAt, st.LeaseSeconds, st.Outcome, st.Error,
		store.NowRFC3339(), st.RunID)
	if err != nil {
		return fmt.Errorf("update stream task: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ListStreamTasks returns a binding's tasks ("" bindingID = all bindings,
// "" status = any status), newest first.
func (t *tx) ListStreamTasks(bindingID, status string, limit int) ([]store.StreamTask, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + streamTaskCols + ` FROM stream_tasks WHERE (?='' OR binding_id=?) AND (?='' OR status=?)
		ORDER BY created_at DESC LIMIT ?`
	rows, err := t.tx.Query(q, bindingID, bindingID, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.StreamTask
	for rows.Next() {
		st, err := scanStreamTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// CountStreamTasks counts a binding's tasks in a status.
func (t *tx) CountStreamTasks(bindingID, status string) (int, error) {
	var n int
	err := t.tx.QueryRow(`SELECT COUNT(*) FROM stream_tasks WHERE binding_id=? AND status=?`, bindingID, status).Scan(&n)
	return n, err
}
