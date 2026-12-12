package sqlite

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/traego/kube-claw/internal/store"
)

// Streams runtime connection, pending browser enrollments, and agent links
// (DESIGN.md §30).

const connectionCols = `base_url, runtime_id, audience, runtime_name, organization_id, issuer, control_subject,
	workspaces, scopes, default_workspace_id, pod_scopes, connected_by, connected_at, last_sync_at, last_error, updated_at`

// GetStreamsConnection returns the single connection row.
func (t *tx) GetStreamsConnection() (store.StreamsConnection, error) {
	var c store.StreamsConnection
	var name, org, iss, ctl, ws, scopes, defWS, pod, by, lastSync, lastErr sql.NullString
	err := t.tx.QueryRow(`SELECT `+connectionCols+` FROM streams_connection WHERE id=1`).Scan(
		&c.BaseURL, &c.RuntimeID, &c.Audience, &name, &org, &iss, &ctl,
		&ws, &scopes, &defWS, &pod, &by, &c.ConnectedAt, &lastSync, &lastErr, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.StreamsConnection{}, store.ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.RuntimeName, c.OrganizationID, c.Issuer, c.ControlSubject = name.String, org.String, iss.String, ctl.String
	c.Workspaces, c.Scopes, c.DefaultWorkspaceID, c.PodScopes = ws.String, scopes.String, defWS.String, pod.String
	c.ConnectedBy, c.LastSyncAt, c.LastError = by.String, lastSync.String, lastErr.String
	return c, nil
}

// SetStreamsConnection creates or replaces the connection.
func (t *tx) SetStreamsConnection(c store.StreamsConnection) error {
	if c.ConnectedAt == "" {
		c.ConnectedAt = store.NowRFC3339()
	}
	c.UpdatedAt = store.NowRFC3339()
	_, err := t.tx.Exec(
		`INSERT INTO streams_connection (id, `+connectionCols+`) VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET
		   base_url=excluded.base_url, runtime_id=excluded.runtime_id, audience=excluded.audience,
		   runtime_name=excluded.runtime_name, organization_id=excluded.organization_id, issuer=excluded.issuer,
		   control_subject=excluded.control_subject, workspaces=excluded.workspaces, scopes=excluded.scopes,
		   default_workspace_id=excluded.default_workspace_id, pod_scopes=excluded.pod_scopes,
		   connected_by=excluded.connected_by, connected_at=excluded.connected_at,
		   last_sync_at=excluded.last_sync_at, last_error=excluded.last_error, updated_at=excluded.updated_at`,
		c.BaseURL, c.RuntimeID, c.Audience, c.RuntimeName, c.OrganizationID, c.Issuer, c.ControlSubject,
		c.Workspaces, c.Scopes, c.DefaultWorkspaceID, c.PodScopes, c.ConnectedBy, c.ConnectedAt,
		c.LastSyncAt, c.LastError, c.UpdatedAt)
	if err != nil {
		return fmt.Errorf("set streams connection: %w", err)
	}
	return nil
}

// SetStreamsConnectionStatus records sync health only.
func (t *tx) SetStreamsConnectionStatus(lastSyncAt, lastError string) error {
	_, err := t.tx.Exec(`UPDATE streams_connection SET last_sync_at=?, last_error=? WHERE id=1`, lastSyncAt, lastError)
	return err
}

// DeleteStreamsConnection removes the connection and its agent links.
func (t *tx) DeleteStreamsConnection() error {
	res, err := t.tx.Exec(`DELETE FROM streams_connection WHERE id=1`)
	if err != nil {
		return err
	}
	if _, err := t.tx.Exec(`DELETE FROM streams_agent_links`); err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

const enrollmentCols = `state, base_url, redirect_uri, verifier_cipher, created_by, expires_at`

// CreateStreamsEnrollment stores a pending browser connect and drops expired ones.
func (t *tx) CreateStreamsEnrollment(e store.StreamsEnrollment) error {
	if _, err := t.tx.Exec(`DELETE FROM streams_enrollments WHERE expires_at < ?`, store.NowRFC3339()); err != nil {
		return err
	}
	_, err := t.tx.Exec(`INSERT INTO streams_enrollments (`+enrollmentCols+`) VALUES (?,?,?,?,?,?)`,
		e.State, e.BaseURL, e.RedirectURI, e.VerifierCiphertext, e.CreatedBy, e.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create streams enrollment: %w", err)
	}
	return nil
}

// GetStreamsEnrollment returns a pending browser connect by state.
func (t *tx) GetStreamsEnrollment(state string) (store.StreamsEnrollment, error) {
	var e store.StreamsEnrollment
	var by sql.NullString
	err := t.tx.QueryRow(`SELECT `+enrollmentCols+` FROM streams_enrollments WHERE state=?`, state).Scan(
		&e.State, &e.BaseURL, &e.RedirectURI, &e.VerifierCiphertext, &by, &e.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return e, store.ErrNotFound
	}
	e.CreatedBy = by.String
	return e, err
}

// ConsumeStreamsEnrollment returns and deletes a pending browser connect.
func (t *tx) ConsumeStreamsEnrollment(state string) (store.StreamsEnrollment, error) {
	e, err := t.GetStreamsEnrollment(state)
	if err != nil {
		return e, err
	}
	_, err = t.tx.Exec(`DELETE FROM streams_enrollments WHERE state=?`, state)
	return e, err
}

const linkCols = `external_id, agent_ns, agent_name, streams_agent_id, subject, origin, runtime_state, streams_disabled,
	name, description, scope, workspace_id, last_error, synced_at`

// SetStreamsAgentLink creates or replaces a link row.
func (t *tx) SetStreamsAgentLink(l store.StreamsAgentLink) error {
	_, err := t.tx.Exec(
		`INSERT INTO streams_agent_links (`+linkCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(external_id) DO UPDATE SET
		   agent_ns=excluded.agent_ns, agent_name=excluded.agent_name, streams_agent_id=excluded.streams_agent_id,
		   subject=excluded.subject,
		   origin=excluded.origin, runtime_state=excluded.runtime_state, streams_disabled=excluded.streams_disabled,
		   name=excluded.name, description=excluded.description, scope=excluded.scope,
		   workspace_id=excluded.workspace_id, last_error=excluded.last_error, synced_at=excluded.synced_at`,
		l.ExternalID, l.AgentNamespace, l.AgentName, l.StreamsAgentID, l.Subject, l.Origin, l.RuntimeState,
		boolInt(l.StreamsDisabled), l.Name, l.Description, l.Scope, l.WorkspaceID, l.LastError, l.SyncedAt)
	if err != nil {
		return fmt.Errorf("set streams agent link: %w", err)
	}
	return nil
}

func scanLink(s interface{ Scan(...any) error }) (store.StreamsAgentLink, error) {
	var l store.StreamsAgentLink
	var ns, name, id, subj, origin, state, dname, desc, scope, ws, lastErr, synced sql.NullString
	var disabled int
	err := s.Scan(&l.ExternalID, &ns, &name, &id, &subj, &origin, &state, &disabled, &dname, &desc, &scope, &ws, &lastErr, &synced)
	if err != nil {
		return l, err
	}
	l.AgentNamespace, l.AgentName, l.StreamsAgentID, l.Origin, l.RuntimeState = ns.String, name.String, id.String, origin.String, state.String
	l.Name, l.Description, l.Scope, l.WorkspaceID, l.LastError, l.SyncedAt = dname.String, desc.String, scope.String, ws.String, lastErr.String, synced.String
	l.StreamsDisabled, l.Subject = disabled != 0, subj.String
	return l, nil
}

// GetStreamsAgentLink returns a link by externalId.
func (t *tx) GetStreamsAgentLink(externalID string) (store.StreamsAgentLink, error) {
	l, err := scanLink(t.tx.QueryRow(`SELECT `+linkCols+` FROM streams_agent_links WHERE external_id=?`, externalID))
	if errors.Is(err, sql.ErrNoRows) {
		return store.StreamsAgentLink{}, store.ErrNotFound
	}
	return l, err
}

// GetStreamsAgentLinkByAgent returns the link of a kube-claw agent.
func (t *tx) GetStreamsAgentLinkByAgent(namespace, name string) (store.StreamsAgentLink, error) {
	if name == "" {
		return store.StreamsAgentLink{}, store.ErrNotFound
	}
	l, err := scanLink(t.tx.QueryRow(`SELECT `+linkCols+` FROM streams_agent_links
		WHERE agent_ns=? AND agent_name=? ORDER BY external_id LIMIT 1`, namespace, name))
	if errors.Is(err, sql.ErrNoRows) {
		return store.StreamsAgentLink{}, store.ErrNotFound
	}
	return l, err
}

// ListStreamsAgentLinks returns every link row, by display name.
func (t *tx) ListStreamsAgentLinks() ([]store.StreamsAgentLink, error) {
	rows, err := t.tx.Query(`SELECT ` + linkCols + ` FROM streams_agent_links ORDER BY lower(name), external_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.StreamsAgentLink
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteStreamsAgentLink removes a link row.
func (t *tx) DeleteStreamsAgentLink(externalID string) error {
	_, err := t.tx.Exec(`DELETE FROM streams_agent_links WHERE external_id=?`, externalID)
	return err
}
