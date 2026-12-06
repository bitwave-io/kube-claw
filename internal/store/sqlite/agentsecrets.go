package sqlite

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/traego/kube-claw/internal/store"
)

const agentSecretCols = `id, agent_ns, agent_name, agent_uid, name, description, owner, ciphertext, seal, image, created_at, updated_at`

func scanAgentSecret(s interface{ Scan(...any) error }) (store.AgentSecret, error) {
	var a store.AgentSecret
	var desc sql.NullString
	err := s.Scan(&a.ID, &a.AgentNamespace, &a.AgentName, &a.AgentUID, &a.Name, &desc, &a.Owner,
		&a.Ciphertext, &a.Seal, &a.Image, &a.CreatedAt, &a.UpdatedAt)
	a.Description = desc.String
	return a, err
}

// SetAgentSecret creates or replaces a private secret by id.
func (t *tx) SetAgentSecret(a store.AgentSecret) error {
	now := store.NowRFC3339()
	if a.CreatedAt == "" {
		a.CreatedAt = now
	}
	if a.UpdatedAt == "" {
		a.UpdatedAt = now
	}
	_, err := t.tx.Exec(
		`INSERT INTO agent_secrets (`+agentSecretCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET agent_uid=excluded.agent_uid, description=excluded.description,
		   owner=excluded.owner, ciphertext=excluded.ciphertext, seal=excluded.seal, image=excluded.image,
		   updated_at=excluded.updated_at`,
		a.ID, a.AgentNamespace, a.AgentName, a.AgentUID, a.Name, a.Description, a.Owner,
		a.Ciphertext, a.Seal, a.Image, a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return fmt.Errorf("set agent secret: %w", err)
	}
	return nil
}

// GetAgentSecret returns one agent's private secret by name, or ErrNotFound.
func (t *tx) GetAgentSecret(ns, agent, name string) (store.AgentSecret, error) {
	a, err := scanAgentSecret(t.tx.QueryRow(
		`SELECT `+agentSecretCols+` FROM agent_secrets WHERE agent_ns=? AND agent_name=? AND name=?`,
		ns, agent, name))
	if errors.Is(err, sql.ErrNoRows) {
		return store.AgentSecret{}, store.ErrNotFound
	}
	return a, err
}

// ListAgentSecrets returns an agent's private secrets (agent == "" = all in
// ns; ns == "" as well = every namespace).
func (t *tx) ListAgentSecrets(ns, agent string) ([]store.AgentSecret, error) {
	q, args := `SELECT `+agentSecretCols+` FROM agent_secrets WHERE 1=1`, []any{}
	if ns != "" {
		q += ` AND agent_ns=?`
		args = append(args, ns)
	}
	if agent != "" {
		q += ` AND agent_name=?`
		args = append(args, agent)
	}
	rows, err := t.tx.Query(q+` ORDER BY agent_ns, agent_name, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AgentSecret
	for rows.Next() {
		a, err := scanAgentSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAgentSecret removes one private secret by id.
func (t *tx) DeleteAgentSecret(id string) error {
	res, err := t.tx.Exec(`DELETE FROM agent_secrets WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteAgentSecrets removes all of an agent's private secrets.
func (t *tx) DeleteAgentSecrets(ns, agent string) (int, error) {
	res, err := t.tx.Exec(`DELETE FROM agent_secrets WHERE agent_ns=? AND agent_name=?`, ns, agent)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// SealAgentSecrets records what the owner last confirmed on all of an agent's
// private secrets.
func (t *tx) SealAgentSecrets(ns, agent, seal, image string) error {
	_, err := t.tx.Exec(
		`UPDATE agent_secrets SET seal=?, image=?, updated_at=? WHERE agent_ns=? AND agent_name=?`,
		seal, image, store.NowRFC3339(), ns, agent)
	return err
}

// RetargetAgentSecretImages moves seals from one image ref to another.
func (t *tx) RetargetAgentSecretImages(oldImage, newImage string) (int, error) {
	if oldImage == "" || newImage == "" || oldImage == newImage {
		return 0, nil
	}
	res, err := t.tx.Exec(`UPDATE agent_secrets SET image=? WHERE image=?`, newImage, oldImage)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
