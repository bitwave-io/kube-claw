package sqlite

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/traego/kube-claw/internal/store"
)

// --- local admin accounts ---

// UpsertUser creates or replaces a local admin account.
func (t *tx) UpsertUser(u store.User) error {
	now := store.NowRFC3339()
	if u.CreatedAt == "" {
		u.CreatedAt = now
	}
	_, err := t.tx.Exec(
		`INSERT INTO users (name, pw_hash, disabled, created_at, updated_at, role)
		 VALUES (?,?,?,?,?,?)
		 ON CONFLICT(name) DO UPDATE SET
		   pw_hash=excluded.pw_hash, disabled=excluded.disabled, updated_at=excluded.updated_at,
		   role=excluded.role`,
		u.Name, u.PasswordHash, boolInt(u.Disabled), u.CreatedAt, now, store.NormalizeRole(u.Role))
	return err
}

// GetUser returns an account by name, or ErrNotFound.
func (t *tx) GetUser(name string) (store.User, error) {
	var u store.User
	var disabled int
	err := t.tx.QueryRow(
		`SELECT name, pw_hash, disabled, created_at, updated_at, role FROM users WHERE name=?`, name).
		Scan(&u.Name, &u.PasswordHash, &disabled, &u.CreatedAt, &u.UpdatedAt, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, store.ErrNotFound
	}
	if err != nil {
		return store.User{}, err
	}
	u.Disabled = disabled != 0
	return u, nil
}

// ListUsers returns all accounts, by name.
func (t *tx) ListUsers() ([]store.User, error) {
	rows, err := t.tx.Query(
		`SELECT name, pw_hash, disabled, created_at, updated_at, role FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.User
	for rows.Next() {
		var u store.User
		var disabled int
		if err := rows.Scan(&u.Name, &u.PasswordHash, &disabled, &u.CreatedAt, &u.UpdatedAt, &u.Role); err != nil {
			return nil, err
		}
		u.Disabled = disabled != 0
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserPassword updates the bcrypt hash for an account.
func (t *tx) SetUserPassword(name, pwHash string) error {
	res, err := t.tx.Exec(`UPDATE users SET pw_hash=?, updated_at=? WHERE name=?`,
		pwHash, store.NowRFC3339(), name)
	return affected(res, err)
}

// SetUserDisabled toggles an account's disabled flag.
func (t *tx) SetUserDisabled(name string, disabled bool) error {
	res, err := t.tx.Exec(`UPDATE users SET disabled=?, updated_at=? WHERE name=?`,
		boolInt(disabled), store.NowRFC3339(), name)
	return affected(res, err)
}

// DeleteUser removes an account and its API tokens.
func (t *tx) DeleteUser(name string) error {
	if _, err := t.tx.Exec(`DELETE FROM api_tokens WHERE user_name=?`, name); err != nil {
		return err
	}
	res, err := t.tx.Exec(`DELETE FROM users WHERE name=?`, name)
	return affected(res, err)
}

// --- API tokens ---

// CreateAPIToken stores a new token (hash only).
func (t *tx) CreateAPIToken(tok store.APIToken) error {
	if tok.CreatedAt == "" {
		tok.CreatedAt = store.NowRFC3339()
	}
	_, err := t.tx.Exec(
		`INSERT INTO api_tokens (id, user_name, token_hash, label, created_at) VALUES (?,?,?,?,?)`,
		tok.ID, tok.UserName, tok.TokenHash, tok.Label, tok.CreatedAt)
	return err
}

// GetAPITokenByHash returns a non-revoked token by its SHA-256 hash, or
// ErrNotFound (also when revoked).
func (t *tx) GetAPITokenByHash(tokenHash string) (store.APIToken, error) {
	var tok store.APIToken
	var label, lastUsed, revoked sql.NullString
	err := t.tx.QueryRow(
		`SELECT id, user_name, token_hash, label, created_at, last_used_at, revoked_at
		 FROM api_tokens WHERE token_hash=?`, tokenHash).
		Scan(&tok.ID, &tok.UserName, &tok.TokenHash, &label, &tok.CreatedAt, &lastUsed, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return store.APIToken{}, store.ErrNotFound
	}
	if err != nil {
		return store.APIToken{}, err
	}
	if revoked.Valid && revoked.String != "" {
		return store.APIToken{}, store.ErrNotFound // revoked == gone
	}
	tok.Label, tok.LastUsedAt = label.String, lastUsed.String
	return tok, nil
}

// ListAPITokens returns a user's tokens (newest first).
func (t *tx) ListAPITokens(userName string) ([]store.APIToken, error) {
	rows, err := t.tx.Query(
		`SELECT id, user_name, token_hash, label, created_at, last_used_at, revoked_at
		 FROM api_tokens WHERE user_name=? ORDER BY created_at DESC`, userName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.APIToken
	for rows.Next() {
		var tok store.APIToken
		var label, lastUsed, revoked sql.NullString
		if err := rows.Scan(&tok.ID, &tok.UserName, &tok.TokenHash, &label, &tok.CreatedAt, &lastUsed, &revoked); err != nil {
			return nil, err
		}
		tok.Label, tok.LastUsedAt, tok.RevokedAt = label.String, lastUsed.String, revoked.String
		out = append(out, tok)
	}
	return out, rows.Err()
}

// TouchAPIToken records a token's last-used timestamp.
func (t *tx) TouchAPIToken(id, at string) error {
	_, err := t.tx.Exec(`UPDATE api_tokens SET last_used_at=? WHERE id=?`, at, id)
	return err
}

// RevokeAPIToken marks a token revoked.
func (t *tx) RevokeAPIToken(id string) error {
	res, err := t.tx.Exec(`UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		store.NowRFC3339(), id)
	return affected(res, err)
}

// --- OIDC config (single row, id=1) ---

// GetOIDCConfig returns the single OIDC config row, or ErrNotFound.
func (t *tx) GetOIDCConfig() (store.OIDCConfig, error) {
	var c store.OIDCConfig
	var domains sql.NullString
	var enabled int
	err := t.tx.QueryRow(
		`SELECT issuer, client_id, client_secret_cipher, redirect_url, allowed_domains, enabled, updated_at
		 FROM oidc_config WHERE id=1`).
		Scan(&c.Issuer, &c.ClientID, &c.ClientSecretCipher, &c.RedirectURL, &domains, &enabled, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.OIDCConfig{}, store.ErrNotFound
	}
	if err != nil {
		return store.OIDCConfig{}, err
	}
	c.Enabled = enabled != 0
	if d := strings.TrimSpace(domains.String); d != "" {
		c.AllowedDomains = strings.Split(d, ",")
	}
	return c, nil
}

// SetOIDCConfig upserts the single OIDC config row. An empty ClientSecretCipher
// KEEPS the stored secret (the UI never round-trips it).
func (t *tx) SetOIDCConfig(c store.OIDCConfig) error {
	_, err := t.tx.Exec(
		`INSERT INTO oidc_config (id, issuer, client_id, client_secret_cipher, redirect_url, allowed_domains, enabled, updated_at)
		 VALUES (1,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET
		   issuer=excluded.issuer, client_id=excluded.client_id,
		   client_secret_cipher=CASE WHEN length(excluded.client_secret_cipher) > 0 THEN excluded.client_secret_cipher ELSE oidc_config.client_secret_cipher END,
		   redirect_url=excluded.redirect_url, allowed_domains=excluded.allowed_domains,
		   enabled=excluded.enabled, updated_at=excluded.updated_at`,
		c.Issuer, c.ClientID, c.ClientSecretCipher, c.RedirectURL,
		strings.Join(c.AllowedDomains, ","), boolInt(c.Enabled), store.NowRFC3339())
	return err
}

// affected maps a zero-rows UPDATE/DELETE to ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetUserRole sets a local account's console role.
func (t *tx) SetUserRole(name, role string) error {
	res, err := t.tx.Exec(`UPDATE users SET role=?, updated_at=? WHERE name=?`,
		store.NormalizeRole(role), store.NowRFC3339(), name)
	return affected(res, err)
}

// --- SSO people ---

const ssoCols = `email, subject, role, first_seen, last_seen`

func scanSSOUser(s interface{ Scan(...any) error }) (store.SSOUser, error) {
	var u store.SSOUser
	var subject sql.NullString
	if err := s.Scan(&u.Email, &subject, &u.Role, &u.FirstSeen, &u.LastSeen); err != nil {
		return u, err
	}
	u.Subject = subject.String
	u.Role = store.NormalizeRole(u.Role)
	return u, nil
}

// GetSSOUser returns an SSO person by email, or ErrNotFound.
func (t *tx) GetSSOUser(email string) (store.SSOUser, error) {
	u, err := scanSSOUser(t.tx.QueryRow(`SELECT `+ssoCols+` FROM sso_users WHERE email=?`, strings.ToLower(email)))
	if errors.Is(err, sql.ErrNoRows) {
		return store.SSOUser{}, store.ErrNotFound
	}
	return u, err
}

// CreateSSOUser records a first sign-in (no-op when the email is known).
func (t *tx) CreateSSOUser(u store.SSOUser) error {
	now := store.NowRFC3339()
	if u.FirstSeen == "" {
		u.FirstSeen = now
	}
	if u.LastSeen == "" {
		u.LastSeen = u.FirstSeen
	}
	_, err := t.tx.Exec(`INSERT INTO sso_users (`+ssoCols+`) VALUES (?,?,?,?,?) ON CONFLICT(email) DO NOTHING`,
		strings.ToLower(u.Email), u.Subject, store.NormalizeRole(u.Role), u.FirstSeen, u.LastSeen)
	return err
}

// TouchSSOUser updates the subject and last-seen time.
func (t *tx) TouchSSOUser(email, subject, at string) error {
	res, err := t.tx.Exec(`UPDATE sso_users SET subject=?, last_seen=? WHERE email=?`, subject, at, strings.ToLower(email))
	return affected(res, err)
}

// SetSSOUserRole sets an SSO person's role.
func (t *tx) SetSSOUserRole(email, role string) error {
	res, err := t.tx.Exec(`UPDATE sso_users SET role=? WHERE email=?`, store.NormalizeRole(role), strings.ToLower(email))
	return affected(res, err)
}

// ListSSOUsers returns everyone who signed in with SSO, by email.
func (t *tx) ListSSOUsers() ([]store.SSOUser, error) {
	rows, err := t.tx.Query(`SELECT ` + ssoCols + ` FROM sso_users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SSOUser
	for rows.Next() {
		u, err := scanSSOUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteSSOUser forgets an SSO person.
func (t *tx) DeleteSSOUser(email string) error {
	res, err := t.tx.Exec(`DELETE FROM sso_users WHERE email=?`, strings.ToLower(email))
	return affected(res, err)
}
