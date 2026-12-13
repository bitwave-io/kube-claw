package sqlite

import (
	"context"
	"fmt"
	"strings"
)

// additiveColumns are columns added to existing tables after their initial
// CREATE. Run tolerantly so they apply to old DBs and no-op on new ones
// (CREATE TABLE already includes them) — SQLite has no ADD COLUMN IF NOT EXISTS.
var additiveColumns = []string{
	`ALTER TABLE secrets ADD COLUMN description TEXT`,
	`ALTER TABLE secret_requests ADD COLUMN notified_at TEXT`,
	`ALTER TABLE secret_requests ADD COLUMN requested_by TEXT`,
	`ALTER TABLE intake_tokens ADD COLUMN run_id TEXT`,
	`ALTER TABLE models ADD COLUMN max_tokens INTEGER NOT NULL DEFAULT 0`,
	// provider_name links a model to the provider whose catalog discovered it
	// ("" = hand-entered/local). enabled is the selective-disable flag.
	`ALTER TABLE models ADD COLUMN provider_name TEXT`,
	`ALTER TABLE models ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1`,
	// Console roles + ownership: role on local accounts ('' reads as admin),
	// created_by on the things members can make (agents carry it as a label).
	`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'`,
	`ALTER TABLE schedules ADD COLUMN created_by TEXT`,
	`ALTER TABLE channel_configs ADD COLUMN created_by TEXT`,
	`ALTER TABLE connectors ADD COLUMN created_by TEXT`,
	// '' = pasted credential; 'runtime' = tokens minted by the Streams connection.
	`ALTER TABLE stream_bindings ADD COLUMN auth_mode TEXT`,
	// Streams: the stream's pause as last seen (JSON, NULL = not paused), a
	// standing note about task threads on the binding, and each task's thread.
	`ALTER TABLE stream_bindings ADD COLUMN stream_pause TEXT`,
	`ALTER TABLE stream_bindings ADD COLUMN thread_note TEXT`,
	`ALTER TABLE stream_tasks ADD COLUMN thread_id TEXT`,
}

// migrations is the ordered list of schema statements (DESIGN.md §7). All are
// idempotent (IF NOT EXISTS); the full schema is created up front, repository
// methods for each table land in their respective phases.
var migrations = []string{
	`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);`,

	// Append-only, hash-chained audit log (tamper-evident).
	`CREATE TABLE IF NOT EXISTS audit (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		ts        TEXT NOT NULL,
		type      TEXT NOT NULL,
		run_id    TEXT,
		grant_id  TEXT,
		secret_id TEXT,
		actor     TEXT,
		detail    TEXT,
		prev_hash TEXT,
		row_hash  TEXT NOT NULL
	);`,

	`CREATE TABLE IF NOT EXISTS secrets (
		id          TEXT PRIMARY KEY,
		namespace   TEXT NOT NULL,
		name        TEXT NOT NULL,
		type        TEXT,
		description TEXT,
		labels      TEXT,
		created_at  TEXT NOT NULL,
		UNIQUE(namespace, name)
	);`,
	`CREATE TABLE IF NOT EXISTS secret_granters (
		secret_id TEXT NOT NULL,
		principal TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS secret_versions (
		id         TEXT PRIMARY KEY,
		secret_id  TEXT NOT NULL,
		ciphertext BLOB NOT NULL,
		checksum   TEXT,
		created_at TEXT NOT NULL,
		created_by TEXT
	);`,

	`CREATE TABLE IF NOT EXISTS grants (
		id              TEXT PRIMARY KEY,
		agent_ns        TEXT NOT NULL,
		agent_name      TEXT NOT NULL,
		service_account TEXT,
		image_digest    TEXT,
		agent_spec_hash TEXT,
		secret_id       TEXT,
		secret_version  TEXT,
		delivery_hash   TEXT,
		approved_by     TEXT,
		approved_at     TEXT,
		reason          TEXT,
		revoked_at      TEXT,
		revoked_reason  TEXT
	);`,
	`CREATE TABLE IF NOT EXISTS secret_requests (
		id           TEXT PRIMARY KEY,
		status       TEXT NOT NULL,
		agent_ns     TEXT,
		agent_name   TEXT,
		run_id       TEXT,
		secret_id    TEXT,
		secret_name  TEXT,
		image_digest TEXT,
		context      TEXT,
		requested_by TEXT,
		created_at   TEXT NOT NULL,
		notified_at  TEXT
	);`,

	`CREATE TABLE IF NOT EXISTS runs (
		id           TEXT PRIMARY KEY,
		agent_ns     TEXT NOT NULL,
		agent_name   TEXT NOT NULL,
		session_id   TEXT,
		phase        TEXT NOT NULL,
		source       TEXT,
		input        TEXT,
		assigned_pod TEXT,
		pod_uid      TEXT,
		created_at   TEXT NOT NULL,
		started_at   TEXT,
		completed_at TEXT
	);`,
	`CREATE TABLE IF NOT EXISTS run_outputs (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id     TEXT NOT NULL,
		kind       TEXT NOT NULL,
		content    TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS sessions (
		id         TEXT PRIMARY KEY,
		agent_ns   TEXT NOT NULL,
		agent_name TEXT NOT NULL,
		key        TEXT
	);`,
	`CREATE TABLE IF NOT EXISTS dedupe (
		source   TEXT NOT NULL,
		event_id TEXT NOT NULL,
		seen_at  TEXT NOT NULL,
		PRIMARY KEY (source, event_id)
	);`,
	`CREATE TABLE IF NOT EXISTS base_images (
		name        TEXT PRIMARY KEY,
		image       TEXT NOT NULL,
		description TEXT,
		created_at  TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS intake_tokens (
		token_hash  TEXT PRIMARY KEY,
		secret_id   TEXT NOT NULL,
		run_id      TEXT,
		created_at  TEXT NOT NULL,
		expires_at  TEXT NOT NULL,
		consumed_at TEXT
	);`,
	`CREATE TABLE IF NOT EXISTS schedules (
		id          TEXT PRIMARY KEY,
		agent_ns    TEXT NOT NULL,
		agent_name  TEXT NOT NULL,
		cron        TEXT NOT NULL,
		prompt      TEXT NOT NULL,
		channel     TEXT,
		enabled     INTEGER NOT NULL DEFAULT 1,
		last_run_at TEXT,
		next_run_at TEXT,
		created_at  TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS prompts (
		agent_ns   TEXT NOT NULL,
		agent_name TEXT NOT NULL,
		content    TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		PRIMARY KEY (agent_ns, agent_name)
	);`,
	`CREATE TABLE IF NOT EXISTS connectors (
		id             TEXT PRIMARY KEY,
		name           TEXT NOT NULL UNIQUE,
		callback_url   TEXT NOT NULL,
		api_key_hash   TEXT NOT NULL UNIQUE,
		signing_secret TEXT NOT NULL,
		agent_ns       TEXT NOT NULL,
		agent_name     TEXT NOT NULL,
		disabled       INTEGER NOT NULL DEFAULT 0,
		created_at     TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS git_repos (
		id               TEXT PRIMARY KEY,
		namespace        TEXT NOT NULL,
		name             TEXT NOT NULL,
		url              TEXT NOT NULL,
		description      TEXT,
		read_credential  TEXT,
		write_credential TEXT,
		created_at       TEXT NOT NULL,
		UNIQUE(namespace, name)
	);`,
	`CREATE TABLE IF NOT EXISTS git_repo_granters (
		repo_id   TEXT NOT NULL,
		principal TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS git_repo_grants (
		id              TEXT PRIMARY KEY,
		agent_ns        TEXT NOT NULL,
		agent_name      TEXT NOT NULL,
		service_account TEXT,
		image_digest    TEXT,
		agent_spec_hash TEXT,
		repo_id         TEXT NOT NULL,
		access          TEXT NOT NULL,
		approved_by     TEXT,
		approved_at     TEXT,
		reason          TEXT,
		revoked_at      TEXT,
		revoked_reason  TEXT
	);`,
	`CREATE TABLE IF NOT EXISTS git_repo_requests (
		id           TEXT PRIMARY KEY,
		status       TEXT NOT NULL,
		agent_ns     TEXT,
		agent_name   TEXT,
		run_id       TEXT,
		repo_id      TEXT NOT NULL,
		repo_name    TEXT,
		access       TEXT NOT NULL,
		image_digest TEXT,
		context      TEXT,
		requested_by TEXT,
		created_at   TEXT NOT NULL,
		notified_at  TEXT
	);`,
	// Install-wide key/value settings (DESIGN.md §24.6, e.g. the upgrade admin).
	`CREATE TABLE IF NOT EXISTS settings (
		key        TEXT PRIMARY KEY,
		value      TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS artifacts (
		id         TEXT PRIMARY KEY,
		run_id     TEXT,
		session_id TEXT,
		title      TEXT NOT NULL,
		content    TEXT NOT NULL,
		created_at TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS artifact_tokens (
		token_hash  TEXT PRIMARY KEY,
		artifact_id TEXT NOT NULL,
		created_at  TEXT NOT NULL,
		expires_at  TEXT NOT NULL,
		revoked_at  TEXT
	);`,
	// The LLM model registry (UI-managed) + per-session (thread) overrides.
	`CREATE TABLE IF NOT EXISTS models (
		name           TEXT PRIMARY KEY,
		provider       TEXT NOT NULL,
		model_id       TEXT NOT NULL,
		base_url       TEXT,
		api_key_cipher BLOB,
		notes          TEXT,
		max_tokens     INTEGER NOT NULL DEFAULT 0,
		is_default     INTEGER NOT NULL DEFAULT 0,
		provider_name  TEXT,
		enabled        INTEGER NOT NULL DEFAULT 1,
		updated_at     TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS providers (
		name            TEXT PRIMARY KEY,
		kind            TEXT NOT NULL,
		base_url        TEXT,
		api_key_cipher  BLOB,
		enabled         INTEGER NOT NULL DEFAULT 1,
		model_prefix    TEXT,
		last_synced_at  TEXT,
		last_sync_error TEXT,
		created_at      TEXT NOT NULL,
		updated_at      TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS session_models (
		session_id TEXT PRIMARY KEY,
		model_name TEXT NOT NULL,
		set_by     TEXT,
		set_at     TEXT NOT NULL
	);`,
	`CREATE TABLE IF NOT EXISTS channel_configs (
		channel          TEXT PRIMARY KEY,
		agent_ns         TEXT NOT NULL,
		agent_name       TEXT NOT NULL,
		mention_required INTEGER NOT NULL DEFAULT 1,
		thread_only      INTEGER NOT NULL DEFAULT 1,
		updated_at       TEXT NOT NULL
	);`,

	// Admin local accounts: username/password (bcrypt) for the sign-in page.
	`CREATE TABLE IF NOT EXISTS users (
		name       TEXT PRIMARY KEY,
		pw_hash    TEXT NOT NULL,
		disabled   INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,
	// Per-account API tokens for the CLI/CI (Bearer). token_hash is the SHA-256
	// of the presented token (the raw token is shown once at creation).
	`CREATE TABLE IF NOT EXISTS api_tokens (
		id           TEXT PRIMARY KEY,
		user_name    TEXT NOT NULL,
		token_hash   TEXT NOT NULL UNIQUE,
		label        TEXT,
		created_at   TEXT NOT NULL,
		last_used_at TEXT,
		revoked_at   TEXT
	);`,
	// OIDC SSO config for the admin surface — single row (id=1). The client
	// secret is AEAD-encrypted (same cipher as provider/model keys). Configured
	// at runtime from the UI, not Helm.
	`CREATE TABLE IF NOT EXISTS oidc_config (
		id                   INTEGER PRIMARY KEY CHECK (id = 1),
		issuer               TEXT NOT NULL,
		client_id            TEXT NOT NULL,
		client_secret_cipher BLOB,
		redirect_url         TEXT,
		allowed_domains      TEXT,
		enabled              INTEGER NOT NULL DEFAULT 0,
		updated_at           TEXT NOT NULL
	);`,

	// Streams work-queue bindings (DESIGN.md §25). secret_cipher is the AEAD
	// client secret (or fixed bearer token when client_id is empty).
	`CREATE TABLE IF NOT EXISTS stream_bindings (
		id              TEXT PRIMARY KEY,
		name            TEXT NOT NULL UNIQUE,
		base_url        TEXT NOT NULL,
		stream_id       TEXT NOT NULL,
		stream_name     TEXT,
		workspace_id    TEXT,
		client_id       TEXT,
		secret_cipher   BLOB,
		agent_ns        TEXT NOT NULL,
		agent_name      TEXT NOT NULL,
		instructions    TEXT,
		max_concurrency INTEGER NOT NULL DEFAULT 1,
		poll_seconds    INTEGER NOT NULL DEFAULT 15,
		max_attempts    INTEGER NOT NULL DEFAULT 3,
		timeout_minutes INTEGER NOT NULL DEFAULT 25,
		enabled         INTEGER NOT NULL DEFAULT 1,
		last_poll_at    TEXT,
		last_error      TEXT,
		created_at      TEXT NOT NULL,
		updated_at      TEXT NOT NULL,
		created_by      TEXT,
		auth_mode       TEXT,
		stream_pause    TEXT,
		thread_note     TEXT
	);`,
	// The install's federated Streams runtime connection (DESIGN.md §30) — a
	// single row, and no secret: Streams trusts this install's OIDC issuer.
	`CREATE TABLE IF NOT EXISTS streams_connection (
		id                   INTEGER PRIMARY KEY CHECK (id = 1),
		base_url             TEXT NOT NULL,
		runtime_id           TEXT NOT NULL,
		audience             TEXT NOT NULL,
		runtime_name         TEXT,
		organization_id      TEXT,
		issuer               TEXT,
		control_subject      TEXT,
		workspaces           TEXT,
		scopes               TEXT,
		default_workspace_id TEXT,
		pod_scopes           TEXT,
		connected_by         TEXT,
		connected_at         TEXT NOT NULL,
		last_sync_at         TEXT,
		last_error           TEXT,
		updated_at           TEXT NOT NULL
	);`,
	// Pending browser (OAuth) connects: the PKCE verifier, single use.
	`CREATE TABLE IF NOT EXISTS streams_enrollments (
		state           TEXT PRIMARY KEY,
		base_url        TEXT NOT NULL,
		redirect_uri    TEXT NOT NULL,
		verifier_cipher BLOB NOT NULL,
		created_by      TEXT,
		expires_at      TEXT NOT NULL
	);`,
	// Agents of the Streams runtime as last synced, mapped to kube-claw agents.
	`CREATE TABLE IF NOT EXISTS streams_agent_links (
		external_id      TEXT PRIMARY KEY,
		agent_ns         TEXT,
		agent_name       TEXT,
		streams_agent_id TEXT,
		subject          TEXT,
		origin           TEXT,
		runtime_state    TEXT,
		streams_disabled INTEGER NOT NULL DEFAULT 0,
		name             TEXT,
		description      TEXT,
		scope            TEXT,
		workspace_id     TEXT,
		last_error       TEXT,
		synced_at        TEXT
	);`,
	// People who signed in via OIDC SSO, keyed by lowercased email, with the
	// console role an admin gave them (first sign-in gets the default role).
	`CREATE TABLE IF NOT EXISTS sso_users (
		email      TEXT PRIMARY KEY,
		subject    TEXT,
		role       TEXT NOT NULL,
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL
	);`,
	// One row per claimed work item. lease_cipher is the AEAD Streams lease
	// token — the reservation secret the controller (never the pod) submits with.
	`CREATE TABLE IF NOT EXISTS stream_tasks (
		run_id           TEXT PRIMARY KEY,
		binding_id       TEXT NOT NULL,
		item_id          TEXT NOT NULL,
		title            TEXT,
		external_key     TEXT,
		status           TEXT NOT NULL,
		lease_cipher     BLOB,
		generation       INTEGER NOT NULL DEFAULT 0,
		lease_expires_at TEXT,
		lease_seconds    INTEGER NOT NULL DEFAULT 0,
		output_schema    TEXT,
		outcome          TEXT,
		error            TEXT,
		created_at       TEXT NOT NULL,
		updated_at       TEXT NOT NULL,
		thread_id        TEXT
	);`,
	`CREATE INDEX IF NOT EXISTS stream_tasks_by_binding ON stream_tasks(binding_id, status);`,
	// Agent-private secrets (DESIGN.md §29): one agent's own credentials, kept
	// OUT of the shared `secrets` catalog so no catalog query can surface them.
	// seal + image are what the owner last confirmed; delivery requires a match.
	`CREATE TABLE IF NOT EXISTS agent_secrets (
		id          TEXT PRIMARY KEY,
		agent_ns    TEXT NOT NULL,
		agent_name  TEXT NOT NULL,
		agent_uid   TEXT NOT NULL,
		name        TEXT NOT NULL,
		description TEXT,
		owner       TEXT NOT NULL,
		ciphertext  BLOB NOT NULL,
		seal        TEXT NOT NULL,
		image       TEXT NOT NULL,
		created_at  TEXT NOT NULL,
		updated_at  TEXT NOT NULL,
		UNIQUE(agent_ns, agent_name, name)
	);`,
	`CREATE INDEX IF NOT EXISTS streams_agent_links_by_agent ON streams_agent_links(agent_ns, agent_name);`,

	`CREATE INDEX IF NOT EXISTS grants_by_agent  ON grants(agent_ns, agent_name);`,
	`CREATE INDEX IF NOT EXISTS grants_by_secret ON grants(secret_id);`,
	`CREATE INDEX IF NOT EXISTS git_repo_grants_by_agent ON git_repo_grants(agent_ns, agent_name);`,
	`CREATE INDEX IF NOT EXISTS git_repo_grants_by_repo  ON git_repo_grants(repo_id);`,
	`CREATE INDEX IF NOT EXISTS git_repo_granters_by_repo ON git_repo_granters(repo_id);`,
	`CREATE INDEX IF NOT EXISTS runs_by_agent    ON runs(agent_ns, agent_name);`,
	`CREATE INDEX IF NOT EXISTS runs_by_created   ON runs(created_at);`,
	`CREATE INDEX IF NOT EXISTS runs_by_phase     ON runs(phase);`,
	`CREATE INDEX IF NOT EXISTS run_outputs_by_run ON run_outputs(run_id);`,
	`CREATE INDEX IF NOT EXISTS artifact_tokens_by_artifact ON artifact_tokens(artifact_id);`,
	`CREATE INDEX IF NOT EXISTS api_tokens_by_user ON api_tokens(user_name);`,
	`CREATE INDEX IF NOT EXISTS audit_by_ts       ON audit(ts);`,
}

// Migrate applies pending migrations idempotently.
func (s *Store) Migrate(ctx context.Context) error {
	for i, stmt := range migrations {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migration %d: %w", i, err)
		}
	}
	// Additive columns: ignore "duplicate column" so they apply once to old DBs.
	for _, a := range additiveColumns {
		if _, err := s.db.ExecContext(ctx, a); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("alter: %w", err)
		}
	}
	return nil
}
