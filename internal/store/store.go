// Package store is the controller's persistence boundary.
//
// The v0 default implementation is SQLite (internal/store/sqlite); Postgres or
// Spanner can implement the same interface, which is also the HA path
// (DESIGN.md §7).
//
// INVARIANT: every secret-state mutation writes its audit row in the SAME
// transaction as the change. Callers mutate secret state only through Tx
// repository methods, so "forgot to audit" cannot compile. The audit log is
// hash-chained (tamper-evident), not merely insert-only.
package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned by read methods when the row does not exist.
var ErrNotFound = errors.New("store: not found")

// ErrTokenUsed / ErrTokenExpired are returned by ConsumeIntakeToken.
var (
	ErrTokenUsed    = errors.New("store: intake token already used")
	ErrTokenExpired = errors.New("store: intake token expired")
)

// Store is the persistence interface backing the controller.
type Store interface {
	// Tx runs fn inside a single (serializable) transaction. fn returning a
	// non-nil error rolls back; nil commits.
	Tx(ctx context.Context, fn func(Tx) error) error

	// Migrate applies pending schema migrations idempotently.
	Migrate(ctx context.Context) error

	// Close releases the underlying handle.
	Close() error
}

// Tx is the transactional repository surface. Typed methods are added alongside
// their features. Secret/grant/request methods land in Phases 3-4.
type Tx interface {
	// AppendAudit writes a hash-chained, tamper-evident audit row.
	AppendAudit(ev AuditEvent) error
	// ListAudit returns the most recent audit rows, newest first (for the UI).
	ListAudit(limit int) ([]AuditRecord, error)
	// ListAuditByType returns the most recent audit rows of one type, newest
	// first (e.g. to mark the runs whose output had a secret removed).
	ListAuditByType(typ string, limit int) ([]AuditRecord, error)

	// CreateRun inserts a new run.
	CreateRun(r Run) error
	// GetRun returns a run by id, or ErrNotFound.
	GetRun(id string) (Run, error)
	// ListRuns returns the most recent runs, newest first.
	ListRuns(limit int) ([]Run, error)
	// ListRunsByPhase returns runs in a given phase, oldest first (FIFO).
	ListRunsByPhase(phase string, limit int) ([]Run, error)
	// ListRunsBySession returns runs in a session (Slack thread), oldest first.
	ListRunsBySession(sessionID string, limit int) ([]Run, error)
	// ClaimNextPendingTurn atomically claims the oldest Pending run in a session
	// (marking it Running on the given pod) so a warm session pod can pick up
	// follow-up turns. Returns ok=false if none are pending.
	ClaimNextPendingTurn(sessionID, pod string) (Run, bool, error)
	// MarkRunRunning sets phase=Running, assigned pod, and started_at.
	MarkRunRunning(id, pod string) error
	// MarkRunBlocked sets phase=Blocked (awaiting secret approval).
	MarkRunBlocked(id string) error
	// MarkRunSucceeded sets phase=Succeeded and completed_at.
	MarkRunSucceeded(id string) error
	// MarkRunFailed sets phase=Failed and completed_at.
	MarkRunFailed(id string) error

	// AppendOutput records an output produced by a run.
	AppendOutput(runID string, out Output) error
	// ListOutputs returns a run's outputs, oldest first.
	ListOutputs(runID string) ([]Output, error)

	// --- secrets (Phase 3) ---

	// CreateSecret inserts secret metadata + granters.
	CreateSecret(s Secret) error
	// GetSecret returns secret metadata (incl. granters) by namespace/name.
	GetSecret(namespace, name string) (Secret, error)
	// ListSecrets returns all secret metadata (never values), for the admin UI.
	ListSecrets() ([]Secret, error)
	// UpdateSecretMeta replaces a secret's description and granters (not its
	// type or value).
	UpdateSecretMeta(namespace, name, description string, granters []string) error
	// DeleteSecret removes a secret and its versions, granters, and grants.
	DeleteSecret(namespace, name string) error
	// AddSecretVersion stores a new encrypted version.
	AddSecretVersion(v SecretVersion) error
	// LatestSecretVersion returns the newest version of a secret.
	LatestSecretVersion(secretID string) (SecretVersion, error)

	// CreateIntakeToken stores a one-time secret-intake token (hash only). runID
	// optionally links the token to the run that requested provisioning, so the
	// agent can be auto-resumed when the value is submitted.
	CreateIntakeToken(tokenHash, secretID, runID, expiresAt string) error
	// ConsumeIntakeToken validates + single-use-consumes a token, returning its
	// secret id and the linked run id (if any). Returns ErrNotFound for unknown,
	// ErrTokenUsed for already consumed, ErrTokenExpired for expired.
	ConsumeIntakeToken(tokenHash string) (secretID, runID string, err error)

	// --- agent-private secrets (DESIGN.md §29) ---
	//
	// A private secret belongs to exactly one agent and lives in its own table:
	// ListSecrets/GetSecret (the shared catalog) never return one, so nothing
	// built on the catalog — the agent's "available secrets" list, request_secret,
	// the builder's checklist, the Secrets page — can surface or grant it.

	// SetAgentSecret creates or replaces a private secret by id (all columns).
	SetAgentSecret(s AgentSecret) error
	// GetAgentSecret returns one agent's private secret by name, or ErrNotFound.
	GetAgentSecret(ns, agent, name string) (AgentSecret, error)
	// ListAgentSecrets returns an agent's private secrets by name. agent == ""
	// lists every agent's in the namespace (to tell which agents hold one);
	// ns == "" as well lists every namespace's (the output scanner).
	ListAgentSecrets(ns, agent string) ([]AgentSecret, error)
	// DeleteAgentSecret removes one private secret by id.
	DeleteAgentSecret(id string) error
	// DeleteAgentSecrets removes all of an agent's private secrets (agent
	// deleted). Returns how many were removed.
	DeleteAgentSecrets(ns, agent string) (int, error)
	// SealAgentSecrets records what the owner last confirmed (seal + image) on
	// all of an agent's private secrets.
	SealAgentSecrets(ns, agent, seal, image string) error
	// RetargetAgentSecretImages moves seals from one image ref to another. Only
	// the controller's own boot-time image seeding calls this (a release moved
	// a built-in image); it is never reachable from the console or API.
	RetargetAgentSecretImages(oldImage, newImage string) (int, error)

	// --- grants & requests (Phase 4) ---

	// CreateGrant stores a durable grant.
	CreateGrant(g Grant) error
	// FindValidGrant returns a non-revoked grant matching the full binding
	// (agent + secret + digest + spec hash + delivery hash), or ErrNotFound.
	FindValidGrant(ns, agent, secretID, digest, specHash, deliveryHash string) (Grant, error)
	// RevokeGrant marks a grant revoked.
	RevokeGrant(id, reason string) error
	// ListGrants returns grants for an agent.
	ListGrants(ns, agent string) ([]Grant, error)

	// CreateSecretRequest stores a pending approval request.
	CreateSecretRequest(req SecretRequest) error
	// GetSecretRequest returns a request by id, or ErrNotFound.
	GetSecretRequest(id string) (SecretRequest, error)
	// ListSecretRequests returns requests with the given status (all if "").
	ListSecretRequests(status string) ([]SecretRequest, error)
	// PendingRequestExists reports whether a Pending request already exists for
	// this agent+secret (dedupe).
	PendingRequestExists(ns, agent, secretID string) (bool, error)
	// GetPendingRequest returns the Pending request for an agent+secret, or ErrNotFound.
	GetPendingRequest(ns, agent, secretID string) (SecretRequest, error)
	// SetSecretRequestStatus updates a request's status.
	SetSecretRequestStatus(id, status string) error
	// MarkRequestNotified records that the approval was posted to Slack.
	MarkRequestNotified(id string) error

	// SeenEvent records a connector event id and reports whether it was already
	// seen (dedupe). Returns true if this is a DUPLICATE (DESIGN.md §12).
	SeenEvent(source, eventID string) (bool, error)

	// --- base image registry ---

	// CreateBaseImage registers (or replaces) a named base image.
	CreateBaseImage(b BaseImage) error
	// GetBaseImage returns a base image by name, or ErrNotFound.
	GetBaseImage(name string) (BaseImage, error)
	// ListBaseImages returns all registered base images.
	ListBaseImages() ([]BaseImage, error)

	// --- agent prompts (editable system prompts) ---

	// SetPrompt creates or replaces an agent's system prompt.
	SetPrompt(p Prompt) error
	// GetPrompt returns an agent's prompt, or ErrNotFound.
	GetPrompt(ns, name string) (Prompt, error)
	// ListPrompts returns all stored prompts.
	ListPrompts() ([]Prompt, error)

	// --- dynamic channel configs (Slack onboarding) ---

	// SetChannelConfig creates or replaces a channel's bot behavior.
	SetChannelConfig(c ChannelConfig) error
	// GetChannelConfig returns a channel's config, or ErrNotFound.
	GetChannelConfig(channel string) (ChannelConfig, error)
	// ListChannelConfigs returns all configured channels.
	ListChannelConfigs() ([]ChannelConfig, error)
	// DeleteChannelConfig removes a channel's config (the bot stops answering
	// there unless an install default applies).
	DeleteChannelConfig(channel string) error

	// --- connectors (external message sources, DESIGN.md connector plane) ---

	// CreateConnector registers an external connector.
	CreateConnector(c Connector) error
	// GetConnector returns a connector by id, or ErrNotFound.
	GetConnector(id string) (Connector, error)
	// GetConnectorByKeyHash returns the connector owning an API key hash, or
	// ErrNotFound. Key lookup happens by hash so the key itself is never stored.
	GetConnectorByKeyHash(hash string) (Connector, error)
	// ListConnectors returns all connectors.
	ListConnectors() ([]Connector, error)
	// SetConnectorKeyHash replaces a connector's API key hash (rotation).
	SetConnectorKeyHash(id, hash string) error
	// DeleteConnector removes a connector.
	DeleteConnector(id string) error

	// --- install-wide settings (key/value, DESIGN.md §24.6) ---

	// SetSetting creates or replaces a setting.
	SetSetting(key, value string) error
	// GetSetting returns a setting's value, or ErrNotFound.
	GetSetting(key string) (string, error)
	// SetSettingIfUnset stores a setting only when the key has no value yet
	// (first-claim-wins). Returns true if this call set it.
	SetSettingIfUnset(key, value string) (bool, error)

	// --- artifacts (shareable documents, e.g. design docs) ---

	// CreateArtifact stores a published document (immutable once written).
	CreateArtifact(a Artifact) error
	// GetArtifact returns an artifact by id, or ErrNotFound.
	GetArtifact(id string) (Artifact, error)
	// CreateArtifactToken stores a time-bound share token (hash only). Unlike
	// intake tokens, share tokens are multi-read until they expire.
	CreateArtifactToken(tokenHash, artifactID, expiresAt string) error
	// ResolveArtifactToken returns the artifact for a live token hash. Returns
	// ErrNotFound for unknown, ErrTokenExpired for expired OR revoked (no oracle
	// distinguishing the two), plus the token's expiry for display.
	ResolveArtifactToken(tokenHash string) (Artifact, string, error)
	// ArtifactIDByTokenHash returns the artifact behind a share-token hash even
	// when the token is expired or revoked — an old link is the one durable
	// handle a rebuilt agent session still has, so reshare accepts it. Returns
	// ErrNotFound for an unknown hash.
	ArtifactIDByTokenHash(tokenHash string) (string, error)
	// ListArtifacts returns metadata (Content left empty) for a session's
	// published documents, oldest first. For session-less (CLI) runs pass
	// sessionID=="" and scoping falls back to the single runID.
	ListArtifacts(sessionID, runID string) ([]Artifact, error)
	// RevokeArtifactTokens revokes all live tokens for an artifact (reshare).
	RevokeArtifactTokens(artifactID string) error

	// --- models (the LLM registry: UI-managed providers/endpoints/keys) ---

	// UpsertModel creates or replaces a named model configuration.
	UpsertModel(m Model) error
	// GetModel returns a model by name, or ErrNotFound.
	GetModel(name string) (Model, error)
	// ListModels returns all configured models, default first then by name.
	ListModels() ([]Model, error)
	// DeleteModel removes a model (and any session overrides pointing at it).
	DeleteModel(name string) error
	// SetDefaultModel marks one model as the install default (clears others
	// atomically). ErrNotFound if the model doesn't exist.
	SetDefaultModel(name string) error
	// GetDefaultModel returns the default model, or ErrNotFound when none set.
	GetDefaultModel() (Model, error)
	// SetSessionModel pins a session (Slack thread) to a named model.
	SetSessionModel(sessionID, modelName, setBy string) error
	// GetSessionModel returns the session's pinned model name, or ErrNotFound.
	GetSessionModel(sessionID string) (string, error)
	// SetModelEnabled flips a model's enabled flag (selective disable). Discovered
	// and manual models both honor it. ErrNotFound if the model doesn't exist.
	SetModelEnabled(name string, enabled bool) error

	// --- providers (hosted LLM providers whose catalogs seed the model registry) ---

	// UpsertProvider creates or replaces a provider (a hosted API whose model
	// list is pulled periodically). An empty api_key_cipher on update KEEPS the
	// stored key (like UpsertModel).
	UpsertProvider(p Provider) error
	// GetProvider returns a provider by name, or ErrNotFound.
	GetProvider(name string) (Provider, error)
	// ListProviders returns all providers, by name.
	ListProviders() ([]Provider, error)
	// DeleteProvider removes a provider AND the models its catalog discovered
	// (and their session pins) — deleting a provider revokes its models.
	DeleteProvider(name string) error
	// SetProviderSyncState records the outcome of a catalog refresh: the sync
	// timestamp and the last error ("" clears a prior error).
	SetProviderSyncState(name, syncedAt, syncErr string) error

	// --- admin local accounts + API tokens + OIDC config ---

	// UpsertUser creates or replaces a local admin account. PasswordHash must be
	// a bcrypt hash.
	UpsertUser(u User) error
	// GetUser returns an account by name, or ErrNotFound.
	GetUser(name string) (User, error)
	// ListUsers returns all accounts, by name.
	ListUsers() ([]User, error)
	// SetUserPassword updates the bcrypt hash for an account.
	SetUserPassword(name, pwHash string) error
	// SetUserDisabled toggles an account's disabled flag.
	SetUserDisabled(name string, disabled bool) error
	// DeleteUser removes an account and its API tokens.
	DeleteUser(name string) error

	// CreateAPIToken stores a new token (hash only).
	CreateAPIToken(t APIToken) error
	// GetAPITokenByHash returns a non-revoked token by its SHA-256 hash, or
	// ErrNotFound.
	GetAPITokenByHash(tokenHash string) (APIToken, error)
	// ListAPITokens returns a user's tokens (newest first).
	ListAPITokens(userName string) ([]APIToken, error)
	// TouchAPIToken records a token's last-used timestamp.
	TouchAPIToken(id, at string) error
	// RevokeAPIToken marks a token revoked.
	RevokeAPIToken(id string) error
	// SetUserRole sets a local account's role (RoleAdmin | RoleMember).
	SetUserRole(name, role string) error

	// --- single sign-on people (recorded at first sign-in, for roles) ---

	// GetSSOUser returns an SSO person by (lowercased) email, or ErrNotFound.
	GetSSOUser(email string) (SSOUser, error)
	// CreateSSOUser records a first sign-in; a no-op if the email exists.
	CreateSSOUser(u SSOUser) error
	// TouchSSOUser updates an SSO person's subject and last-seen time.
	TouchSSOUser(email, subject, at string) error
	// SetSSOUserRole sets an SSO person's role.
	SetSSOUserRole(email, role string) error
	// ListSSOUsers returns everyone who has signed in with SSO, by email.
	ListSSOUsers() ([]SSOUser, error)
	// DeleteSSOUser forgets an SSO person (they are re-recorded with the
	// default role if they sign in again).
	DeleteSSOUser(email string) error

	// GetOIDCConfig returns the single OIDC config row, or ErrNotFound.
	GetOIDCConfig() (OIDCConfig, error)
	// SetOIDCConfig upserts the single OIDC config row. An empty
	// ClientSecretCipher KEEPS the stored secret (UI never round-trips it).
	SetOIDCConfig(c OIDCConfig) error

	// --- schedules (cron-triggered agent invocations) ---

	// SetSchedule creates or replaces a schedule.
	SetSchedule(s Schedule) error
	// GetSchedule returns a schedule by id, or ErrNotFound.
	GetSchedule(id string) (Schedule, error)
	// ListSchedules returns all schedules.
	ListSchedules() ([]Schedule, error)
	// DeleteSchedule removes a schedule.
	DeleteSchedule(id string) error

	// --- Streams work-queue bindings (DESIGN.md §25) ---

	// SetStreamBinding creates or replaces a binding (all columns).
	SetStreamBinding(b StreamBinding) error
	// GetStreamBinding returns a binding by id, or ErrNotFound.
	GetStreamBinding(id string) (StreamBinding, error)
	// ListStreamBindings returns all bindings, newest first.
	ListStreamBindings() ([]StreamBinding, error)
	// DeleteStreamBinding removes a binding (its task rows are kept for audit).
	DeleteStreamBinding(id string) error
	// SetStreamBindingStatus records the dispatcher's last poll time and error
	// without touching the operator-owned columns.
	SetStreamBindingStatus(id, lastPollAt, lastError string) error
	// SetStreamBindingPause records the stream's pause as Streams reports it
	// (nil = not paused). Only the dispatcher and binding verification write it.
	SetStreamBindingPause(id string, pause *StreamPause) error
	// SetStreamBindingThreadNote records a standing note about task threads
	// ("" clears it), e.g. that the credential lacks the thread scopes.
	SetStreamBindingThreadNote(id, note string) error

	// CreateStreamTask records a claimed work item and the run serving it.
	CreateStreamTask(t StreamTask) error
	// GetStreamTask returns the task served by a run, or ErrNotFound.
	GetStreamTask(runID string) (StreamTask, error)
	// UpdateStreamTask replaces a task's mutable columns (status, lease, error).
	UpdateStreamTask(t StreamTask) error
	// ListStreamTasks returns a binding's tasks (status "" = any), newest first.
	ListStreamTasks(bindingID, status string, limit int) ([]StreamTask, error)
	// CountStreamTasks counts a binding's tasks in a status.
	CountStreamTasks(bindingID, status string) (int, error)

	// --- Streams runtime connection (DESIGN.md §30) ---

	// GetStreamsConnection returns the install's single Streams connection, or
	// ErrNotFound when the install is not connected.
	GetStreamsConnection() (StreamsConnection, error)
	// SetStreamsConnection creates or replaces the connection (all columns).
	SetStreamsConnection(c StreamsConnection) error
	// SetStreamsConnectionStatus records the sync loop's last result without
	// touching settings.
	SetStreamsConnectionStatus(lastSyncAt, lastError string) error
	// DeleteStreamsConnection removes the connection and every agent link.
	DeleteStreamsConnection() error

	// CreateStreamsEnrollment stores a pending browser (OAuth) connect attempt
	// and drops expired ones.
	CreateStreamsEnrollment(e StreamsEnrollment) error
	// GetStreamsEnrollment returns a pending attempt by state, or ErrNotFound.
	GetStreamsEnrollment(state string) (StreamsEnrollment, error)
	// ConsumeStreamsEnrollment returns and deletes a pending attempt (single
	// use), or ErrNotFound.
	ConsumeStreamsEnrollment(state string) (StreamsEnrollment, error)

	// SetStreamsAgentLink creates or replaces a link row (keyed by ExternalID).
	SetStreamsAgentLink(l StreamsAgentLink) error
	// GetStreamsAgentLink returns a link by its Streams externalId, or ErrNotFound.
	GetStreamsAgentLink(externalID string) (StreamsAgentLink, error)
	// GetStreamsAgentLinkByAgent returns the link of a kube-claw agent, or ErrNotFound.
	GetStreamsAgentLinkByAgent(namespace, name string) (StreamsAgentLink, error)
	// ListStreamsAgentLinks returns every link row, by name.
	ListStreamsAgentLinks() ([]StreamsAgentLink, error)
	// DeleteStreamsAgentLink removes a link row.
	DeleteStreamsAgentLink(externalID string) error
}

// Well-known settings keys (the settings table is a KV; these are the keys the
// control plane itself uses — the self-update plane, DESIGN.md §24).
const (
	// SettingUpgradeAdmin is the Slack user id asked to approve upgrades.
	// Claimed at onboarding (first-claim-wins) or set via `claw settings set`.
	SettingUpgradeAdmin = "upgrade_admin_slack_user"
	// SettingSkippedVersion is a release version the admin chose to skip;
	// it is never re-prompted.
	SettingSkippedVersion = "upgrade_skipped_version"
	// SettingNotifiedVersion is the last availableVersion announced in Slack,
	// so detection doesn't re-DM on every poll.
	SettingNotifiedVersion = "upgrade_notified_version"
	// SettingMgmtChannel is the Slack channel where releases and upgrade
	// lifecycle events (available/applied/rolled back) are announced.
	SettingMgmtChannel = "management_channel"
	// SettingRemindAfter is an RFC3339 time before which the upgrade prompt is
	// suppressed ("Remind me later").
	SettingRemindAfter = "upgrade_remind_after"
	// SettingSSODefaultRole is the role a person gets the first time they sign
	// in with SSO (RoleAdmin | RoleMember). Unset = admin, the pre-role behavior.
	SettingSSODefaultRole = "auth.sso_default_role"
)

// Schedule is a cron-triggered agent invocation: at each cron occurrence the
// scheduler creates a run for the agent with Prompt as input and posts the answer
// to the Slack channel. DB-backed (like prompts/channel configs), not a CRD.
type Schedule struct {
	ID             string `json:"id"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	Cron           string `json:"cron"`    // standard 5-field cron, e.g. "0 9 * * *"
	Prompt         string `json:"prompt"`  // the input given to the agent each run
	Channel        string `json:"channel"` // Slack channel id to post the answer to
	Enabled        bool   `json:"enabled"`
	CreatedBy      string `json:"createdBy,omitempty"` // console user who made it ("" = agent/CLI/legacy)
	LastRunAt      string `json:"lastRunAt,omitempty"`
	NextRunAt      string `json:"nextRunAt,omitempty"`
	CreatedAt      string `json:"createdAt"`
}

// StreamBinding connects one Streams work queue ("stream") to a kube-claw
// agent: the dispatcher claims queued work items with the binding's agent
// credential and launches one run per item, up to MaxConcurrency at a time
// (DESIGN.md §25). The credential (an OAuth client secret, or a fixed agent
// bearer token when ClientID is empty) is AEAD-encrypted at rest and never
// serialized.
type StreamBinding struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	BaseURL     string `json:"baseUrl"`              // Streams origin, e.g. https://app.streams.team
	StreamID    string `json:"streamId"`             // the Streams queue/stream id
	StreamName  string `json:"streamName,omitempty"` // display name, read at creation
	WorkspaceID string `json:"workspaceId,omitempty"`
	// ClientID is the agent's OAuth client id; "" means SecretCiphertext holds a
	// fixed bearer token instead of a client secret.
	ClientID         string `json:"clientId,omitempty"`
	SecretCiphertext []byte `json:"-"`
	// AuthMode is "" for a pasted credential (ClientID/SecretCiphertext) or
	// StreamAuthRuntime when the binding has no credential of its own and the
	// install's Streams connection mints tokens for its agent (DESIGN.md §30).
	AuthMode       string `json:"authMode,omitempty"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	// Instructions are appended to every task prompt for this queue.
	Instructions   string `json:"instructions,omitempty"`
	MaxConcurrency int    `json:"maxConcurrency"` // concurrent runs (>=1)
	PollSeconds    int    `json:"pollSeconds"`    // idle claim-poll interval
	MaxAttempts    int    `json:"maxAttempts"`    // tries before a task is submitted as failed
	TimeoutMinutes int    `json:"timeoutMinutes"` // per-task agent time budget
	Enabled        bool   `json:"enabled"`
	LastPollAt     string `json:"lastPollAt,omitempty"`
	LastError      string `json:"lastError,omitempty"`
	// StreamPaused: the stream itself is paused in Streams (distinct from
	// Enabled, which is kube-claw's own pause). Nothing is claimed until it is
	// resumed there; in-flight items keep their leases and can still submit.
	StreamPaused bool         `json:"streamPaused"`
	StreamPause  *StreamPause `json:"streamPause,omitempty"`
	// ThreadNote explains why task threads aren't in use ("" = no problem seen).
	ThreadNote string `json:"threadNote,omitempty"`
	CreatedBy  string `json:"createdBy,omitempty"`
	CreatedAt  string `json:"createdAt"`
	UpdatedAt  string `json:"updatedAt"`
}

// StreamPause is who paused a Streams stream, when and why, as last read from
// Streams. SeenAt is when kube-claw first saw it paused.
type StreamPause struct {
	By     string `json:"by,omitempty"`
	At     string `json:"at,omitempty"`
	Reason string `json:"reason,omitempty"`
	SeenAt string `json:"seenAt,omitempty"`
}

// StreamTask is one claimed Streams work item and the run serving it. The
// lease token is the Streams reservation secret: AEAD-encrypted, never
// serialized, and never handed to the agent pod — the controller submits.
type StreamTask struct {
	RunID       string `json:"runId"`
	BindingID   string `json:"bindingId"`
	ItemID      string `json:"itemId"`
	Title       string `json:"title"`
	ExternalKey string `json:"externalKey,omitempty"`
	// Status: claimed (in flight) | submitted | released | failed | lost.
	Status          string `json:"status"`
	LeaseCiphertext []byte `json:"-"`
	Generation      int    `json:"generation"`
	LeaseExpiresAt  string `json:"leaseExpiresAt,omitempty"`
	LeaseSeconds    int    `json:"leaseSeconds"`
	OutputSchema    string `json:"outputSchema,omitempty"` // pinned item contract (JSON)
	ThreadID        string `json:"threadId,omitempty"`     // the item's Streams discussion thread (opaque)
	Outcome         string `json:"outcome,omitempty"`
	Error           string `json:"error,omitempty"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

// StreamAuthRuntime marks a binding that authenticates through the install's
// Streams runtime connection instead of a pasted credential.
const StreamAuthRuntime = "runtime"

// StreamsConnection is the install's federated connection to one Streams
// organization (DESIGN.md §30). It holds no secret and no key: Streams trusts
// tokens signed by this install's OIDC issuer, and Audience names the
// connection those tokens are for.
type StreamsConnection struct {
	BaseURL   string `json:"baseUrl"`
	RuntimeID string `json:"runtimeId"`
	// Audience is the `aud` of every token minted for Streams:
	// <Streams origin>/api/agent-runtimes/<runtime ID>.
	Audience       string `json:"audience"`
	RuntimeName    string `json:"runtimeName,omitempty"`
	OrganizationID string `json:"organizationId"`
	// Issuer is this install's OIDC issuer URL as Streams has it registered.
	Issuer string `json:"issuer,omitempty"`
	// ControlSubject is the `sub` of control-plane tokens (sync).
	ControlSubject string `json:"controlSubject"`
	// Workspaces is the JSON list [{"id","name"}] Streams allows this runtime.
	Workspaces string `json:"-"`
	// Scopes are the space-delimited agent scopes the Streams administrator
	// approved for this runtime; no token can exceed them.
	Scopes string `json:"scopes,omitempty"`
	// DefaultWorkspaceID is the workspace agent tokens target.
	DefaultWorkspaceID string `json:"defaultWorkspaceId,omitempty"`
	// PodScopes are the space-delimited scopes of tokens handed to agent pods
	// ("" = the defaults, within Scopes).
	PodScopes   string `json:"podScopes,omitempty"`
	ConnectedBy string `json:"connectedBy,omitempty"`
	ConnectedAt string `json:"connectedAt"`
	LastSyncAt  string `json:"lastSyncAt,omitempty"`
	LastError   string `json:"lastError,omitempty"`
	UpdatedAt   string `json:"updatedAt"`
}

// StreamsEnrollment is a pending browser connect: the PKCE verifier created
// before the admin is sent to Streams to approve. Single use, short-lived,
// bound to the admin (and browser) that started it.
type StreamsEnrollment struct {
	State              string `json:"-"`
	BaseURL            string `json:"baseUrl"`
	RedirectURI        string `json:"redirectUri"`
	VerifierCiphertext []byte `json:"-"`
	CreatedBy          string `json:"createdBy,omitempty"`
	ExpiresAt          string `json:"expiresAt"`
}

// StreamsAgentLink is one agent of the Streams runtime as last synced, and the
// kube-claw agent it maps to (AgentName "" = not hosted here: an adoption
// candidate created in Streams, or an agent since deleted locally).
type StreamsAgentLink struct {
	ExternalID     string `json:"externalId"`
	AgentNamespace string `json:"agentNamespace,omitempty"`
	AgentName      string `json:"agentName,omitempty"`
	StreamsAgentID string `json:"streamsAgentId,omitempty"`
	// Subject is the token `sub` Streams has on record for this agent.
	Subject      string `json:"subject,omitempty"`
	Origin       string `json:"origin,omitempty"`       // runtime | streams
	RuntimeState string `json:"runtimeState,omitempty"` // unlinked | active | suspended | missing
	// StreamsDisabled is the Streams administrator's switch; it always wins.
	StreamsDisabled bool   `json:"streamsDisabled"`
	Name            string `json:"name,omitempty"`
	Description     string `json:"description,omitempty"`
	Scope           string `json:"scope,omitempty"`
	WorkspaceID     string `json:"workspaceId,omitempty"`
	// LastError is Streams' per-agent sync error (code: message), if any.
	LastError string `json:"lastError,omitempty"`
	SyncedAt  string `json:"syncedAt,omitempty"`
}

// Stream task statuses.
const (
	StreamTaskClaimed   = "claimed"
	StreamTaskSubmitted = "submitted"
	StreamTaskReleased  = "released"
	StreamTaskFailed    = "failed"
	StreamTaskLost      = "lost"
)

// Connector is a registered external message source (a SaaS integration, a
// gateway service, a web-chat backend). It POSTs inbound messages to its ingest
// URL, authenticated by API key, and receives run outputs at CallbackURL,
// signed with SigningSecret. The key is stored only as a SHA-256 hash; the
// signing secret is returned once at creation and held for outbound signing.
type Connector struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	CallbackURL    string `json:"callbackUrl"`
	APIKeyHash     string `json:"-"`
	SigningSecret  string `json:"-"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	Disabled       bool   `json:"disabled"`
	CreatedAt      string `json:"createdAt"`
	CreatedBy      string `json:"createdBy,omitempty"`
}

// ChannelConfig is per-Slack-channel bot behavior, set via the onboarding flow
// when the bot is added to a channel. It is a dynamic routing rule (alongside
// the static Helm routes).
type ChannelConfig struct {
	Channel         string
	AgentNamespace  string
	AgentName       string
	MentionRequired bool // true = only @mentions trigger; false = active participant
	ThreadOnly      bool // true = reply only in threads; false = may reply in-channel
	UpdatedAt       string
	CreatedBy       string // console user who made it ("" = Slack onboarding/legacy)
}

// Prompt is an editable system prompt for an agent (DESIGN.md §agent-loop). It
// seeds from the Agent CRD's model.systemPrompt and is editable via API/UI; the
// run engine resolves the current prompt at launch.
type Prompt struct {
	AgentNamespace string
	AgentName      string
	Content        string
	UpdatedAt      string
}

// AuditEvent is one append-only audit record (DESIGN.md §21).
type AuditEvent struct {
	Type     string         // e.g. "secret.created", "agentrun.created"
	RunID    string         // optional
	GrantID  string         // optional
	SecretID string         // optional
	Actor    string         // optional
	Detail   map[string]any // optional structured detail (never secret values)
}

// AuditRecord is a stored audit row read back for display (the value-free,
// hash-chained log). Detail is the raw JSON detail string.
type AuditRecord struct {
	TS       string `json:"ts"`
	Type     string `json:"type"`
	RunID    string `json:"runId,omitempty"`
	GrantID  string `json:"grantId,omitempty"`
	SecretID string `json:"secretId,omitempty"`
	Actor    string `json:"actor,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Run is the unit of work and audit visibility (DESIGN.md §22). Source/Input are
// opaque JSON strings owned by the caller.
type Run struct {
	ID             string `json:"id"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	SessionID      string `json:"sessionId,omitempty"`
	Phase          string `json:"phase"` // Pending|Blocked|Waking|Running|Succeeded|Failed
	Source         string `json:"source,omitempty"`
	Input          string `json:"input,omitempty"`
	AssignedPod    string `json:"assignedPod,omitempty"`
	PodUID         string `json:"podUid,omitempty"`
	CreatedAt      string `json:"createdAt"`
	StartedAt      string `json:"startedAt,omitempty"`
	CompletedAt    string `json:"completedAt,omitempty"`
}

// Artifact is a document an agent published for sharing outside Slack (e.g. a
// design doc handed to another tool). Content is immutable once published —
// a revised doc is a new artifact. Access goes through time-bound share tokens
// (artifact_tokens); the artifact itself never expires, so a spent link can be
// reshared without regenerating the document.
type Artifact struct {
	ID        string `json:"id"`
	RunID     string `json:"runId,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	Title     string `json:"title"`
	Content   string `json:"content"` // markdown; never secret material
	CreatedAt string `json:"createdAt"`
}

// Output is a single result a run produced (DESIGN.md §22 status.outputs).
type Output struct {
	Kind      string `json:"kind"`    // e.g. "text", "slackMessage"
	Content   string `json:"content"` // never secret material
	CreatedAt string `json:"createdAt"`
}

// AgentSecret is a secret that belongs to one agent and nobody else
// (DESIGN.md §29). It is not part of the shared catalog: there are no granters,
// requests or grants, so no approval — break-glass included — can hand it to
// another agent. The value is AEAD-encrypted with the row's identity as
// associated data, so a row re-pointed at another agent fails to decrypt.
//
// Seal + Image record the agent the owner last confirmed (spec, instructions,
// container image). The value is only delivered while the live agent still
// matches them: a change made by anyone else locks it until the owner reviews.
type AgentSecret struct {
	ID             string `json:"id"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	AgentUID       string `json:"-"` // the Agent object's UID (a re-created agent doesn't inherit)
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"` // usage context for the agent (never the value)
	Owner          string `json:"owner"`                 // console principal who set it
	Ciphertext     []byte `json:"-"`
	Seal           string `json:"-"`
	Image          string `json:"-"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
}

// Secret is secret metadata (the value lives in SecretVersion, encrypted).
type Secret struct {
	ID          string   `json:"id"`
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Type        string   `json:"type,omitempty"`
	Description string   `json:"description,omitempty"` // usage context for the agent (never the value)
	Granters    []string `json:"granters,omitempty"`    // PAM: who may approve (DESIGN.md §8)
	CreatedAt   string   `json:"createdAt"`
}

// SecretVersion is one immutable, encrypted version of a secret's value.
type SecretVersion struct {
	ID         string
	SecretID   string
	Ciphertext []byte // Tink-encrypted; never logged
	Checksum   string // sha256 of plaintext, for integrity checks
	CreatedAt  string
	CreatedBy  string
}

// Grant is a durable authorization (DESIGN.md §8, §14). No expiry/lease — it is
// valid until revoked or until the image digest / spec hash / delivery hash it
// binds to changes.
type Grant struct {
	ID             string `json:"id"`
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	ServiceAccount string `json:"serviceAccount,omitempty"`
	ImageDigest    string `json:"imageDigest"`
	AgentSpecHash  string `json:"agentSpecHash"`
	DeliveryHash   string `json:"deliveryHash"`
	SecretID       string `json:"secretId"`
	ApprovedBy     string `json:"approvedBy"`
	ApprovedAt     string `json:"approvedAt"`
	Reason         string `json:"reason,omitempty"`
	RevokedAt      string `json:"revokedAt,omitempty"`
	RevokedReason  string `json:"revokedReason,omitempty"`
}

// SecretRequest is a pending approval (DESIGN.md §16).
type SecretRequest struct {
	ID             string `json:"id"`
	Status         string `json:"status"` // Pending|Approved|Denied
	AgentNamespace string `json:"agentNamespace"`
	AgentName      string `json:"agentName"`
	RunID          string `json:"runId,omitempty"`
	SecretID       string `json:"secretId"`
	SecretName     string `json:"secretName,omitempty"`
	ImageDigest    string `json:"imageDigest"`
	Context        string `json:"context,omitempty"`     // the agent's justification ("why") for the approver
	RequestedBy    string `json:"requestedBy,omitempty"` // Slack user the run is for ("who")
	CreatedAt      string `json:"createdAt"`
	NotifiedAt     string `json:"notifiedAt,omitempty"` // when the approval was posted to Slack (empty = not yet)
}

// BaseImage is a registered, reusable agent runtime image (DESIGN.md §23). The
// description tells operators/agents WHEN to use this base (e.g. "has gcloud +
// bq, for GCP cost/billing agents").
type BaseImage struct {
	Name        string `json:"name"`
	Image       string `json:"image"`
	Description string `json:"description,omitempty"`
	CreatedAt   string `json:"createdAt"`
}

// Model is one UI-managed LLM configuration the agent loop can run on:
// Anthropic, OpenAI, or any OpenAI-compatible endpoint (vLLM, Ollama,
// OpenRouter, …) via BaseURL. The API key is AEAD-encrypted at rest (the
// models service owns encrypt/decrypt); it is never rendered back to the UI.
type Model struct {
	Name     string `json:"name"`     // unique handle, e.g. "opus", "gpt5", "local-llama"
	Provider string `json:"provider"` // "anthropic" | "openai" (OpenAI-compatible wire format)
	ModelID  string `json:"modelId"`  // provider model id, e.g. claude-opus-4-8, gpt-5.2
	// BaseURL overrides the provider's default endpoint (self-hosted /
	// gateway). "" = provider default.
	BaseURL string `json:"baseUrl,omitempty"`
	// APIKeyCiphertext is the AEAD-encrypted API key; empty for keyless
	// self-hosted endpoints. Never serialized to JSON.
	APIKeyCiphertext []byte `json:"-"`
	// MaxTokens caps output tokens per model call. 0 = provider default: the
	// runner omits the cap for OpenAI-compatible endpoints (whose engines
	// reject caps beyond their context) and applies its built-in Anthropic
	// default. Set it for models whose context is smaller than that default.
	MaxTokens int    `json:"maxTokens,omitempty"`
	Notes     string `json:"notes,omitempty"`
	IsDefault bool   `json:"isDefault"`
	// ProviderName links this model to the Provider whose catalog discovered it;
	// "" for hand-entered/local models. Discovered rows carry no key of their own
	// — Resolve inherits the key and base URL from the provider row.
	ProviderName string `json:"providerName,omitempty"`
	// Enabled is the selective-disable flag. Disabled models are hidden from
	// switch_model and never resolve. Defaults to true (discovered + manual).
	Enabled   bool   `json:"enabled"`
	UpdatedAt string `json:"updatedAt"`
}

// ModelProviders are the accepted Model.Provider values (the runner wire format).
var ModelProviders = []string{"anthropic", "openai"}

// User is a local admin account (sign-in page credential).
type User struct {
	Name         string `json:"name"`
	PasswordHash string `json:"-"` // bcrypt; never serialized
	Disabled     bool   `json:"disabled"`
	Role         string `json:"role"` // RoleAdmin | RoleMember ("" reads as admin)
	CreatedAt    string `json:"createdAt"`
	UpdatedAt    string `json:"updatedAt"`
}

// Console roles. Admins run the install (secrets, models, images, users,
// approvals, settings); members build and run agents and workflows from the
// building blocks admins provide, and may change only what they created.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// NormalizeRole maps a stored role to RoleAdmin/RoleMember. Empty (rows that
// predate roles) reads as admin, preserving pre-role behavior.
func NormalizeRole(r string) string {
	if r == RoleMember {
		return RoleMember
	}
	return RoleAdmin
}

// SSOUser is a person who signed in through OIDC single sign-on. Recorded at
// first sign-in with the install's default SSO role so admins can promote or
// demote them.
type SSOUser struct {
	Email     string `json:"email"` // lowercased; the key
	Subject   string `json:"subject"`
	Role      string `json:"role"`
	FirstSeen string `json:"firstSeen"`
	LastSeen  string `json:"lastSeen"`
}

// APIToken is a per-account bearer credential for the CLI/CI. TokenHash is the
// SHA-256 hex of the presented token; the raw token is shown once at creation.
type APIToken struct {
	ID         string `json:"id"`
	UserName   string `json:"userName"`
	TokenHash  string `json:"-"` // never serialized
	Label      string `json:"label,omitempty"`
	CreatedAt  string `json:"createdAt"`
	LastUsedAt string `json:"lastUsedAt,omitempty"`
	RevokedAt  string `json:"revokedAt,omitempty"`
}

// OIDCConfig is the admin-surface SSO configuration (single row). The client
// secret is stored AEAD-encrypted; ClientSecretCipher is never serialized.
type OIDCConfig struct {
	Issuer             string   `json:"issuer"`
	ClientID           string   `json:"clientID"`
	ClientSecretCipher []byte   `json:"-"`
	RedirectURL        string   `json:"redirectURL,omitempty"`
	AllowedDomains     []string `json:"allowedDomains,omitempty"`
	Enabled            bool     `json:"enabled"`
	UpdatedAt          string   `json:"updatedAt"`
}

// Provider is a hosted LLM API registered once (kind + key + optional base URL)
// whose model catalog is pulled periodically to seed the models registry, so an
// admin doesn't hand-enter every model. The API key is AEAD-encrypted at rest
// (same Cipher/associated-data envelope as Model keys) and never serialized.
type Provider struct {
	Name string `json:"name"` // unique handle, e.g. "openai-prod"
	Kind string `json:"kind"` // anthropic | openai | gemini (the catalog dialect)
	// BaseURL overrides the provider's default list+inference endpoint (gateway
	// or self-hosted). "" = the kind's default.
	BaseURL string `json:"baseUrl,omitempty"`
	// APIKeyCiphertext is the AEAD-encrypted API key. Never serialized to JSON.
	APIKeyCiphertext []byte `json:"-"`
	Enabled          bool   `json:"enabled"`
	// ModelPrefix is prepended to each discovered model's handle to avoid clashes
	// between two providers exposing the same model id ("" = no prefix).
	ModelPrefix   string `json:"modelPrefix,omitempty"`
	LastSyncedAt  string `json:"lastSyncedAt,omitempty"`
	LastSyncError string `json:"lastSyncError,omitempty"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
}

// ProviderKinds are the accepted Provider.Kind values (catalog dialects).
var ProviderKinds = []string{"anthropic", "openai", "gemini"}

// NowRFC3339 is the canonical timestamp format used for stored rows.
func NowRFC3339() string { return time.Now().UTC().Format(time.RFC3339Nano) }
