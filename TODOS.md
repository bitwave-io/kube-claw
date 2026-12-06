# kube-claw TODOs

Deferred work captured during the v0.2 eng review (2026-06-20). Not MVP-blocking.

## T-1 — Configurable runner failure handling / retry
- **What:** Replace the v0 "100% pass-through" exit-code behavior with configurable retry / backoff / dead-letter per agent.
- **Why:** Some runs should retry transient failures instead of failing the AgentRun outright.
- **Pros:** Resilience for flaky downstreams (GCP API hiccups).
- **Cons:** Policy surface + tests; can mask real failures if misconfigured.
- **Context:** Today `claw-bootstrap` forwards the runner's exit code verbatim (§11). Add a policy on the Agent spec.
- **Depends on:** delivery model (done).

## T-2 — Audit + dedupe retention / GC
- **What:** Retention or rollup for the `audit` and `dedupe` tables.
- **Why:** Both grow unbounded; `audit` especially on a long-lived controller. `claw_db_size_bytes` is exported but there's no compaction.
- **Pros:** Bounded PVC growth; predictable DB size.
- **Cons:** Must not break audit tamper-evidence (hash chain) — rollup needs a checkpoint/anchor scheme.
- **Depends on:** SQLite store (Phase 2), hash-chained audit.

## T-3 — Slack-DM the secret-intake link
- **What:** Deliver the one-time intake link (§8.3) to the granter via Slack DM instead of only printing it from `claw secret create`.
- **Why:** Closes the PAM loop in Slack; nicer for non-CLI humans.
- **Pros:** Smoother onboarding of a secret value.
- **Cons:** Links in Slack get fetched by URL-preview bots (read-only GET, no consume) — verify no token consumption on GET.
- **Depends on:** router interactions (Phase 6) + intake UI (§8.3).

## T-4 — Controller HA
- **What:** Remove the single-replica SPOF via leader election + warm standby, or a networked `Store` backend (Postgres/Spanner).
- **Why:** Controller down ⇒ all runs blocked (fail-closed). Acceptable for MVP, not for production uptime.
- **Pros:** No single point of failure.
- **Cons:** Large; networked store is the cleaner path (the §7 `Store` interface already allows it).
- **Depends on:** pluggable `Store` interface (in v0.2 design).

## T-5 — Optional second factor for high-sensitivity secret approval
- **What:** Require a second factor (or "approver must also be in-cluster") for secrets above a sensitivity threshold.
- **Why:** Slack identity is the sole root of release authority; a compromised Slack account = release authority (§8.1 trust note).
- **Pros:** Defense in depth for the most dangerous credentials.
- **Cons:** More approval friction; needs a sensitivity classification on secrets.
- **Depends on:** approval engine (Phase 4).

## T-6 — Granter-bound intake link
- **What:** Bind the one-time intake link (§8.3) to a verified granter so only the intended human can submit the value.
- **Why:** Today the submitter is unauthenticated — an attacker with the link could submit their own credential.
- **Pros:** Closes the "attacker submits their own key" gap.
- **Cons:** Requires identity on the public intake path (OIDC / Slack-verified click) — more surface on a public endpoint.
- **Depends on:** intake UI (§8.3), possibly the identity provider (§9).

## T-7 — External identity providers
- **Status (outbound half done):** kube-claw now *issues* OIDC tokens for agents (DESIGN.md §28, workload identity federation to GCP/AWS/etc.). Still open: *accepting* external identities (OIDC/SPIFFE/cloud IAM) at `/login`.
- **What:** Implement OIDC / SPIFFE / cloud-IAM `IdentityProvider`s behind the §9 interface (MVP ships only the Kubernetes SA provider).
- **Why:** Lets agents authenticate against external auth sources.
- **Pros:** First-class pluggable identity realized.
- **Cons:** Each provider is its own verification + trust model.
- **Depends on:** identity interface (in v0.2 design).

## T-8 — Self-update plane (`claw-supervisor`) — ✅ IMPLEMENTED (2026-07-16)
- **Status:** Phases 8a–8e built AND live-tested — the k3d e2e
  (`scripts/e2e-selfupdate-k3d.sh`, CI job on main/dispatch) passed 24/24
  incl. chart adoption, signed auto-upgrade, tamper rejection, and the
  auto-rollback drill. T-9 signing also done.
- **What:** The chart installs a tiny always-running supervisor that owns the controller StatefulSet, polls a digest-pinned release manifest, asks the upgrade admin in Slack (mode `prompt|auto|manual` set at helm install), applies updates, health-watches the rollout, and auto-rolls-back on failure. Full design: **DESIGN.md §24** (ControlPlane CRD, manifest schema, values surface, Phases 8a–8e).
- **Why:** Upgrades today are manual `install.sh` reruns; a controller that patches its own StatefulSet can't roll itself back — the updater must survive the update.
- **Pros:** One-button (or zero-button) upgrades; the rollback watchdog also covers helm-driven upgrades; the chart becomes nearly frozen; kills the `latest`-tag default in favor of pinned digests.
- **Cons:** New binary + a second CRD kind (`ControlPlane` — infrastructure, not user-facing; `Agent` stays the only user resource); a Slack button changes running control-plane code (mitigated by digest pinning, stored-admin identity, notify-only degradation for chart-level releases; signing is T-9); schema migrations constrain rollback (pre-migration SQLite snapshot + additive-only policy).
- **Depends on:** Phases 0–6 (done); a release pipeline that publishes the version manifest; §8.1 Slack interaction machinery (reused for the upgrade buttons).

## T-9 — Release-manifest signing — ✅ IMPLEMENTED (2026-07-16)
- **Status:** ed25519 detached signature (`manifest-stable.json.sig`), verified stdlib-only in the supervisor; fail-closed when `updates.manifestPublicKey` (PEM) is set, unsigned mode otherwise. CI signs when the `MANIFEST_SIGNING_KEY` secret exists. **To enable:** `openssl genpkey -algorithm ed25519 -out manifest-signing.key && openssl pkey -in manifest-signing.key -pubout` → store the private key as the GitHub secret, put the public PEM in values.
- **What:** Sign the release manifest; the supervisor verifies before applying.
- **Why:** In `auto` mode a compromised manifest endpoint is in-cluster code execution; HTTPS + the chart-pinned URL was the only anchor.
- **Cons (standing):** a lost signing key blocks signed releases until the value-side key rotates with it; no key-rotation overlap scheme (single key).
- **Depends on:** T-8 (done).
