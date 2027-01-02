# Changelog

All notable changes to DriftHeal Proxy are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.4] - 2027-01-02

### Security

- Upgraded endpoint and TOTP secret encryption to context-bound `v2:` AES-256-GCM envelopes with AAD binding scope, resource ID, owner ID, and purpose (`auth_config`, `target_secret`, `totp_active`, `totp_pending`), rejecting cross-endpoint, cross-owner, and cross-purpose ciphertext substitution. Kept controlled, metered `v1:` fallback reads (`driftheal_secret_v1_fallback_total`) and added standalone `pnpm run db:encrypt-payloads -- --migrate-secrets-v2` migration with summary counts and non-destructive failure handling.
- Re-encrypted TOTP secrets from `totp_pending` to `totp_active` context on `POST /api/auth/mfa/totp/enable` while preserving atomic `totp_pending_secret_encrypted` TOCTOU protection.
- Added pre-auth IP rate limiting (`WEBHOOK_PRE_AUTH_RATE_LIMIT_MAX`, default 300/min) on `POST /w/:endpointId` before endpoint lookup so unknown endpoint IDs cannot bypass rate limiting or amplify database reads.
- Bounded Ajv drift validation CPU/memory by running fast-fail (`allErrors: false`) validation first and enforcing a payload node budget before invoking `allErrors: true` diagnostics.

### Fixed

- Changed `updateEvent` in both `PostgresStore` and `MemoryStore` to return explicit `'updated' | 'fenced' | 'not_found'` outcomes. Updated every worker, batch-error release, and replay-release update site to check the result, record `driftheal_fenced_events_total` (bounded low-cardinality labels), emit structured fence-loss warnings, and avoid claiming stale transitions.
- Reduced unnecessary database writes on `findSession` and `findApiToken` using atomic CTE 60-second write thresholds; switched `TunnelHub` heartbeat checks to read-only token validation (`{ touchLastUsed: false }`) so heartbeats no longer pollute `last_used_at`.
- Added shared store parity test suite (`src/store/parity-suite.ts`) covering both `MemoryStore` and `PostgresStore`, aligned `findPendingRuleByFingerprint` / `findRejectedRuleByFingerprint` ordering to `version DESC`, aligned `purgeExpiredEvents` / `purgeExpiredEventsForOwner` scoping and `content_type`/`totp_last_counter` erasure cleanup, and added PostgreSQL CHECK constraint and `EXPLAIN`-verified index tests.
- Added filtered, paginated `listAuditLogs(filter?)` support (single-owner model; no ad-hoc admin HTTP role) and documented read-only parameterized SQL operator runbook queries.
- Added `db/017_rule_backfill_index.sql` partial index (`webhook_events_drift_backfill_idx`) for `requeueDriftedEventsForRule` on `drift_detected` rows and dropped redundant `webhook_events_queue_idx` after `EXPLAIN (ANALYZE, BUFFERS)` verification against PostgreSQL 18.7.
- Extracted `BatchReplayControls` and `AccountErasurePanel` web components with controller double-submit/error/cancel regression tests (`src/web/critical-flows.test.ts`).
- Lowered maintenance mode default `Retry-After` from `3600` to `300` seconds and made it configurable via `MAINTENANCE_RETRY_AFTER_SEC`.
- Added `driftheal_payload_decrypt_failures_total` and `driftheal_retention_purged_total` metrics; updated `docs/architecture.md`, `docs/security/security-controls.md`, and bumped versions to `0.7.4` with automatic Vite service-worker shell cache hashing.

### Added

- Added `docs/operations.md` (maintenance mode, per-process scaling limits, DLQ inspection/replay, post-deploy health checklist, read-path decryption note, operator audit log SQL runbook, and known limitations).
- Added `docs/security/key-rotation.md` with separate verified runbooks for Secret v2 AAD migration, master key rotation, and `015`–`017` migration/restore interactions.
- Added `.nvmrc` (`26`) and tag-based `.github/workflows/release.yml` (version/CHANGELOG parity check, full CI/Postgres verification, versioned GHCR image push without `latest`, provenance-capable guarded npm CLI publish, and draft GitHub Release creation titled `DriftHeal Proxy v<version>`).
- Added explicit `pg_isready` verification step to `.github/workflows/ci.yml`.

## [0.7.3] - 2027-01-02

### Security

- Fixed O(n²) catastrophic backtracking in `EMAIL_RE` masking (`src/webhook/mask.ts`) by bounding quantifiers and adding fast character pre-checks across free-text redactors; capped `collectSensitiveValues` node/value counts to prevent event-loop stalls on crafted webhook payloads.
- Replaced the bypassable JSONata forbidden-function regex with an AST variable check (`$eval`, `$function`, `$sift`, `$reduce`, `$map`, `$each`, `$single`, `$assert`, `$error`) and passed `timeout`, `stack`, and `sequence` limits directly to `jsonata()` in the worker.
- Capped Ajv drift error summaries at 50 entries (`+ N more` summary), limited Golden Schema `$ref` count to 32, used `Object.hasOwn()` in rename/auto-heal helpers, and escaped JSON Pointer segments in drift paths.
- Moved step-up and password-change rate limiting before `scrypt` verification, added IP + user rate limiting on `/api/privacy/*`, added per-user rate limiting on `POST /api/rules/:id/test` and `POST /api/endpoints/:id/schema/infer`, and added per-account password-reset email throttling (uniform `200 ok`).
- Added `event-cursor:` domain separation to pagination cursor HMAC signatures, tightened email/name/endpoint/targetUrl/targetSecret bounds, masked `customers[].name`, `billing_details.name`, `cardholder_name`, numeric Luhn cards, and object keys/drift paths, and added negative caching + JSON-escaped secret checks in the AI rule suggester.
- Hardened the CLI against sending stored tokens to a different `--api-url` origin override and exited immediately on tunnel HTTP 401/403/404 handshake rejections.

### Fixed

- Fixed web session handling so only `401 unauthorized` (not step-up password/MFA errors) expires the session, decoupled boot `refreshData()` from `api.me()`, preserved auth form fields across errors, disabled empty step-up buttons, cleared suggested schemas on endpoint switch, guarded `loadMoreEvents` concurrency, and caught async handler failures.
- Fixed CLI-tunnel endpoint settings editing in the web UI by omitting `targetUrl` from `PATCH` payloads when `targetKind !== 'http'`.
- Fixed CLI `events list` option parsing so documented filters (`--status`, `--endpointId`, `--limit`, `--provider`, `--q`, `--from`, `--to`, `--cursor`) work.
- Added Turnstile script load timeout, error callback, visible failure notice, and retry button.
- Fixed Service Worker installation (`Accept: text/html` on `/`), added origin checks, moved inline theme initialization to `/theme-init.js` for strict CSP compliance, added static `Cache-Control` headers, added `Cache-Control: no-store` on `/metrics`, allowed legal page HTML fallback without `Accept: text/html`, added `\|` table escaping in `LegalPage.tsx`, and added the missing `ui.session_revoked` translation in all six locales.
- Removed hardcoded `BREVO_TEMPLATE_ID: "1"` from `render.yaml`, clamped legacy `max_body_bytes` before tightening `db/015_tighten_constraints.sql`, added `db/016_indexes_and_retention.sql` (DLQ/expiry/retention indexes and removal of redundant `webhook_events_due_idx`), added hard-deletion retention cleanup for old erased events/attempts, expired reset codes, and aged audit logs, and cleared `content_type` and `heal_decision` on erasure.
- Allowed TOTP `±1` step clock drift (RFC 6238, replay-protected), unpadded RFC 7617 Basic auth base64, response body draining on Telegram/Brevo fetches, advisory locking in `src/db/migrate.ts`, batched Phase 2 rotation in `src/db/encrypt-payloads.ts`, `finally` cleanup in `scripts/load-test.ts`, and listener/observer cleanup on WebGL context loss in the vendored liquid-glass engine.
- Made `AUTH_RATE_LIMIT_MAX`, `WEBHOOK_RATE_LIMIT_MAX`, `WEBHOOK_AUTH_FAILURE_RATE_LIMIT_MAX`, and `REPLAY_EVENTS_RATE_LIMIT_MAX` configurable via environment variables; updated `docs/openapi.json` request bodies and `docs/security/security-controls.md`; bumped versions and PWA shell cache to `0.7.3`/`v17`.

## [0.7.2] - 2027-01-01

### Added

- Added English legal documents (`TERMS.md`, `PRIVACY.md`, `DISCLAIMER.md`), public `/terms`, `/privacy`, and `/disclaimer` web pages rendered safely in pure React JSX (no HTML parsing sinks), footer and Settings links, a mandatory unchecked registration acceptance checkbox with demo/non-production warnings, and six-locale short UI labels.
- Added migration `db/014_legal_acceptance.sql` to store `legal_accepted_at` and `legal_version` on registration (cleared on account erasure) and `POST /api/auth/register` enforcement returning `400 legal_acceptance_required` uniformly before password hashing/email lookup.
- Added `docs/openapi.json` (OpenAPI 3.1.0) with automated route-parity verification (`src/openapi.test.ts`), `tsconfig.tools.json` for `scripts/` and `vite.config.ts`, and `pnpm audit --prod --audit-level=high` in CI.
- Added unit and integration tests covering rate limiter window/cost/LRU eviction, web API client and mask-path parity, CLI routing/exit codes/config permissions, TunnelHub limits/1013/60-min expiry/status bounds, single replay restrictions, direct webhook auth failure limits, `X-Real-IP` trust opt-in, `maxBodyBytes`, Golden Schema bounds, and rule response sanitization.

### Fixed

- Restricted single-event replay (`POST /api/events/:id/replay`) to `dlq` and `drift_detected`, applied `replayEventsRateLimit`, and checked active leases before returning `not_replayable` in `claimEventForReplay`.
- Enforced `webhook_auth_failure` rate limiting regardless of `TRUST_PROXY` (using socket address when direct) and required explicit `TRUST_REAL_IP_HEADER=1` opt-in before trusting `X-Real-IP`.
- Fixed rate limiter `prune()` to loop until under `maxKeys` and refresh recency on hits for LRU eviction.
- Sanitized healing rule API responses (`GET /api/rules`, approve/reject/revoke) to omit internal `ownerId` and `approvedBy` fields.
- Bounded JSON Schema compilation to 64 KiB serialized size and depth 32 with cycle protection and explicit validation error codes.
- Aligned `maxBodyBytes` (`1024..1048576`) across API validation, ingestion, and DB migration `db/015_tighten_constraints.sql`; removed unused legacy `valid` and `healed` `EventStatus` values.
- Removed unused `neon.ts` and `components.json`, extracted pure request/sanitizer helpers from `src/app.ts` into `src/app-helpers.ts`, documented the `DRIFTHEAL_MASTER_KEY` loss warning and multi-instance per-process rate-limit behavior, and bumped versions/PWA shell cache to `0.7.2`/`v16`.

## [0.7.1] - 2027-01-01

### Fixed

- Isolated undecryptable webhook events during queue claims and event reads; affected events are marked for the dead-letter queue without blocking other rows.
- Extended master-key rotation and `--verify-only` to endpoint secrets and active or pending TOTP seeds.
- Caught tunnel heartbeat database errors per connection, released replay leases after unexpected delivery failures, and added bounded delivery concurrency across endpoints while keeping each endpoint ordered.
- Bound rule fingerprints to the approved schema, prevented repeated proposals for rejected fingerprints, and added owner-controlled revocation for approved rules.
- Required password and MFA step-up for API-token creation and account erasure; scoped expired-event purges to the requesting owner.
- Applied endpoint target-secret and retention updates, allowed one previous TOTP time step, prevented invalid inferred JSON Schema types, and blocked 6to4 IPv6 SSRF destinations.
- Logged unsuccessful password-reset email sends and made self-hosted email support/contact URLs configurable without demo-site or maintainer-contact fallbacks.
- Added regression coverage for the fixes above, discovered all TypeScript tests by glob, expanded lint coverage, declared Node.js/pnpm versions, and built the Docker image in CI.

### Changed

- Set the app, API, CLI package, and PWA shell cache to v0.7.1/v15.
- Added `pnpm run dev:web`; documented that `dev:api` alone serves no UI and preserved the browser Host header in Vite API/webhook proxies.
- Kept product UI and Telegram translations in six locales; README, project documentation, and password-reset emails remain English.

## [0.7.0] - 2027-01-01

### Added

- Added scoped `dhp_` API tokens with SHA-256-only storage, one-time token display, expiry, listing, revocation, route scope checks, and audit records.
- Added the separate `driftheal-cli` package with six-language terminal messages, protected local credential storage, stable JSON output, remote endpoint/event/rule commands, and JSON Schema inference/validation.
- Added API token management to the web Settings screen.
- Added mandatory TOTP setup for interactive accounts, encrypted TOTP secrets, rate-limited login checks, and ten single-use hashed recovery codes.
- Added active-session listing and revocation with device labels, last-seen time, 60-minute idle expiry, seven-day absolute expiry, and re-authentication for sensitive actions.
- Added scoped WSS CLI tunnels that deliver queued webhooks only to an explicitly configured loopback service.
- Added an offline, version-pinned password blocklist and reset-code HMAC storage, ten-session cap, password re-authentication for MFA changes, and session revocation on MFA changes.
- Added a complete ASVS 5.0.0 matrix for all 345 official requirements and an item-by-item self-assessment for all 92 L3 requirements. Partial controls and N/A rationales are explicit; the official OWASP CSV and attribution notice are checked in.
- Added WebSocket Origin validation, browser session clearing after authentication failure, and security event logging without request contents.

### Changed

- Set the app, API, delivery user-agent, CLI package, and PWA shell cache to v0.7.0/v14.
- Reduced TOTP acceptance to the current 30-second counter and increased recovery codes to 130 bits of entropy.
- Added CSP violation reporting with bounded, rate-limited, redacted reports; explicit HTTP method and 16 KiB header bounds; and tests for HTTP framing/header rejection.
- Restricted static serving to built public files and allowlisted extensions. Missing assets and server-owned paths return 404 instead of the PWA shell.
- Registration now returns a generic accepted response without opening a session, including when an account already exists or is created concurrently; sign-in uses the same credential failure for unknown accounts and incorrect passwords.
- Documented current architecture, setup, browser security requirements, and operational limits against the v0.7.0 code. Added the ASVS completeness/evidence check to CI without changing the application or CLI version.

## [0.6.1] - 2027-01-01

### Added

- Added an account password-change flow that verifies the current password, applies the same local common-password policy as registration and reset, keeps the current browser signed in with a new session, and revokes other sessions.
- Added a versioned local common-password denylist. Passwords remain 8–256 characters; composition rules are not imposed and password candidates are not sent to an external service.
- Added structured, request-correlated success and failure login events with pseudonymous user references and no password, email, reset code, TOTP, session token, or API token fields.

### Changed

- Set production HSTS to `max-age=31536000; includeSubDomains` without preload. Local HTTP development does not emit HSTS and uses `dh_session_dev`; production uses the `__Host-dh_session` cookie with `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`, and no `Domain`.
- Login replaces the current browser's prior session. Successful password changes rotate that browser's session and revoke the user's other sessions. Authenticated API responses use `Cache-Control: no-store`.
- Clear the legacy `dh_session` cookie on API responses. Users with an existing session must sign in again after upgrading.
- Bumped the app, API, and delivery user-agent version to 0.6.1 and the PWA shell cache to v13.

### Fixed

- Apply the common-password policy to both password registration and email reset.

## [0.6.0] - 2026-12-31

### Added

- Added English, German, Brazilian Portuguese, Japanese, French, and Spanish translations for the web interface and Telegram drift alerts, with browser-language detection and an explicit language picker.
- Added a saved account locale preference, exposed through the authenticated settings API and applied to Telegram drift alerts.

### Changed

- Kept project documentation and password reset email content in English.
- Bumped the app, API, and delivery user-agent version to 0.6.0; incremented the PWA shell cache to v12.

## [0.5.5] - 2026-12-30

### Fixed

- Rejected `pattern` and `patternProperties` in user supplied Golden Schemas to prevent catastrophic regular expression evaluation.
- Applied a hard five second total deadline to DNS resolution and webhook delivery, and treated every 2xx response as delivered without buffering its body.
- Kept password reset responses uniform when storage or email sending fails; email dispatch no longer delays the response.
- Purged expired events and sessions at startup and on the six hour cleanup interval.
- Scrubbed endpoint names, destination URLs, Golden Schemas, masks, healing rules, event payloads, and idempotency keys during account erasure.
- Scoped auth rate limits to the direct socket IP when `TRUST_PROXY` is disabled, and capped accounts at 20 endpoints.
- Prevented rejected or otherwise decided healing rules from being approved again, reset the retry budget for DLQ replays, and wake the worker after manual replays.
- Validated custom HTTP header names, masked checksum-valid spaced IBANs, and called out extra fields omitted by suggested rename rules.
- Documented Telegram owner configuration, maintenance mode, and the Docker database and key requirements.

### Changed

- Bumped the app and delivery user-agent to `0.5.5`; incremented the PWA shell cache to `v11`.

## [0.5.4] - 2026-12-29

### Added

- Added the provided custom icons to the Endpoints, Events, Rules, Privacy, and Settings navigation items, with icons above labels on mobile and beside labels in the desktop sidebar.
- Added the provided Rules illustration to the Rules heading and empty state.
- Added a copy-ready standalone Brevo password reset HTML template at `docs/brevo-password-reset-template.html` with `{{params.CODE}}` and `{{params.EXPIRES_MIN}}` variables.

### Fixed

- Corrected light-theme support and GitHub link surfaces, Liquid Glass label contrast, and the duplicate Daylight Mode switch label.
- Kept Forgot password as a stable tertiary text action instead of allowing global button styles to turn it into a filled button; improved its keyboard focus indicator.
- Moved the authentication brand mark up slightly, centered checkbox ticks, and preserved the full Emergency fail-open row as a large touch target.
- Allowed the public logo image to load in cross-origin email clients and used a cache-busted logo URL in password reset emails.
- Split webhook ingress limits into a trusted-proxy source-IP + endpoint limit for failed authentication attempts (60/min by default) and the endpoint's existing 120/min quota after successful authentication. Invalid signatures cannot spend the authenticated endpoint quota or block valid requests from the same source IP.

### Changed

- Bumped the app, API, and delivery user-agent version to `0.5.4`; incremented the PWA shell cache to `v10`.

## [0.5.3] - 2026-12-29

- Added a persistent Light Mode appearance with a polished light Liquid Glass palette, while keeping Dark Mode as the default and preserving the independent Liquid Glass preference.
- Stabilized Liquid Glass preference controls across enabled and disabled states, corrected sign-in actions and Forgot Password placement, and compacted the mobile metrics grid.
- Improved shared button and focus states, Cloudflare widget spacing, the Emergency fail-open touch target, and the Rules empty state.
- Refreshed the built-in password reset email with responsive HTML and equivalent plain text. Configured Brevo templates remain externally managed and must be updated separately.
- Standardized the visible product brand as DriftHeal and incremented the PWA shell cache to v9.

## [0.5.2] - 2026-12-27

### Added

- A refreshed workspace loading screen and version display.
- An email support link on authentication screens and in Settings.
- A reset-code resend action, capped at three requests per reset flow, with a clear message when the cap is reached.

### Changed

- Kept the authentication form and Cloudflare Turnstile mounted when the Liquid Glass preference changes, preventing an unnecessary CAPTCHA restart.
- Styled the Sign up action as a rounded blue button consistent with Sign in.
- Replaced raw sign-in and registration error codes with clear guidance.
- Added contained glass surfaces to reduce repaint work while keeping the current visual design.
- Bumped the app, API, and delivery user-agent version to `0.5.2`; incremented the PWA shell cache to `v8`.

## [0.5.1] - 2026-12-27

### Changed

- Applied a shared Liquid Glass visual system across authentication screens, forms and controls, endpoint and event panels, alerts, settings, and responsive navigation.
- Added consistent glass surfaces, rim highlights, layered shadows, and focused interaction states through centralized design tokens.
- Kept the persisted effects preference on by default; turning it off removes blur and transparency from app surfaces and controls.
- Improved compact mobile navigation sizing and safe-area spacing for Android Chrome.
- Bumped the app, API, and delivery user-agent version to `0.5.1`; incremented the PWA shell cache to `v7`.

## [0.5.0] - 2026-12-27

### Added

- A responsive Liquid Glass UI layer using the official Liquid Glass UI `GlassButton`, `GlassCard`, and `Switch` components, with a higher-contrast dark palette and refreshed dashboard surfaces.
- A persistent **Liquid Glass Effects** preference on the sign-in/sign-up screen and in Settings. It defaults to on; switching it off replaces the glass components with solid controls and cards for lower-end devices.
- Tailwind CSS v4 and the official Liquid Glass UI dependencies required by the installed components.

### Changed

- Bumped the app, API, and delivery user-agent version to `0.5.0`.
- Incremented the PWA shell cache so the new interface is picked up after deployment.

## [0.4.0] - 2026-12-27

### Added

- Standard Webhooks receiver support for per-endpoint HMAC-SHA256 `v1` or Ed25519 `v2a`, exact raw-byte signing, timestamp replay protection, and same-algorithm current/previous-key rotation. A configured endpoint accepts only its selected signature algorithm.
- Golden Schema drift policies (`hold` or `deliver_original`) with an owner-level emergency switch. Original delivery is limited to schema drift, carries severity and drift ID headers, and is audited and counted.
- Tenant-bound signed event cursors, status/provider/date/ID searches, event detail, and race-safe batch replay with dry-run previews and owner rate limits.
- Lease fencing generations and expiry checks, bounded jittered retries with both Retry-After formats, and queue/DLQ depth plus lease/fence metrics.
- PostgreSQL migrations `007` and `008` (including separately validated provider and auth-type constraints), idempotency conflict detection, and migration-on-start for Docker deployments. `/health` and `/api/config` expose the application version.
- Separate local load-test scenarios for Standard Webhooks `v1` and `v2a`.

### Changed

- Standard Webhooks `webhook-id` is used as the idempotency key, scoped by endpoint. Reusing an ID with a different raw body returns `409 idempotency_conflict`.
- Docker startup applies idempotent SQL migrations before starting the API. CI runs migrations twice against PostgreSQL 18.
- Delivery requests identify themselves as `DriftHeal-Proxy/0.4.0`.

### Security

- Old workers cannot update events or record delivery attempts after their lease expires or a newer generation has claimed the event. The worker checks lease ownership immediately before starting outbound HTTP.
- SSRF checks continue to pin the validated destination IP through connection establishment; redirect following remains disabled.

## [0.3.0] - 2026-12-27

### Added

- Dashboard controls to configure endpoint-level JSON Pointer `maskPaths` with `*` wildcards during endpoint creation and settings updates, using the same validation rules as the API.
- A persistent JSONata `worker_threads` pool configurable with `JSONATA_WORKER_POOL_SIZE` (`1`–`4`, default `2`), with a 32-job bounded queue, per-worker memory limits, job timeouts, worker replacement after failures, and graceful shutdown.
- Tests for mask path input validation, worker pool ordering, queue saturation, shutdown, and pool-size configuration.

### Changed

- Moved `stripe` to development dependencies because it is only used in tests, and removed unused `@neon/config` and `@neon/env` runtime dependencies.
- Updated deployment and load-testing documentation for the JSONata pool and endpoint mask controls.

## [0.2.1] - 2026-12-27

### Added

- Maintenance mode lock (`MAINTENANCE_MODE`, defaulting to `1` in production until explicitly set to `0`) returning a CSP-safe `503` status page for browsers and JSON for API/webhook routes while keeping `GET /health` at `200`.
- `decryptSecretWithKeyRing` so `DRIFTHEAL_PREVIOUS_MASTER_KEYS` rotates endpoint secrets (`auth_config_encrypted`, `target_secret_encrypted`) alongside event payloads; extended `pnpm run db:encrypt-payloads -- --rotate` to re-encrypt endpoint secrets.
- Automatic re-queueing of matching `drift_detected` events (`requeueDriftedEventsForRule`) when a healing rule is approved via dashboard or Telegram, returning `requeuedEvents` in the API response and UI toast.
- Allowlisted safe metadata header forwarding (`x-shopify-topic`, `x-shopify-shop-domain`, `x-shopify-webhook-id`, `x-shopify-api-version`, `stripe-webhook-attempt`, `x-request-id`, `x-idempotency-key`) with CR/LF stripping via `buildDeliveryHeaders`.
- Single-tenant owner binding (`TELEGRAM_OWNER_ID`) for Telegram drift alerts and callbacks.
- Atomic password reset attempt tracking (`consumePasswordResetAttempt` with PostgreSQL `FOR UPDATE` row locking).
- Smart idle worker scheduling (`findNextDueEventAt`): wakes precisely for the earliest retrying/leased event and sleeps completely when the queue is empty so serverless PostgreSQL (e.g., Neon) can scale to zero. Multi-instance always-on deployments can opt into periodic sweeps via `WORKER_IDLE_RECOVERY_INTERVAL_MS`.
- Configurable `TRUSTED_PROXY_HOPS` (default `1`) reading from the right side of `X-Forwarded-For`.

### Fixed

- Restricted `payload.id` idempotency fallback strictly to `stripe` in `src/webhook/ingest.ts` so non-Stripe entity updates (e.g. `order_1` created then paid) are never dropped as duplicates.
- Isolated every event inside `processDueEvents` with per-event `try/catch`, safe retry/DLQ transition, and lease release so a single poison event cannot stall the queue for other events or tenants.
- Replaced single-event heartbeat with batch-wide lease renewal (`renewEventLeases`) covering all unprocessed events in a claimed batch to prevent duplicate delivery during slow batches.
- Added `pg.Pool` `'error'` listener and `.catch()` error handling on the retention timer in `src/server.ts` to prevent unhandled rejections from crashing the process.
- Made production startup fail closed when `DATABASE_URL` is missing (instead of falling back to `MemoryStore`).
- Replaced Ajv's object-identity schema cache with a bounded content-hash LRU cache (200 entries) using fresh `Ajv2020` instances per miss, preventing memory growth and duplicate `$id` errors.
- Cleared stale `healDecision` metadata when replaying an event that validates directly after fixing a Golden Schema.
- Expanded PII masking for personal names (`firstName`, `lastName`, `ad`, `soyad`, `customer.name` while keeping `product.name`), city/address fields (`city`, `sehir`, `adres`, `addressLine1`), numeric phones, checksum-validated numeric/text TCKN, and numeric values inside `collectSensitiveValues`.

## [0.2.0] - 2026-12-26

### Added

- Atomic replay claiming (`claimEventForReplay`) returning `409 busy` when an event is already leased by a worker or concurrent replay (`MemoryStore` and `PostgresStore`).
- Dedicated worker lease columns (`lease_expires_at`, `lease_owner`, `db/003_worker_lease.sql`) separated from `next_attempt_at`, with heartbeat renewal, startup expired-lease recovery, and configurable bounded polling (`WORKER_POLL_INTERVAL_MS`, `WORKER_LEASE_MS`).
- AES-256-GCM payload encryption (`src/crypto/payload.ts`, `db/004_payload_encryption.sql`) with fresh 96-bit nonces, versioned `v2` envelopes, AAD bound to `(eventId, ownerId, kind)`, keyring rotation (`DRIFTHEAL_PREVIOUS_MASTER_KEYS`), legacy plaintext read compatibility, and `pnpm run db:encrypt-payloads` (`--dry-run`, `--verify-only`, `--rotate`).
- Distinct Safe Mode vs Auto Heal behavior (`db/005_auto_heal.sql`, `evaluateDeterministicAutoHeal`), healing decision records (`heal_decision`), rule source tracking (`manual` / `deterministic` / `ai`), audit logs (`rule.auto_healed`), and UI mode selection/switching.
- Expanded PII masking (`src/webhook/mask.ts`, `db/006_mask_rules.sql`) with casing/separator normalization, free-text redaction (emails, phones, bearer tokens, card numbers, DB URLs, private keys), endpoint-level JSON Pointer `maskPaths` with wildcard `*` support, and outgoing AI leak verification.
- Structured JSON logging (`src/observability/logger.ts`), bounded-cardinality Prometheus metrics (`src/observability/metrics.ts`), `GET /ready`, and token-protected `GET /metrics` (`METRICS_TOKEN`).
- PostgreSQL 18 service container and `REQUIRE_LIVE_PG=1` enforcement in GitHub Actions CI, plus a local smoke/load harness (`scripts/load-test.ts`, `docs/load-testing.md`, `pnpm run test:load`).
- Confirm-password validation on Sign Up and Reset Password flows (client UI and API enforcement in `/api/auth/register` and `/api/auth/reset-password`).
- Optional Cloudflare Turnstile bot protection (`src/auth/turnstile.ts`, `web/src/components/TurnstileWidget.tsx`, `GET /api/config`) on Sign Up, Sign In, and Forgot Password.
- Optional Brevo 6-digit email password reset flow (`src/notify/email.ts`, `POST /api/auth/forgot-password`, `POST /api/auth/reset-password`, `db/002_password_reset.sql`) supporting Brevo template IDs with inline HTML/text fallback.
- Multi-file SQL migration runner in `src/db/migrate.ts` that applies all `db/*.sql` files in sorted order inside a single transaction.

### Fixed

- Hardened HTTP response stream consumption in `src/delivery/ssrf.ts` so responses exceeding 16 KB or encountering stream abort, stream error, incomplete body, or premature close after HTTP `200` never report successful delivery.
- Separated runtime production dependencies from frontend build dependencies in `Dockerfile` (`deps-prod` / `web-build` / `runtime` multi-stage build) and tightened `.dockerignore`.

### Security

- Fail-closed server-side Turnstile verification (`403 captcha_failed`) and CSP rules scoped to `https://challenges.cloudflare.com` (`script-src`, `connect-src`, `frame-src`).
- Password reset codes stored only as SHA-256 hashes (`userId:code`) with constant-time comparison, 10-minute TTL, 5-attempt limit, single-use invalidation, anti-enumeration `200 { status: "ok" }` responses, full session revocation on reset, pseudonymized `password.reset` audit log entries, and cleanup during GDPR account erasure.
- AI-generated healing rules are never auto-approved, even when Auto Heal mode is enabled.

## [0.1.0] - 2026-12-26

### Added

- Raw-byte webhook ingestion pipeline (`POST /w/:endpointId`) with fail-closed provider verification for `custom`, `n8n`, `make`, `zapier`, `shopify` (base64 HMAC-SHA256), and `stripe` (`v1` HMAC-SHA256, `v0` ignored, 300 s tolerance, key rotation).
- Durable PostgreSQL storage (`BYTEA` raw payloads) with idempotency deduplication, `FOR UPDATE SKIP LOCKED` 60-second delivery leases, exponential backoff retries, DLQ handling, and controlled manual replay.
- Draft 2020-12 Golden Schema inference, drift detection, and Safe Mode rule approval workflow.
- Sandboxed JSONata rule execution inside isolated Node.js `worker_threads` (memory/time/output limits, forbidden function filter, post-transform schema re-validation).
- Optional OpenAI-compatible AI rule suggester (masked inputs only, sandbox-verified proposals saved as `proposed`).
- Optional Telegram drift notifications and fail-closed inline Approve/Reject callback endpoint (`POST /webhooks/telegram`).
- Mobile-first and desktop-responsive React 19 PWA dashboard (Endpoints, Events, Rules, Privacy) with custom logo assets and shell-only service worker.
- Opaque `HttpOnly` cookie auth (`scrypt`), CSRF checks, AES-256-GCM secret encryption at rest, tenant isolation (`owner_id`), PII masking, retention purge, and GDPR account erasure (`NULL`-based erasure + pseudonymized `audit_logs`).
- Docker build, Render Blueprint (`render.yaml`), GitHub Actions CI workflow, Apache-2.0 license, community templates, and Dependabot config.

### Security

- Upgraded SSRF protections to block IPv4-mapped IPv6 hex forms (`::ffff:7f00:1`, `::ffff:a9fe:a9fe`), IPv4-compatible IPv6 (`::7f00:1`), NAT64 (`64:ff9b::`), `192.0.0.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, trailing-dot hostnames, and IP-literal TLS `servername`.
- Added strict Content Security Policy, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` headers.
- Enforced body size limits on `/api/*` (`1 MB`) and `/webhooks/telegram` (`64 KB`), rate limiting on Telegram callbacks (`60/min`), and `256`-character password upper bounds before `scrypt`.
- Expanded PII masking keys (`private_key`, `session_id`, `bearer`) and normalized `sslmode=require` to `sslmode=verify-full` for PostgreSQL TLS connections.
