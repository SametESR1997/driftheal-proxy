# DriftHeal Proxy — Architecture & Security Boundaries

This document describes the current architecture, data model, and security invariants implemented in DriftHeal Proxy.

## 1. Hono Webhook Ingestion and Verification Flow

A global JSON parser middleware is **not** applied to webhook routes (`POST /w/:endpointId`). Exact raw HTTP bytes are always read and verified before parsing.

```text
1. requestId()                   → Trace ID (contains no PII)
2. secureHeaders()               → CSP, X-Frame-Options: DENY, Referrer-Policy, nosniff
3. timeout(15_000)               → Slow-request protection
4. bodyLimit({ maxSize: 1 MB })  → Reject oversized payloads with 413 before buffering
5. Rate limiter (120/min)        → Endpoint-scoped hashed bucket key (429 + Retry-After)
6. Fetch endpoint record         → Return 404 if missing or inactive
7. Decrypt auth config           → AES-256-GCM (fail-closed 500 if missing/corrupt)
8. Read raw body as bytes        → new Uint8Array(await c.req.arrayBuffer())
9. Verify provider authenticity  → BEFORE JSON parsing (500 unconfigured / 401 invalid)
10. Strict UTF-8 + JSON parse    → Return 400 if invalid
11. Extract idempotency key      → Header (x-shopify-webhook-id / webhook-id / x-idempotency-key); payload.id only for Stripe
12. Durable write (encrypted)    → Return 503 on failure; never return 202
    ├─ Duplicate key             → 200 { status: "duplicate", eventId }
    └─ New record                → 202 { status: "accepted", eventId }
13. Event-driven background worker → Drains queued events, schedules exact retry wake-up, sleeps when empty
```

### Provider Verification Methods

| Provider | Method | Raw body required? | Critical rule |
| --- | --- | --- | --- |
| `custom` | Shared secret header (e.g., `X-Webhook-Secret`) | No (stored anyway) | SHA-256 + `timingSafeEqual`; empty secret = fail-closed (`500`) |
| `n8n` | Header Auth, Bearer Auth, or Basic Auth | No | Header names are read case-insensitively |
| `make` | Shared header (exact value match) | No | Full value is matched including any `Bearer ` prefix |
| `zapier` | Header Auth or Basic Auth | No | Compares full `user:pass` since passwords may contain `:` |
| `shopify` | `X-Shopify-Hmac-SHA256` (HMAC-SHA256, base64) | Yes | **base64**, not hex; responds `202` before async processing |
| `stripe` | `Stripe-Signature` (`t=...,v1=...`) | Yes | HMAC-SHA256 (hex) over `t.rawBody`; ignores `v0`; 300 s tolerance and multiple `v1` rotation |
| `standard_webhooks` | `webhook-signature` (`v1` HMAC or `v2a` Ed25519) | Yes | One selected algorithm per endpoint; exact raw bytes, timestamp tolerance, same-algorithm key rotation, endpoint-scoped `webhook-id` idempotency |

- Source provider signature headers and secret headers are stripped from `safe_headers` and **never forwarded** to the destination. Non-sensitive allowlisted metadata headers (`x-shopify-topic`, `x-shopify-shop-domain`, `x-shopify-webhook-id`, `x-shopify-api-version`, `stripe-webhook-attempt`, `x-request-id`, `x-idempotency-key`) are forwarded with CR/LF sanitization. An optional separate `targetSecret` can be encrypted per endpoint and sent as `x-driftheal-target-secret`.

## 2. Data Model (PostgreSQL — `db/001_init.sql` … `db/009_user_locale.sql`)

`src/db/migrate.ts` applies every `*.sql` file in `db/` in sorted filename order, with a transaction per migration. The Docker entrypoint applies them before starting the API; all migrations are idempotent and CI runs them twice:

- `001_init.sql`: core tables (`users`, `sessions`, `endpoints`, `healing_rules`, `webhook_events`, `delivery_attempts`, `audit_logs`).
- `002_password_reset.sql`: `password_reset_codes` (`code_hash = sha256(user_id:code)`).
- `003_worker_lease.sql`: dedicated `lease_expires_at` and `lease_owner` columns plus partial queue indexes on `webhook_events`.
- `004_payload_encryption.sql`: `raw_body_encrypted` and `transformed_body_encrypted` columns while preserving legacy plaintext columns during phased migration.
- `005_auto_heal.sql`: `healing_rules.source` (`manual` | `deterministic` | `ai`) and `webhook_events.heal_decision` (`jsonb`).
- `006_mask_rules.sql`: `endpoints.mask_paths` (`jsonb`) for custom JSON Pointer masking rules (with `*` wildcard support).
- `007_v040.sql`: owner fail-open setting, endpoint drift policy, Standard Webhooks provider/auth-type constraints, per-event lease generation, audit metadata, and cursor/queue indexes. Provider and auth-type checks are added as `NOT VALID` so old rows are not scanned during the main migration.
- `008_validate_v040_provider.sql`: validates both provider and auth-type constraints in a separate migration transaction.
- `009_user_locale.sql`: stores the account locale (`en`, `de`, `pt-BR`, `ja`, `fr`, or `es`).

- `users`: `id`, `email` (`NULL` on erasure), `name` (`NULL` on erasure), `password_hash` (`NULL` on erasure), `fail_open_enabled`, `locale`, `created_at`, `erased_at`.
- `sessions`: `token_hash` (`sha256` of opaque cookie token), `user_id`, `created_at`, `expires_at`.
- `password_reset_codes` (`db/002_password_reset.sql`): `id`, `user_id` (`REFERENCES users(id)`), `code_hash` (`sha256` of `user_id:code`), `expires_at`, `attempts`, `used_at`, `created_at`, with a partial index on `(user_id, created_at DESC) WHERE used_at IS NULL`.
- `endpoints`: `id`, `owner_id`, `name`, `provider`, `target_url`, `auth_type`, `auth_config_encrypted`, `target_secret_encrypted`, `mode` (`safe` | `auto_heal`), `drift_policy` (`hold` | `deliver_original`), `golden_schema` (`jsonb`), `active`, `retention_days`, `max_body_bytes`, `created_at`, `updated_at`.
- `healing_rules`: `id`, `endpoint_id`, `owner_id`, `schema_fingerprint`, `jsonata_expression`, `explanation`, `sample_diff_masked` (`jsonb`), `status` (`proposed` | `approved` | `rejected` | `superseded`), `version`, `usage_count`, `approved_by`, `created_at`, `updated_at`.
- `webhook_events`: `id`, `endpoint_id`, `owner_id`, `provider`, `idempotency_key` (`UNIQUE (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL`), `content_type`, `safe_headers` (`jsonb`), `raw_body` (`bytea`), `raw_body_sha256`, `transformed_body` (`jsonb`), `schema_fingerprint`, `drift_summary` (`jsonb`), `rule_id`, `auth_method`, `status` (`accepted` | `valid` | `healed` | `drift_detected` | `delivered` | `retrying` | `dlq` | `erased`), `attempt_count`, `lease_generation`, `next_attempt_at`, `last_error`, `received_at`, `expires_at`, `erased_at`.
- `delivery_attempts`: `id`, `event_id`, `attempt_number`, `status_code`, `error_code`, `duration_ms`, `attempted_at` (stores no raw PII).
- `audit_logs`: `id`, `user_ref` (`sha256(user_id)` — no FK so logs survive erasure), `action`, `resource_type`, `resource_id`, `metadata` (`jsonb`), `created_at`.

## 3. Worker Delivery, At-Least-Once Semantics & Concurrency

- Delivery is **at-least-once** (never claimed as exactly-once): downstream targets may accept a webhook just before DriftHeal crashes before recording completion. Every retry and manual replay sends the exact same `x-driftheal-event-id` header so targets can deduplicate safely.
- `next_attempt_at` represents retry scheduling only; temporary worker ownership uses dedicated `lease_expires_at` and `lease_owner` columns (`db/003_worker_lease.sql`).
- `listDueEvents` claims rows atomically with `FOR UPDATE SKIP LOCKED`, and `claimEventForReplay` uses a conditional `UPDATE ... RETURNING` scoped by `(id, owner_id)` so concurrent replays and workers cannot double-claim an event (losers receive `409 busy`).
- Every claim increments `lease_generation`. State changes and attempt records require the same generation, lease owner, and an unexpired lease; lease renewal keeps the generation stable. A final ownership check runs immediately before outbound HTTP. An HTTP request already in flight cannot be canceled, so delivery remains at-least-once and destinations should honor the preserved event and idempotency headers.
- Long-running event processing renews the lease for every still-pending event in the claimed batch via `renewEventLeases`; each event runs inside its own `try/catch` so a poison event cannot stall other events or tenants. Startup calls `recoverExpiredLeases`, retrying/leased events schedule a single timer aligned with the earliest due timestamp (`findNextDueEventAt`), and when the queue is empty the worker stays completely idle so serverless PostgreSQL can scale to zero. Multi-instance always-on PostgreSQL deployments can opt into periodic idle sweeps via `WORKER_IDLE_RECOVERY_INTERVAL_MS`.
- Approving a healing rule (via dashboard or Telegram) atomically re-queues matching `drift_detected` events via `requeueDriftedEventsForRule` and wakes the worker immediately.
- Failed network requests and `429`/`5xx` responses retry with jittered exponential backoff up to `maxAttempts`; `Retry-After` supports delta-seconds and HTTP dates, capped at 300 seconds. Other `4xx` responses are terminal and go to `dlq`.
- `deliver_original` applies only to Golden Schema missing-required, type-mismatch, or additional-property drift, and only when both the endpoint policy and owner switch are enabled. It sends the original bytes with `X-DriftHeal-Mode`, severity, and drift ID headers, and writes an audit record and metric. Parse, auth, SSRF, transform, decryption, and delivery failures remain fail-closed.
- Event list pages use a signed opaque cursor bound to the current owner and ordered by `(received_at DESC, id DESC)`, with a 50-event default and 100-event maximum. Search matches event IDs and idempotency keys. Batch replay accepts up to 25 `dlq`/`drift_detected` IDs, offers a dry-run preview, applies owner-scoped request limits, atomically skips leased or concurrently claimed events, and records the replayed IDs in `audit_logs`.
- **Safe Mode vs Auto Heal**: Safe Mode holds drifted events until manual approval. Auto Heal only auto-applies unambiguous, collision-free, type-compatible deterministic field renames that drop zero incoming fields and pass Golden Schema validation inside the `worker_threads` runner. AI-suggested rules are never auto-approved. Every decision is recorded in `webhook_events.heal_decision` and `audit_logs` (`rule.auto_healed`). When a schema is fixed and an event validates directly on replay, stale `heal_decision` metadata is cleared.
- `GET /health` remains a lightweight liveness probe (no DB query), `GET /ready` verifies PostgreSQL connectivity, and `GET /metrics` exposes bounded-cardinality Prometheus metrics only when `METRICS_TOKEN` matches.

## 4. React 19 Dashboard (Mobile-First & Desktop-Responsive PWA)

Single-column bottom-nav layout on mobile (`< 900px`) and sticky left sidebar with multi-column grids on desktop (`>= 900px`), including English, German, Brazilian Portuguese, Japanese, French, and Spanish UI text, an account-persisted language preference, auth screens (Sign In, Sign Up with confirm password, Forgot/Reset Password with optional Cloudflare Turnstile widget configured via `GET /api/config`) and four core views:

1. **Endpoints**: Create, edit target URL and custom JSON Pointer `maskPaths` (including `*` wildcards), pause/activate, delete, copy proxy URL, infer and approve Golden Schema.
2. **Events**: Status filter, event ID/idempotency-key search, signed cursor pagination, drift diff badges, masked original/transformed payload preview, delivery attempts, and single or previewed batch replay.
3. **Rules**: Proposed/approved JSONata rules, editable sandbox test runner, and Approve/Reject actions.
4. **Privacy**: Manual expired-event purge and GDPR account erasure.

The service worker (`driftheal-shell-v13`) caches shell assets only and never caches `/api/`, `/w/`, or `/webhooks/`.

## 5. Privacy and Security Controls

- **Encrypted payloads and secrets at rest (`src/crypto/payload.ts`, `src/crypto/secrets.ts`)**: `webhook_events.raw_body` and `transformed_body` are encrypted with AES-256-GCM using a fresh 96-bit random nonce per write, a versioned envelope (`v2:<keyFp>:<iv>:<tag>:<ciphertext>`), and AAD bound to `(eventId, ownerId, kind)`. Endpoint secrets (`auth_config_encrypted`, `target_secret_encrypted`) and payloads both decrypt using `DRIFTHEAL_PREVIOUS_MASTER_KEYS` during rotation via `decryptSecretWithKeyRing` and `pnpm run db:encrypt-payloads -- --rotate`. Legacy plaintext columns remain readable during phased migration and are verified before being cleared to `NULL`.
- **Production fail-closed defaults**: When `NODE_ENV=production` and maintenance mode is off, missing `DATABASE_URL` or `DRIFTHEAL_MASTER_KEY` aborts startup rather than falling back to in-memory storage or ephemeral keys. Telegram alerts/callbacks stay disabled unless `TELEGRAM_OWNER_ID` is explicitly set to scope them to a single tenant.
- **Rate limiting & auth hardening**: IP extraction reads from the rightmost side of `X-Forwarded-For` according to `TRUSTED_PROXY_HOPS` (default `1`) so spoofed leftmost entries cannot bypass rate limits. Webhook auth failures are limited by trusted source IP + endpoint (60 failed attempts/minute by default, when behind a configured trusted proxy); valid calls do not spend that failure budget. The endpoint's 120/minute quota is applied only after signature or secret verification succeeds, so invalid requests cannot consume it. Password reset attempts use a transactional `SELECT ... FOR UPDATE` counter (`consumePasswordResetAttempt`) so parallel guesses cannot exceed 5 attempts.
- **Session and password policy**: Production uses `__Host-dh_session` (`Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain`) and sends one-year HSTS without preload; local HTTP development uses `dh_session_dev` and emits no HSTS. Login replaces the same browser's existing session. Password registration, reset, and change share a versioned local common-password denylist and 8–256 character bounds. A password change requires the current password, rotates the current browser session, and revokes other sessions. API responses use `Cache-Control: no-store`; login results are logged with request IDs and pseudonymous user references only.
- **Bounded Ajv schema cache**: Golden Schemas are cached in a bounded LRU map (200 entries) keyed by SHA-256 of canonical JSON and compiled with a fresh `Ajv2020` instance per miss, preventing both memory growth and duplicate `$id` errors.
- **Response stream integrity & SSRF protection**: HTTPS-only by default (`ALLOW_HTTP_TARGETS=1` only in non-production dev); blocks `localhost`, `.internal`, trailing-dot variants, private/loopback/link-local/metadata IPv4 and IPv6 ranges (including IPv4-mapped hex `::ffff:7f00:1`, IPv4-compatible `::7f00:1`, and NAT64 `64:ff9b::`), pins validated DNS addresses (with `opts?.all` support), disables IP-literal TLS `servername`, and blocks `3xx` redirects. Note that HTTPS alone does not prevent SSRF. A delivery counts as successful only when a `2xx` response stream ends cleanly within the 16 KB cap without abort, error, premature close, or timeout.
- **JSONata safety and throughput**: Expressions run in a persistent pool of `1`–`4` Node.js `worker_threads` (`JSONATA_WORKER_POOL_SIZE`, default `2`), each with a `32 MB` old-generation cap. A worker handles one transform at a time; the FIFO queue holds at most `32` waiting jobs, and excess work returns `pool_saturated` so delivery retries instead of changing event state. Each job keeps the `150 ms` default evaluation timeout, output/input limits, forbidden-function filtering (`$eval`, `$function`, `$map`, `$sift`, `$reduce`, `$each`, `$single`, `$assert`, `$error`), and post-transform Golden Schema validation. Timed-out or crashed workers are replaced. Node.js `worker_threads` provide resource isolation, not an OS-level security sandbox.
- **Log and AI protection (`src/webhook/mask.ts`)**: Normalizes camelCase, PascalCase, snake_case, and kebab-case keys, masks nested objects/arrays and custom endpoint JSON Pointer rules (`maskPaths`, with `*` wildcards), redacts free-text PII/secrets (emails, phone numbers, bearer tokens, card numbers, DB URLs, private keys), preserves generic technical IDs (`id`, `order_id`, `product_name`), and verifies before calling any AI API that collected sensitive values do not appear in the outgoing payload.
- **Database TLS**: `normalizeDatabaseUrl` upgrades `sslmode=require` to `sslmode=verify-full` for strict certificate verification on managed PostgreSQL providers while leaving local non-TLS URLs unchanged.
- **Tenant isolation**: All management, test, approve/reject, attempt lookup, and replay queries are scoped by `owner_id`.

## 6. Reference Deployment

- **API & PWA**: Docker container (`node:26-slim`, non-root `USER node`) deployed on Render (`render.yaml`, Frankfurt, `healthCheckPath: /health`, `TRUST_PROXY=1`).
- **Database**: Neon Serverless PostgreSQL (pooled URL for runtime, direct URL for `pnpm run db:migrate`).
- **Optional Integrations**: OpenAI-compatible AI rule suggester (`src/ai/suggest.ts`), Telegram Bot alerts/callbacks (`src/notify/telegram.ts`, `POST /webhooks/telegram`), Cloudflare Turnstile bot verification (`src/auth/turnstile.ts`), and Brevo transactional email for password resets (`src/notify/email.ts`).
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) runs migrations twice against PostgreSQL 18, requires the live database integration suite, then runs `typecheck`, `lint`, `test`, `test:load`, and `build:web` on Node 26 with `pnpm` v12.
