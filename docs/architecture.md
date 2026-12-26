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
11. Extract idempotency key      → Header (x-shopify-webhook-id / x-idempotency-key) or payload.id
12. Durable write (BYTEA)        → Return 503 on failure; never return 202
    ├─ Duplicate key             → 200 { status: "duplicate", eventId }
    └─ New record                → 202 { status: "accepted", eventId }
13. On-demand background worker  → Drains queued events and stops when idle (scale-to-zero friendly)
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

Source provider signature headers and secret headers are stripped from `safe_headers` and **never forwarded** to the destination. An optional separate `targetSecret` can be encrypted per endpoint and sent as `x-driftheal-target-secret`.

## 2. Data Model (PostgreSQL — `db/001_init.sql` … `db/006_mask_rules.sql`)

`src/db/migrate.ts` applies every `*.sql` file in `db/` in sorted filename order inside a single transaction:

- `001_init.sql`: core tables (`users`, `sessions`, `endpoints`, `healing_rules`, `webhook_events`, `delivery_attempts`, `audit_logs`).
- `002_password_reset.sql`: `password_reset_codes` (`code_hash = sha256(user_id:code)`).
- `003_worker_lease.sql`: dedicated `lease_expires_at` and `lease_owner` columns plus partial queue indexes on `webhook_events`.
- `004_payload_encryption.sql`: `raw_body_encrypted` and `transformed_body_encrypted` columns while preserving legacy plaintext columns during phased migration.
- `005_auto_heal.sql`: `healing_rules.source` (`manual` | `deterministic` | `ai`) and `webhook_events.heal_decision` (`jsonb`).
- `006_mask_rules.sql`: `endpoints.mask_paths` (`jsonb`) for custom JSON Pointer masking rules (with `*` wildcard support).

- `users`: `id`, `email` (`NULL` on erasure), `name` (`NULL` on erasure), `password_hash` (`NULL` on erasure), `created_at`, `erased_at`.
- `sessions`: `token_hash` (`sha256` of opaque cookie token), `user_id`, `created_at`, `expires_at`.
- `password_reset_codes` (`db/002_password_reset.sql`): `id`, `user_id` (`REFERENCES users(id)`), `code_hash` (`sha256` of `user_id:code`), `expires_at`, `attempts`, `used_at`, `created_at`, with a partial index on `(user_id, created_at DESC) WHERE used_at IS NULL`.
- `endpoints`: `id`, `owner_id`, `name`, `provider`, `target_url`, `auth_type`, `auth_config_encrypted`, `target_secret_encrypted`, `mode` (`safe` | `auto_heal`), `golden_schema` (`jsonb`), `active`, `retention_days`, `max_body_bytes`, `created_at`, `updated_at`.
- `healing_rules`: `id`, `endpoint_id`, `owner_id`, `schema_fingerprint`, `jsonata_expression`, `explanation`, `sample_diff_masked` (`jsonb`), `status` (`proposed` | `approved` | `rejected` | `superseded`), `version`, `usage_count`, `approved_by`, `created_at`, `updated_at`.
- `webhook_events`: `id`, `endpoint_id`, `owner_id`, `provider`, `idempotency_key` (`UNIQUE (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL`), `content_type`, `safe_headers` (`jsonb`), `raw_body` (`bytea`), `raw_body_sha256`, `transformed_body` (`jsonb`), `schema_fingerprint`, `drift_summary` (`jsonb`), `rule_id`, `auth_method`, `status` (`accepted` | `valid` | `healed` | `drift_detected` | `delivered` | `retrying` | `dlq` | `erased`), `attempt_count`, `next_attempt_at`, `last_error`, `received_at`, `expires_at`, `erased_at`.
- `delivery_attempts`: `id`, `event_id`, `attempt_number`, `status_code`, `error_code`, `duration_ms`, `attempted_at` (stores no raw PII).
- `audit_logs`: `id`, `user_ref` (`sha256(user_id)` — no FK so logs survive erasure), `action`, `resource_type`, `resource_id`, `created_at`.

## 3. Worker Delivery, At-Least-Once Semantics & Concurrency

- Delivery is **at-least-once** (never claimed as exactly-once): downstream targets may accept a webhook just before DriftHeal crashes before recording completion. Every retry and manual replay sends the exact same `x-driftheal-event-id` header so targets can deduplicate safely.
- `next_attempt_at` represents retry scheduling only; temporary worker ownership uses dedicated `lease_expires_at` and `lease_owner` columns (`db/003_worker_lease.sql`).
- `listDueEvents` claims rows atomically with `FOR UPDATE SKIP LOCKED`, and `claimEventForReplay` uses a conditional `UPDATE ... RETURNING` scoped by `(id, owner_id)` so concurrent replays and workers cannot double-claim an event (losers receive `409 busy`).
- Long-running event processing renews the lease periodically via `renewEventLease`; startup calls `recoverExpiredLeases` and a bounded polling interval (`WORKER_POLL_INTERVAL_MS`, default `15000` ms) ensures abandoned or retried events progress even without new incoming webhooks.
- Failed deliveries retry with exponential backoff up to `maxAttempts` before moving to `dlq`.
- **Safe Mode vs Auto Heal**: Safe Mode holds drifted events until manual approval. Auto Heal only auto-applies unambiguous, collision-free, type-compatible deterministic field renames that drop zero incoming fields and pass Golden Schema validation inside the `worker_threads` runner. AI-suggested rules are never auto-approved. Every decision is recorded in `webhook_events.heal_decision` and `audit_logs` (`rule.auto_healed`).
- `GET /health` remains a lightweight liveness probe (no DB query), `GET /ready` verifies PostgreSQL connectivity, and `GET /metrics` exposes bounded-cardinality Prometheus metrics only when `METRICS_TOKEN` matches.

## 4. React 19 Dashboard (Mobile-First & Desktop-Responsive PWA)

Single-column bottom-nav layout on mobile (`< 900px`) and sticky left sidebar with multi-column grids on desktop (`>= 900px`), including auth screens (Sign In, Sign Up with confirm password, Forgot/Reset Password with optional Cloudflare Turnstile widget configured via `GET /api/config`) and four core views:

1. **Endpoints**: Create, edit target URL, pause/activate, delete, copy proxy URL, infer and approve Golden Schema.
2. **Events**: Status filter, drift diff badges, masked original/transformed payload preview, delivery attempts, and controlled replay.
3. **Rules**: Proposed/approved JSONata rules, editable sandbox test runner, and Approve/Reject actions.
4. **Privacy**: Manual expired-event purge and GDPR account erasure.

The service worker (`driftheal-shell-v5`) caches shell assets only and never caches `/api/`, `/w/`, or `/webhooks/`.

## 5. Privacy and Security Controls

- **Encrypted payloads at rest (`src/crypto/payload.ts`)**: `webhook_events.raw_body` and `transformed_body` are encrypted with AES-256-GCM using a fresh 96-bit random nonce per write, a versioned envelope (`v2:<keyFp>:<iv>:<tag>:<ciphertext>`), and AAD bound to `(eventId, ownerId, kind)`. Key rotation uses `DRIFTHEAL_PREVIOUS_MASTER_KEYS` plus `pnpm run db:encrypt-payloads -- --rotate`. Legacy plaintext columns remain readable during phased migration and are verified before being cleared to `NULL`.
- **Response stream integrity & SSRF protection**: HTTPS-only by default (`ALLOW_HTTP_TARGETS=1` only in non-production dev); blocks `localhost`, `.internal`, trailing-dot variants, private/loopback/link-local/metadata IPv4 and IPv6 ranges (including IPv4-mapped hex `::ffff:7f00:1`, IPv4-compatible `::7f00:1`, and NAT64 `64:ff9b::`), pins validated DNS addresses (with `opts?.all` support), disables IP-literal TLS `servername`, and blocks `3xx` redirects. Note that HTTPS alone does not prevent SSRF. A delivery counts as successful only when a `2xx` response stream ends cleanly within the 16 KB cap without abort, error, premature close, or timeout.
- **JSONata safety**: Expressions run inside a memory-capped (`32 MB` old gen), time-limited Node.js `worker_threads` runner with forbidden-function filtering (`$eval`, `$function`, `$map`, `$sift`, `$reduce`, `$each`, `$single`, `$assert`, `$error`), size caps, and post-transform Golden Schema validation. Node.js `worker_threads` provide resource isolation, not an OS-level security sandbox.
- **Log and AI protection (`src/webhook/mask.ts`)**: Normalizes camelCase, PascalCase, snake_case, and kebab-case keys, masks nested objects/arrays and custom endpoint JSON Pointer rules (`maskPaths`, with `*` wildcards), redacts free-text PII/secrets (emails, phone numbers, bearer tokens, card numbers, DB URLs, private keys), preserves generic technical IDs (`id`, `order_id`, `product_name`), and verifies before calling any AI API that collected sensitive values do not appear in the outgoing payload.
- **Database TLS**: `normalizeDatabaseUrl` upgrades `sslmode=require` to `sslmode=verify-full` for strict certificate verification on managed PostgreSQL providers while leaving local non-TLS URLs unchanged.
- **Tenant isolation**: All management, test, approve/reject, attempt lookup, and replay queries are scoped by `owner_id`.

## 6. Reference Deployment

- **API & PWA**: Docker container (`node:26-slim`, non-root `USER node`) deployed on Render (`render.yaml`, Frankfurt, `healthCheckPath: /health`, `TRUST_PROXY=1`).
- **Database**: Neon Serverless PostgreSQL (pooled URL for runtime, direct URL for `pnpm run db:migrate`).
- **Optional Integrations**: OpenAI-compatible AI rule suggester (`src/ai/suggest.ts`), Telegram Bot alerts/callbacks (`src/notify/telegram.ts`, `POST /webhooks/telegram`), Cloudflare Turnstile bot verification (`src/auth/turnstile.ts`), and Brevo transactional email for password resets (`src/notify/email.ts`).
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) runs `typecheck`, `lint`, `test`, and `build:web` on Node 26 with `pnpm` v12.
