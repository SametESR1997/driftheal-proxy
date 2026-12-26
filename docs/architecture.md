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

## 2. Data Model (PostgreSQL — `db/001_init.sql`, `db/002_password_reset.sql`)

`src/db/migrate.ts` applies every `*.sql` file in `db/` in sorted filename order inside a single transaction.

- `users`: `id`, `email` (`NULL` on erasure), `name` (`NULL` on erasure), `password_hash` (`NULL` on erasure), `created_at`, `erased_at`.
- `sessions`: `token_hash` (`sha256` of opaque cookie token), `user_id`, `created_at`, `expires_at`.
- `password_reset_codes` (`db/002_password_reset.sql`): `id`, `user_id` (`REFERENCES users(id)`), `code_hash` (`sha256` of `user_id:code`), `expires_at`, `attempts`, `used_at`, `created_at`, with a partial index on `(user_id, created_at DESC) WHERE used_at IS NULL`.
- `endpoints`: `id`, `owner_id`, `name`, `provider`, `target_url`, `auth_type`, `auth_config_encrypted`, `target_secret_encrypted`, `mode` (`safe` | `auto_heal`), `golden_schema` (`jsonb`), `active`, `retention_days`, `max_body_bytes`, `created_at`, `updated_at`.
- `healing_rules`: `id`, `endpoint_id`, `owner_id`, `schema_fingerprint`, `jsonata_expression`, `explanation`, `sample_diff_masked` (`jsonb`), `status` (`proposed` | `approved` | `rejected` | `superseded`), `version`, `usage_count`, `approved_by`, `created_at`, `updated_at`.
- `webhook_events`: `id`, `endpoint_id`, `owner_id`, `provider`, `idempotency_key` (`UNIQUE (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL`), `content_type`, `safe_headers` (`jsonb`), `raw_body` (`bytea`), `raw_body_sha256`, `transformed_body` (`jsonb`), `schema_fingerprint`, `drift_summary` (`jsonb`), `rule_id`, `auth_method`, `status` (`accepted` | `valid` | `healed` | `drift_detected` | `delivered` | `retrying` | `dlq` | `erased`), `attempt_count`, `next_attempt_at`, `last_error`, `received_at`, `expires_at`, `erased_at`.
- `delivery_attempts`: `id`, `event_id`, `attempt_number`, `status_code`, `error_code`, `duration_ms`, `attempted_at` (stores no raw PII).
- `audit_logs`: `id`, `user_ref` (`sha256(user_id)` — no FK so logs survive erasure), `action`, `resource_type`, `resource_id`, `created_at`.

## 3. Worker Delivery & Concurrency

- `listDueEvents` claims rows atomically with `FOR UPDATE SKIP LOCKED` and a 60-second lease (`next_attempt_at`) so concurrent workers and manual replays cannot double-deliver the same event.
- Failed deliveries retry with exponential backoff up to `maxAttempts` before moving to `dlq`.
- The worker runs on demand (`onEventAccepted`) rather than polling continuously, and `GET /health` never queries PostgreSQL so serverless Postgres computes (such as Neon) can scale to zero when idle.

## 4. React 19 Dashboard (Mobile-First & Desktop-Responsive PWA)

Single-column bottom-nav layout on mobile (`< 900px`) and sticky left sidebar with multi-column grids on desktop (`>= 900px`), including auth screens (Sign In, Sign Up with confirm password, Forgot/Reset Password with optional Cloudflare Turnstile widget configured via `GET /api/config`) and four core views:

1. **Endpoints**: Create, edit target URL, pause/activate, delete, copy proxy URL, infer and approve Golden Schema.
2. **Events**: Status filter, drift diff badges, masked original/transformed payload preview, delivery attempts, and controlled replay.
3. **Rules**: Proposed/approved JSONata rules, editable sandbox test runner, and Approve/Reject actions.
4. **Privacy**: Manual expired-event purge and GDPR account erasure.

The service worker (`driftheal-shell-v5`) caches shell assets only and never caches `/api/`, `/w/`, or `/webhooks/`.

## 5. Privacy and Security Controls

- **Log and AI protection**: `maskForLogOrAi` redacts sensitive keys (`email`, `phone`, `card`, `cvv`, `token`, `secret`, `private_key`, `session_id`, `bearer`, etc.) and inline email addresses before logs, dashboard previews, alerts, or optional AI rule-suggestion requests.
- **Data minimization and erasure**: Retention purge (`purgeExpiredEvents`, every 6 hours) and GDPR account erasure (`DELETE /api/privacy/account`) clear `raw_body`, `transformed_body`, `safe_headers`, `email`, `name`, and `password_hash` to `NULL`/empty, revoke sessions, delete `password_reset_codes` rows for the user, and record pseudonymized `audit_logs`.
- **Session security & CSRF**: Opaque random session tokens stored as SHA-256 hashes in `sessions`, set in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in production), paired with `Origin` and `Sec-Fetch-Site` checks. Passwords use `scrypt` with an 8-to-256-character range, and Sign Up (`/api/auth/register`) and Reset Password (`/api/auth/reset-password`) require matching `confirmPassword` on both client and server. `POST /api/auth/*` routes are rate limited (`20/min` per client key).
- **Bot protection (Cloudflare Turnstile)**: When `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` are both set, `GET /api/config` exposes the public site key and `/api/auth/register`, `/api/auth/login`, and `/api/auth/forgot-password` verify the token server-side against `https://challenges.cloudflare.com/turnstile/v0/siteverify` (5 s timeout, fail-closed `403 captcha_failed`). The CSP allows `https://challenges.cloudflare.com` only in `script-src`, `connect-src`, and `frame-src`.
- **Password reset codes (Brevo)**: When `BREVO_API_KEY` is configured, `POST /api/auth/forgot-password` generates a 6-digit code (`randomInt`), stores only `sha256(userId:code)` in `password_reset_codes` with a 10-minute TTL (invalidating prior unused codes), sends it through Brevo (`templateId` optional with inline HTML/text fallback), and always returns `200 { status: "ok" }` to prevent account enumeration. `POST /api/auth/reset-password` enforces constant-time hash comparison, a 5-attempt cap, single-use invalidation, matching `confirmPassword`, full revocation of existing user sessions, and a pseudonymized `password.reset` audit entry. Email addresses, API keys, and reset codes are never logged.
- **SSRF protection**: HTTPS-only by default (`ALLOW_HTTP_TARGETS=1` only in non-production dev); blocks `localhost`, `.internal`, trailing-dot variants, private/loopback/link-local/metadata IPv4 and IPv6 ranges (including IPv4-mapped hex `::ffff:7f00:1`, IPv4-compatible `::7f00:1`, and NAT64 `64:ff9b::`), pins validated DNS addresses (with `opts?.all` support), disables IP-literal TLS `servername`, and blocks `3xx` redirects.
- **JSONata safety**: Expressions run inside a memory-capped (`32 MB` old gen), time-limited Node.js `worker_threads` sandbox with forbidden-function filtering (`$eval`, `$function`, `$map`, `$sift`, `$reduce`, `$each`, `$single`, `$assert`, `$error`), size caps, and post-transform Golden Schema validation.
- **Database TLS**: `normalizeDatabaseUrl` upgrades `sslmode=require` to `sslmode=verify-full` for strict certificate verification on managed PostgreSQL providers while leaving local non-TLS URLs unchanged.
- **Tenant isolation**: All management, test, approve/reject, attempt lookup, and replay queries are scoped by `owner_id`.

## 6. Reference Deployment

- **API & PWA**: Docker container (`node:26-slim`, non-root `USER node`) deployed on Render (`render.yaml`, Frankfurt, `healthCheckPath: /health`, `TRUST_PROXY=1`).
- **Database**: Neon Serverless PostgreSQL (pooled URL for runtime, direct URL for `pnpm run db:migrate`).
- **Optional Integrations**: OpenAI-compatible AI rule suggester (`src/ai/suggest.ts`), Telegram Bot alerts/callbacks (`src/notify/telegram.ts`, `POST /webhooks/telegram`), Cloudflare Turnstile bot verification (`src/auth/turnstile.ts`), and Brevo transactional email for password resets (`src/notify/email.ts`).
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) runs `typecheck`, `lint`, `test`, and `build:web` on Node 26 with `pnpm` v12.
