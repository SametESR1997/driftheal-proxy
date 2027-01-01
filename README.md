<p align="center">
  <img src="web/public/logo.png" alt="DriftHeal Proxy logo" width="96" height="96" />
</p>

# DriftHeal Proxy

<p align="center">
  <a href="https://github.com/SametESR1997/driftheal-proxy/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SametESR1997/driftheal-proxy/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-34d399.svg" /></a>
  <img alt="Node.js 26+" src="https://img.shields.io/badge/Node.js-26%2B-38bdf8.svg" />
  <a href="https://driftheal-proxy.onrender.com"><img alt="Live Demo" src="https://img.shields.io/badge/Demo-Render-0ea5e9.svg" /></a>
</p>

<p align="center">
  Webhook proxy that sits between your source services and destinations to detect JSON schema drift, mask sensitive data, and recover events safely before anything breaks silently.
</p>

<p align="center">
  <a href="https://driftheal-proxy.onrender.com"><strong>Live Demo</strong></a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/providers-guide.md">Providers Guide</a> ·
  <a href="SECURITY.md">Security</a>
</p>

```text
Source Service (Stripe / Shopify / Standard Webhooks / n8n / Make / Zapier / Custom)
        │
        ▼
  DriftHeal Proxy
   ├─ 1. Verify signature / shared secret on raw HTTP bytes
   ├─ 2. Persist raw payload durably (BYTEA) + deduplicate via idempotency key
   ├─ 3. Validate against approved Golden Schema (Ajv Draft 2020-12)
   ├─ 4. Apply approved JSONata rule in a memory/time-limited worker sandbox
   └─ 5. Forward safely with SSRF protection (DNS pinning, no redirects)
        │
        ▼
Destination Service
```

## Features

- **Six-language experience**: English, German, Brazilian Portuguese, Japanese, French, and Spanish across the web interface and Telegram drift alerts. The browser language is detected on first use, and signed-in accounts can save their language preference. Project documentation and password reset emails remain in English.
- **Provider-specific authentication before parsing**: Constant-time shared-secret, Bearer, and Basic Auth verification (`custom`, `n8n`, `make`, `zapier`), base64 HMAC-SHA256 for `shopify`, Stripe-Signature (`v1`, 300 s tolerance, key rotation), and Standard Webhooks HMAC-SHA256 `v1` or Ed25519 `v2a` with timestamp replay checks and same-algorithm key rotation.
- **Zero-loss durable ingestion**: Raw HTTP bodies are stored as `BYTEA` in PostgreSQL before returning `202 Accepted`; duplicate idempotency keys return `200 duplicate`; storage failures return `503`.
- **Golden Schema & drift detection**: Infer Draft 2020-12 schemas from sample payloads, review and approve them, and detect missing/extra/type-mismatched fields at runtime.
- **Explicit drift policy**: Hold schema drift for review by default, or opt an endpoint into forwarding the original payload for Golden Schema drift only. An owner-level emergency switch can disable all such forwarding; delivery headers, audit records, and metrics identify each fail-open decision.
- **Safe Mode & Auto Heal**: In Safe Mode, drifted events are held (`drift_detected`) until a proposed rule is sandbox-tested and manually approved. In Auto Heal mode, only unambiguous, type-compatible deterministic field renames that drop no fields and pass Golden Schema validation are auto-applied (with full audit records); AI proposals always require human approval.
- **At-least-once delivery with fenced leases**: Concurrent workers and replays coordinate through lease generations and expiry checks. Retries use jittered exponential backoff and bounded `Retry-After` handling; retries and replays reuse the same `x-driftheal-event-id` and original idempotency metadata.
- **Encrypted payloads at rest**: Webhook `raw_body` and `transformed_body` are stored encrypted with AES-256-GCM, fresh 96-bit random nonces, versioned envelopes (`v2`), and AAD bound to `(eventId, ownerId, kind)`, with keyring support (`DRIFTHEAL_PREVIOUS_MASTER_KEYS`) and a resumable `db:encrypt-payloads` migration tool.
- **Observability & health**: Structured JSON logging (with PII/secret redaction), bounded-cardinality Prometheus metrics including queue and DLQ depth (`GET /metrics`, disabled unless `METRICS_TOKEN` is set), and versioned liveness (`GET /health`) plus DB readiness (`GET /ready`).
- **Optional AI drift suggestions**: OpenAI-compatible adapter (`AI_API_URL`, `AI_API_KEY`, `AI_MODEL`) that sends only masked payloads and sandbox-verifies every proposal before saving it as `proposed`.
- **Optional Telegram alerts & inline approval**: Masked drift notifications with fail-closed callback verification (`X-Telegram-Bot-Api-Secret-Token` + `chat_id` check + idempotent state transition).
- **Password security**: 8–256 character passwords checked against a versioned local common-password denylist, current-password verification for password changes, current-browser session rotation, and revocation of other sessions after a password change.
- **Optional Turnstile & Brevo password reset**: Confirm-password validation on Sign Up and Reset Password, optional Cloudflare Turnstile bot protection on authentication endpoints, and optional Brevo 6-digit email password reset codes (hashed at rest, 10 min TTL, single-use, anti-enumeration).
- **SSRF & privacy controls**: HTTPS-only destination policy by default, private/loopback/link-local/metadata IP blocking (IPv4 & IPv6), DNS pinning against rebinding, blocked `3xx` redirects, a hard total delivery deadline, AES-256-GCM secret encryption, `scrypt` password hashing, production `__Host-` session cookies and one-year HSTS, PII masking, retention purging, and account erasure that scrubs destinations, schemas, rules, and payloads while keeping pseudonymized `audit_logs`.
- **Public demo limits**: Up to 20 endpoints per account, bounded request rates, and automatic cleanup of expired events and sessions.
- **Endpoint-level privacy controls**: Configure custom JSON Pointer `maskPaths` when creating or editing an endpoint, including wildcard segments such as `/users/*/nationalId`.
- **Responsive React 19 PWA dashboard**: Mobile bottom navigation and desktop sidebar layout with endpoint drift controls, searchable cursor-paged Events, batch replay preview, Rules, Privacy controls, and appearance settings. Optional Liquid Glass UI effects are enabled by default and can be switched off for solid, lower-cost rendering.

## Tech Stack

- **API**: TypeScript, Hono v5, `@hono/node-server`
- **Database**: PostgreSQL (tested with PostgreSQL 18 and Neon serverless Postgres with pooled/direct URLs)
- **Schema & Transforms**: Ajv 2020-12, JSONata inside a bounded pool of isolated Node `worker_threads`
- **Frontend**: React 19, Vite, Tailwind CSS v4, Liquid Glass UI, Progressive Web App (`manifest.webmanifest` + shell-only service worker)
- **Package Manager**: `pnpm`

## Quick Start

```bash
pnpm install
cp .env.example .env.local
```

Set `DATABASE_URL` and `DATABASE_URL_UNPOOLED` in `.env.local` if using PostgreSQL (leave `DATABASE_URL` empty to run in local in-memory development mode).

Run database migrations (uses `DATABASE_URL_UNPOOLED` when present):

```bash
pnpm run db:migrate
```

Build the web dashboard and start the server:

```bash
pnpm run build:web
pnpm start
```

Open `http://127.0.0.1:3000`.

### Generate a master key

Secrets are encrypted at rest with AES-256-GCM using `DRIFTHEAL_MASTER_KEY` (required when `NODE_ENV=production`):

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

## CLI

The separate `packages/cli` package contains the Node.js 26+ `driftheal` command. It supports remote endpoint, event, rule, and schema operations in English, German, Brazilian Portuguese, Japanese, French, and Spanish. Create a scoped API token in **Settings → API tokens**, then sign in with `driftheal auth login`. CLI details and supported commands are in [packages/cli/README.md](packages/cli/README.md).

## Verification

```bash
pnpm run typecheck
pnpm run lint
pnpm test
pnpm run test:load
pnpm run build:web
```

The live PostgreSQL integration test (`src/store/postgres.live.test.ts`) runs automatically when `DATABASE_URL` is set (and fails instead of skipping when `REQUIRE_LIVE_PG=1`, as configured in CI with a PostgreSQL 18 service container). See [Load & Stress Testing](docs/load-testing.md) for local benchmarking.

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `NODE_ENV` | Production | Set to `production` to enforce secure cookies and master key |
| `PORT` | No | HTTP listen port (default `3000`; `render.yaml` sets `10000`) |
| `DRIFTHEAL_MASTER_KEY` | Production | 32-byte key (64 hex chars or base64) for AES-256-GCM secret and payload encryption |
| `DRIFTHEAL_PREVIOUS_MASTER_KEYS` | Optional | Comma-separated previous 32-byte master keys (hex or base64) for zero-downtime payload key rotation |
| `DATABASE_URL` | No | PostgreSQL pooled URL (`sslmode=verify-full` recommended). Omit for in-memory dev mode |
| `DATABASE_URL_UNPOOLED` | Migrations | Direct (non-pooled) PostgreSQL URL used by `pnpm run db:migrate` and `pnpm run db:encrypt-payloads` |
| `WORKER_LEASE_MS` | No | Delivery worker lease duration (default `60000` ms) |
| `WORKER_IDLE_RECOVERY_INTERVAL_MS` | No | Optional idle recovery sweep; `0` leaves the worker asleep when the queue is empty |
| `JSONATA_WORKER_POOL_SIZE` | No | JSONata worker count (`1`–`4`, default `2`), with a `32 MB` old-generation memory cap per worker and up to `32` queued transforms |
| `LOG_LEVEL`, `LOG_FORMAT` | No | Structured log level (`DEBUG`/`INFO`/`WARN`/`ERROR`) and format (`json`/`text`) |
| `METRICS_TOKEN` | Optional | Bearer token enabling `GET /metrics` (returns `404` when unset) |
| `TRUST_PROXY` | Behind proxy | Set to `1` when behind a trusted reverse proxy setting `X-Forwarded-For`. Direct Node connections use the socket IP for rate limits when this is `0` |
| `ALLOW_HTTP_TARGETS` | No | Set to `1` only in local dev to allow non-private `http://` targets |
| `AI_API_URL`, `AI_API_KEY`, `AI_MODEL` | Optional | Enables OpenAI-compatible AI rule proposals on masked diffs |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_ID`, `PUBLIC_BASE_URL` | Optional | Enables Telegram drift alerts and inline Approve/Reject callbacks. `TELEGRAM_OWNER_ID` is required when the other Telegram values are set and must match the account UUID receiving alerts |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Optional | Enables Cloudflare Turnstile bot protection on Sign Up, Sign In, and Forgot Password (leave empty to skip in local dev) |
| `BREVO_API_KEY`, `BREVO_TEMPLATE_ID`, `MAIL_FROM_EMAIL`, `MAIL_FROM_NAME` | Optional | Enables Brevo HTTP API 6-digit password reset emails (`BREVO_TEMPLATE_ID` defaults to `1` in `.env.example` / `render.yaml`). When configured, Brevo's managed template is sent instead of the built-in HTML/text email. The ready-to-paste HTML for the configured template is [`docs/brevo-password-reset-template.html`](docs/brevo-password-reset-template.html); update and activate the Brevo template separately. |
| `MAINTENANCE_MODE` | Production | Production defaults to maintenance mode unless this is explicitly set to `0`. Set it to `1` to show the 503 maintenance page without starting the database or worker |

## Deployment (Render + Neon)

1. Provision a PostgreSQL database (for example on [Neon](https://neon.com)) and run `pnpm run db:migrate` against its direct connection string.
2. If upgrading from v0.1.0 with existing plaintext payload rows, run `pnpm run db:encrypt-payloads -- --dry-run`, then `pnpm run db:encrypt-payloads`, and confirm with `pnpm run db:encrypt-payloads -- --verify-only`.
3. Deploy with the included [`render.yaml`](render.yaml) Blueprint (`runtime: docker`, `plan: free`, `healthCheckPath: /health`).
4. Provide `DATABASE_URL` (pooled) and `DRIFTHEAL_MASTER_KEY` in the Render dashboard (plus optional `METRICS_TOKEN` / `DRIFTHEAL_PREVIOUS_MASTER_KEYS`).
5. Docker runs the idempotent SQL migrations before starting the API; `GET /health` reports the deployed version.
6. Optionally configure an external uptime ping (e.g. `cron-job.org`) against `GET /health` every 10 minutes. `/health` does not query the database (`GET /ready` performs the DB readiness check).

## Docker

```bash
docker build -t driftheal-proxy .
docker run --rm -p 3000:3000 --env-file .env.local -e NODE_ENV=production -e MAINTENANCE_MODE=0 driftheal-proxy
```

Before running the container, copy `.env.example` to `.env.local` and set `DATABASE_URL` (and preferably `DATABASE_URL_UNPOOLED` for migrations) plus a generated `DRIFTHEAL_MASTER_KEY`. The Docker image runs migrations at startup; an empty database URL makes the container exit. Production mode also defaults to the maintenance page unless `MAINTENANCE_MODE=0` is set.

## Documentation

- [Architecture & Security Boundaries](docs/architecture.md)
- [Provider Verification Guide](docs/providers-guide.md)
- [Load & Stress Testing](docs/load-testing.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md)

## Repository Layout

```text
db/                      PostgreSQL schema migrations (001_init.sql, 002_password_reset.sql)
docs/                    Architecture and provider guides
src/ai/                  Optional AI drift rule suggester (masked input)
src/auth/                Optional Cloudflare Turnstile server-side verification
src/crypto/              AES-256-GCM secret encryption & scrypt password hashing
src/db/                  Migration runner (applies all db/*.sql in sorted order)
src/delivery/            SSRF-safe HTTP client, retry/DLQ/replay worker
src/middleware/          Privacy-aware in-memory rate limiter
src/notify/              Optional Telegram alerts/callbacks & Brevo email sender
src/schema/              Ajv 2020-12 Golden Schema inference & drift detection
src/store/               Store contract, MemoryStore, PostgresStore
src/transform/           Bounded worker_threads JSONata pool and sandbox runner
src/webhook/             Provider verification, PII masking, raw-byte ingestion
web/                     Mobile-first & desktop-responsive React 19 PWA
```

## License

Licensed under the [Apache License 2.0](LICENSE).
