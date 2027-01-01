<p align="center">
  <img src="web/public/logo.png" alt="DriftHeal Proxy logo" width="96" height="96" />
</p>

# DriftHeal Proxy

<p align="center">
  <a href="https://github.com/SametESR1997/driftheal-proxy/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SametESR1997/driftheal-proxy/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-34d399.svg" /></a>
  <img alt="Node.js 26+" src="https://img.shields.io/badge/Node.js-26%2B-38bdf8.svg" />
  <a href="https://driftheal-proxy.onrender.com"><img alt="Live demo" src="https://img.shields.io/badge/Demo-Render-0ea5e9.svg" /></a>
</p>

DriftHeal Proxy is a webhook reliability service. It verifies incoming provider signatures, stores authenticated events in PostgreSQL, compares JSON payloads with an approved schema, masks sensitive fields, and delivers events to configured destinations with retries and a dead-letter queue. When a payload changes, an operator can review the drift and approve a tested repair rule before replaying the event.

<p align="center">
  <a href="https://driftheal-proxy.onrender.com"><strong>Live demo</strong></a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/providers-guide.md">Provider guide</a> ·
  <a href="docs/security/security-controls.md">Security controls</a> ·
  <a href="docs/security/asvs-5.0.0-matrix.md">ASVS assessment</a>
</p>

## How it works

```text
Webhook provider
      │ HTTPS + provider signature/shared secret
      ▼
DriftHeal Proxy ── authenticate exact request bytes
      │             validate JSON and approved schema
      │             mask sensitive data for views/logs
      │             encrypt and persist the event
      ▼
PostgreSQL queue ── lease, retry, replay, dead-letter queue
      │
      ├── HTTPS delivery to a configured public destination
      └── WSS delivery through the owner's public DriftHeal server
                         │
                         ▼
                  CLI on owner's machine
                         │ loopback only
                         ▼
                  Local development service
```

The service uses at-least-once delivery. A destination should deduplicate using the stable `x-driftheal-event-id` and provider idempotency metadata. The WSS tunnel uses the customer's own public DriftHeal instance; there is no shared relay service.

## Features

- **Provider verification:** Custom, n8n, Make, Zapier, Shopify, Stripe, and Standard Webhooks. Standard Webhooks supports HMAC-SHA256 `v1` or Ed25519 `v2a`, selected per endpoint. Signatures are checked against raw bytes before JSON parsing.
- **Durable event processing:** PostgreSQL-backed ingestion, endpoint-scoped idempotency, worker leases with fencing generations, bounded retries, `Retry-After`, replay, and dead-letter handling.
- **Schema drift controls:** Draft 2020-12 JSON Schema inference and validation, reviewable drift summaries, Safe Mode, and narrowly constrained deterministic Auto Heal. AI suggestions are optional, masked, sandbox-tested, and never auto-approved.
- **Privacy and crypto:** AES-256-GCM encryption for webhook payloads and endpoint secrets, key rotation support, PII masking, configurable JSON Pointer masks, retention cleanup, and account erasure.
- **CLI and local tunnels:** The `driftheal` CLI manages endpoints, events, rules, and schemas. Its WSS tunnel forwards to an explicitly supplied loopback URL only.
- **Account security:** Passwords use scrypt and an offline common-password denylist. Interactive access requires TOTP enrollment; recovery codes are single-use. Sessions have idle and absolute expiry, a ten-session cap, and user-controlled revocation. API tokens are scoped, expiring, revocable, and shown only once.
- **Six-language product UI:** English, German, Brazilian Portuguese, Japanese, French, and Spanish are available in the web UI and Telegram drift notifications. README and other project documentation remain English. Password reset emails remain English.
- **Operational visibility:** Structured redacted logs, Prometheus metrics when `METRICS_TOKEN` is configured, `GET /health`, and database-backed `GET /ready`.
- **Optional integrations:** Cloudflare Turnstile, Brevo password-reset delivery, Telegram alerts and rule approval, and an OpenAI-compatible rule suggestion endpoint.

## Requirements

- Node.js 26 or newer
- pnpm 12
- PostgreSQL 18 for persistent local or production use

## Local setup

```bash
pnpm install --frozen-lockfile
cp .env.example .env.local
```

For an in-memory development instance, leave `DATABASE_URL` empty and run:

```bash
pnpm run dev:api
```

`dev:api` starts the API only and does not serve the web interface. For browser development, keep `pnpm run dev:api` running in one terminal and start the Vite UI in another:

```bash
pnpm run dev:web
```

Open `http://127.0.0.1:5173`; Vite proxies `/api` and `/w` to the API on port 3000 while preserving the browser Host header required by CSRF checks.

For PostgreSQL, set `DATABASE_URL` in `.env.local`. Use `DATABASE_URL_UNPOOLED` for direct DDL connections when the provider supplies a pooled URL. Apply migrations, build the PWA, then start the service:

```bash
pnpm run db:migrate
pnpm run build:web
pnpm start
```

Open `http://127.0.0.1:3000`. Local development uses an ephemeral master key unless `DRIFTHEAL_MASTER_KEY` is provided; encrypted development data will not survive a restart without a stable key.

Generate a 32-byte master key for production or persistent local development:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

> **Master key loss warning:** Losing `DRIFTHEAL_MASTER_KEY` (without keeping the matching key in a secure backup or `DRIFTHEAL_PREVIOUS_MASTER_KEYS`) makes all encrypted webhook payloads, endpoint signing/target secrets, and active or pending TOTP seeds permanently undecryptable, and invalidates HMAC-hashed password reset codes. Back up keys securely outside source control.

Production requires `NODE_ENV=production`, `DATABASE_URL`, and `DRIFTHEAL_MASTER_KEY`. Set `MAINTENANCE_MODE=0` to serve the application. Keep database and application secrets in the deployment secret store, not in source control. Docker runs the idempotent SQL migrations before the server starts.

## CLI

The separately packaged `packages/cli` directory builds the `driftheal` executable. Create a scoped API token from **Settings → API tokens**, then install the local package:

```bash
pnpm run build:cli
npm install --global ./packages/cli
```

Sign in interactively (the token input is not echoed):

```bash
driftheal auth login --api-url https://driftheal-proxy.onrender.com
driftheal endpoints list
driftheal events list --status dlq --json
```

The CLI supports English, German, Brazilian Portuguese, Japanese, French, and Spanish. `--json` keeps English field names stable; `--lang` selects a locale, `--no-color` disables terminal colors, and documented exit codes are stable. See the [CLI guide](packages/cli/README.md) for the full command list and tunnel options.

To forward to a local handler, first configure an endpoint for CLI tunnel delivery and issue a token with `tunnels:open`. Then run:

```bash
driftheal tunnel open <endpoint-id> --target http://127.0.0.1:8080/hooks
```

The local target accepts only loopback addresses. Incoming webhook data cannot choose or modify the target URL.

## Configuration

Copy `.env.example` and configure only the integrations you use.

| Variable | Purpose |
| --- | --- |
| `NODE_ENV`, `PORT`, `MAINTENANCE_MODE` | Runtime mode, listen port, and maintenance switch. Production defaults to maintenance unless set to `0`. |
| `DRIFTHEAL_MASTER_KEY`, `DRIFTHEAL_PREVIOUS_MASTER_KEYS` | Current 32-byte encryption key and optional comma-separated previous keys during rotation. |
| `DATABASE_URL`, `DATABASE_URL_UNPOOLED` | Runtime PostgreSQL URL and optional direct migration URL. Leave `DATABASE_URL` empty only for in-memory development. |
| `TRUST_PROXY`, `TRUSTED_PROXY_HOPS`, `TRUST_REAL_IP_HEADER` | Enable trusted reverse-proxy `X-Forwarded-For` parsing, set trusted hop count, and optionally opt in to `X-Real-IP` only when the proxy guarantees it overwrites that header. |
| `WORKER_LEASE_MS`, `WORKER_IDLE_RECOVERY_INTERVAL_MS`, `JSONATA_WORKER_POOL_SIZE` | Delivery lease, optional idle queue recovery, and bounded JSONata worker pool settings. |
| `METRICS_TOKEN` | Enables authenticated `GET /metrics`; unset means the route returns 404. |
| `ALLOW_HTTP_TARGETS` | Local development override for non-private HTTP webhook destinations. Production does not enable this override. |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Optional Cloudflare Turnstile protection on registration, login, and password reset. |
| `BREVO_API_KEY`, `BREVO_TEMPLATE_ID`, `MAIL_FROM_EMAIL`, `MAIL_FROM_NAME`, `MAIL_SUPPORT_EMAIL`, `PUBLIC_BASE_URL` | Optional English password-reset email delivery through Brevo. Leave `BREVO_TEMPLATE_ID` blank to use the built-in English email; set it only when the matching Brevo template exists. The support address and public URL are operator-configured, with no demo-site or maintainer-address fallback. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_ID`, `PUBLIC_BASE_URL` | Optional owner-bound Telegram drift alerts and approval callbacks. |
| `AI_API_URL`, `AI_API_KEY`, `AI_MODEL` | Optional OpenAI-compatible masked drift-suggestion service. |
| `LOG_LEVEL`, `LOG_FORMAT` | Structured log level and output format. |

The code and examples in `.env.example` are the source of truth for defaults. See the [security controls](docs/security/security-controls.md) for bounds, timeouts, and data handling.

## Verification

```bash
pnpm run check:i18n
pnpm run check:crypto
pnpm run check:asvs
pnpm run typecheck
pnpm run lint
pnpm test
pnpm run test:load
pnpm run build:web
pnpm run build:cli
```

CI uses Node.js 26, pnpm 12, and PostgreSQL 18. It applies migrations twice to verify idempotence and runs the live PostgreSQL integration suite. The ASVS files are a project self-assessment, not an OWASP certification; every L3 item includes status, implementation evidence, and a test or documented review, with gaps reported as `Partial`.

## Documentation

- [Architecture and security boundaries](docs/architecture.md)
- [OpenAPI specification](docs/openapi.json)
- [Provider setup and verification](docs/providers-guide.md)
- [Security controls and operational boundaries](docs/security/security-controls.md)
- [Browser security requirements](docs/security/browser-requirements.md)
- [Full ASVS 5.0.0 matrix](docs/security/asvs-5.0.0-matrix.md)
- [ASVS L3 self-assessment](docs/security/asvs-5.0.0-l3-self-assessment.csv)
- [Local load testing](docs/load-testing.md)
- [Security policy](SECURITY.md)
- [Terms of Service](TERMS.md)
- [Privacy Policy](PRIVACY.md)
- [Disclaimer](DISCLAIMER.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

DriftHeal Proxy is licensed under the [Apache License 2.0](LICENSE). The official OWASP ASVS CSV in `docs/security/` is reproduced under the terms stated in [its notice](docs/security/ASVS-NOTICE.md).
