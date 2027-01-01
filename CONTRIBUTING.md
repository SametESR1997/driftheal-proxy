# Contributing to DriftHeal Proxy

DriftHeal handles authenticated webhooks, account credentials, encrypted secrets, and customer event data. Keep changes focused, include evidence, and preserve the trust boundaries documented in [Architecture](docs/architecture.md).

## Development setup

- Node.js 26 or newer
- pnpm 12
- PostgreSQL 18 for persistent or live integration tests; in-memory development is available without a database

```bash
pnpm install --frozen-lockfile
cp .env.example .env.local
pnpm run dev:api
```

For PostgreSQL, configure `DATABASE_URL` and optionally a direct `DATABASE_URL_UNPOOLED`, then run `pnpm run db:migrate`.

## Verification

Run the checks relevant to the change. Security-sensitive changes should run the full CI commands:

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

CI applies PostgreSQL migrations twice and requires live PostgreSQL integration tests against its PostgreSQL 18 service.

## Language and documentation

Code, comments, logs, README files, and project documentation are written in English. User-facing web interface and Telegram notification text must be added to all supported product locales: `en`, `de`, `pt-BR`, `ja`, `fr`, and `es`. Translate by message context, keep placeholders identical, and update `src/i18n/glossary.json` when a technical term needs a shared translation. Do not use external translation services or packages. Password reset email copy remains English.

## Security guidelines

- Verify signatures on raw bytes before parsing.
- Keep source auth headers and secrets out of logs, event views, and outbound delivery.
- Use AES-256-GCM for stored secrets/payloads and preserve key rotation behavior.
- Preserve SSRF checks, DNS pinning, redirect rejection, and HTTPS defaults.
- Keep JSONata execution bounded and schema-validated; do not treat worker threads as an OS sandbox.
- Enforce owner scopes in both route and store operations.
- Add tests for security decisions, negative paths, concurrency, limits, and secret redaction.
- Update the ASVS implementation/test evidence when a change affects a listed control. Never label a control `Pass` without test or review evidence.

## Pull requests

1. Branch from `main`; do not push directly to protected `main`.
2. Include tests and update English documentation when behavior, setup, parameters, or security boundaries change.
3. Summarize user impact, security impact, migrations, and commands run.
4. Use a concise Conventional Commit subject where practical.

## Vulnerability reports

Report security issues privately using the process in [SECURITY.md](SECURITY.md). Do not include secrets or customer payloads in public issues.
