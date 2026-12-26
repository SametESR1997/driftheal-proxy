# Contributing to DriftHeal Proxy

Thank you for contributing to DriftHeal Proxy. Because this project handles authenticated webhooks, encrypted secrets, and customer data, please keep changes focused, tested, and security-conscious.

## Development Setup

- **Node.js**: 26 or newer (CI and Docker run Node 26)
- **Package manager**: `pnpm` v12 (do not commit `package-lock.json` or use `npm` for dependencies)
- **Database**: Optional for local development. Leave `DATABASE_URL` empty to use the in-memory store, or configure PostgreSQL and run `pnpm run db:migrate`.

```bash
pnpm install --frozen-lockfile
cp .env.example .env.local
```

Start development:

```bash
pnpm run dev:api
pnpm run build:web
```

## Verification Checklist

Run the full verification suite before opening a pull request:

```bash
pnpm run typecheck
pnpm run lint
pnpm test
pnpm run build:web
```

The live PostgreSQL test (`src/store/postgres.live.test.ts`) runs automatically when `DATABASE_URL` is set and is skipped otherwise.

## Coding & Security Guidelines

- Keep all code, comments, UI text, docs, and commit messages in clear technical English.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`).
- Never commit secrets, `.env.local`, `.neon`, API keys, signing secrets, or unmasked customer webhook payloads.
- Preserve core security invariants:
  - Verify provider signatures/secrets on exact raw HTTP bytes before parsing JSON.
  - Strip source authentication headers from stored metadata and outbound forwards.
  - Encrypt secrets at rest with AES-256-GCM and never return plaintext secrets from API endpoints.
  - Enforce SSRF protections (HTTPS default, private/metadata IP blocking, DNS pinning, redirect blocking).
  - Run untrusted JSONata expressions only inside the isolated `worker_threads` sandbox and re-validate against the Golden Schema.
  - Mask PII before logs, UI previews, alerts, or optional AI rule-suggestion calls.

## Pull Request Process

1. Fork the repository or create a feature branch from `main`.
2. Add or update unit/integration tests for your changes.
3. Run the verification checklist above.
4. Open a pull request describing the change, motivation, and test results.

## Reporting Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) and report privately via GitHub Security Advisories.
