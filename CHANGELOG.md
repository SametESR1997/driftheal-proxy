# Changelog

All notable changes to DriftHeal Proxy are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
