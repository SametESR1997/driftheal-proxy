# Architecture and Security Boundaries

This document describes the code in v0.7.4. It does not describe roadmap items as implemented features. Future workspace, role, backup/restore, and config-as-code work remains outside this release.

## System overview

```mermaid
flowchart LR
  Provider[Webhook provider] -->|HTTPS + signature| API[Hono API]
  User[Browser / CLI] -->|HTTPS + cookie or scoped API token| API
  CLI[CLI on user machine] <-->|WSS, tunnels:open| API
  API --> Store[(PostgreSQL)]
  API --> Worker[Lease-based delivery worker]
  Worker -->|validated HTTPS| Destination[Public webhook target]
  Worker <-->|WSS event/response| CLI
  CLI -->|loopback only| Local[User's local handler]
  Worker --> Transform[Bounded JSONata worker pool]
```

The browser dashboard is a React 19 PWA built by Vite. The API and delivery worker run in one Node.js 26 process with Hono and `@hono/node-server`. PostgreSQL is the durable store. The optional CLI connects to the public DriftHeal instance selected by its operator; the instance itself is the WSS relay for that owner's local service.

## Request and event flow

1. A provider sends a webhook to `/w/:endpointId` over HTTPS. Endpoint-specific provider authentication is checked against the exact raw request bytes before parsing. Bodies are capped at 1 MiB.
2. The service validates JSON, applies the endpoint's approved Draft 2020-12 Golden Schema, masks configured fields for views, and stores the encrypted raw payload and event metadata before returning `202 Accepted`.
3. A PostgreSQL worker claims due events using a lease, `FOR UPDATE SKIP LOCKED`, and a fencing generation. It validates or transforms the payload, records an attempt, and either completes delivery, schedules a retry, or moves the event to the dead-letter queue.
4. Standard HTTP targets use the SSRF-safe HTTP client. A CLI tunnel target sends the event through the authenticated WSS connection to the CLI process that opened that endpoint's tunnel. The CLI posts it to the operator-selected loopback target and returns the local status to the worker.
5. Delivery is at-least-once. A crash after the downstream service accepts an event but before DriftHeal commits success can cause a retry. Consumers should deduplicate using `x-driftheal-event-id` and the provider idempotency key.

Schema drift is held by default. Safe Mode allows an operator to review and approve a sandbox-tested rule. Auto Heal is limited to deterministic, unambiguous field renames that preserve data and pass the Golden Schema. AI suggestions are optional, receive masked samples only, and remain proposals until approved.

## API and authentication

The same-origin API is under `/api`. Main route families are:

| Area | Routes and behavior |
| --- | --- |
| Account | Registration, password login, TOTP verification, logout, current user, password reset/change, locale setting |
| MFA/session | TOTP setup/enable, recovery-code rotation, session listing/revocation |
| API tokens | Create, list, revoke scoped `dhp_` tokens |
| Endpoints | List/read/create/update/delete; infer Golden Schema |
| Events | Filter/search/list/detail/attempts; single and batch replay |
| Rules | List, test, approve, reject, revoke approved rules |
| Webhooks | `/w/:endpointId` provider ingress and `/webhooks/telegram` callbacks |
| Health/ops | `/health`, `/ready`, optional authenticated `/metrics` |

Production accounts require TOTP enrollment before accessing protected application routes. Password reset does not remove an enrolled factor. The reset email is English. Session cookies are opaque, `HttpOnly`, and stored server-side as SHA-256 digests. Session max age is 7 days absolute with 60 minutes of inactivity; at most ten sessions are kept per user. API tokens are opaque, scope-checked on each request, expire within 365 days, and are revocable.

The product UI and Telegram drift messages support `en`, `de`, `pt-BR`, `ja`, `fr`, and `es`. Documentation, logs, JSON keys, API error codes, and password-reset emails remain English/stable.

## CLI and tunnel boundaries

The repository contains a private server/web app and a separately buildable `packages/cli` package named `driftheal-cli`. The CLI supports account token login/logout/whoami, endpoints, events, rules (including revocation of approved rules), schema inference/validation, and tunnel open.

A tunnel requires a token with `tunnels:open` and a WSS connection to the user's own public DriftHeal service. The public API never opens a direct connection to a private network destination. The CLI only accepts an explicitly supplied loopback host (`localhost`, `127.0.0.1`, or `::1`) and does not accept a target URL from an event payload. Tunnel messages are bounded, authenticated, tied to the endpoint owner, and use the normal durable queue, lease, retry, and attempt log.

## Data model and migrations

Migrations are ordered and idempotent. Docker runs them before starting the API; CI applies them twice against PostgreSQL 18.

| Migration | Current responsibility |
| --- | --- |
| `001_init.sql` | Users, sessions, endpoints, healing rules, webhook events, delivery attempts, audit logs, initial constraints/indexes |
| `002_password_reset.sql` | Single-use password-reset records and attempt bounds |
| `003_worker_lease.sql` | Delivery lease owner/expiry and queue indexes |
| `004_payload_encryption.sql` | Encrypted raw/transformed payload columns and phased legacy compatibility |
| `005_auto_heal.sql` | Rule source and per-event healing decision metadata |
| `006_mask_rules.sql` | Endpoint JSON Pointer mask paths |
| `007_v040.sql` | Fail-open/drift policy, Standard Webhooks constraints, fencing generation, audit metadata/cursors |
| `008_validate_v040_provider.sql` | Validates provider/auth-type constraints after the expand migration |
| `009_user_locale.sql` | User locale preference |
| `010_api_tokens.sql` | Scoped token digests, expiry, last use, and revocation |
| `011_totp_sessions.sql` | Encrypted TOTP state, single-use recovery codes, session IDs/device labels/last-seen |
| `012_cli_tunnels.sql` | HTTP vs CLI tunnel target kind and tunnel index |
| `013_revoked_healing_rules.sql` | Allows the owner to revoke an approved healing rule |
| `014_legal_acceptance.sql` | Records `legal_accepted_at` and `legal_version` on user accounts (cleared on erasure) |
| `015_tighten_constraints.sql` | Aligns `max_body_bytes` (1024..1048576) and removes unused `valid`/`healed` event statuses |
| `016_indexes_and_retention.sql` | DLQ/expiry/erased/reset/audit indexes and drops redundant `webhook_events_due_idx` |
| `017_rule_backfill_index.sql` | Partial index supporting `requeueDriftedEventsForRule` on `drift_detected` rows; drops redundant `webhook_events_queue_idx` |

The application data model is currently single-owner per account. The workspace, membership, role, environment, and config-as-code model is a v1.0 roadmap item and is not part of v0.7.4.

## Resource and failure model

- PostgreSQL owns durable queue state; transient worker ownership uses expiring leases and fencing generations.
- Worker event failures are isolated per event. Endpoint groups are bounded to four concurrent destinations by default, with ordered single-event processing within each endpoint. Expired leases are recovered at startup and on an optional idle interval. Event decryption failures are dead-lettered independently so one corrupt payload cannot stall the claimed batch.
- Database pool limits, worker counts, body limits, timeouts, queue depth, and response caps constrain normal resource use. See [Security Controls](security/security-controls.md) for current numeric defaults and limits.
- A request error is handled by Hono's request-level error handler and logged with a request ID and sanitized code. Process-level crash recovery depends on Node.js and the deployment supervisor; a complete last-resort process handler is not claimed in the ASVS matrix.
- Rate limits are local to a process. If multiple app instances are deployed, rate-limit state is not shared.

## Security and privacy boundaries

- Provider signatures are checked before JSON parsing. Incoming provider credentials are never forwarded.
- SSRF filtering and DNS pinning apply to outbound webhook delivery. Redirects are disabled.
- Payload, endpoint-secret, and TOTP-seed encryption uses AES-256-GCM with versioned `v2:` envelopes and context-bound AAD (`endpoint:<id>|owner:<ownerId>|auth_config|target_secret` and `user:<id>|owner:<ownerId>|totp_active|totp_pending`); the CLI supports independent `--migrate-secrets-v2`, `--rotate`, and `--verify-only` checks.
- Event views, logs, Telegram messages, and optional AI prompts use masked data. Raw payloads and credentials are not intentionally logged.
- Static serving is limited to files beneath the built public root and to an extension allowlist. Missing asset paths, hidden paths, and API/webhook/tunnel paths never return the PWA index.
- Production browser security headers, CSP reporting, same-origin response policy, and no-store API responses are covered by `src/app.test.ts` and `src/web/static.test.ts`.
- The PWA service worker caches only the application shell; it excludes API, webhook, and tunnel traffic.

## Build and test commands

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

See [README](../README.md) for setup and configuration, [Operations Runbook](operations.md) for day-two operation, [Key Rotation](security/key-rotation.md) for secret migration and rotation, [Provider Guide](providers-guide.md) for provider walkthroughs, and the [ASVS matrix](security/asvs-5.0.0-matrix.md) for requirement-level evidence and limitations.
