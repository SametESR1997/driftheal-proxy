# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in DriftHeal Proxy, please do **not** open a public issue or post secrets/payloads in public channels.

Use GitHub's **Security Advisories** feature on this repository (**Security → Advisories → Report a vulnerability**) to share reproduction steps privately.

## Core Security Invariants

- Provider signatures and shared secrets are always verified against exact raw HTTP bytes before JSON parsing.
- Source authentication headers are never stored in `safe_headers` or forwarded to destination targets.
- Endpoint verification secrets and target secrets are encrypted at rest with AES-256-GCM and never returned by API responses.
- Outbound deliveries enforce HTTPS by default, block private/loopback/metadata IP ranges, pin DNS resolution results, and reject HTTP redirects.
- JSONata rules run inside a memory- and time-limited Node.js `worker_threads` sandbox, and outputs are re-validated against the endpoint's Golden Schema before delivery.
- Sensitive payload fields are masked before logs, dashboard previews, alerts, or optional AI rule-suggestion requests.
- When Cloudflare Turnstile is configured, authentication endpoints (`/api/auth/register`, `/api/auth/login`, `/api/auth/forgot-password`) fail closed on missing, invalid, or unverifiable tokens, and the CSP scopes Cloudflare access to `https://challenges.cloudflare.com`.
- Password reset codes are 6-digit single-use tokens stored only as `sha256(userId:code)` hashes in `password_reset_codes` with a 10-minute TTL, a 5-attempt cap, constant-time comparison, anti-enumeration responses, full session revocation after reset, and deletion on account erasure. Email addresses, reset codes, and Brevo API keys are never logged.
- Passwords are limited to 8–256 characters and checked against a versioned local common-password denylist. Password changes require the current password, rotate the current browser's session, and revoke the user's other sessions. Production auth cookies use the `__Host-` prefix and production responses set one-year HSTS without preload.
- Successful and failed logins produce request-correlated structured logs with pseudonymous user references. Passwords, email addresses, reset codes, TOTP values, and session or API tokens are not logged.
- Webhook `raw_body` and `transformed_body` payloads are encrypted at rest with AES-256-GCM (`v2`), fresh 96-bit nonces, and AAD bound to `(eventId, ownerId, kind)`. Key rotation uses `DRIFTHEAL_PREVIOUS_MASTER_KEYS` and `pnpm run db:encrypt-payloads`.
- Delivery success requires a complete, error-free `2xx` response stream within the 16 KB cap (stream abort, error, premature close, redirect, or timeout never count as delivered). HTTPS alone does not prevent SSRF.
- Node.js `worker_threads` isolate memory/runtime for JSONata transforms, not as an OS-level security sandbox. AI-generated rules are never auto-approved, even when Auto Heal mode is enabled.
- `GET /metrics` is disabled (`404`) unless `METRICS_TOKEN` is configured and matched via constant-time Bearer token comparison.
- Delivery guarantees are **at-least-once** (never exactly-once); retries and replays reuse the same `x-driftheal-event-id`.
