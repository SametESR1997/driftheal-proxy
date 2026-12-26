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
