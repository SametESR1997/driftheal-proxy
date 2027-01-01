# Security Policy

## Reporting a vulnerability

Do not post a vulnerability, customer payload, credential, or secret in a public issue. Use GitHub's **Security → Advisories → Report a vulnerability** flow for this repository so maintainers can investigate privately.

## Supported versions

The current application version is v0.7.2. Security fixes are developed against the current `main` branch and its supported release line.

## Security boundaries

- Provider signatures and shared secrets are checked against exact raw webhook bytes before JSON parsing.
- Source authorization and signature headers are not persisted in safe headers or forwarded to destinations.
- Endpoint secrets, TOTP seeds, and webhook payloads are encrypted at rest with AES-256-GCM. Raw session/API tokens and password-reset codes are not stored.
- Webhook delivery rejects private, loopback, link-local, and metadata destinations; pins DNS results; rejects redirects; and uses a bounded deadline and response size.
- JSONata runs in bounded worker threads and is revalidated against the approved schema. Worker threads are a resource boundary, not an OS sandbox.
- TOTP is required for interactive application access after setup. Recovery codes are single-use. Password reset does not disable MFA.
- API tokens are scoped, expire, and can be revoked. WSS tunnel destinations are operator-selected loopback URLs and cannot be supplied by webhook payloads.
- Sensitive API responses are `no-store`; event payloads are masked for UI/log/notification views; security logs omit credentials and raw request bodies.
- Delivery is at-least-once. A destination should deduplicate using the stable event ID.

The full operational boundaries and current gaps are recorded in [Security Controls](docs/security/security-controls.md) and the [ASVS 5.0.0 self-assessment](docs/security/asvs-5.0.0-matrix.md). The assessment is not an OWASP certification. Provider-owned TLS, host memory encryption, shared rate limiting, HSTS preload, and other explicitly identified deployment controls require separate evidence.
