# Security Controls and Operational Boundaries

This document records the product's security behavior and the evidence scope used by the ASVS 5.0.0 matrix. It describes the current implementation on the v0.7.0 pull request branch. Deployment-provider settings that cannot be established from this repository are called out explicitly.

## Authentication and Passwords

- Accounts use an email address and a password. The server accepts 8 to 256 characters without trimming, case folding, or character-composition rules. Password fields use `type=password`; browser paste and password managers remain enabled.
- Passwords are checked locally against the pinned SecLists xato-net top-100,000 breach-derived corpus. The application embeds the first 5,000 unique entries from that source which meet the 8 to 256 character password policy, plus a local common-password and DriftHeal context-word set. The submitted password is never sent to a password-check service. This corpus originates from the public Mark Burnett dataset collected through 2015 and will not contain every newer breach. Source revision and digest are in `src/auth/breached-passwords.ts`; the upstream MIT notice is in `licenses/SECLists-MIT.txt`.
- Passwords are stored as salted scrypt hashes. No periodic password rotation is required. Users can change a password after entering the current password; reset codes do not remove an enrolled MFA factor.
- Authentication pathways are password login, password plus TOTP/recovery code after MFA enrollment, email password reset, and scoped opaque `dhp_` API tokens for the CLI. Websocket tunnels require a token with `tunnels:open` scope. There is no OAuth, OIDC, SAML, SMS, or passwordless login pathway.
- TOTP seeds are 160-bit CSPRNG values encrypted at rest. Codes use the RFC 6238 SHA-1 six-digit format and are accepted only in the current 30-second counter. A counter is consumed atomically, so the same TOTP cannot authenticate twice.
- MFA enrollment produces ten single-use recovery codes, each containing 130 bits from a CSPRNG. Only SHA-256 digests are stored. Enabling MFA and rotating recovery codes require the current password; rotation also requires a current TOTP code. Enabling MFA and recovery-code rotation revoke all other sessions.
- Password reset codes are six-digit, bound to one user and one active reset request, valid for 10 minutes, consumed once, and capped at five verification attempts. Their stored digest is HMAC-SHA-256 under `DRIFTHEAL_MASTER_KEY`, which prevents a database-only offline search of the six-digit space. Email delivery remains English.
- The server requires TOTP enrollment before an account can use the application. Losing both the authenticator and all recovery codes has no support-driven MFA bypass or factor-reset path; the account remains protected rather than silently downgrading to password-only access.

## Session Policy

- Session cookies are opaque 256-bit CSPRNG tokens. The database stores SHA-256 token digests, not raw cookie values. Production uses `__Host-dh_session` with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and no `Domain` attribute.
- Sessions expire after 60 minutes of inactivity or 7 days after creation, whichever comes first. At most 10 active sessions exist per account. Creating an eleventh session atomically removes the oldest active session. The user can view sessions and revoke one or all other sessions after entering the current password and MFA factor.
- Login and logout replace or invalidate server-side session records. Password changes, password resets, MFA enrollment, recovery-code rotation, and account erasure invalidate affected sessions. There is no administrator role or administrator session-management console.
- Authentication, MFA, password-reset, webhook, replay, and Telegram limits are currently process-local. Keys are hashed in memory and bounded; a multi-instance deployment must use a shared limiter before claiming cluster-wide enforcement. The current Render configuration describes one web service, but repository configuration cannot prove the active instance count or runtime settings.

## Input, Authorization, and Availability Controls

- API JSON bodies are limited to 1 MiB. Authenticated management data is owner-scoped in the service/store layer; SQL statements use parameters. Endpoint provider, auth mode, header names, URL scheme, body size, retention, and schema rules are checked server-side.
- Outbound webhook delivery validates URL schemes, resolves and pins public addresses, rejects private/loopback/link-local destinations, rejects redirects, applies timeouts, bounds response bodies, and does not forward provider authentication headers. The CLI tunnel does not accept a destination URL from a webhook payload. The CLI's local target resolution is explicit and limited to loopback addresses.
- A public outbound webhook destination is allowlisted by an authenticated owner when it is saved to that owner's endpoint record. Delivery reads the persisted endpoint target and never takes a destination from the webhook event body. Protocol and resolved-address restrictions still apply at delivery time.
- User-authored JSONata transforms have expression and payload size limits, forbidden function checks, a worker-thread pool capped at four workers, a queue capped at 32 jobs, output limits, and per-job timeouts. Worker threads provide process-level resource isolation within the Node process, not an operating-system security boundary.
- Webhook ingestion is durable and asynchronous. Worker claims use PostgreSQL row locks, `SKIP LOCKED`, conditional updates, lease ownership, and generation checks. Delivery is documented as at-least-once.
- Rate limits do not permanently lock an account. The default auth limit is 20 requests per minute per process-derived client IP; MFA verification and setup each allow 10 per 15 minutes per user; reset requests allow three per 15 minutes per client IP and each code allows five attempts. `Retry-After` is returned when a limit is exceeded.

## Cryptographic Inventory and Key Lifecycle

The source inventory is checked in CI by `pnpm run check:crypto`. It detects direct Node crypto imports and Web Crypto usage in product and test source files, then requires every discovered file to have a reviewed inventory entry.

| Use | Primitive | Data and boundary |
| --- | --- | --- |
| Stored endpoint secrets, TOTP seeds, and webhook payloads | AES-256-GCM, 256-bit key, random 96-bit IV, 128-bit tag | Master key from `DRIFTHEAL_MASTER_KEY`; payload AAD binds event, owner, and payload type |
| Account passwords | Node.js scrypt with a random 128-bit salt | Password hash only; raw passwords are not persisted |
| Session and API token lookup | SHA-256 digest | Opaque CSPRNG token; raw token is returned only at issuance |
| MFA recovery-code lookup | SHA-256 digest | Each code has 130 bits of entropy before hashing |
| Password reset-code lookup | HMAC-SHA-256 | Keyed by the master key; six-digit code is not logged or persisted in plaintext |
| Login log pseudonyms and event schema/payload digests | HMAC-SHA-256 or SHA-256 | No plaintext credential is written to the log record |
| Provider signature checks | HMAC-SHA-256 and Ed25519 where required by the provider protocol | Exact webhook bytes are verified before parsing |
| TOTP | HMAC-SHA-1, RFC 6238 | Used only for authenticator compatibility, with a 30-second step |
| Random tokens, salts, secrets, IVs, and identifiers | Node.js `randomBytes` / `randomInt` | Operating-system-backed CSPRNG |

`DRIFTHEAL_MASTER_KEY` is a 32-byte deployment secret, never a source or build artifact. `DRIFTHEAL_PREVIOUS_MASTER_KEYS` supports read access during secret-key rotation. New ciphertext uses the active AES-GCM key and a versioned envelope. Rotation procedure: provision a new 32-byte key, place the former key in the previous-key list, deploy, run the payload re-encryption job, verify remaining old-key fingerprints are zero, then remove the previous key. The application does not implement custom public-key exchange; transport key exchange belongs to Node.js and the managed TLS edge. A post-quantum transport migration is a provider/runtime change and must be reevaluated when supported standards are approved.

## Communications, Data Protection, and Logging

| Direction | Connection and purpose |
| --- | --- |
| Browser and CLI to DriftHeal | Public HTTPS for the PWA/API; WSS for CLI tunnel sessions. Management API is same-origin. |
| DriftHeal to PostgreSQL | PostgreSQL TLS with certificate verification (`sslmode=verify-full` normalization). Runtime and migration credentials are supplied through deployment environment variables. |
| DriftHeal to a webhook destination | HTTPS by default, with validated public destinations and redirect rejection. A local tunnel uses WSS to the user's public DriftHeal server; the CLI forwards work only to an explicitly configured loopback destination. |
| Optional integrations | Cloudflare Turnstile, Brevo password-reset email, Telegram, and an OpenAI-compatible rule suggestion endpoint. Each is disabled unless configured. Calls use HTTPS. Email copy remains English. |
| Logs | Structured JSON to process stdout, collected by the hosting provider. Application code does not write an independent log archive or configure an external log drain. |

The application handles account email/name, password hashes, sessions, API-token digests and prefixes, MFA seeds and recovery-code digests, endpoint URLs/auth secrets, webhook payloads/headers, and audit metadata. Credentials, raw webhook payloads, TOTP seeds, and recovery codes are never written to application logs. Persisted webhook payloads use AES-256-GCM; event views are masked; sensitive API responses set `Cache-Control: no-store`. Browser local storage contains display preferences only; the session token is held in an HttpOnly cookie.

Render's logging page documents provider-side service logs and plan-dependent retention. The repository config selects the Free plan; its dashboard logs are not an application-managed immutable archive. No external log-stream destination or alerting sink is configured here, so centralized separation, retention beyond provider defaults, tamper resistance, and incident alert delivery require deployment-level evidence. See [Render logging](https://render.com/docs/logging) and [Render log streams](https://render.com/docs/log-streams).

## Dependencies and Remediation

- Direct and transitive package versions and integrity metadata are pinned in `pnpm-lock.yaml`. `.npmrc` pins package resolution to `https://registry.npmjs.org/`, and CI installs with `pnpm install --frozen-lockfile`. Dependabot and CodeQL are enabled by repository configuration.
- Dependency vulnerability remediation targets are: actively exploited issues within 24 hours; Critical within 7 days; High within 30 days; Medium within 90 days; and Low within 180 days. Review the alerts weekly, apply security updates as soon as compatible releases are available, record an owner and due date for exceptions, and do not release past a due date without a documented risk acceptance.
- Resource-demanding components are JSONata evaluation, webhook delivery, event replay, and the WSS tunnel. They are bounded by the limits above and the queue/lease model documented in `architecture.md`.
- Risky components are the JSONata parser/evaluator (`jsonata`), WebSocket protocol implementation (`ws`), HTTP server/framework (`@hono/node-server`, `hono`), PostgreSQL driver (`pg`), and provider SDKs/integration clients (`stripe`, optional HTTP clients). Their input boundaries are expression limits and worker encapsulation, protocol authentication/origin checks, validated parameters, TLS, and provider-specific signature verification.
- Dangerous functionality is user-authored JSONata evaluation, outbound HTTP delivery to user-configured targets, API-token issuance, password/MFA recovery, and CLI loopback forwarding. No component evaluates JavaScript `eval` or shells out to an operating-system command at runtime. JSONata workers are not an OS sandbox; the container remains the process security boundary.
- Changes to these components require a lockfile diff, CI, and review of the associated limits/tests. Dependabot runs weekly. The lockfile is the maintained dependency inventory; a separate production SBOM publication workflow is not configured in this repository.
