# Security Controls and Operational Boundaries

This document describes DriftHeal Proxy v0.7.4 as implemented in this repository and identifies controls that depend on the hosting provider or operator. It is evidence for the project ASVS self-assessment, not a product certification.

## Authentication and account security

- Accounts use an email address (up to 254 characters) and an 8–256 character password. Passwords are not trimmed or case-folded and have no character-composition rule. A versioned local blocklist checks common and breach-derived passwords; submitted passwords are never sent to a password-checking service. Passwords are stored as salted Node.js scrypt hashes (`N=16384, r=8, p=1` by default to fit memory-constrained single-container hosts such as 512 MB free tiers; raising `N` increases per-login RAM usage substantially).
- Registration returns the same generic accepted response for new, existing, and concurrently-created email addresses and does not start a session. Users sign in after registration; login uses the same generic credential failure for an unknown account and a bad password.
- Login uses password plus TOTP after enrollment. TOTP seeds are 160-bit random values encrypted at rest. Codes use the RFC 6238 six-digit, 30-second format and the server's clock; the current, immediately previous, and immediately next time step (`±1`) are accepted to allow small clock drift, and the accepted counter is consumed atomically to reject reuse. Ten single-use recovery codes contain 130 bits of random material and are stored as SHA-256 lookup digests.
- Password reset is an account recovery path, not an interactive login factor. Six-digit reset codes are bound to one user, valid for ten minutes, limited to five guesses, consumed once, and stored as HMAC-SHA-256 under `DRIFTHEAL_MASTER_KEY`. Outgoing reset emails are throttled both per IP and per account (1 email per 5 minutes, uniform `200 ok` response). A successful reset does not disable MFA and revokes active sessions. Reset email content is English.
- Production session cookies use `__Host-dh_session`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and no `Domain`. Local HTTP uses the separate `dh_session_dev` name. Session tokens are opaque 256-bit random values; the database stores SHA-256 digests.
- Sessions expire after 60 minutes idle or seven days absolute. The service allows at most ten active sessions per user. Users can inspect and revoke sessions; sensitive session and MFA changes require password and MFA reauthentication. Login replaces the current browser's earlier session.
- API tokens start with `dhp_`, contain 32 random bytes, are stored only as SHA-256 digests, and are shown once at issuance. Default lifetime is 90 days and maximum is 365 days. Scopes include endpoint read/write, event read/replay, rule read/write, and tunnel open. `GET /api/auth/me` is intentionally accessible to any valid API token scope so CLI login/whoami can verify credentials. Revoked and expired tokens are checked against server-side state.
- Creating API tokens, sensitive MFA/session changes, and erasing an account require password and MFA step-up in addition to the active session; rate limiting runs before scrypt password verification to prevent CPU exhaustion. Approved healing rules can be explicitly revoked; rejected rules are not proposed again for the same schema and payload fingerprint.
- Authentication, MFA, password-reset (per IP and per account), privacy, webhook (including pre-auth IP limits before endpoint lookup via `WEBHOOK_PRE_AUTH_RATE_LIMIT_MAX` and auth-failure limits even when `TRUST_PROXY=0`), replay (both single and batch), schema inference / rule testing, and Telegram limits are process-local per instance and configurable via `AUTH_RATE_LIMIT_MAX`, `WEBHOOK_RATE_LIMIT_MAX`, `WEBHOOK_PRE_AUTH_RATE_LIMIT_MAX`, `WEBHOOK_AUTH_FAILURE_RATE_LIMIT_MAX`, and `REPLAY_EVENTS_RATE_LIMIT_MAX`. They are bounded in memory with LRU eviction and do not permanently lock accounts. In multi-instance deployments with `N` replicas, the effective aggregate limit can scale up to `N × configured limit`; shared rate-limit storage is required before claiming cluster-wide enforcement.
- `X-Real-IP` is ignored unless `TRUST_PROXY=1` and `TRUST_REAL_IP_HEADER=1` are explicitly enabled for a proxy guaranteed to overwrite that header.
- The application has no OAuth/OIDC/SAML, SMS, biometric, push, WebAuthn, or administrator login path. It is currently a single-owner account model; workspace roles are a future v1.0 plan.

## Request validation, authorization, and availability

- The API and webhook ingress enforce a global 1 MiB (`1048576` byte) body limit; endpoint `maxBodyBytes` accepts values between `1024` and `1048576` bytes only (higher values are rejected with `400`). User-supplied Golden Schemas are bounded to 64 KiB serialized size, nesting depth 32, and at most 32 `$ref` entries, and disallow `pattern`/`patternProperties` regex keywords. Custom mask paths accept simple slash-separated identifiers/wildcards (`[A-Za-z0-9_.-]+` or `*`) and do not support JSON Pointer `~0`/`~1` escaping. User IDs scope management, events, rules, tokens, and tunnel sessions. PostgreSQL statements use bound parameters; user-controlled provider, URL, header, schema, mask, and retention fields receive server-side validation.
- The app accepts only `GET`, `HEAD`, `POST`, `PATCH`, `DELETE`, and `OPTIONS`; other methods receive `405` with an `Allow` header. Unknown API, webhook, tunnel, and missing asset paths do not fall back to the PWA shell.
- Webhook destination URLs are stored in an owner-controlled endpoint record. Delivery validates schemes, resolves and pins public addresses, rejects private/loopback/link-local/metadata IPs and redirects, applies a five-second total deadline, bounds response bodies to 16 KiB, and strips source authorization headers.
- The CLI tunnel accepts a loopback URL explicitly supplied by the CLI operator. Webhook payloads cannot choose the target. The public server authenticates the tunnel with an API token that has `tunnels:open`; the connection is WSS and uses the existing event queue, lease, retry, and delivery-attempt flow.
- User-authored JSONata transforms have input/expression/output limits, AST-based forbidden-function checks (blocking `$eval`, `$function`, `$sift`, `$reduce`, `$map`, `$each`, `$single`, `$assert`, and `$error` even across comments or `~>` application syntax), a worker-thread pool of one to four workers, a queue of at most 32 jobs, and per-job timeouts passed into both the pool and JSONata evaluation options. Non-deterministic functions such as `$now()`, `$millis()`, and `$random()` remain available in JSONata; rule authors should verify replay determinism. Worker threads limit process-level resource use; they are not an OS sandbox.
- Webhook delivery is durable and asynchronous with at-least-once semantics. PostgreSQL row locks, `SKIP LOCKED`, conditional state updates, lease ownership, and fencing generations prevent stale workers from committing state.
- Events are processed with bounded concurrency across endpoints and serially within each endpoint. A payload that cannot be decrypted is isolated from its batch and moved to the dead-letter queue; queue list/detail reads apply the same isolation.

## Browser and API response protections

- The CSP denies framing, objects, and unapproved script origins; reports go to the bounded `/csp-report` endpoint. CSP reports are untrusted and only a normalized directive is logged. The app sends COOP `same-origin`, CORP `same-origin` except `/logo.png`, `nosniff`, `DENY` framing, and a no-referrer policy.
- Production HSTS is one year with `includeSubDomains`, without `preload`. The live demo hostname is under the hosting provider's domain and cannot be independently submitted to the preload list. See [browser requirements](browser-requirements.md).
- API responses use `Cache-Control: no-store`. Static files come only from the built public directory, only allowlisted extensions are served, and absent files return 404 instead of the SPA index.
- API responses do not include password hashes, raw session/API tokens, TOTP seeds after enrollment, recovery-code digests, webhook signing secrets, or decrypted target secrets. Sensitive values in event views, logs, notifications, and optional AI prompts are masked or omitted.

## Data handling and retention

The service processes account email/name, password hashes, session and API-token digests, MFA ciphertext/digests, endpoint configuration, webhook headers and payloads, delivery outcomes, and audit metadata. Raw webhook request bodies are AES-256-GCM encrypted at rest with a fresh 96-bit nonce and event/owner/type-bound AAD. Endpoint secrets and TOTP seeds use authenticated encryption. Event views are masked.

Endpoint retention is configurable and expired event payloads are automatically purged at startup and on a six-hour cleanup interval. Session rows are also purged after expiry. Account erasure scrubs endpoint configuration, schemas, rules, and event content while retaining pseudonymous audit entries. No user file-upload or document-processing feature exists.

## Cryptographic inventory and key lifecycle

The source inventory check (`pnpm run check:crypto`) enumerates direct Node crypto and Web Crypto use in product/test source, and CI requires a reviewed inventory entry for each discovered file.

| Use | Primitive | Stored or transmitted material |
| --- | --- | --- |
| Payload, endpoint secret, TOTP seed | AES-256-GCM, 256-bit key, random 96-bit nonce, 128-bit tag | Master key from `DRIFTHEAL_MASTER_KEY`; versioned envelope and authenticated associated data. Rotate keys well before NIST's ~2³² random-nonce GCM encryption ceiling per key |
| Password | Node.js scrypt with random 128-bit salt | Salted password hash only |
| Session/API-token lookup | SHA-256 digest | Raw random value shown/sent only as a credential |
| Recovery-code lookup | SHA-256 digest | Each code has 130 random bits before hashing |
| Password-reset lookup | HMAC-SHA-256 | Keyed by the application master key |
| Login pseudonym and event digests | HMAC-SHA-256 or SHA-256 | No plaintext credential in the log |
| Provider signatures | HMAC-SHA-256 or Ed25519 by provider protocol | Verification against raw webhook bytes |
| TOTP | HMAC-SHA-1, RFC 6238 | Compatibility use only, 30-second time step |
| Random secrets, salts, IDs, and nonces | Node.js `randomBytes` / `randomInt` | Operating-system-backed CSPRNG |

The current master key must be 32 bytes. New ciphertext uses the active key and versioned `v2:` AES-256-GCM envelopes with context-bound AAD (`endpoint:<id>|owner:<ownerId>|auth_config|target_secret` and `user:<id>|owner:<ownerId>|totp_active|totp_pending`). Legacy `v1:` secrets are accepted only via a metered fallback (`driftheal_secret_v1_fallback_total`) during migration. See [Key Rotation & Secret Migration](key-rotation.md) for the separate `--migrate-secrets-v2`, `--rotate`, and `--verify-only` procedures. Remove the previous key only after verification succeeds. Store provider API keys and database credentials in the deployment secret store. The application does not use an HSM or isolated key-management service today.

> **Irrecoverable key-loss warning:** Losing `DRIFTHEAL_MASTER_KEY` without a secure backup (or the matching key in `DRIFTHEAL_PREVIOUS_MASTER_KEYS`) renders all encrypted webhook payloads, endpoint auth/target secrets, and active or pending TOTP seeds permanently undecryptable, and invalidates existing HMAC-hashed password-reset codes. There is no built-in escrow or key-recovery mechanism; operators must store encrypted offline/vault backups before deploying production data.

Suggested operational rotation schedule: rotate the application master key annually and immediately after suspected exposure; rotate provider API keys and database credentials annually and after suspected exposure; rotate endpoint signing secrets when the sender supports an overlap window; expire API tokens at their configured deadline and revoke them when their owner/device is lost. This schedule is operator guidance. Automatic provider-secret expiry and forced rotation are not implemented.

## External services and resource bounds

| Resource | Bound or behavior | On failure |
| --- | --- | --- |
| Runtime PostgreSQL pool | Maximum 10 connections per app process; 5-second connection timeout; idle clients are closed after 30 seconds | Requests fail and readiness reports unavailable; queued work remains durable |
| Migration PostgreSQL pool | One checked-out migration client; migrations run in sorted, idempotent transactions | Container startup stops on a failed migration |
| Webhook destination | Five-second total request/DNS deadline; response body capped at 16 KiB; no redirect follow; endpoint groups run with a global limit of four concurrent endpoints by default | Delivery attempt is recorded and retry/DLQ rules apply; events for one endpoint remain serial |
| JSONata | One to four workers; max 32 queued jobs; job deadline and worker memory cap | Saturated or timed-out work is rejected/retried; failed worker is replaced |
| Turnstile | Five-second request timeout | Authentication fails closed |
| Brevo password reset | Eight-second request timeout | Reset request remains enumeration-resistant; email failure does not change account state |
| AI suggestion endpoint | Bounded request timeout; only masked payloads are sent | Suggestion is discarded; webhook processing remains governed by normal delivery policy |
| Telegram Bot API | Five-second HTTPS timeout for notifications/callback acknowledgements; webhook callback body capped at 64 KiB and callback rate limited | Notification/callback failure does not alter event authorization |
| WSS tunnel | Per-delivery timeout; session expires after one hour; one active connection per tunnel session | Delivery enters the queue retry path |

Rate limiting and tunnel connection distribution are process-local. Pool limits multiply by app instance count. Verify the hosting plan's connection limits before adding instances.

## Known ASVS limitations

The full project matrix and all 92 Level 3 items are in `asvs-5.0.0-matrix.md` and `asvs-5.0.0-l3-self-assessment.csv`. The matrix uses `Partial` wherever code or provider evidence is incomplete and gives a reason for every `N/A`. Current external/operational gaps include per-process rate limits (no shared cluster store), no self-service MFA reset/bypass when both TOTP device and all recovery codes are lost, HSTS preload ownership, HTTP framing/TLS-edge behavior, host trusted clock and memory encryption, adaptive risk decisions, security email notifications, factor revocation, automatic secret expiry, HSM-backed cryptography, and process-level last-resort recovery. These are not represented as passes.

## Dependencies and remediation

`pnpm-lock.yaml` pins direct/transitive dependency resolution and integrity. `.npmrc` selects the public npm registry, and CI installs with `pnpm install --frozen-lockfile`. Dependabot and CodeQL are enabled in the repository. The lockfile is the dependency inventory; a signed production SBOM is not currently published.

Risky components include `jsonata`, `ws`, `@hono/node-server`, `hono`, and `pg`; dangerous functionality includes JSONata evaluation, outbound HTTP, API-token issuance, account recovery, and CLI loopback forwarding. See the input/resource limits above and the corresponding tests in `src/transform`, `src/delivery`, `src/tunnel`, `src/store`, and `packages/cli/src`.
