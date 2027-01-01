import { createHash } from 'node:crypto'
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const root = new URL('../', import.meta.url)
const officialPath = new URL('docs/security/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv', root)
const l3Path = new URL('docs/security/asvs-5.0.0-l3-self-assessment.csv', root)
const matrixPath = new URL('docs/security/asvs-5.0.0-matrix.md', root)
const officialDigest = 'dc3c72399b717fdc972231cd0b025416dd8af195545aafb024c0b46dd8b2458a'
const workspacePath = fileURLToPath(root)

function parseCsv(source) {
  const rows = []
  let row = []
  let field = ''
  let quoted = false
  for (let i = 0; i < source.length; i += 1) {
    const char = source[i]
    if (quoted) {
      if (char === '"' && source[i + 1] === '"') {
        field += '"'
        i += 1
      } else if (char === '"') {
        quoted = false
      } else {
        field += char
      }
    } else if (char === '"') {
      quoted = true
    } else if (char === ',') {
      row.push(field)
      field = ''
    } else if (char === '\n') {
      row.push(field.replace(/\r$/, ''))
      if (row.some((value) => value !== '')) rows.push(row)
      row = []
      field = ''
    } else {
      field += char
    }
  }
  if (field !== '' || row.length > 0) {
    row.push(field.replace(/\r$/, ''))
    if (row.some((value) => value !== '')) rows.push(row)
  }
  const [headers, ...records] = rows
  return records.map((values) => Object.fromEntries(headers.map((header, index) => [header, values[index] ?? ''])))
}

function csvCell(value) {
  const text = String(value ?? '')
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
}

const officialText = readFileSync(officialPath, 'utf8')
if (createHash('sha256').update(officialText).digest('hex') !== officialDigest) {
  throw new Error('Official OWASP CSV checksum does not match the recorded v5.0.0 release digest.')
}
const requirements = parseCsv(officialText)
const l3Requirements = requirements.filter((item) => item.L === '3')
const reviews = new Map()
const assign = (ids, status, implementation, verification, rationale = '') => {
  for (const id of ids.split(/\s+/).filter(Boolean)) {
    if (reviews.has(id)) throw new Error(`Duplicate L3 review entry: ${id}`)
    reviews.set(id, { status, implementation, verification, rationale })
  }
}

assign('V1.2.10', 'N/A', 'The product has no CSV, spreadsheet, or report export feature.', 'Manual route and UI review of src/app.ts and web/src/App.tsx.', 'No spreadsheet output is generated; CSV/Formula Injection sinks are absent.')
assign('V1.3.12', 'Pass', 'User-provided JSON Schemas cannot define pattern or patternProperties regexes; product regexes operate on bounded or fixed-format values.', 'src/schema/transform.test.ts (unsafe regex-keyword rejection); src/webhook/providers.test.ts; source review of src/auth and src/webhook.', 'The supported user-controlled schema regex surface is rejected before compilation.')
assign('V1.5.3', 'Pass', 'JSON is parsed once after provider authentication; URL parsing and SSRF validation use the Node URL parser and normalized DNS results.', 'src/webhook/ingest.test.ts (raw-byte ingestion); src/delivery/ssrf.test.ts (URL and address normalization).')
assign('V2.3.5 V2.4.2', 'N/A', 'The application is a single-owner webhook operations service and has no financial transfer, contract, classified-information, or safety-override transaction workflow.', 'Manual review of src/app.ts routes, current UI views in web/src/App.tsx, and docs/architecture.md.', 'The high-value multi-party approval and transaction timing scenarios in these controls do not exist in v0.7.0.')
assign('V3.1.1', 'Pass', 'Supported browser features, required HTTPS/security headers, and known unsupported-browser behavior are documented.', 'docs/security/browser-requirements.md review; pnpm run check:asvs verifies the document is included in the matrix evidence.', 'The documented limitation for missing browser-header support remains tracked separately under V3.7.5.')
assign('V3.2.3', 'Pass', 'React component state and module-scoped declarations are used; the dashboard does not write untrusted data into HTML parsing sinks.', 'pnpm run check:asvs scans web/src for innerHTML, outerHTML, document.write, and dangerouslySetInnerHTML; review of web/src/App.tsx.')
assign('V3.3.5', 'Pass', 'The production session cookie is a short opaque token with a fixed prefix and attributes.', 'src/app.test.ts (production cookie name, attributes, and combined name/value byte limit).')
assign('V3.4.7', 'Pass', 'The enforced CSP includes report-uri /csp-report; reports are bounded, rate limited, and reduced to a normalized directive before logging.', 'src/app.test.ts (CSP report directive and report response); src/app.ts (/csp-report handler).')
assign('V3.4.8', 'Pass', 'Every Hono response receives Cross-Origin-Opener-Policy: same-origin from secureHeaders.', 'src/app.test.ts (security header assertions).')
assign('V3.5.6', 'Pass', 'API routes return JSON and no JSONP callback handling is registered.', 'src/app.test.ts (/api/config?callback=alert remains JSON); review of src/app.ts route registration.')
assign('V3.5.7 V3.5.8', 'Pass', 'Only built public assets can be served; API responses are JSON/no-store and resource responses use same-origin CORP except the public logo.', 'src/web/static.test.ts (asset and API fallback boundaries); src/app.test.ts (JSON, no-store, and CORP header assertions).')
assign('V3.6.1', 'Pass', 'First-party assets are built and served locally. The optional Cloudflare Turnstile script is covered by a documented vendor/version/SRI exception and exact-origin CSP.', 'docs/security/browser-requirements.md external-resource decision; source review of web/src and src/app.ts CSP configuration.')
assign('V3.7.3', 'N/A', 'There is no server-controlled external redirect or user-configurable redirect target in the dashboard or API.', 'Manual route and UI review of src/app.ts and web/src/App.tsx.', 'External help and repository links are ordinary links; they do not redirect a user through an application-controlled URL.')
assign('V3.7.4', 'Partial', 'Production responses send one-year HSTS with includeSubDomains.', 'src/app.test.ts (production HSTS assertion); live deployment TLS/preload ownership has not been independently established.', 'The demo is on provider-owned *.onrender.com. DriftHeal cannot submit that registrable domain to the HSTS preload list; self-host domain owners must decide eligibility.')
assign('V3.7.5', 'Partial', 'The browser baseline and the behavior of failed TLS negotiation are documented; unsupported response-header features may be ignored by old browsers.', 'docs/security/browser-requirements.md review; no dedicated browser feature-detection warning test exists.', 'The service does not detect every missing security-header feature and does not display a warning for all unsupported browsers.')
assign('V4.1.4', 'Pass', 'A global allowlist admits only GET, HEAD, POST, PATCH, DELETE, and OPTIONS; other methods receive 405 and Allow.', 'src/app.test.ts (PROPFIND rejection and Allow header).')
assign('V4.1.5', 'N/A', 'The application has no high-value multi-party transaction or cross-system authorization workflow requiring a separate transaction signature.', 'Manual review of docs/architecture.md and authenticated route behavior in src/app.ts.', 'TOTP/password reauthentication, scoped tokens, and HTTPS protect the account operations that exist; no signed transaction API is exposed.')
assign('V4.2.2 V4.2.3 V4.2.4', 'Partial', 'The Node HTTP/1 parser rejects conflicting Content-Length/Transfer-Encoding, folded header injection, and oversized headers. The service does not terminate HTTP/2 or HTTP/3 itself.', 'src/web/http-transport.test.ts (raw HTTP parser cases); src/server.ts (16 KiB maxHeaderSize).', 'The managed ingress/proxy protocol translation and its HTTP/2/HTTP/3 behavior require provider-side evidence not available in this repository.')
assign('V4.2.5', 'Pass', 'The Node server caps request headers at 16 KiB; API bodies are capped at 1 MiB; URL/path inputs have route-level validation.', 'src/web/http-transport.test.ts (oversized header returns 431); src/app.test.ts (API body bounds).')
assign('V5.2.4 V5.2.5 V5.2.6 V5.3.3', 'N/A', 'The application has no user file upload, compressed archive extraction, image processing, or user file store.', 'Manual feature review of web/src, src/app.ts, and docs/architecture.md.', 'File count/size quotas, archive symlink checks, image pixel limits, and zip-slip defenses have no input feature to protect.')
assign('V6.3.5', 'Partial', 'Successful/failed authentication outcomes are written to structured logs with request IDs and pseudonymous user references; credentials are omitted.', 'src/app.test.ts (auth log redaction); src/app.ts logLogin implementation.', 'The application does not notify the account owner of suspicious attempts by email or another authenticated user channel.')
assign('V6.3.6', 'Pass', 'Email is not accepted as a normal login or MFA factor. Email reset codes are a separate recovery flow; enrolled TOTP remains enabled and is required after reset.', 'src/app.test.ts (password reset and subsequent TOTP login behavior); src/app.ts reset/login handlers.')
assign('V6.3.7', 'Partial', 'Credential changes and MFA changes are audit logged and sessions are revoked as appropriate.', 'src/app.test.ts (password/MFA state and session revocation); src/app.ts audit calls.', 'The service does not send a post-change security notification to the account email address.')
assign('V6.3.8', 'Pass', 'Login, registration, and password-reset responses do not disclose whether an email address has an account; registration also performs password hashing before the account lookup and creates no session.', 'src/app.test.ts (same 202 registration status/body and no cookie for new, existing, and raced addresses; unknown login returns the same 401 credential response); src/app.ts registration and login handlers.')
assign('V6.4.5', 'Partial', 'Passwords do not expire; API tokens have server-enforced expiry dates and can be listed/revoked.', 'src/app.test.ts (API-token expiry/revocation); src/store/postgres.test.ts.', 'No reminder is sent before an API token expires; no expiring factor renewal workflow is implemented.')
assign('V6.4.6', 'N/A', 'There are no administrative accounts or administrator-initiated user password-reset routes.', 'Manual review of src/app.ts and the single-owner UI.', 'Users initiate their own email reset; administrators cannot choose or set a user password.')
assign('V6.5.6', 'Partial', 'Recovery codes are single-use and can be rotated after password and current TOTP verification; session/API tokens can be revoked.', 'src/app.test.ts (recovery-code rotation and session/token revocation).', 'There is no factor revocation/re-enrollment path for a user who has lost both their TOTP device and all recovery codes.')
assign('V6.5.7', 'N/A', 'The product does not collect or verify biometric data.', 'Manual review of src/auth and web/src authentication screens.', 'No biometric factor exists in the authentication flow.')
assign('V6.5.8', 'Partial', 'TOTP counters are matched against server-side Date.now-derived time; the client cannot submit a time value.', 'src/auth/totp.test.ts (counter window); src/app.test.ts (TOTP acceptance and replay rejection).', 'The process host time source and synchronization/alerting are deployment responsibilities and have not been evidenced for every deployment.')
assign('V6.6.4', 'N/A', 'The application does not send push-based MFA approvals.', 'Manual review of src/auth, src/notify, and supported login factors.', 'TOTP and recovery codes are the only second-factor mechanisms.')
assign('V6.7.1 V6.7.2', 'N/A', 'The application does not implement WebAuthn, client certificates, signed authentication assertions, or a cryptographic authenticator challenge.', 'Manual review of src/auth and authentication routes in src/app.ts.', 'No assertion certificate or challenge nonce is created or verified.')
assign('V7.5.3', 'Pass', 'Sensitive password, MFA, recovery-code, and session operations require password plus an active factor; API token scopes gate service operations.', 'src/app.test.ts (MFA setup/rotation, password change, and session reauthentication); src/store/postgres.test.ts.')
assign('V8.1.3 V8.1.4', 'Pass', 'Security decisions and thresholds for session age, MFA, proxy-derived IP rate limits, token scopes/expiry, and owner-scoped resources are documented.', 'docs/security/security-controls.md (Authentication, Session Policy, and Resource Bounds); review of src/app.ts.', 'The current model has no location/time/device adaptive authorization signals; that separate gap is recorded for V8.2.4.')
assign('V8.2.4', 'Partial', 'The service uses session age, MFA, owner/resource scope, and request-rate limits at session start and for protected routes.', 'src/app.test.ts (auth/session/scope/rate-limit tests); src/app.ts authentication middleware.', 'No adaptive risk engine evaluates location, time, or device posture during an active session.')
assign('V8.3.2', 'Pass', 'Session revocation, API-token expiry/revocation, and account erasure are read from server-side state on requests; changes take effect without waiting for a self-contained token expiry.', 'src/app.test.ts (revoked session/token rejected); src/store/postgres.test.ts (atomic revoke and owner scope).')
assign('V8.3.3', 'Pass', 'Requests are authorized against the authenticated user/token owner. Queue workers use the endpoint/event owner recorded in PostgreSQL rather than a shared caller privilege.', 'src/app.test.ts (cross-owner access denial); src/store/postgres.test.ts and src/tunnel/hub.test.ts (owner binding).')
assign('V8.4.2', 'N/A', 'The application has no administrator role or separate administrative interface.', 'Manual review of the current single-owner UI and route list in src/app.ts.', 'Workspace roles are a future roadmap item; no admin access boundary exists in v0.7.0.')
assign('V10.2.3 V10.3.5 V10.4.12 V10.4.13 V10.4.14 V10.4.15 V10.4.16', 'N/A', 'DriftHeal does not implement an OAuth/OIDC client, authorization server, or OAuth resource server.', 'Manual route and dependency review of src/app.ts, package.json, and docs/architecture.md.', 'These OAuth/OIDC-specific client, PAR/JAR, DPoP/mTLS, response-mode, and client-auth controls do not apply to the current cookie/API-token authentication design.')
assign('V11.1.3', 'Partial', 'CI scans direct Node.js and Web Crypto use in source/test files and requires reviewed inventory entries.', 'scripts/check-crypto-inventory.mjs and pnpm run check:crypto.', 'The source scan does not discover cryptography internal to dependencies or the hosting TLS edge.')
assign('V11.1.4', 'Pass', 'The cryptographic inventory records primitives, purpose, key sizes, and data boundaries; it documents a post-quantum transport migration review trigger.', 'docs/security/security-controls.md (Cryptographic Inventory and Key Lifecycle); pnpm run check:crypto.')
assign('V11.2.4', 'Pass', 'Sensitive fixed-length digest/signature comparisons use Node timingSafeEqual through safeEqual; provider algorithms use Node crypto primitives.', 'src/webhook/auth.ts and src/webhook/standard-webhooks.test.ts; src/crypto/secrets.test.ts; source review of src/app.ts.')
assign('V11.2.5', 'Pass', 'Authenticated decryption and key-ring failures fail closed; malformed ciphertext is rejected and is not returned as plaintext.', 'src/crypto/secrets.test.ts and src/crypto/payload.test.ts (tamper, wrong-key, and malformed-envelope cases).')
assign('V11.3.4', 'Pass', 'AES-GCM writes generate fresh 96-bit random nonces; ciphertext envelopes bind event, owner, and payload kind as AAD.', 'src/crypto/payload.test.ts and src/crypto/secrets.test.ts (nonce and tamper behavior).')
assign('V11.3.5', 'N/A', 'Stored data uses AES-256-GCM, an authenticated-encryption-with-associated-data mode; the application does not combine a separate encryption algorithm and MAC.', 'docs/security/security-controls.md crypto table; src/crypto/payload.test.ts.', 'The ASVS encrypt-then-MAC requirement applies to an encryption-plus-separate-MAC construction, which is not used here.')
assign('V11.5.2', 'Pass', 'Random values come from Node.js randomBytes/randomInt backed by the operating-system CSPRNG; the project has no custom PRNG.', 'src/crypto/secrets.test.ts and src/auth/totp.test.ts (random token, salt, secret, and recovery-code generation); source review of crypto imports.')
assign('V11.6.2', 'N/A', 'The application performs no custom public-key key exchange; TLS key exchange is delegated to Node.js and the hosting edge.', 'Manual review of src/crypto and docs/security/security-controls.md.', 'No application-defined Diffie-Hellman parameters or key-exchange protocol exists.')
assign('V11.7.1', 'Partial', 'Sensitive plaintext lifetime is minimized and at-rest payload/secret encryption is implemented.', 'src/crypto/payload.test.ts; docs/security/security-controls.md.', 'Full memory encryption is a host/hypervisor control and cannot be evidenced from this repository.')
assign('V11.7.2', 'Pass', 'Payload views and optional AI/Telegram output are masked; raw credentials and payloads are excluded from structured logs; data is encrypted at rest.', 'src/webhook/mask.test.ts; src/observability/observability.test.ts; src/ai/suggest.test.ts; src/crypto/payload.test.ts.')
assign('V12.1.4 V12.1.5', 'Partial', 'Public transport is HTTPS and database URLs are normalized to certificate-verified TLS.', 'src/db/config.ts and src/store/postgres.test.ts (TLS mode normalization); live deployment endpoint check.', 'OCSP stapling and Encrypted Client Hello are controlled by the managed Render TLS edge; repository evidence cannot establish their active configuration.')
assign('V12.3.5', 'Partial', 'PostgreSQL connections use TLS certificate verification; optional external APIs use HTTPS and provider credentials.', 'src/db/config.ts; src/store/postgres.test.ts; src/auth/turnstile.ts; src/notify/email.ts; src/ai/suggest.ts.', 'The product does not use mutual TLS or a service mesh for database/provider identity; managed-service identity configuration needs provider evidence.')
assign('V13.1.2 V13.1.3 V13.1.4 V13.2.6', 'Pass', 'Database pools have explicit max/timeout/idle limits; worker, HTTP, JSONata, tunnel, Turnstile, Brevo, Telegram, and AI bounds/failure paths are documented; key rotation guidance includes triggers and cadence.', 'src/server.ts and src/db/migrate.ts pool settings; docs/security/security-controls.md (External Services and Resource Bounds; key lifecycle); src/delivery/worker.test.ts; src/transform/jsonata-pool.test.ts; src/notify/telegram.test.ts (timeout).')
assign('V13.3.3', 'Partial', 'AES-GCM protects application data at rest and master keys are deployment secrets with a documented rotation procedure.', 'src/crypto/secrets.ts; src/crypto/payload.ts; docs/security/security-controls.md.', 'Cryptographic calls use the application process and are not isolated in an HSM or vault security module.')
assign('V13.3.4', 'Partial', 'API tokens have enforced expiry; the application master key and provider secrets have an operator rotation schedule.', 'src/store/postgres.ts and src/app.test.ts (token expiry); docs/security/security-controls.md.', 'Automatic expiry/rotation of deployment and provider secrets is not implemented.')
assign('V13.4.6', 'Pass', 'Responses expose the DriftHeal application release version only; no backend runtime, framework, or PostgreSQL patch version is returned.', 'src/app.test.ts (/health and /api/config response tests); src/app.ts health/config routes.')
assign('V13.4.7', 'Pass', 'Static serving is constrained to the built public root and an explicit extension allowlist; hidden files and missing assets return 404.', 'src/web/static.test.ts (existing asset, missing asset, hidden path, and API path checks); src/web/static.ts.')
assign('V14.2.5', 'Pass', 'Missing assets cannot receive the SPA index; static paths are extension-limited and API/webhook/tunnel paths remain server-owned.', 'src/web/static.test.ts (missing JS and API requests return 404); src/web/static.ts.')
assign('V14.2.6', 'Pass', 'API responses expose only fields needed for the dashboard; token and secret material is one-time or masked, and event bodies are masked in views.', 'src/app.test.ts (secret hiding and API response shape); src/webhook/mask.test.ts; src/observability/observability.test.ts.')
assign('V14.2.7', 'Pass', 'Event retention is endpoint-configurable; startup and six-hour cleanup purge expired events and expired sessions.', 'src/app.test.ts (retention and account erasure); src/store/postgres.test.ts (purge behavior); src/server.ts cleanup timer.')
assign('V14.2.8', 'N/A', 'The product accepts webhook JSON and has no user-submitted file or file-metadata storage path.', 'Manual review of web/src, src/app.ts, and docs/architecture.md.', 'No file metadata exists to strip or retain with consent.')
assign('V15.1.4 V15.1.5', 'Pass', 'Security documentation names risky dependencies and dangerous functionality, with their limits and isolation boundaries.', 'docs/security/security-controls.md (Dependencies and remediation); review of dependency and runtime inventory.')
assign('V15.2.4', 'Pass', 'The registry is pinned to npmjs.org, the lockfile pins resolved packages/integrity, and CI performs frozen installation.', '.npmrc; pnpm-lock.yaml; .github/workflows/ci.yml (frozen install).')
assign('V15.2.5', 'Pass', 'Untrusted transforms have worker/memory/time/queue limits; outbound HTTP is SSRF filtered and pinned; stores use parameterized SQL; tunnel targets are loopback-only.', 'src/transform/jsonata-pool.test.ts; src/delivery/ssrf.test.ts; src/store/postgres.test.ts; src/tunnel/hub.test.ts; packages/cli/src/tunnel.test.ts.')
assign('V15.4.1 V15.4.2 V15.4.3 V15.4.4', 'Pass', 'Worker queues are bounded; PostgreSQL claims and state transitions are atomic and fenced; shared in-process state is encapsulated by worker/tunnel/store owners.', 'src/delivery/worker.test.ts; src/store/postgres.test.ts; src/transform/jsonata-pool.test.ts; src/tunnel/hub.test.ts.')
assign('V16.5.4', 'Partial', 'Hono catches request-level errors, emits a request ID and sanitized error code, and returns a generic 500.', 'src/app.test.ts (request error/log behavior); src/app.ts onError handler.', 'There is no process-level last-resort handler covering every uncaught exception/unhandled rejection; deployment restart behavior is external.')
assign('V17.1.2 V17.2.5 V17.2.6 V17.2.7 V17.2.8', 'N/A', 'DriftHeal Proxy does not provide WebRTC, TURN, DTLS, SRTP, audio/video, or media recording functionality.', 'Manual dependency and source review of package.json, src, and packages/cli.', 'No media server or TURN resource exists in the product.')

if (reviews.size !== l3Requirements.length) {
  const missing = l3Requirements.map((item) => item.req_id).filter((id) => !reviews.has(id))
  throw new Error(`L3 assessment map is incomplete: ${missing.join(', ')}`)
}
for (const requirement of l3Requirements) {
  const review = reviews.get(requirement.req_id)
  if (!review.implementation.trim() || !review.verification.trim()) {
    throw new Error(`Missing implementation or verification evidence for ${requirement.req_id}`)
  }
  if (review.status === 'N/A' && !review.rationale.trim()) throw new Error(`Missing N/A reason for ${requirement.req_id}`)
  if (review.status === 'Partial' && !review.rationale.trim()) throw new Error(`Missing gap explanation for ${requirement.req_id}`)
}

function matrixRows() {
  const old = readFileSync(matrixPath, 'utf8')
  const previous = new Map()
  for (const line of old.split('\n')) {
    if (!/^\|\s*V\d+\.\d+\.\d+\s*\|/.test(line)) continue
    const cells = line.split('|').slice(1, -1).map((cell) => cell.trim())
    if (cells.length === 4 && /^L[123]$/.test(cells[1]) && ['Pass', 'Partial', 'N/A'].includes(cells[2])) {
      previous.set(cells[0], { level: cells[1].slice(1), status: cells[2], evidence: cells[3] })
    } else if (cells.length === 5 && /^L[123]$/.test(cells[1]) && ['Pass', 'Partial', 'N/A'].includes(cells[3])) {
      previous.set(cells[0], { level: cells[1].slice(1), status: cells[3], evidence: cells[4] })
    }
  }
  return requirements.map((item) => {
    const review = reviews.get(item.req_id)
    const prior = previous.get(item.req_id)
    if (item.L === '3') {
      return {
        ...item,
        status: review.status,
        evidence: `Implementation: ${review.implementation} Verification: ${review.verification}${review.rationale ? ` Rationale/gap: ${review.rationale}` : ''}`,
      }
    }
    if (!prior || prior.level !== item.L) throw new Error(`Existing L1/L2 matrix evidence is missing for ${item.req_id}`)
    return { ...item, status: prior.status, evidence: prior.evidence }
  })
}

if (process.argv.includes('--write')) {
  const l3Header = ['Requirement ID', 'Level', 'Official Requirement', 'Status', 'Implementation Evidence', 'Test or Review Evidence', 'Applicability Rationale or Gap']
  const l3Rows = [l3Header, ...l3Requirements.map((item) => {
    const review = reviews.get(item.req_id)
    return [item.req_id, `L${item.L}`, item.req_description, review.status, review.implementation, review.verification, review.rationale]
  })]
  writeFileSync(l3Path, `${l3Rows.map((row) => row.map(csvCell).join(',')).join('\n')}\n`)
  const allRows = matrixRows()
  const counts = (level) => ({
    pass: allRows.filter((item) => item.L === level && item.status === 'Pass').length,
    partial: allRows.filter((item) => item.L === level && item.status === 'Partial').length,
    na: allRows.filter((item) => item.L === level && item.status === 'N/A').length,
  })
  const l3Counts = counts('3')
  const lines = [
    '# OWASP ASVS 5.0.0 Verification Matrix',
    '',
    'Assessment date: 2027-01-01. Scope: every requirement in the official English ASVS 5.0.0 release, including all 92 Level 3 items. Requirement text and level are copied from the official source CSV in this directory.',
    '',
    `**L3 assessment:** ${l3Counts.pass} Pass, ${l3Counts.partial} Partial, ${l3Counts.na} N/A out of ${l3Requirements.length}. Every L3 row includes implementation evidence, test/review evidence, and an explicit applicability reason or gap where relevant. Partial is not a pass.`,
    '',
    '**Status meanings:** Pass has repository evidence and a named test or documented review. Partial identifies missing implementation or provider evidence. N/A includes a product-scope rationale. This self-assessment is not an OWASP certification.',
    '',
    '| Requirement | Level | Official requirement | Status | Implementation evidence and verification |',
    '| --- | ---: | --- | --- | --- |',
    ...allRows.map((item) => `| ${item.req_id} | L${item.L} | ${item.req_description.replaceAll('|', '\\|')} | ${item.status} | ${item.evidence.replaceAll('|', '\\|')} |`),
    '',
    `Official-source provenance and license: [ASVS-NOTICE.md](ASVS-NOTICE.md). L3 machine-readable checklist: [asvs-5.0.0-l3-self-assessment.csv](asvs-5.0.0-l3-self-assessment.csv).`,
    '',
  ]
  writeFileSync(matrixPath, `${lines.join('\n').trimEnd()}\n`)
}

const assessment = parseCsv(readFileSync(l3Path, 'utf8'))
const officialIds = l3Requirements.map((item) => item.req_id)
const assessmentIds = assessment.map((item) => item['Requirement ID'])
if (assessment.length !== l3Requirements.length || new Set(assessmentIds).size !== assessmentIds.length) {
  throw new Error(`L3 checklist must contain exactly ${l3Requirements.length} unique official requirements.`)
}
for (const requirement of l3Requirements) {
  const row = assessment.find((item) => item['Requirement ID'] === requirement.req_id)
  if (!row) throw new Error(`L3 checklist is missing ${requirement.req_id}`)
  if (row.Level !== 'L3' || row['Official Requirement'] !== requirement.req_description) {
    throw new Error(`Official ID/level/text mismatch for ${requirement.req_id}`)
  }
  if (!['Pass', 'Partial', 'N/A'].includes(row.Status)) throw new Error(`Invalid status for ${requirement.req_id}`)
  if (!row['Implementation Evidence']?.trim() || !row['Test or Review Evidence']?.trim()) {
    throw new Error(`Evidence is required for ${requirement.req_id}`)
  }
  if ((row.Status === 'N/A' || row.Status === 'Partial') && !row['Applicability Rationale or Gap']?.trim()) {
    throw new Error(`A rationale or gap is required for ${requirement.req_id}`)
  }
  for (const section of [row['Implementation Evidence'], row['Test or Review Evidence']]) {
    const paths = [...section.matchAll(/(?:^|[\s;(`])((?:\.github|src|web|docs|scripts|packages|db)\/[\w./-]+\.(?:tsx|ts|mjs|js|json|yaml|yml|md|sql|html|css)|pnpm-lock\.yaml|\.npmrc|Dockerfile|render\.yaml)/g)].map((match) => match[1])
    for (const path of paths) if (!existsSync(new URL(path, root))) throw new Error(`${requirement.req_id} cites a missing path: ${path}`)
  }
}

const matrix = readFileSync(matrixPath, 'utf8')
const matrixRecords = matrix.split('\n').filter((line) => /^\|\s*V\d+\.\d+\.\d+\s*\|/.test(line))
if (matrixRecords.length !== requirements.length) throw new Error(`Full matrix has ${matrixRecords.length} rows; official source has ${requirements.length}.`)
for (const requirement of requirements) if (!matrix.includes(`| ${requirement.req_id} | L${requirement.L} |`)) throw new Error(`Full matrix is missing ${requirement.req_id}`)

function inspectBrowserSource(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`
    if (entry.isDirectory()) inspectBrowserSource(path)
    else if (/\.tsx?$/.test(entry.name)) {
      const source = readFileSync(path, 'utf8')
      if (/\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\(|\b(?:innerHTML|outerHTML)\s*=/.test(source)) {
        throw new Error(`Review unsafe DOM parsing sink in ${path.slice(workspacePath.length + 1)}`)
      }
    }
  }
}
inspectBrowserSource(`${workspacePath}/web/src`)

const l3Counts = Object.fromEntries(['Pass', 'Partial', 'N/A'].map((status) => [status, assessment.filter((item) => item.Status === status).length]))
console.log(`ASVS 5.0.0: ${requirements.length} official requirements; ${l3Requirements.length} L3 rows checked. L3: ${l3Counts.Pass} Pass, ${l3Counts.Partial} Partial, ${l3Counts['N/A']} N/A.`)
