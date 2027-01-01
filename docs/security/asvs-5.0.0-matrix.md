# OWASP ASVS 5.0.0 Verification Matrix

Assessment date: 2027-01-01. Scope: every Level 1 and Level 2 requirement, plus every Level 3 requirement in V11 and V15. Requirement IDs and levels follow the [official ASVS 5.0.0 English release](https://asvs.owasp.org/downloads/).

**Status meanings:** Pass is backed by the repository evidence listed in the row; Partial means implementation or provider proof is incomplete and is not a pass; N/A includes a product-scope reason. No unsupported pass claims are made.

**Counts:** 271 requirements: 176 Pass, 17 Partial, 78 N/A. V11 L3: 6/8 applicable Pass. V15 L3: 8/8 applicable Pass.

| Requirement | Level | Status | Evidence or N/A reason |
| --- | ---: | --- | --- |
| V1.1.1 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.1.2 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.2.1 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.2.2 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.2.3 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.2.4 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.2.5 | L1 | N/A | The runtime makes no operating-system command calls. |
| V1.2.6 | L2 | N/A | The Node.js application has no LDAP integration. |
| V1.2.7 | L2 | N/A | The application has no XPath engine or XML query path. |
| V1.2.8 | L2 | N/A | The application has no LaTeX processor. |
| V1.2.9 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.1 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.2 | L1 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.3 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.4 | L2 | N/A | There is no user-uploaded SVG feature. |
| V1.3.5 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.6 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.7 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.8 | L2 | N/A | The application has no Java/JNDI component. |
| V1.3.9 | L2 | N/A | The application has no memcache integration. |
| V1.3.10 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.3.11 | L2 | N/A | Password-reset email uses a structured HTTPS JSON API, not SMTP or IMAP. |
| V1.4.1 | L2 | N/A | The TypeScript/JavaScript application has no unmanaged pointer or native buffer arithmetic. |
| V1.4.2 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.4.3 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V1.5.1 | L1 | N/A | The application accepts JSON and does not parse XML. |
| V1.5.2 | L2 | Pass | `src/app.ts`, `src/webhook/auth.ts`, `src/webhook/ingest.ts`, `src/webhook/mask.ts`, `src/delivery/ssrf.ts`, `src/transform/jsonata.ts`; app, SSRF, and signature tests |
| V2.1.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.1.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.1.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.2.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.2.2 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.2.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.3.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.3.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.3.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.3.4 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V2.4.1 | L2 | Partial | Rate limits, queues, body caps, and worker limits are evidenced, but rate-limit buckets are process-local and not cluster-wide. |
| V3.2.1 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.2.2 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.3.1 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.3.2 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.3.3 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.3.4 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.1 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.2 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.3 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.4 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.5 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.4.6 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.5.1 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.5.2 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.5.3 | L1 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.5.4 | L2 | N/A | The product is one same-origin dashboard/API application; it does not host separate applications. |
| V3.5.5 | L2 | N/A | The application does not use the browser postMessage interface. |
| V3.7.1 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V3.7.2 | L2 | Pass | `src/app.ts` security headers and CSRF checks, `web/src/App.tsx`, production-cookie/HSTS/header assertions in `src/app.test.ts` |
| V4.1.1 | L1 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V4.1.2 | L2 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V4.1.3 | L2 | Partial | `TRUSTED_PROXY_HOPS` and rightmost-hop parsing are in source; whether the active Render ingress overwrites client-supplied forwarding headers is not proven here. |
| V4.2.1 | L2 | Partial | Node.js parses HTTP messages; proxy and load-balancer request-boundary behavior is outside this repository and has not been independently verified. |
| V4.3.1 | L2 | N/A | The product exposes no GraphQL endpoint. |
| V4.3.2 | L2 | N/A | The product exposes no GraphQL endpoint. |
| V4.4.1 | L1 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V4.4.2 | L2 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V4.4.3 | L2 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V4.4.4 | L2 | Pass | `src/app.ts`, `src/tunnel/hub.ts`, `packages/cli/src/tunnel.ts`, `src/tunnel/hub.test.ts`, `src/app.test.ts` |
| V5.1.1 | L2 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.2.1 | L1 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.2.2 | L1 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.2.3 | L2 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.3.1 | L1 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.3.2 | L1 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.4.1 | L2 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.4.2 | L2 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V5.4.3 | L2 | N/A | No user file upload, download, file-storage, or document-processing feature exists. |
| V6.1.1 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.1.2 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.1.3 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.1 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.2 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.3 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.4 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.5 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.6 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.7 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.8 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.9 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.10 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.11 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.2.12 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.3.1 | L1 | Partial | Authentication and MFA rate limits are implemented and tested per process. Shared enforcement across multiple instances is not implemented. |
| V6.3.2 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.3.3 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.3.4 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.4.1 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.4.2 | L1 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.4.3 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.4.4 | L2 | N/A | There is no factor-reset or support bypass. Losing TOTP and every recovery code leaves the factor in place and the account locked. |
| V6.5.1 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.5.2 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.5.3 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.5.4 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.5.5 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.6.1 | L2 | N/A | The product does not offer phone or SMS authentication. |
| V6.6.2 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.6.3 | L2 | Pass | `docs/security/security-controls.md`, `src/auth/password-policy.ts`, `src/auth/breached-passwords.ts`, `src/auth/totp.ts`, `src/app.ts`, auth and store tests |
| V6.8.1 | L2 | N/A | No external identity provider, SAML, or OIDC pathway is supported. |
| V6.8.2 | L2 | N/A | No external identity provider, SAML, or OIDC pathway is supported. |
| V6.8.3 | L2 | N/A | No external identity provider, SAML, or OIDC pathway is supported. |
| V6.8.4 | L2 | N/A | No external identity provider, SAML, or OIDC pathway is supported. |
| V7.1.1 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.1.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.1.3 | L2 | N/A | No federated identity ecosystem or relying-party session is implemented. |
| V7.2.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.2.2 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.2.3 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.2.4 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.3.1 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.3.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.4.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.4.2 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.4.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.4.4 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.4.5 | L2 | N/A | There is no administrator role or administrator session-management console. |
| V7.5.1 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.5.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V7.6.1 | L2 | N/A | No federated identity ecosystem or relying-party session is implemented. |
| V7.6.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts`, `src/store/memory.ts`, `src/store/postgres.ts`, `src/app.test.ts`, `src/store/postgres.test.ts` |
| V8.1.1 | L1 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.1.2 | L2 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.2.1 | L1 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.2.2 | L1 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.2.3 | L2 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.3.1 | L1 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V8.4.1 | L2 | Pass | `src/app.ts` authenticated middleware, owner-scoped store queries, and tenant-isolation assertions in `src/app.test.ts` |
| V9.1.1 | L1 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.1.2 | L1 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.1.3 | L1 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.2.1 | L1 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.2.2 | L2 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.2.3 | L2 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V9.2.4 | L2 | N/A | Only opaque server-side session and API tokens are issued; no self-contained tokens. |
| V10.1.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.1.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.2.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.2.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.3.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.3.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.3.3 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.3.4 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.1 | L1 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.2 | L1 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.3 | L1 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.4 | L1 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.5 | L1 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.6 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.7 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.8 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.9 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.10 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.4.11 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.5.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.5.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.5.3 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.5.4 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.5.5 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.6.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.6.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.7.1 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.7.2 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V10.7.3 | L2 | N/A | OAuth/OIDC client, authorization-server, provider, and consent features are not implemented. |
| V11.1.1 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.1.2 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.1.3 | L3 | Partial | CI scans direct Node/Web Crypto use in app sources. Crypto internal to third-party libraries and the managed TLS edge is documented but not automatically discovered. |
| V11.1.4 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.2.1 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.2.2 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.2.3 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.2.4 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.2.5 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.3.1 | L1 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.3.2 | L1 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.3.3 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.3.4 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.3.5 | L3 | N/A | Application data uses AES-256-GCM authenticated encryption; encryption and a separate MAC are not combined. |
| V11.4.1 | L1 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.4.2 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.4.3 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.4.4 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.5.1 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.5.2 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.6.1 | L2 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V11.6.2 | L3 | N/A | The application implements no custom public-key exchange; transport key exchange is provided by Node.js and the hosting TLS edge. |
| V11.7.1 | L3 | Partial | The repository cannot prove full memory encryption for the managed host/runtime; provider-side evidence is required. |
| V11.7.2 | L3 | Pass | `docs/security/security-controls.md`, `scripts/check-crypto-inventory.mjs`, `src/crypto/secrets.ts`, `src/crypto/payload.ts`, `src/auth/totp.ts`, crypto tests |
| V12.1.1 | L1 | Partial | TLS is terminated by the managed hosting edge; enabled protocol versions and preference cannot be established from this repository. |
| V12.1.2 | L2 | Partial | Cipher-suite configuration is provider-controlled and has not been verified from the active deployment. |
| V12.1.3 | L2 | N/A | No mutual TLS client-certificate authentication is configured. |
| V12.2.1 | L1 | Pass | `src/server.ts`, `src/store/postgres.ts`, `src/delivery/ssrf.ts`, `src/app.test.ts`; provider TLS evidence is Partial where noted |
| V12.2.2 | L1 | Partial | Public certificate issuance is managed by the hosting edge; the deployed certificate must be checked at release time. |
| V12.3.1 | L2 | Pass | `src/server.ts`, `src/store/postgres.ts`, `src/delivery/ssrf.ts`, `src/app.test.ts`; provider TLS evidence is Partial where noted |
| V12.3.2 | L2 | Pass | `src/server.ts`, `src/store/postgres.ts`, `src/delivery/ssrf.ts`, `src/app.test.ts`; provider TLS evidence is Partial where noted |
| V12.3.3 | L2 | Pass | `src/server.ts`, `src/store/postgres.ts`, `src/delivery/ssrf.ts`, `src/app.test.ts`; provider TLS evidence is Partial where noted |
| V12.3.4 | L2 | Pass | `src/server.ts`, `src/store/postgres.ts`, `src/delivery/ssrf.ts`, `src/app.test.ts`; provider TLS evidence is Partial where noted |
| V13.1.1 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.2.1 | L2 | Partial | Application-to-PostgreSQL uses a persistent DATABASE_URL. Short-lived database service credentials are not configured here. |
| V13.2.2 | L2 | Partial | The repository cannot establish active PostgreSQL role grants. Runtime/migration separation and least-privilege grants require deployment/database evidence. |
| V13.2.3 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.2.4 | L2 | Pass | `src/app.ts` saves owner-authorized endpoint targets as the application allowlist; `src/delivery/ssrf.ts` enforces protocol and resolved-address constraints. |
| V13.2.5 | L2 | Pass | Outbound delivery uses only the persisted endpoint target, never a payload-supplied location; SSRF and address-range tests cover the application-layer allowlist. |
| V13.3.1 | L2 | Partial | Secrets are absent from source/build artifacts and declared as unsynchronized Render environment variables. Active provider-vault settings are not visible here. |
| V13.3.2 | L2 | Partial | Source uses environment-bound secrets, but provider account access and database-role least privilege need deployment-side confirmation. |
| V13.4.1 | L1 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.4.2 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.4.3 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.4.4 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V13.4.5 | L2 | Pass | `docs/security/security-controls.md`, `render.yaml`, `/.dockerignore`, `src/delivery/ssrf.ts`, `src/app.ts` |
| V14.1.1 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.1.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.2.1 | L1 | Partial | App session/API credentials are carried in cookies, headers, or request bodies. Customer-configured webhook target URLs can contain query credentials; this product boundary is not prohibited or encrypted by the app. |
| V14.2.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.2.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.2.4 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.3.1 | L1 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.3.2 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V14.3.3 | L2 | Pass | `docs/security/security-controls.md`, `src/app.ts` no-store middleware, `src/crypto/payload.ts`, `src/webhook/mask.ts`, `src/app.test.ts` |
| V15.1.1 | L1 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.1.2 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.1.3 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.1.4 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.1.5 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.2.1 | L1 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.2.2 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.2.3 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.2.4 | L3 | Pass | `.npmrc` pins the public npm registry; `pnpm-lock.yaml` records integrity, `.github/workflows/ci.yml` installs frozen, `docs/security/security-controls.md` inventories dependency boundaries. |
| V15.2.5 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.1 | L1 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.2 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.3 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.4 | L2 | Partial | `src/app.ts` uses the configured trusted proxy hop; the active ingress behavior that prevents end-user override of forwarding headers has not been verified. |
| V15.3.5 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.6 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.3.7 | L2 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.4.1 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.4.2 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.4.3 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V15.4.4 | L3 | Pass | `docs/security/security-controls.md`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `Dockerfile`, `src/transform/jsonata-pool.ts`, `src/delivery/ssrf.ts`, `src/store/postgres.ts`, worker/store tests |
| V16.1.1 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.2.1 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.2.2 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.2.3 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.2.4 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.2.5 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.3.1 | L2 | Pass | `src/app.ts` logs rejected authentication requests and successful registration, login, reset, password change, MFA, and logout events; `src/app.test.ts` checks redaction. |
| V16.3.2 | L2 | Pass | `src/app.ts` logs 401/403 responses as rejected security events without request content; `src/app.test.ts` verifies this behavior. |
| V16.3.3 | L2 | Pass | `src/app.ts` logs validation, authorization, conflict, payload-limit, and anti-automation rejections by status and method only; `src/app.test.ts` verifies request data is excluded. |
| V16.3.4 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.4.1 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.4.2 | L2 | Partial | The app emits stdout logs and has no local mutable log archive. Provider authorization and tamper-resistance settings are not evidenced here. |
| V16.4.3 | L2 | Partial | No independent external log stream, detection, alerting, or escalation destination is configured in source. |
| V16.5.1 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.5.2 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V16.5.3 | L2 | Pass | `docs/security/security-controls.md`, `src/observability/logger.ts`, `src/app.ts`, `src/observability/observability.test.ts`; provider logging is Partial where noted |
| V17.1.1 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.2.1 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.2.2 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.2.3 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.2.4 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.3.1 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |
| V17.3.2 | L2 | N/A | The product has no WebRTC media, TURN, or signaling functionality. |

## Deployment evidence still required

Partial rows identify boundaries source code cannot prove: cluster-wide rate limits; PostgreSQL credential lifetime and grants; Render environment-secret access; TLS protocol, cipher, and certificate configuration; and protected external log streaming, retention, tamper resistance, and alerting. They must remain Partial until deployment evidence is attached. See [Render logging](https://render.com/docs/logging) and [Render log streams](https://render.com/docs/log-streams).
