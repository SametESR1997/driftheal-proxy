# Browser Security Requirements

## Supported browser baseline

Use a current stable release or the previous major release of Chrome, Edge, Firefox, or Safari. Mobile browser support follows the corresponding Android Chrome and iOS Safari versions. DriftHeal's web dashboard requires JavaScript, cookies, HTTPS, and browser support for the security response headers described below. Browsers without JavaScript cannot use the dashboard; the API remains available to authenticated clients.

## Required transport and browser controls

- Production access must use HTTPS. The deployment edge must provide TLS 1.2 or newer and redirect HTTP to HTTPS. DriftHeal does not fall back to cleartext for the public dashboard.
- Production application responses send HSTS with `max-age=31536000; includeSubDomains`. The current `*.onrender.com` demo is hosted on a provider-owned domain and is not submitted to the public HSTS preload list. Self-hosted operators must assess preload eligibility for a domain they control before adding it.
- The app sends a restrictive Content Security Policy, including `frame-ancestors 'none'`, `object-src 'none'`, and a `/csp-report` reporting endpoint. It also sends `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` (except the public email logo), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- Production session cookies require `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and the `__Host-` prefix. The browser must accept first-party cookies for a signed-in session.
- Cloudflare Turnstile's script and frame origins are added to CSP only when Turnstile is configured.

## Unsupported or partially supported browser behavior

A browser that cannot negotiate the deployment's TLS policy cannot connect; the server does not offer an HTTP fallback. A browser that does not understand a response header may ignore that control. DriftHeal does not currently perform a comprehensive client-side security-feature test or show a dedicated warning for every missing header feature. Use a supported browser baseline and keep it updated. This limitation is tracked in the ASVS self-assessment rather than described as a verified client-side block.

## External client-side resource decision

When Turnstile is enabled, the dashboard loads Cloudflare's documented `https://challenges.cloudflare.com/turnstile/v0/api.js` resource. Cloudflare does not provide a stable versioned URL suitable for a fixed Subresource Integrity digest because the service updates the script. The dependency is optional, loaded only for authentication forms when the integration is configured, constrained by CSP to the exact Cloudflare origin, and verified server-side using the Turnstile secret. It is not used for session authorization. This is the documented exception to the usual versioned-asset-plus-SRI preference.
