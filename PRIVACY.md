# Privacy Policy — DriftHeal Proxy

**Effective Date:** 2027-01-01  
**Last Updated:** 2027-01-01  
**Document Version:** 2027-01-01  
**Hosted Evaluation Instance:** https://driftheal-proxy.onrender.com  
**Source Repository:** https://github.com/SametESR1997/driftheal-proxy  
**Operator:** SametESR1997 ("Operator", "we", "us", "our")  
**Contact:** driftheal-help@outlook.com

> **IMPORTANT NOTICE — NON-PRODUCTION DEMO INSTANCE & PROHIBITED DATA**  
> The hosted instance at `https://driftheal-proxy.onrender.com` is a **free, non-production, demonstration and evaluation service**. **Do NOT submit production data, payment/card data (PCI-DSS), protected health information (HIPAA), government identifiers, financial credentials, or sensitive third-party personal data (PII).** Use synthetic/test payloads only. For real-world or regulated workloads, **self-host DriftHeal Proxy** on infrastructure you control. No separate Data Processing Agreement (DPA) is executed for the free hosted demo instance.

This Privacy Policy describes how the Operator handles information when you access or use the **hosted** DriftHeal Proxy Service. It does **not** apply to self-hosted deployments operated by third parties, nor to external websites or webhook targets outside the Operator's control.

---

## 1. Scope and Role Distinction

1.1. **Account & Operational Data:** For data needed to register, authenticate, secure, and administer your hosted DriftHeal Proxy account, the Operator determines the purposes and means of processing as described in this Policy.

1.2. **Webhook Payloads & Destination Traffic:** You remain solely responsible for every webhook payload, header, schema, and target URL you route through the Service. Sending third-party personal data to this free non-production instance violates Section 3 of the [Terms of Service](TERMS.md). If you nonetheless submit third-party data, you represent and warrant that you hold all lawful bases, notices, and permissions required under applicable privacy laws (including GDPR, KVKK, and equivalent statutes), and you assume full legal responsibility for such data.

1.3. **Open-Source Self-Hosting:** Anyone running the Apache 2.0 source code on their own servers acts independently of the Operator. The Operator does not receive data from self-hosted instances.

---

## 2. Categories of Data Processed

Based on the current DriftHeal Proxy architecture, the Service processes only the technical and account records necessary to operate. Implementation specifics (such as current cryptographic primitives, limits, timeouts, and configuration defaults) evolve over time and are summarized for informational purposes in [docs/security/security-controls.md](docs/security/security-controls.md):

| Category | Examples | Storage & Protection |
| --- | --- | --- |
| **Account information** | Name, email address, preferred UI language, account creation and erasure timestamps, and accepted legal policy version / acceptance timestamp (when recorded) | Stored in the application database; identifying fields are cleared upon account erasure |
| **Authentication credentials** | Password hashes (plaintext passwords are never intentionally stored; passwords may be checked locally against common-password blocklists rather than sent to external breach-check services) | Stored as salted cryptographic password hashes only |
| **MFA & recovery material** | Authenticator (TOTP) secrets, single-use recovery codes, and time-limited password-reset codes | Encrypted at rest or stored only as cryptographic digests |
| **Sessions & API tokens** | Session tokens, device label, activity timestamps, and scoped, expiring API tokens | Raw tokens are not persisted; server-side records store cryptographic digests and session metadata |
| **Endpoint configuration** | Endpoint name, provider type, target mode (e.g., HTTP destination or CLI tunnel), destination URL, schema definitions, mask paths, drift policy, and configurable retention period | Provider credentials and signing secrets are stored encrypted at rest |
| **Webhook events & delivery metadata** | Raw and transformed webhook payloads, safe headers (source authentication/signature headers stripped), schema fingerprints, drift summaries, healing decisions, idempotency keys, delivery attempts, status, error codes, and timestamps | Event bodies are encrypted at rest; dashboard views, logs, and optional notifications apply masking |
| **CLI tunnel sessions** | Temporary authenticated WSS relay metadata linking a user's API token to an endpoint | Relayed over encrypted transport; local loopback targets remain on the user's machine |
| **Security, abuse & audit logs** | Structured operational logs with request identifiers, outcomes, sanitized error codes, pseudonymous user references, normalized CSP directives, and temporary rate-limiting counters | Credentials, raw tokens, and raw request bodies are excluded from logs; audit logs use pseudonymous references rather than direct personal identifiers |
| **Support communications** | Emails you voluntarily send to `driftheal-help@outlook.com` | Retained only as long as necessary to respond, prevent abuse, or resolve disputes |

The Service has **no** file-upload or document-processing feature, **no** biometric login, **no** SMS/phone collection, **no** advertising profiles, and **no** behavioral tracking.

---

## 3. Purposes of Processing & Legal Bases

Where privacy laws require a legal basis (such as GDPR Article 6 or equivalent national frameworks), processing occurs for:

1. **Providing the Requested Service (Contract / Performance of Requested Demo Access):** Creating accounts, authenticating logins, managing TOTP/sessions/API tokens, storing endpoint configurations, validating/masking/delivering webhooks, sending requested password-reset emails, and honoring account erasure requests.
2. **Security, Abuse Prevention & Service Integrity (Legitimate Interests):** Enforcing Cloudflare Turnstile bot verification, process-local rate limits, SSRF validation, encrypted storage, CSP reporting, anomaly/abuse detection, account suspension/banning, and pseudonymous security audit logging.
3. **Optional User-Configured Features (User Instruction / Request):** Delivering webhooks to user-defined destinations, sending optional masked Telegram notifications, or transmitting optional masked drift samples to a configured AI suggestion endpoint.
4. **Legal Compliance & Dispute Defense (Legal Obligation / Legitimate Interests):** Responding to lawful binding orders, preventing fraud or cyberattacks, enforcing the [Terms of Service](TERMS.md), and defending legal claims.

We **do NOT sell, rent, trade, or share** your personal data for advertising, data brokering, or cross-site marketing.

---

## 4. Cookies & Browser Local Storage

The Service uses **strictly essential storage only**:

- **Session Cookie:** An essential session cookie (configured for HTTP-only, same-site, and HTTPS-only transmission in production) used solely to maintain your authenticated session.
- **Browser Local Storage (stored only on your device):** Used solely to remember interface preferences such as your selected language, theme (dark/light), and visual-effects setting.

The Service does **not** set third-party advertising, tracking, social-media pixel, or analytics cookies. (Note: when bot protection such as Cloudflare Turnstile is active on authentication forms, it operates under that provider's own security and privacy terms.)

---

## 5. Third-Party Sub-Processors, Infrastructure & Transfers

To operate the hosted Service, limited technical data is processed by external providers (each subject to its own terms and privacy policies):

| Provider / Destination | Role | Data Exposed |
| --- | --- | --- |
| **Render** | Application hosting, container runtime, HTTPS/TLS edge | Network requests, IP/TLS metadata, in-transit application traffic |
| **Neon (PostgreSQL)** | Managed relational database storage | Encrypted payloads/secrets, account metadata, hashes, sessions, audit logs |
| **Cloudflare Turnstile** *(when enabled)* | Bot and abuse verification on authentication forms | Verification token, IP/browser signals required by Cloudflare |
| **Brevo** *(when enabled)* | Transactional password-reset emails | Recipient email address and reset-code email content |
| **Telegram Bot API** *(optional)* | Owner-bound drift notifications and approval callbacks | Masked drift summaries/metadata only when configured |
| **OpenAI-compatible AI API** *(optional)* | Schema-drift healing rule suggestions | Masked payload samples and schema diffs only when configured |
| **User-configured webhook destinations** | Outbound delivery target defined by you | Authenticated event payload (source auth headers stripped) and event metadata |

**International Transfers:** Because these cloud providers may process data across multiple jurisdictions worldwide, using the hosted Service may involve cross-border transfer and storage of your data outside your country of residence, where data protection laws may differ. Do **not** use the hosted Service if your legal or regulatory obligations prohibit such transfers; self-host instead.

---

## 6. Security Safeguards & Realistic Limitations

DriftHeal Proxy employs reasonable technical safeguards designed to protect data, which may include authenticated encryption at rest, salted password hashing, multi-factor authentication, scoped and expiring API tokens, webhook signature verification, outbound destination/SSRF protections, browser security and caching headers, payload masking, and log redaction. Specific controls may change as the software evolves; current details and known gaps are documented in [docs/security/security-controls.md](docs/security/security-controls.md).

**No Absolute Security Guarantee:** No internet-connected system, cloud database, container platform, or encryption workflow is 100% immune to bugs, outages, misconfigurations, compromises, zero-day vulnerabilities, or unauthorized access. You acknowledge this residual risk when choosing to use the hosted demo Service. **The Operator does NOT guarantee zero data loss or absolute confidentiality** beyond the reasonable technical controls implemented and disclaims liability to the maximum extent permitted by applicable law as detailed in the [Terms of Service](TERMS.md) and [Disclaimer](DISCLAIMER.md).

---

## 7. Data Retention, Automatic Purging & Account Erasure

7.1. **Configurable Retention:** Endpoints support configurable retention periods (within service-enforced limits). Expired event payloads and expired sessions are purged automatically on a periodic maintenance schedule, and users may also trigger cleanup of expired events from the **Privacy & Data Erasure** tab.

7.2. **Irreversible Account Erasure:** When you confirm erasure in **Privacy & Data Erasure** (or request erasure via support after reasonable identity verification):
- Identifying account fields, password hashes, and MFA secrets are permanently removed or cleared, and an erasure timestamp is recorded;
- Active sessions, API tokens, recovery codes, password-reset codes, and healing rules are permanently deleted;
- Configured endpoints are deactivated and their names, destination URLs, schemas, masking rules, and encrypted credentials are cleared or replaced with placeholder values;
- Stored webhook event bodies, headers, idempotency keys, and drift summaries are cleared and marked as erased;
- A **pseudonymous audit record** containing only a non-personal hashed reference may be retained without direct linkage to your identifying account details to preserve security and abuse-prevention accountability.

7.3. **Backups & Infrastructure Logs:** Residual encrypted copies may persist temporarily in hosting or database provider backups, snapshots, or edge security logs until overwritten or expired under those providers' retention schedules.

7.4. **Service Shutdown or Abuse Deletion:** Because this is a free evaluation instance, the Operator reserves the right to purge data or reset the database at any time for maintenance, security, capacity management, abuse mitigation, or service discontinuation without liability.

---

## 8. Your Privacy Rights & Requests

Depending on your jurisdiction (including rights potentially available under GDPR, UK GDPR, KVKK, CCPA/CPRA, or comparable laws), you may have rights to request:
- Access to personal data held about your account;
- Rectification of inaccurate account details;
- Erasure of your account data (self-service erasure is immediately available inside the dashboard);
- Restriction of or objection to certain processing;
- Data portability where technically applicable;
- Lodging a complaint with a competent supervisory authority.

To submit a privacy request, email **`driftheal-help@outlook.com`** from the address associated with your account (never include passwords, API tokens, TOTP seeds, or sensitive webhook payloads). To protect accounts from unauthorized disclosure or deletion, we may decline or delay requests whose identity cannot be reasonably verified, or where legal/security retention duties or disproportionate technical burdens apply, to the extent permitted by law.

---

## 9. Children's Privacy

The Service is **not directed to or intended for individuals under eighteen (18) years of age** (or the applicable age of digital consent in their jurisdiction, if higher). We do not knowingly collect personal data from minors. If we learn that a minor has created an account, we may suspend and erase it promptly without notice.

---

## 10. Updates to This Privacy Policy (User Duty to Review)

The Operator reserves the right to modify, revise, or replace this Privacy Policy at any time by posting the updated file in the repository and/or on the Service with a revised **Last Updated** / **Document Version** date. **It is your sole responsibility to periodically review this Privacy Policy for changes.** Where required by non-waivable applicable law, appropriate notice will be provided. Continued use of the Service after updates are posted constitutes acceptance of the revised Privacy Policy.

---

## 11. Contact & Governing Provisions

- **Privacy & general contact:** `driftheal-help@outlook.com`
- **Security vulnerabilities (private reporting only):** Use GitHub **Security Advisories** as documented in [SECURITY.md](SECURITY.md) — never post personal data, tokens, or payloads publicly.
- **Disputes & liability limitations:** Governed by the [Terms of Service](TERMS.md) (including the mandatory 30-day informal resolution step, governing law, severability, and liability limitations) and the [Disclaimer](DISCLAIMER.md).
- **Authoritative language:** This English version controls.
