# Disclaimer — DriftHeal Proxy

**Effective Date:** 2027-01-01  
**Last Updated:** 2027-01-01  
**Document Version:** 2027-01-01  
**Hosted Evaluation Instance:** https://driftheal-proxy.onrender.com  
**Source Repository:** https://github.com/SametESR1997/driftheal-proxy  
**Operator:** SametESR1997 ("Operator", "we", "us", "our")  
**Contact:** driftheal-help@outlook.com

This Disclaimer applies to the hosted DriftHeal Proxy instance (`https://driftheal-proxy.onrender.com`), its web dashboard, API, webhook delivery workers, schema/healing tools, CLI relay endpoints, documentation, and related resources (collectively, the "Service"). It supplements and is incorporated by reference into the [Terms of Service](TERMS.md) and [Privacy Policy](PRIVACY.md).

---

## 1. Non-Production Demo Status — No Production Use

The hosted instance at `https://driftheal-proxy.onrender.com` is an **experimental, free, non-production demonstration and evaluation environment**. It is provided strictly so developers can explore webhook drift detection, masking, and recovery workflows using **synthetic, non-sensitive test data**.

- **Do NOT** route production traffic, financial transactions, order fulfillment, customer records, payment/card data (**PCI-DSS**), protected health information (**HIPAA**), government identifiers, credentials, trade secrets, or sensitive third-party personal data (**PII**) through the hosted instance.
- If you require real-world, commercial, reliable, or regulated webhook processing, **you MUST self-host the Apache 2.0 source code** on infrastructure you own, secure, audit, and insure.

Any use of the hosted Service for production or prohibited data is **strictly in violation of the [Terms of Service](TERMS.md) and entirely at your own risk and sole legal responsibility**.

---

## 2. "As Is" and "As Available" — Zero Warranty

**TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW**, the Service is provided strictly **"AS IS"**, **"AS AVAILABLE"**, and **"WITH ALL FAULTS"**. The Operator makes **no representations, guarantees, or warranties of any kind**, express, implied, or statutory, regarding:
- Uptime, availability, responsiveness, durability, throughput, or freedom from crashes, sleep states, maintenance lockouts (`MAINTENANCE_MODE`), or sudden shutdown;
- Completeness, accuracy, reliability, merchantability, fitness for a particular purpose, title, or non-infringement;
- Freedom from bugs, data corruption, silent truncation, unintended drops, queue stalls, security flaws, malware, or unauthorized access;
- Compatibility with any third-party webhook provider, API version, browser, OS, or local development environment.

---

## 3. Data Loss, Service Crashes, Outages & Third-Party Failures

To the maximum extent permitted by applicable law, the Operator assumes **NO responsibility or liability whatsoever** for:
- Partial or total **loss, corruption, premature purging, accidental erasure, database reset, or permanent unavailability** of accounts, endpoints, schemas, healing rules, audit logs, or webhook events;
- Site crashes, memory/CPU exhaustion, container restarts, deployment errors, failed migrations, key misconfigurations, cold starts, or maintenance downtime;
- Failures, latency, rate limits, suspensions, security breaches, or shutdowns caused by upstream or downstream cloud providers (including Render, Neon/PostgreSQL, Cloudflare Turnstile, Brevo, Telegram, or external AI endpoints) or public networks;
- Any resulting financial, commercial, reputational, operational, or legal harm.

**Always maintain independent backups** of any configuration, schema, or non-sensitive test data you cannot afford to lose.

---

## 4. At-Least-Once Delivery & Idempotency Risk

DriftHeal Proxy uses **at-least-once** asynchronous webhook delivery. Network timeouts, worker lease expirations, process restarts, crashes after a downstream service accepts a request, or manual replays **can and will cause duplicate, delayed, or out-of-order deliveries**.

It is **100% your responsibility** to implement idempotent deduplication on your destination systems (for example using `x-driftheal-event-id` and provider idempotency keys). The Operator disclaims all liability for duplicate charges, double-processed orders, corrupted state, missed webhooks, or dead-lettered events.

---

## 5. Schema Drift, Auto Heal, AI Suggestions & JSONata Transforms

5.1. **Automated & Heuristic Behavior:** Schema inference, Golden Schema drift summaries, deterministic Auto Heal rules, and optional AI-generated repair suggestions are **best-effort technical aids only**. They may produce inaccurate schemas, incomplete diffs, unintended field mappings, semantic errors, or broken downstream payloads.

5.2. **Operator Verification Mandatory:** You are solely responsible for reviewing, testing, approving, and monitoring every schema, healing rule, drift policy, mask rule, and replay action before relying on its output.

5.3. **JSONata Resource Boundary Notice:** User-authored JSONata expressions run inside bounded Node.js worker threads with time, memory, and queue limits. **Worker threads are a resource-control boundary, NOT an operating-system security sandbox.**

5.4. **Masking Is Best-Effort:** Built-in PII masking and custom JSON Pointer mask paths reduce exposure in views, logs, and optional notifications, but **cannot guarantee detection or redaction of every sensitive field** (particularly free-form text, nested encodings, or unexpected provider formats). Never treat masking as a substitute for keeping sensitive data off the Service.

---

## 6. Security Controls & OWASP ASVS Non-Certification

6.1. Repository documentation—including [SECURITY.md](SECURITY.md), [docs/security/security-controls.md](docs/security/security-controls.md), [docs/security/asvs-5.0.0-matrix.md](docs/security/asvs-5.0.0-matrix.md), and [docs/security/asvs-5.0.0-l3-self-assessment.csv](docs/security/asvs-5.0.0-l3-self-assessment.csv)—reflects a **project self-assessment only**.

6.2. It is **NOT** an OWASP certification, penetration-test certificate, SOC 2 report, ISO 27001 certification, PCI-DSS attestation, HIPAA compliance certification, or independent third-party security audit. Known gaps and hosting-provider-dependent controls (such as provider-owned TLS edge behavior, HSTS preload eligibility, HSM-backed key storage, shared multi-instance rate limiting, and host memory encryption) are expressly outside any warranty.

---

## 7. CLI Tunnels, External Links & Third-Party Targets

7.1. **CLI Local Tunnels:** When using `driftheal tunnel open`, incoming traffic authenticated on the hosted server is relayed over WSS to the loopback URL you specify on your machine. You assume **full and exclusive risk** for exposing local services, executing local handlers against relayed webhook payloads, and securing your workstation and local network.

7.2. **Third-Party Providers & Links:** References to external providers (e.g., n8n, Make, Zapier, Shopify, Stripe, Standard Webhooks, GitHub, Render, Neon, Cloudflare, Brevo, Telegram) are strictly for technical interoperability description and do not imply endorsement, sponsorship, partnership, or certification. The Operator has no control over and disclaims all liability for external sites, APIs, or user-configured webhook targets.

---

## 8. No Legal, Financial, Tax, or Compliance Advice

Nothing in this Disclaimer, the [Terms of Service](TERMS.md), the [Privacy Policy](PRIVACY.md), the repository README, source comments, security matrices, dashboard notices, or support emails constitutes legal, regulatory, financial, accounting, tax, or professional compliance advice. **You are solely responsible for obtaining qualified legal counsel** and determining whether your use of DriftHeal Proxy (hosted or self-hosted) complies with all laws applicable to you (including GDPR, KVKK, CCPA, ePrivacy, PCI-DSS, HIPAA, and industry regulations).

---

## 9. Maximum Limitation of Liability & Account Enforcement

To the maximum extent permitted by applicable law:
- All liability disclaimers, indirect/consequential damage exclusions, indemnification duties, and the **$0.00 USD aggregate liability cap** (or fees actually paid in the preceding 12 months, whichever is greater) stated in Sections 12 and 13 of the [Terms of Service](TERMS.md) apply fully to this Disclaimer.
- Nothing herein limits non-waivable statutory liability that cannot legally be excluded.
- The Operator reserves the right to suspend, restrict, delete data from, or permanently ban any account without prior notice upon suspected abuse, security risk, or breach of the [Terms of Service](TERMS.md), with zero liability.

---

## 10. Changes to This Disclaimer (User Duty to Monitor)

This Disclaimer may be revised, expanded, or replaced at any time without prior individual notice (except where strictly mandated by applicable law) by updating the repository and/or the Service with a new **Last Updated** / **Document Version** date. **You are solely responsible for reviewing this Disclaimer regularly to stay informed of changes.** Continued use of the Service constitutes acceptance of the current version.

For questions or notices, contact **`driftheal-help@outlook.com`**. The **English-language version** is the sole authoritative version.
