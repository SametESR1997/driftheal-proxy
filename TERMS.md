# Terms of Service — DriftHeal Proxy

**Effective Date:** 2027-01-01  
**Last Updated:** 2027-01-01  
**Document Version:** 2027-01-01  
**Hosted Evaluation Instance:** https://driftheal-proxy.onrender.com  
**Source Repository:** https://github.com/SametESR1997/driftheal-proxy  
**Operator:** SametESR1997 ("Operator", "we", "us", "our")  
**Contact:** driftheal-help@outlook.com

> **IMPORTANT NOTICE — DEMO & NON-PRODUCTION SERVICE ONLY**  
> The hosted instance at `https://driftheal-proxy.onrender.com` is provided strictly as a **free, experimental, demonstration, and evaluation instance**. It is **NOT** intended, engineered, certified, or warranted for production workloads. **Do NOT transmit or store production data, payment or cardholder data (PCI-DSS), protected health or medical information (HIPAA), government identifiers, financial account credentials, trade secrets, or sensitive third-party personal data (PII)** through the hosted instance. If you wish to use DriftHeal Proxy for production, commercial, or regulated workloads, **you must self-host the open-source software on your own infrastructure** under your own legal, security, and compliance controls.

Please read these Terms of Service ("Terms"), together with the [Privacy Policy](PRIVACY.md) and [Disclaimer](DISCLAIMER.md), carefully before creating an account, accessing, or using the hosted DriftHeal Proxy service, API, web dashboard, webhook ingress endpoints, or related hosted interfaces (collectively, the "Service").

---

## 1. Acceptance of Terms and Binding Agreement

1.1. By checking the acceptance box during registration, creating an account, or continuing to use an account on the Service, you acknowledge that you have read, understood, and unconditionally agree to be bound by these Terms, the [Privacy Policy](PRIVACY.md), and the [Disclaimer](DISCLAIMER.md).

1.2. If you do not agree to every provision of these Terms, you must immediately cease all access to and use of the Service and delete any account you have created.

1.3. You represent and warrant that you are at least eighteen (18) years of age (or the age of legal majority in your jurisdiction, whichever is higher) and possess full legal capacity and authority to enter into these Terms. If you use the Service on behalf of an organization or entity, you represent that you have authority to bind that entity, and both you personally and that entity are bound by these Terms.

---

## 2. Hosted Service vs. Open-Source Software License

2.1. The DriftHeal Proxy source code in the repository is licensed under the [Apache License, Version 2.0](LICENSE). Nothing in these Terms restricts your rights to download, modify, redistribute, or self-host the source code in compliance with the Apache License 2.0.

2.2. These Terms govern **only your access to and use of the Operator-hosted Service** (including `https://driftheal-proxy.onrender.com`), and grant you solely a limited, revocable, non-exclusive, non-transferable, non-sublicensable license to access and use the Service for personal evaluation, testing, and non-production demonstration purposes in strict compliance with these Terms.

2.3. If you self-host DriftHeal Proxy, you are solely responsible for your own deployment, infrastructure, TLS configuration, encryption keys, backups, data protection compliance, third-party integrations, legal documents, and end-user obligations. The Operator assumes zero responsibility for self-hosted instances.

---

## 3. Evaluation Scope, Prohibited Data & Self-Hosting Requirement

3.1. The Service is intended solely for evaluation, educational exploration, synthetic testing, and non-production webhook prototyping.

3.2. You **strictly agree NOT to submit, ingest, transmit, forward, or store** any of the following through the Service:
- Production customer, employee, or end-user traffic or business-critical operational workflows;
- Payment card numbers, CVVs, bank account numbers, routing codes, or any data subject to **PCI-DSS** or similar financial-data standards;
- Protected health information, medical records, biometric identifiers, genetic data, or any data subject to **HIPAA** or similar healthcare privacy laws;
- Government-issued identification numbers, passports, tax IDs, social security numbers, or classified/export-controlled information;
- Special-category or sensitive personal data (including racial or ethnic origin, political opinions, religious beliefs, trade-union membership, sexual orientation, or criminal records);
- Personal data of minors or data belonging to third parties for whom you lack a valid, documented legal basis and required notices/consents;
- Passwords, live production API keys, private cryptographic signing keys, or confidential trade secrets.

3.3. You acknowledge that if you submit prohibited or third-party personal data in breach of this Section, **you do so entirely at your own risk and sole legal liability**, and the Operator may immediately delete such data, suspend your access, or permanently terminate your account without prior notice.

3.4. For any real-world, commercial, high-volume, sensitive, or production use case, you are solely responsible for deploying and self-hosting DriftHeal Proxy under your own infrastructure and agreements.

---

## 4. Account Registration, Security & User Responsibilities

4.1. You agree to provide accurate, current, and truthful registration information and not to impersonate any person, register fraudulent accounts, or create multiple accounts to evade limits, restrictions, suspensions, or bans.

4.2. You are **solely and exclusively responsible** for:
- Maintaining the confidentiality and security of your password, authenticator app (TOTP) device, single-use recovery codes, session cookies, scoped API tokens, endpoint signing secrets, and webhook target credentials;
- Promptly revoking any compromised API token or session and rotating affected secrets;
- All activities, requests, webhook ingestions, transformations, tunnel connections, and deliveries occurring under your account, whether authorized by you or resulting from your failure to safeguard your credentials;
- Configuring accurate JSON Schemas, mask paths, retention windows, drift policies, and destination URLs;
- Ensuring that your downstream webhook destinations deduplicate events (delivery is **at-least-once**; duplicate deliveries may occur).

4.3. If you lose both your TOTP authenticator device and all single-use recovery codes, the Operator has **no obligation** to recover, reset, or unlock your account, and may refuse recovery requests to protect security.

4.4. When using the `driftheal` CLI tunnel feature, you are solely responsible for the local loopback target URL you explicitly supply, the security of your local machine and local services, and any data forwarded to or returned by that local service.

---

## 5. Acceptable Use Policy (Prohibited Conduct)

You must NOT use, or permit any third party to use, the Service to:

1. Violate any applicable local, national, or international law, statute, ordinance, regulation, or third-party right (including privacy, data protection, intellectual property, telecommunications, or anti-spam laws);
2. Ingest, relay, store, or trigger malicious, unlawful, fraudulent, defamatory, harassing, hateful, abusive, phishing, scam, spam, malware, ransomware, spyware, or exploit payloads;
3. Attempt to probe, scan, test the vulnerability of, bypass, or defeat any security, authentication, rate-limiting, Cloudflare Turnstile, CORS/CSP, sandbox, worker-thread, or SSRF control of the Service or any third-party system;
4. Configure webhook targets aimed at internal, loopback, private, link-local, cloud-metadata, or unauthorized third-party hosts, or use the Service as an open relay, traffic amplifier, proxy anonymizer, or DDoS/flooding vector;
5. Exploit JSONata transformations, oversized payloads, malformed requests, automated bots, or rapid retries to degrade, destabilize, crash, exhaust compute/memory/database quotas, or interfere with other users' use of the Service;
6. Reverse engineer, scrape, mirror, benchmark without consent, tamper with, or extract underlying infrastructure, keys, or data belonging to the Operator or other users (outside permitted review of the public open-source code under Apache 2.0);
7. Transmit deceptive headers, forged webhook signatures, or unauthorized third-party traffic without the explicit permission of the data source and destination owner;
8. Use the Service for commercial resale, white-labeling, sublicensing, or as a hosted backend for paying customers;
9. Engage in any conduct that the Operator reasonably determines poses a legal, financial, reputational, security, abuse, or operational risk to the Operator, hosting providers, or other users.

---

## 6. Monitoring, Enforcement, Suspension & Permanent Ban

6.1. Although the Operator does not actively monitor the encrypted contents of every webhook payload, the Operator reserves the right (without any obligation) to inspect metadata, traffic patterns, security logs, rate-limit events, abuse reports, or operational metrics to detect violations, protect infrastructure, respond to incidents, or comply with legal obligations.

6.2. **Immediate Action Without Notice:** If the Operator determines or reasonably suspects—**in its sole and absolute discretion**—that you have violated these Terms, submitted prohibited data, triggered abusive or anomalous traffic, created a security risk, posed a potential legal exposure, or breached hosting-provider terms (e.g., Render, Neon, Cloudflare, or Brevo), the Operator may **immediately, at any time, and without prior notice or explanation**:
- Suspend, restrict, throttle, or disable your account or specific endpoints;
- Revoke active sessions, scoped API tokens, and WSS tunnel connections;
- Quarantine, block, purge, scrub, or permanently delete webhook events, schemas, rules, configurations, or account data;
- **Permanently ban and terminate your account** and block associated emails, IP ranges, or identifiers from re-registering;
- Report suspected unlawful activity, attacks, or severe abuse to hosting providers, network operators, or competent authorities where legally appropriate or required.

6.3. Suspension, restriction, deletion, or permanent termination under this Section gives rise to **zero liability, compensation, damages, service credit, or right of appeal or reinstatement** against the Operator.

---

## 7. Service Availability, Maintenance, Quotas & Discontinuation

7.1. The Service runs on free/best-effort cloud infrastructure and **carries NO Service Level Agreement (SLA), uptime guarantee, latency guarantee, delivery guarantee, throughput guarantee, or backup/disaster-recovery guarantee**.

7.2. The Service may experience cold starts, throttling, sleep cycles, downtime, data loss, database resets, queue delays, crashes, configuration errors, or maintenance lockouts (`MAINTENANCE_MODE`) at any time without notice.

7.3. The Operator reserves the absolute right to impose or modify resource quotas (including endpoints per account, active sessions, payload size, retention windows, rate limits, JSONata worker limits, and API token lifetimes) and to modify, suspend, disable, or **permanently discontinue all or any part of the Service** (including deleting all stored evaluation data) at any time, with or without notice, without any liability to you.

7.4. You are solely responsible for keeping independent copies of any schemas, rules, configurations, or non-sensitive test data you care about.

---

## 8. Data Handling, Retention & Account Erasure

8.1. Information collection, encryption, cookie usage, third-party sub-processors, retention intervals, and account erasure procedures are described in the [Privacy Policy](PRIVACY.md).

8.2. Expired webhook events and expired sessions are subject to automatic cleanup based on endpoint retention settings and scheduled maintenance jobs. Once purged or erased, data **cannot be recovered**.

8.3. You may initiate irreversible account erasure through the dashboard's **Privacy & Data Erasure** tab, which removes personal identifiers, credentials, MFA secrets, tokens, endpoints, rules, and webhook payload contents while retaining pseudonymous audit records as explained in the [Privacy Policy](PRIVACY.md).

---

## 9. Third-Party Services & User-Configured Destinations

9.1. The Service relies on third-party infrastructure and optional integrations, including Render, Neon (PostgreSQL), Cloudflare Turnstile, Brevo, and—where configured—Telegram Bot API and external OpenAI-compatible AI endpoints.

9.2. The Operator does **not** own, control, endorse, or guarantee the availability, accuracy, security, or privacy practices of any third-party service or any destination URL configured by you. You agree that the Operator has zero liability for any failure, outage, breach, data loss, delay, or action caused by any third party or by your configured webhook sources or destinations.

---

## 10. Intellectual Property & Feedback

10.1. Except for rights expressly granted under the Apache License 2.0 for the public source code and your ownership of data you lawfully submit, the Operator retains all right, title, and interest in and to the hosted Service, branding, "DriftHeal" and "DriftHeal Proxy" names, logo, design, documentation, and operational infrastructure. No trademark license is granted.

10.2. If you voluntarily submit feedback, bug reports, suggestions, or feature ideas regarding the Service or software, you grant the Operator a perpetual, irrevocable, worldwide, royalty-free, transferable, sublicensable license to use, modify, incorporate, and distribute such feedback without obligation, attribution, or compensation to you.

---

## 11. Disclaimers of Warranties

**TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW**, THE SERVICE, DASHBOARD, API, WEBHOOK PROCESSING, DELIVERY WORKER, AUTO HEAL LOGIC, AI SUGGESTIONS, JSONATA TRANSFORMS, CLI TUNNEL RELAY, DOCUMENTATION, AND ALL CONTENT ARE PROVIDED **"AS IS"**, **"AS AVAILABLE"**, AND **"WITH ALL FAULTS"**, WITHOUT WARRANTY, CONDITION, OR REPRESENTATION OF ANY KIND—WHETHER EXPRESS, IMPLIED, STATUTORY, OR OTHERWISE.

THE OPERATOR EXPRESSLY DISCLAIMS ALL IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE, NON-INFRINGEMENT, ACCURACY, COMPLETENESS, RELIABILITY, SECURITY, UNINTERRUPTED OPERATION, ERROR-FREE PERFORMANCE, DATA INTEGRITY, AND FREEDOM FROM VIRUSES, DEFECTS, OR UNAUTHORIZED ACCESS. NO ADVICE OR INFORMATION OBTAINED FROM THE OPERATOR OR THROUGH THE SERVICE (INCLUDING OPTIONAL AI OR SCHEMA SUGGESTIONS) CREATES ANY WARRANTY NOT EXPRESSLY STATED IN THESE TERMS.

Full technical and risk disclaimers appear in the [Disclaimer](DISCLAIMER.md), which is incorporated herein by reference.

---

## 12. Limitation of Liability

**TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW:**

12.1. **Exclusion of Damages:** IN NO EVENT SHALL THE OPERATOR, `SametESR1997`, OR ANY CONTRIBUTOR, MAINTAINER, AFFILIATE, OR INFRASTRUCTURE PROVIDER BE LIABLE TO YOU OR ANY THIRD PARTY FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, EXEMPLARY, PUNITIVE, OR ENHANCED DAMAGES, OR FOR ANY LOSS OF DATA, LOSS OF WEBHOOK EVENTS, DUPLICATE OR FAILED DELIVERIES, LOSS OF PROFITS, LOSS OF REVENUE, LOSS OF BUSINESS OR GOODWILL, WORK STOPPAGE, SERVICE INTERRUPTION, SITE CRASH, DOWNTIME, SECURITY INCIDENT, COMPUTER FAILURE, REGULATORY FINE, PENALTY, OR COST OF PROCUREMENT OF SUBSTITUTE SERVICES, ARISING OUT OF OR RELATING TO THESE TERMS OR THE USE OF (OR INABILITY TO USE) THE SERVICE—EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES AND REGARDLESS OF THE LEGAL THEORY (CONTRACT, TORT, NEGLIGENCE, STRICT LIABILITY, STATUTORY, OR OTHERWISE).

12.2. **Aggregate Liability Cap:** BECAUSE THE HOSTED SERVICE IS PROVIDED FREE OF CHARGE AS AN EVALUATION AND DEMO INSTANCE, THE OPERATOR'S **TOTAL, CUMULATIVE, AGGREGATE LIABILITY** FOR ALL CLAIMS, DEMANDS, AND CAUSES OF ACTION ARISING OUT OF OR RELATING TO THESE TERMS OR THE SERVICE SHALL **NOT EXCEED THE GREATER OF (A) ZERO U.S. DOLLARS ($0.00) OR (B) THE TOTAL AMOUNT ACTUALLY PAID BY YOU DIRECTLY TO THE OPERATOR FOR ACCESS TO THE HOSTED SERVICE DURING THE TWELVE (12) MONTHS IMMEDIATELY PRECEDING THE EVENT GIVING RISE TO THE CLAIM**.

12.3. **Essential Basis of the Bargain:** You acknowledge that the Operator offers the hosted Service free of charge in explicit reliance upon the warranty disclaimers, prohibited-data restrictions, and liability limitations in these Terms and the [Disclaimer](DISCLAIMER.md), which form an essential basis of the agreement and reflect an allocation of risk without which the Service would not be provided.

12.4. **Non-Waivable Statutory Rights:** Certain jurisdictions do not allow the exclusion or limitation of specific warranties or liabilities (such as liability for intentional misconduct, gross negligence, or death/personal injury caused by negligence). Nothing in these Terms excludes or limits any liability solely to the extent such exclusion or limitation is strictly prohibited by non-waivable applicable law; in such case, the Operator's liability is limited to the minimum extent permitted by that law.

---

## 13. Indemnification

To the maximum extent permitted by applicable law, you agree to **defend, indemnify, and hold harmless** the Operator (`SametESR1997`), contributors, maintainers, and hosting/service partners from and against any and all claims, demands, lawsuits, regulatory inquiries, investigations, fines, penalties, damages, losses, liabilities, settlements, costs, and expenses (including reasonable attorneys' and legal fees) arising out of or relating to:
- (a) Your access to or use (or misuse) of the Service or any CLI tunnel;
- (b) Any webhook payload, header, schema, rule, destination URL, or personal/third-party/prohibited data you transmit, store, forward, or process through the Service;
- (c) Your actual or alleged violation of these Terms, the [Privacy Policy](PRIVACY.md), the [Disclaimer](DISCLAIMER.md), or any applicable law (including GDPR, KVKK, PCI-DSS, HIPAA, anti-spam, or intellectual property laws);
- (d) Any dispute between you and your customers, webhook providers, destination operators, or any third party.

The Operator reserves the right, at your expense, to assume the exclusive defense and control of any matter otherwise subject to indemnification by you, and you agree to cooperate fully with such defense.

---

## 14. Force Majeure

The Operator shall have zero liability or responsibility for any failure, delay, outage, data loss, or inability to perform resulting from causes beyond the Operator's reasonable control, including acts of God, natural disasters, war, terrorism, civil unrest, labor disputes, pandemics, power or telecommunications failures, internet routing disruptions, DDoS or cyberattacks, cloud/database/email provider outages (including Render, Neon, Cloudflare, or Brevo), government orders, embargoes, or changes in law.

---

## 15. Modifications to These Terms (User Duty to Monitor)

15.1. The Operator reserves the right, in its sole discretion, to **revise, amend, replace, or update these Terms, the [Privacy Policy](PRIVACY.md), and the [Disclaimer](DISCLAIMER.md) at any time** to reflect changes in features, security practices, infrastructure, third-party providers, legal requirements, or operational policies.

15.2. Updated documents take effect upon posting to the repository (`main` branch) and/or the Service with an updated **Last Updated** / **Document Version** date, except where applicable law mandates prior individual notice.

15.3. **It is strictly your sole responsibility to periodically check and review these Terms, the [Privacy Policy](PRIVACY.md), and the [Disclaimer](DISCLAIMER.md) for updates.** Your continued access to or use of the Service after any update constitutes your binding acceptance of the revised documents. If you do not agree to any updated terms, you must immediately stop using the Service and erase your account.

---

## 16. Termination by You & Survival

16.1. You may terminate your use of the Service at any time by discontinuing access and using the **Privacy & Data Erasure** function in the dashboard to erase your account.

16.2. Sections 2, 3, 4.2–4.4, 5, 6.3, 7, 9, 10, 11, 12, 13, 14, 15, 16.2, 17, and 18 (and any provision that by its nature should survive) survive any suspension, ban, account erasure, termination, or discontinuation of the Service.

---

## 17. Dispute Resolution, Pre-Claim Notice, Limitations & Governing Law

17.1. **Mandatory Informal Resolution First:** Before initiating any formal legal, administrative, regulatory, or arbitration proceeding against the Operator, you agree to send a detailed written notice to **`driftheal-help@outlook.com`** describing the nature of the issue, relevant account/event identifiers (never passwords or secrets), and requested relief, and to engage in good-faith informal efforts to resolve the matter for **at least thirty (30) calendar days** from receipt of that notice. Satisfaction of this step is a mandatory condition precedent to any formal claim to the maximum extent permitted by law.

17.2. **Governing Law:** To the maximum extent permitted by applicable law, these Terms and any dispute arising out of or relating to the Service shall be governed by and construed in accordance with the applicable laws of the Operator's jurisdiction, without regard to conflict-of-laws principles, except to the extent non-waivable mandatory law requires otherwise.

17.3. **Class-Action & Representative-Action Waiver:** To the maximum extent permitted by applicable law, any claim must be brought **solely in your individual capacity** and not as a plaintiff, claimant, or class member in any purported class, consolidated, collective, or representative proceeding.

17.4. **Time Limit to Bring Claims:** To the maximum extent permitted by applicable law, any cause of action or claim arising out of or relating to these Terms or the Service must be formally filed within **one (1) year** after the event giving rise to the claim occurred; otherwise, such claim is permanently barred.

---

## 18. General Provisions

18.1. **Severability:** If any provision of these Terms is held invalid, unlawful, void, or unenforceable by a competent authority, that provision shall be enforced to the maximum extent permissible (or narrowly modified/severed only to the extent required), and **all remaining provisions shall remain in full force and effect**.

18.2. **No Waiver:** Any failure or delay by the Operator in enforcing any right or provision under these Terms shall not constitute a waiver of that right or any subsequent enforcement.

18.3. **Assignment:** You may not assign, transfer, or sublicense your account or rights under these Terms without the Operator's prior written consent. The Operator may freely assign or transfer these Terms and the Service in connection with any restructuring, transfer of repository/project ownership, or discontinuation.

18.4. **Entire Agreement & Language:** These Terms, together with the [Privacy Policy](PRIVACY.md) and [Disclaimer](DISCLAIMER.md), constitute the entire agreement between you and the Operator regarding the hosted Service and supersede all prior communications or understandings. The **English-language version** is the sole authoritative and controlling version of these documents; any UI labels shown in other languages are for convenience only.

18.5. **Contact Information:** For questions, abuse reports, security-related non-vulnerability inquiries, or legal notices regarding these Terms, contact **`driftheal-help@outlook.com`**. Do **not** submit vulnerabilities, secrets, or sensitive customer payloads by email or public GitHub issues; use GitHub's private **Security Advisories** workflow described in [SECURITY.md](SECURITY.md).
