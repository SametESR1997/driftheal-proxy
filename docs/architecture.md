# DriftHeal Proxy — Webhook Ingestion, Verification, and Dashboard Architecture

> This document outlines the initial design and security boundaries. Hosting, PostgreSQL provider, authentication service, notification channel, ORM, and queue infrastructure have not yet been finalized.

## 1. Hono Webhook Ingestion and Verification Flow

### Middleware and route order

A global JSON parser middleware is **not applied to webhook routes**.

```text
1. requestId()                  → Trace ID (contains no PII)
2. timeout()                    → Slow-request protection
3. bodyLimit({ maxSize })       → Reject oversized payloads with 413 before buffering
4. Read raw body as bytes       → new Uint8Array(await c.req.arrayBuffer())
5. Fetch endpoint record        → Return 404 if missing or inactive
6. Verify provider authenticity → BEFORE JSON parsing (missing config: 500, invalid: 401)
7. Strict UTF-8 + JSON parse    → Return 400 if invalid
8. Extract idempotency key      → Provider event/header (otherwise null)
9. Durable write (BYTEA)        → Return 503 on failure; never return 202
   ├─ Duplicate key             → 200 { status: "duplicate", eventId }
   └─ New record                → 202 { status: "accepted", eventId }
10. Async processor             → Ajv validation, known JSONata rule or Safe Mode queue, SSRF-protected delivery
```

### Provider verification methods

| Provider | Method | Raw body required? | Critical rule |
| --- | --- | --- | --- |
| `custom` | Shared secret header (e.g., `X-Webhook-Secret`) | No (stored anyway) | SHA-256 + `timingSafeEqual`; empty secret = fail-closed (`500`) |
| `n8n` | Header Auth, Bearer Auth, or Basic Auth | No | Header names are read case-insensitively |
| `make` | Shared header (exact value match) | No | Full value is matched including any `Bearer ` prefix |
| `zapier` | Header Auth or Basic Auth | No | Compares the full `user:pass` since passwords may contain `:`; white-label Zapier requires Standard Webhooks |
| `shopify` | `X-Shopify-Hmac-SHA256` (HMAC-SHA256, base64) | Yes | **base64**, not hex; respond within 5 seconds |
| `stripe` | `Stripe-Signature` (`t=...,v1=...`) | Yes | HMAC-SHA256 (hex) over `t.rawBody`; ignore `v0`; timestamp tolerance (default 300 s) and multiple `v1` rotation |

Source provider signature headers and secret headers are **never forwarded** to the target service. A separate verification contract (optional target secret header/signature) is defined for the transformed payload sent to the destination.

### Hono adapter draft (after dependency approval)

```ts
app.post(
  '/w/:endpointId',
  bodyLimit({
    maxSize: 1024 * 1024,
    onError: (c) => c.json({ status: 'error', reason: 'payload_too_large' }, 413),
  }),
  async (c) => {
    const endpoint = await endpointStore.findById(c.req.param('endpointId'))
    if (!endpoint || !endpoint.active) {
      return c.json({ status: 'error', reason: 'not_found' }, 404)
    }

    const rawBody = new Uint8Array(await c.req.arrayBuffer())
    const result = await ingestWebhook({
      endpoint,
      headers: c.req.raw.headers,
      rawBody,
      store: webhookStore,
    })
    return c.json(result.body, result.status)
  },
)
```

> Note: The `Hono` API exposes Web `Headers` (case-insensitive) via `c.req.raw.headers`. In Node.js, sending a body through `app.request()` in tests may require `duplex: 'half'`.

## 2. Initial Data Model (PostgreSQL Target)

- `users`: `id`, `email` (`NULL` on erasure), `name` (`NULL` on erasure), `created_at`, `erased_at`.
- `endpoints`: `id`, `owner_id`, `name`, `provider`, `target_url`, `auth_config_encrypted`, `target_secret_encrypted`, `mode` (`safe` | `auto_heal`), `golden_schema` (`jsonb`), `active`, `retention_days`, `created_at`, `updated_at`.
- `healing_rules`: `id`, `endpoint_id`, `schema_fingerprint`, `jsonata_expression`, `explanation`, `status` (`proposed` | `approved` | `rejected` | `superseded`), `version`, `usage_count`, `approved_by`, `created_at`. Previous versions are preserved.
- `webhook_events`: `id`, `endpoint_id`, `idempotency_key` (`UNIQUE (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL`), `content_type`, `safe_headers` (`jsonb`), `raw_body` (`bytea`), `raw_body_sha256`, `transformed_body` (`jsonb`), `rule_id`, `status` (`accepted` | `valid` | `healed` | `drift_detected` | `delivered` | `retrying` | `dlq`), `auth_status`, `received_at`, `expires_at`, `erased_at`.
- `delivery_attempts`: `id`, `event_id`, `attempt_number`, `status_code`, `error_code`, `duration_ms`, `attempted_at` (stores no raw PII).
- `audit_logs`: `id`, `user_ref` (`sha256(user_id)` — no FK), `action`, `resource_type`, `resource_id`, `created_at`.

## 3. React Admin Dashboard (Mobile-First)

Four single-column core views usable on a phone screen:

1. **Endpoints list / create**: Provider selection (`custom` first), target URL, mode (`Safe Mode` default), proxy URL copy. Secrets are **never returned** by the API after saving (only "configured / no last-4 preview / rotate" status is displayed).
2. **Golden Schema view**: Inspect, edit, and approve the schema draft inferred from sample events.
3. **Event stream**: Status filter (`accepted`, `delivered`, `drift_detected`, `dlq`), masked payload preview, delivery attempt history, and controlled `Replay` button.
4. **Drift review (Safe Mode)**: Old schema vs. new structure diff (masked), proposed JSONata expression, schema validation result, and explicit `Approve` / `Reject` actions. Can use `useActionState` for approval forms, `useId` for accessible labels, and `useOptimistic` for status updates.

## 4. Privacy and Security Controls

- **Log and AI protection**: Raw bodies, `authorization`, `cookie`, secret headers, and email/card/phone fields inside error objects are never sent to logs or LLMs without passing through `maskForLogOrAi`.
- **Data minimization and erasure**: Soft delete (`deleted_at`) is not erasure; on erasure, PII fields (`raw_body`, `transformed_body`, `email`, `name`) are cleared or set to `NULL`, and `erased_at` is populated. Backup retention is aligned with the erasure SLA.
- **Session tokens**: If JWTs are used, never put email or name in the payload (only a short-lived `userId` or opaque session token).
- **SSRF protection (mandatory before delivery)**: Allow `https:` only (`http:` only if explicitly enabled for local development); block `localhost`, private IPv4/IPv6 ranges, link-local addresses, and cloud metadata (`169.254.169.254`); pin DNS resolution results (DNS rebinding protection); disable automatic HTTP redirects.
- **JSONata safety**: `eval()` / `new Function()` are forbidden. Expression size, execution time, memory, and allowed functions are constrained; outputs are re-validated against Ajv.
- **Tenant isolation**: All management and replay queries are scoped by `owner_id` (and `tenant_id` in the future).

## 5. Open Decisions

| Topic | Status |
| --- | --- |
| Initial target segment (n8n/Make/Shopify vs. developer teams) | Open |
| Hosting and PostgreSQL provider | Open |
| Authentication method/service | Open |
| Notification/approval channel (Telegram vs. PWA/email) | Open |
| Domain, branding, and pricing | Open |
| ORM and durable queue selection | Open |
