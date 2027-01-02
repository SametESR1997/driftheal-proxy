# Production Operations Runbook

This runbook covers day-two operation of DriftHeal Proxy v0.7.4 in production. For encryption key rotation and Secret v2 AAD migration procedures, see [Key Rotation & Secret Migration](security/key-rotation.md).

## 1. Health endpoints and `/health` version exposure

| Endpoint | Auth | Normal | Maintenance (`MAINTENANCE_MODE=1`) | Purpose |
| --- | --- | --- | --- | --- |
| `GET /health` | Public | `200 { status: "ok", version }` | `200 { status: "ok", version }` | Container/load-balancer liveness check |
| `GET /ready` | Public | `200` (DB reachable) / `503` | `503` (`Retry-After: 300` default) | Readiness / dependency check |
| `GET /metrics` | `Bearer $METRICS_TOKEN` | `200` Prometheus text (`no-store`) | `503` (`Retry-After: 300` default) | Observability scraping |

**Intentional `/health` version field (H-04):** Returning `APP_VERSION` on anonymous `GET /health` is an intentional deployment-verification decision. The repository is public and the web client already exposes `appVersion` in `/api/config`.

## 2. Maintenance mode

- Set `MAINTENANCE_MODE=1` (default when `NODE_ENV=production` unless explicitly set to `0`).
- `GET /health` continues returning `200` so hosting platforms do not crash-loop the container during planned maintenance.
- All other routes — including `GET /ready`, `GET /metrics`, `/api/*`, `/w/:endpointId`, `/webhooks/telegram`, and HTML pages — return `503` with `Cache-Control: no-store` and `Retry-After` set from `MAINTENANCE_RETRY_AFTER_SEC` (default `300`, valid range `30`–`86400`).
- **Alerting impact:** Expect `/ready` and `/metrics` monitors to alert while maintenance mode is active. Silence readiness/scrape alerts during scheduled windows; keep liveness (`/health`) enabled.
- **Enter/exit verification:**
  1. Set `MAINTENANCE_MODE=1` (optionally `MAINTENANCE_RETRY_AFTER_SEC=120`) and redeploy/restart.
  2. Confirm `GET /health` → `200`, `GET /ready` → `503` with expected `Retry-After`.
  3. After maintenance completes, set `MAINTENANCE_MODE=0` and redeploy/restart.
  4. Verify `GET /ready` → `200`, run post-deploy checks below, and re-enable alerts.

## 3. Process-local state and scaling limits

The following mechanisms live inside each Node.js process and are **not** shared across replicas:

- **Rate limits:** All limits (`AUTH_RATE_LIMIT_MAX`, `WEBHOOK_RATE_LIMIT_MAX`, `WEBHOOK_PRE_AUTH_RATE_LIMIT_MAX`, `WEBHOOK_AUTH_FAILURE_RATE_LIMIT_MAX`, `REPLAY_EVENTS_RATE_LIMIT_MAX`, MFA, password-reset, privacy, compute-heavy, Telegram, CSP reports) are stored per instance in bounded LRU maps. With `N` replicas, the effective cluster-wide ceiling can reach `N × configured_limit`.
- **JSONata worker pool:** `JSONATA_WORKER_POOL_SIZE` (1–4, default 2), max 32 queued jobs per instance. Each worker enforces memory, stack, sequence, and timeout bounds.
- **Delivery worker & lease heartbeat:** Each instance polls PostgreSQL with `FOR UPDATE SKIP LOCKED` and fencing generations (`lease_generation`, `lease_owner`, `lease_expires_at`). Worker lease defaults to `WORKER_LEASE_MS=60000` with periodic batch heartbeats every `leaseMs / 3`. Fence losses never overwrite newer leases and are tracked via `driftheal_fenced_events_total`.
- **Retention & purge:** Runs at startup and every 6 hours (`purgeExpiredEvents` and `purgeExpiredSessions`). Expired event bodies are scrubbed to `status = 'erased'`; erased events older than 30 days, expired password-reset codes, and audit logs older than 365 days are hard-deleted. Tracked via `driftheal_retention_purged_total{outcome="events"|"sessions"}`.
- **WSS CLI tunnels:** Active WebSocket connections are held in memory per instance. Run a single instance for predictable tunnel routing until a shared relay is introduced.

## 4. Event read-path decryption self-healing (H-03)

When `PostgresStore` encounters an event whose encrypted payload cannot be decrypted (corrupt ciphertext or missing key):

- **Worker claim (`listDueEvents`):** The row is atomically moved to `status = 'dlq'`, `last_error = 'payload_decryption_failed'` without blocking other events in the batch.
- **Dashboard/API read (`GET /api/events`, `GET /api/events/:id`):** The same idempotent `markEventPayloadFailure` guard isolates the row to `dlq` and returns a safe empty body (`rawBody` empty) so one corrupt row never breaks the list view.
- Both paths increment `driftheal_payload_decrypt_failures_total{outcome="read"|"claim"}` and emit a structured error log (`errorCode: "payload_decryption_failed"`). Moving this read-path mutation into a dedicated background repair sweep is tracked as a future enhancement.

## 5. Dead-letter queue (DLQ) inspection and replay procedure

1. **Inspect before replaying:** Filter events by `status=dlq` in the dashboard or CLI (`driftheal events list --status dlq`). Confirm the root cause (`lastError`, e.g., downstream 5xx outage resolved, `target_secret_decrypt_failed` fixed, or `schema_drift` approved).
2. **Dry-run first:** Always call batch replay with `dryRun: true` (max 25 event IDs per batch):
   - UI: Select events (max 25) → click **Preview batch** → verify eligible vs skipped counts.
   - API: `POST /api/events/replay-batch` with `{ "eventIds": [...], "dryRun": true }`.
3. **Drain gradually:** Replay in small batches (10–25 events) and monitor:
   - `driftheal_queue_depth` and `driftheal_dlq_depth`
   - `driftheal_retries_total`, `driftheal_deliveries_succeeded_total`, `driftheal_deliveries_failed_total`
   - `driftheal_fenced_events_total` (unexpected spikes indicate lease pressure or long downstream timeouts)
4. **Stop a replay storm:** Pause replay calls, verify downstream rate limits/health, and if needed set the affected endpoint to `active: false` via `PATCH /api/endpoints/:id` or enter `MAINTENANCE_MODE=1`. Because delivery is at-least-once, downstream consumers must deduplicate via `x-driftheal-event-id` / provider idempotency key.

## 6. Post-deploy health checklist

1. Verify migration startup logs show all SQL migrations (through `017_rule_backfill_index.sql`) applied cleanly.
2. Check `GET /health` returns `200` with the expected `version` (`0.7.4`).
3. Check `GET /ready` returns `200` (`{ "status": "ready" }`).
4. Confirm `GET /metrics` (with `Bearer $METRICS_TOKEN`) serves `driftheal_queue_depth`, `driftheal_dlq_depth`, and no unexpected spikes in `driftheal_payload_decrypt_failures_total`, `driftheal_fenced_events_total`, or `driftheal_secret_v1_fallback_total`.
5. Send a controlled test webhook to a non-production/test endpoint and verify `202 Accepted` → `delivered` attempt recorded.
6. Check structured JSON logs for startup warnings (especially `driftheal_secret_v1_fallback_total` if Secret v2 migration has not been run yet).

## 7. Operator audit log SQL runbook (DH-05)

DriftHeal Proxy currently uses a single-owner account model with no platform-admin HTTP role. Do **not** expose `audit_logs` via a broad HTTP endpoint. Authorized database operators may inspect pseudonymized audit entries using read-only, parameterized `psql` queries:

```sql
-- Connect with a read-only database role when available.
-- Recent entries for one pseudonymized account (user_ref = sha256Hex(userId)):
\set user_ref '<64-char-sha256-hex>'
\set limit_rows 50
\set offset_rows 0

SELECT id, user_ref, action, resource_type, resource_id, metadata, created_at
FROM audit_logs
WHERE user_ref = :'user_ref'
ORDER BY created_at DESC, id DESC
LIMIT :limit_rows OFFSET :offset_rows;
```

Filter by action and time window:

```sql
\set action_name 'account.erased'
\set from_ts '2027-01-01T00:00:00Z'
\set to_ts '2027-01-31T23:59:59Z'

SELECT id, user_ref, action, resource_type, resource_id, metadata, created_at
FROM audit_logs
WHERE action = :'action_name'
  AND created_at >= :'from_ts'::timestamptz
  AND created_at <= :'to_ts'::timestamptz
ORDER BY created_at DESC, id DESC
LIMIT 100 OFFSET 0;
```

**Data-handling semantics:**
- `audit_logs` has no foreign key to `users`, so pseudonymized records (`user_ref = sha256(userId)`) survive account erasure (`account.erased`).
- Entries must never contain raw webhook payloads, plaintext emails, passwords, API tokens, session tokens, or TOTP seeds.
- Retention purges rows older than **365 days** during `purgeExpiredEvents`.

## 8. Known operational & security limitations (H-06)

- **Per-process rate limits:** As noted above, rate limits are not shared across multiple replicas.
- **Lost TOTP device + lost recovery codes:** There is intentionally no self-service MFA reset or admin bypass route. Password reset does not disable TOTP. Operators/users must store recovery codes safely outside the device.
- **At-least-once delivery:** Fencing prevents stale workers from overwriting newer database state; it does not provide exactly-once external HTTP delivery.
- **Large-table index creation:** `src/db/migrate.ts` wraps each migration in a transaction. For very large existing `webhook_events` tables, pre-create `webhook_events_drift_backfill_idx` manually with `CREATE INDEX CONCURRENTLY` before upgrading.
