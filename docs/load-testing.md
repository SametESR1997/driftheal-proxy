# Load & Stress Testing

DriftHeal Proxy includes a zero-dependency local load/smoke harness in [`scripts/load-test.ts`](../scripts/load-test.ts).

## Safety Rules

- Run this script **only** against an in-process local instance and local/ephemeral PostgreSQL database.
- Never target the public Render demo or any third-party webhook destination.

## Running

Smoke test (in-memory store):

```bash
pnpm run test:load
```

Smoke test against local PostgreSQL:

```bash
DATABASE_URL=postgresql://postgres@127.0.0.1:5432/driftheal_test pnpm run test:load
```

Larger local benchmark:

```bash
node scripts/load-test.ts --full
```

The full run sends 1,000 locally generated requests for each Standard Webhooks algorithm and reports throughput and p99 latency separately.

## Scenarios Covered

1. **Webhook ingestion (`webhook_ingestion`)**: valid payloads (`202`), invalid secrets (`401`), oversized bodies (`413`), and duplicate idempotency keys (`200`) executed concurrently.
2. **Standard Webhooks (`standard_webhooks_v1`, `standard_webhooks_v2a`)**: separate throughput and latency measurements for HMAC-SHA256 and Ed25519 verification, including p50/p95/p99.
3. **Delivery worker (`delivery_worker_rounds`)**: batched draining with `200` and `500` responses, exponential backoff retry, and DLQ transition.
4. **JSONata worker thread pool (`jsonata_sandbox`)**: valid transform, forbidden function rejection (`$eval`), and post-transform schema validation failure. The benchmark includes warm workers after the first transform.
5. **Database cleanup**: when `DATABASE_URL` is set, test data is erased via `eraseUserAccount()` after measurements complete.

## Interpreting Results

The script outputs JSON containing:

- `requests`, `ok`, `failed`, `rps`
- `avgMs`, `p50Ms`, `p95Ms`, `p99Ms`, `elapsedMs`
- `peakRssMb`, `cpuUserMs`, `cpuSystemMs`

Typical bottlenecks to watch:

- **JSONata pool saturation**: the default pool uses two persistent workers and accepts up to 32 queued transforms. Tune `JSONATA_WORKER_POOL_SIZE` from `1` to `4` only after measuring CPU and memory on the target instance; each worker has a `32 MB` old-generation cap. A full queue surfaces as a retryable busy result in worker delivery.
- **PostgreSQL connection pool sizing** under `--full` with high concurrency: adjust `pg.Pool` `max` relative to database plan limits.
- **Per-event encryption overhead**: AES-256-GCM encryption runs once per insert/update; CPU cost scales linearly with payload size.
