# Key Rotation and Secret v2 AAD Migration Runbook

DriftHeal Proxy maintains **two independent procedures**:

1. **Secret v2 AAD migration** — upgrades legacy context-free `v1:` endpoint/TOTP secrets to context-bound `v2:` AES-256-GCM envelopes using the *same* master key.
2. **Master key rotation** — re-encrypts event payloads, endpoint secrets, and active/pending TOTP seeds to a *new* `DRIFTHEAL_MASTER_KEY`.

Do **not** combine these procedures blindly into a single untested step. Run Secret v2 migration first (if any `v1:` secrets exist), verify it, and perform master key rotation independently.

> [!CAUTION]
> Losing `DRIFTHEAL_MASTER_KEY` without an offline vault backup (or the matching key in `DRIFTHEAL_PREVIOUS_MASTER_KEYS`) renders all encrypted webhook payloads, endpoint secrets, and active/pending TOTP seeds permanently undecryptable.

## Commands verified in `package.json`

| Command | Purpose |
| --- | --- |
| `pnpm run db:encrypt-payloads -- --migrate-secrets-v2 --dry-run` | Preview `v1:` → `v2:` secret migration without writing |
| `pnpm run db:encrypt-payloads -- --migrate-secrets-v2` | Migrate legacy `v1:` secrets in `endpoints` and `users` to `v2:` with context AAD |
| `pnpm run db:encrypt-payloads -- --rotate --dry-run` | Preview payload & secret re-encryption to the active key without writing |
| `pnpm run db:encrypt-payloads -- --rotate` | Re-encrypt payloads and stored secrets to the active key (uses `FOR UPDATE SKIP LOCKED`) |
| `pnpm run db:encrypt-payloads -- --verify-only` | Verify every payload and stored secret uses `v2:` and the active key + valid AAD |

All commands read `DATABASE_URL_UNPOOLED` (preferred) or `DATABASE_URL`, `DRIFTHEAL_MASTER_KEY`, and optionally `DRIFTHEAL_PREVIOUS_MASTER_KEYS`.

---

## Procedure A — Secret v2 AAD Migration (`v1:` → `v2:`)

Legacy `v1:` secrets lack resource/owner/purpose AAD. v0.7.4 reads `v1:` via a controlled fallback (counted in `driftheal_secret_v1_fallback_total`) and writes all new/updated secrets as `v2:`.

1. **Backup:** Take a verified PostgreSQL snapshot/backup before running writes.
2. **Deploy v0.7.4:** Keep your existing `DRIFTHEAL_MASTER_KEY`. Application reads continue working seamlessly via `v1:` fallback.
3. **Dry-run:**
   ```bash
   pnpm run db:encrypt-payloads -- --migrate-secrets-v2 --dry-run
   ```
   Review summary output: `total`, `migratedFromV1`, `alreadyV2`, `v1Remaining`, `failed`.
4. **Execute migration:**
   ```bash
   pnpm run db:encrypt-payloads -- --migrate-secrets-v2
   ```
   - Runs in a transaction with `FOR UPDATE SKIP LOCKED`.
   - Re-decrypts every newly encrypted `v2:` value with the exact context AAD (`endpoint:<id>|owner:<ownerId>|auth_config|target_secret` or `user:<id>|owner:<id>|totp_active|totp_pending`) before writing.
   - Any row that fails decryption is **not** overwritten or cleared; the transaction rolls back and exits non-zero.
5. **Verify:**
   ```bash
   pnpm run db:encrypt-payloads -- --verify-only
   ```
   Confirm `failed=0` and `secretsV1Remaining=0`.
6. **Monitor:** Confirm `driftheal_secret_v1_fallback_total` stops incrementing.
7. **Rollback / partial failure:** Because failed runs roll back the secret migration transaction and v0.7.4 still reads `v1:`, restore from backup only if external corruption occurred; otherwise inspect the logged `table`, `id`, and `column` (never log secret values), resolve the key/data issue, and re-run idempotently.

---

## Procedure B — Master Key Rotation

1. **Backup:** Take a verified PostgreSQL snapshot/backup and record the current `DRIFTHEAL_MASTER_KEY` securely in your secret manager.
2. **Generate a new 32-byte key:**
   ```bash
   node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
   ```
3. **Configure environment (zero downtime):**
   - Set `DRIFTHEAL_PREVIOUS_MASTER_KEYS` to the old key (comma-separated if chaining multiple).
   - Set `DRIFTHEAL_MASTER_KEY` to the new key.
4. **Deploy / restart** the application so new writes use the new active key while reads fall back to the previous key.
5. **Dry-run rotation:**
   ```bash
   pnpm run db:encrypt-payloads -- --rotate --dry-run
   ```
6. **Execute rotation:**
   ```bash
   pnpm run db:encrypt-payloads -- --rotate
   ```
   - Phase 1 migrates any legacy plaintext event rows (batches of 100, `FOR UPDATE SKIP LOCKED`).
   - Phase 2 re-encrypts event payloads (batches of 100, ordered by `id`, `FOR UPDATE SKIP LOCKED`) and then rotates `endpoints` (`auth_config_encrypted`, `target_secret_encrypted`) and `users` (`totp_secret_encrypted`, `totp_pending_secret_encrypted`).
   - **Important:** Rows locked by live workers during rotation are skipped. Re-run `--rotate` during low traffic if needed.
7. **Verify before removing old keys:**
   ```bash
   pnpm run db:encrypt-payloads -- --verify-only
   ```
   Confirm `failed=0` and `secretsV1Remaining=0`. Exit code is non-zero if any plaintext payload, `v1:` secret, wrong-context secret, or previous-key ciphertext remains.
8. **Remove `DRIFTHEAL_PREVIOUS_MASTER_KEYS`** only after step 7 passes cleanly.
9. **Rollback / failure handling:**
   - **Never** remove `DRIFTHEAL_PREVIOUS_MASTER_KEYS` if verification fails.
   - Stop rotation, review the logged failing record IDs/columns, and confirm both keys remain available so the live service continues decrypting both old and new rows.
   - Re-run `--rotate` after fixing the cause, or restore the pre-rotation DB backup paired with the original `DRIFTHEAL_MASTER_KEY`.

---

## Migration and backup-restore interaction (`015`–`017`)

Checked directly against the SQL files in `db/`:

- **`db/015_tighten_constraints.sql`:** Clamps legacy `endpoints.max_body_bytes > 1048576` to `1048576` and tightens `webhook_events.status` to exclude legacy `'valid'` and `'healed'`. If restoring a pre-0.7.2 backup, the script raises an exception only if rows still use `'valid'` or `'healed'`; inspect and update those rows before re-running migrations.
- **`db/016_indexes_and_retention.sql`:** Adds DLQ/expiry/erased/reset/audit indexes and drops redundant `webhook_events_due_idx` (covered by `webhook_events_due_lease_idx`). Idempotent on restore.
- **`db/017_rule_backfill_index.sql`:** Adds partial index `webhook_events_drift_backfill_idx` on `(endpoint_id, owner_id, schema_fingerprint) WHERE status = 'drift_detected'` and drops redundant `webhook_events_queue_idx` (verified via `EXPLAIN (ANALYZE, BUFFERS)` on PostgreSQL 18.7 to be a strict prefix of `webhook_events_due_lease_idx`). Safe and idempotent on empty and populated databases; pre-create with `CREATE INDEX CONCURRENTLY` manually for very large tables.
- Always pair a restored PostgreSQL backup with the exact `DRIFTHEAL_MASTER_KEY` (and any `DRIFTHEAL_PREVIOUS_MASTER_KEYS`) that was active when the backup was taken.
