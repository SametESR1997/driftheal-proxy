import assert from 'node:assert/strict'
import pg from 'pg'
import {
  createPayloadKeyRing,
  decryptPayloadBytes,
  decryptPayloadJson,
  encryptPayloadBytes,
  encryptPayloadJson,
  isEncryptedWithActiveKey,
  parsePreviousMasterKeys,
} from '../crypto/payload.ts'
import { parseMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { migrateSecretsToV2, rotateStoredSecrets, verifyStoredSecrets } from './secret-rotation.ts'
import { normalizeDatabaseUrl } from './config.ts'

const args = new Set(process.argv.slice(2))
const dryRun = args.has('--dry-run')
const verifyOnly = args.has('--verify-only')
const rotateKeys = args.has('--rotate')
const migrateSecretsV2 = args.has('--migrate-secrets-v2')
const BATCH_SIZE = 100

const rawDatabaseUrl = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL
if (!rawDatabaseUrl) {
  console.error('DATABASE_URL_UNPOOLED or DATABASE_URL is required')
  process.exit(1)
}
const activeKey = parseMasterKey(process.env.DRIFTHEAL_MASTER_KEY)
const previousKeys = parsePreviousMasterKeys(process.env.DRIFTHEAL_PREVIOUS_MASTER_KEYS)
const keyRing = createPayloadKeyRing(activeKey, previousKeys)

const pool = new pg.Pool({ connectionString: normalizeDatabaseUrl(rawDatabaseUrl) })

async function main() {
  let migrated = 0
  let rotated = 0
  let failed = 0
  let verified = 0

  if (verifyOnly) {
    const client = await pool.connect()
    try {
      const { rows } = await client.query(
        `SELECT id, owner_id, raw_body, raw_body_sha256, raw_body_encrypted,
                transformed_body, transformed_body_encrypted
         FROM webhook_events
         WHERE status <> 'erased'
         ORDER BY received_at ASC`,
      )
      for (const row of rows) {
        const eventId = String(row.id)
        const ownerId = String(row.owner_id)
        if (row.raw_body !== null || row.transformed_body !== null) {
          failed += 1
          console.error(`Plaintext payload still present for event ${eventId}`)
          continue
        }
        try {
          if (row.raw_body_encrypted) {
            if (!isEncryptedWithActiveKey(String(row.raw_body_encrypted), keyRing)) {
              throw new Error('payload_not_encrypted_with_active_key')
            }
            const bytes = decryptPayloadBytes(
              String(row.raw_body_encrypted),
              { eventId, ownerId, kind: 'raw_body' },
              keyRing,
            )
            if (sha256Hex(bytes) !== String(row.raw_body_sha256)) {
              throw new Error('sha256_mismatch')
            }
          }
          if (row.transformed_body_encrypted) {
            if (!isEncryptedWithActiveKey(String(row.transformed_body_encrypted), keyRing)) {
              throw new Error('payload_not_encrypted_with_active_key')
            }
            decryptPayloadJson(
              String(row.transformed_body_encrypted),
              { eventId, ownerId, kind: 'transformed_body' },
              keyRing,
            )
          }
          verified += 1
        } catch (err) {
          failed += 1
          console.error(
            `Verification failed for event ${eventId}: ${err instanceof Error ? err.message : 'decrypt_error'}`,
          )
        }
      }
      const secretVerification = await verifyStoredSecrets(client, activeKey)
      verified += secretVerification.verified
      failed += secretVerification.failures.length
      for (const item of secretVerification.failures) {
        console.error(`Verification failed for ${item.table} record ${item.id} field ${item.column}: not encrypted with active key and v2 AAD context`)
      }
      console.log(
        `Verification complete: verified=${verified} failed=${failed} secretsTotal=${secretVerification.total} secretsV1Remaining=${secretVerification.v1Remaining}`,
      )
      if (failed > 0) process.exitCode = 1
      return
    } finally {
      client.release()
    }
  }

  // Phase 1: Migrate legacy plaintext rows safely, verifying round-trip decryption before nulling plaintext.
  while (true) {
    const client = await pool.connect()
    let batchCount = 0
    try {
      await client.query('BEGIN')
      const { rows } = await client.query(
        `SELECT id, owner_id, raw_body, raw_body_sha256, raw_body_encrypted,
                transformed_body, transformed_body_encrypted
         FROM webhook_events
         WHERE status <> 'erased'
           AND (
             (raw_body IS NOT NULL AND raw_body_encrypted IS NULL)
             OR (transformed_body IS NOT NULL AND transformed_body_encrypted IS NULL)
           )
         ORDER BY received_at ASC
         LIMIT $1
         FOR UPDATE SKIP LOCKED`,
        [BATCH_SIZE],
      )
      batchCount = rows.length
      if (batchCount === 0) {
        await client.query('ROLLBACK')
        break
      }

      for (const row of rows) {
        const eventId = String(row.id)
        const ownerId = String(row.owner_id)
        try {
          let nextRawEnc = row.raw_body_encrypted as string | null
          let nextTransformedEnc = row.transformed_body_encrypted as string | null

          if (row.raw_body !== null && !nextRawEnc) {
            const rawBytes = new Uint8Array(row.raw_body as Buffer)
            const aad = { eventId, ownerId, kind: 'raw_body' as const }
            const encrypted = encryptPayloadBytes(rawBytes, aad, keyRing)
            const decrypted = decryptPayloadBytes(encrypted, aad, keyRing)
            assert.deepEqual(decrypted, rawBytes)
            assert.equal(sha256Hex(decrypted), String(row.raw_body_sha256))
            nextRawEnc = encrypted
          }

          if (row.transformed_body !== null && !nextTransformedEnc) {
            const aad = { eventId, ownerId, kind: 'transformed_body' as const }
            const encrypted = encryptPayloadJson(row.transformed_body, aad, keyRing)
            const decrypted = decryptPayloadJson(encrypted, aad, keyRing)
            assert.deepEqual(decrypted, row.transformed_body)
            nextTransformedEnc = encrypted
          }

          if (!dryRun) {
            await client.query(
              `UPDATE webhook_events
               SET raw_body_encrypted = $2::text,
                   raw_body = CASE WHEN $2::text IS NOT NULL THEN NULL ELSE raw_body END,
                   transformed_body_encrypted = $3::text,
                   transformed_body = CASE WHEN $3::text IS NOT NULL THEN NULL ELSE transformed_body END
               WHERE id = $1`,
              [eventId, nextRawEnc, nextTransformedEnc],
            )
          }
          migrated += 1
        } catch (err) {
          failed += 1
          console.error(
            `Migration failed for event ${eventId}: ${err instanceof Error ? err.message : 'encrypt_error'}`,
          )
          // Abort the batch so plaintext stays intact on any unexpected error.
          throw err
        }
      }

      if (dryRun) {
        await client.query('ROLLBACK')
        break
      }
      await client.query('COMMIT')
    } catch {
      await client.query('ROLLBACK')
      process.exitCode = 1
      break
    } finally {
      client.release()
    }
    if (batchCount < BATCH_SIZE) break
  }

  // Phase 1b: Optional standalone Secret v2 AAD migration (v1 -> v2 envelope with context AAD).
  if (migrateSecretsV2 && !rotateKeys && failed === 0) {
    const secretClient = await pool.connect()
    try {
      await secretClient.query('BEGIN')
      const secretResult = await migrateSecretsToV2(secretClient, activeKey, previousKeys, dryRun)
      migrated += secretResult.migratedFromV1
      if (secretResult.failures.length > 0) {
        failed += secretResult.failures.length
        for (const item of secretResult.failures) {
          console.error(`Secret v2 migration failed for ${item.table} record ${item.id} field ${item.column}`)
        }
        await secretClient.query('ROLLBACK')
        process.exitCode = 1
      } else if (dryRun) {
        await secretClient.query('ROLLBACK')
      } else {
        await secretClient.query('COMMIT')
      }
      console.log(
        `Secret v2 migration summary (dryRun=${dryRun}): total=${secretResult.total} migratedFromV1=${secretResult.migratedFromV1} alreadyV2=${secretResult.verified} v1Remaining=${secretResult.v1Remaining} failed=${secretResult.failures.length}`,
      )
    } catch (err) {
      await secretClient.query('ROLLBACK')
      failed += 1
      console.error(`Secret v2 migration failed: ${err instanceof Error ? err.message : 'migrate_error'}`)
      process.exitCode = 1
    } finally {
      secretClient.release()
    }
  }

  // Phase 2: Optional key rotation re-encryption in bounded batches.
  if (rotateKeys && failed === 0) {
    let lastId = '00000000-0000-0000-0000-000000000000'
    while (true) {
      const client = await pool.connect()
      let batchCount = 0
      try {
        await client.query('BEGIN')
        const { rows } = await client.query(
          `SELECT id, owner_id, raw_body_sha256, raw_body_encrypted, transformed_body_encrypted
           FROM webhook_events
           WHERE status <> 'erased'
             AND id > $1::uuid
             AND (raw_body_encrypted IS NOT NULL OR transformed_body_encrypted IS NOT NULL)
           ORDER BY id ASC
           LIMIT $2
           FOR UPDATE SKIP LOCKED`,
          [lastId, BATCH_SIZE],
        )
        batchCount = rows.length
        if (batchCount === 0) {
          await client.query('ROLLBACK')
          break
        }
        lastId = String(rows[rows.length - 1].id)
        for (const row of rows) {
          const eventId = String(row.id)
          const ownerId = String(row.owner_id)
          let changed = false
          let nextRawEnc = row.raw_body_encrypted as string | null
          let nextTransformedEnc = row.transformed_body_encrypted as string | null

          if (nextRawEnc && !isEncryptedWithActiveKey(nextRawEnc, keyRing)) {
            const aad = { eventId, ownerId, kind: 'raw_body' as const }
            const rawBytes = decryptPayloadBytes(nextRawEnc, aad, keyRing)
            const reEnc = encryptPayloadBytes(rawBytes, aad, keyRing)
            assert.deepEqual(decryptPayloadBytes(reEnc, aad, keyRing), rawBytes)
            nextRawEnc = reEnc
            changed = true
          }
          if (nextTransformedEnc && !isEncryptedWithActiveKey(nextTransformedEnc, keyRing)) {
            const aad = { eventId, ownerId, kind: 'transformed_body' as const }
            const val = decryptPayloadJson(nextTransformedEnc, aad, keyRing)
            const reEnc = encryptPayloadJson(val, aad, keyRing)
            assert.deepEqual(decryptPayloadJson(reEnc, aad, keyRing), val)
            nextTransformedEnc = reEnc
            changed = true
          }

          if (changed) {
            if (!dryRun) {
              await client.query(
                `UPDATE webhook_events
                 SET raw_body_encrypted = $2,
                     transformed_body_encrypted = $3
                 WHERE id = $1`,
                [eventId, nextRawEnc, nextTransformedEnc],
              )
            }
            rotated += 1
          }
        }
        if (dryRun) {
          await client.query('ROLLBACK')
        } else {
          await client.query('COMMIT')
        }
      } catch (err) {
        await client.query('ROLLBACK')
        failed += 1
        console.error(`Rotation failed: ${err instanceof Error ? err.message : 'rotate_error'}`)
        process.exitCode = 1
        break
      } finally {
        client.release()
      }
      if (batchCount < BATCH_SIZE) break
    }
    console.warn('Note: rows locked by live workers during rotation are skipped; run --verify-only before removing previous keys.')

    // Re-encrypt endpoint credentials and both active/pending TOTP seeds.
    if (failed === 0) {
      const secretClient = await pool.connect()
      try {
        await secretClient.query('BEGIN')
        const secretResult = await rotateStoredSecrets(secretClient, activeKey, previousKeys, dryRun)
        rotated += secretResult.rotated
        console.log(
          `Stored secret rotation summary (dryRun=${dryRun}): total=${secretResult.total} rotated=${secretResult.rotated} migratedFromV1=${secretResult.migratedFromV1} v1Remaining=${secretResult.v1Remaining} verified=${secretResult.verified} failed=${secretResult.failures.length}`,
        )
        if (secretResult.failures.length > 0) {
          failed += secretResult.failures.length
          for (const item of secretResult.failures) {
            console.error(`Secret rotation failed for ${item.table} record ${item.id} field ${item.column}`)
          }
          throw new Error('stored_secret_rotation_failed')
        }
        if (dryRun) {
          await secretClient.query('ROLLBACK')
        } else {
          await secretClient.query('COMMIT')
        }
      } catch (err) {
        await secretClient.query('ROLLBACK')
        if (failed === 0) failed += 1
        console.error(`Stored secret rotation failed: ${err instanceof Error ? err.message : 'rotate_error'}`)
        process.exitCode = 1
      } finally {
        secretClient.release()
      }
    }
  }

  console.log(
    `Payload encryption complete (dryRun=${dryRun}): migrated=${migrated} rotated=${rotated} failed=${failed}`,
  )
}

try {
  await main()
} finally {
  await pool.end()
}
