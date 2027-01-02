import assert from 'node:assert/strict'
import { createCipheriv, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { decryptSecret, encryptSecret, generateMasterKey } from '../crypto/secrets.ts'
import {
  migrateSecretsToV2,
  rotateStoredSecrets,
  verifyStoredSecrets,
  type SecretRotationQueryable,
} from './secret-rotation.ts'

function encryptLegacyV1(plaintext: string, key: Buffer): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return ['v1', iv.toString('base64url'), tag.toString('base64url'), ct.toString('base64url')].join(':')
}

function makeDatabase(rows: Record<'endpoints' | 'users', Array<Record<string, unknown>>>) {
  const calls: Array<{ text: string; values: unknown[] }> = []
  const db: SecretRotationQueryable = {
    async query(text, values = []) {
      calls.push({ text, values })
      const table = text.match(/\b(?:FROM|UPDATE) (endpoints|users)\b/)?.[1] as 'endpoints' | 'users' | undefined
      if (!table) return { rows: [] }
      if (text.startsWith('SELECT')) return { rows: rows[table].map((row) => ({ ...row })) }
      const id = String(values[0])
      const row = rows[table].find((item) => String(item.id) === id)
      if (!row) return { rows: [], rowCount: 0 }
      const setClause = text.split(' WHERE ')[0]
      const columns = [...setClause.matchAll(/([a-z_]+) = \$\d+/g)].map((match) => match[1])
      columns.forEach((column, index) => { row[column] = values[index + 1] })
      return { rows: [], rowCount: 1 }
    },
  }
  return { db, calls, rows }
}

describe('stored secret key rotation and v2 migration', () => {
  it('rotates endpoint secrets and both active and pending TOTP seeds to the active key with v2 AAD', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{
        id: 'endpoint-1',
        owner_id: 'user-1',
        auth_config_encrypted: encryptSecret('auth-config', oldKey, { scope: 'endpoint', id: 'endpoint-1', ownerId: 'user-1', purpose: 'auth_config' }),
        target_secret_encrypted: encryptSecret('target-secret', oldKey, { scope: 'endpoint', id: 'endpoint-1', ownerId: 'user-1', purpose: 'target_secret' }),
      }],
      users: [{
        id: 'user-1',
        totp_secret_encrypted: encryptSecret('active-totp', oldKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_active' }),
        totp_pending_secret_encrypted: encryptSecret('pending-totp', oldKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_pending' }),
      }],
    })

    const result = await rotateStoredSecrets(fixture.db, activeKey, [oldKey])
    assert.equal(result.rotated, 4)
    assert.equal(result.failures.length, 0)
    assert.equal(
      decryptSecret(String(fixture.rows.endpoints[0].auth_config_encrypted), activeKey, { scope: 'endpoint', id: 'endpoint-1', ownerId: 'user-1', purpose: 'auth_config' }),
      'auth-config',
    )
    assert.equal(
      decryptSecret(String(fixture.rows.users[0].totp_secret_encrypted), activeKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_active' }),
      'active-totp',
    )
    assert.equal(
      decryptSecret(String(fixture.rows.users[0].totp_pending_secret_encrypted), activeKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_pending' }),
      'pending-totp',
    )
    assert.equal((await verifyStoredSecrets(fixture.db, activeKey)).failures.length, 0)
  })

  it('migrates legacy v1 secrets to v2 AAD idempotently and fails on corrupt rows without overwriting', async () => {
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [
        {
          id: 'endpoint-v1',
          owner_id: 'user-1',
          auth_config_encrypted: encryptLegacyV1('legacy-auth', activeKey),
          target_secret_encrypted: null,
        },
        {
          id: 'endpoint-corrupt',
          owner_id: 'user-1',
          auth_config_encrypted: 'v1:bad:bad:bad',
          target_secret_encrypted: null,
        },
      ],
      users: [],
    })

    const first = await migrateSecretsToV2(fixture.db, activeKey, [])
    assert.equal(first.total, 2)
    assert.equal(first.migratedFromV1, 1)
    assert.equal(first.v1Remaining, 1)
    assert.equal(first.failures.length, 1)
    assert.equal(fixture.rows.endpoints[1].auth_config_encrypted, 'v1:bad:bad:bad')
    assert.ok(String(fixture.rows.endpoints[0].auth_config_encrypted).startsWith('v2:'))

    // Re-running migration on the already-migrated row leaves it intact.
    fixture.rows.endpoints.pop()
    const second = await migrateSecretsToV2(fixture.db, activeKey, [])
    assert.equal(second.migratedFromV1, 0)
    assert.equal(second.verified, 1)
    assert.equal(second.failures.length, 0)
  })

  it('makes verify-only fail while any stored secret is v1 or needs the previous key', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{
        id: 'endpoint-1',
        owner_id: 'user-1',
        auth_config_encrypted: encryptLegacyV1('legacy-auth', activeKey),
        target_secret_encrypted: null,
      }],
      users: [{
        id: 'user-1',
        totp_secret_encrypted: encryptSecret('active-totp', oldKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_active' }),
        totp_pending_secret_encrypted: null,
      }],
    })

    const result = await verifyStoredSecrets(fixture.db, activeKey)
    assert.equal(result.v1Remaining, 1)
    assert.deepEqual(result.failures, [
      { table: 'endpoints', id: 'endpoint-1', column: 'auth_config_encrypted' },
      { table: 'users', id: 'user-1', column: 'totp_secret_encrypted' },
    ])
  })

  it('does not write changes during a dry-run rotation', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{ id: 'endpoint-1', owner_id: 'user-1', auth_config_encrypted: null, target_secret_encrypted: null }],
      users: [{
        id: 'user-1',
        totp_secret_encrypted: encryptSecret('active-totp', oldKey, { scope: 'user', id: 'user-1', ownerId: 'user-1', purpose: 'totp_active' }),
        totp_pending_secret_encrypted: null,
      }],
    })

    const result = await rotateStoredSecrets(fixture.db, activeKey, [oldKey], true)
    assert.equal(result.rotated, 1)
    assert.equal(fixture.calls.some((call) => call.text.startsWith('UPDATE')), false)
  })
})
