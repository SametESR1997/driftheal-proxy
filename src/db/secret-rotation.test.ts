import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decryptSecret, encryptSecret, generateMasterKey } from '../crypto/secrets.ts'
import { rotateStoredSecrets, verifyStoredSecrets, type SecretRotationQueryable } from './secret-rotation.ts'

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
      const columns = [...text.matchAll(/([a-z_]+) = \$\d+/g)].map((match) => match[1])
      columns.forEach((column, index) => { row[column] = values[index + 1] })
      return { rows: [], rowCount: 1 }
    },
  }
  return { db, calls, rows }
}

describe('stored secret key rotation', () => {
  it('rotates endpoint secrets and both active and pending TOTP seeds to the active key', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{
        id: 'endpoint-1',
        auth_config_encrypted: encryptSecret('auth-config', oldKey),
        target_secret_encrypted: encryptSecret('target-secret', oldKey),
      }],
      users: [{
        id: 'user-1',
        totp_secret_encrypted: encryptSecret('active-totp', oldKey),
        totp_pending_secret_encrypted: encryptSecret('pending-totp', oldKey),
      }],
    })

    const result = await rotateStoredSecrets(fixture.db, activeKey, [oldKey])
    assert.equal(result.rotated, 4)
    assert.equal(result.failures.length, 0)
    assert.equal(decryptSecret(String(fixture.rows.users[0].totp_secret_encrypted), activeKey), 'active-totp')
    assert.equal(decryptSecret(String(fixture.rows.users[0].totp_pending_secret_encrypted), activeKey), 'pending-totp')
    assert.equal((await verifyStoredSecrets(fixture.db, activeKey)).failures.length, 0)
  })

  it('makes verify-only fail while any stored secret still needs the previous key', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{ id: 'endpoint-1', auth_config_encrypted: null, target_secret_encrypted: null }],
      users: [{
        id: 'user-1',
        totp_secret_encrypted: encryptSecret('active-totp', oldKey),
        totp_pending_secret_encrypted: null,
      }],
    })

    const result = await verifyStoredSecrets(fixture.db, activeKey)
    assert.deepEqual(result.failures, [{
      table: 'users', id: 'user-1', column: 'totp_secret_encrypted',
    }])
  })

  it('does not write changes during a dry-run rotation', async () => {
    const oldKey = generateMasterKey()
    const activeKey = generateMasterKey()
    const fixture = makeDatabase({
      endpoints: [{ id: 'endpoint-1', auth_config_encrypted: null, target_secret_encrypted: null }],
      users: [{ id: 'user-1', totp_secret_encrypted: encryptSecret('active-totp', oldKey), totp_pending_secret_encrypted: null }],
    })

    const result = await rotateStoredSecrets(fixture.db, activeKey, [oldKey], true)
    assert.equal(result.rotated, 1)
    assert.equal(fixture.calls.some((call) => call.text.startsWith('UPDATE')), false)
  })
})
