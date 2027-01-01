import { decryptSecretWithKeyRing, encryptSecret, isSecretEncryptedWithKey } from '../crypto/secrets.ts'

export interface SecretRotationQueryResult {
  rows: Array<Record<string, unknown>>
  rowCount?: number | null
}

export interface SecretRotationQueryable {
  query(text: string, values?: unknown[]): Promise<SecretRotationQueryResult>
}

export interface SecretRotationResult {
  rotated: number
  verified: number
  failures: Array<{ table: 'endpoints' | 'users'; id: string; column: string }>
}

const SECRET_TABLES = [
  {
    table: 'endpoints' as const,
    columns: ['auth_config_encrypted', 'target_secret_encrypted'],
  },
  {
    table: 'users' as const,
    columns: ['totp_secret_encrypted', 'totp_pending_secret_encrypted'],
  },
]

export async function rotateStoredSecrets(
  db: SecretRotationQueryable,
  activeKey: Buffer,
  previousKeys: Buffer[],
  dryRun = false,
): Promise<SecretRotationResult> {
  const result: SecretRotationResult = { rotated: 0, verified: 0, failures: [] }
  for (const spec of SECRET_TABLES) {
    const selected = spec.columns.map((column) => `${column} IS NOT NULL`).join(' OR ')
    const { rows } = await db.query(
      `SELECT id, ${spec.columns.join(', ')} FROM ${spec.table} WHERE ${selected} FOR UPDATE SKIP LOCKED`,
    )
    for (const row of rows) {
      const id = String(row.id)
      const next = new Map<string, string | null>()
      let changed = false
      for (const column of spec.columns) {
        const encoded = row[column]
        if (typeof encoded !== 'string' || !encoded) {
          next.set(column, null)
          continue
        }
        try {
          if (isSecretEncryptedWithKey(encoded, activeKey)) {
            next.set(column, encoded)
            result.verified += 1
            continue
          }
          const plaintext = decryptSecretWithKeyRing(encoded, activeKey, previousKeys)
          const replacement = encryptSecret(plaintext, activeKey)
          if (!isSecretEncryptedWithKey(replacement, activeKey)) throw new Error('active_key_verification_failed')
          next.set(column, replacement)
          changed = true
          result.rotated += 1
        } catch {
          result.failures.push({ table: spec.table, id, column })
        }
      }
      if (changed && !dryRun && !result.failures.some((failure) => failure.table === spec.table && failure.id === id)) {
        const values: unknown[] = [id]
        const assignments = spec.columns.map((column) => {
          values.push(next.get(column) ?? null)
          return `${column} = $${values.length}`
        })
        await db.query(`UPDATE ${spec.table} SET ${assignments.join(', ')} WHERE id = $1`, values)
      }
    }
  }
  return result
}

export async function verifyStoredSecrets(
  db: SecretRotationQueryable,
  activeKey: Buffer,
): Promise<SecretRotationResult> {
  const result: SecretRotationResult = { rotated: 0, verified: 0, failures: [] }
  for (const spec of SECRET_TABLES) {
    const selected = spec.columns.map((column) => `${column} IS NOT NULL`).join(' OR ')
    const { rows } = await db.query(
      `SELECT id, ${spec.columns.join(', ')} FROM ${spec.table} WHERE ${selected}`,
    )
    for (const row of rows) {
      for (const column of spec.columns) {
        const encoded = row[column]
        if (typeof encoded !== 'string' || !encoded) continue
        if (isSecretEncryptedWithKey(encoded, activeKey)) result.verified += 1
        else result.failures.push({ table: spec.table, id: String(row.id), column })
      }
    }
  }
  return result
}
