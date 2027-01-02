import {
  decryptSecretWithKeyRing,
  encryptSecret,
  isLegacyV1Secret,
  isSecretEncryptedWithKey,
  type SecretContext,
} from '../crypto/secrets.ts'

export interface SecretRotationQueryResult {
  rows: Array<Record<string, unknown>>
  rowCount?: number | null
}

export interface SecretRotationQueryable {
  query(text: string, values?: unknown[]): Promise<SecretRotationQueryResult>
}

export interface SecretRotationResult {
  total: number
  rotated: number
  migratedFromV1: number
  v1Remaining: number
  verified: number
  failures: Array<{ table: 'endpoints' | 'users'; id: string; column: string }>
}

type SecretColumnSpec = {
  table: 'endpoints' | 'users'
  ownerColumn: 'owner_id' | 'id'
  columns: Array<{
    name: string
    contextFor(id: string, ownerId: string): SecretContext
  }>
}

const SECRET_TABLES: SecretColumnSpec[] = [
  {
    table: 'endpoints',
    ownerColumn: 'owner_id',
    columns: [
      {
        name: 'auth_config_encrypted',
        contextFor: (id, ownerId) => ({ scope: 'endpoint', id, ownerId, purpose: 'auth_config' }),
      },
      {
        name: 'target_secret_encrypted',
        contextFor: (id, ownerId) => ({ scope: 'endpoint', id, ownerId, purpose: 'target_secret' }),
      },
    ],
  },
  {
    table: 'users',
    ownerColumn: 'id',
    columns: [
      {
        name: 'totp_secret_encrypted',
        contextFor: (id, ownerId) => ({ scope: 'user', id, ownerId, purpose: 'totp_active' }),
      },
      {
        name: 'totp_pending_secret_encrypted',
        contextFor: (id, ownerId) => ({ scope: 'user', id, ownerId, purpose: 'totp_pending' }),
      },
    ],
  },
]

export async function rotateStoredSecrets(
  db: SecretRotationQueryable,
  activeKey: Buffer,
  previousKeys: Buffer[],
  dryRun = false,
): Promise<SecretRotationResult> {
  const result: SecretRotationResult = {
    total: 0,
    rotated: 0,
    migratedFromV1: 0,
    v1Remaining: 0,
    verified: 0,
    failures: [],
  }
  for (const spec of SECRET_TABLES) {
    const colNames = spec.columns.map((c) => c.name)
    const selectCols = spec.ownerColumn === 'id' ? ['id', ...colNames] : ['id', spec.ownerColumn, ...colNames]
    const selected = colNames.map((column) => `${column} IS NOT NULL`).join(' OR ')
    const { rows } = await db.query(
      `SELECT ${selectCols.join(', ')} FROM ${spec.table} WHERE ${selected} FOR UPDATE SKIP LOCKED`,
    )
    for (const row of rows) {
      const id = String(row.id)
      const ownerId = String(row[spec.ownerColumn])
      const next = new Map<string, string | null>()
      let changed = false
      for (const col of spec.columns) {
        const encoded = row[col.name]
        if (typeof encoded !== 'string' || !encoded) {
          next.set(col.name, null)
          continue
        }
        result.total += 1
        const context = col.contextFor(id, ownerId)
        try {
          if (isSecretEncryptedWithKey(encoded, activeKey, context)) {
            next.set(col.name, encoded)
            result.verified += 1
            continue
          }
          const wasV1 = isLegacyV1Secret(encoded)
          const plaintext = decryptSecretWithKeyRing(encoded, activeKey, context, previousKeys, {
            allowV1Fallback: true,
            recordFallbackMetric: false,
          })
          const replacement = encryptSecret(plaintext, activeKey, context)
          if (!isSecretEncryptedWithKey(replacement, activeKey, context)) {
            throw new Error('active_key_verification_failed')
          }
          next.set(col.name, replacement)
          changed = true
          result.rotated += 1
          if (wasV1) result.migratedFromV1 += 1
        } catch {
          if (isLegacyV1Secret(encoded)) result.v1Remaining += 1
          result.failures.push({ table: spec.table, id, column: col.name })
        }
      }
      if (changed && !dryRun && !result.failures.some((failure) => failure.table === spec.table && failure.id === id)) {
        const values: unknown[] = [id]
        const assignments = spec.columns.map((col) => {
          values.push(next.get(col.name) ?? null)
          return `${col.name} = $${values.length}`
        })
        await db.query(`UPDATE ${spec.table} SET ${assignments.join(', ')} WHERE id = $1`, values)
      }
    }
  }
  return result
}

export async function migrateSecretsToV2(
  db: SecretRotationQueryable,
  activeKey: Buffer,
  previousKeys: Buffer[],
  dryRun = false,
): Promise<SecretRotationResult> {
  const result: SecretRotationResult = {
    total: 0,
    rotated: 0,
    migratedFromV1: 0,
    v1Remaining: 0,
    verified: 0,
    failures: [],
  }
  for (const spec of SECRET_TABLES) {
    const colNames = spec.columns.map((c) => c.name)
    const selectCols = spec.ownerColumn === 'id' ? ['id', ...colNames] : ['id', spec.ownerColumn, ...colNames]
    const selected = colNames.map((column) => `${column} IS NOT NULL`).join(' OR ')
    const { rows } = await db.query(
      `SELECT ${selectCols.join(', ')} FROM ${spec.table} WHERE ${selected} FOR UPDATE SKIP LOCKED`,
    )
    for (const row of rows) {
      const id = String(row.id)
      const ownerId = String(row[spec.ownerColumn])
      const next = new Map<string, string | null>()
      let changed = false
      for (const col of spec.columns) {
        const encoded = row[col.name]
        if (typeof encoded !== 'string' || !encoded) {
          next.set(col.name, null)
          continue
        }
        result.total += 1
        const context = col.contextFor(id, ownerId)
        if (!isLegacyV1Secret(encoded)) {
          next.set(col.name, encoded)
          result.verified += 1
          continue
        }
        try {
          const plaintext = decryptSecretWithKeyRing(encoded, activeKey, context, previousKeys, {
            allowV1Fallback: true,
            recordFallbackMetric: false,
          })
          const replacement = encryptSecret(plaintext, activeKey, context)
          if (!isSecretEncryptedWithKey(replacement, activeKey, context)) {
            throw new Error('v2_verification_failed')
          }
          next.set(col.name, replacement)
          changed = true
          result.migratedFromV1 += 1
        } catch {
          result.v1Remaining += 1
          result.failures.push({ table: spec.table, id, column: col.name })
        }
      }
      if (changed && !dryRun && !result.failures.some((failure) => failure.table === spec.table && failure.id === id)) {
        const values: unknown[] = [id]
        const assignments = spec.columns.map((col) => {
          values.push(next.get(col.name) ?? null)
          return `${col.name} = $${values.length}`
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
  const result: SecretRotationResult = {
    total: 0,
    rotated: 0,
    migratedFromV1: 0,
    v1Remaining: 0,
    verified: 0,
    failures: [],
  }
  for (const spec of SECRET_TABLES) {
    const colNames = spec.columns.map((c) => c.name)
    const selectCols = spec.ownerColumn === 'id' ? ['id', ...colNames] : ['id', spec.ownerColumn, ...colNames]
    const selected = colNames.map((column) => `${column} IS NOT NULL`).join(' OR ')
    const { rows } = await db.query(
      `SELECT ${selectCols.join(', ')} FROM ${spec.table} WHERE ${selected}`,
    )
    for (const row of rows) {
      const id = String(row.id)
      const ownerId = String(row[spec.ownerColumn])
      for (const col of spec.columns) {
        const encoded = row[col.name]
        if (typeof encoded !== 'string' || !encoded) continue
        result.total += 1
        const context = col.contextFor(id, ownerId)
        if (isLegacyV1Secret(encoded)) {
          result.v1Remaining += 1
          result.failures.push({ table: spec.table, id, column: col.name })
        } else if (isSecretEncryptedWithKey(encoded, activeKey, context)) {
          result.verified += 1
        } else {
          result.failures.push({ table: spec.table, id, column: col.name })
        }
      }
    }
  }
  return result
}
