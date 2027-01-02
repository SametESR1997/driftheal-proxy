import { randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import {
  createPayloadKeyRing,
  decryptPayloadBytes,
  decryptPayloadJson,
  encryptPayloadBytes,
  encryptPayloadJson,
  type PayloadKeyRing,
} from '../crypto/payload.ts'
import { defaultMetrics } from '../observability/metrics.ts'
import { defaultLogger } from '../observability/logger.ts'
import { safeEqual } from '../webhook/auth.ts'
import type { NewWebhookEvent } from '../webhook/ingest.ts'
import { LAST_SEEN_UPDATE_INTERVAL_MS, MAX_ACTIVE_SESSIONS_PER_USER, MAX_ENDPOINTS_PER_OWNER } from './types.ts'
import type {
  AuditLogFilter,
  AuditLogRecord,
  AuditInput,
  ClaimEventResult,
  CreateEndpointInput,
  CreateRuleInput,
  DeliveryAttemptRecord,
  DriftHealStore,
  EndpointRecord,
  EventStatus,
  HealingRuleRecord,
  HealingRuleStatus,
  PasswordResetCodeRecord,
  SessionRecord,
  UpdateEventResult,
  UserRecord,
  WebhookEventRecord,
  ApiTokenRecord,
  ApiTokenScope,
} from './types.ts'
import { isLocale, type Locale } from '../locale.ts'

export interface PgQueryResult {
  rows: Record<string, unknown>[]
  rowCount: number | null
}

export interface PgQueryable {
  query(text: string, values?: unknown[]): Promise<PgQueryResult>
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const isUuid = (value: string): boolean => UUID_RE.test(value)

const mapUser = (row: Record<string, unknown>): UserRecord => ({
  id: String(row.id),
  email: (row.email as string | null) ?? null,
  name: (row.name as string | null) ?? null,
  passwordHash: (row.password_hash as string | null) ?? null,
  createdAtIso: new Date(row.created_at as string | Date).toISOString(),
  erasedAtIso: row.erased_at ? new Date(row.erased_at as string | Date).toISOString() : null,
  failOpenEnabled: row.fail_open_enabled === undefined ? true : Boolean(row.fail_open_enabled),
  locale: isLocale(row.locale) ? row.locale : null,
  totpSecretEncrypted: (row.totp_secret_encrypted as string | null) ?? null,
  totpPendingSecretEncrypted: (row.totp_pending_secret_encrypted as string | null) ?? null,
  totpEnabledAtIso: row.totp_enabled_at ? new Date(row.totp_enabled_at as string | Date).toISOString() : null,
  totpLastCounter: Number(row.totp_last_counter ?? -1),
  legalAcceptedAtIso: row.legal_accepted_at ? new Date(row.legal_accepted_at as string | Date).toISOString() : null,
  legalVersion: (row.legal_version as string | null) ?? null,
})

const mapSession = (row: Record<string, unknown>): SessionRecord => ({
  id: String(row.session_id),
  tokenHash: String(row.token_hash),
  userId: String(row.user_id),
  createdAtIso: new Date(row.created_at as string | Date).toISOString(),
  lastSeenAtIso: new Date(row.last_seen_at as string | Date).toISOString(),
  deviceLabel: String(row.device_label ?? 'Unknown device'),
  expiresAtIso: new Date(row.expires_at as string | Date).toISOString(),
})

const mapApiToken = (row: Record<string, unknown>): ApiTokenRecord => ({
  id: String(row.id),
  ownerId: String(row.owner_id),
  tokenHash: String(row.token_hash),
  prefix: String(row.prefix),
  scopes: Array.isArray(row.scopes) ? row.scopes as ApiTokenScope[] : [],
  createdAtIso: new Date(row.created_at as string | Date).toISOString(),
  expiresAtIso: new Date(row.expires_at as string | Date).toISOString(),
  lastUsedAtIso: row.last_used_at ? new Date(row.last_used_at as string | Date).toISOString() : null,
  revokedAtIso: row.revoked_at ? new Date(row.revoked_at as string | Date).toISOString() : null,
})

const mapEndpoint = (row: Record<string, unknown>): EndpointRecord => ({
  id: String(row.id),
  ownerId: String(row.owner_id),
  name: String(row.name),
  provider: row.provider as EndpointRecord['provider'],
  targetKind: row.target_kind === 'cli_tunnel' ? 'cli_tunnel' : 'http',
  targetUrl: String(row.target_url),
  authType: row.auth_type as EndpointRecord['authType'],
  authConfigEncrypted: (row.auth_config_encrypted as string | null) ?? null,
  targetSecretEncrypted: (row.target_secret_encrypted as string | null) ?? null,
  mode: row.mode as EndpointRecord['mode'],
  goldenSchema: (row.golden_schema as EndpointRecord['goldenSchema']) ?? null,
  maskPaths: Array.isArray(row.mask_paths) ? (row.mask_paths as string[]) : [],
  driftPolicy: row.drift_policy === 'deliver_original' ? 'deliver_original' : 'hold',
  active: Boolean(row.active),
  retentionDays: Number(row.retention_days),
  maxBodyBytes: Number(row.max_body_bytes),
  createdAtIso: new Date(row.created_at as string | Date).toISOString(),
  updatedAtIso: new Date(row.updated_at as string | Date).toISOString(),
})

const mapRule = (row: Record<string, unknown>): HealingRuleRecord => ({
  id: String(row.id),
  endpointId: String(row.endpoint_id),
  ownerId: String(row.owner_id),
  schemaFingerprint: String(row.schema_fingerprint),
  jsonataExpression: String(row.jsonata_expression),
  explanation: String(row.explanation),
  sampleDiffMasked: (row.sample_diff_masked as HealingRuleRecord['sampleDiffMasked']) ?? null,
  status: row.status as HealingRuleStatus,
  source: (row.source as HealingRuleRecord['source']) ?? 'manual',
  version: Number(row.version),
  usageCount: Number(row.usage_count),
  approvedBy: (row.approved_by as string | null) ?? null,
  createdAtIso: new Date(row.created_at as string | Date).toISOString(),
  updatedAtIso: new Date(row.updated_at as string | Date).toISOString(),
})

export class PostgresStore implements DriftHealStore {
  private readonly pool: PgQueryable
  private readonly connector: Pool | null
  private readonly keyRing: PayloadKeyRing

  constructor(pool: Pool | PgQueryable, keyRing: PayloadKeyRing) {
    this.keyRing = createPayloadKeyRing(keyRing.activeKey, keyRing.previousKeys)
    const timedQuery = async (
      fn: (text: string, values?: unknown[]) => Promise<PgQueryResult>,
      text: string,
      values?: unknown[],
    ): Promise<PgQueryResult> => {
      const start = Date.now()
      try {
        return await fn(text, values)
      } finally {
        defaultMetrics.observeDuration('driftheal_db_query_duration_ms', Date.now() - start)
      }
    }
    if ('connect' in pool && typeof pool.connect === 'function') {
      this.connector = pool
      this.pool = {
        query: (text, values) =>
          timedQuery((q, v) => pool.query(q, v) as Promise<PgQueryResult>, text, values),
      }
    } else {
      this.connector = null
      this.pool = {
        query: (text, values) => timedQuery((q, v) => pool.query(q, v), text, values),
      }
    }
  }

  private mapEvent(row: Record<string, unknown>, toleratePayloadFailure = false): WebhookEventRecord {
    const id = String(row.id)
    const ownerId = String(row.owner_id)
    let rawBody: Uint8Array
    let payloadDecryptFailed = false
    let transformedBody: unknown | null = null
    try {
      if (row.raw_body_encrypted) {
        rawBody = decryptPayloadBytes(
          String(row.raw_body_encrypted),
          { eventId: id, ownerId, kind: 'raw_body' },
          this.keyRing,
        )
      } else if (row.raw_body) {
        rawBody = new Uint8Array(row.raw_body as Buffer)
      } else {
        rawBody = new Uint8Array()
      }
      if (row.transformed_body_encrypted) {
        transformedBody = decryptPayloadJson(
          String(row.transformed_body_encrypted),
          { eventId: id, ownerId, kind: 'transformed_body' },
          this.keyRing,
        )
      } else if (row.transformed_body !== null && row.transformed_body !== undefined) {
        transformedBody = row.transformed_body
      }
    } catch (err) {
      if (!toleratePayloadFailure) throw err
      payloadDecryptFailed = true
      rawBody = new Uint8Array()
      transformedBody = null
    }

    return {
      id,
      endpointId: String(row.endpoint_id),
      ownerId,
      provider: row.provider as WebhookEventRecord['provider'],
      idempotencyKey: (row.idempotency_key as string | null) ?? null,
      contentType: (row.content_type as string | null) ?? null,
      safeHeaders: (row.safe_headers as Record<string, string> | null) ?? {},
      rawBody,
      rawBodySha256: String(row.raw_body_sha256),
      transformedBody,
      schemaFingerprint: (row.schema_fingerprint as string | null) ?? null,
      driftSummary: (row.drift_summary as WebhookEventRecord['driftSummary']) ?? null,
      ruleId: (row.rule_id as string | null) ?? null,
      healDecision: (row.heal_decision as WebhookEventRecord['healDecision']) ?? null,
      authMethod: row.auth_method as WebhookEventRecord['authMethod'],
      status: payloadDecryptFailed ? 'dlq' : row.status as EventStatus,
      attemptCount: Number(row.attempt_count) + (
        payloadDecryptFailed && row.last_error !== 'payload_decryption_failed' ? 1 : 0
      ),
      nextAttemptAtIso: payloadDecryptFailed ? null : row.next_attempt_at
        ? new Date(row.next_attempt_at as string | Date).toISOString()
        : null,
      leaseExpiresAtIso: payloadDecryptFailed ? null : row.lease_expires_at
        ? new Date(row.lease_expires_at as string | Date).toISOString()
        : null,
      leaseOwner: payloadDecryptFailed ? null : (row.lease_owner as string | null) ?? null,
      leaseGeneration: Number(row.lease_generation ?? 0),
      lastError: payloadDecryptFailed ? 'payload_decryption_failed' : (row.last_error as string | null) ?? null,
      receivedAtIso: new Date(row.received_at as string | Date).toISOString(),
      expiresAtIso: new Date(row.expires_at as string | Date).toISOString(),
      erasedAtIso: row.erased_at ? new Date(row.erased_at as string | Date).toISOString() : null,
    }
  }

  private async markEventPayloadFailure(
    row: Record<string, unknown>,
    source: 'read' | 'claim',
  ): Promise<void> {
    await this.pool.query(
      `UPDATE webhook_events
       SET status = 'dlq', attempt_count = attempt_count + 1,
           next_attempt_at = NULL, lease_expires_at = NULL, lease_owner = NULL,
           last_error = 'payload_decryption_failed'
       WHERE id = $1 AND lease_generation = $2
         AND lease_owner IS NOT DISTINCT FROM $3 AND status <> 'erased'
         AND (status <> 'dlq' OR last_error IS DISTINCT FROM 'payload_decryption_failed')`,
      [String(row.id), Number(row.lease_generation ?? 0), (row.lease_owner as string | null) ?? null],
    )
    defaultMetrics.incCounter('driftheal_payload_decrypt_failures_total', { outcome: source })
    defaultLogger.error({
      component: 'store', operation: 'decrypt_event_payload', eventId: String(row.id),
      outcome: 'dlq', errorCode: 'payload_decryption_failed', meta: { source },
    })
  }

  private async mapEventForRead(row: Record<string, unknown>): Promise<WebhookEventRecord> {
    try {
      return this.mapEvent(row)
    } catch {
      await this.markEventPayloadFailure(row, 'read')
      return this.mapEvent(row, true)
    }
  }

  private async withTransaction<T>(fn: (client: PgQueryable) => Promise<T>): Promise<T> {
    if (this.connector) {
      const client: PoolClient = await this.connector.connect()
      const wrapped: PgQueryable = {
        query: (text, values) => client.query(text, values) as Promise<PgQueryResult>,
      }
      try {
        await wrapped.query('BEGIN')
        const result = await fn(wrapped)
        await wrapped.query('COMMIT')
        return result
      } catch (err) {
        await wrapped.query('ROLLBACK')
        throw err
      } finally {
        client.release()
      }
    }
    return fn(this.pool)
  }

  async createUser(input: {
    email: string
    name: string
    passwordHash: string
    locale?: Locale
    legalAcceptedAtIso?: string | null
    legalVersion?: string | null
  }): Promise<UserRecord> {
    const id = randomUUID()
    try {
      const { rows } = await this.pool.query(
        `INSERT INTO users (id, email, name, password_hash, locale, legal_accepted_at, legal_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING *`,
        [
          id,
          input.email.trim().toLowerCase(),
          input.name.trim(),
          input.passwordHash,
          input.locale ?? 'en',
          input.legalAcceptedAtIso ?? null,
          input.legalVersion ?? null,
        ],
      )
      return mapUser(rows[0])
    } catch (err) {
      if (
        typeof err === 'object' &&
        err !== null &&
        'code' in err &&
        (err as { code?: unknown }).code === '23505'
      ) {
        throw new Error('email_already_exists')
      }
      throw err
    }
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM users WHERE email = $1 AND erased_at IS NULL LIMIT 1`,
      [email.trim().toLowerCase()],
    )
    return rows[0] ? mapUser(rows[0]) : null
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    if (!isUuid(userId)) return null
    const { rows } = await this.pool.query(`SELECT * FROM users WHERE id = $1 LIMIT 1`, [userId])
    return rows[0] ? mapUser(rows[0]) : null
  }

  async updateUserPassword(userId: string, passwordHash: string): Promise<void> {
    if (!isUuid(userId)) return
    await this.pool.query(
      `UPDATE users SET password_hash = $2 WHERE id = $1 AND erased_at IS NULL`,
      [userId, passwordHash],
    )
  }

  async updateUserPasswordAndRevokeSessions(userId: string, passwordHash: string): Promise<void> {
    if (!isUuid(userId)) return
    await this.withTransaction(async (client) => {
      await client.query(
        `UPDATE users SET password_hash = $2 WHERE id = $1 AND erased_at IS NULL`,
        [userId, passwordHash],
      )
      await client.query(`DELETE FROM sessions WHERE user_id = $1`, [userId])
      await client.query(`DELETE FROM api_tokens WHERE owner_id = $1`, [userId])
    })
  }

  async updateUserFailOpenEnabled(userId: string, enabled: boolean): Promise<UserRecord | null> {
    if (!isUuid(userId)) return null
    const { rows } = await this.pool.query(
      `UPDATE users SET fail_open_enabled = $2 WHERE id = $1 AND erased_at IS NULL RETURNING *`,
      [userId, enabled],
    )
    return rows[0] ? mapUser(rows[0]) : null
  }

  async updateUserLocale(userId: string, locale: Locale): Promise<UserRecord | null> {
    if (!isUuid(userId)) return null
    const { rows } = await this.pool.query(
      `UPDATE users SET locale = $2 WHERE id = $1 AND erased_at IS NULL RETURNING *`,
      [userId, locale],
    )
    return rows[0] ? mapUser(rows[0]) : null
  }

  async createSession(input: { tokenHash: string; userId: string; expiresAtIso: string; createdAtIso?: string; deviceLabel?: string }): Promise<void> {
    if (!isUuid(input.userId)) return
    const createdAtIso = input.createdAtIso ?? new Date().toISOString()
    await this.withTransaction(async (client) => {
      // Serialize session creation on the account row so parallel logins cannot exceed the cap.
      await client.query(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, [input.userId])
      await client.query(
        `DELETE FROM sessions WHERE user_id = $1 AND
         (expires_at <= $2::timestamptz OR last_seen_at <= $2::timestamptz - interval '60 minutes')`,
        [input.userId, createdAtIso],
      )
      await client.query(
        `INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, device_label)
         VALUES ($1, $2, $3::timestamptz, $3::timestamptz, $4::timestamptz, $5)`,
        [input.tokenHash, input.userId, createdAtIso, input.expiresAtIso, input.deviceLabel ?? 'Unknown device'],
      )
      await client.query(
        `DELETE FROM sessions WHERE session_id IN (
           SELECT session_id FROM sessions WHERE user_id = $1
           ORDER BY last_seen_at DESC, created_at DESC, session_id DESC OFFSET $2
         )`,
        [input.userId, MAX_ACTIVE_SESSIONS_PER_USER],
      )
    })
  }

  async findSession(tokenHash: string, nowIso: string): Promise<SessionRecord | null> {
    const throttleSeconds = Math.floor(LAST_SEEN_UPDATE_INTERVAL_MS / 1000)
    const { rows } = await this.pool.query(
      `WITH touched AS (
         UPDATE sessions SET last_seen_at = $2::timestamptz
         WHERE token_hash = $1 AND expires_at > $2::timestamptz
           AND last_seen_at > $2::timestamptz - interval '60 minutes'
           AND last_seen_at <= $2::timestamptz - make_interval(secs => $3)
         RETURNING *
       )
       SELECT * FROM touched
       UNION ALL
       SELECT * FROM sessions
       WHERE token_hash = $1 AND expires_at > $2::timestamptz
         AND last_seen_at > $2::timestamptz - interval '60 minutes'
         AND NOT EXISTS (SELECT 1 FROM touched)
       LIMIT 1`,
      [tokenHash, nowIso, throttleSeconds],
    )
    if (!rows[0]) return null
    return mapSession(rows[0])
  }

  async deleteSession(tokenHash: string): Promise<void> {
    await this.pool.query(`DELETE FROM sessions WHERE token_hash = $1`, [tokenHash])
  }

  async listSessionsByUser(userId: string, nowIso: string): Promise<SessionRecord[]> {
    if (!isUuid(userId)) return []
    const { rows } = await this.pool.query(
      `SELECT * FROM sessions WHERE user_id = $1 AND expires_at > $2::timestamptz
       AND last_seen_at > $2::timestamptz - interval '60 minutes'
       ORDER BY last_seen_at DESC`,
      [userId, nowIso],
    )
    return rows.map(mapSession)
  }

  async deleteSessionById(sessionId: string, userId: string): Promise<boolean> {
    if (!isUuid(sessionId) || !isUuid(userId)) return false
    const { rowCount } = await this.pool.query(
      `DELETE FROM sessions WHERE session_id = $1 AND user_id = $2`, [sessionId, userId],
    )
    return (rowCount ?? 0) > 0
  }

  async deleteOtherSessions(userId: string, exceptTokenHash: string): Promise<number> {
    if (!isUuid(userId)) return 0
    const { rowCount } = await this.pool.query(
      `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, [userId, exceptTokenHash],
    )
    return rowCount ?? 0
  }

  async deleteSessionsByUser(userId: string): Promise<void> {
    if (!isUuid(userId)) return
    await this.pool.query(`DELETE FROM sessions WHERE user_id = $1`, [userId])
    await this.pool.query(`DELETE FROM api_tokens WHERE owner_id = $1`, [userId])
  }

  async setPendingTotpSecret(userId: string, encryptedSecret: string): Promise<boolean> {
    if (!isUuid(userId)) return false
    const { rowCount } = await this.pool.query(
      `UPDATE users SET totp_pending_secret_encrypted = $2
       WHERE id = $1 AND erased_at IS NULL AND totp_enabled_at IS NULL`, [userId, encryptedSecret],
    )
    return (rowCount ?? 0) > 0
  }

  async enableTotp(
    userId: string,
    encryptedSecret: string,
    recoveryCodeHashes: string[],
    lastCounter: number,
    nowIso: string,
    exceptTokenHash: string,
    expectedPendingSecretEncrypted?: string,
  ): Promise<number | null> {
    if (!isUuid(userId) || recoveryCodeHashes.length !== 10 || !Number.isSafeInteger(lastCounter) || lastCounter < 0) return null
    const expectedPending = expectedPendingSecretEncrypted ?? encryptedSecret
    return this.withTransaction(async (client) => {
      const { rowCount } = await client.query(
        `UPDATE users SET totp_secret_encrypted = $2, totp_pending_secret_encrypted = NULL,
           totp_enabled_at = $3::timestamptz, totp_last_counter = $4
         WHERE id = $1 AND erased_at IS NULL AND totp_enabled_at IS NULL
           AND totp_pending_secret_encrypted = $5`, [userId, encryptedSecret, nowIso, lastCounter, expectedPending],
      )
      if (!rowCount) return null
      await client.query(`DELETE FROM totp_recovery_codes WHERE user_id = $1`, [userId])
      for (const codeHash of recoveryCodeHashes) {
        await client.query(
          `INSERT INTO totp_recovery_codes (user_id, code_hash, created_at) VALUES ($1,$2,$3::timestamptz)`,
          [userId, codeHash, nowIso],
        )
      }
      const revoked = await client.query(
        `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, [userId, exceptTokenHash],
      )
      return revoked.rowCount ?? 0
    })
  }

  async consumeTotpCounter(userId: string, counter: number, _nowIso: string): Promise<boolean> {
    if (!isUuid(userId) || !Number.isSafeInteger(counter) || counter < 0) return false
    const { rowCount } = await this.pool.query(
      `UPDATE users SET totp_last_counter = $2
       WHERE id = $1 AND erased_at IS NULL AND totp_enabled_at IS NOT NULL
         AND totp_last_counter < $2`, [userId, counter],
    )
    return (rowCount ?? 0) > 0
  }

  async consumeTotpRecoveryCode(userId: string, codeHash: string, nowIso: string): Promise<boolean> {
    if (!isUuid(userId)) return false
    const { rowCount } = await this.pool.query(
      `UPDATE totp_recovery_codes SET used_at = $3::timestamptz
       WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, [userId, codeHash, nowIso],
    )
    return (rowCount ?? 0) > 0
  }

  async replaceTotpRecoveryCodes(userId: string, recoveryCodeHashes: string[], nowIso: string, exceptTokenHash: string): Promise<number | null> {
    if (!isUuid(userId) || recoveryCodeHashes.length !== 10) return null
    return this.withTransaction(async (client) => {
      const user = await client.query(
        `SELECT id FROM users WHERE id = $1 AND erased_at IS NULL AND totp_enabled_at IS NOT NULL FOR UPDATE`, [userId],
      )
      if (!user.rowCount) return null
      await client.query(`DELETE FROM totp_recovery_codes WHERE user_id = $1`, [userId])
      for (const codeHash of recoveryCodeHashes) {
        await client.query(
          `INSERT INTO totp_recovery_codes (user_id, code_hash, created_at) VALUES ($1,$2,$3::timestamptz)`,
          [userId, codeHash, nowIso],
        )
      }
      const revoked = await client.query(
        `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, [userId, exceptTokenHash],
      )
      return revoked.rowCount ?? 0
    })
  }

  async createApiToken(input: {
    ownerId: string
    tokenHash: string
    prefix: string
    scopes: ApiTokenScope[]
    expiresAtIso: string
  }): Promise<ApiTokenRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO api_tokens (owner_id, token_hash, prefix, scopes, expires_at)
       VALUES ($1,$2,$3,$4,$5::timestamptz) RETURNING *`,
      [input.ownerId, input.tokenHash, input.prefix, input.scopes, input.expiresAtIso],
    )
    return mapApiToken(rows[0])
  }

  async findApiToken(
    tokenHash: string,
    nowIso: string,
    options?: { touchLastUsed?: boolean },
  ): Promise<ApiTokenRecord | null> {
    if (options?.touchLastUsed === false) {
      const { rows } = await this.pool.query(
        `SELECT * FROM api_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2::timestamptz
         LIMIT 1`,
        [tokenHash, nowIso],
      )
      return rows[0] ? mapApiToken(rows[0]) : null
    }
    const throttleSeconds = Math.floor(LAST_SEEN_UPDATE_INTERVAL_MS / 1000)
    const { rows } = await this.pool.query(
      `WITH touched AS (
         UPDATE api_tokens SET last_used_at = $2::timestamptz
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2::timestamptz
           AND (last_used_at IS NULL OR last_used_at <= $2::timestamptz - make_interval(secs => $3))
         RETURNING *
       )
       SELECT * FROM touched
       UNION ALL
       SELECT * FROM api_tokens
       WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2::timestamptz
         AND NOT EXISTS (SELECT 1 FROM touched)
       LIMIT 1`,
      [tokenHash, nowIso, throttleSeconds],
    )
    return rows[0] ? mapApiToken(rows[0]) : null
  }

  async listApiTokensByOwner(ownerId: string): Promise<Array<Omit<ApiTokenRecord, 'tokenHash'>>> {
    if (!isUuid(ownerId)) return []
    const { rows } = await this.pool.query(
      `SELECT id, owner_id, prefix, scopes, created_at, expires_at, last_used_at, revoked_at
       FROM api_tokens WHERE owner_id = $1 ORDER BY created_at DESC`,
      [ownerId],
    )
    return rows.map((row) => {
      const record = mapApiToken({ ...row, token_hash: '' })
      return {
        id: record.id, ownerId: record.ownerId, prefix: record.prefix, scopes: record.scopes,
        createdAtIso: record.createdAtIso, expiresAtIso: record.expiresAtIso,
        lastUsedAtIso: record.lastUsedAtIso, revokedAtIso: record.revokedAtIso,
      }
    })
  }

  async revokeApiToken(tokenId: string, ownerId: string, nowIso: string): Promise<boolean> {
    if (!isUuid(tokenId) || !isUuid(ownerId)) return false
    const { rowCount } = await this.pool.query(
      `UPDATE api_tokens SET revoked_at = $3::timestamptz
       WHERE id = $1 AND owner_id = $2 AND revoked_at IS NULL`,
      [tokenId, ownerId, nowIso],
    )
    return (rowCount ?? 0) > 0
  }

  async createPasswordResetCode(input: {
    userId: string
    codeHash: string
    expiresAtIso: string
  }): Promise<void> {
    if (!isUuid(input.userId)) return
    await this.withTransaction(async (client) => {
      await client.query(
        `UPDATE password_reset_codes SET used_at = now()
         WHERE user_id = $1 AND used_at IS NULL`,
        [input.userId],
      )
      await client.query(
        `INSERT INTO password_reset_codes (id, user_id, code_hash, expires_at)
         VALUES ($1, $2, $3, $4::timestamptz)`,
        [randomUUID(), input.userId, input.codeHash, input.expiresAtIso],
      )
    })
  }

  async findActivePasswordResetCode(
    userId: string,
    nowIso: string,
  ): Promise<PasswordResetCodeRecord | null> {
    if (!isUuid(userId)) return null
    const { rows } = await this.pool.query(
      `SELECT * FROM password_reset_codes
       WHERE user_id = $1 AND used_at IS NULL AND expires_at > $2::timestamptz
       ORDER BY created_at DESC LIMIT 1`,
      [userId, nowIso],
    )
    if (!rows[0]) return null
    return {
      id: String(rows[0].id),
      userId: String(rows[0].user_id),
      codeHash: String(rows[0].code_hash),
      expiresAtIso: new Date(rows[0].expires_at as string | Date).toISOString(),
      attempts: Number(rows[0].attempts),
      usedAtIso: rows[0].used_at ? new Date(rows[0].used_at as string | Date).toISOString() : null,
      createdAtIso: new Date(rows[0].created_at as string | Date).toISOString(),
    }
  }

  async incrementPasswordResetAttempts(codeId: string): Promise<void> {
    if (!isUuid(codeId)) return
    await this.pool.query(
      `UPDATE password_reset_codes SET attempts = attempts + 1 WHERE id = $1`,
      [codeId],
    )
  }

  async markPasswordResetCodeUsed(codeId: string, usedAtIso: string): Promise<void> {
    if (!isUuid(codeId)) return
    await this.pool.query(
      `UPDATE password_reset_codes SET used_at = $2::timestamptz WHERE id = $1`,
      [codeId, usedAtIso],
    )
  }

  async consumePasswordResetAttempt(
    userId: string,
    expectedCodeHash: string,
    nowIso: string,
    maxAttempts: number,
  ): Promise<'ok' | 'invalid' | 'exhausted' | 'not_found'> {
    if (!isUuid(userId)) return 'not_found'
    // Lock the active code row inside a transaction so parallel attempts cannot bypass maxAttempts.
    return this.withTransaction(async (client) => {
      const { rows } = await client.query(
        `SELECT id, code_hash, attempts
         FROM password_reset_codes
         WHERE user_id = $1 AND used_at IS NULL AND expires_at > $2::timestamptz
         ORDER BY created_at DESC
         LIMIT 1
         FOR UPDATE`,
        [userId, nowIso],
      )
      if (!rows[0]) return 'not_found'
      const codeId = String(rows[0].id)
      const attempts = Number(rows[0].attempts)
      if (attempts >= maxAttempts) {
        await client.query(
          `UPDATE password_reset_codes SET used_at = $2::timestamptz WHERE id = $1`,
          [codeId, nowIso],
        )
        return 'exhausted'
      }
      if (!safeEqual(expectedCodeHash, String(rows[0].code_hash))) {
        await client.query(
          `UPDATE password_reset_codes
           SET attempts = attempts + 1,
               used_at = CASE WHEN attempts + 1 >= $2 THEN $3::timestamptz ELSE used_at END
           WHERE id = $1`,
          [codeId, maxAttempts, nowIso],
        )
        return 'invalid'
      }
      await client.query(
        `UPDATE password_reset_codes SET used_at = $2::timestamptz WHERE id = $1`,
        [codeId, nowIso],
      )
      return 'ok'
    })
  }

  async createEndpoint(input: CreateEndpointInput): Promise<EndpointRecord> {
    const id = input.id ?? randomUUID()
    return this.withTransaction(async (client) => {
      const owner = await client.query(
        `SELECT id FROM users WHERE id = $1 AND erased_at IS NULL FOR UPDATE`,
        [input.ownerId],
      )
      if (!owner.rows[0]) throw new Error('user_not_found')
      const count = await client.query(
        `SELECT COUNT(*)::integer AS endpoint_count FROM endpoints WHERE owner_id = $1`,
        [input.ownerId],
      )
      if (Number(count.rows[0]?.endpoint_count ?? 0) >= MAX_ENDPOINTS_PER_OWNER) {
        throw new Error('endpoint_limit_reached')
      }
      const { rows } = await client.query(
        `INSERT INTO endpoints (
           id, owner_id, name, provider, target_kind, target_url, auth_type,
           auth_config_encrypted, target_secret_encrypted, mode,
           golden_schema, mask_paths, retention_days, max_body_bytes, drift_policy
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15)
         RETURNING *`,
        [
          id,
          input.ownerId,
          input.name,
          input.provider,
          input.targetKind ?? 'http',
          input.targetUrl,
          input.authType,
          input.authConfigEncrypted,
          input.targetSecretEncrypted,
          input.mode,
          input.goldenSchema ? JSON.stringify(input.goldenSchema) : null,
          JSON.stringify(input.maskPaths ?? []),
          input.retentionDays,
          input.maxBodyBytes,
          input.driftPolicy ?? 'hold',
        ],
      )
      return mapEndpoint(rows[0])
    })
  }

  async listEndpointsByOwner(ownerId: string): Promise<EndpointRecord[]> {
    const { rows } = await this.pool.query(
      `SELECT * FROM endpoints WHERE owner_id = $1 ORDER BY created_at DESC`,
      [ownerId],
    )
    return rows.map(mapEndpoint)
  }

  async findEndpointById(endpointId: string): Promise<EndpointRecord | null> {
    if (!isUuid(endpointId)) return null
    const { rows } = await this.pool.query(`SELECT * FROM endpoints WHERE id = $1 LIMIT 1`, [endpointId])
    return rows[0] ? mapEndpoint(rows[0]) : null
  }

  async findEndpointForOwner(endpointId: string, ownerId: string): Promise<EndpointRecord | null> {
    if (!isUuid(endpointId) || !isUuid(ownerId)) return null
    const { rows } = await this.pool.query(
      `SELECT * FROM endpoints WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [endpointId, ownerId],
    )
    return rows[0] ? mapEndpoint(rows[0]) : null
  }

  async updateEndpoint(
    endpointId: string,
    ownerId: string,
    patch: Parameters<DriftHealStore['updateEndpoint']>[2],
  ): Promise<EndpointRecord | null> {
    if (!isUuid(endpointId) || !isUuid(ownerId)) return null
    const fields: string[] = ['updated_at = now()']
    const values: unknown[] = []
    const push = (column: string, value: unknown) => {
      values.push(value)
      fields.push(`${column} = $${values.length}`)
    }
    if (patch.name !== undefined) push('name', patch.name)
    if (patch.targetUrl !== undefined) push('target_url', patch.targetUrl)
    if (patch.mode !== undefined) push('mode', patch.mode)
    if (patch.goldenSchema !== undefined) {
      push('golden_schema', patch.goldenSchema ? JSON.stringify(patch.goldenSchema) : null)
    }
    if (patch.maskPaths !== undefined) {
      push('mask_paths', JSON.stringify(patch.maskPaths))
    }
    if (patch.active !== undefined) push('active', patch.active)
    if (patch.authType !== undefined) push('auth_type', patch.authType)
    if (patch.authConfigEncrypted !== undefined) push('auth_config_encrypted', patch.authConfigEncrypted)
    if (patch.targetSecretEncrypted !== undefined) push('target_secret_encrypted', patch.targetSecretEncrypted)
    if (patch.retentionDays !== undefined) push('retention_days', patch.retentionDays)
    if (patch.maxBodyBytes !== undefined) push('max_body_bytes', patch.maxBodyBytes)
    if (patch.driftPolicy !== undefined) push('drift_policy', patch.driftPolicy)

    values.push(endpointId, ownerId)
    const { rows } = await this.pool.query(
      `UPDATE endpoints SET ${fields.join(', ')}
       WHERE id = $${values.length - 1} AND owner_id = $${values.length}
       RETURNING *`,
      values,
    )
    return rows[0] ? mapEndpoint(rows[0]) : null
  }

  async deleteEndpoint(endpointId: string, ownerId: string): Promise<boolean> {
    if (!isUuid(endpointId) || !isUuid(ownerId)) return false
    return this.withTransaction(async (client) => {
      const check = await client.query(
        `SELECT id FROM endpoints WHERE id = $1 AND owner_id = $2 FOR UPDATE`,
        [endpointId, ownerId],
      )
      if (!check.rows[0]) return false
      await client.query(
        `DELETE FROM delivery_attempts WHERE event_id IN (SELECT id FROM webhook_events WHERE endpoint_id = $1)`,
        [endpointId],
      )
      await client.query(`DELETE FROM webhook_events WHERE endpoint_id = $1`, [endpointId])
      await client.query(`DELETE FROM healing_rules WHERE endpoint_id = $1`, [endpointId])
      const res = await client.query(
        `DELETE FROM endpoints WHERE id = $1 AND owner_id = $2`,
        [endpointId, ownerId],
      )
      return Boolean(res.rowCount)
    })
  }

  async saveEvent(event: NewWebhookEvent): Promise<{ outcome: 'stored' | 'duplicate' | 'conflict'; eventId: string }> {
    const id = randomUUID()
    const rawBodyEncrypted = encryptPayloadBytes(
      event.rawBody,
      { eventId: id, ownerId: event.ownerId, kind: 'raw_body' },
      this.keyRing,
    )
    const inserted = await this.pool.query(
      `INSERT INTO webhook_events (
         id, endpoint_id, owner_id, provider, idempotency_key, content_type,
         safe_headers, raw_body, raw_body_encrypted, raw_body_sha256, auth_method, status,
         received_at, next_attempt_at, expires_at
       )
       SELECT
         $1, $2, $3, $4, $5, $6,
         $7::jsonb, NULL, $8, $9, $10, 'accepted',
         $11::timestamptz, $11::timestamptz,
         $11::timestamptz + make_interval(days => COALESCE(e.retention_days, 30))
       FROM endpoints e
       WHERE e.id = $2
       ON CONFLICT (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
       RETURNING id`,
      [
        id,
        event.endpointId,
        event.ownerId,
        event.provider,
        event.idempotencyKey,
        event.contentType,
        JSON.stringify(event.safeHeaders),
        rawBodyEncrypted,
        event.rawBodySha256,
        event.authMethod,
        event.receivedAtIso,
      ],
    )
    if (inserted.rows[0]) {
      return { outcome: 'stored', eventId: String(inserted.rows[0].id) }
    }
    if (event.idempotencyKey) {
      const existing = await this.pool.query(
        `SELECT id, raw_body_sha256 FROM webhook_events WHERE endpoint_id = $1 AND idempotency_key = $2 LIMIT 1`,
        [event.endpointId, event.idempotencyKey],
      )
      if (existing.rows[0]) {
        return {
          outcome: existing.rows[0].raw_body_sha256 === event.rawBodySha256 ? 'duplicate' : 'conflict',
          eventId: String(existing.rows[0].id),
        }
      }
    }
    throw new Error('event_insert_failed')
  }

  async listEventsForOwner(
    ownerId: string,
    filter?: import('./types.ts').EventListFilter,
  ): Promise<WebhookEventRecord[]> {
    if (!isUuid(ownerId)) return []
    if (filter?.endpointId && !isUuid(filter.endpointId)) return []
    const conditions = ['owner_id = $1']
    const values: unknown[] = [ownerId]
    if (filter?.endpointId) {
      values.push(filter.endpointId)
      conditions.push(`endpoint_id = $${values.length}`)
    }
    if (filter?.status) {
      values.push(filter.status)
      conditions.push(`status = $${values.length}`)
    }
    if (filter?.provider) {
      values.push(filter.provider)
      conditions.push(`provider = $${values.length}`)
    }
    if (filter?.from) {
      values.push(filter.from)
      conditions.push(`received_at >= $${values.length}::timestamptz`)
    }
    if (filter?.to) {
      values.push(filter.to)
      conditions.push(`received_at <= $${values.length}::timestamptz`)
    }
    if (filter?.query) {
      values.push(filter.query)
      if (isUuid(filter.query)) {
        const idValue = values.length
        values.push(filter.query)
        const idempotencyValue = values.length
        conditions.push(`(id = $${idValue}::uuid OR idempotency_key = $${idempotencyValue}::text)`)
      } else {
        conditions.push(`idempotency_key = $${values.length}::text`)
      }
    }
    if (filter?.cursor) {
      values.push(filter.cursor.receivedAtIso, filter.cursor.id)
      const timestampParam = values.length - 1
      const idParam = values.length
      conditions.push(`(received_at < $${timestampParam}::timestamptz OR (received_at = $${timestampParam}::timestamptz AND id < $${idParam}))`)
    }
    const limit = Math.min(Math.max(filter?.limit ?? 50, 1), 101)
    values.push(limit)
    const { rows } = await this.pool.query(
      `SELECT * FROM webhook_events
       WHERE ${conditions.join(' AND ')}
       ORDER BY received_at DESC, id DESC
       LIMIT $${values.length}`,
      values,
    )
    return Promise.all(rows.map((row) => this.mapEventForRead(row)))
  }

  async findEventForOwner(eventId: string, ownerId: string): Promise<WebhookEventRecord | null> {
    if (!isUuid(eventId) || !isUuid(ownerId)) return null
    const { rows } = await this.pool.query(
      `SELECT * FROM webhook_events WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [eventId, ownerId],
    )
    return rows[0] ? this.mapEventForRead(rows[0]) : null
  }

  async findEventById(eventId: string): Promise<WebhookEventRecord | null> {
    if (!isUuid(eventId)) return null
    const { rows } = await this.pool.query(`SELECT * FROM webhook_events WHERE id = $1 LIMIT 1`, [eventId])
    return rows[0] ? this.mapEventForRead(rows[0]) : null
  }

  async listDueEvents(
    nowIso: string,
    limit: number,
    leaseMs = 60_000,
    leaseOwner: string = randomUUID(),
  ): Promise<WebhookEventRecord[]> {
    const leaseSeconds = Math.max(1, Math.ceil(leaseMs / 1000))
    // Atomically claim rows using dedicated lease columns so next_attempt_at tracks retry schedule only.
    const { rows } = await this.pool.query(
      `WITH due AS (
         SELECT id FROM webhook_events
         WHERE status IN ('accepted', 'retrying')
           AND (next_attempt_at IS NULL OR next_attempt_at <= $1::timestamptz)
           AND (lease_expires_at IS NULL OR lease_expires_at <= $1::timestamptz)
         ORDER BY next_attempt_at ASC NULLS FIRST
         LIMIT $2
         FOR UPDATE SKIP LOCKED
       )
       UPDATE webhook_events w
       SET lease_expires_at = $1::timestamptz + make_interval(secs => $3),
           lease_owner = $4,
           lease_generation = w.lease_generation + 1
       FROM due
       WHERE w.id = due.id
       RETURNING w.*`,
      [nowIso, limit, leaseSeconds, leaseOwner],
    )
    const events: WebhookEventRecord[] = []
    for (const row of rows) {
      try {
        events.push(this.mapEvent(row))
      } catch {
        await this.markEventPayloadFailure(row, 'claim')
      }
    }
    return events
  }

  async claimEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    leaseMs = 60_000,
    leaseOwner: string = randomUUID(),
    allowedStatuses?: EventStatus[],
  ): Promise<ClaimEventResult> {
    if (!isUuid(eventId) || !isUuid(ownerId)) {
      return { outcome: 'not_found' }
    }
    const leaseSeconds = Math.max(1, Math.ceil(leaseMs / 1000))
    const statusPredicate = allowedStatuses ? 'AND status = ANY($6::text[])' : ''
    const queryValues: unknown[] = [eventId, ownerId, nowIso, leaseSeconds, leaseOwner]
    if (allowedStatuses) queryValues.push(allowedStatuses)
    const { rows } = await this.pool.query(
      `UPDATE webhook_events
       SET status = 'accepted',
           attempt_count = CASE WHEN status = 'dlq' THEN 0 ELSE attempt_count END,
           next_attempt_at = $3::timestamptz,
           lease_expires_at = $3::timestamptz + make_interval(secs => $4),
           lease_owner = $5,
           lease_generation = lease_generation + 1,
           last_error = NULL
       WHERE id = $1
         AND owner_id = $2
         AND status <> 'erased'
         AND (
           (raw_body_encrypted IS NOT NULL AND length(raw_body_encrypted) > 0)
           OR (raw_body IS NOT NULL AND octet_length(raw_body) > 0)
         )
         AND (lease_expires_at IS NULL OR lease_expires_at <= $3::timestamptz)
         ${statusPredicate}
       RETURNING *`,
      queryValues,
    )
    if (rows[0]) {
      return { outcome: 'claimed', event: this.mapEvent(rows[0]) }
    }
    const check = await this.pool.query(
      `SELECT status,
              lease_expires_at,
              (
                (raw_body_encrypted IS NULL OR length(raw_body_encrypted) = 0)
                AND (raw_body IS NULL OR octet_length(raw_body) = 0)
              ) AS is_empty
       FROM webhook_events
       WHERE id = $1 AND owner_id = $2
       LIMIT 1`,
      [eventId, ownerId],
    )
    if (!check.rows[0]) return { outcome: 'not_found' }
    if (check.rows[0].status === 'erased' || Boolean(check.rows[0].is_empty)) {
      return { outcome: 'erased' }
    }
    const leaseExpiresAt = check.rows[0].lease_expires_at
      ? new Date(check.rows[0].lease_expires_at as string | Date).toISOString()
      : null
    if (leaseExpiresAt && leaseExpiresAt > nowIso) {
      return { outcome: 'busy' }
    }
    if (allowedStatuses) return { outcome: 'not_replayable' }
    return { outcome: 'busy' }
  }

  async queueEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    allowedStatuses: EventStatus[],
  ): Promise<import('./types.ts').QueueEventReplayResult> {
    if (!isUuid(eventId) || !isUuid(ownerId)) return 'not_found'
    const queued = await this.pool.query(
      `UPDATE webhook_events
       SET status = 'accepted', next_attempt_at = $3::timestamptz,
           attempt_count = CASE WHEN status = 'dlq' THEN 0 ELSE attempt_count END,
           lease_expires_at = NULL, lease_owner = NULL, last_error = NULL
       WHERE id = $1 AND owner_id = $2 AND status = ANY($4::text[])
         AND (lease_expires_at IS NULL OR lease_expires_at <= $3::timestamptz)
         AND ((raw_body_encrypted IS NOT NULL AND length(raw_body_encrypted) > 0)
           OR (raw_body IS NOT NULL AND octet_length(raw_body) > 0))
       RETURNING id`,
      [eventId, ownerId, nowIso, allowedStatuses],
    )
    if (queued.rows[0]) return 'queued'
    const current = await this.pool.query(
      `SELECT status, lease_expires_at,
              ((raw_body_encrypted IS NULL OR length(raw_body_encrypted) = 0)
                AND (raw_body IS NULL OR octet_length(raw_body) = 0)) AS is_empty
       FROM webhook_events WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [eventId, ownerId],
    )
    if (!current.rows[0]) return 'not_found'
    if (current.rows[0].status === 'erased' || Boolean(current.rows[0].is_empty)) return 'erased'
    if (current.rows[0].lease_expires_at && new Date(current.rows[0].lease_expires_at as string | Date).toISOString() > nowIso) return 'busy'
    return 'not_replayable'
  }

  async renewEventLease(
    eventId: string,
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<boolean> {
    if (!isUuid(eventId)) return false
    const leaseSeconds = Math.max(1, Math.ceil(leaseMs / 1000))
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET lease_expires_at = $3::timestamptz + make_interval(secs => $4)
       WHERE id = $1
         AND lease_owner = $2
         AND lease_expires_at > $3::timestamptz
         AND status IN ('accepted', 'retrying')`,
      [eventId, leaseOwner, nowIso, leaseSeconds],
    )
    return Boolean(res.rowCount)
  }

  async renewEventLeases(
    eventIds: string[],
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<number> {
    const validIds = eventIds.filter((id) => isUuid(id))
    if (validIds.length === 0) return 0
    const leaseSeconds = Math.max(1, Math.ceil(leaseMs / 1000))
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET lease_expires_at = $3::timestamptz + make_interval(secs => $4)
       WHERE id = ANY($1::uuid[])
         AND lease_owner = $2
         AND lease_expires_at > $3::timestamptz
         AND status IN ('accepted', 'retrying')`,
      [validIds, leaseOwner, nowIso, leaseSeconds],
    )
    return res.rowCount ?? 0
  }

  async ownsEventLease(eventId: string, leaseOwner: string, generation: number, nowIso: string): Promise<boolean> {
    if (!isUuid(eventId)) return false
    const { rows } = await this.pool.query(
      `SELECT 1 FROM webhook_events
       WHERE id = $1 AND lease_owner = $2 AND lease_generation = $3
         AND lease_expires_at > $4::timestamptz AND status IN ('accepted', 'retrying')
       LIMIT 1`,
      [eventId, leaseOwner, generation, nowIso],
    )
    return Boolean(rows[0])
  }

  async requeueDriftedEventsForRule(
    endpointId: string,
    ownerId: string,
    schemaFingerprint: string,
    nowIso: string,
  ): Promise<number> {
    if (!isUuid(endpointId) || !isUuid(ownerId)) return 0
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET status = 'accepted',
           next_attempt_at = $4::timestamptz,
           last_error = NULL
       WHERE endpoint_id = $1
         AND owner_id = $2
         AND schema_fingerprint = $3
         AND status = 'drift_detected'
         AND (lease_expires_at IS NULL OR lease_expires_at <= $4::timestamptz)`,
      [endpointId, ownerId, schemaFingerprint, nowIso],
    )
    return res.rowCount ?? 0
  }

  async findNextDueEventAt(nowIso: string): Promise<string | null> {
    const { rows } = await this.pool.query(
      `SELECT MIN(
         CASE
           WHEN lease_expires_at IS NOT NULL AND lease_expires_at > $1::timestamptz
             THEN lease_expires_at
           ELSE COALESCE(next_attempt_at, $1::timestamptz)
         END
       ) AS next_at
       FROM webhook_events
       WHERE status IN ('accepted', 'retrying')`,
      [nowIso],
    )
    const raw = rows[0]?.next_at
    return raw ? new Date(raw as string | Date).toISOString() : null
  }

  async countQueueEvents(): Promise<number> {
    const { rows } = await this.pool.query(
      `SELECT COUNT(*)::bigint AS count FROM webhook_events WHERE status IN ('accepted', 'retrying')`,
    )
    return Number(rows[0]?.count ?? 0)
  }

  async countDlqEvents(): Promise<number> {
    const { rows } = await this.pool.query(
      `SELECT COUNT(*)::bigint AS count FROM webhook_events WHERE status = 'dlq'`,
    )
    return Number(rows[0]?.count ?? 0)
  }

  async recoverExpiredLeases(nowIso: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET lease_expires_at = NULL,
           lease_owner = NULL,
           next_attempt_at = COALESCE(next_attempt_at, $1::timestamptz)
       WHERE status IN ('accepted', 'retrying')
         AND lease_expires_at IS NOT NULL
         AND lease_expires_at <= $1::timestamptz`,
      [nowIso],
    )
    return res.rowCount ?? 0
  }

  async updateEvent(eventId: string, patch: Parameters<DriftHealStore['updateEvent']>[1]): Promise<UpdateEventResult> {
    if (!isUuid(eventId)) return 'not_found'
    const fields: string[] = []
    const values: unknown[] = []
    const push = (column: string, value: unknown) => {
      values.push(value)
      fields.push(`${column} = $${values.length}`)
    }
    if (patch.status !== undefined) push('status', patch.status)
    if (patch.transformedBody !== undefined) {
      if (patch.transformedBody === null) {
        push('transformed_body', null)
        push('transformed_body_encrypted', null)
      } else {
        const ownerRes = await this.pool.query(
          `SELECT owner_id FROM webhook_events WHERE id = $1 LIMIT 1`,
          [eventId],
        )
        const ownerId = ownerRes.rows[0]?.owner_id ? String(ownerRes.rows[0].owner_id) : null
        if (!ownerId) return 'not_found'
        const encrypted = encryptPayloadJson(
          patch.transformedBody,
          { eventId, ownerId, kind: 'transformed_body' },
          this.keyRing,
        )
        push('transformed_body', null)
        push('transformed_body_encrypted', encrypted)
      }
    }
    if (patch.schemaFingerprint !== undefined) push('schema_fingerprint', patch.schemaFingerprint)
    if (patch.driftSummary !== undefined) {
      push('drift_summary', patch.driftSummary ? JSON.stringify(patch.driftSummary) : null)
    }
    if (patch.ruleId !== undefined) push('rule_id', patch.ruleId)
    if (patch.healDecision !== undefined) {
      push('heal_decision', patch.healDecision ? JSON.stringify(patch.healDecision) : null)
    }
    if (patch.attemptCount !== undefined) push('attempt_count', patch.attemptCount)
    if (patch.nextAttemptAtIso !== undefined) push('next_attempt_at', patch.nextAttemptAtIso)
    if (patch.leaseExpiresAtIso !== undefined) push('lease_expires_at', patch.leaseExpiresAtIso)
    if (patch.leaseOwner !== undefined) push('lease_owner', patch.leaseOwner)
    if (patch.lastError !== undefined) push('last_error', patch.lastError)
    if (fields.length === 0) {
      const exists = await this.pool.query(`SELECT 1 FROM webhook_events WHERE id = $1 LIMIT 1`, [eventId])
      return exists.rows[0] ? 'updated' : 'not_found'
    }

    values.push(eventId)
    const idParam = values.length
    let fence = ''
    let hasFence = false
    if (patch.expectedLeaseGeneration !== undefined) {
      values.push(patch.expectedLeaseGeneration)
      fence += ` AND lease_generation = $${values.length}`
      hasFence = true
    }
    if (patch.expectedLeaseOwner !== undefined) {
      values.push(patch.expectedLeaseOwner)
      fence += ` AND lease_owner = $${values.length}`
      hasFence = true
    }
    if (patch.expectedLeaseAtIso !== undefined) {
      values.push(patch.expectedLeaseAtIso)
      fence += ` AND lease_expires_at > $${values.length}::timestamptz`
      hasFence = true
    }
    const res = await this.pool.query(
      `UPDATE webhook_events SET ${fields.join(', ')} WHERE id = $${idParam}${fence}`,
      values,
    )
    if ((res.rowCount ?? 0) > 0) return 'updated'
    if (!hasFence) return 'not_found'
    const exists = await this.pool.query(`SELECT 1 FROM webhook_events WHERE id = $1 LIMIT 1`, [eventId])
    return exists.rows[0] ? 'fenced' : 'not_found'
  }

  async recordDeliveryAttempt(input: Parameters<DriftHealStore['recordDeliveryAttempt']>[0]): Promise<DeliveryAttemptRecord | null> {
    const id = randomUUID()
    const { rows } = await this.pool.query(
      `INSERT INTO delivery_attempts (id, event_id, attempt_number, status_code, error_code, duration_ms, attempted_at)
       SELECT $1,$2,$3,$4,$5,$6,$9::timestamptz
       WHERE $7::text IS NULL OR EXISTS (
         SELECT 1 FROM webhook_events
         WHERE id = $2 AND lease_owner = $7 AND lease_generation = $8
           AND lease_expires_at > $9::timestamptz AND status IN ('accepted', 'retrying')
       )
       RETURNING *`,
      [id, input.eventId, input.attemptNumber, input.statusCode, input.errorCode, input.durationMs,
        input.leaseOwner ?? null, input.leaseGeneration ?? null, input.attemptedAtIso],
    )
    if (!rows[0]) return null
    return {
      id: String(rows[0].id),
      eventId: String(rows[0].event_id),
      attemptNumber: Number(rows[0].attempt_number),
      statusCode: rows[0].status_code === null ? null : Number(rows[0].status_code),
      errorCode: (rows[0].error_code as string | null) ?? null,
      durationMs: Number(rows[0].duration_ms),
      attemptedAtIso: new Date(rows[0].attempted_at as string | Date).toISOString(),
    }
  }

  async listDeliveryAttempts(eventId: string): Promise<DeliveryAttemptRecord[]> {
    if (!isUuid(eventId)) return []
    const { rows } = await this.pool.query(
      `SELECT * FROM delivery_attempts WHERE event_id = $1 ORDER BY attempt_number ASC`,
      [eventId],
    )
    return rows.map((row) => ({
      id: String(row.id),
      eventId: String(row.event_id),
      attemptNumber: Number(row.attempt_number),
      statusCode: row.status_code === null ? null : Number(row.status_code),
      errorCode: (row.error_code as string | null) ?? null,
      durationMs: Number(row.duration_ms),
      attemptedAtIso: new Date(row.attempted_at as string | Date).toISOString(),
    }))
  }

  async createHealingRule(input: CreateRuleInput): Promise<HealingRuleRecord> {
    return this.withTransaction(async (client) => {
      // Lock the parent endpoint row so concurrent drifts allocate distinct rule versions.
      await client.query(`SELECT id FROM endpoints WHERE id = $1 FOR UPDATE`, [input.endpointId])
      const versionRes = await client.query(
        `SELECT COALESCE(MAX(version), 0) + 1 AS next_version
         FROM healing_rules
         WHERE endpoint_id = $1 AND schema_fingerprint = $2`,
        [input.endpointId, input.schemaFingerprint],
      )
      const version = Number(versionRes.rows[0]?.next_version ?? 1)
      const id = randomUUID()
      const { rows } = await client.query(
        `INSERT INTO healing_rules (
           id, endpoint_id, owner_id, schema_fingerprint, jsonata_expression,
           explanation, sample_diff_masked, status, source, version
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)
         RETURNING *`,
        [
          id,
          input.endpointId,
          input.ownerId,
          input.schemaFingerprint,
          input.jsonataExpression,
          input.explanation,
          input.sampleDiffMasked ? JSON.stringify(input.sampleDiffMasked) : null,
          input.status,
          input.source ?? 'manual',
          version,
        ],
      )
      return mapRule(rows[0])
    })
  }

  async listHealingRulesForOwner(ownerId: string, endpointId?: string): Promise<HealingRuleRecord[]> {
    if (!isUuid(ownerId)) return []
    if (endpointId) {
      if (!isUuid(endpointId)) return []
      const { rows } = await this.pool.query(
        `SELECT * FROM healing_rules WHERE owner_id = $1 AND endpoint_id = $2 ORDER BY created_at DESC`,
        [ownerId, endpointId],
      )
      return rows.map(mapRule)
    }
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules WHERE owner_id = $1 ORDER BY created_at DESC`,
      [ownerId],
    )
    return rows.map(mapRule)
  }

  async findApprovedRule(endpointId: string, schemaFingerprint: string): Promise<HealingRuleRecord | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules
       WHERE endpoint_id = $1 AND schema_fingerprint = $2 AND status = 'approved'
       ORDER BY version DESC LIMIT 1`,
      [endpointId, schemaFingerprint],
    )
    return rows[0] ? mapRule(rows[0]) : null
  }

  async findPendingRuleByFingerprint(
    endpointId: string,
    schemaFingerprint: string,
  ): Promise<HealingRuleRecord | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules
       WHERE endpoint_id = $1 AND schema_fingerprint = $2 AND status = 'proposed'
       ORDER BY version DESC LIMIT 1`,
      [endpointId, schemaFingerprint],
    )
    return rows[0] ? mapRule(rows[0]) : null
  }

  async findRejectedRuleByFingerprint(
    endpointId: string,
    schemaFingerprint: string,
  ): Promise<HealingRuleRecord | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules
       WHERE endpoint_id = $1 AND schema_fingerprint = $2 AND status = 'rejected'
       ORDER BY version DESC LIMIT 1`,
      [endpointId, schemaFingerprint],
    )
    return rows[0] ? mapRule(rows[0]) : null
  }

  async findHealingRuleForOwner(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null> {
    if (!isUuid(ruleId) || !isUuid(ownerId)) return null
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [ruleId, ownerId],
    )
    return rows[0] ? mapRule(rows[0]) : null
  }

  async findHealingRuleById(ruleId: string): Promise<HealingRuleRecord | null> {
    if (!isUuid(ruleId)) return null
    const { rows } = await this.pool.query(
      `SELECT * FROM healing_rules WHERE id = $1 LIMIT 1`,
      [ruleId],
    )
    return rows[0] ? mapRule(rows[0]) : null
  }

  async revokeHealingRule(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null> {
    if (!isUuid(ruleId) || !isUuid(ownerId)) return null
    return this.withTransaction(async (client) => {
      const current = await client.query(
        `SELECT * FROM healing_rules WHERE id = $1 AND owner_id = $2 FOR UPDATE`,
        [ruleId, ownerId],
      )
      if (!current.rows[0] || current.rows[0].status !== 'approved') return null
      const { rows } = await client.query(
        `UPDATE healing_rules SET status = 'revoked', updated_at = now()
         WHERE id = $1 AND owner_id = $2 AND status = 'approved' RETURNING *`,
        [ruleId, ownerId],
      )
      return rows[0] ? mapRule(rows[0]) : null
    })
  }

  async setHealingRuleStatus(
    ruleId: string,
    ownerId: string,
    status: 'approved' | 'rejected',
    approvedBy: string | null,
  ): Promise<HealingRuleRecord | null> {
    if (!isUuid(ruleId) || !isUuid(ownerId)) return null
    return this.withTransaction(async (client) => {
      const currentRes = await client.query(
        `SELECT * FROM healing_rules WHERE id = $1 AND owner_id = $2 FOR UPDATE`,
        [ruleId, ownerId],
      )
      if (!currentRes.rows[0]) return null
      const current = mapRule(currentRes.rows[0])
      if (current.status !== 'proposed') return null
      if (status === 'approved') {
        await client.query(
          `UPDATE healing_rules SET status = 'superseded', updated_at = now()
           WHERE endpoint_id = $1 AND schema_fingerprint = $2 AND status = 'approved' AND id <> $3`,
          [current.endpointId, current.schemaFingerprint, ruleId],
        )
      }
      const { rows } = await client.query(
        `UPDATE healing_rules
         SET status = $1, approved_by = $2, updated_at = now()
         WHERE id = $3 AND owner_id = $4 AND status = 'proposed'
         RETURNING *`,
        [status, status === 'approved' ? approvedBy : current.approvedBy, ruleId, ownerId],
      )
      return rows[0] ? mapRule(rows[0]) : null
    })
  }

  async incrementRuleUsage(ruleId: string): Promise<void> {
    await this.pool.query(
      `UPDATE healing_rules SET usage_count = usage_count + 1, updated_at = now() WHERE id = $1`,
      [ruleId],
    )
  }

  async recordAudit(input: AuditInput): Promise<void> {
    await this.pool.query(
      `INSERT INTO audit_logs (id, user_ref, action, resource_type, resource_id, metadata)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
      [randomUUID(), input.userRef, input.action, input.resourceType, input.resourceId, JSON.stringify(input.metadata ?? {})],
    )
  }

  async listAuditLogs(filter?: AuditLogFilter): Promise<AuditLogRecord[]> {
    const conditions: string[] = []
    const values: unknown[] = []
    if (filter?.userRef) {
      values.push(filter.userRef)
      conditions.push(`user_ref = $${values.length}`)
    }
    if (filter?.action) {
      values.push(filter.action)
      conditions.push(`action = $${values.length}`)
    }
    if (filter?.from) {
      values.push(filter.from)
      conditions.push(`created_at >= $${values.length}::timestamptz`)
    }
    if (filter?.to) {
      values.push(filter.to)
      conditions.push(`created_at <= $${values.length}::timestamptz`)
    }
    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : ''
    const limit = Math.min(Math.max(filter?.limit ?? 200, 1), 500)
    const offset = Math.max(filter?.offset ?? 0, 0)
    values.push(limit, offset)
    const { rows } = await this.pool.query(
      `SELECT id, user_ref, action, resource_type, resource_id, metadata, created_at
       FROM audit_logs
       ${whereClause}
       ORDER BY created_at DESC, id DESC
       LIMIT $${values.length - 1} OFFSET $${values.length}`,
      values,
    )
    return rows.map((row) => ({
      id: String(row.id),
      userRef: String(row.user_ref),
      action: String(row.action),
      resourceType: String(row.resource_type),
      resourceId: String(row.resource_id),
      metadata: (row.metadata as Record<string, unknown> | null) ?? {},
      createdAtIso: new Date(row.created_at as string | Date).toISOString(),
    }))
  }

  async purgeExpiredEvents(nowIso: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET raw_body = NULL, raw_body_encrypted = NULL,
           transformed_body = NULL, transformed_body_encrypted = NULL,
           safe_headers = '{}'::jsonb, idempotency_key = NULL,
           content_type = NULL, heal_decision = NULL,
           drift_summary = NULL, status = 'erased', next_attempt_at = NULL,
           lease_expires_at = NULL, lease_owner = NULL,
           erased_at = $1::timestamptz
       WHERE status <> 'erased' AND expires_at <= $1::timestamptz`,
      [nowIso],
    )
    // Hard-delete rows that have remained erased past the 30-day grace window, plus expired reset codes and old audit logs.
    const graceCutoff = new Date(Date.parse(nowIso) - 30 * 86_400_000).toISOString()
    const auditCutoff = new Date(Date.parse(nowIso) - 365 * 86_400_000).toISOString()
    await this.pool.query(
      `DELETE FROM delivery_attempts
       WHERE event_id IN (
         SELECT id FROM webhook_events WHERE status = 'erased' AND erased_at <= $1::timestamptz
       )`,
      [graceCutoff],
    )
    await this.pool.query(
      `DELETE FROM webhook_events WHERE status = 'erased' AND erased_at <= $1::timestamptz`,
      [graceCutoff],
    )
    await this.pool.query(
      `DELETE FROM password_reset_codes WHERE expires_at <= $1::timestamptz`,
      [nowIso],
    )
    await this.pool.query(
      `DELETE FROM audit_logs WHERE created_at <= $1::timestamptz`,
      [auditCutoff],
    )
    return res.rowCount ?? 0
  }

  async purgeExpiredEventsForOwner(ownerId: string, nowIso: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE webhook_events
       SET raw_body = NULL, raw_body_encrypted = NULL,
           transformed_body = NULL, transformed_body_encrypted = NULL,
           safe_headers = '{}'::jsonb, idempotency_key = NULL,
           content_type = NULL, heal_decision = NULL,
           drift_summary = NULL, status = 'erased', next_attempt_at = NULL,
           lease_expires_at = NULL, lease_owner = NULL,
           erased_at = $2::timestamptz
       WHERE owner_id = $1 AND status <> 'erased' AND expires_at <= $2::timestamptz`,
      [ownerId, nowIso],
    )
    return res.rowCount ?? 0
  }

  async purgeExpiredSessions(nowIso: string): Promise<number> {
    const res = await this.pool.query(
      `DELETE FROM sessions WHERE expires_at <= $1::timestamptz
       OR last_seen_at <= $1::timestamptz - interval '60 minutes'`,
      [nowIso],
    )
    return res.rowCount ?? 0
  }

  async eraseUserAccount(userId: string, userRefHash: string, nowIso: string): Promise<boolean> {
    if (!isUuid(userId)) return false
    return this.withTransaction(async (client) => {
      const userRes = await client.query(
        `UPDATE users
         SET email = NULL, name = NULL, password_hash = NULL,
             totp_secret_encrypted = NULL, totp_pending_secret_encrypted = NULL,
             totp_enabled_at = NULL, totp_last_counter = -1,
             legal_accepted_at = NULL, legal_version = NULL,
             erased_at = $2::timestamptz
         WHERE id = $1 AND erased_at IS NULL`,
        [userId, nowIso],
      )
      if (!userRes.rowCount) return false
      await client.query(`DELETE FROM sessions WHERE user_id = $1`, [userId])
      await client.query(`DELETE FROM api_tokens WHERE owner_id = $1`, [userId])
      await client.query(`DELETE FROM totp_recovery_codes WHERE user_id = $1`, [userId])
      await client.query(`DELETE FROM password_reset_codes WHERE user_id = $1`, [userId])
      await client.query(
        `UPDATE endpoints
         SET name = 'Deleted endpoint', target_url = 'https://deleted.invalid/',
             golden_schema = NULL, mask_paths = '[]'::jsonb,
             active = false, auth_config_encrypted = NULL, target_secret_encrypted = NULL,
             updated_at = $2::timestamptz
         WHERE owner_id = $1`,
        [userId, nowIso],
      )
      await client.query(
        `UPDATE webhook_events SET rule_id = NULL WHERE owner_id = $1`,
        [userId],
      )
      await client.query(`DELETE FROM healing_rules WHERE owner_id = $1`, [userId])
      await client.query(
        `UPDATE webhook_events
         SET raw_body = NULL, raw_body_encrypted = NULL,
             transformed_body = NULL, transformed_body_encrypted = NULL,
             safe_headers = '{}'::jsonb, idempotency_key = NULL,
             content_type = NULL, heal_decision = NULL,
             drift_summary = NULL, status = 'erased', next_attempt_at = NULL,
             lease_expires_at = NULL, lease_owner = NULL,
             erased_at = $2::timestamptz
         WHERE owner_id = $1`,
        [userId, nowIso],
      )
      await client.query(
        `INSERT INTO audit_logs (id, user_ref, action, resource_type, resource_id)
         VALUES ($1,$2,'account.erased','user',$2)`,
        [randomUUID(), userRefHash],
      )
      return true
    })
  }
}
