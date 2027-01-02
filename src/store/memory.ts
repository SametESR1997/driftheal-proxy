import { randomUUID } from 'node:crypto'
import { safeEqual } from '../webhook/auth.ts'
import type { NewWebhookEvent } from '../webhook/ingest.ts'
import { LAST_SEEN_UPDATE_INTERVAL_MS, MAX_ACTIVE_SESSIONS_PER_USER, MAX_ENDPOINTS_PER_OWNER } from './types.ts'
import type {
  AuditLogFilter,
  AuditLogRecord,
  ClaimEventResult,
  CreateEndpointInput,
  CreateRuleInput,
  DeliveryAttemptRecord,
  DriftHealStore,
  EndpointRecord,
  EventStatus,
  HealingRuleRecord,
  PasswordResetCodeRecord,
  SessionRecord,
  UpdateEventResult,
  UserRecord,
  WebhookEventRecord,
  ApiTokenRecord,
  ApiTokenScope,
} from './types.ts'
import type { Locale } from '../locale.ts'

export class MemoryStore implements DriftHealStore {
  private readonly users = new Map<string, UserRecord>()
  private readonly sessions = new Map<string, SessionRecord>()
  private readonly apiTokens = new Map<string, ApiTokenRecord>()
  private readonly totpRecoveryCodes = new Map<string, string>()
  private readonly resetCodes = new Map<string, PasswordResetCodeRecord>()
  private readonly endpoints = new Map<string, EndpointRecord>()
  private readonly events = new Map<string, WebhookEventRecord>()
  private readonly idempotencyIndex = new Map<string, string>()
  private readonly attempts = new Map<string, DeliveryAttemptRecord[]>()
  private readonly rules = new Map<string, HealingRuleRecord>()
  private readonly audits: AuditLogRecord[] = []

  async createUser(input: {
    email: string
    name: string
    passwordHash: string
    locale?: Locale
    legalAcceptedAtIso?: string | null
    legalVersion?: string | null
  }): Promise<UserRecord> {
    const normalizedEmail = input.email.trim().toLowerCase()
    for (const existing of this.users.values()) {
      if (existing.email === normalizedEmail) {
        throw new Error('email_already_exists')
      }
    }
    const user: UserRecord = {
      id: randomUUID(),
      email: normalizedEmail,
      name: input.name.trim(),
      passwordHash: input.passwordHash,
      createdAtIso: new Date().toISOString(),
      erasedAtIso: null,
      failOpenEnabled: true,
      locale: input.locale ?? 'en',
      totpSecretEncrypted: null,
      totpPendingSecretEncrypted: null,
      totpEnabledAtIso: null,
      totpLastCounter: -1,
      legalAcceptedAtIso: input.legalAcceptedAtIso ?? null,
      legalVersion: input.legalVersion ?? null,
    }
    this.users.set(user.id, user)
    return user
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const normalized = email.trim().toLowerCase()
    for (const user of this.users.values()) {
      if (user.email === normalized && !user.erasedAtIso) {
        return user
      }
    }
    return null
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    return this.users.get(userId) ?? null
  }

  async updateUserPassword(userId: string, passwordHash: string): Promise<void> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso) return
    this.users.set(userId, { ...user, passwordHash })
  }

  async updateUserPasswordAndRevokeSessions(userId: string, passwordHash: string): Promise<void> {
    await this.updateUserPassword(userId, passwordHash)
    await this.deleteSessionsByUser(userId)
  }

  async updateUserFailOpenEnabled(userId: string, enabled: boolean): Promise<UserRecord | null> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso) return null
    const updated = { ...user, failOpenEnabled: enabled }
    this.users.set(userId, updated)
    return updated
  }

  async updateUserLocale(userId: string, locale: Locale): Promise<UserRecord | null> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso) return null
    const updated = { ...user, locale }
    this.users.set(userId, updated)
    return updated
  }

  async createSession(input: { tokenHash: string; userId: string; expiresAtIso: string; createdAtIso?: string; deviceLabel?: string }): Promise<void> {
    const now = input.createdAtIso ?? new Date().toISOString()
    const staleBefore = Date.parse(now) - 60 * 60_000
    for (const [tokenHash, session] of this.sessions) {
      if (session.userId === input.userId && (session.expiresAtIso <= now || Date.parse(session.lastSeenAtIso) <= staleBefore)) {
        this.sessions.delete(tokenHash)
      }
    }
    this.sessions.set(input.tokenHash, {
      id: randomUUID(),
      ...input,
      createdAtIso: now,
      lastSeenAtIso: now,
      deviceLabel: input.deviceLabel ?? 'Unknown device',
    })
    const userSessions = [...this.sessions.entries()]
      .filter(([, session]) => session.userId === input.userId)
      .sort((a, b) => a[1].lastSeenAtIso.localeCompare(b[1].lastSeenAtIso) || a[1].createdAtIso.localeCompare(b[1].createdAtIso))
    while (userSessions.length > MAX_ACTIVE_SESSIONS_PER_USER) {
      const oldest = userSessions.shift()
      if (oldest) this.sessions.delete(oldest[0])
    }
  }

  async findSession(tokenHash: string, nowIso: string): Promise<SessionRecord | null> {
    const session = this.sessions.get(tokenHash)
    if (!session) return null
    const nowMs = Date.parse(nowIso)
    const lastSeenMs = Date.parse(session.lastSeenAtIso)
    if (session.expiresAtIso <= nowIso || lastSeenMs <= nowMs - 60 * 60_000) {
      this.sessions.delete(tokenHash)
      return null
    }
    if (lastSeenMs <= nowMs - LAST_SEEN_UPDATE_INTERVAL_MS) {
      const updated = { ...session, lastSeenAtIso: nowIso }
      this.sessions.set(tokenHash, updated)
      return updated
    }
    return session
  }

  async deleteSession(tokenHash: string): Promise<void> {
    this.sessions.delete(tokenHash)
  }

  async listSessionsByUser(userId: string, nowIso: string): Promise<SessionRecord[]> {
    return [...this.sessions.values()]
      .filter((session) => session.userId === userId && session.expiresAtIso > nowIso &&
        Date.parse(session.lastSeenAtIso) > Date.parse(nowIso) - 60 * 60_000)
      .sort((a, b) => b.lastSeenAtIso.localeCompare(a.lastSeenAtIso))
  }

  async deleteSessionById(sessionId: string, userId: string): Promise<boolean> {
    const entry = [...this.sessions.entries()].find(([, session]) => session.id === sessionId && session.userId === userId)
    if (!entry) return false
    this.sessions.delete(entry[0])
    return true
  }

  async deleteOtherSessions(userId: string, exceptTokenHash: string): Promise<number> {
    let removed = 0
    for (const [tokenHash, session] of this.sessions.entries()) {
      if (session.userId === userId && tokenHash !== exceptTokenHash) {
        this.sessions.delete(tokenHash)
        removed += 1
      }
    }
    return removed
  }

  async deleteSessionsByUser(userId: string): Promise<void> {
    for (const [tokenHash, session] of this.sessions.entries()) {
      if (session.userId === userId) {
        this.sessions.delete(tokenHash)
      }
    }

    for (const [id, token] of this.apiTokens.entries()) {
      if (token.ownerId === userId) this.apiTokens.delete(id)
    }
  }

  async setPendingTotpSecret(userId: string, encryptedSecret: string): Promise<boolean> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso || user.totpEnabledAtIso) return false
    this.users.set(userId, { ...user, totpPendingSecretEncrypted: encryptedSecret })
    return true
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
    const user = this.users.get(userId)
    const expectedPending = expectedPendingSecretEncrypted ?? encryptedSecret
    if (
      !user ||
      user.erasedAtIso ||
      !user.totpPendingSecretEncrypted ||
      user.totpEnabledAtIso ||
      user.totpPendingSecretEncrypted !== expectedPending
    ) {
      return null
    }
    this.users.set(userId, {
      ...user, totpSecretEncrypted: encryptedSecret, totpPendingSecretEncrypted: null,
      totpEnabledAtIso: nowIso, totpLastCounter: lastCounter,
    })
    for (const [key, ownerId] of this.totpRecoveryCodes) if (ownerId === userId) this.totpRecoveryCodes.delete(key)
    for (const codeHash of recoveryCodeHashes) this.totpRecoveryCodes.set(`${userId}:${codeHash}`, userId)
    return this.deleteOtherSessions(userId, exceptTokenHash)
  }

  async consumeTotpCounter(userId: string, counter: number, _nowIso: string): Promise<boolean> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso || !user.totpEnabledAtIso || counter <= user.totpLastCounter) return false
    this.users.set(userId, { ...user, totpLastCounter: counter })
    return true
  }

  async consumeTotpRecoveryCode(userId: string, codeHash: string, _nowIso: string): Promise<boolean> {
    const key = `${userId}:${codeHash}`
    if (!this.totpRecoveryCodes.has(key)) return false
    this.totpRecoveryCodes.delete(key)
    return true
  }

  async replaceTotpRecoveryCodes(userId: string, recoveryCodeHashes: string[], _nowIso: string, exceptTokenHash: string): Promise<number | null> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso || !user.totpEnabledAtIso) return null
    for (const [key, ownerId] of this.totpRecoveryCodes) if (ownerId === userId) this.totpRecoveryCodes.delete(key)
    for (const codeHash of recoveryCodeHashes) this.totpRecoveryCodes.set(`${userId}:${codeHash}`, userId)
    return this.deleteOtherSessions(userId, exceptTokenHash)
  }

  async createApiToken(input: {
    ownerId: string
    tokenHash: string
    prefix: string
    scopes: ApiTokenScope[]
    expiresAtIso: string
  }): Promise<ApiTokenRecord> {
    const record: ApiTokenRecord = {
      id: randomUUID(), ...input, scopes: [...input.scopes],
      createdAtIso: new Date().toISOString(), lastUsedAtIso: null, revokedAtIso: null,
    }
    this.apiTokens.set(record.id, record)
    return record
  }

  async findApiToken(
    tokenHash: string,
    nowIso: string,
    options?: { touchLastUsed?: boolean },
  ): Promise<ApiTokenRecord | null> {
    const record = [...this.apiTokens.values()].find((candidate) => candidate.tokenHash === tokenHash)
    if (!record || record.revokedAtIso || record.expiresAtIso <= nowIso) return null
    if (options?.touchLastUsed === false) return record
    const nowMs = Date.parse(nowIso)
    const lastUsedMs = record.lastUsedAtIso ? Date.parse(record.lastUsedAtIso) : -Infinity
    if (lastUsedMs <= nowMs - LAST_SEEN_UPDATE_INTERVAL_MS) {
      const updated = { ...record, lastUsedAtIso: nowIso }
      this.apiTokens.set(record.id, updated)
      return updated
    }
    return record
  }

  async listApiTokensByOwner(ownerId: string): Promise<Array<Omit<ApiTokenRecord, 'tokenHash'>>> {
    return [...this.apiTokens.values()]
      .filter((token) => token.ownerId === ownerId)
      .map(({ tokenHash: _tokenHash, ...token }) => token)
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso))
  }

  async revokeApiToken(tokenId: string, ownerId: string, nowIso: string): Promise<boolean> {
    const record = this.apiTokens.get(tokenId)
    if (!record || record.ownerId !== ownerId || record.revokedAtIso) return false
    this.apiTokens.set(tokenId, { ...record, revokedAtIso: nowIso })
    return true
  }

  async createPasswordResetCode(input: {
    userId: string
    codeHash: string
    expiresAtIso: string
  }): Promise<void> {
    const nowIso = new Date().toISOString()
    for (const [id, existing] of this.resetCodes.entries()) {
      if (existing.userId === input.userId && existing.usedAtIso === null) {
        this.resetCodes.set(id, { ...existing, usedAtIso: nowIso })
      }
    }
    const id = randomUUID()
    this.resetCodes.set(id, {
      id,
      userId: input.userId,
      codeHash: input.codeHash,
      expiresAtIso: input.expiresAtIso,
      attempts: 0,
      usedAtIso: null,
      createdAtIso: nowIso,
    })
  }

  async findActivePasswordResetCode(
    userId: string,
    nowIso: string,
  ): Promise<PasswordResetCodeRecord | null> {
    const active = Array.from(this.resetCodes.values())
      .filter((c) => c.userId === userId && c.usedAtIso === null && c.expiresAtIso > nowIso)
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso))
    return active[0] ?? null
  }

  async incrementPasswordResetAttempts(codeId: string): Promise<void> {
    const existing = this.resetCodes.get(codeId)
    if (!existing) return
    this.resetCodes.set(codeId, { ...existing, attempts: existing.attempts + 1 })
  }

  async markPasswordResetCodeUsed(codeId: string, usedAtIso: string): Promise<void> {
    const existing = this.resetCodes.get(codeId)
    if (!existing) return
    this.resetCodes.set(codeId, { ...existing, usedAtIso })
  }

  async consumePasswordResetAttempt(
    userId: string,
    expectedCodeHash: string,
    nowIso: string,
    maxAttempts: number,
  ): Promise<'ok' | 'invalid' | 'exhausted' | 'not_found'> {
    const active = Array.from(this.resetCodes.values())
      .filter((c) => c.userId === userId && c.usedAtIso === null && c.expiresAtIso > nowIso)
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso))[0]
    if (!active) return 'not_found'
    if (active.attempts >= maxAttempts) {
      this.resetCodes.set(active.id, { ...active, usedAtIso: nowIso })
      return 'exhausted'
    }
    if (!safeEqual(expectedCodeHash, active.codeHash)) {
      const nextAttempts = active.attempts + 1
      this.resetCodes.set(active.id, {
        ...active,
        attempts: nextAttempts,
        usedAtIso: nextAttempts >= maxAttempts ? nowIso : null,
      })
      return 'invalid'
    }
    this.resetCodes.set(active.id, { ...active, usedAtIso: nowIso })
    return 'ok'
  }

  async createEndpoint(input: CreateEndpointInput): Promise<EndpointRecord> {
    const ownedCount = Array.from(this.endpoints.values()).filter((ep) => ep.ownerId === input.ownerId).length
    if (ownedCount >= MAX_ENDPOINTS_PER_OWNER) throw new Error('endpoint_limit_reached')
    const now = new Date().toISOString()
    const record: EndpointRecord = {
      ...input,
      id: input.id ?? randomUUID(),
      targetKind: input.targetKind ?? 'http',
      maskPaths: input.maskPaths ? [...input.maskPaths] : [],
      driftPolicy: input.driftPolicy ?? 'hold',
      active: true,
      createdAtIso: now,
      updatedAtIso: now,
    }
    this.endpoints.set(record.id, record)
    return record
  }

  async listEndpointsByOwner(ownerId: string): Promise<EndpointRecord[]> {
    return Array.from(this.endpoints.values())
      .filter((ep) => ep.ownerId === ownerId)
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso))
  }

  async findEndpointById(endpointId: string): Promise<EndpointRecord | null> {
    return this.endpoints.get(endpointId) ?? null
  }

  async findEndpointForOwner(endpointId: string, ownerId: string): Promise<EndpointRecord | null> {
    const ep = this.endpoints.get(endpointId)
    return ep && ep.ownerId === ownerId ? ep : null
  }

  async updateEndpoint(
    endpointId: string,
    ownerId: string,
    patch: Parameters<DriftHealStore['updateEndpoint']>[2],
  ): Promise<EndpointRecord | null> {
    const existing = this.endpoints.get(endpointId)
    if (!existing || existing.ownerId !== ownerId) return null
    const updated: EndpointRecord = {
      ...existing,
      ...patch,
      updatedAtIso: new Date().toISOString(),
    }
    this.endpoints.set(endpointId, updated)
    return updated
  }

  async deleteEndpoint(endpointId: string, ownerId: string): Promise<boolean> {
    const existing = this.endpoints.get(endpointId)
    if (!existing || existing.ownerId !== ownerId) return false
    for (const [id, ev] of this.events.entries()) {
      if (ev.endpointId === endpointId) {
        this.events.delete(id)
        this.attempts.delete(id)
      }
    }
    for (const [key] of this.idempotencyIndex.entries()) {
      if (key.startsWith(`${endpointId}:`)) {
        this.idempotencyIndex.delete(key)
      }
    }
    for (const [id, rule] of this.rules.entries()) {
      if (rule.endpointId === endpointId) {
        this.rules.delete(id)
      }
    }
    this.endpoints.delete(endpointId)
    return true
  }

  async saveEvent(event: NewWebhookEvent): Promise<{ outcome: 'stored' | 'duplicate' | 'conflict'; eventId: string }> {
    if (event.idempotencyKey) {
      const key = `${event.endpointId}:${event.idempotencyKey}`
      const existingId = this.idempotencyIndex.get(key)
      if (existingId) {
        const existing = this.events.get(existingId)
        return {
          outcome: existing?.rawBodySha256 === event.rawBodySha256 ? 'duplicate' : 'conflict',
          eventId: existingId,
        }
      }
      const id = randomUUID()
      this.idempotencyIndex.set(key, id)
      this.storeEventRecord(id, event)
      return { outcome: 'stored', eventId: id }
    }
    const id = randomUUID()
    this.storeEventRecord(id, event)
    return { outcome: 'stored', eventId: id }
  }

  private storeEventRecord(id: string, event: NewWebhookEvent): void {
    const endpoint = this.endpoints.get(event.endpointId)
    const retentionDays = endpoint?.retentionDays ?? 30
    const receivedMs = Date.parse(event.receivedAtIso)
    const expiresAtIso = new Date(receivedMs + retentionDays * 86_400_000).toISOString()
    this.events.set(id, {
      id,
      ...event,
      rawBody: Uint8Array.from(event.rawBody),
      transformedBody: null,
      schemaFingerprint: null,
      driftSummary: null,
      ruleId: null,
      healDecision: null,
      status: 'accepted',
      attemptCount: 0,
      nextAttemptAtIso: event.receivedAtIso,
      leaseExpiresAtIso: null,
      leaseOwner: null,
      leaseGeneration: 0,
      lastError: null,
      expiresAtIso,
      erasedAtIso: null,
    })
  }

  async listEventsForOwner(
    ownerId: string,
    filter?: Parameters<DriftHealStore['listEventsForOwner']>[1],
  ): Promise<WebhookEventRecord[]> {
    const limit = Math.min(Math.max(filter?.limit ?? 50, 1), 101)
    return Array.from(this.events.values())
      .filter((ev) => ev.ownerId === ownerId)
      .filter((ev) => !filter?.endpointId || ev.endpointId === filter.endpointId)
      .filter((ev) => !filter?.status || ev.status === filter.status)
      .filter((ev) => !filter?.provider || ev.provider === filter.provider)
      .filter((ev) => !filter?.from || ev.receivedAtIso >= filter.from)
      .filter((ev) => !filter?.to || ev.receivedAtIso <= filter.to)
      .filter((ev) => !filter?.query || ev.id === filter.query || ev.idempotencyKey === filter.query)
      .filter((ev) => !filter?.cursor ||
        ev.receivedAtIso < filter.cursor.receivedAtIso ||
        (ev.receivedAtIso === filter.cursor.receivedAtIso && ev.id < filter.cursor.id))
      .sort((a, b) => b.receivedAtIso.localeCompare(a.receivedAtIso) || b.id.localeCompare(a.id))
      .slice(0, limit)
  }

  async findEventForOwner(eventId: string, ownerId: string): Promise<WebhookEventRecord | null> {
    const ev = this.events.get(eventId)
    return ev && ev.ownerId === ownerId ? ev : null
  }

  async findEventById(eventId: string): Promise<WebhookEventRecord | null> {
    return this.events.get(eventId) ?? null
  }

  async listDueEvents(
    nowIso: string,
    limit: number,
    leaseMs = 60_000,
    leaseOwner: string = randomUUID(),
  ): Promise<WebhookEventRecord[]> {
    const leaseUntilIso = new Date(Date.parse(nowIso) + leaseMs).toISOString()
    const due = Array.from(this.events.values())
      .filter(
        (ev) =>
          (ev.status === 'accepted' || ev.status === 'retrying') &&
          (ev.nextAttemptAtIso === null || ev.nextAttemptAtIso <= nowIso) &&
          (ev.leaseExpiresAtIso === null || ev.leaseExpiresAtIso <= nowIso),
      )
      .sort((a, b) => (a.nextAttemptAtIso ?? '').localeCompare(b.nextAttemptAtIso ?? ''))
      .slice(0, limit)
    const claimed: WebhookEventRecord[] = []
    for (const ev of due) {
      const next: WebhookEventRecord = {
        ...ev,
        leaseExpiresAtIso: leaseUntilIso,
        leaseOwner,
        leaseGeneration: ev.leaseGeneration + 1,
      }
      this.events.set(ev.id, next)
      claimed.push(next)
    }
    return claimed
  }

  async claimEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    leaseMs = 60_000,
    leaseOwner: string = randomUUID(),
    allowedStatuses?: EventStatus[],
  ): Promise<ClaimEventResult> {
    const existing = this.events.get(eventId)
    if (!existing || existing.ownerId !== ownerId) {
      return { outcome: 'not_found' }
    }
    if (existing.status === 'erased' || existing.rawBody.byteLength === 0) {
      return { outcome: 'erased' }
    }
    const hasActiveLease = existing.leaseExpiresAtIso !== null && existing.leaseExpiresAtIso > nowIso
    if (hasActiveLease) {
      return { outcome: 'busy' }
    }
    if (allowedStatuses && !allowedStatuses.includes(existing.status)) {
      return { outcome: 'not_replayable' }
    }
    const leaseUntilIso = new Date(Date.parse(nowIso) + leaseMs).toISOString()
    const claimed: WebhookEventRecord = {
      ...existing,
      status: 'accepted',
      attemptCount: existing.status === 'dlq' ? 0 : existing.attemptCount,
      nextAttemptAtIso: nowIso,
      leaseExpiresAtIso: leaseUntilIso,
      leaseOwner,
      leaseGeneration: existing.leaseGeneration + 1,
      lastError: null,
    }
    this.events.set(eventId, claimed)
    return { outcome: 'claimed', event: claimed }
  }

  async queueEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    allowedStatuses: EventStatus[],
  ): Promise<import('./types.ts').QueueEventReplayResult> {
    const event = this.events.get(eventId)
    if (!event || event.ownerId !== ownerId) return 'not_found'
    if (event.status === 'erased' || event.rawBody.byteLength === 0) return 'erased'
    if (event.leaseExpiresAtIso && event.leaseExpiresAtIso > nowIso) return 'busy'
    if (!allowedStatuses.includes(event.status)) return 'not_replayable'
    this.events.set(eventId, {
      ...event,
      status: 'accepted',
      attemptCount: event.status === 'dlq' ? 0 : event.attemptCount,
      nextAttemptAtIso: nowIso,
      leaseExpiresAtIso: null,
      leaseOwner: null,
      lastError: null,
    })
    return 'queued'
  }

  async renewEventLease(
    eventId: string,
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<boolean> {
    const existing = this.events.get(eventId)
    if (
      !existing ||
      existing.leaseOwner !== leaseOwner ||
      !existing.leaseExpiresAtIso || existing.leaseExpiresAtIso <= nowIso ||
      (existing.status !== 'accepted' && existing.status !== 'retrying')
    ) {
      return false
    }
    this.events.set(eventId, {
      ...existing,
      leaseExpiresAtIso: new Date(Date.parse(nowIso) + leaseMs).toISOString(),
    })
    return true
  }

  async renewEventLeases(
    eventIds: string[],
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<number> {
    if (eventIds.length === 0) return 0
    const nextLeaseIso = new Date(Date.parse(nowIso) + leaseMs).toISOString()
    let renewed = 0
    for (const eventId of eventIds) {
      const existing = this.events.get(eventId)
      if (
        existing &&
        existing.leaseOwner === leaseOwner &&
        existing.leaseExpiresAtIso !== null && existing.leaseExpiresAtIso > nowIso &&
        (existing.status === 'accepted' || existing.status === 'retrying')
      ) {
        this.events.set(eventId, { ...existing, leaseExpiresAtIso: nextLeaseIso })
        renewed += 1
      }
    }
    return renewed
  }

  async ownsEventLease(eventId: string, leaseOwner: string, generation: number, nowIso: string): Promise<boolean> {
    const event = this.events.get(eventId)
    return Boolean(event && event.leaseOwner === leaseOwner && event.leaseGeneration === generation &&
      event.leaseExpiresAtIso && event.leaseExpiresAtIso > nowIso &&
      (event.status === 'accepted' || event.status === 'retrying'))
  }

  async requeueDriftedEventsForRule(
    endpointId: string,
    ownerId: string,
    schemaFingerprint: string,
    nowIso: string,
  ): Promise<number> {
    let requeued = 0
    for (const [id, ev] of this.events.entries()) {
      if (
        ev.endpointId === endpointId &&
        ev.ownerId === ownerId &&
        ev.schemaFingerprint === schemaFingerprint &&
        ev.status === 'drift_detected' &&
        (ev.leaseExpiresAtIso === null || ev.leaseExpiresAtIso <= nowIso)
      ) {
        this.events.set(id, {
          ...ev,
          status: 'accepted',
          nextAttemptAtIso: nowIso,
          lastError: null,
        })
        requeued += 1
      }
    }
    return requeued
  }

  async findNextDueEventAt(nowIso: string): Promise<string | null> {
    let earliest: string | null = null
    for (const ev of this.events.values()) {
      if (ev.status !== 'accepted' && ev.status !== 'retrying') continue
      const candidate =
        ev.leaseExpiresAtIso !== null && ev.leaseExpiresAtIso > nowIso
          ? ev.leaseExpiresAtIso
          : (ev.nextAttemptAtIso ?? nowIso)
      if (earliest === null || candidate < earliest) {
        earliest = candidate
      }
    }
    return earliest
  }

  async countQueueEvents(): Promise<number> {
    return Array.from(this.events.values()).filter((event) =>
      event.status === 'accepted' || event.status === 'retrying').length
  }

  async countDlqEvents(): Promise<number> {
    return Array.from(this.events.values()).filter((event) => event.status === 'dlq').length
  }

  async recoverExpiredLeases(nowIso: string): Promise<number> {
    let recovered = 0
    for (const [id, ev] of this.events.entries()) {
      if (
        (ev.status === 'accepted' || ev.status === 'retrying') &&
        ev.leaseExpiresAtIso !== null &&
        ev.leaseExpiresAtIso <= nowIso
      ) {
        this.events.set(id, {
          ...ev,
          leaseExpiresAtIso: null,
          leaseOwner: null,
          nextAttemptAtIso: ev.nextAttemptAtIso ?? nowIso,
        })
        recovered += 1
      }
    }
    return recovered
  }

  async updateEvent(eventId: string, patch: Parameters<DriftHealStore['updateEvent']>[1]): Promise<UpdateEventResult> {
    const existing = this.events.get(eventId)
    if (!existing) return 'not_found'
    if (patch.expectedLeaseGeneration !== undefined && existing.leaseGeneration !== patch.expectedLeaseGeneration) return 'fenced'
    if (patch.expectedLeaseOwner !== undefined && existing.leaseOwner !== patch.expectedLeaseOwner) return 'fenced'
    if (patch.expectedLeaseAtIso !== undefined &&
        (!existing.leaseExpiresAtIso || existing.leaseExpiresAtIso <= patch.expectedLeaseAtIso)) return 'fenced'
    const safePatch = { ...patch }
    delete safePatch.expectedLeaseGeneration
    delete safePatch.expectedLeaseOwner
    delete safePatch.expectedLeaseAtIso
    this.events.set(eventId, { ...existing, ...safePatch })
    return 'updated'
  }

  async recordDeliveryAttempt(input: Parameters<DriftHealStore['recordDeliveryAttempt']>[0]): Promise<DeliveryAttemptRecord | null> {
    if (input.leaseOwner) {
      const event = this.events.get(input.eventId)
      if (!event || event.leaseOwner !== input.leaseOwner || event.leaseGeneration !== input.leaseGeneration ||
          !event.leaseExpiresAtIso || event.leaseExpiresAtIso <= input.attemptedAtIso) return null
    }
    const attempt = { ...input }
    delete attempt.leaseOwner
    delete attempt.leaseGeneration
    const record: DeliveryAttemptRecord = { id: randomUUID(), ...attempt }
    const list = this.attempts.get(input.eventId) ?? []
    list.push(record)
    this.attempts.set(input.eventId, list)
    return record
  }

  async listDeliveryAttempts(eventId: string): Promise<DeliveryAttemptRecord[]> {
    return [...(this.attempts.get(eventId) ?? [])].sort((a, b) => a.attemptNumber - b.attemptNumber)
  }

  async createHealingRule(input: CreateRuleInput): Promise<HealingRuleRecord> {
    let maxVersion = 0
    for (const rule of this.rules.values()) {
      if (rule.endpointId === input.endpointId && rule.schemaFingerprint === input.schemaFingerprint) {
        maxVersion = Math.max(maxVersion, rule.version)
      }
    }
    const now = new Date().toISOString()
    const record: HealingRuleRecord = {
      id: randomUUID(),
      ...input,
      source: input.source ?? 'manual',
      version: maxVersion + 1,
      usageCount: 0,
      approvedBy: null,
      createdAtIso: now,
      updatedAtIso: now,
    }
    this.rules.set(record.id, record)
    return record
  }

  async listHealingRulesForOwner(ownerId: string, endpointId?: string): Promise<HealingRuleRecord[]> {
    return Array.from(this.rules.values())
      .filter((r) => r.ownerId === ownerId && (!endpointId || r.endpointId === endpointId))
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso))
  }

  async findApprovedRule(endpointId: string, schemaFingerprint: string): Promise<HealingRuleRecord | null> {
    return (
      Array.from(this.rules.values())
        .filter(
          (r) =>
            r.endpointId === endpointId &&
            r.schemaFingerprint === schemaFingerprint &&
            r.status === 'approved',
        )
        .sort((a, b) => b.version - a.version)[0] ?? null
    )
  }

  async findPendingRuleByFingerprint(
    endpointId: string,
    schemaFingerprint: string,
  ): Promise<HealingRuleRecord | null> {
    return (
      Array.from(this.rules.values())
        .filter(
          (r) =>
            r.endpointId === endpointId &&
            r.schemaFingerprint === schemaFingerprint &&
            r.status === 'proposed',
        )
        .sort((a, b) => b.version - a.version)[0] ?? null
    )
  }

  async findRejectedRuleByFingerprint(
    endpointId: string,
    schemaFingerprint: string,
  ): Promise<HealingRuleRecord | null> {
    return (
      Array.from(this.rules.values())
        .filter(
          (r) =>
            r.endpointId === endpointId &&
            r.schemaFingerprint === schemaFingerprint &&
            r.status === 'rejected',
        )
        .sort((a, b) => b.version - a.version)[0] ?? null
    )
  }

  async findHealingRuleForOwner(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null> {
    const rule = this.rules.get(ruleId)
    return rule && rule.ownerId === ownerId ? rule : null
  }

  async findHealingRuleById(ruleId: string): Promise<HealingRuleRecord | null> {
    return this.rules.get(ruleId) ?? null
  }

  async revokeHealingRule(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null> {
    const existing = this.rules.get(ruleId)
    if (!existing || existing.ownerId !== ownerId || existing.status !== 'approved') return null
    const updated: HealingRuleRecord = {
      ...existing,
      status: 'revoked',
      updatedAtIso: new Date().toISOString(),
    }
    this.rules.set(ruleId, updated)
    return updated
  }

  async setHealingRuleStatus(
    ruleId: string,
    ownerId: string,
    status: 'approved' | 'rejected',
    approvedBy: string | null,
  ): Promise<HealingRuleRecord | null> {
    const existing = this.rules.get(ruleId)
    if (!existing || existing.ownerId !== ownerId || existing.status !== 'proposed') return null
    const now = new Date().toISOString()
    if (status === 'approved') {
      for (const other of this.rules.values()) {
        if (
          other.id !== ruleId &&
          other.endpointId === existing.endpointId &&
          other.schemaFingerprint === existing.schemaFingerprint &&
          other.status === 'approved'
        ) {
          this.rules.set(other.id, { ...other, status: 'superseded', updatedAtIso: now })
        }
      }
    }
    const updated: HealingRuleRecord = {
      ...existing,
      status,
      approvedBy: status === 'approved' ? approvedBy : existing.approvedBy,
      updatedAtIso: now,
    }
    this.rules.set(ruleId, updated)
    return updated
  }

  async incrementRuleUsage(ruleId: string): Promise<void> {
    const existing = this.rules.get(ruleId)
    if (!existing) return
    this.rules.set(ruleId, { ...existing, usageCount: existing.usageCount + 1 })
  }

  async recordAudit(input: import('./types.ts').AuditInput): Promise<void> {
    this.audits.push({
      id: randomUUID(),
      ...input,
      metadata: input.metadata ?? {},
      createdAtIso: new Date().toISOString(),
    })
  }

  async listAuditLogs(filter?: AuditLogFilter): Promise<AuditLogRecord[]> {
    const limit = Math.min(Math.max(filter?.limit ?? 200, 1), 500)
    const offset = Math.max(filter?.offset ?? 0, 0)
    return this.audits
      .filter((entry) => !filter?.userRef || entry.userRef === filter.userRef)
      .filter((entry) => !filter?.action || entry.action === filter.action)
      .filter((entry) => !filter?.from || entry.createdAtIso >= filter.from)
      .filter((entry) => !filter?.to || entry.createdAtIso <= filter.to)
      .sort((a, b) => b.createdAtIso.localeCompare(a.createdAtIso) || b.id.localeCompare(a.id))
      .slice(offset, offset + limit)
  }

  async purgeExpiredEvents(nowIso: string): Promise<number> {
    let erased = 0
    for (const [id, ev] of this.events.entries()) {
      if (ev.status !== 'erased' && ev.expiresAtIso <= nowIso) {
        this.events.set(id, {
          ...ev,
          rawBody: new Uint8Array(),
          idempotencyKey: null,
          contentType: null,
          transformedBody: null,
          safeHeaders: {},
          driftSummary: null,
          healDecision: null,
          status: 'erased',
          nextAttemptAtIso: null,
          leaseExpiresAtIso: null,
          leaseOwner: null,
          erasedAtIso: nowIso,
        })
        erased += 1
      }
    }
    const graceCutoff = Date.parse(nowIso) - 30 * 86_400_000
    for (const [id, ev] of this.events.entries()) {
      if (ev.status === 'erased' && ev.erasedAtIso && Date.parse(ev.erasedAtIso) <= graceCutoff) {
        this.events.delete(id)
        this.attempts.delete(id)
      }
    }
    for (const [codeId, code] of this.resetCodes.entries()) {
      if (code.expiresAtIso <= nowIso) this.resetCodes.delete(codeId)
    }
    const auditCutoff = Date.parse(nowIso) - 365 * 86_400_000
    for (let i = this.audits.length - 1; i >= 0; i -= 1) {
      if (Date.parse(this.audits[i].createdAtIso) <= auditCutoff) {
        this.audits.splice(i, 1)
      }
    }
    return erased
  }

  async purgeExpiredEventsForOwner(ownerId: string, nowIso: string): Promise<number> {
    let erased = 0
    for (const [id, event] of this.events.entries()) {
      if (event.ownerId !== ownerId || event.status === 'erased' || event.expiresAtIso > nowIso) continue
      this.events.set(id, {
        ...event,
        rawBody: new Uint8Array(),
        idempotencyKey: null,
        contentType: null,
        transformedBody: null,
        safeHeaders: {},
        driftSummary: null,
        healDecision: null,
        status: 'erased',
        nextAttemptAtIso: null,
        leaseExpiresAtIso: null,
        leaseOwner: null,
        erasedAtIso: nowIso,
      })
      erased += 1
    }
    return erased
  }

  async purgeExpiredSessions(nowIso: string): Promise<number> {
    let removed = 0
    for (const [tokenHash, session] of this.sessions.entries()) {
      if (session.expiresAtIso <= nowIso || Date.parse(session.lastSeenAtIso) <= Date.parse(nowIso) - 60 * 60_000) {
        this.sessions.delete(tokenHash)
        removed += 1
      }
    }
    return removed
  }

  async eraseUserAccount(userId: string, userRefHash: string, nowIso: string): Promise<boolean> {
    const user = this.users.get(userId)
    if (!user || user.erasedAtIso) return false

    this.users.set(userId, {
      ...user,
      email: null,
      name: null,
      passwordHash: null,
      totpSecretEncrypted: null,
      totpPendingSecretEncrypted: null,
      totpEnabledAtIso: null,
      totpLastCounter: -1,
      legalAcceptedAtIso: null,
      legalVersion: null,
      erasedAtIso: nowIso,
    })

    for (const [tokenHash, session] of this.sessions.entries()) {
      if (session.userId === userId) {
        this.sessions.delete(tokenHash)
      }
    }
    for (const [id, token] of this.apiTokens.entries()) {
      if (token.ownerId === userId) this.apiTokens.delete(id)
    }
    for (const [key, ownerId] of this.totpRecoveryCodes) {
      if (ownerId === userId) this.totpRecoveryCodes.delete(key)
    }

    for (const [codeId, code] of this.resetCodes.entries()) {
      if (code.userId === userId) {
        this.resetCodes.delete(codeId)
      }
    }

    for (const [id, ep] of this.endpoints.entries()) {
      if (ep.ownerId === userId) {
        this.endpoints.set(id, {
          ...ep,
          name: 'Deleted endpoint',
          targetUrl: 'https://deleted.invalid/',
          active: false,
          authConfigEncrypted: null,
          targetSecretEncrypted: null,
          goldenSchema: null,
          maskPaths: [],
          updatedAtIso: nowIso,
        })
      }
    }

    for (const [ruleId, rule] of this.rules.entries()) {
      if (rule.ownerId === userId) this.rules.delete(ruleId)
    }

    for (const [id, ev] of this.events.entries()) {
      if (ev.ownerId === userId) {
        this.events.set(id, {
          ...ev,
          rawBody: new Uint8Array(),
          idempotencyKey: null,
          contentType: null,
          transformedBody: null,
          ruleId: null,
          safeHeaders: {},
          driftSummary: null,
          healDecision: null,
          status: 'erased',
          nextAttemptAtIso: null,
          leaseExpiresAtIso: null,
          leaseOwner: null,
          erasedAtIso: nowIso,
        })
      }
    }

    await this.recordAudit({
      userRef: userRefHash,
      action: 'account.erased',
      resourceType: 'user',
      resourceId: userRefHash,
    })
    return true
  }
}
