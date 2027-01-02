import type { DriftFieldChange, JsonSchema } from '../schema/drift.ts'
import type { EndpointAuthConfig, Provider } from '../webhook/auth.ts'
import type { NewWebhookEvent, WebhookStore } from '../webhook/ingest.ts'
import type { Locale } from '../locale.ts'

export type EndpointMode = 'safe' | 'auto_heal'
export type EndpointTargetKind = 'http' | 'cli_tunnel'

export type EventStatus =
  | 'accepted'
  | 'drift_detected'
  | 'delivered'
  | 'retrying'
  | 'dlq'
  | 'erased'

export const REPLAYABLE_EVENT_STATUSES: EventStatus[] = ['dlq', 'drift_detected']

export type HealingRuleStatus = 'proposed' | 'approved' | 'rejected' | 'superseded' | 'revoked'
export type HealingRuleSource = 'manual' | 'deterministic' | 'ai'
export const MAX_ENDPOINTS_PER_OWNER = 20
export const MAX_ACTIVE_SESSIONS_PER_USER = 10
export const LAST_SEEN_UPDATE_INTERVAL_MS = 60_000

export interface HealDecision {
  mode: EndpointMode
  applied: boolean
  origin: HealingRuleSource | 'approved_rule' | 'none'
  ruleId: string | null
  reason: string
  checks: string[]
  decidedAtIso: string
}

export interface UserRecord {
  id: string
  email: string | null
  name: string | null
  passwordHash: string | null
  createdAtIso: string
  erasedAtIso: string | null
  failOpenEnabled: boolean
  locale: Locale | null
  totpSecretEncrypted: string | null
  totpPendingSecretEncrypted: string | null
  totpEnabledAtIso: string | null
  totpLastCounter: number
  legalAcceptedAtIso?: string | null
  legalVersion?: string | null
}

export interface SessionRecord {
  id: string
  tokenHash: string
  userId: string
  createdAtIso: string
  lastSeenAtIso: string
  deviceLabel: string
  expiresAtIso: string
}

export const API_TOKEN_SCOPES = [
  'endpoints:read', 'endpoints:write', 'events:read', 'events:replay',
  'rules:read', 'rules:write', 'tunnels:open',
] as const
export type ApiTokenScope = (typeof API_TOKEN_SCOPES)[number]

export interface ApiTokenRecord {
  id: string
  ownerId: string
  tokenHash: string
  prefix: string
  scopes: ApiTokenScope[]
  createdAtIso: string
  expiresAtIso: string
  lastUsedAtIso: string | null
  revokedAtIso: string | null
}

export interface PasswordResetCodeRecord {
  id: string
  userId: string
  codeHash: string
  expiresAtIso: string
  attempts: number
  usedAtIso: string | null
  createdAtIso: string
}

export interface EndpointRecord {
  id: string
  ownerId: string
  name: string
  provider: Provider
  targetKind: EndpointTargetKind
  targetUrl: string
  authType: EndpointAuthConfig['type']
  authConfigEncrypted: string | null
  targetSecretEncrypted: string | null
  mode: EndpointMode
  goldenSchema: JsonSchema | null
  maskPaths?: string[]
  driftPolicy: 'hold' | 'deliver_original'
  active: boolean
  retentionDays: number
  maxBodyBytes: number
  createdAtIso: string
  updatedAtIso: string
}

export interface HealingRuleRecord {
  id: string
  endpointId: string
  ownerId: string
  schemaFingerprint: string
  jsonataExpression: string
  explanation: string
  sampleDiffMasked: DriftFieldChange[] | null
  status: HealingRuleStatus
  source: HealingRuleSource
  version: number
  usageCount: number
  approvedBy: string | null
  createdAtIso: string
  updatedAtIso: string
}

export interface WebhookEventRecord extends NewWebhookEvent {
  id: string
  rawBody: Uint8Array
  transformedBody: unknown | null
  schemaFingerprint: string | null
  driftSummary: DriftFieldChange[] | null
  ruleId: string | null
  healDecision: HealDecision | null
  status: EventStatus
  attemptCount: number
  nextAttemptAtIso: string | null
  leaseExpiresAtIso: string | null
  leaseOwner: string | null
  leaseGeneration: number
  lastError: string | null
  expiresAtIso: string
  erasedAtIso: string | null
}

export interface DeliveryAttemptRecord {
  id: string
  eventId: string
  attemptNumber: number
  statusCode: number | null
  errorCode: string | null
  durationMs: number
  attemptedAtIso: string
}

export type RecordDeliveryAttemptInput = Omit<DeliveryAttemptRecord, 'id'> & {
  leaseOwner?: string | null
  leaseGeneration?: number
}

export interface AuditLogRecord {
  id: string
  userRef: string
  action: string
  resourceType: string
  resourceId: string
  metadata: Record<string, unknown>
  createdAtIso: string
}

export interface CreateEndpointInput {
  id?: string
  ownerId: string
  name: string
  provider: Provider
  targetKind?: EndpointTargetKind
  targetUrl: string
  authType: EndpointAuthConfig['type']
  authConfigEncrypted: string
  targetSecretEncrypted: string | null
  mode: EndpointMode
  goldenSchema: JsonSchema | null
  maskPaths?: string[]
  retentionDays: number
  maxBodyBytes: number
  driftPolicy?: 'hold' | 'deliver_original'
}

export interface EventListFilter {
  endpointId?: string
  status?: EventStatus
  provider?: string
  from?: string
  to?: string
  query?: string
  cursor?: { receivedAtIso: string; id: string }
  limit?: number
}

export interface AuditInput {
  userRef: string
  action: string
  resourceType: string
  resourceId: string
  metadata?: Record<string, unknown>
}

export interface CreateRuleInput {
  endpointId: string
  ownerId: string
  schemaFingerprint: string
  jsonataExpression: string
  explanation: string
  sampleDiffMasked: DriftFieldChange[] | null
  status: HealingRuleStatus
  source?: HealingRuleSource
}

export interface AuditLogFilter {
  userRef?: string
  action?: string
  from?: string
  to?: string
  limit?: number
  offset?: number
}

export type ClaimEventResult =
  | { outcome: 'claimed'; event: WebhookEventRecord }
  | { outcome: 'not_found' | 'erased' | 'busy' | 'not_replayable' }

export type QueueEventReplayResult = 'queued' | 'not_found' | 'erased' | 'busy' | 'not_replayable'

export type UpdateEventResult = 'updated' | 'fenced' | 'not_found'

/**
 * Store contract shared by PostgresStore and MemoryStore.
 * Note: PostgresStore enforces UUID syntax on ID parameters (returning null / [] / false
 * for malformed IDs). MemoryStore accepts arbitrary string IDs to simplify unit tests.
 */
export interface DriftHealStore extends WebhookStore {
  createUser(input: {
    email: string
    name: string
    passwordHash: string
    locale?: Locale
    legalAcceptedAtIso?: string | null
    legalVersion?: string | null
  }): Promise<UserRecord>
  findUserByEmail(email: string): Promise<UserRecord | null>
  findUserById(userId: string): Promise<UserRecord | null>
  updateUserPassword(userId: string, passwordHash: string): Promise<void>
  updateUserPasswordAndRevokeSessions(userId: string, passwordHash: string): Promise<void>
  updateUserFailOpenEnabled(userId: string, enabled: boolean): Promise<UserRecord | null>
  updateUserLocale(userId: string, locale: Locale): Promise<UserRecord | null>

  createSession(input: { tokenHash: string; userId: string; expiresAtIso: string; createdAtIso?: string; deviceLabel?: string }): Promise<void>
  findSession(tokenHash: string, nowIso: string): Promise<SessionRecord | null>
  deleteSession(tokenHash: string): Promise<void>
  listSessionsByUser(userId: string, nowIso: string): Promise<SessionRecord[]>
  deleteSessionById(sessionId: string, userId: string): Promise<boolean>
  deleteOtherSessions(userId: string, exceptTokenHash: string): Promise<number>
  deleteSessionsByUser(userId: string): Promise<void>

  setPendingTotpSecret(userId: string, encryptedSecret: string): Promise<boolean>
  enableTotp(
    userId: string,
    encryptedSecret: string,
    recoveryCodeHashes: string[],
    lastCounter: number,
    nowIso: string,
    exceptTokenHash: string,
    expectedPendingSecretEncrypted?: string,
  ): Promise<number | null>
  consumeTotpCounter(userId: string, counter: number, nowIso: string): Promise<boolean>
  consumeTotpRecoveryCode(userId: string, codeHash: string, nowIso: string): Promise<boolean>
  replaceTotpRecoveryCodes(userId: string, recoveryCodeHashes: string[], nowIso: string, exceptTokenHash: string): Promise<number | null>

  createApiToken(input: {
    ownerId: string
    tokenHash: string
    prefix: string
    scopes: ApiTokenScope[]
    expiresAtIso: string
  }): Promise<ApiTokenRecord>
  findApiToken(
    tokenHash: string,
    nowIso: string,
    options?: { touchLastUsed?: boolean },
  ): Promise<ApiTokenRecord | null>
  listApiTokensByOwner(ownerId: string): Promise<Array<Omit<ApiTokenRecord, 'tokenHash'>>>
  revokeApiToken(tokenId: string, ownerId: string, nowIso: string): Promise<boolean>

  createPasswordResetCode(input: { userId: string; codeHash: string; expiresAtIso: string }): Promise<void>
  findActivePasswordResetCode(userId: string, nowIso: string): Promise<PasswordResetCodeRecord | null>
  incrementPasswordResetAttempts(codeId: string): Promise<void>
  markPasswordResetCodeUsed(codeId: string, usedAtIso: string): Promise<void>
  consumePasswordResetAttempt(
    userId: string,
    expectedCodeHash: string,
    nowIso: string,
    maxAttempts: number,
  ): Promise<'ok' | 'invalid' | 'exhausted' | 'not_found'>

  createEndpoint(input: CreateEndpointInput): Promise<EndpointRecord>
  listEndpointsByOwner(ownerId: string): Promise<EndpointRecord[]>
  findEndpointById(endpointId: string): Promise<EndpointRecord | null>
  findEndpointForOwner(endpointId: string, ownerId: string): Promise<EndpointRecord | null>
  updateEndpoint(
    endpointId: string,
    ownerId: string,
    patch: Partial<{
      name: string
      targetUrl: string
      mode: EndpointMode
      goldenSchema: JsonSchema | null
      maskPaths: string[]
      active: boolean
      authType: EndpointAuthConfig['type']
      authConfigEncrypted: string
      targetSecretEncrypted: string | null
      retentionDays: number
      maxBodyBytes: number
      driftPolicy: 'hold' | 'deliver_original'
    }>,
  ): Promise<EndpointRecord | null>
  deleteEndpoint(endpointId: string, ownerId: string): Promise<boolean>

  listEventsForOwner(ownerId: string, filter?: EventListFilter): Promise<WebhookEventRecord[]>
  findEventForOwner(eventId: string, ownerId: string): Promise<WebhookEventRecord | null>
  findEventById(eventId: string): Promise<WebhookEventRecord | null>
  listDueEvents(
    nowIso: string,
    limit: number,
    leaseMs?: number,
    leaseOwner?: string,
  ): Promise<WebhookEventRecord[]>
  claimEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    leaseMs?: number,
    leaseOwner?: string,
    allowedStatuses?: EventStatus[],
  ): Promise<ClaimEventResult>
  queueEventForReplay(
    eventId: string,
    ownerId: string,
    nowIso: string,
    allowedStatuses: EventStatus[],
  ): Promise<QueueEventReplayResult>
  renewEventLease(
    eventId: string,
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<boolean>
  renewEventLeases(
    eventIds: string[],
    leaseOwner: string,
    nowIso: string,
    leaseMs: number,
  ): Promise<number>
  ownsEventLease(eventId: string, leaseOwner: string, generation: number, nowIso: string): Promise<boolean>
  requeueDriftedEventsForRule(
    endpointId: string,
    ownerId: string,
    schemaFingerprint: string,
    nowIso: string,
  ): Promise<number>
  findNextDueEventAt(nowIso: string): Promise<string | null>
  countQueueEvents(): Promise<number>
  countDlqEvents(): Promise<number>
  recoverExpiredLeases(nowIso: string): Promise<number>
  updateEvent(
    eventId: string,
    patch: Partial<{
      status: EventStatus
      transformedBody: unknown | null
      schemaFingerprint: string | null
      driftSummary: DriftFieldChange[] | null
      ruleId: string | null
      healDecision: HealDecision | null
      attemptCount: number
      nextAttemptAtIso: string | null
      leaseExpiresAtIso: string | null
      leaseOwner: string | null
      expectedLeaseGeneration?: number
      expectedLeaseOwner?: string
      expectedLeaseAtIso?: string
      lastError: string | null
    }>,
  ): Promise<UpdateEventResult>

  recordDeliveryAttempt(input: RecordDeliveryAttemptInput): Promise<DeliveryAttemptRecord | null>
  listDeliveryAttempts(eventId: string): Promise<DeliveryAttemptRecord[]>

  createHealingRule(input: CreateRuleInput): Promise<HealingRuleRecord>
  listHealingRulesForOwner(ownerId: string, endpointId?: string): Promise<HealingRuleRecord[]>
  findApprovedRule(endpointId: string, schemaFingerprint: string): Promise<HealingRuleRecord | null>
  findPendingRuleByFingerprint(endpointId: string, schemaFingerprint: string): Promise<HealingRuleRecord | null>
  findRejectedRuleByFingerprint(endpointId: string, schemaFingerprint: string): Promise<HealingRuleRecord | null>
  findHealingRuleForOwner(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null>
  findHealingRuleById(ruleId: string): Promise<HealingRuleRecord | null>
  revokeHealingRule(ruleId: string, ownerId: string): Promise<HealingRuleRecord | null>
  setHealingRuleStatus(
    ruleId: string,
    ownerId: string,
    status: 'approved' | 'rejected',
    approvedBy: string | null,
  ): Promise<HealingRuleRecord | null>
  incrementRuleUsage(ruleId: string): Promise<void>

  recordAudit(input: AuditInput): Promise<void>
  listAuditLogs(filter?: AuditLogFilter): Promise<AuditLogRecord[]>

  purgeExpiredEvents(nowIso: string): Promise<number>
  purgeExpiredEventsForOwner(ownerId: string, nowIso: string): Promise<number>
  purgeExpiredSessions(nowIso: string): Promise<number>
  eraseUserAccount(userId: string, userRefHash: string, nowIso: string): Promise<boolean>
}
