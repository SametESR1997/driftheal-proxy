import { randomUUID } from 'node:crypto'
import type { RuleSuggester } from '../ai/suggest.ts'
import { decryptSecretWithKeyRing, sha256Hex } from '../crypto/secrets.ts'
import { defaultLogger, sanitizeErrorCode, type Logger } from '../observability/logger.ts'
import { defaultMetrics, type MetricsRegistry } from '../observability/metrics.ts'
import type { DriftNotifier } from '../notify/telegram.ts'
import {
  evaluateDeterministicAutoHeal,
  schemaFingerprint,
  suggestSimpleRenameRule,
  validateAgainstGoldenSchema,
} from '../schema/drift.ts'
import {
  REPLAYABLE_EVENT_STATUSES,
  type DriftHealStore,
  type EndpointTargetKind,
  type HealDecision,
  type WebhookEventRecord,
} from '../store/types.ts'
import { runSafeJsonataTransform } from '../transform/jsonata.ts'
import { deliverWebhookSafely, type DeliveryResponse, type TargetUrlPolicy } from './ssrf.ts'

export type DeliverFn = (input: {
  endpointId: string
  targetKind: EndpointTargetKind
  targetUrl: string
  body: Uint8Array
  contentType: string
  eventId: string
  idempotencyKey?: string | null
  safeHeaders?: Record<string, string>
  targetSecret?: string
  policy?: TargetUrlPolicy
  driftContext?: { severity: 'critical' | 'high' | 'low'; driftId: string }
}) => Promise<DeliveryResponse>

export interface WorkerOptions {
  store: DriftHealStore
  masterKey: Buffer
  previousMasterKeys?: Buffer[]
  maxAttempts?: number
  baseRetryDelayMs?: number
  leaseMs?: number
  leaseOwner?: string
  skipSingleHeartbeat?: boolean
  maxConcurrentEndpoints?: number
  deliver?: DeliverFn
  urlPolicy?: TargetUrlPolicy
  suggestRule?: RuleSuggester
  notifyDrift?: DriftNotifier
  nowMs?: () => number
  metrics?: MetricsRegistry
  logger?: Logger
  random?: () => number
}

const DEFAULT_MAX_ATTEMPTS = 5
const DEFAULT_BASE_RETRY_DELAY_MS = 1000
const MAX_RETRY_DELAY_MS = 3_600_000
const DEFAULT_LEASE_MS = 60_000
const DEFAULT_MAX_CONCURRENT_ENDPOINTS = 4

export function computeBackoffMs(attempt: number, baseMs = DEFAULT_BASE_RETRY_DELAY_MS): number {
  return Math.min(baseMs * Math.pow(2, Math.max(attempt - 1, 0)), MAX_RETRY_DELAY_MS)
}

export function computeJitteredBackoffMs(
  attempt: number,
  baseMs = DEFAULT_BASE_RETRY_DELAY_MS,
  random = Math.random,
): number {
  const jitterFactor = 0.5 + Math.max(0, Math.min(1, random()))
  return Math.min(Math.round(computeBackoffMs(attempt, baseMs) * jitterFactor), MAX_RETRY_DELAY_MS)
}

export function parseRetryAfterMs(value: string | null | undefined, nowMs = Date.now()): number | null {
  if (!value) return null
  const trimmed = value.trim()
  if (/^\d{1,9}$/.test(trimmed)) return Math.min(Number(trimmed) * 1000, 300_000)
  const dateMs = Date.parse(trimmed)
  if (!Number.isFinite(dateMs)) return null
  return Math.max(0, Math.min(dateMs - nowMs, 300_000))
}

function getDriftSeverity(errors: Array<{ kind: string }>): 'critical' | 'high' | 'low' {
  if (errors.some((error) => error.kind === 'missing_required')) return 'critical'
  if (errors.some((error) => error.kind === 'type_mismatch')) return 'high'
  return 'low'
}

export async function processSingleEvent(
  event: WebhookEventRecord,
  options: WorkerOptions,
): Promise<'delivered' | 'drift_detected' | 'retrying' | 'dlq' | 'skipped'> {
  if (event.status === 'erased' || event.rawBody.byteLength === 0) {
    return 'skipped'
  }
  const { store, masterKey } = options
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS
  const baseDelay = options.baseRetryDelayMs ?? DEFAULT_BASE_RETRY_DELAY_MS
  const leaseMs = options.leaseMs ?? DEFAULT_LEASE_MS
  const getNowMs = options.nowMs ?? Date.now
  const nowMs = getNowMs()
  const nowIso = new Date(nowMs).toISOString()
  const deliver = options.deliver ?? deliverWebhookSafely
  const metrics = options.metrics ?? defaultMetrics
  const logger = options.logger ?? defaultLogger
  const workerStart = Date.now()

  const clearedLease = { leaseExpiresAtIso: null, leaseOwner: null } as const
  const updateEvent = async (
    patch: Parameters<DriftHealStore['updateEvent']>[1],
    fenceOutcome = 'state_update',
  ): Promise<boolean> => {
    const result = await store.updateEvent(event.id, event.leaseOwner
      ? {
          ...patch,
          expectedLeaseGeneration: event.leaseGeneration,
          expectedLeaseOwner: event.leaseOwner,
          expectedLeaseAtIso: new Date(getNowMs()).toISOString(),
        }
      : patch)
    if (result === 'updated') return true
    if (result === 'fenced') {
      metrics.incCounter('driftheal_fenced_events_total', { outcome: fenceOutcome })
      logger.warn({
        component: 'worker',
        operation: 'update_event',
        eventId: event.id,
        outcome: 'fenced',
        meta: { stage: fenceOutcome },
      })
      return false
    }
    logger.warn({
      component: 'worker',
      operation: 'update_event',
      eventId: event.id,
      outcome: 'not_found',
      meta: { stage: fenceOutcome },
    })
    return false
  }
  let driftFailOpenContext: { severity: 'critical' | 'high' | 'low'; driftId: string } | null = null
  let driftChanges: WebhookEventRecord['driftSummary'] = null

  // Renew the lease periodically while a long-running transformation or HTTP call is in flight.
  // Skipped when processDueEvents manages a batch-wide heartbeat for all claimed events.
  let heartbeat: NodeJS.Timeout | null = null
  if (event.leaseOwner && !options.skipSingleHeartbeat) {
    const owner = event.leaseOwner
    const renewEveryMs = Math.max(500, Math.floor(leaseMs / 3))
    heartbeat = setInterval(() => {
      void store.renewEventLease(event.id, owner, new Date(getNowMs()).toISOString(), leaseMs)
        .then((renewed) => {
          if (renewed) metrics.incCounter('driftheal_lease_renewals_total')
        })
        .catch(() => {})
    }, renewEveryMs)
    heartbeat.unref()
  }

  try {
    const endpoint = await store.findEndpointById(event.endpointId)
    if (!endpoint || !endpoint.active) {
      const updated = await updateEvent({
        status: 'dlq',
        nextAttemptAtIso: null,
        ...clearedLease,
        lastError: 'endpoint_inactive',
      }, 'terminal_state')
      return updated ? 'dlq' : 'skipped'
    }

    let parsedPayload: unknown
    try {
      parsedPayload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(event.rawBody))
    } catch {
      const updated = await updateEvent({
        status: 'dlq',
        nextAttemptAtIso: null,
        ...clearedLease,
        lastError: 'invalid_json',
      }, 'terminal_state')
      return updated ? 'dlq' : 'skipped'
    }

    let outgoingBytes = event.rawBody
    let appliedRuleId: string | null = event.ruleId
    let transformedBody: unknown | null = event.transformedBody
    let healDecision: HealDecision | null = event.healDecision
    let fingerprint = schemaFingerprint(parsedPayload, endpoint.goldenSchema)

    if (endpoint.goldenSchema) {
      let check
      try {
        check = validateAgainstGoldenSchema(endpoint.goldenSchema, parsedPayload)
      } catch (err) {
        logger.error({
          component: 'worker',
          operation: 'validate_schema',
          eventId: event.id,
          outcome: 'error',
          errorCode: sanitizeErrorCode(err),
        })
        const updated = await updateEvent({
          status: 'drift_detected',
          schemaFingerprint: fingerprint,
          healDecision: null,
          nextAttemptAtIso: null,
          ...clearedLease,
          lastError: 'invalid_golden_schema',
        }, 'drift_update')
        return updated ? 'drift_detected' : 'skipped'
      }
      fingerprint = check.fingerprint
      if (check.valid) {
        // Clear any stale declined heal decision once the payload validates directly against the schema.
        healDecision = null
        appliedRuleId = null
        transformedBody = null
      } else {
        driftChanges = check.errors
        const owner = await store.findUserById(endpoint.ownerId)
        const onlyGoldenDriftKinds = check.errors.length > 0 && check.errors.every((error) =>
          error.kind === 'missing_required' || error.kind === 'type_mismatch' || error.kind === 'additional_property')
        if (endpoint.driftPolicy === 'deliver_original' && owner?.failOpenEnabled && onlyGoldenDriftKinds) {
          const severity = getDriftSeverity(check.errors)
          driftFailOpenContext = { severity, driftId: event.id }
          healDecision = {
            mode: endpoint.mode,
            applied: false,
            origin: 'none',
            ruleId: null,
            reason: 'golden_schema_drift_delivered_original',
            checks: [...new Set(check.errors.map((error) => error.kind))],
            decidedAtIso: nowIso,
          }
          metrics.incCounter('driftheal_fail_open_total', { provider: event.provider, outcome: severity })
          await store.recordAudit({
            userRef: sha256Hex(endpoint.ownerId),
            action: 'event.fail_open_delivered_original',
            resourceType: 'webhook_event',
            resourceId: event.id,
            metadata: { severity, driftKinds: [...new Set(check.errors.map((error) => error.kind))] },
          })
          logger.warn({
            component: 'worker',
            operation: 'golden_schema_fail_open',
            eventId: event.id,
            outcome: 'deliver_original',
            meta: { provider: event.provider, severity },
          })
        } else {
        let approvedRule = await store.findApprovedRule(endpoint.id, fingerprint)
        let ruleOrigin: HealDecision['origin'] = approvedRule ? 'approved_rule' : 'none'

        // Never auto-apply AI rules even in auto_heal mode; only deterministic, verified renames qualify.
        if (!approvedRule && endpoint.mode === 'auto_heal') {
          const evalResult = evaluateDeterministicAutoHeal(endpoint.goldenSchema, parsedPayload)
          if (evalResult.eligible && evalResult.expression && evalResult.explanation) {
            const sandboxCheck = await runSafeJsonataTransform({
              expression: evalResult.expression,
              payload: parsedPayload,
              goldenSchema: endpoint.goldenSchema,
            })
            if (!sandboxCheck.ok && sandboxCheck.reason === 'pool_saturated') {
              throw new Error('jsonata_pool_saturated')
            }
            if (sandboxCheck.ok) {
              const autoRule = await store.createHealingRule({
                endpointId: endpoint.id,
                ownerId: endpoint.ownerId,
                schemaFingerprint: fingerprint,
                jsonataExpression: evalResult.expression,
                explanation: evalResult.explanation,
                sampleDiffMasked: check.errors,
                status: 'approved',
                source: 'deterministic',
              })
              approvedRule = autoRule
              ruleOrigin = 'deterministic'
              healDecision = {
                mode: 'auto_heal',
                applied: true,
                origin: 'deterministic',
                ruleId: autoRule.id,
                reason: evalResult.reason,
                checks: [...evalResult.checks, 'sandbox_and_golden_schema_passed'],
                decidedAtIso: nowIso,
              }
              await store.recordAudit({
                userRef: sha256Hex(endpoint.ownerId),
                action: 'rule.auto_healed',
                resourceType: 'healing_rule',
                resourceId: autoRule.id,
              })
            } else {
              healDecision = {
                mode: 'auto_heal',
                applied: false,
                origin: 'deterministic',
                ruleId: null,
                reason: `sandbox_validation_failed:${sandboxCheck.reason}`,
                checks: evalResult.checks,
                decidedAtIso: nowIso,
              }
            }
          } else {
            healDecision = {
              mode: 'auto_heal',
              applied: false,
              origin: 'none',
              ruleId: null,
              reason: evalResult.reason,
              checks: evalResult.checks,
              decidedAtIso: nowIso,
            }
          }
        }

        if (!approvedRule) {
          const pending = await store.findPendingRuleByFingerprint(endpoint.id, fingerprint)
          const rejected = pending ? null : await store.findRejectedRuleByFingerprint(endpoint.id, fingerprint)
          if (!pending && !rejected) {
            const aiSuggestion = options.suggestRule
              ? await options.suggestRule({
                  goldenSchema: endpoint.goldenSchema,
                  payload: parsedPayload,
                  driftErrors: check.errors,
                  maskPaths: endpoint.maskPaths,
                })
              : null
            const fallback = !aiSuggestion
              ? suggestSimpleRenameRule(endpoint.goldenSchema, parsedPayload)
              : null
            const suggestion =
              aiSuggestion ??
              (fallback
                ? { ...fallback, source: 'deterministic' as const }
                : null)
            if (suggestion) {
              const rule = await store.createHealingRule({
                endpointId: endpoint.id,
                ownerId: endpoint.ownerId,
                schemaFingerprint: fingerprint,
                jsonataExpression: suggestion.expression,
                explanation: suggestion.explanation,
                sampleDiffMasked: check.errors,
                status: 'proposed',
                source: suggestion.source,
              })
              if (endpoint.mode === 'auto_heal' && suggestion.source === 'ai') {
                healDecision = {
                  mode: 'auto_heal',
                  applied: false,
                  origin: 'ai',
                  ruleId: rule.id,
                  reason: 'ai_rules_require_manual_approval',
                  checks: healDecision?.checks ?? [],
                  decidedAtIso: nowIso,
                }
              }
              if (options.notifyDrift) {
                const alertOwner = await store.findUserById(endpoint.ownerId)
                await options.notifyDrift({
                  ownerId: endpoint.ownerId,
                  locale: alertOwner?.locale ?? 'en',
                  endpointName: endpoint.name,
                  provider: endpoint.provider,
                  rule,
                  driftErrors: check.errors,
                })
              }
            }
          } else if (rejected) {
            healDecision = {
              mode: endpoint.mode,
              applied: false,
              origin: 'none',
              ruleId: rejected.id,
              reason: 'matching_rule_was_rejected',
              checks: [],
              decidedAtIso: nowIso,
            }
          } else if (endpoint.mode === 'auto_heal' && pending?.source === 'ai') {
            healDecision = {
              mode: 'auto_heal',
              applied: false,
              origin: 'ai',
              ruleId: pending.id,
              reason: 'ai_rules_require_manual_approval',
              checks: healDecision?.checks ?? [],
              decidedAtIso: nowIso,
            }
          }
          const updated = await updateEvent({
            status: 'drift_detected',
            schemaFingerprint: fingerprint,
            driftSummary: check.errors,
            healDecision:
              healDecision ??
              (endpoint.mode === 'safe'
                ? {
                    mode: 'safe',
                    applied: false,
                    origin: 'none',
                    ruleId: null,
                    reason: 'safe_mode_requires_approval',
                    checks: [],
                    decidedAtIso: nowIso,
                  }
                : null),
            nextAttemptAtIso: null,
            ...clearedLease,
            lastError: 'schema_drift',
          }, 'drift_update')
          if (!updated) return 'skipped'
          metrics.incCounter('driftheal_schema_drift_total', {
            provider: event.provider,
            mode: endpoint.mode,
          })
          metrics.observeDuration('driftheal_worker_processing_duration_ms', Date.now() - workerStart)
          logger.info({
            component: 'worker',
            operation: 'process_event',
            eventId: event.id,
            outcome: 'drift_detected',
            durationMs: Date.now() - workerStart,
            meta: { provider: event.provider, mode: endpoint.mode },
          })
          return 'drift_detected'
        }

        const transform = await runSafeJsonataTransform({
          expression: approvedRule.jsonataExpression,
          payload: parsedPayload,
          goldenSchema: endpoint.goldenSchema,
        })
        if (!transform.ok && transform.reason === 'pool_saturated') {
          throw new Error('jsonata_pool_saturated')
        }
        if (!transform.ok) {
          metrics.incCounter('driftheal_transform_errors_total', {
            provider: event.provider,
            error_code: transform.reason,
          })
          const updated = await updateEvent({
            status: 'drift_detected',
            schemaFingerprint: fingerprint,
            driftSummary: check.errors,
            ruleId: approvedRule.id,
            healDecision: {
              mode: endpoint.mode,
              applied: false,
              origin: ruleOrigin,
              ruleId: approvedRule.id,
              reason: `rule_failed:${transform.reason}`,
              checks: healDecision?.checks ?? [],
              decidedAtIso: nowIso,
            },
            nextAttemptAtIso: null,
            ...clearedLease,
            lastError: `rule_failed:${transform.reason}`,
          }, 'drift_update')
          return updated ? 'drift_detected' : 'skipped'
        }
        transformedBody = transform.value
        appliedRuleId = approvedRule.id
        if (!healDecision) {
          healDecision = {
            mode: endpoint.mode,
            applied: true,
            origin: approvedRule.source === 'deterministic' && approvedRule.approvedBy === null
              ? 'deterministic'
              : 'approved_rule',
            ruleId: approvedRule.id,
            reason: 'approved_rule_applied',
            checks: ['sandbox_and_golden_schema_passed'],
            decidedAtIso: nowIso,
          }
        }
        outgoingBytes = new TextEncoder().encode(JSON.stringify(transform.value))
        await store.incrementRuleUsage(approvedRule.id)
        }
      }
    } else {
      healDecision = null
      appliedRuleId = null
      transformedBody = null
    }

    let targetSecret: string | undefined
    if (endpoint.targetSecretEncrypted) {
      try {
        targetSecret = decryptSecretWithKeyRing(
          endpoint.targetSecretEncrypted,
          masterKey,
          { scope: 'endpoint', id: endpoint.id, ownerId: endpoint.ownerId, purpose: 'target_secret' },
          options.previousMasterKeys,
        )
      } catch (err) {
        logger.error({
          component: 'worker',
          operation: 'decrypt_target_secret',
          eventId: event.id,
          outcome: 'dlq',
          errorCode: sanitizeErrorCode(err),
        })
        const updated = await updateEvent({
          status: 'dlq',
          nextAttemptAtIso: null,
          ...clearedLease,
          lastError: 'target_secret_decrypt_failed',
        }, 'terminal_state')
        return updated ? 'dlq' : 'skipped'
      }
    }

    if (event.leaseOwner && !await store.ownsEventLease(
      event.id,
      event.leaseOwner,
      event.leaseGeneration,
      new Date(getNowMs()).toISOString(),
    )) {
      metrics.incCounter('driftheal_fenced_events_total', { outcome: 'before_delivery' })
      return 'skipped'
    }

    const attemptNumber = event.attemptCount + 1
    const delivery = await deliver({
      endpointId: endpoint.id,
      targetKind: endpoint.targetKind,
      targetUrl: endpoint.targetUrl,
      body: outgoingBytes,
      contentType: event.contentType ?? 'application/json',
      eventId: event.id,
      idempotencyKey: event.idempotencyKey,
      safeHeaders: event.safeHeaders,
      targetSecret,
      policy: options.urlPolicy,
      driftContext: driftFailOpenContext ?? undefined,
    })
    metrics.observeDuration('driftheal_delivery_duration_ms', delivery.durationMs)

    const deliveryAttempt = await store.recordDeliveryAttempt({
      eventId: event.id,
      attemptNumber,
      statusCode: delivery.statusCode,
      errorCode: delivery.errorCode,
      durationMs: delivery.durationMs,
      attemptedAtIso: new Date(getNowMs()).toISOString(),
      leaseOwner: event.leaseOwner,
      leaseGeneration: event.leaseGeneration,
    })
    if (!deliveryAttempt) {
      metrics.incCounter('driftheal_fenced_events_total', { outcome: 'delivery_attempt' })
      return 'skipped'
    }

    if (delivery.ok) {
      const updated = await updateEvent({
        status: 'delivered',
        transformedBody,
        schemaFingerprint: fingerprint,
        driftSummary: driftChanges,
        ruleId: appliedRuleId,
        healDecision,
        attemptCount: attemptNumber,
        nextAttemptAtIso: null,
        ...clearedLease,
        lastError: null,
      }, 'post_delivery')
      if (!updated) return 'skipped'
      metrics.incCounter('driftheal_deliveries_succeeded_total', {
        provider: event.provider,
        mode: endpoint.mode,
      })
      metrics.observeDuration('driftheal_worker_processing_duration_ms', Date.now() - workerStart)
      logger.info({
        component: 'worker',
        operation: 'process_event',
        eventId: event.id,
        outcome: 'delivered',
        durationMs: Date.now() - workerStart,
        meta: { provider: event.provider, attemptNumber },
      })
      return 'delivered'
    }

    metrics.incCounter('driftheal_deliveries_failed_total', {
      provider: event.provider,
      error_code: delivery.errorCode ?? 'delivery_failed',
    })

    const retryable = delivery.statusCode === null || delivery.statusCode === 429 || delivery.statusCode >= 500
    if (attemptNumber >= maxAttempts || !retryable) {
      const updated = await updateEvent({
        status: 'dlq',
        transformedBody,
        schemaFingerprint: fingerprint,
        ruleId: appliedRuleId,
        healDecision,
        driftSummary: driftChanges,
        attemptCount: attemptNumber,
        nextAttemptAtIso: null,
        ...clearedLease,
        lastError: delivery.errorCode ?? 'delivery_failed',
      }, 'terminal_state')
      if (!updated) return 'skipped'
      metrics.incCounter('driftheal_dlq_total', {
        provider: event.provider,
        error_code: delivery.errorCode ?? 'delivery_failed',
      })
      metrics.observeDuration('driftheal_worker_processing_duration_ms', Date.now() - workerStart)
      logger.warn({
        component: 'worker',
        operation: 'process_event',
        eventId: event.id,
        outcome: 'dlq',
        durationMs: Date.now() - workerStart,
        errorCode: delivery.errorCode ?? 'delivery_failed',
        meta: { provider: event.provider, attemptNumber },
      })
      return 'dlq'
    }

    const retryAfterMs = delivery.statusCode === 429 || (delivery.statusCode !== null && delivery.statusCode >= 500)
      ? parseRetryAfterMs(delivery.retryAfter, nowMs) ?? 0
      : 0
    const jitteredDelay = computeJitteredBackoffMs(attemptNumber, baseDelay, options.random)
    const nextAttemptAtIso = new Date(nowMs + Math.min(MAX_RETRY_DELAY_MS, Math.max(jitteredDelay, retryAfterMs))).toISOString()
    const updated = await updateEvent({
      status: 'retrying',
      transformedBody,
      schemaFingerprint: fingerprint,
      ruleId: appliedRuleId,
      healDecision,
      driftSummary: driftChanges,
      attemptCount: attemptNumber,
      nextAttemptAtIso,
      ...clearedLease,
      lastError: delivery.errorCode ?? 'delivery_failed',
    }, 'retry_schedule')
    if (!updated) return 'skipped'
    metrics.incCounter('driftheal_retries_total', {
      provider: event.provider,
      error_code: delivery.errorCode ?? 'delivery_failed',
    })
    metrics.observeDuration('driftheal_worker_processing_duration_ms', Date.now() - workerStart)
    return 'retrying'
  } finally {
    if (heartbeat) clearInterval(heartbeat)
  }
}

export async function processDueEvents(
  options: WorkerOptions,
  limit = 25,
): Promise<{ processed: number; retrying: number }> {
  const getNowMs = options.nowMs ?? Date.now
  const nowIso = new Date(getNowMs()).toISOString()
  const leaseMs = options.leaseMs ?? DEFAULT_LEASE_MS
  const leaseOwner = options.leaseOwner ?? randomUUID()
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS
  const baseDelay = options.baseRetryDelayMs ?? DEFAULT_BASE_RETRY_DELAY_MS
  const logger = options.logger ?? defaultLogger
  const metrics = options.metrics ?? defaultMetrics

  const due = await options.store.listDueEvents(nowIso, limit, leaseMs, leaseOwner)
  if (due.length === 0) {
    return { processed: 0, retrying: 0 }
  }

  // Maintain a single heartbeat renewing every still-unprocessed event in the claimed batch
  // so queued events never lose their lease while earlier items in the batch are running.
  const remainingIds = new Set(due.map((ev) => ev.id))
  const renewEveryMs = Math.max(500, Math.floor(leaseMs / 3))
  const batchHeartbeat = setInterval(() => {
    const ids = Array.from(remainingIds)
    if (ids.length === 0) return
    void options.store
      .renewEventLeases(ids, leaseOwner, new Date(getNowMs()).toISOString(), leaseMs)
      .then((renewed) => {
        if (renewed > 0) metrics.incCounter('driftheal_lease_renewals_total', undefined, renewed)
      })
      .catch(() => {})
  }, renewEveryMs)
  batchHeartbeat.unref()

  let retrying = 0
  const processEventSafely = async (event: WebhookEventRecord) => {
    try {
      const outcome = await processSingleEvent(event, {
        ...options,
        leaseOwner,
        skipSingleHeartbeat: true,
      })
      if (outcome === 'retrying') retrying += 1
    } catch (err) {
      // Isolate poison events so one unexpected error never stalls other events or tenants.
      const transformBusy = err instanceof Error && err.message === 'jsonata_pool_saturated'
      const errCode = transformBusy ? 'transform_busy' : sanitizeErrorCode(err)
      const logEntry = {
        component: 'worker', operation: 'process_event', eventId: event.id,
        outcome: transformBusy ? 'retrying' : 'error', errorCode: errCode,
        meta: { provider: event.provider },
      }
      if (transformBusy) logger.warn(logEntry)
      else logger.error(logEntry)
      if (!transformBusy) {
        metrics.incCounter('driftheal_deliveries_failed_total', {
          provider: event.provider, error_code: 'worker_exception',
        })
      }
      const errNowMs = getNowMs()
      const attemptNumber = event.attemptCount + (transformBusy ? 0 : 1)
      try {
        if (!transformBusy && attemptNumber >= maxAttempts) {
          const updated = await options.store.updateEvent(event.id, {
            status: 'dlq', attemptCount: attemptNumber, nextAttemptAtIso: null,
            leaseExpiresAtIso: null, leaseOwner: null,
            expectedLeaseGeneration: event.leaseGeneration, expectedLeaseOwner: leaseOwner,
            expectedLeaseAtIso: new Date(errNowMs).toISOString(), lastError: `worker_error:${errCode}`,
          })
          if (updated === 'fenced') {
            metrics.incCounter('driftheal_fenced_events_total', { outcome: 'error_release' })
            logger.warn({
              component: 'worker', operation: 'release_failed_event', eventId: event.id,
              outcome: 'fenced', meta: { stage: 'error_release' },
            })
          } else if (updated === 'updated') {
            metrics.incCounter('driftheal_dlq_total', { provider: event.provider, error_code: 'worker_exception' })
          }
        } else {
          const nextAttemptAtIso = new Date(
            errNowMs + computeBackoffMs(Math.max(1, attemptNumber), baseDelay),
          ).toISOString()
          const updated = await options.store.updateEvent(event.id, {
            status: 'retrying', attemptCount: attemptNumber, nextAttemptAtIso,
            leaseExpiresAtIso: null, leaseOwner: null,
            expectedLeaseGeneration: event.leaseGeneration, expectedLeaseOwner: leaseOwner,
            expectedLeaseAtIso: new Date(errNowMs).toISOString(),
            lastError: transformBusy ? errCode : `worker_error:${errCode}`,
          })
          if (updated === 'fenced') {
            metrics.incCounter('driftheal_fenced_events_total', { outcome: 'error_release' })
            logger.warn({
              component: 'worker', operation: 'release_failed_event', eventId: event.id,
              outcome: 'fenced', meta: { stage: 'error_release' },
            })
          } else if (updated === 'updated') {
            retrying += 1
          }
        }
      } catch (updateErr) {
        logger.error({
          component: 'worker', operation: 'release_failed_event', eventId: event.id,
          outcome: 'error', errorCode: sanitizeErrorCode(updateErr),
        })
      }
    } finally {
      remainingIds.delete(event.id)
    }
  }

  const groupsByEndpoint = new Map<string, WebhookEventRecord[]>()
  for (const event of due) {
    const group = groupsByEndpoint.get(event.endpointId) ?? []
    group.push(event)
    groupsByEndpoint.set(event.endpointId, group)
  }
  const endpointGroups = [...groupsByEndpoint.values()]
  const configuredConcurrency = options.maxConcurrentEndpoints ?? DEFAULT_MAX_CONCURRENT_ENDPOINTS
  const workerCount = Math.min(
    Math.max(1, Number.isFinite(configuredConcurrency) ? Math.floor(configuredConcurrency) : DEFAULT_MAX_CONCURRENT_ENDPOINTS),
    endpointGroups.length,
  )
  let nextGroup = 0
  try {
    await Promise.all(Array.from({ length: workerCount }, async () => {
      while (nextGroup < endpointGroups.length) {
        const groupIndex = nextGroup
        nextGroup += 1
        // Keep a single endpoint ordered while different endpoints progress concurrently.
        for (const event of endpointGroups[groupIndex]) await processEventSafely(event)
      }
    }))
  } finally {
    clearInterval(batchHeartbeat)
  }
  return { processed: due.length, retrying }
}

export async function replayEvent(
  eventId: string,
  ownerId: string,
  options: WorkerOptions & { allowedStatuses?: WebhookEventRecord['status'][] },
): Promise<{ ok: true; outcome: string } | { ok: false; reason: 'not_found' | 'erased' | 'busy' | 'not_replayable' }> {
  const nowMs = (options.nowMs ?? Date.now)()
  const nowIso = new Date(nowMs).toISOString()
  const leaseMs = options.leaseMs ?? DEFAULT_LEASE_MS
  // Atomically claim the event so concurrent replay requests and workers cannot double-process it.
  const claim = await options.store.claimEventForReplay(
    eventId,
    ownerId,
    nowIso,
    leaseMs,
    options.leaseOwner,
    options.allowedStatuses ?? REPLAYABLE_EVENT_STATUSES,
  )
  if (claim.outcome !== 'claimed') {
    return { ok: false, reason: claim.outcome }
  }
  try {
    const outcome = await processSingleEvent(claim.event, options)
    return { ok: true, outcome }
  } catch (err) {
    const getNowMs = options.nowMs ?? Date.now
    const failedAtMs = getNowMs()
    const transformBusy = err instanceof Error && err.message === 'jsonata_pool_saturated'
    const attemptCount = claim.event.attemptCount + (transformBusy ? 0 : 1)
    const shouldDeadLetter = !transformBusy && attemptCount >= (options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS)
    const errorCode = transformBusy ? 'transform_busy' : sanitizeErrorCode(err)
    const nextAttemptAtIso = shouldDeadLetter
      ? null
      : new Date(failedAtMs + computeBackoffMs(Math.max(1, attemptCount), options.baseRetryDelayMs)).toISOString()
    const logger = options.logger ?? defaultLogger
    const metrics = options.metrics ?? defaultMetrics
    let releaseResult: Awaited<ReturnType<DriftHealStore['updateEvent']>> = 'not_found'
    try {
      releaseResult = await options.store.updateEvent(claim.event.id, {
        status: shouldDeadLetter ? 'dlq' : 'retrying',
        attemptCount,
        nextAttemptAtIso,
        leaseExpiresAtIso: null,
        leaseOwner: null,
        expectedLeaseGeneration: claim.event.leaseGeneration,
        expectedLeaseOwner: claim.event.leaseOwner ?? options.leaseOwner ?? '',
        expectedLeaseAtIso: new Date(failedAtMs).toISOString(),
        lastError: transformBusy ? errorCode : `worker_error:${errorCode}`,
      })
    } catch (releaseError) {
      logger.error({
        component: 'worker', operation: 'release_replay_lease', eventId: claim.event.id,
        outcome: 'error', errorCode: sanitizeErrorCode(releaseError),
      })
    }
    if (releaseResult === 'fenced') {
      metrics.incCounter('driftheal_fenced_events_total', { outcome: 'replay_release' })
      logger.warn({
        component: 'worker', operation: 'release_replay_lease', eventId: claim.event.id,
        outcome: 'fenced', meta: { stage: 'replay_release' },
      })
      return { ok: true, outcome: 'skipped' }
    }
    if (shouldDeadLetter) {
      logger.error({
        component: 'worker', operation: 'replay_event', eventId: claim.event.id,
        outcome: 'dlq', errorCode,
      })
      return { ok: true, outcome: 'dlq' }
    }
    logger.warn({
      component: 'worker', operation: 'replay_event', eventId: claim.event.id,
      outcome: 'retrying', errorCode,
    })
    return { ok: true, outcome: 'retrying' }
  }
}
