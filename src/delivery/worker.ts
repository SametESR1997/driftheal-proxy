import type { RuleSuggester } from '../ai/suggest.ts'
import { decryptSecret } from '../crypto/secrets.ts'
import type { DriftNotifier } from '../notify/telegram.ts'
import {
  schemaFingerprint,
  suggestSimpleRenameRule,
  validateAgainstGoldenSchema,
} from '../schema/drift.ts'
import type { DriftHealStore, WebhookEventRecord } from '../store/types.ts'
import { runSafeJsonataTransform } from '../transform/jsonata.ts'
import { deliverWebhookSafely, type DeliveryResponse, type TargetUrlPolicy } from './ssrf.ts'

export type DeliverFn = (input: {
  targetUrl: string
  body: Uint8Array
  contentType: string
  eventId: string
  targetSecret?: string
  policy?: TargetUrlPolicy
}) => Promise<DeliveryResponse>

export interface WorkerOptions {
  store: DriftHealStore
  masterKey: Buffer
  maxAttempts?: number
  baseRetryDelayMs?: number
  deliver?: DeliverFn
  urlPolicy?: TargetUrlPolicy
  suggestRule?: RuleSuggester
  notifyDrift?: DriftNotifier
  nowMs?: () => number
}

const DEFAULT_MAX_ATTEMPTS = 5
const DEFAULT_BASE_RETRY_DELAY_MS = 1000
const MAX_RETRY_DELAY_MS = 3_600_000

export function computeBackoffMs(attempt: number, baseMs = DEFAULT_BASE_RETRY_DELAY_MS): number {
  return Math.min(baseMs * Math.pow(2, Math.max(attempt - 1, 0)), MAX_RETRY_DELAY_MS)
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
  const nowMs = (options.nowMs ?? Date.now)()
  const nowIso = new Date(nowMs).toISOString()
  const deliver = options.deliver ?? deliverWebhookSafely

  const endpoint = await store.findEndpointById(event.endpointId)
  if (!endpoint || !endpoint.active) {
    await store.updateEvent(event.id, {
      status: 'dlq',
      nextAttemptAtIso: null,
      lastError: 'endpoint_inactive',
    })
    return 'dlq'
  }

  let parsedPayload: unknown
  try {
    parsedPayload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(event.rawBody))
  } catch {
    await store.updateEvent(event.id, {
      status: 'dlq',
      nextAttemptAtIso: null,
      lastError: 'invalid_json',
    })
    return 'dlq'
  }

  let outgoingBytes = event.rawBody
  let appliedRuleId: string | null = event.ruleId
  let transformedBody: unknown | null = event.transformedBody
  let fingerprint = schemaFingerprint(parsedPayload)

  if (endpoint.goldenSchema) {
    const check = validateAgainstGoldenSchema(endpoint.goldenSchema, parsedPayload)
    fingerprint = check.fingerprint
    if (!check.valid) {
      const approvedRule = await store.findApprovedRule(endpoint.id, fingerprint)
      if (!approvedRule) {
        const pending = await store.findPendingRuleByFingerprint(endpoint.id, fingerprint)
        if (!pending) {
          const aiSuggestion = options.suggestRule
            ? await options.suggestRule({
                goldenSchema: endpoint.goldenSchema,
                payload: parsedPayload,
                driftErrors: check.errors,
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
            })
            if (options.notifyDrift) {
              await options.notifyDrift({
                endpointName: endpoint.name,
                provider: endpoint.provider,
                rule,
                driftErrors: check.errors,
              })
            }
          }
        }
        await store.updateEvent(event.id, {
          status: 'drift_detected',
          schemaFingerprint: fingerprint,
          driftSummary: check.errors,
          nextAttemptAtIso: null,
          lastError: 'schema_drift',
        })
        return 'drift_detected'
      }

      const transform = await runSafeJsonataTransform({
        expression: approvedRule.jsonataExpression,
        payload: parsedPayload,
        goldenSchema: endpoint.goldenSchema,
      })
      if (!transform.ok) {
        await store.updateEvent(event.id, {
          status: 'drift_detected',
          schemaFingerprint: fingerprint,
          driftSummary: check.errors,
          ruleId: approvedRule.id,
          nextAttemptAtIso: null,
          lastError: `rule_failed:${transform.reason}`,
        })
        return 'drift_detected'
      }
      transformedBody = transform.value
      appliedRuleId = approvedRule.id
      outgoingBytes = new TextEncoder().encode(JSON.stringify(transform.value))
      await store.incrementRuleUsage(approvedRule.id)
    }
  }

  let targetSecret: string | undefined
  if (endpoint.targetSecretEncrypted) {
    targetSecret = decryptSecret(endpoint.targetSecretEncrypted, masterKey)
  }

  const attemptNumber = event.attemptCount + 1
  const delivery = await deliver({
    targetUrl: endpoint.targetUrl,
    body: outgoingBytes,
    contentType: event.contentType ?? 'application/json',
    eventId: event.id,
    targetSecret,
    policy: options.urlPolicy,
  })

  await store.recordDeliveryAttempt({
    eventId: event.id,
    attemptNumber,
    statusCode: delivery.statusCode,
    errorCode: delivery.errorCode,
    durationMs: delivery.durationMs,
    attemptedAtIso: nowIso,
  })

  if (delivery.ok) {
    await store.updateEvent(event.id, {
      status: 'delivered',
      transformedBody,
      schemaFingerprint: fingerprint,
      driftSummary: null,
      ruleId: appliedRuleId,
      attemptCount: attemptNumber,
      nextAttemptAtIso: null,
      lastError: null,
    })
    return 'delivered'
  }

  if (attemptNumber >= maxAttempts) {
    await store.updateEvent(event.id, {
      status: 'dlq',
      transformedBody,
      schemaFingerprint: fingerprint,
      ruleId: appliedRuleId,
      attemptCount: attemptNumber,
      nextAttemptAtIso: null,
      lastError: delivery.errorCode ?? 'delivery_failed',
    })
    return 'dlq'
  }

  const nextAttemptAtIso = new Date(nowMs + computeBackoffMs(attemptNumber, baseDelay)).toISOString()
  await store.updateEvent(event.id, {
    status: 'retrying',
    transformedBody,
    schemaFingerprint: fingerprint,
    ruleId: appliedRuleId,
    attemptCount: attemptNumber,
    nextAttemptAtIso,
    lastError: delivery.errorCode ?? 'delivery_failed',
  })
  return 'retrying'
}

export async function processDueEvents(
  options: WorkerOptions,
  limit = 25,
): Promise<{ processed: number; retrying: number }> {
  const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString()
  const due = await options.store.listDueEvents(nowIso, limit)
  let retrying = 0
  for (const event of due) {
    const outcome = await processSingleEvent(event, options)
    if (outcome === 'retrying') retrying += 1
  }
  return { processed: due.length, retrying }
}

const IN_FLIGHT_LEASE_MS = 60_000

export async function replayEvent(
  eventId: string,
  ownerId: string,
  options: WorkerOptions,
): Promise<{ ok: true; outcome: string } | { ok: false; reason: 'not_found' | 'erased' }> {
  const event = await options.store.findEventForOwner(eventId, ownerId)
  if (!event) return { ok: false, reason: 'not_found' }
  if (event.status === 'erased' || event.rawBody.byteLength === 0) {
    return { ok: false, reason: 'erased' }
  }
  const nowMs = (options.nowMs ?? Date.now)()
  // Hold a short lease via nextAttemptAtIso so the background poller doesn't double-deliver.
  const leaseUntilIso = new Date(nowMs + IN_FLIGHT_LEASE_MS).toISOString()
  await options.store.updateEvent(event.id, {
    status: 'accepted',
    nextAttemptAtIso: leaseUntilIso,
    lastError: null,
  })
  const refreshed = await options.store.findEventById(event.id)
  if (!refreshed) return { ok: false, reason: 'not_found' }
  const outcome = await processSingleEvent(refreshed, options)
  return { ok: true, outcome }
}
