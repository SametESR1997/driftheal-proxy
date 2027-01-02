import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { encryptSecret, generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { evaluateDeterministicAutoHeal } from '../schema/drift.ts'
import { MemoryStore } from '../store/memory.ts'
import { processSingleEvent } from './worker.ts'

const GOLDEN_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['id', 'totalAmount'],
  properties: {
    id: { type: 'string' },
    totalAmount: { type: 'number' },
  },
}

async function createEndpointAndEvent(mode: 'safe' | 'auto_heal', payload: Record<string, unknown>) {
  const store = new MemoryStore()
  const masterKey = generateMasterKey()
  const user = await store.createUser({ email: 'ah@example.com', name: 'AH', passwordHash: 'x:y' })
  const endpointId = `ep-ah-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
  const endpoint = await store.createEndpoint({
    id: endpointId,
    ownerId: user.id,
    name: 'Orders',
    provider: 'stripe',
    targetUrl: 'https://hooks.example.com/orders',
    authType: 'shared_secret',
    authConfigEncrypted: encryptSecret(
      JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
      masterKey,
      { scope: 'endpoint', id: endpointId, ownerId: user.id, purpose: 'auth_config' },
    ),
    targetSecretEncrypted: null,
    mode,
    goldenSchema: GOLDEN_SCHEMA,
    retentionDays: 30,
    maxBodyBytes: 1024 * 1024,
  })
  const raw = new TextEncoder().encode(JSON.stringify(payload))
  const saved = await store.saveEvent({
    endpointId: endpoint.id,
    ownerId: user.id,
    provider: 'stripe',
    idempotencyKey: `k-${Date.now()}`,
    contentType: 'application/json',
    safeHeaders: {},
    rawBody: raw,
    rawBodySha256: sha256Hex(raw),
    authMethod: 'shared_secret',
    receivedAtIso: '2026-12-26T12:00:00.000Z',
  })
  const event = (await store.findEventById(saved.eventId))!
  return { store, masterKey, user, endpoint, event }
}

describe('Auto Heal vs Safe Mode', () => {
  it('evaluates deterministic rename eligibility strictly', () => {
    assert.equal(
      evaluateDeterministicAutoHeal(GOLDEN_SCHEMA, { id: 'o1', total_amount: 42 }).eligible,
      true,
    )
    // Type mismatch rejected.
    const typeMismatch = evaluateDeterministicAutoHeal(GOLDEN_SCHEMA, { id: 'o1', total_amount: '42' })
    assert.equal(typeMismatch.eligible, false)
    assert.ok(typeMismatch.reason.includes('type_mismatch'))
    // Ambiguous extras rejected.
    const ambiguous = evaluateDeterministicAutoHeal(GOLDEN_SCHEMA, {
      id: 'o1',
      total_amount: 42,
      totalAmount: undefined,
    })
    assert.equal(ambiguous.eligible, false)
    // Extra unmapped field rejected (no silent data loss).
    const extraField = evaluateDeterministicAutoHeal(GOLDEN_SCHEMA, {
      id: 'o1',
      total_amount: 42,
      mysteryField: 'keep-me',
    })
    assert.equal(extraField.eligible, false)
    assert.ok(extraField.reason.includes('unmapped_extra_fields'))
  })

  it('keeps new rules proposed in Safe Mode and applies pre-approved rules', async () => {
    const { store, masterKey, user, endpoint, event } = await createEndpointAndEvent('safe', {
      id: 'ord_1',
      total_amount: 99,
    })
    const outcome = await processSingleEvent(event, {
      store,
      masterKey,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 5 }),
    })
    assert.equal(outcome, 'drift_detected')
    const rules = await store.listHealingRulesForOwner(user.id, endpoint.id)
    assert.equal(rules.length, 1)
    assert.equal(rules[0].status, 'proposed')
    assert.equal((await store.findEventById(event.id))?.healDecision?.applied, false)

    // After manual approval, processing succeeds using the approved rule.
    await store.setHealingRuleStatus(rules[0].id, user.id, 'approved', user.id)
    const deliveredBodies: unknown[] = []
    const afterApproval = await processSingleEvent((await store.findEventById(event.id))!, {
      store,
      masterKey,
      deliver: async (input) => {
        deliveredBodies.push(JSON.parse(new TextDecoder().decode(input.body)))
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 5 }
      },
    })
    assert.equal(afterApproval, 'delivered')
    assert.deepEqual(deliveredBodies, [{ id: 'ord_1', totalAmount: 99 }])
  })

  it('auto-heals verified deterministic renames in Auto Heal mode and writes audit logs', async () => {
    const { store, masterKey, event } = await createEndpointAndEvent('auto_heal', {
      id: 'ord_2',
      total_amount: 150,
    })
    const deliveredBodies: unknown[] = []
    const outcome = await processSingleEvent(event, {
      store,
      masterKey,
      deliver: async (input) => {
        deliveredBodies.push(JSON.parse(new TextDecoder().decode(input.body)))
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 5 }
      },
    })
    assert.equal(outcome, 'delivered')
    assert.deepEqual(deliveredBodies, [{ id: 'ord_2', totalAmount: 150 }])
    const updated = await store.findEventById(event.id)
    assert.equal(updated?.healDecision?.applied, true)
    assert.equal(updated?.healDecision?.origin, 'deterministic')
    assert.ok(updated?.healDecision?.checks.includes('sandbox_and_golden_schema_passed'))
    const audits = await store.listAuditLogs()
    assert.ok(audits.some((a) => a.action === 'rule.auto_healed'))
  })

  it('never auto-applies AI-only rules even in Auto Heal mode', async () => {
    const { store, masterKey, user, endpoint, event } = await createEndpointAndEvent('auto_heal', {
      id: 'ord_3',
      grandSum: 200,
    })
    const outcome = await processSingleEvent(event, {
      store,
      masterKey,
      suggestRule: async () => ({
        expression: '{ "id": id, "totalAmount": grandSum }',
        explanation: 'AI mapped grandSum -> totalAmount',
        source: 'ai',
      }),
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 5 }),
    })
    assert.equal(outcome, 'drift_detected')
    const rules = await store.listHealingRulesForOwner(user.id, endpoint.id)
    assert.equal(rules.length, 1)
    assert.equal(rules[0].status, 'proposed')
    assert.equal(rules[0].source, 'ai')
    const updated = await store.findEventById(event.id)
    assert.equal(updated?.healDecision?.applied, false)
    assert.equal(updated?.healDecision?.reason, 'ai_rules_require_manual_approval')
  })

  it('persists mode changes via updateEndpoint without altering existing safe endpoints', async () => {
    const { store, user, endpoint } = await createEndpointAndEvent('safe', { id: 'o', totalAmount: 1 })
    assert.equal(endpoint.mode, 'safe')
    const switched = await store.updateEndpoint(endpoint.id, user.id, { mode: 'auto_heal' })
    assert.equal(switched?.mode, 'auto_heal')
    assert.equal((await store.findEndpointForOwner(endpoint.id, user.id))?.mode, 'auto_heal')
  })
})
