import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from '../app.ts'
import { encryptSecret, generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import { createTelegramNotifier } from './telegram.ts'

describe('Telegram alerts & secure callback authorization', () => {
  it('aborts a stalled Telegram API request at the configured timeout', async () => {
    let aborted = false
    const config = {
      botToken: '12345:test-token',
      chatId: '987654321',
      webhookSecret: 'tg-secret',
      timeoutMs: 5,
      fetchImpl: async (_url: string | URL | Request, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal
        if (signal?.aborted) {
          aborted = true
          reject(new Error('aborted'))
          return
        }
        signal?.addEventListener('abort', () => {
          aborted = true
          reject(new Error('aborted'))
        }, { once: true })
      }),
    }
    const store = new MemoryStore()
    const owner = await store.createUser({ email: 'timeout@example.com', name: 'Timeout', passwordHash: 'a:b' })
    const rule = await store.createHealingRule({
      endpointId: '00000000-0000-4000-8000-000000000001',
      ownerId: owner.id,
      schemaFingerprint: 'fp_timeout',
      jsonataExpression: '{}',
      explanation: 'timeout test',
      sampleDiffMasked: [],
      status: 'proposed',
    })
    await createTelegramNotifier(config)({
      ownerId: owner.id,
      endpointName: 'Timeout endpoint',
      provider: 'custom',
      rule,
      driftErrors: [],
    })
    assert.equal(aborted, true)
  })

  it('sends masked inline alert, rejects bad secret/chat, and approves proposed rule idempotently', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const sentMessages: Array<Record<string, unknown>> = []
    const answered: Array<Record<string, unknown>> = []

    const telegramConfig = {
      botToken: '12345:test-token',
      chatId: '987654321',
      webhookSecret: 'tg-secret-token',
      publicBaseUrl: 'https://driftheal.example.com',
      fetchImpl: async (url: string | URL | Request, init?: RequestInit) => {
        const payload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
        if (String(url).includes('/sendMessage')) sentMessages.push(payload)
        if (String(url).includes('/answerCallbackQuery')) answered.push(payload)
        return new Response(JSON.stringify({ ok: true }), { status: 200 })
      },
    }

    const notifyDrift = createTelegramNotifier(telegramConfig)
    const app = createApp({
      store,
      masterKey,
      telegram: telegramConfig,
      notifyDrift,
      processImmediately: true,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 5 }),
    })

    const user = await store.createUser({ email: 'tg@example.com', name: 'TG', passwordHash: 'a:b', locale: 'de' })
    const epId = 'ep-tg-1'
    const ep = await store.createEndpoint({
      id: epId,
      ownerId: user.id,
      name: 'Orders TG',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/tg',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'src' }),
        masterKey,
        { scope: 'endpoint', id: epId, ownerId: user.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'totalAmount'],
        properties: { id: { type: 'string' }, totalAmount: { type: 'number' } },
      },
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    const ingestRes = await app.request(`/w/${ep.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'src' },
      body: JSON.stringify({ id: 'o1', total_amount: 42 }),
    })
    assert.equal(ingestRes.status, 202)
    assert.equal(sentMessages.length, 1)
    assert.ok(String(sentMessages[0].text).includes('Orders TG'))
    assert.ok(String(sentMessages[0].text).includes('Schemaabweichung erkannt'))
    assert.ok(String(sentMessages[0].text).includes('Anbieter: Benutzerdefiniertes JSON'))
    assert.ok(String((sentMessages[0].reply_markup as { inline_keyboard: Array<Array<{ text: string }>> }).inline_keyboard[0][0].text).includes('Regel genehmigen'))

    const [rule] = await store.listHealingRulesForOwner(user.id)
    assert.equal(rule.status, 'proposed')

    const badSecret = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'wrong',
      },
      body: JSON.stringify({}),
    })
    assert.equal(badSecret.status, 401)

    const wrongChat = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'tg-secret-token',
      },
      body: JSON.stringify({
        callback_query: {
          id: 'cq_wrong',
          data: `approve:${rule.id}`,
          message: { chat: { id: 111111 } },
        },
      }),
    })
    assert.equal(wrongChat.status, 200)
    assert.equal(((await wrongChat.json()) as { status: string }).status, 'ignored')
    assert.equal((await store.findHealingRuleById(rule.id))?.status, 'proposed')

    const approve1 = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'tg-secret-token',
      },
      body: JSON.stringify({
        callback_query: {
          id: 'cq_1',
          data: `approve:${rule.id}`,
          message: { chat: { id: 987654321 } },
        },
      }),
    })
    assert.equal(approve1.status, 200)
    assert.equal(((await approve1.json()) as { status: string }).status, 'approved')
    assert.equal((await store.findHealingRuleById(rule.id))?.status, 'approved')

    const approve2 = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'tg-secret-token',
      },
      body: JSON.stringify({
        callback_query: {
          id: 'cq_2',
          data: `reject:${rule.id}`,
          message: { chat: { id: 987654321 } },
        },
      }),
    })
    assert.equal(approve2.status, 200)
    assert.equal(((await approve2.json()) as { status: string }).status, 'already_decided')
    assert.equal((await store.findHealingRuleById(rule.id))?.status, 'approved')
    assert.ok(answered.length >= 2)
    assert.ok(answered.some((answer) => String(answer.text).includes('Regel genehmigt')))
    assert.ok(answered.some((answer) => String(answer.text).includes('Regel bereits entschieden')))
  })

  it('scopes Telegram alerts and callbacks strictly to ownerId to prevent cross-tenant leaks', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const ownerA = await store.createUser({ email: 'a@tg.com', name: 'A', passwordHash: 'a:b' })
    const ownerB = await store.createUser({ email: 'b@tg.com', name: 'B', passwordHash: 'a:b' })
    const sent: string[] = []

    const telegramConfig = {
      botToken: '12345:test-token',
      chatId: '987654321',
      webhookSecret: 'tg-secret',
      ownerId: ownerA.id,
      fetchImpl: async (url: string | URL | Request) => {
        if (String(url).includes('/sendMessage')) sent.push('sent')
        return new Response(JSON.stringify({ ok: true }), { status: 200 })
      },
    }
    const notify = createTelegramNotifier(telegramConfig)
    const app = createApp({ store, masterKey, telegram: telegramConfig, notifyDrift: notify })

    const epBId = 'ep-tg-b'
    const epB = await store.createEndpoint({
      id: epBId,
      ownerId: ownerB.id,
      name: 'B EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/b',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
        masterKey,
        { scope: 'endpoint', id: epBId, ownerId: ownerB.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const ruleB = await store.createHealingRule({
      endpointId: epB.id,
      ownerId: ownerB.id,
      schemaFingerprint: 'fp_b',
      jsonataExpression: '{}',
      explanation: 'b',
      sampleDiffMasked: [],
      status: 'proposed',
    })

    await notify({
      ownerId: ownerB.id,
      endpointName: 'B EP',
      provider: 'custom',
      rule: ruleB,
      driftErrors: [],
    })
    assert.equal(sent.length, 0)

    const cbRes = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-telegram-bot-api-secret-token': 'tg-secret',
      },
      body: JSON.stringify({
        callback_query: {
          id: 'cq_b',
          data: `approve:${ruleB.id}`,
          message: { chat: { id: 987654321 } },
        },
      }),
    })
    assert.equal(cbRes.status, 200)
    assert.equal(((await cbRes.json()) as { status: string }).status, 'not_found')
    assert.equal((await store.findHealingRuleById(ruleB.id))?.status, 'proposed')
  })
})
