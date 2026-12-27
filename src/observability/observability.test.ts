import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from '../app.ts'
import { generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import { createLogger, sanitizeErrorCode } from './logger.ts'
import { MetricsRegistry } from './metrics.ts'

describe('structured logging and metrics', () => {
  it('emits valid JSON logs and redacts sensitive fields and free text', () => {
    const lines: string[] = []
    const logger = createLogger({ minLevel: 'DEBUG', json: true, sink: (l) => lines.push(l) })
    logger.info({
      component: 'webhook',
      operation: 'ingest',
      requestId: 'req-1',
      eventId: 'evt-1',
      outcome: 'accepted',
      durationMs: 12.4,
      message: 'Received from alice@example.com with Bearer supersecret12345',
      meta: {
        provider: 'stripe',
        password: 'plain-password',
        rawBody: '{"card":"4111"}',
        apiKey: 'sk_live_secret',
        databaseUrl: 'postgresql://u:p@host/db',
      },
    })
    assert.equal(lines.length, 1)
    const parsed = JSON.parse(lines[0]) as Record<string, unknown>
    assert.equal(parsed.level, 'INFO')
    assert.equal(parsed.component, 'webhook')
    assert.equal(parsed.durationMs, 12)
    assert.ok(!lines[0].includes('alice@example.com'))
    assert.ok(!lines[0].includes('supersecret12345'))
    assert.ok(!lines[0].includes('plain-password'))
    assert.ok(!lines[0].includes('sk_live_secret'))
    assert.ok(!lines[0].includes('u:p@host'))
    assert.equal(sanitizeErrorCode(Object.assign(new Error('secret leak'), { code: 'ECONNRESET' })), 'ECONNRESET')
  })

  it('tracks bounded-cardinality counters, histograms, and queue depth in Prometheus format', () => {
    const registry = new MetricsRegistry()
    registry.incCounter('driftheal_webhooks_received_total', {
      provider: 'stripe',
      outcome: 'accepted',
      user_id: 'must-be-dropped',
      email: 'alice@example.com',
    })
    registry.observeDuration('driftheal_delivery_duration_ms', 42)
    registry.setQueueDepth(3)
    registry.setDeadLetterDepth(2)

    const output = registry.formatPrometheus()
    assert.ok(output.includes('driftheal_queue_depth 3'))
    assert.ok(output.includes('driftheal_dlq_depth 2'))
    assert.ok(output.includes('driftheal_webhooks_received_total{outcome="accepted",provider="stripe"} 1'))
    assert.ok(!output.includes('must-be-dropped'))
    assert.ok(!output.includes('alice@example.com'))
    assert.ok(output.includes('driftheal_delivery_duration_ms_count 1'))
    assert.ok(output.includes('driftheal_delivery_duration_ms_sum 42.00'))
  })

  it('serves /health, /ready, and token-protected /metrics safely', async () => {
    const metrics = new MetricsRegistry()
    const appNoToken = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      metrics,
      checkReady: async () => false,
    })

    const health = await appNoToken.request('/health')
    assert.equal(health.status, 200)
    assert.deepEqual(await health.json(), { status: 'ok', version: '0.5.2' })

    const notReady = await appNoToken.request('/ready')
    assert.equal(notReady.status, 503)

    const disabledMetrics = await appNoToken.request('/metrics')
    assert.equal(disabledMetrics.status, 404)

    const appWithToken = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      metrics,
      metricsToken: 'metrics-secret-token',
      checkReady: async () => true,
    })
    assert.equal((await appWithToken.request('/ready')).status, 200)
    assert.equal((await appWithToken.request('/metrics')).status, 401)
    assert.equal(
      (await appWithToken.request('/metrics', { headers: { authorization: 'Bearer wrong' } })).status,
      401,
    )
    const okMetrics = await appWithToken.request('/metrics', {
      headers: { authorization: 'Bearer metrics-secret-token' },
    })
    assert.equal(okMetrics.status, 200)
    const body = await okMetrics.text()
    assert.ok(body.includes('driftheal_queue_depth'))
  })
})
