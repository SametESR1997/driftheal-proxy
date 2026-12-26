import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { describe, it } from 'node:test'
import {
  JsonataWorkerPool,
  type JsonataPoolWorker,
  type JsonataWorkerRequest,
  getConfiguredJsonataWorkerPoolSize,
} from './jsonata-pool.ts'

class FakeWorker extends EventEmitter implements JsonataPoolWorker {
  request: JsonataWorkerRequest | null = null

  postMessage(message: JsonataWorkerRequest): void {
    this.request = message
  }

  async terminate(): Promise<number> {
    return 1
  }

  ref(): void {}

  unref(): void {}
}

function nextTurn(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve))
}

describe('JSONata worker pool', () => {
  it('bounds its queue and dispatches accepted jobs in order', async () => {
    const workers: FakeWorker[] = []
    const pool = new JsonataWorkerPool({
      size: 1,
      maxQueuedJobs: 1,
      workerFactory: () => {
        const worker = new FakeWorker()
        workers.push(worker)
        queueMicrotask(() => worker.emit('message', { ready: true }))
        return worker
      },
    })
    const worker = workers[0]
    assert.ok(worker)
    await nextTurn()

    const job = (expression: string) => ({
      expression,
      payload: {},
      maxOutputBytes: 1024,
      timeoutMs: 1_000,
    })
    const first = pool.run(job('first'))
    const second = pool.run(job('second'))
    const saturated = await pool.run(job('third'))

    assert.deepEqual(saturated, { ok: false, reason: 'pool_saturated' })
    assert.equal(worker.request?.expression, 'first')

    worker.emit('message', { id: worker.request?.id, ok: true, value: 'one' })
    assert.deepEqual(await first, { ok: true, value: 'one' })
    assert.equal(worker.request?.expression, 'second')

    worker.emit('message', { id: worker.request?.id, ok: true, value: 'two' })
    assert.deepEqual(await second, { ok: true, value: 'two' })
    await pool.close()
  })

  it('closes active jobs and rejects future work cleanly', async () => {
    const workers: FakeWorker[] = []
    const pool = new JsonataWorkerPool({
      size: 1,
      workerFactory: () => {
        const worker = new FakeWorker()
        workers.push(worker)
        queueMicrotask(() => worker.emit('message', { ready: true }))
        return worker
      },
    })
    const worker = workers[0]
    assert.ok(worker)
    await nextTurn()

    const active = pool.run({ expression: 'active', payload: {}, maxOutputBytes: 1024, timeoutMs: 1_000 })
    await pool.close()

    assert.deepEqual(await active, { ok: false, reason: 'pool_closed' })
    assert.deepEqual(
      await pool.run({ expression: 'closed', payload: {}, maxOutputBytes: 1024, timeoutMs: 1_000 }),
      { ok: false, reason: 'pool_closed' },
    )
  })

  it('uses a bounded configurable worker count', () => {
    assert.equal(getConfiguredJsonataWorkerPoolSize('1'), 1)
    assert.equal(getConfiguredJsonataWorkerPoolSize('4'), 4)
    assert.equal(getConfiguredJsonataWorkerPoolSize('5'), 2)
    assert.equal(getConfiguredJsonataWorkerPoolSize('invalid'), 2)
    assert.throws(() => new JsonataWorkerPool({ size: 0 }), RangeError)
  })
})
