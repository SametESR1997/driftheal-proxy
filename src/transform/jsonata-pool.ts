import { Worker } from 'node:worker_threads'

export type JsonataWorkerResult =
  | { ok: true; value: unknown }
  | { ok: false; reason: 'timeout' | 'empty_result' | 'output_too_large' | 'evaluation_failed' }

export interface JsonataPoolJob {
  expression: string
  payload: unknown
  maxOutputBytes: number
  timeoutMs: number
}

export interface JsonataWorkerReply {
  ready?: boolean
  id?: number
  ok?: boolean
  value?: unknown
  error?: string
}

export interface JsonataWorkerRequest extends JsonataPoolJob {
  id: number
}

export interface JsonataPoolWorker {
  on(event: 'message', listener: (message: JsonataWorkerReply) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  on(event: 'exit', listener: (code: number) => void): unknown
  postMessage(message: JsonataWorkerRequest): void
  terminate(): Promise<number>
  ref(): void
  unref(): void
}

interface PoolSlot {
  worker: JsonataPoolWorker | null
  generation: number
  ready: boolean
  current: QueuedJob | null
  bootTimer: NodeJS.Timeout | null
}

export interface JsonataWorkerPoolOptions {
  size: number
  maxQueuedJobs?: number
  memoryMb?: number
  bootTimeoutMs?: number
  workerFactory?: (memoryMb: number) => JsonataPoolWorker
}

type JsonataPoolResult =
  | JsonataWorkerResult
  | { ok: false; reason: 'pool_saturated' | 'pool_closed' }

interface QueuedJob extends JsonataPoolJob {
  id: number
  resolve: (result: JsonataPoolResult) => void
  timer: NodeJS.Timeout | null
}

const DEFAULT_MAX_QUEUED_JOBS = 32
const DEFAULT_BOOT_TIMEOUT_MS = 5_000
const WORKER_URL = new URL('./jsonata-worker.mjs', import.meta.url)

export class JsonataWorkerPool {
  private readonly slots: PoolSlot[]
  private readonly queue: QueuedJob[] = []
  private readonly maxQueuedJobs: number
  private readonly memoryMb: number
  private readonly bootTimeoutMs: number
  private readonly workerFactory: (memoryMb: number) => JsonataPoolWorker
  private nextId = 1
  private closed = false

  constructor(options: JsonataWorkerPoolOptions) {
    if (!Number.isInteger(options.size) || options.size < 1 || options.size > 4) {
      throw new RangeError('JSONata worker pool size must be between 1 and 4')
    }
    this.maxQueuedJobs = options.maxQueuedJobs ?? DEFAULT_MAX_QUEUED_JOBS
    if (!Number.isInteger(this.maxQueuedJobs) || this.maxQueuedJobs < 0) {
      throw new RangeError('JSONata worker queue limit must be a non-negative integer')
    }
    this.memoryMb = options.memoryMb ?? 32
    this.bootTimeoutMs = options.bootTimeoutMs ?? DEFAULT_BOOT_TIMEOUT_MS
    this.workerFactory =
      options.workerFactory ??
      ((memoryMb) =>
        new Worker(WORKER_URL, {
          resourceLimits: {
            maxOldGenerationSizeMb: memoryMb,
            maxYoungGenerationSizeMb: 8,
          },
        }))

    this.slots = Array.from({ length: options.size }, () => ({
      worker: null,
      generation: 0,
      ready: false,
      current: null,
      bootTimer: null,
    }))
    for (const slot of this.slots) this.spawn(slot)
  }

  run(job: JsonataPoolJob): Promise<JsonataPoolResult> {
    if (this.closed) return Promise.resolve({ ok: false, reason: 'pool_closed' })
    if (this.queue.length >= this.maxQueuedJobs) {
      return Promise.resolve({ ok: false, reason: 'pool_saturated' })
    }

    return new Promise((resolve) => {
      this.queue.push({ ...job, id: this.nextId++, resolve, timer: null })
      this.dispatch()
    })
  }

  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true

    for (const job of this.queue.splice(0)) {
      job.resolve({ ok: false, reason: 'evaluation_failed' })
    }

    const terminations: Promise<number>[] = []
    for (const slot of this.slots) {
      if (slot.bootTimer) clearTimeout(slot.bootTimer)
      slot.bootTimer = null
      slot.generation += 1
      slot.ready = false
      if (slot.current) {
        if (slot.current.timer) clearTimeout(slot.current.timer)
        slot.current.resolve({ ok: false, reason: 'pool_closed' })
        slot.current = null
      }
      if (slot.worker) {
        terminations.push(slot.worker.terminate())
        slot.worker = null
      }
    }
    await Promise.allSettled(terminations)
  }

  private spawn(slot: PoolSlot): void {
    if (this.closed) return
    const generation = slot.generation + 1
    slot.generation = generation
    slot.ready = false
    slot.worker = this.workerFactory(this.memoryMb)

    slot.bootTimer = setTimeout(() => {
      this.replace(slot, generation, { ok: false, reason: 'evaluation_failed' })
    }, this.bootTimeoutMs)
    slot.bootTimer.unref()

    slot.worker.on('message', (message) => {
      if (slot.generation !== generation || !slot.worker) return
      if (message.ready) {
        if (slot.bootTimer) clearTimeout(slot.bootTimer)
        slot.bootTimer = null
        slot.ready = true
        this.dispatch()
        if (!slot.current) slot.worker.unref()
        return
      }
      const job = slot.current
      if (!job || message.id !== job.id) return
      if (job.timer) clearTimeout(job.timer)
      job.timer = null
      slot.current = null
      if (message.ok) {
        job.resolve({ ok: true, value: message.value })
      } else if (message.error === 'empty_result' || message.error === 'output_too_large') {
        job.resolve({ ok: false, reason: message.error })
      } else {
        job.resolve({ ok: false, reason: 'evaluation_failed' })
      }
      slot.worker.unref()
      this.dispatch()
    })

    slot.worker.on('error', () => {
      this.replace(slot, generation, { ok: false, reason: 'evaluation_failed' })
    })
    slot.worker.on('exit', () => {
      if (slot.generation !== generation) return
      this.replace(slot, generation, { ok: false, reason: 'evaluation_failed' })
    })
  }

  private replace(slot: PoolSlot, generation: number, failure: JsonataWorkerResult): void {
    if (slot.generation !== generation || this.closed) return
    if (slot.bootTimer) clearTimeout(slot.bootTimer)
    slot.bootTimer = null
    if (slot.current) {
      if (slot.current.timer) clearTimeout(slot.current.timer)
      slot.current.resolve(failure)
      slot.current = null
    }

    const worker = slot.worker
    slot.worker = null
    slot.ready = false
    slot.generation += 1
    if (!worker) {
      this.spawn(slot)
      return
    }
    void worker.terminate().catch(() => undefined).finally(() => this.spawn(slot))
  }

  private dispatch(): void {
    if (this.closed || this.queue.length === 0) return
    for (const slot of this.slots) {
      if (!slot.ready || slot.current || !slot.worker || this.queue.length === 0) continue
      const job = this.queue.shift()!
      slot.current = job
      slot.worker.ref()
      job.timer = setTimeout(() => {
        this.replace(slot, slot.generation, { ok: false, reason: 'timeout' })
      }, job.timeoutMs)
      job.timer.unref()
      try {
        slot.worker.postMessage({
          id: job.id,
          expression: job.expression,
          payload: job.payload,
          maxOutputBytes: job.maxOutputBytes,
          timeoutMs: job.timeoutMs,
        })
      } catch {
        this.replace(slot, slot.generation, { ok: false, reason: 'evaluation_failed' })
      }
    }
  }
}

export function getConfiguredJsonataWorkerPoolSize(raw = process.env.JSONATA_WORKER_POOL_SIZE): number {
  if (raw === undefined || raw.trim() === '') return 2
  const size = Number(raw)
  return Number.isInteger(size) && size >= 1 && size <= 4 ? size : 2
}
