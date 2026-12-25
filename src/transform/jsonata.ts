import { Worker } from 'node:worker_threads'
import { validateAgainstGoldenSchema, type JsonSchema } from '../schema/drift.ts'

export const MAX_JSONATA_EXPRESSION_LENGTH = 2048
export const MAX_JSONATA_INPUT_BYTES = 512 * 1024
export const DEFAULT_JSONATA_TIMEOUT_MS = 150
export const DEFAULT_JSONATA_MEMORY_MB = 32

const FORBIDDEN_TOKEN_RE = /\$(?:eval|function|sift|reduce|map|each|single|assert|error)\s*\(/i

const WORKER_URL = new URL('./jsonata-worker.mjs', import.meta.url)

export type TransformResult =
  | { ok: true; value: unknown }
  | {
      ok: false
      reason:
        | 'expression_too_long'
        | 'forbidden_expression'
        | 'input_too_large'
        | 'timeout'
        | 'empty_result'
        | 'output_too_large'
        | 'evaluation_failed'
        | 'schema_validation_failed'
      schemaErrors?: unknown[]
    }

export interface SafeTransformOptions {
  expression: string
  payload: unknown
  goldenSchema: JsonSchema
  timeoutMs?: number
  maxMemoryMb?: number
  maxOutputBytes?: number
}

export async function runSafeJsonataTransform(
  options: SafeTransformOptions,
): Promise<TransformResult> {
  const { expression, payload, goldenSchema } = options
  const timeoutMs = options.timeoutMs ?? DEFAULT_JSONATA_TIMEOUT_MS
  const maxMemoryMb = options.maxMemoryMb ?? DEFAULT_JSONATA_MEMORY_MB
  const maxOutputBytes = options.maxOutputBytes ?? MAX_JSONATA_INPUT_BYTES

  if (!expression || expression.length > MAX_JSONATA_EXPRESSION_LENGTH) {
    return { ok: false, reason: 'expression_too_long' }
  }
  if (FORBIDDEN_TOKEN_RE.test(expression)) {
    return { ok: false, reason: 'forbidden_expression' }
  }

  let inputBytes = 0
  try {
    inputBytes = Buffer.byteLength(JSON.stringify(payload), 'utf8')
  } catch {
    return { ok: false, reason: 'evaluation_failed' }
  }
  if (inputBytes > MAX_JSONATA_INPUT_BYTES) {
    return { ok: false, reason: 'input_too_large' }
  }

  // Isolate JSONata inside a memory-capped worker thread so runaway expressions can be terminated.
  const workerResult = await new Promise<
    { ok: true; value: unknown } | { ok: false; reason: 'timeout' | 'empty_result' | 'output_too_large' | 'evaluation_failed' }
  >((resolve) => {
    const worker = new Worker(WORKER_URL, {
      workerData: { expression, payload, maxOutputBytes },
      resourceLimits: {
        maxOldGenerationSizeMb: maxMemoryMb,
        maxYoungGenerationSizeMb: 8,
      },
    })

    let settled = false
    let evalTimer: NodeJS.Timeout | undefined
    const finish = (
      result:
        | { ok: true; value: unknown }
        | { ok: false; reason: 'timeout' | 'empty_result' | 'output_too_large' | 'evaluation_failed' },
    ) => {
      if (settled) return
      settled = true
      clearTimeout(bootTimer)
      if (evalTimer) clearTimeout(evalTimer)
      void worker.terminate()
      resolve(result)
    }

    // Separate thread boot cap from expression eval timeout so cold worker startup doesn't flake.
    const bootTimer = setTimeout(
      () => finish({ ok: false, reason: 'timeout' }),
      Math.max(timeoutMs + 2000, 2500),
    )
    worker.on('message', (msg: { ready?: boolean; ok?: boolean; value?: unknown; error?: string }) => {
      if (msg.ready) {
        clearTimeout(bootTimer)
        evalTimer = setTimeout(() => finish({ ok: false, reason: 'timeout' }), timeoutMs)
        return
      }
      if (msg.ok) {
        finish({ ok: true, value: msg.value })
      } else if (msg.error === 'empty_result' || msg.error === 'output_too_large') {
        finish({ ok: false, reason: msg.error })
      } else {
        finish({ ok: false, reason: 'evaluation_failed' })
      }
    })
    worker.once('error', () => finish({ ok: false, reason: 'evaluation_failed' }))
    worker.once('exit', (code) => {
      if (!settled && code !== 0) {
        finish({ ok: false, reason: 'evaluation_failed' })
      }
    })
  })

  if (!workerResult.ok) {
    return workerResult
  }

  const check = validateAgainstGoldenSchema(goldenSchema, workerResult.value)
  if (!check.valid) {
    return { ok: false, reason: 'schema_validation_failed', schemaErrors: check.errors }
  }
  return { ok: true, value: workerResult.value }
}
