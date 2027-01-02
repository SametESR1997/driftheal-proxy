import jsonata from 'jsonata'
import { validateAgainstGoldenSchema, type JsonSchema } from '../schema/drift.ts'
import { JsonataWorkerPool, getConfiguredJsonataWorkerPoolSize } from './jsonata-pool.ts'

export const MAX_JSONATA_EXPRESSION_LENGTH = 2048
export const MAX_JSONATA_INPUT_BYTES = 512 * 1024
export const DEFAULT_JSONATA_TIMEOUT_MS = 150
export const DEFAULT_JSONATA_MEMORY_MB = 32
const MAX_JSONATA_AST_NODES = 1024

const FORBIDDEN_FUNCTIONS = new Set([
  'eval',
  'function',
  'sift',
  'reduce',
  'map',
  'each',
  'single',
  'assert',
  'error',
])

function containsForbiddenAstReference(expression: string): boolean {
  let ast: unknown
  try {
    ast = jsonata(expression).ast()
  } catch {
    // Syntax errors are handled safely during worker evaluation.
    return false
  }
  const stack: unknown[] = [ast]
  let visited = 0
  while (stack.length > 0) {
    if (++visited > MAX_JSONATA_AST_NODES) return true
    const node = stack.pop()
    if (!node || typeof node !== 'object') continue
    if (Array.isArray(node)) {
      for (const item of node) stack.push(item)
      continue
    }
    const record = node as Record<string, unknown>
    if (
      record.type === 'variable' &&
      typeof record.value === 'string' &&
      FORBIDDEN_FUNCTIONS.has(record.value.toLowerCase())
    ) {
      return true
    }
    for (const value of Object.values(record)) {
      if (value && typeof value === 'object') stack.push(value)
    }
  }
  return false
}

let workerPool: JsonataWorkerPool | null = null

function getWorkerPool(): JsonataWorkerPool {
  workerPool ??= new JsonataWorkerPool({
    size: getConfiguredJsonataWorkerPoolSize(),
    memoryMb: DEFAULT_JSONATA_MEMORY_MB,
  })
  return workerPool
}

export async function closeJsonataWorkerPool(): Promise<void> {
  const pool = workerPool
  workerPool = null
  if (pool) await pool.close()
}

export type TransformResult =
  | { ok: true; value: unknown }
  | {
      ok: false
      reason:
        | 'expression_too_long'
        | 'forbidden_expression'
        | 'input_too_large'
        | 'pool_saturated'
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
  maxOutputBytes?: number
}

export async function runSafeJsonataTransform(
  options: SafeTransformOptions,
): Promise<TransformResult> {
  const { expression, payload, goldenSchema } = options
  const timeoutMs = options.timeoutMs ?? DEFAULT_JSONATA_TIMEOUT_MS
  const maxOutputBytes = options.maxOutputBytes ?? MAX_JSONATA_INPUT_BYTES

  if (!expression || expression.length > MAX_JSONATA_EXPRESSION_LENGTH) {
    return { ok: false, reason: 'expression_too_long' }
  }
  if (containsForbiddenAstReference(expression)) {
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

  const workerResult = await getWorkerPool().run({
    expression,
    payload,
    maxOutputBytes,
    timeoutMs,
  })

  if (!workerResult.ok) {
    switch (workerResult.reason) {
      case 'pool_closed':
        return { ok: false, reason: 'evaluation_failed' }
      case 'pool_saturated':
        return { ok: false, reason: 'pool_saturated' }
      default:
        return { ok: false, reason: workerResult.reason }
    }
  }

  const check = validateAgainstGoldenSchema(goldenSchema, workerResult.value)
  if (!check.valid) {
    return { ok: false, reason: 'schema_validation_failed', schemaErrors: check.errors }
  }
  return { ok: true, value: workerResult.value }
}
