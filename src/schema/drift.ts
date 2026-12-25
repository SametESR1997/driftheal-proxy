import type { ErrorObject } from 'ajv'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { createHash } from 'node:crypto'

export type JsonSchema = Record<string, unknown>

export interface DriftFieldChange {
  path: string
  kind: 'missing_required' | 'type_mismatch' | 'additional_property' | 'schema_error'
  expected?: string
  actual?: string
}

export interface ValidationOutcome {
  valid: boolean
  fingerprint: string
  errors: DriftFieldChange[]
}

const ajv = new Ajv2020({
  allErrors: true,
  strict: false,
  validateFormats: false,
})

const MAX_INFER_DEPTH = 10

function jsonTypeOf(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number'
  return typeof value
}

function shapeOf(value: unknown, depth = 0): unknown {
  if (depth > MAX_INFER_DEPTH) return 'truncated'
  const type = jsonTypeOf(value)
  if (type === 'array') {
    const items = value as unknown[]
    if (items.length === 0) return { type: 'array', items: 'unknown' }
    const shapes = Array.from(new Set(items.map((item) => JSON.stringify(shapeOf(item, depth + 1)))))
      .sort()
      .map((entry) => JSON.parse(entry) as unknown)
    return { type: 'array', items: shapes.length === 1 ? shapes[0] : shapes }
  }
  if (type === 'object') {
    const obj = value as Record<string, unknown>
    const properties: Record<string, unknown> = {}
    for (const key of Object.keys(obj).sort()) {
      properties[key] = shapeOf(obj[key], depth + 1)
    }
    return { type: 'object', properties }
  }
  return type === 'integer' ? 'number' : type
}

export function schemaFingerprint(payload: unknown): string {
  return createHash('sha256').update(JSON.stringify(shapeOf(payload))).digest('hex').slice(0, 24)
}

function mergeSchemas(schemas: JsonSchema[]): JsonSchema {
  if (schemas.length === 0) return { type: 'object' }
  if (schemas.length === 1) return schemas[0]

  const allObjects = schemas.every((s) => s.type === 'object')
  if (allObjects) {
    const allKeys = new Set<string>()
    for (const schema of schemas) {
      const props = (schema.properties as Record<string, JsonSchema> | undefined) ?? {}
      for (const key of Object.keys(props)) allKeys.add(key)
    }
    const properties: Record<string, JsonSchema> = {}
    const required: string[] = []
    for (const key of Array.from(allKeys).sort()) {
      const present = schemas
        .map((s) => (s.properties as Record<string, JsonSchema> | undefined)?.[key])
        .filter((s): s is JsonSchema => Boolean(s))
      properties[key] = mergeSchemas(present)
      if (present.length === schemas.length) {
        required.push(key)
      }
    }
    const merged: JsonSchema = {
      type: 'object',
      additionalProperties: false,
      properties,
    }
    if (required.length > 0) merged.required = required
    return merged
  }

  const allArrays = schemas.every((s) => s.type === 'array')
  if (allArrays) {
    const itemSchemas = schemas
      .map((s) => s.items as JsonSchema | undefined)
      .filter((s): s is JsonSchema => Boolean(s))
    return itemSchemas.length > 0
      ? { type: 'array', items: mergeSchemas(itemSchemas) }
      : { type: 'array' }
  }

  const types = Array.from(
    new Set(
      schemas.flatMap((s) => (Array.isArray(s.type) ? (s.type as string[]) : [String(s.type)])),
    ),
  ).sort()
  if (types.includes('number') && types.includes('integer')) {
    return { type: types.filter((t) => t !== 'integer') }
  }
  return types.length === 1 ? { type: types[0] } : { type: types }
}

function inferNodeSchema(value: unknown, depth = 0): JsonSchema {
  if (depth > MAX_INFER_DEPTH) return {}
  const type = jsonTypeOf(value)
  if (type === 'object') {
    const obj = value as Record<string, unknown>
    const properties: Record<string, JsonSchema> = {}
    const keys = Object.keys(obj).sort()
    for (const key of keys) {
      properties[key] = inferNodeSchema(obj[key], depth + 1)
    }
    const schema: JsonSchema = {
      type: 'object',
      additionalProperties: false,
      properties,
    }
    if (keys.length > 0) schema.required = keys
    return schema
  }
  if (type === 'array') {
    const items = value as unknown[]
    if (items.length === 0) return { type: 'array' }
    return {
      type: 'array',
      items: mergeSchemas(items.map((item) => inferNodeSchema(item, depth + 1))),
    }
  }
  return { type: type === 'integer' ? 'number' : type }
}

export function inferGoldenSchema(samples: unknown[]): JsonSchema {
  if (samples.length === 0) {
    throw new Error('At least one sample payload is required')
  }
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    ...mergeSchemas(samples.map((sample) => inferNodeSchema(sample))),
  }
}

export function isValidJsonSchema(schema: unknown): schema is JsonSchema {
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) {
    return false
  }
  try {
    ajv.compile(schema as JsonSchema)
    return true
  } catch {
    return false
  }
}

function mapAjvErrors(errors: ErrorObject[] | null | undefined): DriftFieldChange[] {
  if (!errors || errors.length === 0) return []
  return errors.map((err) => {
    const basePath = err.instancePath || '/'
    if (err.keyword === 'required') {
      const missingProp = String((err.params as { missingProperty?: string }).missingProperty ?? '')
      return {
        path: basePath === '/' ? `/${missingProp}` : `${basePath}/${missingProp}`,
        kind: 'missing_required',
        expected: 'present',
        actual: 'missing',
      }
    }
    if (err.keyword === 'additionalProperties') {
      const extraProp = String((err.params as { additionalProperty?: string }).additionalProperty ?? '')
      return {
        path: basePath === '/' ? `/${extraProp}` : `${basePath}/${extraProp}`,
        kind: 'additional_property',
        expected: 'not_allowed',
        actual: 'present',
      }
    }
    if (err.keyword === 'type') {
      return {
        path: basePath,
        kind: 'type_mismatch',
        expected: String((err.params as { type?: string }).type ?? 'unknown'),
      }
    }
    return {
      path: basePath,
      kind: 'schema_error',
      expected: err.keyword,
    }
  })
}

export function validateAgainstGoldenSchema(
  schema: JsonSchema,
  payload: unknown,
): ValidationOutcome {
  const fingerprint = schemaFingerprint(payload)
  const validate = ajv.compile(schema)
  const valid = Boolean(validate(payload))
  return {
    valid,
    fingerprint,
    errors: valid ? [] : mapAjvErrors(validate.errors),
  }
}

export function suggestSimpleRenameRule(
  schema: JsonSchema,
  payload: unknown,
): { expression: string; explanation: string } | null {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return null
  }
  const properties = schema.properties as Record<string, JsonSchema> | undefined
  const required = (schema.required as string[] | undefined) ?? []
  if (!properties) return null

  const incoming = payload as Record<string, unknown>
  const expectedKeys = Object.keys(properties)
  const incomingKeys = Object.keys(incoming)
  const missing = required.filter((k) => !(k in incoming))
  const extra = incomingKeys.filter((k) => !(k in properties))

  if (missing.length === 0 && extra.length === 0) return null

  const mapping: Record<string, string> = {}
  const notes: string[] = []
  const usedExtras = new Set<string>()

  for (const key of expectedKeys) {
    if (key in incoming) {
      mapping[key] = safeFieldRef(key)
      continue
    }
    const normalizedExpected = key.toLowerCase().replace(/[^a-z0-9]/g, '')
    const match = extra.find(
      (candidate) =>
        !usedExtras.has(candidate) &&
        candidate.toLowerCase().replace(/[^a-z0-9]/g, '') === normalizedExpected,
    )
    if (match) {
      usedExtras.add(match)
      mapping[key] = safeFieldRef(match)
      notes.push(`${match} -> ${key}`)
    }
  }

  if (notes.length === 0) {
    return null
  }
  const body = Object.entries(mapping)
    .map(([target, source]) => `${JSON.stringify(target)}: ${source}`)
    .join(', ')
  return {
    expression: `{ ${body} }`,
    explanation: `Suggested field rename mapping (${notes.join(', ')}). Verify and approve before enabling.`,
  }
}

function safeFieldRef(key: string): string {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key) ? key : `\`${key.replace(/`/g, '')}\``
}
