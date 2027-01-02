import type { ErrorObject, ValidateFunction } from 'ajv'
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

export const MAX_SCHEMA_BYTES = 64 * 1024
export const MAX_SCHEMA_DEPTH = 32
export const MAX_SCHEMA_REFS = 32
export const MAX_DRIFT_ERRORS = 50
export const MAX_DIAGNOSTIC_PAYLOAD_NODES = 1000
const MAX_SCHEMA_CACHE_SIZE = 200
interface CompiledSchemaPair {
  fast: ValidateFunction
  detailed: ValidateFunction
}
const compiledSchemaCache = new Map<string, CompiledSchemaPair>()

const SCHEMA_MAP_KEYWORDS = ['properties', '$defs', 'definitions', 'dependentSchemas'] as const
const SCHEMA_SINGLE_KEYWORDS = [
  'additionalProperties',
  'unevaluatedProperties',
  'propertyNames',
  'items',
  'contains',
  'unevaluatedItems',
  'additionalItems',
  'not',
  'if',
  'then',
  'else',
  'contentSchema',
] as const
const SCHEMA_ARRAY_KEYWORDS = ['allOf', 'anyOf', 'oneOf', 'prefixItems'] as const

function containsUnsafeRegexKeyword(schema: unknown, seen = new WeakSet<object>()): boolean {
  if (!schema || typeof schema !== 'object' || Array.isArray(schema) || seen.has(schema)) return false
  seen.add(schema)
  const record = schema as Record<string, unknown>
  if ('pattern' in record || 'patternProperties' in record) return true

  for (const keyword of SCHEMA_MAP_KEYWORDS) {
    const children = record[keyword]
    if (children && typeof children === 'object' && !Array.isArray(children)) {
      if (Object.values(children).some((child) => containsUnsafeRegexKeyword(child, seen))) return true
    }
  }
  for (const keyword of SCHEMA_SINGLE_KEYWORDS) {
    if (containsUnsafeRegexKeyword(record[keyword], seen)) return true
  }
  for (const keyword of SCHEMA_ARRAY_KEYWORDS) {
    const children = record[keyword]
    if (Array.isArray(children) && children.some((child) => containsUnsafeRegexKeyword(child, seen))) return true
  }
  const dependencies = record.dependencies
  if (dependencies && typeof dependencies === 'object' && !Array.isArray(dependencies)) {
    if (Object.values(dependencies).some((child) => containsUnsafeRegexKeyword(child, seen))) return true
  }
  return false
}

function exceedsMaxDepth(value: unknown, maxDepth: number, depth = 0, seen = new WeakSet<object>()): boolean {
  if (!value || typeof value !== 'object') return false
  if (depth > maxDepth) return true
  if (seen.has(value)) return true
  seen.add(value)
  try {
    if (Array.isArray(value)) {
      return value.some((item) => exceedsMaxDepth(item, maxDepth, depth + 1, seen))
    }
    return Object.values(value as Record<string, unknown>).some((child) =>
      exceedsMaxDepth(child, maxDepth, depth + 1, seen),
    )
  } finally {
    seen.delete(value)
  }
}

function countSchemaRefs(value: unknown, maxRefs: number, seen = new WeakSet<object>()): number {
  if (!value || typeof value !== 'object' || seen.has(value)) return 0
  seen.add(value)
  try {
    if (Array.isArray(value)) {
      let total = 0
      for (const item of value) {
        total += countSchemaRefs(item, maxRefs - total, seen)
        if (total > maxRefs) return total
      }
      return total
    }
    const record = value as Record<string, unknown>
    let total = Object.hasOwn(record, '$ref') ? 1 : 0
    if (total > maxRefs) return total
    for (const child of Object.values(record)) {
      total += countSchemaRefs(child, maxRefs - total, seen)
      if (total > maxRefs) return total
    }
    return total
  } finally {
    seen.delete(value)
  }
}

export type SchemaValidationErrorCode =
  | 'invalid_golden_schema'
  | 'schema_too_large'
  | 'schema_too_deep'
  | 'schema_too_many_refs'
  | 'schema_regex_keywords_not_supported'

function canonicalJson(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (seen.has(value)) {
    throw new Error('invalid_golden_schema')
  }
  seen.add(value)
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJson(item, seen)).join(',')}]`
    }
    const obj = value as Record<string, unknown>
    const entries = Object.keys(obj)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key], seen)}`)
    return `{${entries.join(',')}}`
  } finally {
    seen.delete(value)
  }
}

export function validateJsonSchemaInput(
  schema: unknown,
): { ok: true; key: string } | { ok: false; reason: SchemaValidationErrorCode } {
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) {
    return { ok: false, reason: 'invalid_golden_schema' }
  }
  if (exceedsMaxDepth(schema, MAX_SCHEMA_DEPTH)) {
    return { ok: false, reason: 'schema_too_deep' }
  }
  let serialized: string
  try {
    serialized = canonicalJson(schema)
  } catch {
    return { ok: false, reason: 'invalid_golden_schema' }
  }
  if (Buffer.byteLength(serialized, 'utf8') > MAX_SCHEMA_BYTES) {
    return { ok: false, reason: 'schema_too_large' }
  }
  if (countSchemaRefs(schema, MAX_SCHEMA_REFS) > MAX_SCHEMA_REFS) {
    return { ok: false, reason: 'schema_too_many_refs' }
  }
  if (containsUnsafeRegexKeyword(schema)) {
    return { ok: false, reason: 'schema_regex_keywords_not_supported' }
  }
  return { ok: true, key: createHash('sha256').update(serialized).digest('hex') }
}

function getCompiledValidator(schema: JsonSchema): CompiledSchemaPair {
  const checked = validateJsonSchemaInput(schema)
  if (!checked.ok) {
    throw new Error(checked.reason)
  }
  const key = checked.key
  const cached = compiledSchemaCache.get(key)
  if (cached) {
    // Refresh LRU order.
    compiledSchemaCache.delete(key)
    compiledSchemaCache.set(key, cached)
    return cached
  }
  // Use fresh Ajv instances per cache miss so DB-deserialized objects never leak memory
  // and repeated schemas declaring the same $id never collide.
  const fastCompiler = new Ajv2020({
    allErrors: false,
    strict: false,
    validateFormats: false,
  })
  const detailedCompiler = new Ajv2020({
    allErrors: true,
    strict: false,
    validateFormats: false,
  })
  const pair: CompiledSchemaPair = {
    fast: fastCompiler.compile(schema),
    detailed: detailedCompiler.compile(schema),
  }
  if (compiledSchemaCache.size >= MAX_SCHEMA_CACHE_SIZE) {
    const oldestKey = compiledSchemaCache.keys().next().value
    if (oldestKey !== undefined) {
      compiledSchemaCache.delete(oldestKey)
    }
  }
  compiledSchemaCache.set(key, pair)
  return pair
}

function exceedsNodeBudget(value: unknown, maxNodes: number): boolean {
  let visited = 0
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const current = stack.pop()
    visited += 1
    if (visited > maxNodes) return true
    if (!current || typeof current !== 'object') continue
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item)
    } else {
      for (const child of Object.values(current as Record<string, unknown>)) stack.push(child)
    }
  }
  return false
}

export function __getCompiledSchemaCacheSizeForTest(): number {
  return compiledSchemaCache.size
}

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

function stableSchemaValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stableSchemaValue)
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, child]) => [key, stableSchemaValue(child)]),
    )
  }
  return value
}

export function schemaFingerprint(payload: unknown, goldenSchema?: JsonSchema | null): string {
  const payloadShape = shapeOf(payload)
  const fingerprintInput = goldenSchema
    ? { schema: stableSchemaValue(goldenSchema), payloadShape }
    : payloadShape
  return createHash('sha256').update(JSON.stringify(fingerprintInput)).digest('hex').slice(0, 24)
}

function mergeSchemas(schemas: JsonSchema[]): JsonSchema {
  if (schemas.length === 0) return { type: 'object' }
  if (schemas.length === 1) return schemas[0]
  // A depth-truncated schema is unconstrained. Keep it as `{}` instead of
  // turning its missing `type` into the invalid JSON Schema type "undefined".
  if (schemas.some((schema) => Object.keys(schema).length === 0)) return {}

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

export function validateGoldenSchema(
  schema: unknown,
): { ok: true; schema: JsonSchema } | { ok: false; reason: SchemaValidationErrorCode } {
  const checked = validateJsonSchemaInput(schema)
  if (!checked.ok) return checked
  try {
    getCompiledValidator(schema as JsonSchema)
    return { ok: true, schema: schema as JsonSchema }
  } catch (err) {
    const code = err instanceof Error ? err.message : ''
    if (
      code === 'schema_too_large' ||
      code === 'schema_too_deep' ||
      code === 'schema_too_many_refs' ||
      code === 'schema_regex_keywords_not_supported'
    ) {
      return { ok: false, reason: code }
    }
    return { ok: false, reason: 'invalid_golden_schema' }
  }
}

export function isValidJsonSchema(schema: unknown): schema is JsonSchema {
  return validateGoldenSchema(schema).ok
}

function escapeJsonPointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1')
}

function mapAjvErrors(errors: ErrorObject[] | null | undefined): DriftFieldChange[] {
  if (!errors || errors.length === 0) return []
  const slice = errors.slice(0, MAX_DRIFT_ERRORS)
  const mapped: DriftFieldChange[] = slice.map((err) => {
    const basePath = err.instancePath || '/'
    if (err.keyword === 'required') {
      const missingProp = escapeJsonPointer(String((err.params as { missingProperty?: string }).missingProperty ?? ''))
      return {
        path: basePath === '/' ? `/${missingProp}` : `${basePath}/${missingProp}`,
        kind: 'missing_required',
        expected: 'present',
        actual: 'missing',
      }
    }
    if (err.keyword === 'additionalProperties') {
      const extraProp = escapeJsonPointer(String((err.params as { additionalProperty?: string }).additionalProperty ?? ''))
      return {
        path: basePath === '/' ? `/${extraProp}` : `${basePath}/${extraProp}`,
        kind: 'additional_property',
        expected: 'not_allowed',
        actual: 'present',
      }
    }
    if (err.keyword === 'type') {
      const expectedType = (err.params as { type?: string | string[] }).type
      return {
        path: basePath,
        kind: 'type_mismatch',
        expected: Array.isArray(expectedType)
          ? expectedType.join('|')
          : String(expectedType ?? 'unknown'),
      }
    }
    return {
      path: basePath,
      kind: 'schema_error',
      expected: err.keyword,
    }
  })
  const remaining = errors.length - slice.length
  if (remaining > 0) {
    mapped.push({
      path: '/',
      kind: 'schema_error',
      expected: `${remaining} more`,
    })
  }
  return mapped
}

export function validateAgainstGoldenSchema(
  schema: JsonSchema,
  payload: unknown,
): ValidationOutcome {
  const fingerprint = schemaFingerprint(payload, schema)
  const validators = getCompiledValidator(schema)
  // Run fast-fail validation first so valid payloads and huge invalid payloads
  // never incur unbounded Ajv allErrors allocation/CPU cost.
  if (validators.fast(payload)) {
    return { valid: true, fingerprint, errors: [] }
  }
  if (exceedsNodeBudget(payload, MAX_DIAGNOSTIC_PAYLOAD_NODES)) {
    const first = mapAjvErrors(validators.fast.errors)
    return {
      valid: false,
      fingerprint,
      errors: [
        ...first,
        { path: '/', kind: 'schema_error', expected: 'bounded_validation' },
      ],
    }
  }
  validators.detailed(payload)
  return {
    valid: false,
    fingerprint,
    errors: mapAjvErrors(validators.detailed.errors),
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
  const missing = required.filter((k) => !Object.hasOwn(incoming, k))
  const extra = incomingKeys.filter((k) => !Object.hasOwn(properties, k))

  if (missing.length === 0 && extra.length === 0) return null

  const mapping: Record<string, string> = {}
  const notes: string[] = []
  const usedExtras = new Set<string>()

  for (const key of expectedKeys) {
    if (Object.hasOwn(incoming, key)) {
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
  const omitted = extra.filter((key) => !usedExtras.has(key))
  const omissionNote = omitted.length > 0 ? ` Fields dropped by this rule: ${omitted.join(', ')}.` : ''
  return {
    expression: `{ ${body} }`,
    explanation: `Suggested field rename mapping (${notes.join(', ')}).${omissionNote} Verify and approve before enabling.`,
  }
}

function safeFieldRef(key: string): string {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key) ? key : `\`${key.replace(/`/g, '')}\``
}

export interface AutoHealEvaluation {
  eligible: boolean
  expression?: string
  explanation?: string
  reason: string
  checks: string[]
}

function schemaAllowsValueType(propSchema: JsonSchema | undefined, value: unknown): boolean {
  if (!propSchema || !propSchema.type) return true
  const allowed = Array.isArray(propSchema.type)
    ? propSchema.type.map(String)
    : [String(propSchema.type)]
  const actual = jsonTypeOf(value)
  if (allowed.includes(actual)) return true
  if (actual === 'integer' && allowed.includes('number')) return true
  return false
}

export function evaluateDeterministicAutoHeal(
  schema: JsonSchema,
  payload: unknown,
): AutoHealEvaluation {
  const checks: string[] = []
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { eligible: false, reason: 'payload_not_object', checks }
  }
  const properties = schema.properties as Record<string, JsonSchema> | undefined
  if (!properties || Object.keys(properties).length === 0) {
    return { eligible: false, reason: 'schema_has_no_properties', checks }
  }
  const incoming = payload as Record<string, unknown>
  const expectedKeys = Object.keys(properties)
  const incomingKeys = Object.keys(incoming)
  const required = (schema.required as string[] | undefined) ?? []
  const extra = incomingKeys.filter((k) => !Object.hasOwn(properties, k))
  const missingExpected = expectedKeys.filter((k) => !Object.hasOwn(incoming, k))

  if (extra.length === 0 && missingExpected.length === 0) {
    return { eligible: false, reason: 'not_a_field_rename', checks }
  }

  // Group normalized keys to reject ambiguous or colliding field mappings immediately.
  const normalize = (key: string) => key.toLowerCase().replace(/[^a-z0-9]/g, '')
  const extraByNorm = new Map<string, string[]>()
  for (const key of extra) {
    const norm = normalize(key)
    const bucket = extraByNorm.get(norm) ?? []
    bucket.push(key)
    extraByNorm.set(norm, bucket)
  }
  const expectedByNorm = new Map<string, string[]>()
  for (const key of missingExpected) {
    const norm = normalize(key)
    const bucket = expectedByNorm.get(norm) ?? []
    bucket.push(key)
    expectedByNorm.set(norm, bucket)
  }

  const mapping: Record<string, string> = {}
  const renames: string[] = []
  const matchedExtras = new Set<string>()

  for (const expectedKey of expectedKeys) {
    if (Object.hasOwn(incoming, expectedKey)) {
      if (!schemaAllowsValueType(properties[expectedKey], incoming[expectedKey])) {
        return {
          eligible: false,
          reason: `type_mismatch:${expectedKey}`,
          checks,
        }
      }
      mapping[expectedKey] = safeFieldRef(expectedKey)
      continue
    }

    const norm = normalize(expectedKey)
    const expectedMatches = expectedByNorm.get(norm) ?? []
    const extraMatches = extraByNorm.get(norm) ?? []

    if (expectedMatches.length > 1 || extraMatches.length > 1) {
      return { eligible: false, reason: `ambiguous_mapping:${expectedKey}`, checks }
    }
    if (extraMatches.length === 0) {
      if (required.includes(expectedKey)) {
        return { eligible: false, reason: `missing_required_unmapped:${expectedKey}`, checks }
      }
      continue
    }

    const sourceKey = extraMatches[0]
    if (matchedExtras.has(sourceKey)) {
      return { eligible: false, reason: `mapping_collision:${sourceKey}`, checks }
    }
    if (!schemaAllowsValueType(properties[expectedKey], incoming[sourceKey])) {
      return {
        eligible: false,
        reason: `type_mismatch:${sourceKey}->${expectedKey}`,
        checks,
      }
    }
    matchedExtras.add(sourceKey)
    mapping[expectedKey] = safeFieldRef(sourceKey)
    renames.push(`${sourceKey} -> ${expectedKey}`)
  }

  if (renames.length === 0) {
    return { eligible: false, reason: 'no_safe_rename_found', checks }
  }

  // Never silently drop unmapped incoming fields during automatic healing.
  const unmappedExtras = extra.filter((k) => !matchedExtras.has(k))
  if (unmappedExtras.length > 0) {
    return {
      eligible: false,
      reason: `unmapped_extra_fields:${unmappedExtras.join(',')}`,
      checks,
    }
  }

  checks.push('unambiguous_1to1_rename')
  checks.push('no_mapping_collisions')
  checks.push('types_compatible')
  checks.push('no_fields_dropped')
  checks.push('no_values_invented')

  const body = Object.entries(mapping)
    .map(([target, source]) => `${JSON.stringify(target)}: ${source}`)
    .join(', ')
  return {
    eligible: true,
    expression: `{ ${body} }`,
    explanation: `Auto-healed deterministic field rename (${renames.join(', ')}).`,
    reason: 'deterministic_rename_verified',
    checks,
  }
}
