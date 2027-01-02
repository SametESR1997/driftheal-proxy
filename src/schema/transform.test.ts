import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  __getCompiledSchemaCacheSizeForTest,
  MAX_DRIFT_ERRORS,
  MAX_SCHEMA_BYTES,
  MAX_SCHEMA_DEPTH,
  MAX_SCHEMA_REFS,
  inferGoldenSchema,
  isValidJsonSchema,
  suggestSimpleRenameRule,
  validateAgainstGoldenSchema,
  validateGoldenSchema,
} from '../schema/drift.ts'
import { runSafeJsonataTransform } from '../transform/jsonata.ts'

describe('schema drift & golden schema', () => {
  it('infers optional keys across samples and detects drift', () => {
    const schema = inferGoldenSchema([
      { id: '1', totalAmount: 10, note: 'hi' },
      { id: '2', totalAmount: 20 },
    ])

    const valid = validateAgainstGoldenSchema(schema, { id: '3', totalAmount: 30 })
    assert.equal(valid.valid, true)

    const drifted = validateAgainstGoldenSchema(schema, { id: '3', total_amount: 30 })
    assert.equal(drifted.valid, false)
    assert.ok(drifted.errors.some((e) => e.kind === 'missing_required' && e.path === '/totalAmount'))
    assert.ok(drifted.errors.some((e) => e.kind === 'additional_property' && e.path === '/total_amount'))

    const suggestion = suggestSimpleRenameRule(schema, { id: '3', total_amount: 30 })
    assert.ok(suggestion)
    assert.ok(suggestion.expression.includes('total_amount'))
  })

  it('rejects regex keywords without rejecting properties that happen to be named pattern', () => {
    assert.equal(isValidJsonSchema({ type: 'string', pattern: '^(a+)+$' }), false)
    assert.equal(isValidJsonSchema({
      type: 'object',
      properties: { nested: { type: 'object', patternProperties: { '^x': { type: 'string' } } } },
    }), false)
    assert.equal(isValidJsonSchema({
      type: 'object',
      properties: { pattern: { type: 'string' } },
    }), true)
  })

  it('lists input fields omitted by a suggested rename rule', () => {
    const schema = inferGoldenSchema([{ userId: 'u1', totalAmount: 12 }])
    const suggestion = suggestSimpleRenameRule(schema, {
      userId: 'u1',
      total_amount: 12,
      discount: 3,
    })
    assert.ok(suggestion)
    assert.match(suggestion.explanation, /Fields dropped by this rule: discount/)
  })

  it('caches compiled schemas by content hash without $id collisions or unbounded growth', () => {
    const makeSchema = (idx: number) => ({
      $id: `https://example.com/schemas/order-${idx}.json`,
      type: 'object',
      additionalProperties: false,
      required: ['id'],
      properties: { id: { type: 'string' } },
    })

    // Fresh object instances with identical $id must validate without throwing duplicate-key errors.
    const r1 = validateAgainstGoldenSchema(makeSchema(1), { id: 'a' })
    const r2 = validateAgainstGoldenSchema(makeSchema(1), { id: 'b' })
    assert.equal(r1.valid, true)
    assert.equal(r2.valid, true)

    // Cache must remain bounded even with many distinct schemas.
    for (let i = 0; i < 230; i += 1) {
      assert.equal(validateAgainstGoldenSchema(makeSchema(i), { id: 'x' }).valid, true)
    }
    assert.ok(__getCompiledSchemaCacheSizeForTest() <= 200)
  })

  it('enforces JSON Schema byte-size, nesting-depth, and cycle limits', () => {
    const oversized = { type: 'object', description: 'a'.repeat(MAX_SCHEMA_BYTES + 1) }
    assert.deepEqual(validateGoldenSchema(oversized), { ok: false, reason: 'schema_too_large' })

    // Build a schema deeper than MAX_SCHEMA_DEPTH.
    let deep: Record<string, unknown> = { type: 'string' }
    for (let i = 0; i <= MAX_SCHEMA_DEPTH + 2; i += 1) {
      deep = { type: 'object', properties: { child: deep } }
    }
    assert.deepEqual(validateGoldenSchema(deep), { ok: false, reason: 'schema_too_deep' })

    // Circular schema must not recurse infinitely or crash.
    const circular: Record<string, unknown> = { type: 'object' }
    circular.self = circular
    assert.equal(validateGoldenSchema(circular).ok, false)

    // Regex keyword gives explicit reason.
    assert.deepEqual(validateGoldenSchema({ type: 'string', pattern: '^a+$' }), {
      ok: false,
      reason: 'schema_regex_keywords_not_supported',
    })

    // Valid schema within limits passes.
    const valid = { type: 'object', required: ['id'], properties: { id: { type: 'string' } } }
    assert.equal(validateGoldenSchema(valid).ok, true)
  })
})

describe('safe JSONata runner', () => {
  const schema = inferGoldenSchema([{ id: '1', totalAmount: 10 }])

  it('transforms valid rename expressions inside worker sandbox and checks schema', async () => {
    const ok = await runSafeJsonataTransform({
      expression: '{ "id": id, "totalAmount": total_amount }',
      payload: { id: '1', total_amount: 42 },
      goldenSchema: schema,
    })
    assert.equal(ok.ok, true)
    if (ok.ok) {
      assert.deepEqual(ok.value, { id: '1', totalAmount: 42 })
    }

    const badOutput = await runSafeJsonataTransform({
      expression: '{ "id": id, "totalAmount": "not-a-number" }',
      payload: { id: '1' },
      goldenSchema: schema,
    })
    assert.equal(badOutput.ok, false)
    if (!badOutput.ok) {
      assert.equal(badOutput.reason, 'schema_validation_failed')
    }
  })

  it('rejects forbidden functions and oversized expressions', async () => {
    const forbidden = await runSafeJsonataTransform({
      expression: '$eval("1+1")',
      payload: { id: '1' },
      goldenSchema: schema,
    })
    assert.equal(forbidden.ok, false)
    if (!forbidden.ok) assert.equal(forbidden.reason, 'forbidden_expression')

    const tooLong = await runSafeJsonataTransform({
      expression: 'a'.repeat(2100),
      payload: { id: '1' },
      goldenSchema: schema,
    })
    assert.equal(tooLong.ok, false)
    if (!tooLong.ok) assert.equal(tooLong.reason, 'expression_too_long')

    for (const bypassed of [
      '$eval/*c*/("1+1")',
      '$map /*c*/ ([1], $string)',
      '"1+1" ~> $eval',
      '"$map([1,2], $string)" ~> $eval',
    ]) {
      const res = await runSafeJsonataTransform({
        expression: bypassed,
        payload: { id: '1' },
        goldenSchema: schema,
      })
      assert.equal(res.ok, false, `expected ${bypassed} to be rejected`)
      if (!res.ok) assert.equal(res.reason, 'forbidden_expression')
    }
  })

  it('caps drift error summaries and rejects schemas exceeding $ref limit', () => {
    const strictSchema = {
      type: 'object',
      additionalProperties: false,
      properties: { id: { type: 'string' } },
      required: ['id'],
    }
    const manyExtras: Record<string, number> = { id: 1 as unknown as number }
    for (let i = 0; i < 120; i += 1) manyExtras[`extra_${i}`] = i
    const outcome = validateAgainstGoldenSchema(strictSchema, manyExtras)
    assert.equal(outcome.valid, false)
    assert.equal(outcome.errors.length, MAX_DRIFT_ERRORS + 1)
    assert.match(String(outcome.errors.at(-1)?.expected ?? ''), /more$/)

    const refDefs: Record<string, unknown> = {}
    const refs = Array.from({ length: MAX_SCHEMA_REFS + 2 }, (_, i) => {
      refDefs[`d${i}`] = { type: 'string' }
      return { $ref: `#/$defs/d${i}` }
    })
    const refCheck = validateGoldenSchema({ $defs: refDefs, anyOf: refs })
    assert.equal(refCheck.ok, false)
    if (!refCheck.ok) assert.equal(refCheck.reason, 'schema_too_many_refs')
  })

  it('bounds Ajv validation work on oversized invalid payloads before allErrors expansion', () => {
    const strictSchema = {
      type: 'object',
      additionalProperties: false,
      properties: { id: { type: 'string' } },
      required: ['id'],
    }
    const hugePayload: Record<string, number> = {}
    for (let i = 0; i < 1500; i += 1) hugePayload[`k_${i}`] = i
    const outcome = validateAgainstGoldenSchema(strictSchema, hugePayload)
    assert.equal(outcome.valid, false)
    assert.ok(outcome.errors.length <= 2)
    assert.ok(outcome.errors.some((err) => err.expected === 'bounded_validation'))
  })
})
