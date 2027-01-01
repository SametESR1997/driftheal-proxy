import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { inferGoldenSchema, isValidJsonSchema, schemaFingerprint } from './drift.ts'

describe('schema drift fingerprints and inference', () => {
  it('binds healing fingerprints to a canonical golden schema as well as payload shape', () => {
    const payload = { id: 'evt_1', total: 42 }
    const schemaA = { type: 'object', properties: { id: { type: 'string' }, total: { type: 'number' } } }
    const schemaB = { type: 'object', properties: { id: { type: 'string' }, total: { type: 'integer' } } }
    const reorderedSchemaA = { properties: { total: { type: 'number' }, id: { type: 'string' } }, type: 'object' }

    assert.notEqual(schemaFingerprint(payload, schemaA), schemaFingerprint(payload, schemaB))
    assert.equal(schemaFingerprint(payload, schemaA), schemaFingerprint(payload, reorderedSchemaA))
  })

  it('keeps deep array inference valid at the truncation boundary', () => {
    let nested: unknown = [1, 2]
    for (let index = 0; index < 10; index += 1) nested = [nested]
    const schema = inferGoldenSchema([nested])
    assert.equal(isValidJsonSchema(schema), true)
    let node = schema
    while (node.items && typeof node.items === 'object') node = node.items as typeof node
    assert.notEqual(node.type, 'undefined')
  })
})
