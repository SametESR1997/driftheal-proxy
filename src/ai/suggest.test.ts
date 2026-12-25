import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createAiRuleSuggester } from './suggest.ts'

describe('AI rule suggester', () => {
  const goldenSchema = {
    type: 'object',
    additionalProperties: false,
    required: ['id', 'totalAmount', 'email'],
    properties: {
      id: { type: 'string' },
      totalAmount: { type: 'number' },
      email: { type: 'string' },
    },
  }

  it('masks PII before calling AI and validates proposed JSONata inside worker sandbox', async () => {
    let sentBody = ''
    const suggester = createAiRuleSuggester({
      apiUrl: 'https://llm.example.com/v1/chat/completions',
      apiKey: 'test-key',
      model: 'test-model',
      fetchImpl: async (_url, init) => {
        sentBody = String(init?.body ?? '')
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    jsonataExpression: '{ "id": id, "totalAmount": order_total, "email": email }',
                    explanation: 'Maps order_total to totalAmount.',
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      },
    })

    const suggestion = await suggester({
      goldenSchema,
      payload: { id: 'ord_1', order_total: 55, email: 'private-buyer@example.com' },
      driftErrors: [{ path: '/totalAmount', kind: 'missing_required', expected: 'present', actual: 'missing' }],
    })

    assert.ok(!sentBody.includes('private-buyer@example.com'))
    assert.ok(sentBody.includes('[REDACTED]'))
    assert.ok(suggestion)
    assert.equal(suggestion.source, 'ai')
    assert.ok(suggestion.explanation.includes('AI proposal'))
  })

  it('rejects unsafe AI expressions and schema-failing output', async () => {
    const unsafe = createAiRuleSuggester({
      apiUrl: 'https://llm.example.com/v1/chat/completions',
      apiKey: 'test-key',
      model: 'test-model',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    jsonataExpression: '$eval("1+1")',
                    explanation: 'Unsafe attempt',
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        ),
    })

    assert.equal(
      await unsafe({
        goldenSchema,
        payload: { id: 'ord_1', order_total: 55, email: 'a@example.com' },
        driftErrors: [],
      }),
      null,
    )
  })
})
