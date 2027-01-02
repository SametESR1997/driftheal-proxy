import { createHash } from 'node:crypto'
import type { DriftFieldChange, JsonSchema } from '../schema/drift.ts'
import { runSafeJsonataTransform } from '../transform/jsonata.ts'
import { collectSensitiveValues, maskForLogOrAi } from '../webhook/mask.ts'

export interface RuleSuggestion {
  expression: string
  explanation: string
  source: 'ai' | 'deterministic'
}

export interface SuggestRuleInput {
  goldenSchema: JsonSchema
  payload: unknown
  driftErrors: DriftFieldChange[]
  maskPaths?: string[]
}

export type RuleSuggester = (input: SuggestRuleInput) => Promise<RuleSuggestion | null>

export interface AiSuggesterConfig {
  apiUrl: string
  apiKey: string
  model: string
  timeoutMs?: number
  fetchImpl?: typeof fetch
}

const DEFAULT_AI_TIMEOUT_MS = 10_000
const MAX_EXPLANATION_LENGTH = 280
const NEGATIVE_CACHE_TTL_MS = 5 * 60_000
const NEGATIVE_CACHE_MAX_SIZE = 500

function extractJsonObject(raw: string): { jsonataExpression: string; explanation: string } | null {
  const trimmed = raw.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '')
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>
    if (
      typeof parsed.jsonataExpression === 'string' &&
      parsed.jsonataExpression.trim().length > 0 &&
      typeof parsed.explanation === 'string' &&
      parsed.explanation.trim().length > 0
    ) {
      return {
        jsonataExpression: parsed.jsonataExpression.trim(),
        explanation: parsed.explanation.trim().slice(0, MAX_EXPLANATION_LENGTH),
      }
    }
    return null
  } catch {
    return null
  }
}

export function createAiRuleSuggester(config: AiSuggesterConfig): RuleSuggester {
  const fetchFn = config.fetchImpl ?? fetch
  const timeoutMs = config.timeoutMs ?? DEFAULT_AI_TIMEOUT_MS
  const negativeCache = new Map<string, number>()

  const cacheKeyOf = (input: SuggestRuleInput) =>
    createHash('sha256')
      .update(JSON.stringify({ schema: input.goldenSchema, errors: input.driftErrors }))
      .digest('hex')

  const rememberFailure = (key: string) => {
    const now = Date.now()
    if (negativeCache.size >= NEGATIVE_CACHE_MAX_SIZE) {
      for (const [k, exp] of negativeCache) {
        if (exp <= now) negativeCache.delete(k)
      }
      if (negativeCache.size >= NEGATIVE_CACHE_MAX_SIZE) {
        const oldest = negativeCache.keys().next().value
        if (oldest !== undefined) negativeCache.delete(oldest)
      }
    }
    negativeCache.set(key, now + NEGATIVE_CACHE_TTL_MS)
  }

  return async (input: SuggestRuleInput): Promise<RuleSuggestion | null> => {
    const negKey = cacheKeyOf(input)
    const expiresAt = negativeCache.get(negKey)
    if (expiresAt !== undefined) {
      if (expiresAt > Date.now()) return null
      negativeCache.delete(negKey)
    }

    // Mask all built-in and endpoint-custom sensitive values before data leaves the server.
    const maskedSample = maskForLogOrAi(input.payload, { customPaths: input.maskPaths })
    const serializedRequest = JSON.stringify({
      model: config.model,
      temperature: 0,
      response_format: { type: 'json_object' },
      messages: [
        {
          role: 'system',
          content:
            'You propose safe JSONata transformation expressions that map a drifted webhook JSON payload back to a target JSON Schema. Respond strictly with JSON: {"jsonataExpression":"...","explanation":"..."}. Never use $eval, $function, $map, $sift, $reduce, $each, $single, $assert, or $error. Do not invent missing financial values.',
        },
        {
          role: 'user',
          content: JSON.stringify({
            goldenSchema: input.goldenSchema,
            driftErrors: input.driftErrors,
            maskedSample,
          }),
        },
      ],
    })

    // Defense-in-depth: abort if any collected sensitive string (raw or JSON-escaped) survived redaction.
    const sensitiveValues = collectSensitiveValues(input.payload, input.maskPaths)
    if (
      sensitiveValues.some((secret) => {
        if (serializedRequest.includes(secret)) return true
        const escaped = JSON.stringify(secret).slice(1, -1)
        return escaped !== secret && serializedRequest.includes(escaped)
      })
    ) {
      return null
    }

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)

    let content: string | null = null
    try {
      const response = await fetchFn(config.apiUrl, {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${config.apiKey}`,
        },
        body: serializedRequest,
      })
      if (!response.ok) {
        await response.body?.cancel().catch(() => {})
        rememberFailure(negKey)
        return null
      }
      const body = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>
      }
      content = body.choices?.[0]?.message?.content ?? null
    } catch {
      rememberFailure(negKey)
      return null
    } finally {
      clearTimeout(timer)
    }

    if (!content) {
      rememberFailure(negKey)
      return null
    }
    const candidate = extractJsonObject(content)
    if (!candidate) {
      rememberFailure(negKey)
      return null
    }

    // Always verify AI proposals inside the sandboxed JSONata worker against the Golden Schema.
    const verified = await runSafeJsonataTransform({
      expression: candidate.jsonataExpression,
      payload: maskedSample,
      goldenSchema: input.goldenSchema,
    })
    if (!verified.ok) {
      rememberFailure(negKey)
      return null
    }

    return {
      expression: candidate.jsonataExpression,
      explanation: `${candidate.explanation} (AI proposal — verify before approving)`,
      source: 'ai',
    }
  }
}

export function loadAiRuleSuggesterFromEnv(): RuleSuggester | undefined {
  const apiUrl = process.env.AI_API_URL?.trim()
  const apiKey = process.env.AI_API_KEY?.trim()
  const model = process.env.AI_MODEL?.trim()
  if (!apiUrl || !apiKey || !model) {
    return undefined
  }
  return createAiRuleSuggester({ apiUrl, apiKey, model })
}
