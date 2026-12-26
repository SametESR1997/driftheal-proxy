import type { DriftFieldChange } from '../schema/drift.ts'
import type { HealingRuleRecord } from '../store/types.ts'
import { safeEqual } from '../webhook/auth.ts'

export interface TelegramConfig {
  botToken: string
  chatId: string
  webhookSecret: string
  // Required in production env config so alerts and approvals are strictly scoped to one tenant.
  ownerId?: string
  publicBaseUrl?: string
  fetchImpl?: typeof fetch
}

export interface DriftAlertInput {
  ownerId?: string
  endpointName: string
  provider: string
  rule: HealingRuleRecord
  driftErrors: DriftFieldChange[]
}

export type DriftNotifier = (input: DriftAlertInput) => Promise<void>

export function loadTelegramConfigFromEnv(): TelegramConfig | undefined {
  const botToken = process.env.TELEGRAM_BOT_TOKEN?.trim()
  const chatId = process.env.TELEGRAM_CHAT_ID?.trim()
  const webhookSecret = process.env.TELEGRAM_WEBHOOK_SECRET?.trim()
  const ownerId = process.env.TELEGRAM_OWNER_ID?.trim()
  if (!botToken || !chatId || !webhookSecret) {
    return undefined
  }
  // Fail closed: never route multiple tenants' alerts/approvals into one shared Telegram chat.
  if (!ownerId) {
    console.warn('Warning: TELEGRAM_OWNER_ID is not set; disabling Telegram integration to prevent cross-tenant alert leakage')
    return undefined
  }
  return {
    botToken,
    chatId,
    webhookSecret,
    ownerId,
    publicBaseUrl: process.env.PUBLIC_BASE_URL?.trim() || undefined,
  }
}

export function verifyTelegramSecret(headers: Headers, expectedSecret: string): 'ok' | 'not_configured' | 'invalid' {
  if (!expectedSecret) return 'not_configured'
  const received = headers.get('x-telegram-bot-api-secret-token')
  if (!received || !safeEqual(received, expectedSecret)) {
    return 'invalid'
  }
  return 'ok'
}

export function parseTelegramCallback(
  body: unknown,
  expectedChatId: string,
): { action: 'approve' | 'reject'; ruleId: string; callbackQueryId: string } | null {
  if (!body || typeof body !== 'object') return null
  const update = body as {
    callback_query?: {
      id?: unknown
      data?: unknown
      message?: { chat?: { id?: unknown } }
    }
  }
  const cq = update.callback_query
  if (!cq || typeof cq.id !== 'string' || typeof cq.data !== 'string') return null
  const chatId = cq.message?.chat?.id
  if (chatId === undefined || String(chatId) !== String(expectedChatId)) {
    return null
  }
  const match = cq.data.match(/^(approve|reject):([0-9a-f-]{36})$/i)
  if (!match) return null
  return {
    action: match[1].toLowerCase() as 'approve' | 'reject',
    ruleId: match[2],
    callbackQueryId: cq.id,
  }
}

export function createTelegramNotifier(config: TelegramConfig): DriftNotifier {
  const fetchFn = config.fetchImpl ?? fetch

  return async (input: DriftAlertInput): Promise<void> => {
    if (config.ownerId && input.ownerId && input.ownerId !== config.ownerId) {
      return
    }
    if (config.ownerId && input.rule.ownerId !== config.ownerId) {
      return
    }
    const diffLines = input.driftErrors
      .slice(0, 6)
      .map((d) => `- ${d.kind}: ${d.path}${d.expected ? ` (expected ${d.expected})` : ''}`)
      .join('\n')

    const text = [
      `DriftHeal Alert — Schema Drift Detected`,
      `Endpoint: ${input.endpointName} (${input.provider})`,
      `Rule: v${input.rule.version} [${input.rule.schemaFingerprint}]`,
      diffLines ? `Diff:\n${diffLines}` : '',
      `Proposed JSONata:\n${input.rule.jsonataExpression}`,
      `Note: ${input.rule.explanation}`,
      config.publicBaseUrl ? `Dashboard: ${config.publicBaseUrl}` : '',
    ]
      .filter(Boolean)
      .join('\n\n')

    try {
      await fetchFn(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          chat_id: config.chatId,
          text: text.slice(0, 3900),
          reply_markup: {
            inline_keyboard: [
              [
                { text: 'Approve rule', callback_data: `approve:${input.rule.id}` },
                { text: 'Reject rule', callback_data: `reject:${input.rule.id}` },
              ],
            ],
          },
        }),
      })
    } catch {
      // Never fail webhook processing if an outbound alert cannot be sent.
    }
  }
}

export async function answerTelegramCallback(
  config: TelegramConfig,
  callbackQueryId: string,
  text: string,
): Promise<void> {
  const fetchFn = config.fetchImpl ?? fetch
  try {
    await fetchFn(`https://api.telegram.org/bot${config.botToken}/answerCallbackQuery`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ callback_query_id: callbackQueryId, text }),
    })
  } catch {
    // Best-effort acknowledgement to Telegram UI.
  }
}
