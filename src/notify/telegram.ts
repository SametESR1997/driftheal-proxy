import type { DriftFieldChange } from '../schema/drift.ts'
import type { HealingRuleRecord } from '../store/types.ts'
import { safeEqual } from '../webhook/auth.ts'
import { translate, translateProvider } from '../i18n.ts'
import type { Locale } from '../locale.ts'

export interface TelegramConfig {
  botToken: string
  chatId: string
  webhookSecret: string
  // Required in production env config so alerts and approvals are strictly scoped to one tenant.
  ownerId?: string
  publicBaseUrl?: string
  fetchImpl?: typeof fetch
  timeoutMs?: number
}

export interface DriftAlertInput {
  ownerId?: string
  locale?: Locale
  endpointName: string
  provider: string
  rule: HealingRuleRecord
  driftErrors: DriftFieldChange[]
}

export type DriftNotifier = (input: DriftAlertInput) => Promise<void>
const DEFAULT_TELEGRAM_TIMEOUT_MS = 5_000

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  input: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await fetchFn(input, { ...init, signal: controller.signal })
  } finally {
    clearTimeout(timer)
  }
}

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
  const timeoutMs = config.timeoutMs ?? DEFAULT_TELEGRAM_TIMEOUT_MS

  return async (input: DriftAlertInput): Promise<void> => {
    if (config.ownerId && input.ownerId && input.ownerId !== config.ownerId) {
      return
    }
    if (config.ownerId && input.rule.ownerId !== config.ownerId) {
      return
    }
    const locale: Locale = input.locale ?? 'en'
    const label = (key: string) => translate(key, {}, locale)
    const diffLines = input.driftErrors
      .slice(0, 6)
      .map((d) => '- ' + d.kind + ': ' + d.path + (d.expected ? ' (' + label('telegram.expected') + ' ' + d.expected + ')' : ''))
      .join('\n')

    const text = [
      label('telegram.drift_alert_title'),
      label('telegram.endpoint') + ': ' + input.endpointName,
      label('telegram.provider') + ': ' + translateProvider(input.provider, locale),
      label('telegram.rule') + ': v' + input.rule.version + ' [' + input.rule.schemaFingerprint + ']',
      diffLines ? label('telegram.diff') + ':\n' + diffLines : '',
      label('telegram.proposed_jsonata') + ':\n' + input.rule.jsonataExpression,
      label('telegram.note') + ': ' + input.rule.explanation,
      config.publicBaseUrl ? label('telegram.dashboard') + ': ' + config.publicBaseUrl : '',
    ]
      .filter(Boolean)
      .join('\n\n')

    try {
      const res = await fetchWithTimeout(fetchFn, `https://api.telegram.org/bot${config.botToken}/sendMessage`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          chat_id: config.chatId,
          text: text.slice(0, 3900),
          reply_markup: {
            inline_keyboard: [
              [
                { text: label('telegram.approve_rule'), callback_data: `approve:${input.rule.id}` },
                { text: label('telegram.reject_rule'), callback_data: `reject:${input.rule.id}` },
              ],
            ],
          },
        }),
      }, timeoutMs)
      try {
        const body = (await res.json()) as { ok?: boolean }
        if (!res.ok || body?.ok === false) {
          console.warn(`Warning: Telegram sendMessage failed with HTTP ${res.status}`)
        }
      } catch {
        if (!res.ok) console.warn(`Warning: Telegram sendMessage failed with HTTP ${res.status}`)
      }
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
    const res = await fetchWithTimeout(fetchFn, `https://api.telegram.org/bot${config.botToken}/answerCallbackQuery`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ callback_query_id: callbackQueryId, text }),
    }, config.timeoutMs ?? DEFAULT_TELEGRAM_TIMEOUT_MS)
    await res.body?.cancel().catch(() => {})
  } catch {
    // Best-effort acknowledgement to Telegram UI.
  }
}
