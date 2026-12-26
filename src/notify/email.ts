export interface BrevoEmailConfig {
  apiKey: string
  fromEmail?: string
  fromName?: string
  templateId?: number
  publicBaseUrl?: string
  fetchImpl?: typeof fetch
  timeoutMs?: number
}

export interface PasswordResetEmailInput {
  toEmail: string
  code: string
  expiresMinutes: number
}

export type PasswordResetEmailSender = (input: PasswordResetEmailInput) => Promise<boolean>

const BREVO_SEND_URL = 'https://api.brevo.com/v3/smtp/email'
const DEFAULT_TIMEOUT_MS = 8000

export function loadBrevoEmailConfigFromEnv(): BrevoEmailConfig | undefined {
  const apiKey = process.env.BREVO_API_KEY?.trim()
  if (!apiKey) return undefined

  const rawTemplateId = process.env.BREVO_TEMPLATE_ID?.trim()
  let templateId: number | undefined
  if (rawTemplateId) {
    const parsed = Number(rawTemplateId)
    if (Number.isInteger(parsed) && parsed > 0) {
      templateId = parsed
    }
  }

  return {
    apiKey,
    fromEmail: process.env.MAIL_FROM_EMAIL?.trim() || undefined,
    fromName: process.env.MAIL_FROM_NAME?.trim() || 'DriftHeal Proxy',
    templateId,
    publicBaseUrl: process.env.PUBLIC_BASE_URL?.trim() || 'https://driftheal-proxy.onrender.com',
  }
}

export function createBrevoPasswordResetSender(config: BrevoEmailConfig): PasswordResetEmailSender {
  const fetchFn = config.fetchImpl ?? fetch
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const senderName = config.fromName || 'DriftHeal Proxy'
  const baseUrl = config.publicBaseUrl || 'https://driftheal-proxy.onrender.com'

  return async (input: PasswordResetEmailInput): Promise<boolean> => {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)

    const payload: Record<string, unknown> = {
      to: [{ email: input.toEmail }],
    }
    if (config.fromEmail) {
      payload.sender = { name: senderName, email: config.fromEmail }
    }

    if (config.templateId) {
      payload.templateId = config.templateId
      payload.params = {
        CODE: input.code,
        EXPIRES_MIN: input.expiresMinutes,
      }
    } else {
      payload.subject = 'Your DriftHeal Proxy password reset code'
      payload.textContent = [
        'Hi,',
        '',
        'We received a request to reset the password for your DriftHeal Proxy account.',
        '',
        `Verification code: ${input.code}`,
        '',
        `This code expires in ${input.expiresMinutes} minutes and can only be used once.`,
        '',
        'If you did not request a password reset, you can safely ignore this email.',
        '',
        `- DriftHeal Proxy (${baseUrl})`,
      ].join('\n')
      payload.htmlContent = [
        '<div style="margin:0;padding:32px 16px;background:#0b1220;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e8eefc;">',
        '<div style="max-width:480px;margin:0 auto;background:#131c31;border:1px solid #2a3a5e;border-radius:12px;padding:28px;">',
        '<h1 style="margin:0 0 8px;font-size:20px;color:#e8eefc;">DriftHeal Proxy</h1>',
        '<p style="margin:0 0 20px;font-size:14px;color:#98a6c7;line-height:1.5;">We received a request to reset your password. Enter this 6-digit verification code to choose a new password:</p>',
        `<div style="margin:20px 0;padding:16px;background:#0b1220;border:1px solid #38bdf8;border-radius:10px;text-align:center;font-size:32px;font-weight:700;letter-spacing:8px;color:#38bdf8;font-family:ui-monospace,SFMono-Regular,monospace;">${input.code}</div>`,
        `<p style="margin:16px 0 0;font-size:13px;color:#98a6c7;line-height:1.5;">This code expires in <strong style="color:#e8eefc;">${input.expiresMinutes} minutes</strong> and can only be used once.</p>`,
        '<p style="margin:12px 0 0;font-size:13px;color:#98a6c7;line-height:1.5;">If you did not request a password reset, you can safely ignore this email.</p>',
        '</div></div>',
      ].join('')
    }

    try {
      const res = await fetchFn(BREVO_SEND_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'api-key': config.apiKey,
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      })
      return res.ok
    } catch {
      // Never log email addresses, API keys, or reset codes.
      return false
    } finally {
      clearTimeout(timer)
    }
  }
}
