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
      payload.subject = 'Your DriftHeal password reset code'
      payload.textContent = [
        'Hello,',
        '',
        'We received a request to reset the password for your DriftHeal account.',
        '',
        `Verification code: ${input.code}`,
        '',
        `This code expires in ${input.expiresMinutes} minutes and can only be used once.`,
        '',
        'If you did not request a password reset, you can safely ignore this email.',
        '',
        `Need help? Contact driftheal-help@outlook.com.`,
        '',
        `DriftHeal · DriftHeal Proxy (${baseUrl})`,
      ].join('\n')
      payload.htmlContent = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>DriftHeal password reset</title></head>',
        '<body style="margin:0;padding:0;background:#eaf2f8;font-family:Arial,Helvetica,sans-serif;color:#102337;">',
        '<div style="display:none;max-height:0;overflow:hidden;opacity:0;">Your secure DriftHeal password reset code.</div>',
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#eaf2f8;"><tr><td align="center" style="padding:32px 14px;">',
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:520px;background:#ffffff;border:1px solid #d7e5ef;border-radius:18px;overflow:hidden;">',
        '<tr><td style="padding:28px 30px 10px;"><div style="font-size:12px;font-weight:700;letter-spacing:2px;text-transform:uppercase;color:#0789a7;">DRIFTHEAL</div><h1 style="margin:10px 0 0;font-size:24px;line-height:1.25;color:#102337;">Reset your password</h1></td></tr>',
        '<tr><td style="padding:8px 30px 0;font-size:15px;line-height:1.6;color:#43586b;">We received a request to reset the password for your account. Enter this code in the DriftHeal Proxy app:</td></tr>',
        `<tr><td align="center" style="padding:22px 30px;"><div style="display:inline-block;padding:16px 22px;background:#e8f9fc;border:1px solid #9bdce8;border-radius:12px;color:#087f9c;font-family:Consolas,'Courier New',monospace;font-size:32px;font-weight:700;letter-spacing:8px;">${input.code}</div></td></tr>`,
        `<tr><td style="padding:0 30px;font-size:14px;line-height:1.6;color:#43586b;">This code expires in <strong style="color:#102337;">${input.expiresMinutes} minutes</strong> and can only be used once.</td></tr>`,
        '<tr><td style="padding:14px 30px 24px;font-size:14px;line-height:1.6;color:#43586b;">If you did not request this change, you can safely ignore this email. Your password will not change.</td></tr>',
        '<tr><td style="padding:18px 30px;background:#f5f9fc;border-top:1px solid #e3edf4;font-size:12px;line-height:1.6;color:#64788a;">Need help? <a href="mailto:driftheal-help@outlook.com" style="color:#087f9c;">Contact DriftHeal support</a>.<br>DriftHeal · DriftHeal Proxy</td></tr>',
        '</table></td></tr></table></body></html>',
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
