export interface BrevoEmailConfig {
  apiKey: string
  fromEmail?: string
  fromName?: string
  templateId?: number
  publicBaseUrl?: string
  supportEmail?: string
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

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => {
    const entities: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }
    return entities[character] ?? character
  })
}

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
    publicBaseUrl: process.env.PUBLIC_BASE_URL?.trim() || undefined,
    supportEmail: process.env.MAIL_SUPPORT_EMAIL?.trim() || undefined,
  }
}

export function createBrevoPasswordResetSender(config: BrevoEmailConfig): PasswordResetEmailSender {
  const fetchFn = config.fetchImpl ?? fetch
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const senderName = config.fromName || 'DriftHeal Proxy'
  const baseUrl = config.publicBaseUrl?.trim().replace(/\/+$/, '') || ''
  const supportEmail = config.supportEmail?.trim() || ''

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
        SUPPORT_EMAIL: supportEmail,
        PUBLIC_BASE_URL: baseUrl,
      }
    } else {
      const safeCode = escapeHtml(input.code)
      const safeExpiresMinutes = escapeHtml(String(input.expiresMinutes))
      const safeLogoUrl = baseUrl ? escapeHtml(`${baseUrl}/logo.png?email=1`) : ''
      const supportHtml = supportEmail
        ? `Need help? <a href="mailto:${escapeHtml(supportEmail)}" style="color:#087d8d;text-decoration:underline;font-weight:700;">Contact support</a>.`
        : 'Contact your DriftHeal service operator for help.'
      payload.subject = 'Your DriftHeal password reset code'
      payload.textContent = [
        'Hello,',
        '',
        'We received a request to reset your DriftHeal password.',
        '',
        `Your verification code: ${input.code}`,
        '',
        'On a phone, tap and hold the code to copy it. On a computer, select and copy it.',
        '',
        `This code expires in ${input.expiresMinutes} minutes and can only be used once.`,
        '',
        'If you did not request this password reset, you can safely ignore this email. Your password will not change.',
        '',
        supportEmail ? `Need help? Contact ${supportEmail}.` : 'Contact your DriftHeal service operator for help.',
        '',
        baseUrl ? `DriftHeal · DriftHeal Proxy (${baseUrl})` : 'DriftHeal Proxy',
      ].join('\n')
      payload.htmlContent = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="supported-color-schemes" content="light">
  <title>Reset your DriftHeal password</title>
</head>
<body style="margin:0;padding:0;background-color:#edf3f8;font-family:Arial,Helvetica,sans-serif;color:#142b3d;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">Your DriftHeal password reset code is inside. It expires in ${safeExpiresMinutes} minutes.</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;background-color:#edf3f8;">
    <tr><td align="center" style="padding:28px 12px 36px;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:520px;background-color:#ffffff;border:1px solid #d9e5ed;border-radius:20px;overflow:hidden;">
        <tr><td style="height:5px;background-color:#16b8c8;font-size:0;line-height:0;">&nbsp;</td></tr>
        <tr><td style="padding:26px 28px 8px;">
          <table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
            ${safeLogoUrl ? `<td valign="middle" style="padding-right:12px;"><img src="${safeLogoUrl}" width="42" height="42" alt="DriftHeal" style="display:block;width:42px;height:42px;border:0;border-radius:12px;"></td>` : ''}
            <td valign="middle" style="font-size:19px;font-weight:700;letter-spacing:-0.3px;color:#142b3d;">DriftHeal</td>
          </tr></table>
        </td></tr>
        <tr><td style="padding:18px 28px 0;">
          <div style="font-size:11px;line-height:1.4;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;color:#07889b;">Account security</div>
          <h1 style="margin:8px 0 0;font-size:26px;line-height:1.2;font-weight:700;letter-spacing:-0.6px;color:#142b3d;">Reset your password</h1>
        </td></tr>
        <tr><td style="padding:14px 28px 0;font-size:15px;line-height:1.65;color:#4c6070;">We received a request to reset your DriftHeal password. Enter the verification code below in the password reset screen.</td></tr>
        <tr><td align="center" style="padding:24px 20px 0;">
          <div style="font-size:11px;line-height:1.4;font-weight:700;letter-spacing:1.3px;text-transform:uppercase;color:#607786;">Your verification code</div>
          <div aria-label="Your six-digit verification code" style="display:inline-block;margin-top:10px;padding:16px 18px 17px;background-color:#e9f8fa;border:1px solid #b6e7eb;border-radius:14px;color:#087d8d;font-family:Consolas,'Courier New',monospace;font-size:30px;line-height:1.15;font-weight:700;letter-spacing:7px;white-space:nowrap;user-select:all;-webkit-user-select:all;">${safeCode}</div>
        </td></tr>
        <tr><td align="center" style="padding:10px 24px 0;font-size:12px;line-height:1.5;color:#607786;">On a phone, tap and hold the code to copy it. On a computer, select and copy it.</td></tr>
        <tr><td style="padding:22px 28px 0;font-size:14px;line-height:1.6;color:#4c6070;">This code expires in <strong style="color:#142b3d;">${safeExpiresMinutes} minutes</strong> and can only be used once.</td></tr>
        <tr><td style="padding:14px 28px 26px;font-size:14px;line-height:1.6;color:#4c6070;">If you did not request this password reset, you can safely ignore this email. Your password will not change.</td></tr>
        <tr><td style="padding:18px 28px 20px;background-color:#f5f8fa;border-top:1px solid #e7edf1;font-size:12px;line-height:1.7;color:#637785;">
          ${supportHtml}<br>
          DriftHeal Proxy · Secure webhook operations
        </td></tr>
      </table>
      <div style="max-width:480px;padding:16px 10px 0;font-size:11px;line-height:1.5;text-align:center;color:#748795;">This message was sent because a password reset was requested for your DriftHeal account.</div>
    </td></tr>
  </table>
</body>
</html>`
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
      await res.body?.cancel().catch(() => {})
      return res.ok
    } catch {
      // Never log email addresses, API keys, or reset codes.
      return false
    } finally {
      clearTimeout(timer)
    }
  }
}
