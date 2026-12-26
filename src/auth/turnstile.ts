export interface TurnstileConfig {
  siteKey: string
  secretKey: string
  fetchImpl?: typeof fetch
  timeoutMs?: number
}

const TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
const DEFAULT_TIMEOUT_MS = 5000

export function loadTurnstileConfigFromEnv(): TurnstileConfig | undefined {
  const siteKey = process.env.TURNSTILE_SITE_KEY?.trim()
  const secretKey = process.env.TURNSTILE_SECRET_KEY?.trim()
  if (!siteKey || !secretKey) {
    return undefined
  }
  return { siteKey, secretKey }
}

export async function verifyTurnstileToken(
  config: TurnstileConfig,
  token: string | undefined | null,
  remoteIp?: string,
): Promise<boolean> {
  const cleaned = typeof token === 'string' ? token.trim() : ''
  if (!cleaned || cleaned.length > 2048) {
    return false
  }

  const body = new URLSearchParams({
    secret: config.secretKey,
    response: cleaned,
  })
  if (remoteIp && remoteIp !== 'direct') {
    body.set('remoteip', remoteIp)
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const fetchFn = config.fetchImpl ?? fetch

  try {
    const res = await fetchFn(TURNSTILE_VERIFY_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
      signal: controller.signal,
    })
    if (!res.ok) return false
    const data = (await res.json()) as { success?: unknown }
    return data.success === true
  } catch {
    // Fail closed if Cloudflare verification cannot be completed.
    return false
  } finally {
    clearTimeout(timer)
  }
}
