import { lookup as dnsLookup } from 'node:dns/promises'
import http from 'node:http'
import https from 'node:https'
import { isIP } from 'node:net'

export interface TargetUrlPolicy {
  allowHttpForDev?: boolean
}

export interface DeliveryResponse {
  ok: boolean
  statusCode: number | null
  errorCode: string | null
  durationMs: number
}

const MAX_RESPONSE_BYTES = 16 * 1024
const DEFAULT_TIMEOUT_MS = 5000

export function isBlockedIp(address: string): boolean {
  const family = isIP(address)
  if (family === 4) {
    const parts = address.split('.').map(Number)
    const [a, b] = parts
    if (a === 0 || a === 10 || a === 127) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 169 && b === 254) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 192 && b === 0 && parts[2] === 2) return true
    if (a === 198 && (b === 18 || b === 19)) return true
    if (a >= 224) return true
    return false
  }
  if (family === 6) {
    const normalized = address.toLowerCase()
    if (normalized === '::' || normalized === '::1') return true
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    if (/^fe[89ab]/.test(normalized)) return true
    if (normalized.startsWith('ff')) return true
    const mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
    if (mapped) return isBlockedIp(mapped[1])
    return false
  }
  return true
}

export function validateTargetUrlSyntax(
  rawUrl: string,
  policy: TargetUrlPolicy = {},
): { ok: true; url: URL } | { ok: false; reason: string } {
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    return { ok: false, reason: 'invalid_url' }
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'credentials_in_url_blocked' }
  }
  if (url.protocol !== 'https:' && !(policy.allowHttpForDev && url.protocol === 'http:')) {
    return { ok: false, reason: 'scheme_not_allowed' }
  }
  const hostname = url.hostname.toLowerCase()
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
  ) {
    return { ok: false, reason: 'blocked_host' }
  }
  if (isIP(hostname.replace(/^\[|\]$/g, '')) && isBlockedIp(hostname.replace(/^\[|\]$/g, ''))) {
    return { ok: false, reason: 'blocked_ip' }
  }
  return { ok: true, url }
}

type PinnedRecord = { address: string; family: 4 | 6 }

async function resolveSafeTarget(
  url: URL,
): Promise<{ ok: true; records: PinnedRecord[] } | { ok: false; reason: string }> {
  const bareHost = url.hostname.replace(/^\[|\]$/g, '')
  const literalFamily = isIP(bareHost)
  if (literalFamily === 4 || literalFamily === 6) {
    return isBlockedIp(bareHost)
      ? { ok: false, reason: 'blocked_ip' }
      : { ok: true, records: [{ address: bareHost, family: literalFamily }] }
  }
  const records = await dnsLookup(bareHost, { all: true, verbatim: true })
  if (records.length === 0) {
    return { ok: false, reason: 'dns_empty' }
  }
  const safeRecords: PinnedRecord[] = []
  for (const record of records) {
    if (isBlockedIp(record.address)) {
      return { ok: false, reason: 'blocked_ip' }
    }
    safeRecords.push({ address: record.address, family: record.family === 6 ? 6 : 4 })
  }
  return { ok: true, records: safeRecords }
}

export async function deliverWebhookSafely(input: {
  targetUrl: string
  body: Uint8Array
  contentType: string
  eventId: string
  targetSecret?: string
  timeoutMs?: number
  policy?: TargetUrlPolicy
}): Promise<DeliveryResponse> {
  const start = Date.now()
  const syntax = validateTargetUrlSyntax(input.targetUrl, input.policy)
  if (!syntax.ok) {
    return { ok: false, statusCode: null, errorCode: syntax.reason, durationMs: Date.now() - start }
  }

  let resolved: { ok: true; records: PinnedRecord[] } | { ok: false; reason: string }
  try {
    resolved = await resolveSafeTarget(syntax.url)
  } catch {
    return { ok: false, statusCode: null, errorCode: 'dns_lookup_failed', durationMs: Date.now() - start }
  }
  if (!resolved.ok) {
    return { ok: false, statusCode: null, errorCode: resolved.reason, durationMs: Date.now() - start }
  }

  const headers: Record<string, string | number> = {
    'content-type': input.contentType,
    'content-length': input.body.byteLength,
    'user-agent': 'DriftHeal-Proxy/0.1',
    'x-driftheal-event-id': input.eventId,
  }
  if (input.targetSecret) {
    headers['x-driftheal-target-secret'] = input.targetSecret
  }

  const isHttps = syntax.url.protocol === 'https:'
  const transport = isHttps ? https : http

  return new Promise<DeliveryResponse>((resolve) => {
    let settled = false
    const finish = (statusCode: number | null, errorCode: string | null) => {
      if (settled) return
      settled = true
      const ok = statusCode !== null && statusCode >= 200 && statusCode < 300
      resolve({ ok, statusCode, errorCode, durationMs: Date.now() - start })
    }

    // Pin the validated DNS addresses and reject redirects to defend against DNS rebinding SSRF.
    const req = transport.request(
      syntax.url,
      {
        method: 'POST',
        headers,
        timeout: input.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        servername: isHttps ? syntax.url.hostname : undefined,
        lookup: (_hostname, opts, cb) => {
          // Node 20+ autoSelectFamily passes { all: true } and requires an array callback.
          if (opts?.all) {
            cb(null, resolved.records)
            return
          }
          cb(null, resolved.records[0].address, resolved.records[0].family)
        },
      },
      (res) => {
        const statusCode = res.statusCode ?? 500
        let received = 0
        res.on('data', (chunk: Buffer) => {
          received += chunk.byteLength
          if (received > MAX_RESPONSE_BYTES) {
            res.destroy()
          }
        })
        res.on('end', () => {
          if (statusCode >= 300 && statusCode < 400) {
            finish(statusCode, 'redirect_blocked')
            return
          }
          finish(statusCode, statusCode >= 200 && statusCode < 300 ? null : `http_${statusCode}`)
        })
        res.on('error', () => finish(statusCode, 'response_error'))
      },
    )

    req.on('timeout', () => {
      req.destroy()
      finish(null, 'timeout')
    })
    req.on('error', () => finish(null, 'network_error'))
    req.write(input.body)
    req.end()
  })
}
