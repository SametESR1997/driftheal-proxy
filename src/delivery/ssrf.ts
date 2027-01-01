import { lookup as dnsLookup } from 'node:dns/promises'
import http from 'node:http'
import https from 'node:https'
import { isIP } from 'node:net'
import { APP_VERSION } from '../version.ts'

export interface TargetUrlPolicy {
  allowHttpForDev?: boolean
}

export interface DeliveryResponse {
  ok: boolean
  statusCode: number | null
  errorCode: string | null
  durationMs: number
  retryAfter?: string | null
}

export const MAX_RESPONSE_BYTES = 16 * 1024
const DEFAULT_TIMEOUT_MS = 5000
const MAX_FORWARDED_HEADER_LENGTH = 512

// Explicit allowlist of non-sensitive provider metadata headers forwarded to the destination.
// Auth, signature, cookie, and hop-by-hop headers are never included.
const FORWARDED_METADATA_HEADERS = new Set([
  'x-request-id',
  'x-idempotency-key',
  'webhook-id',
  'x-shopify-topic',
  'x-shopify-shop-domain',
  'x-shopify-webhook-id',
  'x-shopify-api-version',
  'stripe-webhook-attempt',
])

export type FinishDeliveryFn = (
  statusCode: number | null,
  errorCode: string | null,
  completedCleanly?: boolean,
  retryAfter?: string | null,
) => void

export function consumeDeliveryResponse(
  res: http.IncomingMessage,
  req: http.ClientRequest,
  maxResponseBytes: number,
  finish: FinishDeliveryFn,
): void {
  const statusCode = res.statusCode ?? 500
  let received = 0
  let ended = false
  let aborted = false
  let failed = false

  res.on('data', (chunk: Buffer) => {
    if (failed) return
    received += chunk.byteLength
    if (received > maxResponseBytes) {
      failed = true
      finish(statusCode, 'response_too_large', false)
      res.destroy()
      req.destroy()
    }
  })

  res.on('aborted', () => {
    aborted = true
    if (!failed) {
      failed = true
      finish(statusCode, 'response_aborted', false)
    }
  })

  res.on('error', () => {
    if (!failed) {
      failed = true
      finish(statusCode, 'response_error', false)
    }
  })

  res.on('end', () => {
    ended = true
    if (failed) return
    if (aborted || res.complete === false) {
      failed = true
      finish(statusCode, aborted ? 'response_aborted' : 'response_incomplete', false)
      return
    }
    if (statusCode >= 300 && statusCode < 400) {
      finish(statusCode, 'redirect_blocked', false, res.headers['retry-after']?.toString() ?? null)
      return
    }
    if (statusCode >= 200 && statusCode < 300) {
      finish(statusCode, null, true, res.headers['retry-after']?.toString() ?? null)
      return
    }
    finish(statusCode, `http_${statusCode}`, false, res.headers['retry-after']?.toString() ?? null)
  })

  res.on('close', () => {
    if (!ended && !failed) {
      failed = true
      finish(statusCode, 'response_closed_early', false)
    }
  })
}

function expandIpv6(address: string): number[] | null {
  let normalized = address.toLowerCase()
  // Convert trailing dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1) to two 16-bit hex groups.
  const v4Suffix = normalized.match(/(\d+\.\d+\.\d+\.\d+)$/)
  if (v4Suffix) {
    if (isIP(v4Suffix[1]) !== 4) return null
    const octets = v4Suffix[1].split('.').map(Number)
    const hi = ((octets[0] << 8) | octets[1]).toString(16)
    const lo = ((octets[2] << 8) | octets[3]).toString(16)
    normalized = normalized.slice(0, v4Suffix.index) + `${hi}:${lo}`
  }

  const halves = normalized.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - (left.length + right.length)
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) {
    return null
  }
  const parts = halves.length === 2 ? [...left, ...Array<string>(missing).fill('0'), ...right] : left
  const groups: number[] = []
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null
    groups.push(parseInt(part, 16))
  }
  return groups.length === 8 ? groups : null
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
}

export function isBlockedIp(address: string): boolean {
  const family = isIP(address)
  if (family === 4) {
    const parts = address.split('.').map(Number)
    const [a, b, c] = parts
    if (a === 0 || a === 10 || a === 127) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 169 && b === 254) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true
    if (a === 192 && b === 168) return true
    if (a === 198 && (b === 18 || b === 19)) return true
    if (a === 198 && b === 51 && c === 100) return true
    if (a === 203 && b === 0 && c === 113) return true
    if (a >= 224) return true
    return false
  }
  if (family === 6) {
    const groups = expandIpv6(address)
    if (!groups) return true
    const allZeroPrefix6 = groups.slice(0, 6).every((g) => g === 0)
    const allZeroPrefix5 = groups.slice(0, 5).every((g) => g === 0)
    // Reject deprecated 6to4 addresses; their embedded IPv4 can route to local targets.
    if (groups[0] === 0x2002) return true
    // Unspecified (::) and loopback (::1)
    if (allZeroPrefix6 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) return true
    // IPv4-mapped (::ffff:0:0/96) in both dotted-quad and URL-normalized hex form
    if (allZeroPrefix5 && groups[5] === 0xffff) {
      return isBlockedIp(hextetsToIpv4(groups[6], groups[7]))
    }
    // Deprecated IPv4-compatible (::/96)
    if (allZeroPrefix6) {
      return isBlockedIp(hextetsToIpv4(groups[6], groups[7]))
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
      if (groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
        return isBlockedIp(hextetsToIpv4(groups[6], groups[7]))
      }
      if (groups[2] === 1) return true
    }
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    if ((groups[0] & 0xfe00) === 0xfc00) return true
    if ((groups[0] & 0xffc0) === 0xfe80) return true
    if ((groups[0] & 0xff00) === 0xff00) return true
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
  const hostname = url.hostname.toLowerCase().replace(/\.+$/, '')
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
  ) {
    return { ok: false, reason: 'blocked_host' }
  }
  const bareHost = hostname.replace(/^\[|\]$/g, '')
  if (isIP(bareHost) && isBlockedIp(bareHost)) {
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

export function buildDeliveryHeaders(input: {
  contentType: string
  bodyLength: number
  eventId: string
  idempotencyKey?: string | null
  safeHeaders?: Record<string, string>
  targetSecret?: string
  driftContext?: { severity: 'critical' | 'high' | 'low'; driftId: string }
}): Record<string, string | number> {
  const headers: Record<string, string | number> = {}
  if (input.safeHeaders) {
    for (const [rawKey, rawVal] of Object.entries(input.safeHeaders)) {
      const key = rawKey.toLowerCase()
      if (!FORWARDED_METADATA_HEADERS.has(key) || typeof rawVal !== 'string') continue
      const cleaned = rawVal.replace(/[\r\n\0]+/g, ' ').trim().slice(0, MAX_FORWARDED_HEADER_LENGTH)
      if (cleaned) {
        headers[key] = cleaned
      }
    }
  }
  headers['content-type'] = input.contentType
  headers['content-length'] = input.bodyLength
  headers['user-agent'] = `DriftHeal-Proxy/${APP_VERSION}`
  headers['x-driftheal-event-id'] = input.eventId
  if (input.idempotencyKey && /^[\x20-\x7e]{1,255}$/.test(input.idempotencyKey)) {
    headers['x-idempotency-key'] = input.idempotencyKey
  }
  if (input.driftContext) {
    headers['x-driftheal-mode'] = 'deliver_original'
    headers['x-driftheal-drift-severity'] = input.driftContext.severity
    headers['x-driftheal-drift-id'] = input.driftContext.driftId
  }
  if (input.targetSecret) {
    headers['x-driftheal-target-secret'] = input.targetSecret
  }
  return headers
}

export async function deliverWebhookSafely(input: {
  targetUrl: string
  body: Uint8Array
  contentType: string
  eventId: string
  idempotencyKey?: string | null
  safeHeaders?: Record<string, string>
  targetSecret?: string
  timeoutMs?: number
  policy?: TargetUrlPolicy
  driftContext?: { severity: 'critical' | 'high' | 'low'; driftId: string }
}): Promise<DeliveryResponse> {
  const start = Date.now()
  const timeoutMs = Math.max(1, input.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const syntax = validateTargetUrlSyntax(input.targetUrl, input.policy)
  if (!syntax.ok) {
    return { ok: false, statusCode: null, errorCode: syntax.reason, durationMs: Date.now() - start }
  }

  const dnsTimedOut = Symbol('dns_timeout')
  let dnsTimer: NodeJS.Timeout | undefined
  let resolved: { ok: true; records: PinnedRecord[] } | { ok: false; reason: string }
  try {
    const result = await Promise.race([
      resolveSafeTarget(syntax.url),
      new Promise<typeof dnsTimedOut>((resolve) => {
        dnsTimer = setTimeout(() => resolve(dnsTimedOut), timeoutMs)
      }),
    ])
    if (result === dnsTimedOut) {
      return { ok: false, statusCode: null, errorCode: 'timeout', durationMs: Date.now() - start }
    }
    resolved = result
  } catch {
    return { ok: false, statusCode: null, errorCode: 'dns_lookup_failed', durationMs: Date.now() - start }
  } finally {
    if (dnsTimer) clearTimeout(dnsTimer)
  }
  if (!resolved.ok) {
    return { ok: false, statusCode: null, errorCode: resolved.reason, durationMs: Date.now() - start }
  }

  const headers = buildDeliveryHeaders({
    contentType: input.contentType,
    bodyLength: input.body.byteLength,
    eventId: input.eventId,
    idempotencyKey: input.idempotencyKey,
    safeHeaders: input.safeHeaders,
    targetSecret: input.targetSecret,
    driftContext: input.driftContext,
  })

  const isHttps = syntax.url.protocol === 'https:'
  const transport = isHttps ? https : http
  const remainingMs = timeoutMs - (Date.now() - start)
  if (remainingMs <= 0) {
    return { ok: false, statusCode: null, errorCode: 'timeout', durationMs: Date.now() - start }
  }

  return new Promise<DeliveryResponse>((resolve) => {
    let settled = false
    const finish: FinishDeliveryFn = (statusCode, errorCode, completedCleanly = false, retryAfter = null) => {
      if (settled) return
      settled = true
      clearTimeout(hardTimer)
      const ok =
        completedCleanly &&
        errorCode === null &&
        statusCode !== null &&
        statusCode >= 200 &&
        statusCode < 300
      resolve({ ok, statusCode, errorCode, durationMs: Date.now() - start, retryAfter })
    }

    const bareHost = syntax.url.hostname.replace(/^\[|\]$/g, '')
    // Pin the validated DNS addresses and reject redirects to defend against DNS rebinding SSRF.
    const req = transport.request(
      syntax.url,
      {
        method: 'POST',
        headers,
        timeout: remainingMs,
        servername: isHttps && isIP(bareHost) === 0 ? bareHost : undefined,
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
        if (statusCode >= 200 && statusCode < 300) {
          finish(statusCode, null, true, res.headers['retry-after']?.toString() ?? null)
          res.destroy()
          return
        }
        consumeDeliveryResponse(res, req, MAX_RESPONSE_BYTES, finish)
      },
    )

    const hardTimer = setTimeout(() => {
      finish(null, 'timeout', false)
      req.destroy()
    }, remainingMs)
    req.on('timeout', () => {
      finish(null, 'timeout', false)
      req.destroy()
    })
    req.on('error', () => finish(null, 'network_error', false))
    req.on('abort', () => finish(null, 'request_aborted', false))
    req.write(input.body)
    req.end()
  })
}
