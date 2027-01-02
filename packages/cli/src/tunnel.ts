import { WebSocket } from 'ws'

const MAX_TUNNEL_BODY_BYTES = 1024 * 1024
const LOCAL_TARGET_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])
const FORWARDED_HEADERS = new Set([
  'content-type', 'content-length', 'user-agent', 'x-driftheal-event-id', 'x-idempotency-key',
  'x-driftheal-mode', 'x-driftheal-drift-severity', 'x-driftheal-drift-id',
  'x-driftheal-target-secret', 'x-request-id', 'webhook-id', 'x-shopify-topic',
  'x-shopify-shop-domain', 'x-shopify-webhook-id', 'x-shopify-api-version', 'stripe-webhook-attempt',
])

export type TunnelResultMessage = {
  type: 'deliver_result'
  requestId: string
  statusCode: number | null
  errorCode: string | null
}

type TunnelDelivery = {
  type: 'deliver'
  requestId: string
  method: 'POST'
  headers: Record<string, unknown>
  bodyBase64: string
  eventId: string
}

export function validateLocalTarget(value: string): URL {
  let target: URL
  try { target = new URL(value) } catch { throw new Error('invalid_local_target') }
  if (!['http:', 'https:'].includes(target.protocol) || !LOCAL_TARGET_HOSTS.has(target.hostname.toLowerCase()) ||
      target.username || target.password || target.search || target.hash) {
    throw new Error('invalid_local_target')
  }
  return target
}

function readHeaders(input: Record<string, unknown>, bodyLength: number): Headers {
  const headers = new Headers()
  for (const [rawName, rawValue] of Object.entries(input)) {
    const name = rawName.toLowerCase()
    if (!FORWARDED_HEADERS.has(name) || typeof rawValue !== 'string' || rawValue.length > 4096 || /[\r\n\0]/.test(rawValue)) {
      continue
    }
    if (name === 'content-length' && rawValue !== String(bodyLength)) continue
    headers.set(name, rawValue)
  }
  headers.set('content-length', String(bodyLength))
  return headers
}

function isDeliveryMessage(value: unknown): value is TunnelDelivery {
  if (!value || typeof value !== 'object') return false
  const record = value as Record<string, unknown>
  return record.type === 'deliver' && typeof record.requestId === 'string' &&
    /^[0-9a-f-]{36}$/i.test(record.requestId) && record.method === 'POST' &&
    Boolean(record.headers) && typeof record.headers === 'object' && !Array.isArray(record.headers) &&
    typeof record.bodyBase64 === 'string' && record.bodyBase64.length <= Math.ceil(MAX_TUNNEL_BODY_BYTES / 3) * 4 &&
    typeof record.eventId === 'string' && record.eventId.length <= 128
}

export async function handleTunnelDeliveryMessage(
  text: string,
  targetUrl: URL,
  send: (result: TunnelResultMessage) => void,
): Promise<boolean> {
  let message: unknown
  try { message = JSON.parse(text) } catch { return false }
  if (!isDeliveryMessage(message)) return false
  const body = Buffer.from(message.bodyBase64, 'base64')
  if (body.byteLength > MAX_TUNNEL_BODY_BYTES || body.toString('base64') !== message.bodyBase64) return false
  try {
    const response = await fetch(targetUrl, {
      method: message.method,
      headers: readHeaders(message.headers, body.byteLength),
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(8_000),
    })
    await response.body?.cancel().catch(() => {})
    send({ type: 'deliver_result', requestId: message.requestId, statusCode: response.status, errorCode: null })
    return true
  } catch {
    send({ type: 'deliver_result', requestId: message.requestId, statusCode: null, errorCode: 'local_network_error' })
    return true
  }
}

type TunnelConfig = { apiUrl: string; token: string }

export async function runTunnel(
  config: TunnelConfig,
  endpointId: string,
  targetValue: string,
  messages: { connected: string; reconnecting: string },
): Promise<void> {
  if (!/^[0-9a-f-]{36}$/i.test(endpointId)) throw new Error('invalid_endpoint_id')
  const targetUrl = validateLocalTarget(targetValue)
  const apiUrl = new URL(config.apiUrl)
  apiUrl.protocol = apiUrl.protocol === 'https:' ? 'wss:' : 'ws:'
  apiUrl.pathname = `${apiUrl.pathname.replace(/\/$/, '')}/api/tunnels/${endpointId}`
  apiUrl.search = ''
  apiUrl.hash = ''

  let stopped = false
  let activeSocket: WebSocket | null = null
  const sleepCancel: { fn: (() => void) | null } = { fn: null }
  let fatalError: Error | null = null
  const stop = () => {
    stopped = true
    sleepCancel.fn?.()
    activeSocket?.close(1000, 'CLI stopped')
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
  let attempt = 0
  try {
    while (!stopped) {
      await new Promise<void>((resolve) => {
        const socket = new WebSocket(apiUrl, {
          headers: { authorization: `Bearer ${config.token}` },
          handshakeTimeout: 15_000,
          perMessageDeflate: false,
          maxPayload: 2 * 1024 * 1024,
        })
        activeSocket = socket
        let ready = false
        socket.on('unexpected-response', (_req, res) => {
          const status = res.statusCode ?? 0
          res.resume()
          if (status === 401 || status === 403 || status === 404) {
            const err = new Error(`${status}:tunnel_rejected`) as NodeJS.ErrnoException
            err.code = status === 404 ? 'api' : 'auth'
            fatalError = err
            stopped = true
          }
          socket.terminate()
          if (activeSocket === socket) activeSocket = null
          resolve()
        })
        socket.on('open', () => {
          attempt = 0
        })
        socket.on('message', (data) => {
          const text = Buffer.isBuffer(data) ? data.toString('utf8') : String(data)
          if (!ready) {
            try {
              const first = JSON.parse(text) as Record<string, unknown>
              if (first.type === 'ready' && first.endpointId === endpointId) {
                ready = true
                process.stderr.write(`${messages.connected}\n`)
              }
            } catch { return }
            if (!ready) return
            return
          }
          void handleTunnelDeliveryMessage(text, targetUrl, (result) => {
            if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(result))
          })
        })
        socket.on('close', () => {
          if (activeSocket === socket) activeSocket = null
          resolve()
        })
        socket.on('error', () => {})
      })
      if (fatalError) throw fatalError
      if (stopped) break
      attempt += 1
      process.stderr.write(`${messages.reconnecting}\n`)
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          sleepCancel.fn = null
          resolve()
        }, Math.min(30_000, 500 * 2 ** Math.min(attempt, 6)))
        sleepCancel.fn = () => {
          clearTimeout(timer)
          sleepCancel.fn = null
          resolve()
        }
      })
    }
  } finally {
    sleepCancel.fn?.()
    process.off('SIGINT', stop)
    process.off('SIGTERM', stop)
  }
}
