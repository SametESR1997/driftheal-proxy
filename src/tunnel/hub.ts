import { randomUUID } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import { WebSocket, WebSocketServer } from 'ws'
import { sha256Hex } from '../crypto/secrets.ts'
import { defaultLogger, sanitizeErrorCode } from '../observability/logger.ts'
import { buildDeliveryHeaders, deliverWebhookSafely, type DeliveryResponse } from '../delivery/ssrf.ts'
import type { DriftHealStore, EndpointTargetKind } from '../store/types.ts'

const MAX_TUNNEL_SESSION_MS = 60 * 60_000
const TUNNEL_DELIVERY_TIMEOUT_MS = 12_000
const MAX_PENDING_DELIVERIES = 20
const MAX_TUNNEL_PAYLOAD_BYTES = 2 * 1024 * 1024

type TunnelDeliveryInput = {
  endpointId: string
  targetKind: EndpointTargetKind
  targetUrl: string
  body: Uint8Array
  contentType: string
  eventId: string
  idempotencyKey?: string | null
  safeHeaders?: Record<string, string>
  targetSecret?: string
  policy?: { allowHttpForDev?: boolean }
  driftContext?: { severity: 'critical' | 'high' | 'low'; driftId: string }
}

type TunnelRequestMessage = {
  type: 'deliver'
  requestId: string
  method: 'POST'
  headers: Record<string, string>
  bodyBase64: string
  eventId: string
}

type TunnelConnection = {
  endpointId: string
  ownerId: string
  tokenHash: string
  socket: WebSocket
  expiresAtIso: string
  expiresTimer: NodeJS.Timeout
  alive: boolean
  pending: number
}

type PendingDelivery = {
  connection: TunnelConnection
  startedAt: number
  timer: NodeJS.Timeout
  resolve: (result: DeliveryResponse) => void
}

function rejectUpgrade(socket: Duplex, status: number, label: string): void {
  if (socket.destroyed) return
  socket.write(`HTTP/1.1 ${status} ${label}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
  socket.destroy()
}

function rawDataToBuffer(data: Buffer | ArrayBuffer | Buffer[]): Buffer {
  if (Array.isArray(data)) return Buffer.concat(data)
  return Buffer.isBuffer(data) ? data : Buffer.from(data)
}

export class TunnelHub {
  private readonly store: DriftHealStore
  private readonly nowMs: () => number
  private readonly wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_TUNNEL_PAYLOAD_BYTES,
    perMessageDeflate: false,
  })
  private readonly connections = new Map<string, TunnelConnection>()
  private readonly pending = new Map<string, PendingDelivery>()
  private readonly heartbeatTimer: NodeJS.Timeout

  constructor(store: DriftHealStore, nowMs: () => number = Date.now) {
    this.store = store
    this.nowMs = nowMs
    this.heartbeatTimer = setInterval(() => {
      void this.heartbeat().catch((err: unknown) => {
        defaultLogger.error({
          component: 'tunnel', operation: 'heartbeat', outcome: 'error',
          errorCode: sanitizeErrorCode(err),
        })
      })
    }, 30_000)
    this.heartbeatTimer.unref()
  }

  async handleUpgrade(request: IncomingMessage, socket: Duplex, head: Buffer): Promise<boolean> {
    let pathname: string
    try { pathname = new URL(request.url ?? '/', 'http://driftheal.invalid').pathname } catch {
      rejectUpgrade(socket, 400, 'Bad Request')
      return true
    }
    const endpointMatch = /^\/api\/tunnels\/([0-9a-f-]{36})$/.exec(pathname)
    if (!endpointMatch) return false
    const endpointId = endpointMatch[1]
    const origin = request.headers.origin
    if (origin) {
      let originHost = ''
      let originProtocol = ''
      try {
        const parsedOrigin = new URL(origin)
        originHost = parsedOrigin.host.toLowerCase()
        originProtocol = parsedOrigin.protocol
      } catch {
        rejectUpgrade(socket, 403, 'Forbidden')
        return true
      }
      const forwardedProtoHeader = request.headers['x-forwarded-proto']
      const forwardedProto = (Array.isArray(forwardedProtoHeader)
        ? forwardedProtoHeader[0]
        : forwardedProtoHeader)?.split(',')[0]?.trim().toLowerCase()
      if (!['https:', 'http:'].includes(originProtocol) || !request.headers.host ||
          originHost !== request.headers.host.toLowerCase() ||
          (forwardedProto && originProtocol !== forwardedProto + ':')) {
        rejectUpgrade(socket, 403, 'Forbidden')
        return true
      }
    }
    const authorization = request.headers.authorization ?? ''
    const token = /^Bearer (dhp_[A-Za-z0-9_-]{40,60})$/.exec(authorization)?.[1]
    if (!token) {
      rejectUpgrade(socket, 401, 'Unauthorized')
      return true
    }
    const nowIso = new Date(this.nowMs()).toISOString()
    const record = await this.store.findApiToken(sha256Hex(token), nowIso)
    if (!record || !record.scopes.includes('tunnels:open')) {
      rejectUpgrade(socket, 403, 'Forbidden')
      return true
    }
    const user = await this.store.findUserById(record.ownerId)
    const endpoint = await this.store.findEndpointForOwner(endpointId, record.ownerId)
    if (!user || user.erasedAtIso || !endpoint || !endpoint.active || endpoint.targetKind !== 'cli_tunnel') {
      rejectUpgrade(socket, 404, 'Not Found')
      return true
    }

    this.wss.handleUpgrade(request, socket, head, (client) => {
      if (this.connections.has(endpointId)) {
        client.close(1013, 'Tunnel already connected')
        return
      }
      const expiresAtIso = new Date(this.nowMs() + MAX_TUNNEL_SESSION_MS).toISOString()
      const connection: TunnelConnection = {
        endpointId,
        ownerId: record.ownerId,
        tokenHash: sha256Hex(token),
        socket: client,
        expiresAtIso,
        expiresTimer: setTimeout(() => client.close(4008, 'Tunnel session expired'), MAX_TUNNEL_SESSION_MS),
        alive: true,
        pending: 0,
      }
      connection.expiresTimer.unref()
      this.connections.set(endpointId, connection)
      client.on('pong', () => { connection.alive = true })
      client.on('message', (data) => this.handleMessage(connection, data))
      client.on('close', () => this.disconnect(connection, 'tunnel_disconnected'))
      client.on('error', () => this.disconnect(connection, 'tunnel_network_error'))
      client.send(JSON.stringify({ type: 'ready', endpointId, expiresAtIso }))
    })
    return true
  }

  async deliver(input: TunnelDeliveryInput): Promise<DeliveryResponse> {
    if (input.targetKind !== 'cli_tunnel') return deliverWebhookSafely(input)
    const startedAt = this.nowMs()
    const connection = this.connections.get(input.endpointId)
    if (!connection || connection.socket.readyState !== WebSocket.OPEN) {
      return { ok: false, statusCode: null, errorCode: 'tunnel_offline', durationMs: 0 }
    }
    if (connection.pending >= MAX_PENDING_DELIVERIES) {
      return { ok: false, statusCode: null, errorCode: 'tunnel_busy', durationMs: 0 }
    }

    const requestId = randomUUID()
    const headers = buildDeliveryHeaders({
      contentType: input.contentType,
      bodyLength: input.body.byteLength,
      eventId: input.eventId,
      idempotencyKey: input.idempotencyKey,
      safeHeaders: input.safeHeaders,
      targetSecret: input.targetSecret,
      driftContext: input.driftContext,
    })
    const message: TunnelRequestMessage = {
      type: 'deliver',
      requestId,
      method: 'POST',
      headers: Object.fromEntries(Object.entries(headers).map(([key, value]) => [key, String(value)])),
      bodyBase64: Buffer.from(input.body).toString('base64'),
      eventId: input.eventId,
    }

    return await new Promise<DeliveryResponse>((resolve) => {
      const timer = setTimeout(() => {
        this.finishPending(requestId, {
          ok: false,
          statusCode: null,
          errorCode: 'tunnel_timeout',
          durationMs: Math.max(0, this.nowMs() - startedAt),
        })
      }, TUNNEL_DELIVERY_TIMEOUT_MS)
      timer.unref()
      this.pending.set(requestId, { connection, startedAt, timer, resolve })
      connection.pending += 1
      try {
        connection.socket.send(JSON.stringify(message), (error) => {
          if (error) this.finishPending(requestId, {
            ok: false,
            statusCode: null,
            errorCode: 'tunnel_send_failed',
            durationMs: Math.max(0, this.nowMs() - startedAt),
          })
        })
      } catch {
        this.finishPending(requestId, {
          ok: false,
          statusCode: null,
          errorCode: 'tunnel_send_failed',
          durationMs: Math.max(0, this.nowMs() - startedAt),
        })
      }
    })
  }

  close(): void {
    clearInterval(this.heartbeatTimer)
    for (const connection of this.connections.values()) connection.socket.close(1001, 'Server shutting down')
    for (const [requestId] of this.pending) this.finishPending(requestId, {
      ok: false, statusCode: null, errorCode: 'tunnel_server_shutdown', durationMs: 0,
    })
    this.wss.close()
  }

  private handleMessage(connection: TunnelConnection, data: Buffer | ArrayBuffer | Buffer[]): void {
    const payload = rawDataToBuffer(data)
    if (payload.byteLength > 64 * 1024) return
    let body: unknown
    try { body = JSON.parse(payload.toString('utf8')) } catch { return }
    if (!body || typeof body !== 'object') return
    const record = body as Record<string, unknown>
    if (record.type !== 'deliver_result' || typeof record.requestId !== 'string') return
    const pending = this.pending.get(record.requestId)
    if (!pending || pending.connection !== connection) return
    if (record.statusCode === null && record.errorCode === 'local_network_error') {
      this.finishPending(record.requestId, {
        ok: false,
        statusCode: null,
        errorCode: 'local_network_error',
        durationMs: Math.max(0, this.nowMs() - pending.startedAt),
      })
      return
    }
    if (typeof record.statusCode !== 'number' || !Number.isInteger(record.statusCode) ||
        record.statusCode < 100 || record.statusCode > 599) return
    const statusCode = record.statusCode
    const errorCode = statusCode >= 200 && statusCode < 300
      ? null
      : statusCode >= 300 && statusCode < 400 ? 'redirect_blocked' : `http_${statusCode}`
    this.finishPending(record.requestId, {
      ok: errorCode === null,
      statusCode,
      errorCode,
      durationMs: Math.max(0, this.nowMs() - pending.startedAt),
    })
  }

  private finishPending(requestId: string, result: DeliveryResponse): void {
    const pending = this.pending.get(requestId)
    if (!pending) return
    clearTimeout(pending.timer)
    this.pending.delete(requestId)
    pending.connection.pending = Math.max(0, pending.connection.pending - 1)
    pending.resolve(result)
  }

  private disconnect(connection: TunnelConnection, errorCode: string): void {
    clearTimeout(connection.expiresTimer)
    if (this.connections.get(connection.endpointId) === connection) this.connections.delete(connection.endpointId)
    for (const [requestId, pending] of this.pending) {
      if (pending.connection === connection) {
        this.finishPending(requestId, {
          ok: false,
          statusCode: null,
          errorCode,
          durationMs: Math.max(0, this.nowMs() - pending.startedAt),
        })
      }
    }
  }

  private async heartbeat(): Promise<void> {
    for (const connection of this.connections.values()) {
      if (!connection.alive) {
        connection.socket.terminate()
        continue
      }
      try {
        const [token, endpoint] = await Promise.all([
          this.store.findApiToken(connection.tokenHash, new Date(this.nowMs()).toISOString(), { touchLastUsed: false }),
          this.store.findEndpointForOwner(connection.endpointId, connection.ownerId),
        ])
        if (!token || !token.scopes.includes('tunnels:open') || !endpoint || !endpoint.active || endpoint.targetKind !== 'cli_tunnel') {
          connection.socket.close(1008, 'Tunnel authorization expired')
          continue
        }
        connection.alive = false
        if (connection.socket.readyState === WebSocket.OPEN) connection.socket.ping()
      } catch (err) {
        defaultLogger.warn({
          component: 'tunnel', operation: 'heartbeat_connection', outcome: 'error',
          errorCode: sanitizeErrorCode(err), meta: { endpointId: connection.endpointId },
        })
      }
    }
  }
}
