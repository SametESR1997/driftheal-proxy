import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createConnection } from 'node:net'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { MAX_HTTP_HEADER_BYTES } from './http.ts'

async function sendRawRequest(port: number, request: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: '127.0.0.1', port })
    let response = ''
    let settled = false
    const finish = (error?: Error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      if (error) reject(error)
      else resolve(response)
    }
    const timer = setTimeout(() => finish(new Error('raw HTTP request timed out')), 2_000)
    socket.on('connect', () => socket.write(request))
    socket.on('data', (chunk) => { response += chunk.toString('latin1') })
    socket.on('end', () => finish())
    socket.on('close', () => finish())
    socket.on('error', (error) => finish(error))
  })
}

describe('Node HTTP parser boundary', () => {
  it('rejects ambiguous framing, folded header injection, and oversized request headers', async () => {
    const app = new Hono().get('/', (c) => c.text('ok'))
    const server = serve({
      fetch: app.fetch,
      hostname: '127.0.0.1',
      port: 0,
      serverOptions: { maxHeaderSize: MAX_HTTP_HEADER_BYTES },
    })
    await once(server, 'listening')
    const port = (server.address() as AddressInfo).port
    try {
      const conflictingFraming = await sendRawRequest(
        port,
        'POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
      )
      assert.match(conflictingFraming, /^HTTP\/1\.1 400\b/)

      const foldedHeader = await sendRawRequest(
        port,
        'GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: safe\r\n injected: value\r\n\r\n',
      )
      assert.match(foldedHeader, /^HTTP\/1\.1 400\b/)

      const oversizedHeader = await sendRawRequest(
        port,
        `GET / HTTP/1.1\r\nHost: localhost\r\nX-Large: ${'a'.repeat(MAX_HTTP_HEADER_BYTES + 1)}\r\n\r\n`,
      )
      assert.match(oversizedHeader, /^HTTP\/1\.1 431\b/)
    } finally {
      server.close()
    }
  })
})
