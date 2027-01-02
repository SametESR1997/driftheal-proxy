import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'

const cliEntry = resolve('packages/cli/dist/index.js')

async function runCli(
  args: string[],
  env: Record<string, string | undefined>,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [cliEntry, ...args], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8') })
    child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8') })
    child.once('close', (code) => resolvePromise({ code, stdout, stderr }))
  })
}

describe('driftheal CLI commands and exit codes', () => {
  it('routes commands, enforces exit codes 0/1/2/3/4, saves 0600 config, and validates --data and IDs', async () => {
    const xdgDir = await mkdtemp(join(tmpdir(), 'driftheal-cli-test-'))
    const requests: Array<{ method: string; url: string; auth: string | undefined; body: string }> = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (chunk: Buffer) => chunks.push(chunk))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        requests.push({ method: req.method ?? '', url: req.url ?? '', auth: req.headers.authorization, body })
        res.setHeader('content-type', 'application/json')
        if (req.url === '/api/auth/me') {
          if (req.headers.authorization?.includes('bad_auth')) {
            res.writeHead(401)
            res.end(JSON.stringify({ error: 'unauthorized' }))
            return
          }
          res.writeHead(200)
          res.end(JSON.stringify({ user: { id: 'u1', email: 'cli@example.com' } }))
          return
        }
        if (req.url === '/api/endpoints' && req.method === 'GET') {
          res.writeHead(200)
          res.end(JSON.stringify({ endpoints: [{ id: 'ep_1', name: 'Orders' }] }))
          return
        }
        if (req.url === '/api/events/missing_id' && req.method === 'GET') {
          res.writeHead(404)
          res.end(JSON.stringify({ error: 'not_found' }))
          return
        }
        res.writeHead(200)
        res.end(JSON.stringify({ ok: true }))
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const apiUrl = `http://127.0.0.1:${address.port}`
    const baseEnv = { XDG_CONFIG_HOME: xdgDir, LANG: 'en_US.UTF-8', DRIFTHEAL_API_TOKEN: undefined }

    try {
      // Help -> exit 0
      const help = await runCli(['--help'], baseEnv)
      assert.equal(help.code, 0)
      assert.match(help.stdout, /tunnel open/)

      // Not logged in -> exit 3
      const noAuth = await runCli(['endpoints', 'list'], baseEnv)
      assert.equal(noAuth.code, 3)

      // schema validate valid -> 0, invalid payload -> 1
      const schemaOk = await runCli([
        'schema', 'validate', '--json',
        '--data', JSON.stringify({ schema: { type: 'object', required: ['id'] }, payload: { id: '1' } }),
      ], baseEnv)
      assert.equal(schemaOk.code, 0)
      assert.equal((JSON.parse(schemaOk.stdout) as { valid: boolean }).valid, true)

      const schemaFail = await runCli([
        'schema', 'validate', '--json',
        '--data', JSON.stringify({ schema: { type: 'object', required: ['id'] }, payload: {} }),
      ], baseEnv)
      assert.equal(schemaFail.code, 1)
      assert.equal((JSON.parse(schemaFail.stdout) as { valid: boolean }).valid, false)

      // Login with DRIFTHEAL_API_TOKEN saves config with 0600 permissions
      const validToken = `dhp_${'A'.repeat(43)}`
      const login = await runCli(['auth', 'login', '--api-url', apiUrl], {
        ...baseEnv,
        DRIFTHEAL_API_TOKEN: validToken,
      })
      assert.equal(login.code, 0, login.stderr)
      const configPath = join(xdgDir, 'driftheal', 'config.json')
      const configStat = await stat(configPath)
      assert.equal(configStat.mode & 0o777, 0o600)
      const saved = JSON.parse(await readFile(configPath, 'utf8')) as { apiUrl: string; token: string }
      assert.equal(saved.apiUrl, apiUrl)
      assert.equal(saved.token, validToken)

      // Loosen permissions and confirm loadConfig repairs to 0600
      await chmod(configPath, 0o644)
      const list = await runCli(['endpoints', 'list', '--json'], baseEnv)
      assert.equal(list.code, 0, list.stderr)
      assert.equal((await stat(configPath)).mode & 0o777, 0o600)

      // Documented events list filters must be forwarded in query string.
      const filteredEvents = await runCli(['events', 'list', '--status', 'dlq', '--limit', '10', '--json'], baseEnv)
      assert.equal(filteredEvents.code, 0, filteredEvents.stderr)
      const eventsReq = requests.find((req) => req.url.startsWith('/api/events?'))
      assert.ok(eventsReq, 'expected filtered /api/events query request')
      assert.match(eventsReq.url, /status=dlq/)
      assert.match(eventsReq.url, /limit=10/)

      // Reject sending stored token to a different origin via --api-url override.
      const mismatch = await runCli(['auth', 'whoami', '--api-url', 'https://attacker.example'], baseEnv)
      assert.equal(mismatch.code, 2)
      assert.match(mismatch.stderr, /api_url_origin_mismatch/)

      // requireId rejects missing or invalid IDs -> exit 2
      const missingId = await runCli(['endpoints', 'get'], baseEnv)
      assert.equal(missingId.code, 2)
      const badId = await runCli(['events', 'get', '../etc/passwd'], baseEnv)
      assert.equal(badId.code, 2)

      // Invalid --data JSON -> exit 2; missing --data on POST -> exit 2
      const badJson = await runCli(['endpoints', 'create', '--data', '{invalid'], baseEnv)
      assert.equal(badJson.code, 2)
      const missingData = await runCli(['endpoints', 'create'], baseEnv)
      assert.equal(missingData.code, 2)

      // Unknown command -> exit 2
      const unknown = await runCli(['endpoints', 'explode'], baseEnv)
      assert.equal(unknown.code, 2)

      // API 404 -> exit 4
      const notFound = await runCli(['events', 'get', 'missing_id'], baseEnv)
      assert.equal(notFound.code, 4)

      // Corrupted config -> exit 3
      await writeFile(configPath, '{"apiUrl":123}', 'utf8')
      const badConfig = await runCli(['endpoints', 'list'], baseEnv)
      assert.equal(badConfig.code, 3)

      // 401 auth error -> exit 3
      await writeFile(configPath, JSON.stringify({ apiUrl, token: `dhp_${'bad_auth'.padEnd(43, 'x')}` }), 'utf8')
      const unauthorized = await runCli(['auth', 'whoami'], baseEnv)
      assert.equal(unauthorized.code, 3)

      // Logout -> exit 0
      const logout = await runCli(['auth', 'logout'], baseEnv)
      assert.equal(logout.code, 0)
    } finally {
      server.close()
      await once(server, 'close')
      await rm(xdgDir, { recursive: true, force: true })
    }
  })
})
