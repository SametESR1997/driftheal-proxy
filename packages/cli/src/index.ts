#!/usr/bin/env node
import { chmod, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { message, type Locale } from './messages.js'
import { runTunnel } from './tunnel.js'

type Config = { apiUrl: string; token: string }
type Options = { json: boolean; lang: Locale; apiUrl?: string; data?: string; target?: string; params: string[] }
const configPath = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'driftheal', 'config.json')
const localeAliases: Record<string, Locale> = { en: 'en', de: 'de', 'pt-BR': 'pt-BR', 'pt-br': 'pt-BR', pt: 'pt-BR', ja: 'ja', fr: 'fr', es: 'es' }

function resolveLocale(explicit?: string): Locale {
  const candidate = explicit || process.env.LANG || Intl.DateTimeFormat().resolvedOptions().locale
  const normalized = candidate.replace(/\..*$/, '').replace('_', '-')
  return localeAliases[normalized] || localeAliases[normalized.slice(0, 2)] || 'en'
}

const EVENT_FILTER_OPTIONS = new Set(['--status', '--endpointId', '--limit', '--provider', '--q', '--from', '--to', '--cursor'])

function parseOptions(args: string[]): Options {
  const params: string[] = []
  let apiUrl: string | undefined
  let data: string | undefined
  let target: string | undefined
  let json = false
  let langArg: string | undefined
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === '--json' || arg === '--no-color') json = arg === '--json' || json
    else if (arg === '--help' || arg === '-h') params.push('help')
    else if (arg === '--api-url' || arg === '--data' || arg === '--lang' || arg === '--target') {
      const value = args[++i]
      if (!value) throw new Error(`missing_value:${arg}`)
      if (arg === '--api-url') apiUrl = value
      else if (arg === '--data') data = value
      else if (arg === '--target') target = value
      else langArg = value
    } else if (EVENT_FILTER_OPTIONS.has(arg)) {
      const value = args[++i]
      if (!value) throw new Error(`missing_value:${arg}`)
      params.push(arg, value)
    } else if (arg.startsWith('--')) throw new Error(`unknown_option:${arg}`)
    else params.push(arg)
  }
  return { json, lang: resolveLocale(langArg), apiUrl, data, target, params }
}

function resolveOverrideApiUrl(config: Config, override?: string): Config {
  if (!override) return config
  const nextUrl = validateApiUrl(override)
  const storedOrigin = new URL(config.apiUrl).origin
  const nextOrigin = new URL(nextUrl).origin
  if (nextOrigin !== storedOrigin) {
    const envToken = process.env.DRIFTHEAL_API_TOKEN?.trim()
    if (!envToken) throw new Error('api_url_origin_mismatch')
    return { apiUrl: nextUrl, token: envToken }
  }
  return { ...config, apiUrl: nextUrl }
}

async function loadConfig(): Promise<Config | null> {
  try {
    const parsed = JSON.parse(await readFile(configPath, 'utf8')) as Partial<Config>
    if (typeof parsed.apiUrl !== 'string' || typeof parsed.token !== 'string' || !parsed.token.startsWith('dhp_')) {
      throw new Error('invalid_config')
    }
    await chmod(configPath, 0o600)
    return { apiUrl: validateApiUrl(parsed.apiUrl), token: parsed.token }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw new Error('invalid_config')
  }
}

function validateApiUrl(value: string): string {
  let url: URL
  try { url = new URL(value) } catch { throw new Error('invalid_api_url') }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!['https:', ...(local ? ['http:'] : [])].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error('invalid_api_url')
  }
  return url.toString().replace(/\/$/, '')
}

async function saveConfig(config: Config): Promise<void> {
  await mkdir(dirname(configPath), { recursive: true, mode: 0o700 })
  await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 })
  await chmod(configPath, 0o600)
}

async function readHidden(promptText: string): Promise<string> {
  if (!process.stdin.isTTY || !process.stdin.setRawMode) throw new Error('interactive_tty_required')
  process.stderr.write(promptText)
  return await new Promise((resolve, reject) => {
    let value = ''
    const finish = (error?: Error) => {
      process.stdin.setRawMode(false)
      process.stdin.pause()
      process.stdin.off('data', onData)
      process.stderr.write('\n')
      if (error) reject(error)
      else resolve(value)
    }
    const onData = (chunk: Buffer) => {
      for (const char of chunk.toString('utf8')) {
        if (char === '\u0003') return finish(new Error('cancelled'))
        if (char === '\r' || char === '\n') return finish()
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1)
        else if (char >= ' ' && value.length < 256) value += char
      }
    }
    process.stdin.setRawMode(true)
    process.stdin.resume()
    process.stdin.on('data', onData)
  })
}

function output(value: unknown, json: boolean): void {
  if (json) {
    process.stdout.write(`${JSON.stringify(value)}\n`)
    return
  }
  if (Array.isArray(value) && value.length && value.every((item) => item && typeof item === 'object' && !Array.isArray(item))) {
    const rows = value as Array<Record<string, unknown>>
    const headers = Object.keys(rows[0])
    const cells = rows.map((row) => headers.map((key) => String(row[key] ?? '')))
    const widths = headers.map((header, index) => Math.min(48, Math.max(header.length, ...cells.map((row) => row[index].length))))
    const line = (row: string[]) => row.map((item, index) => item.slice(0, widths[index]).padEnd(widths[index])).join('  ')
    process.stdout.write(`${line(headers)}\n${line(widths.map((width) => '-'.repeat(width)))}\n`)
    for (const row of cells) process.stdout.write(`${line(row)}\n`)
    return
  }
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`)
}

async function api(config: Config, method: string, path: string, data?: unknown): Promise<unknown> {
  const response = await fetch(`${config.apiUrl}/api${path}`, {
    method,
    headers: { authorization: `Bearer ${config.token}`, ...(data === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(data === undefined ? {} : { body: JSON.stringify(data) }),
    signal: AbortSignal.timeout(15_000),
  })
  const body = await response.json().catch(() => ({})) as Record<string, unknown>
  if (!response.ok) {
    const error = new Error(`${response.status}:${String(body.error || body.reason || 'request_failed')}`)
    ;(error as NodeJS.ErrnoException).code = response.status === 401 || response.status === 403 ? 'auth' : 'api'
    throw error
  }
  return body
}

function requireId(value: string | undefined, what: string): string {
  if (!value || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new Error(`missing_${what}`)
  return value
}

async function run(): Promise<void> {
  const args = process.argv.slice(2)
  const options = parseOptions(args)
  const [group, action, ...rest] = options.params
  const locale = options.lang
  if (!group || group === 'help' || group === '--help') {
    process.stdout.write(`${message(locale, 'help')}\n`)
    return
  }
  if (group === 'auth' && action === 'logout') {
    await rm(configPath, { force: true })
    process.stdout.write(`${message(locale, 'loggedOut')}\n`)
    return
  }
  if (group === 'auth' && action === 'login') {
    const apiUrl = validateApiUrl(options.apiUrl || 'https://driftheal-proxy.onrender.com')
    process.stderr.write(`${message(locale, 'loginHint')}\n`)
    const token = (process.env.DRIFTHEAL_API_TOKEN || await readHidden(message(locale, 'tokenPrompt'))).trim()
    if (!/^dhp_[A-Za-z0-9_-]{40,60}$/.test(token)) throw new Error('invalid_token')
    const config = { apiUrl, token }
    await api(config, 'GET', '/auth/me')
    await saveConfig(config)
    process.stdout.write(`${message(locale, 'loggedIn')}\n`)
    return
  }
  if (group === 'tunnel' && action === 'open') {
    const loaded = await loadConfig()
    if (!loaded) throw new Error('not_logged_in')
    const config = resolveOverrideApiUrl(loaded, options.apiUrl)
    if (!options.target) throw new Error('tunnel_target_required')
    await runTunnel(config, rest[0] || '', options.target, {
      connected: message(locale, 'tunnelConnected'),
      reconnecting: message(locale, 'tunnelReconnecting'),
    })
    return
  }
  if (group === 'schema' && action === 'validate') {
    if (!options.data) throw new Error('data_required')
    const parsed = JSON.parse(options.data) as { schema?: unknown; payload?: unknown }
    if (!parsed.schema || !Object.hasOwn(parsed, 'payload')) throw new Error('schema_and_payload_required')
    const validator = new Ajv2020({ allErrors: true, strict: false, validateFormats: false }).compile(parsed.schema)
    const valid = validator(parsed.payload)
    const result = { valid, errors: valid ? [] : validator.errors?.map(({ instancePath, keyword, message: reason }) => ({ instancePath, keyword, message: reason })) || [] }
    output(result, options.json)
    if (!valid) process.exitCode = 1
    return
  }
  const loaded = await loadConfig()
  if (!loaded) throw new Error('not_logged_in')
  const config = resolveOverrideApiUrl(loaded, options.apiUrl)
  if (group === 'auth' && action === 'whoami') {
    output(await api(config, 'GET', '/auth/me'), options.json)
    return
  }

  let method = 'GET'
  let path = ''
  let body: unknown
  const data = options.data ? JSON.parse(options.data) : undefined
  if (group === 'endpoints') {
    if (action === 'list') path = '/endpoints'
    else if (action === 'get') path = `/endpoints/${requireId(rest[0], 'endpoint_id')}`
    else if (action === 'create') { method = 'POST'; path = '/endpoints'; body = data }
    else if (action === 'update') { method = 'PATCH'; path = `/endpoints/${requireId(rest[0], 'endpoint_id')}`; body = data }
    else if (action === 'delete') { method = 'DELETE'; path = `/endpoints/${requireId(rest[0], 'endpoint_id')}` }
    else throw new Error('unknown_command')
  } else if (group === 'events') {
    if (action === 'list') {
      const search = new URLSearchParams()
      for (let index = 0; index < rest.length; index += 2) if (rest[index + 1]) search.set(rest[index].replace(/^--/, ''), rest[index + 1])
      path = `/events${search.size ? `?${search}` : ''}`
    } else if (action === 'get') path = `/events/${requireId(rest[0], 'event_id')}`
    else if (action === 'replay') { method = 'POST'; path = `/events/${requireId(rest[0], 'event_id')}/replay`; body = {} }
    else throw new Error('unknown_command')
  } else if (group === 'rules') {
    if (action === 'list') path = '/rules'
    else if (action === 'test') { method = 'POST'; path = `/rules/${requireId(rest[0], 'rule_id')}/test`; body = data }
    else if (action === 'approve' || action === 'reject' || action === 'revoke') { method = 'POST'; path = `/rules/${requireId(rest[0], 'rule_id')}/${action}`; body = {} }
    else throw new Error('unknown_command')
  } else if (group === 'schema' && action === 'infer') {
    method = 'POST'; path = `/endpoints/${requireId(rest[0], 'endpoint_id')}/schema/infer`; body = data
  } else {
    throw new Error('unknown_command')
  }
  if (['POST', 'PATCH'].includes(method) && body === undefined) throw new Error('data_required_use_data')
  const result = await api(config, method, path, body)
  output(result, options.json)
}

try {
  await run()
} catch (error) {
  const locale = resolveLocale(process.argv.includes('--lang') ? process.argv[process.argv.indexOf('--lang') + 1] : undefined)
  const messageText = error instanceof Error ? error.message : 'unknown_error'
  if (messageText === 'not_logged_in') {
    process.stderr.write(`${message(locale, 'notLoggedIn')}\n`)
    process.exitCode = 3
  } else if (messageText === 'invalid_config') {
    process.stderr.write(`${message(locale, 'invalidConfig')}\n`)
    process.exitCode = 3
  } else if (messageText === 'tunnel_target_required') {
    process.stderr.write(message(locale, 'tunnelTargetRequired') + '\n')
    process.exitCode = 2
  } else if (messageText === 'invalid_local_target') {
    process.stderr.write(message(locale, 'invalidTunnelTarget') + '\n')
    process.exitCode = 2
  } else if (messageText === 'invalid_endpoint_id') {
    process.stderr.write(message(locale, 'invalidTunnelEndpoint') + '\n')
    process.exitCode = 2
  } else {
    const code = (error as NodeJS.ErrnoException)?.code
    process.stderr.write(`${message(locale, 'requestFailed')}: ${messageText}\n`)
    process.exitCode = code === 'auth' ? 3 : code === 'api' ? 4 : 2
  }
}
