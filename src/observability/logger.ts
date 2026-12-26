import { maskForLogOrAi, redactFreeText } from '../webhook/mask.ts'

export type LogLevel = 'DEBUG' | 'INFO' | 'WARN' | 'ERROR'

const LEVEL_RANK: Record<LogLevel, number> = {
  DEBUG: 10,
  INFO: 20,
  WARN: 30,
  ERROR: 40,
}

export interface LogEntry {
  component: string
  operation: string
  message?: string
  requestId?: string
  eventId?: string
  outcome?: string
  durationMs?: number
  errorCode?: string
  meta?: Record<string, unknown>
}

export interface Logger {
  debug(entry: LogEntry): void
  info(entry: LogEntry): void
  warn(entry: LogEntry): void
  error(entry: LogEntry): void
}

const FORBIDDEN_LOG_KEYS = new Set([
  'rawbody',
  'raw_body',
  'transformedbody',
  'transformed_body',
  'payload',
  'password',
  'passwordhash',
  'password_hash',
  'authorization',
  'cookie',
  'secret',
  'signingsecret',
  'signing_secret',
  'apikey',
  'api_key',
  'databaseurl',
  'database_url',
  'masterkey',
  'master_key',
  'token',
])

export function sanitizeErrorCode(err: unknown): string {
  if (typeof err === 'string') {
    const cleaned = err.trim().replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 64)
    return cleaned || 'unknown_error'
  }
  if (err instanceof Error) {
    const maybeCode = (err as Error & { code?: unknown }).code
    if (typeof maybeCode === 'string' && /^[A-Za-z0-9_-]{1,32}$/.test(maybeCode)) {
      return maybeCode
    }
    const name = err.name.replace(/[^A-Za-z0-9_]/g, '').slice(0, 32)
    return name || 'error'
  }
  return 'unknown_error'
}

export function createLogger(options?: {
  minLevel?: LogLevel
  sink?: (line: string) => void
  json?: boolean
}): Logger {
  const envLevel = (process.env.LOG_LEVEL ?? 'INFO').toUpperCase() as LogLevel
  const minLevel: LogLevel =
    options?.minLevel ?? (envLevel in LEVEL_RANK ? envLevel : 'INFO')
  const sink = options?.sink ?? ((line: string) => process.stdout.write(`${line}\n`))
  const json = options?.json ?? true

  const emit = (level: LogLevel, entry: LogEntry) => {
    if (LEVEL_RANK[level] < LEVEL_RANK[minLevel]) return

    const record: Record<string, unknown> = {
      timestamp: new Date().toISOString(),
      level,
      component: entry.component,
      operation: entry.operation,
    }
    if (entry.requestId) record.requestId = entry.requestId
    if (entry.eventId) record.eventId = entry.eventId
    if (entry.outcome) record.outcome = entry.outcome
    if (typeof entry.durationMs === 'number' && Number.isFinite(entry.durationMs)) {
      record.durationMs = Math.round(entry.durationMs)
    }
    if (entry.errorCode) record.errorCode = sanitizeErrorCode(entry.errorCode)
    if (entry.message) record.message = redactFreeText(entry.message)

    if (entry.meta) {
      const safeMeta: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(entry.meta)) {
        if (FORBIDDEN_LOG_KEYS.has(k.toLowerCase())) {
          safeMeta[k] = '[REDACTED]'
        } else {
          safeMeta[k] = maskForLogOrAi(v)
        }
      }
      record.meta = safeMeta
    }

    if (json) {
      sink(JSON.stringify(record))
    } else {
      sink(
        `[${record.timestamp}] ${level} ${entry.component}.${entry.operation}` +
          (entry.outcome ? ` outcome=${entry.outcome}` : '') +
          (entry.durationMs !== undefined ? ` durationMs=${Math.round(entry.durationMs)}` : '') +
          (entry.errorCode ? ` errorCode=${String(record.errorCode)}` : ''),
      )
    }
  }

  return {
    debug: (entry) => emit('DEBUG', entry),
    info: (entry) => emit('INFO', entry),
    warn: (entry) => emit('WARN', entry),
    error: (entry) => emit('ERROR', entry),
  }
}

export const defaultLogger = createLogger({
  json: process.env.NODE_ENV === 'production' || process.env.LOG_FORMAT !== 'text',
})
