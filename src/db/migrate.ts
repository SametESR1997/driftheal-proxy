import { readdir, readFile } from 'node:fs/promises'
import pg from 'pg'
import { normalizeDatabaseUrl } from './config.ts'

// Prefer the direct (non-pooled) connection string for DDL migrations on Neon.
const rawDatabaseUrl = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL
if (!rawDatabaseUrl) {
  console.error('DATABASE_URL_UNPOOLED or DATABASE_URL is required to run migrations')
  process.exit(1)
}
const databaseUrl = normalizeDatabaseUrl(rawDatabaseUrl)
const connectionMode = process.env.DATABASE_URL_UNPOOLED ? 'direct' : 'default'

const migrationsDir = new URL('../../db/', import.meta.url)
const migrationFiles = (await readdir(migrationsDir))
  .filter((name) => name.endsWith('.sql'))
  .sort((a, b) => a.localeCompare(b))

const pool = new pg.Pool({
  connectionString: databaseUrl,
  max: 1,
  connectionTimeoutMillis: 5_000,
  idleTimeoutMillis: 30_000,
})
const client = await pool.connect()

const MIGRATION_ADVISORY_LOCK_KEY = 42_073_001

try {
  await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_KEY])
  for (const file of migrationFiles) {
    const sql = await readFile(new URL(file, migrationsDir), 'utf8')
    await client.query('BEGIN')
    try {
      await client.query(sql)
      await client.query('COMMIT')
    } catch (err) {
      await client.query('ROLLBACK')
      throw new Error(`migration_failed:${file}`, { cause: err })
    }
  }
  console.log(
    `Applied idempotent migrations (${migrationFiles.join(', ')}) successfully (${connectionMode} connection)`,
  )
} catch (err) {
  await client.query('ROLLBACK').catch(() => {})
  console.error('Migration failed:', err instanceof Error ? err.message : 'unknown_error')
  process.exitCode = 1
} finally {
  await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_KEY]).catch(() => {})
  client.release()
  await pool.end()
}
