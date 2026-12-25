import { readFile } from 'node:fs/promises'
import pg from 'pg'

// Prefer the direct (non-pooled) connection string for DDL migrations on Neon.
const databaseUrl = process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL
if (!databaseUrl) {
  console.error('DATABASE_URL_UNPOOLED or DATABASE_URL is required to run migrations')
  process.exit(1)
}
const connectionMode = process.env.DATABASE_URL_UNPOOLED ? 'direct' : 'default'

const sql = await readFile(new URL('../../db/001_init.sql', import.meta.url), 'utf8')
const pool = new pg.Pool({ connectionString: databaseUrl })
const client = await pool.connect()

try {
  await client.query('BEGIN')
  await client.query(sql)
  await client.query('COMMIT')
  console.log(`Migration 001_init.sql applied successfully (${connectionMode} connection)`)
} catch (err) {
  await client.query('ROLLBACK')
  console.error('Migration failed:', err instanceof Error ? err.message : 'unknown_error')
  process.exitCode = 1
} finally {
  client.release()
  await pool.end()
}
