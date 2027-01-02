import { readFile } from 'node:fs/promises'
import { extname, join, resolve, sep } from 'node:path'
import type { Env, Hono } from 'hono'

const STATIC_EXTENSIONS = new Set([
  '.css', '.html', '.ico', '.jpeg', '.jpg', '.js', '.json', '.png', '.svg', '.webmanifest', '.webp', '.woff', '.woff2',
])
const LEGAL_PATHS = new Set(['/terms', '/privacy', '/disclaimer'])
const SERVER_OWNED_PREFIXES = ['/api', '/w', '/webhooks']
const CONTENT_TYPES: Record<string, string> = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.jpeg': 'image/jpeg',
  '.jpg': 'image/jpeg',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
}

/** Serve only built public assets and HTML navigations to the SPA shell. */
export function registerStaticRoutes<E extends Env>(app: Hono<E>, publicRoot: string): void {
  const absoluteRoot = resolve(publicRoot)
  app.use('/*', async (c, next) => {
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD') return next()
    let pathname: string
    try {
      pathname = decodeURIComponent(new URL(c.req.url).pathname)
    } catch {
      return c.notFound()
    }
    if (SERVER_OWNED_PREFIXES.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`))) {
      return next()
    }
    if (pathname.split('/').some((segment) => segment.startsWith('.') && segment.length > 1)) return c.notFound()
    const extension = extname(pathname).toLowerCase()
    if (extension && !STATIC_EXTENSIONS.has(extension)) return c.notFound()
    if (!extension) return next()
    const filePath = resolve(absoluteRoot, `.${pathname}`)
    if (!filePath.startsWith(`${absoluteRoot}${sep}`)) return c.notFound()
    try {
      const contents = await readFile(filePath)
      c.header('Content-Type', CONTENT_TYPES[extension] ?? 'application/octet-stream')
      c.header('X-Content-Type-Options', 'nosniff')
      if (pathname.startsWith('/assets/')) {
        c.header('Cache-Control', 'public, max-age=31536000, immutable')
      } else if (extension === '.html' || extension === '.webmanifest' || pathname === '/sw.js' || pathname === '/theme-init.js') {
        c.header('Cache-Control', 'no-cache')
      } else {
        c.header('Cache-Control', 'public, max-age=3600')
      }
      if (c.req.method === 'HEAD') return c.body(null)
      return c.body(new Uint8Array(contents))
    } catch {
      return next()
    }
  })

  app.get('*', async (c) => {
    const pathname = new URL(c.req.url).pathname
    if (SERVER_OWNED_PREFIXES.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`))) {
      return c.notFound()
    }
    if (pathname.split('/').some((segment) => segment.startsWith('.') && segment.length > 1)) return c.notFound()
    const isLegalPage = LEGAL_PATHS.has(pathname)
    if (extname(pathname) || (!isLegalPage && !c.req.header('accept')?.includes('text/html'))) return c.notFound()
    try {
      c.header('Cache-Control', 'no-cache')
      return c.html(await readFile(join(publicRoot, 'index.html'), 'utf8'))
    } catch {
      return c.notFound()
    }
  })
}
