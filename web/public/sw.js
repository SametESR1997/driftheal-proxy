const SHELL_CACHE = 'driftheal-shell-v17'
const SHELL_ASSETS = [
  '/',
  '/manifest.webmanifest',
  '/favicon-32.png',
  '/logo.png',
  '/icon-192.png',
  '/icon-512.png',
  '/theme-init.js',
  '/icons/endpoints.png',
  '/icons/events.png',
  '/icons/rules.png',
  '/icons/privacy.png',
  '/icons/settings.png',
  '/icons/rules-detail.png',
]

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then(async (cache) => {
      await Promise.all(
        SHELL_ASSETS.map(async (asset) => {
          const req = asset === '/'
            ? new Request(asset, { headers: { Accept: 'text/html' } })
            : new Request(asset)
          const res = await fetch(req)
          if (res.ok) await cache.put(asset, res)
        }),
      )
    }),
  )
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k))),
    ),
  )
})

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url)
  // Never intercept cross-origin, API, auth, or webhook requests.
  if (
    event.request.method !== 'GET' ||
    url.origin !== self.location.origin ||
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/w/') ||
    url.pathname.startsWith('/webhooks/')
  ) {
    return
  }
  event.respondWith(
    fetch(event.request).catch(() =>
      caches.match(event.request).then((res) =>
        res || (event.request.mode === 'navigate' ? caches.match('/') : Response.error()),
      ),
    ),
  )
})
