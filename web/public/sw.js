const SHELL_CACHE = 'driftheal-shell-v12'
const SHELL_ASSETS = [
  '/',
  '/manifest.webmanifest',
  '/favicon-32.png',
  '/logo.png',
  '/icon-192.png',
  '/icon-512.png',
  '/icons/endpoints.png',
  '/icons/events.png',
  '/icons/rules.png',
  '/icons/privacy.png',
  '/icons/settings.png',
  '/icons/rules-detail.png',
]

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => cache.addAll(SHELL_ASSETS)),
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
  // Never cache API, auth, or webhook payloads in the browser cache.
  if (
    event.request.method !== 'GET' ||
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/w/') ||
    url.pathname.startsWith('/webhooks/')
  ) {
    return
  }
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request).then((res) => res || caches.match('/'))),
  )
})
