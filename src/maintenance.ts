export const GITHUB_REPO_URL = 'https://github.com/SametESR1997/driftheal-proxy'

export const MAINTENANCE_MESSAGE =
  'DriftHeal Proxy is temporarily unavailable while we perform critical maintenance and reliability improvements. Please try again later.'

export const MAINTENANCE_RETRY_AFTER_SEC = 300

export function parseMaintenanceRetryAfterSec(raw?: string | number): number {
  const value = typeof raw === 'number' ? raw : raw ? Number(raw.trim()) : NaN
  if (!Number.isInteger(value) || value < 30 || value > 86_400) {
    return MAINTENANCE_RETRY_AFTER_SEC
  }
  return value
}

export const MAINTENANCE_HTML = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="robots" content="noindex, nofollow" />
    <title>DriftHeal Proxy — Temporarily Unavailable</title>
    <style>
      :root {
        color-scheme: dark;
      }
      * {
        box-sizing: border-box;
      }
      body {
        margin: 0;
        min-height: 100vh;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 24px;
        background: #0b1220;
        color: #e8eefc;
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      main {
        width: 100%;
        max-width: 520px;
        background: #131c31;
        border: 1px solid #2a3a5e;
        border-radius: 16px;
        padding: 36px 32px;
        text-align: center;
        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
      }
      .icon {
        width: 56px;
        height: 56px;
        margin: 0 auto 20px;
        display: flex;
        align-items: center;
        justify-content: center;
        border-radius: 14px;
        background: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.35);
        color: #38bdf8;
      }
      .badge {
        display: inline-block;
        margin-bottom: 14px;
        padding: 4px 12px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 600;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        color: #fbbf24;
        background: rgba(251, 191, 36, 0.12);
        border: 1px solid rgba(251, 191, 36, 0.35);
      }
      h1 {
        margin: 0 0 12px;
        font-size: 24px;
        line-height: 1.25;
        font-weight: 700;
      }
      p {
        margin: 0 0 24px;
        font-size: 15px;
        line-height: 1.6;
        color: #a9b8d9;
      }
      a.button {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 11px 20px;
        border-radius: 10px;
        background: #38bdf8;
        color: #0b1220;
        font-size: 14px;
        font-weight: 600;
        text-decoration: none;
        transition: background 0.15s ease;
      }
      a.button:hover {
        background: #7dd3fc;
      }
      .repo-url {
        margin: 18px 0 0;
        font-size: 12px;
        color: #7c8fb5;
        word-break: break-all;
      }
      .repo-url a {
        color: #7dd3fc;
        text-decoration: none;
      }
      .repo-url a:hover {
        text-decoration: underline;
      }
    </style>
  </head>
  <body>
    <main>
      <div class="icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
          <path d="M12 8v4" />
          <path d="M12 16h.01" />
        </svg>
      </div>
      <div class="badge">Maintenance Mode</div>
      <h1>DriftHeal Proxy is Temporarily Unavailable</h1>
      <p>
        Access to this service is currently suspended while we complete important
        reliability and security improvements. Thank you for your patience &mdash;
        please check back later.
      </p>
      <a class="button" href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">
        <svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" aria-hidden="true">
          <path d="M8 0C3.58 0 0 3.58 0 8a8 8 0 0 0 5.47 7.59c.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.5 7.5 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
        </svg>
        More information on GitHub
      </a>
      <p class="repo-url">
        More information: <a href="${GITHUB_REPO_URL}" target="_blank" rel="noopener noreferrer">${GITHUB_REPO_URL}</a>
      </p>
    </main>
  </body>
</html>
`

export function isJsonMaintenancePath(path: string, method: string, accept: string): boolean {
  const upper = method.toUpperCase()
  if (upper !== 'GET' && upper !== 'HEAD') return true
  if (
    path === '/ready' ||
    path === '/metrics' ||
    path.startsWith('/api/') ||
    path === '/api' ||
    path.startsWith('/w/') ||
    path.startsWith('/webhooks/')
  ) {
    return true
  }
  return accept.includes('application/json') && !accept.includes('text/html')
}
