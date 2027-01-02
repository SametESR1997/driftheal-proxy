import { useEffect, useRef } from 'react'

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string
          theme?: 'dark' | 'light' | 'auto'
          callback?: (token: string) => void
          'expired-callback'?: () => void
          'error-callback'?: () => void
        },
      ) => string
      remove: (widgetId: string) => void
      reset: (widgetId: string) => void
    }
  }
}

const TURNSTILE_SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
const TURNSTILE_LOAD_TIMEOUT_MS = 10_000

function loadTurnstileScript(): Promise<void> {
  if (window.turnstile) return Promise.resolve()
  const existing = document.querySelector<HTMLScriptElement>(
    `script[src="${TURNSTILE_SCRIPT_SRC}"]`,
  )
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => {
      reject(new Error('turnstile_load_timeout'))
    }, TURNSTILE_LOAD_TIMEOUT_MS)
    const done = (ok: boolean) => {
      window.clearTimeout(timer)
      if (ok) resolve()
      else reject(new Error('turnstile_load_failed'))
    }
    if (existing) {
      if (window.turnstile) {
        done(true)
        return
      }
      existing.addEventListener('load', () => done(true), { once: true })
      existing.addEventListener('error', () => done(false), { once: true })
      return
    }
    const script = document.createElement('script')
    script.src = TURNSTILE_SCRIPT_SRC
    script.async = true
    script.defer = true
    script.onload = () => done(true)
    script.onerror = () => {
      script.remove()
      done(false)
    }
    document.head.appendChild(script)
  })
}

export function TurnstileWidget({
  siteKey,
  onToken,
  onError,
  resetKey,
  theme = 'dark',
}: {
  siteKey: string
  onToken: (token: string) => void
  onError?: (failed: boolean) => void
  resetKey: number
  theme?: 'dark' | 'light'
}) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const widgetIdRef = useRef<string | null>(null)
  const onTokenRef = useRef(onToken)
  onTokenRef.current = onToken
  const onErrorRef = useRef(onError)
  onErrorRef.current = onError

  useEffect(() => {
    let cancelled = false
    onTokenRef.current('')
    onErrorRef.current?.(false)

    void loadTurnstileScript()
      .then(() => {
        if (cancelled || !containerRef.current || !window.turnstile) {
          if (!cancelled) onErrorRef.current?.(true)
          return
        }
        if (widgetIdRef.current) {
          window.turnstile.remove(widgetIdRef.current)
          widgetIdRef.current = null
        }
        widgetIdRef.current = window.turnstile.render(containerRef.current, {
          sitekey: siteKey,
          theme,
          callback: (token) => {
            onErrorRef.current?.(false)
            onTokenRef.current(token)
          },
          'expired-callback': () => onTokenRef.current(''),
          'error-callback': () => {
            onTokenRef.current('')
            onErrorRef.current?.(true)
          },
        })
      })
      .catch(() => {
        if (!cancelled) {
          onTokenRef.current('')
          onErrorRef.current?.(true)
        }
      })

    return () => {
      cancelled = true
      if (widgetIdRef.current && window.turnstile) {
        window.turnstile.remove(widgetIdRef.current)
        widgetIdRef.current = null
      }
    }
  }, [siteKey, theme])

  useEffect(() => {
    if (resetKey > 0 && widgetIdRef.current && window.turnstile) {
      onTokenRef.current('')
      onErrorRef.current?.(false)
      window.turnstile.reset(widgetIdRef.current)
    }
  }, [resetKey])

  return (
    <div className="turnstile-wrap">
      <div ref={containerRef} />
    </div>
  )
}
