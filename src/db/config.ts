// Upgrade sslmode=require to sslmode=verify-full so node-pg enforces strict TLS
// verification without emitting its deprecation warning. Non-TLS local URLs are unchanged.
export function normalizeDatabaseUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl)
    if (parsed.searchParams.get('sslmode') === 'require') {
      parsed.searchParams.set('sslmode', 'verify-full')
      return parsed.toString()
    }
    return rawUrl
  } catch {
    return rawUrl
  }
}
