export interface User {
  id: string
  name: string
  email: string
  failOpenEnabled: boolean
  locale: 'en' | 'de' | 'pt-BR' | 'ja' | 'fr' | 'es' | null
  mfaEnabled: boolean
}

export interface SessionSummary {
  id: string
  createdAtIso: string
  lastSeenAtIso: string
  deviceLabel: string
  absoluteExpiryIso: string
  current: boolean
}

export type ApiTokenScope = 'endpoints:read' | 'endpoints:write' | 'events:read' | 'events:replay' | 'rules:read' | 'rules:write' | 'tunnels:open'
export interface ApiTokenSummary {
  id: string
  prefix: string
  scopes: ApiTokenScope[]
  createdAtIso: string
  expiresAtIso: string
  lastUsedAtIso: string | null
  revokedAtIso: string | null
}

export interface Endpoint {
  id: string
  name: string
  provider: 'custom' | 'n8n' | 'make' | 'zapier' | 'shopify' | 'stripe' | 'standard_webhooks'
  targetKind: 'http' | 'cli_tunnel'
  proxyPath: string
  targetUrl: string
  authType: string
  authAlgorithm?: 'v1' | 'v2a'
  authEndpointId?: string
  authConfigured: boolean
  targetSecretConfigured: boolean
  mode: 'safe' | 'auto_heal'
  goldenSchema: Record<string, unknown> | null
  maskPaths: string[]
  driftPolicy: 'hold' | 'deliver_original'
  active: boolean
  retentionDays: number
}

export interface HealDecision {
  mode: 'safe' | 'auto_heal'
  applied: boolean
  origin: 'manual' | 'deterministic' | 'ai' | 'approved_rule' | 'none'
  ruleId: string | null
  reason: string
  checks: string[]
  decidedAtIso: string
}

export interface WebhookEvent {
  id: string
  endpointId: string
  provider: string
  status: string
  authMethod: string
  idempotencyKey: string | null
  schemaFingerprint: string | null
  driftSummary: Array<{ path: string; kind: string; expected?: string; actual?: string }> | null
  healDecision?: HealDecision | null
  attemptCount: number
  lastError: string | null
  receivedAtIso: string
  maskedPayload: unknown
  maskedTransformedBody: unknown
}

export interface DeliveryAttempt {
  id: string
  eventId: string
  attemptNumber: number
  statusCode: number | null
  errorCode: string | null
  durationMs: number
  attemptedAtIso: string
}

export interface HealingRule {
  id: string
  endpointId: string
  schemaFingerprint: string
  jsonataExpression: string
  explanation: string
  sampleDiffMasked: Array<{ path: string; kind: string; expected?: string; actual?: string }> | null
  status: 'proposed' | 'approved' | 'rejected' | 'superseded' | 'revoked'
  source?: 'manual' | 'deterministic' | 'ai'
  version: number
  usageCount: number
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      ...(init.body ? { 'content-type': 'application/json' } : {}),
      ...init.headers,
    },
  })
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>
  if (!res.ok) {
    const win = (globalThis as { window?: { dispatchEvent?: (event: Event) => boolean } }).window
    // Only treat actual unauthorized session responses as expired; step-up password/MFA errors keep the session alive.
    if (res.status === 401 && data.error === 'unauthorized' && typeof win?.dispatchEvent === 'function') {
      win.dispatchEvent(new Event('driftheal:session-expired'))
    }
    throw new Error(String(data.error ?? data.reason ?? `HTTP ${res.status}`))
  }
  return data as T
}

export interface AppPublicConfig {
  appVersion: string
  legalVersion?: string
  turnstileSiteKey: string | null
  passwordResetEnabled: boolean
  supportEmail: string | null
}

export const api = {
  config: () => request<AppPublicConfig>('/api/config'),
  me: () => request<{ user: User }>('/api/auth/me'),
  register: (payload: {
    name: string
    email: string
    password: string
    confirmPassword: string
    legalAccepted: boolean
    locale?: User['locale']
    turnstileToken?: string
  }) =>
    request<{ status: 'accepted' }>('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
  login: (payload: { email: string; password: string; mfaCode?: string; turnstileToken?: string }) =>
    request<{ user: User }>('/api/auth/login', { method: 'POST', body: JSON.stringify(payload) }),
  forgotPassword: (payload: { email: string; turnstileToken?: string }) =>
    request<{ status: string }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  resetPassword: (payload: {
    email: string
    code: string
    password: string
    confirmPassword: string
  }) =>
    request<{ status: string }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  changePassword: (payload: { currentPassword: string; password: string; confirmPassword: string }) =>
    request<{ status: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listApiTokens: () => request<{ apiTokens: ApiTokenSummary[] }>('/api/auth/tokens'),
  createApiToken: (payload: { scopes: ApiTokenScope[]; expiresInDays: number; currentPassword: string; mfaCode: string }) =>
    request<{ token: string; apiToken: Omit<ApiTokenSummary, 'lastUsedAtIso' | 'revokedAtIso'> }>('/api/auth/tokens', { method: 'POST', body: JSON.stringify(payload) }),
  revokeApiToken: (id: string) => request<{ status: string }>(`/api/auth/tokens/${id}`, { method: 'DELETE' }),
  startTotpSetup: (currentPassword: string) =>
    request<{ secret: string; otpauthUri: string }>('/api/auth/mfa/totp/setup', {
      method: 'POST', body: JSON.stringify({ currentPassword }),
    }),
  enableTotp: (payload: { currentPassword: string; code: string }) =>
    request<{ mfaEnabled: boolean; recoveryCodes: string[] }>('/api/auth/mfa/totp/enable', { method: 'POST', body: JSON.stringify(payload) }),
  rotateTotpRecoveryCodes: (payload: { currentPassword: string; totpCode: string }) =>
    request<{ recoveryCodes: string[] }>('/api/auth/mfa/totp/recovery-codes/rotate', { method: 'POST', body: JSON.stringify(payload) }),
  listSessions: () => request<{ sessions: SessionSummary[] }>('/api/auth/sessions'),
  revokeSession: (id: string, payload: { currentPassword: string; mfaCode: string }) =>
    request<{ status: string }>(`/api/auth/sessions/${id}`, { method: 'DELETE', body: JSON.stringify(payload) }),
  revokeOtherSessions: (payload: { currentPassword: string; mfaCode: string }) =>
    request<{ revokedCount: number }>('/api/auth/sessions/revoke-others', { method: 'POST', body: JSON.stringify(payload) }),
  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),

  listEndpoints: () => request<{ endpoints: Endpoint[] }>('/api/endpoints'),
  createEndpoint: (payload: {
    name: string
    provider: Endpoint['provider']
    targetKind: Endpoint['targetKind']
    targetUrl: string
    mode: Endpoint['mode']
    auth: Record<string, unknown>
    maskPaths: string[]
    driftPolicy?: Endpoint['driftPolicy']
  }) => request<{ endpoint: Endpoint }>('/api/endpoints', { method: 'POST', body: JSON.stringify(payload) }),
  inferSchema: (endpointId: string, samples: unknown[]) =>
    request<{ suggestedSchema: Record<string, unknown> }>(`/api/endpoints/${endpointId}/schema/infer`, {
      method: 'POST',
      body: JSON.stringify({ samples }),
    }),
  updateEndpointSchema: (endpointId: string, goldenSchema: Record<string, unknown>) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      body: JSON.stringify({ goldenSchema }),
    }),
  setEndpointActive: (endpointId: string, active: boolean) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      body: JSON.stringify({ active }),
    }),
  setEndpointMode: (endpointId: string, mode: Endpoint['mode']) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      body: JSON.stringify({ mode }),
    }),
  updateEndpointSettings: (endpointId: string, targetUrl: string | undefined, maskPaths: string[], driftPolicy?: Endpoint['driftPolicy']) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      body: JSON.stringify({
        ...(targetUrl !== undefined ? { targetUrl } : {}),
        maskPaths,
        ...(driftPolicy ? { driftPolicy } : {}),
      }),
    }),
  updateEndpointAuth: (endpointId: string, auth: Record<string, unknown>) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH', body: JSON.stringify({ auth }),
    }),
  setFailOpenEnabled: (enabled: boolean) =>
    request<{ failOpenEnabled: boolean }>('/api/settings/fail-open', {
      method: 'PATCH', body: JSON.stringify({ enabled }),
    }),
  updateLocale: (locale: User['locale']) =>
    request<{ user: User }>('/api/settings/locale', {
      method: 'PATCH', body: JSON.stringify({ locale }),
    }),
  deleteEndpoint: (endpointId: string) =>
    request<{ status: string }>(`/api/endpoints/${endpointId}`, { method: 'DELETE' }),

  listEvents: (options: { status?: string; query?: string; cursor?: string | null; limit?: number } = {}) => {
    const params = new URLSearchParams()
    if (options.status) params.set('status', options.status)
    if (options.query) params.set('q', options.query)
    if (options.cursor) params.set('cursor', options.cursor)
    if (options.limit) params.set('limit', String(options.limit))
    const suffix = params.size ? `?${params.toString()}` : ''
    return request<{ events: WebhookEvent[]; nextCursor: string | null }>(`/api/events${suffix}`)
  },
  replayBatch: (eventIds: string[], dryRun = false) =>
    request<{ dryRun: boolean; acceptedCount?: number; eligibleCount?: number; skippedCount: number; events: Array<Record<string, unknown>> }>(
      '/api/events/replay-batch', { method: 'POST', body: JSON.stringify({ eventIds, dryRun }) },
    ),
  listEventAttempts: (eventId: string) =>
    request<{ attempts: DeliveryAttempt[] }>(`/api/events/${eventId}/attempts`),
  replayEvent: (eventId: string) =>
    request<{ ok: true; outcome: string }>(`/api/events/${eventId}/replay`, { method: 'POST' }),

  listRules: () => request<{ rules: HealingRule[] }>('/api/rules'),
  testRule: (ruleId: string, sample: unknown, jsonataExpression?: string) =>
    request<{ ok: true; maskedOutput: unknown }>(`/api/rules/${ruleId}/test`, {
      method: 'POST',
      body: JSON.stringify({ sample, jsonataExpression }),
    }),
  approveRule: (ruleId: string) =>
    request<{ rule: HealingRule; requeuedEvents?: number }>(`/api/rules/${ruleId}/approve`, {
      method: 'POST',
    }),
  rejectRule: (ruleId: string) =>
    request<{ rule: HealingRule }>(`/api/rules/${ruleId}/reject`, { method: 'POST' }),
  revokeRule: (ruleId: string) =>
    request<{ rule: HealingRule }>(`/api/rules/${ruleId}/revoke`, { method: 'POST' }),

  purgeExpired: () => request<{ purgedCount: number }>('/api/privacy/purge-expired', { method: 'POST' }),
  eraseAccount: (payload: { currentPassword: string; mfaCode: string }) =>
    request<{ status: string }>('/api/privacy/account', { method: 'DELETE', body: JSON.stringify(payload) }),
}
