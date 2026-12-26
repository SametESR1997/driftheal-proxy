export interface User {
  id: string
  name: string
  email: string
}

export interface Endpoint {
  id: string
  name: string
  provider: 'custom' | 'n8n' | 'make' | 'zapier' | 'shopify' | 'stripe'
  proxyPath: string
  targetUrl: string
  authType: string
  authConfigured: boolean
  targetSecretConfigured: boolean
  mode: 'safe' | 'auto_heal'
  goldenSchema: Record<string, unknown> | null
  maskPaths: string[]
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
  status: 'proposed' | 'approved' | 'rejected' | 'superseded'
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
    throw new Error(String(data.error ?? data.reason ?? `HTTP ${res.status}`))
  }
  return data as T
}

export interface AppPublicConfig {
  turnstileSiteKey: string | null
  passwordResetEnabled: boolean
}

export const api = {
  config: () => request<AppPublicConfig>('/api/config'),
  me: () => request<{ user: User }>('/api/auth/me'),
  register: (payload: {
    name: string
    email: string
    password: string
    confirmPassword: string
    turnstileToken?: string
  }) =>
    request<{ user: User }>('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
  login: (payload: { email: string; password: string; turnstileToken?: string }) =>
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
  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),

  listEndpoints: () => request<{ endpoints: Endpoint[] }>('/api/endpoints'),
  createEndpoint: (payload: {
    name: string
    provider: Endpoint['provider']
    targetUrl: string
    mode: Endpoint['mode']
    auth: Record<string, unknown>
    maskPaths: string[]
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
  updateEndpointSettings: (endpointId: string, targetUrl: string, maskPaths: string[]) =>
    request<{ endpoint: Endpoint }>(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      body: JSON.stringify({ targetUrl, maskPaths }),
    }),
  deleteEndpoint: (endpointId: string) =>
    request<{ status: string }>(`/api/endpoints/${endpointId}`, { method: 'DELETE' }),

  listEvents: (status?: string) => {
    const query = status ? `?status=${encodeURIComponent(status)}` : ''
    return request<{ events: WebhookEvent[] }>(`/api/events${query}`)
  },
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

  purgeExpired: () => request<{ purgedCount: number }>('/api/privacy/purge-expired', { method: 'POST' }),
  eraseAccount: () => request<{ status: string }>('/api/privacy/account', { method: 'DELETE' }),
}
