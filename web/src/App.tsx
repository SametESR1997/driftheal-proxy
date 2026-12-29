import { useActionState, useEffect, useId, useState, type ReactNode } from 'react'
import { GlassButton } from '@/components/liquid-glass/glass-button'
import { GlassCard } from '@/components/liquid-glass/glass-card'
import { Switch as LiquidGlassSwitch } from '@/components/liquid-glass/controls/Switch'
import {
  api,
  type AppPublicConfig,
  type DeliveryAttempt,
  type Endpoint,
  type HealingRule,
  type User,
  type WebhookEvent,
} from './api.ts'
import { TurnstileWidget } from './components/TurnstileWidget.tsx'
import { validateMaskPathsInput } from './maskPaths.ts'

const GITHUB_REPO_URL = 'https://github.com/SametESR1997/driftheal-proxy'
const SUPPORT_EMAIL = 'driftheal-help@outlook.com'
const LIQUID_GLASS_STORAGE_KEY = 'driftheal-liquid-glass-effects'
const THEME_STORAGE_KEY = 'driftheal-theme'

function readLiquidGlassPreference() {
  try {
    return window.localStorage.getItem(LIQUID_GLASS_STORAGE_KEY) !== 'off'
  } catch {
    return true
  }
}

function readThemePreference(): 'dark' | 'light' {
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

function GitHubIcon() {
  return (
    <svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8a8 8 0 0 0 5.47 7.59c.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.5 7.5 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  )
}

function SupportLink() {
  return (
    <a className="github-link support-link" href={`mailto:${SUPPORT_EMAIL}?subject=DriftHeal%20Proxy%20Support`}>
      Email support
    </a>
  )
}

function LiquidGlassPreference({
  enabled,
  onChange,
  compact = false,
}: {
  enabled: boolean
  onChange: (enabled: boolean) => void
  compact?: boolean
}) {
  return (
    <div className={`liquid-glass-preference${compact ? ' compact' : ''}`}>
      <LiquidGlassSwitch
        label="Liquid Glass Effects"
        description={compact ? undefined : 'Use animated glass refraction and frosted surfaces.'}
        theme={document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'}
        checked={enabled}
        onChange={onChange}
      />
    </div>
  )
}

function ThemePreference({ theme, onChange }: { theme: 'dark' | 'light'; onChange: (theme: 'dark' | 'light') => void }) {
  return (
    <div className="theme-preference-row">
      <div className="theme-preference-copy">
        <strong>Daylight Mode</strong>
        <span>Use a bright appearance for this device.</span>
      </div>
      <LiquidGlassSwitch label="Daylight Mode" theme={theme} checked={theme === 'light'} onChange={(enabled) => onChange(enabled ? 'light' : 'dark')} />
    </div>
  )
}

function PrimaryActionButton({
  glassEnabled,
  children,
  className = '',
  type = 'button',
  disabled = false,
}: {
  glassEnabled: boolean
  children: ReactNode
  className?: string
  type?: 'button' | 'submit' | 'reset'
  disabled?: boolean
}) {
  if (glassEnabled) {
    return (
      <GlassButton
        material="tinted"
        surface="hybrid"
        size="md"
        type={type}
        disabled={disabled}
        aria-label={typeof children === 'string' ? children : undefined}
        className={`primary-action bg-cyan-300 text-slate-950 ${className}`}
      >
        {children}
      </GlassButton>
    )
  }

  return (
    <button className={`primary-action ${className}`} type={type} disabled={disabled}>
      {children}
    </button>
  )
}

type Tab = 'endpoints' | 'events' | 'rules' | 'privacy' | 'settings'

const NAV_ITEMS: Array<{ tab: Tab; label: string; icon: string }> = [
  { tab: 'endpoints', label: 'Endpoints', icon: 'endpoints' },
  { tab: 'events', label: 'Events', icon: 'events' },
  { tab: 'rules', label: 'Rules', icon: 'rules' },
  { tab: 'privacy', label: 'Privacy', icon: 'privacy' },
  { tab: 'settings', label: 'Settings', icon: 'settings' },
]

type DriftItem = { path: string; kind: string; expected?: string; actual?: string }

function DriftDiffList({ items }: { items: DriftItem[] | null | undefined }) {
  if (!items || items.length === 0) return null
  return (
    <div className="diff-list">
      {items.map((item, idx) => (
        <div className="diff-item" key={`${item.path}-${item.kind}-${idx}`}>
          <span className="badge drift_detected">{item.kind}</span>
          <strong>{item.path}</strong>
          {item.expected ? <span className="muted">expected: {item.expected}</span> : null}
          {item.actual ? <span className="muted">actual: {item.actual}</span> : null}
        </div>
      ))}
    </div>
  )
}

type AuthMode = 'login' | 'register' | 'forgot' | 'reset'

function MaskPathsEditor({
  value,
  onChange,
}: {
  value: string[]
  onChange: (next: string[]) => void
}) {
  const idPrefix = useId()
  const error = validateMaskPathsInput(value)

  return (
    <div className="field mask-path-editor">
      <label>Custom mask paths</label>
      <p className="muted">JSON Pointer paths, for example /customer/nationalId or /users/*/code.</p>
      {value.map((path, index) => {
        const inputId = `${idPrefix}-mask-path-${index}`
        return (
          <div className="mask-path-row" key={inputId}>
            <input
              id={inputId}
              type="text"
              value={path}
              placeholder="/customer/nationalId"
              aria-label={`Mask path ${index + 1}`}
              aria-invalid={error === 'invalid_mask_path'}
              onChange={(event) => {
                const next = [...value]
                next[index] = event.target.value
                onChange(next)
              }}
            />
            <button
              type="button"
              className="secondary"
              aria-label={`Remove mask path ${index + 1}`}
              onClick={() => onChange(value.filter((_, itemIndex) => itemIndex !== index))}
            >
              Remove
            </button>
          </div>
        )
      })}
      {error ? (
        <p className="input-error" role="alert">
          {error === 'too_many_mask_paths'
            ? 'Use no more than 50 mask paths.'
            : 'Each path must be a valid JSON Pointer, up to 200 characters.'}
        </p>
      ) : null}
      <button
        type="button"
        className="secondary"
        disabled={value.length >= 50}
        onClick={() => onChange([...value, ''])}
      >
        Add mask path
      </button>
    </div>
  )
}

function AuthView({
  onAuthenticated,
  glassEnabled,
  onGlassEnabledChange,
  theme,
}: {
  onAuthenticated: (user: User) => void
  glassEnabled: boolean
  onGlassEnabledChange: (enabled: boolean) => void
  theme: 'dark' | 'light'
}) {
  const [mode, setMode] = useState<AuthMode>('login')
  const [publicConfig, setPublicConfig] = useState<AppPublicConfig>({
    appVersion: '0.5.5',
    turnstileSiteKey: null,
    passwordResetEnabled: false,
  })
  const [turnstileToken, setTurnstileToken] = useState('')
  const [turnstileResetKey, setTurnstileResetKey] = useState(0)
  const [resetEmail, setResetEmail] = useState('')
  const [info, setInfo] = useState<string | null>(null)
  const [resendCount, setResendCount] = useState(0)
  const [resendVerificationRequired, setResendVerificationRequired] = useState(false)
  const [resendError, setResendError] = useState<string | null>(null)
  const [resending, setResending] = useState(false)

  const nameId = useId()
  const emailId = useId()
  const passwordId = useId()
  const confirmPasswordId = useId()
  const codeId = useId()

  useEffect(() => {
    void api
      .config()
      .then((cfg) => setPublicConfig(cfg))
      .catch(() => {})
  }, [])

  const needsTurnstile =
    Boolean(publicConfig.turnstileSiteKey) &&
    (mode === 'login' || mode === 'register' || mode === 'forgot')
  const showTurnstile = needsTurnstile ||
    (mode === 'reset' && resendVerificationRequired && Boolean(publicConfig.turnstileSiteKey))

  const switchMode = (next: AuthMode, keepInfo = false) => {
    setMode(next)
    if (!keepInfo) setInfo(null)
    setResendError(null)
    setResendVerificationRequired(false)
    setTurnstileToken('')
    setTurnstileResetKey((k) => k + 1)
  }

  const [error, submitAction, isPending] = useActionState(
    async (_prev: string | null, formData: FormData) => {
      const email = String(formData.get('email') ?? '').trim()
      const password = String(formData.get('password') ?? '')
      const confirmPassword = String(formData.get('confirmPassword') ?? '')
      const name = String(formData.get('name') ?? '').trim()
      const code = String(formData.get('code') ?? '').trim()

      try {
        if (needsTurnstile && !turnstileToken) {
          return 'Please complete the human verification check.'
        }
        if (mode === 'register') {
          if (password !== confirmPassword) {
            return 'Passwords do not match.'
          }
          const res = await api.register({
            name,
            email,
            password,
            confirmPassword,
            turnstileToken: turnstileToken || undefined,
          })
          onAuthenticated(res.user)
          return null
        }
        if (mode === 'login') {
          const res = await api.login({
            email,
            password,
            turnstileToken: turnstileToken || undefined,
          })
          onAuthenticated(res.user)
          return null
        }
        if (mode === 'forgot') {
          await api.forgotPassword({
            email,
            turnstileToken: turnstileToken || undefined,
          })
          setResetEmail(email)
          setResendCount(1)
          setInfo('If an account exists for that email, a 6-digit reset code has been sent.')
          switchMode('reset', true)
          return null
        }
        if (password !== confirmPassword) {
          return 'Passwords do not match.'
        }
        await api.resetPassword({ email, code, password, confirmPassword })
        setInfo('Password updated. Please sign in with your new password.')
        switchMode('login', true)
        return null
      } catch (err) {
        if (needsTurnstile) {
          setTurnstileToken('')
          setTurnstileResetKey((k) => k + 1)
        }
        const msg = err instanceof Error ? err.message : 'Request failed'
        if (msg === 'captcha_failed') return 'Verification check failed. Please try again.'
        if (msg === 'passwords_do_not_match') return 'Passwords do not match.'
        if (msg === 'invalid_or_expired_code') return 'Invalid or expired reset code.'
        if (msg === 'invalid_credentials') return 'The email or password is incorrect. Check your details or reset your password.'
        if (msg === 'email_in_use') return 'An account with this email address already exists. Try signing in or reset your password.'
        if (msg === 'invalid_registration') return 'Please check your name, email, and password requirements.'
        if (msg === 'email_not_configured') return 'Password reset is temporarily unavailable. Please contact support.'
        if (msg === 'rate_limited') return 'Too many attempts. Please wait a moment and try again.'
        return msg
      }
    },
    null,
  )

  const resendResetCode = async () => {
    if (resendCount >= 3) return
    if (publicConfig.turnstileSiteKey && !turnstileToken) {
      setResendVerificationRequired(true)
      setResendError('Complete the human verification check, then request another code.')
      return
    }
    setResending(true)
    setResendError(null)
    try {
      await api.forgotPassword({
        email: resetEmail,
        turnstileToken: turnstileToken || undefined,
      })
      const nextCount = resendCount + 1
      setResendCount(nextCount)
      setTurnstileToken('')
      setTurnstileResetKey((key) => key + 1)
      setResendVerificationRequired(false)
      setInfo(nextCount >= 3
        ? 'The maximum of 3 reset code requests has been reached. Please contact support if you still need help.'
        : 'If an account exists for that email, a new 6-digit reset code has been sent.')
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed'
      setResendError(msg === 'captcha_failed'
        ? 'Verification check failed. Please try again.'
        : msg === 'rate_limited'
          ? 'Too many attempts. Please wait a moment and try again.'
          : 'The reset code could not be sent. Please try again or contact support.')
      if (msg === 'captcha_failed') {
        setTurnstileToken('')
        setTurnstileResetKey((key) => key + 1)
      }
    } finally {
      setResending(false)
    }
  }

  const authContent = (
    <>
      <h1 className="auth-brand">
        <img className="brand-logo lg" src="/logo.png" alt="DriftHeal logo" width="36" height="36" />
        DriftHeal
      </h1>
      <p className="muted">
        {mode === 'forgot'
          ? 'Enter your email address to receive a 6-digit reset code.'
          : mode === 'reset'
            ? 'Enter the 6-digit code from your email and choose a new password.'
            : 'Detect webhook schema drift, mask sensitive data, and recover safely.'}
      </p>
      {info ? <div className="notice">{info}</div> : null}
      {error ? <div className="notice error">{error}</div> : null}
      <form action={submitAction}>
        {mode === 'register' ? (
          <div className="field">
            <label htmlFor={nameId}>Name</label>
            <input id={nameId} name="name" required autoComplete="name" />
          </div>
        ) : null}

        <div className="field">
          <label htmlFor={emailId}>Email</label>
          <input
            id={emailId}
            name="email"
            type="email"
            required
            autoComplete="email"
            defaultValue={mode === 'reset' ? resetEmail : undefined}
            key={mode === 'reset' ? `reset-${resetEmail}` : mode}
          />
        </div>

        {mode === 'reset' ? (
          <div className="field">
            <label htmlFor={codeId}>6-digit verification code</label>
            <input
              id={codeId}
              name="code"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              required
              autoComplete="one-time-code"
              placeholder="123456"
            />
          </div>
        ) : null}

        {mode !== 'forgot' ? (
          <div className="field">
            <label htmlFor={passwordId}>
              {mode === 'reset' ? 'New password (at least 8 characters)' : 'Password (at least 8 characters)'}
            </label>
            <input
              id={passwordId}
              name="password"
              type="password"
              minLength={8}
              maxLength={256}
              required
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            />
          </div>
        ) : null}

        {mode === 'login' && publicConfig.passwordResetEnabled ? (
          <div className="auth-link-row forgot-link-row">
            <button type="button" className="link-button" aria-label="Open password reset form" onClick={() => switchMode('forgot')}>
              Forgot password?
            </button>
          </div>
        ) : null}

        {mode === 'register' || mode === 'reset' ? (
          <div className="field">
            <label htmlFor={confirmPasswordId}>
              {mode === 'reset' ? 'Confirm new password' : 'Confirm password'}
            </label>
            <input
              id={confirmPasswordId}
              name="confirmPassword"
              type="password"
              minLength={8}
              maxLength={256}
              required
              autoComplete="new-password"
            />
          </div>
        ) : null}

        {showTurnstile && publicConfig.turnstileSiteKey ? (
          <TurnstileWidget
            siteKey={publicConfig.turnstileSiteKey}
            onToken={setTurnstileToken}
            resetKey={turnstileResetKey}
            theme={theme}
          />
        ) : null}

        <div className="row">
          <PrimaryActionButton
            glassEnabled={glassEnabled}
            type="submit"
            disabled={isPending || (needsTurnstile && !turnstileToken)}
          >
            {isPending
              ? 'Please wait...'
              : mode === 'register'
                ? 'Create account'
                : mode === 'login'
                  ? 'Sign in'
                  : mode === 'forgot'
                    ? 'Send reset code'
                    : 'Reset password'}
          </PrimaryActionButton>
          <button
            type="button"
            className="secondary"
            onClick={() => switchMode(mode === 'register' ? 'login' : mode === 'login' ? 'register' : 'login')}
          >
            {mode === 'login' ? 'Sign up' : 'Back to sign in'}
          </button>
        </div>

        {mode === 'reset' ? (
          <div className="auth-link-row reset-resend-row">
            {resendCount < 3 ? (
              <button type="button" className="link-button" onClick={() => void resendResetCode()} disabled={resending}>
                {resending ? 'Sending...' : 'Didn’t receive the email? Resend code'}
              </button>
            ) : null}
            {resendError ? <p className="input-error" role="alert">{resendError}</p> : null}
          </div>
        ) : null}
      </form>
      <div className="auth-footer">
        <LiquidGlassPreference enabled={glassEnabled} onChange={onGlassEnabledChange} compact />
        <SupportLink />
        <a className="github-link" href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
          <GitHubIcon />
          View on GitHub
        </a>
        <span className="auth-version">Version {publicConfig.appVersion}</span>
      </div>
    </>
  )

  return (
    <main className="auth-shell" data-theme={theme} data-glass-effects={glassEnabled ? 'on' : 'off'}>
      <div className="card auth-card">{authContent}</div>
    </main>
  )
}

function EndpointCard({
  ep,
  onChanged,
  onMessage,
}: {
  ep: Endpoint
  onChanged: () => Promise<void>
  onMessage: (msg: string, isError?: boolean) => void
}) {
  const editUrlId = useId()
  const [editing, setEditing] = useState(false)
  const [targetUrlDraft, setTargetUrlDraft] = useState(ep.targetUrl)
  const [maskPathsDraft, setMaskPathsDraft] = useState(ep.maskPaths ?? [])
  const [driftPolicyDraft, setDriftPolicyDraft] = useState(ep.driftPolicy ?? 'hold')
  const [standardAlgorithm, setStandardAlgorithm] = useState<'v1' | 'v2a'>(ep.authAlgorithm ?? 'v1')
  const [standardEndpointId, setStandardEndpointId] = useState(ep.authEndpointId ?? '')
  const [standardCurrentKey, setStandardCurrentKey] = useState('')
  const [standardPreviousKey, setStandardPreviousKey] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const proxyUrl = `${window.location.origin}${ep.proxyPath}`

  return (
    <section className="card">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <h3>{ep.name}</h3>
        <span className={`badge ${ep.active ? 'delivered' : 'dlq'}`}>
          {ep.provider} · {ep.mode} · {ep.active ? 'active' : 'paused'}
        </span>
      </div>
      <div className="code-block">{proxyUrl}</div>
      <div className="row">
        <button
          type="button"
          className="secondary"
          onClick={() => {
            void navigator.clipboard
              ?.writeText(proxyUrl)
              .then(() => onMessage('Proxy URL copied to clipboard.'))
              .catch(() => onMessage('Copy failed; you can select the URL manually.', true))
          }}
        >
          Copy URL
        </button>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setTargetUrlDraft(ep.targetUrl)
            setMaskPathsDraft(ep.maskPaths ?? [])
            setDriftPolicyDraft(ep.driftPolicy ?? 'hold')
            setEditing((prev) => !prev)
          }}
        >
          {editing ? 'Cancel' : 'Edit settings'}
        </button>
        <button
          type="button"
          className={ep.active ? 'secondary' : 'secondary'}
          onClick={async () => {
            try {
              await api.setEndpointActive(ep.id, !ep.active)
              await onChanged()
              onMessage(ep.active ? 'Endpoint paused.' : 'Endpoint activated.')
            } catch (err) {
              onMessage(err instanceof Error ? err.message : 'Failed to update status', true)
            }
          }}
        >
          {ep.active ? 'Pause' : 'Activate'}
        </button>
        <button
          type="button"
          className="secondary"
          onClick={async () => {
            const nextMode: Endpoint['mode'] = ep.mode === 'safe' ? 'auto_heal' : 'safe'
            try {
              await api.setEndpointMode(ep.id, nextMode)
              await onChanged()
              onMessage(
                nextMode === 'auto_heal'
                  ? 'Switched to Auto Heal mode (deterministic renames only; AI rules still require approval).'
                  : 'Switched to Safe mode (all new rules require manual approval).',
              )
            } catch (err) {
              onMessage(err instanceof Error ? err.message : 'Failed to update mode', true)
            }
          }}
        >
          {ep.mode === 'safe' ? 'Enable Auto Heal' : 'Switch to Safe Mode'}
        </button>
        {!confirmDelete ? (
          <button type="button" className="danger" onClick={() => setConfirmDelete(true)}>
            Delete
          </button>
        ) : (
          <button
            type="button"
            className="danger"
            onClick={async () => {
              try {
                await api.deleteEndpoint(ep.id)
                await onChanged()
                onMessage('Endpoint deleted.')
              } catch (err) {
                onMessage(err instanceof Error ? err.message : 'Failed to delete endpoint', true)
              }
            }}
          >
            Confirm delete
          </button>
        )}
      </div>

      {editing ? (
        <div className="endpoint-settings-editor">
          <div className="field">
            <label htmlFor={editUrlId}>Target URL (HTTPS)</label>
            <input
              id={editUrlId}
              type="url"
              value={targetUrlDraft}
              onChange={(e) => setTargetUrlDraft(e.target.value)}
            />
          </div>
          <MaskPathsEditor value={maskPathsDraft} onChange={setMaskPathsDraft} />
          <div className="field">
            <label htmlFor={`drift-${ep.id}`}>Golden Schema drift policy</label>
            <select id={`drift-${ep.id}`} value={driftPolicyDraft} onChange={(e) => setDriftPolicyDraft(e.target.value as Endpoint['driftPolicy'])}>
              <option value="hold">Hold for review (default)</option>
              <option value="deliver_original">Deliver original payload with warning headers</option>
            </select>
          </div>
          <button
            type="button"
            onClick={async () => {
              const validationError = validateMaskPathsInput(maskPathsDraft)
              if (validationError) {
                onMessage(
                  validationError === 'too_many_mask_paths'
                    ? 'Use no more than 50 mask paths.'
                    : 'Each path must be a valid JSON Pointer, up to 200 characters.',
                  true,
                )
                return
              }
              try {
                await api.updateEndpointSettings(ep.id, targetUrlDraft, maskPathsDraft, driftPolicyDraft)
                setEditing(false)
                await onChanged()
                onMessage('Endpoint settings updated.')
              } catch (err) {
                onMessage(err instanceof Error ? err.message : 'Failed to update endpoint settings', true)
              }
            }}
          >
            Save settings
          </button>
        </div>
      ) : null}

      <p className="muted">
        Target: {ep.targetUrl} · Auth: {ep.authConfigured ? ep.authType : 'none'} · Retention:{' '}
        {ep.retentionDays}d
      </p>
      <p className="muted">
        Custom mask paths: {ep.maskPaths?.length ? ep.maskPaths.join(', ') : 'none'}
      </p>
      <p className="muted">Golden Schema drift: {ep.driftPolicy ?? 'hold'}</p>

      {ep.provider === 'standard_webhooks' ? (
        <details className="endpoint-settings-editor">
          <summary>Rotate Standard Webhooks verification key</summary>
          <div className="field">
            <label htmlFor={`sw-alg-${ep.id}`}>Algorithm</label>
            <select id={`sw-alg-${ep.id}`} value={standardAlgorithm} onChange={(e) => setStandardAlgorithm(e.target.value as 'v1' | 'v2a')}>
              <option value="v1">HMAC-SHA256 v1</option>
              <option value="v2a">Ed25519 v2a</option>
            </select>
          </div>
          {standardAlgorithm === 'v2a' ? (
            <div className="field">
              <label htmlFor={`sw-endpoint-${ep.id}`}>Sender’s Standard Webhooks endpoint ID</label>
              <input id={`sw-endpoint-${ep.id}`} value={standardEndpointId} onChange={(e) => setStandardEndpointId(e.target.value)} />
            </div>
          ) : null}
          <div className="field">
            <label htmlFor={`sw-current-${ep.id}`}>Current verification key</label>
            <input id={`sw-current-${ep.id}`} type="password" value={standardCurrentKey} onChange={(e) => setStandardCurrentKey(e.target.value)} placeholder={standardAlgorithm === 'v1' ? 'whsec_…' : 'whpk_…'} />
          </div>
          <div className="field">
            <label htmlFor={`sw-previous-${ep.id}`}>Previous key during rotation (optional)</label>
            <input id={`sw-previous-${ep.id}`} type="password" value={standardPreviousKey} onChange={(e) => setStandardPreviousKey(e.target.value)} placeholder={standardAlgorithm === 'v1' ? 'whsec_…' : 'whpk_…'} />
          </div>
          <button type="button" onClick={async () => {
            try {
              const auth = {
                type: 'standard_webhooks', algorithm: standardAlgorithm,
                currentKey: standardCurrentKey,
                previousKeys: standardPreviousKey ? [standardPreviousKey] : [],
                ...(standardAlgorithm === 'v2a' ? { endpointId: standardEndpointId } : {}),
              }
              await api.updateEndpointAuth(ep.id, auth)
              setStandardCurrentKey('')
              setStandardPreviousKey('')
              setStandardEndpointId('')
              await onChanged()
              onMessage('Standard Webhooks verification keys updated.')
            } catch (err) {
              onMessage(err instanceof Error ? err.message : 'Failed to rotate verification keys.', true)
            }
          }}>Save verification keys</button>
        </details>
      ) : null}

      {ep.goldenSchema ? (
        <details>
          <summary>View Golden Schema</summary>
          <pre className="code-block">{JSON.stringify(ep.goldenSchema, null, 2)}</pre>
        </details>
      ) : (
        <p className="muted">Golden Schema: not set yet</p>
      )}
    </section>
  )
}

function EndpointsTab({
  endpoints,
  user,
  glassEnabled,
  onUserChanged,
  onChanged,
  onMessage,
}: {
  endpoints: Endpoint[]
  user: User
  glassEnabled: boolean
  onUserChanged: (user: User) => void
  onChanged: () => Promise<void>
  onMessage: (msg: string, isError?: boolean) => void
}) {
  const nameId = useId()
  const providerId = useId()
  const modeId = useId()
  const targetId = useId()
  const secretId = useId()
  const [newMaskPaths, setNewMaskPaths] = useState<string[]>([])
  const [providerDraft, setProviderDraft] = useState<Endpoint['provider']>('custom')
  const [standardAlgorithm, setStandardAlgorithm] = useState<'v1' | 'v2a'>('v1')
  const [sampleText, setSampleText] = useState('{"id":"ord_1","totalAmount":42}')
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>('')
  const [suggestedSchema, setSuggestedSchema] = useState<Record<string, unknown> | null>(null)

  const [, createAction, creating] = useActionState(
    async (_prev: null, formData: FormData) => {
      const provider = String(formData.get('provider')) as Endpoint['provider']
      const mode = (String(formData.get('mode') ?? 'safe') === 'auto_heal'
        ? 'auto_heal'
        : 'safe') as Endpoint['mode']
      const secret = String(formData.get('secret') ?? '')
      const previousSecret = String(formData.get('previousSecret') ?? '')
      const maskPathsError = validateMaskPathsInput(newMaskPaths)
      if (maskPathsError) {
        onMessage(
          maskPathsError === 'too_many_mask_paths'
            ? 'Use no more than 50 mask paths.'
            : 'Each path must be a valid JSON Pointer, up to 200 characters.',
          true,
        )
        return null
      }
      const auth = provider === 'standard_webhooks'
        ? {
            type: 'standard_webhooks',
            algorithm: String(formData.get('standardAlgorithm') ?? 'v1'),
            currentKey: secret,
            previousKeys: previousSecret ? [previousSecret] : [],
            ...(String(formData.get('standardAlgorithm') ?? 'v1') === 'v2a'
              ? { endpointId: String(formData.get('standardEndpointId') ?? '') }
              : {}),
          }
        : provider === 'shopify'
          ? { type: 'shopify_hmac', secret }
          : provider === 'stripe'
            ? { type: 'stripe_signature', secret }
            : { type: 'shared_secret', headerName: 'x-webhook-secret', secret }
      try {
        await api.createEndpoint({
          name: String(formData.get('name') ?? ''),
          provider,
          targetUrl: String(formData.get('targetUrl') ?? ''),
          mode,
          auth,
          maskPaths: newMaskPaths,
          driftPolicy: String(formData.get('driftPolicy') ?? 'hold') as Endpoint['driftPolicy'],
        })
        await onChanged()
        onMessage(
          `Endpoint created in ${mode === 'auto_heal' ? 'Auto Heal' : 'Safe'} Mode. Secret encrypted on the server.`,
        )
      } catch (err) {
        onMessage(err instanceof Error ? err.message : 'Failed to create endpoint', true)
      }
      return null
    },
    null,
  )

  const handleInfer = async () => {
    const targetIdVal = selectedEndpointId || endpoints[0]?.id
    if (!targetIdVal) return
    try {
      const sample = JSON.parse(sampleText)
      const res = await api.inferSchema(targetIdVal, Array.isArray(sample) ? sample : [sample])
      setSuggestedSchema(res.suggestedSchema)
      setSelectedEndpointId(targetIdVal)
    } catch (err) {
      onMessage(err instanceof Error ? err.message : 'Invalid JSON sample', true)
    }
  }

  const handleApproveSchema = async () => {
    const targetIdVal = selectedEndpointId || endpoints[0]?.id
    if (!targetIdVal || !suggestedSchema) return
    try {
      await api.updateEndpointSchema(targetIdVal, suggestedSchema)
      setSuggestedSchema(null)
      await onChanged()
      onMessage('Golden Schema approved.')
    } catch (err) {
      onMessage(err instanceof Error ? err.message : 'Failed to save schema', true)
    }
  }

  return (
    <>
      <section className="card">
        <h2>Emergency fail-open switch</h2>
        <p className="muted">Disable this to stop every endpoint from delivering original payloads during Golden Schema drift.</p>
        <label className="fail-open-toggle">
          <input type="checkbox" checked={user.failOpenEnabled} onChange={async (e) => {
            const enabled = e.target.checked
            try {
              const result = await api.setFailOpenEnabled(enabled)
              onUserChanged({ ...user, failOpenEnabled: result.failOpenEnabled })
              onMessage(enabled ? 'Fail-open enabled for opted-in endpoints.' : 'Fail-open emergency switch is off.')
            } catch (err) {
              onMessage(err instanceof Error ? err.message : 'Failed to update fail-open setting.', true)
            }
          }} />
          <span><strong>{user.failOpenEnabled ? 'Fail-open allowed' : 'Fail-open disabled'}</strong><small>Allow opted-in endpoints to deliver original payloads during Golden Schema drift.</small></span>
        </label>
      </section>
      <div className={endpoints.length > 0 ? 'section-grid two-col' : 'section-grid'}>
        <section className="card">
          <h2>New Endpoint</h2>
          <form action={createAction}>
            <div className="field">
              <label htmlFor={nameId}>Name</label>
              <input id={nameId} name="name" placeholder="Orders Webhook" required />
            </div>
            <div className="field">
              <label htmlFor={providerId}>Provider</label>
              <select id={providerId} name="provider" value={providerDraft} onChange={(e) => setProviderDraft(e.target.value as Endpoint['provider'])}>
                <option value="custom">Custom JSON</option>
                <option value="n8n">n8n</option>
                <option value="make">Make</option>
                <option value="zapier">Zapier</option>
                <option value="shopify">Shopify</option>
                <option value="stripe">Stripe</option>
                <option value="standard_webhooks">Standard Webhooks</option>
              </select>
            </div>
            {providerDraft === 'standard_webhooks' ? (
              <>
                <div className="field">
                  <label htmlFor="standard-algorithm">Standard Webhooks algorithm</label>
                  <select id="standard-algorithm" name="standardAlgorithm" value={standardAlgorithm} onChange={(e) => setStandardAlgorithm(e.target.value as 'v1' | 'v2a')}>
                    <option value="v1">HMAC-SHA256 v1</option>
                    <option value="v2a">Ed25519 v2a</option>
                  </select>
                </div>
                {standardAlgorithm === 'v2a' ? (
                  <div className="field">
                    <label htmlFor="standard-endpoint-id">Sender’s Standard Webhooks endpoint ID</label>
                    <input id="standard-endpoint-id" name="standardEndpointId" required />
                  </div>
                ) : null}
              </>
            ) : null}
            <div className="field">
              <label htmlFor={modeId}>Healing mode</label>
              <select id={modeId} name="mode" defaultValue="safe">
                <option value="safe">Safe Mode (manual approval required for new rules)</option>
                <option value="auto_heal">Auto Heal (verified deterministic renames only; AI still manual)</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor={targetId}>Target URL (HTTPS)</label>
              <input
                id={targetId}
                name="targetUrl"
                type="url"
                placeholder="https://api.example.com/hook"
                required
              />
            </div>
            <div className="field">
              <label htmlFor={secretId}>{providerDraft === 'standard_webhooks'
                ? standardAlgorithm === 'v1' ? 'Current Standard Webhooks secret (whsec_…)': 'Current Standard Webhooks public key (whpk_…)'
                : 'Verification secret (never shown again after saving)'}</label>
              <input id={secretId} name="secret" type="password" required />
            </div>
            {providerDraft === 'standard_webhooks' ? (
              <div className="field">
                <label htmlFor="standard-previous-key">Previous key during rotation (optional)</label>
                <input id="standard-previous-key" name="previousSecret" type="password" />
              </div>
            ) : null}
            <div className="field">
              <label htmlFor="drift-policy">Golden Schema drift policy</label>
              <select id="drift-policy" name="driftPolicy" defaultValue="hold">
                <option value="hold">Hold for review</option>
                <option value="deliver_original">Deliver original payload with warning headers</option>
              </select>
            </div>
            <MaskPathsEditor value={newMaskPaths} onChange={setNewMaskPaths} />
            <PrimaryActionButton glassEnabled={glassEnabled} type="submit" disabled={creating}>
              {creating ? 'Saving...' : 'Create endpoint'}
            </PrimaryActionButton>
          </form>
        </section>

        {endpoints.length > 0 ? (
          <section className="card">
            <h2>Suggest Golden Schema</h2>
            <div className="field">
              <label htmlFor="schema-ep">Endpoint</label>
              <select
                id="schema-ep"
                value={selectedEndpointId || endpoints[0].id}
                onChange={(e) => setSelectedEndpointId(e.target.value)}
              >
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="schema-sample">Sample JSON (object or array)</label>
              <textarea
                id="schema-sample"
                value={sampleText}
                onChange={(e) => setSampleText(e.target.value)}
              />
            </div>
            <div className="row">
              <button type="button" onClick={() => void handleInfer()}>
                Suggest schema
              </button>
              {suggestedSchema ? (
                <button type="button" className="secondary" onClick={() => void handleApproveSchema()}>
                  Approve schema
                </button>
              ) : null}
            </div>
            {suggestedSchema ? (
              <pre className="code-block">{JSON.stringify(suggestedSchema, null, 2)}</pre>
            ) : null}
          </section>
        ) : null}
      </div>

      {endpoints.length > 0 ? (
        <div className="card-grid">
          {endpoints.map((ep) => (
            <EndpointCard key={ep.id} ep={ep} onChanged={onChanged} onMessage={onMessage} />
          ))}
        </div>
      ) : null}
    </>
  )
}

function EventCard({
  ev,
  onReplay,
  selected,
  onSelect,
}: {
  ev: WebhookEvent
  onReplay: (eventId: string) => Promise<void>
  selected: boolean
  onSelect: (eventId: string, selected: boolean) => void
}) {
  const [attempts, setAttempts] = useState<DeliveryAttempt[] | null>(null)
  const [loadingAttempts, setLoadingAttempts] = useState(false)

  const toggleAttempts = async () => {
    if (attempts !== null) {
      setAttempts(null)
      return
    }
    setLoadingAttempts(true)
    try {
      const res = await api.listEventAttempts(ev.id)
      setAttempts(res.attempts)
    } finally {
      setLoadingAttempts(false)
    }
  }

  return (
    <section className="card">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <div className="row">
          {ev.status === 'dlq' || ev.status === 'drift_detected' ? (
            <input aria-label={`Select event ${ev.id} for batch replay`} type="checkbox" checked={selected} onChange={(e) => onSelect(ev.id, e.target.checked)} />
          ) : null}
          <strong>{ev.provider}</strong>
        </div>
        <span className={`badge ${ev.status}`}>{ev.status}</span>
      </div>
      <p className="muted">
        {new Date(ev.receivedAtIso).toLocaleString()} · Attempts: {ev.attemptCount}
        {ev.lastError ? ` · Error: ${ev.lastError}` : ''}
      </p>
      {ev.healDecision ? (
        <p className="muted">
          Healing: {ev.healDecision.mode} ·{' '}
          {ev.healDecision.applied ? `applied (${ev.healDecision.origin})` : `declined`} ·{' '}
          {ev.healDecision.reason}
        </p>
      ) : null}
      <DriftDiffList items={ev.driftSummary} />
      <pre className="code-block">{JSON.stringify(ev.maskedPayload, null, 2)}</pre>
      {ev.maskedTransformedBody !== null ? (
        <details>
          <summary>Transformed output (masked)</summary>
          <pre className="code-block">{JSON.stringify(ev.maskedTransformedBody, null, 2)}</pre>
        </details>
      ) : null}
      <div className="row" style={{ marginTop: 8 }}>
        {ev.status !== 'erased' ? (
          <button type="button" className="secondary" onClick={() => void onReplay(ev.id)}>
            Replay
          </button>
        ) : null}
        <button type="button" className="secondary" onClick={() => void toggleAttempts()}>
          {loadingAttempts ? 'Loading...' : attempts !== null ? 'Hide attempts' : 'View attempts'}
        </button>
      </div>
      {attempts !== null ? (
        attempts.length === 0 ? (
          <p className="muted" style={{ marginTop: 8 }}>
            No delivery attempts yet.
          </p>
        ) : (
          <div className="diff-list">
            {attempts.map((a) => (
              <div className="diff-item" key={a.id}>
                <span>#{a.attemptNumber}</span>
                <span className={`badge ${a.errorCode ? 'dlq' : 'delivered'}`}>
                  {a.statusCode ?? 'err'}
                </span>
                <span>{a.durationMs}ms</span>
                {a.errorCode ? <span className="muted">{a.errorCode}</span> : null}
              </div>
            ))}
          </div>
        )
      ) : null}
    </section>
  )
}

function EventsTab({
  events,
  nextCursor,
  query,
  onQueryChange,
  onSearch,
  onLoadMore,
  statusFilter,
  onStatusFilterChange,
  onReplay,
  onReplayBatch,
}: {
  events: WebhookEvent[]
  nextCursor: string | null
  query: string
  onQueryChange: (query: string) => void
  onSearch: () => void
  onLoadMore: () => Promise<void>
  statusFilter: string
  onStatusFilterChange: (status: string) => void
  onReplay: (eventId: string) => Promise<void>
  onReplayBatch: (eventIds: string[], dryRun: boolean) => Promise<{
    dryRun: boolean
    acceptedCount?: number
    eligibleCount?: number
    skippedCount: number
  }>
}) {
  const filterId = useId()
  const searchId = useId()
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [batchPreview, setBatchPreview] = useState<string | null>(null)
  const [batchBusy, setBatchBusy] = useState(false)
  const updateSelection = (id: string, selected: boolean) => {
    setBatchPreview(null)
    setSelectedIds((current) => selected
      ? current.includes(id) || current.length >= 25 ? current : [...current, id]
      : current.filter((item) => item !== id))
  }
  const previewBatch = async () => {
    setBatchBusy(true)
    try {
      const result = await onReplayBatch(selectedIds, true)
      setBatchPreview(`${result.eligibleCount ?? 0} eligible · ${result.skippedCount} skipped`)
    } finally {
      setBatchBusy(false)
    }
  }
  const queueBatch = async () => {
    setBatchBusy(true)
    try {
      const result = await onReplayBatch(selectedIds, false)
      setBatchPreview(`${result.acceptedCount ?? 0} queued · ${result.skippedCount} skipped`)
      setSelectedIds([])
    } finally {
      setBatchBusy(false)
    }
  }
  return (
    <>
      <section className="card">
        <div className="field">
          <label htmlFor={searchId}>Search event ID or idempotency key (batch selection max 25)</label>
          <div className="row">
            <input id={searchId} value={query} maxLength={255} onChange={(e) => onQueryChange(e.target.value)} />
            <button type="button" onClick={() => { setSelectedIds([]); setBatchPreview(null); onSearch() }}>Search</button>
          </div>
        </div>
        <div className="field" style={{ marginBottom: 0 }}>
          <label htmlFor={filterId}>Status filter</label>
          <select
            id={filterId}
            value={statusFilter}
            onChange={(e) => {
              setSelectedIds([])
              setBatchPreview(null)
              onStatusFilterChange(e.target.value)
            }}
          >
            <option value="">All</option>
            <option value="drift_detected">drift_detected</option>
            <option value="delivered">delivered</option>
            <option value="retrying">retrying</option>
            <option value="dlq">dlq</option>
            <option value="accepted">accepted</option>
            <option value="erased">erased</option>
          </select>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <button type="button" className="secondary" disabled={!selectedIds.length || batchBusy} onClick={() => void previewBatch()}>
            Preview batch ({selectedIds.length})
          </button>
          <button type="button" disabled={!selectedIds.length || batchBusy || !batchPreview} onClick={() => void queueBatch()}>
            Queue eligible events
          </button>
          {batchPreview ? <span className="muted" aria-live="polite">{batchPreview}</span> : null}
        </div>
      </section>
      {events.length === 0 ? (
        <section className="card">
          <p className="muted">No webhook events match this filter.</p>
        </section>
      ) : (
        <div className="card-grid">
          {events.map((ev) => (
            <EventCard key={ev.id} ev={ev} onReplay={onReplay} selected={selectedIds.includes(ev.id)} onSelect={updateSelection} />
          ))}
        </div>
      )}
      {nextCursor ? <div className="row" style={{ justifyContent: 'center', marginTop: 16 }}>
        <button type="button" className="secondary" onClick={() => void onLoadMore()}>Load more events</button>
      </div> : null}
    </>
  )
}

function RuleCard({
  rule,
  onApprove,
  onReject,
}: {
  rule: HealingRule
  onApprove: (id: string) => Promise<void>
  onReject: (id: string) => Promise<void>
}) {
  const exprId = useId()
  const sampleId = useId()
  const [expressionDraft, setExpressionDraft] = useState(rule.jsonataExpression)
  const [sampleText, setSampleText] = useState('{"id":"ord_1","total_amount":42}')
  const [testResult, setTestResult] = useState<string | null>(null)
  const [testError, setTestError] = useState(false)

  const handleTest = async () => {
    try {
      const sample = JSON.parse(sampleText)
      const res = await api.testRule(rule.id, sample, expressionDraft)
      setTestError(false)
      setTestResult(JSON.stringify(res.maskedOutput, null, 2))
    } catch (err) {
      setTestError(true)
      setTestResult(err instanceof Error ? err.message : 'Test failed')
    }
  }

  return (
    <section className="card">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <strong>Version v{rule.version}</strong>
        <span className={`badge ${rule.status}`}>
          {rule.status}
          {rule.source ? ` · ${rule.source}` : ''}
        </span>
      </div>
      <p className="muted">
        {rule.explanation} · Uses: {rule.usageCount}
      </p>
      <DriftDiffList items={rule.sampleDiffMasked} />
      <div className="field">
        <label htmlFor={exprId}>JSONata expression (editable for sandbox test only)</label>
        <textarea
          id={exprId}
          value={expressionDraft}
          onChange={(e) => setExpressionDraft(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor={sampleId}>Test with sample JSON</label>
        <textarea
          id={sampleId}
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
        />
      </div>
      <div className="row">
        <button type="button" className="secondary" onClick={() => void handleTest()}>
          Test
        </button>
        {rule.status === 'proposed' ? (
          <>
            <button type="button" onClick={() => void onApprove(rule.id)}>
              Approve
            </button>
            <button type="button" className="danger" onClick={() => void onReject(rule.id)}>
              Reject
            </button>
          </>
        ) : null}
      </div>
      {testResult ? (
        <pre className={`code-block ${testError ? 'notice error' : ''}`}>{testResult}</pre>
      ) : null}
    </section>
  )
}

function RulesTab({
  rules,
  onApprove,
  onReject,
}: {
  rules: HealingRule[]
  onApprove: (id: string) => Promise<void>
  onReject: (id: string) => Promise<void>
}) {
  if (rules.length === 0) {
    return (
      <>
        <header className="rules-page-heading">
          <img src="/icons/rules-detail.png" alt="" width="32" height="32" />
          <h2>Healing rules</h2>
        </header>
        <section className="card rules-empty-state">
          <img className="rules-empty-icon" src="/icons/rules-detail.png" alt="" width="52" height="52" />
          <h2>No healing rules yet.</h2>
          <p className="muted">Rules will appear here when schema changes are proposed for review.</p>
        </section>
      </>
    )
  }
  return (
    <>
      <header className="rules-page-heading">
        <img src="/icons/rules-detail.png" alt="" width="32" height="32" />
        <h2>Healing rules</h2>
      </header>
      <div className="card-grid">
        {rules.map((rule) => (
          <RuleCard key={rule.id} rule={rule} onApprove={onApprove} onReject={onReject} />
        ))}
      </div>
    </>
  )
}

function PrivacyTab({
  user,
  onPurge,
  onErase,
}: {
  user: User
  onPurge: () => Promise<void>
  onErase: () => Promise<void>
}) {
  const [confirmErase, setConfirmErase] = useState(false)
  return (
    <section className="card">
      <h2>Privacy &amp; Data Erasure</h2>
      <p className="muted">
        Account: {user.name} ({user.email})
      </p>
      <p className="muted">
        Payloads shown in the dashboard are masked; stored raw bodies are cleared when their
        retention window expires or when your account is erased.
      </p>
      <div className="row">
        <button type="button" className="secondary" onClick={() => void onPurge()}>
          Purge expired events
        </button>
        {!confirmErase ? (
          <button type="button" className="danger" onClick={() => setConfirmErase(true)}>
            Erase account &amp; data
          </button>
        ) : (
          <button type="button" className="danger" onClick={() => void onErase()}>
            Confirm erasure (irreversible)
          </button>
        )}
      </div>
    </section>
  )
}

function SettingsTab({
  glassEnabled,
  onGlassEnabledChange,
  theme,
  onThemeChange,
}: {
  glassEnabled: boolean
  onGlassEnabledChange: (enabled: boolean) => void
  theme: 'dark' | 'light'
  onThemeChange: (theme: 'dark' | 'light') => void
}) {
  return (
    <section className="card settings-card">
      <div className="settings-heading">
        <span className="eyebrow">Appearance</span>
        <h2>Interface preferences</h2>
        <p className="muted">Choose your preferred theme and visual effects for this device.</p>
      </div>
      <div className="settings-preference-row">
        <ThemePreference theme={theme} onChange={onThemeChange} />
        <LiquidGlassPreference enabled={glassEnabled} onChange={onGlassEnabledChange} />
      </div>
      <div className="settings-support-row">
        <div>
          <h3>Need help?</h3>
          <p className="muted">Contact us about sign-in, password reset, or product feedback.</p>
        </div>
        <SupportLink />
      </div>
    </section>
  )
}

export function App() {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState<Tab>('endpoints')
  const [glassEnabled, setGlassEnabled] = useState(readLiquidGlassPreference)
  const [theme, setTheme] = useState(readThemePreference)
  const [endpoints, setEndpoints] = useState<Endpoint[]>([])
  const [events, setEvents] = useState<WebhookEvent[]>([])
  const [eventsNextCursor, setEventsNextCursor] = useState<string | null>(null)
  const [rules, setRules] = useState<HealingRule[]>([])
  const [statusFilter, setStatusFilter] = useState('')
  const [eventQuery, setEventQuery] = useState('')
  const [notice, setNotice] = useState<{ text: string; isError: boolean } | null>(null)

  const updateGlassPreference = (enabled: boolean) => {
    setGlassEnabled(enabled)
    try {
      window.localStorage.setItem(LIQUID_GLASS_STORAGE_KEY, enabled ? 'on' : 'off')
    } catch {
      // The in-memory preference still applies when browser storage is unavailable.
    }
  }

  const updateTheme = (nextTheme: 'dark' | 'light') => {
    setTheme(nextTheme)
    document.documentElement.dataset.theme = nextTheme
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, nextTheme)
    } catch {
      // The in-memory preference still applies when browser storage is unavailable.
    }
  }

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'light' ? '#eef4f8' : '#07111f')
    const syncTheme = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEY) setTheme(event.newValue === 'light' ? 'light' : 'dark')
    }
    window.addEventListener('storage', syncTheme)
    return () => window.removeEventListener('storage', syncTheme)
  }, [theme])

  const refreshData = async (filterStatus = statusFilter, query = eventQuery) => {
    const [epRes, evRes, ruleRes] = await Promise.all([
      api.listEndpoints(),
      api.listEvents({ status: filterStatus || undefined, query: query || undefined, limit: 50 }),
      api.listRules(),
    ])
    setEndpoints(epRes.endpoints)
    setEvents(evRes.events)
    setEventsNextCursor(evRes.nextCursor)
    setRules(ruleRes.rules)
  }

  const loadMoreEvents = async () => {
    if (!eventsNextCursor) return
    const page = await api.listEvents({
      status: statusFilter || undefined,
      query: eventQuery || undefined,
      cursor: eventsNextCursor,
      limit: 50,
    })
    setEvents((current) => [...current, ...page.events])
    setEventsNextCursor(page.nextCursor)
  }

  useEffect(() => {
    let cancelled = false
    api
      .me()
      .then(async (res) => {
        if (cancelled) return
        setUser(res.user)
        await refreshData()
      })
      .catch(() => {
        if (!cancelled) setUser(null)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const showMessage = (text: string, isError = false) => setNotice({ text, isError })

  if (loading) {
    return (
      <main className="app-shell" data-glass-effects={glassEnabled ? 'on' : 'off'}>
        <section className="loading-screen" role="status" aria-live="polite">
          <div className="loading-mark">
            <img src="/logo.png" alt="" width="38" height="38" />
            <span className="loading-spinner" aria-hidden="true" />
          </div>
          <h1>DriftHeal</h1>
          <p className="muted">Loading your workspace...</p>
          <span className="loading-version">Version 0.5.5</span>
        </section>
      </main>
    )
  }

  if (!user) {
    return (
      <AuthView
        glassEnabled={glassEnabled}
        onGlassEnabledChange={updateGlassPreference}
        theme={theme}
        onAuthenticated={(u) => {
          setUser(u)
          void refreshData()
        }}
      />
    )
  }

  const deliveredCount = events.filter((e) => e.status === 'delivered').length
  const driftCount = events.filter((e) => e.status === 'drift_detected').length
  const pendingRulesCount = rules.filter((r) => r.status === 'proposed').length

  return (
    <div className="app-layout" data-theme={theme} data-glass-effects={glassEnabled ? 'on' : 'off'}>
      <main className="app-shell" data-glass-effects={glassEnabled ? 'on' : 'off'}>
        <header className="topbar">
          <h1 className="topbar-brand">
            <img className="brand-logo" src="/logo.png" alt="" width="28" height="28" />
            DriftHeal
          </h1>
          <div className="topbar-actions">
            <a className="github-link" href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
              <GitHubIcon />
              GitHub
            </a>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                void api.logout().then(() => {
                  setUser(null)
                  setEndpoints([])
                  setEvents([])
                  setEventsNextCursor(null)
                  setRules([])
                })
              }}
            >
              Sign out
            </button>
          </div>
        </header>

        <section className="stats-stage" aria-label="Overview metrics">
          <div className="stats-grid">
            {[
              { label: 'Endpoints', value: endpoints.length, tone: '' },
              { label: 'Delivered', value: deliveredCount, tone: 'ok' },
              { label: 'Drift', value: driftCount, tone: 'warn' },
              { label: 'Pending', value: pendingRulesCount, tone: 'warn' },
            ].map(({ label, value, tone }) => {
              const content = (
                <>
                  <div className={`stat-value ${tone}`}>{value}</div>
                  <div className="stat-label">{label}</div>
                </>
              )
              return glassEnabled ? (
                <GlassCard
                  key={label}
                  role="group"
                  aria-label={`${label}: ${value}`}
                  surface="hybrid"
                  className="flex min-h-[68px] flex-col items-center justify-center rounded-2xl p-2 text-center sm:min-h-[78px] sm:p-3"
                >
                  {content}
                </GlassCard>
              ) : (
                <div key={label} className="stat-card stat-card-solid">
                  {content}
                </div>
              )
            })}
          </div>
        </section>

        {notice ? (
          <div className={`notice ${notice.isError ? 'error' : ''}`}>{notice.text}</div>
        ) : null}

        {tab === 'endpoints' ? (
          <EndpointsTab
            endpoints={endpoints}
            user={user}
            glassEnabled={glassEnabled}
            onUserChanged={setUser}
            onChanged={refreshData}
            onMessage={showMessage}
          />
        ) : null}
        {tab === 'events' ? (
          <EventsTab
            events={events}
            nextCursor={eventsNextCursor}
            query={eventQuery}
            onQueryChange={(next) => setEventQuery(next)}
            onSearch={() => void refreshData(statusFilter, eventQuery)}
            onLoadMore={loadMoreEvents}
            statusFilter={statusFilter}
            onStatusFilterChange={(next) => {
              setStatusFilter(next)
              void refreshData(next)
            }}
            onReplay={async (eventId) => {
              try {
                const res = await api.replayEvent(eventId)
                await refreshData()
                showMessage(`Replay outcome: ${res.outcome}`)
              } catch (err) {
                showMessage(err instanceof Error ? err.message : 'Replay failed', true)
              }
            }}
            onReplayBatch={async (eventIds, dryRun) => {
              const result = await api.replayBatch(eventIds, dryRun)
              if (!dryRun) await refreshData()
              return result
            }}
          />
        ) : null}
        {tab === 'rules' ? (
          <RulesTab
            rules={rules}
            onApprove={async (id) => {
              const res = await api.approveRule(id)
              await refreshData()
              const requeued = res.requeuedEvents ?? 0
              showMessage(
                requeued > 0
                  ? `Rule approved. ${requeued} waiting event${requeued === 1 ? '' : 's'} queued for delivery.`
                  : 'Rule approved.',
              )
            }}
            onReject={async (id) => {
              await api.rejectRule(id)
              await refreshData()
              showMessage('Rule rejected.')
            }}
          />
        ) : null}
        {tab === 'privacy' ? (
          <PrivacyTab
            user={user}
            onPurge={async () => {
              const res = await api.purgeExpired()
              await refreshData()
              showMessage(`Purged ${res.purgedCount} expired events.`)
            }}
            onErase={async () => {
              await api.eraseAccount()
              setUser(null)
              setEndpoints([])
              setEvents([])
              setEventsNextCursor(null)
              setRules([])
              showMessage('Your account and personal data have been erased.')
            }}
          />
        ) : null}
        {tab === 'settings' ? (
          <SettingsTab glassEnabled={glassEnabled} onGlassEnabledChange={updateGlassPreference} theme={theme} onThemeChange={updateTheme} />
        ) : null}

        <footer className="app-footer">
          <span>DriftHeal · Safe Mode webhook recovery</span>
          <a href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
            <GitHubIcon />
            SametESR1997/driftheal-proxy
          </a>
        </footer>
      </main>

      <nav className="bottom-nav" aria-label="Primary navigation">
        <div className="nav-brand">
          <img className="brand-logo" src="/logo.png" alt="" width="28" height="28" />
          DriftHeal
        </div>
        {NAV_ITEMS.map(({ tab: navTab, label, icon }) => (
          <button
            key={navTab}
            type="button"
            className={tab === navTab ? 'active' : ''}
            aria-current={tab === navTab ? 'page' : undefined}
            aria-label={label}
            onClick={() => setTab(navTab)}
          >
            <img src={`/icons/${icon}.png`} alt="" width="24" height="24" />
            <span>{label}</span>
          </button>
        ))}
      </nav>
    </div>
  )
}
