import { useActionState, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { GlassButton } from '@/components/liquid-glass/glass-button'
import { GlassCard } from '@/components/liquid-glass/glass-card'
import { Switch as LiquidGlassSwitch } from '@/components/liquid-glass/controls/Switch'
import {
  api,
  type AppPublicConfig,
  type ApiTokenScope,
  type DeliveryAttempt,
  type Endpoint,
  type HealingRule,
  type User,
  type WebhookEvent,
} from './api.ts'
import { TurnstileWidget } from './components/TurnstileWidget.tsx'
import { LegalPage } from './components/LegalPage.tsx'
import { LEGAL_DOC_LIST, LEGAL_VERSION, legalDocFromPathname, type LegalDocId } from './legal.ts'
import { validateMaskPathsInput } from './maskPaths.ts'
import { formatDateTime, formatNumber, isSupportedLocale, LOCALE_NAMES, setActiveLocale, SUPPORTED_LOCALES, translate, translateEnum, translatePlural, translateProvider, type Locale } from './i18n.ts'

const GITHUB_REPO_URL = 'https://github.com/SametESR1997/driftheal-proxy'
const LIQUID_GLASS_STORAGE_KEY = 'driftheal-liquid-glass-effects'
const THEME_STORAGE_KEY = 'driftheal-theme'
const LOCALE_STORAGE_KEY = 'driftheal-locale'

function browserLocale(): Locale {
  const tags = navigator.languages?.length ? navigator.languages : [navigator.language]
  for (const tag of tags) {
    const normalized = tag.toLowerCase()
    if (normalized === 'pt' || normalized.startsWith('pt-br')) return 'pt-BR'
    if (normalized.startsWith('de')) return 'de'
    if (normalized.startsWith('ja')) return 'ja'
    if (normalized.startsWith('fr')) return 'fr'
    if (normalized.startsWith('es')) return 'es'
    if (normalized.startsWith('en')) return 'en'
  }
  return 'en'
}

function readLocalePreference(): Locale {
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY)
    if (isSupportedLocale(saved)) return saved
  } catch {
    // Fall back to the browser's preferred supported locale.
  }
  return browserLocale()
}

function LanguagePicker({ locale, onChange }: { locale: Locale; onChange: (locale: Locale) => void }) {
  return (
    <label className="language-picker">
      <span>{translate("ui.language")}</span>
      <select aria-label={translate("ui.language")} value={locale} onChange={(event) => {
        if (isSupportedLocale(event.target.value)) onChange(event.target.value)
      }}>
        {SUPPORTED_LOCALES.map((option) => <option key={option} value={option}>{LOCALE_NAMES[option]}</option>)}
      </select>
    </label>
  )
}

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

function SupportLink({ email }: { email: string | null }) {
  if (!email) return null
  return (
    <a className="github-link support-link" href={`mailto:${encodeURIComponent(email)}?subject=DriftHeal%20Proxy%20Support`}>
      {translate("ui.email_support")}</a>
  )
}

function LegalLinks({
  onOpenDoc,
  compact = false,
}: {
  onOpenDoc: (docId: LegalDocId) => void
  compact?: boolean
}) {
  return (
    <nav className={`legal-links${compact ? ' compact' : ''}`} aria-label={translate('ui.legal_and_policies')}>
      {LEGAL_DOC_LIST.map((doc) => (
        <a
          key={doc.id}
          href={doc.path}
          onClick={(event) => {
            event.preventDefault()
            onOpenDoc(doc.id)
          }}
        >
          {translate(doc.titleKey)}
        </a>
      ))}
    </nav>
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
        label={translate("ui.liquid_glass_effects")}
        description={compact ? undefined : translate("ui.use_animated_glass_refraction_and_frosted_surfaces")}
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
        <strong>{translate("ui.daylight_mode")}</strong>
        <span>{translate("ui.use_a_bright_appearance_for_this_device")}</span>
      </div>
      <LiquidGlassSwitch label={translate("ui.daylight_mode")} theme={theme} checked={theme === 'light'} onChange={(enabled) => onChange(enabled ? 'light' : 'dark')} />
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
  { tab: 'endpoints', label: "ui.endpoints", icon: 'endpoints' },
  { tab: 'events', label: "ui.events", icon: 'events' },
  { tab: 'rules', label: "ui.rules", icon: 'rules' },
  { tab: 'privacy', label: "ui.privacy", icon: 'privacy' },
  { tab: 'settings', label: "ui.settings", icon: 'settings' },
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
          {item.expected ? <span className="muted">{translate("ui.expected")}{" "}{item.expected}</span> : null}
          {item.actual ? <span className="muted">{translate("ui.actual")}{" "}{item.actual}</span> : null}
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
      <label>{translate("ui.custom_mask_paths")}</label>
      <p className="muted">{translate("ui.json_pointer_paths_for_example_customer_nationalid_or_users_code")}</p>
      {value.map((path, index) => {
        const inputId = `${idPrefix}-mask-path-${index}`
        return (
          <div className="mask-path-row" key={inputId}>
            <input
              id={inputId}
              type="text"
              value={path}
              placeholder={translate("ui.sample_mask_path")}
              aria-label={`${translate("ui.mask_path")}${index + 1}`}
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
              aria-label={`${translate("ui.remove_mask_path")}${index + 1}`}
              onClick={() => onChange(value.filter((_, itemIndex) => itemIndex !== index))}
            >
              {translate("ui.remove")}</button>
          </div>
        )
      })}
      {error ? (
        <p className="input-error" role="alert">
          {translate(error === 'too_many_mask_paths'
            ? "ui.use_no_more_than_50_mask_paths"
            : "ui.each_path_must_be_a_valid_json_pointer_up_to_200_characters")}
        </p>
      ) : null}
      <button
        type="button"
        className="secondary"
        disabled={value.length >= 50}
        onClick={() => onChange([...value, ''])}
      >
        {translate("ui.add_mask_path")}</button>
    </div>
  )
}

function AuthView({
  onAuthenticated,
  locale,
  onLocaleChange,
  glassEnabled,
  onGlassEnabledChange,
  theme,
  onOpenLegal,
}: {
  onAuthenticated: (user: User) => void
  locale: Locale
  onLocaleChange: (locale: Locale) => void
  glassEnabled: boolean
  onGlassEnabledChange: (enabled: boolean) => void
  theme: 'dark' | 'light'
  onOpenLegal: (docId: LegalDocId) => void
}) {
  const [mode, setMode] = useState<AuthMode>('login')
  const [publicConfig, setPublicConfig] = useState<AppPublicConfig>({
    appVersion: '0.7.3',
    legalVersion: LEGAL_VERSION,
    turnstileSiteKey: null,
    passwordResetEnabled: false,
    supportEmail: null,
  })
  const [turnstileToken, setTurnstileToken] = useState('')
  const [turnstileFailed, setTurnstileFailed] = useState(false)
  const [turnstileResetKey, setTurnstileResetKey] = useState(0)
  const [resetEmail, setResetEmail] = useState('')
  const [loginEmail, setLoginEmail] = useState('')
  const [authEmail, setAuthEmail] = useState('')
  const [authName, setAuthName] = useState('')
  const [authPassword, setAuthPassword] = useState('')
  const [authConfirmPassword, setAuthConfirmPassword] = useState('')
  const [authCode, setAuthCode] = useState('')
  const [authMfaCode, setAuthMfaCode] = useState('')
  const [legalAccepted, setLegalAccepted] = useState(false)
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
  const mfaCodeId = useId()
  const legalConsentId = useId()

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
    setLegalAccepted(false)
    setAuthPassword('')
    setAuthConfirmPassword('')
    setAuthCode('')
    setAuthMfaCode('')
    setTurnstileToken('')
    setTurnstileFailed(false)
    setTurnstileResetKey((k) => k + 1)
  }

  const [error, submitAction, isPending] = useActionState(
    async (_prev: string | null, formData: FormData) => {
      const email = String(formData.get('email') ?? '').trim()
      const password = String(formData.get('password') ?? '')
      const confirmPassword = String(formData.get('confirmPassword') ?? '')
      const name = String(formData.get('name') ?? '').trim()
      const code = String(formData.get('code') ?? '').trim()
      const mfaCode = String(formData.get('mfaCode') ?? '').trim()

      try {
        if (needsTurnstile && !turnstileToken) {
          return "ui.please_complete_the_human_verification_check"
        }
        if (mode === 'register') {
          if (password !== confirmPassword) {
            return "ui.passwords_do_not_match"
          }
          if (!legalAccepted) {
            return 'ui.please_accept_legal_documents'
          }
          const res = await api.register({
            name,
            email,
            password,
            confirmPassword,
            legalAccepted,
            locale,
            turnstileToken: turnstileToken || undefined,
          })
          if (res.status !== 'accepted') return 'ui.request_failed'
          setLoginEmail(email)
          setAuthEmail(email)
          setInfo('ui.registration_accepted_sign_in_to_continue')
          switchMode('login', true)
          return null
        }
        if (mode === 'login') {
          const res = await api.login({
            email,
            password,
            mfaCode: mfaCode || undefined,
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
          setAuthEmail(email)
          setResendCount(1)
          setInfo("ui.if_an_account_exists_for_that_email_a_6_digit_reset_code_has_been_sent")
          switchMode('reset', true)
          return null
        }
        if (password !== confirmPassword) {
          return "ui.passwords_do_not_match"
        }
        await api.resetPassword({ email, code, password, confirmPassword })
        setInfo("ui.password_updated_please_sign_in_with_your_new_password")
        switchMode('login', true)
        return null
      } catch (err) {
        if (needsTurnstile) {
          setTurnstileToken('')
          setTurnstileResetKey((k) => k + 1)
        }
        const msg = err instanceof Error ? err.message : 'Request failed'
        if (msg === 'captcha_failed') return "ui.verification_check_failed_please_try_again"
        if (msg === 'passwords_do_not_match') return "ui.passwords_do_not_match"
        if (msg === 'invalid_or_expired_code') return "ui.invalid_or_expired_reset_code"
        if (msg === 'invalid_credentials') return "ui.the_email_or_password_is_incorrect_check_your_details_or_reset_your_password"
        if (msg === 'mfa_required') return 'ui.enter_authenticator_or_recovery_code'
        if (msg === 'invalid_mfa_code') return 'ui.authenticator_or_recovery_code_is_invalid'
        if (msg === 'common_password') return "ui.new_password_is_too_common"
        if (msg === 'email_in_use') return "ui.an_account_with_this_email_address_already_exists_try_signing_in_or_reset_your_password"
        if (msg === 'invalid_registration') return "ui.please_check_your_name_email_and_password_requirements"
        if (msg === 'legal_acceptance_required') return 'ui.please_accept_legal_documents'
        if (msg === 'email_not_configured') return "ui.password_reset_is_temporarily_unavailable_please_contact_support"
        if (msg === 'rate_limited') return "ui.too_many_attempts_please_wait_a_moment_and_try_again"
        return "ui.request_failed"
      }
    },
    null,
  )

  const resendResetCode = async () => {
    if (resendCount >= 3) return
    if (publicConfig.turnstileSiteKey && !turnstileToken) {
      setResendVerificationRequired(true)
      setResendError("ui.complete_the_human_verification_check_then_request_another_code")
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
        ? "ui.the_maximum_of_3_reset_code_requests_has_been_reached_please_contact_support_if_you_still_need_help"
        : "ui.if_an_account_exists_for_that_email_a_new_6_digit_reset_code_has_been_sent")
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Request failed'
      setResendError(msg === 'captcha_failed'
        ? "ui.verification_check_failed_please_try_again"
        : msg === 'rate_limited'
          ? "ui.too_many_attempts_please_wait_a_moment_and_try_again"
          : "ui.the_reset_code_could_not_be_sent_please_try_again_or_contact_support")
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
        <img className="brand-logo lg" src="/logo.png" alt={translate("ui.driftheal_logo")} width="36" height="36" />
        {translate("ui.driftheal")}</h1>
      <p className="muted">
          {mode === 'forgot'
          ? translate("ui.enter_your_email_address_to_receive_a_6_digit_reset_code")
          : mode === 'reset'
            ? translate("ui.enter_the_6_digit_code_from_your_email_and_choose_a_new_password")
            : translate("ui.detect_webhook_schema_drift_mask_sensitive_data_and_recover_safely")}
      </p>
      {info ? <div className="notice">{translate(info)}</div> : null}
      {error ? <div className="notice error">{translate(error)}</div> : null}
      <form action={submitAction}>
        {mode === 'register' ? (
          <div className="field">
            <label htmlFor={nameId}>{translate("ui.name")}</label>
            <input id={nameId} name="name" required autoComplete="name" value={authName} onChange={(e) => setAuthName(e.target.value)} />
          </div>
        ) : null}

        <div className="field">
          <label htmlFor={emailId}>{translate("ui.email")}</label>
          <input
            id={emailId}
            name="email"
            type="email"
            required
            autoComplete="email"
            value={authEmail || (mode === 'reset' ? resetEmail : mode === 'login' ? loginEmail : '')}
            onChange={(e) => setAuthEmail(e.target.value)}
          />
        </div>

        {mode === 'reset' ? (
          <div className="field">
            <label htmlFor={codeId}>{translate("ui.6_digit_verification_code")}</label>
            <input
              id={codeId}
              name="code"
              inputMode="numeric"
              pattern="\d{6}"
              maxLength={6}
              required
              autoComplete="one-time-code"
              placeholder={translate("ui.sample_verification_code")}
              value={authCode}
              onChange={(e) => setAuthCode(e.target.value)}
            />
          </div>
        ) : null}

        {mode !== 'forgot' ? (
          <div className="field">
            <label htmlFor={passwordId}>
              {translate(mode === 'reset' ? "ui.new_password_at_least_8_characters" : "ui.password_at_least_8_characters")}
            </label>
            <input
              id={passwordId}
              name="password"
              type="password"
              minLength={8}
              maxLength={256}
              required
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              value={authPassword}
              onChange={(e) => setAuthPassword(e.target.value)}
            />
            {mode !== 'login' ? <p className="muted">{translate("ui.password_requirements_hint")}</p> : null}
          </div>
        ) : null}

        {mode === 'login' ? (
          <div className="field">
            <label htmlFor={mfaCodeId}>{translate('ui.authenticator_or_recovery_code')}</label>
            <input id={mfaCodeId} name="mfaCode" autoComplete="one-time-code" maxLength={28} value={authMfaCode} onChange={(e) => setAuthMfaCode(e.target.value)} />
          </div>
        ) : null}

        {mode === 'login' && publicConfig.passwordResetEnabled ? (
          <div className="auth-link-row forgot-link-row">
            <button type="button" className="link-button" aria-label={translate("ui.open_password_reset_form")} onClick={() => switchMode('forgot')}>
              {translate("ui.forgot_password")}</button>
          </div>
        ) : null}

        {mode === 'register' || mode === 'reset' ? (
          <div className="field">
            <label htmlFor={confirmPasswordId}>
              {translate(mode === 'reset' ? "ui.confirm_new_password" : "ui.confirm_password")}
            </label>
            <input
              id={confirmPasswordId}
              name="confirmPassword"
              type="password"
              minLength={8}
              maxLength={256}
              required
              autoComplete="new-password"
              value={authConfirmPassword}
              onChange={(e) => setAuthConfirmPassword(e.target.value)}
            />
          </div>
        ) : null}

        {mode === 'register' ? (
          <div className="legal-consent-block">
            <p className="muted legal-demo-hint">{translate('ui.legal_demo_notice')}</p>
            <label className="legal-consent" htmlFor={legalConsentId}>
              <input
                id={legalConsentId}
                name="legalAccepted"
                type="checkbox"
                checked={legalAccepted}
                required
                onChange={(event) => setLegalAccepted(event.target.checked)}
              />
              <span>
                {translate('ui.legal_accept_prefix')}
                <a href="/terms" target="_blank" rel="noopener noreferrer">{translate('ui.terms_of_service')}</a>
                {translate('ui.legal_accept_middle')}
                <a href="/privacy" target="_blank" rel="noopener noreferrer">{translate('ui.privacy_policy')}</a>
                {translate('ui.legal_accept_and')}
                <a href="/disclaimer" target="_blank" rel="noopener noreferrer">{translate('ui.disclaimer')}</a>
                {translate('ui.legal_accept_suffix')}
              </span>
            </label>
          </div>
        ) : null}

        {showTurnstile && publicConfig.turnstileSiteKey ? (
          <>
            <TurnstileWidget
              siteKey={publicConfig.turnstileSiteKey}
              onToken={setTurnstileToken}
              onError={setTurnstileFailed}
              resetKey={turnstileResetKey}
              theme={theme}
            />
            {turnstileFailed ? (
              <div className="notice error" role="alert">
                <span>{translate('ui.turnstile_load_failed')}</span>{' '}
                <button
                  type="button"
                  className="link-button"
                  onClick={() => {
                    setTurnstileFailed(false)
                    setTurnstileResetKey((k) => k + 1)
                  }}
                >
                  {translate('ui.retry_verification')}
                </button>
              </div>
            ) : null}
          </>
        ) : null}

        <div className="row">
          <PrimaryActionButton
            glassEnabled={glassEnabled}
            type="submit"
            disabled={isPending || (needsTurnstile && !turnstileToken)}
          >
            {translate(isPending
              ? "ui.please_wait"
              : mode === 'register'
                ? "ui.create_account"
                : mode === 'login'
                  ? "ui.sign_in"
                  : mode === 'forgot'
                    ? "ui.send_reset_code"
                    : "ui.reset_password")}
          </PrimaryActionButton>
          <button
            type="button"
            className="secondary"
            onClick={() => switchMode(mode === 'register' ? 'login' : mode === 'login' ? 'register' : 'login')}
          >
            {translate(mode === 'login' ? "ui.sign_up" : "ui.back_to_sign_in")}
          </button>
        </div>

        {mode === 'reset' ? (
          <div className="auth-link-row reset-resend-row">
            {resendCount < 3 ? (
              <button type="button" className="link-button" onClick={() => void resendResetCode()} disabled={resending}>
                {translate(resending ? "ui.sending" : "ui.didn_t_receive_the_email_resend_code")}
              </button>
            ) : null}
            {resendError ? <p className="input-error" role="alert">{translate(resendError)}</p> : null}
          </div>
        ) : null}
      </form>
      <div className="auth-footer">
        <LanguagePicker locale={locale} onChange={onLocaleChange} />
        <LiquidGlassPreference enabled={glassEnabled} onChange={onGlassEnabledChange} compact />
        <SupportLink email={publicConfig.supportEmail} />
        <LegalLinks onOpenDoc={onOpenLegal} compact />
        <a className="github-link" href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
          <GitHubIcon />
          {translate("ui.view_on_github")}</a>
        <span className="auth-version">{translate("ui.version")}{" "}{publicConfig.appVersion}</span>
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
          {translateProvider(ep.provider)} {" "}{translate("ui.separator")}{" "}{translateEnum('mode', ep.mode)} {" "}{translate("ui.separator")}{" "}{translateEnum('endpoint_state', ep.active ? 'active' : 'paused')}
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
              .then(() => onMessage('ui.proxy_url_copied_to_clipboard'))
              .catch(() => onMessage('ui.copy_failed_you_can_select_the_url_manually', true))
          }}
        >
          {translate("ui.copy_url")}</button>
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
          {translate(editing ? "ui.cancel" : "ui.edit_settings")}
        </button>
        <button
          type="button"
          className={ep.active ? 'secondary' : 'secondary'}
          onClick={async () => {
            try {
              await api.setEndpointActive(ep.id, !ep.active)
              await onChanged()
              onMessage(ep.active ? 'ui.endpoint_paused' : 'ui.endpoint_activated')
            } catch {
              onMessage('ui.failed_to_update_status', true)
            }
          }}
        >
          {translate(ep.active ? "ui.pause" : "ui.activate")}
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
                  ? 'ui.switched_to_auto_heal_mode_deterministic_renames_only_ai_rules_still_require_approval'
                  : 'ui.switched_to_safe_mode_all_new_rules_require_manual_approval',
              )
            } catch {
              onMessage('ui.failed_to_update_mode', true)
            }
          }}
        >
          {translate(ep.mode === 'safe' ? "ui.enable_auto_heal" : "ui.switch_to_safe_mode")}
        </button>
        {!confirmDelete ? (
          <button type="button" className="danger" onClick={() => setConfirmDelete(true)}>
            {translate("ui.delete")}</button>
        ) : (
          <button
            type="button"
            className="danger"
            onClick={async () => {
              try {
                await api.deleteEndpoint(ep.id)
                await onChanged()
                onMessage('ui.endpoint_deleted')
              } catch {
                onMessage('ui.failed_to_delete_endpoint', true)
              }
            }}
          >
            {translate("ui.confirm_delete")}</button>
        )}
      </div>

      {editing ? (
        <div className="endpoint-settings-editor">
          {ep.targetKind === 'http' ? <div className="field">
            <label htmlFor={editUrlId}>{translate("ui.target_url_https")}</label>
            <input
              id={editUrlId}
              type="url"
              value={targetUrlDraft}
              onChange={(e) => setTargetUrlDraft(e.target.value)}
            />
          </div> : null}
          <MaskPathsEditor value={maskPathsDraft} onChange={setMaskPathsDraft} />
          <div className="field">
            <label htmlFor={`drift-${ep.id}`}>{translate("ui.golden_schema_drift_policy")}</label>
            <select id={`drift-${ep.id}`} value={driftPolicyDraft} onChange={(e) => setDriftPolicyDraft(e.target.value as Endpoint['driftPolicy'])}>
              <option value="hold">{translate("ui.hold_for_review_default")}</option>
              <option value="deliver_original">{translate("ui.deliver_original_payload_with_warning_headers")}</option>
            </select>
          </div>
          <button
            type="button"
            onClick={async () => {
              const validationError = validateMaskPathsInput(maskPathsDraft)
              if (validationError) {
                onMessage(
                  validationError === 'too_many_mask_paths'
                    ? 'ui.use_no_more_than_50_mask_paths'
                    : 'ui.each_path_must_be_a_valid_json_pointer_up_to_200_characters',
                  true,
                )
                return
              }
              try {
                await api.updateEndpointSettings(
                  ep.id,
                  ep.targetKind === 'http' ? targetUrlDraft : undefined,
                  maskPathsDraft,
                  driftPolicyDraft,
                )
                setEditing(false)
                await onChanged()
                onMessage('ui.endpoint_settings_updated')
              } catch {
                onMessage('ui.failed_to_update_endpoint_settings', true)
              }
            }}
          >
            {translate("ui.save_settings")}</button>
        </div>
      ) : null}

      <p className="muted">
        {translate("ui.target")}{" "}{ep.targetKind === 'cli_tunnel' ? translate('ui.cli_tunnel') : ep.targetUrl} {" "}{translate("ui.auth")}{" "}{translateEnum('auth_type', ep.authConfigured ? ep.authType : 'none')} {" "}{translate("ui.retention")}{' '}
        {formatNumber(ep.retentionDays)}{translate("ui.day_abbreviation")}</p>
      {ep.targetKind === 'cli_tunnel' ? <p className="muted">{translate('ui.cli_tunnel_command_help')} <code>{'driftheal tunnel open '}{ep.id}{' --target http://127.0.0.1:8080/path'}</code></p> : null}
      <p className="muted">
        {translate("ui.custom_mask_paths_2")}{" "}{ep.maskPaths?.length ? ep.maskPaths.join(', ') : translateEnum('auth_type', 'none')}
      </p>
      <p className="muted">{translate("ui.golden_schema_drift")}{" "}{translateEnum('drift_policy', ep.driftPolicy ?? 'hold')}</p>

      {ep.provider === 'standard_webhooks' ? (
        <details className="endpoint-settings-editor">
          <summary>{translate("ui.rotate_standard_webhooks_verification_key")}</summary>
          <div className="field">
            <label htmlFor={`sw-alg-${ep.id}`}>{translate("ui.algorithm")}</label>
            <select id={`sw-alg-${ep.id}`} value={standardAlgorithm} onChange={(e) => setStandardAlgorithm(e.target.value as 'v1' | 'v2a')}>
              <option value="v1">{translate("ui.hmac_sha256_v1")}</option>
              <option value="v2a">{translate("ui.ed25519_v2a")}</option>
            </select>
          </div>
          {standardAlgorithm === 'v2a' ? (
            <div className="field">
              <label htmlFor={`sw-endpoint-${ep.id}`}>{translate("ui.sender_s_standard_webhooks_endpoint_id")}</label>
              <input id={`sw-endpoint-${ep.id}`} value={standardEndpointId} onChange={(e) => setStandardEndpointId(e.target.value)} />
            </div>
          ) : null}
          <div className="field">
            <label htmlFor={`sw-current-${ep.id}`}>{translate("ui.current_verification_key")}</label>
            <input id={`sw-current-${ep.id}`} type="password" value={standardCurrentKey} onChange={(e) => setStandardCurrentKey(e.target.value)} placeholder={standardAlgorithm === 'v1' ? 'whsec_…' : 'whpk_…'} />
          </div>
          <div className="field">
            <label htmlFor={`sw-previous-${ep.id}`}>{translate("ui.previous_key_during_rotation_optional")}</label>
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
              onMessage('ui.standard_webhooks_verification_keys_updated')
            } catch {
              onMessage('ui.failed_to_rotate_verification_keys', true)
            }
          }}>{translate("ui.save_verification_keys")}</button>
        </details>
      ) : null}

      {ep.goldenSchema ? (
        <details>
          <summary>{translate("ui.view_golden_schema")}</summary>
          <pre className="code-block">{JSON.stringify(ep.goldenSchema, null, 2)}</pre>
        </details>
      ) : (
        <p className="muted">{translate("ui.golden_schema_not_set_yet")}</p>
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
  const targetKindId = useId()
  const secretId = useId()
  const [newMaskPaths, setNewMaskPaths] = useState<string[]>([])
  const [providerDraft, setProviderDraft] = useState<Endpoint['provider']>('custom')
  const [targetKindDraft, setTargetKindDraft] = useState<Endpoint['targetKind']>('http')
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
            ? 'ui.use_no_more_than_50_mask_paths'
            : 'ui.each_path_must_be_a_valid_json_pointer_up_to_200_characters',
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
          targetKind: String(formData.get('targetKind') ?? 'http') as Endpoint['targetKind'],
          targetUrl: String(formData.get('targetKind') ?? 'http') === 'cli_tunnel' ? '' : String(formData.get('targetUrl') ?? ''),
          mode,
          auth,
          maskPaths: newMaskPaths,
          driftPolicy: String(formData.get('driftPolicy') ?? 'hold') as Endpoint['driftPolicy'],
        })
        await onChanged()
        onMessage('ui.endpoint_created_secret_encrypted_on_the_server')
      } catch {
        onMessage('ui.failed_to_create_endpoint', true)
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
    } catch {
      onMessage('ui.invalid_json_sample', true)
    }
  }

  const handleApproveSchema = async () => {
    const targetIdVal = selectedEndpointId || endpoints[0]?.id
    if (!targetIdVal || !suggestedSchema) return
    try {
      await api.updateEndpointSchema(targetIdVal, suggestedSchema)
      setSuggestedSchema(null)
      await onChanged()
      onMessage('ui.golden_schema_approved')
    } catch {
      onMessage('ui.failed_to_save_schema', true)
    }
  }

  return (
    <>
      <section className="card">
        <h2>{translate("ui.emergency_fail_open_switch")}</h2>
        <p className="muted">{translate("ui.disable_this_to_stop_every_endpoint_from_delivering_original_payloads_during_golden_schema_drift")}</p>
        <label className="fail-open-toggle">
          <input type="checkbox" checked={user.failOpenEnabled} onChange={async (e) => {
            const enabled = e.target.checked
            try {
              const result = await api.setFailOpenEnabled(enabled)
              onUserChanged({ ...user, failOpenEnabled: result.failOpenEnabled })
              onMessage(enabled ? 'ui.fail_open_enabled_for_opted_in_endpoints' : 'ui.fail_open_emergency_switch_is_off')
            } catch {
              onMessage('ui.failed_to_update_fail_open_setting', true)
            }
          }} />
          <span><strong>{translate(user.failOpenEnabled ? 'ui.fail_open_allowed' : 'ui.fail_open_disabled')}</strong><small>{translate("ui.allow_opted_in_endpoints_to_deliver_original_payloads_during_golden_schema_drift")}</small></span>
        </label>
      </section>
      <div className={endpoints.length > 0 ? 'section-grid two-col' : 'section-grid'}>
        <section className="card">
          <h2>{translate("ui.new_endpoint")}</h2>
          <form action={createAction}>
            <div className="field">
              <label htmlFor={nameId}>{translate("ui.name")}</label>
              <input id={nameId} name="name" placeholder={translate("ui.orders_webhook")} required />
            </div>
            <div className="field">
              <label htmlFor={providerId}>{translate("ui.provider")}</label>
              <select id={providerId} name="provider" value={providerDraft} onChange={(e) => setProviderDraft(e.target.value as Endpoint['provider'])}>
                <option value="custom">{translate("ui.custom_json")}</option>
                <option value="n8n">{translate("ui.n8n")}</option>
                <option value="make">{translate("ui.make")}</option>
                <option value="zapier">{translate("ui.zapier")}</option>
                <option value="shopify">{translate("ui.shopify")}</option>
                <option value="stripe">{translate("ui.stripe")}</option>
                <option value="standard_webhooks">{translate("ui.standard_webhooks")}</option>
              </select>
            </div>
            {providerDraft === 'standard_webhooks' ? (
              <>
                <div className="field">
                  <label htmlFor="standard-algorithm">{translate("ui.standard_webhooks_algorithm")}</label>
                  <select id="standard-algorithm" name="standardAlgorithm" value={standardAlgorithm} onChange={(e) => setStandardAlgorithm(e.target.value as 'v1' | 'v2a')}>
                    <option value="v1">{translate("ui.hmac_sha256_v1")}</option>
                    <option value="v2a">{translate("ui.ed25519_v2a")}</option>
                  </select>
                </div>
                {standardAlgorithm === 'v2a' ? (
                  <div className="field">
                    <label htmlFor="standard-endpoint-id">{translate("ui.sender_s_standard_webhooks_endpoint_id")}</label>
                    <input id="standard-endpoint-id" name="standardEndpointId" required />
                  </div>
                ) : null}
              </>
            ) : null}
            <div className="field">
              <label htmlFor={modeId}>{translate("ui.healing_mode")}</label>
              <select id={modeId} name="mode" defaultValue="safe">
                <option value="safe">{translate("ui.safe_mode_manual_approval_required_for_new_rules")}</option>
                <option value="auto_heal">{translate("ui.auto_heal_verified_deterministic_renames_only_ai_still_manual")}</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor={targetKindId}>{translate('ui.delivery_mode')}</label>
              <select id={targetKindId} name="targetKind" value={targetKindDraft} onChange={(e) => setTargetKindDraft(e.target.value as Endpoint['targetKind'])}>
                <option value="http">{translate('ui.http_delivery')}</option>
                <option value="cli_tunnel">{translate('ui.cli_tunnel')}</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor={targetId}>{translate("ui.target_url_https")}</label>
              {targetKindDraft === 'http' ? <input
                id={targetId}
                name="targetUrl"
                type="url"
                placeholder={translate("ui.sample_target_url")}
                required
              /> : <p className="muted">{translate('ui.cli_tunnel_local_target')}</p>}
            </div>
            <div className="field">
              <label htmlFor={secretId}>{translate(providerDraft === 'standard_webhooks'
                ? standardAlgorithm === 'v1' ? "ui.current_standard_webhooks_secret_whsec": "ui.current_standard_webhooks_public_key_whpk"
                : "ui.verification_secret_never_shown_again_after_saving")}</label>
              <input id={secretId} name="secret" type="password" required />
            </div>
            {providerDraft === 'standard_webhooks' ? (
              <div className="field">
                <label htmlFor="standard-previous-key">{translate("ui.previous_key_during_rotation_optional")}</label>
                <input id="standard-previous-key" name="previousSecret" type="password" />
              </div>
            ) : null}
            <div className="field">
              <label htmlFor="drift-policy">{translate("ui.golden_schema_drift_policy")}</label>
              <select id="drift-policy" name="driftPolicy" defaultValue="hold">
                <option value="hold">{translate("ui.hold_for_review")}</option>
                <option value="deliver_original">{translate("ui.deliver_original_payload_with_warning_headers")}</option>
              </select>
            </div>
            <MaskPathsEditor value={newMaskPaths} onChange={setNewMaskPaths} />
            <PrimaryActionButton glassEnabled={glassEnabled} type="submit" disabled={creating}>
              {translate(creating ? "ui.saving" : "ui.create_endpoint")}
            </PrimaryActionButton>
          </form>
        </section>

        {endpoints.length > 0 ? (
          <section className="card">
            <h2>{translate("ui.suggest_golden_schema")}</h2>
            <div className="field">
              <label htmlFor="schema-ep">{translate("ui.endpoint")}</label>
              <select
                id="schema-ep"
                value={selectedEndpointId || endpoints[0].id}
                onChange={(e) => {
                  setSelectedEndpointId(e.target.value)
                  setSuggestedSchema(null)
                }}
              >
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="schema-sample">{translate("ui.sample_json_object_or_array")}</label>
              <textarea
                id="schema-sample"
                value={sampleText}
                onChange={(e) => setSampleText(e.target.value)}
              />
            </div>
            <div className="row">
              <button type="button" onClick={() => void handleInfer()}>
                {translate("ui.suggest_schema")}</button>
              {suggestedSchema ? (
                <button type="button" className="secondary" onClick={() => void handleApproveSchema()}>
                  {translate("ui.approve_schema")}</button>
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
            <input aria-label={`${translate("ui.select_event")}${ev.id}${translate("ui.for_batch_replay")}`} type="checkbox" checked={selected} onChange={(e) => onSelect(ev.id, e.target.checked)} />
          ) : null}
          <strong>{translateProvider(ev.provider)}</strong>
        </div>
        <span className={`badge ${ev.status}`}>{translateEnum('event_status', ev.status)}</span>
      </div>
      <p className="muted">
        {formatDateTime(ev.receivedAtIso)} {" "}{translate("ui.attempts_2")}{" "}{formatNumber(ev.attemptCount)}
        {ev.lastError ? ` · ${translate("ui.error")}${ev.lastError}` : ''}
      </p>
      {ev.healDecision ? (
        <p className="muted">
          {translate("ui.healing")}{" "}{translateEnum('mode', ev.healDecision.mode)} {" "}{translate("ui.separator")}{' '}
          {ev.healDecision.applied ? `${translateEnum('heal_result', 'applied')} (${translateEnum('rule_origin', ev.healDecision.origin)})` : translateEnum('heal_result', 'declined')} {" "}{translate("ui.separator")}{' '}
          {ev.healDecision.reason}
        </p>
      ) : null}
      <DriftDiffList items={ev.driftSummary} />
      <pre className="code-block">{JSON.stringify(ev.maskedPayload, null, 2)}</pre>
      {ev.maskedTransformedBody !== null ? (
        <details>
          <summary>{translate("ui.transformed_output_masked")}</summary>
          <pre className="code-block">{JSON.stringify(ev.maskedTransformedBody, null, 2)}</pre>
        </details>
      ) : null}
      <div className="row" style={{ marginTop: 8 }}>
        {ev.status === 'dlq' || ev.status === 'drift_detected' ? (
          <button type="button" className="secondary" onClick={() => void onReplay(ev.id)}>
            {translate("ui.replay")}</button>
        ) : null}
        <button type="button" className="secondary" onClick={() => void toggleAttempts()}>
          {translate(loadingAttempts ? "ui.loading" : attempts !== null ? "ui.hide_attempts" : "ui.view_attempts")}
        </button>
      </div>
      {attempts !== null ? (
        attempts.length === 0 ? (
          <p className="muted" style={{ marginTop: 8 }}>
            {translate("ui.no_delivery_attempts_yet")}</p>
        ) : (
          <div className="diff-list">
            {attempts.map((a) => (
              <div className="diff-item" key={a.id}>
                <span>{translate("ui.number_sign")}{a.attemptNumber}</span>
                <span className={`badge ${a.errorCode ? 'dlq' : 'delivered'}`}>
                  {a.statusCode ?? 'err'}
                </span>
                <span>{a.durationMs}{translate("ui.ms")}</span>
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
      setBatchPreview(translate('ui.batch_preview_eligible_skipped', {
        eligible: formatNumber(result.eligibleCount ?? 0),
        skipped: formatNumber(result.skippedCount),
      }))
    } finally {
      setBatchBusy(false)
    }
  }
  const queueBatch = async () => {
    setBatchBusy(true)
    try {
      const result = await onReplayBatch(selectedIds, false)
      setBatchPreview(translate('ui.batch_preview_queued_skipped', {
        queued: formatNumber(result.acceptedCount ?? 0),
        skipped: formatNumber(result.skippedCount),
      }))
      setSelectedIds([])
    } finally {
      setBatchBusy(false)
    }
  }
  return (
    <>
      <section className="card">
        <div className="field">
          <label htmlFor={searchId}>{translate("ui.search_event_id_or_idempotency_key_batch_selection_max_25")}</label>
          <div className="row">
            <input id={searchId} value={query} maxLength={255} onChange={(e) => onQueryChange(e.target.value)} />
            <button type="button" onClick={() => { setSelectedIds([]); setBatchPreview(null); onSearch() }}>{translate("ui.search")}</button>
          </div>
        </div>
        <div className="field" style={{ marginBottom: 0 }}>
          <label htmlFor={filterId}>{translate("ui.status_filter")}</label>
          <select
            id={filterId}
            value={statusFilter}
            onChange={(e) => {
              setSelectedIds([])
              setBatchPreview(null)
              onStatusFilterChange(e.target.value)
            }}
          >
            <option value="">{translate("ui.all")}</option>
            <option value="drift_detected">{translate("event_status.drift_detected")}</option>
            <option value="delivered">{translate("event_status.delivered")}</option>
            <option value="retrying">{translate("event_status.retrying")}</option>
            <option value="dlq">{translate("event_status.dead_letter_queue")}</option>
            <option value="accepted">{translate("event_status.accepted")}</option>
            <option value="erased">{translate("event_status.erased")}</option>
          </select>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <button type="button" className="secondary" disabled={!selectedIds.length || batchBusy} onClick={() => void previewBatch()}>
            {translate("ui.preview_batch")}{selectedIds.length}{translate("ui.right_parenthesis")}</button>
          <button type="button" disabled={!selectedIds.length || batchBusy || !batchPreview} onClick={() => void queueBatch()}>
            {translate("ui.queue_eligible_events")}</button>
          {batchPreview ? <span className="muted" aria-live="polite">{batchPreview}</span> : null}
        </div>
      </section>
      {events.length === 0 ? (
        <section className="card">
          <p className="muted">{translate("ui.no_webhook_events_match_this_filter")}</p>
        </section>
      ) : (
        <div className="card-grid">
          {events.map((ev) => (
            <EventCard key={ev.id} ev={ev} onReplay={onReplay} selected={selectedIds.includes(ev.id)} onSelect={updateSelection} />
          ))}
        </div>
      )}
      {nextCursor ? <div className="row" style={{ justifyContent: 'center', marginTop: 16 }}>
        <button type="button" className="secondary" onClick={() => void onLoadMore()}>{translate("ui.load_more_events")}</button>
      </div> : null}
    </>
  )
}

function RuleCard({
  rule,
  onApprove,
  onReject,
  onRevoke,
}: {
  rule: HealingRule
  onApprove: (id: string) => Promise<void>
  onReject: (id: string) => Promise<void>
  onRevoke: (id: string) => Promise<void>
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
        <strong>{translate("ui.version_v")}{rule.version}</strong>
        <span className={`badge ${rule.status}`}>
          {translateEnum('rule_status', rule.status)}
          {rule.source ? ` · ${translateEnum('rule_origin', rule.source)}` : ''}
        </span>
      </div>
      <p className="muted">
        {rule.explanation} {" "}{translate("ui.uses")}{" "}{formatNumber(rule.usageCount)}
      </p>
      <DriftDiffList items={rule.sampleDiffMasked} />
      <div className="field">
        <label htmlFor={exprId}>{translate("ui.jsonata_expression_editable_for_sandbox_test_only")}</label>
        <textarea
          id={exprId}
          value={expressionDraft}
          onChange={(e) => setExpressionDraft(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor={sampleId}>{translate("ui.test_with_sample_json")}</label>
        <textarea
          id={sampleId}
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
        />
      </div>
      <div className="row">
        <button type="button" className="secondary" onClick={() => void handleTest()}>
          {translate("ui.test")}</button>
        {rule.status === 'proposed' ? (
          <>
            <button type="button" onClick={() => void onApprove(rule.id)}>
              {translate("ui.approve")}</button>
            <button type="button" className="danger" onClick={() => void onReject(rule.id)}>
              {translate("ui.reject")}</button>
          </>
        ) : null}
        {rule.status === 'approved' ? (
          <button type="button" className="danger" onClick={() => void onRevoke(rule.id)}>
            {translate('ui.revoke')}
          </button>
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
  onRevoke,
}: {
  rules: HealingRule[]
  onApprove: (id: string) => Promise<void>
  onReject: (id: string) => Promise<void>
  onRevoke: (id: string) => Promise<void>
}) {
  if (rules.length === 0) {
    return (
      <>
        <header className="rules-page-heading">
          <img src="/icons/rules-detail.png" alt="" width="32" height="32" />
          <h2>{translate("ui.healing_rules")}</h2>
        </header>
        <section className="card rules-empty-state">
          <img className="rules-empty-icon" src="/icons/rules-detail.png" alt="" width="52" height="52" />
          <h2>{translate("ui.no_healing_rules_yet")}</h2>
          <p className="muted">{translate("ui.rules_will_appear_here_when_schema_changes_are_proposed_for_review")}</p>
        </section>
      </>
    )
  }
  return (
    <>
      <header className="rules-page-heading">
        <img src="/icons/rules-detail.png" alt="" width="32" height="32" />
        <h2>{translate("ui.healing_rules")}</h2>
      </header>
      <div className="card-grid">
        {rules.map((rule) => (
          <RuleCard key={rule.id} rule={rule} onApprove={onApprove} onReject={onReject} onRevoke={onRevoke} />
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
  onErase: (input: { currentPassword: string; mfaCode: string }) => Promise<void>
}) {
  const [confirmErase, setConfirmErase] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(false)
  const passwordId = useId()
  const mfaId = useId()
  const erase = async () => {
    setPending(true)
    setError(false)
    try {
      await onErase({ currentPassword, mfaCode })
    } catch {
      setError(true)
    } finally {
      setPending(false)
    }
  }
  return (
    <section className="card">
      <h2>{translate("ui.privacy_and_data_erasure")}</h2>
      <p className="muted">
        {translate("ui.account")}{user.name} {" "}{translate("ui.left_parenthesis")}{user.email}{translate("ui.right_parenthesis")}</p>
      <p className="muted">
        {translate("ui.payloads_shown_in_the_dashboard_are_masked_stored_raw_bodies_are_cleared_when_their_retention_window_expires_or_when_your_account_is_erased")}</p>
      <div className="row">
        <button type="button" className="secondary" onClick={() => void onPurge()}>
          {translate("ui.purge_expired_events")}</button>
        {!confirmErase ? (
          <button type="button" className="danger" onClick={() => setConfirmErase(true)}>
            {translate("ui.erase_account_and_data")}</button>
        ) : (
          <div className="settings-password-row">
            <div className="field">
              <label htmlFor={passwordId}>{translate('ui.current_password_to_confirm')}</label>
              <input id={passwordId} type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
            </div>
            <div className="field">
              <label htmlFor={mfaId}>{translate('ui.authenticator_or_recovery_code')}</label>
              <input id={mfaId} value={mfaCode} autoComplete="one-time-code" onChange={(event) => setMfaCode(event.target.value)} />
            </div>
            {error ? <div className="notice error" role="alert">{translate('ui.sensitive_action_failed')}</div> : null}
            <div className="row">
              <button type="button" className="danger" disabled={pending || !currentPassword || !mfaCode} onClick={() => void erase()}>
                {translate(pending ? 'ui.please_wait' : 'ui.confirm_erasure_irreversible')}
              </button>
              <button type="button" className="secondary" disabled={pending} onClick={() => setConfirmErase(false)}>
                {translate('ui.cancel')}
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

function PasswordChangeForm() {
  const [currentPassword, setCurrentPassword] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [notice, setNotice] = useState<{ key: string; isError: boolean } | null>(null)
  const currentPasswordId = useId()
  const passwordId = useId()
  const confirmPasswordId = useId()

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setNotice(null)
    setPending(true)
    try {
      await api.changePassword({ currentPassword, password, confirmPassword })
      setCurrentPassword('')
      setPassword('')
      setConfirmPassword('')
      setNotice({ key: "ui.password_changed_other_sessions_signed_out", isError: false })
    } catch (err) {
      const message = err instanceof Error ? err.message : 'request_failed'
      const key = message === 'invalid_current_password'
        ? "ui.current_password_incorrect"
        : message === 'common_password'
          ? "ui.new_password_is_too_common"
          : message === 'invalid_password'
            ? "ui.password_requirements_hint"
            : message === 'passwords_do_not_match'
              ? "ui.passwords_do_not_match"
              : "ui.password_change_failed"
      setNotice({ key, isError: true })
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="settings-password-row">
      <h3>{translate("ui.account_security")}</h3>
      <p className="muted">{translate("ui.change_password")}</p>
      {notice ? <div className={notice.isError ? 'notice error' : 'notice'} role={notice.isError ? 'alert' : 'status'}>{translate(notice.key)}</div> : null}
      <form className="settings-password-form" onSubmit={(event) => void submit(event)}>
        <div className="field">
          <label htmlFor={currentPasswordId}>{translate("ui.current_password")}</label>
          <input id={currentPasswordId} type="password" autoComplete="current-password" maxLength={256} required value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={passwordId}>{translate("ui.new_password")}</label>
          <input id={passwordId} type="password" autoComplete="new-password" minLength={8} maxLength={256} required value={password} onChange={(event) => setPassword(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={confirmPasswordId}>{translate("ui.confirm_new_password")}</label>
          <input id={confirmPasswordId} type="password" autoComplete="new-password" minLength={8} maxLength={256} required value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
          <p className="muted">{translate("ui.password_requirements_hint")}</p>
        </div>
        <button type="submit" className="primary-action" disabled={pending}>{translate(pending ? "ui.please_wait" : "ui.update_password")}</button>
      </form>
    </div>
  )
}

const API_TOKEN_SCOPES: ApiTokenScope[] = [
  'endpoints:read', 'endpoints:write', 'events:read', 'events:replay',
  'rules:read', 'rules:write', 'tunnels:open',
]

function ApiTokensPanel() {
  const [tokens, setTokens] = useState<Awaited<ReturnType<typeof api.listApiTokens>>['apiTokens']>([])
  const [scopes, setScopes] = useState<ApiTokenScope[]>(['endpoints:read', 'events:read', 'rules:read'])
  const [expiresInDays, setExpiresInDays] = useState(90)
  const [newToken, setNewToken] = useState('')
  const [notice, setNotice] = useState<{ key: string; error?: boolean } | null>(null)
  const [pending, setPending] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const passwordId = useId()
  const mfaId = useId()

  const refresh = async () => setTokens((await api.listApiTokens()).apiTokens)
  useEffect(() => { void refresh().catch(() => setNotice({ key: 'ui.api_token_failed', error: true })) }, [])

  const create = async () => {
    setPending(true)
    setNotice(null)
    try {
      const result = await api.createApiToken({ scopes, expiresInDays, currentPassword, mfaCode })
      setNewToken(result.token)
      setCurrentPassword('')
      setMfaCode('')
      setNotice({ key: 'ui.api_token_created' })
      await refresh()
    } catch {
      setNotice({ key: 'ui.api_token_failed', error: true })
    } finally {
      setPending(false)
    }
  }

  const revoke = async (id: string) => {
    setPending(true)
    try {
      await api.revokeApiToken(id)
      setNotice({ key: 'ui.api_token_revoked' })
      await refresh()
    } catch {
      setNotice({ key: 'ui.api_token_failed', error: true })
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="settings-password-row">
      <h3>{translate('ui.api_tokens')}</h3>
      <p className="muted">{translate('ui.api_tokens_description')}</p>
      {notice ? <div className={notice.error ? 'notice error' : 'notice'} role={notice.error ? 'alert' : 'status'}>{translate(notice.key)}</div> : null}
      {newToken ? (
        <div className="api-token-created">
          <p>{translate('ui.api_token_created_once')}</p>
          <code>{newToken}</code>
          <button type="button" className="secondary" onClick={() => void navigator.clipboard.writeText(newToken)}>{translate('ui.copy')}</button>
        </div>
      ) : null}
      <div className="api-token-scopes">
        {API_TOKEN_SCOPES.map((scope) => (
          <label key={scope}>
            <input type="checkbox" checked={scopes.includes(scope)} onChange={(event) => {
              setScopes((current) => event.target.checked ? [...current, scope] : current.filter((item) => item !== scope))
            }} />
            {translate(`api_scope.${scope}`)}
          </label>
        ))}
      </div>
      <div className="field">
        <label htmlFor="api-token-expiry">{translate('ui.expires_in_days')}</label>
        <input id="api-token-expiry" type="number" min="1" max="365" value={expiresInDays} onChange={(event) => setExpiresInDays(Number(event.target.value))} />
      </div>
      <div className="field">
        <label htmlFor={passwordId}>{translate('ui.current_password_to_confirm')}</label>
        <input id={passwordId} type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
      </div>
      <div className="field">
        <label htmlFor={mfaId}>{translate('ui.authenticator_or_recovery_code')}</label>
        <input id={mfaId} value={mfaCode} autoComplete="one-time-code" onChange={(event) => setMfaCode(event.target.value)} />
      </div>
      <button type="button" className="primary-action" disabled={pending || scopes.length === 0 || expiresInDays < 1 || expiresInDays > 365 || !currentPassword || !mfaCode} onClick={() => void create()}>{translate('ui.create_api_token')}</button>
      {tokens.length ? (
        <div className="api-token-list">
          {tokens.map((token) => (
            <div className="api-token-item" key={token.id}>
              <div><code>{token.prefix}</code><small>{translate('ui.expires')} {formatDateTime(token.expiresAtIso)}</small><small>{token.scopes.map((scope) => translate(`api_scope.${scope}`)).join(', ')}</small></div>
              {token.revokedAtIso ? <span>{translate('ui.revoked')}</span> : <button type="button" className="danger" disabled={pending} onClick={() => void revoke(token.id)}>{translate('ui.revoke')}</button>}
            </div>
          ))}
        </div>
      ) : <p className="muted">{translate('ui.no_api_tokens')}</p>}
    </div>
  )
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  return (
    <div className="api-token-created" role="status">
      <p>{translate('ui.store_recovery_codes_securely')}</p>
      <ul className="recovery-code-list">{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
    </div>
  )
}

function TotpEnrollmentGate({ onComplete }: { onComplete: () => Promise<void> }) {
  const [setup, setSetup] = useState<{ secret: string; otpauthUri: string } | null>(null)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const start = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      setSetup(await api.startTotpSetup(password))
      setPassword('')
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : ''
      setError(message === 'invalid_current_password' ? 'ui.current_password_incorrect' : 'ui.mfa_setup_failed')
    } finally {
      setPending(false)
    }
  }

  const enable = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError(null)
    setPending(true)
    try {
      const result = await api.enableTotp({ currentPassword: password, code })
      setPassword('')
      setCode('')
      setRecoveryCodes(result.recoveryCodes)
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : ''
      setError(message === 'invalid_current_password'
        ? 'ui.current_password_incorrect'
        : message === 'invalid_mfa_code'
          ? 'ui.authenticator_code_invalid'
          : 'ui.mfa_setup_failed')
    } finally {
      setPending(false)
    }
  }

  return (
    <main className="auth-shell" data-glass-effects="off">
      <section className="card auth-card mfa-setup-card">
        <h1>{translate('ui.set_up_authenticator_mfa')}</h1>
        <p className="muted">{translate('ui.mfa_required_before_using_driftheal')}</p>
        {error ? <div className="notice error" role="alert">{translate(error)}</div> : null}
        {!recoveryCodes ? (
          <>
            {!setup ? (
              <form onSubmit={(event) => void start(event)}>
                <div className="field">
                  <label htmlFor="totp-start-password">{translate('ui.current_password')}</label>
                  <input id="totp-start-password" type="password" autoComplete="current-password" maxLength={256} required value={password} onChange={(event) => setPassword(event.target.value)} />
                </div>
                <button type="submit" className="primary-action" disabled={pending}>{translate(pending ? 'ui.please_wait' : 'ui.start_mfa_setup')}</button>
              </form>
            ) : (
              <>
              <div className="mfa-secret-panel">
                <p>{translate('ui.add_this_account_to_your_authenticator_app')}</p>
                <a href={setup.otpauthUri}>{translate('ui.open_authenticator_app')}</a>
                <label>{translate('ui.manual_setup_key')}</label>
                <code>{setup.secret}</code>
              </div>
              <form onSubmit={(event) => void enable(event)}>
              <div className="field">
                <label htmlFor="totp-enroll-code">{translate('ui.authenticator_code')}</label>
                <input id="totp-enroll-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required value={code} onChange={(event) => setCode(event.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="totp-enroll-password">{translate('ui.current_password')}</label>
                <input id="totp-enroll-password" type="password" autoComplete="current-password" maxLength={256} required value={password} onChange={(event) => setPassword(event.target.value)} />
              </div>
              <button type="submit" className="primary-action" disabled={pending || !setup}>{translate(pending ? 'ui.please_wait' : 'ui.enable_mfa')}</button>
              </form>
              </>
            )}
          </>
        ) : (
          <>
            <h2>{translate('ui.recovery_codes')}</h2>
            <RecoveryCodes codes={recoveryCodes} />
            <button type="button" className="primary-action" onClick={() => void onComplete()}>{translate('ui.i_saved_recovery_codes')}</button>
          </>
        )}
      </section>
    </main>
  )
}

function SessionSecurityPanel() {
  const [sessions, setSessions] = useState<Awaited<ReturnType<typeof api.listSessions>>['sessions']>([])
  const [password, setPassword] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const refresh = async () => setSessions((await api.listSessions()).sessions)
  useEffect(() => { void refresh().catch(() => setNotice('ui.session_list_failed')) }, [])

  const runSensitive = async (operation: () => Promise<void>) => {
    setPending(true)
    setNotice(null)
    try {
      await operation()
      setPassword('')
      setMfaCode('')
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : ''
      setNotice(message === 'invalid_current_password' ? 'ui.current_password_incorrect'
        : message === 'invalid_mfa_code' || message === 'mfa_required' ? 'ui.authenticator_or_recovery_code_is_invalid'
          : 'ui.session_action_failed')
    } finally {
      setPending(false)
    }
  }

  const rotateCodes = () => void runSensitive(async () => {
    const result = await api.rotateTotpRecoveryCodes({ currentPassword: password, totpCode: mfaCode })
    setRecoveryCodes(result.recoveryCodes)
    setNotice('ui.recovery_codes_rotated')
  })
  const revokeOthers = () => void runSensitive(async () => {
    const result = await api.revokeOtherSessions({ currentPassword: password, mfaCode })
    setNotice(translate('ui.other_sessions_revoked_count', { count: result.revokedCount }))
    await refresh()
  })

  return (
    <div className="settings-password-row">
      <h3>{translate('ui.account_security')}</h3>
      <p className="muted">{translate('ui.totp_mfa_enabled')}</p>
      {notice ? <div className="notice" role="status">{notice.startsWith('ui.') ? translate(notice) : notice}</div> : null}
      {recoveryCodes ? <RecoveryCodes codes={recoveryCodes} /> : null}
      <button type="button" className="secondary" disabled={pending || !password || !mfaCode} onClick={rotateCodes}>{translate('ui.rotate_recovery_codes')}</button>
      <h4>{translate('ui.active_sessions')}</h4>
      <p className="muted">{translate('ui.session_limit_note', { count: 10 })}</p>
      <div className="session-list">
        {sessions.map((session) => (
          <article className="session-item" key={session.id}>
            <div>
              <strong>{session.deviceLabel}{session.current ? ` · ${translate('ui.current_session')}` : ''}</strong>
              <small>{translate('ui.session_created')} {formatDateTime(session.createdAtIso)}</small>
              <small>{translate('ui.session_last_seen')} {formatDateTime(session.lastSeenAtIso)}</small>
              <small>{translate('ui.session_expires')} {formatDateTime(session.absoluteExpiryIso)}</small>
            </div>
            {!session.current ? <button type="button" className="danger" disabled={pending || !password || !mfaCode} onClick={() => void runSensitive(async () => {
              await api.revokeSession(session.id, { currentPassword: password, mfaCode })
              await refresh()
              setNotice('ui.session_revoked')
            })}>{translate('ui.revoke_session')}</button> : null}
          </article>
        ))}
      </div>
      <div className="field">
        <label htmlFor="session-reauth-password">{translate('ui.current_password_to_confirm')}</label>
        <input id="session-reauth-password" type="password" autoComplete="current-password" maxLength={256} value={password} onChange={(event) => setPassword(event.target.value)} />
      </div>
      <div className="field">
        <label htmlFor="session-reauth-code">{translate('ui.authenticator_or_recovery_code')}</label>
        <input id="session-reauth-code" autoComplete="one-time-code" maxLength={28} value={mfaCode} onChange={(event) => setMfaCode(event.target.value)} />
      </div>
      <button type="button" className="danger" disabled={pending || !password || !mfaCode} onClick={revokeOthers}>{translate('ui.revoke_other_sessions')}</button>
    </div>
  )
}

function SettingsTab({
  locale,
  onLocaleChange,
  glassEnabled,
  onGlassEnabledChange,
  theme,
  onThemeChange,
  onOpenLegal,
}: {
  locale: Locale
  onLocaleChange: (locale: Locale) => void
  glassEnabled: boolean
  onGlassEnabledChange: (enabled: boolean) => void
  theme: 'dark' | 'light'
  onThemeChange: (theme: 'dark' | 'light') => void
  onOpenLegal: (docId: LegalDocId) => void
}) {
  const [supportEmail, setSupportEmail] = useState<string | null>(null)
  const [legalVersion, setLegalVersion] = useState<string>(LEGAL_VERSION)
  useEffect(() => {
    void api.config().then((cfg) => {
      setSupportEmail(cfg.supportEmail)
      if (cfg.legalVersion) setLegalVersion(cfg.legalVersion)
    }).catch(() => {})
  }, [])

  return (
    <section className="card settings-card">
      <div className="settings-heading">
        <span className="eyebrow">{translate("ui.appearance")}</span>
        <h2>{translate("ui.interface_preferences")}</h2>
        <p className="muted">{translate("ui.choose_your_preferred_theme_and_visual_effects_for_this_device")}</p>
      </div>
      <div className="settings-preference-row">
        <ThemePreference theme={theme} onChange={onThemeChange} />
        <LiquidGlassPreference enabled={glassEnabled} onChange={onGlassEnabledChange} />
      </div>
      <div className="settings-locale-row">
        <LanguagePicker locale={locale} onChange={onLocaleChange} />
      </div>
      <PasswordChangeForm />
      <SessionSecurityPanel />
      <ApiTokensPanel />
      <div className="settings-legal-row">
        <div>
          <h3>{translate('ui.legal_and_policies')}</h3>
          <p className="muted">{translate('ui.legal_documents_note')}</p>
          <p className="muted">{translate('ui.legal_demo_notice')}</p>
          <p className="muted legal-meta">
            {translate('ui.legal_english_only_notice')}{' · '}{translate('ui.legal_version_label', { version: legalVersion })}
          </p>
        </div>
        <LegalLinks onOpenDoc={onOpenLegal} />
      </div>
      <div className="settings-support-row">
        <div>
          <h3>{translate("ui.need_help")}</h3>
          <p className="muted">{translate("ui.contact_us_about_sign_in_password_reset_or_product_feedback")}</p>
        </div>
        <SupportLink email={supportEmail} />
      </div>
    </section>
  )
}

export function App() {
  const [locale, setLocale] = useState<Locale>(readLocalePreference)
  setActiveLocale(locale)
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState<Tab>('endpoints')
  const [activeLegalDoc, setActiveLegalDoc] = useState<LegalDocId | null>(() =>
    legalDocFromPathname(window.location.pathname),
  )

  useEffect(() => {
    const onPopState = () => setActiveLegalDoc(legalDocFromPathname(window.location.pathname))
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const openLegalDoc = (docId: LegalDocId) => {
    setActiveLegalDoc(docId)
    const nextPath = `/${docId}`
    if (window.location.pathname !== nextPath) window.history.pushState({}, '', nextPath)
    window.scrollTo({ top: 0 })
  }

  const closeLegalDoc = () => {
    setActiveLegalDoc(null)
    if (window.location.pathname !== '/') window.history.pushState({}, '', '/')
  }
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

  const updateLocale = async (nextLocale: Locale) => {
    const previousLocale = locale
    setNotice(null)
    setLocale(nextLocale)
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, nextLocale)
    } catch {
      // The in-memory preference still applies when browser storage is unavailable.
    }
    if (!user) return
    try {
      const result = await api.updateLocale(nextLocale)
      setUser(result.user)
    } catch {
      setLocale(previousLocale)
      try {
        window.localStorage.setItem(LOCALE_STORAGE_KEY, previousLocale)
      } catch {
        // Keep the in-memory value even when storage is unavailable.
      }
      setNotice({ text: translate('ui.the_language_preference_could_not_be_saved_please_try_again'), isError: true })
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

  useEffect(() => {
    document.documentElement.lang = locale
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
    } catch {
      // The in-memory preference still applies when browser storage is unavailable.
    }
  }, [locale])

  useEffect(() => {
    const clearAuthenticatedData = () => {
      setUser(null)
      setEndpoints([])
      setEvents([])
      setEventsNextCursor(null)
      setRules([])
      setNotice(null)
    }
    window.addEventListener('driftheal:session-expired', clearAuthenticatedData)
    return () => window.removeEventListener('driftheal:session-expired', clearAuthenticatedData)
  }, [])

  useEffect(() => {
    if (!user) return
    let timer = 0
    const clearAfterIdle = () => {
      setUser(null)
      setEndpoints([])
      setEvents([])
      setEventsNextCursor(null)
      setRules([])
      setNotice(null)
    }
    const resetTimer = () => {
      window.clearTimeout(timer)
      timer = window.setTimeout(clearAfterIdle, 60 * 60_000)
    }
    const activityEvents = ['pointerdown', 'keydown', 'touchstart', 'wheel']
    for (const eventName of activityEvents) window.addEventListener(eventName, resetTimer, { passive: true })
    resetTimer()
    return () => {
      window.clearTimeout(timer)
      for (const eventName of activityEvents) window.removeEventListener(eventName, resetTimer)
    }
  }, [user])

  const loadingMoreRef = useRef(false)

  const refreshData = async (filterStatus = statusFilter, query = eventQuery) => {
    try {
      const [epRes, evRes, ruleRes] = await Promise.all([
        api.listEndpoints(),
        api.listEvents({ status: filterStatus || undefined, query: query || undefined, limit: 50 }),
        api.listRules(),
      ])
      setEndpoints(epRes.endpoints)
      setEvents(evRes.events)
      setEventsNextCursor(evRes.nextCursor)
      setRules(ruleRes.rules)
    } catch {
      setNotice({ text: translate('ui.request_failed'), isError: true })
    }
  }

  const loadMoreEvents = async () => {
    if (!eventsNextCursor || loadingMoreRef.current) return
    loadingMoreRef.current = true
    try {
      const page = await api.listEvents({
        status: statusFilter || undefined,
        query: eventQuery || undefined,
        cursor: eventsNextCursor,
        limit: 50,
      })
      setEvents((current) => [...current, ...page.events])
      setEventsNextCursor(page.nextCursor)
    } catch {
      setNotice({ text: translate('ui.request_failed'), isError: true })
    } finally {
      loadingMoreRef.current = false
    }
  }

  useEffect(() => {
    let cancelled = false
    api
      .me()
      .then((res) => {
        if (cancelled) return
        setUser(res.user)
        setLocale(res.user.locale ?? readLocalePreference())
        if (res.user.mfaEnabled) void refreshData()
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

  const showMessage = (message: string, isError = false) => setNotice({ text: translate(message), isError })

  if (activeLegalDoc) {
    return (
      <LegalPage
        docId={activeLegalDoc}
        theme={theme}
        glassEnabled={glassEnabled}
        onSelectDoc={openLegalDoc}
        onBack={closeLegalDoc}
      />
    )
  }

  if (loading) {
    return (
      <main className="app-shell" data-glass-effects={glassEnabled ? 'on' : 'off'}>
        <section className="loading-screen" role="status" aria-live="polite">
          <div className="loading-mark">
            <img src="/logo.png" alt="" width="38" height="38" />
            <span className="loading-spinner" aria-hidden="true" />
          </div>
          <h1>{translate("ui.driftheal")}</h1>
          <p className="muted">{translate("ui.loading_your_workspace")}</p>
          <span className="loading-version">{translate("ui.version")} {" "}{translate("ui.0_7_3")}</span>
        </section>
      </main>
    )
  }

  if (!user) {
    return (
      <AuthView
        locale={locale}
        onLocaleChange={(nextLocale) => void updateLocale(nextLocale)}
        glassEnabled={glassEnabled}
        onGlassEnabledChange={updateGlassPreference}
        theme={theme}
        onOpenLegal={openLegalDoc}
        onAuthenticated={(u) => {
          setUser(u)
          setLocale(u.locale ?? readLocalePreference())
          if (u.mfaEnabled) void refreshData()
        }}
      />
    )
  }

  if (!user.mfaEnabled) {
    return (
      <TotpEnrollmentGate onComplete={async () => {
        const result = await api.me()
        setUser(result.user)
        await refreshData()
      }} />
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
            {translate("ui.driftheal")}</h1>
          <div className="topbar-actions">
            <a className="github-link" href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
              <GitHubIcon />
              {translate("ui.github")}</a>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setUser(null)
                setEndpoints([])
                setEvents([])
                setEventsNextCursor(null)
                setRules([])
                setNotice(null)
                void api.logout().catch(() => {})
              }}
            >
              {translate("ui.sign_out")}</button>
          </div>
        </header>

        <section className="stats-stage" aria-label={translate("ui.overview_metrics")}>
          <div className="stats-grid">
            {[
              { label: "ui.endpoints", value: endpoints.length, tone: '' },
              { label: "ui.delivered", value: deliveredCount, tone: 'ok' },
              { label: "ui.drift", value: driftCount, tone: 'warn' },
              { label: "ui.pending", value: pendingRulesCount, tone: 'warn' },
            ].map(({ label, value, tone }) => {
              const content = (
                <>
                  <div className={`stat-value ${tone}`}>{formatNumber(value)}</div>
                  <div className="stat-label">{translate(label)}</div>
                </>
              )
              return glassEnabled ? (
                <GlassCard
                  key={label}
                  role="group"
                  aria-label={`${translate(label)}: ${value}`}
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
                const outcomeLabel = ['queued', 'not_found', 'erased', 'busy', 'not_replayable'].includes(res.outcome)
                  ? translateEnum('replay_outcome', res.outcome)
                  : translateEnum('event_status', res.outcome)
                showMessage(translate("ui.replay_outcome_outcome", { outcome: outcomeLabel }))
              } catch {
                showMessage('ui.replay_failed', true)
              }
            }}
            onReplayBatch={async (eventIds, dryRun) => {
              try {
                const result = await api.replayBatch(eventIds, dryRun)
                if (!dryRun) await refreshData()
                return result
              } catch {
                showMessage('ui.replay_failed', true)
                throw new Error('replay_failed')
              }
            }}
          />
        ) : null}
        {tab === 'rules' ? (
          <RulesTab
            rules={rules}
            onApprove={async (id) => {
              try {
                const res = await api.approveRule(id)
                await refreshData()
                const requeued = res.requeuedEvents ?? 0
                showMessage(requeued > 0
                  ? translatePlural('ui.rule_approved_waiting_events', requeued)
                  : 'ui.rule_approved')
              } catch {
                showMessage('ui.request_failed', true)
              }
            }}
            onReject={async (id) => {
              try {
                await api.rejectRule(id)
                await refreshData()
                showMessage('ui.rule_rejected')
              } catch {
                showMessage('ui.request_failed', true)
              }
            }}
            onRevoke={async (id) => {
              try {
                await api.revokeRule(id)
                await refreshData()
                showMessage('ui.rule_revoked')
              } catch {
                showMessage('ui.request_failed', true)
              }
            }}
          />
        ) : null}
        {tab === 'privacy' ? (
          <PrivacyTab
            user={user}
            onPurge={async () => {
              const res = await api.purgeExpired()
              await refreshData()
              showMessage(translatePlural('ui.purged_expired_events', res.purgedCount))
            }}
            onErase={async (credentials) => {
              await api.eraseAccount(credentials)
              setUser(null)
              setEndpoints([])
              setEvents([])
              setEventsNextCursor(null)
              setRules([])
              showMessage('ui.your_account_and_personal_data_have_been_erased')
            }}
          />
        ) : null}
        {tab === 'settings' ? (
          <SettingsTab locale={locale} onLocaleChange={(nextLocale) => void updateLocale(nextLocale)} glassEnabled={glassEnabled} onGlassEnabledChange={updateGlassPreference} theme={theme} onThemeChange={updateTheme} onOpenLegal={openLegalDoc} />
        ) : null}

        <footer className="app-footer">
          <span>{translate("ui.driftheal_safe_mode_webhook_recovery")}</span>
          <LegalLinks onOpenDoc={openLegalDoc} compact />
          <a href={GITHUB_REPO_URL} target="_blank" rel="noopener noreferrer">
            <GitHubIcon />
            {translate("ui.sametesr1997_driftheal_proxy")}</a>
        </footer>
      </main>

      <nav className="bottom-nav" aria-label={translate("ui.primary_navigation")}>
        <div className="nav-brand">
          <img className="brand-logo" src="/logo.png" alt="" width="28" height="28" />
          {translate("ui.driftheal")}</div>
        {NAV_ITEMS.map(({ tab: navTab, label, icon }) => (
          <button
            key={navTab}
            type="button"
            className={tab === navTab ? 'active' : ''}
            aria-current={tab === navTab ? 'page' : undefined}
            aria-label={translate(label)}
            onClick={() => setTab(navTab)}
          >
            <img src={`/icons/${icon}.png`} alt="" width="24" height="24" />
            <span>{translate(label)}</span>
          </button>
        ))}
      </nav>
    </div>
  )
}
