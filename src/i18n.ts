import en from './i18n/locales/en.json' with { type: 'json' }
import de from './i18n/locales/de.json' with { type: 'json' }
import ptBR from './i18n/locales/pt-BR.json' with { type: 'json' }
import ja from './i18n/locales/ja.json' with { type: 'json' }
import fr from './i18n/locales/fr.json' with { type: 'json' }
import es from './i18n/locales/es.json' with { type: 'json' }
import { isLocale, SUPPORTED_LOCALES, type Locale } from './locale.ts'

export { isLocale, SUPPORTED_LOCALES }
export type { Locale }

export const LOCALE_NAMES: Record<Locale, string> = {
  en: 'English',
  de: 'Deutsch',
  'pt-BR': 'Português (Brasil)',
  ja: '日本語',
  fr: 'Français',
  es: 'Español',
}

const catalogs: Record<Locale, Record<string, string>> = { en, de, 'pt-BR': ptBR, ja, fr, es }
let activeLocale: Locale = 'en'

type EnumDomain =
  | 'endpoint_state'
  | 'rule_status'
  | 'rule_origin'
  | 'mode'
  | 'drift_policy'
  | 'event_status'
  | 'auth_type'
  | 'heal_result'
  | 'replay_outcome'

const enumKeyOverrides: Partial<Record<EnumDomain, Record<string, string>>> = {
  event_status: { dlq: 'event_status.dead_letter_queue' },
}

const providerKeys: Record<string, string> = {
  custom: 'ui.custom_json',
  n8n: 'ui.n8n',
  make: 'ui.make',
  zapier: 'ui.zapier',
  shopify: 'ui.shopify',
  stripe: 'ui.stripe',
  standard_webhooks: 'ui.standard_webhooks',
}

export function setActiveLocale(locale: Locale) {
  activeLocale = locale
}

export function isSupportedLocale(value: unknown): value is Locale {
  return isLocale(value)
}

export function translate(
  key: string,
  values: Record<string, string | number> = {},
  locale: Locale = activeLocale,
): string {
  const message = catalogs[locale][key] ?? catalogs.en[key] ?? key
  return Object.entries(values).reduce(
    (current, [name, value]) => current.replaceAll(`{${name}}`, String(value)),
    message,
  )
}

export function translateEnum(domain: EnumDomain, value: string, locale: Locale = activeLocale): string {
  const key = enumKeyOverrides[domain]?.[value] ?? `${domain}.${value}`
  return catalogs.en[key] ? translate(key, {}, locale) : value
}

export function translateProvider(value: string, locale: Locale = activeLocale): string {
  const key = providerKeys[value]
  return key ? translate(key, {}, locale) : value
}

export function translatePlural(
  keyPrefix: string,
  count: number,
  values: Record<string, string | number> = {},
  locale: Locale = activeLocale,
): string {
  const category = count === 0 ? 'other' : new Intl.PluralRules(locale).select(count)
  return translate(`${keyPrefix}_${category}`, { ...values, count: formatNumber(count, locale) }, locale)
}

export function formatNumber(value: number, locale: Locale = activeLocale): string {
  return new Intl.NumberFormat(locale).format(value)
}

export function formatDateTime(value: string | number | Date, locale: Locale = activeLocale): string {
  return new Date(value).toLocaleString(locale)
}

export function keysForLocale(locale: Locale): string[] {
  return Object.keys(catalogs[locale])
}
