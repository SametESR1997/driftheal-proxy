import termsMarkdown from '../../TERMS.md?raw'
import privacyMarkdown from '../../PRIVACY.md?raw'
import disclaimerMarkdown from '../../DISCLAIMER.md?raw'
import { LEGAL_VERSION } from '../../src/legal-version.ts'

export { LEGAL_VERSION }

export type LegalDocId = 'terms' | 'privacy' | 'disclaimer'

export interface LegalDocMeta {
  id: LegalDocId
  path: string
  repoFile: string
  titleKey: 'ui.terms_of_service' | 'ui.privacy_policy' | 'ui.disclaimer'
  markdown: string
}

export const LEGAL_DOCS: Record<LegalDocId, LegalDocMeta> = {
  terms: {
    id: 'terms',
    path: '/terms',
    repoFile: 'TERMS.md',
    titleKey: 'ui.terms_of_service',
    markdown: termsMarkdown,
  },
  privacy: {
    id: 'privacy',
    path: '/privacy',
    repoFile: 'PRIVACY.md',
    titleKey: 'ui.privacy_policy',
    markdown: privacyMarkdown,
  },
  disclaimer: {
    id: 'disclaimer',
    path: '/disclaimer',
    repoFile: 'DISCLAIMER.md',
    titleKey: 'ui.disclaimer',
    markdown: disclaimerMarkdown,
  },
}

export const LEGAL_DOC_LIST: LegalDocMeta[] = [
  LEGAL_DOCS.terms,
  LEGAL_DOCS.privacy,
  LEGAL_DOCS.disclaimer,
]

export function legalDocFromPathname(pathname: string): LegalDocId | null {
  const normalized = pathname.replace(/\/+$/, '') || '/'
  if (normalized === '/terms') return 'terms'
  if (normalized === '/privacy') return 'privacy'
  if (normalized === '/disclaimer') return 'disclaimer'
  return null
}

const REPO_BLOB_BASE = 'https://github.com/SametESR1997/driftheal-proxy/blob/main/'

export function resolveLegalHref(href: string): { href: string; external: boolean; docId?: LegalDocId } | null {
  const trimmed = href.trim()
  if (!trimmed) return null
  if (trimmed === 'TERMS.md' || trimmed === '/terms') {
    return { href: '/terms', external: false, docId: 'terms' }
  }
  if (trimmed === 'PRIVACY.md' || trimmed === '/privacy') {
    return { href: '/privacy', external: false, docId: 'privacy' }
  }
  if (trimmed === 'DISCLAIMER.md' || trimmed === '/disclaimer') {
    return { href: '/disclaimer', external: false, docId: 'disclaimer' }
  }
  if (trimmed === 'LICENSE' || trimmed === 'SECURITY.md' || trimmed.startsWith('docs/')) {
    return { href: `${REPO_BLOB_BASE}${trimmed}`, external: true }
  }
  if (/^mailto:[^\s<>]+$/i.test(trimmed)) {
    return { href: trimmed, external: false }
  }
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return { href: parsed.toString(), external: true }
    }
  } catch {
    return null
  }
  return null
}
