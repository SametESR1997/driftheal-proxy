import type { ReactNode } from 'react'
import { LEGAL_DOC_LIST, LEGAL_DOCS, LEGAL_VERSION, resolveLegalHref, type LegalDocId } from '../legal.ts'
import { translate } from '../i18n.ts'

const REPO_BASE_URL = 'https://github.com/SametESR1997/driftheal-proxy/blob/main'

type Block =
  | { kind: 'heading'; level: 1 | 2 | 3; text: string }
  | { kind: 'paragraph'; text: string }
  | { kind: 'blockquote'; lines: string[] }
  | { kind: 'list'; ordered: boolean; items: string[] }
  | { kind: 'table'; headers: string[]; rows: string[][] }
  | { kind: 'hr' }

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, '').replace(/(?<!\\)\|$/, '')
  const cells: string[] = []
  let current = ''
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      current += '|'
      i += 1
    } else if (trimmed[i] === '|') {
      cells.push(current.trim())
      current = ''
    } else {
      current += trimmed[i]
    }
  }
  cells.push(current.trim())
  return cells
}

function isTableSeparator(line: string): boolean {
  const cells = splitTableRow(line)
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell))
}

function parseMarkdownBlocks(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, '\n').split('\n')
  const blocks: Block[] = []
  let i = 0

  while (i < lines.length) {
    const raw = lines[i]
    const trimmed = raw.trim()
    if (!trimmed) {
      i += 1
      continue
    }
    if (/^-{3,}$/.test(trimmed)) {
      blocks.push({ kind: 'hr' })
      i += 1
      continue
    }
    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed)
    if (headingMatch) {
      blocks.push({
        kind: 'heading',
        level: headingMatch[1].length as 1 | 2 | 3,
        text: headingMatch[2].trim(),
      })
      i += 1
      continue
    }
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = []
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''))
        i += 1
      }
      blocks.push({ kind: 'blockquote', lines: quoteLines })
      continue
    }
    if (trimmed.startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(trimmed)
      i += 2
      const rows: string[][] = []
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(splitTableRow(lines[i]))
        i += 1
      }
      blocks.push({ kind: 'table', headers, rows })
      continue
    }
    if (/^[-*]\s+/.test(trimmed)) {
      const items: string[] = []
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*]\s+/, ''))
        i += 1
      }
      blocks.push({ kind: 'list', ordered: false, items })
      continue
    }
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = []
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ''))
        i += 1
      }
      blocks.push({ kind: 'list', ordered: true, items })
      continue
    }
    const paragraphLines: string[] = []
    while (i < lines.length) {
      const next = lines[i].trim()
      if (
        !next ||
        /^-{3,}$/.test(next) ||
        /^#{1,3}\s+/.test(next) ||
        next.startsWith('>') ||
        /^[-*]\s+/.test(next) ||
        /^\d+\.\s+/.test(next) ||
        (next.startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
      ) {
        break
      }
      paragraphLines.push(next)
      i += 1
    }
    blocks.push({ kind: 'paragraph', text: paragraphLines.join(' ') })
  }
  return blocks
}

const INLINE_TOKEN_RE = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g

function renderInline(
  text: string,
  onNavigateDoc: (docId: LegalDocId) => void,
  keyPrefix: string,
): ReactNode[] {
  const parts = text.split(INLINE_TOKEN_RE)
  return parts.map((part, index) => {
    const key = `${keyPrefix}-${index}`
    if (!part) return null
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return <strong key={key}>{renderInline(part.slice(2, -2), onNavigateDoc, key)}</strong>
    }
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return <code key={key}>{part.slice(1, -1)}</code>
    }
    const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(part)
    if (linkMatch) {
      const resolved = resolveLegalHref(linkMatch[2])
      if (!resolved) return <span key={key}>{linkMatch[1]}</span>
      if (resolved.docId) {
        const targetDoc = resolved.docId
        return (
          <a
            key={key}
            href={resolved.href}
            onClick={(event) => {
              event.preventDefault()
              onNavigateDoc(targetDoc)
            }}
          >
            {linkMatch[1]}
          </a>
        )
      }
      return (
        <a
          key={key}
          href={resolved.href}
          target={resolved.external ? '_blank' : undefined}
          rel={resolved.external ? 'noopener noreferrer' : undefined}
        >
          {linkMatch[1]}
        </a>
      )
    }
    return part
  })
}

export function LegalPage({
  docId,
  theme,
  glassEnabled,
  onSelectDoc,
  onBack,
}: {
  docId: LegalDocId
  theme: 'dark' | 'light'
  glassEnabled: boolean
  onSelectDoc: (next: LegalDocId) => void
  onBack: () => void
}) {
  const doc = LEGAL_DOCS[docId]
  const blocks = parseMarkdownBlocks(doc.markdown)

  return (
    <main className="legal-shell" data-theme={theme} data-glass-effects={glassEnabled ? 'on' : 'off'}>
      <article className="card legal-card">
        <header className="legal-header">
          <div className="legal-nav-row">
            <button type="button" className="secondary" onClick={onBack}>
              {translate('ui.back')}
            </button>
            <a
              className="github-link"
              href={`${REPO_BASE_URL}/${doc.repoFile}`}
              target="_blank"
              rel="noopener noreferrer"
            >
              {translate('ui.view_source_on_github')}
            </a>
          </div>
          <nav className="legal-tabs" aria-label={translate('ui.legal_and_policies')}>
            {LEGAL_DOC_LIST.map((item) => (
              <a
                key={item.id}
                href={item.path}
                className={item.id === docId ? 'legal-tab active' : 'legal-tab'}
                aria-current={item.id === docId ? 'page' : undefined}
                onClick={(event) => {
                  event.preventDefault()
                  onSelectDoc(item.id)
                }}
              >
                {translate(item.titleKey)}
              </a>
            ))}
          </nav>
          <p className="notice">{translate('ui.legal_demo_notice')}</p>
          <p className="muted legal-meta">
            {translate('ui.legal_english_only_notice')} · {translate('ui.legal_version_label', { version: LEGAL_VERSION })}
          </p>
        </header>

        <div className="legal-doc" lang="en">
          {blocks.map((block, index) => {
            const key = `b-${index}`
            switch (block.kind) {
              case 'heading':
                if (block.level === 1) return <h1 key={key}>{renderInline(block.text, onSelectDoc, key)}</h1>
                if (block.level === 2) return <h2 key={key}>{renderInline(block.text, onSelectDoc, key)}</h2>
                return <h3 key={key}>{renderInline(block.text, onSelectDoc, key)}</h3>
              case 'blockquote':
                return (
                  <blockquote key={key}>
                    {block.lines.map((line, lineIdx) => (
                      <p key={`${key}-q-${lineIdx}`}>{renderInline(line, onSelectDoc, `${key}-q-${lineIdx}`)}</p>
                    ))}
                  </blockquote>
                )
              case 'list':
                return block.ordered ? (
                  <ol key={key}>
                    {block.items.map((item, itemIdx) => (
                      <li key={`${key}-li-${itemIdx}`}>{renderInline(item, onSelectDoc, `${key}-li-${itemIdx}`)}</li>
                    ))}
                  </ol>
                ) : (
                  <ul key={key}>
                    {block.items.map((item, itemIdx) => (
                      <li key={`${key}-li-${itemIdx}`}>{renderInline(item, onSelectDoc, `${key}-li-${itemIdx}`)}</li>
                    ))}
                  </ul>
                )
              case 'table':
                return (
                  <div className="legal-table-wrap" key={key}>
                    <table>
                      <thead>
                        <tr>
                          {block.headers.map((header, cellIdx) => (
                            <th key={`${key}-th-${cellIdx}`}>{renderInline(header, onSelectDoc, `${key}-th-${cellIdx}`)}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {block.rows.map((row, rowIdx) => (
                          <tr key={`${key}-tr-${rowIdx}`}>
                            {row.map((cell, cellIdx) => (
                              <td key={`${key}-td-${rowIdx}-${cellIdx}`}>
                                {renderInline(cell, onSelectDoc, `${key}-td-${rowIdx}-${cellIdx}`)}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              case 'hr':
                return <hr key={key} />
              case 'paragraph':
                return <p key={key}>{renderInline(block.text, onSelectDoc, key)}</p>
            }
          })}
        </div>
      </article>
    </main>
  )
}
