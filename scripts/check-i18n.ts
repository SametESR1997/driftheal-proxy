import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import ts from 'typescript'
import { keysForLocale, SUPPORTED_LOCALES } from '../src/i18n.ts'

const root = process.cwd()
const localeRoot = resolve(root, 'src/i18n/locales')
const catalogs = Object.fromEntries(
  SUPPORTED_LOCALES.map((locale) => [
    locale,
    JSON.parse(readFileSync(resolve(localeRoot, `${locale}.json`), 'utf8')) as Record<string, string>,
  ]),
) as Record<(typeof SUPPORTED_LOCALES)[number], Record<string, string>>
const english = catalogs.en
const englishKeys = Object.keys(english)
const englishKeySet = new Set(englishKeys)
const failures: string[] = []

assert.equal(new Set(englishKeys).size, englishKeys.length, 'English translation keys must be unique')
assert.deepEqual(keysForLocale('en').sort(), [...englishKeys].sort(), 'runtime English catalog differs from en.json')

const placeholders = (value: string) =>
  [...value.matchAll(/\{[A-Za-z][A-Za-z0-9_]*\}/g)].map(([match]) => match).sort()

for (const locale of SUPPORTED_LOCALES) {
  const catalog = catalogs[locale]
  assert.deepEqual(
    Object.keys(catalog).sort(),
    [...englishKeys].sort(),
    `${locale} translation keys differ from en.json`,
  )
  assert.deepEqual(keysForLocale(locale).sort(), [...englishKeys].sort(), `${locale} runtime catalog differs from its file`)
  for (const key of englishKeys) {
    assert.ok(catalog[key]?.trim(), `empty ${locale} translation for ${key}`)
    assert.deepEqual(placeholders(catalog[key]), placeholders(english[key]), `placeholder mismatch in ${locale}: ${key}`)
  }
}

for (const key of englishKeys.filter((candidate) => candidate.endsWith('_one'))) {
  assert.ok(english[`${key.slice(0, -4)}_other`], `missing plural counterpart for ${key}`)
}

const glossaryPath = resolve(root, 'src/i18n/glossary.json')
const glossary = JSON.parse(readFileSync(glossaryPath, 'utf8')) as Record<string, Record<string, string>>
for (const [term, translations] of Object.entries(glossary)) {
  assert.deepEqual(Object.keys(translations).sort(), [...SUPPORTED_LOCALES].sort(), `glossary locale mismatch: ${term}`)
  for (const locale of SUPPORTED_LOCALES) assert.ok(translations[locale]?.trim(), `empty glossary term ${term} in ${locale}`)
}

function checkKeyString(value: string, context: string) {
  if (/^(ui|endpoint_state|rule_status|rule_origin|mode|drift_policy|event_status|auth_type|heal_result|replay_outcome|telegram)\./.test(value)) {
    if (!englishKeySet.has(value) && !(englishKeySet.has(`${value}_one`) && englishKeySet.has(`${value}_other`))) {
      failures.push(`unknown translation key in ${context}: ${value}`)
    }
  } else {
    failures.push(`UI text is not a translation key in ${context}: ${value}`)
  }
}

const appPath = resolve(root, 'web/src/App.tsx')
const appText = readFileSync(appPath, 'utf8')
const source = ts.createSourceFile(appPath, appText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const decodeEntities = (value: string) =>
  value.replace(/&(amp|lt|gt);/g, (_match, entity: string) => {
    switch (entity) {
      case 'amp':
        return '&'
      case 'lt':
        return '<'
      case 'gt':
        return '>'
      default:
        return _match
    }
  })

function normalizedJsxText(value: string): string {
  const lines = value.replace(/\r/g, '').split('\n')
  const parts = lines.map((line, index) => {
    let next = line.replace(/\t/g, ' ')
    if (index > 0) next = next.replace(/^ +/, '')
    if (index < lines.length - 1) next = next.replace(/ +$/, '')
    return next
  })
  return decodeEntities(parts.filter((part) => part.length > 0).join(' ').trim())
}

function collectStringLiterals(node: ts.Node, values: string[]) {
  if (ts.isStringLiteralLike(node)) values.push(node.text)
  ts.forEachChild(node, (child) => collectStringLiterals(child, values))
}

function visit(node: ts.Node) {
  if (ts.isJsxText(node)) {
    const value = normalizedJsxText(node.text)
    if (value) failures.push(`untranslated JSX text: ${value}`)
  }
  if (
    ts.isJsxAttribute(node) &&
    node.initializer &&
    ts.isStringLiteral(node.initializer) &&
    ['aria-label', 'placeholder', 'title', 'alt'].includes(node.name.getText(source)) &&
    node.initializer.text.trim()
  ) {
    failures.push(`untranslated UI attribute: ${node.initializer.text}`)
  }
  if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
    const name = node.expression.text
    if (name === 'translate' && node.arguments[0]) {
      const values: string[] = []
      collectStringLiterals(node.arguments[0], values)
      for (const value of values) {
        if (value.startsWith('ui.') || value.includes('.')) {
          if (!englishKeySet.has(value)) failures.push(`unknown translation key in translate(): ${value}`)
        } else if (!['safe', 'reset', 'register', 'login', 'forgot', 'too_many_mask_paths', 'v1', 'v2a', 'standard_webhooks'].includes(value)) {
          failures.push(`translate() contains source text instead of a key: ${value}`)
        }
      }
    }
    if (['onMessage', 'showMessage', 'setInfo', 'setResendError'].includes(name)) {
      const first = node.arguments[0]
      if (first && (ts.isStringLiteralLike(first))) checkKeyString(first.text, `${name}()`)
      if (first && (ts.isConditionalExpression(first))) {
        const values: string[] = []
        const collectBranches = (branch: ts.Expression) => {
          if (ts.isConditionalExpression(branch)) {
            collectBranches(branch.whenTrue)
            collectBranches(branch.whenFalse)
          } else if (ts.isStringLiteralLike(branch)) {
            values.push(branch.text)
          }
        }
        collectBranches(first)
        for (const value of values) checkKeyString(value, `${name}()`)
      }
    }
    if (name === 'useActionState' && node.arguments[0]) {
      const callback = node.arguments[0]
      const inspectReturns = (child: ts.Node) => {
        if (ts.isReturnStatement(child) && child.expression) {
          const values: string[] = []
          collectStringLiterals(child.expression, values)
          for (const value of values) {
            if (value.startsWith('ui.') || value.includes('.')) checkKeyString(value, 'useActionState()')
          }
        }
        ts.forEachChild(child, inspectReturns)
      }
      inspectReturns(callback)
    }
  }
  ts.forEachChild(node, visit)
}
visit(source)

for (const locale of SUPPORTED_LOCALES) {
  if (locale === 'en') continue
  assert.ok(!existsSync(resolve(root, `README.${locale}.md`)), `translated README must not be added for ${locale}`)
  assert.ok(!existsSync(resolve(root, 'docs/i18n', locale)), `translated docs must not be added for ${locale}`)
}

assert.deepEqual(failures, [], 'all user-visible web strings must use translation keys')
console.log(`i18n check passed: ${englishKeys.length} keys, six locales, Telegram copy, glossary, and keyed web UI.`)
