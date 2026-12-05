// Strings come from the Go catalogs (internal/i18n/fr.json, nl.json, en.json, de.json).
const s = $state({ lang: 'fr', strings: {} as Record<string, string> })

export function setStrings(lang: string, strings: Record<string, string>) {
  s.lang = lang
  s.strings = strings
}

export function currentLang() {
  return s.lang
}

export function t(key: string, vars: Record<string, string | number> = {}): string {
  let v = s.strings[key] ?? key
  for (const [k, x] of Object.entries(vars)) v = v.replaceAll('{' + k + '}', String(x))
  return v
}

// Dutch falls back to English, then French (suite contract v2); German has
// no inline texts: English, then French.
export function tr(x?: { fr: string; nl?: string; en: string }): string {
  if (!x) return ''
  if (s.lang === 'nl') return x.nl || x.en || x.fr
  if (s.lang === 'de') return x.en || x.fr
  return (s.lang === 'en' ? x.en : x.fr) || x.fr
}
