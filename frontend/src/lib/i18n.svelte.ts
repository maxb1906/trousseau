// Strings come from the Go catalogs (internal/i18n/fr.json, en.json).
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

export function tr(x?: { fr: string; en: string }): string {
  if (!x) return ''
  return (s.lang === 'en' ? x.en : x.fr) || x.fr
}
