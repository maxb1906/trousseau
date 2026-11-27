// Access to the Go backend (methods bound by Wails on window.go.gui.App).
import type { AuditRequest, Effective, Files, Init, Report } from './types'

export type Backend = {
  Init(): Promise<Init>
  Strings(lang: string): Promise<Record<string, string>>
  StartAudit(r: AuditRequest): Promise<void>
  Cancel(): Promise<void>
  Current(): Promise<Report | null>
  LoadSnapshot(path: string, r: AuditRequest): Promise<Report | null>
  Reanalyze(r: AuditRequest): Promise<Report>
  ChooseAplomb(): Promise<string>
  Computers(prefix: string): Promise<string[] | null>
  Effective(name: string): Promise<Effective>
  Save(dir: string): Promise<Files | null>
  SaveInventory(): Promise<string>
  OpenPath(path: string): Promise<void>
}

const w = window as any

export function api(): Backend {
  if (typeof w.go?.gui?.App === 'undefined') throw new Error('Backend Trousseau indisponible (lancer trousseau.exe).')
  return w.go.gui.App as Backend
}

export function onEvent(name: string, cb: (data: any) => void): () => void {
  if (w.runtime?.EventsOn) return w.runtime.EventsOn(name, cb)
  return () => {}
}

export function emit(name: string, data?: unknown) {
  if (w.runtime?.EventsEmit) w.runtime.EventsEmit(name, data)
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (w.runtime?.ClipboardSetText) return await w.runtime.ClipboardSetText(text)
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

export function errText(e: unknown): string {
  if (typeof e === 'string') return e
  if (e instanceof Error) return e.message
  return String(e)
}
