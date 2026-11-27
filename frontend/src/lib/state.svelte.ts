import type { AuditRequest, Init, Report } from './types'

export type Page = 'audit' | 'results' | 'paths' | 'effective' | 'aplomb' | 'inventory'

export const app = $state({
  init: null as Init | null,
  report: null as Report | null,
  page: 'audit' as Page,
  running: false,
  progress: { step: '', index: 0, total: 0 },
  request: null as AuditRequest | null,
  focus: '' as string, // control to open in Results
})

export type Toast = { id: number; text: string; kind: 'info' | 'error' | 'ok'; action?: { label: string; run: () => void } }
export const toasts = $state<Toast[]>([])
let seq = 0
export function toast(text: string, kind: Toast['kind'] = 'info', action?: Toast['action']) {
  const id = ++seq
  toasts.push({ id, text, kind, action })
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id)
    if (i >= 0) toasts.splice(i, 1)
  }, action ? 12000 : 6000)
}
