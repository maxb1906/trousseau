// Mirrors of the Go JSON structures (internal/report, internal/gporesolve, internal/aplomb).
export type T = { fr: string; nl?: string; en: string }
export type Counts = { pass: number; fail: number; not_evaluable: number; info: number; critical: number; high: number; medium: number; low: number }
export type Family = { family: string; score: number; grade: string; counts: Counts }
export type Score = { score: number; raw_score: number; grade: string; capped: boolean; coverage: number; counts: Counts; families: Family[] }
export type Evidence = { dn: string; attribute: string; value: string }
export type Finding = { object: string; dn?: string; severity: string; message: string; evidence?: Evidence[]; remediation?: string }
export type Result = {
  id: string; family: string; severity: string; status: string; effort: number; title: string; summary: string
  remediation: string; note?: string; refs?: string[]; findings?: Finding[]
}
export type Action = { rank: number; id: string; title: string; severity: string; count: number; effort: number; impact: number; remediation?: string }
export type Path = { severity: string; check: string; steps: { kind: string; text: string }[] }
export type Inventory = {
  domain: string; netbios?: string; sid: string; domain_level: string; forest_level: string; recycle_bin: string
  dcs: { name: string; dns: string; os: string; read_only?: boolean }[]
  counts: { users: number; enabled_users: number; computers: number; enabled_computers: number; groups: number; ous: number; gpos: number }
  ous: { dn: string; name: string; blocked?: boolean; links?: string[]; objects: number }[]
  gpos: { name: string; guid: string; status: string; version: number; linked_to?: string[]; wmi_filter?: boolean; sysvol_readable: boolean }[]
  trusts: { partner: string; direction: string; attributes: string }[] | null
  privileged_accounts: number
}
export type Link = { guid: string; gpo_dn: string; container: string; disabled?: boolean; enforced?: boolean; order: number }
export type GPOEntry = { guid: string; name: string; link: Link; status: string; wmi_filter?: string; filter_known: boolean; precedence?: number }
export type Effective = { target: string; target_dn: string; containers: string[]; applied: GPOEntry[] | null; not_applied: GPOEntry[] | null; notes: string[] }
export type GPOValue = { gpo: string; guid: string; value: string; compliant: boolean; linked_to?: string[] }
export type Coverage = { aplomb: string; fixable: string; status: string; settings?: { setting: string; expect: string; gpos?: GPOValue[] }[]; note?: T }
export type Diagnosis = {
  aplomb: string; level: string; status: string; fixable: string; setting?: string; expect?: string
  winning?: GPOValue; candidates?: { gpo: string; guid: string; reason: string }[]; target_ou?: string; note?: T
}
export type HostBridge = { host: string; computer_dn?: string; found: boolean; failed: number; diagnoses: Diagnosis[] | null; effective?: Effective }
export type Aplomb = { catalog: string; coverage: Coverage[]; host?: HostBridge; counts: Record<string, number> }
export type Source = { account: string; machine: string; dc: string; domain: string; forest?: string; bind_mode: string; slow?: boolean }
export type Report = {
  schema: string; tool: string; version: string; lang: string; generated_at: string; collected_at: string; duration_ms: number
  source: Source; score: Score; top_actions: Action[] | null; results: Result[]; paths: Path[] | null; inventory: Inventory
  aplomb?: Aplomb; gaps?: { item: string; text: string; reason: string }[] | null
}
export type Options = { dormant_days: number; krbtgt_days: number; pwd_old_days: number; sso_key_days: number }
export type Init = {
  version: string; lang: string; strings: Record<string, string>; account: string; machine: string; domain: string
  can_collect: boolean; defaults: Options; steps: string[]; has_report: boolean
}
export type AuditRequest = {
  dc: string; slow: boolean; no_sysvol: boolean; lang: string; dormant_days: number; krbtgt_days: number
  pwd_old_days: number; sso_key_days: number; aplomb_path: string; authorized: boolean
}
export type Files = { html: string; json: string; markdown: string; snapshot?: string }
