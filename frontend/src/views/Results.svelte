<script lang="ts">
  import { copyText } from '../lib/api'
  import { t } from '../lib/i18n.svelte'
  import { app, toast } from '../lib/state.svelte'
  import type { Report, Result } from '../lib/types'

  let { report }: { report: Report } = $props()

  let family = $state('')
  let status = $state('fail')
  let query = $state('')
  let selected = $state<string>(app.focus || '')
  if (app.focus) status = ''
  app.focus = ''

  const rank: Record<string, number> = { critical: 4, high: 3, medium: 2, info: 1 }
  const order: Record<string, number> = { fail: 0, not_evaluable: 1, info: 2, pass: 3 }

  const list = $derived(
    report.results
      .filter((r) => (!family || r.family === family) && (!status || r.status === status))
      .filter((r) => {
        const q = query.trim().toLowerCase()
        if (!q) return true
        return (r.id + ' ' + r.title + ' ' + (r.findings ?? []).map((f) => f.object + ' ' + f.dn).join(' ')).toLowerCase().includes(q)
      })
      .sort((a, b) => order[a.status] - order[b.status] || (rank[b.severity] ?? 0) - (rank[a.severity] ?? 0) || a.id.localeCompare(b.id)),
  )
  const current = $derived<Result | undefined>(report.results.find((r) => r.id === selected) ?? list[0])

  async function copy(s: string) {
    if (await copyText(s)) toast(t('gui.copied'), 'ok')
  }
  const sc = (n: number) => (n < 0 ? '—' : String(n))
</script>

<div class="view-head">
  <div>
    <h1>{t('report.title')} — {report.inventory.domain}</h1>
    <div class="muted small">{report.source.account} · {report.source.dc} · {t('bind.' + report.source.bind_mode)} · {report.collected_at.slice(0, 16).replace('T', ' ')} UTC</div>
  </div>
</div>

{#if report.source.bind_mode === 'ldap'}<div class="note crit" style="margin-bottom:12px">{t('report.bind_unsigned')}</div>{/if}

<div class="row wrap" style="gap:12px;align-items:stretch;margin-bottom:16px">
  <div class="card row" style="gap:14px">
    <div class="grade g-{report.score.grade}">{report.score.grade}</div>
    <div><div class="big">{sc(report.score.score)}<small>/100</small></div>
      <div class="muted small">{t('report.global')}{report.score.capped ? ' · ' + t('report.capped') : ''}</div>
      <div class="muted small">{t('report.coverage', { n: report.score.coverage })}</div></div>
  </div>
  {#each report.score.families as f}
    <button class="card row" style="gap:12px;cursor:pointer;text-align:left;flex:1;min-width:170px" onclick={() => { family = f.family; status = '' }}>
      <div class="grade sm g-{f.grade}">{f.grade}</div>
      <div><div style="font-weight:600;font-size:13px">{f.family} · {t('family.' + f.family)}</div>
        <div class="big" style="font-size:19px">{sc(f.score)}<small>/100</small></div>
        <div class="row wrap" style="gap:4px">
          {#if f.counts.critical}<span class="badge b-critical">{f.counts.critical}</span>{/if}
          {#if f.counts.high}<span class="badge b-high">{f.counts.high}</span>{/if}
          {#if f.counts.medium}<span class="badge b-medium">{f.counts.medium}</span>{/if}
          {#if f.counts.not_evaluable}<span class="badge">{f.counts.not_evaluable} {t('status.not_evaluable')}</span>{/if}
        </div></div>
    </button>
  {/each}
</div>

{#if report.top_actions?.length}
  <div class="card" style="margin-bottom:16px">
    <h2>{t('report.top')}</h2>
    <table>
      <tbody>
        {#each report.top_actions as a}
          <tr class="click" onclick={() => { selected = a.id; status = ''; family = '' }}>
            <td style="width:30px">{a.rank}</td><td class="mono small" style="width:110px">{a.id}</td><td>{a.title}</td>
            <td><span class="badge b-{a.severity}">{t('sev.' + a.severity)}</span></td>
            <td class="muted small">{a.count} {t('report.objects_l')}</td><td class="muted small">{t('report.effort')} {t('effort.' + a.effort)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<div class="row wrap" style="margin-bottom:10px">
  <select bind:value={family} style="width:auto">
    <option value="">{t('gui.filter.all_families')}</option>
    {#each ['PRIV', 'HYG', 'GPO', 'HYB', 'PKI', 'TIER'] as f}<option value={f}>{f} — {t('family.' + f)}</option>{/each}
  </select>
  <select bind:value={status} style="width:auto">
    <option value="">{t('report.filter.all')}</option>
    <option value="fail">{t('report.filter.fail')}</option>
    <option value="not_evaluable">{t('report.filter.not_evaluable')}</option>
    <option value="info">{t('report.filter.info')}</option>
    <option value="pass">{t('report.filter.pass')}</option>
  </select>
  <input type="search" class="grow" placeholder={t('gui.filter.search')} bind:value={query} style="max-width:360px" />
  <span class="muted small">{list.length} / {report.results.length}</span>
</div>

<div style="display:grid;grid-template-columns:minmax(300px,1fr) 2fr;gap:14px;align-items:start">
  <div class="card" style="padding:4px 0;max-height:70vh;overflow:auto">
    <table>
      <tbody>
        {#each list as r}
          <tr class="click" style:background={current?.id === r.id ? 'var(--hover)' : ''} onclick={() => (selected = r.id)}>
            <td style="width:1px"><span class="badge b-{r.status === 'fail' ? r.severity : r.status}">{r.status === 'fail' ? t('sev.' + r.severity) : t('status.' + r.status)}</span></td>
            <td><div class="mono small muted">{r.id}</div>{r.title}</td>
            <td class="muted small" style="width:1px">{r.findings?.length ?? ''}</td>
          </tr>
        {:else}
          <tr><td class="muted">{t('gui.none')}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>

  {#if current}
    <div class="card stack selectable">
      <div class="row between wrap">
        <div><div class="mono small muted">{current.id} · {current.family}</div><h2 style="margin:0">{current.title}</h2></div>
        <span class="badge b-{current.status === 'fail' ? current.severity : current.status}">{t('status.' + current.status)}{current.status === 'fail' ? ' · ' + t('sev.' + current.severity) : ''}</span>
      </div>
      <p>{current.summary}</p>
      {#if current.note}<div class="note {current.status === 'not_evaluable' ? 'na' : 'info'}">{current.note}</div>{/if}
      {#each current.findings ?? [] as f}
        <div style="border-top:1px solid var(--line);padding-top:10px">
          <div class="row between"><b>{f.object}</b><span class="badge b-{f.severity}">{t('sev.' + f.severity)}</span></div>
          {#if f.dn}<div class="dn">{f.dn}</div>{/if}
          <p style="margin-top:4px">{f.message}</p>
          {#if f.evidence?.length}
            <div class="small"><div class="muted" style="font-size:11px;text-transform:uppercase">{t('report.evidence')}</div>
              {#each f.evidence as e}<div><code>{e.dn ? e.dn + ' · ' : ''}{e.attribute}</code> = <code style="color:var(--crit)">{e.value}</code></div>{/each}</div>
          {/if}
          {#if f.remediation}
            <div class="row between" style="margin-top:6px"><span class="muted" style="font-size:11px;text-transform:uppercase">{t('report.remediation_ps')}</span>
              <button class="btn sm" onclick={() => copy(f.remediation!)}>{t('gui.copy')}</button></div>
            <pre>{f.remediation}</pre>
          {/if}
        </div>
      {/each}
      {#if current.remediation}<div class="note na"><b>{t('report.remediation')}</b> {current.remediation}</div>{/if}
      {#if current.refs?.length}<div class="muted small">{t('report.refs')} {current.refs.join(', ')}</div>{/if}
    </div>
  {/if}
</div>
