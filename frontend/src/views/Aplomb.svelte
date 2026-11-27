<script lang="ts">
  import { api, errText } from '../lib/api'
  import { t, tr } from '../lib/i18n.svelte'
  import { app, toast } from '../lib/state.svelte'
  import type { Report } from '../lib/types'
  let { report }: { report: Report } = $props()
  let showAll = $state(false)

  async function load() {
    const p = await api().ChooseAplomb()
    if (!p || !app.request) return
    try {
      app.request.aplomb_path = p
      app.report = await api().Reanalyze(app.request)
    } catch (e) {
      app.request.aplomb_path = ''
      toast(errText(e), 'error')
    }
  }
  const a = $derived(report.aplomb)
</script>

<div class="view-head">
  <h1>{t('report.aplomb')}</h1>
  <button class="btn primary" onclick={load}>{t('gui.aplomb.import')}</button>
</div>
{#if a}
  <p class="muted">{t('report.aplomb_intro', { catalog: a.catalog })}</p>
  {#if a.host}
    <div class="card stack" style="margin-bottom:16px">
      <h2>{t('report.aplomb_host', { host: a.host.host })}</h2>
      {#if !a.host.found}<div class="note warn">{t('report.aplomb_not_found')}</div>{/if}
      {#if a.host.effective}
        <div><b>{t('report.effective')}</b> {#each a.host.effective.applied ?? [] as e}<span class="chip">{e.precedence}. {e.name}</span>{/each}</div>
      {/if}
      <table>
        <thead><tr><th>Aplomb</th><th>{t('report.diagnosis')}</th><th>{t('report.detail')}</th></tr></thead>
        <tbody>
          {#each a.host.diagnoses ?? [] as d}
            <tr><td><b>{d.aplomb}</b><div class="muted small">{d.level}</div></td>
              <td><span class="badge d-{d.status}">{t('diag.' + d.status)}</span></td>
              <td class="small">
                {#if d.setting}<code>{d.setting}</code> {d.expect}<br />{/if}
                {#if d.winning}{t('report.winning')} « {d.winning.gpo} » = <code>{d.winning.value}</code><br />{/if}
                {#each d.candidates ?? [] as c}{t('report.candidate')} « {c.gpo} » : {t('reason.' + c.reason)}<br />{/each}
                {#if d.status === 'missing' && d.target_ou}{t('report.create_gpo', { ou: d.target_ou })}<br />{/if}
                {#if d.note}<span class="muted">{tr(d.note)}</span>{/if}
              </td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <div class="note info" style="margin-bottom:16px">{t('gui.aplomb.hint')}</div>
  {/if}
  <div class="card">
    <div class="row between"><h2>{t('report.aplomb_coverage')}</h2>
      <label class="check small"><input type="checkbox" bind:checked={showAll} /><span>{t('gui.aplomb.show_not_fixable')}</span></label></div>
    <div class="row wrap" style="margin-bottom:8px">
      {#each ['covered', 'conflict', 'uncovered', 'not_fixable'] as s}<span class="badge d-{s}">{a.counts[s] ?? 0} {t('diag.' + s)}</span>{/each}
    </div>
    <table>
      <thead><tr><th>Aplomb</th><th>{t('report.status')}</th><th>{t('report.settings_gpos')}</th></tr></thead>
      <tbody>
        {#each a.coverage.filter((c) => showAll || c.status !== 'not_fixable') as c}
          <tr><td><b>{c.aplomb}</b>{#if c.fixable === 'partial'}<div class="muted small">{t('report.partial')}</div>{/if}</td>
            <td><span class="badge d-{c.status}">{t('diag.' + c.status)}</span></td>
            <td class="small">
              {#each c.settings ?? [] as s}<div><code>{s.setting}</code> {s.expect}
                {#each s.gpos ?? [] as g}<div style="padding-left:12px" class="muted">« {g.gpo} » = <code>{g.value}</code> {g.compliant ? '✓' : '✗'} · {g.linked_to?.length ? g.linked_to.join(', ') : t('report.not_linked')}</div>{/each}</div>{/each}
              {#if c.note}<div class="muted">{tr(c.note)}</div>{/if}
            </td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
