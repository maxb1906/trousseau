<script lang="ts">
  import { api, errText } from '../lib/api'
  import { t } from '../lib/i18n.svelte'
  import { toast } from '../lib/state.svelte'
  import type { Report } from '../lib/types'
  let { report }: { report: Report } = $props()
  const inv = $derived(report.inventory)

  async function exportInv() {
    try {
      const p = await api().SaveInventory()
      if (p) toast(t('gui.saved', { path: p }), 'ok')
    } catch (e) {
      toast(errText(e), 'error')
    }
  }
</script>

<div class="view-head"><h1>{t('report.inventory')}</h1><button class="btn" onclick={exportInv}>{t('gui.inventory.export')}</button></div>
<div class="stack">
  <div class="grid4" style="grid-template-columns:repeat(3,1fr)">
    <div class="card small"><h3>{t('report.domain')}</h3>
      <div>{inv.domain} ({inv.netbios})</div><div class="mono muted">{inv.sid}</div>
      <div>{t('report.domain_level')} : {inv.domain_level}</div><div>{t('report.forest_level')} : {inv.forest_level}</div>
      <div>{t('report.recycle_bin')} : {inv.recycle_bin}</div></div>
    <div class="card small"><h3>{t('report.objects_count')}</h3>
      <div>{t('report.users')} : {inv.counts.users} ({inv.counts.enabled_users} {t('report.enabled_l')})</div>
      <div>{t('report.computers')} : {inv.counts.computers} ({inv.counts.enabled_computers} {t('report.enabled_l')})</div>
      <div>{t('report.groups')} : {inv.counts.groups} · OU : {inv.counts.ous} · GPO : {inv.counts.gpos}</div>
      <div>{t('report.privileged')} : {inv.privileged_accounts}</div></div>
    <div class="card small"><h3>{t('report.dcs')}</h3>
      {#each inv.dcs as d}<div><b>{d.name}</b> — {d.os}{d.read_only ? ' (RODC)' : ''}</div>{/each}</div>
  </div>
  {#if report.gaps?.length}
    <div class="card"><h2>{t('report.gaps')}</h2>
      {#each report.gaps as g}<div class="small"><b>{g.text}</b> <span class="muted">— {g.reason}</span></div>{/each}</div>
  {/if}
  <div class="card"><h2>{t('report.ous')}</h2>
    <table><thead><tr><th>OU</th><th>{t('report.objects')}</th><th>{t('report.links')}</th></tr></thead><tbody>
      {#each inv.ous as o}<tr><td>{o.name}<div class="dn">{o.dn}</div></td><td>{o.objects}</td>
        <td class="small">{#if o.blocked}<span class="badge b-medium">{t('report.blocked')}</span> {/if}{(o.links ?? []).join(' · ')}</td></tr>{/each}
    </tbody></table></div>
  <div class="card"><h2>GPO</h2>
    <table><thead><tr><th>GPO</th><th>{t('report.status')}</th><th>{t('report.linked_to')}</th><th>SYSVOL</th></tr></thead><tbody>
      {#each inv.gpos as g}<tr><td>{g.name}<div class="dn">{g.guid} · v{g.version}{g.wmi_filter ? ' · WMI' : ''}</div></td><td>{g.status}</td>
        <td>{g.linked_to?.length ? g.linked_to.join(', ') : t('report.not_linked')}</td><td>{g.sysvol_readable ? '✓' : '✗'}</td></tr>{/each}
    </tbody></table></div>
  {#if inv.trusts?.length}
    <div class="card"><h2>{t('report.trusts')}</h2>
      <table><tbody>{#each inv.trusts as tr}<tr><td>{tr.partner}</td><td>{tr.direction}</td><td><code>{tr.attributes}</code></td></tr>{/each}</tbody></table></div>
  {/if}
</div>
