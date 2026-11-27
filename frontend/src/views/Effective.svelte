<script lang="ts">
  import { api, errText } from '../lib/api'
  import { t } from '../lib/i18n.svelte'
  import { toast } from '../lib/state.svelte'
  import type { Effective } from '../lib/types'

  let name = $state('')
  let options = $state<string[]>([])
  let res = $state<Effective | null>(null)
  let busy = $state(false)

  async function suggest() {
    options = (await api().Computers(name)) ?? []
  }
  async function resolve() {
    if (!name.trim()) return
    busy = true
    try {
      res = await api().Effective(name.trim())
    } catch (e) {
      res = null
      toast(errText(e), 'error')
    } finally {
      busy = false
    }
  }
  const short = (dn: string) => dn.split(',')[0].replace(/^(OU|CN|DC)=/i, '')
  suggest()
</script>

<div class="view-head"><h1>{t('gui.nav.effective')}</h1></div>
<p class="muted">{t('gui.effective.intro')}</p>
<form class="row" style="max-width:560px;margin-bottom:16px" onsubmit={(e) => { e.preventDefault(); resolve() }}>
  <input type="text" class="grow" list="computers" bind:value={name} oninput={suggest} placeholder={t('gui.effective.placeholder')} />
  <datalist id="computers">{#each options as o}<option value={o}></option>{/each}</datalist>
  <button class="btn primary" disabled={busy || !name.trim()}>{t('gui.effective.resolve')}</button>
</form>

{#if res}
  <div class="stack">
    <div class="card">
      <h2>{res.target}</h2>
      <div class="dn">{res.target_dn}</div>
      <div class="small muted" style="margin-top:6px">{res.containers.map(short).join(' › ')}</div>
    </div>
    <div class="card">
      <h2>{t('cli.effective_applied')}</h2>
      <table>
        <thead><tr><th>#</th><th>GPO</th><th>{t('report.linked_to')}</th><th></th></tr></thead>
        <tbody>
          {#each res.applied ?? [] as e}
            <tr><td>{e.precedence}</td><td><b>{e.name}</b><div class="dn">{e.guid}</div></td><td>{short(e.link.container)}</td>
              <td>{#if e.link.enforced}<span class="badge b-medium">{t('report.enforced')}</span>{/if}
                {#if e.wmi_filter}<span class="badge">WMI</span>{/if}</td></tr>
          {:else}<tr><td colspan="4" class="muted">{t('gui.none')}</td></tr>{/each}
        </tbody>
      </table>
    </div>
    {#if res.not_applied?.length}
      <div class="card">
        <h2>{t('cli.effective_denied')}</h2>
        <table><tbody>
          {#each res.not_applied as e}<tr><td><b>{e.name}</b></td><td>{short(e.link.container)}</td><td><span class="badge">{t('reason.' + e.status)}</span></td></tr>{/each}
        </tbody></table>
      </div>
    {/if}
    {#each res.notes as n}<div class="note na">{t('gpo.note.' + n)}</div>{/each}
  </div>
{/if}
