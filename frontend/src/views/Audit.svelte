<script lang="ts">
  import { api, errText } from '../lib/api'
  import { t } from '../lib/i18n.svelte'
  import { app, toast } from '../lib/state.svelte'

  const req = app.request!
  const init = app.init!
  let busy = $state(false)

  async function start() {
    try {
      app.running = true
      app.progress = { step: 'discover', index: 0, total: init.steps.length - 1 }
      await api().StartAudit(req)
    } catch (e) {
      app.running = false
      toast(errText(e), 'error')
    }
  }

  async function openSnapshot() {
    busy = true
    try {
      const r = await api().LoadSnapshot('', req)
      if (r) {
        app.report = r
        app.page = 'results'
      }
    } catch (e) {
      toast(errText(e), 'error')
    } finally {
      busy = false
    }
  }

  async function chooseAplomb() {
    const p = await api().ChooseAplomb()
    if (p) req.aplomb_path = p
  }

  const pct = $derived(app.progress.total ? Math.round((100 * app.progress.index) / app.progress.total) : 0)
</script>

<div class="view-head"><h1>{t('gui.audit.title')}</h1></div>

<div class="stack" style="max-width: 920px">
  <div class="note warn"><b>{t('gui.audit.authorized_title')}</b> {t('cli.authorized')}</div>
  <div class="note info">{t('cli.edr')}</div>

  {#if !init.can_collect}
    <div class="note na">{t('gui.audit.no_collect')}</div>
  {/if}

  {#if app.running}
    <div class="card stack">
      <div class="row between"><h2 style="margin:0">{t('gui.audit.running')}</h2><button class="btn" onclick={() => api().Cancel()}>{t('gui.cancel')}</button></div>
      <div class="progress"><div style="width:{pct}%"></div></div>
      <div class="muted">{t('step.' + app.progress.step)} ({app.progress.index}/{app.progress.total})</div>
      <ol class="small" style="margin:0;padding-left:20px;columns:2">
        {#each init.steps as s, i}
          <li class:muted={i > app.progress.index} style:font-weight={s === app.progress.step ? 600 : 400}>{t('step.' + s)}</li>
        {/each}
      </ol>
    </div>
  {:else}
    <div class="card stack">
      <h2>{t('gui.audit.target')}</h2>
      <div class="grid2">
        <label class="field"><span>{t('gui.audit.domain')}</span><input type="text" value={init.domain || '—'} disabled /></label>
        <label class="field"><span>{t('flag.dc')}</span><input type="text" bind:value={req.dc} placeholder={t('gui.audit.dc_auto')} /></label>
      </div>
      <label class="check"><input type="checkbox" bind:checked={req.slow} /><span>{t('flag.lent')}</span></label>
      <label class="check"><input type="checkbox" bind:checked={req.no_sysvol} /><span>{t('flag.sans-sysvol')}</span></label>
    </div>

    <div class="card stack">
      <h2>{t('gui.audit.thresholds')}</h2>
      <div class="grid4">
        <label class="field"><span>{t('gui.th.dormant')}</span><input type="number" min="1" bind:value={req.dormant_days} /></label>
        <label class="field"><span>{t('gui.th.krbtgt')}</span><input type="number" min="1" bind:value={req.krbtgt_days} /></label>
        <label class="field"><span>{t('gui.th.pwd')}</span><input type="number" min="1" bind:value={req.pwd_old_days} /></label>
        <label class="field"><span>{t('gui.th.sso')}</span><input type="number" min="1" bind:value={req.sso_key_days} /></label>
      </div>
    </div>

    <div class="card stack">
      <h2>{t('gui.audit.aplomb')}</h2>
      <p class="muted small">{t('flag.aplomb')}</p>
      <div class="row">
        <input type="text" class="grow" bind:value={req.aplomb_path} placeholder={t('gui.audit.aplomb_none')} />
        <button class="btn" onclick={chooseAplomb}>{t('gui.browse')}</button>
        {#if req.aplomb_path}<button class="btn" onclick={() => (req.aplomb_path = '')}>✕</button>{/if}
      </div>
    </div>

    <div class="card stack">
      <label class="check"><input type="checkbox" bind:checked={req.authorized} /><span>{t('gui.audit.confirm')}</span></label>
      <div class="row wrap">
        <button class="btn primary big" disabled={!req.authorized || !init.can_collect} onclick={start}>{t('gui.audit.start')}</button>
        <button class="btn big" disabled={busy} onclick={openSnapshot}>{t('gui.audit.open_snapshot')}</button>
      </div>
      <p class="muted small">{t('gui.audit.readonly')}</p>
    </div>
  {/if}
</div>
