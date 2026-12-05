<script lang="ts">
  import { onMount } from 'svelte'
  import { api, emit, errText, onEvent } from './lib/api'
  import { setStrings, t, currentLang } from './lib/i18n.svelte'
  import { app, toast, toasts, type Page } from './lib/state.svelte'
  import Logo from './lib/Logo.svelte'
  import Audit from './views/Audit.svelte'
  import Results from './views/Results.svelte'
  import Paths from './views/Paths.svelte'
  import Effective from './views/Effective.svelte'
  import AplombView from './views/Aplomb.svelte'
  import Inventory from './views/Inventory.svelte'
  import type { Report } from './lib/types'

  let fatal = $state('')
  let saving = $state(false)

  onMount(async () => {
    try {
      const init = await api().Init()
      setStrings(init.lang, init.strings)
      app.init = init
      app.request = {
        dc: '', slow: false, no_sysvol: false, lang: init.lang, aplomb_path: '', authorized: false,
        dormant_days: init.defaults.dormant_days, krbtgt_days: init.defaults.krbtgt_days,
        pwd_old_days: init.defaults.pwd_old_days, sso_key_days: init.defaults.sso_key_days,
      }
      if (init.has_report) app.report = await api().Current()
      emit('gui:ready')
    } catch (e) {
      fatal = errText(e)
    }
    onEvent('audit:progress', (p) => (app.progress = p))
    onEvent('audit:done', (r: Report) => {
      app.running = false
      app.report = r
      app.page = 'results'
      toast(t('gui.audit.done'), 'ok')
    })
    onEvent('audit:error', (msg: string) => {
      app.running = false
      toast(t('gui.audit.failed', { error: msg }), 'error')
    })
    // External links never replace the interface.
    document.addEventListener('click', (e) => {
      const a = (e.target as HTMLElement).closest('a[href^="http"]')
      if (a) e.preventDefault()
    })
  })

  async function switchLang(l: string) {
    if (l === currentLang() || !app.request) return
    setStrings(l, await api().Strings(l))
    app.request.lang = l
    if (app.report) {
      try {
        app.report = await api().Reanalyze(app.request)
      } catch (e) {
        toast(errText(e), 'error')
      }
    }
  }

  async function save() {
    saving = true
    try {
      const f = await api().Save('')
      if (f) toast(t('gui.saved', { path: f.html }), 'ok', { label: t('gui.open_report'), run: () => api().OpenPath(f.html) })
    } catch (e) {
      toast(errText(e), 'error')
    } finally {
      saving = false
    }
  }

  const failed = $derived(app.report ? app.report.results.filter((r) => r.status === 'fail').length : 0)
  const nav = $derived<{ id: Page; label: string; needs: boolean; count?: number }[]>([
    { id: 'audit', label: t('gui.nav.audit'), needs: false },
    { id: 'results', label: t('gui.nav.results'), needs: true, count: failed },
    { id: 'paths', label: t('gui.nav.paths'), needs: true, count: app.report?.paths?.length ?? 0 },
    { id: 'effective', label: t('gui.nav.effective'), needs: true },
    { id: 'aplomb', label: t('gui.nav.aplomb'), needs: true },
    { id: 'inventory', label: t('gui.nav.inventory'), needs: true },
  ])
</script>

{#if fatal}
  <div class="fatal"><div><Logo size={48} /><p>{fatal}</p></div></div>
{:else if app.init}
  <div class="shell">
    <aside>
      <div class="brand"><Logo /><div><div class="name">Trousseau</div><div class="tag">{t('report.tagline')}</div></div></div>
      <nav>
        {#each nav as n}
          <button class:on={app.page === n.id} disabled={n.needs && !app.report} onclick={() => (app.page = n.id)}>
            <span>{n.label}</span>{#if n.count}<span class="count">{n.count}</span>{/if}
          </button>
        {/each}
      </nav>
      <div class="foot">
        {#if app.report}
          <button class="btn primary sm" style="width:100%;justify-content:center;margin-bottom:10px" disabled={saving} onclick={save}>{t('gui.save')}</button>
        {/if}
        <div class="lang">
          <button class:on={currentLang() === 'fr'} onclick={() => switchLang('fr')}>FR</button>
          <button class:on={currentLang() === 'nl'} onclick={() => switchLang('nl')}>NL</button>
          <button class:on={currentLang() === 'en'} onclick={() => switchLang('en')}>EN</button>
          <button class:on={currentLang() === 'de'} onclick={() => switchLang('de')}>DE</button>
        </div>
        <div>{app.init.account || '—'}</div>
        <div>{app.init.machine} · v{app.init.version}</div>
      </div>
    </aside>
    <main class="view">
      {#if app.page === 'audit'}<Audit />
      {:else if app.page === 'results' && app.report}<Results report={app.report} />
      {:else if app.page === 'paths' && app.report}<Paths report={app.report} />
      {:else if app.page === 'effective' && app.report}<Effective />
      {:else if app.page === 'aplomb' && app.report}<AplombView report={app.report} />
      {:else if app.page === 'inventory' && app.report}<Inventory report={app.report} />
      {/if}
    </main>
  </div>
{/if}

<div class="toasts">
  {#each toasts as x (x.id)}
    <div class="toast {x.kind}">{x.text}{#if x.action}<div style="margin-top:6px"><button class="btn sm" onclick={x.action.run}>{x.action.label}</button></div>{/if}</div>
  {/each}
</div>
