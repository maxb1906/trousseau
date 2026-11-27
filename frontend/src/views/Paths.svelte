<script lang="ts">
  import { t } from '../lib/i18n.svelte'
  import { app } from '../lib/state.svelte'
  import type { Report } from '../lib/types'
  let { report }: { report: Report } = $props()

  function open(id: string) {
    app.focus = id
    app.page = 'results'
  }
</script>

<div class="view-head"><h1>{t('report.paths')}</h1></div>
<p class="muted">{t('report.paths_intro')}</p>
{#if report.paths?.length}
  <div class="stack">
    {#each report.paths as p}
      <div class="card row wrap" style="gap:6px;padding:10px 14px">
        <span class="badge b-{p.severity}">{t('sev.' + p.severity)}</span>
        {#each p.steps as s, i}{#if i}<span class="muted">→</span>{/if}<span class="step k-{s.kind}">{s.text}</span>{/each}
        <button class="btn sm" style="margin-left:auto" onclick={() => open(p.check)}>{p.check}</button>
      </div>
    {/each}
  </div>
{:else}
  <div class="note ok">{t('report.no_paths')}</div>
{/if}
