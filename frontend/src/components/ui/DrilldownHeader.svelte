<script>
  import { createEventDispatcher } from 'svelte'
  import { t } from '../../lib/i18n.js'
  import Icon from '../Icon.svelte'
  import SegmentedTabs from './SegmentedTabs.svelte'

  /** @type {string[]} */
  export let trail = []
  /** @type {Array<{ id: string, label: string, icon?: string, count?: number|string, dot?: boolean, dotTone?: 'accent'|'success'|'warning'|'danger'|'info'|'purple'|'neutral', pulse?: boolean, title?: string, disabled?: boolean, separatorBefore?: boolean }>} */
  export let items = []
  export let active = ''
  export let ariaLabel = ''
  export let backLabel = ''

  const dispatch = createEventDispatcher()

  $: cleanTrail = (Array.isArray(trail) ? trail : [])
    .map((seg) => String(seg || '').trim())
    .filter(Boolean)

  $: safeItems = Array.isArray(items)
    ? items.filter((item) => item && item.id !== undefined)
    : []

  $: resolvedAria = ariaLabel || $t('ia.progressive.specialistViews')

  function handleChange(e) {
    const detail = e?.detail || {}
    if (detail.id !== undefined && detail.id !== active) {
      active = detail.id
    }
    dispatch('change', { id: detail.id, item: detail.item })
  }

  function handleBack() {
    dispatch('back')
  }
</script>

<div class="drilldown-header">
  <div class="dh-left">
    {#if backLabel}
      <button type="button" class="dh-back-btn" on:click={handleBack}>
        <Icon name="chevron-left" size={12} />
        <span>{backLabel}</span>
      </button>
    {/if}

    {#if cleanTrail.length > 0}
      <nav class="dh-trail" aria-label={$t('ia.progressive.breadcrumbAria')}>
        {#each cleanTrail as segment, idx (idx)}
          {#if idx > 0}
            <span class="dh-crumb-sep" aria-hidden="true">
              <Icon name="chevron-right" size={11} />
            </span>
          {/if}
          <span
            class="dh-crumb"
            class:is-current={idx === cleanTrail.length - 1}
          >
            {segment}
          </span>
        {/each}
      </nav>
    {/if}

    {#if (cleanTrail.length > 0 || backLabel) && safeItems.length > 0}
      <span class="dh-divider" aria-hidden="true"></span>
    {/if}

    {#if safeItems.length > 0}
      <SegmentedTabs
        items={safeItems}
        bind:active
        variant="pill"
        size="xs"
        ariaLabel={resolvedAria}
        on:change={handleChange}
      />
    {/if}
  </div>

  {#if $$slots.actions}
    <div class="dh-actions">
      <slot name="actions" />
    </div>
  {/if}
</div>

<style>
  .drilldown-header {
    height: 34px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 0 10px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border-subtle);
    user-select: none;
  }

  .dh-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .dh-left::-webkit-scrollbar {
    display: none;
  }

  .dh-back-btn {
    height: 22px;
    padding: 0 7px 0 5px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .dh-back-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .dh-trail {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .dh-crumb {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-faint);
    white-space: nowrap;
    letter-spacing: 0.01em;
  }

  .dh-crumb.is-current {
    color: var(--text-secondary);
    font-weight: 600;
  }

  .dh-crumb-sep {
    display: inline-flex;
    align-items: center;
    color: var(--text-faint);
    opacity: 0.7;
  }

  .dh-divider {
    width: 1px;
    height: 14px;
    margin: 0 2px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .dh-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
</style>
