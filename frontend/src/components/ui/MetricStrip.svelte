<script>
  import Icon from '../Icon.svelte'

  /**
   * @typedef {Object} MetricItem
   * @property {string} [id]
   * @property {string} label
   * @property {string|number} value
   * @property {string} [sub]
   * @property {string} [icon]
   * @property {'default'|'neutral'|'accent'|'success'|'info'|'warning'|'danger'|'purple'} [tone]
   * @property {(item: MetricItem) => void} [onClick]
   * @property {string} [title]
   */

  /** @type {MetricItem[]} */
  export let items = []
  export let compact = true
  export let dense = false

  $: safeItems = Array.isArray(items) ? items.filter((it) => it && typeof it === 'object') : []
</script>

{#if safeItems.length > 0 || $$slots.right}
  <div class="metric-strip" class:compact class:dense>
    <div class="metric-list">
      {#each safeItems as item, idx (item.id || `${item.label}-${idx}`)}
        {#if idx > 0}
          <span class="metric-sep" aria-hidden="true"></span>
        {/if}

        {#if typeof item.onClick === 'function'}
          <button
            type="button"
            class="metric-item interactive tone-{item.tone || 'default'}"
            title={item.title || ''}
            on:click={() => item.onClick(item)}
          >
            {#if item.icon}
              <span class="metric-icon" aria-hidden="true">
                <Icon name={item.icon} size={dense ? 11 : 12} />
              </span>
            {/if}
            <span class="metric-label">{item.label}</span>
            <span class="metric-value tabular-nums">{item.value ?? '—'}</span>
            {#if item.sub}
              <span class="metric-sub tabular-nums">{item.sub}</span>
            {/if}
          </button>
        {:else}
          <div
            class="metric-item tone-{item.tone || 'default'}"
            title={item.title || ''}
          >
            {#if item.icon}
              <span class="metric-icon" aria-hidden="true">
                <Icon name={item.icon} size={dense ? 11 : 12} />
              </span>
            {/if}
            <span class="metric-label">{item.label}</span>
            <span class="metric-value tabular-nums">{item.value ?? '—'}</span>
            {#if item.sub}
              <span class="metric-sub tabular-nums">{item.sub}</span>
            {/if}
          </div>
        {/if}
      {/each}
    </div>

    {#if $$slots.right}
      <div class="metric-right">
        <slot name="right" />
      </div>
    {/if}
  </div>
{/if}

<style>
  .metric-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-width: 0;
    min-height: 36px;
    padding: 0 10px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
  }

  .metric-strip.compact {
    min-height: 32px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
  }

  .metric-strip.dense {
    min-height: 28px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
  }

  .metric-list {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .metric-list::-webkit-scrollbar {
    display: none;
  }

  .metric-sep {
    width: 1px;
    height: 14px;
    background: var(--border-subtle);
    flex-shrink: 0;
    margin: 0 2px;
  }

  .metric-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 6px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    white-space: nowrap;
    flex-shrink: 0;
    line-height: 1;
  }

  .dense .metric-item {
    padding: 2px 5px;
    gap: 4px;
  }

  .metric-item.interactive {
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .metric-item.interactive:hover {
    background: var(--bg-hover);
  }

  .metric-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .metric-label {
    font-size: 11px;
    color: var(--text-muted);
    font-weight: 500;
  }

  .metric-value {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .metric-sub {
    font-size: 10px;
    color: var(--text-faint);
  }

  .tone-accent .metric-value,
  .tone-accent .metric-icon {
    color: var(--accent);
  }

  .tone-success .metric-value,
  .tone-success .metric-icon {
    color: var(--status-success);
  }

  .tone-info .metric-value,
  .tone-info .metric-icon {
    color: var(--status-info);
  }

  .tone-warning .metric-value,
  .tone-warning .metric-icon {
    color: var(--status-warning);
  }

  .tone-danger .metric-value,
  .tone-danger .metric-icon {
    color: var(--status-danger);
  }

  .tone-purple .metric-value,
  .tone-purple .metric-icon {
    color: var(--status-purple);
  }

  .tone-neutral .metric-value {
    color: var(--text-secondary);
  }

  .metric-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
</style>
