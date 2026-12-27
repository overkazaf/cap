<script>
  import { createEventDispatcher } from 'svelte'
  import Icon from '../Icon.svelte'

  /**
   * @typedef {Object} TabItem
   * @property {string} id
   * @property {string} label
   * @property {string} [icon]
   * @property {number|string} [count]
   * @property {boolean} [dot]
   * @property {'accent'|'success'|'warning'|'danger'|'info'|'purple'|'neutral'} [dotTone]
   * @property {boolean} [pulse]
   * @property {string} [title]
   * @property {boolean} [disabled]
   * @property {boolean} [separatorBefore]
   */

  /** @type {TabItem[]} */
  export let items = []
  export let active = ''
  /** @type {'pill'|'underline'|'segmented'} */
  export let variant = 'pill'
  /** @type {'xs'|'sm'} */
  export let size = 'sm'
  export let ariaLabel = ''
  export let wrap = false

  const dispatch = createEventDispatcher()

  $: safeItems = Array.isArray(items) ? items.filter((item) => item && item.id !== undefined) : []
  $: iconSize = size === 'xs' ? 11 : 13

  function selectItem(item) {
    if (!item || item.disabled) return
    if (active !== item.id) {
      active = item.id
    }
    dispatch('change', { id: item.id, item })
  }

  function handleKeyDown(e, currentIndex) {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return
    const enabled = safeItems.filter((it) => !it.disabled)
    if (enabled.length < 2) return
    const currentItem = safeItems[currentIndex]
    const pos = enabled.findIndex((it) => it.id === currentItem?.id)
    if (pos < 0) return
    e.preventDefault()
    const delta = e.key === 'ArrowRight' ? 1 : -1
    const nextItem = enabled[(pos + delta + enabled.length) % enabled.length]
    selectItem(nextItem)
  }
</script>

<div
  class="seg-tabs v-{variant} s-{size}"
  class:wrap
  role="tablist"
  aria-label={ariaLabel || undefined}
>
  {#each safeItems as item, idx (item.id)}
    {#if item.separatorBefore && idx > 0}
      <span class="seg-sep" aria-hidden="true"></span>
    {/if}
    <button
      type="button"
      role="tab"
      class="seg-tab"
      class:active={active === item.id}
      aria-selected={active === item.id}
      disabled={Boolean(item.disabled)}
      title={item.title || ''}
      on:click={() => selectItem(item)}
      on:keydown={(e) => handleKeyDown(e, idx)}
    >
      {#if item.dot}
        <span
          class="tab-dot tone-{item.dotTone || 'accent'}"
          class:pulse={Boolean(item.pulse)}
          aria-hidden="true"
        ></span>
      {/if}
      {#if item.icon}
        <Icon name={item.icon} size={iconSize} />
      {/if}
      <span class="tab-label">{item.label}</span>
      {#if item.count !== undefined && item.count !== null}
        <span class="tab-count tabular-nums">{item.count}</span>
      {/if}
    </button>
  {/each}
</div>

<style>
  .seg-tabs {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    min-width: 0;
    max-width: 100%;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .seg-tabs::-webkit-scrollbar {
    display: none;
  }

  .seg-tabs.wrap {
    display: flex;
    flex-wrap: wrap;
    overflow-x: visible;
    row-gap: 4px;
    column-gap: 4px;
  }

  .v-segmented {
    padding: 2px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
  }

  .v-underline {
    gap: 4px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .seg-sep {
    width: 1px;
    height: 14px;
    margin: 0 4px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .seg-tab {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .s-sm .seg-tab {
    height: 26px;
    padding: 0 9px;
    font-size: var(--text-xs);
  }

  .s-xs .seg-tab {
    height: 22px;
    padding: 0 7px;
    font-size: 11px;
    gap: 4px;
  }

  .seg-tab:hover:not(:disabled) {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .seg-tab:disabled {
    opacity: 0.42;
    cursor: not-allowed;
  }

  /* Pill variant */
  .v-pill .seg-tab {
    border-radius: var(--radius-sm);
  }

  .v-pill .seg-tab.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  /* Segmented variant */
  .v-segmented .seg-tab.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  /* Underline variant */
  .v-underline .seg-tab {
    border-radius: var(--radius-xs) var(--radius-xs) 0 0;
    border: none;
    height: 30px;
    padding: 0 10px;
  }

  .v-underline.s-xs .seg-tab {
    height: 26px;
    padding: 0 8px;
  }

  .v-underline .seg-tab:hover:not(:disabled) {
    background: transparent;
    color: var(--text-primary);
  }

  .v-underline .seg-tab.active {
    color: var(--text-primary);
    font-weight: 600;
  }

  .v-underline .seg-tab.active::after {
    content: '';
    position: absolute;
    left: 4px;
    right: 4px;
    bottom: 0;
    height: 2px;
    border-radius: 2px 2px 0 0;
    background: var(--accent);
  }

  .tab-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .tab-dot.pulse {
    animation: cap-pulse 1.8s ease-in-out infinite;
  }

  .tab-dot.tone-accent {
    background: var(--accent);
  }

  .tab-dot.tone-success {
    background: var(--status-success);
  }

  .tab-dot.tone-warning {
    background: var(--status-warning);
  }

  .tab-dot.tone-danger {
    background: var(--status-danger);
  }

  .tab-dot.tone-info {
    background: var(--status-info);
  }

  .tab-dot.tone-purple {
    background: var(--status-purple);
  }

  .tab-dot.tone-neutral {
    background: var(--text-muted);
  }

  .tab-label {
    display: inline-flex;
    align-items: center;
  }

  .tab-count {
    font-size: 10px;
    font-weight: 600;
    padding: 1px 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .seg-tab.active .tab-count {
    background: var(--accent-soft);
    color: var(--accent);
  }
</style>
