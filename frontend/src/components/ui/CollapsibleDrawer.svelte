<script>
  import { createEventDispatcher } from 'svelte'
  import { slide } from 'svelte/transition'
  import Icon from '../Icon.svelte'
  import { t } from '../../lib/i18n.js'

  export let open = false
  export let title = ''
  export let subtitle = ''
  export let icon = ''
  export let maxHeight = ''
  export let compact = false
  export let bordered = true

  const dispatch = createEventDispatcher()

  function closeDrawer() {
    open = false
    dispatch('close')
  }
</script>

{#if open}
  <section
    class="cap-drawer"
    class:compact
    class:bordered
    transition:slide={{ duration: 150 }}
  >
    {#if title || subtitle || icon || $$slots.headerActions}
      <header class="drawer-head">
        <div class="head-left">
          {#if icon}
            <span class="head-icon" aria-hidden="true">
              <Icon name={icon} size={compact ? 13 : 14} />
            </span>
          {/if}
          {#if title}
            <h3 class="head-title">{title}</h3>
          {/if}
          {#if subtitle}
            <span class="head-sub">{subtitle}</span>
          {/if}
        </div>

        <div class="head-right">
          <slot name="headerActions" />
          <button
            type="button"
            class="close-btn"
            title={$t('ui.close')}
            aria-label={$t('ui.close')}
            on:click={closeDrawer}
          >
            <Icon name="x" size={13} />
          </button>
        </div>
      </header>
    {/if}

    <div
      class="drawer-body"
      style={maxHeight ? `max-height: ${maxHeight}; overflow-y: auto;` : ''}
    >
      <slot />
    </div>

    {#if $$slots.footer}
      <footer class="drawer-foot">
        <slot name="footer" />
      </footer>
    {/if}
  </section>
{/if}

<style>
  .cap-drawer {
    display: flex;
    flex-direction: column;
    min-width: 0;
    background: var(--bg-surface);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-sm);
    overflow: hidden;
  }

  .cap-drawer.bordered {
    border: 1px solid var(--border-default);
  }

  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 34px;
    padding: 5px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .compact .drawer-head {
    min-height: 30px;
    padding: 4px 8px;
  }

  .head-left,
  .head-right {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .head-left {
    flex: 1 1 auto;
  }

  .head-right {
    flex-shrink: 0;
  }

  .head-icon {
    display: inline-flex;
    align-items: center;
    color: var(--accent);
    flex-shrink: 0;
  }

  .head-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .head-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .close-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .close-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .drawer-body {
    padding: 10px 12px;
    min-width: 0;
  }

  .compact .drawer-body {
    padding: 8px 10px;
  }

  .drawer-foot {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
    padding: 7px 10px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
  }

  .compact .drawer-foot {
    padding: 5px 8px;
  }
</style>
