<script>
  import { createEventDispatcher } from 'svelte'
  import Icon from '../Icon.svelte'
  import Button from '../Button.svelte'
  import { t } from '../../lib/i18n.js'
  import { dispatchREHandoff, getHandoffTargetMeta } from '../../lib/reHandoff.js'

  /**
   * @typedef {Object} HandoffAction
   * @property {string} [id]
   * @property {string} [target]
   * @property {string} [label]
   * @property {string} [icon]
   * @property {boolean} [primary]
   * @property {any} [payload]
   * @property {object} [options]
   * @property {(action: HandoffAction) => void} [onClick]
   * @property {boolean} [disabled]
   * @property {boolean} [loading]
   * @property {boolean} [hidden]
   * @property {string} [title]
   * @property {'default'|'primary'|'secondary'|'subtle'|'ghost'|'accent'|'success'|'danger'} [tone]
   */

  /** @type {HandoffAction[]} */
  export let actions = []
  export let maxVisible = 3
  /** @type {'xs'|'sm'} */
  export let size = 'xs'
  export let menuLabel = ''
  /** @type {'left'|'right'} */
  export let align = 'right'

  const dispatch = createEventDispatcher()

  let menuOpen = false
  let dropUp = false
  let rootEl = null
  let overflowWrapEl = null

  function resolveMeta(action, translateFn) {
    const meta = action?.target ? getHandoffTargetMeta(action.target) : null
    const label =
      action?.label ||
      (meta?.labelKey ? translateFn(meta.labelKey) : '') ||
      action?.id ||
      action?.target ||
      ''
    const icon = action?.icon || meta?.icon || 'arrow-right'
    const tone = String(action?.tone || '').trim().toLowerCase()
    let variant = 'secondary'
    let active = false
    if (tone === 'primary') variant = 'primary'
    else if (tone === 'danger') variant = 'danger'
    else if (tone === 'success') variant = 'success'
    else if (tone === 'ghost') variant = 'ghost'
    else if (tone === 'subtle') variant = 'subtle'
    else if (tone === 'accent') {
      variant = 'secondary'
      active = true
    } else if (!action?.primary) {
      variant = 'subtle'
    }
    return {
      key: action?.id || action?.target || label,
      label,
      icon,
      variant,
      active,
      tone,
    }
  }

  $: activeActions = (Array.isArray(actions) ? actions : []).filter(
    (item) => item && typeof item === 'object' && !item.hidden
  )
  $: orderedActions = [
    ...activeActions.filter((item) => Boolean(item.primary)),
    ...activeActions.filter((item) => !item.primary),
  ]
  $: safeLimit = Math.max(0, Number.isFinite(Number(maxVisible)) ? Number(maxVisible) : 3)
  $: visibleActions = orderedActions.slice(0, safeLimit)
  $: overflowActions = orderedActions.slice(safeLimit)
  $: resolvedMenuLabel = menuLabel || $t('ui.sendTo')

  function triggerAction(action) {
    if (!action || action.disabled || action.loading) return
    menuOpen = false
    dispatch('action', { action })
    if (typeof action.onClick === 'function') {
      action.onClick(action)
      return
    }
    if (action.target) {
      dispatchREHandoff(action.target, action.payload || {}, action.options || {})
    }
  }

  function toggleMenu() {
    if (!menuOpen && overflowWrapEl && typeof overflowWrapEl.getBoundingClientRect === 'function') {
      const rect = overflowWrapEl.getBoundingClientRect()
      const spaceBelow = window.innerHeight - rect.bottom
      dropUp = spaceBelow < 200 && rect.top > 210
    } else if (menuOpen) {
      dropUp = false
    }
    menuOpen = !menuOpen
  }

  function handleWindowMouseDown(e) {
    if (!menuOpen) return
    if (rootEl && !rootEl.contains(e.target)) {
      menuOpen = false
    }
  }

  function handleWindowKeyDown(e) {
    if (menuOpen && e.key === 'Escape') {
      menuOpen = false
    }
  }
</script>

<svelte:window on:mousedown={handleWindowMouseDown} on:keydown={handleWindowKeyDown} />

{#if orderedActions.length > 0}
  <div class="re-handoff-bar align-{align}" bind:this={rootEl}>
    {#each visibleActions as action (action.id || action.target || action.label)}
      {@const meta = resolveMeta(action, $t)}
      <Button
        variant={meta.variant}
        active={meta.active}
        {size}
        icon={meta.icon}
        disabled={Boolean(action.disabled)}
        loading={Boolean(action.loading)}
        title={action.title || meta.label}
        on:click={() => triggerAction(action)}
      >
        {meta.label}
      </Button>
    {/each}

    {#if overflowActions.length > 0}
      <div class="overflow-wrap" bind:this={overflowWrapEl}>
        <Button
          variant="secondary"
          {size}
          icon="send"
          iconRight="chevron-down"
          active={menuOpen}
          title={resolvedMenuLabel}
          aria-haspopup="menu"
          aria-expanded={menuOpen}
          on:click={toggleMenu}
        >
          {resolvedMenuLabel}
        </Button>

        {#if menuOpen}
          <div class="overflow-menu align-{align}" class:drop-up={dropUp} role="menu">
            {#each overflowActions as action (action.id || action.target || action.label)}
              {@const meta = resolveMeta(action, $t)}
              <button
                type="button"
                role="menuitem"
                class="menu-item tone-{meta.tone || 'default'}"
                disabled={Boolean(action.disabled || action.loading)}
                title={action.title || meta.label}
                on:click={() => triggerAction(action)}
              >
                <Icon name={meta.icon} size={13} />
                <span class="menu-label">{meta.label}</span>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  </div>
{/if}

<style>
  .re-handoff-bar {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .re-handoff-bar.align-right {
    justify-content: flex-end;
  }

  .re-handoff-bar.align-left {
    justify-content: flex-start;
  }

  .overflow-wrap {
    position: relative;
    display: inline-flex;
  }

  .overflow-menu {
    position: absolute;
    top: calc(100% + 4px);
    min-width: 184px;
    max-width: 248px;
    padding: 4px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-popover);
    z-index: var(--z-dropdown);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .overflow-menu.drop-up {
    top: auto;
    bottom: calc(100% + 4px);
  }

  .overflow-menu.align-right {
    right: 0;
  }

  .overflow-menu.align-left {
    left: 0;
  }

  .menu-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 4px 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    line-height: 1.3;
    text-align: left;
    cursor: pointer;
    transition:
      background-color 120ms cubic-bezier(0.2, 0, 0, 1),
      color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .menu-item:hover:not(:disabled),
  .menu-item:focus-visible:not(:disabled) {
    background: var(--bg-hover);
    outline: none;
    box-shadow: none;
  }

  .menu-item:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .menu-item.tone-accent {
    color: var(--accent);
  }

  .menu-item.tone-success {
    color: var(--status-success);
  }

  .menu-item.tone-danger {
    color: var(--status-danger);
  }

  .menu-label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
