<script>
  import { createEventDispatcher } from 'svelte'
  import Icon from '../Icon.svelte'
  import Kbd from '../Kbd.svelte'
  import { t } from '../../lib/i18n.js'

  export let value = ''
  export let placeholder = ''
  /** @type {string | string[]} */
  export let kbd = ''
  /** @type {'xs'|'sm'|'md'} */
  export let size = 'sm'
  export let disabled = false
  export let clearable = true
  export let ariaLabel = ''
  export let inputEl = null

  const dispatch = createEventDispatcher()

  let focused = false

  $: iconSize = size === 'xs' ? 12 : 13
  $: resolvedPlaceholder = placeholder || $t('ui.searchPlaceholder')

  function handleInput(e) {
    const next = e.currentTarget.value
    value = next
    dispatch('input', { value: next })
  }

  function handleClear() {
    if (disabled || !value) return
    value = ''
    dispatch('input', { value: '' })
    dispatch('clear')
    if (inputEl && typeof inputEl.focus === 'function') {
      inputEl.focus()
    }
  }

  function handleKeyDown(e) {
    if (e.key === 'Escape' && value && clearable && !disabled) {
      e.preventDefault()
      e.stopPropagation()
      handleClear()
    }
  }
</script>

<div class="cap-search s-{size}" class:focused class:disabled>
  <span class="search-icon" aria-hidden="true">
    <Icon name="search" size={iconSize} />
  </span>

  <input
    bind:this={inputEl}
    type="text"
    class="search-input"
    {value}
    placeholder={resolvedPlaceholder}
    {disabled}
    aria-label={ariaLabel || resolvedPlaceholder}
    spellcheck="false"
    autocomplete="off"
    on:input={handleInput}
    on:keydown={handleKeyDown}
    on:focus={() => (focused = true)}
    on:blur={() => (focused = false)}
  />

  {#if clearable && value && !disabled}
    <button
      type="button"
      class="clear-btn"
      title={$t('ui.clear')}
      aria-label={$t('ui.clear')}
      on:click={handleClear}
    >
      <Icon name="x" size={11} />
    </button>
  {:else if kbd}
    <span class="kbd-hint" aria-hidden="true">
      <Kbd keys={kbd} size="xs" />
    </span>
  {/if}
</div>

<style>
  .cap-search {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    width: 100%;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 0 8px;
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1),
      background-color 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .s-md {
    height: 30px;
    padding: 0 9px;
  }

  .s-sm {
    height: 28px;
  }

  .s-xs {
    height: 24px;
    padding: 0 6px;
    gap: 5px;
  }

  .cap-search:not(.disabled):hover {
    border-color: var(--border-strong);
  }

  .cap-search.focused,
  .cap-search:not(.disabled):focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .cap-search.disabled {
    opacity: 0.52;
    cursor: not-allowed;
  }

  .search-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
    transition: color 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .cap-search.focused .search-icon {
    color: var(--text-secondary);
  }

  .search-input {
    flex: 1 1 auto;
    min-width: 0;
    width: 100%;
    height: 100%;
    padding: 0;
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    box-shadow: none;
  }

  .s-md .search-input {
    font-size: 12.5px;
  }

  .search-input:focus,
  .search-input:focus-visible {
    outline: none;
    box-shadow: none;
  }

  .search-input::placeholder {
    color: var(--text-muted);
    opacity: 0.78;
  }

  .search-input:disabled {
    cursor: not-allowed;
  }

  .clear-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 17px;
    height: 17px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .clear-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .clear-btn:focus-visible {
    outline: none;
    box-shadow: none;
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .kbd-hint {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    opacity: 0.8;
  }
</style>
