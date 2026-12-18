<script context="module">
  let selectInstanceSeq = 0
</script>

<script>
  import { createEventDispatcher, onDestroy, tick } from 'svelte'
  import Icon from '../Icon.svelte'
  import { t } from '../../lib/i18n.js'

  /**
   * @typedef {Object} SelectOption
   * @property {string | number} value
   * @property {string} label
   * @property {string} [desc]
   * @property {string} [badge]
   * @property {string} [icon]
   * @property {boolean} [disabled]
   */

  /** @type {Array<SelectOption | string | number>} */
  export let options = []
  export let value = ''
  export let placeholder = ''
  export let icon = ''
  /** @type {'xs'|'sm'|'md'} */
  export let size = 'sm'
  /** @type {'default'|'subtle'|'pill'} */
  export let variant = 'default'
  /** @type {'left'|'right'} */
  export let align = 'left'
  export let disabled = false
  export let mono = false
  export let fullWidth = false
  export let id = ''
  export let title = ''
  export let ariaLabel = ''
  export let menuMinWidth = ''

  const dispatch = createEventDispatcher()
  const listboxId = `cap-select-list-${++selectInstanceSeq}`

  let open = false
  let dropUp = false
  let highlightedIndex = -1
  let rootEl = null
  let triggerEl = null
  let menuEl = null
  let menuStyle = ''
  let listenersAttached = false

  function portal(node) {
    if (typeof document !== 'undefined' && document.body) {
      document.body.appendChild(node)
    }
    return {
      destroy() {
        if (node && node.parentNode) {
          node.parentNode.removeChild(node)
        }
      },
    }
  }

  $: normalizedOptions = (Array.isArray(options) ? options : []).map((raw) => {
    if (raw && typeof raw === 'object') {
      const val = raw.value ?? ''
      return {
        value: val,
        label: String(raw.label ?? val),
        desc: raw.desc ? String(raw.desc) : '',
        badge: raw.badge ? String(raw.badge) : '',
        icon: raw.icon ? String(raw.icon) : '',
        disabled: Boolean(raw.disabled),
        raw,
      }
    }
    const str = String(raw ?? '')
    return {
      value: raw,
      label: str,
      desc: '',
      badge: '',
      icon: '',
      disabled: false,
      raw,
    }
  })

  $: selectedIndex = normalizedOptions.findIndex((o) => String(o.value) === String(value))
  $: selectedOption = selectedIndex >= 0 ? normalizedOptions[selectedIndex] : null
  $: displayLabel = selectedOption ? selectedOption.label : placeholder || $t('ui.options')
  $: displayIcon = selectedOption?.icon || icon
  $: isPlaceholder = !selectedOption
  $: iconSize = size === 'xs' ? 12 : 13
  $: chevronSize = size === 'xs' ? 12 : 13
  $: activeDescendantId =
    open && highlightedIndex >= 0 && normalizedOptions[highlightedIndex]
      ? `${listboxId}-opt-${highlightedIndex}`
      : undefined

  function findNextEnabled(startIndex, delta) {
    const len = normalizedOptions.length
    if (len === 0) return -1
    let idx = startIndex
    for (let step = 0; step < len; step += 1) {
      idx = (idx + delta + len) % len
      if (!normalizedOptions[idx].disabled) return idx
    }
    return -1
  }

  function findEdgeEnabled(fromEnd) {
    const len = normalizedOptions.length
    if (len === 0) return -1
    if (!fromEnd) {
      for (let i = 0; i < len; i += 1) {
        if (!normalizedOptions[i].disabled) return i
      }
    } else {
      for (let i = len - 1; i >= 0; i -= 1) {
        if (!normalizedOptions[i].disabled) return i
      }
    }
    return -1
  }

  async function scrollHighlightedIntoView() {
    await tick()
    if (!menuEl || highlightedIndex < 0) return
    const item = menuEl.querySelector(`[data-opt-index="${highlightedIndex}"]`)
    if (item && typeof item.scrollIntoView === 'function') {
      item.scrollIntoView({ block: 'nearest' })
    }
  }

  function updateMenuPosition() {
    if (!open || !triggerEl || typeof triggerEl.getBoundingClientRect !== 'function') return
    const rect = triggerEl.getBoundingClientRect()
    if (rect.width === 0 && rect.height === 0) {
      closeMenu(false)
      return
    }
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
    const vh = typeof window !== 'undefined' ? window.innerHeight : 800
    const pad = 8
    const gap = 4

    const spaceBelow = Math.max(0, vh - rect.bottom - pad - gap)
    const spaceAbove = Math.max(0, rect.top - pad - gap)

    const measuredHeight = menuEl ? menuEl.scrollHeight : 0
    const desiredHeight = measuredHeight > 0 ? Math.min(264, measuredHeight + 2) : 210

    const shouldDropUp = spaceBelow < Math.min(desiredHeight, 210) && spaceAbove > spaceBelow
    dropUp = shouldDropUp

    const availHeight = shouldDropUp ? spaceAbove : spaceBelow
    const maxHeight = Math.max(88, Math.min(264, Math.floor(availHeight)))
    const effectiveHeight = measuredHeight > 0 ? Math.min(maxHeight, measuredHeight + 2) : maxHeight

    let top = shouldDropUp ? rect.top - gap - effectiveHeight : rect.bottom + gap
    top = Math.max(pad, Math.min(vh - pad - effectiveHeight, top))

    const triggerWidth = Math.max(0, Math.round(rect.width))
    const maxAllowedWidth = Math.max(120, Math.min(360, vw - pad * 2))
    const minWStyle = menuMinWidth ? `max(${triggerWidth}px, ${menuMinWidth})` : `${triggerWidth}px`

    const measuredWidth = menuEl ? menuEl.offsetWidth : triggerWidth
    const menuW = Math.min(maxAllowedWidth, Math.max(triggerWidth, measuredWidth))

    let left = align === 'right' ? rect.right - menuW : rect.left
    left = Math.max(pad, Math.min(vw - pad - menuW, left))

    menuStyle = `top: ${Math.round(top)}px; left: ${Math.round(left)}px; min-width: ${minWStyle}; max-height: ${maxHeight}px;`
  }

  function handleViewportChange(e) {
    if (!open) return
    if (e && e.type === 'scroll' && menuEl && (e.target === menuEl || menuEl.contains(e.target))) {
      return
    }
    updateMenuPosition()
  }

  function handleCaptureEscape(e) {
    if (open && e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      closeMenu(true)
    }
  }

  function attachViewportListeners() {
    if (listenersAttached || typeof window === 'undefined') return
    window.addEventListener('scroll', handleViewportChange, true)
    window.addEventListener('resize', handleViewportChange)
    window.addEventListener('keydown', handleCaptureEscape, true)
    listenersAttached = true
  }

  function detachViewportListeners() {
    if (!listenersAttached || typeof window === 'undefined') return
    window.removeEventListener('scroll', handleViewportChange, true)
    window.removeEventListener('resize', handleViewportChange)
    window.removeEventListener('keydown', handleCaptureEscape, true)
    listenersAttached = false
  }

  onDestroy(() => {
    detachViewportListeners()
  })

  $: if (open && normalizedOptions && menuEl) {
    void tick().then(() => updateMenuPosition())
  }

  async function openMenu() {
    if (disabled) return
    open = true
    highlightedIndex =
      selectedIndex >= 0 && !normalizedOptions[selectedIndex]?.disabled
        ? selectedIndex
        : findEdgeEnabled(false)
    updateMenuPosition()
    attachViewportListeners()
    await tick()
    if (!open) return
    updateMenuPosition()
    await scrollHighlightedIntoView()
  }

  function closeMenu(refocus = false) {
    if (!open) return
    open = false
    highlightedIndex = -1
    detachViewportListeners()
    if (refocus && triggerEl && typeof triggerEl.focus === 'function') {
      triggerEl.focus()
    }
  }

  function toggleMenu() {
    if (disabled) return
    if (open) closeMenu(false)
    else openMenu()
  }

  function selectOption(opt) {
    if (!opt || opt.disabled) return
    const changed = String(opt.value) !== String(value)
    value = opt.value
    closeMenu(true)
    if (changed) {
      dispatch('change', { value: opt.value, option: opt.raw })
    }
  }

  function handleTriggerKeyDown(e) {
    if (disabled) return
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (!open) {
        openMenu()
      } else {
        highlightedIndex = findNextEnabled(highlightedIndex < 0 ? -1 : highlightedIndex, 1)
        scrollHighlightedIntoView()
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (!open) {
        openMenu()
      } else {
        highlightedIndex = findNextEnabled(
          highlightedIndex < 0 ? normalizedOptions.length : highlightedIndex,
          -1
        )
        scrollHighlightedIntoView()
      }
    } else if (e.key === 'Home' && open) {
      e.preventDefault()
      highlightedIndex = findEdgeEnabled(false)
      scrollHighlightedIntoView()
    } else if (e.key === 'End' && open) {
      e.preventDefault()
      highlightedIndex = findEdgeEnabled(true)
      scrollHighlightedIntoView()
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      if (!open) {
        openMenu()
      } else if (highlightedIndex >= 0 && normalizedOptions[highlightedIndex]) {
        selectOption(normalizedOptions[highlightedIndex])
      }
    } else if (e.key === 'Escape' && open) {
      e.preventDefault()
      e.stopPropagation()
      closeMenu(true)
    } else if (e.key === 'Tab' && open) {
      closeMenu(false)
    }
  }

  function handleMenuKeyDown(e) {
    if (!open) return
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      closeMenu(true)
    } else if (e.key === 'ArrowDown') {
      e.preventDefault()
      highlightedIndex = findNextEnabled(highlightedIndex < 0 ? -1 : highlightedIndex, 1)
      scrollHighlightedIntoView()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      highlightedIndex = findNextEnabled(
        highlightedIndex < 0 ? normalizedOptions.length : highlightedIndex,
        -1
      )
      scrollHighlightedIntoView()
    } else if (e.key === 'Home') {
      e.preventDefault()
      highlightedIndex = findEdgeEnabled(false)
      scrollHighlightedIntoView()
    } else if (e.key === 'End') {
      e.preventDefault()
      highlightedIndex = findEdgeEnabled(true)
      scrollHighlightedIntoView()
    } else if (e.key === 'Tab') {
      closeMenu(false)
    }
  }

  function handleWindowMouseDown(e) {
    if (!open) return
    const target = e.target
    if (rootEl?.contains(target) || menuEl?.contains(target)) {
      return
    }
    closeMenu(false)
  }

  function handleWindowKeyDown(e) {
    if (open && e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      closeMenu(true)
    }
  }
</script>

<svelte:window on:mousedown={handleWindowMouseDown} on:keydown={handleWindowKeyDown} />

<div
  class="cap-ui-select s-{size} v-{variant}"
  class:open
  class:disabled
  class:full-width={fullWidth}
  bind:this={rootEl}
>
  <button
    bind:this={triggerEl}
    id={id || undefined}
    type="button"
    role="combobox"
    class="select-trigger"
    class:mono
    class:is-placeholder={isPlaceholder}
    {disabled}
    title={title || selectedOption?.label || placeholder}
    aria-label={ariaLabel || title || placeholder || $t('ui.options')}
    aria-haspopup="listbox"
    aria-expanded={open}
    aria-controls={listboxId}
    aria-activedescendant={activeDescendantId}
    on:click={toggleMenu}
    on:keydown={handleTriggerKeyDown}
  >
    {#if displayIcon}
      <span class="trigger-icon" aria-hidden="true">
        <Icon name={displayIcon} size={iconSize} />
      </span>
    {/if}

    <span class="trigger-label">{displayLabel}</span>

    {#if selectedOption?.badge}
      <span class="trigger-badge mono">{selectedOption.badge}</span>
    {/if}

    <span class="trigger-chevron" class:rotated={open} aria-hidden="true">
      <Icon name="chevron-down" size={chevronSize} />
    </span>
  </button>

  {#if open}
    <div
      use:portal
      bind:this={menuEl}
      id={listboxId}
      class="select-menu"
      class:drop-up={dropUp}
      role="listbox"
      tabindex="-1"
      aria-label={ariaLabel || placeholder || $t('ui.options')}
      style={menuStyle}
      on:keydown={handleMenuKeyDown}
    >
      {#if normalizedOptions.length === 0}
        <div class="select-empty">{$t('ui.noContent')}</div>
      {:else}
        {#each normalizedOptions as opt, idx (String(opt.value) + ':' + idx)}
          {@const isSelected = idx === selectedIndex}
          {@const isHighlighted = idx === highlightedIndex}
          <button
            type="button"
            role="option"
            id={`${listboxId}-opt-${idx}`}
            data-opt-index={idx}
            class="select-option"
            class:selected={isSelected}
            class:highlighted={isHighlighted}
            aria-selected={isSelected}
            disabled={opt.disabled}
            title={opt.desc ? `${opt.label} — ${opt.desc}` : opt.label}
            on:mouseenter={() => {
              if (!opt.disabled) highlightedIndex = idx
            }}
            on:click={() => selectOption(opt)}
          >
            {#if opt.icon}
              <span class="opt-icon" aria-hidden="true">
                <Icon name={opt.icon} size={13} />
              </span>
            {/if}

            <span class="opt-copy">
              <span class="opt-label" class:mono>{opt.label}</span>
              {#if opt.desc}
                <span class="opt-desc">{opt.desc}</span>
              {/if}
            </span>

            {#if opt.badge}
              <span class="opt-badge mono">{opt.badge}</span>
            {/if}

            <span class="opt-check" class:visible={isSelected} aria-hidden="true">
              <Icon name="check" size={12} />
            </span>
          </button>
        {/each}
      {/if}
    </div>
  {/if}
</div>

<style>
  .cap-ui-select {
    position: relative;
    display: inline-flex;
    min-width: 0;
    max-width: 100%;
  }

  .cap-ui-select.full-width {
    display: flex;
    width: 100%;
  }

  .select-trigger {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    min-width: 0;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background-color: var(--bg-surface);
    color: var(--text-primary);
    box-shadow: var(--control-shadow);
    font-weight: 500;
    line-height: 1.2;
    cursor: pointer;
    outline: none;
    text-align: left;
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      background-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1),
      color 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .s-xs .select-trigger {
    height: 24px;
    padding: 0 7px 0 8px;
    font-size: var(--text-xs);
    gap: 5px;
  }

  .s-sm .select-trigger {
    height: 28px;
    padding: 0 8px 0 9px;
    font-size: var(--text-xs);
  }

  .s-md .select-trigger {
    height: 30px;
    padding: 0 9px 0 10px;
    font-size: 12.5px;
  }

  .v-subtle .select-trigger {
    background-color: var(--bg-input);
    border-color: var(--border-subtle);
    box-shadow: none;
  }

  .v-pill .select-trigger {
    border-radius: var(--radius-full);
    background-color: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
    box-shadow: none;
  }

  .v-pill .trigger-icon,
  .v-pill .trigger-chevron {
    color: var(--accent);
  }

  .select-trigger:hover:not(:disabled) {
    border-color: var(--border-strong);
    background-color: var(--bg-elevated);
  }

  .v-pill .select-trigger:hover:not(:disabled) {
    border-color: var(--accent);
    background-color: color-mix(in srgb, var(--accent) 20%, transparent);
  }

  .cap-ui-select.open .select-trigger,
  .select-trigger:focus-visible {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .select-trigger:disabled {
    opacity: 0.52;
    cursor: not-allowed;
  }

  .trigger-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .trigger-label {
    flex: 1 1 auto;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .select-trigger.is-placeholder .trigger-label {
    color: var(--text-muted);
    font-weight: 400;
  }

  .trigger-badge {
    flex-shrink: 0;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    line-height: 1.3;
  }

  .trigger-chevron {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
    margin-left: auto;
    transition: transform 140ms cubic-bezier(0.2, 0, 0, 1), color 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .select-trigger:hover:not(:disabled) .trigger-chevron,
  .cap-ui-select.open .trigger-chevron {
    color: var(--text-primary);
  }

  .v-pill .select-trigger:hover:not(:disabled) .trigger-chevron,
  .v-pill.open .trigger-chevron {
    color: var(--accent);
  }

  .trigger-chevron.rotated {
    transform: rotate(180deg);
  }

  .select-menu {
    position: fixed;
    max-width: min(360px, calc(100vw - 16px));
    max-height: 264px;
    overflow-y: auto;
    padding: 4px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-popover);
    z-index: 260;
    display: flex;
    flex-direction: column;
    gap: 2px;
    transform-origin: top center;
    outline: none;
  }

  .select-menu.drop-up {
    transform-origin: bottom center;
  }

  .select-option {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 5px 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
    transition: background-color 110ms cubic-bezier(0.2, 0, 0, 1), color 110ms cubic-bezier(0.2, 0, 0, 1);
  }

  .select-option:hover:not(:disabled),
  .select-option.highlighted:not(:disabled) {
    background: var(--bg-hover);
  }

  .select-option.selected {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .select-option.selected.highlighted:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 20%, var(--bg-elevated));
  }

  .select-option:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .select-option:focus-visible {
    box-shadow: none;
    outline: none;
  }

  .opt-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .select-option.selected .opt-icon {
    color: var(--accent);
  }

  .opt-copy {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .opt-label {
    font-weight: 500;
    line-height: 1.3;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .select-option.selected .opt-label {
    font-weight: 600;
  }

  .opt-desc {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.3;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .opt-badge {
    flex-shrink: 0;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    line-height: 1.25;
  }

  .select-option.selected .opt-badge {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .opt-check {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    flex-shrink: 0;
    color: var(--accent);
    opacity: 0;
  }

  .opt-check.visible {
    opacity: 1;
  }

  .select-empty {
    padding: 10px 8px;
    text-align: center;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }
</style>
