<script>
  import { createEventDispatcher, onDestroy, tick } from 'svelte'
  import '../lib/locales/common.js'
  import { t } from '../lib/i18n.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'

  export let flows = []
  export let selectedFlowId = ''
  export let selectedFlow = null
  export let disabled = false
  export let loading = false
  export let placeholder = ''
  export let id = 'flow-search-picker'
  export let compact = false
  export let totalCount = null
  export let onSearch = null

  const dispatch = createEventDispatcher()
  const METHOD_FILTERS = ['', 'GET', 'POST', 'PUT']

  let open = false
  let query = ''
  let methodFilter = ''
  let activeIndex = 0
  let remoteSearching = false
  let remoteMatchedKey = ''
  let hasActiveRemoteQuery = false
  let searchTimer = null
  let searchSeq = 0
  let cachedSelectedFlow = null

  let rootEl = null
  let triggerWrapEl = null
  let triggerBtnEl = null
  let popoverEl = null
  let searchInputEl = null
  let listEl = null
  let popoverStyle = ''
  let listenersBound = false

  function normalizeList(list) {
    return Array.isArray(list) ? list : []
  }

  $: safeFlows = normalizeList(flows)

  $: {
    const fid = String(selectedFlowId || '').trim()
    if (!fid) {
      cachedSelectedFlow = null
    } else {
      const fromProp = selectedFlow && selectedFlow.id === fid ? selectedFlow : null
      const fromList = safeFlows.find((f) => f && f.id === fid) || null
      if (fromProp) {
        cachedSelectedFlow = fromProp
      } else if (fromList) {
        cachedSelectedFlow = fromList
      } else if (cachedSelectedFlow && cachedSelectedFlow.id !== fid) {
        cachedSelectedFlow = null
      }
    }
  }

  $: resolvedSelectedFlow = (() => {
    const fid = String(selectedFlowId || '').trim()
    if (!fid) return null
    if (selectedFlow && selectedFlow.id === fid) return selectedFlow
    return (
      safeFlows.find((f) => f && f.id === fid) ||
      (cachedSelectedFlow && cachedSelectedFlow.id === fid ? cachedSelectedFlow : null)
    )
  })()

  function matchesFlowClient(flow, tokens, method) {
    if (!flow) return false
    if (method && String(flow.method || '').toUpperCase() !== method) {
      return false
    }
    if (!tokens.length) return true

    const idStr = String(flow.id || '').toLowerCase()
    const methodStr = String(flow.method || '').toLowerCase()
    const hostStr = String(flow.host || '').toLowerCase()
    const pathStr = String(flow.path || '').toLowerCase()
    const urlStr = String(flow.url || '').toLowerCase()
    const statusStr = flow.status ? String(flow.status) : ''

    for (const rawTok of tokens) {
      const cleanIdTok = rawTok.startsWith('#') ? rawTok.slice(1) : rawTok
      const hit =
        (cleanIdTok && idStr.includes(cleanIdTok)) ||
        methodStr.includes(rawTok) ||
        hostStr.includes(rawTok) ||
        pathStr.includes(rawTok) ||
        urlStr.includes(rawTok) ||
        (statusStr && statusStr.includes(rawTok))
      if (!hit) return false
    }
    return true
  }

  $: currentQueryKey = `${methodFilter}|${query.trim()}`
  $: queryTokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)

  $: filteredFlows = (() => {
    const clientHits = []
    const remoteExtraHits = []
    const isRemoteSynced = Boolean(onSearch) && remoteMatchedKey === currentQueryKey && queryTokens.length > 0

    for (const f of safeFlows) {
      if (!f) continue
      if (methodFilter && String(f.method || '').toUpperCase() !== methodFilter) continue
      if (matchesFlowClient(f, queryTokens, methodFilter)) {
        clientHits.push(f)
      } else if (isRemoteSynced) {
        remoteExtraHits.push(f)
      }
    }

    return remoteExtraHits.length > 0 ? [...clientHits, ...remoteExtraHits] : clientHits
  })()

  $: displayTotal = (() => {
    const base = typeof totalCount === 'number' && totalCount >= 0 ? totalCount : safeFlows.length
    return Math.max(base, safeFlows.length, filteredFlows.length)
  })()

  $: if (activeIndex >= filteredFlows.length) {
    activeIndex = Math.max(0, filteredFlows.length - 1)
  }

  $: if (disabled && open) {
    closePopover(false)
  }

  $: isBusy = loading || remoteSearching

  function flowFullUrl(f) {
    if (!f) return ''
    if (f.url) return f.url
    const host = f.host || ''
    const path = f.path || ''
    return `${host}${path}` || f.id || ''
  }

  function flowDisplayHost(f) {
    if (!f) return ''
    if (f.host) return f.host
    if (f.url) {
      try {
        return new URL(f.url).host
      } catch (_) {
        return ''
      }
    }
    return ''
  }

  function flowDisplayPath(f) {
    if (!f) return ''
    if (f.path) return f.path
    if (f.url) {
      try {
        const u = new URL(f.url)
        return `${u.pathname}${u.search}` || '/'
      } catch (_) {
        return f.url
      }
    }
    return '/'
  }

  function updatePopoverPosition() {
    if (!open || !triggerWrapEl) return
    const rect = triggerWrapEl.getBoundingClientRect()
    const vw = window.innerWidth
    const vh = window.innerHeight
    const minW = compact ? 420 : 380
    const maxW = Math.min(640, Math.max(260, vw - 16))
    const width = Math.max(Math.min(rect.width, maxW), Math.min(minW, maxW))
    const left = Math.max(8, Math.min(rect.left, vw - width - 8))

    const spaceBelow = vh - rect.bottom - 10
    const spaceAbove = rect.top - 10
    const preferAbove = spaceBelow < 300 && spaceAbove > spaceBelow

    if (preferAbove) {
      const maxListH = Math.max(140, Math.min(320, spaceAbove - 96))
      popoverStyle = `left:${Math.round(left)}px;width:${Math.round(width)}px;bottom:${Math.round(vh - rect.top + 4)}px;--picker-list-max-h:${Math.round(maxListH)}px;`
    } else {
      const maxListH = Math.max(140, Math.min(320, spaceBelow - 96))
      popoverStyle = `left:${Math.round(left)}px;width:${Math.round(width)}px;top:${Math.round(rect.bottom + 4)}px;--picker-list-max-h:${Math.round(maxListH)}px;`
    }
  }

  function handleWindowPointerDown(e) {
    if (!open) return
    const target = e.target
    if (rootEl?.contains(target) || popoverEl?.contains(target)) return
    closePopover(false)
  }

  function handleWindowScroll(e) {
    if (!open) return
    if (popoverEl && e.target && popoverEl.contains(e.target)) return
    updatePopoverPosition()
  }

  function handleWindowResize() {
    if (!open) return
    updatePopoverPosition()
  }

  function bindGlobalListeners() {
    if (listenersBound || typeof window === 'undefined') return
    window.addEventListener('pointerdown', handleWindowPointerDown, true)
    window.addEventListener('resize', handleWindowResize)
    window.addEventListener('scroll', handleWindowScroll, true)
    listenersBound = true
  }

  function unbindGlobalListeners() {
    if (!listenersBound || typeof window === 'undefined') return
    window.removeEventListener('pointerdown', handleWindowPointerDown, true)
    window.removeEventListener('resize', handleWindowResize)
    window.removeEventListener('scroll', handleWindowScroll, true)
    listenersBound = false
  }

  function scheduleRemoteSearch(nextQuery, nextMethod, immediate = false) {
    if (typeof onSearch !== 'function') return
    if (searchTimer) {
      clearTimeout(searchTimer)
      searchTimer = null
    }

    const q = String(nextQuery || '').trim()
    const m = String(nextMethod || '').trim().toUpperCase()
    const run = async () => {
      const seq = ++searchSeq
      remoteSearching = true
      hasActiveRemoteQuery = Boolean(q || m)
      try {
        await onSearch(q, m)
        if (seq === searchSeq) {
          remoteMatchedKey = `${m}|${q}`
        }
      } catch (_) {
        // Parent handles error toast if applicable
      } finally {
        if (seq === searchSeq) {
          remoteSearching = false
        }
      }
    }

    if (immediate) {
      run()
    } else {
      searchTimer = setTimeout(() => {
        searchTimer = null
        run()
      }, 180)
    }
  }

  async function openPopover(initialChar = '') {
    if (disabled) return
    open = true
    if (initialChar) {
      query = initialChar
      scheduleRemoteSearch(query, methodFilter)
    }
    const selectedIdx = filteredFlows.findIndex((f) => f && f.id === selectedFlowId)
    activeIndex = selectedIdx >= 0 ? selectedIdx : 0
    bindGlobalListeners()
    await tick()
    updatePopoverPosition()
    searchInputEl?.focus()
    if (initialChar && searchInputEl) {
      const len = searchInputEl.value.length
      searchInputEl.setSelectionRange(len, len)
    }
    scrollActiveOptionIntoView()
  }

  function closePopover(refocusTrigger = false) {
    if (!open) return
    open = false
    unbindGlobalListeners()

    const hadFilters = Boolean(query.trim() || methodFilter || hasActiveRemoteQuery)
    query = ''
    methodFilter = ''
    remoteMatchedKey = ''
    if (searchTimer) {
      clearTimeout(searchTimer)
      searchTimer = null
    }
    if (hadFilters && hasActiveRemoteQuery && typeof onSearch === 'function') {
      scheduleRemoteSearch('', '', true)
    }
    if (refocusTrigger) {
      triggerBtnEl?.focus()
    }
  }

  function togglePopover() {
    if (disabled) return
    if (open) {
      closePopover(true)
    } else {
      openPopover()
    }
  }

  function selectItem(flow) {
    if (!flow) return
    selectedFlowId = flow.id
    cachedSelectedFlow = flow
    dispatch('select', { flowId: flow.id, flow })
    closePopover(true)
  }

  function clearSelection() {
    if (disabled) return
    selectedFlowId = ''
    cachedSelectedFlow = null
    dispatch('clear')
    dispatch('select', { flowId: '', flow: null })
    triggerBtnEl?.focus()
  }

  function handleQueryInput() {
    activeIndex = 0
    scheduleRemoteSearch(query, methodFilter)
  }

  function clearQuery() {
    query = ''
    activeIndex = 0
    scheduleRemoteSearch('', methodFilter, true)
    searchInputEl?.focus()
  }

  function setMethodFilter(m) {
    methodFilter = methodFilter === m ? '' : m
    activeIndex = 0
    scheduleRemoteSearch(query, methodFilter, true)
    searchInputEl?.focus()
  }

  function clearAllFilters() {
    query = ''
    methodFilter = ''
    activeIndex = 0
    scheduleRemoteSearch('', '', true)
    searchInputEl?.focus()
  }

  async function scrollActiveOptionIntoView() {
    await tick()
    if (!listEl) return
    const activeEl = listEl.querySelector(`[data-option-index="${activeIndex}"]`)
    if (activeEl && typeof activeEl.scrollIntoView === 'function') {
      activeEl.scrollIntoView({ block: 'nearest' })
    }
  }

  function handleTriggerKeydown(e) {
    if (disabled) return
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      if (!open) openPopover()
      return
    }
    if ((e.key === 'Backspace' || e.key === 'Delete') && !open && selectedFlowId) {
      e.preventDefault()
      clearSelection()
      return
    }
    if (
      e.key.length === 1 &&
      !e.ctrlKey &&
      !e.metaKey &&
      !e.altKey
    ) {
      e.preventDefault()
      openPopover(e.key)
    }
  }

  function handleSearchKeydown(e) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (filteredFlows.length > 0) {
        activeIndex = (activeIndex + 1) % filteredFlows.length
        scrollActiveOptionIntoView()
      }
      return
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (filteredFlows.length > 0) {
        activeIndex = (activeIndex - 1 + filteredFlows.length) % filteredFlows.length
        scrollActiveOptionIntoView()
      }
      return
    }
    if (e.key === 'Enter') {
      e.preventDefault()
      if (filteredFlows[activeIndex]) {
        selectItem(filteredFlows[activeIndex])
      }
      return
    }
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      closePopover(true)
      return
    }
    if (e.key === 'Tab') {
      closePopover(false)
    }
  }

  onDestroy(() => {
    unbindGlobalListeners()
    if (searchTimer) {
      clearTimeout(searchTimer)
      searchTimer = null
    }
  })
</script>

<div class="flow-picker" class:compact class:is-open={open} class:is-disabled={disabled} bind:this={rootEl}>
  <div class="picker-trigger-wrap" bind:this={triggerWrapEl}>
    <button
      type="button"
      {id}
      bind:this={triggerBtnEl}
      class="picker-trigger"
      role="combobox"
      aria-expanded={open}
      aria-haspopup="listbox"
      aria-controls={`${id}-listbox`}
      {disabled}
      title={resolvedSelectedFlow
        ? `[${resolvedSelectedFlow.id}] ${resolvedSelectedFlow.method} ${flowFullUrl(resolvedSelectedFlow)}`
        : (placeholder || $t('common.flowPicker.placeholder'))}
      on:click={togglePopover}
      on:keydown={handleTriggerKeydown}
    >
      {#if resolvedSelectedFlow}
        <span class="trigger-selected">
          <span class="id-pill mono">[{resolvedSelectedFlow.id}]</span>
          <Badge variant="method" method={resolvedSelectedFlow.method} size="xs" />
          <span class="trigger-url mono truncate">
            {#if flowDisplayHost(resolvedSelectedFlow)}
              <span class="url-host">{flowDisplayHost(resolvedSelectedFlow)}</span><span class="url-path">{flowDisplayPath(resolvedSelectedFlow)}</span>
            {:else}
              <span class="url-path">{flowFullUrl(resolvedSelectedFlow)}</span>
            {/if}
          </span>
          {#if resolvedSelectedFlow.status}
            <Badge variant="status" status={resolvedSelectedFlow.status} size="xs" />
          {/if}
        </span>
      {:else if selectedFlowId}
        <span class="trigger-selected">
          <span class="id-pill mono">[{selectedFlowId}]</span>
        </span>
      {:else}
        <span class="trigger-placeholder">
          <Icon name="search" size={compact ? 12 : 13} />
          <span class="truncate">{placeholder || $t('common.flowPicker.placeholder')}</span>
        </span>
      {/if}
      <span class="trigger-chevron" class:rotated={open}>
        <Icon name="chevron-down" size={compact ? 12 : 13} />
      </span>
    </button>

    {#if selectedFlowId && !disabled}
      <button
        type="button"
        class="trigger-clear"
        title={$t('common.flowPicker.clearSelection')}
        aria-label={$t('common.flowPicker.clearSelection')}
        on:click|stopPropagation={clearSelection}
      >
        <Icon name="x" size={12} />
      </button>
    {/if}
  </div>

  {#if open}
    <div
      class="picker-popover"
      style={popoverStyle}
      bind:this={popoverEl}
    >
      <div class="popover-header">
        <div class="search-row">
          <span class="search-icon" class:spinning={isBusy}>
            <Icon name={isBusy ? 'refresh' : 'search'} size={13} />
          </span>
          <input
            bind:this={searchInputEl}
            type="text"
            class="search-input mono"
            bind:value={query}
            placeholder={$t('common.flowPicker.searchPlaceholder')}
            aria-label={$t('common.flowPicker.searchPlaceholder')}
            autocomplete="off"
            spellcheck="false"
            on:input={handleQueryInput}
            on:keydown={handleSearchKeydown}
          />
          {#if query}
            <button
              type="button"
              class="search-clear"
              title={$t('common.actions.clear')}
              aria-label={$t('common.actions.clear')}
              on:click={clearQuery}
            >
              <Icon name="x" size={12} />
            </button>
          {/if}
        </div>

        <div class="filter-row">
          <div class="method-pills" role="group" aria-label={$t('common.actions.filter')}>
            {#each METHOD_FILTERS as m}
              <button
                type="button"
                class="method-pill"
                class:active={methodFilter === m}
                class:m-get={m === 'GET'}
                class:m-post={m === 'POST'}
                class:m-put={m === 'PUT'}
                on:click={() => setMethodFilter(m)}
              >
                {m || $t('common.flowPicker.methodAll')}
              </button>
            {/each}
          </div>

          <span class="match-count mono tabular-nums">
            {#if isBusy}
              {$t('common.flowPicker.searching')}
            {:else}
              {$t('common.flowPicker.matchCount', {
                matched: filteredFlows.length,
                total: displayTotal,
              })}
            {/if}
          </span>
        </div>
      </div>

      <div
        id={`${id}-listbox`}
        class="options-list"
        role="listbox"
        aria-label={placeholder || $t('common.flowPicker.placeholder')}
        bind:this={listEl}
      >
        {#if filteredFlows.length > 0}
          {#each filteredFlows as f, idx (f.id)}
            {@const isSelected = f.id === selectedFlowId}
            {@const isHighlighted = idx === activeIndex}
            <button
              type="button"
              role="option"
              aria-selected={isSelected}
              data-option-index={idx}
              class="flow-option"
              class:is-selected={isSelected}
              class:is-highlighted={isHighlighted}
              title={`[${f.id}] ${f.method} ${flowFullUrl(f)}${f.status ? ` (${f.status})` : ''}`}
              on:mouseenter={() => (activeIndex = idx)}
              on:click={() => selectItem(f)}
            >
              <span class="id-pill mono">[{f.id}]</span>
              <Badge variant="method" method={f.method} size="xs" />
              <span class="opt-url mono truncate">
                {#if flowDisplayHost(f)}
                  <span class="url-host">{flowDisplayHost(f)}</span><span class="url-path">{flowDisplayPath(f)}</span>
                {:else}
                  <span class="url-path">{flowFullUrl(f)}</span>
                {/if}
              </span>
              <span class="opt-right">
                {#if f.status}
                  <Badge variant="status" status={f.status} size="xs" />
                {/if}
                {#if isSelected}
                  <span class="opt-check" title={$t('common.flowPicker.selectedBadge')}>
                    <Icon name="check" size={13} />
                  </span>
                {/if}
              </span>
            </button>
          {/each}
        {:else if isBusy}
          <div class="picker-empty">
            <span class="empty-spin"><Icon name="refresh" size={16} /></span>
            <span class="empty-title">{$t('common.flowPicker.searching')}</span>
          </div>
        {:else if query.trim() || methodFilter}
          <div class="picker-empty">
            <Icon name="search" size={18} />
            <span class="empty-title">{$t('common.flowPicker.emptyTitle')}</span>
            <span class="empty-hint">{$t('common.flowPicker.emptyHint')}</span>
            <button type="button" class="empty-reset-btn" on:click={clearAllFilters}>
              {$t('common.flowPicker.clearFilter')}
            </button>
          </div>
        {:else}
          <div class="picker-empty">
            <Icon name="globe" size={18} />
            <span class="empty-title">{$t('common.flowPicker.emptyNoFlows')}</span>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .flow-picker {
    position: relative;
    width: 100%;
    min-width: 0;
  }

  .picker-trigger-wrap {
    position: relative;
    display: flex;
    align-items: center;
    width: 100%;
    height: 34px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .flow-picker.compact .picker-trigger-wrap {
    height: 25px;
  }

  .flow-picker:not(.is-disabled) .picker-trigger-wrap:hover {
    border-color: var(--border-strong);
  }

  .flow-picker.is-open .picker-trigger-wrap,
  .picker-trigger-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .flow-picker.is-disabled .picker-trigger-wrap {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .picker-trigger {
    flex: 1;
    min-width: 0;
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 0 8px 0 10px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-sm);
    text-align: left;
    cursor: pointer;
    outline: none;
  }

  .picker-trigger:focus-visible {
    box-shadow: none;
  }

  .flow-picker.compact .picker-trigger {
    padding: 0 6px 0 8px;
    font-size: var(--text-xs);
    gap: 5px;
  }

  .picker-trigger:disabled {
    cursor: not-allowed;
  }

  .trigger-selected {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .flow-picker.compact .trigger-selected {
    gap: 5px;
  }

  .trigger-placeholder {
    flex: 1;
    min-width: 0;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-faint);
  }

  .trigger-url {
    flex: 1;
    min-width: 0;
    font-size: var(--text-xs);
  }

  .trigger-chevron {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    transition: transform var(--transition-fast);
  }

  .trigger-chevron.rotated {
    transform: rotate(180deg);
    color: var(--accent);
  }

  .trigger-clear {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    margin-right: 4px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .flow-picker.compact .trigger-clear {
    width: 19px;
    height: 19px;
    margin-right: 2px;
  }

  .trigger-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .id-pill {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 600;
    line-height: 1.3;
  }

  .url-host {
    color: var(--text-primary);
  }

  .url-path {
    color: var(--text-secondary);
  }

  /* Floating Popover */
  .picker-popover {
    position: fixed;
    z-index: var(--z-dropdown);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .popover-header {
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .search-row {
    display: flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .search-row:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .search-icon {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
  }

  .search-icon.spinning {
    color: var(--accent);
    animation: cap-spin 0.9s linear infinite;
  }

  .search-input {
    flex: 1;
    min-width: 0;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .search-input:focus-visible {
    box-shadow: none;
  }

  .search-input::placeholder {
    color: var(--text-faint);
  }

  .search-clear {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .filter-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .method-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .method-pill {
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-family: var(--font-mono);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.02em;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .method-pill:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .method-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .method-pill.active.m-get {
    color: var(--method-get);
    background: color-mix(in srgb, var(--method-get) 14%, transparent);
    border-color: color-mix(in srgb, var(--method-get) 36%, transparent);
  }

  .method-pill.active.m-post {
    color: var(--method-post);
    background: color-mix(in srgb, var(--method-post) 14%, transparent);
    border-color: color-mix(in srgb, var(--method-post) 36%, transparent);
  }

  .method-pill.active.m-put {
    color: var(--method-put);
    background: color-mix(in srgb, var(--method-put) 14%, transparent);
    border-color: color-mix(in srgb, var(--method-put) 36%, transparent);
  }

  .match-count {
    font-size: 10.5px;
    color: var(--text-muted);
    white-space: nowrap;
  }

  /* Scrollable List */
  .options-list {
    max-height: var(--picker-list-max-h, 320px);
    overflow-y: auto;
    padding: 4px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    scroll-behavior: smooth;
  }

  .flow-option {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 6px 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-primary);
    text-align: left;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .flow-option.is-highlighted {
    background: var(--bg-hover);
  }

  .flow-option.is-selected {
    background: var(--bg-active);
    border-color: var(--accent-border);
  }

  .flow-option.is-selected .id-pill {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .opt-url {
    flex: 1;
    min-width: 0;
    font-size: var(--text-xs);
  }

  .opt-right {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .opt-check {
    display: inline-flex;
    align-items: center;
    color: var(--accent);
  }

  /* Empty State */
  .picker-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 24px 16px;
    text-align: center;
    color: var(--text-muted);
  }

  .empty-spin {
    display: inline-flex;
    color: var(--accent);
    animation: cap-spin 0.9s linear infinite;
  }

  .empty-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .empty-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
    max-width: 320px;
  }

  .empty-reset-btn {
    margin-top: 2px;
    height: 24px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .empty-reset-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }
</style>
