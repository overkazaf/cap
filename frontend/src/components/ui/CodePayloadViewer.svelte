<script>
  import { createEventDispatcher } from 'svelte'
  import Icon from '../Icon.svelte'
  import { t } from '../../lib/i18n.js'
  import { privacyConfig, maskPathsInText } from '../../lib/privacyState.js'
  import { saveTextArtifact, copyTextWithFeedback } from '../../lib/exportUtils.js'

  export let content = ''
  export let title = ''
  export let language = ''
  /** @type {Array<{ id: string, label: string, count?: number }>} */
  export let tabs = []
  export let activeTab = ''
  export let lineNumbers = false
  export let wrap = true
  export let searchable = false
  export let privacyMask = false
  export let filename = ''
  export let maxHeight = '360px'
  export let emptyText = ''
  /** @type {'default'|'terminal'|'error'} */
  export let tone = 'default'
  export let compact = false

  const dispatch = createEventDispatcher()

  let searchOpen = false
  let searchQuery = ''
  let copied = false
  let saving = false
  let copyTimer = null

  $: rawText = content === null || content === undefined ? '' : String(content)
  $: privacyActive = Boolean(privacyMask && $privacyConfig?.enabled)
  $: displayText = privacyActive ? maskPathsInText(rawText, $privacyConfig) : rawText
  $: hasContent = displayText.length > 0
  $: allLines = hasContent ? displayText.split(/\r?\n/) : []
  $: normalizedQuery = searchable ? searchQuery.trim().toLowerCase() : ''
  $: isFiltering = normalizedQuery.length > 0
  $: filteredRows = buildFilteredRows(allLines, normalizedQuery, lineNumbers)
  $: useLineGrid = lineNumbers || isFiltering
  $: showHeader = Boolean(
    title ||
      language ||
      (Array.isArray(tabs) && tabs.length > 0) ||
      $$slots.actions ||
      searchable ||
      filename ||
      hasContent
  )

  function buildFilteredRows(lines, query, showNums) {
    if (!query && !showNums) return []
    const out = []
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]
      if (!query || line.toLowerCase().includes(query)) {
        out.push({ num: i + 1, text: line })
      }
    }
    return out
  }

  function selectTab(id) {
    if (activeTab === id) return
    activeTab = id
    dispatch('tabchange', { id })
  }

  function toggleWrap() {
    wrap = !wrap
  }

  function toggleSearch() {
    searchOpen = !searchOpen
    if (!searchOpen) {
      searchQuery = ''
    }
  }

  function clearSearch() {
    searchQuery = ''
  }

  async function handleCopy() {
    if (!hasContent) return
    const ok = await copyTextWithFeedback(rawText, { maskPrivacy: privacyMask })
    if (ok) {
      copied = true
      if (copyTimer) clearTimeout(copyTimer)
      copyTimer = setTimeout(() => {
        copied = false
      }, 1400)
    }
  }

  async function handleSave() {
    if (!filename || !hasContent || saving) return
    saving = true
    try {
      await saveTextArtifact({
        filename,
        content: rawText,
        maskPrivacy: privacyMask,
      })
    } finally {
      saving = false
    }
  }
</script>

<div class="code-viewer tone-{tone}" class:compact>
  {#if showHeader}
    <div class="viewer-header">
      <div class="header-left">
        {#if title}
          <span class="viewer-title">{title}</span>
        {/if}

        {#if language}
          <span class="lang-tag mono">{language}</span>
        {/if}

        {#if Array.isArray(tabs) && tabs.length > 0}
          <div class="viewer-tabs" role="tablist">
            {#each tabs as tab (tab.id)}
              <button
                type="button"
                role="tab"
                class="viewer-tab"
                class:active={activeTab === tab.id}
                aria-selected={activeTab === tab.id}
                on:click={() => selectTab(tab.id)}
              >
                <span>{tab.label}</span>
                {#if tab.count !== undefined && tab.count !== null}
                  <span class="tab-count tabular-nums">{tab.count}</span>
                {/if}
              </button>
            {/each}
          </div>
        {/if}

        {#if privacyActive}
          <span class="privacy-pill" title={$t('ui.privacyMasked')}>
            <Icon name="eye-off" size={11} />
          </span>
        {/if}
      </div>

      <div class="header-right">
        <slot name="actions" />

        {#if hasContent && !compact}
          <span class="line-meta tabular-nums">
            {#if isFiltering}
              {$t('ui.matches', { matched: filteredRows.length, total: allLines.length })}
            {:else}
              {$t('ui.lines', { count: allLines.length })}
            {/if}
          </span>
        {/if}

        {#if searchable}
          <button
            type="button"
            class="hdr-btn"
            class:active={searchOpen || isFiltering}
            title={$t('ui.search')}
            aria-label={$t('ui.search')}
            on:click={toggleSearch}
          >
            <Icon name="search" size={12} />
          </button>
        {/if}

        <button
          type="button"
          class="hdr-btn"
          class:active={wrap}
          title={wrap ? $t('ui.unwrap') : $t('ui.wrap')}
          aria-label={wrap ? $t('ui.unwrap') : $t('ui.wrap')}
          on:click={toggleWrap}
        >
          <Icon name="rows" size={12} />
        </button>

        <button
          type="button"
          class="hdr-btn"
          class:active={copied}
          disabled={!hasContent}
          title={copied ? $t('ui.copied') : $t('ui.copy')}
          aria-label={$t('ui.copy')}
          on:click={handleCopy}
        >
          <Icon name={copied ? 'check' : 'copy'} size={12} />
        </button>

        {#if filename}
          <button
            type="button"
            class="hdr-btn"
            disabled={!hasContent || saving}
            title={$t('ui.save')}
            aria-label={$t('ui.save')}
            on:click={handleSave}
          >
            <Icon name="download" size={12} />
          </button>
        {/if}
      </div>
    </div>
  {/if}

  {#if searchable && (searchOpen || isFiltering)}
    <div class="search-strip">
      <Icon name="search" size={12} />
      <input
        type="text"
        class="search-field"
        bind:value={searchQuery}
        placeholder={$t('ui.searchLines')}
        aria-label={$t('ui.searchLines')}
        spellcheck="false"
        autocomplete="off"
      />
      {#if isFiltering}
        <span class="match-chip tabular-nums">{filteredRows.length}/{allLines.length}</span>
        <button
          type="button"
          class="hdr-btn"
          title={$t('ui.clear')}
          aria-label={$t('ui.clear')}
          on:click={clearSearch}
        >
          <Icon name="x" size={11} />
        </button>
      {/if}
    </div>
  {/if}

  <div class="viewer-body" style={maxHeight ? `max-height: ${maxHeight};` : ''}>
    {#if !hasContent}
      <div class="empty-msg">{emptyText || $t('ui.noContent')}</div>
    {:else if useLineGrid}
      {#if filteredRows.length === 0}
        <div class="empty-msg">{$t('ui.noMatches')}</div>
      {:else}
        <div class="line-grid mono" class:wrap>
          {#each filteredRows as row (row.num)}
            <div class="line-row">
              <span class="line-num tabular-nums">{row.num}</span>
              <span class="line-text">{row.text || ' '}</span>
            </div>
          {/each}
        </div>
      {/if}
    {:else}
      <pre class="code-pre mono" class:wrap>{displayText}</pre>
    {/if}
  </div>
</div>

<style>
  .code-viewer {
    display: flex;
    flex-direction: column;
    min-width: 0;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    overflow: hidden;
  }

  .code-viewer.tone-terminal {
    background: var(--terminal-bg);
    border-color: var(--border-default);
  }

  .code-viewer.tone-error {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .viewer-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 30px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
  }

  .compact .viewer-header {
    min-height: 26px;
    padding: 2px 6px;
  }

  .header-left,
  .header-right {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .header-left {
    flex: 1 1 auto;
    overflow-x: auto;
  }

  .header-right {
    flex-shrink: 0;
  }

  .viewer-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .lang-tag {
    font-size: 10px;
    font-weight: 600;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    text-transform: uppercase;
    white-space: nowrap;
  }

  .viewer-tabs {
    display: inline-flex;
    align-items: center;
    gap: 2px;
  }

  .viewer-tab {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .viewer-tab:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .viewer-tab.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .tab-count {
    font-size: 10px;
    opacity: 0.78;
  }

  .privacy-pill {
    display: inline-flex;
    align-items: center;
    color: var(--status-warning);
    flex-shrink: 0;
  }

  .line-meta {
    font-size: 10px;
    color: var(--text-faint);
    white-space: nowrap;
  }

  .hdr-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .hdr-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .hdr-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .hdr-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .search-strip {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .search-field {
    flex: 1 1 auto;
    min-width: 0;
    height: 22px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .search-field::placeholder {
    color: var(--text-faint);
  }

  .match-chip {
    font-size: 10px;
    color: var(--accent);
    white-space: nowrap;
  }

  .viewer-body {
    overflow: auto;
    min-height: 36px;
  }

  .empty-msg {
    padding: 12px 10px;
    font-size: var(--text-xs);
    color: var(--text-faint);
    text-align: center;
  }

  .code-pre {
    margin: 0;
    padding: 10px 12px;
    font-size: var(--text-xs);
    line-height: 1.5;
    color: var(--text-primary);
    white-space: pre;
    tab-size: 2;
  }

  .compact .code-pre {
    padding: 7px 9px;
    font-size: 11px;
  }

  .tone-terminal .code-pre,
  .tone-terminal .line-text {
    color: var(--terminal-fg);
  }

  .tone-error .code-pre,
  .tone-error .line-text {
    color: var(--status-danger);
  }

  .code-pre.wrap {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
  }

  .line-grid {
    padding: 6px 0;
    font-size: var(--text-xs);
    line-height: 1.5;
  }

  .line-row {
    display: flex;
    align-items: flex-start;
    padding: 0 10px 0 0;
  }

  .line-row:hover {
    background: var(--bg-subtle);
  }

  .line-num {
    width: 42px;
    padding: 0 8px 0 6px;
    text-align: right;
    color: var(--text-faint);
    user-select: none;
    flex-shrink: 0;
  }

  .line-text {
    flex: 1 1 auto;
    min-width: 0;
    color: var(--text-primary);
    white-space: pre;
    tab-size: 2;
  }

  .line-grid.wrap .line-text {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
</style>
