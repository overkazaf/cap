<script>
  import { createEventDispatcher } from 'svelte'
  import '../lib/locales/pipeline.js'
  import { t } from '../lib/i18n.js'
  import { navigate } from '../lib/navigation.js'
  import { activeRECase, openNoteDrawer, RE_MODULES } from '../lib/notebookState.js'
  import Icon from './Icon.svelte'

  export let stageNumber = '01'
  export let stageTitle = ''
  /** @type {Array<{ id: string, label: string, icon?: string, badge?: number|string|boolean }>} */
  export let tabs = []
  export let activeTab = ''
  export let nextStageId = ''
  export let nextStageLabel = ''
  export let onSelectTab = null
  export let onNextStage = null

  const dispatch = createEventDispatcher()

  function resolveNoteModule(tabId) {
    const clean = String(tabId || '').trim()
    if (RE_MODULES.includes(clean)) return clean
    return 'general'
  }

  function handleSelectTab(tabId) {
    if (!tabId) return
    if (typeof onSelectTab === 'function') {
      onSelectTab(tabId)
    }
    dispatch('selectTab', { tabId })
  }

  function handleNextStage() {
    if (typeof onNextStage === 'function') {
      onNextStage(nextStageId)
      return
    }
    dispatch('nextStage', { nextStageId })
    if (nextStageId) {
      navigate(nextStageId)
    }
  }

  function handleOpenPipelineHub() {
    navigate('pipeline')
  }

  function handleQuickNote() {
    openNoteDrawer({
      tab: 'note',
      module: resolveNoteModule(activeTab),
    })
  }
</script>

<div class="stage-shell">
  <header class="stage-bar">
    <div class="stage-bar-left">
      <div class="stage-pill" title={`${$t('pipeline.shell.stagePrefix')} ${stageNumber}${stageTitle ? ` · ${stageTitle}` : ''}`}>
        <span class="stage-num mono tabular-nums">{stageNumber}</span>
        {#if stageTitle}
          <span class="stage-title">{stageTitle}</span>
        {/if}
      </div>

      {#if tabs && tabs.length > 0}
        <span class="bar-divider" aria-hidden="true"></span>
        <div class="subtab-strip" role="tablist">
          {#each tabs as tab (tab.id)}
            {@const isSelected = activeTab === tab.id}
            <button
              type="button"
              role="tab"
              aria-selected={isSelected}
              class="subtab-pill"
              class:active={isSelected}
              on:click={() => handleSelectTab(tab.id)}
            >
              {#if tab.icon}
                <Icon name={tab.icon} size={13} />
              {/if}
              <span class="subtab-label">{tab.label}</span>
              {#if tab.badge === true}
                <span class="subtab-dot" aria-hidden="true"></span>
              {:else if tab.badge !== undefined && tab.badge !== null && tab.badge !== '' && tab.badge !== false && tab.badge !== 0}
                <span class="subtab-count mono tabular-nums">{tab.badge}</span>
              {/if}
            </button>
          {/each}
        </div>
      {/if}
    </div>

    <div class="stage-bar-right">
      <button
        type="button"
        class="case-chip"
        class:has-case={Boolean($activeRECase?.name)}
        title={$t('pipeline.shell.caseChipTooltip')}
        on:click={handleOpenPipelineHub}
      >
        <Icon name="box" size={13} />
        <span class="case-name truncate">
          {$activeRECase?.name || $t('pipeline.shell.noActiveCase')}
        </span>
        {#if $activeRECase?.target_apk}
          <span class="apk-pill mono">{$t('pipeline.shell.apkBadge')}</span>
        {/if}
      </button>

      <button
        type="button"
        class="action-pill note-btn"
        title={$t('pipeline.shell.quickNoteTooltip')}
        on:click={handleQuickNote}
      >
        <Icon name="pin" size={13} />
        <span>{$t('pipeline.shell.quickNoteBtn')}</span>
      </button>

      {#if nextStageId || nextStageLabel || onNextStage}
        <button
          type="button"
          class="action-pill next-btn"
          on:click={handleNextStage}
        >
          <span>{nextStageLabel || $t('pipeline.shell.nextStageFallback')}</span>
          <Icon name="arrow-right" size={13} />
        </button>
      {/if}
    </div>
  </header>

  <div class="stage-body">
    <slot />
  </div>
</div>

<style>
  .stage-shell {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    min-height: 0;
    overflow: hidden;
    background: var(--bg-app);
  }

  .stage-bar {
    height: 44px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 0 14px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    user-select: none;
  }

  .stage-bar-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex: 1;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .stage-bar-left::-webkit-scrollbar {
    display: none;
  }

  .stage-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 26px;
    padding: 0 9px 0 6px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    flex-shrink: 0;
  }

  .stage-num {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 18px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--accent);
    color: var(--text-inverse);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.04em;
  }

  .stage-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .bar-divider {
    width: 1px;
    height: 18px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .subtab-strip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .subtab-pill {
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .subtab-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .subtab-pill.active {
    background: var(--bg-active);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .subtab-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    animation: cap-pulse 1.8s ease-in-out infinite;
    flex-shrink: 0;
  }

  .subtab-count {
    min-width: 16px;
    height: 16px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: 10px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .subtab-pill.active .subtab-count {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .stage-bar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .case-chip {
    height: 28px;
    max-width: 210px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .case-chip.has-case {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .case-chip:hover {
    background: var(--bg-hover);
    border-color: var(--accent-border);
    color: var(--text-primary);
  }

  .case-name {
    min-width: 0;
    max-width: 130px;
  }

  .apk-pill {
    height: 16px;
    padding: 0 5px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: 9.5px;
    font-weight: 700;
    display: inline-flex;
    align-items: center;
    letter-spacing: 0.04em;
    flex-shrink: 0;
  }

  .action-pill {
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .note-btn {
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .note-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .next-btn {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .next-btn:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .stage-body {
    flex: 1;
    min-height: 0;
    height: 100%;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .stage-body > :global(*) {
    flex: 1;
    min-height: 0;
  }
</style>
