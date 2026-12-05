<script>
  import { createEventDispatcher } from 'svelte'
  import '../lib/locales/pipeline.js'
  import '../lib/locales/onboarding.js'
  import '../lib/locales/copilot.js'
  import { t } from '../lib/i18n.js'
  import { navigate } from '../lib/navigation.js'
  import { MOD_LABEL } from '../lib/shortcuts.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { openAICopilot } from '../lib/aiAgentState.js'
  import { copilotRunning, normalizeCopilotModule } from '../lib/copilotState.js'
  import {
    onboardingState,
    STAGE_GUIDES,
    toggleStageGuide,
    startTour,
  } from '../lib/onboardingState.js'
  import Icon from './Icon.svelte'

  export let stageNumber = ''
  export let stageTitle = ''
  /** @type {Array<{ id: string, label: string, icon?: string, badge?: number|string|boolean }>} */
  export let tabs = []
  export let activeTab = ''
  export let nextStageId = ''
  export let nextStageLabel = ''
  export let onSelectTab = null
  export let onNextStage = null

  const dispatch = createEventDispatcher()

  function resolveGuideKey(tabId, fallbackNum) {
    switch (String(tabId || '').trim()) {
      case 'capture':
      case 'recon':
        return '01'
      case 'flows':
      case 'rules':
      case 'plugins':
        return '02'
      case 're-static':
      case 'frida':
      case 'trace':
      case 're-defense':
        return '03'
      case 're-emulate':
      case 're-crypto':
        return '04'
      case 'gateway':
      case 'terminal':
        return '05'
      default:
        return String(fallbackNum || '').trim()
    }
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

  $: guideKey = resolveGuideKey(activeTab, stageNumber)
  $: stageGuide = STAGE_GUIDES[guideKey] || null
  $: guideOpen = Boolean(stageGuide && $onboardingState?.stageGuideOpen?.[guideKey])
</script>

<div class="stage-shell">
  <header class="stage-bar" data-tour="stage-bar">
    <div class="stage-bar-left">
      {#if tabs && tabs.length > 0}
        <div class="subtab-strip" role="tablist" aria-label={stageTitle || undefined}>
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
        class="copilot-ask-pill"
        class:running={$copilotRunning}
        title={$t('copilot.summon.tooltip', {
          module: $t(`copilot.modules.${normalizeCopilotModule(activeTab)}`),
          mod: MOD_LABEL,
        })}
        on:click={() => openAICopilot({ caseId: $activeRECase?.id || '', module: activeTab })}
      >
        <Icon name="sparkles" size={12} />
        <span>{$t('copilot.summon.label')}</span>
        {#if $copilotRunning}
          <span class="copilot-pill-dot" aria-hidden="true"></span>
        {/if}
      </button>

      {#if stageGuide}
        <button
          type="button"
          class="guide-icon-btn"
          class:active={guideOpen}
          aria-expanded={guideOpen}
          aria-label={guideOpen ? $t('onboarding.stageGuides.toggleHide') : $t('onboarding.stageGuides.toggleOpen')}
          title={guideOpen ? $t('onboarding.stageGuides.toggleHide') : $t('onboarding.stageGuides.toggleOpen')}
          on:click={() => toggleStageGuide(guideKey)}
        >
          <Icon name="info" size={13} />
        </button>
      {/if}

      {#if nextStageId || nextStageLabel || onNextStage}
        <button
          type="button"
          class="next-link"
          on:click={handleNextStage}
        >
          <span>{nextStageLabel || $t('pipeline.shell.nextStageFallback')}</span>
          <Icon name="arrow-right" size={12} />
        </button>
      {/if}
    </div>
  </header>

  {#if guideOpen && stageGuide}
    <section class="stage-guide-strip" aria-label={$t('onboarding.stageGuides.toggleOpen')}>
      <div class="guide-strip-head">
        <div class="guide-summary">
          <span class="guide-summary-icon">
            <Icon name={stageGuide.icon || 'info'} size={13} />
          </span>
          <span class="guide-summary-text">{$t(stageGuide.summaryKey)}</span>
        </div>
        <div class="guide-strip-actions">
          <button
            type="button"
            class="guide-tour-btn"
            on:click={() => startTour()}
          >
            <Icon name="sparkles" size={12} />
            <span>{$t('onboarding.stageGuides.launchTourBtn')}</span>
          </button>
          <button
            type="button"
            class="guide-close-btn"
            title={$t('onboarding.stageGuides.toggleHide')}
            aria-label={$t('onboarding.stageGuides.toggleHide')}
            on:click={() => toggleStageGuide(guideKey)}
          >
            <Icon name="x" size={13} />
          </button>
        </div>
      </div>

      <div class="guide-grid">
        <div class="guide-cell">
          <div class="guide-cell-label">
            <Icon name="download" size={12} />
            <span>{$t('onboarding.stageGuides.labelInput')}</span>
          </div>
          <p class="guide-cell-body">{$t(stageGuide.inputKey)}</p>
        </div>

        <div class="guide-cell">
          <div class="guide-cell-label">
            <Icon name="zap" size={12} />
            <span>{$t('onboarding.stageGuides.labelActions')}</span>
          </div>
          <p class="guide-cell-body">{$t(stageGuide.actionsKey)}</p>
        </div>

        <div class="guide-cell">
          <div class="guide-cell-label is-success">
            <Icon name="check-circle" size={12} />
            <span>{$t('onboarding.stageGuides.labelOutput')}</span>
          </div>
          <p class="guide-cell-body">{$t(stageGuide.outputKey)}</p>
        </div>

        <div class="guide-cell is-pitfall">
          <div class="guide-cell-label is-warning">
            <Icon name="alert-triangle" size={12} />
            <span>{$t('onboarding.stageGuides.labelPitfall')}</span>
          </div>
          <p class="guide-cell-body">{$t(stageGuide.pitfallKey)}</p>
        </div>
      </div>
    </section>
  {/if}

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
    height: 36px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 0 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    user-select: none;
  }

  .stage-bar-left {
    display: flex;
    align-items: center;
    min-width: 0;
    flex: 1;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .stage-bar-left::-webkit-scrollbar {
    display: none;
  }

  .subtab-strip {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
  }

  .subtab-pill {
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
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
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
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
    min-width: 15px;
    height: 15px;
    padding: 0 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: 9.5px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .subtab-pill.active .subtab-count {
    background: var(--bg-header);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .stage-bar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .copilot-ask-pill {
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .copilot-ask-pill:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .copilot-ask-pill.running {
    border-color: var(--accent);
  }

  .copilot-pill-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    animation: cap-pulse 1.5s ease-in-out infinite;
    flex-shrink: 0;
  }

  .copilot-ask-pill:hover .copilot-pill-dot {
    background: var(--text-inverse);
  }

  .guide-icon-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .guide-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .guide-icon-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .next-link {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .next-link:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  /* ==================== Stage Quick-Guide Strip ==================== */
  .stage-guide-strip {
    flex-shrink: 0;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-default);
    padding: 10px 14px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .guide-strip-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .guide-summary {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1;
  }

  .guide-summary-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .guide-summary-text {
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .guide-strip-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .guide-tour-btn {
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .guide-tour-btn:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .guide-close-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .guide-close-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .guide-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .guide-cell {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .guide-cell.is-pitfall {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .guide-cell-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--accent);
  }

  .guide-cell-label.is-success {
    color: var(--status-success);
  }

  .guide-cell-label.is-warning {
    color: var(--status-warning);
  }

  .guide-cell-body {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  @media (max-width: 980px) {
    .guide-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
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
