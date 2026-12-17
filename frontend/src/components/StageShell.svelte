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
  import SegmentedTabs from './ui/SegmentedTabs.svelte'
  import CollapsibleDrawer from './ui/CollapsibleDrawer.svelte'

  export let stageNumber = ''
  export let stageTitle = ''
  /** @type {Array<{ id: string, label: string, icon?: string, badge?: number|string|boolean }>} */
  export let tabs = []
  export let activeTab = ''
  export let depthHint = ''
  export let copilotModule = ''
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
      case 'intercept':
      case 'rules':
      case 'plugins':
        return '02'
      case 're-static':
      case 'frida':
      case 'trace':
      case 're-defense':
        return '03'
      case 're-restore':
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

  $: tabItems = (Array.isArray(tabs) ? tabs : []).map((tab) => {
    const hasCount =
      tab.badge !== undefined &&
      tab.badge !== null &&
      tab.badge !== '' &&
      tab.badge !== false &&
      tab.badge !== true &&
      tab.badge !== 0
    return {
      id: tab.id,
      label: tab.label,
      icon: tab.icon || '',
      dot: tab.badge === true,
      dotTone: 'success',
      pulse: tab.badge === true,
      count: hasCount ? tab.badge : undefined,
    }
  })

  $: effectiveCopilotModule = String(copilotModule || activeTab || '').trim()
  $: guideKey = resolveGuideKey(effectiveCopilotModule || activeTab, stageNumber)
  $: stageGuide = STAGE_GUIDES[guideKey] || null
  $: guideOpen = Boolean(stageGuide && $onboardingState?.stageGuideOpen?.[guideKey])
  $: resolvedNextLabel = nextStageLabel || $t('ui.nextStage') || $t('pipeline.shell.nextStageFallback')
</script>

<div class="stage-shell">
  <header class="stage-bar" data-tour="stage-bar">
    <div class="stage-bar-left">
      {#if tabItems.length > 0}
        <SegmentedTabs
          items={tabItems}
          active={activeTab}
          variant="pill"
          size="sm"
          ariaLabel={stageTitle || ''}
          on:change={(e) => handleSelectTab(e.detail.id)}
        />
      {/if}

      {#if depthHint}
        <span class="stage-depth-crumb" title={depthHint}>
          <Icon name="chevron-right" size={11} />
          <span class="stage-depth-label">{depthHint}</span>
        </span>
      {/if}
    </div>

    <div class="stage-bar-right">
      <button
        type="button"
        class="copilot-ghost-btn"
        class:running={$copilotRunning}
        title={$t('copilot.summon.tooltip', {
          module: $t(`copilot.modules.${normalizeCopilotModule(effectiveCopilotModule)}`),
          mod: MOD_LABEL,
        })}
        on:click={() => openAICopilot({ caseId: $activeRECase?.id || '', module: effectiveCopilotModule })}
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
          class="bar-icon-btn"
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
          class="bar-icon-btn next-icon-btn"
          title={resolvedNextLabel}
          aria-label={resolvedNextLabel}
          on:click={handleNextStage}
        >
          <Icon name="arrow-right" size={13} />
        </button>
      {/if}
    </div>
  </header>

  {#if stageGuide}
    <div class="stage-guide-wrap">
      <CollapsibleDrawer
        open={guideOpen}
        title={$t(stageGuide.summaryKey)}
        icon={stageGuide.icon || 'info'}
        compact={true}
        bordered={false}
        on:close={() => toggleStageGuide(guideKey)}
      >
        <svelte:fragment slot="headerActions">
          <button type="button" class="guide-tour-btn" on:click={() => startTour()}>
            <Icon name="sparkles" size={11} />
            <span>{$t('onboarding.stageGuides.launchTourBtn')}</span>
          </button>
        </svelte:fragment>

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
      </CollapsibleDrawer>
    </div>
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
    height: 34px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 0 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    user-select: none;
  }

  .stage-bar-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .stage-bar-left::-webkit-scrollbar {
    display: none;
  }

  .stage-depth-crumb {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
    flex-shrink: 0;
    padding-left: 2px;
  }

  .stage-depth-label {
    color: var(--text-secondary);
  }

  .stage-bar-right {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .copilot-ghost-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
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

  .copilot-ghost-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .copilot-ghost-btn.running {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .copilot-pill-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--accent);
    animation: cap-pulse 1.5s ease-in-out infinite;
    flex-shrink: 0;
  }

  .bar-icon-btn {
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
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .bar-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bar-icon-btn.active,
  .next-icon-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .stage-guide-wrap {
    flex-shrink: 0;
  }

  .stage-guide-wrap :global(.cap-drawer) {
    border-radius: 0;
    border-bottom: 1px solid var(--border-default);
    box-shadow: none;
  }

  .guide-tour-btn {
    height: 22px;
    padding: 0 8px;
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
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .guide-tour-btn:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .guide-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .guide-cell {
    padding: 7px 9px;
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
