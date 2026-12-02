<script>
  import { fade, fly } from 'svelte/transition'
  import '../lib/locales/onboarding.js'
  import { t } from '../lib/i18n.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { pipelineSnapshot } from '../lib/pipelineState.js'
  import { aiSwarmSession } from '../lib/aiSwarmState.js'
  import { reHarnessRun } from '../lib/reHarnessState.js'
  import {
    onboardingState,
    tourActive,
    demoLoading,
    buildOnboardingChecklist,
    toggleChecklistOpen,
    dismissChecklist,
    toggleManualChecklistItem,
    startTour,
    openWelcomeModal,
    launchDemoSandbox,
    navigateToChecklistTarget,
  } from '../lib/onboardingState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  export let proxyRunning = false
  export let flowCount = 0

  $: state = $onboardingState
  $: visible = Boolean(state.scenario) && !state.checklistDismissed && !$tourActive
  $: items = buildOnboardingChecklist(state.scenario, {
    activeCase: $activeRECase,
    snapshot: $pipelineSnapshot,
    swarmSession: $aiSwarmSession,
    harnessRun: $reHarnessRun,
    proxyRunning,
    flowCount,
    manualDone: state.manualDone,
  })
  $: doneCount = items.filter((item) => item.done).length
  $: totalCount = items.length
  $: progressPct = totalCount > 0 ? Math.round((doneCount / totalCount) * 100) : 0
  $: allDone = totalCount > 0 && doneCount === totalCount

  function handleReplayTour() {
    startTour(state.scenario)
  }

  async function handleDemoClick() {
    if ($demoLoading) return
    await launchDemoSandbox({ reset: false, startTourNow: true })
  }
</script>

{#if visible}
  <aside
    class="checklist-host"
    aria-label={$t('onboarding.checklist.title')}
    transition:fade={{ duration: 120 }}
  >
    {#if !state.checklistOpen}
      <button
        type="button"
        class="floating-pill"
        class:all-done={allDone}
        title={$t('onboarding.checklist.expandTooltip')}
        on:click={toggleChecklistOpen}
      >
        <span class="pill-icon">
          <Icon name={allDone ? 'check-circle' : 'sparkles'} size={14} />
        </span>
        <span class="pill-text tabular-nums">
          {$t('onboarding.checklist.pillLabel', { done: doneCount, total: totalCount })}
        </span>
        <span class="pill-bar" aria-hidden="true">
          <span class="pill-bar-fill" style="width:{progressPct}%"></span>
        </span>
        <Icon name="chevron-up" size={13} />
      </button>
    {:else}
      <div class="checklist-card" transition:fly={{ y: 12, duration: 150 }}>
        <header class="card-header">
          <div class="header-top">
            <div class="title-group">
              <span class="title-icon">
                <Icon name="target" size={14} />
              </span>
              <span class="card-title">{$t('onboarding.checklist.title')}</span>
            </div>

            <div class="header-controls">
              <button
                type="button"
                class="icon-btn"
                title={$t('onboarding.checklist.minimizeTooltip')}
                aria-label={$t('onboarding.checklist.minimizeTooltip')}
                on:click={toggleChecklistOpen}
              >
                <Icon name="chevron-down" size={14} />
              </button>
              <button
                type="button"
                class="icon-btn"
                title={$t('onboarding.checklist.dismissTooltip')}
                aria-label={$t('onboarding.checklist.dismissTooltip')}
                on:click={dismissChecklist}
              >
                <Icon name="x" size={14} />
              </button>
            </div>
          </div>

          <div class="progress-meta">
            <Badge
              variant={state.scenario === 'ai-swarm'
                ? 'accent'
                : state.scenario === 'demo'
                  ? 'success'
                  : state.scenario === 'live-device'
                    ? 'purple'
                    : 'info'}
              size="xs"
            >
              {$t(`onboarding.scenarios.${state.scenario}.shortLabel`)}
            </Badge>
            <span class="progress-label tabular-nums">
              {allDone
                ? $t('onboarding.checklist.allDoneBadge')
                : $t('onboarding.checklist.progressText', { done: doneCount, total: totalCount })}
            </span>
          </div>

          <div class="progress-track" aria-hidden="true">
            <div class="progress-fill" class:complete={allDone} style="width:{progressPct}%"></div>
          </div>
        </header>

        <div class="steps-list">
          {#each items as item (item.id)}
            <div class="step-row" class:done={item.done}>
              <button
                type="button"
                class="step-check"
                class:checked={item.done}
                aria-pressed={item.done}
                aria-label={$t('onboarding.checklist.toggleDoneAria', { title: $t(item.titleKey) })}
                on:click={() => toggleManualChecklistItem(item.id, item.autoDetected)}
              >
                <Icon name={item.done ? 'check-circle' : 'circle'} size={15} />
              </button>

              <button
                type="button"
                class="step-jump"
                title={$t('onboarding.checklist.jumpTooltip')}
                on:click={() => navigateToChecklistTarget(item, { activeCase: $activeRECase })}
              >
                <div class="step-head">
                  <span class="step-title">{$t(item.titleKey)}</span>
                  {#if item.done && item.autoDetected}
                    <span class="auto-tag">{$t('onboarding.checklist.autoBadge')}</span>
                  {/if}
                </div>
                <span class="step-desc">{$t(item.descKey)}</span>
              </button>

              <span class="jump-arrow" aria-hidden="true">
                <Icon name="chevron-right" size={13} />
              </span>
            </div>
          {/each}
        </div>

        <footer class="card-footer">
          <Button variant="secondary" size="xs" icon="play" on:click={handleReplayTour}>
            {$t('onboarding.checklist.replayTourBtn')}
          </Button>

          {#if state.scenario !== 'demo'}
            <Button
              variant="subtle"
              size="xs"
              icon="sparkles"
              loading={$demoLoading}
              disabled={$demoLoading}
              on:click={handleDemoClick}
            >
              {$t('onboarding.checklist.demoBtn')}
            </Button>
          {:else}
            <Button variant="subtle" size="xs" icon="sliders" on:click={openWelcomeModal}>
              {$t('onboarding.checklist.switchScenarioBtn')}
            </Button>
          {/if}
        </footer>
      </div>
    {/if}
  </aside>
{/if}

<style>
  .checklist-host {
    position: fixed;
    right: 16px;
    bottom: 36px;
    z-index: var(--z-dropdown);
    pointer-events: none;
  }

  .floating-pill {
    pointer-events: auto;
    height: 34px;
    padding: 0 12px;
    border-radius: var(--radius-full);
    border: 1px solid var(--accent-border);
    background: var(--bg-elevated);
    color: var(--text-primary);
    box-shadow: var(--shadow-md);
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      transform var(--transition-fast);
  }

  .floating-pill:hover {
    background: var(--bg-hover);
    border-color: var(--accent);
    transform: translateY(-1px);
  }

  .floating-pill.all-done {
    border-color: var(--status-success-border);
  }

  .pill-icon {
    display: inline-flex;
    color: var(--accent);
  }

  .floating-pill.all-done .pill-icon {
    color: var(--status-success);
  }

  .pill-text {
    white-space: nowrap;
  }

  .pill-bar {
    width: 34px;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .pill-bar-fill {
    display: block;
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .floating-pill.all-done .pill-bar-fill {
    background: var(--status-success);
  }

  .checklist-card {
    pointer-events: auto;
    width: 316px;
    max-width: calc(100vw - 24px);
    max-height: 460px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .card-header {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 13px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .header-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .title-group {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .title-icon {
    display: inline-flex;
    color: var(--accent);
    flex-shrink: 0;
  }

  .card-title {
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--text-primary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .header-controls {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    flex-shrink: 0;
  }

  .icon-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .progress-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .progress-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .progress-track {
    width: 100%;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: linear-gradient(90deg, var(--accent) 0%, var(--status-info) 100%);
    transition: width var(--transition-base);
  }

  .progress-fill.complete {
    background: var(--status-success);
  }

  .steps-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 7px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .step-row {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 8px;
    border-radius: var(--radius-md);
    border: 1px solid transparent;
    background: transparent;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .step-row:hover {
    background: var(--bg-hover);
    border-color: var(--border-subtle);
  }

  .step-row.done {
    background: var(--bg-surface);
  }

  .step-check {
    width: 22px;
    height: 22px;
    margin-top: 1px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: color var(--transition-fast), background var(--transition-fast);
  }

  .step-check:hover {
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .step-check.checked {
    color: var(--status-success);
  }

  .step-jump {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 0;
    text-align: left;
    display: flex;
    flex-direction: column;
    gap: 2px;
    cursor: pointer;
  }

  .step-head {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .step-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .step-row.done .step-title {
    color: var(--text-secondary);
    text-decoration: line-through;
  }

  .auto-tag {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--status-success);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    border-radius: var(--radius-xs);
    padding: 0 5px;
    line-height: 15px;
    flex-shrink: 0;
  }

  .step-desc {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .jump-arrow {
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    margin-top: 3px;
    flex-shrink: 0;
    opacity: 0.6;
    transition: opacity var(--transition-fast), transform var(--transition-fast), color var(--transition-fast);
  }

  .step-row:hover .jump-arrow {
    opacity: 1;
    color: var(--accent);
    transform: translateX(1px);
  }

  .card-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }
</style>
