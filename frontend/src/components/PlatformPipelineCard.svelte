<script>
  import { createEventDispatcher } from 'svelte'
  import '../lib/locales/platform.js'
  import { t, locale } from '../lib/i18n.js'
  import { navigate } from '../lib/navigation.js'
  import { openAICopilot } from '../lib/aiAgentState.js'
  import { activeWorkspace } from '../lib/workspaceState.js'
  import { activeRECase } from '../lib/notebookState.js'
  import {
    TARGET_PLATFORMS,
    activeTargetPlatform,
    setActiveTargetPlatform,
    syncPlatformForWorkspace,
    getPlatformWorkflow,
    buildStageCopilotPrompt,
    buildPlatformCopilotHint,
    pendingPlatformCopilotPrompt,
  } from '../lib/platformWorkflow.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Badge from './Badge.svelte'

  export let workspaceId = ''
  export let caseId = ''
  export let activeStageId = ''
  export let completedStages = []
  export let compact = false
  export let onNavigate = null
  export let onAskCipher = null

  const dispatch = createEventDispatcher()

  let lastSyncedWorkspaceId = null

  $: effectiveWorkspaceId = String(workspaceId || $activeWorkspace?.id || '').trim()
  $: effectiveCaseId = String(caseId || $activeWorkspace?.case_id || $activeRECase?.id || '').trim()

  $: if (effectiveWorkspaceId !== lastSyncedWorkspaceId) {
    lastSyncedWorkspaceId = effectiveWorkspaceId
    syncPlatformForWorkspace(effectiveWorkspaceId)
  }

  $: workflow = getPlatformWorkflow($activeTargetPlatform)
  $: completedSet = new Set(
    Array.isArray(completedStages)
      ? completedStages.map((s) => String(s || '').trim().toLowerCase())
      : []
  )
  $: normalizedActiveStage = String(activeStageId || '').trim().toLowerCase()

  function handleSelectPlatform(platformId) {
    const nextId = setActiveTargetPlatform(platformId, effectiveWorkspaceId)
    dispatch('platformChange', {
      platformId: nextId,
      workflow: getPlatformWorkflow(nextId),
      workspaceId: effectiveWorkspaceId,
    })
  }

  function handleEnterStage(stage) {
    if (!stage) return
    dispatch('navigateStage', {
      stage,
      platform: workflow,
      navTarget: stage.navTarget,
    })
    if (typeof onNavigate === 'function') {
      onNavigate(stage, workflow)
      return
    }
    navigate(stage.navTarget)
  }

  function handleAskCipher(stage) {
    if (!stage) return
    const prompt = buildStageCopilotPrompt(workflow.id, stage.stageId, $locale)
    const hint = buildPlatformCopilotHint(workflow.id, {
      stageId: stage.stageId,
      locale: $locale,
    })
    const payload = {
      platformId: workflow.id,
      platform: workflow,
      stageId: stage.stageId,
      stage,
      module: stage.navTarget,
      caseId: effectiveCaseId,
      prompt,
      hint,
      ts: Date.now(),
    }

    pendingPlatformCopilotPrompt.set({
      platformId: payload.platformId,
      stageId: payload.stageId,
      module: payload.module,
      caseId: payload.caseId,
      prompt: payload.prompt,
      hint: payload.hint,
      ts: payload.ts,
    })

    dispatch('askCipher', payload)

    if (typeof onAskCipher === 'function') {
      onAskCipher(payload)
      return
    }

    openAICopilot({
      caseId: effectiveCaseId,
      module: stage.navTarget,
    })
  }
</script>

<section
  class="cap-card platform-pipeline-card"
  class:is-compact={compact}
  aria-label={$t('platform.header.title')}
>
  <!-- Top Selector Bar -->
  <div class="platform-top-bar">
    <div class="platform-top-left">
      <div class="platform-heading">
        <span class="platform-heading-icon" aria-hidden="true">
          <Icon name="layers" size={14} />
        </span>
        <span class="platform-eyebrow">{$t('platform.header.eyebrow')}</span>
      </div>

      <div
        class="terminal-pills"
        role="tablist"
        aria-label={$t('platform.header.selectorLabel')}
      >
        {#each TARGET_PLATFORMS as plat (plat.id)}
          {@const selected = plat.id === workflow.id}
          <button
            type="button"
            role="tab"
            aria-selected={selected}
            class="terminal-pill"
            class:active={selected}
            title={$t(plat.taglineKey)}
            on:click={() => handleSelectPlatform(plat.id)}
          >
            <Icon name={plat.icon} size={13} />
            <span>{$t(plat.labelKey)}</span>
          </button>
        {/each}
      </div>
    </div>

    <div class="platform-meta-badges">
      <Badge
        variant={workflow.requiresADB ? 'accent' : 'info'}
        size="xs"
        dot={true}
      >
        {workflow.requiresADB
          ? $t('platform.header.adbBadge')
          : $t('platform.header.noAdbBadge')}
      </Badge>
      <Badge variant="neutral" size="xs" mono={true}>
        {$t('platform.header.metaTls', { profile: workflow.defaultTLSProfile })}
      </Badge>
      <Badge variant="neutral" size="xs" mono={true}>
        {$t('platform.header.metaSigner', { engine: $t(workflow.signerEngineLabelKey) })}
      </Badge>
    </div>
  </div>

  <!-- Concise Platform Hint Line -->
  <div class="platform-hint-bar" role="status">
    <span class="hint-icon" aria-hidden="true">
      <Icon name="info" size={13} />
    </span>
    <p class="hint-text">{$t(workflow.hintKey)}</p>
  </div>

  <!-- Interactive 5-Stage Horizontal Flow Stepper -->
  <div class="stage-stepper" role="list" aria-label={$t(workflow.taglineKey)}>
    {#each workflow.stages as stage, idx (stage.stageId)}
      {@const isDone = completedSet.has(stage.stageId)}
      {@const isActive = normalizedActiveStage === stage.stageId}
      <article
        class="stage-card"
        class:is-done={isDone}
        class:is-active={isActive}
        role="listitem"
      >
        <div class="stage-card-head">
          <div class="stage-id-group">
            <span class="stage-order mono tabular-nums">{stage.orderLabel}</span>
            <span class="stage-icon-box" aria-hidden="true">
              <Icon name={isDone ? 'check' : stage.icon} size={13} />
            </span>
          </div>

          <button
            type="button"
            class="cipher-btn"
            title={$t('platform.actions.askCipherTooltip', {
              platform: $t(workflow.labelKey),
              stage: $t(stage.titleKey),
            })}
            aria-label={$t('platform.actions.askCipherTooltip', {
              platform: $t(workflow.labelKey),
              stage: $t(stage.titleKey),
            })}
            on:click={() => handleAskCipher(stage)}
          >
            <Icon name="sparkles" size={12} />
            <span>{$t('platform.actions.askCipher')}</span>
          </button>
        </div>

        <div class="stage-card-body">
          <div class="stage-canonical">{$t(stage.canonicalTitleKey)}</div>
          <h3 class="stage-title">{$t(stage.titleKey)}</h3>
          <p class="stage-summary">{$t(stage.summaryKey)}</p>

          <div class="stage-tools">
            {#each stage.tools as tool (tool)}
              <span class="tool-chip mono">{tool}</span>
            {/each}
          </div>
        </div>

        <div class="stage-card-foot">
          <span class="stage-target-tag mono" title={$t('platform.actions.quickJumpTooltip', { target: stage.navTarget })}>
            {stage.navTarget}
          </span>
          <Button
            variant={isActive ? 'primary' : 'secondary'}
            size="xs"
            iconRight="arrow-right"
            on:click={() => handleEnterStage(stage)}
          >
            {$t('platform.actions.enterModule')}
          </Button>
        </div>
      </article>

      {#if idx < workflow.stages.length - 1}
        <div class="stage-connector" aria-hidden="true">
          <Icon name="chevron-right" size={14} />
        </div>
      {/if}
    {/each}
  </div>
</section>

<style>
  .platform-pipeline-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
  }

  .platform-pipeline-card.is-compact {
    padding: 10px 12px;
    gap: 10px;
  }

  /* ==================== Top Terminal Selector Bar ==================== */
  .platform-top-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px 14px;
    flex-wrap: wrap;
  }

  .platform-top-left {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .platform-heading {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .platform-heading-icon {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .platform-eyebrow {
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: 0.01em;
    white-space: nowrap;
  }

  .terminal-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .terminal-pill {
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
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

  .terminal-pill:hover:not(.active) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .terminal-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    box-shadow: var(--shadow-sm);
  }

  .platform-meta-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  /* ==================== Platform Hint Strip ==================== */
  .platform-hint-bar {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
  }

  .hint-icon {
    color: var(--accent);
    margin-top: 1px;
    flex-shrink: 0;
    display: inline-flex;
  }

  .hint-text {
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-secondary);
  }

  /* ==================== 5-Stage Horizontal Flow Stepper ==================== */
  .stage-stepper {
    display: grid;
    grid-template-columns:
      minmax(0, 1fr) 18px
      minmax(0, 1fr) 18px
      minmax(0, 1fr) 18px
      minmax(0, 1fr) 18px
      minmax(0, 1fr);
    align-items: stretch;
    gap: 0;
  }

  .stage-connector {
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-faint);
    user-select: none;
  }

  .stage-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    padding: 11px 12px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    min-width: 0;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast);
  }

  .stage-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .stage-card.is-active {
    border-color: var(--accent-border);
    background: var(--bg-active);
  }

  .stage-card.is-done {
    border-color: var(--status-success-border);
  }

  .stage-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .stage-id-group {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .stage-order {
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--accent);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-xs);
    padding: 1px 5px;
    line-height: 1.3;
  }

  .stage-card.is-done .stage-order {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .stage-icon-box {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .stage-card.is-done .stage-icon-box {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .cipher-btn {
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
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

  .cipher-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .stage-card-body {
    display: flex;
    flex-direction: column;
    gap: 5px;
    flex: 1;
    min-width: 0;
  }

  .stage-canonical {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.02em;
    text-transform: uppercase;
  }

  .stage-title {
    font-size: var(--text-sm);
    font-weight: 700;
    line-height: var(--leading-tight);
    color: var(--text-primary);
  }

  .stage-summary {
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-muted);
  }

  .stage-tools {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 3px;
  }

  .tool-chip {
    font-size: var(--text-2xs);
    line-height: 1.3;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .stage-card-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .stage-target-tag {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* ==================== Responsive Breakpoints ==================== */
  @media (max-width: 1180px) {
    .stage-stepper {
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 10px;
    }

    .stage-connector {
      display: none;
    }
  }

  @media (max-width: 680px) {
    .platform-pipeline-card {
      padding: 12px;
    }

    .stage-stepper {
      grid-template-columns: 1fr;
    }
  }
</style>
