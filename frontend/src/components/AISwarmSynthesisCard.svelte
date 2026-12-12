<script>
  import { t } from '../lib/i18n.js'
  import { privacyConfig, maskLocalPath, maskPathsInText } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'

  export let synthesis = null
  export let session = null
  export let synthesisPhaseItems = []
  export let compact = false
  export let inRail = false
  export let savingNote = false
  export let savedNoteSessionId = ''
  export let onCopyText = () => {}
  export let onSaveToNote = () => {}
  export let onOpenWriteup = () => {}
  export let onOpenCallGraph = null
  export let onOpenInGateway = null
  export let onOpenInRELab = null
  export let isZoomed = false
  export let onToggleZoom = null

  function verdictBadgeVariant(verdict) {
    if (verdict === 'confirmed') return 'success'
    if (verdict === 'conditional') return 'warning'
    return 'neutral'
  }

  function formatVerdictText(verdict, translate) {
    const clean = String(verdict || '').toLowerCase()
    if (!clean) return ''
    const key = `aiSwarm.verdicts.${clean}`
    const translated = translate(key)
    return translated === key ? clean : translated
  }

  $: isNoteSaved = Boolean(savedNoteSessionId && savedNoteSessionId === (session?.id || 'saved'))
  $: useCompactGrid = Boolean(!isZoomed && (compact || inRail))
</script>

<section class="synthesis-card" class:in-rail={inRail} class:is-zoomed={isZoomed}>
  <div class="section-bar">
    <div class="section-bar-left">
      <span class="synth-icon" aria-hidden="true">
        <Icon name="shield-check" size={13} />
      </span>
      <span class="section-title">{$t('aiSwarm.synthesis.title')}</span>
      {#if synthesis?.overall_verdict}
        <span class="tonal-pill v-{verdictBadgeVariant(synthesis.overall_verdict)}">
          {formatVerdictText(synthesis.overall_verdict, $t)}
        </span>
      {/if}
      {#if synthesis}
        <span class="tonal-pill v-{synthesis.deployment_ready ? 'success' : 'neutral'}">
          <span class="pill-dot"></span>
          <span>
            {synthesis.deployment_ready
              ? $t('aiSwarm.synthesis.deploymentReady')
              : $t('aiSwarm.synthesis.deploymentPending')}
          </span>
        </span>
      {/if}
    </div>

    <div class="section-bar-right">
      {#if synthesis?.synthesis_model}
        <span class="synth-model-tag mono">
          {$t('aiSwarm.synthesis.modelTag', { model: synthesis.synthesis_model })}
        </span>
      {/if}
      {#if typeof onToggleZoom === 'function'}
        <button
          type="button"
          class="pane-zoom-btn"
          class:is-zoomed={isZoomed}
          title={isZoomed ? $t('aiSwarm.zoom.restoreTooltip') : $t('aiSwarm.zoom.expandTooltip')}
          aria-label={isZoomed
            ? $t('aiSwarm.zoom.restoreTooltip')
            : $t('aiSwarm.zoom.expandPaneAria', { pane: $t('aiSwarm.zoom.switcher.synthesis') })}
          on:click={onToggleZoom}
        >
          <Icon name={isZoomed ? 'minimize' : 'maximize'} size={11} />
        </button>
      {/if}
    </div>
  </div>

  {#if !synthesis}
    <div class="synthesizing-banner">
      <span class="mini-spinner" aria-hidden="true"></span>
      <span>{$t('aiSwarm.synthesis.synthesizingBanner')}</span>
    </div>
  {:else}
    <div class="synthesis-body">
      {#if synthesis.executive_summary}
        <div class="synth-block">
          <div class="sub-label">{$t('aiSwarm.synthesis.executiveSummary')}</div>
          <p class="exec-summary">{maskPathsInText(synthesis.executive_summary, $privacyConfig)}</p>
        </div>
      {/if}

      <!-- 4-Phase Status Chips -->
      <div class="synth-block">
        <div class="sub-label">{$t('aiSwarm.synthesis.phaseStatusTitle')}</div>
        <div class="phase-status-grid" class:compact-phases={useCompactGrid}>
          {#each synthesisPhaseItems as item (item.roleMeta.id)}
            <div class="phase-status-chip">
              <div class="phase-chip-top">
                <span class="phase-num mono">{item.roleMeta.phaseLabel}</span>
                <span class="role-icon-inline tone-{item.roleMeta.tone}">
                  <Icon name={item.roleMeta.icon} size={12} />
                </span>
                <span class="phase-chip-name">{item.label}</span>
              </div>
              <span class="phase-chip-val">{item.progressText}</span>
            </div>
          {/each}
        </div>
      </div>

      <!-- Verified Endpoints -->
      {#if synthesis.verified_endpoints.length > 0}
        <div class="synth-block">
          <div class="sub-label">
            <Icon name="link" size={12} />
            <span>
              {$t('aiSwarm.synthesis.verifiedEndpoints', {
                count: synthesis.verified_endpoints.length,
              })}
            </span>
          </div>
          <div class="copy-list">
            {#each synthesis.verified_endpoints as ep, idx (`ep-${idx}`)}
              <div class="copy-row">
                <code class="mono truncate">{ep}</code>
                <div class="row-actions">
                  {#if typeof onOpenInGateway === 'function'}
                    <button
                      type="button"
                      class="row-action-chip"
                      title={$t('aiSwarm.synthesis.openGatewayTitle')}
                      on:click={() => onOpenInGateway(ep)}
                    >
                      <Icon name="globe" size={11} />
                      <span>{$t('aiSwarm.synthesis.openGateway')}</span>
                    </button>
                  {/if}
                  <button
                    type="button"
                    class="row-copy-btn always-soft"
                    title={$t('aiSwarm.blackboard.copyValue')}
                    aria-label={$t('aiSwarm.blackboard.copyValue')}
                    on:click={() => onCopyText(ep, false)}
                  >
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              </div>
            {/each}
          </div>
        </div>
      {/if}

      <!-- Recovered Algorithm -->
      {#if synthesis.recovered_algo}
        <div class="synth-block">
          <div class="field-head">
            <span class="sub-label">
              <Icon name="code" size={12} />
              <span>{$t('aiSwarm.synthesis.recoveredAlgo')}</span>
            </span>
            <div class="row-actions">
              {#if typeof onOpenInRELab === 'function'}
                <button
                  type="button"
                  class="subtle-action-btn accent-link"
                  title={$t('aiSwarm.synthesis.openRELabTitle')}
                  on:click={() => onOpenInRELab(synthesis.recovered_algo)}
                >
                  <Icon name="cpu" size={11} />
                  <span>{$t('aiSwarm.synthesis.openRELab')}</span>
                </button>
              {/if}
              <button
                type="button"
                class="subtle-action-btn"
                on:click={() => onCopyText(synthesis.recovered_algo, false)}
              >
                <Icon name="copy" size={11} />
                <span>{$t('aiSwarm.synthesis.copyAlgo')}</span>
              </button>
            </div>
          </div>
          <pre class="algo-pre mono">{maskPathsInText(synthesis.recovered_algo, $privacyConfig)}</pre>
        </div>
      {/if}

      <!-- Deployment Artifacts & Copyable File Paths -->
      {#if synthesis.deployment_paths.length > 0}
        <div class="synth-block">
          <div class="sub-label">
            <Icon name="box" size={12} />
            <span>{$t('aiSwarm.synthesis.deploymentPaths')}</span>
          </div>
          <div class="copy-list">
            {#each synthesis.deployment_paths as pathItem, idx (`path-${idx}`)}
              <div class="copy-row deploy-row">
                <Icon name="file-code" size={12} />
                <code class="mono truncate">{maskLocalPath(pathItem, $privacyConfig)}</code>
                <button
                  type="button"
                  class="row-copy-btn always-soft"
                  title={$t('aiSwarm.synthesis.copyPath')}
                  aria-label={$t('aiSwarm.synthesis.copyPath')}
                  on:click={() => onCopyText(pathItem, true)}
                >
                  <Icon name="copy" size={11} />
                </button>
              </div>
            {/each}
          </div>
        </div>
      {/if}

      <!-- Remaining Gaps & Recommended Next -->
      {#if synthesis.remaining_gaps.length > 0 || synthesis.recommended_next.length > 0}
        <div class="gaps-next-grid" class:single-col={useCompactGrid}>
          {#if synthesis.remaining_gaps.length > 0}
            <div class="synth-subcard warn-card">
              <div class="sub-label">
                <Icon name="alert-triangle" size={12} />
                <span>{$t('aiSwarm.synthesis.remainingGaps')}</span>
              </div>
              <ul class="findings-list">
                {#each synthesis.remaining_gaps as gap, idx (`gap-${idx}`)}
                  <li>{gap}</li>
                {/each}
              </ul>
            </div>
          {/if}
          {#if synthesis.recommended_next.length > 0}
            <div class="synth-subcard">
              <div class="sub-label">
                <Icon name="arrow-right" size={12} />
                <span>{$t('aiSwarm.synthesis.recommendedNext')}</span>
              </div>
              <ul class="findings-list">
                {#each synthesis.recommended_next as rec, idx (`rec-${idx}`)}
                  <li>{rec}</li>
                {/each}
              </ul>
            </div>
          {/if}
        </div>
      {/if}

      <!-- Synthesis Actions Footer -->
      <div class="synthesis-actions">
        {#if typeof onOpenCallGraph === 'function'}
          <Button
            variant="secondary"
            size="xs"
            icon="git-branch"
            title={$t('aiSwarm.warroom.openCallGraphTitle')}
            on:click={onOpenCallGraph}
          >
            {$t('aiSwarm.warroom.openCallGraph')}
          </Button>
        {/if}

        <Button
          variant="secondary"
          size="xs"
          icon={isNoteSaved ? 'check' : 'pin'}
          loading={savingNote}
          on:click={onSaveToNote}
        >
          {#if savingNote}
            {$t('aiSwarm.synthesis.savingNote')}
          {:else if isNoteSaved}
            {$t('aiSwarm.synthesis.noteSaved')}
          {:else}
            {$t('aiSwarm.synthesis.saveToNote')}
          {/if}
        </Button>

        <Button
          variant="primary"
          size="xs"
          icon="file-text"
          on:click={onOpenWriteup}
        >
          {$t('aiSwarm.synthesis.openWriteup')}
        </Button>
      </div>
    </div>
  {/if}
</section>

<style>
  .synthesis-card {
    position: relative;
    isolation: isolate;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    flex-shrink: 0;
  }

  .section-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: 8px 12px;
    min-height: 36px;
    flex-shrink: 0;
  }

  .section-bar-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex-wrap: wrap;
    color: var(--text-muted);
  }

  .section-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .synth-icon {
    display: inline-flex;
    align-items: center;
    color: var(--status-success);
  }

  .synth-model-tag {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .section-bar-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .pane-zoom-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    padding: 0;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .pane-zoom-btn:hover {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    border-color: color-mix(in srgb, var(--accent) 26%, transparent);
    color: var(--accent);
  }

  .pane-zoom-btn.is-zoomed {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border-color: color-mix(in srgb, var(--accent) 32%, transparent);
    color: var(--accent);
  }

  .synthesis-card.is-zoomed .synthesis-body {
    gap: 16px;
    padding: 16px 18px;
  }

  .synthesis-card.is-zoomed .exec-summary {
    font-size: 13px;
    line-height: 1.7;
  }

  .synthesis-card.is-zoomed .algo-pre {
    max-height: 460px;
    font-size: 12px;
  }

  .tonal-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: none;
    font-size: 10.5px;
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .tonal-pill.v-neutral {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-secondary);
  }

  .tonal-pill.v-success {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
  }

  .tonal-pill.v-warning {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
  }

  .pill-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    flex-shrink: 0;
  }

  .mini-spinner {
    width: 10px;
    height: 10px;
    border: 1.5px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    flex-shrink: 0;
    animation: cap-spin 0.7s linear infinite;
  }

  .synthesizing-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
    font-size: 12px;
    color: var(--accent);
  }

  .synthesis-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .synth-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .field-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
  }

  .sub-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .subtle-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .subtle-action-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 9%, transparent);
    color: var(--text-primary);
  }

  .exec-summary {
    font-size: 12.5px;
    color: var(--text-primary);
    line-height: 1.65;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .phase-status-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px;
  }

  .phase-status-grid.compact-phases {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  @media (max-width: 720px) {
    .phase-status-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .phase-status-chip {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 7px 9px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    min-width: 0;
  }

  .phase-chip-top {
    display: flex;
    align-items: center;
    gap: 5px;
    color: var(--text-secondary);
  }

  .phase-num {
    font-size: 10px;
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.03em;
  }

  .role-icon-inline {
    display: inline-flex;
    align-items: center;
  }

  .role-icon-inline.tone-info {
    color: var(--status-info);
  }

  .role-icon-inline.tone-warning {
    color: var(--status-warning);
  }

  .role-icon-inline.tone-purple {
    color: var(--status-purple);
  }

  .role-icon-inline.tone-success {
    color: var(--status-success);
  }

  .phase-chip-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .phase-chip-val {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.35;
    word-break: break-word;
  }

  .copy-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .copy-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3.5%, transparent);
    font-size: 11.5px;
    color: var(--text-secondary);
    min-width: 0;
  }

  .copy-row code {
    flex: 1;
    min-width: 0;
  }

  .deploy-row {
    color: var(--status-success);
    background: color-mix(in srgb, var(--status-success) 8%, transparent);
  }

  .row-actions {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .row-action-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid color-mix(in srgb, var(--accent) 30%, transparent);
    background: color-mix(in srgb, var(--accent) 10%, transparent);
    color: var(--accent);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .row-action-chip:hover {
    background: color-mix(in srgb, var(--accent) 18%, transparent);
    border-color: color-mix(in srgb, var(--accent) 48%, transparent);
  }

  .subtle-action-btn.accent-link {
    color: var(--accent);
  }

  .row-copy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    opacity: 0.7;
    cursor: pointer;
    flex-shrink: 0;
    transition: opacity var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .row-copy-btn:hover {
    opacity: 1;
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .algo-pre {
    padding: 9px 10px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
  }

  .gaps-next-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .gaps-next-grid.single-col {
    grid-template-columns: 1fr;
  }

  .synth-subcard {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    min-width: 0;
  }

  .synth-subcard.warn-card {
    background: color-mix(in srgb, var(--status-warning) 8%, transparent);
  }

  .findings-list {
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.55;
    word-break: break-word;
  }

  .synthesis-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    flex-wrap: wrap;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }
</style>
