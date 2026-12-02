<script>
  import { onDestroy } from 'svelte'
  import { fade, scale } from 'svelte/transition'
  import '../lib/locales/onboarding.js'
  import { t, toggleLocale } from '../lib/i18n.js'
  import { navigate, pipelineHubTab } from '../lib/navigation.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { openAISwarmDrawer } from '../lib/aiAgentState.js'
  import { copyToClipboard } from '../lib/format.js'
  import {
    welcomeModalOpen,
    onboardingState,
    demoLoading,
    closeWelcomeModal,
    selectScenario,
    launchDemoSandbox,
  } from '../lib/onboardingState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  let activeTab = 'scenarios' // 'scenarios' | 'playbook'
  let copiedCli = false
  let copyTimer = null

  const CARDS = [
    {
      id: 'ai-swarm',
      icon: 'zap',
      badgeVariant: 'accent',
      accentClass: 'card-swarm',
      recommended: true,
    },
    {
      id: 'apk-only',
      icon: 'file-code',
      badgeVariant: 'info',
      accentClass: 'card-apk',
      recommended: false,
    },
    {
      id: 'live-device',
      icon: 'smartphone',
      badgeVariant: 'purple',
      accentClass: 'card-live',
      recommended: false,
    },
    {
      id: 'demo',
      icon: 'sparkles',
      badgeVariant: 'success',
      accentClass: 'card-demo',
      recommended: false,
    },
  ]

  const PLAYBOOK_STEPS = [
    { id: 's00', icon: 'usb', tone: 'info' },
    { id: 's01', icon: 'upload', tone: 'accent' },
    { id: 's02', icon: 'zap', tone: 'purple' },
    { id: 's03', icon: 'activity', tone: 'warning' },
    { id: 's04', icon: 'globe', tone: 'success' },
  ]

  async function handleChoose(scenarioId) {
    if ($demoLoading) return
    if (scenarioId === 'demo') {
      await launchDemoSandbox({ reset: false, startTourNow: true })
      return
    }
    selectScenario(scenarioId, { startTourNow: true })
  }

  function handleSkip() {
    if ($demoLoading) return
    closeWelcomeModal(true)
  }

  function handleImportApkNow() {
    if ($demoLoading) return
    selectScenario('ai-swarm', { startTourNow: false })
    pipelineHubTab.set('overview')
    navigate('pipeline', { hubTab: 'overview' })
  }

  function handleOpenSwarmNow() {
    if ($demoLoading) return
    selectScenario('ai-swarm', { startTourNow: false })
    openAISwarmDrawer({ caseId: $activeRECase?.id || '' })
  }

  function handleStartPlaybookTour() {
    if ($demoLoading) return
    selectScenario('ai-swarm', { startTourNow: true })
  }

  async function handleCopyCli() {
    const cmd = $t('onboarding.playbook.cliCommand')
    const ok = await copyToClipboard(cmd, $t('onboarding.playbook.cliCopiedToast'))
    if (ok) {
      copiedCli = true
      if (copyTimer) clearTimeout(copyTimer)
      copyTimer = setTimeout(() => {
        copiedCli = false
        copyTimer = null
      }, 1800)
    }
  }

  function onKeydown(e) {
    if (!$welcomeModalOpen) return
    if (e.key === 'Escape' && !$demoLoading) {
      e.preventDefault()
      closeWelcomeModal(true)
    }
  }

  onDestroy(() => {
    if (copyTimer) {
      clearTimeout(copyTimer)
      copyTimer = null
    }
  })
</script>

<svelte:window on:keydown={onKeydown} />

{#if $welcomeModalOpen}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div
    class="welcome-backdrop"
    transition:fade={{ duration: 140 }}
    on:click|self={handleSkip}
  >
    <div
      class="welcome-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-welcome-title"
      transition:scale={{ start: 0.96, duration: 150 }}
    >
      <div class="aurora-bar" aria-hidden="true"></div>

      <header class="welcome-header">
        <div class="header-top-row">
          <div class="header-copy">
            <div class="eyebrow-row">
              <span class="eyebrow-icon">
                <Icon name="layers" size={13} />
              </span>
              <span class="eyebrow mono">{$t('onboarding.welcome.eyebrow')}</span>
            </div>
            <h2 id="onboarding-welcome-title" class="welcome-title">
              {$t('onboarding.welcome.title')}
            </h2>
            <p class="welcome-subtitle">{$t('onboarding.welcome.subtitle')}</p>
          </div>

          <button
            type="button"
            class="close-btn"
            aria-label={$t('onboarding.welcome.closeAria')}
            disabled={$demoLoading}
            on:click={handleSkip}
          >
            <Icon name="x" size={16} />
          </button>
        </div>

        <div class="header-tabs" role="tablist" aria-label={$t('onboarding.welcome.tabsAria')}>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'scenarios'}
            class="seg-tab"
            class:active={activeTab === 'scenarios'}
            on:click={() => (activeTab = 'scenarios')}
          >
            <Icon name="sparkles" size={13} />
            <span>{$t('onboarding.welcome.tabQuickStart')}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'playbook'}
            class="seg-tab"
            class:active={activeTab === 'playbook'}
            on:click={() => (activeTab = 'playbook')}
          >
            <Icon name="list" size={13} />
            <span>{$t('onboarding.welcome.tabPlaybook')}</span>
          </button>
        </div>
      </header>

      {#if activeTab === 'scenarios'}
        <div class="modal-body scenario-grid" role="tabpanel">
          {#each CARDS as card (card.id)}
            {@const isSelected = $onboardingState.scenario === card.id}
            {@const isDemoBusy = card.id === 'demo' && $demoLoading}
            <div class="scenario-card {card.accentClass}" class:selected={isSelected}>
              <div class="card-top">
                <div class="card-icon">
                  <Icon name={card.icon} size={18} />
                </div>
                <div class="card-badges">
                  <Badge variant={card.badgeVariant} size="xs">
                    {$t(`onboarding.scenarios.${card.id}.badge`)}
                  </Badge>
                  {#if card.recommended}
                    <Badge variant="accent" size="xs">
                      {$t('onboarding.welcome.recommendedBadge')}
                    </Badge>
                  {/if}
                </div>
              </div>

              <div class="card-body">
                <h3 class="card-title">{$t(`onboarding.scenarios.${card.id}.title`)}</h3>
                <p class="card-subtitle">{$t(`onboarding.scenarios.${card.id}.subtitle`)}</p>

                <ul class="step-preview">
                  <li>
                    <span class="step-num mono">1</span>
                    <span>{$t(`onboarding.scenarios.${card.id}.steps.s1`)}</span>
                  </li>
                  <li>
                    <span class="step-num mono">2</span>
                    <span>{$t(`onboarding.scenarios.${card.id}.steps.s2`)}</span>
                  </li>
                  <li>
                    <span class="step-num mono">3</span>
                    <span>{$t(`onboarding.scenarios.${card.id}.steps.s3`)}</span>
                  </li>
                </ul>
              </div>

              <div class="card-footer">
                <Button
                  variant={card.id === 'ai-swarm' ? 'primary' : 'secondary'}
                  size="sm"
                  fullWidth={true}
                  loading={isDemoBusy}
                  disabled={$demoLoading}
                  iconRight="arrow-right"
                  on:click={() => handleChoose(card.id)}
                >
                  {isDemoBusy
                    ? $t('onboarding.scenarios.demo.loadingCta')
                    : $t(`onboarding.scenarios.${card.id}.cta`)}
                </Button>
              </div>
            </div>
          {/each}
        </div>
      {:else}
        <div class="modal-body playbook-panel" role="tabpanel">
          <div class="playbook-intro">
            <h3 class="playbook-title">{$t('onboarding.playbook.introTitle')}</h3>
            <p class="playbook-desc">{$t('onboarding.playbook.introDesc')}</p>
          </div>

          <ol class="playbook-steps">
            {#each PLAYBOOK_STEPS as step (step.id)}
              <li class="playbook-step">
                <div class="pb-step-rail">
                  <span class="pb-step-badge tone-{step.tone}">
                    <Icon name={step.icon} size={14} />
                  </span>
                </div>
                <div class="pb-step-content">
                  <div class="pb-step-head">
                    <span class="pb-step-num mono">
                      {$t(`onboarding.playbook.steps.${step.id}.num`)}
                    </span>
                    <span class="pb-step-title">
                      {$t(`onboarding.playbook.steps.${step.id}.title`)}
                    </span>
                    <span class="pb-step-tag mono">
                      {$t(`onboarding.playbook.steps.${step.id}.tag`)}
                    </span>
                  </div>
                  <p class="pb-step-desc">
                    {$t(`onboarding.playbook.steps.${step.id}.desc`)}
                  </p>
                </div>
              </li>
            {/each}
          </ol>

          <div class="cli-card">
            <div class="cli-head">
              <div class="cli-title-row">
                <Icon name="terminal" size={13} />
                <span class="cli-label">{$t('onboarding.playbook.cliLabel')}</span>
                <Badge variant="accent" size="xs">
                  {$t('onboarding.playbook.cliBadge')}
                </Badge>
              </div>
              <button
                type="button"
                class="cli-copy-btn"
                class:copied={copiedCli}
                on:click={handleCopyCli}
              >
                <Icon name={copiedCli ? 'check' : 'copy'} size={12} />
                <span>
                  {copiedCli
                    ? $t('onboarding.playbook.cliCopiedBtn')
                    : $t('onboarding.playbook.cliCopyBtn')}
                </span>
              </button>
            </div>
            <pre class="cli-code mono"><code>{$t('onboarding.playbook.cliCommand')}</code></pre>
          </div>

          <div class="playbook-actions">
            <Button
              variant="secondary"
              size="sm"
              icon="upload"
              disabled={$demoLoading}
              on:click={handleImportApkNow}
            >
              {$t('onboarding.playbook.ctaImportApk')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon="zap"
              disabled={$demoLoading}
              on:click={handleOpenSwarmNow}
            >
              {$t('onboarding.playbook.ctaOpenSwarm')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              iconRight="arrow-right"
              disabled={$demoLoading}
              on:click={handleStartPlaybookTour}
            >
              {$t('onboarding.playbook.ctaStartTour')}
            </Button>
          </div>
        </div>
      {/if}

      <footer class="welcome-footer">
        <button
          type="button"
          class="skip-link"
          disabled={$demoLoading}
          on:click={handleSkip}
        >
          {$t('onboarding.welcome.skipBtn')}
        </button>

        <div class="lang-box">
          <span class="lang-hint">{$t('onboarding.welcome.langHint')}</span>
          <button type="button" class="lang-switch" on:click={toggleLocale}>
            <Icon name="globe" size={13} />
            <span>{$t('onboarding.welcome.switchLangBtn')}</span>
          </button>
        </div>
      </footer>
    </div>
  </div>
{/if}

<style>
  .welcome-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(8, 12, 22, 0.66);
    backdrop-filter: blur(6px);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
  }

  .welcome-dialog {
    position: relative;
    width: min(880px, calc(100vw - 32px));
    max-height: calc(100vh - 32px);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .aurora-bar {
    height: 3px;
    width: 100%;
    flex-shrink: 0;
    background: linear-gradient(
      90deg,
      var(--accent) 0%,
      var(--status-info) 45%,
      var(--status-success) 100%
    );
  }

  .welcome-header {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 18px 22px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-header);
    flex-shrink: 0;
  }

  .header-top-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-4);
  }

  .header-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .eyebrow-row {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .eyebrow-icon {
    display: inline-flex;
    color: var(--accent);
  }

  .eyebrow {
    font-size: var(--text-2xs);
    font-weight: 700;
    letter-spacing: 0.09em;
    color: var(--accent);
  }

  .welcome-title {
    font-size: var(--text-xl);
    font-weight: 700;
    line-height: var(--leading-tight);
    color: var(--text-primary);
  }

  .welcome-subtitle {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    max-width: 660px;
  }

  .close-btn {
    width: 30px;
    height: 30px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .close-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .close-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  /* Segmented Header Switcher */
  .header-tabs {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    align-self: flex-start;
  }

  .seg-tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 12px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .seg-tab:hover:not(.active) {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .seg-tab.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    box-shadow: var(--shadow-sm);
  }

  /* Body */
  .modal-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  /* 2x2 Scenario Grid */
  .scenario-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    padding: 16px 22px;
  }

  .scenario-card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px 15px;
    border-radius: var(--radius-lg);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      transform var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .scenario-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    transform: translateY(-1px);
    box-shadow: var(--shadow-md);
  }

  .scenario-card.selected {
    border-color: var(--border-strong);
    box-shadow: 0 0 0 1px var(--accent-soft);
  }

  .card-swarm {
    background: linear-gradient(
      180deg,
      color-mix(in srgb, var(--accent) 7%, var(--bg-surface)) 0%,
      var(--bg-surface) 58%
    );
    border-color: color-mix(in srgb, var(--accent) 24%, var(--border-default));
  }

  .card-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }

  .card-icon {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    color: var(--accent);
    flex-shrink: 0;
  }

  .card-swarm .card-icon {
    color: var(--accent);
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .card-apk .card-icon {
    color: var(--status-info);
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
  }

  .card-live .card-icon {
    color: var(--status-purple);
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
  }

  .card-demo .card-icon {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .card-badges {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 4px;
  }

  .card-body {
    display: flex;
    flex-direction: column;
    gap: 6px;
    flex: 1;
  }

  .card-title {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .card-subtitle {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .step-preview {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 5px;
    margin-top: 3px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .step-preview li {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .step-num {
    width: 16px;
    height: 16px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 700;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 1px;
  }

  .card-footer {
    margin-top: auto;
    padding-top: 4px;
  }

  /* 5-Step Zero-to-Deploy Playbook Panel */
  .playbook-panel {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding: 16px 22px 18px;
  }

  .playbook-intro {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .playbook-title {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .playbook-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .playbook-steps {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .playbook-step {
    display: flex;
    align-items: flex-start;
    gap: 11px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .playbook-step:hover {
    border-color: var(--border-default);
    background: var(--bg-hover);
  }

  .pb-step-rail {
    flex-shrink: 0;
    margin-top: 1px;
  }

  .pb-step-badge {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-sm);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid transparent;
  }

  .pb-step-badge.tone-info {
    color: var(--status-info);
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
  }

  .pb-step-badge.tone-accent {
    color: var(--accent);
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .pb-step-badge.tone-purple {
    color: var(--status-purple);
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
  }

  .pb-step-badge.tone-warning {
    color: var(--status-warning);
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .pb-step-badge.tone-success {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .pb-step-content {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .pb-step-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 7px;
  }

  .pb-step-num {
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--text-muted);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 5px;
    line-height: 1.3;
  }

  .pb-step-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .pb-step-tag {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 6px;
    line-height: 1.4;
  }

  .pb-step-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  /* Copyable CLI One-Liner Card */
  .cli-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
  }

  .cli-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .cli-title-row {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .cli-label {
    color: var(--text-primary);
  }

  .cli-copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .cli-copy-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .cli-copy-btn.copied {
    color: var(--status-success);
    border-color: var(--status-success-border);
    background: var(--status-success-bg);
  }

  .cli-code {
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    padding: 2px 0;
  }

  /* Playbook Footer Actions */
  .playbook-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: 8px;
    padding-top: 2px;
  }

  /* Modal Footer */
  .welcome-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    padding: 11px 22px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-header);
    flex-shrink: 0;
  }

  .skip-link {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    cursor: pointer;
    padding: 4px 2px;
    transition: color var(--transition-fast);
  }

  .skip-link:hover:not(:disabled) {
    color: var(--text-primary);
  }

  .skip-link:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .lang-box {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .lang-switch {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .lang-switch:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  @media (max-width: 720px) {
    .scenario-grid {
      grid-template-columns: 1fr;
    }

    .pb-step-tag {
      margin-left: 0;
    }

    .playbook-actions {
      justify-content: stretch;
    }
  }
</style>
