<script>
  import { fade, scale } from 'svelte/transition'
  import '../lib/locales/onboarding.js'
  import { t, toggleLocale } from '../lib/i18n.js'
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

  const CARDS = [
    {
      id: 'apk-only',
      icon: 'file-code',
      badgeVariant: 'info',
      accentClass: 'card-apk',
      popular: false,
    },
    {
      id: 'live-device',
      icon: 'smartphone',
      badgeVariant: 'purple',
      accentClass: 'card-live',
      popular: false,
    },
    {
      id: 'demo',
      icon: 'sparkles',
      badgeVariant: 'success',
      accentClass: 'card-demo',
      popular: true,
    },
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

  function onKeydown(e) {
    if (!$welcomeModalOpen) return
    if (e.key === 'Escape' && !$demoLoading) {
      e.preventDefault()
      closeWelcomeModal(true)
    }
  }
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
      </header>

      <div class="scenario-grid">
        {#each CARDS as card (card.id)}
          {@const isSelected = $onboardingState.scenario === card.id}
          {@const isDemoBusy = card.id === 'demo' && $demoLoading}
          <div class="scenario-card {card.accentClass}" class:selected={isSelected}>
            <div class="card-top">
              <div class="card-icon">
                <Icon name={card.icon} size={20} />
              </div>
              <div class="card-badges">
                <Badge variant={card.badgeVariant} size="xs">
                  {$t(`onboarding.scenarios.${card.id}.badge`)}
                </Badge>
                {#if card.popular}
                  <Badge variant="accent" size="xs">
                    {$t('onboarding.welcome.recommendedTag')}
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
                variant={card.id === 'demo' ? 'primary' : 'secondary'}
                size="md"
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
    background: rgba(8, 12, 22, 0.68);
    backdrop-filter: blur(6px);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-5);
  }

  .welcome-dialog {
    position: relative;
    width: min(920px, calc(100vw - 32px));
    max-height: calc(100vh - 36px);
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
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-4);
    padding: 20px 22px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-header);
  }

  .header-copy {
    display: flex;
    flex-direction: column;
    gap: 5px;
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

  .scenario-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    padding: 18px 22px;
    overflow-y: auto;
  }

  .scenario-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 16px;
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
    border-color: var(--accent-border);
    box-shadow: 0 0 0 1px var(--accent-border);
  }

  .card-demo {
    border-color: var(--accent-border);
    background: linear-gradient(
      180deg,
      var(--accent-soft) 0%,
      var(--bg-surface) 44%
    );
  }

  .card-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }

  .card-icon {
    width: 38px;
    height: 38px;
    border-radius: var(--radius-md);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--accent);
    flex-shrink: 0;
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
    gap: 8px;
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
    gap: 7px;
    margin-top: 4px;
    padding-top: 10px;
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
    width: 17px;
    height: 17px;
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

  .welcome-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    padding: 12px 22px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-header);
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
    border-color: var(--accent-border);
    color: var(--text-primary);
  }

  @media (max-width: 780px) {
    .scenario-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
