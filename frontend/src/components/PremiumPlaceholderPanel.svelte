<script>
  import '../lib/locales/premium.js'
  import { t } from '../lib/i18n.js'
  import { copyToClipboard } from '../lib/format.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  /** @type {'pro-deobf' | 'pro-cluster'} */
  export let moduleId = 'pro-deobf'

  const DISCORD_URL = 'https://discord.gg/yz6QDy4WCK'

  const MODULE_CONFIGS = {
    'pro-deobf': {
      heroIcon: 'cpu',
      accentVariant: 'purple',
      capabilities: [
        { id: 'c1', icon: 'git-branch', variant: 'purple' },
        { id: 'c2', icon: 'layers', variant: 'accent' },
        { id: 'c3', icon: 'shield', variant: 'warning' },
        { id: 'c4', icon: 'file-code', variant: 'success' },
      ],
      pipeline: [
        { id: 's1', icon: 'box' },
        { id: 's2', icon: 'cpu' },
        { id: 's3', icon: 'key' },
        { id: 's4', icon: 'zap' },
      ],
    },
    'pro-cluster': {
      heroIcon: 'globe',
      accentVariant: 'accent',
      capabilities: [
        { id: 'c1', icon: 'lock', variant: 'accent' },
        { id: 'c2', icon: 'zap', variant: 'purple' },
        { id: 'c3', icon: 'smartphone', variant: 'info' },
        { id: 'c4', icon: 'activity', variant: 'success' },
      ],
      pipeline: [
        { id: 's1', icon: 'lock' },
        { id: 's2', icon: 'usb' },
        { id: 's3', icon: 'layers' },
        { id: 's4', icon: 'radar' },
      ],
    },
  }

  const ROADMAP_PHASES = [
    { id: 'p1', icon: 'sparkles', variant: 'accent' },
    { id: 'p2', icon: 'shield-check', variant: 'purple' },
    { id: 'p3', icon: 'check-circle', variant: 'neutral' },
  ]

  function openExternalUrl(url) {
    if (!url) return
    try {
      if (typeof window !== 'undefined' && window?.runtime?.BrowserOpenURL) {
        window.runtime.BrowserOpenURL(url)
        return
      }
    } catch (_) {}
    if (typeof window !== 'undefined') {
      window.open(url, '_blank', 'noopener,noreferrer')
    }
  }

  function handleJoinDiscord() {
    openExternalUrl(DISCORD_URL)
  }

  function handleCopyDiscord() {
    copyToClipboard(DISCORD_URL, $t('premium.actions.copiedDiscord'))
  }

  $: activeId = moduleId === 'pro-cluster' ? 'pro-cluster' : 'pro-deobf'
  $: config = MODULE_CONFIGS[activeId]
</script>

<div class="pro-shell">
  <div class="pro-container">
    <!-- Hero Architecture Preview Card -->
    <section class="pro-hero cap-card" class:is-cluster={activeId === 'pro-cluster'}>
      <div class="hero-top">
        <div class="hero-icon-box">
          <Icon name={config.heroIcon} size={22} />
        </div>
        <div class="hero-badges">
          <Badge variant="purple" size="sm" dot>
            {$t('premium.badge.proComingSoon')}
          </Badge>
          <Badge variant="neutral" size="sm">
            <Icon name="eye" size={11} />
            <span>{$t('premium.badge.architecturePreview')}</span>
          </Badge>
        </div>
      </div>

      <div class="hero-body">
        <div class="hero-eyebrow mono">{$t(`premium.modules.${activeId}.eyebrow`)}</div>
        <h1 class="hero-title">{$t(`premium.modules.${activeId}.title`)}</h1>
        <p class="hero-subtitle">{$t(`premium.modules.${activeId}.subtitle`)}</p>
      </div>

      <!-- Compact Architectural Spec Strip -->
      <div class="hero-metrics">
        <div class="metric-item">
          <span class="metric-label">{$t(`premium.modules.${activeId}.metrics.m1Label`)}</span>
          <span class="metric-value mono">{$t(`premium.modules.${activeId}.metrics.m1Value`)}</span>
        </div>
        <div class="metric-item">
          <span class="metric-label">{$t(`premium.modules.${activeId}.metrics.m2Label`)}</span>
          <span class="metric-value">{$t(`premium.modules.${activeId}.metrics.m2Value`)}</span>
        </div>
        <div class="metric-item">
          <span class="metric-label">{$t(`premium.modules.${activeId}.metrics.m3Label`)}</span>
          <span class="metric-value status-value">
            <Icon name="clock" size={12} />
            <span>{$t(`premium.modules.${activeId}.metrics.m3Value`)}</span>
          </span>
        </div>
      </div>

      <!-- Primary Action Row: Disabled Unlock Pro + Active Discord CTA -->
      <div class="hero-actions">
        <button
          type="button"
          class="pro-unlock-disabled"
          disabled
          aria-disabled="true"
          title={$t('premium.actions.unlockTooltip')}
        >
          <Icon name="lock" size={14} />
          <span>{$t('premium.actions.unlockCta')}</span>
        </button>

        <Button
          variant="primary"
          size="md"
          icon="external-link"
          on:click={handleJoinDiscord}
        >
          {$t('premium.actions.discordCta')}
        </Button>

        <Button
          variant="secondary"
          size="md"
          icon="copy"
          on:click={handleCopyDiscord}
        >
          {$t('premium.actions.copyDiscord')}
        </Button>
      </div>
    </section>

    <!-- Architectural Pipeline Preview -->
    <section class="pro-section cap-card">
      <div class="section-head">
        <div class="section-title-wrap">
          <Icon name="git-branch" size={14} />
          <h2 class="section-title">{$t('premium.sections.pipelineTitle')}</h2>
        </div>
        <Badge variant="neutral" size="xs">{$t('premium.badge.planned')}</Badge>
      </div>

      <div class="pipeline-track">
        {#each config.pipeline as step, idx}
          <div class="pipeline-node">
            <div class="node-icon">
              <Icon name={step.icon} size={15} />
            </div>
            <div class="node-copy">
              <span class="node-label mono">
                {$t(`premium.modules.${activeId}.pipeline.${step.id}Label`)}
              </span>
              <span class="node-title">
                {$t(`premium.modules.${activeId}.pipeline.${step.id}Title`)}
              </span>
            </div>
          </div>
          {#if idx < config.pipeline.length - 1}
            <div class="pipeline-arrow" aria-hidden="true">
              <Icon name="arrow-right" size={14} />
            </div>
          {/if}
        {/each}
      </div>
    </section>

    <!-- 4 Architectural Capability Cards -->
    <section class="capabilities-wrap">
      <div class="capabilities-head">
        <h2 class="section-title">{$t('premium.sections.capabilitiesTitle')}</h2>
        <span class="section-sub">{$t('premium.sections.capabilitiesSubtitle')}</span>
      </div>

      <div class="capability-grid">
        {#each config.capabilities as cap}
          <article class="cap-preview-card cap-card">
            <div class="cap-card-head">
              <div class="cap-card-icon">
                <Icon name={cap.icon} size={16} />
              </div>
              <div class="cap-card-tags">
                <Badge variant={cap.variant} size="xs">
                  {$t(`premium.modules.${activeId}.capabilities.${cap.id}Tag`)}
                </Badge>
                <Badge variant="neutral" size="xs">
                  {$t('premium.badge.planned')}
                </Badge>
              </div>
            </div>
            <h3 class="cap-card-title">
              {$t(`premium.modules.${activeId}.capabilities.${cap.id}Title`)}
            </h3>
            <p class="cap-card-desc">
              {$t(`premium.modules.${activeId}.capabilities.${cap.id}Desc`)}
            </p>
          </article>
        {/each}
      </div>
    </section>

    <!-- Release Roadmap & Community Callout -->
    <section class="bottom-grid">
      <div class="roadmap-card cap-card">
        <div class="section-head">
          <div class="section-title-wrap">
            <Icon name="clock" size={14} />
            <h2 class="section-title">{$t('premium.sections.roadmapTitle')}</h2>
          </div>
        </div>
        <div class="roadmap-list">
          {#each ROADMAP_PHASES as phase}
            <div class="roadmap-row">
              <div class="roadmap-icon">
                <Icon name={phase.icon} size={13} />
              </div>
              <div class="roadmap-copy">
                <div class="roadmap-top">
                  <Badge variant={phase.variant} size="xs">
                    {$t(`premium.roadmap.${phase.id}Tag`)}
                  </Badge>
                  <span class="roadmap-title">{$t(`premium.roadmap.${phase.id}Title`)}</span>
                </div>
                <p class="roadmap-desc">{$t(`premium.roadmap.${phase.id}Desc`)}</p>
              </div>
            </div>
          {/each}
        </div>
      </div>

      <div class="community-card">
        <div class="community-badge-row">
          <Badge variant="accent" size="xs">{$t('premium.badge.noBilling')}</Badge>
          <span class="community-url mono">{DISCORD_URL}</span>
        </div>
        <h2 class="community-title">{$t('premium.sections.communityTitle')}</h2>
        <p class="community-desc">{$t('premium.sections.communityDesc')}</p>
        <div class="community-actions">
          <Button
            variant="primary"
            size="sm"
            icon="external-link"
            on:click={handleJoinDiscord}
          >
            {$t('premium.actions.discordCta')}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            icon="copy"
            on:click={handleCopyDiscord}
          >
            {$t('premium.actions.copyDiscord')}
          </Button>
        </div>
      </div>
    </section>
  </div>
</div>

<style>
  .pro-shell {
    height: 100%;
    overflow-y: auto;
    background: var(--bg-app);
    padding: var(--space-5);
  }

  .pro-container {
    max-width: 1180px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding-bottom: var(--space-6);
  }

  /* Hero */
  .pro-hero {
    padding: var(--space-6);
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    background: linear-gradient(
      135deg,
      var(--bg-surface) 0%,
      color-mix(in srgb, var(--status-purple) 10%, var(--bg-surface)) 60%,
      color-mix(in srgb, var(--accent) 8%, var(--bg-surface)) 100%
    );
    border-color: var(--status-purple-border);
  }

  .pro-hero.is-cluster {
    background: linear-gradient(
      135deg,
      var(--bg-surface) 0%,
      color-mix(in srgb, var(--accent) 10%, var(--bg-surface)) 60%,
      color-mix(in srgb, var(--status-purple) 8%, var(--bg-surface)) 100%
    );
    border-color: var(--accent-border);
  }

  .hero-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .hero-icon-box {
    width: 44px;
    height: 44px;
    border-radius: var(--radius-lg);
    background: var(--status-purple-bg);
    border: 1px solid var(--status-purple-border);
    color: var(--status-purple);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .pro-hero.is-cluster .hero-icon-box {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .hero-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .hero-body {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .hero-eyebrow {
    font-size: var(--text-xs);
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--status-purple);
  }

  .pro-hero.is-cluster .hero-eyebrow {
    color: var(--accent);
  }

  .hero-title {
    font-size: var(--text-xl);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    letter-spacing: -0.01em;
  }

  .hero-subtitle {
    font-size: var(--text-base);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    max-width: 780px;
  }

  .hero-metrics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: var(--space-3);
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .metric-item {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .metric-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .metric-value {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .status-value {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--status-warning);
  }

  .hero-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .pro-unlock-disabled {
    height: 34px;
    padding: 0 14px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-strong);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: var(--text-base);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    opacity: 0.6;
    cursor: not-allowed;
    user-select: none;
  }

  /* Pipeline Preview */
  .pro-section {
    padding: var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .section-title-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary);
  }

  .section-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .section-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .pipeline-track {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .pipeline-node {
    flex: 1 1 180px;
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .node-icon {
    width: 30px;
    height: 30px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .node-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .node-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .node-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pipeline-arrow {
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  /* Capability Grid */
  .capabilities-wrap {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .capabilities-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
    padding: 0 2px;
  }

  .capability-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-4);
  }

  .cap-preview-card {
    padding: var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    transition: border-color var(--transition-fast);
  }

  .cap-preview-card:hover {
    border-color: var(--border-strong);
  }

  .cap-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    margin-bottom: 2px;
  }

  .cap-card-icon {
    width: 32px;
    height: 32px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .cap-card-tags {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .cap-card-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .cap-card-desc {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
  }

  /* Bottom Grid: Roadmap & Discord Community */
  .bottom-grid {
    display: grid;
    grid-template-columns: 1.35fr 1fr;
    gap: var(--space-4);
  }

  .roadmap-card {
    padding: var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .roadmap-list {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .roadmap-row {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
  }

  .roadmap-icon {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 2px;
  }

  .roadmap-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .roadmap-top {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .roadmap-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .roadmap-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .community-card {
    padding: var(--space-5);
    border-radius: var(--radius-lg);
    background: color-mix(in srgb, var(--accent) 8%, var(--bg-surface));
    border: 1px solid var(--accent-border);
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: var(--space-3);
  }

  .community-badge-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .community-url {
    font-size: var(--text-xs);
    color: var(--accent);
  }

  .community-title {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
  }

  .community-desc {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
  }

  .community-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin-top: 2px;
  }

  @media (max-width: 860px) {
    .pro-shell {
      padding: var(--space-3);
    }

    .pro-hero {
      padding: var(--space-4);
    }

    .hero-metrics,
    .capability-grid,
    .bottom-grid {
      grid-template-columns: 1fr;
    }

    .pipeline-arrow {
      display: none;
    }
  }
</style>
