<script>
  import '../lib/locales/marketplace.js'
  import { t } from '../lib/i18n.js'
  import { copyToClipboard } from '../lib/format.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  const DISCORD_URL = 'https://discord.gg/yz6QDy4WCK'

  const PLATFORM_FILTERS = [
    { id: 'all', icon: 'layers' },
    { id: 'android', icon: 'smartphone' },
    { id: 'web', icon: 'globe' },
    { id: 'ios', icon: 'cpu' },
    { id: 'miniapp', icon: 'puzzle' },
    { id: 'desktop', icon: 'terminal' },
  ]

  const DOMAIN_FILTERS = ['all', 'media', 'commerce', 'social', 'mobility', 'ticketing', 'protocol']

  const DELIVERABLE_KEYS = [
    { id: 'captureChain', icon: 'activity' },
    { id: 'localScript', icon: 'file-code' },
    { id: 'gatewayVerified', icon: 'globe' },
    { id: 'auditReport', icon: 'shield-check' },
  ]

  const SHOWCASE_CASES = [
    {
      id: 'CASE-MKT-01',
      key: 'shortVideo',
      platform: 'android',
      domain: 'media',
      difficulty: 'S+',
      expert: 'Expert #0x4A',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'android ollvm unidbg cronet tls protobuf short-video',
    },
    {
      id: 'CASE-MKT-02',
      key: 'musicStream',
      platform: 'android',
      domain: 'media',
      difficulty: 'S',
      expert: 'Expert #0x7F',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'android audio music v5 hmac aes-gcm streaming',
    },
    {
      id: 'CASE-MKT-03',
      key: 'ecommerce',
      platform: 'web',
      domain: 'commerce',
      difficulty: 'S+',
      expert: 'Expert #0x2C',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'web js-vmp ast deobfuscation ecommerce fingerprint token',
    },
    {
      id: 'CASE-MKT-04',
      key: 'socialCommunity',
      platform: 'ios',
      domain: 'social',
      difficulty: 'S',
      expert: 'Expert #0x91',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'ios arm64 mach-o objc swift protobuf social pinning',
    },
    {
      id: 'CASE-MKT-05',
      key: 'localMobility',
      platform: 'android',
      domain: 'mobility',
      difficulty: 'S',
      expert: 'Expert #0xB3',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'android cronet tls protobuf native so whitebox jni geo mobility',
    },
    {
      id: 'CASE-MKT-06',
      key: 'crossBorderLive',
      platform: 'ios',
      domain: 'media',
      difficulty: 'S+',
      expert: 'Expert #0xD8',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'ios live streaming rtc websocket quic binary protocol token',
    },
    {
      id: 'CASE-MKT-07',
      key: 'ticketingMini',
      platform: 'miniapp',
      domain: 'ticketing',
      difficulty: 'A',
      expert: 'Expert #0x5E',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'miniapp miniprogram wxapkg wxs h5 ticketing risk queue anti-replay',
    },
    {
      id: 'CASE-MKT-08',
      key: 'desktopClient',
      platform: 'desktop',
      domain: 'protocol',
      difficulty: 'S',
      expert: 'Expert #0xE4',
      deliverables: ['captureChain', 'localScript', 'gatewayVerified', 'auditReport'],
      highlightKeys: ['h1', 'h2', 'h3'],
      briefKeys: ['s1', 's2', 's3', 's4'],
      keywords: 'desktop electron asar native pe elf mach-o ipc grpc binary protocol signer',
    },
  ]

  let activePlatform = 'all'
  let activeDomain = 'all'
  let searchQuery = ''
  let expandedCaseIds = {}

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
    copyToClipboard(DISCORD_URL, $t('marketplace.waitlist.copiedInvite'))
  }

  function toggleBrief(caseId) {
    expandedCaseIds = {
      ...expandedCaseIds,
      [caseId]: !expandedCaseIds[caseId],
    }
  }

  function resetFilters() {
    activePlatform = 'all'
    activeDomain = 'all'
    searchQuery = ''
  }

  function normalizeMarketplacePlatform(raw) {
    const clean = String(raw || '').trim().toLowerCase()
    return clean === 'miniprogram' ? 'miniapp' : clean
  }

  function platformIcon(platform) {
    switch (normalizeMarketplacePlatform(platform)) {
      case 'android':
        return 'smartphone'
      case 'web':
        return 'globe'
      case 'ios':
        return 'cpu'
      case 'miniapp':
        return 'puzzle'
      case 'desktop':
        return 'terminal'
      default:
        return 'layers'
    }
  }

  function platformBadgeVariant(platform) {
    switch (normalizeMarketplacePlatform(platform)) {
      case 'android':
        return 'success'
      case 'web':
        return 'info'
      case 'ios':
        return 'purple'
      case 'miniapp':
        return 'accent'
      case 'desktop':
        return 'warning'
      default:
        return 'neutral'
    }
  }

  function difficultyBadgeVariant(difficulty) {
    if (difficulty === 'S+') return 'danger'
    if (difficulty === 'S') return 'warning'
    return 'info'
  }

  $: platformCounts = PLATFORM_FILTERS.reduce((acc, p) => {
    acc[p.id] =
      p.id === 'all'
        ? SHOWCASE_CASES.length
        : SHOWCASE_CASES.filter((item) => item.platform === p.id).length
    return acc
  }, {})

  $: domainCounts = DOMAIN_FILTERS.reduce((acc, domain) => {
    acc[domain] =
      domain === 'all'
        ? SHOWCASE_CASES.length
        : SHOWCASE_CASES.filter((item) => item.domain === domain).length
    return acc
  }, {})

  $: normalizedQuery = String(searchQuery || '').trim().toLowerCase()
  $: filteredCases = SHOWCASE_CASES.filter((item) => {
    if (activePlatform !== 'all' && item.platform !== activePlatform) return false
    if (activeDomain !== 'all' && item.domain !== activeDomain) return false
    if (!normalizedQuery) return true

    const title = $t(`marketplace.cases.${item.key}.title`)
    const summary = $t(`marketplace.cases.${item.key}.summary`)
    const tier = $t(`marketplace.cases.${item.key}.tier`)
    const platformLabel = $t(`marketplace.filters.platforms.${item.platform}`)
    const domainLabel = $t(`marketplace.filters.domains.${item.domain}`)
    const highlights = item.highlightKeys
      .map((hk) => $t(`marketplace.cases.${item.key}.highlights.${hk}`))
      .join(' ')

    const haystack = [
      item.id,
      item.expert,
      item.difficulty,
      item.keywords,
      title,
      summary,
      tier,
      platformLabel,
      domainLabel,
      highlights,
    ]
      .join(' ')
      .toLowerCase()

    return haystack.includes(normalizedQuery)
  })
</script>

<div class="mkt-shell">
  <div class="mkt-container">
    <!-- Top Hero Header -->
    <header class="mkt-header cap-card">
      <div class="mkt-header-main">
        <div class="mkt-badges">
          <Badge variant="warning" size="sm" dot>
            {$t('marketplace.badge.preview')}
          </Badge>
          <Badge variant="success" size="sm">
            <Icon name="shield-check" size={11} />
            <span>{$t('marketplace.badge.anonymized')}</span>
          </Badge>
        </div>

        <h1 class="mkt-title">{$t('marketplace.header.title')}</h1>
        <p class="mkt-subtitle">{$t('marketplace.header.subtitle')}</p>

        <div class="mkt-stats">
          <span class="mkt-stat-chip">
            <Icon name="layers" size={12} />
            <span>{$t('marketplace.header.statsCases', { count: SHOWCASE_CASES.length })}</span>
          </span>
          <span class="mkt-stat-chip">
            <Icon name="smartphone" size={12} />
            <span>{$t('marketplace.header.statsPlatforms')}</span>
          </span>
          <span class="mkt-stat-chip">
            <Icon name="lock" size={12} />
            <span>{$t('marketplace.header.statsCompliance')}</span>
          </span>
        </div>
      </div>

      <div class="mkt-header-actions">
        <Button
          variant="secondary"
          size="md"
          icon="lock"
          disabled={true}
          aria-disabled="true"
          title={$t('marketplace.header.publishCtaTooltip')}
        >
          {$t('marketplace.header.publishCta')}
        </Button>
      </div>
    </header>

    <!-- Discord Community Waitlist Banner -->
    <section class="mkt-waitlist" aria-label={$t('marketplace.waitlist.badge')}>
      <div class="waitlist-icon">
        <Icon name="sparkles" size={18} />
      </div>
      <div class="waitlist-copy">
        <div class="waitlist-top">
          <Badge variant="accent" size="xs">{$t('marketplace.waitlist.badge')}</Badge>
          <span class="waitlist-url mono">{DISCORD_URL}</span>
        </div>
        <div class="waitlist-title">{$t('marketplace.waitlist.title')}</div>
        <p class="waitlist-desc">{$t('marketplace.waitlist.desc')}</p>
      </div>
      <div class="waitlist-actions">
        <Button
          variant="primary"
          size="sm"
          icon="external-link"
          on:click={handleJoinDiscord}
        >
          {$t('marketplace.waitlist.discordCta')}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          icon="copy"
          on:click={handleCopyDiscord}
        >
          {$t('marketplace.waitlist.copyInvite')}
        </Button>
      </div>
    </section>

    <!-- Filters & Search Bar -->
    <section class="mkt-controls cap-card" aria-label={$t('marketplace.filters.platformLabel')}>
      <div class="controls-row">
        <div class="filter-group">
          <span class="filter-label">
            <Icon name="filter" size={12} />
            <span>{$t('marketplace.filters.platformLabel')}</span>
          </span>
          <div class="pill-list" role="group" aria-label={$t('marketplace.filters.platformLabel')}>
            {#each PLATFORM_FILTERS as plat}
              <button
                type="button"
                class="filter-pill"
                class:active={activePlatform === plat.id}
                aria-pressed={activePlatform === plat.id}
                on:click={() => (activePlatform = plat.id)}
              >
                <Icon name={plat.icon} size={12} />
                <span>{$t(`marketplace.filters.platforms.${plat.id}`)}</span>
                <span class="pill-count tabular-nums">{platformCounts[plat.id]}</span>
              </button>
            {/each}
          </div>
        </div>

        <div class="search-box">
          <span class="search-icon" aria-hidden="true">
            <Icon name="search" size={13} />
          </span>
          <input
            type="text"
            class="cap-input search-input"
            bind:value={searchQuery}
            placeholder={$t('marketplace.filters.searchHint')}
            aria-label={$t('marketplace.filters.searchHint')}
          />
          {#if searchQuery}
            <button
              type="button"
              class="search-clear"
              title={$t('marketplace.filters.clearSearch')}
              aria-label={$t('marketplace.filters.clearSearch')}
              on:click={() => (searchQuery = '')}
            >
              <Icon name="x" size={12} />
            </button>
          {/if}
        </div>
      </div>

      <div class="controls-row controls-row-secondary">
        <div class="filter-group">
          <span class="filter-label">
            <Icon name="target" size={12} />
            <span>{$t('marketplace.filters.domainLabel')}</span>
          </span>
          <div class="pill-list" role="group" aria-label={$t('marketplace.filters.domainLabel')}>
            {#each DOMAIN_FILTERS as domain}
              <button
                type="button"
                class="filter-pill subtle"
                class:active={activeDomain === domain}
                aria-pressed={activeDomain === domain}
                on:click={() => (activeDomain = domain)}
              >
                <span>{$t(`marketplace.filters.domains.${domain}`)}</span>
                <span class="pill-count tabular-nums">{domainCounts[domain]}</span>
              </button>
            {/each}
          </div>
        </div>

        <div class="results-meta">
          <span class="results-count tabular-nums">
            {$t('marketplace.filters.showingCount', {
              shown: filteredCases.length,
              total: SHOWCASE_CASES.length,
            })}
          </span>
          {#if activePlatform !== 'all' || activeDomain !== 'all' || searchQuery}
            <Button variant="ghost" size="xs" icon="refresh" on:click={resetFilters}>
              {$t('marketplace.filters.resetAll')}
            </Button>
          {/if}
        </div>
      </div>
    </section>

    <!-- Anonymized Showcase Case Cards -->
    {#if filteredCases.length === 0}
      <div class="mkt-empty cap-card">
        <EmptyState
          icon="search"
          title={$t('marketplace.empty.title')}
          description={$t('marketplace.empty.desc')}
          compact
        >
          <Button variant="secondary" size="sm" icon="refresh" on:click={resetFilters}>
            {$t('marketplace.filters.resetAll')}
          </Button>
        </EmptyState>
      </div>
    {:else}
      <div class="case-grid">
        {#each filteredCases as item (item.id)}
          <article class="case-card cap-card">
            <!-- Card Top Status Strip -->
            <div class="case-card-top">
              <div class="case-badges-left">
                <Badge variant={platformBadgeVariant(item.platform)} size="sm">
                  <Icon name={platformIcon(item.platform)} size={11} />
                  <span>{$t(`marketplace.filters.platforms.${item.platform}`)}</span>
                </Badge>
                <Badge variant={difficultyBadgeVariant(item.difficulty)} size="sm" mono>
                  {$t('marketplace.card.difficultyPrefix')} {item.difficulty}
                </Badge>
                <Badge variant="neutral" size="sm">
                  {$t(`marketplace.filters.domains.${item.domain}`)}
                </Badge>
              </div>
              <div class="case-badges-right">
                <Badge variant="warning" size="xs" dot>
                  {$t('marketplace.badge.comingSoon')}
                </Badge>
                <span class="case-id mono">{item.id}</span>
              </div>
            </div>

            <!-- Anonymized Target Title & Summary -->
            <div class="case-heading">
              <h2 class="case-title">{$t(`marketplace.cases.${item.key}.title`)}</h2>
              <p class="case-summary">{$t(`marketplace.cases.${item.key}.summary`)}</p>
            </div>

            <!-- Technical Challenge Highlights -->
            <div class="case-block">
              <div class="block-label">
                <Icon name="zap" size={11} />
                <span>{$t('marketplace.card.highlightsLabel')}</span>
              </div>
              <div class="highlight-tags">
                {#each item.highlightKeys as hk}
                  <span class="highlight-chip">
                    {$t(`marketplace.cases.${item.key}.highlights.${hk}`)}
                  </span>
                {/each}
              </div>
            </div>

            <!-- Verified Deliverables -->
            <div class="case-block">
              <div class="block-label">
                <Icon name="check-circle" size={11} />
                <span>{$t('marketplace.card.deliverablesLabel')}</span>
              </div>
              <div class="deliverable-grid">
                {#each DELIVERABLE_KEYS as d}
                  {#if item.deliverables.includes(d.id)}
                    <span class="deliverable-badge">
                      <Icon name="check" size={11} />
                      <span>{$t(`marketplace.card.deliverables.${d.id}`)}</span>
                    </span>
                  {/if}
                {/each}
              </div>
            </div>

            <!-- Collapsible Anonymized Workflow Preview -->
            {#if expandedCaseIds[item.id]}
              <div class="brief-panel">
                <div class="brief-title">
                  <Icon name="git-branch" size={12} />
                  <span>{$t('marketplace.card.briefTitle')}</span>
                </div>
                <ol class="brief-steps">
                  {#each item.briefKeys as sk}
                    <li>{$t(`marketplace.cases.${item.key}.brief.${sk}`)}</li>
                  {/each}
                </ol>
              </div>
            {/if}

            <!-- Expert Meta Row -->
            <div class="expert-meta">
              <div class="meta-cell">
                <span class="meta-k">{$t('marketplace.card.expertLabel')}</span>
                <span class="meta-v mono">
                  <Icon name="shield" size={11} />
                  <span>{item.expert}</span>
                </span>
              </div>
              <div class="meta-cell">
                <span class="meta-k">{$t('marketplace.card.slaLabel')}</span>
                <span class="meta-v tabular-nums">
                  <Icon name="clock" size={11} />
                  <span>{$t(`marketplace.cases.${item.key}.sla`)}</span>
                </span>
              </div>
              <div class="meta-cell meta-cell-wide">
                <span class="meta-k">{$t('marketplace.card.tierLabel')}</span>
                <span class="meta-v tier-text">{$t(`marketplace.cases.${item.key}.tier`)}</span>
              </div>
            </div>

            <!-- Card Footer Actions -->
            <div class="case-footer">
              <button
                type="button"
                class="brief-toggle-btn"
                aria-expanded={Boolean(expandedCaseIds[item.id])}
                on:click={() => toggleBrief(item.id)}
              >
                <Icon name={expandedCaseIds[item.id] ? 'chevron-up' : 'chevron-down'} size={13} />
                <span>
                  {expandedCaseIds[item.id]
                    ? $t('marketplace.card.hideBrief')
                    : $t('marketplace.card.toggleBrief')}
                </span>
              </button>

              <button
                type="button"
                class="disabled-book-btn"
                disabled
                aria-disabled="true"
                title={$t('marketplace.card.bookCtaTooltip')}
              >
                <Icon name="lock" size={12} />
                <span>{$t('marketplace.card.bookCta')}</span>
              </button>
            </div>
          </article>
        {/each}
      </div>
    {/if}

    <!-- Compliance & Anonymization Footer -->
    <footer class="mkt-footer">
      <Icon name="info" size={14} />
      <div class="footer-copy">
        <span class="footer-title">{$t('marketplace.footer.noticeTitle')}:</span>
        <span class="footer-body">{$t('marketplace.footer.noticeBody')}</span>
      </div>
    </footer>
  </div>
</div>

<style>
  .mkt-shell {
    height: 100%;
    overflow-y: auto;
    background: var(--bg-app);
    padding: var(--space-5);
  }

  .mkt-container {
    max-width: 1260px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding-bottom: var(--space-6);
  }

  /* Header */
  .mkt-header {
    padding: var(--space-5);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-5);
    flex-wrap: wrap;
    background: linear-gradient(
      135deg,
      var(--bg-surface) 0%,
      color-mix(in srgb, var(--accent) 6%, var(--bg-surface)) 100%
    );
  }

  .mkt-header-main {
    flex: 1;
    min-width: 280px;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .mkt-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .mkt-title {
    font-size: var(--text-xl);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    letter-spacing: -0.01em;
  }

  .mkt-subtitle {
    font-size: var(--text-base);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    max-width: 760px;
  }

  .mkt-stats {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin-top: var(--space-1);
  }

  .mkt-stat-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .mkt-header-actions {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex-shrink: 0;
  }

  /* Community Waitlist Banner */
  .mkt-waitlist {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
    flex-wrap: wrap;
    padding: var(--space-4) var(--space-5);
    border-radius: var(--radius-lg);
    background: color-mix(in srgb, var(--accent) 9%, var(--bg-surface));
    border: 1px solid var(--accent-border);
  }

  .waitlist-icon {
    width: 38px;
    height: 38px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .waitlist-copy {
    flex: 1;
    min-width: 240px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .waitlist-top {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .waitlist-url {
    font-size: var(--text-xs);
    color: var(--accent);
  }

  .waitlist-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .waitlist-desc {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .waitlist-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    flex-shrink: 0;
  }

  /* Controls & Filters */
  .mkt-controls {
    padding: var(--space-3) var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .controls-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .controls-row-secondary {
    padding-top: var(--space-3);
    border-top: 1px solid var(--border-subtle);
  }

  .filter-group {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .filter-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-right: var(--space-1);
  }

  .pill-list {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .filter-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .filter-pill.subtle {
    background: var(--bg-subtle);
    border-color: var(--border-subtle);
  }

  .filter-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .filter-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .pill-count {
    font-size: var(--text-2xs);
    padding: 1px 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .filter-pill.active .pill-count {
    background: color-mix(in srgb, var(--accent) 18%, transparent);
    color: var(--accent);
  }

  .search-box {
    position: relative;
    display: flex;
    align-items: center;
    min-width: 260px;
    flex: 0 1 340px;
  }

  .search-icon {
    position: absolute;
    left: 10px;
    color: var(--text-muted);
    pointer-events: none;
    display: inline-flex;
    align-items: center;
  }

  .search-input {
    width: 100%;
    padding-left: 30px;
    padding-right: 28px;
  }

  .search-clear {
    position: absolute;
    right: 6px;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .results-meta {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .results-count {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Case Cards Grid */
  .case-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(380px, 1fr));
    gap: var(--space-4);
  }

  .case-card {
    padding: var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    transition:
      border-color var(--transition-fast),
      transform var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .case-card:hover {
    border-color: var(--border-strong);
    box-shadow: var(--shadow-sm);
  }

  .case-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .case-badges-left,
  .case-badges-right {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .case-id {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .case-heading {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .case-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .case-summary {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .case-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .block-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .highlight-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .highlight-chip {
    display: inline-flex;
    align-items: center;
    padding: 3px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
    font-family: var(--font-mono);
  }

  .deliverable-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .deliverable-badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  /* Collapsible Anonymized Workflow Preview */
  .brief-panel {
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px dashed var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .brief-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--accent);
  }

  .brief-steps {
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  /* Expert Meta Row */
  .expert-meta {
    margin-top: auto;
    padding: var(--space-2) var(--space-3);
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-2) var(--space-3);
  }

  .meta-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .meta-cell-wide {
    grid-column: 1 / -1;
    padding-top: var(--space-1);
    border-top: 1px solid var(--border-subtle);
  }

  .meta-k {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .meta-v {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .tier-text {
    color: var(--text-secondary);
    font-weight: 500;
  }

  /* Card Footer */
  .case-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    padding-top: var(--space-2);
    border-top: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .brief-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 30px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .brief-toggle-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .disabled-book-btn {
    flex: 1;
    min-width: 190px;
    height: 30px;
    padding: 0 12px;
    border-radius: var(--radius-sm);
    border: 1px dashed var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    opacity: 0.62;
    cursor: not-allowed;
    user-select: none;
  }

  .mkt-empty {
    padding: var(--space-4);
  }

  /* Footer Compliance Note */
  .mkt-footer {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-3) var(--space-4);
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
  }

  .footer-copy {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }

  .footer-title {
    font-weight: 600;
    color: var(--text-secondary);
  }

  .footer-body {
    color: var(--text-muted);
  }

  @media (max-width: 760px) {
    .mkt-shell {
      padding: var(--space-3);
    }

    .case-grid {
      grid-template-columns: 1fr;
    }

    .search-box {
      flex: 1 1 100%;
      min-width: 0;
    }
  }
</style>
