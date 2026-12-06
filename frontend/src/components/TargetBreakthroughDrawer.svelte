<script>
  import { tick } from 'svelte'
  import { fade, fly } from 'svelte/transition'
  import '../lib/locales/breakthrough.js'
  import '../lib/locales/platform.js'
  import { t, translate } from '../lib/i18n.js'
  import {
    BREAKTHROUGH_SCENARIOS,
    breakthroughOpen,
    breakthroughTab,
    breakthroughGoal,
    breakthroughDiscovering,
    breakthroughAnalyzing,
    breakthroughAnalyzingFlowId,
    breakthroughPinning,
    breakthroughDiscovery,
    breakthroughDossier,
    breakthroughError,
    breakthroughLastPin,
    discoverBreakthroughFlows,
    analyzeBreakthroughFlow,
    pinBreakthroughToBlackboard,
    closeBreakthroughDrawer,
    applyDiscoveryToFlowsFilter,
    advanceToDeepTrace,
    advanceToStaticWorkspace,
    advanceToDynamicDebug,
    advanceToSwarmAutomation,
    advanceToGatewayRestore,
    advanceTo3DBlackboard,
  } from '../lib/breakthroughState.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { activeWorkspace } from '../lib/workspaceState.js'
  import { activeTargetPlatform, getPlatformWorkflow } from '../lib/platformWorkflow.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import { copyToClipboard, formatDuration } from '../lib/format.js'

  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  const PARAM_CATEGORY_ORDER = ['signature', 'dynamic_business', 'auth_session', 'device_env']

  let goalInputEl = null
  let domainFilter = ''
  let scopedOnly = false
  let activeScenarioId = ''
  let dossierSubTab = 'params' // 'params' | 'response' | 'static' | 'dynamic'
  let dynamicScriptTab = 'frida' // 'frida' | 'web'
  let lastDossierId = ''

  $: open = $breakthroughOpen
  $: activeTab = $breakthroughTab === 'dossier' ? 'dossier' : 'discover'
  $: discovery = $breakthroughDiscovery
  $: dossier = $breakthroughDossier
  $: platformMeta = getPlatformWorkflow(dossier?.target_platform || $activeTargetPlatform)
  $: activePlatformMeta = getPlatformWorkflow($activeTargetPlatform)
  $: wsScopedDomains = Array.isArray($activeWorkspace?.scoped_domains)
    ? $activeWorkspace.scoped_domains.filter(Boolean)
    : []
  $: activeCaseId = String($activeRECase?.id || $activeWorkspace?.id || '').trim()
  $: activeCaseName = String($activeRECase?.name || $activeWorkspace?.name || '').trim()

  $: if (open && activeTab === 'discover') {
    focusGoalInputSoon()
  }

  // Reset sub-tab / script preview tab when switching to a newly dissected dossier
  $: if (dossier && (dossier.id || dossier.flow_id) !== lastDossierId) {
    lastDossierId = dossier.id || dossier.flow_id || ''
    const isWebLike = dossier.target_platform === 'web' || dossier.target_platform === 'miniapp'
    dynamicScriptTab =
      isWebLike && dossier.dynamic_blueprint?.web_hook_snippet
        ? 'web'
        : dossier.dynamic_blueprint?.frida_script_draft
          ? 'frida'
          : dossier.dynamic_blueprint?.web_hook_snippet
            ? 'web'
            : 'frida'
  }

  $: isWebLikeDossier =
    dossier?.target_platform === 'web' || dossier?.target_platform === 'miniapp'

  $: isCurrentDossierPinned = Boolean(
    dossier?.flow_id &&
    $breakthroughLastPin?.flow_id === dossier.flow_id &&
    (!activeCaseId || !$breakthroughLastPin?.case_id || $breakthroughLastPin.case_id === activeCaseId)
  )

  $: groupedParams = buildGroupedParams(dossier?.params || [])
  $: totalParamCount = Array.isArray(dossier?.params) ? dossier.params.length : 0

  $: hasFridaDraft = Boolean(dossier?.dynamic_blueprint?.frida_script_draft?.trim())
  $: hasWebSnippet = Boolean(dossier?.dynamic_blueprint?.web_hook_snippet?.trim())
  $: activeDynamicScript =
    dynamicScriptTab === 'web'
      ? (dossier?.dynamic_blueprint?.web_hook_snippet || dossier?.dynamic_blueprint?.frida_script_draft || '')
      : (dossier?.dynamic_blueprint?.frida_script_draft || dossier?.dynamic_blueprint?.web_hook_snippet || '')

  async function focusGoalInputSoon() {
    await tick()
    if (goalInputEl && document.activeElement !== goalInputEl) {
      goalInputEl.focus()
    }
  }

  function maskText(text, cfg) {
    return maskPathsInText(String(text ?? ''), cfg)
  }

  function buildGroupedParams(params) {
    const buckets = {
      signature: [],
      dynamic_business: [],
      auth_session: [],
      device_env: [],
    }
    for (const p of params || []) {
      const key = PARAM_CATEGORY_ORDER.includes(p?.category) ? p.category : 'dynamic_business'
      buckets[key].push(p)
    }
    return PARAM_CATEGORY_ORDER.map((category) => ({
      category,
      items: buckets[category],
    })).filter((g) => g.items.length > 0)
  }

  function roleBadgeVariant(role) {
    if (role === 'primary') return 'accent'
    if (role === 'prerequisite') return 'info'
    if (role === 'followup') return 'warning'
    return 'neutral'
  }

  function categoryTone(category) {
    if (category === 'signature') return 'danger'
    if (category === 'dynamic_business') return 'info'
    if (category === 'auth_session') return 'warning'
    return 'neutral'
  }

  function categoryIcon(category) {
    if (category === 'signature') return 'key'
    if (category === 'dynamic_business') return 'sliders'
    if (category === 'auth_session') return 'lock'
    return 'smartphone'
  }

  function formatCandidateEndpoint(cand, cfg) {
    const raw = cand?.host || cand?.path
      ? `${cand.host || ''}${cand.path || ''}`
      : (cand?.url || cand?.flow_id || '')
    return maskText(raw, cfg)
  }

  function formatDossierEndpoint(d, cfg) {
    const raw = d?.url || `${d?.host || ''}${d?.path || ''}` || d?.flow_id || ''
    return maskText(raw, cfg)
  }

  function dynamicModeLabel(mode, tr) {
    const key = `breakthrough.dossier.dynamic.modes.${mode}`
    const label = tr(key)
    return label === key ? String(mode || 'launch_attach') : label
  }

  async function handleRunDiscover() {
    await discoverBreakthroughFlows({
      case_id: activeCaseId,
      goal: $breakthroughGoal,
      target_platform: $activeTargetPlatform,
      domain_filter: domainFilter,
      scoped_only: scopedOnly && wsScopedDomains.length > 0,
      max_candidates: 8,
    })
  }

  async function handlePickScenario(scenario) {
    activeScenarioId = scenario.id
    const prompt = translate(scenario.promptKey)
    breakthroughGoal.set(prompt)
    await discoverBreakthroughFlows({
      case_id: activeCaseId,
      goal: prompt,
      target_platform: $activeTargetPlatform,
      domain_filter: domainFilter,
      scoped_only: scopedOnly && wsScopedDomains.length > 0,
      max_candidates: 8,
    })
  }

  async function handleBroadenDiscovery() {
    scopedOnly = false
    domainFilter = ''
    await handleRunDiscover()
  }

  async function handleAnalyzeFlow(flowId, goalOverride = '') {
    if (!flowId) return
    dossierSubTab = 'params'
    await analyzeBreakthroughFlow({
      case_id: activeCaseId,
      flow_id: flowId,
      goal: goalOverride || $breakthroughGoal || discovery?.goal || '',
      target_platform: $activeTargetPlatform,
    })
  }

  async function handleReanalyze() {
    if (!dossier?.flow_id) return
    await analyzeBreakthroughFlow({
      case_id: activeCaseId || dossier.case_id,
      flow_id: dossier.flow_id,
      goal: dossier.goal || $breakthroughGoal,
      target_platform: $activeTargetPlatform,
    })
  }

  async function handlePinOnly() {
    if (!dossier?.flow_id) return
    await pinBreakthroughToBlackboard(activeCaseId || dossier.case_id, dossier.flow_id)
  }

  function handleWindowKeydown(e) {
    if (!open) return
    if (e.key === 'Escape') {
      e.preventDefault()
      closeBreakthroughDrawer()
    }
  }

  function handleGoalKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleRunDiscover()
    }
  }
</script>

<svelte:window on:keydown={handleWindowKeydown} />

{#if open}
  <div class="bt-overlay" transition:fade={{ duration: 130 }}>
    <button
      type="button"
      class="bt-backdrop-btn"
      aria-label={$t('breakthrough.header.close')}
      tabindex="-1"
      on:click={closeBreakthroughDrawer}
    ></button>

    <aside
      class="bt-drawer"
      role="dialog"
      aria-modal="true"
      aria-label={$t('breakthrough.header.title')}
      transition:fly={{ x: 40, duration: 170 }}
    >
      <!-- TOP HEADER -->
      <header class="bt-header">
        <div class="bt-header-top">
          <div class="bt-title-group">
            <span class="bt-logo-badge" aria-hidden="true">
              <Icon name="target" size={16} />
            </span>
            <div class="bt-title-text">
              <div class="bt-title-row">
                <h2 class="bt-title">{$t('breakthrough.header.title')}</h2>
                <Badge variant="accent" size="xs">
                  <Icon name={activePlatformMeta.icon} size={11} />
                  <span>{$t(activePlatformMeta.shortLabelKey)}</span>
                </Badge>
                <span class="bt-case-pill truncate" title={maskText(activeCaseName || $t('breakthrough.header.noCase'), $privacyConfig)}>
                  <Icon name="bookmark" size={11} />
                  <span>{maskText(activeCaseName || $t('breakthrough.header.noCase'), $privacyConfig)}</span>
                </span>
              </div>
              <p class="bt-subtitle">{$t('breakthrough.header.subtitle')}</p>
            </div>
          </div>

          <Button
            variant="ghost"
            size="sm"
            icon="x"
            iconOnly
            title={$t('breakthrough.header.close')}
            on:click={closeBreakthroughDrawer}
          />
        </div>

        <!-- 2-STEP LINEAR WORKFLOW SWITCHER -->
        <nav class="bt-stepper" aria-label={$t('breakthrough.header.title')}>
          <button
            type="button"
            class="bt-step-btn"
            class:active={activeTab === 'discover'}
            on:click={() => breakthroughTab.set('discover')}
          >
            <Icon name="sparkles" size={13} />
            <span>{$t('breakthrough.header.stepDiscover')}</span>
            {#if discovery?.candidates?.length}
              <span class="bt-step-count mono tabular-nums">{discovery.candidates.length}</span>
            {/if}
          </button>

          <span class="bt-step-arrow" aria-hidden="true">
            <Icon name="chevron-right" size={13} />
          </span>

          <button
            type="button"
            class="bt-step-btn"
            class:active={activeTab === 'dossier'}
            on:click={() => breakthroughTab.set('dossier')}
          >
            <Icon name="layers" size={13} />
            <span>{$t('breakthrough.header.stepDossier')}</span>
            {#if dossier?.flow_id}
              <span class="bt-step-dot" aria-hidden="true"></span>
            {/if}
          </button>
        </nav>
      </header>

      <!-- INLINE ERROR BANNER -->
      {#if $breakthroughError}
        <div class="bt-error-bar" role="alert">
          <div class="bt-error-left">
            <Icon name="alert-circle" size={14} />
            <span>{maskText($breakthroughError, $privacyConfig)}</span>
          </div>
          <button
            type="button"
            class="bt-error-close"
            aria-label={$t('breakthrough.header.close')}
            on:click={() => breakthroughError.set('')}
          >
            <Icon name="x" size={13} />
          </button>
        </div>
      {/if}

      <!-- SCROLLABLE BODY -->
      <div class="bt-body">
        {#if activeTab === 'discover'}
          <!-- ==================== TAB 1: DISCOVER ==================== -->
          <section class="bt-composer-card">
            <label class="bt-field-label" for="bt-goal-input">
              {$t('breakthrough.discover.goalLabel')}
            </label>

            <div class="bt-goal-row">
              <div class="bt-goal-input-wrap">
                <span class="bt-input-icon" aria-hidden="true">
                  <Icon name="search" size={14} />
                </span>
                <input
                  id="bt-goal-input"
                  bind:this={goalInputEl}
                  type="text"
                  class="bt-goal-input"
                  placeholder={$t('breakthrough.discover.goalPlaceholder')}
                  value={$breakthroughGoal}
                  on:input={(e) => {
                    activeScenarioId = ''
                    breakthroughGoal.set(e.currentTarget.value)
                  }}
                  on:keydown={handleGoalKeydown}
                  disabled={$breakthroughDiscovering}
                />
                {#if $breakthroughGoal}
                  <button
                    type="button"
                    class="bt-clear-btn"
                    title={$t('breakthrough.discover.clearGoal')}
                    on:click={() => {
                      activeScenarioId = ''
                      breakthroughGoal.set('')
                      goalInputEl?.focus?.()
                    }}
                  >
                    <Icon name="x" size={12} />
                  </button>
                {/if}
              </div>

              <Button
                variant="primary"
                size="md"
                icon="sparkles"
                loading={$breakthroughDiscovering}
                disabled={!$breakthroughGoal.trim()}
                on:click={handleRunDiscover}
              >
                {$breakthroughDiscovering
                  ? $t('breakthrough.discover.runningBtn')
                  : $t('breakthrough.discover.runBtn')}
              </Button>
            </div>

            <!-- QUICK SCENARIO CHIPS -->
            <div class="bt-scenarios">
              <span class="bt-scenarios-label">{$t('breakthrough.discover.quickPresets')}</span>
              <div class="bt-scenario-chips">
                {#each BREAKTHROUGH_SCENARIOS as sc (sc.id)}
                  <button
                    type="button"
                    class="bt-scenario-chip"
                    class:active={activeScenarioId === sc.id}
                    disabled={$breakthroughDiscovering}
                    on:click={() => handlePickScenario(sc)}
                  >
                    <Icon name={sc.icon} size={12} />
                    <span>{$t(sc.labelKey)}</span>
                  </button>
                {/each}
              </div>
            </div>

            <!-- FILTER OPTIONS ROW -->
            <div class="bt-filter-row">
              <div class="bt-domain-wrap">
                <Icon name="globe" size={12} />
                <input
                  type="text"
                  class="bt-domain-input"
                  placeholder={$t('breakthrough.discover.domainPlaceholder')}
                  bind:value={domainFilter}
                  disabled={$breakthroughDiscovering}
                  on:keydown={handleGoalKeydown}
                />
              </div>

              {#if wsScopedDomains.length > 0}
                <label class="bt-scope-toggle">
                  <input
                    type="checkbox"
                    bind:checked={scopedOnly}
                    disabled={$breakthroughDiscovering}
                  />
                  <span>{$t('breakthrough.discover.scopedOnly')}</span>
                  <span class="bt-scope-count mono">
                    {$t('breakthrough.discover.scopedDomainsCount', { count: wsScopedDomains.length })}
                  </span>
                </label>
              {/if}
            </div>
          </section>

          {#if $breakthroughDiscovering}
            <div class="bt-loading-card" role="status">
              <span class="bt-spinner" aria-hidden="true"></span>
              <div class="bt-loading-copy">
                <div class="bt-loading-title">{$t('breakthrough.discover.scanningTitle')}</div>
                <div class="bt-loading-hint">{$t('breakthrough.discover.scanningHint')}</div>
              </div>
            </div>
          {:else if discovery}
            <!-- SUMMARY & CHAIN NARRATIVE BANNER -->
            <section class="bt-summary-banner">
              <div class="bt-summary-head">
                <div class="bt-summary-metrics">
                  <Badge variant="neutral" size="sm" mono>
                    {$t('breakthrough.discover.statsScanned', { count: discovery.total_scanned })}
                  </Badge>
                  <Badge variant={discovery.candidates.length > 0 ? 'accent' : 'warning'} size="sm" mono>
                    {$t('breakthrough.discover.statsMatched', { count: discovery.candidates.length })}
                  </Badge>
                  {#if discovery.fallback}
                    <Badge variant="warning" size="xs">
                      <Icon name="cpu" size={11} />
                      <span>{$t('breakthrough.discover.offlineBadge')}</span>
                    </Badge>
                  {:else if discovery.model}
                    <Badge variant="purple" size="xs" mono>
                      <Icon name="sparkles" size={11} />
                      <span>{$t('breakthrough.discover.modelBadge', { model: discovery.model })}</span>
                    </Badge>
                  {/if}
                  {#if discovery.latency_ms > 0}
                    <span class="bt-meta-dim mono tabular-nums">{formatDuration(discovery.latency_ms)}</span>
                  {/if}
                </div>

                {#if discovery.candidates.length > 0}
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="filter"
                    on:click={() => applyDiscoveryToFlowsFilter(discovery)}
                  >
                    {$t('breakthrough.discover.applyFilterBtn', { count: discovery.candidates.length })}
                  </Button>
                {/if}
              </div>

              {#if discovery.summary}
                <p class="bt-summary-text">{maskText(discovery.summary, $privacyConfig)}</p>
              {/if}

              {#if discovery.chain_narrative}
                <div class="bt-chain-box">
                  <div class="bt-chain-title">
                    <Icon name="git-branch" size={12} />
                    <span>{$t('breakthrough.discover.chainLabel')}</span>
                  </div>
                  <p class="bt-chain-text">{maskText(discovery.chain_narrative, $privacyConfig)}</p>
                </div>
              {/if}
            </section>

            <!-- CANDIDATE CARDS LIST -->
            {#if discovery.candidates.length > 0}
              <div class="bt-candidate-list">
                {#each discovery.candidates as cand, idx (cand.flow_id)}
                  {@const isAnalyzingThis = $breakthroughAnalyzing && $breakthroughAnalyzingFlowId === cand.flow_id}
                  <article class="bt-candidate-card" class:primary={cand.role === 'primary'}>
                    <div class="bt-cand-top">
                      <div class="bt-cand-badges">
                        <span class="bt-rank-pill mono tabular-nums">
                          {$t('breakthrough.discover.rankLabel', { rank: idx + 1 })}
                        </span>
                        <Badge variant={roleBadgeVariant(cand.role)} size="xs">
                          {$t(`breakthrough.discover.roles.${cand.role}`)}
                        </Badge>
                        <Badge variant="method" method={cand.method} size="xs" />
                        {#if cand.status > 0}
                          <Badge variant="status" status={cand.status} size="xs" />
                        {/if}
                        {#if cand.duration_ms > 0}
                          <span class="bt-meta-dim mono tabular-nums">{formatDuration(cand.duration_ms)}</span>
                        {/if}
                      </div>

                      <div class="bt-conf-wrap" title={$t('breakthrough.discover.confidence', { score: cand.confidence })}>
                        <div class="bt-conf-bar">
                          <div class="bt-conf-fill" style="width: {cand.confidence}%"></div>
                        </div>
                        <span class="bt-conf-label mono tabular-nums">
                          {$t('breakthrough.discover.confidence', { score: cand.confidence })}
                        </span>
                      </div>
                    </div>

                    <div class="bt-cand-endpoint mono" title={maskText(cand.url || formatCandidateEndpoint(cand, $privacyConfig), $privacyConfig)}>
                      {formatCandidateEndpoint(cand, $privacyConfig)}
                    </div>

                    {#if cand.reason}
                      <p class="bt-cand-reason">{maskText(cand.reason, $privacyConfig)}</p>
                    {/if}

                    <div class="bt-cand-footer">
                      <div class="bt-cand-chips">
                        {#if cand.sign_params.length > 0}
                          {#each cand.sign_params as sp (sp)}
                            <span class="bt-sig-chip mono">
                              <Icon name="key" size={10} />
                              <span>{sp}</span>
                            </span>
                          {/each}
                        {/if}
                        {#each cand.matched_signals.slice(0, 4) as sig (sig)}
                          <span class="bt-signal-chip">{maskText(sig, $privacyConfig)}</span>
                        {/each}
                      </div>

                      <Button
                        variant={idx === 0 || cand.role === 'primary' ? 'primary' : 'secondary'}
                        size="sm"
                        iconRight="arrow-right"
                        loading={isAnalyzingThis}
                        disabled={$breakthroughAnalyzing && !isAnalyzingThis}
                        on:click={() => handleAnalyzeFlow(cand.flow_id, discovery.goal)}
                      >
                        {isAnalyzingThis
                          ? $t('breakthrough.discover.analyzingBtn')
                          : $t('breakthrough.discover.analyzeBtn')}
                      </Button>
                    </div>
                  </article>
                {/each}
              </div>
            {:else}
              <div class="bt-empty-box">
                <Icon name="search" size={24} />
                <h3>{$t('breakthrough.discover.emptyResultTitle')}</h3>
                <p>{$t('breakthrough.discover.emptyResultDesc')}</p>
                {#if scopedOnly || domainFilter}
                  <Button variant="secondary" size="sm" icon="refresh" on:click={handleBroadenDiscovery}>
                    {$t('breakthrough.discover.disableScopeBtn')}
                  </Button>
                {/if}
              </div>
            {/if}
          {:else}
            <!-- IDLE COMMERCIAL VALUE GUIDE -->
            <div class="bt-idle-guide">
              <div class="bt-idle-hero">
                <span class="bt-idle-icon" aria-hidden="true">
                  <Icon name="sparkles" size={20} />
                </span>
                <div>
                  <h3>{$t('breakthrough.discover.emptyIdleTitle')}</h3>
                  <p>{$t('breakthrough.discover.emptyIdleDesc')}</p>
                </div>
              </div>
              <div class="bt-idle-steps">
                <div class="bt-idle-step">
                  <Icon name="search" size={14} />
                  <strong>{$t('breakthrough.discover.emptyStep1Title')}</strong>
                  <span>{$t('breakthrough.discover.emptyStep1Desc')}</span>
                </div>
                <div class="bt-idle-step">
                  <Icon name="key" size={14} />
                  <strong>{$t('breakthrough.discover.emptyStep2Title')}</strong>
                  <span>{$t('breakthrough.discover.emptyStep2Desc')}</span>
                </div>
                <div class="bt-idle-step">
                  <Icon name="zap" size={14} />
                  <strong>{$t('breakthrough.discover.emptyStep3Title')}</strong>
                  <span>{$t('breakthrough.discover.emptyStep3Desc')}</span>
                </div>
              </div>
            </div>
          {/if}
        {:else}
          <!-- ==================== TAB 2: DOSSIER ==================== -->
          {#if $breakthroughAnalyzing}
            <div class="bt-loading-card" role="status">
              <span class="bt-spinner" aria-hidden="true"></span>
              <div class="bt-loading-copy">
                <div class="bt-loading-title">{$t('breakthrough.dossier.loadingTitle')}</div>
                <div class="bt-loading-hint">{$t('breakthrough.dossier.loadingHint')}</div>
              </div>
            </div>
          {:else if !dossier}
            <div class="bt-empty-box">
              <Icon name="target" size={26} />
              <h3>{$t('breakthrough.dossier.emptyTitle')}</h3>
              <p>{$t('breakthrough.dossier.emptyDesc')}</p>
              <Button
                variant="primary"
                size="sm"
                icon="sparkles"
                on:click={() => breakthroughTab.set('discover')}
              >
                {$t('breakthrough.dossier.backToDiscover')}
              </Button>
            </div>
          {:else}
            <!-- TARGET HEADER CARD -->
            <section class="bt-target-card">
              <div class="bt-target-top">
                <div class="bt-target-badges">
                  <Badge variant="method" method={dossier.method} size="sm" />
                  {#if dossier.status > 0}
                    <Badge variant="status" status={dossier.status} size="sm" />
                  {/if}
                  <Badge variant="neutral" size="xs">
                    <Icon name={platformMeta.icon} size={11} />
                    <span>{$t(platformMeta.shortLabelKey)}</span>
                  </Badge>
                  {#if dossier.fallback}
                    <Badge variant="warning" size="xs">
                      <Icon name="cpu" size={11} />
                      <span>{$t('breakthrough.discover.offlineBadge')}</span>
                    </Badge>
                  {:else if dossier.model}
                    <Badge variant="purple" size="xs" mono>
                      <Icon name="sparkles" size={11} />
                      <span>{$t('breakthrough.discover.modelBadge', { model: dossier.model })}</span>
                    </Badge>
                  {/if}
                  {#if dossier.latency_ms > 0}
                    <span class="bt-meta-dim mono tabular-nums">{formatDuration(dossier.latency_ms)}</span>
                  {/if}
                </div>

                <div class="bt-target-actions">
                  <Button
                    variant="ghost"
                    size="xs"
                    icon="copy"
                    title={$t('breakthrough.dossier.copyUrlBtn')}
                    on:click={() => copyToClipboard(dossier.url || `${dossier.host}${dossier.path}`, translate('breakthrough.toast.copiedUrl'))}
                  >
                    {$t('breakthrough.dossier.copyUrlBtn')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="refresh"
                    loading={$breakthroughAnalyzing}
                    on:click={handleReanalyze}
                  >
                    {$t('breakthrough.dossier.reanalyzeBtn')}
                  </Button>
                  <Button
                    variant={isCurrentDossierPinned ? 'success' : 'secondary'}
                    size="xs"
                    icon={isCurrentDossierPinned ? 'check-circle' : 'pin'}
                    loading={$breakthroughPinning}
                    on:click={handlePinOnly}
                  >
                    {$breakthroughPinning
                      ? $t('breakthrough.dossier.pinningBtn')
                      : isCurrentDossierPinned
                        ? $t('breakthrough.dossier.pinnedBtn')
                        : $t('breakthrough.dossier.pinBtn')}
                  </Button>
                </div>
              </div>

              <div class="bt-target-url mono" title={formatDossierEndpoint(dossier, $privacyConfig)}>
                {formatDossierEndpoint(dossier, $privacyConfig)}
              </div>

              {#if dossier.business_summary}
                <div class="bt-business-summary">
                  <span class="bt-section-kicker">{$t('breakthrough.dossier.businessSummaryTitle')}</span>
                  <p>{maskText(dossier.business_summary, $privacyConfig)}</p>
                </div>
              {/if}

              {#if dossier.prerequisite_hints.length > 0}
                <div class="bt-prereq-strip">
                  <div class="bt-prereq-head">
                    <span class="bt-section-kicker">
                      <Icon name="link" size={11} />
                      <span>{$t('breakthrough.dossier.prereqTitle')}</span>
                    </span>
                    <span class="bt-prereq-hint">{$t('breakthrough.dossier.prereqHint')}</span>
                  </div>
                  <div class="bt-prereq-chips">
                    {#each dossier.prerequisite_hints as hint, hIdx (`${hint.flow_id}-${hint.field}-${hIdx}`)}
                      <button
                        type="button"
                        class="bt-prereq-chip"
                        disabled={!hint.flow_id || $breakthroughAnalyzing}
                        title={maskText(hint.note || hint.endpoint, $privacyConfig)}
                        on:click={() => hint.flow_id && handleAnalyzeFlow(hint.flow_id, dossier.goal)}
                      >
                        <span class="bt-prereq-ep mono">
                          {maskText(hint.endpoint || hint.flow_id, $privacyConfig)}
                        </span>
                        {#if hint.field || hint.feeds_into}
                          <span class="bt-prereq-map mono">
                            {$t('breakthrough.dossier.prereqFeeds', {
                              field: hint.field || '?',
                              target: hint.feeds_into || '?',
                            })}
                          </span>
                        {/if}
                        {#if hint.flow_id}
                          <Icon name="arrow-right" size={11} />
                        {/if}
                      </button>
                    {/each}
                  </div>
                </div>
              {/if}
            </section>

            <!-- DOSSIER SUB-TABS -->
            <div class="bt-subtabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={dossierSubTab === 'params'}
                class="bt-subtab"
                class:active={dossierSubTab === 'params'}
                on:click={() => (dossierSubTab = 'params')}
              >
                <Icon name="key" size={13} />
                <span>{$t('breakthrough.dossier.tabs.params', { count: totalParamCount })}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={dossierSubTab === 'response'}
                class="bt-subtab"
                class:active={dossierSubTab === 'response'}
                on:click={() => (dossierSubTab = 'response')}
              >
                <Icon name="shield-check" size={13} />
                <span>{$t('breakthrough.dossier.tabs.response')}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={dossierSubTab === 'static'}
                class="bt-subtab"
                class:active={dossierSubTab === 'static'}
                on:click={() => (dossierSubTab = 'static')}
              >
                <Icon name="file-code" size={13} />
                <span>{$t('breakthrough.dossier.tabs.static')}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={dossierSubTab === 'dynamic'}
                class="bt-subtab"
                class:active={dossierSubTab === 'dynamic'}
                on:click={() => (dossierSubTab = 'dynamic')}
              >
                <Icon name="zap" size={13} />
                <span>{$t('breakthrough.dossier.tabs.dynamic')}</span>
              </button>
            </div>

            <!-- SUB-TAB CONTENT -->
            <div class="bt-subpanel">
              {#if dossierSubTab === 'params'}
                {#if groupedParams.length === 0}
                  <div class="bt-muted-panel">{$t('breakthrough.dossier.params.empty')}</div>
                {:else}
                  <div class="bt-param-groups">
                    {#each groupedParams as group (group.category)}
                      <section class="bt-param-group cat-{group.category}">
                        <header class="bt-param-group-head">
                          <div class="bt-param-group-title">
                            <span class="bt-cat-dot cat-{group.category}" aria-hidden="true"></span>
                            <Icon name={categoryIcon(group.category)} size={13} />
                            <span>{$t(`breakthrough.dossier.params.categories.${group.category}`)}</span>
                          </div>
                          <Badge variant={categoryTone(group.category)} size="xs" mono>
                            {group.items.length}
                          </Badge>
                        </header>

                        <div class="bt-param-list">
                          {#each group.items as param, pIdx (`${group.category}-${param.location}-${param.name}-${pIdx}`)}
                            <div class="bt-param-row">
                              <div class="bt-param-main">
                                <div class="bt-param-name-line">
                                  <button
                                    type="button"
                                    class="bt-param-name mono"
                                    title={$t('breakthrough.dossier.params.copyName')}
                                    on:click={() => copyToClipboard(param.name, translate('breakthrough.toast.copiedKeyword', { value: param.name }))}
                                  >
                                    <span>{param.name}</span>
                                    <Icon name="copy" size={10} />
                                  </button>

                                  <Badge variant="neutral" size="xs" mono>
                                    {$t(`breakthrough.dossier.params.locations.${param.location}`)}
                                  </Badge>

                                  {#if param.category === 'signature' && param.suspected_algo}
                                    <Badge variant="danger" size="xs" mono>
                                      {$t('breakthrough.dossier.params.algoLabel')}: {param.suspected_algo}
                                    </Badge>
                                  {/if}

                                  {#if param.category === 'signature' && param.confidence > 0}
                                    <span class="bt-meta-dim mono tabular-nums">
                                      {$t('breakthrough.dossier.params.confidenceLabel', { score: param.confidence })}
                                    </span>
                                  {/if}

                                  {#if param.gateway_dynamic || param.category === 'dynamic_business'}
                                    <span class="bt-tpl-tag mono" title={$t('breakthrough.dossier.params.dynamicTag')}>
                                      {`{{input.${param.name}}}`}
                                    </span>
                                  {/if}
                                </div>

                                {#if param.description}
                                  <p class="bt-param-desc">{maskText(param.description, $privacyConfig)}</p>
                                {/if}
                              </div>

                              {#if param.sample_preview}
                                <div class="bt-param-sample mono" title={maskText(param.sample_preview, $privacyConfig)}>
                                  {maskText(param.sample_preview, $privacyConfig)}
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>
                      </section>
                    {/each}
                  </div>
                {/if}
              {:else if dossierSubTab === 'response'}
                <!-- SUCCESS ORACLE HIGHLIGHT CARD -->
                <section class="bt-oracle-card">
                  <div class="bt-oracle-head">
                    <div class="bt-oracle-title">
                      <Icon name="shield-check" size={15} />
                      <span>{$t('breakthrough.dossier.response.oracleTitle')}</span>
                    </div>
                    {#if dossier.response_analysis.success_oracle}
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="copy"
                        on:click={() => copyToClipboard(dossier.response_analysis.success_oracle, translate('breakthrough.toast.copiedOracle'))}
                      >
                        {$t('breakthrough.dossier.response.copyOracle')}
                      </Button>
                    {/if}
                  </div>
                  <div class="bt-oracle-code mono">
                    {maskText(
                      dossier.response_analysis.success_oracle || $t('breakthrough.dossier.response.oracleEmpty'),
                      $privacyConfig
                    )}
                  </div>
                </section>

                <!-- RESPONSE SUMMARY -->
                <section class="bt-panel-card">
                  <div class="bt-panel-head">
                    <span class="bt-panel-title">{$t('breakthrough.dossier.response.summaryTitle')}</span>
                    <div class="bt-inline-meta">
                      {#if dossier.response_analysis.status_code > 0}
                        <Badge variant="status" status={dossier.response_analysis.status_code} size="xs" />
                      {/if}
                      {#if dossier.response_analysis.content_type}
                        <Badge variant="neutral" size="xs" mono>
                          {dossier.response_analysis.content_type}
                        </Badge>
                      {/if}
                    </div>
                  </div>
                  {#if dossier.response_analysis.summary}
                    <p class="bt-panel-body-text">
                      {maskText(dossier.response_analysis.summary, $privacyConfig)}
                    </p>
                  {/if}
                </section>

                <!-- KEY EXTRACTED FIELDS TABLE -->
                <section class="bt-panel-card">
                  <div class="bt-panel-head">
                    <span class="bt-panel-title">{$t('breakthrough.dossier.response.fieldsTitle')}</span>
                    <Badge variant="neutral" size="xs" mono>
                      {dossier.response_analysis.key_fields.length}
                    </Badge>
                  </div>

                  {#if dossier.response_analysis.key_fields.length === 0}
                    <div class="bt-muted-inline">{$t('breakthrough.dossier.response.noFields')}</div>
                  {:else}
                    <div class="bt-table-wrap">
                      <table class="bt-fields-table">
                        <thead>
                          <tr>
                            <th>{$t('breakthrough.dossier.response.colPath')}</th>
                            <th>{$t('breakthrough.dossier.response.colMeaning')}</th>
                            <th>{$t('breakthrough.dossier.response.colSample')}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {#each dossier.response_analysis.key_fields as field, fIdx (`${field.path}-${fIdx}`)}
                            <tr>
                              <td class="mono">
                                <button
                                  type="button"
                                  class="bt-copy-inline mono"
                                  title={$t('breakthrough.dossier.response.copyPath')}
                                  on:click={() => copyToClipboard(field.path, translate('breakthrough.toast.copiedKeyword', { value: field.path }))}
                                >
                                  <span>{field.path}</span>
                                  <Icon name="copy" size={10} />
                                </button>
                              </td>
                              <td>{maskText(field.meaning, $privacyConfig)}</td>
                              <td class="bt-field-sample mono">{maskText(field.sample, $privacyConfig)}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    </div>
                  {/if}
                </section>
              {:else if dossierSubTab === 'static'}
                <!-- STATIC STRATEGY -->
                <section class="bt-panel-card">
                  <div class="bt-panel-head">
                    <span class="bt-panel-title">{$t('breakthrough.dossier.static.strategyTitle')}</span>
                    <Badge variant="info" size="xs" mono>
                      {$t('breakthrough.dossier.static.recommendedModule', {
                        module: dossier.static_blueprint.recommended_module,
                      })}
                    </Badge>
                  </div>
                  {#if dossier.static_blueprint.strategy}
                    <p class="bt-panel-body-text">
                      {maskText(dossier.static_blueprint.strategy, $privacyConfig)}
                    </p>
                  {/if}
                </section>

                <!-- CLICKABLE / COPYABLE SEARCH KEYWORDS -->
                <section class="bt-panel-card">
                  <div class="bt-panel-head">
                    <span class="bt-panel-title">{$t('breakthrough.dossier.static.keywordsTitle')}</span>
                    <span class="bt-meta-dim">{$t('breakthrough.dossier.static.keywordsHint')}</span>
                  </div>
                  {#if dossier.static_blueprint.search_keywords.length === 0}
                    <div class="bt-muted-inline">{$t('breakthrough.dossier.static.noKeywords')}</div>
                  {:else}
                    <div class="bt-chip-grid">
                      {#each dossier.static_blueprint.search_keywords as kw (kw)}
                        <button
                          type="button"
                          class="bt-copy-chip mono"
                          on:click={() => copyToClipboard(kw, translate('breakthrough.toast.copiedKeyword', { value: kw }))}
                        >
                          <Icon name="search" size={11} />
                          <span>{maskText(kw, $privacyConfig)}</span>
                          <Icon name="copy" size={10} />
                        </button>
                      {/each}
                    </div>
                  {/if}
                </section>

                <!-- TARGET HINTS & NATIVE .SO HINTS -->
                <div class="bt-two-col">
                  <section class="bt-panel-card">
                    <div class="bt-panel-head">
                      <span class="bt-panel-title">{$t('breakthrough.dossier.static.targetHintsTitle')}</span>
                    </div>
                    {#if dossier.static_blueprint.target_hints.length === 0}
                      <div class="bt-muted-inline">{$t('breakthrough.dossier.static.noHints')}</div>
                    {:else}
                      <div class="bt-hint-list">
                        {#each dossier.static_blueprint.target_hints as hint (hint)}
                          <button
                            type="button"
                            class="bt-hint-item mono"
                            on:click={() => copyToClipboard(hint, translate('breakthrough.toast.copiedKeyword', { value: hint }))}
                          >
                            <Icon name="file-code" size={11} />
                            <span class="truncate">{maskText(hint, $privacyConfig)}</span>
                          </button>
                        {/each}
                      </div>
                    {/if}
                  </section>

                  <section class="bt-panel-card">
                    <div class="bt-panel-head">
                      <span class="bt-panel-title">{$t('breakthrough.dossier.static.nativeHintsTitle')}</span>
                    </div>
                    {#if dossier.static_blueprint.native_hints.length === 0}
                      <div class="bt-muted-inline">{$t('breakthrough.dossier.static.noHints')}</div>
                    {:else}
                      <div class="bt-hint-list">
                        {#each dossier.static_blueprint.native_hints as nh (nh)}
                          <button
                            type="button"
                            class="bt-hint-item mono"
                            on:click={() => copyToClipboard(nh, translate('breakthrough.toast.copiedKeyword', { value: nh }))}
                          >
                            <Icon name="cpu" size={11} />
                            <span class="truncate">{maskText(nh, $privacyConfig)}</span>
                          </button>
                        {/each}
                      </div>
                    {/if}
                  </section>
                </div>

                <!-- 1-CLICK STATIC ADVANCE CTA BAR -->
                <div class="bt-blueprint-cta-row">
                  <Button
                    variant="primary"
                    size="sm"
                    icon="git-branch"
                    on:click={() => advanceToDeepTrace(dossier)}
                  >
                    {$t('breakthrough.dossier.static.launchDeepTrace')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={isWebLikeDossier ? 'radar' : 'folder'}
                    on:click={() => advanceToStaticWorkspace(dossier)}
                  >
                    {isWebLikeDossier
                      ? $t('breakthrough.dossier.static.launchRecon')
                      : $t('breakthrough.dossier.static.launchStaticLab')}
                  </Button>
                </div>
              {:else}
                <!-- DYNAMIC STRATEGY & MODE -->
                <section class="bt-panel-card">
                  <div class="bt-panel-head">
                    <span class="bt-panel-title">{$t('breakthrough.dossier.dynamic.strategyTitle')}</span>
                    <Badge variant="warning" size="xs" mono>
                      {$t('breakthrough.dossier.dynamic.modeLabel')}:
                      {dynamicModeLabel(dossier.dynamic_blueprint.recommended_mode, $t)}
                    </Badge>
                  </div>
                  {#if dossier.dynamic_blueprint.strategy}
                    <p class="bt-panel-body-text">
                      {maskText(dossier.dynamic_blueprint.strategy, $privacyConfig)}
                    </p>
                  {/if}

                  {#if dossier.dynamic_blueprint.hook_targets.length > 0}
                    <div class="bt-inline-list-block">
                      <span class="bt-section-kicker">{$t('breakthrough.dossier.dynamic.targetsTitle')}</span>
                      <div class="bt-chip-grid">
                        {#each dossier.dynamic_blueprint.hook_targets as target (target)}
                          <span class="bt-meta-chip mono">{maskText(target, $privacyConfig)}</span>
                        {/each}
                      </div>
                    </div>
                  {/if}

                  {#if dossier.dynamic_blueprint.expected_log_signals.length > 0}
                    <div class="bt-inline-list-block">
                      <span class="bt-section-kicker">{$t('breakthrough.dossier.dynamic.signalsTitle')}</span>
                      <div class="bt-chip-grid">
                        {#each dossier.dynamic_blueprint.expected_log_signals as sig (sig)}
                          <span class="bt-log-chip mono">{maskText(sig, $privacyConfig)}</span>
                        {/each}
                      </div>
                    </div>
                  {/if}
                </section>

                <!-- SCRIPT PREVIEW CARD -->
                <section class="bt-code-card">
                  <div class="bt-code-head">
                    <div class="bt-code-title-row">
                      <Icon name="code" size={13} />
                      <span>
                        {dynamicScriptTab === 'web'
                          ? $t('breakthrough.dossier.dynamic.scriptTitleWeb')
                          : $t('breakthrough.dossier.dynamic.scriptTitleFrida')}
                      </span>
                      {#if hasFridaDraft && hasWebSnippet}
                        <div class="bt-code-switcher">
                          <button
                            type="button"
                            class="bt-code-tab"
                            class:active={dynamicScriptTab === 'frida'}
                            on:click={() => (dynamicScriptTab = 'frida')}
                          >
                            {$t('breakthrough.dossier.dynamic.tabFrida')}
                          </button>
                          <button
                            type="button"
                            class="bt-code-tab"
                            class:active={dynamicScriptTab === 'web'}
                            on:click={() => (dynamicScriptTab = 'web')}
                          >
                            {$t('breakthrough.dossier.dynamic.tabWeb')}
                          </button>
                        </div>
                      {/if}
                    </div>

                    {#if activeDynamicScript}
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="copy"
                        on:click={() => copyToClipboard(activeDynamicScript, translate('breakthrough.toast.copiedScript'))}
                      >
                        {$t('breakthrough.dossier.dynamic.copyScript')}
                      </Button>
                    {/if}
                  </div>

                  {#if activeDynamicScript}
                    <pre class="bt-code-pre mono"><code>{maskText(activeDynamicScript, $privacyConfig)}</code></pre>
                  {:else}
                    <div class="bt-muted-inline">{$t('breakthrough.dossier.dynamic.noScript')}</div>
                  {/if}
                </section>

                <!-- 1-CLICK DYNAMIC ADVANCE CTA -->
                <div class="bt-blueprint-cta-row">
                  <Button
                    variant="primary"
                    size="sm"
                    icon="zap"
                    on:click={() => advanceToDynamicDebug(dossier)}
                  >
                    {isWebLikeDossier
                      ? $t('breakthrough.dossier.dynamic.launchRules')
                      : $t('breakthrough.dossier.dynamic.launchFrida')}
                  </Button>
                </div>
              {/if}
            </div>
          {/if}
        {/if}
      </div>

      <!-- PINNED COMMERCIAL LAUNCHPAD FOOTER (ALWAYS VISIBLE ON TAB 2 WITH DOSSIER) -->
      {#if activeTab === 'dossier' && dossier && !$breakthroughAnalyzing}
        <footer class="bt-launchpad">
          <div class="bt-launchpad-label">
            <Icon name="arrow-right" size={12} />
            <span>{$t('breakthrough.dossier.launchpad.label')}</span>
          </div>
          <div class="bt-launchpad-actions">
            <Button
              variant="secondary"
              size="sm"
              icon="pin"
              loading={$breakthroughPinning}
              on:click={() => advanceTo3DBlackboard(dossier, activeCaseId)}
            >
              {$t('breakthrough.dossier.launchpad.pin3d')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon="file-code"
              on:click={() => advanceToStaticWorkspace(dossier)}
            >
              {$t('breakthrough.dossier.launchpad.staticBtn')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon="zap"
              on:click={() => advanceToDynamicDebug(dossier)}
            >
              {$t('breakthrough.dossier.launchpad.dynamicBtn')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon="globe"
              on:click={() => advanceToGatewayRestore(dossier)}
            >
              {$t('breakthrough.dossier.launchpad.gatewayBtn')}
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon="sparkles"
              on:click={() => advanceToSwarmAutomation(dossier)}
            >
              {$t('breakthrough.dossier.launchpad.swarmBtn')}
            </Button>
          </div>
        </footer>
      {/if}
    </aside>
  </div>
{/if}

<style>
  .bt-overlay {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    display: flex;
    justify-content: flex-end;
    background: rgba(6, 8, 12, 0.62);
  }

  .bt-backdrop-btn {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    border: none;
    background: transparent;
    cursor: default;
  }

  .bt-drawer {
    position: relative;
    z-index: 1;
    width: min(940px, 94vw);
    height: 100%;
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border-left: 1px solid var(--border-default);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
  }

  /* Header */
  .bt-header {
    flex-shrink: 0;
    padding: 14px 18px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .bt-header-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .bt-title-group {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-width: 0;
  }

  .bt-logo-badge {
    width: 32px;
    height: 32px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .bt-title-text {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .bt-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-title {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
    line-height: 1.2;
  }

  .bt-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.35;
  }

  .bt-case-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 220px;
    height: 18px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
  }

  /* Stepper */
  .bt-stepper {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .bt-step-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-sm);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .bt-step-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bt-step-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .bt-step-count {
    padding: 1px 5px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: var(--text-2xs);
  }

  .bt-step-dot {
    width: 6px;
    height: 6px;
    border-radius: var(--radius-full);
    background: var(--status-success);
  }

  .bt-step-arrow {
    color: var(--text-faint);
    display: inline-flex;
  }

  /* Error bar */
  .bt-error-bar {
    flex-shrink: 0;
    padding: 8px 18px;
    background: var(--status-danger-bg);
    border-bottom: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .bt-error-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .bt-error-close {
    border: none;
    background: transparent;
    color: inherit;
    cursor: pointer;
    padding: 2px;
    display: inline-flex;
  }

  /* Body */
  .bt-body {
    flex: 1;
    overflow-y: auto;
    padding: 16px 18px 22px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  /* Discover Composer */
  .bt-composer-card {
    padding: 14px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bt-field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .bt-goal-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .bt-goal-input-wrap {
    flex: 1;
    position: relative;
    display: flex;
    align-items: center;
  }

  .bt-input-icon {
    position: absolute;
    left: 10px;
    color: var(--text-muted);
    display: inline-flex;
    pointer-events: none;
  }

  .bt-goal-input {
    width: 100%;
    height: 34px;
    padding: 0 30px 0 32px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-base);
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .bt-goal-input::placeholder {
    color: var(--text-faint);
  }

  .bt-goal-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .bt-clear-btn {
    position: absolute;
    right: 8px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    padding: 3px;
    display: inline-flex;
  }

  .bt-clear-btn:hover {
    color: var(--text-primary);
  }

  .bt-scenarios {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .bt-scenarios-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .bt-scenario-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .bt-scenario-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .bt-scenario-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .bt-scenario-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .bt-filter-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 2px;
  }

  .bt-domain-wrap {
    flex: 1;
    min-width: 200px;
    display: flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-muted);
  }

  .bt-domain-input {
    flex: 1;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .bt-domain-input::placeholder {
    color: var(--text-faint);
  }

  .bt-scope-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .bt-scope-count {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  /* Loading */
  .bt-loading-card {
    padding: 20px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--accent-border);
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .bt-spinner {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-full);
    border: 2px solid var(--accent-soft);
    border-top-color: var(--accent);
    animation: cap-spin 0.7s linear infinite;
    flex-shrink: 0;
  }

  .bt-loading-copy {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .bt-loading-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bt-loading-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Discovery Summary */
  .bt-summary-banner {
    padding: 12px 14px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bt-summary-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-summary-metrics {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bt-meta-dim {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .bt-summary-text {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: 1.45;
  }

  .bt-chain-box {
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .bt-chain-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--accent);
  }

  .bt-chain-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  /* Candidates */
  .bt-candidate-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bt-candidate-card {
    padding: 12px 14px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 8px;
    transition: border-color var(--transition-fast);
  }

  .bt-candidate-card:hover {
    border-color: var(--border-strong);
  }

  .bt-candidate-card.primary {
    border-color: var(--accent-border);
  }

  .bt-cand-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .bt-cand-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bt-rank-pill {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
  }

  .bt-conf-wrap {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }

  .bt-conf-bar {
    width: 58px;
    height: 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .bt-conf-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
  }

  .bt-conf-label {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .bt-cand-endpoint {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    word-break: break-all;
    line-height: 1.35;
  }

  .bt-cand-reason {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .bt-cand-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 2px;
  }

  .bt-cand-chips {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    min-width: 0;
  }

  .bt-sig-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .bt-signal-chip {
    display: inline-flex;
    align-items: center;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  /* Idle & Empty states */
  .bt-idle-guide {
    padding: 18px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .bt-idle-hero {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }

  .bt-idle-icon {
    width: 36px;
    height: 36px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .bt-idle-hero h3 {
    font-size: var(--text-base);
    font-weight: 700;
    color: var(--text-primary);
    margin-bottom: 4px;
  }

  .bt-idle-hero p {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  .bt-idle-steps {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }

  .bt-idle-step {
    padding: 11px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 5px;
    color: var(--accent);
  }

  .bt-idle-step strong {
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .bt-idle-step span {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .bt-empty-box {
    padding: 36px 20px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px dashed var(--border-strong);
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    color: var(--text-muted);
  }

  .bt-empty-box h3 {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bt-empty-box p {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    max-width: 440px;
    line-height: 1.45;
  }

  /* ==================== DOSSIER ==================== */
  .bt-target-card {
    padding: 14px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bt-target-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-target-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bt-target-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bt-target-url {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
    word-break: break-all;
    line-height: 1.4;
  }

  .bt-section-kicker {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .bt-business-summary {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .bt-business-summary p {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: 1.5;
  }

  .bt-prereq-strip {
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .bt-prereq-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-prereq-hint {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .bt-prereq-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .bt-prereq-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-info-border);
    background: var(--status-info-bg);
    color: var(--status-info);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: opacity var(--transition-fast);
  }

  .bt-prereq-chip:hover:not(:disabled) {
    opacity: 0.86;
  }

  .bt-prereq-chip:disabled {
    opacity: 0.55;
    cursor: default;
  }

  .bt-prereq-ep {
    font-weight: 600;
  }

  .bt-prereq-map {
    font-size: var(--text-2xs);
    color: var(--text-primary);
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
  }

  /* Subtabs */
  .bt-subtabs {
    display: flex;
    align-items: center;
    gap: 6px;
    border-bottom: 1px solid var(--border-default);
    padding-bottom: 8px;
    flex-wrap: wrap;
  }

  .bt-subtab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 11px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .bt-subtab:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bt-subtab.active {
    background: var(--bg-elevated);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .bt-subpanel {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .bt-muted-panel {
    padding: 24px 16px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-xs);
    text-align: center;
  }

  .bt-muted-inline {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Parameter Matrix */
  .bt-param-groups {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bt-param-group {
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    overflow: hidden;
  }

  .bt-param-group.cat-signature {
    border-color: var(--status-danger-border);
  }

  .bt-param-group.cat-dynamic_business {
    border-color: var(--status-info-border);
  }

  .bt-param-group.cat-auth_session {
    border-color: var(--status-warning-border);
  }

  .bt-param-group-head {
    padding: 8px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bt-param-group-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
  }

  .bt-cat-dot {
    width: 8px;
    height: 8px;
    border-radius: var(--radius-full);
    flex-shrink: 0;
  }

  .bt-cat-dot.cat-signature {
    background: var(--status-danger);
  }

  .bt-cat-dot.cat-dynamic_business {
    background: var(--status-info);
  }

  .bt-cat-dot.cat-auth_session {
    background: var(--status-warning);
  }

  .bt-cat-dot.cat-device_env {
    background: var(--text-muted);
  }

  .bt-param-list {
    display: flex;
    flex-direction: column;
  }

  .bt-param-row {
    padding: 9px 12px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .bt-param-row:last-child {
    border-bottom: none;
  }

  .bt-param-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .bt-param-name-line {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bt-param-name {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 700;
    cursor: pointer;
  }

  .bt-param-name:hover {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .bt-tpl-tag {
    font-size: var(--text-2xs);
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    background: var(--status-info-bg);
    border: 1px solid var(--status-info-border);
    color: var(--status-info);
    font-weight: 600;
  }

  .bt-param-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.4;
  }

  .bt-param-sample {
    max-width: 240px;
    padding: 3px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    word-break: break-all;
    flex-shrink: 0;
  }

  /* Response & Oracle */
  .bt-oracle-card {
    padding: 12px 14px;
    border-radius: var(--radius-lg);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bt-oracle-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bt-oracle-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--status-success);
  }

  .bt-oracle-code {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--status-success-border);
    color: var(--text-primary);
    font-size: var(--text-xs);
    word-break: break-word;
    line-height: 1.45;
  }

  .bt-panel-card {
    padding: 12px 14px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .bt-panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-panel-title {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
  }

  .bt-inline-meta {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .bt-panel-body-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  .bt-table-wrap {
    overflow-x: auto;
  }

  .bt-fields-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--text-xs);
  }

  .bt-fields-table th {
    text-align: left;
    padding: 6px 8px;
    color: var(--text-muted);
    font-weight: 600;
    border-bottom: 1px solid var(--border-default);
    font-size: var(--text-2xs);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .bt-fields-table td {
    padding: 7px 8px;
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    vertical-align: top;
  }

  .bt-fields-table tr:last-child td {
    border-bottom: none;
  }

  .bt-copy-inline {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .bt-copy-inline:hover {
    color: var(--accent-hover);
  }

  .bt-field-sample {
    color: var(--text-muted);
    word-break: break-all;
    max-width: 240px;
  }

  /* Static & Dynamic Blueprints */
  .bt-chip-grid {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .bt-copy-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: opacity var(--transition-fast);
  }

  .bt-copy-chip:hover {
    opacity: 0.85;
  }

  .bt-two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .bt-hint-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .bt-hint-item {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
  }

  .bt-hint-item:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .bt-blueprint-cta-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-inline-list-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .bt-meta-chip {
    padding: 3px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .bt-log-chip {
    padding: 3px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-purple-bg);
    border: 1px solid var(--status-purple-border);
    color: var(--status-purple);
    font-size: var(--text-xs);
  }

  /* Code Preview Card */
  .bt-code-card {
    border-radius: var(--radius-lg);
    background: var(--terminal-bg);
    border: 1px solid var(--border-default);
    overflow: hidden;
  }

  .bt-code-head {
    padding: 8px 12px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-code-title-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bt-code-switcher {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    gap: 2px;
  }

  .bt-code-tab {
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
  }

  .bt-code-tab.active {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .bt-code-pre {
    margin: 0;
    padding: 12px 14px;
    max-height: 320px;
    overflow: auto;
    font-size: var(--text-xs);
    line-height: 1.5;
    color: var(--text-primary);
    white-space: pre;
  }

  /* Pinned Launchpad Footer */
  .bt-launchpad {
    flex-shrink: 0;
    padding: 11px 18px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-default);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .bt-launchpad-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .bt-launchpad-actions {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  @media (max-width: 720px) {
    .bt-idle-steps,
    .bt-two-col {
      grid-template-columns: 1fr;
    }

    .bt-goal-row {
      flex-direction: column;
      align-items: stretch;
    }

    .bt-param-row {
      flex-direction: column;
    }

    .bt-param-sample {
      max-width: 100%;
    }
  }
</style>
