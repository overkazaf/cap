<script>
  import { t } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatBytes, formatTime } from '../lib/format.js'
  import {
    SWARM_4D_PAPER_URL,
    SWARM_AUDIT_DIMENSIONS,
    SWARM_ROLES,
    aiSwarmArchive,
    archiveAndVerifyAISwarm,
    getSwarmRoleMeta,
    loadAISwarmArchive,
  } from '../lib/aiSwarmState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import { previewStageArtifact } from '../lib/stageHandoffState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'

  export let session = null
  export let caseId = ''
  export let compact = false
  export let onFalsificationRerun = null
  export let isZoomed = false
  export let onToggleZoom = null

  const DIMENSION_ICON_MAP = {
    reasoning_depth: 'cpu',
    pattern_recognition: 'radar',
    noise_filtering: 'filter',
    context_integration: 'link',
  }

  const VAULT_GROUPS = [
    { key: 'static', dir: '01-static', icon: 'file-code', tone: 'info' },
    { key: 'dynamic', dir: '02-dynamic', icon: 'smartphone', tone: 'warning' },
    { key: 'algorithm', dir: '03-algorithm', icon: 'cpu', tone: 'purple' },
    { key: 'deployment', dir: '04-deployment', icon: 'globe', tone: 'success' },
    { key: 'verification', dir: 'verification', icon: 'shield-check', tone: 'accent' },
    { key: 'report', dir: 'reports', icon: 'file-text', tone: 'neutral' },
  ]

  const ROLE_ORDER = new Map(SWARM_ROLES.map((r, idx) => [r.id, idx]))
  const PHASE_TO_ROLE = new Map(SWARM_ROLES.map((r) => [r.phase, r.id]))

  let activeView = 'all' // 'all' | 'scorecard' | 'fixation' | 'vault'
  let runLLMCritic = true
  let auditing = false
  let refreshing = false
  let rerunning = false
  let lastError = ''

  let expandedDims = {}
  let hypothesesOpen = true
  let hypothesisFilter = 'all' // 'all' | 'verified' | 'falsified' | 'pending'
  let collapsedVaultGroups = {}
  let vaultPreview = null // { path, relPath, loading, data, error }
  let vaultPreviewGen = 0

  let lastLoadedKey = ''

  $: resolvedCaseId = String(caseId || session?.case_id || '').trim()
  $: sessionArchivePath = String(session?.archive_path || '').trim()
  $: sessionAuditAt = String(session?.last_audit?.audited_at || '').trim()

  $: {
    const loadKey = `${resolvedCaseId}::${sessionArchivePath}::${sessionAuditAt}`
    if (resolvedCaseId && loadKey !== lastLoadedKey) {
      lastLoadedKey = loadKey
      void fetchArchiveQuiet(resolvedCaseId)
    } else if (!resolvedCaseId && lastLoadedKey) {
      lastLoadedKey = ''
    }
  }

  async function fetchArchiveQuiet(targetId) {
    if (!targetId) return
    try {
      await loadAISwarmArchive(targetId)
    } catch (_) {}
  }

  $: activeArchive =
    $aiSwarmArchive &&
    (!resolvedCaseId ||
      !$aiSwarmArchive.manifest?.case_id ||
      $aiSwarmArchive.manifest.case_id === resolvedCaseId) &&
    (!resolvedCaseId ||
      !$aiSwarmArchive.audit?.case_id ||
      $aiSwarmArchive.audit.case_id === resolvedCaseId)
      ? $aiSwarmArchive
      : null

  $: manifest = activeArchive?.manifest || null
  $: audit = activeArchive?.audit || session?.last_audit || null
  $: archiveDir = manifest?.archive_dir || sessionArchivePath || ''
  $: referenceUrl = audit?.reference_url || SWARM_4D_PAPER_URL

  $: hypotheses =
    Array.isArray(audit?.hypotheses) && audit.hypotheses.length > 0
      ? audit.hypotheses
      : Array.isArray(session?.hypotheses)
        ? session.hypotheses
        : []

  $: hasAnyData = Boolean(audit || manifest || archiveDir || hypotheses.length > 0)

  $: orderedDimensions = (() => {
    if (!audit) return []
    const byKey = new Map((audit.dimensions || []).map((d) => [d.dimension, d]))
    return SWARM_AUDIT_DIMENSIONS.map((dim) => {
      const found = byKey.get(dim)
      if (found) return found
      return {
        dimension: dim,
        score: 0,
        status: 'fail',
        evidence: [],
        deficits: [],
      }
    })
  })()

  $: fixationSignals = Array.isArray(audit?.fixation_signals) ? audit.fixation_signals : []
  $: falsificationActions = Array.isArray(audit?.falsification_actions)
    ? audit.falsification_actions
    : []
  $: artifactChecks = Array.isArray(audit?.artifact_checks) ? audit.artifact_checks : []
  $: passedChecksCount = artifactChecks.filter((c) => c.passed).length

  $: hypothesisCounts = {
    all: hypotheses.length,
    verified: hypotheses.filter((h) => h.status === 'verified').length,
    falsified: hypotheses.filter((h) => h.status === 'falsified' || h.status === 'superseded')
      .length,
    pending: hypotheses.filter((h) => h.status === 'proposed' || h.status === 'testing').length,
  }

  $: filteredHypotheses = hypotheses.filter((h) => {
    if (hypothesisFilter === 'verified') return h.status === 'verified'
    if (hypothesisFilter === 'falsified') {
      return h.status === 'falsified' || h.status === 'superseded'
    }
    if (hypothesisFilter === 'pending') {
      return h.status === 'proposed' || h.status === 'testing'
    }
    return true
  })

  $: groupedVault = (() => {
    const items = Array.isArray(manifest?.artifacts) ? manifest.artifacts : []
    const buckets = new Map(VAULT_GROUPS.map((g) => [g.key, []]))
    for (const art of items) {
      const key = buckets.has(art.category) ? art.category : 'report'
      buckets.get(key).push(art)
    }
    return VAULT_GROUPS.map((g) => {
      const files = buckets.get(g.key) || []
      const bytes = files.reduce((acc, f) => acc + (Number(f.size_bytes) || 0), 0)
      return {
        ...g,
        files,
        bytes,
      }
    }).filter((g) => g.files.length > 0)
  })()

  $: falsificationTargetRoles = deriveFalsificationRoles(audit, session)

  $: effectiveFalsificationPrompt = (() => {
    const direct = String(audit?.falsification_prompt || '').trim()
    if (direct) return direct
    if (falsificationActions.length === 0) return ''
    return falsificationActions.map((a, i) => `${i + 1}. ${a}`).join('\n')
  })()

  $: showScorecard = activeView === 'all' || activeView === 'scorecard'
  $: showFixation = activeView === 'all' || activeView === 'fixation'
  $: showHypotheses = activeView === 'all' || activeView === 'fixation'
  $: showVault = activeView === 'all' || activeView === 'vault'

  function deriveFalsificationRoles(auditObj, sessObj) {
    const set = new Set()
    const signals = Array.isArray(auditObj?.fixation_signals) ? auditObj.fixation_signals : []
    for (const sig of signals) {
      if (sig.role && ROLE_ORDER.has(sig.role)) {
        set.add(sig.role)
      } else if (sig.phase && PHASE_TO_ROLE.has(sig.phase)) {
        set.add(PHASE_TO_ROLE.get(sig.phase))
      }
    }
    const checks = Array.isArray(auditObj?.artifact_checks) ? auditObj.artifact_checks : []
    for (const chk of checks) {
      if (!chk.passed) {
        if (chk.category === 'deployment') set.add('service-deployer')
        else if (chk.category === 'workspace') set.add('algo-restorer')
      }
    }
    if (set.size === 0) {
      const laneRoles = Array.isArray(sessObj?.lanes)
        ? sessObj.lanes.map((l) => l.role).filter((r) => ROLE_ORDER.has(r))
        : []
      if (laneRoles.includes('algo-restorer')) set.add('algo-restorer')
      if (laneRoles.includes('service-deployer')) set.add('service-deployer')
      if (set.size === 0) {
        set.add('algo-restorer')
        set.add('service-deployer')
      }
    }
    return [...set].sort((a, b) => (ROLE_ORDER.get(a) ?? 99) - (ROLE_ORDER.get(b) ?? 99))
  }

  function formatRoleList(roles) {
    return roles
      .map((roleId) => {
        const meta = getSwarmRoleMeta(roleId)
        return $t(meta.shortKey)
      })
      .join(' · ')
  }

  function formatSignalTitle(code) {
    const clean = String(code || '').trim().toLowerCase()
    const key = `aiSwarm.auditArchive.fixation.codes.${clean}`
    const translated = $t(key)
    return translated === key ? clean.replace(/_/g, ' ') : translated
  }

  function formatVerdictLabel(verdict) {
    const clean = String(verdict || 'incomplete').trim().toLowerCase()
    const key = `aiSwarm.auditArchive.verdicts.${clean}`
    const translated = $t(key)
    return translated === key ? clean : translated
  }

  function verdictTone(verdict) {
    if (verdict === 'verified') return 'success'
    if (verdict === 'needs_falsification') return 'warning'
    if (verdict === 'fixation_risk') return 'danger'
    return 'neutral'
  }

  function riskTone(level) {
    if (level === 'low') return 'success'
    if (level === 'moderate') return 'warning'
    return 'danger'
  }

  function dimTone(status, score) {
    if (status === 'pass') return 'success'
    if (status === 'warn') return 'warning'
    if (status === 'fail') return 'danger'
    if (score >= 75) return 'success'
    if (score >= 50) return 'warning'
    return 'danger'
  }

  function severityTone(sev) {
    if (sev === 'high') return 'danger'
    if (sev === 'low') return 'info'
    return 'warning'
  }

  function hypothesisTone(status) {
    if (status === 'verified') return 'success'
    if (status === 'falsified') return 'danger'
    if (status === 'testing') return 'info'
    if (status === 'superseded') return 'neutral'
    return 'warning'
  }

  function obfuscationChipTone(tag) {
    const upper = String(tag || '').toUpperCase()
    if (
      upper.includes('COMBINED') ||
      upper.includes('WHITEBOX') ||
      upper.includes('SECURITYGUARD') ||
      upper.includes('PACKED') ||
      upper === 'IS' ||
      upper.includes('INSTRUCTION')
    ) {
      return 'purple'
    }
    if (upper.includes('CFF') || upper.includes('OLLVM') || upper.includes('FLATTEN')) {
      return 'warning'
    }
    return 'info'
  }

  function fileIconForPath(relPath) {
    const lower = String(relPath || '').toLowerCase()
    if (lower.endsWith('.md') || lower.endsWith('.txt')) return 'file-text'
    return 'file-code'
  }

  function joinArchivePath(dir, relPath) {
    const cleanRel = String(relPath || '').replace(/^\/+/, '')
    const cleanDir = String(dir || '').replace(/\/+$/, '')
    if (!cleanDir) return cleanRel
    if (!cleanRel) return cleanDir
    return `${cleanDir}/${cleanRel}`
  }

  function shortSha(sha) {
    const clean = String(sha || '').trim()
    return clean.length > 10 ? clean.slice(0, 10) : clean
  }

  function toggleDimension(dimKey) {
    expandedDims = {
      ...expandedDims,
      [dimKey]: !expandedDims[dimKey],
    }
  }

  function toggleVaultGroup(groupKey) {
    collapsedVaultGroups = {
      ...collapsedVaultGroups,
      [groupKey]: !collapsedVaultGroups[groupKey],
    }
  }

  function openPaperReference() {
    const url = referenceUrl || SWARM_4D_PAPER_URL
    try {
      if (window?.runtime?.BrowserOpenURL) {
        window.runtime.BrowserOpenURL(url)
        return
      }
    } catch (_) {}
    window.open(url, '_blank', 'noopener,noreferrer')
  }

  async function handleArchiveAndVerify() {
    if (!resolvedCaseId || auditing) return
    auditing = true
    lastError = ''
    try {
      const res = await archiveAndVerifyAISwarm(resolvedCaseId, runLLMCritic)
      const nextDir = String(
        res?.manifest?.archive_dir || res?.session?.archive_path || sessionArchivePath || '',
      ).trim()
      const nextAt = String(
        res?.audit?.audited_at || res?.session?.last_audit?.audited_at || sessionAuditAt || '',
      ).trim()
      lastLoadedKey = `${resolvedCaseId}::${nextDir}::${nextAt}`
      const files = res?.manifest?.total_files ?? 0
      const score = res?.audit?.overall_score ?? res?.manifest?.overall_score ?? 0
      toast.success($t('aiSwarm.toast.archiveCompleted', { files, score }))
    } catch (err) {
      const msg = err?.message || String(err)
      lastError = msg
      toast.error($t('aiSwarm.toast.archiveFailed', { error: msg }))
    } finally {
      auditing = false
    }
  }

  async function handleRefreshArchive() {
    if (!resolvedCaseId || refreshing) return
    refreshing = true
    lastError = ''
    try {
      const res = await loadAISwarmArchive(resolvedCaseId)
      if (res?.manifest || res?.audit) {
        toast.info($t('aiSwarm.toast.archiveRefreshed'))
      } else {
        toast.info($t('aiSwarm.toast.archiveNotFound'))
      }
    } catch (err) {
      lastError = err?.message || String(err)
    } finally {
      refreshing = false
    }
  }

  async function handleTriggerFalsification() {
    if (!effectiveFalsificationPrompt || rerunning) return
    if (typeof onFalsificationRerun !== 'function') {
      await copyToClipboard(effectiveFalsificationPrompt, $t('aiSwarm.toast.falsificationCopied'))
      return
    }
    rerunning = true
    try {
      const triggered = await onFalsificationRerun(
        effectiveFalsificationPrompt,
        falsificationTargetRoles,
      )
      if (triggered === true) {
        toast.success(
          $t('aiSwarm.toast.falsificationTriggered', {
            roles: formatRoleList(falsificationTargetRoles),
          }),
        )
      }
    } catch (err) {
      toast.error($t('aiSwarm.toast.startFailed', { error: err?.message || String(err) }))
    } finally {
      rerunning = false
    }
  }

  async function handlePreviewArtifact(fullPath, relPath = '') {
    const clean = String(fullPath || '').trim()
    if (!clean) return
    const gen = ++vaultPreviewGen
    vaultPreview = {
      path: clean,
      relPath: relPath || clean,
      loading: true,
      data: null,
      error: '',
    }
    try {
      const res = await previewStageArtifact(resolvedCaseId, clean)
      if (gen !== vaultPreviewGen) return
      vaultPreview = {
        path: clean,
        relPath: relPath || res?.name || clean,
        loading: false,
        data: res,
        error: res?.error || '',
      }
    } catch (err) {
      if (gen !== vaultPreviewGen) return
      vaultPreview = {
        path: clean,
        relPath: relPath || clean,
        loading: false,
        data: null,
        error: err?.message || String(err),
      }
    }
  }

  function closeVaultPreview() {
    ++vaultPreviewGen
    vaultPreview = null
  }

  async function handleOpenInFinder(targetPath) {
    const clean = String(targetPath || '').trim()
    if (!clean) return
    const opener = window?.go?.wailsgui?.App?.OpenFileInSystem
    if (typeof opener === 'function') {
      try {
        await opener(clean)
        toast.info($t('aiSwarm.auditArchive.vault.openInFinderOk'))
      } catch (err) {
        toast.error(
          $t('aiSwarm.auditArchive.vault.openInFinderFailed', {
            error: err?.message || String(err),
          }),
        )
      }
      return
    }
    await copyToClipboard(clean, $t('aiSwarm.auditArchive.vault.openInFinderFallback'))
  }

  async function handleCopyPath(pathValue) {
    const clean = String(pathValue || '').trim()
    if (!clean) return
    await copyToClipboard(clean, $t('aiSwarm.toast.copiedPath', { path: clean }))
  }

  async function handleCopySha(sha) {
    const clean = String(sha || '').trim()
    if (!clean) return
    await copyToClipboard(clean, $t('aiSwarm.toast.copiedSha', { sha: shortSha(clean) }))
  }

  async function handleCopyPrompt() {
    if (!effectiveFalsificationPrompt) return
    await copyToClipboard(effectiveFalsificationPrompt, $t('aiSwarm.toast.falsificationCopied'))
  }
</script>

<section class="audit-archive-root" class:is-compact={compact} class:is-zoomed={isZoomed}>
  <!-- Action Header -->
  <header class="action-header">
    <div class="header-top-row">
      <div class="header-title-group">
        <span class="header-icon" aria-hidden="true">
          <Icon name="shield-check" size={14} />
        </span>
        <h3 class="header-title">{$t('aiSwarm.auditArchive.title')}</h3>
      </div>

      <div class="header-top-right">
        <button
          type="button"
          class="framework-chip"
          title={$t('aiSwarm.auditArchive.frameworkTooltip', { url: referenceUrl })}
          on:click={openPaperReference}
        >
          <span class="truncate">{$t('aiSwarm.auditArchive.frameworkAttribution')}</span>
          <Icon name="external-link" size={10} />
        </button>

        {#if typeof onToggleZoom === 'function'}
          <button
            type="button"
            class="pane-zoom-btn"
            class:is-zoomed={isZoomed}
            title={isZoomed ? $t('aiSwarm.zoom.restoreTooltip') : $t('aiSwarm.zoom.expandTooltip')}
            aria-label={isZoomed
              ? $t('aiSwarm.zoom.restoreTooltip')
              : $t('aiSwarm.zoom.expandPaneAria', { pane: $t('aiSwarm.zoom.switcher.audit') })}
            on:click={onToggleZoom}
          >
            <Icon name={isZoomed ? 'minimize' : 'maximize'} size={11} />
          </button>
        {/if}
      </div>
    </div>

    <div class="header-controls-row">
      <Button
        variant="primary"
        size="xs"
        icon="shield-check"
        loading={auditing}
        disabled={!resolvedCaseId || refreshing}
        on:click={handleArchiveAndVerify}
      >
        {auditing
          ? $t('aiSwarm.auditArchive.auditingBtn')
          : $t('aiSwarm.auditArchive.archiveAndVerifyBtn')}
      </Button>

      <Button
        variant="secondary"
        size="xs"
        icon="refresh"
        loading={refreshing}
        disabled={!resolvedCaseId || auditing}
        on:click={handleRefreshArchive}
      >
        {refreshing
          ? $t('aiSwarm.auditArchive.refreshingBtn')
          : $t('aiSwarm.auditArchive.refreshBtn')}
      </Button>
    </div>

    <div class="critic-toggle-bar">
      <label class="critic-switch-label" title={$t('aiSwarm.auditArchive.criticToggleTitle')}>
        <input
          type="checkbox"
          class="critic-checkbox"
          bind:checked={runLLMCritic}
          disabled={auditing}
        />
        <span class="switch-track" class:checked={runLLMCritic} aria-hidden="true">
          <span class="switch-thumb"></span>
        </span>
        <span class="critic-label-text">
          <Icon name="sparkles" size={11} />
          <span>{$t('aiSwarm.auditArchive.criticToggleLabel')}</span>
        </span>
      </label>

      {#if !resolvedCaseId}
        <span class="no-case-note">{$t('aiSwarm.auditArchive.noCaseHint')}</span>
      {/if}
    </div>

    {#if lastError}
      <div class="inline-error-strip" role="alert">
        <Icon name="alert-circle" size={12} />
        <span>{lastError}</span>
      </div>
    {/if}
  </header>

  {#if !hasAnyData}
    <!-- Calm Pre-Audit Empty State -->
    <div class="empty-vault-card">
      <div class="empty-icon-ring" aria-hidden="true">
        <Icon name="shield-check" size={18} />
      </div>
      <div class="empty-title">{$t('aiSwarm.auditArchive.empty.title')}</div>
      <p class="empty-desc">{$t('aiSwarm.auditArchive.empty.desc')}</p>
      <Button
        variant="secondary"
        size="xs"
        icon="shield-check"
        loading={auditing}
        disabled={!resolvedCaseId}
        on:click={handleArchiveAndVerify}
      >
        {$t('aiSwarm.auditArchive.empty.cta')}
      </Button>
    </div>
  {:else}
    <!-- Clean Internal Sub-Tabs -->
    <div
      class="sub-tab-strip"
      role="tablist"
      aria-label={$t('aiSwarm.auditArchive.tabs.ariaLabel')}
    >
      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'all'}
        class="sub-tab-btn"
        class:active={activeView === 'all'}
        on:click={() => (activeView = 'all')}
      >
        <span class="truncate">{$t('aiSwarm.auditArchive.tabs.all')}</span>
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'scorecard'}
        class="sub-tab-btn"
        class:active={activeView === 'scorecard'}
        on:click={() => (activeView = 'scorecard')}
      >
        <span class="truncate">{$t('aiSwarm.auditArchive.tabs.scorecard')}</span>
        {#if audit}
          <span class="tab-badge tabular-nums">{audit.overall_score}</span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'fixation'}
        class="sub-tab-btn"
        class:active={activeView === 'fixation'}
        on:click={() => (activeView = 'fixation')}
      >
        <span class="truncate">{$t('aiSwarm.auditArchive.tabs.fixation')}</span>
        {#if fixationSignals.length > 0}
          <span class="tab-badge tone-warn tabular-nums">{fixationSignals.length}</span>
        {:else if hypotheses.length > 0}
          <span class="tab-badge tabular-nums">{hypotheses.length}</span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'vault'}
        class="sub-tab-btn"
        class:active={activeView === 'vault'}
        on:click={() => (activeView = 'vault')}
      >
        <span class="truncate">{$t('aiSwarm.auditArchive.tabs.vault')}</span>
        {#if manifest?.total_files}
          <span class="tab-badge tabular-nums">{manifest.total_files}</span>
        {/if}
      </button>
    </div>

    <div class="sections-stack">
      <!-- Section 1: 4-Dimensional Verification Scorecard -->
      {#if showScorecard && audit}
        <section class="panel-card">
          <div class="card-bar">
            <div class="card-bar-left">
              <span class="section-icon tone-accent" aria-hidden="true">
                <Icon name="layers" size={13} />
              </span>
              <span class="card-title">{$t('aiSwarm.auditArchive.scorecard.title')}</span>
            </div>
            <span class="tonal-pill t-{verdictTone(audit.overall_verdict)}">
              <span class="pill-dot"></span>
              <span>{formatVerdictLabel(audit.overall_verdict)}</span>
            </span>
          </div>

          <div class="card-body">
            <!-- Executive Strip: Overall Score + Anti-Fixation Risk Meter -->
            <div class="exec-kpi-grid">
              <div class="kpi-tile">
                <div class="kpi-top">
                  <span class="kpi-label">{$t('aiSwarm.auditArchive.scorecard.overallScore')}</span>
                  <span class="kpi-value tabular-nums t-{verdictTone(audit.overall_verdict)}">
                    {audit.overall_score}<span class="kpi-denom">/100</span>
                  </span>
                </div>
                <div class="meter-track" aria-hidden="true">
                  <div
                    class="meter-fill f-{verdictTone(audit.overall_verdict)}"
                    style="width: {audit.overall_score}%"
                  ></div>
                </div>
                <div class="kpi-foot">
                  {#if audit.auditor_model && !audit.fallback}
                    <span class="mono truncate">
                      {$t('aiSwarm.auditArchive.scorecard.modelTag', {
                        model: audit.auditor_model,
                      })}
                    </span>
                  {:else}
                    <span>{$t('aiSwarm.auditArchive.scorecard.deterministicTag')}</span>
                  {/if}
                </div>
              </div>

              <div class="kpi-tile">
                <div class="kpi-top">
                  <span class="kpi-label">{$t('aiSwarm.auditArchive.scorecard.fixationRisk')}</span>
                  <span class="tonal-pill compact-pill t-{riskTone(audit.fixation_risk_level)}">
                    {$t(`aiSwarm.auditArchive.riskLevels.${audit.fixation_risk_level}`)}
                  </span>
                </div>
                <div class="meter-track" aria-hidden="true">
                  <div
                    class="meter-fill f-{riskTone(audit.fixation_risk_level)}"
                    style="width: {audit.fixation_risk_score}%"
                  ></div>
                </div>
                <div class="kpi-foot">
                  <span class="tabular-nums">{audit.fixation_risk_score}/100</span>
                  <span class="muted-sep">·</span>
                  <span>{$t('aiSwarm.auditArchive.scorecard.lowerIsBetter')}</span>
                </div>
              </div>
            </div>

            {#if audit.audited_at}
              <div class="audit-meta-line">
                <Icon name="clock" size={11} />
                <span>
                  {$t('aiSwarm.auditArchive.scorecard.auditedAt', {
                    time: formatTime(audit.audited_at),
                  })}
                </span>
              </div>
            {/if}

            <!-- 4 Paper Dimensions -->
            <div class="dim-list">
              {#each orderedDimensions as dim (dim.dimension)}
                {@const tone = dimTone(dim.status, dim.score)}
                {@const isOpen = Boolean(expandedDims[dim.dimension])}
                <div class="dim-row" class:expanded={isOpen}>
                  <button
                    type="button"
                    class="dim-trigger"
                    aria-expanded={isOpen}
                    on:click={() => toggleDimension(dim.dimension)}
                  >
                    <div class="dim-head-row">
                      <div class="dim-title-wrap">
                        <span class="dim-icon t-{tone}" aria-hidden="true">
                          <Icon name={DIMENSION_ICON_MAP[dim.dimension] || 'layers'} size={12} />
                        </span>
                        <span class="dim-name">
                          {$t(`aiSwarm.auditArchive.dimensions.${dim.dimension}.title`)}
                        </span>
                      </div>

                      <div class="dim-right-meta">
                        <span class="dim-score tabular-nums">{dim.score}</span>
                        <span class="tonal-pill compact-pill t-{tone}">
                          {$t(`aiSwarm.auditArchive.dimStatus.${dim.status}`)}
                        </span>
                        <span class="dim-chevron" aria-hidden="true">
                          <Icon name={isOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                        </span>
                      </div>
                    </div>

                    <div class="dim-bar-wrap" aria-hidden="true">
                      <div class="meter-track thin">
                        <div class="meter-fill f-{tone}" style="width: {dim.score}%"></div>
                      </div>
                    </div>

                    {#if dim.evidence.length > 0 || dim.deficits.length > 0}
                      <div class="dim-counts-row">
                        {#if dim.evidence.length > 0}
                          <span class="micro-count t-success">
                            {$t('aiSwarm.auditArchive.scorecard.evidenceCount', {
                              count: dim.evidence.length,
                            })}
                          </span>
                        {/if}
                        {#if dim.deficits.length > 0}
                          <span class="micro-count t-warning">
                            {$t('aiSwarm.auditArchive.scorecard.deficitsCount', {
                              count: dim.deficits.length,
                            })}
                          </span>
                        {/if}
                      </div>
                    {/if}
                  </button>

                  {#if isOpen}
                    <div class="dim-details">
                      <p class="dim-desc">
                        {$t(`aiSwarm.auditArchive.dimensions.${dim.dimension}.desc`)}
                      </p>

                      {#if dim.evidence.length > 0}
                        <div class="detail-group">
                          <div class="detail-label t-success">
                            <Icon name="check-circle" size={11} />
                            <span>{$t('aiSwarm.auditArchive.scorecard.evidenceLabel')}</span>
                          </div>
                          <ul class="detail-bullets">
                            {#each dim.evidence as evItem, idx (`ev-${dim.dimension}-${idx}`)}
                              <li>{evItem}</li>
                            {/each}
                          </ul>
                        </div>
                      {/if}

                      {#if dim.deficits.length > 0}
                        <div class="detail-group">
                          <div class="detail-label t-warning">
                            <Icon name="alert-triangle" size={11} />
                            <span>{$t('aiSwarm.auditArchive.scorecard.deficitsLabel')}</span>
                          </div>
                          <ul class="detail-bullets">
                            {#each dim.deficits as defItem, idx (`def-${dim.dimension}-${idx}`)}
                              <li>{defItem}</li>
                            {/each}
                          </ul>
                        </div>
                      {/if}

                      {#if dim.evidence.length === 0 && dim.deficits.length === 0}
                        <p class="detail-empty">{$t('aiSwarm.auditArchive.scorecard.noDetails')}</p>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>

            <!-- Obfuscation Profile Chips -->
            {#if audit.obfuscation_profile.length > 0}
              <div class="obf-section">
                <div class="sub-label">
                  <Icon name="shield" size={11} />
                  <span>{$t('aiSwarm.auditArchive.scorecard.obfuscationProfile')}</span>
                </div>
                <div class="chip-wrap">
                  {#each audit.obfuscation_profile as tag, idx (`obf-${idx}`)}
                    <span class="tonal-pill compact-pill mono t-{obfuscationChipTone(tag)}">
                      {tag}
                    </span>
                  {/each}
                </div>
              </div>
            {/if}
          </div>
        </section>
      {/if}

      <!-- Section 2: Narrative Fixation Signals & Falsification -->
      {#if showFixation && audit}
        <section class="panel-card">
          <div class="card-bar">
            <div class="card-bar-left">
              <span
                class="section-icon"
                class:tone-success={fixationSignals.length === 0}
                class:tone-warning={fixationSignals.length > 0 &&
                  audit.fixation_risk_level !== 'high'}
                class:tone-danger={audit.fixation_risk_level === 'high'}
                aria-hidden="true"
              >
                <Icon
                  name={fixationSignals.length === 0 ? 'shield-check' : 'alert-triangle'}
                  size={13}
                />
              </span>
              <span class="card-title">{$t('aiSwarm.auditArchive.fixation.title')}</span>
            </div>

            {#if fixationSignals.length > 0}
              <span class="tonal-pill compact-pill t-{riskTone(audit.fixation_risk_level)}">
                {$t('aiSwarm.auditArchive.fixation.signalCount', {
                  count: fixationSignals.length,
                })}
              </span>
            {/if}
          </div>

          <div class="card-body">
            {#if fixationSignals.length === 0}
              <div class="clean-fixation-banner">
                <Icon name="shield-check" size={14} />
                <span>{$t('aiSwarm.auditArchive.fixation.cleanBanner')}</span>
              </div>
            {:else}
              <div class="signal-list">
                {#each fixationSignals as sig, idx (`sig-${sig.code}-${idx}`)}
                  {@const sTone = severityTone(sig.severity)}
                  <article class="signal-card tone-surface-{sTone}">
                    <div class="signal-head">
                      <span class="signal-title">{formatSignalTitle(sig.code)}</span>
                      <div class="signal-tags">
                        <span class="tonal-pill compact-pill t-{sTone}">
                          {$t(`aiSwarm.auditArchive.fixation.severity.${sig.severity}`)}
                        </span>
                        {#if sig.role}
                          <span class="tonal-pill compact-pill t-neutral">
                            {$t(getSwarmRoleMeta(sig.role).shortKey)}
                          </span>
                        {:else if sig.phase > 0}
                          <span class="tonal-pill compact-pill t-neutral">
                            {$t('aiSwarm.auditArchive.fixation.phaseBadge', { phase: sig.phase })}
                          </span>
                        {/if}
                      </div>
                    </div>

                    {#if sig.detail}
                      <p class="signal-detail">{sig.detail}</p>
                    {/if}

                    {#if sig.remedy}
                      <div class="signal-remedy">
                        <span class="remedy-tag">
                          <Icon name="arrow-right" size={10} />
                          <span>{$t('aiSwarm.auditArchive.fixation.remedyLabel')}:</span>
                        </span>
                        <span class="remedy-text">{sig.remedy}</span>
                      </div>
                    {/if}
                  </article>
                {/each}
              </div>
            {/if}

            {#if falsificationActions.length > 0 || effectiveFalsificationPrompt}
              <div class="falsification-box">
                <div class="falsification-head">
                  <div class="sub-label">
                    <Icon name="git-branch" size={12} />
                    <span>{$t('aiSwarm.auditArchive.fixation.actionsTitle')}</span>
                  </div>
                  {#if effectiveFalsificationPrompt}
                    <button
                      type="button"
                      class="subtle-micro-btn"
                      on:click={handleCopyPrompt}
                    >
                      <Icon name="copy" size={10} />
                      <span>{$t('aiSwarm.auditArchive.fixation.copyPromptBtn')}</span>
                    </button>
                  {/if}
                </div>

                {#if falsificationActions.length > 0}
                  <ul class="detail-bullets">
                    {#each falsificationActions as action, idx (`fact-${idx}`)}
                      <li>{action}</li>
                    {/each}
                  </ul>
                {/if}

                <div class="falsification-footer">
                  <span class="target-roles-hint">
                    {$t('aiSwarm.auditArchive.fixation.targetRolesHint', {
                      roles: formatRoleList(falsificationTargetRoles),
                    })}
                  </span>

                  <Button
                    variant="secondary"
                    size="xs"
                    icon="git-branch"
                    loading={rerunning}
                    disabled={!effectiveFalsificationPrompt}
                    on:click={handleTriggerFalsification}
                  >
                    {rerunning
                      ? $t('aiSwarm.auditArchive.fixation.rerunningBtn')
                      : $t('aiSwarm.auditArchive.fixation.rerunBtn')}
                  </Button>
                </div>
              </div>
            {/if}
          </div>
        </section>
      {/if}

      <!-- Section 3: Explicit Hypothesis Ledger (Collapsible) -->
      {#if showHypotheses && (hypotheses.length > 0 || audit)}
        <section class="panel-card">
          <button
            type="button"
            class="card-bar collapsible-bar"
            aria-expanded={hypothesesOpen}
            title={hypothesesOpen
              ? $t('aiSwarm.auditArchive.hypotheses.collapse')
              : $t('aiSwarm.auditArchive.hypotheses.expand')}
            on:click={() => (hypothesesOpen = !hypothesesOpen)}
          >
            <div class="card-bar-left">
              <span class="section-icon tone-info" aria-hidden="true">
                <Icon name="target" size={13} />
              </span>
              <span class="card-title">{$t('aiSwarm.auditArchive.hypotheses.title')}</span>
              <span class="tonal-pill compact-pill t-neutral tabular-nums">
                {$t('aiSwarm.auditArchive.hypotheses.count', { count: hypotheses.length })}
              </span>
            </div>

            <span class="collapse-indicator" aria-hidden="true">
              <Icon name={hypothesesOpen ? 'chevron-down' : 'chevron-right'} size={13} />
            </span>
          </button>

          {#if hypothesesOpen}
            <div class="card-body">
              {#if hypotheses.length === 0}
                <p class="empty-inline">{$t('aiSwarm.auditArchive.hypotheses.empty')}</p>
              {:else}
                <div
                  class="filter-chip-row"
                  role="tablist"
                  aria-label={$t('aiSwarm.auditArchive.hypotheses.filterAria')}
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={hypothesisFilter === 'all'}
                    class="filter-chip"
                    class:active={hypothesisFilter === 'all'}
                    on:click={() => (hypothesisFilter = 'all')}
                  >
                    <span>{$t('aiSwarm.auditArchive.hypotheses.filterAll')}</span>
                    <span class="chip-num tabular-nums">{hypothesisCounts.all}</span>
                  </button>

                  <button
                    type="button"
                    role="tab"
                    aria-selected={hypothesisFilter === 'verified'}
                    class="filter-chip"
                    class:active={hypothesisFilter === 'verified'}
                    on:click={() => (hypothesisFilter = 'verified')}
                  >
                    <span>{$t('aiSwarm.auditArchive.hypotheses.filterVerified')}</span>
                    <span class="chip-num tabular-nums">{hypothesisCounts.verified}</span>
                  </button>

                  <button
                    type="button"
                    role="tab"
                    aria-selected={hypothesisFilter === 'falsified'}
                    class="filter-chip"
                    class:active={hypothesisFilter === 'falsified'}
                    on:click={() => (hypothesisFilter = 'falsified')}
                  >
                    <span>{$t('aiSwarm.auditArchive.hypotheses.filterFalsified')}</span>
                    <span class="chip-num tabular-nums">{hypothesisCounts.falsified}</span>
                  </button>

                  <button
                    type="button"
                    role="tab"
                    aria-selected={hypothesisFilter === 'pending'}
                    class="filter-chip"
                    class:active={hypothesisFilter === 'pending'}
                    on:click={() => (hypothesisFilter = 'pending')}
                  >
                    <span>{$t('aiSwarm.auditArchive.hypotheses.filterPending')}</span>
                    <span class="chip-num tabular-nums">{hypothesisCounts.pending}</span>
                  </button>
                </div>

                {#if filteredHypotheses.length === 0}
                  <p class="empty-inline">{$t('aiSwarm.auditArchive.hypotheses.emptyFiltered')}</p>
                {:else}
                  <div class="hypothesis-list">
                    {#each filteredHypotheses as hyp (hyp.id)}
                      {@const hTone = hypothesisTone(hyp.status)}
                      <article class="hypothesis-card">
                        <div class="hyp-meta-row">
                          <span class="tonal-pill compact-pill t-{hTone}">
                            {$t(`aiSwarm.auditArchive.hypotheses.status.${hyp.status}`)}
                          </span>

                          {#if hyp.role}
                            <span class="tonal-pill compact-pill t-neutral">
                              {$t(getSwarmRoleMeta(hyp.role).shortKey)}
                            </span>
                          {/if}

                          {#if hyp.confidence > 0}
                            <span class="hyp-conf tabular-nums">
                              {$t('aiSwarm.auditArchive.hypotheses.confidence', {
                                pct: Math.round(hyp.confidence * 100),
                              })}
                            </span>
                          {/if}

                          {#if hyp.backtrack_from_id}
                            <span class="hyp-backtrack mono">
                              <Icon name="undo" size={10} />
                              <span>
                                {$t('aiSwarm.auditArchive.hypotheses.backtrackFrom', {
                                  id: hyp.backtrack_from_id,
                                })}
                              </span>
                            </span>
                          {/if}
                        </div>

                        <p class="hyp-claim">{hyp.claim}</p>

                        {#if hyp.supporting_evidence.length > 0}
                          <div class="hyp-ev-block">
                            <span class="hyp-ev-label t-success">
                              <Icon name="check" size={10} />
                              <span>{$t('aiSwarm.auditArchive.hypotheses.supportingLabel')}</span>
                            </span>
                            <ul class="hyp-ev-list">
                              {#each hyp.supporting_evidence as item, idx (`sup-${hyp.id}-${idx}`)}
                                <li>{item}</li>
                              {/each}
                            </ul>
                          </div>
                        {/if}

                        {#if hyp.counter_evidence.length > 0}
                          <div class="hyp-ev-block">
                            <span class="hyp-ev-label t-danger">
                              <Icon name="x-circle" size={10} />
                              <span>{$t('aiSwarm.auditArchive.hypotheses.counterLabel')}</span>
                            </span>
                            <ul class="hyp-ev-list">
                              {#each hyp.counter_evidence as item, idx (`cnt-${hyp.id}-${idx}`)}
                                <li>{item}</li>
                              {/each}
                            </ul>
                          </div>
                        {/if}

                        {#if hyp.falsification_test}
                          <div class="hyp-test-strip">
                            <span class="hyp-test-label">
                              <Icon name="target" size={10} />
                              <span>
                                {$t('aiSwarm.auditArchive.hypotheses.falsificationTestLabel')}:
                              </span>
                            </span>
                            <span class="hyp-test-val">{hyp.falsification_test}</span>
                          </div>
                        {/if}
                      </article>
                    {/each}
                  </div>
                {/if}
              {/if}
            </div>
          {/if}
        </section>
      {/if}

      <!-- Section 4: Artifact Checks & Structured Case Archive Vault -->
      {#if showVault && (manifest || archiveDir || artifactChecks.length > 0)}
        <section class="panel-card">
          <div class="card-bar">
            <div class="card-bar-left">
              <span class="section-icon tone-success" aria-hidden="true">
                <Icon name="box" size={13} />
              </span>
              <span class="card-title">{$t('aiSwarm.auditArchive.vault.title')}</span>
            </div>

            {#if manifest}
              <span class="tonal-pill compact-pill t-success">
                <Icon name="check-circle" size={10} />
                <span>{$t('aiSwarm.auditArchive.vault.verifiedTag')}</span>
              </span>
            {/if}
          </div>

          <div class="card-body">
            <!-- Archive Directory Banner -->
            {#if archiveDir}
              <div class="vault-dir-box">
                <div class="vault-dir-top">
                  <span class="sub-label">
                    <Icon name="folder" size={11} />
                    <span>{$t('aiSwarm.auditArchive.vault.archiveDirLabel')}</span>
                  </span>
                  {#if manifest}
                    <div class="vault-summary-chips tabular-nums">
                      <span>
                        {$t('aiSwarm.auditArchive.vault.filesCount', {
                          count: manifest.total_files,
                        })}
                      </span>
                      <span class="muted-sep">·</span>
                      <span>{formatBytes(manifest.total_bytes)}</span>
                    </div>
                  {/if}
                </div>

                <div class="copy-path-row">
                  <code
                    class="mono truncate"
                    class:privacy-blur-target={$privacyConfig.enabled}
                    title={maskTooltipPath(archiveDir, $privacyConfig, { isDir: true })}
                  >{maskLocalPath(archiveDir, $privacyConfig, { isDir: true })}</code>
                  <button
                    type="button"
                    class="icon-action-btn"
                    title={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                    aria-label={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                    on:click={() => handleOpenInFinder(archiveDir)}
                  >
                    <Icon name="folder" size={11} />
                  </button>
                  <button
                    type="button"
                    class="icon-action-btn"
                    title={$t('aiSwarm.auditArchive.vault.copyDirBtn')}
                    aria-label={$t('aiSwarm.auditArchive.vault.copyDirBtn')}
                    on:click={() => handleCopyPath(archiveDir)}
                  >
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              </div>
            {/if}

            <!-- Hard Artifact Checks -->
            {#if artifactChecks.length > 0}
              <div class="vault-subsection">
                <div class="subsection-head">
                  <span class="sub-label">
                    <Icon name="check-circle" size={11} />
                    <span>{$t('aiSwarm.auditArchive.vault.checksTitle')}</span>
                  </span>
                  <span
                    class="tonal-pill compact-pill tabular-nums"
                    class:t-success={passedChecksCount === artifactChecks.length}
                    class:t-warning={passedChecksCount < artifactChecks.length}
                  >
                    {$t('aiSwarm.auditArchive.vault.checksSummary', {
                      passed: passedChecksCount,
                      total: artifactChecks.length,
                    })}
                  </span>
                </div>

                <div class="checks-list">
                  {#each artifactChecks as chk, idx (`chk-${chk.path}-${idx}`)}
                    <div class="check-card" class:failed={!chk.passed}>
                      <div class="check-top-row">
                        <span
                          class="check-state-icon"
                          class:t-success={chk.passed}
                          class:t-danger={!chk.passed}
                          aria-hidden="true"
                        >
                          <Icon name={chk.passed ? 'check-circle' : 'alert-triangle'} size={12} />
                        </span>
                        <code
                          class="check-path mono truncate"
                          class:privacy-blur-target={$privacyConfig.enabled}
                          title={maskTooltipPath(chk.path, $privacyConfig, { isDir: false })}
                        >{maskLocalPath(chk.path, $privacyConfig, { isDir: false })}</code>
                        <span class="tonal-pill compact-pill t-neutral">
                          {$t(`aiSwarm.auditArchive.vault.checkCategories.${chk.category}`) ===
                          `aiSwarm.auditArchive.vault.checkCategories.${chk.category}`
                            ? chk.category
                            : $t(`aiSwarm.auditArchive.vault.checkCategories.${chk.category}`)}
                        </span>
                      </div>

                      <div class="check-badges-row">
                        <span
                          class="tonal-pill compact-pill"
                          class:t-success={chk.syntax_ok}
                          class:t-danger={!chk.syntax_ok}
                        >
                          {chk.syntax_ok
                            ? $t('aiSwarm.auditArchive.vault.syntaxOk')
                            : $t('aiSwarm.auditArchive.vault.syntaxFail')}
                        </span>

                        {#if chk.placeholders.length > 0}
                          <span class="tonal-pill compact-pill t-warning">
                            {$t('aiSwarm.auditArchive.vault.placeholdersTag', {
                              count: chk.placeholders.length,
                            })}
                          </span>
                        {/if}

                        {#if chk.size_bytes > 0}
                          <span class="file-meta-text tabular-nums">
                            {formatBytes(chk.size_bytes)}
                          </span>
                        {/if}

                        {#if chk.sha256}
                          <button
                            type="button"
                            class="sha-chip mono"
                            title={$t('aiSwarm.auditArchive.vault.shaTitle', { sha: chk.sha256 })}
                            on:click={() => handleCopySha(chk.sha256)}
                          >
                            {shortSha(chk.sha256)}
                          </button>
                        {/if}
                      </div>

                      {#if chk.placeholders.length > 0}
                        <div class="check-issues-line">
                          <span class="issue-k">
                            {$t('aiSwarm.auditArchive.vault.placeholdersLabel')}
                          </span>
                          <span class="mono">{chk.placeholders.join(', ')}</span>
                        </div>
                      {/if}

                      {#if chk.issues.length > 0}
                        <div class="check-issues-line">
                          <span class="issue-k">{$t('aiSwarm.auditArchive.vault.issuesLabel')}</span>
                          <span>{maskPathsInText(chk.issues.join(' · '), $privacyConfig)}</span>
                        </div>
                      {/if}
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Grouped Archive Tree -->
            {#if manifest}
              <div class="vault-subsection">
                <div class="subsection-head">
                  <span class="sub-label">
                    <Icon name="folder" size={11} />
                    <span>{$t('aiSwarm.auditArchive.vault.treeTitle')}</span>
                  </span>
                </div>

                {#if groupedVault.length === 0}
                  <p class="empty-inline">{$t('aiSwarm.auditArchive.vault.treeEmpty')}</p>
                {:else}
                  <div class="vault-tree">
                    {#each groupedVault as group (group.key)}
                      {@const isExpanded = !collapsedVaultGroups[group.key]}
                      <div class="vault-group">
                        <button
                          type="button"
                          class="vault-group-head"
                          aria-expanded={isExpanded}
                          on:click={() => toggleVaultGroup(group.key)}
                        >
                          <div class="vault-group-left">
                            <span class="group-chevron" aria-hidden="true">
                              <Icon name={isExpanded ? 'chevron-down' : 'chevron-right'} size={11} />
                            </span>
                            <span class="group-icon t-{group.tone}" aria-hidden="true">
                              <Icon name={group.icon} size={12} />
                            </span>
                            <code class="group-dir mono">{group.dir}/</code>
                            <span class="group-label truncate">
                              {$t(`aiSwarm.auditArchive.vault.groups.${group.key}`)}
                            </span>
                          </div>

                          <span class="group-meta tabular-nums">
                            {group.files.length} · {formatBytes(group.bytes)}
                          </span>
                        </button>

                        {#if isExpanded}
                          <div class="vault-files">
                            {#each group.files as file (file.rel_path)}
                              {@const fullPath = joinArchivePath(archiveDir, file.rel_path)}
                              <div class="vault-file-row">
                                <div class="file-main-line">
                                  <span class="file-icon" aria-hidden="true">
                                    <Icon name={fileIconForPath(file.rel_path)} size={11} />
                                  </span>
                                  <code class="file-rel mono truncate" title={file.rel_path}>
                                    {file.rel_path}
                                  </code>
                                  {#if file.verified}
                                    <span
                                      class="verified-mark t-success"
                                      title={$t('aiSwarm.auditArchive.vault.verifiedTag')}
                                      aria-label={$t('aiSwarm.auditArchive.vault.verifiedTag')}
                                    >
                                      <Icon name="check" size={11} />
                                    </span>
                                  {/if}
                                  <button
                                    type="button"
                                    class="icon-action-btn"
                                    title={$t('aiSwarm.auditArchive.vault.previewBtn')}
                                    aria-label={$t('aiSwarm.auditArchive.vault.previewBtn')}
                                    on:click={() => handlePreviewArtifact(fullPath, file.rel_path)}
                                  >
                                    <Icon name="eye" size={10} />
                                  </button>
                                  <button
                                    type="button"
                                    class="icon-action-btn"
                                    title={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                                    aria-label={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                                    on:click={() => handleOpenInFinder(fullPath)}
                                  >
                                    <Icon name="folder" size={10} />
                                  </button>
                                  <button
                                    type="button"
                                    class="icon-action-btn"
                                    title={$t('aiSwarm.auditArchive.vault.copyPathBtn')}
                                    aria-label={$t('aiSwarm.auditArchive.vault.copyPathBtn')}
                                    on:click={() => handleCopyPath(fullPath)}
                                  >
                                    <Icon name="copy" size={10} />
                                  </button>
                                </div>

                                <div class="file-sub-line">
                                  <span class="file-meta-text tabular-nums">
                                    {formatBytes(file.size_bytes)}
                                  </span>
                                  {#if file.sha256}
                                    <button
                                      type="button"
                                      class="sha-chip mono"
                                      title={$t('aiSwarm.auditArchive.vault.shaTitle', {
                                        sha: file.sha256,
                                      })}
                                      aria-label={$t('aiSwarm.auditArchive.vault.copyShaBtn')}
                                      on:click={() => handleCopySha(file.sha256)}
                                    >
                                      {shortSha(file.sha256)}
                                    </button>
                                  {/if}
                                </div>
                              </div>
                            {/each}
                          </div>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {/if}

                {#if vaultPreview}
                  <div class="vault-preview-panel">
                    <div class="vault-preview-head">
                      <div class="vault-preview-title">
                        <Icon name="eye" size={11} />
                        <span class="sub-label">{$t('aiSwarm.auditArchive.vault.previewTitle')}</span>
                        <code
                          class="mono truncate vault-preview-file"
                          title={maskTooltipPath(vaultPreview.path, $privacyConfig, { isDir: false })}
                        >
                          {maskLocalPath(vaultPreview.relPath, $privacyConfig, { isDir: false })}
                        </code>
                        {#if vaultPreview.data?.truncated}
                          <span class="tonal-pill compact-pill t-warning">
                            {$t('aiSwarm.auditArchive.vault.previewTruncated')}
                          </span>
                        {/if}
                      </div>
                      <div class="vault-preview-actions">
                        <button
                          type="button"
                          class="icon-action-btn"
                          title={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                          aria-label={$t('aiSwarm.auditArchive.vault.openInFinderBtn')}
                          on:click={() => handleOpenInFinder(vaultPreview.path)}
                        >
                          <Icon name="folder" size={11} />
                        </button>
                        <button
                          type="button"
                          class="icon-action-btn"
                          title={$t('aiSwarm.auditArchive.vault.closePreview')}
                          aria-label={$t('aiSwarm.auditArchive.vault.closePreview')}
                          on:click={closeVaultPreview}
                        >
                          <Icon name="x" size={11} />
                        </button>
                      </div>
                    </div>

                    {#if vaultPreview.loading}
                      <p class="vault-preview-status">{$t('aiSwarm.auditArchive.vault.previewLoading')}</p>
                    {:else if vaultPreview.error}
                      <p class="vault-preview-status is-error">
                        {maskPathsInText(vaultPreview.error, $privacyConfig)}
                      </p>
                    {:else if vaultPreview.data?.unavailable}
                      <p class="vault-preview-status">{$t('aiSwarm.auditArchive.vault.previewUnavailable')}</p>
                    {:else if vaultPreview.data?.is_binary}
                      <p class="vault-preview-status">
                        {$t('aiSwarm.auditArchive.vault.previewBinary', {
                          size: formatBytes(vaultPreview.data.size_bytes || 0),
                        })}
                      </p>
                    {:else if !vaultPreview.data?.content}
                      <p class="vault-preview-status">{$t('aiSwarm.auditArchive.vault.previewEmpty')}</p>
                    {:else}
                      <pre class="vault-preview-code mono">{maskPathsInText(vaultPreview.data.content, $privacyConfig)}</pre>
                    {/if}
                  </div>
                {/if}
              </div>
            {/if}
          </div>
        </section>
      {/if}
    </div>
  {/if}
</section>

<style>
  .audit-archive-root {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
    max-width: 100%;
    color: var(--text-primary);
  }

  /* Action Header */
  .action-header {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .header-top-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .header-title-group {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .header-icon {
    display: inline-flex;
    align-items: center;
    color: var(--status-success);
    flex-shrink: 0;
  }

  .header-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .framework-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 100%;
    height: 20px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .framework-chip:hover {
    background: color-mix(in srgb, var(--text-primary) 9%, transparent);
    color: var(--text-primary);
  }

  .header-top-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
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

  @media (min-width: 860px) {
    .audit-archive-root.is-zoomed .dim-list {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      align-items: start;
      gap: 8px;
    }
  }

  .header-controls-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .critic-toggle-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .critic-switch-label {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
    user-select: none;
    min-width: 0;
  }

  .critic-checkbox {
    position: absolute;
    opacity: 0;
    width: 1px;
    height: 1px;
    pointer-events: none;
  }

  .switch-track {
    position: relative;
    display: inline-flex;
    align-items: center;
    width: 26px;
    height: 15px;
    padding: 2px;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 16%, transparent);
    transition: background var(--transition-fast);
    flex-shrink: 0;
  }

  .critic-checkbox:focus-visible + .switch-track {
    box-shadow: var(--focus-ring);
  }

  .switch-track.checked {
    background: color-mix(in srgb, var(--status-success) 72%, var(--accent));
  }

  .switch-thumb {
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: var(--text-primary);
    transform: translateX(0);
    transition: transform var(--transition-fast);
  }

  .switch-track.checked .switch-thumb {
    transform: translateX(11px);
    background: var(--text-inverse);
  }

  .critic-label-text {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .no-case-note {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .inline-error-strip {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-danger) 10%, transparent);
    color: var(--status-danger);
    font-size: 11px;
    line-height: 1.45;
    word-break: break-word;
  }

  /* Pre-Audit Empty Card */
  .empty-vault-card {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    padding: 20px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .empty-icon-ring {
    width: 34px;
    height: 34px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: color-mix(in srgb, var(--status-success) 10%, transparent);
    color: var(--status-success);
  }

  .empty-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .empty-desc {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.55;
    max-width: 340px;
  }

  /* Segmented Sub-Tab Strip */
  .sub-tab-strip {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 3px;
    padding: 3px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    border: 1px solid var(--border-subtle);
  }

  .sub-tab-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 24px;
    padding: 0 5px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    min-width: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .sub-tab-btn:hover {
    color: var(--text-primary);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
  }

  .sub-tab-btn.active {
    background: var(--bg-elevated);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .tab-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 16px;
    height: 15px;
    padding: 0 4px;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-secondary);
    font-size: 9.5px;
    font-weight: 600;
    flex-shrink: 0;
  }

  .tab-badge.tone-warn {
    background: color-mix(in srgb, var(--status-warning) 16%, transparent);
    color: var(--status-warning);
  }

  /* Sections Stack & Cards */
  .sections-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }

  .panel-card {
    display: flex;
    flex-direction: column;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    overflow: hidden;
    min-width: 0;
  }

  .card-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 8px 11px;
    min-height: 34px;
    background: transparent;
    border: none;
    width: 100%;
    text-align: left;
  }

  .collapsible-bar {
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .collapsible-bar:hover {
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
  }

  .card-bar-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .card-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .section-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .section-icon.tone-accent {
    color: var(--accent);
  }

  .section-icon.tone-info {
    color: var(--status-info);
  }

  .section-icon.tone-success {
    color: var(--status-success);
  }

  .section-icon.tone-warning {
    color: var(--status-warning);
  }

  .section-icon.tone-danger {
    color: var(--status-danger);
  }

  .collapse-indicator {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .card-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px 11px;
    border-top: 1px solid var(--border-subtle);
    min-width: 0;
  }

  /* Tonal Pills */
  .tonal-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    font-size: 10.5px;
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .tonal-pill.compact-pill {
    height: 18px;
    padding: 0 6px;
    font-size: 10px;
  }

  .pill-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    flex-shrink: 0;
  }

  .tonal-pill.t-neutral {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-secondary);
  }

  .tonal-pill.t-success {
    background: color-mix(in srgb, var(--status-success) 12%, transparent);
    color: var(--status-success);
  }

  .tonal-pill.t-warning {
    background: color-mix(in srgb, var(--status-warning) 13%, transparent);
    color: var(--status-warning);
  }

  .tonal-pill.t-danger {
    background: color-mix(in srgb, var(--status-danger) 13%, transparent);
    color: var(--status-danger);
  }

  .tonal-pill.t-info {
    background: color-mix(in srgb, var(--status-info) 12%, transparent);
    color: var(--status-info);
  }

  .tonal-pill.t-purple {
    background: color-mix(in srgb, var(--status-purple) 13%, transparent);
    color: var(--status-purple);
  }

  /* Tone text helpers */
  .t-success {
    color: var(--status-success);
  }

  .t-warning {
    color: var(--status-warning);
  }

  .t-danger {
    color: var(--status-danger);
  }

  .t-info {
    color: var(--status-info);
  }

  .t-purple {
    color: var(--status-purple);
  }

  .t-accent {
    color: var(--accent);
  }

  .t-neutral {
    color: var(--text-secondary);
  }

  /* Scorecard Executive KPIs */
  .exec-kpi-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .is-compact .exec-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }

  @media (max-width: 340px) {
    .exec-kpi-grid {
      grid-template-columns: 1fr;
    }
  }

  .kpi-tile {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    min-width: 0;
  }

  .kpi-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .kpi-label {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--text-muted);
  }

  .kpi-value {
    font-size: 15px;
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1;
  }

  .kpi-denom {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--text-muted);
    margin-left: 1px;
  }

  .kpi-foot {
    display: flex;
    align-items: center;
    gap: 4px;
    font-size: 10px;
    color: var(--text-muted);
    min-width: 0;
  }

  .muted-sep {
    color: var(--text-faint);
  }

  .meter-track {
    width: 100%;
    height: 5px;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    overflow: hidden;
  }

  .meter-track.thin {
    height: 4px;
  }

  .meter-fill {
    height: 100%;
    border-radius: var(--radius-full);
    transition: width var(--transition-base);
  }

  .meter-fill.f-success {
    background: var(--status-success);
  }

  .meter-fill.f-warning {
    background: var(--status-warning);
  }

  .meter-fill.f-danger {
    background: var(--status-danger);
  }

  .meter-fill.f-neutral {
    background: var(--text-muted);
  }

  .audit-meta-line {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-faint);
  }

  /* 4 Dimensions List */
  .dim-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .dim-row {
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    overflow: hidden;
    transition: background var(--transition-fast);
  }

  .dim-row.expanded {
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
  }

  .dim-trigger {
    display: flex;
    flex-direction: column;
    gap: 6px;
    width: 100%;
    padding: 8px 9px;
    border: none;
    background: transparent;
    text-align: left;
    cursor: pointer;
  }

  .dim-trigger:hover {
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
  }

  .dim-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-width: 0;
  }

  .dim-title-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .dim-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .dim-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .dim-right-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .dim-score {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .dim-chevron {
    display: inline-flex;
    align-items: center;
    color: var(--text-faint);
  }

  .dim-bar-wrap {
    width: 100%;
  }

  .dim-counts-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .micro-count {
    font-size: 10px;
    font-weight: 500;
  }

  .dim-details {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 9px 9px;
    border-top: 1px solid var(--border-subtle);
  }

  .dim-desc {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.45;
  }

  .detail-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .detail-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    font-weight: 600;
  }

  .detail-bullets {
    padding-left: 15px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 11.5px;
    color: var(--text-secondary);
    line-height: 1.5;
    word-break: break-word;
  }

  .detail-empty {
    font-size: 11px;
    color: var(--text-faint);
  }

  .obf-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .sub-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  /* Fixation Signals & Falsification */
  .clean-fixation-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-success) 9%, transparent);
    color: var(--status-success);
    font-size: 11.5px;
    font-weight: 500;
    line-height: 1.45;
  }

  .signal-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .signal-card {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    border-left: 2.5px solid transparent;
    min-width: 0;
  }

  .signal-card.tone-surface-danger {
    background: color-mix(in srgb, var(--status-danger) 8%, transparent);
    border-left-color: var(--status-danger);
  }

  .signal-card.tone-surface-warning {
    background: color-mix(in srgb, var(--status-warning) 8%, transparent);
    border-left-color: var(--status-warning);
  }

  .signal-card.tone-surface-info {
    background: color-mix(in srgb, var(--status-info) 8%, transparent);
    border-left-color: var(--status-info);
  }

  .signal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .signal-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .signal-tags {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .signal-detail {
    font-size: 11.5px;
    color: var(--text-secondary);
    line-height: 1.5;
    word-break: break-word;
  }

  .signal-remedy {
    display: flex;
    align-items: flex-start;
    gap: 5px;
    font-size: 11px;
    line-height: 1.45;
    padding-top: 3px;
    color: var(--text-secondary);
    word-break: break-word;
  }

  .remedy-tag {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-weight: 600;
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .remedy-text {
    color: var(--text-muted);
  }

  .falsification-box {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
  }

  .falsification-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .subtle-micro-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 6px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .subtle-micro-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 10%, transparent);
    color: var(--text-primary);
  }

  .falsification-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .target-roles-hint {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  /* Hypothesis Ledger */
  .empty-inline {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.5;
  }

  .filter-chip-row {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .filter-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .filter-chip:hover {
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .filter-chip.active {
    background: var(--bg-active);
    color: var(--text-primary);
    font-weight: 600;
  }

  .chip-num {
    font-size: 9.5px;
    color: var(--text-faint);
  }

  .filter-chip.active .chip-num {
    color: var(--text-secondary);
  }

  .hypothesis-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .hypothesis-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    min-width: 0;
  }

  .hyp-meta-row {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .hyp-conf {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .hyp-backtrack {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 10px;
    color: var(--text-faint);
  }

  .hyp-claim {
    font-size: 11.5px;
    color: var(--text-primary);
    line-height: 1.5;
    word-break: break-word;
  }

  .hyp-ev-block {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .hyp-ev-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10px;
    font-weight: 600;
  }

  .hyp-ev-list {
    padding-left: 14px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.45;
    word-break: break-word;
  }

  .hyp-test-strip {
    display: flex;
    align-items: flex-start;
    gap: 5px;
    padding: 5px 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--status-info) 7%, transparent);
    font-size: 10.5px;
    line-height: 1.45;
    word-break: break-word;
  }

  .hyp-test-label {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-weight: 600;
    color: var(--status-info);
    flex-shrink: 0;
  }

  .hyp-test-val {
    color: var(--text-secondary);
  }

  /* Vault & Hard Artifact Checks */
  .vault-dir-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-success) 6%, transparent);
    min-width: 0;
  }

  .vault-dir-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .vault-summary-chips {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .copy-path-row {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--bg-app) 45%, transparent);
    min-width: 0;
  }

  .copy-path-row code {
    flex: 1;
    min-width: 0;
    font-size: 11px;
    color: var(--text-primary);
  }

  .icon-action-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .icon-action-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 9%, transparent);
    color: var(--text-primary);
  }

  .vault-subsection {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .subsection-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .checks-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .check-card {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    min-width: 0;
  }

  .check-card.failed {
    background: color-mix(in srgb, var(--status-danger) 7%, transparent);
  }

  .check-top-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .check-state-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .check-path {
    flex: 1;
    min-width: 0;
    font-size: 11px;
    color: var(--text-primary);
  }

  .check-badges-row {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .check-issues-line {
    font-size: 10.5px;
    color: var(--text-secondary);
    line-height: 1.45;
    word-break: break-word;
  }

  .issue-k {
    font-weight: 600;
    color: var(--status-warning);
    margin-right: 4px;
  }

  .file-meta-text {
    font-size: 10px;
    color: var(--text-muted);
  }

  .sha-chip {
    display: inline-flex;
    align-items: center;
    height: 17px;
    padding: 0 5px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-muted);
    font-size: 9.5px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .sha-chip:hover {
    background: color-mix(in srgb, var(--text-primary) 10%, transparent);
    color: var(--text-primary);
  }

  /* Grouped Archive Tree */
  .vault-tree {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .vault-group {
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    overflow: hidden;
    min-width: 0;
  }

  .vault-group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    width: 100%;
    padding: 6px 8px;
    border: none;
    background: transparent;
    cursor: pointer;
    text-align: left;
    min-width: 0;
    transition: background var(--transition-fast);
  }

  .vault-group-head:hover {
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
  }

  .vault-group-left {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    flex: 1;
  }

  .group-chevron {
    display: inline-flex;
    align-items: center;
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .group-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .group-dir {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .group-label {
    font-size: 10.5px;
    color: var(--text-muted);
    min-width: 0;
  }

  .group-meta {
    font-size: 10px;
    color: var(--text-faint);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .vault-files {
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border-subtle);
  }

  .vault-file-row {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 6px 8px 6px 22px;
    border-bottom: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .vault-file-row:last-child {
    border-bottom: none;
  }

  .file-main-line {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .file-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .file-rel {
    flex: 1;
    min-width: 0;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .verified-mark {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .file-sub-line {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-left: 16px;
    flex-wrap: wrap;
  }
  .vault-preview-panel {
    margin-top: 8px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    overflow: hidden;
  }

  .vault-preview-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    min-width: 0;
  }

  .vault-preview-title {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    color: var(--text-muted);
  }

  .vault-preview-file {
    font-size: 11px;
    color: var(--text-primary);
    min-width: 0;
  }

  .vault-preview-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .vault-preview-status {
    margin: 0;
    padding: 10px 12px;
    font-size: 11.5px;
    color: var(--text-muted);
  }

  .vault-preview-status.is-error {
    color: var(--status-danger);
  }

  .vault-preview-code {
    margin: 0;
    padding: 10px 12px;
    max-height: 280px;
    overflow: auto;
    font-size: 11px;
    line-height: 1.5;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }
</style>
