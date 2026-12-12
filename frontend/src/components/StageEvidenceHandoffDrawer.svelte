<script>
  import { onDestroy } from 'svelte'
  import '../lib/locales/stageHandoff.js'
  import '../lib/locales/oneShotIntel.js'
  import { t } from '../lib/i18n.js'
  import {
    copyToClipboard,
    formatBytes,
    formatCount,
    formatDuration,
    formatTime,
  } from '../lib/format.js'
  import {
    privacyConfig,
    maskPathsInText,
    maskLocalPath,
    maskTooltipPath,
  } from '../lib/privacyState.js'
  import {
    INTEL_SOURCES,
    DEFAULT_ONESHOT_INTEL_POLICY,
    getIntelSourceMeta,
    formatIntelRelevancePct,
    isSafeExternalUrl,
    buildSuggestedIntelQuery,
    searchExternalIntel,
    fetchExternalIntelDoc,
  } from '../lib/intelState.js'
  import {
    STAGE_ROLE_ORDER,
    getStageRoleMeta,
    getEvidenceCategoryMeta,
    getArtifactCategoryMeta,
    normalizeConfidencePct,
    buildLocalStageDossier,
    fetchStageDossier,
    previewStageArtifact,
    createInitialSelection,
    applySelectionPreset,
    toggleGroupSelection,
    toggleItemSelection,
    getGroupSelectionState,
    filterDossierGroups,
    buildCuratedContextPayload,
    estimateCuratedContextBytes,
    formatContextPacketKB,
  } from '../lib/stageHandoffState.js'
  import Icon from './Icon.svelte'

  export let open = false
  export let caseId = ''
  export let role = ''
  export let session = null
  export let reCase = null
  export let running = false
  export let onClose = null
  export let onDispatchCuratedContext = null
  export let onQuickSendModule = null

  let destroyed = false
  let loadGen = 0
  let lastLoadKey = ''

  let dossier = null
  let loading = false
  let usingLocalSnapshot = false
  let backendFallbackError = ''
  let activeTab = 'curate' // 'curate' | 'process' | 'credibility' | 'intel'
  let reasonsExpanded = false
  let searchQuery = ''
  let operatorNote = ''
  let dispatching = false

  // Tab 4: External Intel (GitHub / arXiv / CodeShare / Community) state
  let intelSearchGen = 0
  let intelDocGen = 0
  let intelQuery = ''
  let intelSources = [...DEFAULT_ONESHOT_INTEL_POLICY.sources]
  let intelSearching = false
  let intelSearchResult = null
  let intelSearchError = ''
  let intelDocCache = {} // url -> { loading, data, error }

  // Rich Detail Preview Pane state (Evidence / Artifact / External Intel)
  let previewTarget = null // { kind: 'evidence'|'artifact'|'intel', key: string, item: object } | null
  let artifactPreviewGen = 0
  let artifactPreviewCache = {} // path -> { loading, data }

  let selection = {
    evidenceIds: new Set(),
    artifactIds: new Set(),
    selectedIntel: [],
    includeConclusion: false,
    strictGrounding: true,
    targetRoles: [],
  }

  let collapsedEvidenceGroups = {}
  let collapsedArtifactGroups = {}
  let expandedSteps = {}

  onDestroy(() => {
    destroyed = true
  })

  function portalToBody(node) {
    if (typeof document !== 'undefined' && document.body) {
      document.body.appendChild(node)
    }
    return {
      destroy() {
        if (node && node.parentNode) {
          node.parentNode.removeChild(node)
        }
      },
    }
  }

  $: isOpen = Boolean(open && String(role || '').trim())
  $: cleanRole = String(role || '').trim() || 'static-analyst'
  $: roleMeta = getStageRoleMeta(cleanRole)

  $: {
    const key = isOpen ? `${String(caseId || '').trim()}::${cleanRole}` : ''
    if (key && key !== lastLoadKey) {
      lastLoadKey = key
      activeTab = 'curate'
      reasonsExpanded = false
      searchQuery = ''
      operatorNote = ''
      collapsedEvidenceGroups = {}
      collapsedArtifactGroups = {}
      expandedSteps = {}
      previewTarget = null
      ++artifactPreviewGen
      ++intelSearchGen
      ++intelDocGen
      artifactPreviewCache = {}
      intelQuery = ''
      intelSources = [...DEFAULT_ONESHOT_INTEL_POLICY.sources]
      intelSearching = false
      intelSearchResult = null
      intelSearchError = ''
      intelDocCache = {}
      void loadDossier(true)
    } else if (!key && lastLoadKey) {
      lastLoadKey = ''
      ++loadGen
      ++artifactPreviewGen
      ++intelSearchGen
      ++intelDocGen
      loading = false
      dispatching = false
      intelSearching = false
      previewTarget = null
      dossier = null
    }
  }

  async function loadDossier(resetSelection = false) {
    const gen = ++loadGen
    const targetRole = cleanRole
    const targetCaseId = String(caseId || session?.case_id || reCase?.id || '').trim()
    const hasBackendRpc = Boolean(
      typeof window !== 'undefined' &&
        typeof window?.go?.wailsgui?.App?.GetAISwarmStageDossier === 'function',
    )

    // Instant local synthesis so there is zero empty flicker while RPC loads
    const localPreview = buildLocalStageDossier(session, reCase, targetRole)
    if (!dossier || resetSelection) {
      dossier = localPreview
      usingLocalSnapshot = !hasBackendRpc
      backendFallbackError = ''
      selection = createInitialSelection(localPreview)
    }

    loading = true
    try {
      const loaded = await fetchStageDossier(targetCaseId, targetRole, session, reCase)
      if (destroyed || gen !== loadGen) return
      dossier = loaded
      const src = String(loaded?._source || '')
      if (src === 'local_error_fallback') {
        backendFallbackError = String(loaded?._backendError || 'RPC error')
        usingLocalSnapshot = false
      } else if (src === 'backend') {
        backendFallbackError = ''
        usingLocalSnapshot = false
      } else {
        backendFallbackError = ''
        usingLocalSnapshot = true
      }
      if (resetSelection) {
        selection = createInitialSelection(loaded)
        intelQuery = buildAutoIntelQuery(loaded, session, reCase)
      } else {
        selection = reconcileSelection(loaded, selection)
        if (!intelQuery) {
          intelQuery = buildAutoIntelQuery(loaded, session, reCase)
        }
      }
    } catch (err) {
      if (!destroyed && gen === loadGen) {
        backendFallbackError = String(err?.message || err || 'RPC error')
        usingLocalSnapshot = false
      }
    } finally {
      if (!destroyed && gen === loadGen) {
        loading = false
      }
    }
  }

  function buildAutoIntelQuery(stageDossier, sess, activeCase) {
    const evList = (stageDossier?.evidence_groups || []).flatMap((g) => g?.items || [])
    return buildSuggestedIntelQuery({
      goal: sess?.goal || '',
      packageName: sess?.package_name || activeCase?.package_name || '',
      targetSO: sess?.target_so || activeCase?.target_so || '',
      role: stageDossier?.role || cleanRole,
      evidenceItems: evList,
    })
  }

  function reconcileSelection(nextDossier, prevSel) {
    const validEv = new Set(
      (nextDossier?.evidence_groups || []).flatMap((g) => (g.items || []).map((i) => i.id)),
    )
    const validArt = new Set(
      (nextDossier?.artifact_groups || []).flatMap((g) => (g.items || []).map((a) => a.id)),
    )
    const keptEv = new Set([...(prevSel?.evidenceIds || [])].filter((id) => validEv.has(id)))
    const keptArt = new Set([...(prevSel?.artifactIds || [])].filter((id) => validArt.has(id)))
    return {
      evidenceIds: keptEv,
      artifactIds: keptArt,
      selectedIntel: Array.isArray(prevSel?.selectedIntel) ? [...prevSel.selectedIntel] : [],
      includeConclusion: Boolean(
        prevSel?.includeConclusion && String(nextDossier?.conclusion || '').trim(),
      ),
      strictGrounding: prevSel?.strictGrounding !== false,
      targetRoles:
        Array.isArray(prevSel?.targetRoles) && prevSel.targetRoles.length > 0
          ? prevSel.targetRoles
          : createInitialSelection(nextDossier).targetRoles,
    }
  }

  $: filtered = filterDossierGroups(dossier, searchQuery)
  $: filteredEvidenceGroups = filtered.evidenceGroups
  $: filteredArtifactGroups = filtered.artifactGroups

  $: totalEvidenceCount = (dossier?.evidence_groups || []).reduce(
    (acc, g) => acc + (g.items?.length || 0),
    0,
  )
  $: totalArtifactCount = (dossier?.artifact_groups || []).reduce(
    (acc, g) => acc + (g.items?.length || 0),
    0,
  )
  $: selectedEvidenceCount = selection.evidenceIds.size
  $: selectedArtifactCount = selection.artifactIds.size
  $: selectedIntelList = Array.isArray(selection.selectedIntel) ? selection.selectedIntel : []
  $: selectedIntelCount = selectedIntelList.length
  $: selectedIntelKeySet = new Set(selectedIntelList.map((i) => intelItemKey(i)))
  $: sessionIntelLeads = Array.isArray(session?.intel_leads) ? session.intel_leads : []
  $: intelSearchItems = Array.isArray(intelSearchResult?.items) ? intelSearchResult.items : []
  $: hasConclusion = Boolean(String(dossier?.conclusion || '').trim())
  $: packetBytes = estimateCuratedContextBytes(dossier, selection, operatorNote, selectedIntelList)
  $: packetKB = formatContextPacketKB(packetBytes)
  $: previewItemSelected = isPreviewItemInSelection(
    previewTarget,
    selection.evidenceIds,
    selection.artifactIds,
    selectedIntelKeySet,
  )
  $: activeArtifactPreview =
    previewTarget?.kind === 'artifact' && previewTarget.item?.path
      ? artifactPreviewCache[previewTarget.item.path] || null
      : null
  $: activeIntelDoc =
    previewTarget?.kind === 'intel' && previewTarget.item?.url
      ? intelDocCache[previewTarget.item.url] || null
      : null
  $: credibility = dossier?.credibility || {
    level: 'low',
    score: 0,
    verdict: '',
    confidence: 0,
    tool_total: 0,
    tool_succeeded: 0,
    tool_failed: 0,
    verified_evidence: 0,
    total_evidence: 0,
    verified_artifacts: 0,
    total_artifacts: 0,
    audit_4d_score: 0,
    audit_fixation_risk: '',
    reasons: [],
  }
  $: confidencePct = normalizeConfidencePct(dossier?.confidence)
  $: selectableRoles =
    Array.isArray(dossier?.selectable_downstream) && dossier.selectable_downstream.length > 0
      ? dossier.selectable_downstream
      : STAGE_ROLE_ORDER
  $: recommendedRoleSet = new Set(
    Array.isArray(dossier?.recommended_downstream) ? dossier.recommended_downstream : [],
  )
  $: targetRoleSet = new Set(Array.isArray(selection.targetRoles) ? selection.targetRoles : [])
  $: canDispatch = Boolean(
    !dispatching &&
      dossier &&
      selection.targetRoles.length > 0 &&
      typeof onDispatchCuratedContext === 'function',
  )
  $: handoffHistoryReversed = Array.isArray(dossier?.handoff_history)
    ? [...dossier.handoff_history].reverse()
    : []

  function handleClose() {
    if (dispatching) return
    if (typeof onClose === 'function') {
      onClose()
    }
  }

  function handleWindowKeydown(e) {
    if (!isOpen) return
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      if (previewTarget) {
        previewTarget = null
        return
      }
      handleClose()
    }
  }

  function intelItemKey(item) {
    return String(item?.url || item?.id || '').trim().toLowerCase()
  }

  function previewKeyFor(kind, item) {
    if (!item) return ''
    if (kind === 'intel') return `intel::${intelItemKey(item)}`
    return `${kind}::${String(item.id || item.path || item.title || '').trim()}`
  }

  function isRowPreviewing(currentTarget, kind, item) {
    if (!currentTarget || currentTarget.kind !== kind) return false
    return currentTarget.key === previewKeyFor(kind, item)
  }

  function isPreviewItemInSelection(target, evIds, artIds, intelKeys) {
    if (!target || !target.item) return false
    if (target.kind === 'evidence') return Boolean(evIds?.has?.(target.item.id))
    if (target.kind === 'artifact') return Boolean(artIds?.has?.(target.item.id))
    if (target.kind === 'intel') return Boolean(intelKeys?.has?.(intelItemKey(target.item)))
    return false
  }

  function toggleItemPreview(kind, item) {
    if (!item) return
    const key = previewKeyFor(kind, item)
    if (previewTarget && previewTarget.key === key) {
      previewTarget = null
      return
    }
    previewTarget = { kind, key, item }
    if (kind === 'artifact' && item.path) {
      void loadArtifactPreview(item.path)
    }
  }

  function closePreviewPane() {
    previewTarget = null
  }

  async function loadArtifactPreview(artifactPath) {
    const cleanPath = String(artifactPath || '').trim()
    if (!cleanPath) return
    if (artifactPreviewCache[cleanPath]?.data && !artifactPreviewCache[cleanPath]?.loading) {
      return
    }
    const gen = ++artifactPreviewGen
    const targetCaseId = String(caseId || session?.case_id || reCase?.id || '').trim()
    artifactPreviewCache = {
      ...artifactPreviewCache,
      [cleanPath]: { loading: true, data: null },
    }
    const res = await previewStageArtifact(targetCaseId, cleanPath)
    if (destroyed || gen !== artifactPreviewGen) return
    artifactPreviewCache = {
      ...artifactPreviewCache,
      [cleanPath]: { loading: false, data: res },
    }
  }

  function handleToggleIntelItem(item) {
    const k = intelItemKey(item)
    if (!k) return
    const cur = Array.isArray(selection.selectedIntel) ? selection.selectedIntel : []
    const exists = cur.some((x) => intelItemKey(x) === k)
    const nextIntel = exists
      ? cur.filter((x) => intelItemKey(x) !== k)
      : [...cur, item]
    selection = {
      ...selection,
      selectedIntel: nextIntel,
    }
  }

  function handleClearSelectedIntel() {
    selection = {
      ...selection,
      selectedIntel: [],
    }
  }

  function handleTogglePreviewInclusion() {
    if (!previewTarget || !previewTarget.item) return
    if (previewTarget.kind === 'evidence') {
      handleToggleEvidenceItem(previewTarget.item.id)
    } else if (previewTarget.kind === 'artifact') {
      handleToggleArtifactItem(previewTarget.item.id)
    } else if (previewTarget.kind === 'intel') {
      handleToggleIntelItem(previewTarget.item)
    }
  }

  function isIntelSourceEnabled(sourceList, sourceId) {
    return Array.isArray(sourceList) && sourceList.includes(sourceId)
  }

  function handleToggleIntelSource(sourceId) {
    const exists = intelSources.includes(sourceId)
    if (exists) {
      const remaining = intelSources.filter((s) => s !== sourceId)
      intelSources = remaining.length > 0 ? remaining : [sourceId]
    } else {
      const nextSet = new Set([...intelSources, sourceId])
      intelSources = INTEL_SOURCES.map((s) => s.id).filter((id) => nextSet.has(id))
    }
  }

  function handleAutoFillIntelQuery() {
    intelQuery = buildAutoIntelQuery(dossier, session, reCase)
  }

  async function handleSearchExternalIntel() {
    if (intelSearching) return
    const gen = ++intelSearchGen
    const cleanQ = String(intelQuery || '').trim() || buildAutoIntelQuery(dossier, session, reCase)
    intelQuery = cleanQ
    intelSearching = true
    intelSearchError = ''
    try {
      const res = await searchExternalIntel({
        query: cleanQ,
        sources: intelSources,
        max_per_src: DEFAULT_ONESHOT_INTEL_POLICY.max_per_source,
        target_hint: String(session?.package_name || reCase?.package_name || '').trim(),
      })
      if (destroyed || gen !== intelSearchGen) return
      intelSearchResult = res
    } catch (err) {
      if (destroyed || gen !== intelSearchGen) return
      intelSearchError = err?.message || String(err || 'unknown')
    } finally {
      if (!destroyed && gen === intelSearchGen) intelSearching = false
    }
  }

  function handleIntelQueryKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      void handleSearchExternalIntel()
    }
  }

  async function handleFetchIntelDoc(item) {
    const url = String(item?.url || '').trim()
    if (!url) return
    if (intelDocCache[url]?.loading) return
    const gen = ++intelDocGen
    intelDocCache = {
      ...intelDocCache,
      [url]: { loading: true, data: null, error: '' },
    }
    try {
      const doc = await fetchExternalIntelDoc(url)
      if (destroyed || gen !== intelDocGen) return
      intelDocCache = {
        ...intelDocCache,
        [url]: { loading: false, data: doc, error: '' },
      }
    } catch (err) {
      if (destroyed || gen !== intelDocGen) return
      intelDocCache = {
        ...intelDocCache,
        [url]: { loading: false, data: null, error: err?.message || String(err || 'unknown') },
      }
    }
  }

  function handlePreset(preset) {
    if (!dossier) return
    selection = applySelectionPreset(dossier, preset, selection)
  }

  function handleToggleEvidenceGroup(items) {
    selection = {
      ...selection,
      evidenceIds: toggleGroupSelection(selection.evidenceIds, items),
    }
  }

  function handleToggleArtifactGroup(items) {
    selection = {
      ...selection,
      artifactIds: toggleGroupSelection(selection.artifactIds, items),
    }
  }

  function handleToggleEvidenceItem(itemId) {
    selection = {
      ...selection,
      evidenceIds: toggleItemSelection(selection.evidenceIds, itemId),
    }
  }

  function handleToggleArtifactItem(itemId) {
    selection = {
      ...selection,
      artifactIds: toggleItemSelection(selection.artifactIds, itemId),
    }
  }

  function handleToggleIncludeConclusion() {
    if (!hasConclusion) return
    selection = {
      ...selection,
      includeConclusion: !selection.includeConclusion,
    }
  }

  function handleToggleStrictGrounding() {
    selection = {
      ...selection,
      strictGrounding: !selection.strictGrounding,
    }
  }

  function handleToggleTargetRole(roleId) {
    const next = new Set(selection.targetRoles)
    if (next.has(roleId)) {
      next.delete(roleId)
    } else {
      next.add(roleId)
    }
    selection = {
      ...selection,
      targetRoles: STAGE_ROLE_ORDER.filter((id) => next.has(id)),
    }
  }

  function toggleEvidenceCollapse(category) {
    collapsedEvidenceGroups = {
      ...collapsedEvidenceGroups,
      [category]: !collapsedEvidenceGroups[category],
    }
  }

  function toggleArtifactCollapse(category) {
    collapsedArtifactGroups = {
      ...collapsedArtifactGroups,
      [category]: !collapsedArtifactGroups[category],
    }
  }

  function toggleStepExpand(stepIndex) {
    expandedSteps = {
      ...expandedSteps,
      [stepIndex]: !expandedSteps[stepIndex],
    }
  }

  async function handleDispatch() {
    if (!canDispatch) return
    const curatedContext = buildCuratedContextPayload(
      dossier,
      selection,
      operatorNote,
      selectedIntelList,
    )
    dispatching = true
    try {
      await onDispatchCuratedContext({
        targetRoles: [...selection.targetRoles],
        curatedContext,
        dossier,
      })
    } finally {
      if (!destroyed) {
        dispatching = false
      }
    }
  }

  function handleNoteKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      void handleDispatch()
    }
  }

  function openSafeExternalUrl(url) {
    const clean = String(url || '').trim()
    if (!clean || !isSafeExternalUrl(clean)) return
    try {
      if (typeof window?.runtime?.BrowserOpenURL === 'function') {
        window.runtime.BrowserOpenURL(clean)
        return
      }
    } catch (_) {
      // fallback below
    }
    try {
      window.open(clean, '_blank', 'noopener,noreferrer')
    } catch (_) {
      // no-op
    }
  }

  function handleQuickSend(moduleName) {
    if (typeof onQuickSendModule !== 'function' || !dossier) return
    const curatedContext = buildCuratedContextPayload(
      dossier,
      selection,
      operatorNote,
      selectedIntelList,
    )
    onQuickSendModule({
      module: moduleName,
      dossier,
      curatedContext,
    })
  }

  function credibilityIcon(level) {
    if (level === 'high') return 'shield-check'
    if (level === 'medium') return 'shield'
    return 'alert-triangle'
  }

  function credibilityTone(level) {
    if (level === 'high') return 'success'
    if (level === 'medium') return 'warning'
    return 'danger'
  }

  function statusTone(status) {
    switch (String(status || '').toLowerCase()) {
      case 'completed':
      case 'done':
        return 'success'
      case 'running':
        return 'accent'
      case 'paused':
      case 'cancelled':
      case 'blocked_deps':
        return 'warning'
      case 'error':
      case 'failed':
        return 'danger'
      case 'waiting_deps':
        return 'info'
      default:
        return 'neutral'
    }
  }

  function verdictTone(verdict) {
    if (verdict === 'confirmed') return 'success'
    if (verdict === 'conditional') return 'warning'
    if (verdict === 'unproven') return 'danger'
    return 'neutral'
  }

  function stepStatusKind(step) {
    if (step?.error) return 'error'
    const s = String(step?.status || '').toLowerCase()
    if (s === 'error' || s === 'failed') return 'error'
    if (s === 'running' || s === 'thinking') return 'running'
    if (s === 'skipped' || s === 'cancelled') return 'skipped'
    return 'done'
  }

  function stepToolIcon(toolName) {
    const name = String(toolName || '').toLowerCase()
    if (!name) return 'sparkles'
    if (name.includes('jadx') || name.includes('search') || name.includes('grep') || name.includes('find')) {
      return 'search'
    }
    if (name.includes('frida') || name.includes('hook')) return 'zap'
    if (name.includes('apk') || name.includes('tls') || name.includes('deobf')) return 'shield-check'
    if (name.includes('device') || name.includes('adb') || name.includes('android')) return 'smartphone'
    if (name.includes('r2') || name.includes('elf') || name.includes('so') || name.includes('emul')) {
      return 'cpu'
    }
    if (name.includes('gateway') || name.includes('deploy') || name.includes('docker')) return 'box'
    if (name.includes('blackboard') || name.includes('note')) return 'bookmark'
    return 'terminal'
  }

  function formatStatusLabel(status, tr) {
    const clean = String(status || 'idle').toLowerCase()
    const key = `aiSwarm.status.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function formatVerdictLabel(verdict, tr) {
    const clean = String(verdict || '').toLowerCase()
    if (!clean) return ''
    const key = `aiSwarm.verdicts.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function formatSourceType(sourceType, tr) {
    const clean = String(sourceType || '').toLowerCase()
    const key = `stageHandoff.curate.sourceTypes.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function formatRiskLabel(risk, tr) {
    const clean = String(risk || '').toLowerCase()
    if (!clean) return ''
    const key = `stageHandoff.credibility.riskLevels.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function formatRoleShort(roleId, tr) {
    const key = `stageHandoff.rolesShort.${roleId}`
    const val = tr(key)
    return val === key ? roleId : val
  }

  function formatRoleTitle(roleId, tr) {
    const key = `stageHandoff.rolesTitle.${roleId}`
    const val = tr(key)
    return val === key ? roleId : val
  }

  async function handleCopy(text, isPath = false) {
    const clean = String(text || '').trim()
    if (!clean) return
    await copyToClipboard(
      clean,
      isPath ? $t('stageHandoff.curate.copyPath') : $t('stageHandoff.curate.copyValue'),
    )
  }
</script>

<svelte:window on:keydown={handleWindowKeydown} />

{#if isOpen && dossier}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div class="shd-backdrop" use:portalToBody on:click|self={handleClose}>
    <aside
      class="shd-drawer"
      class:has-preview={Boolean(previewTarget)}
      role="dialog"
      aria-modal="true"
      aria-label={`${formatRoleTitle(dossier.role, $t)} — ${$t('stageHandoff.header.drawerAria')}`}
    >
      <!-- 1. Drawer Header -->
      <header class="shd-header">
        <div class="shd-header-main">
          <div class="shd-title-row">
            <span class="shd-phase-badge tone-{roleMeta.tone}">
              <Icon name={roleMeta.icon} size={13} />
              <span>{formatRoleTitle(dossier.role, $t)}</span>
            </span>

            <span class="shd-pill tone-{statusTone(dossier.status)}">
              <span class="shd-dot" aria-hidden="true"></span>
              <span>{formatStatusLabel(dossier.status, $t)}</span>
            </span>

            {#if dossier.verdict}
              <span class="shd-pill tone-{verdictTone(dossier.verdict)}">
                <span>{formatVerdictLabel(dossier.verdict, $t)}</span>
              </span>
            {/if}

            {#if confidencePct > 0}
              <span
                class="shd-pill tone-accent mono tabular-nums"
                title={$t('stageHandoff.header.confidenceTitle', { pct: confidencePct })}
              >
                {$t('stageHandoff.header.confidence', { pct: confidencePct })}
              </span>
            {/if}

            {#if dossier.model}
              <span class="shd-model-tag mono truncate" title={dossier.model}>
                {dossier.model}
              </span>
            {/if}

            {#if backendFallbackError}
              <span
                class="shd-pill tone-warning"
                title={$t('stageHandoff.header.backendErrorFallbackTitle', {
                  error: maskPathsInText(backendFallbackError, $privacyConfig),
                })}
              >
                <Icon name="alert-triangle" size={10} />
                <span>{$t('stageHandoff.header.backendErrorFallbackTag')}</span>
              </span>
            {:else if usingLocalSnapshot}
              <span
                class="shd-pill tone-neutral"
                title={$t('stageHandoff.header.localFallbackTitle')}
              >
                {$t('stageHandoff.header.localFallbackTag')}
              </span>
            {/if}
          </div>

          <div class="shd-meta-row tabular-nums">
            <span>{$t('stageHandoff.header.stepsMeta', { count: dossier.step_count })}</span>
            <span class="shd-sep" aria-hidden="true">·</span>
            <span>{$t('stageHandoff.header.tokensMeta', { total: formatCount(dossier.total_tokens) })}</span>
            {#if dossier.duration_ms > 0}
              <span class="shd-sep" aria-hidden="true">·</span>
              <span class="mono">{formatDuration(dossier.duration_ms)}</span>
            {/if}
            {#if dossier.injected_context}
              <span class="shd-sep" aria-hidden="true">·</span>
              <span class="shd-injected-inline">
                <Icon name="git-branch" size={11} />
                <span>
                  {$t('stageHandoff.handoff.injectedFrom', {
                    source: formatRoleShort(dossier.injected_context.source_role, $t),
                  })}
                </span>
              </span>
            {/if}
          </div>
        </div>

        <div class="shd-header-actions">
          <button
            type="button"
            class="shd-icon-btn"
            disabled={loading}
            title={loading ? $t('stageHandoff.header.refreshing') : $t('stageHandoff.header.refresh')}
            aria-label={$t('stageHandoff.header.refresh')}
            on:click={() => loadDossier(false)}
          >
            <span class:shd-spin={loading}>
              <Icon name="refresh" size={13} />
            </span>
          </button>

          <button
            type="button"
            class="shd-close-btn"
            disabled={dispatching}
            title={$t('stageHandoff.header.close')}
            aria-label={$t('stageHandoff.header.close')}
            on:click={handleClose}
          >
            <Icon name="x" size={14} />
            <span class="shd-esc-kbd mono">Esc</span>
          </button>
        </div>
      </header>

      <!-- 2. Credibility Summary Strip -->
      <section class="shd-cred-strip tone-{credibilityTone(credibility.level)}">
        <div class="shd-cred-top">
          <div class="shd-cred-meter">
            <span class="shd-cred-badge tone-{credibilityTone(credibility.level)}">
              <Icon name={credibilityIcon(credibility.level)} size={13} />
              <span>{$t(`stageHandoff.credibility.${credibility.level}`)}</span>
              <strong class="mono tabular-nums">{credibility.score}</strong>
            </span>
            <div class="shd-cred-bar-track" aria-hidden="true">
              <div
                class="shd-cred-bar-fill tone-{credibilityTone(credibility.level)}"
                style="width: {credibility.score}%"
              ></div>
            </div>
          </div>

          <div class="shd-kpi-row tabular-nums">
            <span class="shd-kpi-chip">
              <Icon name="terminal" size={11} />
              <span>
                {$t('stageHandoff.credibility.toolsKpi', {
                  ok: credibility.tool_succeeded,
                  total: credibility.tool_total,
                })}
              </span>
            </span>

            <span class="shd-kpi-chip">
              <Icon name="check-circle" size={11} />
              <span>
                {$t('stageHandoff.credibility.evidenceKpi', {
                  ok: credibility.verified_evidence,
                  total: credibility.total_evidence,
                })}
              </span>
            </span>

            <span class="shd-kpi-chip">
              <Icon name="box" size={11} />
              <span>
                {$t('stageHandoff.credibility.artifactsKpi', {
                  ok: credibility.verified_artifacts,
                  total: credibility.total_artifacts,
                })}
              </span>
            </span>

            {#if credibility.audit_4d_score > 0}
              <span class="shd-kpi-chip tone-info">
                <Icon name="shield-check" size={11} />
                <span>
                  {$t('stageHandoff.credibility.audit4dKpi', {
                    score: credibility.audit_4d_score,
                  })}
                </span>
              </span>
            {/if}

            {#if credibility.reasons.length > 0}
              <button
                type="button"
                class="shd-reasons-toggle"
                aria-expanded={reasonsExpanded}
                on:click={() => (reasonsExpanded = !reasonsExpanded)}
              >
                <span>
                  {reasonsExpanded
                    ? $t('stageHandoff.credibility.reasonsToggleHide')
                    : $t('stageHandoff.credibility.reasonsToggleShow', {
                        count: credibility.reasons.length,
                      })}
                </span>
                <Icon name={reasonsExpanded ? 'chevron-up' : 'chevron-down'} size={11} />
              </button>
            {/if}
          </div>
        </div>

        {#if reasonsExpanded && credibility.reasons.length > 0}
          <ul class="shd-reasons-list">
            {#each credibility.reasons as reason, idx (`reason-${idx}`)}
              <li>
                <span class="shd-reason-bullet" aria-hidden="true"></span>
                <span>{maskPathsInText(reason, $privacyConfig)}</span>
              </li>
            {/each}
          </ul>
        {/if}
      </section>

      <!-- 3. Structured 4-Tab Navigation -->
      <div class="shd-tabs" role="tablist" aria-label={$t('stageHandoff.tabs.ariaLabel')}>
        <button
          type="button"
          role="tab"
          class="shd-tab"
          class:active={activeTab === 'curate'}
          aria-selected={activeTab === 'curate'}
          on:click={() => (activeTab = 'curate')}
        >
          <Icon name="filter" size={12} />
          <span>{$t('stageHandoff.tabs.curate')}</span>
          <span class="shd-tab-count mono tabular-nums">
            {selectedEvidenceCount + selectedArtifactCount}/{totalEvidenceCount + totalArtifactCount}
          </span>
        </button>

        <button
          type="button"
          role="tab"
          class="shd-tab"
          class:active={activeTab === 'process'}
          aria-selected={activeTab === 'process'}
          on:click={() => (activeTab = 'process')}
        >
          <Icon name="activity" size={12} />
          <span>{$t('stageHandoff.tabs.process')}</span>
          <span class="shd-tab-count mono tabular-nums">{dossier.process_steps.length}</span>
        </button>

        <button
          type="button"
          role="tab"
          class="shd-tab"
          class:active={activeTab === 'credibility'}
          aria-selected={activeTab === 'credibility'}
          on:click={() => (activeTab = 'credibility')}
        >
          <Icon name="shield-check" size={12} />
          <span>{$t('stageHandoff.tabs.credibility')}</span>
          {#if dossier.handoff_history.length > 0}
            <span class="shd-tab-count mono tabular-nums">{dossier.handoff_history.length}</span>
          {/if}
        </button>

        <button
          type="button"
          role="tab"
          class="shd-tab"
          class:active={activeTab === 'intel'}
          aria-selected={activeTab === 'intel'}
          on:click={() => (activeTab = 'intel')}
        >
          <Icon name="globe" size={12} />
          <span>{$t('stageHandoff.tabs.intel')}</span>
          {#if selectedIntelCount > 0}
            <span class="shd-tab-count is-accent mono tabular-nums">{selectedIntelCount}</span>
          {:else if intelSearchItems.length > 0 || sessionIntelLeads.length > 0}
            <span class="shd-tab-count mono tabular-nums">
              {intelSearchItems.length || sessionIntelLeads.length}
            </span>
          {/if}
        </button>
      </div>

      <!-- 4. Split Workspace: Scrollable Tab Body + Optional Right Detail Preview Pane -->
      <div class="shd-workspace" class:with-preview={Boolean(previewTarget)}>
      <div class="shd-body">
        {#if activeTab === 'curate'}
          <!-- Smart Preset, Search & Conclusion Inclusion Bar -->
          <div class="shd-curate-toolbar">
            <div class="shd-preset-group">
              <button
                type="button"
                class="shd-preset-btn accent"
                on:click={() => handlePreset('verified')}
              >
                <Icon name="shield-check" size={11} />
                <span>{$t('stageHandoff.curate.presetVerified')}</span>
              </button>
              <button type="button" class="shd-preset-btn" on:click={() => handlePreset('all')}>
                <Icon name="check" size={11} />
                <span>{$t('stageHandoff.curate.presetAll')}</span>
              </button>
              <button type="button" class="shd-preset-btn" on:click={() => handlePreset('none')}>
                <Icon name="x" size={11} />
                <span>{$t('stageHandoff.curate.presetNone')}</span>
              </button>
            </div>

            <div class="shd-search-box">
              <Icon name="search" size={12} />
              <input
                type="text"
                class="shd-search-input"
                bind:value={searchQuery}
                placeholder={$t('stageHandoff.curate.searchPlaceholder')}
                aria-label={$t('stageHandoff.curate.searchPlaceholder')}
              />
              {#if searchQuery}
                <button
                  type="button"
                  class="shd-search-clear"
                  aria-label={$t('stageHandoff.curate.searchClear')}
                  on:click={() => (searchQuery = '')}
                >
                  <Icon name="x" size={11} />
                </button>
              {/if}
            </div>
          </div>

          <!-- Include Conclusion Toggle Strip -->
          <div class="shd-conclusion-toggle-row" class:disabled={!hasConclusion}>
            <label class="shd-check-label">
              <input
                type="checkbox"
                class="shd-native-checkbox"
                checked={selection.includeConclusion}
                disabled={!hasConclusion}
                on:change={handleToggleIncludeConclusion}
              />
              <span
                class="shd-check-box"
                class:checked={selection.includeConclusion}
                aria-hidden="true"
              >
                {#if selection.includeConclusion}
                  <Icon name="check" size={10} strokeWidth={2.5} />
                {/if}
              </span>
              <span class="shd-check-text">
                {hasConclusion
                  ? $t('stageHandoff.curate.includeConclusion')
                  : $t('stageHandoff.curate.includeConclusionEmpty')}
              </span>
            </label>
            {#if hasConclusion}
              <span class="shd-conclusion-preview truncate">
                {maskPathsInText(dossier.conclusion, $privacyConfig)}
              </span>
            {/if}
          </div>

          {#if totalEvidenceCount === 0 && totalArtifactCount === 0}
            <div class="shd-empty">
              <span class="shd-empty-icon" aria-hidden="true">
                <Icon name="database" size={20} />
              </span>
              <h4>{$t('stageHandoff.curate.emptyTitle')}</h4>
              <p>{$t('stageHandoff.curate.emptyDesc')}</p>
            </div>
          {:else if filteredEvidenceGroups.length === 0 && filteredArtifactGroups.length === 0}
            <div class="shd-empty">
              <span class="shd-empty-icon" aria-hidden="true">
                <Icon name="search" size={18} />
              </span>
              <h4>{$t('stageHandoff.curate.searchEmptyTitle')}</h4>
              <p>{$t('stageHandoff.curate.searchEmptyDesc')}</p>
              <button
                type="button"
                class="shd-preset-btn accent"
                on:click={() => (searchQuery = '')}
              >
                {$t('stageHandoff.curate.searchClear')}
              </button>
            </div>
          {:else}
            <!-- Structured Evidence Groups (6 Canonical Categories, non-empty only) -->
            {#if filteredEvidenceGroups.length > 0}
              <div class="shd-section-block">
                <div class="shd-section-heading">
                  <Icon name="database" size={12} />
                  <span>{$t('stageHandoff.curate.evidenceSectionTitle')}</span>
                  <span class="shd-section-count mono tabular-nums">
                    {selectedEvidenceCount}/{totalEvidenceCount}
                  </span>
                </div>

                <div class="shd-group-stack">
                  {#each filteredEvidenceGroups as group (group.category)}
                    {@const catMeta = getEvidenceCategoryMeta(group.category)}
                    {@const groupTitle = $t(catMeta.labelKey)}
                    {@const gState = getGroupSelectionState(selection.evidenceIds, group.items)}
                    {@const isCollapsed = Boolean(collapsedEvidenceGroups[group.category])}

                    <section class="shd-group-card tone-{catMeta.tone}">
                      <div class="shd-group-head">
                        <label
                          class="shd-check-wrap"
                          title={$t('stageHandoff.curate.toggleGroupAria', { group: groupTitle })}
                        >
                          <input
                            type="checkbox"
                            class="shd-native-checkbox"
                            checked={gState.allSelected}
                            aria-label={$t('stageHandoff.curate.toggleGroupAria', { group: groupTitle })}
                            on:change={() => handleToggleEvidenceGroup(group.items)}
                          />
                          <span
                            class="shd-check-box"
                            class:checked={gState.allSelected}
                            class:partial={gState.partialSelected}
                            aria-hidden="true"
                          >
                            {#if gState.allSelected}
                              <Icon name="check" size={10} strokeWidth={2.5} />
                            {:else if gState.partialSelected}
                              <Icon name="minus" size={10} strokeWidth={2.5} />
                            {/if}
                          </span>
                        </label>

                        <button
                          type="button"
                          class="shd-group-toggle-btn"
                          aria-expanded={!isCollapsed}
                          aria-label={isCollapsed
                            ? $t('stageHandoff.curate.expandGroupAria', { group: groupTitle })
                            : $t('stageHandoff.curate.collapseGroupAria', { group: groupTitle })}
                          on:click={() => toggleEvidenceCollapse(group.category)}
                        >
                          <span class="shd-cat-icon tone-{catMeta.tone}" aria-hidden="true">
                            <Icon name={catMeta.icon} size={12} />
                          </span>
                          <span class="shd-group-title">{groupTitle}</span>
                          <span class="shd-group-counter mono tabular-nums">
                            {$t('stageHandoff.curate.groupCounter', {
                              selected: gState.selectedCount,
                              total: gState.totalCount,
                            })}
                          </span>
                          <span class="shd-chevron" aria-hidden="true">
                            <Icon name={isCollapsed ? 'chevron-right' : 'chevron-down'} size={12} />
                          </span>
                        </button>
                      </div>

                      {#if !isCollapsed}
                        <div class="shd-item-list">
                          {#each group.items as item (item.id)}
                            {@const isChecked = selection.evidenceIds.has(item.id)}
                            {@const isPreviewing = isRowPreviewing(previewTarget, 'evidence', item)}
                            {@const confPct = normalizeConfidencePct(item.confidence)}
                            {@const maskedTitle = maskPathsInText(item.title, $privacyConfig)}
                            {@const maskedValue = maskPathsInText(item.value, $privacyConfig)}
                            {@const maskedEvidence = item.evidence
                              ? maskPathsInText(item.evidence, $privacyConfig)
                              : ''}

                            <div
                              class="shd-item-row"
                              class:selected={isChecked}
                              class:is-previewing={isPreviewing}
                            >
                              <label class="shd-check-wrap shd-item-check">
                                <input
                                  type="checkbox"
                                  class="shd-native-checkbox"
                                  checked={isChecked}
                                  aria-label={maskedTitle}
                                  on:click|stopPropagation
                                  on:change={() => handleToggleEvidenceItem(item.id)}
                                />
                                <span
                                  class="shd-check-box"
                                  class:checked={isChecked}
                                  aria-hidden="true"
                                >
                                  {#if isChecked}
                                    <Icon name="check" size={10} strokeWidth={2.5} />
                                  {/if}
                                </span>
                              </label>

                              <button
                                type="button"
                                class="shd-item-trigger"
                                aria-pressed={isPreviewing}
                                title={$t('oneShotIntel.preview.btnTitle')}
                                on:click={() => toggleItemPreview('evidence', item)}
                              >
                                <div class="shd-item-top">
                                  <span class="shd-item-title">{maskedTitle}</span>
                                  <div class="shd-item-badges">
                                    {#if item.verified}
                                      <span class="shd-micro-pill tone-success">
                                        <Icon name="check-circle" size={10} />
                                        <span>{$t('stageHandoff.curate.verifiedBadge')}</span>
                                      </span>
                                    {:else if item.recommended}
                                      <span class="shd-micro-pill tone-accent">
                                        <span>{$t('stageHandoff.curate.recommendedBadge')}</span>
                                      </span>
                                    {/if}

                                    {#if item.revision > 0}
                                      <span class="shd-micro-pill tone-purple mono">
                                        {$t('stageHandoff.curate.revisedBadge', { rev: item.revision })}
                                      </span>
                                    {/if}

                                    {#if confPct > 0}
                                      <span class="shd-micro-pill tone-neutral mono tabular-nums">
                                        {confPct}%
                                      </span>
                                    {/if}

                                    {#if item.source_type}
                                      <span class="shd-micro-pill tone-muted">
                                        {formatSourceType(item.source_type, $t)}
                                      </span>
                                    {/if}
                                  </div>
                                </div>

                                {#if maskedValue && maskedValue !== maskedTitle}
                                  <div class="shd-value-row">
                                    <code class="shd-value-code mono privacy-blur-target">{maskedValue}</code>
                                  </div>
                                {/if}

                                {#if maskedEvidence}
                                  <p class="shd-evidence-note">{maskedEvidence}</p>
                                {/if}

                                {#if item.artifact_path}
                                  <div
                                    class="shd-artifact-ref mono privacy-blur-target"
                                    title={maskTooltipPath(item.artifact_path, $privacyConfig)}
                                  >
                                    <Icon name="folder" size={10} />
                                    <span class="truncate">
                                      {maskLocalPath(item.artifact_path, $privacyConfig)}
                                    </span>
                                  </div>
                                {/if}
                              </button>

                              <div class="shd-item-side-actions">
                                <button
                                  type="button"
                                  class="shd-preview-btn"
                                  class:active={isPreviewing}
                                  title={$t('oneShotIntel.preview.btnTitle')}
                                  aria-label={$t('oneShotIntel.preview.btnTitle')}
                                  on:click|stopPropagation={() => toggleItemPreview('evidence', item)}
                                >
                                  <Icon name="eye" size={11} />
                                  <span>{$t('oneShotIntel.preview.btnLabel')}</span>
                                </button>
                                {#if maskedValue}
                                  <button
                                    type="button"
                                    class="shd-copy-btn"
                                    title={$t('stageHandoff.curate.copyValue')}
                                    aria-label={$t('stageHandoff.curate.copyValue')}
                                    on:click|stopPropagation={() => handleCopy(item.value, false)}
                                  >
                                    <Icon name="copy" size={11} />
                                  </button>
                                {/if}
                              </div>
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </section>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Structured Artifact Groups (4 Canonical Categories, non-empty only) -->
            {#if filteredArtifactGroups.length > 0}
              <div class="shd-section-block">
                <div class="shd-section-heading">
                  <Icon name="box" size={12} />
                  <span>{$t('stageHandoff.curate.artifactSectionTitle')}</span>
                  <span class="shd-section-count mono tabular-nums">
                    {selectedArtifactCount}/{totalArtifactCount}
                  </span>
                </div>

                <div class="shd-group-stack">
                  {#each filteredArtifactGroups as group (group.category)}
                    {@const catMeta = getArtifactCategoryMeta(group.category)}
                    {@const groupTitle = $t(catMeta.labelKey)}
                    {@const gState = getGroupSelectionState(selection.artifactIds, group.items)}
                    {@const isCollapsed = Boolean(collapsedArtifactGroups[group.category])}

                    <section class="shd-group-card tone-{catMeta.tone}">
                      <div class="shd-group-head">
                        <label
                          class="shd-check-wrap"
                          title={$t('stageHandoff.curate.toggleGroupAria', { group: groupTitle })}
                        >
                          <input
                            type="checkbox"
                            class="shd-native-checkbox"
                            checked={gState.allSelected}
                            aria-label={$t('stageHandoff.curate.toggleGroupAria', { group: groupTitle })}
                            on:change={() => handleToggleArtifactGroup(group.items)}
                          />
                          <span
                            class="shd-check-box"
                            class:checked={gState.allSelected}
                            class:partial={gState.partialSelected}
                            aria-hidden="true"
                          >
                            {#if gState.allSelected}
                              <Icon name="check" size={10} strokeWidth={2.5} />
                            {:else if gState.partialSelected}
                              <Icon name="minus" size={10} strokeWidth={2.5} />
                            {/if}
                          </span>
                        </label>

                        <button
                          type="button"
                          class="shd-group-toggle-btn"
                          aria-expanded={!isCollapsed}
                          aria-label={isCollapsed
                            ? $t('stageHandoff.curate.expandGroupAria', { group: groupTitle })
                            : $t('stageHandoff.curate.collapseGroupAria', { group: groupTitle })}
                          on:click={() => toggleArtifactCollapse(group.category)}
                        >
                          <span class="shd-cat-icon tone-{catMeta.tone}" aria-hidden="true">
                            <Icon name={catMeta.icon} size={12} />
                          </span>
                          <span class="shd-group-title">{groupTitle}</span>
                          <span class="shd-group-counter mono tabular-nums">
                            {$t('stageHandoff.curate.groupCounter', {
                              selected: gState.selectedCount,
                              total: gState.totalCount,
                            })}
                          </span>
                          <span class="shd-chevron" aria-hidden="true">
                            <Icon name={isCollapsed ? 'chevron-right' : 'chevron-down'} size={12} />
                          </span>
                        </button>
                      </div>

                      {#if !isCollapsed}
                        <div class="shd-item-list">
                          {#each group.items as art (art.id)}
                            {@const isChecked = selection.artifactIds.has(art.id)}
                            {@const isPreviewing = isRowPreviewing(previewTarget, 'artifact', art)}
                            {@const maskedName = maskPathsInText(art.name, $privacyConfig)}
                            {@const maskedPath = maskLocalPath(art.path, $privacyConfig)}
                            {@const maskedTooltip = maskTooltipPath(art.path, $privacyConfig)}

                            <div
                              class="shd-item-row"
                              class:selected={isChecked}
                              class:is-previewing={isPreviewing}
                              class:is-missing={!art.exists_on_disk}
                            >
                              <label class="shd-check-wrap shd-item-check">
                                <input
                                  type="checkbox"
                                  class="shd-native-checkbox"
                                  checked={isChecked}
                                  aria-label={maskedName}
                                  on:click|stopPropagation
                                  on:change={() => handleToggleArtifactItem(art.id)}
                                />
                                <span
                                  class="shd-check-box"
                                  class:checked={isChecked}
                                  aria-hidden="true"
                                >
                                  {#if isChecked}
                                    <Icon name="check" size={10} strokeWidth={2.5} />
                                  {/if}
                                </span>
                              </label>

                              <button
                                type="button"
                                class="shd-item-trigger"
                                aria-pressed={isPreviewing}
                                title={$t('oneShotIntel.preview.btnTitle')}
                                on:click={() => toggleItemPreview('artifact', art)}
                              >
                                <div class="shd-item-top">
                                  <span class="shd-item-title mono">{maskedName}</span>
                                  <div class="shd-item-badges">
                                    {#if art.exists_on_disk}
                                      <span class="shd-micro-pill tone-success">
                                        <span class="shd-disk-dot ok" aria-hidden="true"></span>
                                        <span>{$t('stageHandoff.curate.onDiskBadge')}</span>
                                      </span>
                                    {:else}
                                      <span class="shd-micro-pill tone-warning">
                                        <Icon name="alert-triangle" size={10} />
                                        <span>{$t('stageHandoff.curate.missingBadge')}</span>
                                      </span>
                                    {/if}

                                    {#if art.verified}
                                      <span class="shd-micro-pill tone-info">
                                        <Icon name="check" size={10} />
                                        <span>{$t('stageHandoff.curate.verifiedBadge')}</span>
                                      </span>
                                    {/if}

                                    {#if art.size_bytes > 0}
                                      <span class="shd-micro-pill tone-neutral mono tabular-nums">
                                        {formatBytes(art.size_bytes)}
                                      </span>
                                    {/if}

                                    {#if art.sha256_prefix}
                                      <span class="shd-micro-pill tone-muted mono">
                                        {art.sha256_prefix}
                                      </span>
                                    {/if}
                                  </div>
                                </div>

                                <div class="shd-value-row">
                                  <span
                                    class="shd-artifact-path mono truncate privacy-blur-target"
                                    title={maskedTooltip}
                                  >
                                    {maskedPath}
                                  </span>
                                </div>
                              </button>

                              <div class="shd-item-side-actions">
                                <button
                                  type="button"
                                  class="shd-preview-btn"
                                  class:active={isPreviewing}
                                  title={$t('oneShotIntel.preview.btnTitle')}
                                  aria-label={$t('oneShotIntel.preview.btnTitle')}
                                  on:click|stopPropagation={() => toggleItemPreview('artifact', art)}
                                >
                                  <Icon name="eye" size={11} />
                                  <span>{$t('oneShotIntel.preview.btnLabel')}</span>
                                </button>
                                <button
                                  type="button"
                                  class="shd-copy-btn"
                                  title={$t('stageHandoff.curate.copyPath')}
                                  aria-label={$t('stageHandoff.curate.copyPath')}
                                  on:click|stopPropagation={() => handleCopy(art.path, true)}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                              </div>
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </section>
                  {/each}
                </div>
              </div>
            {/if}
          {/if}
        {:else if activeTab === 'process'}
          <!-- Tab 2: Process Trace -->
          {#if dossier.process_steps.length === 0}
            <div class="shd-empty">
              <span class="shd-empty-icon" aria-hidden="true">
                <Icon name="activity" size={20} />
              </span>
              <h4>{$t('stageHandoff.process.emptyTitle')}</h4>
              <p>{$t('stageHandoff.process.emptyDesc')}</p>
            </div>
          {:else}
            <ol class="shd-step-timeline">
              {#each dossier.process_steps as step (`step-${step.index}`)}
                {@const sKind = stepStatusKind(step)}
                {@const isExpanded = Boolean(expandedSteps[step.index])}
                {@const hasExpandable = Boolean(
                  step.thinking || step.tool_args_json || step.output_preview,
                )}

                <li class="shd-step-card kind-{sKind}">
                  <div class="shd-step-head">
                    <div class="shd-step-left">
                      <span class="shd-step-idx mono tabular-nums">
                        {$t('stageHandoff.process.stepNumber', { index: step.index })}
                      </span>

                      <span class="shd-tool-badge mono">
                        <Icon name={stepToolIcon(step.tool)} size={11} />
                        <span>{step.tool || $t('stageHandoff.process.reasoningOnly')}</span>
                      </span>

                      <span class="shd-step-status kind-{sKind}">
                        <span class="shd-step-dot" aria-hidden="true"></span>
                        <span>
                          {#if sKind === 'error'}
                            {$t('stageHandoff.process.statusError')}
                          {:else if sKind === 'running'}
                            {$t('stageHandoff.process.statusRunning')}
                          {:else if sKind === 'skipped'}
                            {$t('stageHandoff.process.statusSkipped')}
                          {:else}
                            {$t('stageHandoff.process.statusDone')}
                          {/if}
                        </span>
                      </span>

                      {#if step.cached}
                        <span class="shd-micro-pill tone-info">
                          {$t('stageHandoff.process.cachedBadge')}
                        </span>
                      {/if}
                    </div>

                    <div class="shd-step-right">
                      {#if step.duration_ms > 0}
                        <span class="shd-step-dur mono tabular-nums">
                          {formatDuration(step.duration_ms)}
                        </span>
                      {/if}

                      {#if hasExpandable}
                        <button
                          type="button"
                          class="shd-step-toggle"
                          aria-expanded={isExpanded}
                          on:click={() => toggleStepExpand(step.index)}
                        >
                          <span>
                            {isExpanded
                              ? $t('stageHandoff.process.collapseDetails')
                              : $t('stageHandoff.process.expandDetails')}
                          </span>
                          <Icon name={isExpanded ? 'chevron-up' : 'chevron-down'} size={11} />
                        </button>
                      {/if}
                    </div>
                  </div>

                  {#if step.plan}
                    <p class="shd-step-plan">{maskPathsInText(step.plan, $privacyConfig)}</p>
                  {/if}

                  {#if step.error}
                    <div class="shd-step-error">
                      <Icon name="alert-circle" size={12} />
                      <span>{maskPathsInText(step.error, $privacyConfig)}</span>
                    </div>
                  {/if}

                  {#if isExpanded && hasExpandable}
                    <div class="shd-step-details">
                      {#if step.thinking}
                        <div class="shd-detail-block">
                          <span class="shd-detail-label">{$t('stageHandoff.process.thinkingLabel')}</span>
                          <p class="shd-detail-prose">{maskPathsInText(step.thinking, $privacyConfig)}</p>
                        </div>
                      {/if}

                      {#if step.tool_args_json}
                        <div class="shd-detail-block">
                          <span class="shd-detail-label">{$t('stageHandoff.process.argsLabel')}</span>
                          <pre class="shd-code-pre mono privacy-blur-target">{maskPathsInText(
                              step.tool_args_json,
                              $privacyConfig,
                            )}</pre>
                        </div>
                      {/if}

                      {#if step.output_preview}
                        <div class="shd-detail-block">
                          <span class="shd-detail-label">{$t('stageHandoff.process.outputLabel')}</span>
                          <pre class="shd-code-pre mono privacy-blur-target">{maskPathsInText(
                              step.output_preview,
                              $privacyConfig,
                            )}</pre>
                        </div>
                      {/if}
                    </div>
                  {/if}
                </li>
              {/each}
            </ol>
          {/if}
        {:else if activeTab === 'credibility'}
          <!-- Tab 3: Credibility Breakdown, Conclusion, Injected Context & Handoff History -->
          <div class="shd-cred-panel">
            <!-- Credibility Breakdown Card -->
            <section class="shd-info-card">
              <div class="shd-info-card-head">
                <span class="shd-info-card-title">
                  <Icon name={credibilityIcon(credibility.level)} size={13} />
                  <span>{$t('stageHandoff.credibility.breakdownTitle')}</span>
                </span>
                <span class="shd-cred-badge tone-{credibilityTone(credibility.level)}">
                  <span>{$t(`stageHandoff.credibility.${credibility.level}`)}</span>
                  <strong class="mono tabular-nums">
                    {$t('stageHandoff.credibility.scoreLabel', { score: credibility.score })}
                  </strong>
                </span>
              </div>

              <div class="shd-metric-grid tabular-nums">
                <div class="shd-metric-tile">
                  <span class="shd-metric-label">{$t('stageHandoff.credibility.metricTools')}</span>
                  <strong class="shd-metric-val mono">
                    {credibility.tool_succeeded}/{credibility.tool_total}
                  </strong>
                </div>
                <div class="shd-metric-tile">
                  <span class="shd-metric-label">{$t('stageHandoff.credibility.metricEvidence')}</span>
                  <strong class="shd-metric-val mono">
                    {credibility.verified_evidence}/{credibility.total_evidence}
                  </strong>
                </div>
                <div class="shd-metric-tile">
                  <span class="shd-metric-label">{$t('stageHandoff.credibility.metricArtifacts')}</span>
                  <strong class="shd-metric-val mono">
                    {credibility.verified_artifacts}/{credibility.total_artifacts}
                  </strong>
                </div>
                <div class="shd-metric-tile">
                  <span class="shd-metric-label">{$t('stageHandoff.credibility.metricAudit4d')}</span>
                  <strong class="shd-metric-val mono">
                    {#if credibility.audit_4d_score > 0}
                      {credibility.audit_4d_score}/100
                    {:else}
                      {$t('stageHandoff.credibility.metricAuditNA')}
                    {/if}
                  </strong>
                </div>
              </div>

              {#if credibility.audit_fixation_risk}
                <div class="shd-risk-row">
                  <span
                    class="shd-micro-pill tone-{credibility.audit_fixation_risk === 'high'
                      ? 'danger'
                      : credibility.audit_fixation_risk === 'moderate'
                        ? 'warning'
                        : 'success'}"
                  >
                    <Icon name="shield" size={10} />
                    <span>
                      {$t('stageHandoff.credibility.fixationRisk', {
                        risk: formatRiskLabel(credibility.audit_fixation_risk, $t),
                      })}
                    </span>
                  </span>
                </div>
              {/if}

              <div class="shd-reasons-box">
                <span class="shd-detail-label">{$t('stageHandoff.credibility.reasonsHeading')}</span>
                {#if credibility.reasons.length > 0}
                  <ul class="shd-reasons-list full">
                    {#each credibility.reasons as reason, idx (`full-reason-${idx}`)}
                      <li>
                        <span class="shd-reason-bullet" aria-hidden="true"></span>
                        <span>{maskPathsInText(reason, $privacyConfig)}</span>
                      </li>
                    {/each}
                  </ul>
                {:else}
                  <p class="shd-muted-note">{$t('stageHandoff.credibility.noReasons')}</p>
                {/if}
              </div>
            </section>

            <!-- Full Stage Conclusion Box -->
            <section class="shd-info-card">
              <div class="shd-info-card-head">
                <span class="shd-info-card-title">
                  <Icon name="file-text" size={13} />
                  <span>{$t('stageHandoff.handoff.conclusionTitle')}</span>
                </span>
                {#if hasConclusion}
                  <button
                    type="button"
                    class="shd-preset-btn"
                    on:click={() => handleCopy(dossier.conclusion, false)}
                  >
                    <Icon name="copy" size={11} />
                    <span>{$t('stageHandoff.handoff.copyConclusion')}</span>
                  </button>
                {/if}
              </div>

              {#if hasConclusion}
                <p class="shd-conclusion-full">{maskPathsInText(dossier.conclusion, $privacyConfig)}</p>
              {:else}
                <p class="shd-muted-note">{$t('stageHandoff.handoff.conclusionEmpty')}</p>
              {/if}

              {#if dossier.gate_status || dossier.gate_reason}
                <div class="shd-gate-line">
                  <span class="shd-micro-pill tone-info">{$t('stageHandoff.handoff.gateLabel')}</span>
                  {#if dossier.gate_status}
                    <span class="mono">{dossier.gate_status}</span>
                  {/if}
                  {#if dossier.gate_reason}
                    <span>{maskPathsInText(dossier.gate_reason, $privacyConfig)}</span>
                  {/if}
                </div>
              {/if}
            </section>

            <!-- Upstream Injected Context (if this stage received curated context) -->
            {#if dossier.injected_context}
              {@const inj = dossier.injected_context}
              <section class="shd-info-card is-accent">
                <div class="shd-info-card-head">
                  <span class="shd-info-card-title">
                    <Icon name="git-branch" size={13} />
                    <span>{$t('stageHandoff.handoff.injectedTitle')}</span>
                  </span>
                  <div class="shd-item-badges">
                    <span class="shd-micro-pill tone-accent">
                      {$t('stageHandoff.handoff.injectedFrom', {
                        source: formatRoleShort(inj.source_role, $t),
                      })}
                    </span>
                    {#if inj.strict_grounding}
                      <span class="shd-micro-pill tone-success">
                        <Icon name="lock" size={10} />
                        <span>{$t('stageHandoff.handoff.injectedStrict')}</span>
                      </span>
                    {/if}
                  </div>
                </div>

                <div class="shd-injected-summary tabular-nums">
                  <span>
                    {inj.selected_intel?.length > 0
                      ? $t('stageHandoff.handoff.injectedCountsWithIntel', {
                          ev: inj.evidence.length,
                          art: inj.artifacts.length,
                          intel: inj.selected_intel.length,
                        })
                      : $t('stageHandoff.handoff.injectedCounts', {
                          ev: inj.evidence.length,
                          art: inj.artifacts.length,
                        })}
                  </span>
                  {#if inj.include_conclusion}
                    <span class="shd-micro-pill tone-neutral">
                      {$t('stageHandoff.handoff.historyConclusionTag')}
                    </span>
                  {/if}
                </div>

                {#if inj.operator_note}
                  <div class="shd-injected-note">
                    <span class="shd-detail-label">{$t('stageHandoff.handoff.injectedOperatorNote')}</span>
                    <p>{maskPathsInText(inj.operator_note, $privacyConfig)}</p>
                  </div>
                {/if}

                {#if inj.evidence.length > 0}
                  <div class="shd-injected-chips">
                    {#each inj.evidence.slice(0, 8) as evItem (`inj-ev-${evItem.id}`)}
                      <span class="shd-injected-chip" title={maskPathsInText(evItem.value, $privacyConfig)}>
                        <Icon name={getEvidenceCategoryMeta(evItem.category).icon} size={10} />
                        <span class="truncate">{maskPathsInText(evItem.title, $privacyConfig)}</span>
                      </span>
                    {/each}
                  </div>
                {/if}
              </section>
            {/if}

            <!-- Session Handoff History Timeline -->
            <section class="shd-info-card">
              <div class="shd-info-card-head">
                <span class="shd-info-card-title">
                  <Icon name="clock" size={13} />
                  <span>{$t('stageHandoff.handoff.historyTitle')}</span>
                </span>
                <span class="shd-section-count mono tabular-nums">
                  {handoffHistoryReversed.length}
                </span>
              </div>

              {#if handoffHistoryReversed.length === 0}
                <p class="shd-muted-note">{$t('stageHandoff.handoff.historyEmpty')}</p>
              {:else}
                <ul class="shd-history-list">
                  {#each handoffHistoryReversed as rec (rec.id)}
                    <li class="shd-history-item">
                      <div class="shd-history-top">
                        <div class="shd-history-route">
                          <span class="shd-micro-pill tone-info">
                            {formatRoleShort(rec.source_role, $t)}
                          </span>
                          <Icon name="arrow-right" size={11} />
                          {#each rec.target_roles as trId (`${rec.id}-${trId}`)}
                            <span class="shd-micro-pill tone-accent">
                              {formatRoleShort(trId, $t)}
                            </span>
                          {/each}
                        </div>

                        <div class="shd-history-meta tabular-nums">
                          <span class="mono">
                            {rec.intel_count > 0
                              ? $t('stageHandoff.handoff.historyCountsWithIntel', {
                                  ev: rec.evidence_count,
                                  art: rec.artifact_count,
                                  intel: rec.intel_count,
                                })
                              : $t('stageHandoff.handoff.historyCounts', {
                                  ev: rec.evidence_count,
                                  art: rec.artifact_count,
                                })}
                          </span>
                          {#if rec.strict_grounding}
                            <span class="shd-micro-pill tone-success">
                              <Icon name="lock" size={9} />
                              <span>{$t('stageHandoff.handoff.injectedStrict')}</span>
                            </span>
                          {/if}
                          {#if rec.timestamp}
                            <span class="shd-history-ts mono">{formatTime(rec.timestamp)}</span>
                          {/if}
                        </div>
                      </div>

                      {#if rec.operator_note}
                        <p class="shd-history-note">{maskPathsInText(rec.operator_note, $privacyConfig)}</p>
                      {/if}
                    </li>
                  {/each}
                </ul>
              {/if}
            </section>
          </div>
        {:else if activeTab === 'intel'}
          <!-- Tab 4: Interactive External Intel Search (GitHub / arXiv / CodeShare / Community) -->
          <div class="shd-intel-panel">
            <div class="shd-intel-search-bar">
              <div class="shd-intel-query-wrap">
                <Icon name="search" size={12} />
                <input
                  type="text"
                  class="shd-intel-query-input"
                  bind:value={intelQuery}
                  disabled={intelSearching}
                  placeholder={$t('oneShotIntel.handoffIntel.queryPlaceholder')}
                  aria-label={$t('oneShotIntel.handoffIntel.queryPlaceholder')}
                  on:keydown={handleIntelQueryKeydown}
                />
              </div>

              <button
                type="button"
                class="shd-preset-btn"
                disabled={intelSearching}
                title={$t('oneShotIntel.handoffIntel.suggestBtn')}
                on:click={handleAutoFillIntelQuery}
              >
                <Icon name="sparkles" size={11} />
                <span>{$t('oneShotIntel.handoffIntel.suggestBtn')}</span>
              </button>

              <button
                type="button"
                class="shd-preset-btn accent"
                disabled={intelSearching}
                on:click={handleSearchExternalIntel}
              >
                {#if intelSearching}
                  <span class="shd-mini-spinner" aria-hidden="true"></span>
                  <span>{$t('oneShotIntel.handoffIntel.searchingBtn')}</span>
                {:else}
                  <Icon name="globe" size={11} />
                  <span>{$t('oneShotIntel.handoffIntel.searchBtn')}</span>
                {/if}
              </button>
            </div>

            <div class="shd-intel-controls-row">
              <div class="shd-intel-sources" role="group" aria-label={$t('oneShotIntel.policy.stripTitle')}>
                {#each INTEL_SOURCES as src (src.id)}
                  {@const active = isIntelSourceEnabled(intelSources, src.id)}
                  <button
                    type="button"
                    class="shd-intel-src-chip tone-{src.tone}"
                    class:active
                    disabled={intelSearching}
                    aria-pressed={active}
                    on:click={() => handleToggleIntelSource(src.id)}
                  >
                    <Icon name={src.icon} size={10} />
                    <span>{$t(src.labelKey)}</span>
                  </button>
                {/each}
              </div>

              {#if selectedIntelCount > 0}
                <div class="shd-intel-sel-summary">
                  <span class="shd-micro-pill tone-accent mono tabular-nums">
                    {$t('oneShotIntel.handoffIntel.selectedCount', { count: selectedIntelCount })}
                  </span>
                  <button
                    type="button"
                    class="shd-link-inline"
                    on:click={handleClearSelectedIntel}
                  >
                    {$t('oneShotIntel.handoffIntel.clearSelected')}
                  </button>
                </div>
              {/if}
            </div>

            {#if intelSearchError}
              <div class="shd-step-error">
                <Icon name="alert-circle" size={12} />
                <span>{maskPathsInText(intelSearchError, $privacyConfig)}</span>
              </div>
            {/if}

            {#if intelSearchResult?.warnings?.length > 0}
              <div class="shd-intel-warnings">
                <Icon name="alert-triangle" size={11} />
                <span>
                  {$t('oneShotIntel.handoffIntel.warningsLabel')}:
                  {maskPathsInText(intelSearchResult.warnings.join(' · '), $privacyConfig)}
                </span>
              </div>
            {/if}

            {#if intelSearchResult}
              <div class="shd-section-block">
                <div class="shd-section-heading">
                  <Icon name="globe" size={12} />
                  <span>{$t('oneShotIntel.handoffIntel.searchResultsHeading')}</span>
                  <span class="shd-section-count mono tabular-nums">{intelSearchItems.length}</span>
                  {#if intelSearchResult.cached}
                    <span class="shd-micro-pill tone-info">
                      {$t('oneShotIntel.handoffIntel.cachedBadge')}
                    </span>
                  {/if}
                </div>

                {#if intelSearchItems.length === 0}
                  <div class="shd-empty">
                    <span class="shd-empty-icon" aria-hidden="true">
                      <Icon name="search" size={18} />
                    </span>
                    <h4>{$t('oneShotIntel.handoffIntel.noResultsTitle')}</h4>
                    <p>{$t('oneShotIntel.handoffIntel.noResultsDesc')}</p>
                  </div>
                {:else}
                  <div class="shd-group-card">
                    <div class="shd-item-list">
                      {#each intelSearchItems as intelItem (intelItem.id || intelItem.url)}
                        {@const sMeta = getIntelSourceMeta(intelItem.source)}
                        {@const isChecked = selectedIntelKeySet.has(intelItemKey(intelItem))}
                        {@const isPreviewing = isRowPreviewing(previewTarget, 'intel', intelItem)}
                        {@const relPct = formatIntelRelevancePct(intelItem.relevance)}

                        <div
                          class="shd-item-row"
                          class:selected={isChecked}
                          class:is-previewing={isPreviewing}
                        >
                          <label class="shd-check-wrap shd-item-check">
                            <input
                              type="checkbox"
                              class="shd-native-checkbox"
                              checked={isChecked}
                              aria-label={intelItem.title}
                              on:click|stopPropagation
                              on:change={() => handleToggleIntelItem(intelItem)}
                            />
                            <span
                              class="shd-check-box"
                              class:checked={isChecked}
                              aria-hidden="true"
                            >
                              {#if isChecked}
                                <Icon name="check" size={10} strokeWidth={2.5} />
                              {/if}
                            </span>
                          </label>

                          <button
                            type="button"
                            class="shd-item-trigger"
                            aria-pressed={isPreviewing}
                            title={$t('oneShotIntel.preview.btnTitle')}
                            on:click={() => toggleItemPreview('intel', intelItem)}
                          >
                            <div class="shd-item-top">
                              <span class="shd-micro-pill tone-{sMeta.tone}">
                                <Icon name={sMeta.icon} size={10} />
                                <span>{$t(sMeta.labelKey)}</span>
                              </span>
                              <span class="shd-item-title">
                                {maskPathsInText(intelItem.title, $privacyConfig)}
                              </span>
                              <div class="shd-item-badges">
                                {#if intelItem.stars > 0}
                                  <span class="shd-micro-pill tone-neutral mono tabular-nums">
                                    {$t('oneShotIntel.card.starsLabel', { count: intelItem.stars })}
                                  </span>
                                {/if}
                                {#if intelItem.language}
                                  <span class="shd-micro-pill tone-muted mono">
                                    {intelItem.language}
                                  </span>
                                {/if}
                                {#if relPct > 0}
                                  <span class="shd-micro-pill tone-accent mono tabular-nums">
                                    {relPct}%
                                  </span>
                                {/if}
                              </div>
                            </div>

                            {#if intelItem.summary || intelItem.snippet}
                              <p class="shd-evidence-note">
                                {maskPathsInText(intelItem.summary || intelItem.snippet, $privacyConfig)}
                              </p>
                            {/if}

                            {#if isSafeExternalUrl(intelItem.url)}
                              <div class="shd-artifact-ref mono">
                                <Icon name="link" size={10} />
                                <span class="truncate">{intelItem.url}</span>
                              </div>
                            {/if}
                          </button>

                          <div class="shd-item-side-actions">
                            <button
                              type="button"
                              class="shd-preview-btn"
                              class:active={isPreviewing}
                              title={$t('oneShotIntel.preview.btnTitle')}
                              aria-label={$t('oneShotIntel.preview.btnTitle')}
                              on:click|stopPropagation={() => toggleItemPreview('intel', intelItem)}
                            >
                              <Icon name="eye" size={11} />
                              <span>{$t('oneShotIntel.preview.btnLabel')}</span>
                            </button>
                            {#if intelItem.url}
                              <button
                                type="button"
                                class="shd-copy-btn"
                                title={$t('oneShotIntel.preview.copyUrl')}
                                aria-label={$t('oneShotIntel.preview.copyUrl')}
                                on:click|stopPropagation={() => handleCopy(intelItem.url, false)}
                              >
                                <Icon name="copy" size={11} />
                              </button>
                            {/if}
                          </div>
                        </div>
                      {/each}
                    </div>
                  </div>
                {/if}
              </div>
            {:else if sessionIntelLeads.length > 0}
              <div class="shd-section-block">
                <div class="shd-section-heading">
                  <Icon name="radar" size={12} />
                  <span>{$t('oneShotIntel.handoffIntel.sessionLeadsHeading')}</span>
                  <span class="shd-section-count mono tabular-nums">{sessionIntelLeads.length}</span>
                </div>

                <div class="shd-group-card">
                  <div class="shd-item-list">
                    {#each sessionIntelLeads as intelItem (intelItem.id || intelItem.url)}
                      {@const sMeta = getIntelSourceMeta(intelItem.source)}
                      {@const isChecked = selectedIntelKeySet.has(intelItemKey(intelItem))}
                      {@const isPreviewing = isRowPreviewing(previewTarget, 'intel', intelItem)}

                      <div
                        class="shd-item-row"
                        class:selected={isChecked}
                        class:is-previewing={isPreviewing}
                      >
                        <label class="shd-check-wrap shd-item-check">
                          <input
                            type="checkbox"
                            class="shd-native-checkbox"
                            checked={isChecked}
                            aria-label={intelItem.title}
                            on:click|stopPropagation
                            on:change={() => handleToggleIntelItem(intelItem)}
                          />
                          <span
                            class="shd-check-box"
                            class:checked={isChecked}
                            aria-hidden="true"
                          >
                            {#if isChecked}
                              <Icon name="check" size={10} strokeWidth={2.5} />
                            {/if}
                          </span>
                        </label>

                        <button
                          type="button"
                          class="shd-item-trigger"
                          aria-pressed={isPreviewing}
                          title={$t('oneShotIntel.preview.btnTitle')}
                          on:click={() => toggleItemPreview('intel', intelItem)}
                        >
                          <div class="shd-item-top">
                            <span class="shd-micro-pill tone-{sMeta.tone}">
                              <Icon name={sMeta.icon} size={10} />
                              <span>{$t(sMeta.labelKey)}</span>
                            </span>
                            <span class="shd-item-title">
                              {maskPathsInText(intelItem.title, $privacyConfig)}
                            </span>
                          </div>
                          {#if intelItem.summary || intelItem.snippet}
                            <p class="shd-evidence-note">
                              {maskPathsInText(intelItem.summary || intelItem.snippet, $privacyConfig)}
                            </p>
                          {/if}
                        </button>

                        <div class="shd-item-side-actions">
                          <button
                            type="button"
                            class="shd-preview-btn"
                            class:active={isPreviewing}
                            title={$t('oneShotIntel.preview.btnTitle')}
                            aria-label={$t('oneShotIntel.preview.btnTitle')}
                            on:click|stopPropagation={() => toggleItemPreview('intel', intelItem)}
                          >
                            <Icon name="eye" size={11} />
                            <span>{$t('oneShotIntel.preview.btnLabel')}</span>
                          </button>
                        </div>
                      </div>
                    {/each}
                  </div>
                </div>
              </div>
            {:else}
              <div class="shd-empty">
                <span class="shd-empty-icon" aria-hidden="true">
                  <Icon name="globe" size={20} />
                </span>
                <h4>{$t('oneShotIntel.handoffIntel.emptyTitle')}</h4>
                <p>{$t('oneShotIntel.handoffIntel.emptyDesc')}</p>
              </div>
            {/if}
          </div>
        {/if}
      </div>

      <!-- 4b. Side-by-Side / Stacked Rich Detail Preview Pane -->
      {#if previewTarget && previewTarget.item}
        <aside class="shd-preview-pane" aria-label={$t('oneShotIntel.preview.paneAria')}>
          <header class="shd-preview-head">
            <div class="shd-preview-head-left">
              <span class="shd-micro-pill tone-accent">
                <Icon
                  name={previewTarget.kind === 'evidence'
                    ? 'database'
                    : previewTarget.kind === 'artifact'
                      ? 'box'
                      : 'globe'}
                  size={10}
                />
                <span>
                  {previewTarget.kind === 'evidence'
                    ? $t('oneShotIntel.preview.typeEvidence')
                    : previewTarget.kind === 'artifact'
                      ? $t('oneShotIntel.preview.typeArtifact')
                      : $t('oneShotIntel.preview.typeIntel')}
                </span>
              </span>
            </div>

            <div class="shd-preview-head-actions">
              <button
                type="button"
                class="shd-preset-btn"
                class:accent={!previewItemSelected}
                on:click={handleTogglePreviewInclusion}
              >
                <Icon name={previewItemSelected ? 'minus' : 'plus'} size={11} />
                <span>
                  {previewItemSelected
                    ? $t('oneShotIntel.preview.removeBtn')
                    : $t('oneShotIntel.preview.includeBtn')}
                </span>
              </button>

              <button
                type="button"
                class="shd-icon-btn"
                title={$t('oneShotIntel.preview.closeAria')}
                aria-label={$t('oneShotIntel.preview.closeAria')}
                on:click={closePreviewPane}
              >
                <Icon name="x" size={12} />
              </button>
            </div>
          </header>

          <div class="shd-preview-scroll">
            {#if previewTarget.kind === 'evidence'}
              {@const ev = previewTarget.item}
              {@const evCat = getEvidenceCategoryMeta(ev.category)}
              {@const evConf = normalizeConfidencePct(ev.confidence)}

              <h3 class="shd-preview-title">{maskPathsInText(ev.title, $privacyConfig)}</h3>

              <div class="shd-preview-badges">
                <span class="shd-micro-pill tone-{evCat.tone}">
                  <Icon name={evCat.icon} size={10} />
                  <span>{$t(evCat.labelKey)}</span>
                </span>
                {#if ev.verified}
                  <span class="shd-micro-pill tone-success">
                    <Icon name="check-circle" size={10} />
                    <span>{$t('stageHandoff.curate.verifiedBadge')}</span>
                  </span>
                {:else if ev.recommended}
                  <span class="shd-micro-pill tone-accent">
                    <span>{$t('stageHandoff.curate.recommendedBadge')}</span>
                  </span>
                {/if}
                {#if ev.revision > 0}
                  <span class="shd-micro-pill tone-purple mono">
                    {$t('stageHandoff.curate.revisedBadge', { rev: ev.revision })}
                  </span>
                {/if}
                {#if evConf > 0}
                  <span class="shd-micro-pill tone-neutral mono tabular-nums">{evConf}%</span>
                {/if}
                {#if ev.source_type}
                  <span class="shd-micro-pill tone-muted">
                    {formatSourceType(ev.source_type, $t)}
                  </span>
                {/if}
              </div>

              <div class="shd-preview-block">
                <div class="shd-preview-block-head">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldValue')}</span>
                  <button
                    type="button"
                    class="shd-preset-btn"
                    on:click={() => handleCopy(ev.value, false)}
                  >
                    <Icon name="copy" size={10} />
                    <span>{$t('oneShotIntel.preview.copyValue')}</span>
                  </button>
                </div>
                <pre class="shd-preview-code mono privacy-blur-target">{maskPathsInText(
                    ev.value || '',
                    $privacyConfig,
                  )}</pre>
              </div>

              {#if ev.evidence}
                <div class="shd-preview-block">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldEvidence')}</span>
                  <p class="shd-preview-prose">
                    {maskPathsInText(ev.evidence, $privacyConfig)}
                  </p>
                </div>
              {/if}

              {#if ev.artifact_path}
                <div class="shd-preview-block">
                  <div class="shd-preview-block-head">
                    <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldArtifactRef')}</span>
                    <button
                      type="button"
                      class="shd-preset-btn"
                      on:click={() => handleCopy(ev.artifact_path, true)}
                    >
                      <Icon name="copy" size={10} />
                      <span>{$t('oneShotIntel.preview.copyPath')}</span>
                    </button>
                  </div>
                  <div
                    class="shd-preview-path mono privacy-blur-target"
                    title={maskTooltipPath(ev.artifact_path, $privacyConfig)}
                  >
                    {maskLocalPath(ev.artifact_path, $privacyConfig)}
                  </div>
                </div>
              {/if}
            {:else if previewTarget.kind === 'artifact'}
              {@const art = previewTarget.item}
              {@const artCat = getArtifactCategoryMeta(art.category)}

              <h3 class="shd-preview-title mono">{maskPathsInText(art.name, $privacyConfig)}</h3>

              <div class="shd-preview-badges">
                <span class="shd-micro-pill tone-{artCat.tone}">
                  <Icon name={artCat.icon} size={10} />
                  <span>{$t(artCat.labelKey)}</span>
                </span>
                {#if art.exists_on_disk}
                  <span class="shd-micro-pill tone-success">
                    <span class="shd-disk-dot ok" aria-hidden="true"></span>
                    <span>{$t('stageHandoff.curate.onDiskBadge')}</span>
                  </span>
                {:else}
                  <span class="shd-micro-pill tone-warning">
                    <Icon name="alert-triangle" size={10} />
                    <span>{$t('stageHandoff.curate.missingBadge')}</span>
                  </span>
                {/if}
                {#if art.verified}
                  <span class="shd-micro-pill tone-info">
                    <Icon name="check" size={10} />
                    <span>{$t('stageHandoff.curate.verifiedBadge')}</span>
                  </span>
                {/if}
              </div>

              <div class="shd-preview-meta-grid tabular-nums">
                <div class="shd-preview-meta-cell">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldSize')}</span>
                  <span class="mono">
                    {art.size_bytes > 0
                      ? formatBytes(art.size_bytes)
                      : activeArtifactPreview?.data?.size_bytes > 0
                        ? formatBytes(activeArtifactPreview.data.size_bytes)
                        : '-'}
                  </span>
                </div>
                <div class="shd-preview-meta-cell">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldSha')}</span>
                  <span class="mono">
                    {art.sha256_prefix || activeArtifactPreview?.data?.sha256_prefix || '-'}
                  </span>
                </div>
              </div>

              <div class="shd-preview-block">
                <div class="shd-preview-block-head">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldPath')}</span>
                  <button
                    type="button"
                    class="shd-preset-btn"
                    on:click={() => handleCopy(art.path, true)}
                  >
                    <Icon name="copy" size={10} />
                    <span>{$t('oneShotIntel.preview.copyPath')}</span>
                  </button>
                </div>
                <div
                  class="shd-preview-path mono privacy-blur-target"
                  title={maskTooltipPath(art.path, $privacyConfig)}
                >
                  {maskLocalPath(art.path, $privacyConfig)}
                </div>
              </div>

              <div class="shd-preview-block">
                <div class="shd-preview-block-head">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldFileContent')}</span>
                  {#if activeArtifactPreview?.data?.truncated}
                    <span class="shd-micro-pill tone-warning">
                      {$t('oneShotIntel.preview.truncatedNotice')}
                    </span>
                  {/if}
                </div>

                {#if activeArtifactPreview?.loading}
                  <div class="shd-preview-loading">
                    <span class="shd-mini-spinner" aria-hidden="true"></span>
                    <span>{$t('oneShotIntel.preview.loadingFile')}</span>
                  </div>
                {:else if activeArtifactPreview?.data?.is_binary}
                  <div class="shd-preview-notice">
                    <Icon name="box" size={13} />
                    <div>
                      <strong>{$t('oneShotIntel.preview.binaryFileTitle')}</strong>
                      <p>{$t('oneShotIntel.preview.binaryFileDesc')}</p>
                      {#if activeArtifactPreview.data.content}
                        <pre class="shd-preview-code sm mono">{maskPathsInText(
                            activeArtifactPreview.data.content,
                            $privacyConfig,
                          )}</pre>
                      {/if}
                    </div>
                  </div>
                {:else if activeArtifactPreview?.data?.content}
                  <pre class="shd-preview-code tall mono privacy-blur-target">{maskPathsInText(
                      activeArtifactPreview.data.content,
                      $privacyConfig,
                    )}</pre>
                {:else if activeArtifactPreview?.data?.error}
                  <div class="shd-preview-notice">
                    <Icon name="info" size={13} />
                    <span>
                      {$t('oneShotIntel.preview.previewErrorPrefix', {
                        error: maskPathsInText(activeArtifactPreview.data.error, $privacyConfig),
                      })}
                    </span>
                  </div>
                {:else}
                  <div class="shd-preview-notice">
                    <Icon name="info" size={13} />
                    <span>{$t('oneShotIntel.preview.previewUnavailable')}</span>
                  </div>
                {/if}
              </div>
            {:else if previewTarget.kind === 'intel'}
              {@const intel = previewTarget.item}
              {@const iMeta = getIntelSourceMeta(intel.source)}
              {@const iRel = formatIntelRelevancePct(intel.relevance)}

              <h3 class="shd-preview-title">{maskPathsInText(intel.title, $privacyConfig)}</h3>

              <div class="shd-preview-badges">
                <span class="shd-micro-pill tone-{iMeta.tone}">
                  <Icon name={iMeta.icon} size={10} />
                  <span>{$t(iMeta.labelKey)}</span>
                </span>
                {#if intel.author}
                  <span class="shd-micro-pill tone-neutral mono">{intel.author}</span>
                {/if}
                {#if intel.stars > 0}
                  <span class="shd-micro-pill tone-warning mono tabular-nums">
                    {$t('oneShotIntel.card.starsLabel', { count: intel.stars })}
                  </span>
                {/if}
                {#if intel.language}
                  <span class="shd-micro-pill tone-muted mono">{intel.language}</span>
                {/if}
                {#if iRel > 0}
                  <span class="shd-micro-pill tone-accent mono tabular-nums">{iRel}%</span>
                {/if}
              </div>

              {#if intel.url}
                <div class="shd-preview-block">
                  <div class="shd-preview-block-head">
                    <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldUrl')}</span>
                    <button
                      type="button"
                      class="shd-preset-btn"
                      on:click={() => handleCopy(intel.url, false)}
                    >
                      <Icon name="copy" size={10} />
                      <span>{$t('oneShotIntel.preview.copyUrl')}</span>
                    </button>
                  </div>
                  {#if isSafeExternalUrl(intel.url)}
                    <button
                      type="button"
                      class="shd-preview-link mono"
                      on:click={() => openSafeExternalUrl(intel.url)}
                    >
                      <span>{intel.url}</span>
                      <Icon name="external-link" size={10} />
                    </button>
                  {:else}
                    <div class="shd-preview-path mono">{intel.url}</div>
                  {/if}
                </div>
              {/if}

              {#if intel.tags?.length > 0}
                <div class="shd-preview-block">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldTags')}</span>
                  <div class="shd-preview-badges">
                    {#each intel.tags as tag (`tag-${tag}`)}
                      <span class="shd-micro-pill tone-neutral mono">{tag}</span>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if intel.summary}
                <div class="shd-preview-block">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldSummary')}</span>
                  <p class="shd-preview-prose">{maskPathsInText(intel.summary, $privacyConfig)}</p>
                </div>
              {/if}

              {#if intel.snippet && intel.snippet !== intel.summary}
                <div class="shd-preview-block">
                  <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldSnippet')}</span>
                  <pre class="shd-preview-code mono">{maskPathsInText(
                      intel.snippet,
                      $privacyConfig,
                    )}</pre>
                </div>
              {/if}

              {#if intel.url}
                <div class="shd-preview-block">
                  <div class="shd-preview-block-head">
                    <span class="shd-detail-label">{$t('oneShotIntel.preview.fieldFullDoc')}</span>
                    <button
                      type="button"
                      class="shd-preset-btn accent"
                      disabled={Boolean(activeIntelDoc?.loading)}
                      on:click={() => handleFetchIntelDoc(intel)}
                    >
                      {#if activeIntelDoc?.loading}
                        <span class="shd-mini-spinner" aria-hidden="true"></span>
                        <span>{$t('oneShotIntel.handoffIntel.fetchingDocBtn')}</span>
                      {:else}
                        <Icon name="download" size={10} />
                        <span>{$t('oneShotIntel.handoffIntel.fetchDocBtn')}</span>
                      {/if}
                    </button>
                  </div>

                  {#if activeIntelDoc?.error}
                    <div class="shd-preview-notice">
                      <Icon name="alert-circle" size={12} />
                      <span>{maskPathsInText(activeIntelDoc.error, $privacyConfig)}</span>
                    </div>
                  {:else if activeIntelDoc?.data}
                    <pre class="shd-preview-code tall mono">{maskPathsInText(
                        activeIntelDoc.data.content || '',
                        $privacyConfig,
                      )}</pre>
                  {/if}
                </div>
              {/if}
            {/if}
          </div>
        </aside>
      {/if}
      </div>

      <!-- 5. Sticky Bottom Downstream Context Dispatch Bar -->
      <footer class="shd-footer">
        <!-- Row 1: Packet Meter + Strict Grounding -->
        <div class="shd-footer-meter-row">
          <div class="shd-packet-meter tabular-nums">
            <Icon name="layers" size={12} />
            <span>
              {$t('stageHandoff.dispatch.packetSummaryWithIntel', {
                ev: selectedEvidenceCount,
                art: selectedArtifactCount,
                intel: selectedIntelCount,
                kb: packetKB,
              })}
            </span>
            {#if selection.includeConclusion && hasConclusion}
              <span class="shd-micro-pill tone-accent">
                {$t('stageHandoff.dispatch.packetWithConclusion')}
              </span>
            {/if}
          </div>

          <label
            class="shd-check-label shd-strict-toggle"
            title={$t('stageHandoff.dispatch.strictGroundingTitle')}
          >
            <input
              type="checkbox"
              class="shd-native-checkbox"
              checked={selection.strictGrounding}
              on:change={handleToggleStrictGrounding}
            />
            <span
              class="shd-check-box"
              class:checked={selection.strictGrounding}
              aria-hidden="true"
            >
              {#if selection.strictGrounding}
                <Icon name="check" size={10} strokeWidth={2.5} />
              {/if}
            </span>
            <Icon name="lock" size={11} />
            <span>{$t('stageHandoff.dispatch.strictGrounding')}</span>
          </label>
        </div>

        <!-- Row 2: Target Downstream Modules Multi-Select Pills -->
        <div class="shd-target-row">
          <span class="shd-footer-label">{$t('stageHandoff.dispatch.targetRolesLabel')}</span>
          <div class="shd-target-pills" role="group" aria-label={$t('stageHandoff.dispatch.targetRolesLabel')}>
            {#each selectableRoles as roleId (roleId)}
              {@const rMeta = getStageRoleMeta(roleId)}
              {@const isPicked = targetRoleSet.has(roleId)}
              {@const isRec = recommendedRoleSet.has(roleId)}
              <button
                type="button"
                class="shd-target-pill tone-{rMeta.tone}"
                class:active={isPicked}
                aria-pressed={isPicked}
                on:click={() => handleToggleTargetRole(roleId)}
              >
                {#if isPicked}
                  <Icon name="check" size={10} strokeWidth={2.5} />
                {:else}
                  <Icon name={rMeta.icon} size={10} />
                {/if}
                <span>{formatRoleShort(roleId, $t)}</span>
                {#if isRec}
                  <span class="shd-rec-tag">{$t('stageHandoff.dispatch.recommendedTag')}</span>
                {/if}
              </button>
            {/each}
          </div>
        </div>

        <!-- Row 3: Operator Directive Input + Primary Re-Run CTA -->
        <div class="shd-dispatch-row">
          <input
            type="text"
            class="shd-note-input"
            bind:value={operatorNote}
            disabled={dispatching}
            placeholder={$t('stageHandoff.dispatch.operatorNotePlaceholder')}
            aria-label={$t('stageHandoff.dispatch.operatorNotePlaceholder')}
            on:keydown={handleNoteKeydown}
          />

          <button
            type="button"
            class="shd-dispatch-btn"
            disabled={!canDispatch}
            title={selection.targetRoles.length === 0
              ? $t('stageHandoff.dispatch.noTargetHint')
              : $t('stageHandoff.dispatch.dispatchBtn')}
            on:click={handleDispatch}
          >
            {#if dispatching}
              <span class="shd-btn-spinner" aria-hidden="true"></span>
              <span>{$t('stageHandoff.dispatch.dispatchingBtn')}</span>
            {:else}
              <Icon name={running ? 'repeat' : 'play'} size={12} />
              <span>{$t('stageHandoff.dispatch.dispatchBtn')}</span>
            {/if}
          </button>
        </div>

        <!-- Row 4: Secondary Cross-Module Quick-Send Chips -->
        <div class="shd-quick-row">
          <span class="shd-footer-label">{$t('stageHandoff.dispatch.quickOpenLabel')}</span>
          <div class="shd-quick-chips">
            <button
              type="button"
              class="shd-quick-chip"
              disabled={typeof onQuickSendModule !== 'function'}
              on:click={() => handleQuickSend('frida')}
            >
              <Icon name="zap" size={11} />
              <span>{$t('stageHandoff.dispatch.quickFrida')}</span>
              <Icon name="external-link" size={10} />
            </button>

            <button
              type="button"
              class="shd-quick-chip"
              disabled={typeof onQuickSendModule !== 'function'}
              on:click={() => handleQuickSend('emulate')}
            >
              <Icon name="cpu" size={11} />
              <span>{$t('stageHandoff.dispatch.quickEmulate')}</span>
              <Icon name="external-link" size={10} />
            </button>

            {#if cleanRole === 'algo-restorer' || cleanRole === 'service-deployer' || Number(dossier?.phase || 0) >= 3}
              <button
                type="button"
                class="shd-quick-chip accent"
                disabled={typeof onQuickSendModule !== 'function'}
                on:click={() => handleQuickSend('gateway')}
              >
                <Icon name="globe" size={11} />
                <span>{$t('stageHandoff.dispatch.quickGateway')}</span>
                <Icon name="external-link" size={10} />
              </button>
            {/if}

            <button
              type="button"
              class="shd-quick-chip"
              disabled={typeof onQuickSendModule !== 'function'}
              on:click={() => handleQuickSend('blackboard3d')}
            >
              <Icon name="layers" size={11} />
              <span>{$t('stageHandoff.dispatch.quick3DBoard')}</span>
              <Icon name="external-link" size={10} />
            </button>
          </div>
        </div>
      </footer>
    </aside>
  </div>
{/if}

<style>
  .shd-backdrop {
    position: fixed;
    inset: 0;
    z-index: calc(var(--z-modal, 100) + 25);
    display: flex;
    justify-content: flex-end;
    background: rgba(9, 11, 16, 0.56);
  }

  .shd-drawer {
    display: flex;
    flex-direction: column;
    width: min(840px, 94vw);
    height: 100vh;
    background: var(--bg-surface);
    color: var(--text-primary);
    border-left: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    transition: width var(--transition-base);
  }

  .shd-drawer.has-preview {
    width: min(1180px, 96vw);
  }

  /* ==================== 1. Header ==================== */
  .shd-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .shd-header-main {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }

  .shd-title-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-phase-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sm);
    font-weight: 650;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .shd-phase-badge.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .shd-phase-badge.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .shd-phase-badge.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .shd-phase-badge.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .shd-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }

  .shd-pill .shd-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
  }

  .shd-pill.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .shd-pill.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .shd-pill.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .shd-pill.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .shd-pill.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .shd-model-tag {
    display: inline-flex;
    align-items: center;
    height: 21px;
    max-width: 190px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  .shd-meta-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .shd-sep {
    color: var(--text-faint);
  }

  .shd-injected-inline {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--accent);
    font-weight: 500;
  }

  .shd-header-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .shd-icon-btn,
  .shd-close-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .shd-icon-btn {
    width: 26px;
    padding: 0;
  }

  .shd-icon-btn:hover:not(:disabled),
  .shd-close-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .shd-icon-btn:disabled,
  .shd-close-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .shd-esc-kbd {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .shd-spin {
    display: inline-flex;
    animation: cap-spin 0.85s linear infinite;
  }

  /* ==================== 2. Credibility Strip ==================== */
  .shd-cred-strip {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px 16px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .shd-cred-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-cred-meter {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  .shd-cred-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    border: 1px solid transparent;
  }

  .shd-cred-badge.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .shd-cred-badge.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .shd-cred-badge.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .shd-cred-bar-track {
    width: 68px;
    height: 6px;
    border-radius: var(--radius-full);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    overflow: hidden;
  }

  .shd-cred-bar-fill {
    height: 100%;
    border-radius: var(--radius-full);
    transition: width var(--transition-base);
  }

  .shd-cred-bar-fill.tone-success {
    background: var(--status-success);
  }

  .shd-cred-bar-fill.tone-warning {
    background: var(--status-warning);
  }

  .shd-cred-bar-fill.tone-danger {
    background: var(--status-danger);
  }

  .shd-kpi-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-kpi-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
  }

  .shd-kpi-chip.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .shd-reasons-toggle {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
  }

  .shd-reasons-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .shd-reasons-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .shd-reasons-list.full {
    background: var(--bg-input);
    padding: 8px 10px;
  }

  .shd-reasons-list li {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    line-height: var(--leading-normal);
  }

  .shd-reason-bullet {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--accent);
    margin-top: 6px;
    flex-shrink: 0;
  }

  /* ==================== 3. Tabs ==================== */
  .shd-tabs {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 6px 16px 0;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .shd-tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 12px;
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-sm);
    font-weight: 500;
    cursor: pointer;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .shd-tab:hover {
    color: var(--text-primary);
  }

  .shd-tab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }

  .shd-tab-count {
    display: inline-flex;
    align-items: center;
    height: 17px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  .shd-tab.active .shd-tab-count,
  .shd-tab-count.is-accent {
    background: var(--accent-soft);
    color: var(--accent);
  }

  /* ==================== 4. Split Workspace & Body ==================== */
  .shd-workspace {
    flex: 1 1 0;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .shd-body {
    flex: 1 1 0;
    min-width: 0;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 16px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .shd-curate-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-preset-group {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .shd-preset-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 25px;
    padding: 0 9px;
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

  .shd-preset-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .shd-preset-btn.accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .shd-preset-btn.accent:hover {
    background: var(--bg-active);
    border-color: var(--accent);
  }

  .shd-search-box {
    display: flex;
    align-items: center;
    gap: 6px;
    flex: 1 1 220px;
    max-width: 340px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
  }

  .shd-search-box:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .shd-search-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .shd-search-input::placeholder {
    color: var(--text-faint);
  }

  .shd-search-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 16px;
    height: 16px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
  }

  .shd-search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .shd-conclusion-toggle-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
  }

  .shd-conclusion-toggle-row.disabled {
    opacity: 0.6;
  }

  .shd-conclusion-preview {
    flex: 1;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Custom Accessible Checkboxes */
  .shd-check-wrap,
  .shd-check-label {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
    flex-shrink: 0;
  }

  .shd-check-text {
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-primary);
  }

  .shd-native-checkbox {
    position: absolute;
    opacity: 0;
    width: 1px;
    height: 1px;
    pointer-events: none;
  }

  .shd-check-box {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid var(--border-strong);
    background: var(--bg-input);
    color: var(--text-inverse);
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .shd-native-checkbox:focus-visible + .shd-check-box {
    box-shadow: var(--focus-ring);
    border-color: var(--accent);
  }

  .shd-check-box.checked,
  .shd-check-box.partial {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  /* Sections & Collapsible Group Cards */
  .shd-section-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .shd-section-heading {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .shd-section-count {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .shd-group-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .shd-group-card {
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    overflow: hidden;
  }

  .shd-group-head {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .shd-group-toggle-btn {
    display: flex;
    align-items: center;
    gap: 7px;
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-sm);
    font-weight: 600;
    cursor: pointer;
    text-align: left;
  }

  .shd-cat-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 21px;
    height: 21px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    flex-shrink: 0;
  }

  .shd-cat-icon.tone-info {
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .shd-cat-icon.tone-accent {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .shd-cat-icon.tone-purple {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .shd-cat-icon.tone-warning {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .shd-cat-icon.tone-success {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .shd-group-title {
    flex: 1;
    min-width: 0;
  }

  .shd-group-counter {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .shd-chevron {
    display: inline-flex;
    color: var(--text-muted);
  }

  .shd-item-list {
    display: flex;
    flex-direction: column;
  }

  .shd-item-row {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border-subtle);
    transition: background var(--transition-fast);
  }

  .shd-item-row:last-child {
    border-bottom: none;
  }

  .shd-item-row:hover {
    background: var(--bg-hover);
  }

  .shd-item-row.selected {
    background: color-mix(in srgb, var(--accent) 6%, var(--bg-elevated));
  }

  .shd-item-row.is-previewing {
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-elevated));
    box-shadow: inset 3px 0 0 var(--accent);
  }

  .shd-item-row.is-missing {
    opacity: 0.78;
  }

  .shd-item-check {
    margin-top: 2px;
  }

  .shd-item-trigger {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
    min-width: 0;
    padding: 0;
    border: none;
    background: transparent;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }

  .shd-item-side-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
    margin-top: 1px;
  }

  .shd-preview-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .shd-preview-btn:hover {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .shd-preview-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
    font-weight: 650;
  }

  .shd-item-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-item-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    word-break: break-word;
  }

  .shd-item-badges {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .shd-micro-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    border: 1px solid transparent;
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .shd-micro-pill.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .shd-micro-pill.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .shd-micro-pill.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .shd-micro-pill.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .shd-micro-pill.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .shd-micro-pill.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .shd-micro-pill.tone-muted {
    background: transparent;
    border-color: var(--border-subtle);
    color: var(--text-muted);
    font-weight: 500;
  }

  .shd-disk-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
  }

  .shd-value-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 6px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .shd-value-code {
    flex: 1;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-all;
  }

  .shd-artifact-path {
    flex: 1;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .shd-copy-btn {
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
  }

  .shd-copy-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .shd-evidence-note {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .shd-artifact-ref {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 100%;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* Empty State */
  .shd-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    text-align: center;
    gap: 8px;
    padding: 36px 20px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-default);
    background: var(--bg-elevated);
  }

  .shd-empty-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 38px;
    height: 38px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .shd-empty h4 {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .shd-empty p {
    max-width: 440px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-relaxed);
  }

  /* ==================== Tab 2: Process Trace ==================== */
  .shd-step-timeline {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .shd-step-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
  }

  .shd-step-card.kind-error {
    border-color: var(--status-danger-border);
  }

  .shd-step-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-step-left,
  .shd-step-right {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-step-idx {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-muted);
  }

  .shd-tool-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .shd-step-status {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .shd-step-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
  }

  .shd-step-status.kind-done {
    color: var(--status-success);
  }

  .shd-step-status.kind-error {
    color: var(--status-danger);
  }

  .shd-step-status.kind-running {
    color: var(--accent);
  }

  .shd-step-status.kind-skipped {
    color: var(--text-muted);
  }

  .shd-step-dur {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .shd-step-toggle {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
  }

  .shd-step-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .shd-step-plan {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .shd-step-error {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
  }

  .shd-step-details {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .shd-detail-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .shd-detail-label {
    font-size: var(--text-2xs);
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .shd-detail-prose {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
  }

  .shd-code-pre {
    max-height: 220px;
    overflow: auto;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    white-space: pre-wrap;
    word-break: break-all;
  }

  /* ==================== Tab 3: Credibility & Handoffs ==================== */
  .shd-cred-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .shd-info-card {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 11px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
  }

  .shd-info-card.is-accent {
    border-color: var(--accent-border);
  }

  .shd-info-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-info-card-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 650;
    color: var(--text-primary);
  }

  .shd-metric-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .shd-metric-tile {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .shd-metric-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .shd-metric-val {
    font-size: var(--text-md);
    color: var(--text-primary);
  }

  .shd-risk-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .shd-reasons-box {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .shd-conclusion-full {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .shd-gate-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .shd-muted-note {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .shd-injected-summary {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .shd-injected-note {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .shd-injected-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .shd-injected-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 220px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
  }

  .shd-history-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .shd-history-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .shd-history-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-history-route {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    color: var(--text-muted);
  }

  .shd-history-meta {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .shd-history-ts {
    color: var(--text-faint);
  }

  .shd-history-note {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  /* ==================== 5. Sticky Bottom Dispatch Bar ==================== */
  .shd-footer {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 16px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-strong);
    flex-shrink: 0;
  }

  .shd-footer-meter-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-packet-meter {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .shd-strict-toggle {
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .shd-target-row,
  .shd-quick-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-footer-label {
    font-size: var(--text-2xs);
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .shd-target-pills,
  .shd-quick-chips {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .shd-target-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-full);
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

  .shd-target-pill:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .shd-target-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
    font-weight: 650;
  }

  .shd-target-pill.active.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning);
    color: var(--status-warning);
  }

  .shd-target-pill.active.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple);
    color: var(--status-purple);
  }

  .shd-target-pill.active.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success);
    color: var(--status-success);
  }

  .shd-target-pill.active.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info);
    color: var(--status-info);
  }

  .shd-rec-tag {
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 9.5px;
    font-weight: 600;
  }

  .shd-dispatch-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .shd-note-input {
    flex: 1;
    min-width: 0;
    height: 32px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .shd-note-input::placeholder {
    color: var(--text-faint);
  }

  .shd-note-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .shd-dispatch-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 32px;
    padding: 0 14px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent);
    background: var(--accent);
    color: var(--text-inverse);
    font-size: var(--text-xs);
    font-weight: 650;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), opacity var(--transition-fast);
  }

  .shd-dispatch-btn:hover:not(:disabled) {
    background: var(--accent-hover);
  }

  .shd-dispatch-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .shd-btn-spinner {
    width: 11px;
    height: 11px;
    border-radius: 50%;
    border: 2px solid color-mix(in srgb, var(--text-inverse) 35%, transparent);
    border-top-color: var(--text-inverse);
    animation: cap-spin 0.75s linear infinite;
  }

  .shd-quick-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .shd-quick-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .shd-quick-chip:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  /* ==================== Tab 4: External Intel Search ==================== */
  .shd-intel-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .shd-intel-search-bar {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-intel-query-wrap {
    flex: 1 1 240px;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
  }

  .shd-intel-query-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .shd-intel-query-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .shd-intel-query-input::placeholder {
    color: var(--text-faint);
  }

  .shd-intel-controls-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .shd-intel-sources {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .shd-intel-src-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .shd-intel-src-chip:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .shd-intel-src-chip.active.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .shd-intel-src-chip.active.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .shd-intel-src-chip.active.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .shd-intel-src-chip.active.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .shd-intel-sel-summary {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }

  .shd-link-inline {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: 10.5px;
    cursor: pointer;
    padding: 0;
  }

  .shd-link-inline:hover {
    color: var(--text-primary);
    text-decoration: underline;
  }

  .shd-intel-warnings {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-2xs);
  }

  .shd-mini-spinner {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    border: 1.75px solid currentColor;
    border-top-color: transparent;
    animation: cap-spin 0.7s linear infinite;
    flex-shrink: 0;
  }

  /* ==================== 4b. Side-by-Side / Stacked Detail Preview Pane ==================== */
  .shd-preview-pane {
    width: 420px;
    flex: 0 0 420px;
    display: flex;
    flex-direction: column;
    min-height: 0;
    border-left: 1px solid var(--border-strong);
    background: var(--bg-elevated);
  }

  .shd-preview-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .shd-preview-head-left,
  .shd-preview-head-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .shd-preview-scroll {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 11px;
  }

  .shd-preview-title {
    font-size: var(--text-sm);
    font-weight: 650;
    color: var(--text-primary);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  .shd-preview-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .shd-preview-meta-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .shd-preview-meta-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .shd-preview-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .shd-preview-block-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
  }

  .shd-preview-code {
    margin: 0;
    max-height: 210px;
    overflow: auto;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: 11px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .shd-preview-code.sm {
    max-height: 120px;
    margin-top: 6px;
  }

  .shd-preview-code.tall {
    max-height: 360px;
  }

  .shd-preview-prose {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    word-break: break-word;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .shd-preview-path {
    padding: 6px 9px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
    color: var(--text-secondary);
    word-break: break-all;
  }

  .shd-preview-link {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 6px 9px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
    color: var(--accent);
    text-decoration: none;
    text-align: left;
    cursor: pointer;
    word-break: break-all;
  }

  .shd-quick-chip.accent {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .shd-preview-link:hover {
    border-color: var(--accent-border);
    text-decoration: underline;
  }

  .shd-preview-loading {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .shd-preview-notice {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .shd-preview-notice strong {
    display: block;
    color: var(--text-primary);
    margin-bottom: 2px;
  }

  @media (max-width: 920px) {
    .shd-workspace.with-preview {
      flex-direction: column;
    }

    .shd-preview-pane {
      width: 100%;
      flex: 0 0 46%;
      border-left: none;
      border-top: 1px solid var(--border-strong);
    }
  }

  @media (max-width: 640px) {
    .shd-metric-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .shd-dispatch-row {
      flex-direction: column;
      align-items: stretch;
    }
  }
</style>
