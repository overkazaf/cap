<script context="module">
  let nextBb3dInstance = 0
</script>

<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/blackboard3d.js'
  import { t, locale, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatTime } from '../lib/format.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import { navigate } from '../lib/navigation.js'
  import {
    ARTIFACT_KINDS,
    NOTE_CATEGORIES,
    RE_MODULES,
    activeRECase,
    refreshRECases,
  } from '../lib/notebookState.js'
  import {
    SWARM_ROLE_IDS,
    aiSwarmSession,
    normalizeSwarmSession,
    updateAISwarmBlackboard,
    startAISwarm,
    steerAISwarm,
  } from '../lib/aiSwarmState.js'
  import {
    BLACKBOARD_STAGES,
    BLACKBOARD_QUICK_KINDS,
    BLACKBOARD_EDIT_KINDS,
    CANONICAL_SWARM_ROLES,
    CAMERA_LIMITS,
    CAMERA_PRESETS,
    clampNumber,
    getStageMeta,
    normalizeSwarmRoleId,
    orderCanonicalRoles,
    getDownstreamRolesForPhase,
    projectPoint3D,
    buildBlackboard3DGraph,
    buildStageGridGeometry,
  } from '../lib/blackboard3d.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Badge from './Badge.svelte'

  // Flexible props for mounting in both Notebook.svelte and AISwarmPanel.svelte
  export let caseId = ''
  /** @type {Array<object>} */
  export let blackboard = []
  /** @type {Array<object>} */
  export let artifacts = []
  /** @type {Array<object>} */
  export let notes = []
  export let swarmRunning = false
  export let compact = false
  /** @type {((event: object) => void) | null} */
  export let onBlackboardChanged = null
  /** @type {((payload: { roles: string[], instruction: string, entry: object | null }) => void) | null} */
  export let onRerunPipeline = null
  /** @type {((promptText: string) => void) | null} */
  export let onAskCipher = null
  /** @type {((moduleId: string) => void) | null} */
  export let onNavigateModule = null

  const uid = `bb3d-${++nextBb3dInstance}`
  const stageGridGeom = buildStageGridGeometry()
  const SOURCE_FILTERS = ['all', 'blackboard', 'artifact', 'note']

  let destroyed = false
  let stageEl = null
  let resizeObserver = null
  let viewport = { width: 960, height: 560 }

  // Camera state & smooth transition loop
  let camera = { ...CAMERA_PRESETS.isometric }
  let activePreset = 'isometric'
  let camAnimFrame = null

  // WKWebView-safe pointer drag state (NEVER calls setPointerCapture on pointerdown)
  let pointerState = {
    active: false,
    moved: false,
    mode: 'orbit',
    startX: 0,
    startY: 0,
    originRotX: 0,
    originRotY: 0,
    originPanX: 0,
    originPanY: 0,
  }
  let isDraggingCanvas = false

  // Filters, search & UI modes
  let stageFilter = 'all' // 'all' | 'traffic' | 'static' | 'dynamic' | 'emulate' | 'synthesis'
  let sourceFilter = 'all' // 'all' | 'blackboard' | 'artifact' | 'note'
  let searchQuery = ''
  let isFullscreen = false

  // Selection & drawers
  let selectedCardId = ''
  let hoveredCardId = ''
  let inspectorTab = 'view' // 'view' | 'edit'
  let quickAddOpen = false
  let rerunPopoverOpen = false

  // Session revision tracking & local optimistic overlays
  let lastTrackedCaseId = ''
  let revisedIds = []
  let localAddedBlackboard = []
  let localUpdatedBlackboard = {}
  let localUpdatedNotes = {}
  let localUpdatedArtifacts = {}

  // Inspector edit form state (for Blackboard / Note / Artifact)
  let editKind = 'finding'
  let editTitle = ''
  let editValue = ''
  let editEvidence = ''
  let editReason = ''
  let editAutoRerun = true
  let editRerunRoles = []
  let editCategory = 'finding'
  let editModule = 're-static'
  let editTags = ''
  let editPinned = false
  let editSubmitting = false
  let editLocalHint = ''
  let editValidationFeedback = null
  let promotingCard = false

  // Inspector footer quick rerun state
  let cardRerunRoles = []
  let cardRerunInstruction = ''
  let cardRerunSubmitting = false

  // Quick-Add Card drawer state
  let addStage = 'dynamic'
  let addKind = 'hook_finding'
  let addTitle = ''
  let addValue = ''
  let addDetail = ''
  let addSubmitting = false
  let addLocalHint = ''

  // Global Re-run Popover state
  let globalRerunRoles = [...SWARM_ROLE_IDS]
  let globalRerunInstruction = ''
  let globalRerunSubmitting = false

  $: resolvedCaseId = String(caseId || $activeRECase?.id || $aiSwarmSession?.case_id || '').trim()

  // Reset local overlays when switching cases
  $: if (resolvedCaseId !== lastTrackedCaseId) {
    lastTrackedCaseId = resolvedCaseId
    revisedIds = []
    localAddedBlackboard = []
    localUpdatedBlackboard = {}
    localUpdatedNotes = {}
    localUpdatedArtifacts = {}
    selectedCardId = ''
    hoveredCardId = ''
    quickAddOpen = false
    rerunPopoverOpen = false
    editValidationFeedback = null
    editLocalHint = ''
  }

  // Merge props with optimistic local overlays so updates reflect immediately in 3D space
  $: mergedBlackboard = (() => {
    const base = Array.isArray(blackboard) ? blackboard : []
    const out = []
    const seen = new Set()
    for (const item of base) {
      if (!item || typeof item !== 'object') continue
      const id = String(item.id || '').trim()
      if (id && localUpdatedBlackboard[id]) {
        out.push(localUpdatedBlackboard[id])
        seen.add(id)
      } else {
        out.push(item)
        if (id) seen.add(id)
      }
    }
    for (const added of localAddedBlackboard) {
      const id = String(added?.id || '').trim()
      if (id && seen.has(id)) continue
      out.push(added)
      if (id) seen.add(id)
    }
    return out
  })()

  $: mergedArtifacts = (Array.isArray(artifacts) ? artifacts : []).map((art) => {
    const id = String(art?.id || '').trim()
    return id && localUpdatedArtifacts[id] ? localUpdatedArtifacts[id] : art
  })

  $: mergedNotes = (Array.isArray(notes) ? notes : []).map((n) => {
    const id = String(n?.id || '').trim()
    return id && localUpdatedNotes[id] ? localUpdatedNotes[id] : n
  })

  // Build unified 3D spatial graph
  $: graph = buildBlackboard3DGraph({
    blackboard: mergedBlackboard,
    artifacts: mergedArtifacts,
    notes: mergedNotes,
    revisedIds,
  })

  $: cardById = new Map(graph.cards.map((c) => [c.id, c]))

  // Reconcile selection if card vanishes on case reload
  $: if (selectedCardId && !cardById.has(selectedCardId)) {
    selectedCardId = ''
  }

  $: selectedCard = selectedCardId ? cardById.get(selectedCardId) || null : null

  // Filter visible cards
  $: normalizedQuery = searchQuery.trim().toLowerCase()
  $: visibleCards = graph.cards.filter((card) => {
    if (stageFilter !== 'all' && card.stageId !== stageFilter) return false
    if (sourceFilter !== 'all' && card.sourceType !== sourceFilter) return false
    if (!normalizedQuery) return true
    const hay = [
      card.title,
      card.value,
      card.evidence,
      card.kind,
      card.role,
      card.module,
      card.source,
      card.artifactPath,
      ...(Array.isArray(card.tags) ? card.tags : []),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(normalizedQuery)
  })

  $: visibleCardIdSet = new Set(visibleCards.map((c) => c.id))
  $: activeFocusId = hoveredCardId || selectedCardId

  // Connected edges for hover/selection highlighting
  $: connectedEdgeIds = (() => {
    const set = new Set()
    if (!activeFocusId) return set
    for (const edge of graph.edges) {
      if (edge.fromId === activeFocusId || edge.toId === activeFocusId) {
        set.add(edge.id)
      }
    }
    return set
  })()

  $: connectedCardIds = (() => {
    const set = new Set()
    if (!activeFocusId) return set
    set.add(activeFocusId)
    for (const edge of graph.edges) {
      if (edge.fromId === activeFocusId) set.add(edge.toId)
      if (edge.toId === activeFocusId) set.add(edge.fromId)
    }
    return set
  })()

  // Project 3D obsidian chalkboard floor grid & 5 illuminated stage rails
  $: projectedGridLines = stageGridGeom.gridLines.map((line) => {
    const p1 = projectPoint3D(line.a, camera, viewport)
    const p2 = projectPoint3D(line.b, camera, viewport)
    return {
      id: line.id,
      x1: p1.sx,
      y1: p1.sy,
      x2: p2.sx,
      y2: p2.sy,
      major: line.major,
    }
  })

  $: projectedStageRails = stageGridGeom.stageRails.map((rail) => {
    const top = projectPoint3D(rail.top, camera, viewport)
    const bottom = projectPoint3D(rail.bottom, camera, viewport)
    const header = projectPoint3D(rail.headerAnchor, camera, viewport)
    const corners = rail.planeCorners.map((c) => projectPoint3D(c, camera, viewport))
    const polyPoints = corners.map((c) => `${c.sx.toFixed(1)},${c.sy.toFixed(1)}`).join(' ')
    const stageMeta = getStageMeta(rail.stageId)
    const isImpacted = graph.impactedStageIds.includes(rail.stageId)
    const isFocusedStage = stageFilter === rail.stageId
    return {
      ...rail,
      stageMeta,
      top,
      bottom,
      header,
      polyPoints,
      count: graph.stageCounts[rail.stageId] || 0,
      isImpacted,
      isFocusedStage,
    }
  })

  // Project causal 3D cables connecting visible cards
  $: projectedEdges = graph.edges
    .filter((edge) => visibleCardIdSet.has(edge.fromId) && visibleCardIdSet.has(edge.toId))
    .map((edge) => {
      const p1 = projectPoint3D(edge.from, camera, viewport)
      const p2 = projectPoint3D(edge.to, camera, viewport)
      const dx = Math.max(36, Math.abs(p2.sx - p1.sx) * 0.45)
      const path = `M ${p1.sx.toFixed(1)} ${p1.sy.toFixed(1)} C ${(p1.sx + dx).toFixed(1)} ${p1.sy.toFixed(1)}, ${(p2.sx - dx).toFixed(1)} ${p2.sy.toFixed(1)}, ${p2.sx.toFixed(1)} ${p2.sy.toFixed(1)}`
      const highlighted = connectedEdgeIds.has(edge.id)
      const dimmed = Boolean(activeFocusId && !highlighted && !edge.impacted)
      return {
        ...edge,
        path,
        p1,
        p2,
        highlighted,
        dimmed,
      }
    })

  // Project visible 3D evidence cards and depth-sort (far -> near)
  $: projectedCards = visibleCards
    .map((card) => {
      const proj = projectPoint3D({ x: card.x, y: card.y, z: card.z }, camera, viewport)
      const depthNorm = clampNumber((proj.depth + 360) / 720, 0, 1, 0.5)
      const cardScale = clampNumber(proj.scale, 0.5, 1.42, 1)
      const depthOpacity = clampNumber(0.76 + depthNorm * 0.24, 0.72, 1, 1)
      const isSelected = card.id === selectedCardId
      const isHovered = card.id === hoveredCardId
      const isConnected = connectedCardIds.has(card.id)
      const isDimmed = Boolean(activeFocusId && !isConnected && !card.impacted && !card.justRevised)
      return {
        card,
        proj,
        cardScale,
        opacity: isDimmed ? depthOpacity * 0.52 : depthOpacity,
        isSelected,
        isHovered,
        isConnected,
      }
    })
    .sort((a, b) => a.proj.depth - b.proj.depth)
    .map((item, idx) => ({
      ...item,
      zIndex: item.isSelected ? 520 : item.isHovered ? 500 : 20 + idx,
    }))

  $: hasActiveFilters = Boolean(stageFilter !== 'all' || sourceFilter !== 'all' || normalizedQuery)
  $: impactedCount = graph.stats.impacted + graph.stats.revised

  function appApi() {
    return window?.go?.wailsgui?.App
  }

  function maskText(raw) {
    return maskPathsInText(String(raw ?? ''), $privacyConfig)
  }

  function previewSnippet(text, maxLen = 108) {
    const clean = maskText(text).replace(/\s+/g, ' ').trim()
    if (clean.length <= maxLen) return clean
    return `${clean.slice(0, maxLen - 1)}…`
  }

  function sourceBadgeLabel(card, tr) {
    if (card.isFridaEvidence) return tr('blackboard3d.sources.badgeFrida')
    if (card.sourceType === 'blackboard') return tr('blackboard3d.sources.badgeBlackboard')
    if (card.sourceType === 'artifact') return tr('blackboard3d.sources.badgeArtifact')
    return tr('blackboard3d.sources.badgeNote')
  }

  function sourceBadgeVariant(card) {
    if (card.isFridaEvidence) return 'warning'
    if (card.sourceType === 'blackboard') return 'accent'
    if (card.sourceType === 'artifact') return 'purple'
    return 'info'
  }

  function kindDisplayLabel(kind, tr) {
    const clean = String(kind || 'finding').trim().toLowerCase()
    const key = `blackboard3d.kinds.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function roleDisplayLabel(roleId, tr) {
    const norm = normalizeSwarmRoleId(roleId)
    const found = CANONICAL_SWARM_ROLES.find((r) => r.id === norm)
    return found ? tr(found.labelKey) : roleId
  }

  function cancelCameraAnim() {
    if (camAnimFrame !== null) {
      cancelAnimationFrame(camAnimFrame)
      camAnimFrame = null
    }
  }

  function animateCameraTo(target, presetName = '') {
    cancelCameraAnim()
    if (presetName) activePreset = presetName
    const start = { ...camera }
    const dest = {
      rotX: clampNumber(target.rotX, CAMERA_LIMITS.minRotX, CAMERA_LIMITS.maxRotX, start.rotX),
      rotY: clampNumber(target.rotY, CAMERA_LIMITS.minRotY, CAMERA_LIMITS.maxRotY, start.rotY),
      panX: Number.isFinite(Number(target.panX)) ? Number(target.panX) : 0,
      panY: Number.isFinite(Number(target.panY)) ? Number(target.panY) : 0,
      zoom: clampNumber(target.zoom, CAMERA_LIMITS.minZoom, CAMERA_LIMITS.maxZoom, start.zoom),
      fov: target.fov || CAMERA_LIMITS.defaultFov,
    }

    const duration = 260
    const t0 = performance.now()

    function step(now) {
      if (destroyed) return
      const p = Math.min(1, (now - t0) / duration)
      const ease = 1 - Math.pow(1 - p, 3)
      camera = {
        rotX: start.rotX + (dest.rotX - start.rotX) * ease,
        rotY: start.rotY + (dest.rotY - start.rotY) * ease,
        panX: start.panX + (dest.panX - start.panX) * ease,
        panY: start.panY + (dest.panY - start.panY) * ease,
        zoom: start.zoom + (dest.zoom - start.zoom) * ease,
        fov: dest.fov,
      }
      if (p < 1) {
        camAnimFrame = requestAnimationFrame(step)
      } else {
        camAnimFrame = null
      }
    }

    camAnimFrame = requestAnimationFrame(step)
  }

  function applyPreset(name) {
    if (name === 'isometric') animateCameraTo(CAMERA_PRESETS.isometric, 'isometric')
    else if (name === 'flat') animateCameraTo(CAMERA_PRESETS.flat, 'flat')
    else if (name === 'side') animateCameraTo(CAMERA_PRESETS.side, 'side')
    else animateCameraTo(CAMERA_PRESETS.isometric, 'isometric')
  }

  function focusStagePlane(stageId) {
    if (stageId === 'all') {
      stageFilter = 'all'
      animateCameraTo(CAMERA_PRESETS.isometric, 'isometric')
      return
    }
    if (stageFilter === stageId) {
      stageFilter = 'all'
      animateCameraTo(CAMERA_PRESETS.isometric, 'isometric')
      return
    }
    stageFilter = stageId
    animateCameraTo(CAMERA_PRESETS.focusStage(stageId), `stage:${stageId}`)
  }

  function nudgeZoom(delta) {
    cancelCameraAnim()
    const nextZoom = clampNumber(camera.zoom + delta, CAMERA_LIMITS.minZoom, CAMERA_LIMITS.maxZoom, 1)
    camera = { ...camera, zoom: Math.round(nextZoom * 100) / 100 }
  }

  function toggleFullscreen() {
    isFullscreen = !isFullscreen
    tick().then(measureViewport)
  }

  function measureViewport() {
    if (!stageEl) return
    const rect = stageEl.getBoundingClientRect()
    if (rect.width > 40 && rect.height > 40) {
      viewport = {
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      }
    }
  }

  // WKWebView-Safe Camera Gesture Handlers (NO setPointerCapture on pointerdown!)
  function onStagePointerDown(e) {
    if (e.button !== 0 && e.button !== 2) return
    const target = e.target
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('button, input, textarea, select, a, label, [data-bb-card], [data-bb-ui]')
    ) {
      return
    }
    cancelCameraAnim()
    pointerState = {
      active: true,
      moved: false,
      mode: e.shiftKey || e.button === 2 ? 'pan' : 'orbit',
      startX: e.clientX,
      startY: e.clientY,
      originRotX: camera.rotX,
      originRotY: camera.rotY,
      originPanX: camera.panX,
      originPanY: camera.panY,
    }
  }

  function onWindowPointerMove(e) {
    if (!pointerState.active) return
    const dx = e.clientX - pointerState.startX
    const dy = e.clientY - pointerState.startY
    if (!pointerState.moved) {
      if (Math.hypot(dx, dy) <= 5) return
      pointerState.moved = true
      isDraggingCanvas = true
      activePreset = 'custom'
    }

    if (pointerState.mode === 'pan') {
      const invZoom = 1 / Math.max(0.45, camera.zoom)
      camera = {
        ...camera,
        panX: clampNumber(pointerState.originPanX + dx * invZoom, -1200, 1200, 0),
        panY: clampNumber(pointerState.originPanY + dy * invZoom, -700, 700, 0),
      }
    } else {
      camera = {
        ...camera,
        rotY: clampNumber(pointerState.originRotY + dx * 0.28, CAMERA_LIMITS.minRotY, CAMERA_LIMITS.maxRotY, 0),
        rotX: clampNumber(pointerState.originRotX - dy * 0.24, CAMERA_LIMITS.minRotX, CAMERA_LIMITS.maxRotX, 0),
      }
    }
  }

  function onWindowPointerUp() {
    if (!pointerState.active) return
    const wasClick = !pointerState.moved
    pointerState.active = false
    pointerState.moved = false
    isDraggingCanvas = false
    if (wasClick) {
      if (quickAddOpen) quickAddOpen = false
      if (rerunPopoverOpen) rerunPopoverOpen = false
    }
  }

  function onStageWheel(e) {
    cancelCameraAnim()
    const factor = e.deltaY < 0 ? 1.09 : 0.92
    const nextZoom = clampNumber(camera.zoom * factor, CAMERA_LIMITS.minZoom, CAMERA_LIMITS.maxZoom, 1)
    camera = { ...camera, zoom: Math.round(nextZoom * 100) / 100 }
  }

  function onWindowKeydown(e) {
    if (e.key !== 'Escape') return
    if (quickAddOpen) {
      quickAddOpen = false
    } else if (rerunPopoverOpen) {
      rerunPopoverOpen = false
    } else if (selectedCardId) {
      selectedCardId = ''
    } else if (isFullscreen) {
      isFullscreen = false
      tick().then(measureViewport)
    }
  }

  // Card Selection & Inspector Initialization
  function selectCard(card, initialTab = 'view') {
    if (!card) return
    selectedCardId = card.id
    inspectorTab = initialTab
    quickAddOpen = false
    rerunPopoverOpen = false
    hydrateInspectorForms(card)
  }

  function hydrateInspectorForms(card) {
    if (!card) return
    editLocalHint = ''
    editValidationFeedback = null
    const downstream = getDownstreamRolesForPhase(card.stageId)
    cardRerunRoles = [...downstream]
    cardRerunInstruction = ''

    if (card.sourceType === 'blackboard') {
      editKind = String(card.kind || 'finding').toLowerCase()
      editTitle = card.title || ''
      editValue = card.value || ''
      editEvidence = card.evidence || ''
      editReason = ''
      editAutoRerun = true
      editRerunRoles = [...downstream]
    } else if (card.sourceType === 'note') {
      editTitle = card.title || ''
      editValue = card.value || ''
      editCategory = NOTE_CATEGORIES.includes(card.kind) ? card.kind : 'finding'
      editModule = RE_MODULES.includes(card.module) ? card.module : 'general'
      editTags = Array.isArray(card.tags) ? card.tags.join(', ') : ''
      editPinned = Boolean(card.raw?.pinned)
    } else {
      editKind = ARTIFACT_KINDS.includes(card.kind) ? card.kind : 'ioc'
      editTitle = card.title || ''
      editValue = card.value || ''
      editModule = RE_MODULES.includes(card.module) ? card.module : 're-static'
      editEvidence = card.evidence || ''
      editPinned = Boolean(card.raw?.pinned)
    }
  }

  function markCardRevised(cardId, rawId = '') {
    const next = new Set(revisedIds)
    if (cardId) next.add(cardId)
    if (rawId) next.add(rawId)
    revisedIds = Array.from(next)
  }

  function toggleRoleInList(list, roleId) {
    const norm = normalizeSwarmRoleId(roleId)
    if (!norm) return list
    if (list.includes(norm)) {
      return list.filter((r) => r !== norm)
    }
    return orderCanonicalRoles([...list, norm])
  }

  // Submit Correction / Edit
  async function handleSaveEdit() {
    if (!selectedCard || editSubmitting) return
    editLocalHint = ''
    editValidationFeedback = null

    const card = selectedCard
    const cleanTitle = editTitle.trim()
    const cleanValue = editValue.trim()

    if (!cleanTitle || !cleanValue) {
      editLocalHint = translate('blackboard3d.edit.titleValueRequired')
      return
    }

    if (card.sourceType === 'blackboard') {
      await submitBlackboardRevision(card, cleanTitle, cleanValue)
    } else if (card.sourceType === 'note') {
      await submitNoteUpdate(card, cleanTitle, cleanValue)
    } else {
      await submitArtifactUpdate(card, cleanTitle, cleanValue)
    }
  }

  async function submitBlackboardRevision(card, cleanTitle, cleanValue) {
    const cleanKind = String(editKind || card.kind || 'finding').trim().toLowerCase()
    const cleanEvidence = editEvidence.trim()
    const cleanReason = editReason.trim()

    if (
      cleanKind === String(card.kind || 'finding').trim().toLowerCase() &&
      cleanTitle === String(card.title || '').trim() &&
      cleanValue === String(card.value || '').trim() &&
      cleanEvidence === String(card.evidence || '').trim()
    ) {
      editLocalHint = translate('blackboard3d.edit.noChanges')
      return
    }
    if (!cleanReason) {
      editLocalHint = translate('blackboard3d.edit.reasonRequired')
      return
    }
    if (editAutoRerun && editRerunRoles.length === 0) {
      editLocalHint = translate('blackboard3d.edit.rerunRolesRequired')
      return
    }

    editSubmitting = true
    try {
      const res = await updateAISwarmBlackboard({
        case_id: resolvedCaseId,
        entry_id: card.rawId,
        kind: cleanKind,
        title: cleanTitle,
        value: cleanValue,
        evidence: cleanEvidence,
        reason: cleanReason,
        auto_rerun: editAutoRerun,
        rerun_roles: editAutoRerun ? [...editRerunRoles] : [],
        locale: $locale,
      })
      if (destroyed) return

      editValidationFeedback = res.validation || null
      if (!res.updated || !res.validation?.approved) {
        return
      }

      const updatedEntry = res.entry || {
        ...card.raw,
        id: card.rawId,
        kind: cleanKind,
        title: cleanTitle,
        value: cleanValue,
        evidence: cleanEvidence,
        revision: (card.revision || 0) + 1,
        update_reason: cleanReason,
        updated_at: new Date().toISOString(),
      }
      localUpdatedBlackboard = {
        ...localUpdatedBlackboard,
        [card.rawId]: updatedEntry,
      }
      markCardRevised(card.id, card.rawId)

      const score = res.validation?.score ?? 100
      toast.success(translate('blackboard3d.toast.bbUpdated', { score }))

      onBlackboardChanged?.({
        type: 'blackboard_updated',
        entry: updatedEntry,
        session: res.session || null,
        validation: res.validation,
      })

      const rerunRoles =
        Array.isArray(res.rerun_roles) && res.rerun_roles.length > 0
          ? orderCanonicalRoles(res.rerun_roles)
          : [...editRerunRoles]

      if (editAutoRerun && rerunRoles.length > 0) {
        const prompt =
          res.rerun_prompt ||
          translate('blackboard3d.rerun.defaultDirective', { title: cleanTitle })
        await executePipelineRerun(rerunRoles, prompt, updatedEntry)
      }
      inspectorTab = 'view'
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('blackboard3d.toast.bbUpdateFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) editSubmitting = false
    }
  }

  async function submitNoteUpdate(card, cleanTitle, cleanValue) {
    const api = appApi()
    if (!api?.UpsertRENote) {
      toast.error(translate('blackboard3d.toast.backendUnavailable'))
      return
    }
    editSubmitting = true
    try {
      const tags = editTags
        .split(/[,，]/)
        .map((s) => s.trim())
        .filter(Boolean)
      const req = {
        id: card.rawId,
        title: cleanTitle,
        category: NOTE_CATEGORIES.includes(editCategory) ? editCategory : 'finding',
        module: RE_MODULES.includes(editModule) ? editModule : 'general',
        tags,
        content: cleanValue,
        pinned: Boolean(editPinned),
      }
      const saved = await api.UpsertRENote(resolvedCaseId, req)
      if (destroyed) return
      const finalNote = saved || { ...card.raw, ...req, updated_at: new Date().toISOString() }
      localUpdatedNotes = { ...localUpdatedNotes, [card.rawId]: finalNote }
      markCardRevised(card.id, card.rawId)
      await refreshRECases()
      onBlackboardChanged?.({ type: 'note_updated', note: finalNote })
      toast.success(translate('blackboard3d.toast.noteUpdated', { title: cleanTitle }))
      inspectorTab = 'view'
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('blackboard3d.toast.noteUpdateFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) editSubmitting = false
    }
  }

  async function submitArtifactUpdate(card, cleanTitle, cleanValue) {
    const api = appApi()
    if (!api?.UpsertREArtifact) {
      toast.error(translate('blackboard3d.toast.backendUnavailable'))
      return
    }
    editSubmitting = true
    try {
      const req = {
        id: card.rawId,
        kind: ARTIFACT_KINDS.includes(editKind) ? editKind : 'ioc',
        label: cleanTitle,
        value: cleanValue,
        module: RE_MODULES.includes(editModule) ? editModule : 're-static',
        note: editEvidence.trim(),
        pinned: Boolean(editPinned),
      }
      const saved = await api.UpsertREArtifact(resolvedCaseId, req)
      if (destroyed) return
      const finalArt = saved || { ...card.raw, ...req, updated_at: new Date().toISOString() }
      localUpdatedArtifacts = { ...localUpdatedArtifacts, [card.rawId]: finalArt }
      markCardRevised(card.id, card.rawId)
      await refreshRECases()
      onBlackboardChanged?.({ type: 'artifact_updated', artifact: finalArt })
      toast.success(translate('blackboard3d.toast.artifactUpdated', { title: cleanTitle }))
      inspectorTab = 'view'
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('blackboard3d.toast.artifactUpdateFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) editSubmitting = false
    }
  }

  // Promote a Case Note or Case Artifact to an authoritative Swarm Blackboard fact
  async function handlePromoteToBlackboard(card) {
    if (!card || card.sourceType === 'blackboard' || promotingCard) return
    const api = appApi()
    if (!api?.AddAISwarmBlackboardEntry) {
      toast.error(translate('blackboard3d.toast.backendUnavailable'))
      return
    }
    promotingCard = true
    try {
      const payload = {
        case_id: resolvedCaseId,
        phase: card.stageId,
        kind: card.isFridaEvidence ? 'hook_finding' : card.kind || 'finding',
        title: card.title,
        value: card.value,
        detail: card.evidence || '',
        source: card.sourceType === 'note' ? 'operator_note_promoted' : 'operator_artifact_promoted',
        artifact_path: card.artifactPath || '',
      }
      const res = await api.AddAISwarmBlackboardEntry(payload)
      if (destroyed) return
      const newEntry = res?.entry || {
        id: `promoted-${Date.now()}`,
        phase: card.stageId,
        kind: payload.kind,
        title: payload.title,
        value: payload.value,
        evidence: payload.detail,
        source: payload.source,
        artifact_path: payload.artifact_path,
        verified: true,
        timestamp: new Date().toISOString(),
      }
      localAddedBlackboard = [...localAddedBlackboard, newEntry]
      markCardRevised(`bb:${newEntry.id}`, newEntry.id)
      const normalizedSess = res?.session ? normalizeSwarmSession(res.session) : null
      if (normalizedSess) {
        aiSwarmSession.set(normalizedSess)
      }
      onBlackboardChanged?.({
        type: 'blackboard_added',
        entry: newEntry,
        session: normalizedSess || res?.session || null,
        recommendedRerunRoles: orderCanonicalRoles(res?.recommended_rerun_roles || getDownstreamRolesForPhase(card.stageId)),
      })
      toast.success(translate('blackboard3d.toast.promoted', { title: card.title }))
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('blackboard3d.toast.promoteFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) promotingCard = false
    }
  }

  // Quick-Add New Evidence Card to 3D Blackboard
  function openQuickAdd() {
    rerunPopoverOpen = false
    quickAddOpen = !quickAddOpen
    if (quickAddOpen) {
      addLocalHint = ''
      if (stageFilter !== 'all') addStage = stageFilter
    }
  }

  async function handleQuickAddSubmit() {
    if (addSubmitting) return
    addLocalHint = ''
    const cleanTitle = addTitle.trim()
    const cleanValue = addValue.trim()
    const cleanDetail = addDetail.trim()
    if (!cleanTitle || !cleanValue) {
      addLocalHint = translate('blackboard3d.edit.titleValueRequired')
      return
    }

    const api = appApi()
    addSubmitting = true
    try {
      if (api?.AddAISwarmBlackboardEntry) {
        const payload = {
          case_id: resolvedCaseId,
          phase: addStage,
          kind: addKind,
          title: cleanTitle,
          value: cleanValue,
          detail: cleanDetail,
          source: 'operator_blackboard',
        }
        const res = await api.AddAISwarmBlackboardEntry(payload)
        if (destroyed) return
        const entry = res?.entry || {
          id: `op-${Date.now()}`,
          phase: addStage,
          kind: addKind,
          title: cleanTitle,
          value: cleanValue,
          evidence: cleanDetail,
          source: 'operator_blackboard',
          verified: true,
          timestamp: new Date().toISOString(),
        }
        localAddedBlackboard = [...localAddedBlackboard, entry]
        const cardId = String(entry.id).startsWith('bb:') ? entry.id : `bb:${entry.id}`
        markCardRevised(cardId, entry.id)
        const normalizedSess = res?.session ? normalizeSwarmSession(res.session) : null
        if (normalizedSess) {
          aiSwarmSession.set(normalizedSess)
        }
        onBlackboardChanged?.({
          type: 'blackboard_added',
          entry,
          session: normalizedSess || res?.session || null,
          recommendedRerunRoles: orderCanonicalRoles(res?.recommended_rerun_roles || getDownstreamRolesForPhase(addStage)),
        })
        toast.success(translate('blackboard3d.toast.bbAdded', { title: cleanTitle }))
        addTitle = ''
        addValue = ''
        addDetail = ''
        quickAddOpen = false
        animateCameraTo(CAMERA_PRESETS.focusStage(addStage), `stage:${addStage}`)
      } else if (api?.UpsertREArtifact) {
        // Clean fallback if AddAISwarmBlackboardEntry is not yet bound
        const stageMeta = getStageMeta(addStage)
        const saved = await api.UpsertREArtifact(resolvedCaseId, {
          id: '',
          kind: addKind === 'crypto_key' ? 'key' : addKind === 'hook_finding' ? 'hook' : addKind === 'endpoint' ? 'api' : addKind === 'symbol' ? 'symbol' : 'ioc',
          label: cleanTitle,
          value: cleanValue,
          module: stageMeta.module,
          note: cleanDetail,
          pinned: true,
        })
        if (destroyed) return
        if (saved?.id) {
          localUpdatedArtifacts = { ...localUpdatedArtifacts, [saved.id]: saved }
          markCardRevised(`art:${saved.id}`, saved.id)
        }
        await refreshRECases()
        onBlackboardChanged?.({ type: 'artifact_added', artifact: saved })
        toast.success(translate('blackboard3d.toast.bbAddedFallback', { title: cleanTitle }))
        addTitle = ''
        addValue = ''
        addDetail = ''
        quickAddOpen = false
      } else {
        toast.error(translate('blackboard3d.toast.backendUnavailable'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('blackboard3d.toast.bbAddFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) addSubmitting = false
    }
  }

  // Re-run Reverse-Engineering Pipeline (shared by Inspector Footer & Top CTA Popover)
  function openGlobalRerunPopover() {
    quickAddOpen = false
    rerunPopoverOpen = !rerunPopoverOpen
    if (rerunPopoverOpen) {
      globalRerunRoles =
        graph.recommendedRerunRoles.length > 0
          ? [...graph.recommendedRerunRoles]
          : selectedCard
            ? getDownstreamRolesForPhase(selectedCard.stageId)
            : [...SWARM_ROLE_IDS]
    }
  }

  async function executePipelineRerun(roles, instruction, entry = null) {
    const cleanRoles = orderCanonicalRoles(roles)
    if (cleanRoles.length === 0) {
      toast.error(translate('blackboard3d.edit.rerunRolesRequired'))
      return false
    }
    const cleanInstruction =
      String(instruction || '').trim() ||
      (entry?.title
        ? translate('blackboard3d.rerun.defaultDirective', { title: entry.title })
        : translate('blackboard3d.rerun.defaultGlobalDirective'))

    if (typeof onRerunPipeline === 'function') {
      await onRerunPipeline({
        roles: cleanRoles,
        instruction: cleanInstruction,
        entry,
      })
      return true
    }

    try {
      if (swarmRunning) {
        const targetRole = cleanRoles.length === 1 ? cleanRoles[0] : ''
        await steerAISwarm(resolvedCaseId, targetRole, cleanInstruction)
        toast.success(translate('blackboard3d.toast.rerunSteered'))
        return true
      }
      await startAISwarm({
        case_id: resolvedCaseId,
        goal: $aiSwarmSession?.goal ? '' : cleanInstruction,
        follow_up: cleanInstruction,
        target_roles: cleanRoles,
        roles: [...SWARM_ROLE_IDS],
        resume: true,
        locale: $locale,
      })
      const roleLabels = cleanRoles.map((r) => roleDisplayLabel(r, translate)).join(', ')
      toast.success(translate('blackboard3d.toast.rerunStarted', { roles: roleLabels }))
      return true
    } catch (err) {
      toast.error(
        translate('blackboard3d.toast.rerunFailed', {
          error: err?.message || err,
        }),
      )
      return false
    }
  }

  async function handleCardRerunClick() {
    if (!selectedCard || cardRerunSubmitting) return
    cardRerunSubmitting = true
    try {
      await executePipelineRerun(cardRerunRoles, cardRerunInstruction, selectedCard.raw || selectedCard)
    } finally {
      if (!destroyed) cardRerunSubmitting = false
    }
  }

  async function handleGlobalRerunClick() {
    if (globalRerunSubmitting) return
    globalRerunSubmitting = true
    try {
      const ok = await executePipelineRerun(
        globalRerunRoles,
        globalRerunInstruction,
        selectedCard ? selectedCard.raw || selectedCard : null,
      )
      if (ok && !destroyed) {
        rerunPopoverOpen = false
        globalRerunInstruction = ''
      }
    } finally {
      if (!destroyed) globalRerunSubmitting = false
    }
  }

  function handleAskCipher(card) {
    if (!card) return
    const stageLabel = translate(getStageMeta(card.stageId).labelKey)
    const prompt = [
      `[${stageLabel}] ${card.title}`,
      `Type: ${card.sourceType} / ${card.kind}`,
      `Value:\n${card.value}`,
      card.evidence ? `Context:\n${card.evidence}` : '',
      'Please verify this evidence, point out any contradictions with downstream stages, and suggest the exact next reverse-engineering step.',
    ]
      .filter(Boolean)
      .join('\n\n')

    if (typeof onAskCipher === 'function') {
      onAskCipher(prompt)
      return
    }
    copyToClipboard(prompt, translate('blackboard3d.toast.cipherCopied'))
  }

  function handleNavigateModule(card) {
    if (!card) return
    const targetMod = card.module || getStageMeta(card.stageId).module
    if (typeof onNavigateModule === 'function') {
      onNavigateModule(targetMod)
      return
    }
    navigate(targetMod)
  }

  function resetAllFilters() {
    stageFilter = 'all'
    sourceFilter = 'all'
    searchQuery = ''
    applyPreset('isometric')
  }

  onMount(() => {
    measureViewport()
    if (typeof ResizeObserver !== 'undefined' && stageEl) {
      resizeObserver = new ResizeObserver(() => measureViewport())
      resizeObserver.observe(stageEl)
    }
  })

  onDestroy(() => {
    destroyed = true
    cancelCameraAnim()
    if (resizeObserver) {
      resizeObserver.disconnect()
      resizeObserver = null
    }
  })
</script>

<svelte:window
  on:pointermove={onWindowPointerMove}
  on:pointerup={onWindowPointerUp}
  on:pointercancel={onWindowPointerUp}
  on:keydown={onWindowKeydown}
/>

<div
  class="bb3d-root"
  class:is-compact={compact}
  class:is-fullscreen={isFullscreen}
>
  <!-- Top Floating Obsidian Toolbar -->
  <div class="bb3d-toolbar" data-bb-ui="true">
    <div class="bb3d-toolbar-row">
      <div class="bb3d-title-cluster">
        <span class="bb3d-brand-dot">
          <Icon name="layers" size={14} />
        </span>
        <span class="bb3d-title">{$t('blackboard3d.header.title')}</span>
        <Badge variant="neutral" size="xs" mono>
          {$t('blackboard3d.header.cardCount', { count: graph.stats.total })}
        </Badge>
        {#if graph.stats.impacted > 0}
          <Badge variant="warning" size="xs" dot pulse>
            {$t('blackboard3d.header.impactedBadge', { count: graph.stats.impacted })}
          </Badge>
        {/if}
        {#if swarmRunning}
          <Badge variant="accent" size="xs" dot pulse>
            {$t('blackboard3d.header.swarmRunning')}
          </Badge>
        {/if}
      </div>

      <div class="bb3d-actions-cluster">
        <div class="bb3d-preset-group" role="group" aria-label={$t('blackboard3d.toolbar.preset3D')}>
          <button
            type="button"
            class="bb3d-pill"
            class:active={activePreset === 'isometric'}
            on:click={() => applyPreset('isometric')}
          >
            <Icon name="box" size={12} />
            <span>{$t('blackboard3d.toolbar.preset3D')}</span>
          </button>
          <button
            type="button"
            class="bb3d-pill"
            class:active={activePreset === 'flat'}
            on:click={() => applyPreset('flat')}
          >
            <Icon name="git-branch" size={12} />
            <span>{$t('blackboard3d.toolbar.presetFlat')}</span>
          </button>
          <button
            type="button"
            class="bb3d-pill"
            class:active={activePreset === 'side'}
            on:click={() => applyPreset('side')}
          >
            <Icon name="layers" size={12} />
            <span>{$t('blackboard3d.toolbar.presetSide')}</span>
          </button>
          <button
            type="button"
            class="bb3d-pill"
            title={$t('blackboard3d.toolbar.resetCamera')}
            on:click={() => applyPreset('isometric')}
          >
            <Icon name="refresh" size={12} />
          </button>
        </div>

        <div class="bb3d-zoom-group">
          <button
            type="button"
            class="bb3d-icon-btn"
            title={$t('blackboard3d.toolbar.zoomOut')}
            on:click={() => nudgeZoom(-0.15)}
          >
            <Icon name="minus" size={12} />
          </button>
          <span class="bb3d-zoom-val tabular-nums">{Math.round(camera.zoom * 100)}%</span>
          <button
            type="button"
            class="bb3d-icon-btn"
            title={$t('blackboard3d.toolbar.zoomIn')}
            on:click={() => nudgeZoom(0.15)}
          >
            <Icon name="plus" size={12} />
          </button>
        </div>

        <Button
          variant="secondary"
          size="xs"
          icon={isFullscreen ? 'minimize' : 'maximize'}
          title={isFullscreen ? $t('blackboard3d.toolbar.exitFullscreen') : $t('blackboard3d.toolbar.fullscreen')}
          on:click={toggleFullscreen}
        >
          {isFullscreen ? $t('blackboard3d.toolbar.exitFullscreen') : $t('blackboard3d.toolbar.fullscreen')}
        </Button>

        <Button
          variant="secondary"
          size="xs"
          icon="plus"
          active={quickAddOpen}
          on:click={openQuickAdd}
        >
          {$t('blackboard3d.toolbar.addCard')}
        </Button>

        <Button
          variant="primary"
          size="xs"
          icon="zap"
          loading={globalRerunSubmitting}
          on:click={openGlobalRerunPopover}
        >
          {impactedCount > 0
            ? $t('blackboard3d.toolbar.rerunCount', { count: impactedCount })
            : $t('blackboard3d.toolbar.rerunPipeline')}
        </Button>
      </div>
    </div>

    <!-- Filter & Search Sub-Bar -->
    <div class="bb3d-filter-row">
      <div class="bb3d-stage-pills">
        <button
          type="button"
          class="bb3d-stage-chip"
          class:active={stageFilter === 'all'}
          on:click={() => focusStagePlane('all')}
        >
          <span>{$t('blackboard3d.stages.all')}</span>
          <span class="bb3d-chip-count tabular-nums">{graph.stats.total}</span>
        </button>
        {#each BLACKBOARD_STAGES as st (st.id)}
          <button
            type="button"
            class="bb3d-stage-chip"
            class:active={stageFilter === st.id}
            class:impacted={graph.impactedStageIds.includes(st.id)}
            style="--stage-color: var({st.accentVar});"
            on:click={() => focusStagePlane(st.id)}
          >
            <span class="bb3d-stage-dot"></span>
            <span>{$t(st.shortKey)}</span>
            <span class="bb3d-chip-count tabular-nums">{graph.stageCounts[st.id] || 0}</span>
          </button>
        {/each}
      </div>

      <div class="bb3d-filter-right">
        <div class="bb3d-source-group">
          {#each SOURCE_FILTERS as src (src)}
            <button
              type="button"
              class="bb3d-src-btn"
              class:active={sourceFilter === src}
              on:click={() => (sourceFilter = src)}
            >
              {$t(`blackboard3d.sources.${src}`)}
            </button>
          {/each}
        </div>

        <div class="bb3d-search-wrap">
          <Icon name="search" size={12} className="bb3d-search-icon" />
          <input
            type="text"
            class="cap-input bb3d-search-input"
            bind:value={searchQuery}
            placeholder={$t('blackboard3d.toolbar.searchPlaceholder')}
          />
          {#if searchQuery}
            <button
              type="button"
              class="bb3d-search-clear"
              title={$t('blackboard3d.toolbar.clearSearch')}
              on:click={() => (searchQuery = '')}
            >
              <Icon name="x" size={11} />
            </button>
          {/if}
        </div>
      </div>
    </div>
  </div>

  <!-- Main 3D Obsidian Chalkboard Canvas + Floating Drawers -->
  <div class="bb3d-workspace">
    <div
      class="bb3d-stage"
      class:is-dragging={isDraggingCanvas}
      role="application"
      aria-label={$t('blackboard3d.header.title')}
      bind:this={stageEl}
      on:pointerdown={onStagePointerDown}
      on:wheel|preventDefault={onStageWheel}
      on:contextmenu|preventDefault
    >
      <!-- SVG Layer: 3D Floor Grid, Illuminated 5 Stage Planes & Glowing Causal Cables -->
      <svg
        class="bb3d-svg"
        width={viewport.width}
        height={viewport.height}
        viewBox="0 0 {viewport.width} {viewport.height}"
        aria-hidden="true"
      >
        <defs>
          <filter id="{uid}-glow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="2.6" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <marker
            id="{uid}-arrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="5"
            markerHeight="5"
            orient="auto"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--border-strong)" />
          </marker>
          <marker
            id="{uid}-arrow-hl"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="5.5"
            markerHeight="5.5"
            orient="auto"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--accent)" />
          </marker>
          <marker
            id="{uid}-arrow-impact"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="var(--status-warning)" />
          </marker>
        </defs>

        <!-- 3D Perspective Floor Grid -->
        <g class="bb3d-floor-grid">
          {#each projectedGridLines as line (line.id)}
            <line
              x1={line.x1}
              y1={line.y1}
              x2={line.x2}
              y2={line.y2}
              class="bb3d-grid-line"
              class:major={line.major}
            />
          {/each}
        </g>

        <!-- 5 Illuminated 3D Stage Planes & Vertical Column Rails -->
        <g class="bb3d-stage-planes">
          {#each projectedStageRails as rail (rail.stageId)}
            <polygon
              points={rail.polyPoints}
              class="bb3d-stage-plane"
              class:focused={rail.isFocusedStage}
              class:impacted={rail.isImpacted}
              style="--rail-accent: var({rail.accentVar});"
            />
            <line
              x1={rail.top.sx}
              y1={rail.top.sy}
              x2={rail.bottom.sx}
              y2={rail.bottom.sy}
              class="bb3d-stage-rail"
              class:focused={rail.isFocusedStage}
              class:impacted={rail.isImpacted}
              style="--rail-accent: var({rail.accentVar});"
            />
            <circle
              cx={rail.bottom.sx}
              cy={rail.bottom.sy}
              r="3.2"
              fill="var({rail.accentVar})"
              opacity={rail.isImpacted || rail.isFocusedStage ? 0.9 : 0.45}
            />
          {/each}
        </g>

        <!-- 3D Projected Causal Cables -->
        <g class="bb3d-edges">
          {#each projectedEdges as edge (edge.id)}
            {#if edge.impacted || edge.highlighted}
              <path
                d={edge.path}
                class="bb3d-edge-glow"
                class:impacted={edge.impacted}
                class:highlighted={edge.highlighted}
                filter="url(#{uid}-glow)"
              />
            {/if}
            <path
              d={edge.path}
              class="bb3d-edge-line"
              class:semantic={edge.kind === 'semantic'}
              class:impacted={edge.impacted}
              class:highlighted={edge.highlighted}
              class:dimmed={edge.dimmed}
              marker-end={edge.impacted
                ? `url(#${uid}-arrow-impact)`
                : edge.highlighted
                  ? `url(#${uid}-arrow-hl)`
                  : `url(#${uid}-arrow)`}
            />
          {/each}
        </g>
      </svg>

      <!-- Projected 3D Stage Plane Headers (clickable to focus camera on stage) -->
      <div class="bb3d-headers-layer">
        {#each projectedStageRails as rail (rail.stageId)}
          <button
            type="button"
            class="bb3d-stage-header"
            class:focused={rail.isFocusedStage}
            class:impacted={rail.isImpacted}
            data-bb-ui="true"
            style="left: {rail.header.sx.toFixed(1)}px; top: {rail.header.sy.toFixed(1)}px; transform: translate(-50%, -50%) scale({clampNumber(rail.header.scale, 0.72, 1.16, 1).toFixed(3)}); --rail-accent: var({rail.accentVar});"
            on:click={() => focusStagePlane(rail.stageId)}
          >
            <Icon name={rail.stageMeta.icon} size={12} />
            <span class="bb3d-stage-header-label">{$t(rail.stageMeta.labelKey)}</span>
            <span class="bb3d-stage-header-count tabular-nums">{rail.count}</span>
            {#if rail.isImpacted}
              <span class="bb3d-stage-impact-dot" title={$t('blackboard3d.badges.impacted')}></span>
            {/if}
          </button>
        {/each}
      </div>

      <!-- Projected 3D Glassmorphic Evidence Cards Layer -->
      <div class="bb3d-cards-layer">
        {#each projectedCards as item (item.card.id)}
          {@const card = item.card}
          {@const stageMeta = getStageMeta(card.stageId)}
          <button
            type="button"
            class="bb3d-card"
            class:selected={item.isSelected}
            class:hovered={item.isHovered}
            class:revised={card.isRevised}
            class:impacted={card.impacted}
            class:frida={card.isFridaEvidence}
            data-bb-card="true"
            style="left: {item.proj.sx.toFixed(1)}px; top: {item.proj.sy.toFixed(1)}px; z-index: {item.zIndex}; opacity: {item.opacity.toFixed(3)}; transform: translate(-50%, -50%) scale({item.cardScale.toFixed(3)}); --card-accent: var({stageMeta.accentVar});"
            on:click={() => selectCard(card, 'view')}
            on:mouseenter={() => (hoveredCardId = card.id)}
            on:mouseleave={() => {
              if (hoveredCardId === card.id) hoveredCardId = ''
            }}
          >
            <div class="bb3d-card-rail"></div>
            <div class="bb3d-card-body">
              <div class="bb3d-card-meta">
                <Badge variant={sourceBadgeVariant(card)} size="xs">
                  {sourceBadgeLabel(card, $t)}
                </Badge>
                <div class="bb3d-card-status-badges">
                  {#if card.revision > 0}
                    <Badge variant="accent" size="xs" mono>
                      {$t('blackboard3d.badges.revised', { rev: card.revision })}
                    </Badge>
                  {:else if card.justRevised}
                    <Badge variant="accent" size="xs">
                      {$t('blackboard3d.badges.revisedShort')}
                    </Badge>
                  {:else if card.impacted}
                    <Badge variant="warning" size="xs" dot pulse>
                      {$t('blackboard3d.badges.impacted')}
                    </Badge>
                  {:else if card.verified}
                    <Badge variant="success" size="xs">
                      {$t('blackboard3d.badges.verified')}
                    </Badge>
                  {/if}
                </div>
              </div>

              <div class="bb3d-card-title">{maskText(card.title)}</div>
              <div class="bb3d-card-preview">{previewSnippet(card.value, 96)}</div>

              <div class="bb3d-card-footer">
                <span class="bb3d-card-kind mono">{kindDisplayLabel(card.kind, $t)}</span>
                {#if card.updatedAt}
                  <span class="bb3d-card-time tabular-nums">{formatTime(card.updatedAt)}</span>
                {/if}
              </div>
            </div>
          </button>
        {/each}
      </div>

      <!-- Empty / No-Match Overlay -->
      {#if graph.cards.length === 0}
        <div class="bb3d-empty-overlay" data-bb-ui="true">
          <div class="bb3d-empty-card">
            <div class="bb3d-empty-icon">
              <Icon name="layers" size={24} />
            </div>
            <div class="bb3d-empty-title">{$t('blackboard3d.empty.title')}</div>
            <div class="bb3d-empty-desc">{$t('blackboard3d.empty.desc')}</div>
            <Button variant="primary" size="sm" icon="plus" on:click={openQuickAdd}>
              {$t('blackboard3d.empty.addFirst')}
            </Button>
          </div>
        </div>
      {:else if visibleCards.length === 0 && hasActiveFilters}
        <div class="bb3d-empty-overlay" data-bb-ui="true">
          <div class="bb3d-empty-card">
            <div class="bb3d-empty-icon">
              <Icon name="filter" size={22} />
            </div>
            <div class="bb3d-empty-title">{$t('blackboard3d.empty.filteredTitle')}</div>
            <div class="bb3d-empty-desc">{$t('blackboard3d.empty.filteredDesc')}</div>
            <Button variant="secondary" size="sm" icon="refresh" on:click={resetAllFilters}>
              {$t('blackboard3d.empty.resetFilters')}
            </Button>
          </div>
        </div>
      {/if}

      <!-- Bottom Camera & Interaction HUD -->
      <div class="bb3d-hud" data-bb-ui="true">
        <span class="bb3d-hud-hint">{$t('blackboard3d.toolbar.gestureHint')}</span>
        <span class="bb3d-hud-angles mono tabular-nums">
          pitch {Math.round(camera.rotX)}° · yaw {Math.round(camera.rotY)}° · {Math.round(camera.zoom * 100)}%
        </span>
      </div>

      <!-- Quick-Add New Evidence Card Floating Panel -->
      {#if quickAddOpen}
        <div class="bb3d-popover bb3d-quickadd-panel" data-bb-ui="true">
          <div class="bb3d-popover-head">
            <div class="bb3d-popover-title-wrap">
              <Icon name="pin" size={14} />
              <div>
                <div class="bb3d-popover-title">{$t('blackboard3d.quickAdd.title')}</div>
                <div class="bb3d-popover-sub">{$t('blackboard3d.quickAdd.subtitle')}</div>
              </div>
            </div>
            <button
              type="button"
              class="bb3d-icon-btn"
              title={$t('blackboard3d.quickAdd.cancel')}
              on:click={() => (quickAddOpen = false)}
            >
              <Icon name="x" size={14} />
            </button>
          </div>

          <div class="bb3d-form-body">
            <div class="bb3d-field-row">
              <label class="bb3d-field">
                <span class="bb3d-label">{$t('blackboard3d.quickAdd.stageLabel')}</span>
                <select class="cap-input bb3d-select" bind:value={addStage}>
                  {#each BLACKBOARD_STAGES as st (st.id)}
                    <option value={st.id}>{$t(st.labelKey)}</option>
                  {/each}
                </select>
              </label>

              <label class="bb3d-field">
                <span class="bb3d-label">{$t('blackboard3d.quickAdd.kindLabel')}</span>
                <select class="cap-input bb3d-select" bind:value={addKind}>
                  {#each BLACKBOARD_QUICK_KINDS as k (k)}
                    <option value={k}>{kindDisplayLabel(k, $t)}</option>
                  {/each}
                </select>
              </label>
            </div>

            <label class="bb3d-field">
              <span class="bb3d-label">{$t('blackboard3d.quickAdd.titleLabel')}</span>
              <input
                type="text"
                class="cap-input"
                bind:value={addTitle}
                placeholder={$t('blackboard3d.quickAdd.titlePlaceholder')}
              />
            </label>

            <label class="bb3d-field">
              <span class="bb3d-label">{$t('blackboard3d.quickAdd.valueLabel')}</span>
              <textarea
                class="cap-input bb3d-textarea mono"
                rows="4"
                bind:value={addValue}
                placeholder={$t('blackboard3d.quickAdd.valuePlaceholder')}
              ></textarea>
            </label>

            <label class="bb3d-field">
              <span class="bb3d-label">{$t('blackboard3d.quickAdd.detailLabel')}</span>
              <input
                type="text"
                class="cap-input mono"
                bind:value={addDetail}
                placeholder={$t('blackboard3d.quickAdd.detailPlaceholder')}
              />
            </label>

            {#if addLocalHint}
              <div class="bb3d-inline-alert danger">
                <Icon name="alert-circle" size={13} />
                <span>{addLocalHint}</span>
              </div>
            {/if}

            <div class="bb3d-popover-actions">
              <Button variant="ghost" size="sm" on:click={() => (quickAddOpen = false)}>
                {$t('blackboard3d.quickAdd.cancel')}
              </Button>
              <Button
                variant="primary"
                size="sm"
                icon="pin"
                loading={addSubmitting}
                on:click={handleQuickAddSubmit}
              >
                {addSubmitting ? $t('blackboard3d.quickAdd.submitting') : $t('blackboard3d.quickAdd.submit')}
              </Button>
            </div>
          </div>
        </div>
      {/if}

      <!-- Global Re-Run Pipeline Floating Panel -->
      {#if rerunPopoverOpen}
        <div class="bb3d-popover bb3d-rerun-panel" data-bb-ui="true">
          <div class="bb3d-popover-head">
            <div class="bb3d-popover-title-wrap">
              <Icon name="zap" size={14} />
              <div>
                <div class="bb3d-popover-title">{$t('blackboard3d.rerun.title')}</div>
                <div class="bb3d-popover-sub">{$t('blackboard3d.rerun.subtitle')}</div>
              </div>
            </div>
            <button
              type="button"
              class="bb3d-icon-btn"
              title={$t('blackboard3d.inspector.close')}
              on:click={() => (rerunPopoverOpen = false)}
            >
              <Icon name="x" size={14} />
            </button>
          </div>

          <div class="bb3d-form-body">
            {#if graph.stats.revised > 0}
              <div class="bb3d-inline-alert warning">
                <Icon name="alert-triangle" size={13} />
                <span>
                  {$t('blackboard3d.rerun.revisedSummary', {
                    count: graph.stats.revised,
                    stages: graph.impactedStageIds.length,
                  })}
                </span>
              </div>
            {/if}

            {#if swarmRunning}
              <div class="bb3d-inline-alert info">
                <Icon name="info" size={13} />
                <span>{$t('blackboard3d.rerun.runningNotice')}</span>
              </div>
            {/if}

            <div class="bb3d-field">
              <span class="bb3d-label">{$t('blackboard3d.rerun.rolesLabel')}</span>
              <div class="bb3d-role-pills">
                {#each CANONICAL_SWARM_ROLES as role (role.id)}
                  <button
                    type="button"
                    class="bb3d-role-pill"
                    class:active={globalRerunRoles.includes(role.id)}
                    style="--role-accent: var({role.accentVar});"
                    on:click={() => (globalRerunRoles = toggleRoleInList(globalRerunRoles, role.id))}
                  >
                    <Icon name={role.icon} size={12} />
                    <span>{$t(role.labelKey)}</span>
                  </button>
                {/each}
              </div>
            </div>

            <label class="bb3d-field">
              <span class="bb3d-label">{$t('blackboard3d.rerun.instructionLabel')}</span>
              <textarea
                class="cap-input bb3d-textarea"
                rows="3"
                bind:value={globalRerunInstruction}
                placeholder={$t('blackboard3d.rerun.instructionPlaceholder')}
              ></textarea>
            </label>

            <div class="bb3d-popover-actions">
              <Button variant="ghost" size="sm" on:click={() => (rerunPopoverOpen = false)}>
                {$t('blackboard3d.quickAdd.cancel')}
              </Button>
              <Button
                variant="primary"
                size="sm"
                icon="zap"
                loading={globalRerunSubmitting}
                disabled={globalRerunRoles.length === 0}
                on:click={handleGlobalRerunClick}
              >
                {globalRerunSubmitting ? $t('blackboard3d.rerun.submitting') : $t('blackboard3d.rerun.submit')}
              </Button>
            </div>
          </div>
        </div>
      {/if}
    </div>

    <!-- Right-Side Inspector, Direct Correction & One-Click Re-Run Drawer -->
    {#if selectedCard}
      {@const selStage = getStageMeta(selectedCard.stageId)}
      <aside class="bb3d-inspector" data-bb-ui="true">
        <div class="bb3d-insp-head">
          <div class="bb3d-insp-head-top">
            <div class="bb3d-insp-badges">
              <Badge variant={selStage.tone} size="xs">
                {$t(selStage.shortKey)}
              </Badge>
              <Badge variant={sourceBadgeVariant(selectedCard)} size="xs">
                {sourceBadgeLabel(selectedCard, $t)}
              </Badge>
              {#if selectedCard.revision > 0}
                <Badge variant="accent" size="xs" mono>
                  {$t('blackboard3d.badges.revised', { rev: selectedCard.revision })}
                </Badge>
              {/if}
            </div>
            <button
              type="button"
              class="bb3d-icon-btn"
              title={$t('blackboard3d.inspector.close')}
              on:click={() => (selectedCardId = '')}
            >
              <Icon name="x" size={14} />
            </button>
          </div>
          <div class="bb3d-insp-title">{maskText(selectedCard.title)}</div>

          <div class="bb3d-insp-tabs">
            <button
              type="button"
              class="bb3d-tab-btn"
              class:active={inspectorTab === 'view'}
              on:click={() => (inspectorTab = 'view')}
            >
              <Icon name="eye" size={12} />
              <span>{$t('blackboard3d.inspector.tabView')}</span>
            </button>
            <button
              type="button"
              class="bb3d-tab-btn"
              class:active={inspectorTab === 'edit'}
              on:click={() => {
                inspectorTab = 'edit'
                hydrateInspectorForms(selectedCard)
              }}
            >
              <Icon name="edit" size={12} />
              <span>{$t('blackboard3d.inspector.tabEdit')}</span>
            </button>
          </div>
        </div>

        <div class="bb3d-insp-scroll">
          {#if inspectorTab === 'view'}
            <!-- Quick Action Strip -->
            <div class="bb3d-insp-actions">
              <Button
                variant="secondary"
                size="xs"
                icon="copy"
                on:click={() => copyToClipboard(selectedCard.value)}
              >
                {$t('blackboard3d.inspector.copyContent')}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                icon="sparkles"
                on:click={() => handleAskCipher(selectedCard)}
              >
                {$t('blackboard3d.inspector.askCipher')}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                icon="external-link"
                on:click={() => handleNavigateModule(selectedCard)}
              >
                {$t('blackboard3d.inspector.openModule', { module: selectedCard.module || selStage.module })}
              </Button>
            </div>

            <!-- Metadata Grid -->
            <div class="bb3d-meta-grid">
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.stageLabel')}</span>
                <span class="bb3d-meta-v">{$t(selStage.labelKey)}</span>
              </div>
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.kindLabel')}</span>
                <span class="bb3d-meta-v mono">{kindDisplayLabel(selectedCard.kind, $t)}</span>
              </div>
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.roleLabel')}</span>
                <span class="bb3d-meta-v">{roleDisplayLabel(selectedCard.role, $t)}</span>
              </div>
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.updatedLabel')}</span>
                <span class="bb3d-meta-v tabular-nums">{formatTime(selectedCard.updatedAt)}</span>
              </div>
            </div>

            <!-- Content Block -->
            <div class="bb3d-section">
              <div class="bb3d-section-head">
                <span>{$t('blackboard3d.inspector.contentSection')}</span>
              </div>
              <pre class="bb3d-code-block">{maskText(selectedCard.value)}</pre>
            </div>

            {#if selectedCard.evidence}
              <div class="bb3d-section">
                <div class="bb3d-section-head">
                  <span>{$t('blackboard3d.inspector.detailSection')}</span>
                </div>
                <pre class="bb3d-code-block subtle">{maskText(selectedCard.evidence)}</pre>
              </div>
            {/if}

            {#if selectedCard.artifactPath}
              <div class="bb3d-section">
                <div class="bb3d-section-head">
                  <span>{$t('blackboard3d.inspector.artifactPathSection')}</span>
                </div>
                <div class="bb3d-path-chip mono">{maskText(selectedCard.artifactPath)}</div>
              </div>
            {/if}

            <!-- Promote Note/Artifact to Authoritative Blackboard Fact -->
            {#if selectedCard.sourceType !== 'blackboard'}
              <div class="bb3d-promote-box">
                <div class="bb3d-promote-text">
                  {$t('blackboard3d.inspector.promoteHint', {
                    source: sourceBadgeLabel(selectedCard, $t),
                  })}
                </div>
                <Button
                  variant="success"
                  size="xs"
                  icon="pin"
                  loading={promotingCard}
                  on:click={() => handlePromoteToBlackboard(selectedCard)}
                >
                  {promotingCard
                    ? $t('blackboard3d.inspector.promoting')
                    : $t('blackboard3d.inspector.promoteToBlackboard')}
                </Button>
              </div>
            {/if}

            <!-- Revision History -->
            {#if selectedCard.sourceType === 'blackboard'}
              <div class="bb3d-section">
                <div class="bb3d-section-head">
                  <span>
                    {$t('blackboard3d.inspector.revisionsSection', {
                      count: selectedCard.revisions.length,
                    })}
                  </span>
                </div>
                {#if selectedCard.revisions.length > 0}
                  <div class="bb3d-revisions-list">
                    {#each selectedCard.revisions as rev, idx (idx)}
                      <div class="bb3d-rev-item">
                        <div class="bb3d-rev-top">
                          <Badge variant="accent" size="xs" mono>
                            {$t('blackboard3d.inspector.revisionVersion', { rev: rev.revision })}
                          </Badge>
                          {#if rev.validation_score > 0}
                            <Badge variant="success" size="xs" mono>
                              {$t('blackboard3d.inspector.revisionScore', { score: rev.validation_score })}
                            </Badge>
                          {/if}
                          {#if rev.timestamp}
                            <span class="bb3d-rev-time tabular-nums">{formatTime(rev.timestamp)}</span>
                          {/if}
                        </div>
                        {#if rev.reason}
                          <div class="bb3d-rev-reason">
                            {$t('blackboard3d.inspector.revisionReason', { reason: maskText(rev.reason) })}
                          </div>
                        {/if}
                        {#if rev.value}
                          <pre class="bb3d-rev-prev">{maskText(rev.value)}</pre>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {:else}
                  <div class="bb3d-muted-note">{$t('blackboard3d.inspector.noRevisions')}</div>
                {/if}
              </div>
            {/if}
          {:else}
            <!-- Direct Correction / Edit Form -->
            <div class="bb3d-edit-form">
              {#if selectedCard.sourceType === 'blackboard'}
                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.kindLabel')}</span>
                  <select class="cap-input bb3d-select" bind:value={editKind}>
                    {#each BLACKBOARD_EDIT_KINDS as k (k)}
                      <option value={k}>{kindDisplayLabel(k, $t)}</option>
                    {/each}
                  </select>
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.titleLabel')}</span>
                  <input
                    type="text"
                    class="cap-input"
                    bind:value={editTitle}
                    placeholder={$t('blackboard3d.edit.titlePlaceholder')}
                  />
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.valueLabel')}</span>
                  <textarea
                    class="cap-input bb3d-textarea mono"
                    rows="5"
                    bind:value={editValue}
                    placeholder={$t('blackboard3d.edit.valuePlaceholder')}
                  ></textarea>
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.evidenceLabel')}</span>
                  <textarea
                    class="cap-input bb3d-textarea mono"
                    rows="3"
                    bind:value={editEvidence}
                    placeholder={$t('blackboard3d.edit.evidencePlaceholder')}
                  ></textarea>
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.reasonLabel')}</span>
                  <textarea
                    class="cap-input bb3d-textarea"
                    rows="3"
                    bind:value={editReason}
                    placeholder={$t('blackboard3d.edit.reasonPlaceholder')}
                  ></textarea>
                  <span class="bb3d-field-hint">{$t('blackboard3d.edit.reasonHint')}</span>
                </label>

                <label class="bb3d-checkbox-row">
                  <input type="checkbox" bind:checked={editAutoRerun} />
                  <span>{$t('blackboard3d.edit.autoRerunLabel')}</span>
                </label>

                {#if editAutoRerun}
                  <div class="bb3d-field">
                    <span class="bb3d-label">{$t('blackboard3d.edit.rerunRolesLabel')}</span>
                    <div class="bb3d-role-pills">
                      {#each CANONICAL_SWARM_ROLES as role (role.id)}
                        <button
                          type="button"
                          class="bb3d-role-pill"
                          class:active={editRerunRoles.includes(role.id)}
                          style="--role-accent: var({role.accentVar});"
                          on:click={() => (editRerunRoles = toggleRoleInList(editRerunRoles, role.id))}
                        >
                          <Icon name={role.icon} size={11} />
                          <span>{$t(role.labelKey)}</span>
                        </button>
                      {/each}
                    </div>
                  </div>
                {/if}
              {:else if selectedCard.sourceType === 'note'}
                <div class="bb3d-field-row">
                  <label class="bb3d-field">
                    <span class="bb3d-label">{$t('blackboard3d.edit.categoryLabel')}</span>
                    <select class="cap-input bb3d-select" bind:value={editCategory}>
                      {#each NOTE_CATEGORIES as cat (cat)}
                        <option value={cat}>{kindDisplayLabel(cat, $t)}</option>
                      {/each}
                    </select>
                  </label>
                  <label class="bb3d-field">
                    <span class="bb3d-label">{$t('blackboard3d.edit.moduleLabel')}</span>
                    <select class="cap-input bb3d-select" bind:value={editModule}>
                      {#each RE_MODULES as mod (mod)}
                        <option value={mod}>{mod}</option>
                      {/each}
                    </select>
                  </label>
                </div>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.titleLabel')}</span>
                  <input type="text" class="cap-input" bind:value={editTitle} />
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.tagsLabel')}</span>
                  <input
                    type="text"
                    class="cap-input mono"
                    bind:value={editTags}
                    placeholder={$t('blackboard3d.edit.tagsPlaceholder')}
                  />
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.valueLabel')}</span>
                  <textarea class="cap-input bb3d-textarea mono" rows="7" bind:value={editValue}></textarea>
                </label>

                <label class="bb3d-checkbox-row">
                  <input type="checkbox" bind:checked={editPinned} />
                  <span>{$t('blackboard3d.edit.pinnedLabel')}</span>
                </label>
              {:else}
                <div class="bb3d-field-row">
                  <label class="bb3d-field">
                    <span class="bb3d-label">{$t('blackboard3d.edit.kindLabel')}</span>
                    <select class="cap-input bb3d-select" bind:value={editKind}>
                      {#each ARTIFACT_KINDS as ak (ak)}
                        <option value={ak}>{kindDisplayLabel(ak, $t)}</option>
                      {/each}
                    </select>
                  </label>
                  <label class="bb3d-field">
                    <span class="bb3d-label">{$t('blackboard3d.edit.moduleLabel')}</span>
                    <select class="cap-input bb3d-select" bind:value={editModule}>
                      {#each RE_MODULES as mod (mod)}
                        <option value={mod}>{mod}</option>
                      {/each}
                    </select>
                  </label>
                </div>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.titleLabel')}</span>
                  <input type="text" class="cap-input" bind:value={editTitle} />
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.valueLabel')}</span>
                  <textarea class="cap-input bb3d-textarea mono" rows="4" bind:value={editValue}></textarea>
                </label>

                <label class="bb3d-field">
                  <span class="bb3d-label">{$t('blackboard3d.edit.noteLabel')}</span>
                  <textarea class="cap-input bb3d-textarea" rows="3" bind:value={editEvidence}></textarea>
                </label>

                <label class="bb3d-checkbox-row">
                  <input type="checkbox" bind:checked={editPinned} />
                  <span>{$t('blackboard3d.edit.pinnedLabel')}</span>
                </label>
              {/if}

              {#if editLocalHint}
                <div class="bb3d-inline-alert danger">
                  <Icon name="alert-circle" size={13} />
                  <span>{editLocalHint}</span>
                </div>
              {/if}

              {#if editValidationFeedback}
                <div
                  class="bb3d-inline-alert"
                  class:success={editValidationFeedback.approved}
                  class:danger={!editValidationFeedback.approved}
                >
                  <Icon name={editValidationFeedback.approved ? 'check-circle' : 'alert-triangle'} size={13} />
                  <div class="bb3d-validation-body">
                    <div>
                      {editValidationFeedback.approved
                        ? $t('blackboard3d.edit.validationApproved', {
                            score: editValidationFeedback.score ?? 100,
                            summary: editValidationFeedback.summary || '',
                          })
                        : $t('blackboard3d.edit.validationRejected', {
                            score: editValidationFeedback.score ?? 0,
                            summary: editValidationFeedback.summary || '',
                          })}
                    </div>
                    {#if Array.isArray(editValidationFeedback.issues) && editValidationFeedback.issues.length > 0}
                      <ul class="bb3d-issue-list">
                        {#each editValidationFeedback.issues as issue, i (i)}
                          <li>{issue}</li>
                        {/each}
                      </ul>
                    {/if}
                  </div>
                </div>
              {/if}

              <div class="bb3d-edit-actions">
                <Button
                  variant="primary"
                  size="sm"
                  icon="check"
                  fullWidth
                  loading={editSubmitting}
                  on:click={handleSaveEdit}
                >
                  {#if selectedCard.sourceType === 'blackboard'}
                    {editSubmitting
                      ? $t('blackboard3d.edit.savingBlackboard')
                      : $t('blackboard3d.edit.saveBlackboard')}
                  {:else if selectedCard.sourceType === 'note'}
                    {editSubmitting ? $t('blackboard3d.edit.saving') : $t('blackboard3d.edit.saveNote')}
                  {:else}
                    {editSubmitting ? $t('blackboard3d.edit.saving') : $t('blackboard3d.edit.saveArtifact')}
                  {/if}
                </Button>

                {#if selectedCard.sourceType !== 'blackboard'}
                  <Button
                    variant="success"
                    size="sm"
                    icon="pin"
                    fullWidth
                    loading={promotingCard}
                    on:click={() => handlePromoteToBlackboard(selectedCard)}
                  >
                    {promotingCard
                      ? $t('blackboard3d.inspector.promoting')
                      : $t('blackboard3d.inspector.promoteToBlackboard')}
                  </Button>
                {/if}
              </div>
            </div>
          {/if}
        </div>

        <!-- One-Click Downstream Re-Run Footer -->
        <div class="bb3d-insp-footer">
          <div class="bb3d-footer-head">
            <Icon name="zap" size={12} />
            <span>{$t('blackboard3d.rerun.footerTitle')}</span>
          </div>
          <div class="bb3d-role-pills compact">
            {#each CANONICAL_SWARM_ROLES as role (role.id)}
              <button
                type="button"
                class="bb3d-role-pill"
                class:active={cardRerunRoles.includes(role.id)}
                style="--role-accent: var({role.accentVar});"
                on:click={() => (cardRerunRoles = toggleRoleInList(cardRerunRoles, role.id))}
              >
                <span>{$t(role.labelKey)}</span>
              </button>
            {/each}
          </div>
          <input
            type="text"
            class="cap-input bb3d-footer-input"
            bind:value={cardRerunInstruction}
            placeholder={$t('blackboard3d.rerun.instructionPlaceholder')}
          />
          <Button
            variant="primary"
            size="sm"
            icon="zap"
            fullWidth
            loading={cardRerunSubmitting}
            disabled={cardRerunRoles.length === 0}
            on:click={handleCardRerunClick}
          >
            {cardRerunSubmitting
              ? $t('blackboard3d.rerun.submitting')
              : $t('blackboard3d.rerun.submitCard')}
          </Button>
        </div>
      </aside>
    {/if}
  </div>
</div>

<style>
  .bb3d-root {
    position: relative;
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    min-height: 540px;
    background: radial-gradient(
      ellipse at 50% 20%,
      color-mix(in srgb, var(--accent) 8%, var(--bg-surface)) 0%,
      var(--bg-app) 76%
    );
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    overflow: hidden;
    color: var(--text-primary);
  }

  .bb3d-root.is-compact {
    min-height: 440px;
  }

  .bb3d-root.is-fullscreen {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    border-radius: 0;
    border: none;
    min-height: 100vh;
  }

  /* Toolbar */
  .bb3d-toolbar {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: 10px 12px;
    background: color-mix(in srgb, var(--bg-header) 90%, transparent);
    border-bottom: 1px solid var(--border-subtle);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    z-index: var(--z-sticky);
  }

  .bb3d-toolbar-row,
  .bb3d-filter-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .bb3d-title-cluster,
  .bb3d-actions-cluster,
  .bb3d-stage-pills,
  .bb3d-filter-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb3d-brand-dot {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
  }

  .bb3d-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.01em;
  }

  .bb3d-preset-group,
  .bb3d-zoom-group,
  .bb3d-source-group {
    display: inline-flex;
    align-items: center;
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
  }

  .bb3d-pill,
  .bb3d-src-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .bb3d-pill:hover,
  .bb3d-src-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bb3d-pill.active,
  .bb3d-src-btn.active {
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .bb3d-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .bb3d-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bb3d-zoom-val {
    min-width: 38px;
    text-align: center;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .bb3d-stage-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .bb3d-stage-chip:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .bb3d-stage-chip.active {
    border-color: var(--stage-color, var(--accent));
    background: color-mix(in srgb, var(--stage-color, var(--accent)) 16%, transparent);
    color: var(--text-primary);
    font-weight: 600;
  }

  .bb3d-stage-chip.impacted {
    border-color: var(--status-warning-border);
    box-shadow: 0 0 0 1px var(--status-warning-bg);
  }

  .bb3d-stage-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--stage-color, var(--accent));
  }

  .bb3d-chip-count {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .bb3d-search-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .bb3d-search-wrap :global(.bb3d-search-icon) {
    position: absolute;
    left: 8px;
    color: var(--text-faint);
    pointer-events: none;
  }

  .bb3d-search-input {
    height: 26px;
    width: 210px;
    padding-left: 26px;
    padding-right: 22px;
    font-size: var(--text-xs);
  }

  .bb3d-search-clear {
    position: absolute;
    right: 4px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
  }

  .bb3d-search-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  /* 3D Workspace + Inspector Split */
  .bb3d-workspace {
    position: relative;
    flex: 1;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .bb3d-stage {
    position: relative;
    flex: 1;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    cursor: grab;
    user-select: none;
    -webkit-user-select: none;
  }

  .bb3d-stage.is-dragging {
    cursor: grabbing;
  }

  .bb3d-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
  }

  .bb3d-grid-line {
    stroke: var(--border-subtle);
    stroke-width: 1;
  }

  .bb3d-grid-line.major {
    stroke: var(--border-default);
    stroke-width: 1.1;
  }

  .bb3d-stage-plane {
    fill: color-mix(in srgb, var(--rail-accent) 4%, transparent);
    stroke: color-mix(in srgb, var(--rail-accent) 14%, transparent);
    stroke-width: 1;
    transition: fill var(--transition-base), stroke var(--transition-base);
  }

  .bb3d-stage-plane.focused {
    fill: color-mix(in srgb, var(--rail-accent) 9%, transparent);
    stroke: color-mix(in srgb, var(--rail-accent) 32%, transparent);
  }

  .bb3d-stage-plane.impacted {
    fill: color-mix(in srgb, var(--status-warning) 7%, transparent);
    stroke: color-mix(in srgb, var(--status-warning) 34%, transparent);
  }

  .bb3d-stage-rail {
    stroke: color-mix(in srgb, var(--rail-accent) 34%, transparent);
    stroke-width: 1.4;
    stroke-dasharray: 4 5;
  }

  .bb3d-stage-rail.focused,
  .bb3d-stage-rail.impacted {
    stroke: var(--rail-accent);
    stroke-width: 1.8;
    stroke-dasharray: none;
  }

  .bb3d-edge-glow {
    fill: none;
    stroke: var(--accent);
    stroke-width: 4;
    opacity: 0.35;
  }

  .bb3d-edge-glow.impacted {
    stroke: var(--status-warning);
    opacity: 0.45;
  }

  .bb3d-edge-line {
    fill: none;
    stroke: var(--border-strong);
    stroke-width: 1.4;
    opacity: 0.58;
    transition: opacity var(--transition-fast), stroke var(--transition-fast);
  }

  .bb3d-edge-line.semantic {
    stroke: var(--accent-border);
    opacity: 0.72;
  }

  .bb3d-edge-line.highlighted {
    stroke: var(--accent);
    stroke-width: 2.1;
    opacity: 1;
  }

  .bb3d-edge-line.impacted {
    stroke: var(--status-warning);
    stroke-width: 2.2;
    stroke-dasharray: 7 5;
    opacity: 0.96;
    animation: bb3d-flow 1.1s linear infinite;
  }

  .bb3d-edge-line.dimmed {
    opacity: 0.16;
  }

  @keyframes bb3d-flow {
    from {
      stroke-dashoffset: 24;
    }
    to {
      stroke-dashoffset: 0;
    }
  }

  /* Projected Stage Plane Headers */
  .bb3d-headers-layer,
  .bb3d-cards-layer {
    position: absolute;
    inset: 0;
    pointer-events: none;
  }

  .bb3d-stage-header {
    position: absolute;
    pointer-events: auto;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: var(--radius-full);
    border: 1px solid color-mix(in srgb, var(--rail-accent) 42%, var(--border-default));
    background: color-mix(in srgb, var(--bg-surface) 88%, transparent);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    box-shadow: var(--shadow-sm);
    backdrop-filter: blur(8px);
    -webkit-backdrop-filter: blur(8px);
    z-index: 8;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .bb3d-stage-header:hover,
  .bb3d-stage-header.focused {
    border-color: var(--rail-accent);
    background: color-mix(in srgb, var(--rail-accent) 18%, var(--bg-surface));
  }

  .bb3d-stage-header.impacted {
    border-color: var(--status-warning);
  }

  .bb3d-stage-header-label {
    letter-spacing: 0.01em;
  }

  .bb3d-stage-header-count {
    font-size: var(--text-2xs);
    font-family: var(--font-mono);
    color: var(--text-muted);
  }

  .bb3d-stage-impact-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-warning);
    animation: cap-pulse 1.6s ease-in-out infinite;
  }

  /* 3D Glassmorphic Evidence Cards */
  .bb3d-card {
    position: absolute;
    pointer-events: auto;
    display: flex;
    width: 224px;
    min-height: 92px;
    padding: 0;
    text-align: left;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: color-mix(in srgb, var(--bg-surface) 90%, transparent);
    box-shadow: var(--shadow-md);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    overflow: hidden;
    cursor: pointer;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast), background var(--transition-fast);
  }

  .bb3d-card:hover,
  .bb3d-card.hovered {
    border-color: var(--card-accent, var(--accent));
    background: color-mix(in srgb, var(--bg-elevated) 95%, transparent);
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.55), 0 0 0 1px var(--card-accent, var(--accent));
  }

  .bb3d-card.selected {
    border-color: var(--accent);
    background: var(--bg-active);
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.6), 0 0 0 2px var(--accent-border);
  }

  .bb3d-card.revised {
    border-color: var(--accent-border);
  }

  .bb3d-card.impacted {
    border-color: var(--status-warning-border);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45), 0 0 0 1px var(--status-warning-border);
  }

  .bb3d-card.frida {
    border-color: color-mix(in srgb, var(--status-warning) 36%, var(--border-default));
  }

  .bb3d-card-rail {
    width: 4px;
    flex-shrink: 0;
    background: var(--card-accent, var(--accent));
  }

  .bb3d-card-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
  }

  .bb3d-card-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 4px;
  }

  .bb3d-card-status-badges {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .bb3d-card-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .bb3d-card-preview {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.35;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    word-break: break-word;
  }

  .bb3d-card-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    margin-top: auto;
    padding-top: 2px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .bb3d-card-kind {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .bb3d-card-time {
    flex-shrink: 0;
    color: var(--text-faint);
  }

  /* Empty State */
  .bb3d-empty-overlay {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    pointer-events: none;
    z-index: 30;
  }

  .bb3d-empty-card {
    pointer-events: auto;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: var(--space-2);
    max-width: 380px;
    padding: var(--space-6);
    border-radius: var(--radius-xl);
    background: color-mix(in srgb, var(--bg-surface) 92%, transparent);
    border: 1px solid var(--border-default);
    box-shadow: var(--shadow-lg);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
  }

  .bb3d-empty-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 44px;
    border-radius: var(--radius-lg);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
  }

  .bb3d-empty-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bb3d-empty-desc {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  /* Bottom HUD */
  .bb3d-hud {
    position: absolute;
    left: 12px;
    right: 12px;
    bottom: 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 5px 10px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--bg-header) 84%, transparent);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-muted);
    pointer-events: none;
    z-index: 25;
  }

  .bb3d-hud-hint {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .bb3d-hud-angles {
    flex-shrink: 0;
    color: var(--text-faint);
  }

  /* Floating Quick-Add & Global Re-Run Popovers */
  .bb3d-popover {
    position: absolute;
    top: 12px;
    right: 12px;
    width: 380px;
    max-width: calc(100% - 24px);
    max-height: calc(100% - 56px);
    display: flex;
    flex-direction: column;
    border-radius: var(--radius-lg);
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    z-index: var(--z-dropdown);
  }

  .bb3d-quickadd-panel {
    width: 410px;
  }

  .bb3d-rerun-panel {
    width: 390px;
  }

  .bb3d-popover-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 12px 14px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .bb3d-popover-title-wrap {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    color: var(--accent);
  }

  .bb3d-popover-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bb3d-popover-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
    margin-top: 2px;
  }

  .bb3d-form-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    overflow-y: auto;
  }

  .bb3d-popover-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    padding-top: 4px;
  }

  /* Right-Side Inspector Drawer */
  .bb3d-inspector {
    width: 372px;
    max-width: 48%;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border-left: 1px solid var(--border-default);
    z-index: 40;
  }

  .bb3d-insp-head {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 14px 0;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .bb3d-insp-head-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bb3d-insp-badges {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .bb3d-insp-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    word-break: break-word;
  }

  .bb3d-insp-tabs {
    display: flex;
    gap: 4px;
    margin-top: 2px;
  }

  .bb3d-tab-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 7px 12px;
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-sm);
    font-weight: 500;
    cursor: pointer;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .bb3d-tab-btn:hover {
    color: var(--text-primary);
  }

  .bb3d-tab-btn.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }

  .bb3d-insp-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .bb3d-insp-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb3d-meta-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .bb3d-meta-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .bb3d-meta-k {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .bb3d-meta-v {
    font-size: var(--text-xs);
    color: var(--text-primary);
    font-weight: 500;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .bb3d-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .bb3d-section-head {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .bb3d-code-block {
    padding: 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
    user-select: text;
    -webkit-user-select: text;
  }

  .bb3d-code-block.subtle {
    color: var(--text-secondary);
    max-height: 140px;
  }

  .bb3d-path-chip {
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    color: var(--accent);
    word-break: break-all;
  }

  .bb3d-promote-box {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px;
    border-radius: var(--radius-md);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
  }

  .bb3d-promote-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .bb3d-revisions-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bb3d-rev-item {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .bb3d-rev-top {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb3d-rev-time {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .bb3d-rev-reason {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .bb3d-rev-prev {
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    font-size: var(--text-2xs);
    color: var(--text-muted);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 90px;
    overflow-y: auto;
  }

  .bb3d-muted-note {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  /* Forms & Validation */
  .bb3d-edit-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bb3d-field-row {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .bb3d-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .bb3d-label {
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .bb3d-field-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .bb3d-select {
    width: 100%;
    cursor: pointer;
  }

  .bb3d-textarea {
    height: auto;
    min-height: 68px;
    padding: 8px 10px;
    resize: vertical;
    line-height: var(--leading-normal);
  }

  .bb3d-checkbox-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    cursor: pointer;
  }

  .bb3d-role-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .bb3d-role-pills.compact {
    gap: 4px;
  }

  .bb3d-role-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .bb3d-role-pill:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .bb3d-role-pill.active {
    border-color: var(--role-accent, var(--accent));
    background: color-mix(in srgb, var(--role-accent, var(--accent)) 16%, transparent);
    color: var(--text-primary);
    font-weight: 600;
  }

  .bb3d-inline-alert {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .bb3d-inline-alert.danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .bb3d-inline-alert.warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .bb3d-inline-alert.info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .bb3d-inline-alert.success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .bb3d-validation-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .bb3d-issue-list {
    margin-left: 14px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .bb3d-edit-actions {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 2px;
  }

  /* Inspector Pinned Re-Run Footer */
  .bb3d-insp-footer {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 14px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-default);
  }

  .bb3d-footer-head {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--accent);
  }

  .bb3d-footer-input {
    height: 28px;
    font-size: var(--text-xs);
  }
</style>
