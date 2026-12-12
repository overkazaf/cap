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
    getREModuleMeta,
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
    createCameraProjector,
    buildBlackboard3DGraph,
    buildStageGridGeometry,
    hitTestProjectedRects,
    computeBlackboardInputSignature,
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

  const CARD_W = 224
  const CARD_H = 96
  const MAX_CARD_SPRITES = 240
  const MAX_HEADER_SPRITES = 32

  const stageGridGeom = buildStageGridGeometry()
  const SOURCE_FILTERS = ['all', 'blackboard', 'artifact', 'note']

  let mounted = false
  let destroyed = false
  let stageEl = null
  let canvasEl = null
  let canvasCtx = null
  let canvasDpr = 1
  let zoomValEl = null
  let hudAnglesEl = null
  let lastZoomText = ''
  let lastHudText = ''
  let resizeObserver = null
  let themeObserver = null
  let viewport = { width: 960, height: 560 }

  // Offscreen sprite caches (zero per-frame text layout or DOM layer churn)
  const cardSpriteCache = new Map()
  const headerSpriteCache = new Map()
  let measureCanvas = null
  let measureCtx = null
  let themeVersion = 0
  let lastPaletteSig = ''

  // Zero-allocation projection scratch buffers & per-frame hit-test registries
  const tmpA = { sx: 0, sy: 0, scale: 1, depth: 0 }
  const tmpB = { sx: 0, sy: 0, scale: 1, depth: 0 }
  const tmpC = { sx: 0, sy: 0, scale: 1, depth: 0 }
  const tmpD = { sx: 0, sy: 0, scale: 1, depth: 0 }
  const projectedCardDrawList = []
  const hitCards = []
  const hitStageHeaders = []

  // Cached theme colors for opaque HiDPI Canvas 2D + offscreen sprite rendering
  let palette = {
    bgApp: '#0b0c10',
    bgSurface: '#13151c',
    bgElevated: '#191c25',
    bgActive: '#1e2536',
    borderSubtle: 'rgba(255, 255, 255, 0.06)',
    borderDefault: 'rgba(255, 255, 255, 0.10)',
    borderStrong: 'rgba(255, 255, 255, 0.18)',
    textPrimary: '#eceef4',
    textSecondary: '#a8b0c0',
    textMuted: '#767f92',
    textFaint: '#4d5566',
    fontSans: '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif',
    fontMono: '"JetBrains Mono", "SF Mono", ui-monospace, Menlo, monospace',
    accent: '#38bdf8',
    accentSoft: 'rgba(56, 189, 248, 0.14)',
    accentBorder: 'rgba(56, 189, 248, 0.36)',
    statusWarning: '#fbbf24',
    statusWarningBg: 'rgba(251, 191, 36, 0.13)',
    statusWarningBorder: 'rgba(251, 191, 36, 0.32)',
    statusSuccess: '#34d399',
    statusSuccessBg: 'rgba(52, 211, 153, 0.13)',
    statusSuccessBorder: 'rgba(52, 211, 153, 0.32)',
    statusInfo: '#60a5fa',
    statusInfoBg: 'rgba(96, 165, 250, 0.13)',
    statusInfoBorder: 'rgba(96, 165, 250, 0.32)',
    statusPurple: '#c084fc',
    statusPurpleBg: 'rgba(192, 132, 252, 0.13)',
    statusPurpleBorder: 'rgba(192, 132, 252, 0.32)',
    stageColors: {
      traffic: '#38bdf8',
      static: '#60a5fa',
      dynamic: '#fbbf24',
      emulate: '#c084fc',
      synthesis: '#34d399',
    },
    badgeStyles: {
      accent: { fg: '#38bdf8', bg: 'rgba(56, 189, 248, 0.14)', border: 'rgba(56, 189, 248, 0.36)' },
      success: { fg: '#34d399', bg: 'rgba(52, 211, 153, 0.13)', border: 'rgba(52, 211, 153, 0.32)' },
      info: { fg: '#60a5fa', bg: 'rgba(96, 165, 250, 0.13)', border: 'rgba(96, 165, 250, 0.32)' },
      warning: { fg: '#fbbf24', bg: 'rgba(251, 191, 36, 0.13)', border: 'rgba(251, 191, 36, 0.32)' },
      purple: { fg: '#c084fc', bg: 'rgba(192, 132, 252, 0.13)', border: 'rgba(192, 132, 252, 0.32)' },
    },
  }

  // Plain mutable 3D camera & hover state — completely decoupled from Svelte reactivity (0 re-renders on orbit/pan/zoom/hover)
  const cam = { ...CAMERA_PRESETS.isometric }
  let activePreset = 'isometric'
  let hoveredCardId = ''
  let hoveredStageId = ''
  let rafId = null
  let hoverRafId = null
  let pendingHoverPt = null
  let cameraAnim = null
  let needsFullRender = true
  let wheelActive = false
  let wheelSettleTimer = null

  // WKWebView-safe lazy pointer drag state (no pointer capture; >5px drag threshold)
  const pointerState = {
    active: false,
    moved: false,
    button: 0,
    mode: 'orbit',
    startX: 0,
    startY: 0,
    originRotX: 0,
    originRotY: 0,
    originPanX: 0,
    originPanY: 0,
  }

  // Filters, search & UI modes
  let stageFilter = 'all' // 'all' | 'traffic' | 'static' | 'dynamic' | 'emulate' | 'synthesis'
  let sourceFilter = 'all' // 'all' | 'blackboard' | 'artifact' | 'note'
  let searchQuery = ''
  let isFullscreen = false

  // Selection & drawers
  let selectedCardId = ''
  let inspectorTab = 'view' // 'view' | 'edit'
  let quickAddOpen = false
  let rerunPopoverOpen = false

  // Session revision tracking & local optimistic overlays
  let lastTrackedCaseId = ''
  let lastSpriteEnvKey = ''
  let revisedIds = []
  let localAddedBlackboard = []
  let localUpdatedBlackboard = {}
  let localUpdatedNotes = {}
  let localUpdatedArtifacts = {}

  // Zero-churn graph signature cache
  let lastGraphSig = ''
  let graph = buildBlackboard3DGraph()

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

  // Reset local overlays & flush offscreen sprites when switching cases
  $: if (resolvedCaseId !== lastTrackedCaseId) {
    lastTrackedCaseId = resolvedCaseId
    revisedIds = []
    localAddedBlackboard = []
    localUpdatedBlackboard = {}
    localUpdatedNotes = {}
    localUpdatedArtifacts = {}
    selectedCardId = ''
    hoveredCardId = ''
    hoveredStageId = ''
    quickAddOpen = false
    rerunPopoverOpen = false
    editValidationFeedback = null
    editLocalHint = ''
    clearSpriteCaches()
  }

  // Flush sprites cleanly when locale or privacy masking settings change
  $: {
    const envKey = `${$locale}|${JSON.stringify($privacyConfig || {})}`
    if (lastSpriteEnvKey && envKey !== lastSpriteEnvKey) {
      clearSpriteCaches()
    }
    lastSpriteEnvKey = envKey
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

  // Zero-churn prop fingerprinting: only rebuild 3D spatial graph when actual inputs changed
  $: {
    const sig = computeBlackboardInputSignature({
      blackboard: mergedBlackboard,
      artifacts: mergedArtifacts,
      notes: mergedNotes,
      revisedIds,
    })
    if (sig !== lastGraphSig) {
      lastGraphSig = sig
      graph = buildBlackboard3DGraph({
        blackboard: mergedBlackboard,
        artifacts: mergedArtifacts,
        notes: mergedNotes,
        revisedIds,
      })
    }
  }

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
  $: impactedStageSet = new Set(graph.impactedStageIds)

  // Stable-order stage header models for Canvas 2D pill sprite blits
  $: stageHeaderModels = (() => {
    const tr = $t
    void $locale
    return stageGridGeom.stageRails.map((rail) => {
      const stageMeta = getStageMeta(rail.stageId)
      return {
        rail,
        stageId: rail.stageId,
        stageMeta,
        labelText: tr(stageMeta.labelKey),
        count: graph.stageCounts[rail.stageId] || 0,
        isImpacted: impactedStageSet.has(rail.stageId),
        isFocusedStage: stageFilter === rail.stageId,
      }
    })
  })()

  // Visible causal edges between currently visible cards
  $: visibleEdges = graph.edges.filter(
    (edge) => visibleCardIdSet.has(edge.fromId) && visibleCardIdSet.has(edge.toId),
  )

  // Pre-compute display models & deterministic sprite keys ONCE when visibleCards / privacy / locale change
  $: displayCards = (() => {
    const priv = $privacyConfig
    const tr = $t
    void $locale
    return visibleCards.map((card) => {
      const stageMeta = getStageMeta(card.stageId)
      const sourceVariant = sourceBadgeVariant(card)
      const sourceLabel = sourceBadgeLabel(card, tr)
      let statusLabel = ''
      let statusVariant = ''
      let statusMono = false
      let statusDot = false
      if (card.revision > 0) {
        statusLabel = tr('blackboard3d.badges.revised', { rev: card.revision })
        statusVariant = 'accent'
        statusMono = true
      } else if (card.justRevised) {
        statusLabel = tr('blackboard3d.badges.revisedShort')
        statusVariant = 'accent'
      } else if (card.impacted) {
        statusLabel = tr('blackboard3d.badges.impacted')
        statusVariant = 'warning'
        statusDot = true
      } else if (card.verified) {
        statusLabel = tr('blackboard3d.badges.verified')
        statusVariant = 'success'
      }
      const displayTitle = maskPathsInText(String(card.title ?? ''), priv)
      const displayPreview = previewSnippet(card.value, 96, priv)
      const kindLabel = kindDisplayLabel(card.kind, tr)
      const displayTime = card.updatedAt ? formatTime(card.updatedAt) : ''
      const spriteBaseKey = [
        card.id,
        card.stageId,
        card.revision,
        card.impacted ? 1 : 0,
        card.justRevised ? 1 : 0,
        card.verified ? 1 : 0,
        card.isFridaEvidence ? 1 : 0,
        sourceVariant,
        sourceLabel,
        statusVariant,
        statusMono ? 1 : 0,
        statusLabel,
        statusDot ? 1 : 0,
        displayTitle,
        displayPreview,
        kindLabel,
        displayTime,
      ].join('\x1f')
      return {
        id: card.id,
        card,
        stageMeta,
        sourceVariant,
        sourceLabel,
        statusVariant,
        statusMono,
        statusLabel,
        statusDot,
        displayTitle,
        displayPreview,
        kindLabel,
        displayTime,
        spriteBaseKey,
      }
    })
  })()

  $: hasActiveFilters = Boolean(stageFilter !== 'all' || sourceFilter !== 'all' || normalizedQuery)
  $: impactedCount = graph.stats.impacted + graph.stats.revised

  // Coalesce a single imperative repaint whenever graph, filters, selection, headers, or viewport change
  $: {
    displayCards
    stageHeaderModels
    visibleEdges
    selectedCardId
    stageFilter
    impactedStageSet
    viewport
    if (mounted) scheduleFrame()
  }

  function appApi() {
    return window?.go?.wailsgui?.App
  }

  function maskText(raw) {
    return maskPathsInText(String(raw ?? ''), $privacyConfig)
  }

  function previewSnippet(text, maxLen = 108, priv = $privacyConfig) {
    const rawSlice = String(text ?? '').slice(0, maxLen * 4)
    const clean = maskPathsInText(rawSlice, priv).replace(/\s+/g, ' ').trim()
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

  function normalizeModuleId(moduleId, fallback = 'general') {
    const clean = String(moduleId || '').trim().toLowerCase()
    if (RE_MODULES.includes(clean)) return clean
    return fallback
  }

  function moduleDisplayLabel(moduleId, tr) {
    const clean = String(moduleId || '').trim().toLowerCase() || 'general'
    const key = `blackboard3d.modules.${clean}`
    const val = tr(key)
    return val === key ? clean : val
  }

  function readCssVar(cs, name, fallback) {
    const val = cs.getPropertyValue(name).trim()
    return val || fallback
  }

  function clearSpriteCaches() {
    for (const c of cardSpriteCache.values()) {
      c.width = 0
      c.height = 0
    }
    cardSpriteCache.clear()
    for (const item of headerSpriteCache.values()) {
      item.canvas.width = 0
      item.canvas.height = 0
    }
    headerSpriteCache.clear()
  }

  function resolvePalette() {
    if (typeof window === 'undefined' || !document?.documentElement) return
    const cs = getComputedStyle(document.documentElement)
    const bgApp = readCssVar(cs, '--bg-app', '#0b0c10')
    const bgSurface = readCssVar(cs, '--bg-surface', '#13151c')
    const bgElevated = readCssVar(cs, '--bg-elevated', '#191c25')
    const bgActive = readCssVar(cs, '--bg-active', '#1e2536')
    const borderSubtle = readCssVar(cs, '--border-subtle', 'rgba(255, 255, 255, 0.06)')
    const borderDefault = readCssVar(cs, '--border-default', 'rgba(255, 255, 255, 0.10)')
    const borderStrong = readCssVar(cs, '--border-strong', 'rgba(255, 255, 255, 0.18)')
    const textPrimary = readCssVar(cs, '--text-primary', '#eceef4')
    const textSecondary = readCssVar(cs, '--text-secondary', '#a8b0c0')
    const textMuted = readCssVar(cs, '--text-muted', '#767f92')
    const textFaint = readCssVar(cs, '--text-faint', '#4d5566')
    const fontSans = readCssVar(
      cs,
      '--font-sans',
      '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif',
    )
    const fontMono = readCssVar(
      cs,
      '--font-mono',
      '"JetBrains Mono", "SF Mono", ui-monospace, Menlo, monospace',
    )
    const accent = readCssVar(cs, '--accent', '#38bdf8')
    const accentSoft = readCssVar(cs, '--accent-soft', 'rgba(56, 189, 248, 0.14)')
    const accentBorder = readCssVar(cs, '--accent-border', 'rgba(56, 189, 248, 0.36)')
    const info = readCssVar(cs, '--status-info', '#60a5fa')
    const infoBg = readCssVar(cs, '--status-info-bg', 'rgba(96, 165, 250, 0.13)')
    const infoBorder = readCssVar(cs, '--status-info-border', 'rgba(96, 165, 250, 0.32)')
    const warning = readCssVar(cs, '--status-warning', '#fbbf24')
    const warningBg = readCssVar(cs, '--status-warning-bg', 'rgba(251, 191, 36, 0.13)')
    const warningBorder = readCssVar(cs, '--status-warning-border', 'rgba(251, 191, 36, 0.32)')
    const purple = readCssVar(cs, '--status-purple', '#c084fc')
    const purpleBg = readCssVar(cs, '--status-purple-bg', 'rgba(192, 132, 252, 0.13)')
    const purpleBorder = readCssVar(cs, '--status-purple-border', 'rgba(192, 132, 252, 0.32)')
    const success = readCssVar(cs, '--status-success', '#34d399')
    const successBg = readCssVar(cs, '--status-success-bg', 'rgba(52, 211, 153, 0.13)')
    const successBorder = readCssVar(cs, '--status-success-border', 'rgba(52, 211, 153, 0.32)')

    const nextSig = [
      bgApp, bgSurface, bgElevated, bgActive,
      borderSubtle, borderDefault, borderStrong,
      textPrimary, textSecondary, textMuted, textFaint,
      accent, accentSoft, accentBorder,
      info, infoBg, infoBorder,
      warning, warningBg, warningBorder,
      purple, purpleBg, purpleBorder,
      success, successBg, successBorder,
    ].join('|')

    if (nextSig === lastPaletteSig) return
    lastPaletteSig = nextSig
    themeVersion++
    clearSpriteCaches()

    palette = {
      bgApp,
      bgSurface,
      bgElevated,
      bgActive,
      borderSubtle,
      borderDefault,
      borderStrong,
      textPrimary,
      textSecondary,
      textMuted,
      textFaint,
      fontSans,
      fontMono,
      accent,
      accentSoft,
      accentBorder,
      statusWarning: warning,
      statusWarningBg: warningBg,
      statusWarningBorder: warningBorder,
      statusSuccess: success,
      statusSuccessBg: successBg,
      statusSuccessBorder: successBorder,
      statusInfo: info,
      statusInfoBg: infoBg,
      statusInfoBorder: infoBorder,
      statusPurple: purple,
      statusPurpleBg: purpleBg,
      statusPurpleBorder: purpleBorder,
      stageColors: {
        traffic: accent,
        static: info,
        dynamic: warning,
        emulate: purple,
        synthesis: success,
      },
      badgeStyles: {
        accent: { fg: accent, bg: accentSoft, border: accentBorder },
        success: { fg: success, bg: successBg, border: successBorder },
        info: { fg: info, bg: infoBg, border: infoBorder },
        warning: { fg: warning, bg: warningBg, border: warningBorder },
        purple: { fg: purple, bg: purpleBg, border: purpleBorder },
      },
    }
  }

  function acquireOpaqueCanvasContext(canvas) {
    if (!canvas) return null
    return canvas.getContext('2d', { alpha: false }) || canvas.getContext('2d')
  }

  function syncCanvasSize() {
    if (!canvasEl) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    if (dpr !== canvasDpr) {
      canvasDpr = dpr
      clearSpriteCaches()
    }
    const targetW = Math.max(1, Math.round(viewport.width * dpr))
    const targetH = Math.max(1, Math.round(viewport.height * dpr))
    if (canvasEl.width !== targetW || canvasEl.height !== targetH) {
      canvasEl.width = targetW
      canvasEl.height = targetH
    }
    if (!canvasCtx) {
      canvasCtx = acquireOpaqueCanvasContext(canvasEl)
    }
  }

  function traceRoundedRect(ctx, x, y, w, h, r) {
    const rad = Math.max(0, Math.min(r, w * 0.5, h * 0.5))
    ctx.beginPath()
    ctx.moveTo(x + rad, y)
    ctx.arcTo(x + w, y, x + w, y + h, rad)
    ctx.arcTo(x + w, y + h, x, y + h, rad)
    ctx.arcTo(x, y + h, x, y, rad)
    ctx.arcTo(x, y, x + w, y, rad)
    ctx.closePath()
  }

  function truncateCanvasText(ctx, text, maxW) {
    const str = String(text ?? '')
    if (!str || maxW <= 0) return ''
    if (ctx.measureText(str).width <= maxW) return str
    const ellipsis = '…'
    const ellW = ctx.measureText(ellipsis).width
    if (ellW >= maxW) return ''
    const limit = maxW - ellW
    let lo = 0
    let hi = str.length
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (ctx.measureText(str.slice(0, mid)).width <= limit) {
        lo = mid
      } else {
        hi = mid - 1
      }
    }
    return `${str.slice(0, lo).trimEnd()}${ellipsis}`
  }

  function wrapCanvasTwoLines(ctx, text, maxW) {
    const str = String(text ?? '').trim()
    if (!str || maxW <= 0) return []
    if (ctx.measureText(str).width <= maxW) return [str]

    let lo = 1
    let hi = str.length
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (ctx.measureText(str.slice(0, mid)).width <= maxW) {
        lo = mid
      } else {
        hi = mid - 1
      }
    }

    let splitAt = lo
    if (splitAt < str.length) {
      const nextCh = str.charCodeAt(splitAt)
      const prevCh = str.charCodeAt(splitAt - 1)
      const isAsciiWord = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
      if (isAsciiWord(prevCh) && isAsciiWord(nextCh)) {
        const lastSpace = str.lastIndexOf(' ', splitAt)
        if (lastSpace > Math.floor(splitAt * 0.55)) {
          splitAt = lastSpace
        }
      }
    }

    const line1 = str.slice(0, splitAt).trimEnd()
    const rest = str.slice(splitAt).trimStart()
    if (!rest) return [line1]
    return [line1, truncateCanvasText(ctx, rest, maxW)]
  }

  function getSpriteDpr() {
    return Math.min(Math.max(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 1.5), 2)
  }

  function measurePillBadge(ctx, text, { mono = false, dot = false, maxW = 120 } = {}) {
    const padX = 5.5
    const dotSpace = dot ? 9 : 0
    ctx.font = `600 10px ${mono ? palette.fontMono : palette.fontSans}`
    const availTextW = Math.max(12, maxW - padX * 2 - dotSpace)
    const label = truncateCanvasText(ctx, text, availTextW)
    const textW = ctx.measureText(label).width
    const pillW = Math.min(maxW, Math.ceil(padX * 2 + dotSpace + textW))
    return { label, pillW }
  }

  function drawPillBadge(ctx, x, y, label, style, { mono = false, dot = false, pillW = 48 } = {}) {
    const padX = 5.5
    const dotSpace = dot ? 9 : 0
    const h = 16
    ctx.font = `600 10px ${mono ? palette.fontMono : palette.fontSans}`

    traceRoundedRect(ctx, x + 0.5, y + 0.5, pillW - 1, h - 1, 3.5)
    ctx.fillStyle = style.bg
    ctx.fill()
    ctx.strokeStyle = style.border
    ctx.lineWidth = 1
    ctx.stroke()

    let tx = x + padX
    if (dot) {
      ctx.beginPath()
      ctx.arc(tx + 2.5, y + h * 0.5, 2.3, 0, Math.PI * 2)
      ctx.fillStyle = style.fg
      ctx.fill()
      tx += dotSpace
    }

    ctx.fillStyle = style.fg
    ctx.textBaseline = 'middle'
    ctx.textAlign = 'left'
    ctx.fillText(label, tx, y + h * 0.5 + 0.4)
    return pillW
  }

  function rasterizeCardSprite(dc, spriteDpr) {
    const off = document.createElement('canvas')
    off.width = Math.round(CARD_W * spriteDpr)
    off.height = Math.round(CARD_H * spriteDpr)
    const ctx = off.getContext('2d')
    if (!ctx) return off

    ctx.scale(spriteDpr, spriteDpr)

    const card = dc.card
    const stageColor = palette.stageColors[card.stageId] || palette.accent

    // Rounded obsidian card body + crisp 4px left stage accent rail
    ctx.save()
    traceRoundedRect(ctx, 0.5, 0.5, CARD_W - 1, CARD_H - 1, 8)
    ctx.clip()
    ctx.fillStyle = palette.bgSurface
    ctx.fillRect(0, 0, CARD_W, CARD_H)
    ctx.fillStyle = stageColor
    ctx.fillRect(0, 0, 4.5, CARD_H)
    ctx.restore()

    // Crisp 1px card border tinted by card semantic state
    traceRoundedRect(ctx, 0.5, 0.5, CARD_W - 1, CARD_H - 1, 8)
    ctx.lineWidth = 1
    if (card.impacted) {
      ctx.strokeStyle = palette.statusWarningBorder
    } else if (card.isRevised || card.justRevised) {
      ctx.strokeStyle = palette.accentBorder
    } else if (card.isFridaEvidence) {
      ctx.strokeStyle = palette.statusWarningBorder
    } else {
      ctx.strokeStyle = palette.borderDefault
    }
    ctx.stroke()

    // Top metadata row: source pill (left) + optional status pill (right-aligned)
    const contentX = 12
    const contentRight = CARD_W - 10
    const contentW = contentRight - contentX
    const srcStyle = palette.badgeStyles[dc.sourceVariant] || palette.badgeStyles.accent

    let statusPillW = 0
    if (dc.statusLabel) {
      const stStyle = palette.badgeStyles[dc.statusVariant] || palette.badgeStyles.accent
      const stMeasured = measurePillBadge(ctx, dc.statusLabel, {
        mono: dc.statusMono,
        dot: dc.statusDot,
        maxW: 96,
      })
      statusPillW = stMeasured.pillW
      drawPillBadge(ctx, contentRight - statusPillW, 7, stMeasured.label, stStyle, {
        mono: dc.statusMono,
        dot: dc.statusDot,
        pillW: statusPillW,
      })
    }

    const maxSrcW = statusPillW > 0 ? Math.max(48, contentW - statusPillW - 6) : contentW
    const srcMeasured = measurePillBadge(ctx, dc.sourceLabel, { maxW: maxSrcW })
    drawPillBadge(ctx, contentX, 7, srcMeasured.label, srcStyle, { pillW: srcMeasured.pillW })

    // Bold 1-line title
    ctx.font = `600 12px ${palette.fontSans}`
    ctx.fillStyle = palette.textPrimary
    ctx.textAlign = 'left'
    ctx.textBaseline = 'top'
    const titleStr = truncateCanvasText(ctx, dc.displayTitle, contentW)
    ctx.fillText(titleStr, contentX, 29)

    // 2-line wrapped preview text
    ctx.font = `400 11px ${palette.fontSans}`
    ctx.fillStyle = palette.textSecondary
    const previewLines = wrapCanvasTwoLines(ctx, dc.displayPreview, contentW)
    if (previewLines.length > 0) {
      ctx.fillText(previewLines[0], contentX, 46)
    }
    if (previewLines.length > 1) {
      ctx.fillText(previewLines[1], contentX, 60.5)
    }

    // Bottom monospace footer: kind (left) + timestamp (right)
    ctx.font = `400 10px ${palette.fontMono}`
    ctx.textBaseline = 'top'
    let timeW = 0
    if (dc.displayTime) {
      ctx.fillStyle = palette.textFaint
      ctx.textAlign = 'right'
      timeW = Math.ceil(ctx.measureText(dc.displayTime).width)
      ctx.fillText(dc.displayTime, contentRight, 79.5)
    }
    ctx.fillStyle = palette.textMuted
    ctx.textAlign = 'left'
    const kindMaxW = timeW > 0 ? Math.max(36, contentW - timeW - 8) : contentW
    const kindStr = truncateCanvasText(ctx, dc.kindLabel, kindMaxW)
    ctx.fillText(kindStr, contentX, 79.5)

    return off
  }

  function getCardSprite(dc) {
    const spriteDpr = getSpriteDpr()
    const key = `${dc.spriteBaseKey}\x1f${themeVersion}\x1f${spriteDpr}`
    const cached = cardSpriteCache.get(key)
    if (cached) {
      // Refresh LRU recency
      cardSpriteCache.delete(key)
      cardSpriteCache.set(key, cached)
      return cached
    }
    if (cardSpriteCache.size >= MAX_CARD_SPRITES) {
      const oldestKey = cardSpriteCache.keys().next().value
      if (oldestKey !== undefined) {
        const evicted = cardSpriteCache.get(oldestKey)
        if (evicted) {
          evicted.width = 0
          evicted.height = 0
        }
        cardSpriteCache.delete(oldestKey)
      }
    }
    const sprite = rasterizeCardSprite(dc, spriteDpr)
    cardSpriteCache.set(key, sprite)
    return sprite
  }

  function getMeasureCtx() {
    if (!measureCtx && typeof document !== 'undefined') {
      measureCanvas = document.createElement('canvas')
      measureCanvas.width = 1
      measureCanvas.height = 1
      measureCtx = measureCanvas.getContext('2d')
    }
    return measureCtx
  }

  function rasterizeHeaderSprite(model, spriteDpr) {
    const mctx = getMeasureCtx()
    const stageColor = palette.stageColors[model.stageId] || palette.accent
    const countStr = String(model.count)

    let labelW = 64
    let countW = 14
    if (mctx) {
      mctx.font = `600 11px ${palette.fontSans}`
      labelW = Math.ceil(mctx.measureText(model.labelText).width)
      mctx.font = `500 10px ${palette.fontMono}`
      countW = Math.ceil(mctx.measureText(countStr).width)
    }

    const impactDotSpace = model.isImpacted ? 11 : 0
    const logicalH = 26
    const logicalW = Math.max(88, Math.min(248, 22 + labelW + 7 + countW + impactDotSpace + 11))

    const off = document.createElement('canvas')
    off.width = Math.round(logicalW * spriteDpr)
    off.height = Math.round(logicalH * spriteDpr)
    const ctx = off.getContext('2d')
    if (!ctx) return { canvas: off, w: logicalW, h: logicalH }

    ctx.scale(spriteDpr, spriteDpr)

    const r = logicalH * 0.5
    ctx.save()
    traceRoundedRect(ctx, 0.5, 0.5, logicalW - 1, logicalH - 1, r)
    ctx.clip()
    ctx.fillStyle = model.isFocusedStage ? palette.bgActive : palette.bgSurface
    ctx.fillRect(0, 0, logicalW, logicalH)
    if (model.isFocusedStage) {
      ctx.globalAlpha = 0.16
      ctx.fillStyle = stageColor
      ctx.fillRect(0, 0, logicalW, logicalH)
      ctx.globalAlpha = 1
    }
    ctx.restore()

    // Pill border
    traceRoundedRect(ctx, 0.5, 0.5, logicalW - 1, logicalH - 1, r)
    ctx.lineWidth = 1
    if (model.isImpacted) {
      ctx.strokeStyle = palette.statusWarning
    } else if (model.isFocusedStage) {
      ctx.strokeStyle = stageColor
    } else {
      ctx.strokeStyle = palette.borderStrong
    }
    ctx.stroke()

    if (!model.isImpacted && !model.isFocusedStage) {
      ctx.save()
      ctx.globalAlpha = 0.4
      ctx.strokeStyle = stageColor
      ctx.stroke()
      ctx.restore()
    }

    // Left stage indicator dot
    ctx.beginPath()
    ctx.arc(12, logicalH * 0.5, 3.2, 0, Math.PI * 2)
    ctx.fillStyle = stageColor
    ctx.fill()

    // Stage label
    ctx.font = `600 11px ${palette.fontSans}`
    ctx.fillStyle = palette.textPrimary
    ctx.textAlign = 'left'
    ctx.textBaseline = 'middle'
    const maxLabelW = logicalW - 22 - 7 - countW - impactDotSpace - 11
    const labelStr = truncateCanvasText(ctx, model.labelText, Math.max(24, maxLabelW))
    ctx.fillText(labelStr, 20, logicalH * 0.5 + 0.4)

    // Card count
    const drawnLabelW = ctx.measureText(labelStr).width
    ctx.font = `500 10px ${palette.fontMono}`
    ctx.fillStyle = palette.textMuted
    ctx.fillText(countStr, 20 + drawnLabelW + 7, logicalH * 0.5 + 0.5)

    // Impacted warning dot (static — 0 idle animation wakeups)
    if (model.isImpacted) {
      ctx.beginPath()
      ctx.arc(logicalW - 11, logicalH * 0.5, 3, 0, Math.PI * 2)
      ctx.fillStyle = palette.statusWarning
      ctx.fill()
    }

    return { canvas: off, w: logicalW, h: logicalH }
  }

  function getHeaderSprite(model) {
    const spriteDpr = getSpriteDpr()
    const key = [
      model.stageId,
      model.labelText,
      model.count,
      model.isFocusedStage ? 1 : 0,
      model.isImpacted ? 1 : 0,
      themeVersion,
      spriteDpr,
    ].join('\x1f')
    const cached = headerSpriteCache.get(key)
    if (cached) return cached
    if (headerSpriteCache.size >= MAX_HEADER_SPRITES) {
      const oldestKey = headerSpriteCache.keys().next().value
      if (oldestKey !== undefined) {
        const evicted = headerSpriteCache.get(oldestKey)
        if (evicted) {
          evicted.canvas.width = 0
          evicted.canvas.height = 0
        }
        headerSpriteCache.delete(oldestKey)
      }
    }
    const item = rasterizeHeaderSprite(model, spriteDpr)
    headerSpriteCache.set(key, item)
    return item
  }

  function renderFrame() {
    if (destroyed || !canvasEl) return
    syncCanvasSize()
    const ctx = canvasCtx
    if (!ctx) return

    const w = viewport.width
    const h = viewport.height
    const isInteracting = Boolean((pointerState.active && pointerState.moved) || cameraAnim !== null || wheelActive)
    const proj = createCameraProjector(cam, viewport)
    const activeFocusId = hoveredCardId || selectedCardId

    ctx.setTransform(canvasDpr, 0, 0, canvasDpr, 0, 0)
    ctx.imageSmoothingEnabled = true
    ctx.imageSmoothingQuality = isInteracting ? 'low' : 'high'

    // 1. Solid opaque obsidian background fill (zero alpha compositing with layers beneath)
    ctx.globalAlpha = 1
    ctx.setLineDash([])
    ctx.lineDashOffset = 0
    ctx.fillStyle = palette.bgApp
    ctx.fillRect(0, 0, w, h)

    // 2. 3D Perspective Floor Grid (batched into 2 draw calls)
    ctx.beginPath()
    const gridLines = stageGridGeom.gridLines
    for (let i = 0; i < gridLines.length; i++) {
      const line = gridLines[i]
      if (line.major) continue
      proj(line.a, tmpA)
      proj(line.b, tmpB)
      ctx.moveTo(tmpA.sx, tmpA.sy)
      ctx.lineTo(tmpB.sx, tmpB.sy)
    }
    ctx.strokeStyle = palette.borderSubtle
    ctx.lineWidth = 1
    ctx.stroke()

    ctx.beginPath()
    for (let i = 0; i < gridLines.length; i++) {
      const line = gridLines[i]
      if (!line.major) continue
      proj(line.a, tmpA)
      proj(line.b, tmpB)
      ctx.moveTo(tmpA.sx, tmpA.sy)
      ctx.lineTo(tmpB.sx, tmpB.sy)
    }
    ctx.strokeStyle = palette.borderDefault
    ctx.lineWidth = 1.1
    ctx.stroke()

    // 3. 5 Translucent Stage Planes, Vertical Stage Rails & Base Dots
    const rails = stageGridGeom.stageRails
    for (let i = 0; i < rails.length; i++) {
      const rail = rails[i]
      const stageColor = palette.stageColors[rail.stageId] || palette.accent
      const isImpacted = impactedStageSet.has(rail.stageId)
      const isFocused = stageFilter === rail.stageId

      const corners = rail.planeCorners
      proj(corners[0], tmpA)
      proj(corners[1], tmpB)
      proj(corners[2], tmpC)
      proj(corners[3], tmpD)

      ctx.beginPath()
      ctx.moveTo(tmpA.sx, tmpA.sy)
      ctx.lineTo(tmpB.sx, tmpB.sy)
      ctx.lineTo(tmpC.sx, tmpC.sy)
      ctx.lineTo(tmpD.sx, tmpD.sy)
      ctx.closePath()

      ctx.fillStyle = isImpacted ? palette.statusWarning : stageColor
      ctx.globalAlpha = isFocused ? 0.09 : isImpacted ? 0.07 : 0.04
      ctx.fill()

      ctx.setLineDash([])
      ctx.strokeStyle = isImpacted ? palette.statusWarning : stageColor
      ctx.lineWidth = 1
      ctx.globalAlpha = isImpacted ? 0.34 : isFocused ? 0.32 : 0.14
      ctx.stroke()

      // Vertical stage rail
      proj(rail.top, tmpA)
      proj(rail.bottom, tmpB)
      ctx.beginPath()
      ctx.moveTo(tmpA.sx, tmpA.sy)
      ctx.lineTo(tmpB.sx, tmpB.sy)
      ctx.strokeStyle = stageColor
      if (isFocused || isImpacted) {
        ctx.setLineDash([])
        ctx.lineWidth = 1.8
        ctx.globalAlpha = 1
      } else {
        ctx.setLineDash([4, 5])
        ctx.lineWidth = 1.4
        ctx.globalAlpha = 0.34
      }
      ctx.stroke()

      // Base dot
      ctx.setLineDash([])
      ctx.beginPath()
      ctx.arc(tmpB.sx, tmpB.sy, 3.2, 0, Math.PI * 2)
      ctx.fillStyle = stageColor
      ctx.globalAlpha = isImpacted || isFocused ? 0.9 : 0.45
      ctx.fill()
    }

    // 4. Causal & Semantic Bezier Cables + Arrowheads (NO shadowBlur, NO animated dash loop)
    for (let i = 0; i < visibleEdges.length; i++) {
      const edge = visibleEdges[i]
      proj(edge.from, tmpA)
      proj(edge.to, tmpB)

      if (
        (tmpA.sx < -200 && tmpB.sx < -200) ||
        (tmpA.sx > w + 200 && tmpB.sx > w + 200) ||
        (tmpA.sy < -200 && tmpB.sy < -200) ||
        (tmpA.sy > h + 200 && tmpB.sy > h + 200)
      ) {
        continue
      }

      const dx = Math.max(36, Math.abs(tmpB.sx - tmpA.sx) * 0.45)
      const cp1x = tmpA.sx + dx
      const cp1y = tmpA.sy
      const cp2x = tmpB.sx - dx
      const cp2y = tmpB.sy

      const highlighted = Boolean(activeFocusId && (edge.fromId === activeFocusId || edge.toId === activeFocusId))
      const dimmed = Boolean(activeFocusId && !highlighted && !edge.impacted)

      // Outer halo stroke on impacted / highlighted cables (zero software blur)
      if (edge.impacted || highlighted) {
        ctx.setLineDash([])
        ctx.lineCap = 'round'
        ctx.beginPath()
        ctx.moveTo(tmpA.sx, tmpA.sy)
        ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, tmpB.sx, tmpB.sy)
        ctx.strokeStyle = edge.impacted ? palette.statusWarning : palette.accent
        ctx.lineWidth = 5.5
        ctx.globalAlpha = edge.impacted ? 0.24 : 0.18
        ctx.stroke()
      }

      // Main bezier cable
      ctx.beginPath()
      ctx.moveTo(tmpA.sx, tmpA.sy)
      ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, tmpB.sx, tmpB.sy)
      if (edge.impacted) {
        ctx.strokeStyle = palette.statusWarning
        ctx.lineWidth = 2.2
        ctx.globalAlpha = 0.96
        ctx.setLineDash([7, 5])
      } else if (highlighted) {
        ctx.strokeStyle = palette.accent
        ctx.lineWidth = 2.1
        ctx.globalAlpha = 1
        ctx.setLineDash([])
      } else if (edge.kind === 'semantic') {
        ctx.strokeStyle = palette.accentBorder
        ctx.lineWidth = 1.4
        ctx.globalAlpha = dimmed ? 0.16 : 0.72
        ctx.setLineDash([])
      } else {
        ctx.strokeStyle = palette.borderStrong
        ctx.lineWidth = 1.4
        ctx.globalAlpha = dimmed ? 0.16 : 0.58
        ctx.setLineDash([])
      }
      ctx.stroke()

      // Arrowhead (bezier end tangent is strictly horizontal right)
      const ah = edge.impacted ? 6.4 : highlighted ? 5.8 : 5.0
      ctx.setLineDash([])
      ctx.beginPath()
      ctx.moveTo(tmpB.sx, tmpB.sy)
      ctx.lineTo(tmpB.sx - ah * 1.45, tmpB.sy - ah * 0.56)
      ctx.lineTo(tmpB.sx - ah * 1.45, tmpB.sy + ah * 0.56)
      ctx.closePath()
      ctx.fillStyle = edge.impacted
        ? palette.statusWarning
        : highlighted
          ? palette.accent
          : palette.borderStrong
      ctx.globalAlpha = dimmed ? 0.16 : edge.impacted || highlighted ? 0.98 : 0.72
      ctx.fill()
    }

    ctx.setLineDash([])
    ctx.globalAlpha = 1

    // 5. 5 Projected Stage Header Pills (single-blit offscreen sprites, frustum-culled)
    hitStageHeaders.length = 0
    for (let i = 0; i < stageHeaderModels.length; i++) {
      const model = stageHeaderModels[i]
      proj(model.rail.headerAnchor, tmpA)
      const hScale = clampNumber(tmpA.scale, 0.72, 1.16, 1)
      const sprite = getHeaderSprite(model)
      const drawW = sprite.w * hScale
      const drawH = sprite.h * hScale
      const dx = tmpA.sx - drawW * 0.5
      const dy = tmpA.sy - drawH * 0.5

      if (dx + drawW < -24 || dx > w + 24 || dy + drawH < -24 || dy > h + 24) {
        continue
      }

      ctx.globalAlpha = 1
      ctx.drawImage(sprite.canvas, dx, dy, drawW, drawH)

      if (hoveredStageId === model.stageId) {
        const stageColor = palette.stageColors[model.stageId] || palette.accent
        traceRoundedRect(ctx, dx, dy, drawW, drawH, drawH * 0.5)
        ctx.strokeStyle = stageColor
        ctx.lineWidth = 1.6
        ctx.globalAlpha = 0.95
        ctx.stroke()
      }

      hitStageHeaders.push({
        id: model.stageId,
        stageId: model.stageId,
        x: dx,
        y: dy,
        w: drawW,
        h: drawH,
        depth: tmpA.depth,
      })
    }

    // 6. Visible Evidence Cards Sorted Back-to-Front by Projected Depth (hover & selection LAST on top)
    let connectedSet = null
    if (activeFocusId) {
      connectedSet = new Set([activeFocusId])
      for (let i = 0; i < visibleEdges.length; i++) {
        const e = visibleEdges[i]
        if (e.fromId === activeFocusId) connectedSet.add(e.toId)
        else if (e.toId === activeFocusId) connectedSet.add(e.fromId)
      }
    }

    projectedCardDrawList.length = 0
    for (let i = 0; i < displayCards.length; i++) {
      const dc = displayCards[i]
      proj(dc.card, tmpA)
      const cardScale = clampNumber(tmpA.scale, 0.5, 1.42, 1)
      const drawW = CARD_W * cardScale
      const drawH = CARD_H * cardScale
      const dx = tmpA.sx - drawW * 0.5
      const dy = tmpA.sy - drawH * 0.5

      // Frustum cull BEFORE sprite lookup/rasterization
      if (dx + drawW < -24 || dx > w + 24 || dy + drawH < -24 || dy > h + 24) {
        continue
      }

      projectedCardDrawList.push({
        dc,
        x: dx,
        y: dy,
        w: drawW,
        h: drawH,
        scale: cardScale,
        depth: tmpA.depth,
        priority: dc.id === selectedCardId ? 2 : dc.id === hoveredCardId ? 1 : 0,
      })
    }

    projectedCardDrawList.sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority
      return a.depth - b.depth
    })

    hitCards.length = 0
    for (let i = 0; i < projectedCardDrawList.length; i++) {
      const item = projectedCardDrawList[i]
      const dc = item.dc
      const card = dc.card
      const sprite = getCardSprite(dc)

      const depthNorm = clampNumber((item.depth + 360) / 720, 0, 1, 0.5)
      const depthOpacity = clampNumber(0.76 + depthNorm * 0.24, 0.72, 1, 1)
      const isSelected = dc.id === selectedCardId
      const isHovered = dc.id === hoveredCardId
      const isConnected = connectedSet ? connectedSet.has(dc.id) : false
      const isDimmed = Boolean(activeFocusId && !isConnected && !card.impacted && !card.justRevised)
      const finalOpacity = isSelected || isHovered ? 1 : isDimmed ? depthOpacity * 0.48 : depthOpacity

      ctx.globalAlpha = finalOpacity
      ctx.drawImage(sprite, item.x, item.y, item.w, item.h)

      // Crisp selection / hover highlight ring drawn directly on main canvas (zero sprite invalidation)
      if (isSelected) {
        const rad = 8 * item.scale + 1
        traceRoundedRect(ctx, item.x - 1, item.y - 1, item.w + 2, item.h + 2, rad)
        ctx.strokeStyle = palette.accentBorder
        ctx.lineWidth = 4
        ctx.globalAlpha = 0.5
        ctx.stroke()

        traceRoundedRect(ctx, item.x - 0.5, item.y - 0.5, item.w + 1, item.h + 1, rad)
        ctx.strokeStyle = palette.accent
        ctx.lineWidth = 2
        ctx.globalAlpha = 1
        ctx.stroke()
      } else if (isHovered) {
        const stageColor = palette.stageColors[card.stageId] || palette.accent
        const rad = 8 * item.scale + 1
        traceRoundedRect(ctx, item.x - 0.5, item.y - 0.5, item.w + 1, item.h + 1, rad)
        ctx.strokeStyle = stageColor
        ctx.lineWidth = 1.75
        ctx.globalAlpha = 0.95
        ctx.stroke()
      }

      hitCards.push({
        id: dc.id,
        card,
        x: item.x,
        y: item.y,
        w: item.w,
        h: item.h,
        depth: item.depth,
      })
    }

    ctx.globalAlpha = 1

    // 7. Imperative HUD & zoom readouts (zero Svelte re-renders)
    const zoomPct = Math.round(cam.zoom * 100)
    const zoomStr = `${zoomPct}%`
    if (zoomValEl && zoomStr !== lastZoomText) {
      zoomValEl.textContent = zoomStr
      lastZoomText = zoomStr
    }
    const hudStr = `pitch ${Math.round(cam.rotX)}° · yaw ${Math.round(cam.rotY)}° · ${zoomPct}%`
    if (hudAnglesEl && hudStr !== lastHudText) {
      hudAnglesEl.textContent = hudStr
      lastHudText = hudStr
    }
  }

  function scheduleFrame() {
    needsFullRender = true
    if (destroyed || rafId !== null) return
    if (typeof document !== 'undefined' && document.hidden) return
    rafId = requestAnimationFrame(onFrame)
  }

  function onFrame(now) {
    rafId = null
    if (destroyed) return
    if (typeof document !== 'undefined' && document.hidden) return

    let keepGoing = false
    if (cameraAnim) {
      const p = Math.min(1, (now - cameraAnim.t0) / cameraAnim.duration)
      const ease = 1 - Math.pow(1 - p, 3)
      const { start, dest } = cameraAnim
      cam.rotX = start.rotX + (dest.rotX - start.rotX) * ease
      cam.rotY = start.rotY + (dest.rotY - start.rotY) * ease
      cam.panX = start.panX + (dest.panX - start.panX) * ease
      cam.panY = start.panY + (dest.panY - start.panY) * ease
      cam.zoom = start.zoom + (dest.zoom - start.zoom) * ease
      cam.fov = dest.fov
      needsFullRender = true
      if (p < 1) {
        keepGoing = true
      } else {
        cameraAnim = null
      }
    }

    if (needsFullRender) {
      needsFullRender = false
      renderFrame()
    }

    // Strict zero idle RAF loop: stop immediately when settled
    if (keepGoing || needsFullRender) {
      rafId = requestAnimationFrame(onFrame)
    }
  }

  function onVisibilityChange() {
    if (destroyed) return
    if (document.hidden) {
      if (rafId !== null) {
        cancelAnimationFrame(rafId)
        rafId = null
      }
      if (hoverRafId !== null) {
        cancelAnimationFrame(hoverRafId)
        hoverRafId = null
      }
    } else if (cameraAnim || needsFullRender) {
      scheduleFrame()
    }
  }

  function cancelCameraAnim() {
    cameraAnim = null
  }

  function cancelAllFrames() {
    cameraAnim = null
    if (rafId !== null) {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    if (hoverRafId !== null) {
      cancelAnimationFrame(hoverRafId)
      hoverRafId = null
    }
    if (wheelSettleTimer !== null) {
      clearTimeout(wheelSettleTimer)
      wheelSettleTimer = null
    }
    wheelActive = false
  }

  function animateCameraTo(target, presetName = '') {
    cancelCameraAnim()
    if (presetName) activePreset = presetName
    const start = { ...cam }
    const dest = {
      rotX: clampNumber(target.rotX, CAMERA_LIMITS.minRotX, CAMERA_LIMITS.maxRotX, start.rotX),
      rotY: clampNumber(target.rotY, CAMERA_LIMITS.minRotY, CAMERA_LIMITS.maxRotY, start.rotY),
      panX: Number.isFinite(Number(target.panX)) ? Number(target.panX) : 0,
      panY: Number.isFinite(Number(target.panY)) ? Number(target.panY) : 0,
      zoom: clampNumber(target.zoom, CAMERA_LIMITS.minZoom, CAMERA_LIMITS.maxZoom, start.zoom),
      fov: target.fov || CAMERA_LIMITS.defaultFov,
    }

    cameraAnim = {
      start,
      dest,
      t0: performance.now(),
      duration: 240,
    }
    scheduleFrame()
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
    const nextZoom = clampNumber(cam.zoom + delta, CAMERA_LIMITS.minZoom, CAMERA_LIMITS.maxZoom, 1)
    cam.zoom = Math.round(nextZoom * 100) / 100
    scheduleFrame()
  }

  function toggleFullscreen() {
    isFullscreen = !isFullscreen
    tick().then(measureViewport)
  }

  function measureViewport() {
    if (!stageEl) return
    const rect = stageEl.getBoundingClientRect()
    const w = Math.round(rect.width)
    const h = Math.round(rect.height)
    if (w > 40 && h > 40 && (w !== viewport.width || h !== viewport.height)) {
      viewport = { width: w, height: h }
      scheduleFrame()
    }
  }

  function getStagePoint(clientX, clientY) {
    if (!stageEl) return null
    const rect = stageEl.getBoundingClientRect()
    const x = clientX - rect.left
    const y = clientY - rect.top
    const inside = x >= 0 && x <= rect.width && y >= 0 && y <= rect.height
    return { x, y, inside }
  }

  function flushHoverHitTest() {
    hoverRafId = null
    if (destroyed || !mounted || pointerState.active || !stageEl) return

    let nextCardId = ''
    let nextStageId = ''
    if (pendingHoverPt) {
      const pt = getStagePoint(pendingHoverPt.clientX, pendingHoverPt.clientY)
      if (pt && pt.inside) {
        const hitCard = hitTestProjectedRects(hitCards, pt.x, pt.y)
        if (hitCard) {
          nextCardId = hitCard.id
        } else {
          const hitHeader = hitTestProjectedRects(hitStageHeaders, pt.x, pt.y)
          if (hitHeader) nextStageId = hitHeader.stageId
        }
      }
    }

    stageEl.style.cursor = nextCardId || nextStageId ? 'pointer' : 'grab'
    if (nextCardId !== hoveredCardId || nextStageId !== hoveredStageId) {
      hoveredCardId = nextCardId
      hoveredStageId = nextStageId
      scheduleFrame()
    }
  }

  // WKWebView-Safe Camera & Canvas Hit-Test Handlers (no pointer capture; >5px drag threshold)
  function onStagePointerDown(e) {
    if (e.button !== 0 && e.button !== 2) return
    const target = e.target
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('[data-bb-ui], button, input, textarea, select, a, label')
    ) {
      return
    }
    cancelCameraAnim()
    pointerState.active = true
    pointerState.moved = false
    pointerState.button = e.button
    pointerState.mode = e.shiftKey || e.button === 2 ? 'pan' : 'orbit'
    pointerState.startX = e.clientX
    pointerState.startY = e.clientY
    pointerState.originRotX = cam.rotX
    pointerState.originRotY = cam.rotY
    pointerState.originPanX = cam.panX
    pointerState.originPanY = cam.panY
  }

  function onWindowPointerMove(e) {
    if (pointerState.active) {
      const dx = e.clientX - pointerState.startX
      const dy = e.clientY - pointerState.startY
      if (!pointerState.moved) {
        if (Math.hypot(dx, dy) <= 5) return
        pointerState.moved = true
        if (stageEl) {
          stageEl.classList.add('is-dragging')
          stageEl.style.cursor = 'grabbing'
        }
        if (activePreset !== 'custom') activePreset = 'custom'
      }

      if (pointerState.mode === 'pan') {
        const invZoom = 1 / Math.max(0.45, cam.zoom)
        cam.panX = clampNumber(pointerState.originPanX + dx * invZoom, -1200, 1200, 0)
        cam.panY = clampNumber(pointerState.originPanY + dy * invZoom, -700, 700, 0)
      } else {
        cam.rotY = clampNumber(pointerState.originRotY + dx * 0.28, CAMERA_LIMITS.minRotY, CAMERA_LIMITS.maxRotY, 0)
        cam.rotX = clampNumber(pointerState.originRotX - dy * 0.24, CAMERA_LIMITS.minRotX, CAMERA_LIMITS.maxRotX, 0)
      }
      scheduleFrame()
      return
    }

    if (!stageEl || !mounted || destroyed) return
    const target = e.target
    const overOverlayUi = Boolean(
      target && typeof target.closest === 'function' && target.closest('[data-bb-ui]'),
    )
    const insideStage = !overOverlayUi && Boolean(stageEl === target || stageEl.contains(target))
    if (!insideStage) {
      if (hoveredCardId || hoveredStageId) {
        pendingHoverPt = null
        if (hoverRafId === null) {
          hoverRafId = requestAnimationFrame(flushHoverHitTest)
        }
      }
      return
    }

    pendingHoverPt = { clientX: e.clientX, clientY: e.clientY }
    if (hoverRafId === null) {
      hoverRafId = requestAnimationFrame(flushHoverHitTest)
    }
  }

  function onWindowPointerUp(e) {
    if (!pointerState.active) return
    const wasClick = e?.type !== 'pointercancel' && !pointerState.moved && pointerState.button === 0
    const wasMoved = pointerState.moved
    pointerState.active = false
    pointerState.moved = false
    if (stageEl) {
      stageEl.classList.remove('is-dragging')
      stageEl.style.cursor = hoveredCardId || hoveredStageId ? 'pointer' : 'grab'
    }

    if (wasMoved) {
      // Repaint once at crisp high smoothing quality after drag settles
      scheduleFrame()
      return
    }

    if (wasClick) {
      const pt = getStagePoint(e.clientX, e.clientY)
      if (pt && pt.inside) {
        const hitCard = hitTestProjectedRects(hitCards, pt.x, pt.y)
        if (hitCard) {
          selectCard(hitCard.card, 'view')
          return
        }
        const hitHeader = hitTestProjectedRects(hitStageHeaders, pt.x, pt.y)
        if (hitHeader) {
          focusStagePlane(hitHeader.stageId)
          return
        }
      }
      if (quickAddOpen) quickAddOpen = false
      if (rerunPopoverOpen) rerunPopoverOpen = false
    }
  }

  function onStageDblClick(e) {
    const target = e.target
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('[data-bb-ui], button, input, textarea, select, a, label')
    ) {
      return
    }
    const pt = getStagePoint(e.clientX, e.clientY)
    if (!pt || !pt.inside) return
    const hitCard = hitTestProjectedRects(hitCards, pt.x, pt.y)
    if (hitCard) {
      selectCard(hitCard.card, 'edit')
    }
  }

  function onStagePointerLeave() {
    if (pointerState.active) return
    pendingHoverPt = null
    if (hoverRafId !== null) {
      cancelAnimationFrame(hoverRafId)
      hoverRafId = null
    }
    if (stageEl) {
      stageEl.style.cursor = 'grab'
    }
    if (hoveredCardId || hoveredStageId) {
      hoveredCardId = ''
      hoveredStageId = ''
      scheduleFrame()
    }
  }

  function onStageWheel(e) {
    const target = e.target
    if (target && typeof target.closest === 'function' && target.closest('[data-bb-ui]')) {
      return
    }
    e.preventDefault()
    cancelCameraAnim()
    const clampedDelta = clampNumber(e.deltaY, -120, 120, 0)
    cam.zoom = clampNumber(
      cam.zoom * Math.exp(-clampedDelta * 0.0022),
      CAMERA_LIMITS.minZoom,
      CAMERA_LIMITS.maxZoom,
      1,
    )
    wheelActive = true
    if (wheelSettleTimer !== null) clearTimeout(wheelSettleTimer)
    wheelSettleTimer = setTimeout(() => {
      wheelSettleTimer = null
      wheelActive = false
      if (!destroyed && mounted) scheduleFrame()
    }, 140)
    scheduleFrame()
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
      editModule = normalizeModuleId(card.module, 'general')
      editTags = Array.isArray(card.tags) ? card.tags.join(', ') : ''
      editPinned = Boolean(card.raw?.pinned)
    } else {
      editKind = ARTIFACT_KINDS.includes(card.kind) ? card.kind : 'ioc'
      editTitle = card.title || ''
      editValue = card.value || ''
      editModule = normalizeModuleId(card.module, 're-static')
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
        module: normalizeModuleId(editModule, 'general'),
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
        module: normalizeModuleId(editModule, 're-static'),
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
    const targetMod = String(card.module || getStageMeta(card.stageId).module || 'general')
      .trim()
      .toLowerCase()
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
    mounted = true
    resolvePalette()
    measureViewport()
    renderFrame()
    if (typeof ResizeObserver !== 'undefined' && stageEl) {
      resizeObserver = new ResizeObserver(() => measureViewport())
      resizeObserver.observe(stageEl)
    }
    if (typeof MutationObserver !== 'undefined' && document?.documentElement) {
      themeObserver = new MutationObserver(() => {
        const prevVer = themeVersion
        resolvePalette()
        if (themeVersion !== prevVer) {
          scheduleFrame()
        }
      })
      themeObserver.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme', 'class', 'style'],
      })
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange)
    }
  })

  onDestroy(() => {
    destroyed = true
    mounted = false
    cancelAllFrames()
    if (resizeObserver) {
      resizeObserver.disconnect()
      resizeObserver = null
    }
    if (themeObserver) {
      themeObserver.disconnect()
      themeObserver = null
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange)
    }
    clearSpriteCaches()
    if (measureCanvas) {
      measureCanvas.width = 0
      measureCanvas.height = 0
      measureCanvas = null
      measureCtx = null
    }
    projectedCardDrawList.length = 0
    hitCards.length = 0
    hitStageHeaders.length = 0
    canvasCtx = null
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
          <Badge variant="warning" size="xs" dot>
            {$t('blackboard3d.header.impactedBadge', { count: graph.stats.impacted })}
          </Badge>
        {/if}
        {#if swarmRunning}
          <Badge variant="accent" size="xs" dot>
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
          <span class="bb3d-zoom-val tabular-nums" bind:this={zoomValEl}>{Math.round(cam.zoom * 100)}%</span>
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
      role="application"
      aria-label={$t('blackboard3d.header.title')}
      bind:this={stageEl}
      on:pointerdown={onStagePointerDown}
      on:pointerleave={onStagePointerLeave}
      on:dblclick={onStageDblClick}
      on:wheel={onStageWheel}
      on:contextmenu|preventDefault
    >
      <!-- Pure Single-Canvas 2D Engine: Opaque Obsidian Surface, 3D Grid, Stage Planes, Bezier Cables, Stage Header Sprites & Card Sprites -->
      <canvas class="bb3d-canvas" bind:this={canvasEl} aria-hidden="true"></canvas>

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
        <span class="bb3d-hud-angles mono tabular-nums" bind:this={hudAnglesEl}>
          pitch {Math.round(cam.rotX)}° · yaw {Math.round(cam.rotY)}° · {Math.round(cam.zoom * 100)}%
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
              {#if selectedCard.module}
                {@const modMeta = getREModuleMeta(selectedCard.module)}
                <Badge variant="neutral" size="xs">
                  <Icon name={modMeta.icon} size={10} />
                  <span>{moduleDisplayLabel(selectedCard.module, $t)}</span>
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
                {$t('blackboard3d.inspector.openModule', {
                  module: moduleDisplayLabel(selectedCard.module || selStage.module, $t),
                })}
              </Button>
            </div>

            <!-- Metadata Grid -->
            <div class="bb3d-meta-grid">
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.stageLabel')}</span>
                <span class="bb3d-meta-v">{$t(selStage.labelKey)}</span>
              </div>
              <div class="bb3d-meta-cell">
                <span class="bb3d-meta-k">{$t('blackboard3d.inspector.moduleLabel')}</span>
                <span class="bb3d-meta-v">
                  {moduleDisplayLabel(selectedCard.module || selStage.module, $t)}
                </span>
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
                        <option value={mod}>{moduleDisplayLabel(mod, $t)}</option>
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
                        <option value={mod}>{moduleDisplayLabel(mod, $t)}</option>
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
    background: var(--bg-app);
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
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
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

  .bb3d-stage:global(.is-dragging) {
    cursor: grabbing;
  }

  .bb3d-canvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    display: block;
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
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    box-shadow: var(--shadow-lg);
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
