<script context="module">
  let nextInstanceId = 0
</script>

<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/callGraph.js'
  import '../lib/locales/aiSwarm.js'
  import { t, locale, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatTime } from '../lib/format.js'
  import {
    privacyConfig,
    maskPathsInText,
    maskLocalPath,
    maskTooltipPath,
  } from '../lib/privacyState.js'
  import {
    buildSwarmCallGraph,
    exportCallGraphHTML,
    formatCompactTokens,
    formatDurationMs,
  } from '../lib/swarmCallGraph.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  /** @type {object | null} */
  export let session = null
  export let compact = false
  /** @type {((role: string) => void) | null} */
  export let onSelectLane = null
  /** @type {((payload: { html: string, filename: string, graph: object, session: object | null }) => void) | null} */
  export let onExportHTML = null
  export let isZoomed = false
  export let onToggleZoom = null

  const uid = `cg${++nextInstanceId}`

  const MIN_ZOOM = 0.55
  const MAX_ZOOM = 1.85

  // Declarative Lucide-style SVG paths for in-canvas node cards (pure SVG, no raw HTML injection)
  const CATEGORY_GLYPH = {
    apk_target: 'M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z',
    static_symbol: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M10 13l-2 2 2 2 M14 13l2 2-2 2',
    static_crypto: 'M3 11h18v11H3z M7 11V7a5 5 0 0 1 10 0v4',
    dynamic_traffic: 'M22 12h-4l-3 9L9 3l-3 9H2',
    dynamic_hook: 'M5 2h14v20H5z M12 18h.01',
    algo_engine: 'M4 4h16v16H4z M9 9h6v6H9z',
    verification_gate: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4',
    gateway_route: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20',
    deploy_bundle: 'M12 2L2 7l10 5 10-5-10-5z M2 17l10 5 10-5 M2 12l10 5 10-5',
  }

  const PHASE_FILTERS = [
    { phase: 0, key: 'callGraph.phases.all', dot: 'var(--accent)' },
    { phase: 1, key: 'callGraph.phases.p1', dot: 'var(--status-info)' },
    { phase: 2, key: 'callGraph.phases.p2', dot: 'var(--status-warning)' },
    { phase: 3, key: 'callGraph.phases.p3', dot: 'var(--status-purple)' },
    { phase: 4, key: 'callGraph.phases.p4', dot: 'var(--status-success)' },
  ]

  // Viewport & interaction state
  let viewportEl = null
  let zoom = 1
  let panX = 24
  let panY = 20
  let isPanning = false
  let panMoved = false
  let panPointerId = null
  let panCaptured = false
  let panResetTimer = null
  let panStartX = 0
  let panStartY = 0
  let panOriginX = 0
  let panOriginY = 0

  let phaseFilter = 0 // 0 = all, 1..4 = specific phase
  let hoveredNodeId = ''
  let hoveredEdgeId = ''
  let selectedNodeId = ''
  let selectedEdgeId = ''
  let inspectorOpen = false
  let inspectorWide = false

  // Expandable accordion, search, filter & pagination state
  const PAGE_SIZE = 25
  let filterQuery = ''
  let kindFilter = 'all'
  let evidenceVisibleLimit = PAGE_SIZE
  let toolVisibleLimit = PAGE_SIZE
  let sectionsOpen = {
    endpoints: true,
    evidence: true,
    tools: true,
    artifacts: true,
    edges: false,
    edgeSrc: true,
    edgeDst: false,
  }
  let expandedEvidenceKeys = {}
  let expandedToolKeys = {}
  let expandedThinkingKeys = {}
  let expandedArtifactKeys = {}

  // Walkthrough playback state
  let walkthroughActive = false
  let walkthroughPlaying = false
  let walkthroughIndex = 0
  let walkthroughTimer = null

  $: graph = buildSwarmCallGraph(session)
  $: hasData = !graph.empty && graph.nodes.length > 0
  $: kpis = graph.kpis
  $: nodeById = new Map(graph.nodes.map((n) => [n.id, n]))
  $: edgeById = new Map(graph.edges.map((e) => [e.id, e]))

  // Keep selections valid when session updates live
  function reconcileSelection(nMap, eMap) {
    if (selectedNodeId && !nMap.has(selectedNodeId)) {
      selectedNodeId = ''
    }
    if (selectedEdgeId && !eMap.has(selectedEdgeId)) {
      selectedEdgeId = ''
    }
    if (!selectedNodeId && !selectedEdgeId && inspectorOpen) {
      inspectorOpen = false
      inspectorWide = false
    }
  }
  $: reconcileSelection(nodeById, edgeById)

  $: selectedNode = selectedNodeId ? nodeById.get(selectedNodeId) || null : null
  $: selectedEdge = selectedEdgeId ? edgeById.get(selectedEdgeId) || null : null
  $: selectedEdgeSrc = selectedEdge ? nodeById.get(selectedEdge.from) || null : null
  $: selectedEdgeDst = selectedEdge ? nodeById.get(selectedEdge.to) || null : null

  // Connected incoming & outgoing edges for selected node
  $: incomingEdges = selectedNode ? graph.edges.filter((e) => e.to === selectedNode.id) : []
  $: outgoingEdges = selectedNode ? graph.edges.filter((e) => e.from === selectedNode.id) : []
  $: connectedEdgeCount = incomingEdges.length + outgoingEdges.length

  // Smart Filter Bar eligibility & distinct kind chips
  $: nodeEvidence = selectedNode?.evidence || []
  $: nodeToolCalls = selectedNode?.toolCalls || []
  $: nodeArtifacts = selectedNode?.artifacts || []
  $: nodeEndpoints = selectedNode?.endpoints || []
  $: totalFilterableItems = nodeEvidence.length + nodeToolCalls.length
  $: showFilterBar = Boolean(selectedNode && totalFilterableItems >= 4)

  $: distinctKindChips = (() => {
    if (!selectedNode) return []
    const counts = new Map()
    for (const ev of nodeEvidence) {
      const k = String(ev.kind || 'finding').toLowerCase()
      counts.set(k, (counts.get(k) || 0) + 1)
    }
    const chips = [{ id: 'all', count: totalFilterableItems }]
    for (const [k, count] of counts.entries()) {
      chips.push({ id: k, count })
    }
    if (nodeToolCalls.length > 0) {
      chips.push({ id: 'tool', count: nodeToolCalls.length })
    }
    return chips
  })()

  $: normalizedQuery = filterQuery.trim().toLowerCase()
  $: hasActiveFilter = Boolean(normalizedQuery || kindFilter !== 'all')

  $: filteredEvidence = (() => {
    if (!selectedNode || kindFilter === 'tool') return []
    return nodeEvidence.filter((ev) => {
      const k = String(ev.kind || 'finding').toLowerCase()
      if (kindFilter !== 'all' && k !== kindFilter) return false
      if (!normalizedQuery) return true
      const hay = [
        ev.title,
        ev.value,
        ev.evidence,
        ev.kind,
        ev.role,
        ev.model,
        ev.update_reason,
        ev.previous_value,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(normalizedQuery)
    })
  })()

  $: filteredToolCalls = (() => {
    if (!selectedNode) return []
    if (kindFilter !== 'all' && kindFilter !== 'tool') return []
    return nodeToolCalls.filter((tc) => {
      if (!normalizedQuery) return true
      const hay = [
        tc.tool,
        tc.plan,
        tc.thinking,
        tc.args,
        tc.output,
        tc.error,
        tc.role,
        tc.status,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(normalizedQuery)
    })
  })()

  $: filteredArtifacts = (() => {
    if (!selectedNode) return []
    if (!normalizedQuery) return nodeArtifacts
    return nodeArtifacts.filter((art) => {
      const hay = [art.path, art.label, art.category, art.detail]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(normalizedQuery)
    })
  })()

  $: visibleEvidence = filteredEvidence.slice(0, evidenceVisibleLimit)
  $: remainingEvidence = Math.max(0, filteredEvidence.length - visibleEvidence.length)
  $: visibleToolCalls = filteredToolCalls.slice(0, toolVisibleLimit)
  $: remainingToolCalls = Math.max(0, filteredToolCalls.length - visibleToolCalls.length)

  $: edgeSrcEvidence = selectedEdgeSrc?.evidence || []
  $: edgeDstEvidence = selectedEdgeDst?.evidence || []

  function evItemKey(scopeId, ev, idx) {
    return `${scopeId}:ev:${ev?.id || idx}:${idx}`
  }

  function tcItemKey(scopeId, tc, idx) {
    return `${scopeId}:tc:${tc?.id || tc?.stepIndex || idx}:${idx}`
  }

  function artItemKey(scopeId, art, idx) {
    return `${scopeId}:art:${art?.id || idx}:${idx}`
  }

  // Compute whether all currently visible expandable items & sections are expanded
  $: allVisibleExpanded = (() => {
    if (selectedEdge) {
      const srcItems = edgeSrcEvidence.slice(0, 10)
      const dstItems = edgeDstEvidence.slice(0, 10)
      if (srcItems.length === 0 && dstItems.length === 0) return false
      if (srcItems.length > 0 && !sectionsOpen.edgeSrc) return false
      if (dstItems.length > 0 && !sectionsOpen.edgeDst) return false
      const srcAll = srcItems.every((ev, idx) => Boolean(expandedEvidenceKeys[evItemKey(`edge-src-${selectedEdge.id}`, ev, idx)]))
      const dstAll = dstItems.every((ev, idx) => Boolean(expandedEvidenceKeys[evItemKey(`edge-dst-${selectedEdge.id}`, ev, idx)]))
      return srcAll && dstAll
    }
    if (!selectedNode) return false
    const totalVisible = visibleEvidence.length + visibleToolCalls.length + filteredArtifacts.length
    if (totalVisible === 0 && connectedEdgeCount === 0) return false
    if (visibleEvidence.length > 0 && !sectionsOpen.evidence) return false
    if (visibleToolCalls.length > 0 && !sectionsOpen.tools) return false
    if (filteredArtifacts.length > 0 && !sectionsOpen.artifacts) return false
    if (connectedEdgeCount > 0 && !sectionsOpen.edges) return false
    const evOk = visibleEvidence.every((ev, idx) => Boolean(expandedEvidenceKeys[evItemKey(selectedNode.id, ev, idx)]))
    const tcOk = visibleToolCalls.every((tc, idx) => Boolean(expandedToolKeys[tcItemKey(selectedNode.id, tc, idx)]))
    const artOk = filteredArtifacts.every((art, idx) => Boolean(expandedArtifactKeys[artItemKey(selectedNode.id, art, idx)]))
    return evOk && tcOk && artOk
  })()

  $: walkthroughIds = graph.walkthrough || []
  $: activeWalkthroughNodeId =
    walkthroughActive && walkthroughIds.length > 0
      ? walkthroughIds[Math.min(walkthroughIndex, walkthroughIds.length - 1)]
      : ''
  $: activeWalkthroughNode = activeWalkthroughNodeId ? nodeById.get(activeWalkthroughNodeId) || null : null

  // Compute upstream + downstream causal path highlight set
  function computeCausalSubgraph(edges, targetNodeId) {
    if (!targetNodeId) return null
    const nodesSet = new Set([targetNodeId])
    const edgesSet = new Set()

    const downQ = [targetNodeId]
    const seenDown = new Set([targetNodeId])
    while (downQ.length > 0) {
      const cur = downQ.shift()
      for (const e of edges) {
        if (e.from === cur) {
          edgesSet.add(e.id)
          nodesSet.add(e.to)
          if (!seenDown.has(e.to)) {
            seenDown.add(e.to)
            downQ.push(e.to)
          }
        }
      }
    }

    const upQ = [targetNodeId]
    const seenUp = new Set([targetNodeId])
    while (upQ.length > 0) {
      const cur = upQ.shift()
      for (const e of edges) {
        if (e.to === cur) {
          edgesSet.add(e.id)
          nodesSet.add(e.from)
          if (!seenUp.has(e.from)) {
            seenUp.add(e.from)
            upQ.push(e.from)
          }
        }
      }
    }

    return { nodes: nodesSet, edges: edgesSet }
  }

  $: focusNodeId = hoveredNodeId || (walkthroughActive ? activeWalkthroughNodeId : '') || selectedNodeId
  $: causalHL = computeCausalSubgraph(graph.edges, focusNodeId)

  // Styling helpers (100% valid CSS tokens from tokens.css & valid Icon.svelte names)
  function categoryIcon(category) {
    switch (category) {
      case 'apk_target':
        return 'box'
      case 'static_symbol':
        return 'file-code'
      case 'static_crypto':
        return 'lock'
      case 'dynamic_traffic':
        return 'activity'
      case 'dynamic_hook':
        return 'smartphone'
      case 'algo_engine':
        return 'cpu'
      case 'verification_gate':
        return 'shield-check'
      case 'gateway_route':
        return 'globe'
      case 'deploy_bundle':
        return 'layers'
      default:
        return 'layers'
    }
  }

  function kindColor(kind) {
    switch (String(kind || '').toLowerCase()) {
      case 'symbol':
        return 'var(--status-info)'
      case 'endpoint':
        return 'var(--accent)'
      case 'crypto':
        return 'var(--status-purple)'
      case 'hook':
        return 'var(--status-warning)'
      case 'parity':
      case 'gateway':
      case 'deploy':
        return 'var(--status-success)'
      default:
        return 'var(--accent)'
    }
  }

  function kindBg(kind) {
    switch (String(kind || '').toLowerCase()) {
      case 'symbol':
        return 'var(--status-info-bg)'
      case 'endpoint':
        return 'var(--accent-soft)'
      case 'crypto':
        return 'var(--status-purple-bg)'
      case 'hook':
        return 'var(--status-warning-bg)'
      case 'parity':
      case 'gateway':
      case 'deploy':
        return 'var(--status-success-bg)'
      default:
        return 'var(--accent-soft)'
    }
  }

  function kindLabel(kind, trFn) {
    const k = String(kind || 'finding').toLowerCase()
    if (k === 'all') return trFn('callGraph.inspector.filterAll')
    if (k === 'tool') return trFn('callGraph.inspector.filterTool')
    const key = `callGraph.evidenceKinds.${k}`
    const translated = trFn(key)
    return translated === key ? k : translated
  }

  function artifactCatLabel(cat, trFn) {
    const c = String(cat || 'artifact').toLowerCase()
    const key = `callGraph.artifactCategories.${c}`
    const translated = trFn(key)
    return translated === key ? c : translated
  }

  function oneLinePreview(text, max = 96) {
    const clean = String(text || '').replace(/\s+/g, ' ').trim()
    if (clean.length <= max) return clean
    return `${clean.slice(0, Math.max(1, max - 1))}…`
  }

  function toneColor(tone) {
    if (tone === 'info') return 'var(--status-info)'
    if (tone === 'warning') return 'var(--status-warning)'
    if (tone === 'purple') return 'var(--status-purple)'
    if (tone === 'success') return 'var(--status-success)'
    return 'var(--accent)'
  }

  function toneBg(tone) {
    if (tone === 'info') return 'var(--status-info-bg)'
    if (tone === 'warning') return 'var(--status-warning-bg)'
    if (tone === 'purple') return 'var(--status-purple-bg)'
    if (tone === 'success') return 'var(--status-success-bg)'
    return 'var(--accent-soft)'
  }

  function statusColor(status) {
    if (status === 'verified') return 'var(--status-success)'
    if (status === 'active') return 'var(--accent)'
    if (status === 'blocked') return 'var(--status-warning)'
    return 'var(--text-faint)'
  }

  function statusBg(status) {
    if (status === 'verified') return 'var(--status-success-bg)'
    if (status === 'active') return 'var(--accent-soft)'
    if (status === 'blocked') return 'var(--status-warning-bg)'
    return 'var(--bg-subtle)'
  }

  function edgeMarkerUrl(edge, isFocused) {
    if (isFocused) return `url(#${uid}-arr-hl)`
    if (edge.status === 'verified') return `url(#${uid}-arr-verified)`
    if (edge.status === 'active') return `url(#${uid}-arr-active)`
    if (edge.status === 'blocked') return `url(#${uid}-arr-blocked)`
    return `url(#${uid}-arr-pending)`
  }

  function trunc(str, max) {
    const s = String(str || '').trim()
    if (s.length <= max) return s
    return `${s.slice(0, Math.max(1, max - 1))}…`
  }

  function splitTwoLines(text, maxPerLine = 30) {
    const clean = String(text || '').replace(/\s+/g, ' ').trim()
    if (!clean) return ['', '']
    if (clean.length <= maxPerLine) return [clean, '']
    const cut = clean.lastIndexOf(' ', maxPerLine)
    const idx = cut > Math.floor(maxPerLine * 0.45) ? cut : maxPerLine
    const line1 = clean.slice(0, idx).trim()
    const rest = clean.slice(idx).trim()
    return [line1, trunc(rest, maxPerLine)]
  }

  function edgeDisplayLabel(edge, trFn) {
    if (!edge) return ''
    if (edge.labelKey) {
      const translated = trFn(edge.labelKey, edge.labelParams)
      if (translated && translated !== edge.labelKey) return translated
    }
    return $locale === 'zh-CN' ? edge.labelZh || edge.label : edge.labelEn || edge.label
  }

  function measurePillWidth(label) {
    const s = String(label || '')
    let units = 0
    for (let i = 0; i < s.length; i += 1) {
      units += s.charCodeAt(i) > 255 ? 10.2 : 6.1
    }
    return Math.min(156, Math.max(58, Math.round(units + 18)))
  }

  function columnTitle(col, trFn) {
    const key = `callGraph.phases.col${col.phase}Title`
    const translated = trFn(key)
    return translated === key ? col.titleEn : translated
  }

  function nodePhaseDimmed(node) {
    return phaseFilter > 0 && node.phase !== phaseFilter
  }

  function edgePhaseDimmed(edge) {
    if (phaseFilter === 0) return false
    const src = nodeById.get(edge.from)
    const dst = nodeById.get(edge.to)
    return Boolean(src && dst && src.phase !== phaseFilter && dst.phase !== phaseFilter)
  }

  // ==================== Pan, Zoom & Fit-to-View ====================
  function clampZoom(val) {
    return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, Math.round(val * 100) / 100))
  }

  function fitToView() {
    if (!viewportEl || !hasData) return
    const rect = viewportEl.getBoundingClientRect()
    if (rect.width <= 0 || rect.height <= 0) return
    const padX = compact ? 18 : 28
    const padY = compact ? 18 : 28
    const scaleX = (rect.width - padX * 2) / graph.width
    const scaleY = (rect.height - padY * 2) / graph.height
    const nextZoom = clampZoom(Math.min(1.12, Math.min(scaleX, scaleY)))
    zoom = nextZoom
    panX = Math.round((rect.width - graph.width * zoom) / 2)
    panY = Math.round((rect.height - graph.height * zoom) / 2)
  }

  function focusNodeInViewport(node) {
    if (!viewportEl || !node) return
    const rect = viewportEl.getBoundingClientRect()
    if (rect.width <= 0 || rect.height <= 0) return
    const targetZoom = Math.max(zoom, compact ? 0.78 : 0.92)
    zoom = clampZoom(targetZoom)
    panX = Math.round(rect.width / 2 - node.cx * zoom)
    panY = Math.round(rect.height / 2 - node.cy * zoom)
  }

  function resetZoom() {
    if (!viewportEl) {
      zoom = 1
      panX = 24
      panY = 20
      return
    }
    const rect = viewportEl.getBoundingClientRect()
    zoom = 1
    panX = Math.round((rect.width - graph.width) / 2)
    panY = Math.round((rect.height - graph.height) / 2)
  }

  function stepZoom(delta) {
    const next = clampZoom(zoom + delta)
    if (!viewportEl) {
      zoom = next
      return
    }
    const rect = viewportEl.getBoundingClientRect()
    const cx = rect.width / 2
    const cy = rect.height / 2
    const ratio = next / zoom
    panX = Math.round(cx - (cx - panX) * ratio)
    panY = Math.round(cy - (cy - panY) * ratio)
    zoom = next
  }

  function onWheel(e) {
    if (!viewportEl || !hasData) return
    e.preventDefault()
    const rect = viewportEl.getBoundingClientRect()
    const mx = e.clientX - rect.left
    const my = e.clientY - rect.top
    const factor = e.deltaY < 0 ? 1.1 : 0.91
    const next = clampZoom(zoom * factor)
    const ratio = next / zoom
    panX = Math.round(mx - (mx - panX) * ratio)
    panY = Math.round(my - (my - panY) * ratio)
    zoom = next
  }

  function clearPanResetTimer() {
    if (panResetTimer) {
      clearTimeout(panResetTimer)
      panResetTimer = null
    }
  }

  function onPointerDown(e) {
    if (e.button !== 0 || e.isPrimary === false) return
    if (
      e.target instanceof Element &&
      e.target.closest('button, input, textarea, select, a, .cg-walkthrough-bar, .cg-inspector')
    ) {
      return
    }
    clearPanResetTimer()
    panPointerId = e.pointerId
    panCaptured = false
    isPanning = false
    panMoved = false
    panStartX = e.clientX
    panStartY = e.clientY
    panOriginX = panX
    panOriginY = panY
  }

  function onPointerMove(e) {
    if (panPointerId === null || e.pointerId !== panPointerId) return
    if (e.pointerType === 'mouse' && (e.buttons & 1) === 0) {
      onPointerUp(e)
      return
    }
    const dx = e.clientX - panStartX
    const dy = e.clientY - panStartY
    if (!isPanning) {
      if (Math.abs(dx) <= 5 && Math.abs(dy) <= 5) return
      isPanning = true
      panMoved = true
      if (!panCaptured && viewportEl?.setPointerCapture) {
        try {
          viewportEl.setPointerCapture(e.pointerId)
          panCaptured = true
        } catch (_) {
          // Ignore non-capturable or synthetic pointers
        }
      }
    }
    panX = panOriginX + dx
    panY = panOriginY + dy
  }

  function onPointerUp(e) {
    if (panPointerId === null) return
    if (e && e.pointerId !== undefined && e.pointerId !== panPointerId) return
    const pid = panPointerId
    const wasCaptured = panCaptured
    const didMove = panMoved
    panPointerId = null
    panCaptured = false
    isPanning = false
    if (wasCaptured && viewportEl?.releasePointerCapture) {
      try {
        if (!viewportEl.hasPointerCapture || viewportEl.hasPointerCapture(pid)) {
          viewportEl.releasePointerCapture(pid)
        }
      } catch (_) {
        // Ignore if capture was already implicitly released
      }
    }
    if (didMove) {
      clearPanResetTimer()
      panResetTimer = setTimeout(() => {
        panMoved = false
        panResetTimer = null
      }, 0)
    } else {
      panMoved = false
    }
  }

  // ==================== Selection, Accordion & Inspector ====================
  function initNodeAccordionState(node, expandAll = false) {
    filterQuery = ''
    kindFilter = 'all'
    evidenceVisibleLimit = PAGE_SIZE
    toolVisibleLimit = PAGE_SIZE
    expandedThinkingKeys = {}

    const evs = node?.evidence || []
    const tcs = node?.toolCalls || []
    const arts = node?.artifacts || []

    sectionsOpen = {
      endpoints: true,
      evidence: true,
      tools: true,
      artifacts: true,
      edges: expandAll,
      edgeSrc: true,
      edgeDst: false,
    }

    const nextEv = {}
    const nextTc = {}
    const nextArt = {}

    if (expandAll) {
      evs.slice(0, PAGE_SIZE).forEach((ev, idx) => {
        nextEv[evItemKey(node.id, ev, idx)] = true
      })
      tcs.slice(0, PAGE_SIZE).forEach((tc, idx) => {
        nextTc[tcItemKey(node.id, tc, idx)] = true
      })
      arts.forEach((art, idx) => {
        nextArt[artItemKey(node.id, art, idx)] = true
      })
    } else {
      // Auto-expand the first item so detail is visible immediately on click
      if (evs.length > 0) {
        nextEv[evItemKey(node.id, evs[0], 0)] = true
      } else if (tcs.length > 0) {
        nextTc[tcItemKey(node.id, tcs[0], 0)] = true
      } else if (arts.length > 0) {
        nextArt[artItemKey(node.id, arts[0], 0)] = true
      }
    }

    expandedEvidenceKeys = nextEv
    expandedToolKeys = nextTc
    expandedArtifactKeys = nextArt
  }

  function selectNode(node, opts = {}) {
    if (!opts.ignorePan && panMoved) return
    if (!node) return
    const changed = selectedNodeId !== node.id || Boolean(selectedEdgeId)
    selectedEdgeId = ''
    selectedNodeId = node.id
    inspectorOpen = true
    if (opts.widen) {
      inspectorWide = true
    }
    if (changed || opts.expandAll) {
      initNodeAccordionState(node, Boolean(opts.expandAll))
    }
    if (opts.focusViewport) {
      focusNodeInViewport(node)
    }
    if (walkthroughActive) {
      const idx = walkthroughIds.indexOf(node.id)
      if (idx >= 0) walkthroughIndex = idx
    }
  }

  function openNodeExpanded(node) {
    selectNode(node, { ignorePan: true, widen: true, expandAll: true })
  }

  function selectEdge(edge, opts = {}) {
    if (!opts.ignorePan && panMoved) return
    if (!edge) return
    selectedNodeId = ''
    selectedEdgeId = edge.id
    inspectorOpen = true
    sectionsOpen = {
      ...sectionsOpen,
      edgeSrc: true,
      edgeDst: false,
    }
    const srcNode = nodeById.get(edge.from)
    const nextEv = {}
    if (srcNode?.evidence?.length) {
      nextEv[evItemKey(`edge-src-${edge.id}`, srcNode.evidence[0], 0)] = true
    }
    expandedEvidenceKeys = nextEv
  }

  function closeInspector() {
    inspectorOpen = false
    inspectorWide = false
    selectedNodeId = ''
    selectedEdgeId = ''
  }

  function handleCanvasBackgroundClick(e) {
    if (panMoved) return
    if (
      e?.target instanceof Element &&
      e.target.closest('.cg-node, .cg-edge, .cg-walkthrough-bar, .cg-inspector')
    ) {
      return
    }
    if (!walkthroughActive) {
      selectedNodeId = ''
      selectedEdgeId = ''
      inspectorOpen = false
      inspectorWide = false
    }
  }

  function toggleSection(sectionKey) {
    sectionsOpen = { ...sectionsOpen, [sectionKey]: !sectionsOpen[sectionKey] }
  }

  function toggleEvidenceItem(key) {
    expandedEvidenceKeys = { ...expandedEvidenceKeys, [key]: !expandedEvidenceKeys[key] }
  }

  function toggleToolItem(key) {
    expandedToolKeys = { ...expandedToolKeys, [key]: !expandedToolKeys[key] }
  }

  function toggleThinkingItem(key) {
    expandedThinkingKeys = { ...expandedThinkingKeys, [key]: !expandedThinkingKeys[key] }
  }

  function toggleArtifactItem(key) {
    expandedArtifactKeys = { ...expandedArtifactKeys, [key]: !expandedArtifactKeys[key] }
  }

  function toggleExpandAllVisible() {
    const expand = !allVisibleExpanded
    if (selectedEdge) {
      sectionsOpen = { ...sectionsOpen, edgeSrc: expand, edgeDst: expand }
      const nextEv = { ...expandedEvidenceKeys }
      edgeSrcEvidence.slice(0, 10).forEach((ev, idx) => {
        nextEv[evItemKey(`edge-src-${selectedEdge.id}`, ev, idx)] = expand
      })
      edgeDstEvidence.slice(0, 10).forEach((ev, idx) => {
        nextEv[evItemKey(`edge-dst-${selectedEdge.id}`, ev, idx)] = expand
      })
      expandedEvidenceKeys = nextEv
      return
    }
    if (!selectedNode) return
    sectionsOpen = {
      ...sectionsOpen,
      endpoints: expand,
      evidence: expand,
      tools: expand,
      artifacts: expand,
      edges: expand,
    }
    const nextEv = { ...expandedEvidenceKeys }
    visibleEvidence.forEach((ev, idx) => {
      nextEv[evItemKey(selectedNode.id, ev, idx)] = expand
    })
    const nextTc = { ...expandedToolKeys }
    visibleToolCalls.forEach((tc, idx) => {
      nextTc[tcItemKey(selectedNode.id, tc, idx)] = expand
    })
    const nextArt = { ...expandedArtifactKeys }
    filteredArtifacts.forEach((art, idx) => {
      nextArt[artItemKey(selectedNode.id, art, idx)] = expand
    })
    expandedEvidenceKeys = nextEv
    expandedToolKeys = nextTc
    expandedArtifactKeys = nextArt
    if (!expand) {
      expandedThinkingKeys = {}
    }
  }

  function resetNodeFilter() {
    filterQuery = ''
    kindFilter = 'all'
    evidenceVisibleLimit = PAGE_SIZE
    toolVisibleLimit = PAGE_SIZE
  }

  function selectKindChip(chipId) {
    kindFilter = chipId
    evidenceVisibleLimit = PAGE_SIZE
    toolVisibleLimit = PAGE_SIZE
    if (chipId === 'tool') {
      sectionsOpen = { ...sectionsOpen, tools: true }
    } else {
      sectionsOpen = { ...sectionsOpen, evidence: true }
    }
  }

  // ==================== Walkthrough Playback ====================
  function clearWalkthroughTimer() {
    if (walkthroughTimer) {
      clearInterval(walkthroughTimer)
      walkthroughTimer = null
    }
  }

  function goToWalkthroughStep(index, shouldPan = true) {
    if (!walkthroughIds.length) return
    const total = walkthroughIds.length
    walkthroughIndex = ((index % total) + total) % total
    const id = walkthroughIds[walkthroughIndex]
    const node = nodeById.get(id)
    selectedEdgeId = ''
    selectedNodeId = id
    inspectorOpen = true
    if (node) {
      initNodeAccordionState(node, false)
    }
    if (shouldPan && node) {
      focusNodeInViewport(node)
    }
  }

  function startWalkthrough() {
    if (!walkthroughIds.length) return
    phaseFilter = 0
    walkthroughActive = true
    walkthroughPlaying = true
    goToWalkthroughStep(0, true)
    clearWalkthroughTimer()
    walkthroughTimer = setInterval(() => {
      if (walkthroughIndex >= walkthroughIds.length - 1) {
        clearWalkthroughTimer()
        walkthroughPlaying = false
        return
      }
      goToWalkthroughStep(walkthroughIndex + 1, true)
    }, 2500)
  }

  function toggleWalkthroughPlayPause() {
    if (!walkthroughActive) {
      startWalkthrough()
      return
    }
    if (walkthroughPlaying) {
      clearWalkthroughTimer()
      walkthroughPlaying = false
    } else {
      walkthroughPlaying = true
      if (walkthroughIndex >= walkthroughIds.length - 1) {
        goToWalkthroughStep(0, true)
      }
      clearWalkthroughTimer()
      walkthroughTimer = setInterval(() => {
        if (walkthroughIndex >= walkthroughIds.length - 1) {
          clearWalkthroughTimer()
          walkthroughPlaying = false
          return
        }
        goToWalkthroughStep(walkthroughIndex + 1, true)
      }, 2500)
    }
  }

  function stepWalkthrough(delta) {
    clearWalkthroughTimer()
    walkthroughPlaying = false
    goToWalkthroughStep(walkthroughIndex + delta, true)
  }

  function stopWalkthrough() {
    clearWalkthroughTimer()
    walkthroughActive = false
    walkthroughPlaying = false
    fitToView()
  }

  // ==================== Standalone Interactive HTML Export ====================
  async function handleExportHTML() {
    if (!hasData) return
    try {
      const currentLocale = $locale || 'zh-CN'
      const pCfg = $privacyConfig
      const maskOptions = pCfg?.enabled
        ? {
            maskText: (txt) => maskPathsInText(txt, pCfg),
            maskPath: (p) => maskLocalPath(p, pCfg, { isDir: false }),
          }
        : null
      const html = exportCallGraphHTML(session, graph, currentLocale, maskOptions)
      const slug = String(graph.meta?.packageName || graph.meta?.targetApkName || 'session')
        .replace(/[^a-zA-Z0-9._-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 48) || 'session'
      const filename = `cap-callchain-${slug}.html`

      if (typeof onExportHTML === 'function') {
        await onExportHTML({ html, filename, graph, session })
        return
      }

      const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      setTimeout(() => URL.revokeObjectURL(url), 1200)
      toast.success(translate('callGraph.toast.htmlExported'))
    } catch (err) {
      toast.error(translate('callGraph.toast.htmlExportFailed', { error: err?.message || err }))
    }
  }

  // Auto-fit when graph dimensions or data availability change
  let lastFitSig = ''
  $: fitSig = `${hasData}:${graph.width}x${graph.height}:${graph.nodes.length}:${compact}:${isZoomed}`
  $: if (viewportEl && hasData && fitSig !== lastFitSig) {
    lastFitSig = fitSig
    tick().then(() => requestAnimationFrame(fitToView))
  }

  onMount(() => {
    tick().then(() => requestAnimationFrame(fitToView))
  })

  onDestroy(() => {
    clearWalkthroughTimer()
    clearPanResetTimer()
  })
</script>

<svelte:window on:pointerup={onPointerUp} on:pointercancel={onPointerUp} />

<div class="call-graph-root" class:compact class:is-zoomed={isZoomed}>
  <!-- Top Commercial KPI & Control Bar -->
  <div class="cg-topbar">
    <div class="cg-kpi-cluster">
      <span class="kpi-chip" class:is-verified={kpis.verifiedMilestoneCount === kpis.totalMilestoneCount}>
        <Icon name="check-circle" size={12} />
        <span class="mono tabular-nums">
          {$t('callGraph.kpi.milestones', {
            verified: kpis.verifiedMilestoneCount,
            total: kpis.totalMilestoneCount,
          })}
        </span>
      </span>

      <span class="kpi-chip">
        <Icon name="link" size={12} />
        <span class="tabular-nums">
          {$t('callGraph.kpi.endpoints', { count: kpis.endpointCount })}
        </span>
      </span>

      {#if !compact}
        <span class="kpi-chip">
          <Icon name="clock" size={12} />
          <span class="mono tabular-nums">
            {$t('callGraph.kpi.elapsed', { val: formatDurationMs(kpis.elapsedMs) })}
          </span>
        </span>

        <span class="kpi-chip">
          <Icon name="zap" size={12} />
          <span class="mono tabular-nums">
            {$t('callGraph.kpi.tokens', { val: formatCompactTokens(kpis.totalTokens) })}
          </span>
        </span>
      {/if}

      {#if kpis.deploymentReady}
        <span class="kpi-badge badge-success">
          <Icon name="shield-check" size={12} />
          <span>{$t('callGraph.kpi.deployReady')}</span>
        </span>
      {:else if kpis.blockedCount > 0}
        <span class="kpi-badge badge-warning">
          <Icon name="alert-triangle" size={12} />
          <span>{$t('callGraph.kpi.blocked', { count: kpis.blockedCount })}</span>
        </span>
      {:else if hasData}
        <span class="kpi-badge badge-info">
          <Icon name="activity" size={12} />
          <span>{$t('callGraph.kpi.deployPending')}</span>
        </span>
      {/if}
    </div>

    <!-- Center Phase Layer Filter Pills -->
    <div class="cg-phase-pills" role="tablist" aria-label={$t('callGraph.phases.filterAria')}>
      {#each PHASE_FILTERS as item (item.phase)}
        <button
          type="button"
          role="tab"
          aria-selected={phaseFilter === item.phase}
          class="phase-pill"
          class:active={phaseFilter === item.phase}
          on:click={() => (phaseFilter = item.phase)}
        >
          {#if item.phase > 0}
            <span class="phase-dot" style="background: {item.dot};"></span>
          {/if}
          <span>{$t(item.key)}</span>
        </button>
      {/each}
    </div>

    <!-- Right Action & Zoom Controls -->
    <div class="cg-actions">
      <Button
        variant={walkthroughActive ? 'primary' : 'secondary'}
        size="xs"
        icon={walkthroughPlaying ? 'pause' : 'play'}
        disabled={!hasData}
        title={$t('callGraph.controls.replayTooltip')}
        on:click={toggleWalkthroughPlayPause}
      >
        {walkthroughPlaying ? $t('callGraph.controls.pause') : $t('callGraph.controls.replay')}
      </Button>

      <div class="zoom-group">
        <button
          type="button"
          class="zoom-btn"
          disabled={!hasData || zoom <= MIN_ZOOM}
          title={$t('callGraph.controls.zoomOut')}
          aria-label={$t('callGraph.controls.zoomOut')}
          on:click={() => stepZoom(-0.15)}
        >
          <Icon name="minus" size={12} />
        </button>
        <button
          type="button"
          class="zoom-pct mono tabular-nums"
          disabled={!hasData}
          title={$t('callGraph.controls.resetZoom')}
          on:click={resetZoom}
        >
          {Math.round(zoom * 100)}%
        </button>
        <button
          type="button"
          class="zoom-btn"
          disabled={!hasData || zoom >= MAX_ZOOM}
          title={$t('callGraph.controls.zoomIn')}
          aria-label={$t('callGraph.controls.zoomIn')}
          on:click={() => stepZoom(0.15)}
        >
          <Icon name="plus" size={12} />
        </button>
        <button
          type="button"
          class="zoom-fit"
          disabled={!hasData}
          title={$t('callGraph.controls.fitTooltip')}
          on:click={fitToView}
        >
          {$t('callGraph.controls.fitView')}
        </button>
      </div>

      <Button
        variant="secondary"
        size="xs"
        icon="download"
        disabled={!hasData}
        title={$t('callGraph.controls.exportHtmlTooltip')}
        on:click={handleExportHTML}
      >
        {compact ? $t('callGraph.controls.exportHtmlShort') : $t('callGraph.controls.exportHtml')}
      </Button>

      {#if typeof onToggleZoom === 'function'}
        <button
          type="button"
          class="pane-zoom-btn"
          class:is-zoomed={isZoomed}
          title={isZoomed ? $t('aiSwarm.zoom.restoreTooltip') : $t('aiSwarm.zoom.expandTooltip')}
          aria-label={isZoomed
            ? $t('aiSwarm.zoom.restoreTooltip')
            : $t('aiSwarm.zoom.expandPaneAria', { pane: $t('aiSwarm.zoom.switcher.graph') })}
          on:click={onToggleZoom}
        >
          <Icon name={isZoomed ? 'minimize' : 'maximize'} size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- Main Interactive Canvas + Slide-In Inspector -->
  {#if !hasData}
    <div class="cg-empty">
      <EmptyState
        icon="git-branch"
        title={$t('callGraph.empty.title')}
        description={$t('callGraph.empty.description')}
      />
    </div>
  {:else}
    <div class="cg-body">
      <div
        bind:this={viewportEl}
        class="cg-viewport"
        class:panning={isPanning}
        role="application"
        aria-label={$t('callGraph.header.title')}
        on:wheel|nonpassive={onWheel}
        on:pointerdown={onPointerDown}
        on:pointermove={onPointerMove}
        on:pointerup={onPointerUp}
        on:pointercancel={onPointerUp}
        on:lostpointercapture={onPointerUp}
      >
        <svg class="cg-svg" width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <!-- Subtle Architectural Dot Grid -->
            <pattern id="{uid}-dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <circle cx="2" cy="2" r="1.05" fill="var(--border-default)" opacity="0.72" />
            </pattern>

            <!-- Soft Commercial Card Elevation Shadow -->
            <filter id="{uid}-card-shadow" x="-10%" y="-12%" width="120%" height="132%">
              <feDropShadow dx="0" dy="4" stdDeviation="5" flood-color="#000000" flood-opacity="0.18" />
            </filter>

            <!-- Directional Arrowhead Markers -->
            <marker id="{uid}-arr-verified" viewBox="0 0 10 10" refX="8.8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
              <path d="M 0 1.4 L 10 5 L 0 8.6 z" fill="var(--status-success)" />
            </marker>
            <marker id="{uid}-arr-active" viewBox="0 0 10 10" refX="8.8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
              <path d="M 0 1.4 L 10 5 L 0 8.6 z" fill="var(--accent)" />
            </marker>
            <marker id="{uid}-arr-blocked" viewBox="0 0 10 10" refX="8.8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
              <path d="M 0 1.4 L 10 5 L 0 8.6 z" fill="var(--status-warning)" />
            </marker>
            <marker id="{uid}-arr-pending" viewBox="0 0 10 10" refX="8.8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1.4 L 10 5 L 0 8.6 z" fill="var(--text-faint)" />
            </marker>
            <marker id="{uid}-arr-hl" viewBox="0 0 10 10" refX="8.8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="var(--accent)" />
            </marker>
          </defs>

          <!-- Background Dot Grid Hit Canvas -->
          <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
          <rect
            x="0"
            y="0"
            width="100%"
            height="100%"
            fill="url(#{uid}-dot-grid)"
            on:click={handleCanvasBackgroundClick}
          />

          <g
            class="cg-world"
            class:smooth-transform={!isPanning}
            transform="translate({panX}, {panY}) scale({zoom})"
          >
            <!-- 4 Horizontal Architectural Phase Swimlanes -->
            {#each graph.columns as col (col.phase)}
              {@const colDim = phaseFilter > 0 && phaseFilter !== col.phase}
              <g class="cg-swimlane" style="opacity: {colDim ? 0.28 : 1};">
                <rect
                  x={col.x}
                  y={col.y}
                  width={col.w}
                  height={col.h}
                  rx="14"
                  fill="var(--bg-surface)"
                  fill-opacity="0.72"
                  stroke={phaseFilter === col.phase ? toneColor(col.tone) : 'var(--border-subtle)'}
                  stroke-width={phaseFilter === col.phase ? 1.4 : 1}
                />
                <!-- Header Band -->
                <rect
                  x={col.x}
                  y={col.y}
                  width={col.w}
                  height="54"
                  rx="14"
                  fill={toneBg(col.tone)}
                  fill-opacity="0.78"
                />
                <line
                  x1={col.x}
                  y1={col.y + 54}
                  x2={col.x + col.w}
                  y2={col.y + 54}
                  stroke="var(--border-subtle)"
                  stroke-width="1"
                />

                <!-- Live Milestone Status Dot -->
                {#if col.status === 'active'}
                  <circle cx={col.x + 18} cy={col.y + 19} r="7" fill="var(--accent)" opacity="0.22" class="node-pulse-ring" />
                {/if}
                <circle cx={col.x + 18} cy={col.y + 19} r="4.2" fill={statusColor(col.status)} />

                <!-- Phase Tag -->
                <text
                  x={col.x + 30}
                  y={col.y + 22.5}
                  fill={toneColor(col.tone)}
                  font-size="10"
                  font-weight="700"
                  letter-spacing="0.06em"
                  font-family="var(--font-mono)"
                >
                  {col.tag}
                </text>

                <!-- Node Count Chip -->
                <rect
                  x={col.x + col.w - 36}
                  y={col.y + 10}
                  width="24"
                  height="18"
                  rx="9"
                  fill="var(--bg-app)"
                  fill-opacity="0.75"
                  stroke="var(--border-subtle)"
                  stroke-width="1"
                />
                <text
                  x={col.x + col.w - 24}
                  y={col.y + 22.5}
                  text-anchor="middle"
                  fill="var(--text-secondary)"
                  font-size="10"
                  font-weight="600"
                  font-family="var(--font-mono)"
                >
                  {col.nodeCount}
                </text>

                <!-- Column Title -->
                <text
                  x={col.x + 14}
                  y={col.y + 42}
                  fill="var(--text-primary)"
                  font-size="12"
                  font-weight="600"
                  font-family="var(--font-sans)"
                >
                  {columnTitle(col, $t)}
                </text>
              </g>
            {/each}

            <!-- Directed Cubic Bézier Data-Flow Edges -->
            {#each graph.edges as edge (edge.id)}
              {@const edgeLabel = edgeDisplayLabel(edge, $t)}
              {@const pillW = measurePillWidth(edgeLabel)}
              {@const isSel = selectedEdgeId === edge.id}
              {@const isHov = hoveredEdgeId === edge.id}
              {@const isCausalHl = causalHL ? causalHL.edges.has(edge.id) : false}
              {@const isFocused = isSel || isHov || isCausalHl}
              {@const isDim = edgePhaseDimmed(edge) || (causalHL && !isCausalHl && !isSel && !isHov)}
              {@const baseStroke = isSel || isHov
                ? 'var(--accent)'
                : edge.status === 'verified'
                  ? 'var(--status-success)'
                  : edge.status === 'active'
                    ? 'var(--accent)'
                    : edge.status === 'blocked'
                      ? 'var(--status-warning)'
                      : 'var(--border-strong)'}
              <g
                class="cg-edge"
                data-edge-id={edge.id}
                role="button"
                tabindex="0"
                aria-label={edgeLabel}
                style="opacity: {isDim ? 0.16 : 1};"
                on:mouseenter={() => (hoveredEdgeId = edge.id)}
                on:mouseleave={() => { if (hoveredEdgeId === edge.id) hoveredEdgeId = '' }}
                on:click|stopPropagation={() => selectEdge(edge)}
                on:keydown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    selectEdge(edge, { ignorePan: true })
                  }
                }}
              >
                <!-- Wide Hit Target -->
                <path d={edge.pathD} fill="none" stroke="transparent" stroke-width="16" pointer-events="stroke" />

                <!-- Base Curve -->
                <path
                  d={edge.pathD}
                  fill="none"
                  stroke={baseStroke}
                  stroke-width={isFocused ? 2.25 : 1.5}
                  stroke-dasharray={edge.status === 'blocked' ? '6 5' : 'none'}
                  marker-end={edgeMarkerUrl(edge, isSel || isHov)}
                  pointer-events="stroke"
                />

                <!-- Animated Flowing Pulse for Verified & Active Paths -->
                {#if edge.status === 'verified' || edge.status === 'active'}
                  <path
                    class="edge-flow-pulse"
                    d={edge.pathD}
                    fill="none"
                    stroke={edge.status === 'verified' ? 'var(--status-success)' : 'var(--accent)'}
                    stroke-width={isFocused ? 2.6 : 2}
                    stroke-linecap="round"
                    opacity={isFocused ? 0.96 : 0.72}
                  />
                {/if}

                <!-- Clickable Midpoint Label Pill -->
                {#if edgeLabel}
                  <rect
                    x={edge.labelX - pillW / 2}
                    y={edge.labelY - 10}
                    width={pillW}
                    height="20"
                    rx="10"
                    fill="var(--bg-elevated)"
                    stroke={isFocused ? baseStroke : 'var(--border-default)'}
                    stroke-width={isFocused ? 1.3 : 1}
                    pointer-events="all"
                  />
                  <text
                    x={edge.labelX}
                    y={edge.labelY + 3.5}
                    text-anchor="middle"
                    fill={isFocused ? baseStroke : 'var(--text-secondary)'}
                    font-size="9.8"
                    font-weight={isFocused ? '600' : '500'}
                    font-family="var(--font-mono)"
                  >
                    {trunc(edgeLabel, 22)}
                  </text>
                {/if}
              </g>
            {/each}

            <!-- Commercial-Grade Declarative SVG Node Cards -->
            {#each graph.nodes as node (node.id)}
              {@const isSel = selectedNodeId === node.id}
              {@const isWt = walkthroughActive && activeWalkthroughNodeId === node.id}
              {@const isHov = hoveredNodeId === node.id}
              {@const isCausalHl = causalHL ? causalHL.nodes.has(node.id) : false}
              {@const isDim = nodePhaseDimmed(node) || (causalHL && !isCausalHl && !selectedEdgeId)}
              {@const stColor = statusColor(node.status)}
              {@const stBg = statusBg(node.status)}
              {@const safeNodeTitle = maskPathsInText(node.title, $privacyConfig)}
              {@const safeNodeSubtitle = maskPathsInText(node.subtitle, $privacyConfig)}
              {@const subLines = splitTwoLines(safeNodeSubtitle, 29)}
              {@const catLabel = $t(`callGraph.categories.${node.category}`)}
              <g
                class="cg-node"
                data-node-id={node.id}
                role="button"
                tabindex="0"
                aria-label={`${catLabel}: ${safeNodeTitle}`}
                style="opacity: {isDim ? 0.22 : 1};"
                on:mouseenter={() => (hoveredNodeId = node.id)}
                on:mouseleave={() => { if (hoveredNodeId === node.id) hoveredNodeId = '' }}
                on:click|stopPropagation={() => selectNode(node)}
                on:dblclick|stopPropagation={() => openNodeExpanded(node)}
                on:keydown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    selectNode(node, { ignorePan: true })
                  }
                }}
              >
                <!-- Selection / Walkthrough Aura Ring (always mounted for stable dblclick target) -->
                <rect
                  class="cg-node-aura"
                  x={node.x - 4.5}
                  y={node.y - 4.5}
                  width={node.w + 9}
                  height={node.h + 9}
                  rx="15.5"
                  fill="none"
                  stroke="var(--accent)"
                  stroke-width="2"
                  opacity={isSel || isWt ? (isWt ? 0.72 : 0.44) : 0}
                  pointer-events="none"
                />

                <!-- Card Surface (solid full-card hit target) -->
                <rect
                  class="cg-node-surface"
                  x={node.x}
                  y={node.y}
                  width={node.w}
                  height={node.h}
                  rx="12"
                  fill="var(--bg-elevated)"
                  stroke={isSel || isWt ? 'var(--accent)' : isHov || isCausalHl ? stColor : 'var(--border-default)'}
                  stroke-width={isSel || isWt ? 2 : isHov ? 1.5 : 1.1}
                  filter="url(#{uid}-card-shadow)"
                  pointer-events="all"
                />

                <!-- Left Status Accent Stripe -->
                <rect
                  x={node.x + 1.5}
                  y={node.y + 10}
                  width="4"
                  height={node.h - 20}
                  rx="2"
                  fill={stColor}
                />

                <!-- Top-Left Category Glyph & Pill -->
                <g
                  transform="translate({node.x + 13}, {node.y + 11}) scale(0.54)"
                  fill="none"
                  stroke={stColor}
                  stroke-width="2.1"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <path d={CATEGORY_GLYPH[node.category] || CATEGORY_GLYPH.apk_target} />
                </g>

                <text
                  x={node.x + 30}
                  y={node.y + 21.5}
                  fill={stColor}
                  font-size="9.5"
                  font-weight="700"
                  letter-spacing="0.04em"
                  font-family="var(--font-mono)"
                >
                  {trunc(catLabel, 20)}
                </text>

                <!-- Top-Right Status Indicator -->
                {#if node.status === 'verified'}
                  <circle cx={node.x + node.w - 17} cy={node.y + 18} r="7.5" fill={stBg} stroke={stColor} stroke-width="1.2" />
                  <path
                    d="M {node.x + node.w - 20.5} {node.y + 18.2} l 2.3 2.3 l 4.8 -4.8"
                    fill="none"
                    stroke={stColor}
                    stroke-width="1.7"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                {:else if node.status === 'active'}
                  <circle cx={node.x + node.w - 17} cy={node.y + 18} r="8" fill="var(--accent)" opacity="0.22" class="node-pulse-ring" />
                  <circle cx={node.x + node.w - 17} cy={node.y + 18} r="4.2" fill="var(--accent)" />
                {:else if node.status === 'blocked'}
                  <circle cx={node.x + node.w - 17} cy={node.y + 18} r="7.5" fill={stBg} stroke="var(--status-warning)" stroke-width="1.3" />
                  <line x1={node.x + node.w - 17} y1={node.y + 14.3} x2={node.x + node.w - 17} y2={node.y + 18.6} stroke="var(--status-warning)" stroke-width="1.7" stroke-linecap="round" />
                  <circle cx={node.x + node.w - 17} cy={node.y + 21.3} r="1" fill="var(--status-warning)" />
                {:else}
                  <circle cx={node.x + node.w - 17} cy={node.y + 18} r="5.5" fill="none" stroke="var(--border-strong)" stroke-width="1.4" />
                {/if}

                <!-- Crisp Primary Title -->
                <text
                  x={node.x + 14}
                  y={node.y + 42}
                  fill="var(--text-primary)"
                  font-size="12.5"
                  font-weight="650"
                  font-family="var(--font-sans)"
                >
                  {trunc(safeNodeTitle, 24)}
                </text>

                <!-- 1-2 Line Subtitle / Telemetry -->
                {#if subLines[0]}
                  <text
                    x={node.x + 14}
                    y={node.y + 59}
                    fill="var(--text-secondary)"
                    font-size="10.2"
                    font-family="var(--font-mono)"
                  >
                    {subLines[0]}
                  </text>
                {/if}
                {#if subLines[1]}
                  <text
                    x={node.x + 14}
                    y={node.y + 72.5}
                    fill="var(--text-muted)"
                    font-size="9.8"
                    font-family="var(--font-mono)"
                  >
                    {subLines[1]}
                  </text>
                {/if}

                <!-- Footer Metadata Strip -->
                <line
                  x1={node.x + 12}
                  y1={node.y + 79}
                  x2={node.x + node.w - 12}
                  y2={node.y + 79}
                  stroke="var(--border-subtle)"
                  stroke-width="1"
                />

                <text
                  x={node.x + 14}
                  y={node.y + 91.5}
                  fill="var(--text-muted)"
                  font-size="9.2"
                  font-family="var(--font-mono)"
                >
                  {$t(`callGraph.status.${node.status}`)}
                  {#if node.metrics.evidenceCount > 0}
                    {' · '}{$t('callGraph.nodeMeta.evidenceCount', { count: node.metrics.evidenceCount })}
                  {:else if node.metrics.toolCount > 0}
                    {' · '}{$t('callGraph.nodeMeta.toolCount', { count: node.metrics.toolCount })}
                  {/if}
                </text>

                {#if node.metricTag}
                  {@const tagW = Math.min(76, Math.max(36, node.metricTag.length * 6.2 + 12))}
                  <rect
                    x={node.x + node.w - tagW - 10}
                    y={node.y + 81.5}
                    width={tagW}
                    height="13.5"
                    rx="4"
                    fill={stBg}
                  />
                  <text
                    x={node.x + node.w - tagW / 2 - 10}
                    y={node.y + 91}
                    text-anchor="middle"
                    fill={stColor}
                    font-size="8.8"
                    font-weight="700"
                    font-family="var(--font-mono)"
                  >
                    {trunc(node.metricTag, 11)}
                  </text>
                {/if}
              </g>
            {/each}
          </g>
        </svg>

        <!-- Bottom-Left Subtle Legend & Pan Hint -->
        <div class="cg-legend-bar">
          <span class="leg-item"><span class="leg-dot" style="background: var(--status-success);"></span>{$t('callGraph.legend.verified')}</span>
          <span class="leg-item"><span class="leg-dot" style="background: var(--accent);"></span>{$t('callGraph.legend.active')}</span>
          <span class="leg-item"><span class="leg-dot" style="background: var(--status-warning);"></span>{$t('callGraph.legend.blocked')}</span>
          <span class="leg-item"><span class="leg-dot" style="background: var(--text-faint);"></span>{$t('callGraph.legend.pending')}</span>
          {#if !compact}
            <span class="leg-sep" aria-hidden="true">·</span>
            <span class="leg-hint">{$t('callGraph.controls.panHint')}</span>
          {/if}
        </div>

        <!-- Floating Walkthrough Playback Pill -->
        {#if walkthroughActive && walkthroughIds.length > 0}
          <div class="cg-walkthrough-bar" role="region" aria-label={$t('callGraph.walkthrough.ariaLabel')}>
            <div class="wt-info">
              <span class="wt-dot" class:playing={walkthroughPlaying}></span>
              <span class="wt-step mono tabular-nums">
                {$t('callGraph.walkthrough.stepBadge', {
                  current: walkthroughIndex + 1,
                  total: walkthroughIds.length,
                })}
              </span>
              {#if activeWalkthroughNode}
                <span class="wt-title truncate">
                  {$t(`callGraph.categories.${activeWalkthroughNode.category}`)} ({maskPathsInText(activeWalkthroughNode.title, $privacyConfig)})
                </span>
              {/if}
            </div>

            <div class="wt-progress-track" aria-hidden="true">
              <div
                class="wt-progress-fill"
                style="width: {Math.round(((walkthroughIndex + 1) / walkthroughIds.length) * 100)}%;"
              ></div>
            </div>

            <div class="wt-controls">
              <button type="button" class="wt-btn" on:click={() => stepWalkthrough(-1)}>
                <Icon name="chevron-left" size={12} />
                <span>{$t('callGraph.controls.prev')}</span>
              </button>
              <button type="button" class="wt-btn wt-primary" on:click={toggleWalkthroughPlayPause}>
                <Icon name={walkthroughPlaying ? 'pause' : 'play'} size={12} />
                <span>{walkthroughPlaying ? $t('callGraph.controls.pause') : $t('callGraph.controls.resume')}</span>
              </button>
              <button type="button" class="wt-btn" on:click={() => stepWalkthrough(1)}>
                <span>{$t('callGraph.controls.next')}</span>
                <Icon name="chevron-right" size={12} />
              </button>
              <button
                type="button"
                class="wt-icon-btn"
                title={$t('callGraph.controls.close')}
                aria-label={$t('callGraph.controls.close')}
                on:click={stopWalkthrough}
              >
                <Icon name="x" size={13} />
              </button>
            </div>
          </div>
        {/if}
      </div>

      <!-- Slide-In Right Evidence Inspector Panel (Standard Drawer or Wide Reading Overlay) -->
      {#if inspectorOpen && (selectedNode || selectedEdge)}
        <aside
          class="cg-inspector"
          class:is-wide={inspectorWide}
          aria-label={$t(selectedEdge ? 'callGraph.inspector.edgeTitle' : 'callGraph.inspector.nodeTitle')}
        >
          <div class="ins-header">
            <div class="ins-header-meta">
              <div class="ins-badges">
                <span class="ins-cat-icon" style="color: {statusColor((selectedEdge || selectedNode).status)};">
                  <Icon name={selectedEdge ? 'git-branch' : categoryIcon(selectedNode.category)} size={13} />
                </span>
                <span class="ins-phase mono">
                  {$t('callGraph.inspector.phaseBadge', { phase: selectedEdge ? selectedEdge.phase : selectedNode.phase })}
                </span>
                <span
                  class="ins-status-pill"
                  style="color: {statusColor((selectedEdge || selectedNode).status)}; background: {statusBg((selectedEdge || selectedNode).status)};"
                >
                  {$t(`callGraph.status.${(selectedEdge || selectedNode).status}`)}
                </span>
              </div>
              <h3 class="ins-title">
                {#if selectedEdge}
                  {edgeDisplayLabel(selectedEdge, $t)}
                {:else}
                  {maskPathsInText(selectedNode.title, $privacyConfig)}
                {/if}
              </h3>
              {#if selectedNode?.subtitle}
                <p class="ins-subtitle mono">{maskPathsInText(selectedNode.subtitle, $privacyConfig)}</p>
              {/if}
            </div>

            <div class="ins-header-actions">
              <button
                type="button"
                class="ins-ctrl-btn"
                class:active={inspectorWide}
                title={inspectorWide ? $t('callGraph.inspector.narrowTooltip') : $t('callGraph.inspector.widenTooltip')}
                aria-label={inspectorWide ? $t('callGraph.inspector.narrowInspector') : $t('callGraph.inspector.widenInspector')}
                on:click={() => (inspectorWide = !inspectorWide)}
              >
                <Icon name={inspectorWide ? 'minimize' : 'maximize'} size={12} />
                <span>{inspectorWide ? $t('callGraph.inspector.narrowInspector') : $t('callGraph.inspector.widenInspector')}</span>
              </button>

              <button
                type="button"
                class="ins-close-btn"
                title={$t('callGraph.inspector.closeAria')}
                aria-label={$t('callGraph.inspector.closeAria')}
                on:click={closeInspector}
              >
                <Icon name="x" size={14} />
              </button>
            </div>
          </div>

          <!-- Compact Inspector Action Bar: Item Counts + 1-Click Expand All / Collapse All -->
          {#if (selectedNode && (nodeEvidence.length > 0 || nodeToolCalls.length > 0 || nodeArtifacts.length > 0 || connectedEdgeCount > 0)) || (selectedEdge && (edgeSrcEvidence.length > 0 || edgeDstEvidence.length > 0))}
            <div class="ins-action-bar">
              <div class="ins-count-strip mono tabular-nums">
                {#if selectedNode}
                  {#if hasActiveFilter}
                    <span>
                      {$t('callGraph.inspector.filterCount', {
                        matched: filteredEvidence.length + filteredToolCalls.length,
                        total: totalFilterableItems,
                      })}
                    </span>
                  {:else}
                    {#if nodeEvidence.length > 0}
                      <span>{$t('callGraph.nodeMeta.evidenceCount', { count: nodeEvidence.length })}</span>
                    {/if}
                    {#if nodeToolCalls.length > 0}
                      <span>{$t('callGraph.nodeMeta.toolCount', { count: nodeToolCalls.length })}</span>
                    {/if}
                    {#if nodeArtifacts.length > 0}
                      <span>{$t('callGraph.nodeMeta.artifactCount', { count: nodeArtifacts.length })}</span>
                    {/if}
                  {/if}
                {:else if selectedEdge}
                  <span>
                    {$t('callGraph.nodeMeta.evidenceCount', { count: edgeSrcEvidence.length + edgeDstEvidence.length })}
                  </span>
                {/if}
              </div>

              <button
                type="button"
                class="ins-expand-all-btn"
                on:click={toggleExpandAllVisible}
              >
                <Icon name={allVisibleExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
                <span>{allVisibleExpanded ? $t('callGraph.inspector.collapseAll') : $t('callGraph.inspector.expandAll')}</span>
              </button>
            </div>
          {/if}

          <!-- Smart Filter Bar (shown when selected node has >= 4 total items across evidence + tool calls) -->
          {#if showFilterBar}
            <div class="ins-filter-bar">
              <div class="ins-search-wrap">
                <span class="ins-search-icon" aria-hidden="true">
                  <Icon name="search" size={12} />
                </span>
                <input
                  type="search"
                  class="ins-search-input"
                  placeholder={$t('callGraph.inspector.searchPlaceholder')}
                  bind:value={filterQuery}
                  on:input={() => {
                    evidenceVisibleLimit = PAGE_SIZE
                    toolVisibleLimit = PAGE_SIZE
                  }}
                />
                {#if filterQuery}
                  <button
                    type="button"
                    class="ins-search-clear"
                    title={$t('callGraph.inspector.clearSearch')}
                    aria-label={$t('callGraph.inspector.clearSearch')}
                    on:click={() => {
                      filterQuery = ''
                      evidenceVisibleLimit = PAGE_SIZE
                      toolVisibleLimit = PAGE_SIZE
                    }}
                  >
                    <Icon name="x" size={11} />
                  </button>
                {/if}
              </div>

              {#if distinctKindChips.length > 2}
                <div class="ins-kind-chips" role="tablist" aria-label={$t('callGraph.inspector.evidenceAccordion')}>
                  {#each distinctKindChips as chip (chip.id)}
                    <button
                      type="button"
                      role="tab"
                      aria-selected={kindFilter === chip.id}
                      class="kind-chip"
                      class:active={kindFilter === chip.id}
                      on:click={() => selectKindChip(chip.id)}
                    >
                      <span>{kindLabel(chip.id, $t)}</span>
                      <span class="kind-chip-cnt mono tabular-nums">{chip.count}</span>
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}

          <div class="ins-scroll">
            {#if selectedEdge}
              <!-- Edge Inspector View -->
              <div class="ins-section">
                <div class="ins-sec-label">
                  <Icon name="arrow-right" size={12} />
                  <span>{$t('callGraph.inspector.edgeFlowSection')}</span>
                </div>
                <div class="edge-handoff-card">
                  <button
                    type="button"
                    class="handoff-node-btn"
                    on:click={() => selectedEdgeSrc && selectNode(selectedEdgeSrc, { ignorePan: true, focusViewport: true })}
                  >
                    <span class="handoff-dir">{$t('callGraph.inspector.upstreamLabel')}</span>
                    <span class="handoff-name">{maskPathsInText(selectedEdgeSrc?.title || selectedEdge.from, $privacyConfig)}</span>
                  </button>
                  <span class="handoff-arrow" aria-hidden="true">
                    <Icon name="arrow-right" size={13} />
                  </span>
                  <button
                    type="button"
                    class="handoff-node-btn"
                    on:click={() => selectedEdgeDst && selectNode(selectedEdgeDst, { ignorePan: true, focusViewport: true })}
                  >
                    <span class="handoff-dir">{$t('callGraph.inspector.downstreamLabel')}</span>
                    <span class="handoff-name">{maskPathsInText(selectedEdgeDst?.title || selectedEdge.to, $privacyConfig)}</span>
                  </button>
                </div>
              </div>

              {#if selectedEdge.latencyMs > 0}
                <div class="ins-metrics-grid">
                  <div class="metric-box">
                    <span class="metric-label">{$t('callGraph.inspector.latencyLabel')}</span>
                    <span class="metric-val mono tabular-nums">{formatDurationMs(selectedEdge.latencyMs)}</span>
                  </div>
                </div>
              {/if}

              {#if selectedEdge.detail}
                <div class="ins-section">
                  <div class="ins-sec-label">
                    <Icon name="file-text" size={12} />
                    <span>{$t('callGraph.inspector.summarySection')}</span>
                  </div>
                  <p class="ins-summary">{maskPathsInText(selectedEdge.detail, $privacyConfig)}</p>
                </div>
              {/if}

              <!-- Expandable Source Node Linked Evidence -->
              {#if selectedEdgeSrc}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.edgeSrc}
                      on:click={() => toggleSection('edgeSrc')}
                    >
                      <Icon name={sectionsOpen.edgeSrc ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="layers" size={12} />
                      <span class="sec-acc-title truncate">
                        {$t('callGraph.inspector.edgeSourceEvidence', { count: edgeSrcEvidence.length })}
                      </span>
                    </button>
                    <button
                      type="button"
                      class="mini-action-btn"
                      on:click={() => selectNode(selectedEdgeSrc, { ignorePan: true, focusViewport: true })}
                    >
                      <span>{$t('callGraph.inspector.jumpToNode')}</span>
                      <Icon name="arrow-right" size={11} />
                    </button>
                  </div>
                  {#if sectionsOpen.edgeSrc}
                    <div class="sec-acc-body">
                      {#if edgeSrcEvidence.length === 0}
                        <p class="ins-muted-note">{$t('callGraph.inspector.edgeNoLinkedEvidence')}</p>
                      {:else}
                        <div class="evidence-list">
                          {#each edgeSrcEvidence.slice(0, 10) as ev, idx (`es-${ev.id}-${idx}`)}
                            {@const key = evItemKey(`edge-src-${selectedEdge.id}`, ev, idx)}
                            {@const isOpen = Boolean(expandedEvidenceKeys[key])}
                            <div class="acc-card" class:is-open={isOpen}>
                              <div class="acc-head-bar">
                                <button
                                  type="button"
                                  class="acc-trigger"
                                  aria-expanded={isOpen}
                                  on:click={() => toggleEvidenceItem(key)}
                                >
                                  <span class="acc-chevron">
                                    <Icon name={isOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                                  </span>
                                  <span class="acc-head-content">
                                    <span class="acc-head-top">
                                      <span class="ev-kind mono" style="color: {kindColor(ev.kind)}; background: {kindBg(ev.kind)};">
                                        {kindLabel(ev.kind, $t)}
                                      </span>
                                      <span class="ev-title">{maskPathsInText(ev.title, $privacyConfig)}</span>
                                    </span>
                                    {#if !isOpen}
                                      <span class="acc-preview mono">{oneLinePreview(maskPathsInText(ev.value, $privacyConfig), 84)}</span>
                                    {/if}
                                  </span>
                                </button>
                                <button
                                  type="button"
                                  class="row-copy-btn"
                                  title={$t('callGraph.inspector.copyBtn')}
                                  aria-label={$t('callGraph.inspector.copyBtn')}
                                  on:click={() => copyToClipboard(maskPathsInText(ev.value, $privacyConfig), $t('callGraph.toast.copied'))}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                              </div>
                              {#if isOpen}
                                <div class="acc-body">
                                  <pre class="ins-code mono">{maskPathsInText(ev.value, $privacyConfig)}</pre>
                                  {#if ev.evidence}
                                    <div class="ev-note">{maskPathsInText(ev.evidence, $privacyConfig)}</div>
                                  {/if}
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}

              <!-- Expandable Target Node Linked Evidence -->
              {#if selectedEdgeDst}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.edgeDst}
                      on:click={() => toggleSection('edgeDst')}
                    >
                      <Icon name={sectionsOpen.edgeDst ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="layers" size={12} />
                      <span class="sec-acc-title truncate">
                        {$t('callGraph.inspector.edgeTargetEvidence', { count: edgeDstEvidence.length })}
                      </span>
                    </button>
                    <button
                      type="button"
                      class="mini-action-btn"
                      on:click={() => selectNode(selectedEdgeDst, { ignorePan: true, focusViewport: true })}
                    >
                      <span>{$t('callGraph.inspector.jumpToNode')}</span>
                      <Icon name="arrow-right" size={11} />
                    </button>
                  </div>
                  {#if sectionsOpen.edgeDst}
                    <div class="sec-acc-body">
                      {#if edgeDstEvidence.length === 0}
                        <p class="ins-muted-note">{$t('callGraph.inspector.edgeNoLinkedEvidence')}</p>
                      {:else}
                        <div class="evidence-list">
                          {#each edgeDstEvidence.slice(0, 10) as ev, idx (`ed-${ev.id}-${idx}`)}
                            {@const key = evItemKey(`edge-dst-${selectedEdge.id}`, ev, idx)}
                            {@const isOpen = Boolean(expandedEvidenceKeys[key])}
                            <div class="acc-card" class:is-open={isOpen}>
                              <div class="acc-head-bar">
                                <button
                                  type="button"
                                  class="acc-trigger"
                                  aria-expanded={isOpen}
                                  on:click={() => toggleEvidenceItem(key)}
                                >
                                  <span class="acc-chevron">
                                    <Icon name={isOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                                  </span>
                                  <span class="acc-head-content">
                                    <span class="acc-head-top">
                                      <span class="ev-kind mono" style="color: {kindColor(ev.kind)}; background: {kindBg(ev.kind)};">
                                        {kindLabel(ev.kind, $t)}
                                      </span>
                                      <span class="ev-title">{maskPathsInText(ev.title, $privacyConfig)}</span>
                                    </span>
                                    {#if !isOpen}
                                      <span class="acc-preview mono">{oneLinePreview(maskPathsInText(ev.value, $privacyConfig), 84)}</span>
                                    {/if}
                                  </span>
                                </button>
                                <button
                                  type="button"
                                  class="row-copy-btn"
                                  title={$t('callGraph.inspector.copyBtn')}
                                  aria-label={$t('callGraph.inspector.copyBtn')}
                                  on:click={() => copyToClipboard(maskPathsInText(ev.value, $privacyConfig), $t('callGraph.toast.copied'))}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                              </div>
                              {#if isOpen}
                                <div class="acc-body">
                                  <pre class="ins-code mono">{maskPathsInText(ev.value, $privacyConfig)}</pre>
                                  {#if ev.evidence}
                                    <div class="ev-note">{maskPathsInText(ev.evidence, $privacyConfig)}</div>
                                  {/if}
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}
            {:else if selectedNode}
              <!-- Node Telemetry Strip -->
              <div class="ins-metrics-grid" class:wide-grid={inspectorWide}>
                <div class="metric-box">
                  <span class="metric-label">{$t('callGraph.inspector.roleLabel')}</span>
                  <span class="metric-val mono truncate">{selectedNode.role}</span>
                </div>
                <div class="metric-box">
                  <span class="metric-label">{$t('callGraph.inspector.modelLabel')}</span>
                  <span class="metric-val mono truncate">{selectedNode.metrics.model || '—'}</span>
                </div>
                <div class="metric-box">
                  <span class="metric-label">{$t('callGraph.inspector.confidenceLabel')}</span>
                  <span class="metric-val mono tabular-nums">
                    {selectedNode.metrics.confidence > 0 ? `${selectedNode.metrics.confidence}%` : '—'}
                  </span>
                </div>
                <div class="metric-box">
                  <span class="metric-label">{$t('callGraph.inspector.durationLabel')}</span>
                  <span class="metric-val mono tabular-nums">{formatDurationMs(selectedNode.metrics.durationMs)}</span>
                </div>
              </div>

              <!-- Blocker Alert -->
              {#if selectedNode.blockerReason}
                <div class="ins-blocker-box">
                  <div class="ins-sec-label blocker-title">
                    <Icon name="alert-triangle" size={12} />
                    <span>{$t('callGraph.inspector.blockerLabel')}</span>
                  </div>
                  <p class="ins-summary">{maskPathsInText(selectedNode.blockerReason, $privacyConfig)}</p>
                </div>
              {/if}

              <!-- Executive Detail Summary -->
              {#if selectedNode.summary}
                <div class="ins-section">
                  <div class="ins-sec-label">
                    <Icon name="sparkles" size={12} />
                    <span>{$t('callGraph.inspector.summarySection')}</span>
                  </div>
                  <p class="ins-summary">{maskPathsInText(selectedNode.summary, $privacyConfig)}</p>
                </div>
              {/if}

              <!-- Recovered Algorithm / Formula -->
              {#if selectedNode.formula}
                <div class="ins-section">
                  <div class="ins-sec-head">
                    <span class="ins-sec-label">
                      <Icon name="code" size={12} />
                      <span>{$t('callGraph.inspector.formulaSection')}</span>
                    </span>
                    <button
                      type="button"
                      class="mini-action-btn"
                      on:click={() => copyToClipboard(maskPathsInText(selectedNode.formula, $privacyConfig), $t('callGraph.toast.copied'))}
                    >
                      <Icon name="copy" size={11} />
                      <span>{$t('callGraph.inspector.copyBtn')}</span>
                    </button>
                  </div>
                  <pre class="ins-code mono">{maskPathsInText(selectedNode.formula, $privacyConfig)}</pre>
                </div>
              {/if}

              <!-- Collapsible Verified Endpoints -->
              {#if nodeEndpoints.length > 0 && !normalizedQuery}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.endpoints}
                      on:click={() => toggleSection('endpoints')}
                    >
                      <Icon name={sectionsOpen.endpoints ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="globe" size={12} />
                      <span class="sec-acc-title">{$t('callGraph.inspector.endpointsSection', { count: nodeEndpoints.length })}</span>
                    </button>
                  </div>
                  {#if sectionsOpen.endpoints}
                    <div class="sec-acc-body">
                      <div class="copy-list">
                        {#each nodeEndpoints as ep, idx (`ep-${idx}`)}
                          <div class="copy-row">
                            <code class="mono truncate" title={ep}>{ep}</code>
                            <button
                              type="button"
                              class="row-copy-btn"
                              title={$t('callGraph.inspector.copyBtn')}
                              aria-label={$t('callGraph.inspector.copyBtn')}
                              on:click={() => copyToClipboard(ep, $t('callGraph.toast.copied'))}
                            >
                              <Icon name="copy" size={11} />
                            </button>
                          </div>
                        {/each}
                      </div>
                    </div>
                  {/if}
                </div>
              {/if}

              <!-- 1. Collapsible Section Accordion: Evidence Details (N) -->
              {#if kindFilter !== 'tool'}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.evidence}
                      on:click={() => toggleSection('evidence')}
                    >
                      <Icon name={sectionsOpen.evidence ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="layers" size={12} />
                      <span class="sec-acc-title">{$t('callGraph.inspector.evidenceAccordion')}</span>
                      <span class="sec-count-badge mono tabular-nums">
                        {hasActiveFilter ? `${filteredEvidence.length}/${nodeEvidence.length}` : nodeEvidence.length}
                      </span>
                    </button>
                  </div>

                  {#if sectionsOpen.evidence}
                    <div class="sec-acc-body">
                      {#if nodeEvidence.length === 0}
                        <p class="ins-muted-note">{$t('callGraph.inspector.noEvidence')}</p>
                      {:else if filteredEvidence.length === 0}
                        <div class="ins-empty-filter">
                          <p class="ins-muted-note">{$t('callGraph.inspector.noFilterMatches')}</p>
                          <button type="button" class="mini-action-btn" on:click={resetNodeFilter}>
                            {$t('callGraph.inspector.resetFilter')}
                          </button>
                        </div>
                      {:else}
                        <div class="evidence-list">
                          {#each visibleEvidence as ev, idx (`${ev.id}-${idx}`)}
                            {@const evKey = evItemKey(selectedNode.id, ev, idx)}
                            {@const isEvOpen = Boolean(expandedEvidenceKeys[evKey])}
                            <div class="acc-card" class:is-open={isEvOpen}>
                              <div class="acc-head-bar">
                                <button
                                  type="button"
                                  class="acc-trigger"
                                  aria-expanded={isEvOpen}
                                  on:click={() => toggleEvidenceItem(evKey)}
                                >
                                  <span class="acc-chevron">
                                    <Icon name={isEvOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                                  </span>
                                  <span class="acc-head-content">
                                    <span class="acc-head-top">
                                      <span
                                        class="ev-kind mono"
                                        style="color: {kindColor(ev.kind)}; background: {kindBg(ev.kind)};"
                                      >
                                        {kindLabel(ev.kind, $t)}
                                      </span>
                                      <span class="ev-title">{maskPathsInText(ev.title, $privacyConfig)}</span>
                                      {#if ev.revision > 0}
                                        <span class="ev-rev-pill mono">
                                          {$t('callGraph.inspector.revisionLabel', { rev: ev.revision })}
                                        </span>
                                      {/if}
                                    </span>
                                    {#if !isEvOpen}
                                      <span class="acc-preview mono">{oneLinePreview(maskPathsInText(ev.value, $privacyConfig), inspectorWide ? 140 : 78)}</span>
                                    {/if}
                                  </span>
                                </button>

                                <button
                                  type="button"
                                  class="row-copy-btn"
                                  title={$t('callGraph.inspector.copyBtn')}
                                  aria-label={$t('callGraph.inspector.copyBtn')}
                                  on:click={() => copyToClipboard(maskPathsInText(ev.value, $privacyConfig), $t('callGraph.toast.copied'))}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                              </div>

                              {#if isEvOpen}
                                <div class="acc-body">
                                  <div class="acc-sub-block">
                                    <div class="acc-sub-head">
                                      <span>{$t('callGraph.inspector.valueLabel')}</span>
                                      <button
                                        type="button"
                                        class="mini-action-btn"
                                        on:click={() => copyToClipboard(maskPathsInText(ev.value, $privacyConfig), $t('callGraph.toast.copied'))}
                                      >
                                        <Icon name="copy" size={10} />
                                        <span>{$t('callGraph.inspector.copyBtn')}</span>
                                      </button>
                                    </div>
                                    <pre class="ins-code mono acc-code">{maskPathsInText(ev.value, $privacyConfig)}</pre>
                                  </div>

                                  {#if ev.evidence}
                                    <div class="acc-sub-block">
                                      <div class="acc-sub-head">
                                        <span>{$t('callGraph.inspector.provenance')}</span>
                                      </div>
                                      <p class="ev-provenance">{maskPathsInText(ev.evidence, $privacyConfig)}</p>
                                    </div>
                                  {/if}

                                  {#if ev.phase > 0 || ev.role || ev.model || ev.timestamp}
                                    <div class="acc-meta-strip mono">
                                      {#if ev.phase > 0}
                                        <span>{$t('callGraph.inspector.phaseBadge', { phase: ev.phase })}</span>
                                      {/if}
                                      {#if ev.role}
                                        <span>{ev.role}</span>
                                      {/if}
                                      {#if ev.model}
                                        <span>{ev.model}</span>
                                      {/if}
                                      {#if ev.timestamp}
                                        <span class="tabular-nums">{formatTime(ev.timestamp)}</span>
                                      {/if}
                                    </div>
                                  {/if}

                                  {#if ev.revision > 0 || ev.update_reason || ev.previous_value}
                                    <div class="ev-revision-box">
                                      <div class="ev-rev-head">
                                        <Icon name="alert-triangle" size={11} />
                                        <span>
                                          {ev.revision > 0
                                            ? $t('callGraph.inspector.revisionLabel', { rev: ev.revision })
                                            : $t('callGraph.inspector.revisionReason')}
                                        </span>
                                      </div>
                                      {#if ev.update_reason}
                                        <p class="ev-rev-reason">{maskPathsInText(ev.update_reason, $privacyConfig)}</p>
                                      {/if}
                                      {#if ev.previous_value}
                                        <div class="acc-sub-block">
                                          <div class="acc-sub-head">
                                            <span>{$t('callGraph.inspector.previousValue')}</span>
                                          </div>
                                          <pre class="ins-code mono ev-prev-code">{maskPathsInText(ev.previous_value, $privacyConfig)}</pre>
                                        </div>
                                      {/if}
                                    </div>
                                  {/if}
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>

                        {#if remainingEvidence > 0}
                          <div class="load-more-row">
                            <button
                              type="button"
                              class="load-more-btn"
                              on:click={() => (evidenceVisibleLimit += PAGE_SIZE)}
                            >
                              <Icon name="chevron-down" size={12} />
                              <span>{$t('callGraph.inspector.loadMore', { remaining: remainingEvidence })}</span>
                            </button>
                            <button
                              type="button"
                              class="load-all-btn"
                              on:click={() => (evidenceVisibleLimit = filteredEvidence.length)}
                            >
                              {$t('callGraph.inspector.showAllRemaining')}
                            </button>
                          </div>
                        {/if}
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}

              <!-- 2. Collapsible Section Accordion: Tool Call Records (M) -->
              {#if nodeToolCalls.length > 0 && (kindFilter === 'all' || kindFilter === 'tool')}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.tools}
                      on:click={() => toggleSection('tools')}
                    >
                      <Icon name={sectionsOpen.tools ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="terminal" size={12} />
                      <span class="sec-acc-title">{$t('callGraph.inspector.toolsAccordion')}</span>
                      <span class="sec-count-badge mono tabular-nums">
                        {normalizedQuery ? `${filteredToolCalls.length}/${nodeToolCalls.length}` : nodeToolCalls.length}
                      </span>
                    </button>
                  </div>

                  {#if sectionsOpen.tools}
                    <div class="sec-acc-body">
                      {#if filteredToolCalls.length === 0}
                        <div class="ins-empty-filter">
                          <p class="ins-muted-note">{$t('callGraph.inspector.noFilterMatches')}</p>
                          <button type="button" class="mini-action-btn" on:click={resetNodeFilter}>
                            {$t('callGraph.inspector.resetFilter')}
                          </button>
                        </div>
                      {:else}
                        <div class="tool-list">
                          {#each visibleToolCalls as tc, idx (`${tc.id}-${idx}`)}
                            {@const tcKey = tcItemKey(selectedNode.id, tc, idx)}
                            {@const isTcOpen = Boolean(expandedToolKeys[tcKey])}
                            {@const isThinkOpen = Boolean(expandedThinkingKeys[tcKey])}
                            <div class="acc-card" class:is-open={isTcOpen}>
                              <div class="acc-head-bar">
                                <button
                                  type="button"
                                  class="acc-trigger"
                                  aria-expanded={isTcOpen}
                                  on:click={() => toggleToolItem(tcKey)}
                                >
                                  <span class="acc-chevron">
                                    <Icon name={isTcOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                                  </span>
                                  <span class="acc-head-content">
                                    <span class="acc-head-top">
                                      <span class="tool-step-pill mono tabular-nums">
                                        {$t('callGraph.inspector.toolStepBadge', { step: tc.stepIndex || tc.index || idx + 1 })}
                                      </span>
                                      <span class="tool-name mono">{tc.tool || 'step'}</span>
                                      <span class="tool-status" class:ok={tc.ok} class:err={!tc.ok}>
                                        <span class="tool-status-dot"></span>
                                        <span>{tc.ok ? $t('callGraph.inspector.toolOk') : $t('callGraph.inspector.toolErr')}</span>
                                      </span>
                                      {#if tc.durationMs > 0}
                                        <span class="tool-dur mono tabular-nums">{formatDurationMs(tc.durationMs)}</span>
                                      {/if}
                                    </span>
                                    {#if !isTcOpen && tc.plan}
                                      <span class="acc-preview">{oneLinePreview(maskPathsInText(tc.plan, $privacyConfig), inspectorWide ? 140 : 78)}</span>
                                    {/if}
                                  </span>
                                </button>
                              </div>

                              {#if isTcOpen}
                                <div class="acc-body">
                                  {#if tc.plan}
                                    <div class="acc-sub-block">
                                      <div class="acc-sub-head">
                                        <span>{$t('callGraph.inspector.toolPlan')}</span>
                                      </div>
                                      <div class="tool-plan">{maskPathsInText(tc.plan, $privacyConfig)}</div>
                                    </div>
                                  {/if}

                                  {#if tc.thinking}
                                    <div class="thinking-sub-acc">
                                      <button
                                        type="button"
                                        class="thinking-trigger"
                                        aria-expanded={isThinkOpen}
                                        on:click={() => toggleThinkingItem(tcKey)}
                                      >
                                        <Icon name={isThinkOpen ? 'chevron-down' : 'chevron-right'} size={11} />
                                        <span>{$t('callGraph.inspector.toolThinking')}</span>
                                      </button>
                                      {#if isThinkOpen}
                                        <pre class="ins-code mono thinking-pre">{maskPathsInText(tc.thinking, $privacyConfig)}</pre>
                                      {/if}
                                    </div>
                                  {/if}

                                  {#if tc.args}
                                    <div class="acc-sub-block">
                                      <div class="acc-sub-head">
                                        <span>{$t('callGraph.inspector.toolArgs')}</span>
                                        <button
                                          type="button"
                                          class="mini-action-btn"
                                          on:click={() => copyToClipboard(maskPathsInText(tc.args, $privacyConfig), $t('callGraph.toast.copied'))}
                                        >
                                          <Icon name="copy" size={10} />
                                          <span>{$t('callGraph.inspector.copyBtn')}</span>
                                        </button>
                                      </div>
                                      <pre class="ins-code mono acc-code">{maskPathsInText(tc.args, $privacyConfig)}</pre>
                                    </div>
                                  {/if}

                                  {#if tc.output}
                                    <div class="acc-sub-block">
                                      <div class="acc-sub-head">
                                        <span>{$t('callGraph.inspector.toolOutput')}</span>
                                        <button
                                          type="button"
                                          class="mini-action-btn"
                                          on:click={() => copyToClipboard(maskPathsInText(tc.output, $privacyConfig), $t('callGraph.toast.copied'))}
                                        >
                                          <Icon name="copy" size={10} />
                                          <span>{$t('callGraph.inspector.copyBtn')}</span>
                                        </button>
                                      </div>
                                      <pre class="ins-code mono acc-code">{maskPathsInText(tc.output, $privacyConfig)}</pre>
                                    </div>
                                  {/if}

                                  {#if tc.error}
                                    <div class="acc-sub-block">
                                      <div class="acc-sub-head error-head">
                                        <span>{$t('callGraph.inspector.toolError')}</span>
                                        <button
                                          type="button"
                                          class="mini-action-btn"
                                          on:click={() => copyToClipboard(maskPathsInText(tc.error, $privacyConfig), $t('callGraph.toast.copied'))}
                                        >
                                          <Icon name="copy" size={10} />
                                          <span>{$t('callGraph.inspector.copyBtn')}</span>
                                        </button>
                                      </div>
                                      <pre class="ins-code mono error-code">{maskPathsInText(tc.error, $privacyConfig)}</pre>
                                    </div>
                                  {/if}

                                  {#if !tc.plan && !tc.thinking && !tc.args && !tc.output && !tc.error}
                                    <p class="ins-muted-note">{$t('callGraph.inspector.toolNoDetail')}</p>
                                  {/if}
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>

                        {#if remainingToolCalls > 0}
                          <div class="load-more-row">
                            <button
                              type="button"
                              class="load-more-btn"
                              on:click={() => (toolVisibleLimit += PAGE_SIZE)}
                            >
                              <Icon name="chevron-down" size={12} />
                              <span>{$t('callGraph.inspector.loadMore', { remaining: remainingToolCalls })}</span>
                            </button>
                          </div>
                        {/if}
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}

              <!-- 3. Collapsible Section Accordion: Artifacts & Script Paths (K) -->
              {#if filteredArtifacts.length > 0}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.artifacts}
                      on:click={() => toggleSection('artifacts')}
                    >
                      <Icon name={sectionsOpen.artifacts ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="box" size={12} />
                      <span class="sec-acc-title">{$t('callGraph.inspector.artifactsAccordion')}</span>
                      <span class="sec-count-badge mono tabular-nums">{filteredArtifacts.length}</span>
                    </button>
                  </div>

                  {#if sectionsOpen.artifacts}
                    <div class="sec-acc-body">
                      <div class="copy-list">
                        {#each filteredArtifacts as art, idx (`${art.id}-${idx}`)}
                          {@const artKey = artItemKey(selectedNode.id, art, idx)}
                          {@const isArtOpen = Boolean(expandedArtifactKeys[artKey])}
                          <div class="acc-card artifact-acc" class:is-open={isArtOpen}>
                            <div class="acc-head-bar">
                              <button
                                type="button"
                                class="acc-trigger"
                                aria-expanded={isArtOpen}
                                on:click={() => toggleArtifactItem(artKey)}
                              >
                                <span class="acc-chevron">
                                  <Icon name={isArtOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                                </span>
                                <span class="acc-head-content">
                                  <span class="acc-head-top">
                                    <span class="art-cat-pill mono">{artifactCatLabel(art.category, $t)}</span>
                                    <span class="ev-title mono">{maskPathsInText(art.label, $privacyConfig)}</span>
                                  </span>
                                  {#if !isArtOpen}
                                    <span
                                      class="acc-preview mono"
                                      title={maskTooltipPath(art.path, $privacyConfig, { isDir: false })}
                                    >
                                      {maskLocalPath(art.path, $privacyConfig, { isDir: false })}
                                    </span>
                                  {/if}
                                </span>
                              </button>

                              <button
                                type="button"
                                class="row-copy-btn"
                                title={$t('callGraph.inspector.copyPath')}
                                aria-label={$t('callGraph.inspector.copyPath')}
                                on:click={() => copyToClipboard($privacyConfig.enabled ? maskLocalPath(art.path, $privacyConfig, { isDir: false }) : art.path, $t('callGraph.toast.copied'))}
                              >
                                <Icon name="copy" size={11} />
                              </button>
                            </div>

                            {#if isArtOpen}
                              <div class="acc-body">
                                <div class="acc-sub-block">
                                  <div class="acc-sub-head">
                                    <span>{$t('callGraph.inspector.artifactPath')}</span>
                                    <button
                                      type="button"
                                      class="mini-action-btn"
                                      on:click={() => copyToClipboard($privacyConfig.enabled ? maskLocalPath(art.path, $privacyConfig, { isDir: false }) : art.path, $t('callGraph.toast.copied'))}
                                    >
                                      <Icon name="copy" size={10} />
                                      <span>{$t('callGraph.inspector.copyPath')}</span>
                                    </button>
                                  </div>
                                  <pre class="ins-code mono">{maskLocalPath(art.path, $privacyConfig, { isDir: false })}</pre>
                                </div>
                                {#if art.detail}
                                  <div class="acc-sub-block">
                                    <div class="acc-sub-head">
                                      <span>{$t('callGraph.inspector.artifactDetail')}</span>
                                    </div>
                                    <p class="ev-provenance">{maskPathsInText(art.detail, $privacyConfig)}</p>
                                  </div>
                                {/if}
                              </div>
                            {/if}
                          </div>
                        {/each}
                      </div>
                    </div>
                  {/if}
                </div>
              {/if}

              <!-- 4. Collapsible Section Accordion: Connected Call-Chain Edges (In / Out) -->
              {#if connectedEdgeCount > 0}
                <div class="sec-accordion">
                  <div class="sec-acc-head-bar">
                    <button
                      type="button"
                      class="sec-acc-trigger"
                      aria-expanded={sectionsOpen.edges}
                      on:click={() => toggleSection('edges')}
                    >
                      <Icon name={sectionsOpen.edges ? 'chevron-down' : 'chevron-right'} size={12} />
                      <Icon name="git-branch" size={12} />
                      <span class="sec-acc-title">{$t('callGraph.inspector.connectedEdges')}</span>
                      <span class="sec-count-badge mono tabular-nums">
                        {$t('callGraph.inspector.inOutBadge', {
                          incoming: incomingEdges.length,
                          outgoing: outgoingEdges.length,
                        })}
                      </span>
                    </button>
                  </div>

                  {#if sectionsOpen.edges}
                    <div class="sec-acc-body">
                      {#if incomingEdges.length > 0}
                        <div class="edge-group">
                          <div class="acc-sub-head">
                            <span>{$t('callGraph.inspector.incoming')} ({incomingEdges.length})</span>
                          </div>
                          {#each incomingEdges as edge (edge.id)}
                            {@const srcNode = nodeById.get(edge.from)}
                            <button
                              type="button"
                              class="conn-edge-row"
                              on:click={() => srcNode && selectNode(srcNode, { ignorePan: true, focusViewport: true })}
                            >
                              <span class="conn-dot" style="background: {statusColor(edge.status)};"></span>
                              <span class="conn-main">
                                <span class="conn-node-title truncate">{maskPathsInText(srcNode?.title || edge.from, $privacyConfig)}</span>
                                <span class="conn-edge-meta mono">
                                  {edgeDisplayLabel(edge, $t)}
                                  {#if edge.latencyMs > 0}
                                    {' · '}{formatDurationMs(edge.latencyMs)}
                                  {/if}
                                </span>
                              </span>
                              <Icon name="arrow-right" size={12} />
                            </button>
                          {/each}
                        </div>
                      {/if}

                      {#if outgoingEdges.length > 0}
                        <div class="edge-group">
                          <div class="acc-sub-head">
                            <span>{$t('callGraph.inspector.outgoing')} ({outgoingEdges.length})</span>
                          </div>
                          {#each outgoingEdges as edge (edge.id)}
                            {@const dstNode = nodeById.get(edge.to)}
                            <button
                              type="button"
                              class="conn-edge-row"
                              on:click={() => dstNode && selectNode(dstNode, { ignorePan: true, focusViewport: true })}
                            >
                              <span class="conn-dot" style="background: {statusColor(edge.status)};"></span>
                              <span class="conn-main">
                                <span class="conn-node-title truncate">{maskPathsInText(dstNode?.title || edge.to, $privacyConfig)}</span>
                                <span class="conn-edge-meta mono">
                                  {edgeDisplayLabel(edge, $t)}
                                  {#if edge.latencyMs > 0}
                                    {' · '}{formatDurationMs(edge.latencyMs)}
                                  {/if}
                                </span>
                              </span>
                              <Icon name="arrow-right" size={12} />
                            </button>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}
            {/if}
          </div>

          <!-- Footer CTA: Jump to Specialist Lane -->
          {#if selectedNode && selectedNode.role && typeof onSelectLane === 'function'}
            <div class="ins-footer">
              <Button
                variant="primary"
                size="xs"
                icon="external-link"
                fullWidth={true}
                on:click={() => onSelectLane?.(selectedNode.role)}
              >
                {$t('callGraph.inspector.viewLaneBtn')}
              </Button>
            </div>
          {/if}
        </aside>
      {/if}
    </div>
  {/if}
</div>

<style>
  .call-graph-root {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    min-height: 460px;
    background: var(--bg-app);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    overflow: hidden;
    position: relative;
  }

  .call-graph-root.compact {
    min-height: 380px;
  }

  .call-graph-root.is-zoomed {
    min-height: 0;
    border: none;
    border-radius: 0;
  }

  .pane-zoom-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    padding: 0;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .pane-zoom-btn:hover {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    border-color: color-mix(in srgb, var(--accent) 28%, transparent);
    color: var(--accent);
  }

  .pane-zoom-btn.is-zoomed {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border-color: color-mix(in srgb, var(--accent) 34%, transparent);
    color: var(--accent);
  }

  /* ==================== Top Commercial KPI & Control Bar ==================== */
  .cg-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: 8px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .cg-kpi-cluster {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .kpi-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    white-space: nowrap;
  }

  .kpi-chip.is-verified {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
    font-weight: 600;
  }

  .kpi-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
    border: 1px solid transparent;
  }

  .kpi-badge.badge-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .kpi-badge.badge-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .kpi-badge.badge-info {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .cg-phase-pills {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 2px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .phase-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .phase-pill:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .phase-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .phase-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .cg-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .zoom-group {
    display: inline-flex;
    align-items: center;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    overflow: hidden;
  }

  .zoom-btn,
  .zoom-pct,
  .zoom-fit {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .zoom-btn {
    width: 24px;
  }

  .zoom-pct {
    min-width: 42px;
    padding: 0 5px;
    border-left: 1px solid var(--border-subtle);
    border-right: 1px solid var(--border-subtle);
  }

  .zoom-fit {
    padding: 0 8px;
    border-left: 1px solid var(--border-subtle);
    font-weight: 500;
  }

  .zoom-btn:hover:not(:disabled),
  .zoom-pct:hover:not(:disabled),
  .zoom-fit:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .zoom-btn:disabled,
  .zoom-pct:disabled,
  .zoom-fit:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  /* ==================== Empty State & Main Body ==================== */
  .cg-empty {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-6);
  }

  .cg-body {
    flex: 1;
    display: flex;
    min-height: 0;
    min-width: 0;
    position: relative;
    overflow: hidden;
  }

  .cg-viewport {
    flex: 1;
    min-width: 0;
    position: relative;
    overflow: hidden;
    cursor: grab;
    touch-action: none;
    user-select: none;
    -webkit-user-select: none;
    background:
      radial-gradient(ellipse 68% 45% at 50% 0%, var(--accent-soft), transparent 72%),
      var(--bg-app);
  }

  .cg-viewport.panning {
    cursor: grabbing;
  }

  .cg-svg {
    display: block;
    width: 100%;
    height: 100%;
  }

  .cg-svg text {
    pointer-events: none;
    user-select: none;
    -webkit-user-select: none;
  }

  .cg-world.smooth-transform {
    transition: transform 260ms cubic-bezier(0.22, 1, 0.36, 1);
  }

  .cg-swimlane,
  .cg-edge,
  .cg-node {
    transition: opacity var(--transition-base);
  }

  .cg-swimlane {
    pointer-events: none;
  }

  .cg-edge,
  .cg-node {
    cursor: pointer;
    outline: none;
  }

  .cg-node {
    pointer-events: all;
  }

  .cg-node > *:not(.cg-node-surface) {
    pointer-events: none;
  }

  .cg-node-surface {
    pointer-events: all;
  }

  .cg-node-aura {
    pointer-events: none;
    transition: opacity var(--transition-fast);
  }

  .edge-flow-pulse {
    stroke-dasharray: 6 10;
    animation: cg-flow-dash 1.35s linear infinite;
    pointer-events: none;
  }

  @keyframes cg-flow-dash {
    from {
      stroke-dashoffset: 32;
    }
    to {
      stroke-dashoffset: 0;
    }
  }

  .node-pulse-ring {
    transform-box: fill-box;
    transform-origin: center;
    animation: cg-node-pulse 1.8s ease-in-out infinite;
  }

  @keyframes cg-node-pulse {
    0%, 100% {
      transform: scale(0.92);
      opacity: 0.32;
    }
    50% {
      transform: scale(1.38);
      opacity: 0.08;
    }
  }

  /* ==================== Bottom Legend & Walkthrough Pill ==================== */
  .cg-legend-bar {
    position: absolute;
    left: 12px;
    bottom: 10px;
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    box-shadow: var(--shadow-sm);
    pointer-events: none;
    max-width: calc(100% - 24px);
    overflow: hidden;
  }

  .leg-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
  }

  .leg-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .leg-sep {
    opacity: 0.5;
  }

  .leg-hint {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .cg-walkthrough-bar {
    position: absolute;
    left: 50%;
    bottom: 42px;
    transform: translateX(-50%);
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 12px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--accent-border);
    box-shadow: var(--shadow-md);
    max-width: calc(100% - 28px);
    z-index: 4;
  }

  .wt-info {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .wt-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
  }

  .wt-dot.playing {
    animation: cap-pulse 1.2s ease-in-out infinite;
  }

  .wt-step {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--accent);
    white-space: nowrap;
  }

  .wt-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    max-width: 240px;
  }

  .wt-progress-track {
    width: 56px;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
    flex-shrink: 0;
  }

  .wt-progress-fill {
    height: 100%;
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .wt-controls {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .wt-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .wt-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .wt-btn.wt-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
    font-weight: 600;
  }

  .wt-btn.wt-primary:hover {
    background: var(--accent-hover);
    color: var(--text-inverse);
  }

  .wt-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-full);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
  }

  .wt-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* ==================== Slide-In Right Evidence Inspector & Wide Reading Mode ==================== */
  .cg-inspector {
    width: 360px;
    max-width: 46%;
    min-width: min(280px, 100%);
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border-left: 1px solid var(--border-default);
    box-shadow: var(--shadow-md);
    flex-shrink: 0;
    min-height: 0;
    position: relative;
    z-index: 6;
    transition: width var(--transition-base), box-shadow var(--transition-base);
  }

  .call-graph-root.compact .cg-inspector {
    width: 308px;
  }

  .cg-inspector.is-wide {
    position: absolute;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(760px, 70%);
    max-width: 100%;
    z-index: 10;
    border-left: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
  }

  .call-graph-root.compact .cg-inspector.is-wide {
    width: min(760px, 88%);
  }

  @media (max-width: 780px) {
    .cg-inspector.is-wide {
      width: 100%;
      max-width: 100%;
    }
  }

  .ins-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 12px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    flex-shrink: 0;
  }

  .ins-header-meta {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .ins-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .ins-cat-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .ins-phase {
    font-size: var(--text-2xs);
    font-weight: 700;
    letter-spacing: 0.05em;
    color: var(--accent);
    text-transform: uppercase;
  }

  .ins-status-pill {
    display: inline-flex;
    align-items: center;
    height: 18px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .ins-title {
    font-size: var(--text-md);
    font-weight: 650;
    color: var(--text-primary);
    line-height: 1.3;
    word-break: break-word;
  }

  .ins-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    word-break: break-word;
  }

  .ins-header-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .ins-ctrl-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .ins-ctrl-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .ins-ctrl-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .ins-close-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
  }

  .ins-close-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Inspector Action Bar & Smart Filter Bar */
  .ins-action-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    flex-shrink: 0;
  }

  .ins-count-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    min-width: 0;
  }

  .ins-expand-all-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .ins-expand-all-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .ins-filter-bar {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .ins-search-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }

  .ins-search-icon {
    position: absolute;
    left: 9px;
    display: inline-flex;
    color: var(--text-muted);
    pointer-events: none;
  }

  .ins-search-input {
    width: 100%;
    height: 28px;
    padding: 0 26px 0 28px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .ins-search-input::placeholder {
    color: var(--text-faint);
  }

  .ins-search-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .ins-search-clear {
    position: absolute;
    right: 5px;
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

  .ins-search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .ins-kind-chips {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .kind-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .kind-chip:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .kind-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .kind-chip-cnt {
    opacity: 0.78;
    font-size: 9.5px;
  }

  .ins-scroll {
    flex: 1;
    overflow-y: auto;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 0;
  }

  .ins-scroll > * {
    flex-shrink: 0;
  }

  .ins-metrics-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }

  .ins-metrics-grid.wide-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }

  .metric-box {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .metric-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .metric-val {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .ins-blocker-box {
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .blocker-title {
    color: var(--status-warning);
  }

  .ins-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .ins-sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
  }

  .ins-sec-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .ins-summary {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: 1.55;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .ins-muted-note {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.5;
  }

  .ins-empty-filter {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px dashed var(--border-default);
  }

  .ins-code {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: 1.48;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 260px;
    overflow-y: auto;
  }

  .cg-inspector.is-wide .ins-code {
    max-height: 360px;
  }

  .acc-code {
    margin: 0;
  }

  .error-code {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  /* ==================== Collapsible Section & Item Accordions ==================== */
  .sec-accordion {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    overflow: hidden;
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
  }

  .sec-acc-head-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 2px 6px 2px 2px;
    background: var(--bg-subtle);
  }

  .sec-acc-trigger {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 7px 8px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    text-align: left;
    transition: color var(--transition-fast);
  }

  .sec-acc-trigger:hover {
    color: var(--accent);
  }

  .sec-acc-title {
    min-width: 0;
  }

  .sec-count-badge {
    margin-left: auto;
    padding: 1px 7px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    flex-shrink: 0;
  }

  .sec-acc-body {
    padding: 8px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .copy-list,
  .evidence-list,
  .tool-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .copy-row {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    min-width: 0;
  }

  .copy-row code {
    flex: 1;
    min-width: 0;
  }

  .acc-card {
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    overflow: hidden;
    flex-shrink: 0;
    transition: border-color var(--transition-fast);
  }

  .acc-card.is-open {
    border-color: var(--border-default);
  }

  .acc-card.artifact-acc {
    border-color: var(--status-success-border);
  }

  .acc-head-bar {
    display: flex;
    align-items: center;
    gap: 4px;
    padding-right: 6px;
    min-width: 0;
  }

  .acc-trigger {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 6px 7px 8px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    cursor: pointer;
    text-align: left;
    transition: background var(--transition-fast);
  }

  .acc-trigger:hover {
    background: var(--bg-hover);
  }

  .acc-chevron {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    margin-top: 2px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .acc-card.is-open .acc-chevron {
    color: var(--accent);
  }

  .acc-head-content {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .acc-head-top {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .acc-preview {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .acc-body {
    padding: 9px 10px 10px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .acc-sub-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .acc-sub-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .acc-sub-head.error-head {
    color: var(--status-danger);
  }

  .acc-meta-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    padding-top: 2px;
  }

  .row-copy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
  }

  .row-copy-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mini-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    flex-shrink: 0;
  }

  .mini-action-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .ev-kind {
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    font-size: var(--text-2xs);
    font-weight: 600;
    flex-shrink: 0;
  }

  .ev-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    word-break: break-word;
  }

  .ev-rev-pill {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: 9.5px;
    font-weight: 600;
    flex-shrink: 0;
  }

  .ev-provenance {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .ev-note {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.45;
    word-break: break-word;
  }

  .ev-revision-box {
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .ev-rev-head {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--status-warning);
  }

  .ev-rev-reason {
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .ev-prev-code {
    max-height: 130px;
    opacity: 0.9;
  }

  .tool-step-pill {
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    flex-shrink: 0;
  }

  .tool-name {
    font-size: var(--text-xs);
    font-weight: 650;
    color: var(--text-primary);
    word-break: break-word;
  }

  .tool-status {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 1px 6px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    flex-shrink: 0;
  }

  .tool-status-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
  }

  .tool-status.ok {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .tool-status.err {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .tool-dur {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    margin-left: auto;
  }

  .tool-plan {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.48;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .thinking-sub-acc {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    overflow: hidden;
  }

  .thinking-trigger {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 5px 8px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    text-align: left;
  }

  .thinking-trigger:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .thinking-pre {
    border: none;
    border-top: 1px solid var(--border-subtle);
    border-radius: 0;
    max-height: 180px;
    color: var(--text-secondary);
  }

  .art-cat-pill {
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    color: var(--status-success);
    font-size: var(--text-2xs);
    font-weight: 600;
    flex-shrink: 0;
  }

  .load-more-row {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-top: 2px;
  }

  .load-more-btn {
    flex: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px dashed var(--border-default);
    background: var(--bg-subtle);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .load-more-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .load-all-btn {
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }

  .load-all-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Connected Call-Chain Edges */
  .edge-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .conn-edge-row {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    cursor: pointer;
    text-align: left;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .conn-edge-row:hover {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  .conn-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .conn-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .conn-node-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .conn-edge-meta {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .edge-handoff-card {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .handoff-node-btn {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    cursor: pointer;
    text-align: left;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .handoff-node-btn:hover {
    border-color: var(--accent-border);
    background: var(--bg-hover);
  }

  .handoff-dir {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .handoff-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .handoff-arrow {
    color: var(--accent);
    flex-shrink: 0;
  }

  .ins-footer {
    padding: 10px 14px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    flex-shrink: 0;
  }
</style>
