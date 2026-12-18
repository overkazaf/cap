<script context="module">
  let canvasInstanceCounter = 0
</script>

<script>
  import { createEventDispatcher, onMount, tick } from 'svelte'
  import Icon from './Icon.svelte'
  import { t } from '../lib/i18n.js'
  import { formatDuration } from '../lib/format.js'
  import {
    WORKFLOW_NODE_WIDTH,
    WORKFLOW_NODE_HEIGHT,
    WORKFLOW_GRID_SNAP,
    getNodeKindMeta,
    computeEdgePath,
    snapToGrid,
  } from '../lib/workflowState.js'

  export let workflow = null
  export let run = null
  /** @type {'live'|'builder'} */
  export let mode = 'live'
  export let selectedNodeId = ''
  export let selectedEdgeId = ''
  /** @type {'off'|'forward'|'loop_back'} */
  export let connectMode = 'off'

  const dispatch = createEventDispatcher()
  const instanceId = ++canvasInstanceCounter

  let viewportEl = null
  let panX = 32
  let panY = 32
  let zoom = 1
  let lastFittedWorkflowId = ''

  let connectSourceId = ''
  let dragging = null
  let panning = null

  $: if (connectMode === 'off' || mode !== 'builder') {
    connectSourceId = ''
  }

  $: rawNodes = Array.isArray(workflow?.nodes) ? workflow.nodes : []
  $: rawEdges = Array.isArray(workflow?.edges) ? workflow.edges : []
  $: maxIterations =
    run?.max_iterations || workflow?.loop_policy?.max_iterations || 3
  $: currentIteration = run?.current_iteration || 0
  $: runIterations = Array.isArray(run?.iterations) ? run.iterations : []
  $: isRunLooping = run?.status === 'looping'

  $: displayNodes = rawNodes.map((node) => {
    if (dragging && dragging.nodeId === node.id) {
      return {
        ...node,
        x: dragging.currentX,
        y: dragging.currentY,
      }
    }
    return node
  })

  $: displayNodeMap = new Map(displayNodes.map((n) => [n.id, n]))

  $: loopBackNodeIds = new Set(
    rawEdges
      .filter((e) => e && e.kind === 'loop_back')
      .flatMap((e) => [e.source, e.target]),
  )

  $: nodeCards = displayNodes.map((node) => {
    const meta = getNodeKindMeta(node.kind)
    const state = run?.node_states?.[node.id] || null
    const liveStatus = state?.status || (run ? 'pending' : 'idle')
    const isCurrent = Boolean(run && run.current_node_id === node.id)
    const nodeIter = state?.iteration || (liveStatus === 'looping' ? currentIteration : 0)
    const evidenceCount = state?.evidence_count || 0
    const logCount = Array.isArray(state?.logs) ? state.logs.length : 0
    const durationText =
      state && state.duration_ms > 0 ? formatDuration(state.duration_ms) : ''
    const roleKey = `wf.roles.${node.role}`
    const translatedRole = $t(roleKey)
    const roleLabel = translatedRole !== roleKey ? translatedRole : node.role

    let modeBadgeIcon = ''
    let modeBadgeLabel = ''
    let modeBadgeTone = ''
    if (node.kind === 'prompt_node') {
      const execMode = String(node.config?.exec_mode || 'direct_llm').trim().toLowerCase()
      if (execMode === 'agent_tools') {
        modeBadgeIcon = 'cpu'
        modeBadgeLabel = $t('wf.canvas.agentBadge')
        modeBadgeTone = 'purple'
      } else {
        modeBadgeIcon = 'zap'
        modeBadgeLabel = $t('wf.canvas.directBadge')
        modeBadgeTone = 'accent'
      }
    } else if (node.kind === 're_writeup') {
      const wfFmt = String(node.config?.format || 'markdown').trim().toLowerCase()
      modeBadgeIcon = 'file-text'
      modeBadgeTone = 'info'
      if (wfFmt === 'html_arxiv') {
        modeBadgeLabel = $t('wf.canvas.writeupHtmlBadge')
      } else if (wfFmt === 'both') {
        modeBadgeLabel = $t('wf.canvas.writeupBothBadge')
      } else {
        modeBadgeLabel = $t('wf.canvas.writeupMdBadge')
      }
    }

    return {
      id: node.id,
      x: Number(node.x) || 0,
      y: Number(node.y) || 0,
      label: node.label || $t(meta.labelKey),
      kind: node.kind,
      icon: meta.icon,
      tone: meta.tone,
      roleLabel,
      allowIntel: Boolean(node.allow_intel),
      modeBadgeIcon,
      modeBadgeLabel,
      modeBadgeTone,
      status: liveStatus,
      isCurrent,
      nodeIter,
      iterBadgeText:
        liveStatus === 'looping'
          ? $t('wf.canvas.iterBadge', {
              current: Math.max(1, nodeIter || currentIteration || 1),
              max: maxIterations,
            })
          : '',
      evidenceCount,
      evidenceLabel:
        evidenceCount > 0 ? $t('wf.canvas.evidenceCount', { count: evidenceCount }) : '',
      logCount,
      logCountTip:
        logCount > 0 ? $t('wf.canvas.logCountTip', { count: logCount }) : '',
      durationText,
      selected: selectedNodeId === node.id,
      isConnectSource: connectSourceId === node.id,
      hasLoopPort: loopBackNodeIds.has(node.id) || connectMode === 'loop_back',
      isDragging: Boolean(dragging && dragging.nodeId === node.id),
    }
  })

  $: edgePaths = (() => {
    let loopIndex = 0
    const out = []
    for (const edge of rawEdges) {
      const src = displayNodeMap.get(edge.source)
      const dst = displayNodeMap.get(edge.target)
      if (!src || !dst) continue
      const isLoop = edge.kind === 'loop_back'
      const geom = computeEdgePath(src, dst, edge.kind, {
        nodeWidth: WORKFLOW_NODE_WIDTH,
        nodeHeight: WORKFLOW_NODE_HEIGHT,
        loopDepth: isLoop ? loopIndex++ : 0,
      })

      const srcState = run?.node_states?.[edge.source]?.status || ''
      const dstState = run?.node_states?.[edge.target]?.status || ''

      const matchingLoops = isLoop
        ? runIterations.filter(
            (it) =>
              (!it.trigger_node_id || it.trigger_node_id === edge.source) &&
              (!it.loop_back_to_id || it.loop_back_to_id === edge.target),
          )
        : []

      const loopTriggered =
        isLoop &&
        (isRunLooping ||
          matchingLoops.length > 0 ||
          srcState === 'looping' ||
          dstState === 'looping')

      const loopAnimating =
        isLoop && (isRunLooping || srcState === 'looping' || dstState === 'looping')

      const forwardPassed =
        !isLoop && srcState === 'passed' && (dstState === 'passed' || dstState === 'running')
      const forwardActive =
        !isLoop &&
        (srcState === 'running' || (srcState === 'passed' && dstState === 'running'))

      let strokeClass = 'edge-forward'
      let markerId = `wf-mk-${instanceId}-fwd`
      if (isLoop) {
        strokeClass = loopTriggered ? 'edge-loop-active' : 'edge-loop'
        markerId = loopTriggered
          ? `wf-mk-${instanceId}-loop-active`
          : `wf-mk-${instanceId}-loop`
      } else if (forwardActive) {
        strokeClass = 'edge-forward-active'
        markerId = `wf-mk-${instanceId}-fwd-active`
      } else if (forwardPassed) {
        strokeClass = 'edge-forward-passed'
        markerId = `wf-mk-${instanceId}-fwd-passed`
      }

      let badgeText = edge.label || ''
      if (isLoop && loopTriggered) {
        const displayIter = Math.max(
          currentIteration || 1,
          matchingLoops.length + 1,
        )
        badgeText = $t('wf.canvas.iterBadge', {
          current: Math.min(displayIter, maxIterations),
          max: maxIterations,
        })
      } else if (isLoop && !badgeText) {
        badgeText = $t('wf.canvas.loopBadge')
      }

      const showBadge = Boolean(badgeText) || isLoop || selectedEdgeId === edge.id

      out.push({
        id: edge.id,
        source: edge.source,
        target: edge.target,
        kind: edge.kind,
        condition: edge.condition,
        isLoop,
        loopActive: loopTriggered,
        loopAnimating,
        forwardActive,
        d: geom.d,
        mx: geom.mx,
        my: geom.my,
        strokeClass,
        markerId,
        badgeText,
        showBadge,
        selected: selectedEdgeId === edge.id,
        ariaLabel: `${src.label || edge.source} to ${dst.label || edge.target}`,
      })
    }
    return out
  })()

  $: connectBannerText = (() => {
    if (mode !== 'builder' || connectMode === 'off') return ''
    const kindLabel =
      connectMode === 'loop_back'
        ? $t('wf.edgeKinds.loop_back')
        : $t('wf.edgeKinds.forward')
    if (!connectSourceId) {
      return $t('wf.canvas.connectPickSource', { kind: kindLabel })
    }
    const srcNode = displayNodeMap.get(connectSourceId)
    return $t('wf.canvas.connectPickTarget', {
      kind: kindLabel,
      source: srcNode?.label || connectSourceId,
    })
  })()

  $: zoomPercent = Math.round(zoom * 100)
  $: gridSize = Math.max(8, WORKFLOW_GRID_SNAP * zoom)
  $: gridStyle = `background-size: ${gridSize}px ${gridSize}px; background-position: ${panX}px ${panY}px;`
  $: worldTransform = `transform: translate3d(${panX}px, ${panY}px, 0) scale(${zoom});`

  $: if (workflow?.id && workflow.id !== lastFittedWorkflowId && viewportEl) {
    lastFittedWorkflowId = workflow.id
    void tick().then(() => fitView())
  }

  onMount(() => {
    if (workflow?.id) {
      lastFittedWorkflowId = workflow.id
    }
    void tick().then(() => fitView())
  })

  export function fitView() {
    if (!viewportEl) return
    const rect = viewportEl.getBoundingClientRect()
    const vw = rect.width || 720
    const vh = rect.height || 380
    if (displayNodes.length === 0) {
      zoom = 1
      panX = 32
      panY = 32
      return
    }

    let minX = Infinity
    let minY = Infinity
    let maxX = -Infinity
    let maxY = -Infinity
    for (const node of displayNodes) {
      const nx = Number(node.x) || 0
      const ny = Number(node.y) || 0
      if (nx < minX) minX = nx
      if (ny < minY) minY = ny
      if (nx + WORKFLOW_NODE_WIDTH > maxX) maxX = nx + WORKFLOW_NODE_WIDTH
      if (ny + WORKFLOW_NODE_HEIGHT > maxY) maxY = ny + WORKFLOW_NODE_HEIGHT
    }

    // Reserve extra bottom margin for loop-back feedback arcs
    const hasLoop = rawEdges.some((e) => e.kind === 'loop_back')
    if (hasLoop) {
      maxY += 130
    }

    const pad = 48
    const contentW = Math.max(240, maxX - minX + pad * 2)
    const contentH = Math.max(180, maxY - minY + pad * 2)
    const nextZoom = Math.min(1.08, Math.max(0.5, Math.min(vw / contentW, vh / contentH)))

    zoom = Math.round(nextZoom * 100) / 100
    const scaledW = (maxX - minX) * zoom
    const scaledH = (maxY - minY) * zoom
    panX = Math.round((vw - scaledW) / 2 - minX * zoom)
    panY = Math.round((vh - scaledH) / 2 - minY * zoom)
  }

  function zoomBy(factor) {
    if (!viewportEl) {
      zoom = Math.min(1.85, Math.max(0.45, Math.round(zoom * factor * 100) / 100))
      return
    }
    const rect = viewportEl.getBoundingClientRect()
    const cx = rect.width / 2
    const cy = rect.height / 2
    zoomAroundPoint(cx, cy, zoom * factor)
  }

  function zoomAroundPoint(clientLocalX, clientLocalY, targetZoom) {
    const nextZoom = Math.min(1.85, Math.max(0.45, Math.round(targetZoom * 100) / 100))
    if (nextZoom === zoom) return
    const worldX = (clientLocalX - panX) / zoom
    const worldY = (clientLocalY - panY) / zoom
    zoom = nextZoom
    panX = Math.round(clientLocalX - worldX * nextZoom)
    panY = Math.round(clientLocalY - worldY * nextZoom)
  }

  function handleWheel(e) {
    if (!viewportEl) return
    e.preventDefault()
    const rect = viewportEl.getBoundingClientRect()
    const lx = e.clientX - rect.left
    const ly = e.clientY - rect.top
    const factor = e.deltaY < 0 ? 1.09 : 0.92
    zoomAroundPoint(lx, ly, zoom * factor)
  }

  function handleViewportPointerDown(e) {
    if (e.button !== 0 && e.button !== 1) return
    // Ignore pointer downs originating inside a node card, edge badge, or toolbar
    if (e.target.closest('.wf-node, .edge-badge, .canvas-controls, .connect-banner')) {
      return
    }
    panning = {
      pointerId: e.pointerId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      originPanX: panX,
      originPanY: panY,
      moved: false,
    }
    e.currentTarget.setPointerCapture?.(e.pointerId)
  }

  function handleViewportPointerMove(e) {
    if (panning && panning.pointerId === e.pointerId) {
      const dx = e.clientX - panning.startClientX
      const dy = e.clientY - panning.startClientY
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
        panning.moved = true
      }
      panX = Math.round(panning.originPanX + dx)
      panY = Math.round(panning.originPanY + dy)
    }
  }

  function handleViewportPointerUp(e) {
    if (panning && panning.pointerId === e.pointerId) {
      const wasMoved = panning.moved
      panning = null
      e.currentTarget.releasePointerCapture?.(e.pointerId)
      if (!wasMoved) {
        if (connectSourceId) {
          connectSourceId = ''
        } else {
          selectedNodeId = ''
          selectedEdgeId = ''
          dispatch('clearSelection')
        }
      }
    }
  }

  function selectOrConnectNode(nodeId) {
    if (mode === 'builder' && connectMode !== 'off') {
      if (!connectSourceId) {
        connectSourceId = nodeId
        return
      }
      const srcId = connectSourceId
      connectSourceId = ''
      dispatch('createEdge', {
        source: srcId,
        target: nodeId,
        kind: connectMode,
      })
      return
    }
    selectedNodeId = nodeId
    selectedEdgeId = ''
    dispatch('selectNode', { nodeId })
  }

  function handleNodePointerDown(e, nodeCard) {
    if (e.button !== 0) return
    e.stopPropagation()

    if (mode === 'builder' && connectMode !== 'off') {
      selectOrConnectNode(nodeCard.id)
      return
    }

    if (mode === 'builder') {
      dragging = {
        nodeId: nodeCard.id,
        pointerId: e.pointerId,
        startClientX: e.clientX,
        startClientY: e.clientY,
        originX: nodeCard.x,
        originY: nodeCard.y,
        currentX: nodeCard.x,
        currentY: nodeCard.y,
        moved: false,
      }
      e.currentTarget.setPointerCapture?.(e.pointerId)
      return
    }

    selectOrConnectNode(nodeCard.id)
  }

  function handleNodePointerMove(e) {
    if (!dragging || dragging.pointerId !== e.pointerId) return
    e.stopPropagation()
    const dx = (e.clientX - dragging.startClientX) / zoom
    const dy = (e.clientY - dragging.startClientY) / zoom
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
      dragging.moved = true
    }
    dragging = {
      ...dragging,
      currentX: snapToGrid(dragging.originX + dx, WORKFLOW_GRID_SNAP),
      currentY: snapToGrid(dragging.originY + dy, WORKFLOW_GRID_SNAP),
    }
  }

  function handleNodePointerUp(e, nodeCard) {
    if (!dragging || dragging.pointerId !== e.pointerId) return
    e.stopPropagation()
    const finished = dragging
    dragging = null
    e.currentTarget.releasePointerCapture?.(e.pointerId)

    selectedNodeId = nodeCard.id
    selectedEdgeId = ''
    dispatch('selectNode', { nodeId: nodeCard.id })

    if (
      finished.moved &&
      workflow &&
      (finished.currentX !== finished.originX || finished.currentY !== finished.originY)
    ) {
      const updatedWorkflow = {
        ...workflow,
        nodes: rawNodes.map((n) =>
          n.id === finished.nodeId ? { ...n, x: finished.currentX, y: finished.currentY } : n,
        ),
      }
      dispatch('nodeMove', {
        nodeId: finished.nodeId,
        x: finished.currentX,
        y: finished.currentY,
      })
      dispatch('change', {
        workflow: updatedWorkflow,
        reason: 'node_move',
        nodeId: finished.nodeId,
      })
    }
  }

  function handleNodeKeyDown(e, nodeCard) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      selectOrConnectNode(nodeCard.id)
      return
    }
    if (mode !== 'builder' || !workflow) return
    const step = WORKFLOW_GRID_SNAP
    let dx = 0
    let dy = 0
    if (e.key === 'ArrowLeft') dx = -step
    else if (e.key === 'ArrowRight') dx = step
    else if (e.key === 'ArrowUp') dy = -step
    else if (e.key === 'ArrowDown') dy = step
    else return

    e.preventDefault()
    const nextX = snapToGrid(nodeCard.x + dx, step)
    const nextY = snapToGrid(nodeCard.y + dy, step)
    const updatedWorkflow = {
      ...workflow,
      nodes: rawNodes.map((n) => (n.id === nodeCard.id ? { ...n, x: nextX, y: nextY } : n)),
    }
    dispatch('nodeMove', { nodeId: nodeCard.id, x: nextX, y: nextY })
    dispatch('change', { workflow: updatedWorkflow, reason: 'node_move', nodeId: nodeCard.id })
  }

  function handleEdgeSelect(edgeId, e) {
    e?.stopPropagation?.()
    selectedEdgeId = edgeId
    selectedNodeId = ''
    dispatch('selectEdge', { edgeId })
  }

  function handleEdgeKeyDown(edgeId, e) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      handleEdgeSelect(edgeId, e)
    }
  }

  function exitConnectMode() {
    connectSourceId = ''
    connectMode = 'off'
    dispatch('exitConnect')
  }

  function handleWindowKeyDown(e) {
    if (e.key === 'Escape' && connectMode !== 'off') {
      exitConnectMode()
    }
  }
</script>

<svelte:window on:keydown={handleWindowKeyDown} />

<div
  class="wf-canvas-viewport"
  class:is-panning={Boolean(panning)}
  class:connect-active={mode === 'builder' && connectMode !== 'off'}
  bind:this={viewportEl}
  style={gridStyle}
  aria-label={$t('wf.canvas.ariaLabel')}
  on:wheel={handleWheel}
  on:pointerdown={handleViewportPointerDown}
  on:pointermove={handleViewportPointerMove}
  on:pointerup={handleViewportPointerUp}
  on:pointercancel={handleViewportPointerUp}
>
  {#if connectBannerText}
    <div class="connect-banner" class:loop={connectMode === 'loop_back'}>
      <Icon name={connectMode === 'loop_back' ? 'repeat' : 'arrow-right'} size={13} />
      <span>{connectBannerText}</span>
      <button
        type="button"
        class="banner-close"
        title={$t('wf.canvas.connectOff')}
        aria-label={$t('wf.canvas.connectOff')}
        on:click={exitConnectMode}
      >
        <Icon name="x" size={12} />
      </button>
    </div>
  {/if}

  {#if mode === 'live' && isRunLooping}
    <div class="loop-live-banner">
      <Icon name="repeat" size={13} />
      <span class="tabular-nums">
        {$t('wf.canvas.loopActiveBadge', {
          current: Math.max(1, currentIteration),
          max: maxIterations,
        })}
      </span>
    </div>
  {/if}

  {#if nodeCards.length === 0}
    <div class="canvas-empty">
      <Icon name="layers" size={20} />
      <span>{$t('wf.canvas.emptyNodes')}</span>
    </div>
  {:else}
    <div class="canvas-world" style={worldTransform}>
      <svg class="edges-svg" width="1" height="1" overflow="visible">
        <defs>
          <marker
            id={`wf-mk-${instanceId}-fwd`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" class="mk-fwd" />
          </marker>
          <marker
            id={`wf-mk-${instanceId}-fwd-active`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" class="mk-fwd-active" />
          </marker>
          <marker
            id={`wf-mk-${instanceId}-fwd-passed`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" class="mk-fwd-passed" />
          </marker>
          <marker
            id={`wf-mk-${instanceId}-loop`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" class="mk-loop" />
          </marker>
          <marker
            id={`wf-mk-${instanceId}-loop-active`}
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto"
          >
            <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" class="mk-loop-active" />
          </marker>
        </defs>

        {#each edgePaths as edge (edge.id)}
          <g class="edge-group" class:selected={edge.selected}>
            <path
              d={edge.d}
              class="edge-hit"
              role="button"
              tabindex="0"
              aria-label={edge.ariaLabel}
              on:click={(e) => handleEdgeSelect(edge.id, e)}
              on:keydown={(e) => handleEdgeKeyDown(edge.id, e)}
            />
            <path
              d={edge.d}
              class="edge-line {edge.strokeClass}"
              class:selected={edge.selected}
              class:animated={edge.loopAnimating || edge.forwardActive}
              marker-end={`url(#${edge.markerId})`}
            />
          </g>
        {/each}
      </svg>

      {#each edgePaths as edge (edge.id)}
        {#if edge.showBadge}
          <button
            type="button"
            class="edge-badge"
            class:loop={edge.isLoop}
            class:loop-active={edge.loopActive}
            class:selected={edge.selected}
            style={`left: ${edge.mx}px; top: ${edge.my}px;`}
            on:click={(e) => handleEdgeSelect(edge.id, e)}
          >
            {#if edge.isLoop}
              <Icon name="repeat" size={10} />
            {/if}
            <span class="tabular-nums">{edge.badgeText}</span>
          </button>
        {/if}
      {/each}

      {#each nodeCards as card (card.id)}
        <div
          role="button"
          tabindex="0"
          class="wf-node status-{card.status} tone-{card.tone}"
          class:selected={card.selected}
          class:current={card.isCurrent}
          class:connect-source={card.isConnectSource}
          class:dragging={card.isDragging}
          class:builder={mode === 'builder'}
          style={`left: ${card.x}px; top: ${card.y}px; width: ${WORKFLOW_NODE_WIDTH}px; min-height: ${WORKFLOW_NODE_HEIGHT}px;`}
          aria-pressed={card.selected}
          on:pointerdown={(e) => handleNodePointerDown(e, card)}
          on:pointermove={handleNodePointerMove}
          on:pointerup={(e) => handleNodePointerUp(e, card)}
          on:pointercancel={(e) => handleNodePointerUp(e, card)}
          on:keydown={(e) => handleNodeKeyDown(e, card)}
        >
          <span class="port port-in" aria-hidden="true"></span>
          <span class="port port-out" aria-hidden="true"></span>
          {#if card.hasLoopPort}
            <span class="port port-loop" aria-hidden="true"></span>
          {/if}

          <div class="node-head">
            <span class="node-icon tone-{card.tone}" aria-hidden="true">
              <Icon name={card.icon} size={13} />
            </span>
            <span class="node-title truncate" title={card.label}>{card.label}</span>

            <span class="node-status-slot">
              {#if card.status === 'running'}
                <span class="status-dot pulse-accent" title={$t('wf.status.running')}></span>
              {:else if card.status === 'looping'}
                <span class="iter-pill tabular-nums" title={$t('wf.status.looping')}>
                  <Icon name="repeat" size={9} />
                  <span>{card.iterBadgeText}</span>
                </span>
              {:else if card.status === 'passed'}
                <span class="status-icon success" title={$t('wf.status.passed')}>
                  <Icon name="check-circle" size={13} />
                </span>
              {:else if card.status === 'failed'}
                <span class="status-icon danger" title={$t('wf.status.failed')}>
                  <Icon name="alert-circle" size={13} />
                </span>
              {:else if card.status === 'skipped'}
                <span class="status-icon muted" title={$t('wf.status.skipped')}>
                  <Icon name="ban" size={12} />
                </span>
              {:else if card.status === 'pending'}
                <span class="status-dot subtle" title={$t('wf.status.pending')}></span>
              {/if}
            </span>
          </div>

          <div class="node-foot">
            <span class="role-pill truncate">{card.roleLabel}</span>

            <div class="node-meta">
              {#if card.logCount > 0}
                <span class="meta-pill logs tabular-nums" title={card.logCountTip}>
                  <Icon name="terminal" size={9} />
                  <span>{card.logCount}</span>
                </span>
              {/if}
              {#if card.evidenceLabel}
                <span class="meta-pill tabular-nums">
                  <Icon name="layers" size={10} />
                  <span>{card.evidenceLabel}</span>
                </span>
              {:else if mode === 'builder' && card.modeBadgeLabel}
                <span class="meta-pill badge-{card.modeBadgeTone}">
                  <Icon name={card.modeBadgeIcon} size={9} />
                  <span>{card.modeBadgeLabel}</span>
                </span>
              {:else if mode === 'builder' && card.allowIntel}
                <span class="meta-pill intel">
                  <Icon name="search" size={9} />
                  <span>{$t('wf.canvas.intelBadge')}</span>
                </span>
              {/if}
              {#if card.durationText}
                <span class="duration-text tabular-nums">{card.durationText}</span>
              {/if}
            </div>
          </div>
        </div>
      {/each}
    </div>
  {/if}

  <div class="canvas-controls">
    <button
      type="button"
      class="ctrl-btn"
      title={$t('wf.canvas.zoomOut')}
      aria-label={$t('wf.canvas.zoomOut')}
      on:click={() => zoomBy(0.85)}
    >
      <Icon name="minus" size={13} />
    </button>
    <span class="zoom-readout tabular-nums">{zoomPercent}%</span>
    <button
      type="button"
      class="ctrl-btn"
      title={$t('wf.canvas.zoomIn')}
      aria-label={$t('wf.canvas.zoomIn')}
      on:click={() => zoomBy(1.18)}
    >
      <Icon name="plus" size={13} />
    </button>
    <span class="ctrl-sep" aria-hidden="true"></span>
    <button
      type="button"
      class="ctrl-btn"
      title={$t('wf.canvas.fitView')}
      aria-label={$t('wf.canvas.fitView')}
      on:click={fitView}
    >
      <Icon name="maximize" size={13} />
    </button>
    <button
      type="button"
      class="ctrl-btn"
      title={$t('wf.canvas.autoLayout')}
      aria-label={$t('wf.canvas.autoLayout')}
      on:click={() => dispatch('autoLayout')}
    >
      <Icon name="layers" size={13} />
    </button>
  </div>
</div>

<style>
  .wf-canvas-viewport {
    position: relative;
    width: 100%;
    height: 100%;
    min-height: 280px;
    overflow: hidden;
    background-color: var(--bg-app);
    background-image: radial-gradient(var(--border-default) 1px, transparent 1px);
    cursor: grab;
    user-select: none;
    touch-action: none;
  }

  .wf-canvas-viewport.is-panning {
    cursor: grabbing;
  }

  .wf-canvas-viewport.connect-active {
    cursor: crosshair;
  }

  .canvas-world {
    position: absolute;
    left: 0;
    top: 0;
    transform-origin: 0 0;
    will-change: transform;
  }

  .edges-svg {
    position: absolute;
    left: 0;
    top: 0;
    overflow: visible;
    pointer-events: none;
  }

  .edge-hit {
    fill: none;
    stroke: transparent;
    stroke-width: 14;
    cursor: pointer;
    pointer-events: stroke;
  }

  .edge-line {
    fill: none;
    stroke-width: 1.75;
    stroke-linecap: round;
    pointer-events: none;
    transition: stroke var(--transition-fast), stroke-width var(--transition-fast);
  }

  .edge-forward {
    stroke: var(--text-faint);
  }

  .edge-forward-passed {
    stroke: var(--status-success);
    stroke-width: 2;
  }

  .edge-forward-active {
    stroke: var(--accent);
    stroke-width: 2.2;
    stroke-dasharray: 6 4;
  }

  .edge-loop {
    stroke: var(--status-purple);
    stroke-width: 1.75;
    stroke-dasharray: 6 4;
  }

  .edge-loop-active {
    stroke: var(--status-warning);
    stroke-width: 2.4;
    stroke-dasharray: 7 4;
  }

  .edge-line.selected {
    stroke: var(--accent);
    stroke-width: 2.6;
  }

  .edge-line.animated {
    animation: wf-dash-flow 1.1s linear infinite;
  }

  @keyframes wf-dash-flow {
    to {
      stroke-dashoffset: -22;
    }
  }

  .mk-fwd {
    fill: var(--text-faint);
  }

  .mk-fwd-active {
    fill: var(--accent);
  }

  .mk-fwd-passed {
    fill: var(--status-success);
  }

  .mk-loop {
    fill: var(--status-purple);
  }

  .mk-loop-active {
    fill: var(--status-warning);
  }

  .edge-badge {
    position: absolute;
    transform: translate(-50%, -50%);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    box-shadow: var(--shadow-sm);
    z-index: 4;
    transition:
      border-color var(--transition-fast),
      color var(--transition-fast),
      background var(--transition-fast);
  }

  .edge-badge:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .edge-badge.loop {
    border-color: var(--status-purple-border);
    background: var(--bg-surface);
    color: var(--status-purple);
  }

  .edge-badge.loop-active {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .edge-badge.selected {
    border-color: var(--accent);
    color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .wf-node {
    position: absolute;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    box-shadow: var(--shadow-sm);
    cursor: pointer;
    z-index: 6;
    transition:
      border-color var(--transition-fast),
      box-shadow var(--transition-fast),
      background var(--transition-fast);
  }

  .wf-node.builder {
    cursor: grab;
  }

  .wf-node.dragging {
    cursor: grabbing;
    z-index: 12;
    box-shadow: var(--shadow-md);
    border-color: var(--accent);
  }

  .wf-node:hover {
    border-color: var(--border-strong);
    background: var(--bg-elevated);
  }

  .wf-node.selected {
    border-color: var(--accent);
    box-shadow: var(--focus-ring), var(--shadow-sm);
  }

  .wf-node.connect-source {
    border-style: dashed;
    border-color: var(--status-warning);
    box-shadow: 0 0 0 2px var(--status-warning-bg);
  }

  .wf-node.status-running,
  .wf-node.current {
    border-color: var(--accent-border);
    box-shadow: 0 0 0 2px var(--accent-soft), var(--shadow-sm);
  }

  .wf-node.status-looping {
    border-color: var(--status-warning-border);
    box-shadow: 0 0 0 2px var(--status-warning-bg), var(--shadow-sm);
  }

  .wf-node.status-passed {
    border-color: var(--status-success-border);
  }

  .wf-node.status-failed {
    border-color: var(--status-danger-border);
    box-shadow: 0 0 0 2px var(--status-danger-bg);
  }

  .port {
    position: absolute;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    border: 1.5px solid var(--border-strong);
    background: var(--bg-app);
    pointer-events: none;
  }

  .port-in {
    left: -5px;
    top: 50%;
    transform: translateY(-50%);
  }

  .port-out {
    right: -5px;
    top: 50%;
    transform: translateY(-50%);
  }

  .port-loop {
    left: 50%;
    bottom: -5px;
    transform: translateX(-50%);
    border-color: var(--status-purple);
  }

  .node-head {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .node-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-xs);
    flex-shrink: 0;
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .node-icon.tone-accent {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .node-icon.tone-info {
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .node-icon.tone-warning {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .node-icon.tone-success {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .node-icon.tone-purple {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .node-title {
    flex: 1 1 auto;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.25;
  }

  .node-status-slot {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .status-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
  }

  .status-dot.subtle {
    background: var(--text-faint);
  }

  .status-dot.pulse-accent {
    background: var(--accent);
    animation: cap-pulse 1.4s ease-in-out infinite;
  }

  .status-icon {
    display: inline-flex;
    align-items: center;
  }

  .status-icon.success {
    color: var(--status-success);
  }

  .status-icon.danger {
    color: var(--status-danger);
  }

  .status-icon.muted {
    color: var(--text-muted);
  }

  .iter-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
  }

  .node-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }

  .role-pill {
    font-size: 10px;
    font-weight: 500;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    color: var(--text-muted);
    max-width: 96px;
    min-width: 0;
  }

  .node-meta {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 10px;
    font-weight: 500;
  }

  .meta-pill.logs {
    color: var(--accent);
    border-color: var(--accent-border);
    background: var(--accent-soft);
    font-weight: 600;
  }

  .meta-pill.intel,
  .meta-pill.badge-purple {
    color: var(--status-purple);
    border-color: var(--status-purple-border);
    background: var(--status-purple-bg);
  }

  .meta-pill.badge-accent {
    color: var(--accent);
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .meta-pill.badge-info {
    color: var(--status-info);
    border-color: var(--status-info-border);
    background: var(--status-info-bg);
  }

  .duration-text {
    font-size: 10px;
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .canvas-controls {
    position: absolute;
    left: 12px;
    bottom: 12px;
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-md);
    z-index: 15;
  }

  .ctrl-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 26px;
    height: 24px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .ctrl-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .ctrl-sep {
    width: 1px;
    height: 14px;
    margin: 0 2px;
    background: var(--border-subtle);
  }

  .zoom-readout {
    min-width: 38px;
    text-align: center;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .connect-banner,
  .loop-live-banner {
    position: absolute;
    left: 12px;
    top: 12px;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--bg-elevated);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
    z-index: 16;
  }

  .connect-banner.loop,
  .loop-live-banner {
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .banner-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: inherit;
    cursor: pointer;
  }

  .banner-close:hover {
    background: var(--bg-hover);
  }

  .canvas-empty {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    color: var(--text-muted);
    font-size: var(--text-sm);
    pointer-events: none;
  }
</style>
