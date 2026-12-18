<script>
  import { createEventDispatcher, onMount, onDestroy, tick } from 'svelte'
  import Icon from './Icon.svelte'
  import WorkflowCanvas from './WorkflowCanvas.svelte'
  import SegmentedTabs from './ui/SegmentedTabs.svelte'
  import MetricStrip from './ui/MetricStrip.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'
  import Select from './ui/Select.svelte'
  import CodePayloadViewer from './ui/CodePayloadViewer.svelte'
  import { t } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { formatDuration, formatTime } from '../lib/format.js'
  import {
    saveTextArtifact,
    copyTextWithFeedback,
    revealPathInSystem,
    openExternalURL,
  } from '../lib/exportUtils.js'
  import { activeRECase } from '../lib/notebookState.js'
  import {
    WORKFLOW_MIN_ITERATIONS,
    WORKFLOW_MAX_ITERATIONS,
    WORKFLOW_ITERATION_PRESETS,
    WORKFLOW_NODE_KINDS,
    WORKFLOW_EDGE_KINDS,
    WORKFLOW_EDGE_CONDITIONS,
    WORKFLOW_EXIT_CONDITIONS,
    WORKFLOW_PLATFORMS,
    WORKFLOW_SWARM_ROLES,
    PROMPT_TEMPLATE_VARIABLES,
    PROMPT_OUTPUT_FORMATS,
    WRITEUP_FORMATS,
    PROMPT_STARTER_PRESETS,
    workflows,
    builtinWorkflows,
    customWorkflows,
    activeWorkflowId,
    workflowRuns,
    activeWorkflowRun,
    workflowStudioMode,
    getNodeKindMeta,
    formatNodeLogsText,
    autoLayoutWorkflow,
    validateWorkflowDraft,
    createBlankWorkflow,
    createNodeTemplate,
    createEdgeTemplate,
    summarizeRunProgress,
    serializeWorkflowForExport,
    parseImportedWorkflowJson,
    initWorkflowListeners,
    listWorkflows,
    saveWorkflow,
    cloneWorkflow,
    deleteWorkflow,
    startWorkflowRun,
    getWorkflowRun,
    listWorkflowRuns,
    cancelWorkflowRun,
    steerWorkflowNode,
    rerunWorkflowFromNode,
  } from '../lib/workflowState.js'

  export let embedded = false
  /** @type {'live'|'builder'} */
  export let initialMode = 'live'
  export let initialWorkflowId = ''
  export let initialRunId = ''

  const dispatch = createEventDispatcher()

  let mode = initialMode === 'builder' ? 'builder' : 'live'
  let lastSyncedStoreMode = ''
  let leftRailOpen = true
  let inspectorOpen = true
  let selectedNodeId = ''
  let selectedEdgeId = ''
  /** @type {'off'|'forward'|'loop_back'} */
  let connectMode = 'off'

  let draft = null
  let draftSourceId = ''
  let isDirty = false
  let saving = false
  let runningAction = false
  let steeringAction = false

  let launchGoal = ''
  let launchPlatform = 'android'
  let steerInput = ''
  let nodeLogFilter = 'all'
  let lastSelectedNodeId = ''
  let importInputEl = null
  let promptTextareaEl = null
  let canvasRef = null
  let unsubEvents = null

  function cloneDraft(def) {
    if (!def || typeof def !== 'object') return null
    return {
      ...def,
      platforms: Array.isArray(def.platforms) ? [...def.platforms] : [],
      intent_kinds: Array.isArray(def.intent_kinds) ? [...def.intent_kinds] : [],
      loop_policy: {
        enabled: def.loop_policy?.enabled ?? true,
        max_iterations: def.loop_policy?.max_iterations ?? 3,
        target_score: def.loop_policy?.target_score ?? 0.85,
        exit_condition: def.loop_policy?.exit_condition || 'parity_pass',
        feedback_prompt: def.loop_policy?.feedback_prompt || '',
      },
      nodes: Array.isArray(def.nodes)
        ? def.nodes.map((n) => ({ ...n, config: n.config ? { ...n.config } : {} }))
        : [],
      edges: Array.isArray(def.edges) ? def.edges.map((e) => ({ ...e })) : [],
    }
  }

  onMount(async () => {
    mode = initialMode === 'builder' ? 'builder' : ($workflowStudioMode || 'live')
    lastSyncedStoreMode = mode
    workflowStudioMode.set(mode)

    if (initialWorkflowId) {
      activeWorkflowId.set(initialWorkflowId)
    }

    unsubEvents = initWorkflowListeners((ev) => {
      if (ev?.type === 'run_started' && ev.run?.workflow_id && mode === 'live' && !isDirty) {
        activeWorkflowId.set(ev.run.workflow_id)
      }
    })
    await listWorkflows()
    await listWorkflowRuns(30)

    if (initialRunId) {
      const loadedRun = await getWorkflowRun(initialRunId)
      if (loadedRun?.workflow_id) {
        activeWorkflowId.set(loadedRun.workflow_id)
      }
    }

    const activeCase = $activeRECase
    if (activeCase?.platform && WORKFLOW_PLATFORMS.includes(activeCase.platform)) {
      launchPlatform = activeCase.platform
    }
  })

  onDestroy(() => {
    if (typeof unsubEvents === 'function') {
      unsubEvents()
      unsubEvents = null
    }
  })

  // Keep local mode synced when external callers invoke openWorkflowStudio({ mode })
  $: if (
    ($workflowStudioMode === 'live' || $workflowStudioMode === 'builder') &&
    $workflowStudioMode !== lastSyncedStoreMode
  ) {
    lastSyncedStoreMode = $workflowStudioMode
    mode = $workflowStudioMode
    if (mode !== 'builder') {
      connectMode = 'off'
    }
  }

  // Sync draft when active workflow changes (unless user is actively editing unsaved changes on same ID)
  $: storeSelectedWorkflow =
    ($workflows || []).find((w) => w.id === $activeWorkflowId) || ($workflows || [])[0] || null

  $: if (storeSelectedWorkflow && (!draft || (draftSourceId !== storeSelectedWorkflow.id && !isDirty))) {
    draft = cloneDraft(storeSelectedWorkflow)
    draftSourceId = storeSelectedWorkflow.id
    isDirty = false
    const matchedPlatform = draft?.platforms?.find((p) => WORKFLOW_PLATFORMS.includes(p))
    if (matchedPlatform) {
      launchPlatform = matchedPlatform
    }
  }

  $: currentRun =
    $activeWorkflowRun &&
    (!draft || !$activeWorkflowRun.workflow_id || $activeWorkflowRun.workflow_id === draft.id)
      ? $activeWorkflowRun
      : ($workflowRuns || []).find((r) => draft && r.workflow_id === draft.id) || null

  $: progress = summarizeRunProgress(currentRun, draft)
  $: validation = draft ? validateWorkflowDraft(draft) : { valid: true, errors: [] }

  $: modeTabs = [
    {
      id: 'live',
      label: $t('wf.tabs.live'),
      icon: 'activity',
      dot: progress.isActive,
      dotTone: progress.status === 'looping' ? 'warning' : 'accent',
      pulse: progress.isActive,
    },
    {
      id: 'builder',
      label: $t('wf.tabs.builder'),
      icon: 'sliders',
      dot: isDirty,
      dotTone: 'warning',
    },
  ]

  $: liveMetricItems = [
    {
      id: 'status',
      label: $t('wf.metrics.status'),
      value: currentRun ? $t(`wf.status.${progress.status}`) : $t('wf.metrics.noRun'),
      icon: progress.status === 'looping' ? 'repeat' : progress.isActive ? 'activity' : 'circle',
      tone: progress.statusTone,
    },
    {
      id: 'iteration',
      label: $t('wf.metrics.iteration'),
      value: `${progress.currentIteration} / ${progress.maxIterations}`,
      icon: 'repeat',
      tone: progress.status === 'looping' ? 'warning' : progress.loopCount > 0 ? 'purple' : 'default',
    },
    {
      id: 'passed',
      label: $t('wf.metrics.passedNodes'),
      value: `${progress.passedCount} / ${progress.totalNodes}`,
      icon: 'check-circle',
      tone: progress.totalNodes > 0 && progress.passedCount === progress.totalNodes ? 'success' : 'info',
    },
    {
      id: 'goal',
      label: $t('wf.metrics.goalStatus'),
      value:
        progress.goalStatus === 'achieved'
          ? $t('wf.metrics.goalAchieved')
          : progress.goalStatus === 'iterating'
            ? $t('wf.metrics.goalIterating')
            : progress.goalStatus === 'failed'
              ? $t('wf.metrics.goalFailed')
              : $t('wf.metrics.goalPending'),
      icon: 'target',
      tone: progress.goalTone,
    },
  ]

  $: paletteItems = WORKFLOW_NODE_KINDS.map((item) => ({
    kind: item.kind,
    icon: item.icon,
    tone: item.tone,
    label: $t(item.labelKey),
    desc: $t(item.descKey),
    role: $t(`wf.roles.${item.role}`),
  }))

  $: draftNodes = Array.isArray(draft?.nodes) ? draft.nodes : []
  $: draftEdges = Array.isArray(draft?.edges) ? draft.edges : []
  $: nodeLabelMap = new Map(draftNodes.map((n) => [n.id, n.label || n.id]))

  $: selectedNode = selectedNodeId
    ? draftNodes.find((n) => n.id === selectedNodeId) || null
    : null

  $: selectedEdge = selectedEdgeId
    ? draftEdges.find((e) => e.id === selectedEdgeId) || null
    : null

  $: selectedNodeMeta = selectedNode ? getNodeKindMeta(selectedNode.kind) : null
  $: selectedPromptConfig =
    selectedNode?.kind === 'prompt_node'
      ? {
          exec_mode: String(selectedNode.config?.exec_mode || 'direct_llm'),
          output_format: String(selectedNode.config?.output_format || 'markdown'),
          system_prompt: String(selectedNode.config?.system_prompt ?? ''),
          require_keyword: String(selectedNode.config?.require_keyword ?? ''),
          starter_preset: String(selectedNode.config?.starter_preset || 'blank'),
        }
      : null
  $: selectedWriteupConfig =
    selectedNode?.kind === 're_writeup'
      ? {
          format: String(selectedNode.config?.format || 'markdown'),
          include_evidence: selectedNode.config?.include_evidence !== false,
          save_to_notes: selectedNode.config?.save_to_notes !== false,
        }
      : null

  $: promptStarterOptions = PROMPT_STARTER_PRESETS.map((preset) => ({
    value: preset.id,
    label: $t(preset.labelKey),
    desc: $t(preset.descKey),
  }))

  $: promptExecModeTabs = [
    {
      id: 'direct_llm',
      label: $t('wf.inspector.execModeDirect'),
      icon: 'zap',
    },
    {
      id: 'agent_tools',
      label: $t('wf.inspector.execModeAgent'),
      icon: 'cpu',
    },
  ]

  $: promptOutputFormatOptions = PROMPT_OUTPUT_FORMATS.map((fmt) => ({
    value: fmt,
    label: $t(`wf.outputFormats.${fmt}`),
  }))

  $: writeupFormatOptions = WRITEUP_FORMATS.map((fmt) => ({
    value: fmt,
    label: $t(`wf.writeupFormats.${fmt}`),
  }))

  $: selectedNodeState =
    selectedNode && currentRun?.node_states?.[selectedNode.id]
      ? currentRun.node_states[selectedNode.id]
      : null

  $: selectedNodeDurationText =
    selectedNodeState && selectedNodeState.duration_ms > 0
      ? formatDuration(selectedNodeState.duration_ms)
      : '—'

  $: if (selectedNodeId !== lastSelectedNodeId) {
    lastSelectedNodeId = selectedNodeId
    nodeLogFilter = 'all'
  }
  $: selectedNodeLogs = Array.isArray(selectedNodeState?.logs) ? selectedNodeState.logs : []
  $: selectedNodeToolLogCount = selectedNodeLogs.filter((entry) => entry?.level === 'tool').length
  $: selectedNodeErrorLogCount = selectedNodeLogs.filter((entry) => entry?.level === 'error').length
  $: nodeLogFilterTabs = [
    { id: 'all', label: $t('wf.inspector.logsFilterAll'), count: selectedNodeLogs.length },
    { id: 'tool', label: $t('wf.inspector.logsFilterTools'), count: selectedNodeToolLogCount },
    { id: 'error', label: $t('wf.inspector.logsFilterErrors'), count: selectedNodeErrorLogCount },
  ]
  $: formattedSelectedNodeLogs = formatNodeLogsText(selectedNodeLogs, nodeLogFilter)

  $: iterationCards = (Array.isArray(currentRun?.iterations) ? currentRun.iterations : []).map(
    (entry, idx) => ({
      key: `${entry.iteration}-${idx}`,
      iteration: entry.iteration,
      triggerLabel: nodeLabelMap.get(entry.trigger_node_id) || entry.trigger_node_id || '—',
      targetLabel: nodeLabelMap.get(entry.loop_back_to_id) || entry.loop_back_to_id || '—',
      reason: entry.reason || '',
      failureSummary: entry.failure_summary || '',
      nextDirective: entry.next_directive || '',
      timeText: entry.timestamp ? formatTime(entry.timestamp) : '',
    }),
  )

  $: runHistoryItems = ($workflowRuns || []).map((r) => ({
    id: r.id,
    workflowId: r.workflow_id,
    workflowName: r.workflow_name || r.workflow_id || r.id,
    status: r.status,
    statusLabel: $t(`wf.status.${r.status}`),
    iterText: `${r.current_iteration || 1}/${r.max_iterations || 3}`,
    timeText: r.updated_at ? formatTime(r.updated_at) : r.started_at ? formatTime(r.started_at) : '',
    isActive: r.status === 'running' || r.status === 'looping' || r.status === 'paused',
    selected: currentRun?.id === r.id,
    goalPreview: r.goal || '',
  }))

  $: selectedEdgeSourceLabel = selectedEdge
    ? nodeLabelMap.get(selectedEdge.source) || selectedEdge.source
    : ''
  $: selectedEdgeTargetLabel = selectedEdge
    ? nodeLabelMap.get(selectedEdge.target) || selectedEdge.target
    : ''

  function handleModeChange(e) {
    const next = e.detail?.id === 'builder' ? 'builder' : 'live'
    lastSyncedStoreMode = next
    mode = next
    workflowStudioMode.set(next)
    if (next !== 'builder') {
      connectMode = 'off'
    }
  }

  function handleGoalKeyDown(e) {
    if (e.key === 'Enter' && !progress.isActive && !runningAction) {
      e.preventDefault()
      void handleRunWorkflow()
    }
  }

  function handleSelectWorkflowChange(e) {
    const nextId = e.currentTarget.value
    const found = ($workflows || []).find((w) => w.id === nextId)
    if (!found) return
    activeWorkflowId.set(found.id)
    draft = cloneDraft(found)
    draftSourceId = found.id
    isDirty = false
    selectedNodeId = ''
    selectedEdgeId = ''
    connectMode = 'off'
    const matchedPlatform = found.platforms?.find((p) => WORKFLOW_PLATFORMS.includes(p))
    if (matchedPlatform) {
      launchPlatform = matchedPlatform
    }
  }

  function handleNewWorkflow() {
    const fresh = createBlankWorkflow()
    draft = fresh
    draftSourceId = fresh.id
    isDirty = true
    mode = 'builder'
    workflowStudioMode.set('builder')
    selectedNodeId = ''
    selectedEdgeId = ''
    connectMode = 'off'
    void tick().then(() => canvasRef?.fitView?.())
  }

  async function handleCloneWorkflow() {
    if (!draft) return
    try {
      const clonedName = `${draft.name}${$t('wf.dialogs.cloneSuffix')}`
      const cloned = await cloneWorkflow(draft.id, clonedName)
      if (cloned) {
        draft = cloneDraft(cloned)
        draftSourceId = cloned.id
        isDirty = false
        mode = 'builder'
        workflowStudioMode.set('builder')
        toast.success($t('wf.toast.cloned', { name: cloned.name }))
      }
    } catch (err) {
      toast.error($t('wf.toast.cloneFailed', { error: err?.message || String(err) }))
    }
  }

  async function handleSaveWorkflow() {
    if (!draft || saving) return
    const check = validateWorkflowDraft(draft)
    if (!check.valid) {
      toast.error($t('wf.toast.validationFailed'))
      selectedNodeId = ''
      selectedEdgeId = ''
      inspectorOpen = true
      return
    }
    saving = true
    try {
      const saved = await saveWorkflow(draft)
      draft = cloneDraft(saved)
      draftSourceId = saved.id
      isDirty = false
      toast.success($t('wf.toast.saved', { name: saved.name }))
    } catch (err) {
      toast.error($t('wf.toast.saveFailed', { error: err?.message || String(err) }))
    } finally {
      saving = false
    }
  }

  async function handleDeleteWorkflow() {
    if (!draft) return
    if (draft.builtin) {
      toast.warning($t('wf.toast.cannotDeleteBuiltin'))
      return
    }
    try {
      const targetName = draft.name
      await deleteWorkflow(draft.id)
      draft = null
      draftSourceId = ''
      isDirty = false
      selectedNodeId = ''
      selectedEdgeId = ''
      toast.success($t('wf.toast.deleted', { name: targetName }))
    } catch (err) {
      toast.error($t('wf.toast.deleteFailed', { error: err?.message || String(err) }))
    }
  }

  async function handleExportJson() {
    if (!draft) return
    const slug = (draft.id || draft.name || 'workflow')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
    const content = serializeWorkflowForExport(draft)
    await saveTextArtifact({
      filename: `${slug || 'workflow'}.json`,
      content,
      mime: 'application/json;charset=utf-8',
    })
  }

  function triggerImportJson() {
    importInputEl?.click?.()
  }

  async function handleImportFileChange(e) {
    const file = e.currentTarget?.files?.[0]
    if (!file) return
    try {
      const text = await file.text()
      const imported = parseImportedWorkflowJson(text, $workflows)
      const saved = await saveWorkflow(imported)
      draft = cloneDraft(saved)
      draftSourceId = saved.id
      isDirty = false
      mode = 'builder'
      workflowStudioMode.set('builder')
      selectedNodeId = ''
      selectedEdgeId = ''
      toast.success($t('wf.toast.imported', { name: saved.name }))
      void tick().then(() => canvasRef?.fitView?.())
    } catch (err) {
      toast.error($t('wf.toast.importFailed', { error: err?.message || String(err) }))
    } finally {
      if (e.currentTarget) e.currentTarget.value = ''
    }
  }

  async function handleRunWorkflow() {
    if (!draft || runningAction) return
    if (isDirty) {
      await handleSaveWorkflow()
      if (isDirty) return
    }
    const activeCase = $activeRECase
    const effectiveGoal =
      launchGoal.trim() ||
      activeCase?.description?.trim() ||
      draft.description?.trim() ||
      draft.name
    if (!effectiveGoal) {
      toast.warning($t('wf.toast.goalRequired'))
      return
    }
    runningAction = true
    try {
      const caseApk = activeCase?.target_apk || activeCase?.apk_path || ''
      const run = await startWorkflowRun({
        workflow_id: draft.id,
        goal: effectiveGoal,
        platform:
          launchPlatform ||
          draft.platforms?.find((p) => WORKFLOW_PLATFORMS.includes(p)) ||
          draft.platforms?.[0] ||
          'android',
        case_id: activeCase?.id || '',
        target_path: caseApk || activeCase?.target_path || '',
        target_apk: caseApk,
        max_iterations: draft.loop_policy?.max_iterations || 3,
      })
      mode = 'live'
      workflowStudioMode.set('live')
      connectMode = 'off'
      if (run) {
        toast.success($t('wf.toast.runStarted', { name: draft.name }))
        dispatch('runStarted', { run, workflow: draft })
      }
    } catch (err) {
      toast.error($t('wf.toast.runStartFailed', { error: err?.message || String(err) }))
    } finally {
      runningAction = false
    }
  }

  async function handleCancelRun() {
    if (!currentRun?.id || runningAction) return
    runningAction = true
    try {
      const cancelled = await cancelWorkflowRun(currentRun.id)
      if (cancelled) {
        toast.info($t('wf.toast.runCancelled'))
      }
    } catch (err) {
      toast.error($t('wf.toast.cancelFailed', { error: err?.message || String(err) }))
    } finally {
      runningAction = false
    }
  }

  function handleCanvasChange(e) {
    if (e.detail?.workflow) {
      draft = e.detail.workflow
      isDirty = true
    }
  }

  function handleAddNode(kind) {
    if (!draft) return
    const node = createNodeTemplate(kind, draft.nodes)
    draft = {
      ...draft,
      nodes: [...draft.nodes, node],
    }
    isDirty = true
    selectedNodeId = node.id
    selectedEdgeId = ''
    toast.info($t('wf.toast.nodeAdded', { label: node.label }))
  }

  function toggleConnectMode(nextMode) {
    connectMode = connectMode === nextMode ? 'off' : nextMode
  }

  function handleCreateEdge(e) {
    if (!draft) return
    const { source, target, kind } = e.detail || {}
    if (!source || !target) return
    if (kind === 'forward' && source === target) {
      toast.warning($t('wf.toast.edgeSelfForward'))
      return
    }
    const duplicate = draft.edges.some(
      (edge) => edge.source === source && edge.target === target && edge.kind === kind,
    )
    if (duplicate) {
      toast.warning($t('wf.toast.edgeDuplicate'))
      return
    }
    const nextEdge = createEdgeTemplate(source, target, kind, draft.edges)
    draft = {
      ...draft,
      edges: [...draft.edges, nextEdge],
    }
    isDirty = true
    selectedEdgeId = nextEdge.id
    selectedNodeId = ''
    toast.success(
      $t('wf.toast.edgeCreated', {
        source: nodeLabelMap.get(source) || source,
        target: nodeLabelMap.get(target) || target,
      }),
    )
  }

  function handleAutoLayout() {
    if (!draft) return
    draft = autoLayoutWorkflow(draft)
    if (mode === 'builder') {
      isDirty = true
    }
    toast.info($t('wf.toast.layoutApplied'))
    void tick().then(() => canvasRef?.fitView?.())
  }

  function patchSelectedNode(patch) {
    if (!draft || !selectedNodeId) return
    draft = {
      ...draft,
      nodes: draft.nodes.map((n) => (n.id === selectedNodeId ? { ...n, ...patch } : n)),
    }
    isDirty = true
  }

  function patchSelectedNodeConfig(configPatch) {
    if (!draft || !selectedNodeId) return
    draft = {
      ...draft,
      nodes: draft.nodes.map((n) =>
        n.id === selectedNodeId
          ? { ...n, config: { ...(n.config || {}), ...configPatch } }
          : n,
      ),
    }
    isDirty = true
  }

  function handleNodeKindChange(e) {
    const nextKind = e.currentTarget.value
    const meta = getNodeKindMeta(nextKind)
    const curConfig = selectedNode?.config ? { ...selectedNode.config } : {}
    if (meta.kind === 'prompt_node') {
      if (!curConfig.exec_mode) curConfig.exec_mode = 'direct_llm'
      if (!curConfig.output_format) curConfig.output_format = 'markdown'
      if (curConfig.system_prompt === undefined) curConfig.system_prompt = ''
      if (curConfig.require_keyword === undefined) curConfig.require_keyword = ''
      if (!curConfig.starter_preset) curConfig.starter_preset = 'blank'
    } else if (meta.kind === 're_writeup') {
      if (!curConfig.format) curConfig.format = 'both'
      if (curConfig.include_evidence === undefined) curConfig.include_evidence = true
      if (curConfig.save_to_notes === undefined) curConfig.save_to_notes = true
    }
    patchSelectedNode({
      kind: meta.kind,
      role: meta.role,
      config: curConfig,
    })
  }

  function handleApplyPromptStarter(e) {
    const presetId = String(e.detail?.value || '').trim()
    const preset = PROMPT_STARTER_PRESETS.find((p) => p.id === presetId)
    if (!preset || !selectedNode) return
    patchSelectedNode({
      prompt: preset.user_prompt,
      config: {
        ...(selectedNode.config || {}),
        starter_preset: preset.id,
        exec_mode: preset.exec_mode,
        output_format: preset.output_format,
        system_prompt: preset.system_prompt,
        require_keyword: preset.require_keyword,
      },
    })
    toast.info($t('wf.toast.starterApplied', { name: $t(preset.labelKey) }))
  }

  function insertPromptVariable(token) {
    if (!selectedNode) return
    const current = String(selectedNode.prompt || '')
    const el = promptTextareaEl
    let nextValue = current
    let nextCursor = current.length + token.length

    if (el && typeof el.selectionStart === 'number' && typeof el.selectionEnd === 'number') {
      const start = el.selectionStart
      const end = el.selectionEnd
      nextValue = current.slice(0, start) + token + current.slice(end)
      nextCursor = start + token.length
    } else {
      const sep = current.length > 0 && !/\s$/.test(current) ? ' ' : ''
      nextValue = current + sep + token
      nextCursor = nextValue.length
    }

    patchSelectedNode({ prompt: nextValue })
    void tick().then(() => {
      if (promptTextareaEl && typeof promptTextareaEl.focus === 'function') {
        promptTextareaEl.focus()
        if (typeof promptTextareaEl.setSelectionRange === 'function') {
          promptTextareaEl.setSelectionRange(nextCursor, nextCursor)
        }
      }
    })
  }

  function handleDeleteSelectedNode() {
    if (!draft || !selectedNodeId) return
    const targetId = selectedNodeId
    draft = {
      ...draft,
      nodes: draft.nodes.filter((n) => n.id !== targetId),
      edges: draft.edges.filter((e) => e.source !== targetId && e.target !== targetId),
    }
    selectedNodeId = ''
    isDirty = true
  }

  function patchSelectedEdge(patch) {
    if (!draft || !selectedEdgeId) return
    draft = {
      ...draft,
      edges: draft.edges.map((edge) => (edge.id === selectedEdgeId ? { ...edge, ...patch } : edge)),
    }
    isDirty = true
  }

  function handleDeleteSelectedEdge() {
    if (!draft || !selectedEdgeId) return
    const targetId = selectedEdgeId
    draft = {
      ...draft,
      edges: draft.edges.filter((edge) => edge.id !== targetId),
    }
    selectedEdgeId = ''
    isDirty = true
  }

  function patchDraftMeta(patch) {
    if (!draft) return
    draft = { ...draft, ...patch }
    isDirty = true
  }

  function patchLoopPolicy(patch) {
    if (!draft) return
    draft = {
      ...draft,
      loop_policy: {
        ...draft.loop_policy,
        ...patch,
      },
    }
    isDirty = true
  }

  function toggleDraftPlatform(plat) {
    if (!draft) return
    const current = Array.isArray(draft.platforms) ? draft.platforms : []
    const next = current.includes(plat)
      ? current.filter((p) => p !== plat)
      : [...current, plat]
    patchDraftMeta({ platforms: next })
  }

  function handleSelectHistoryRun(runId) {
    const found = ($workflowRuns || []).find((r) => r.id === runId)
    if (!found) return
    activeWorkflowRun.set(found)
    if (found.workflow_id && found.workflow_id !== draft?.id) {
      const matchingWf = ($workflows || []).find((w) => w.id === found.workflow_id)
      if (matchingWf) {
        activeWorkflowId.set(matchingWf.id)
        draft = cloneDraft(matchingWf)
        draftSourceId = matchingWf.id
        isDirty = false
      }
    }
  }

  async function handleSteerNode() {
    if (!currentRun?.id || !selectedNode?.id || steeringAction) return
    const directive = steerInput.trim()
    if (!directive) {
      toast.warning($t('wf.toast.steerEmpty'))
      return
    }
    steeringAction = true
    try {
      await steerWorkflowNode(currentRun.id, selectedNode.id, directive)
      steerInput = ''
      toast.success($t('wf.toast.steered', { node: selectedNode.label }))
    } catch (err) {
      toast.error($t('wf.toast.steerFailed', { error: err?.message || String(err) }))
    } finally {
      steeringAction = false
    }
  }

  async function handleRerunFromNode() {
    if (!currentRun?.id || !selectedNode?.id || steeringAction) return
    steeringAction = true
    try {
      const directive = steerInput.trim()
      const rerun = await rerunWorkflowFromNode(currentRun.id, selectedNode.id, directive)
      steerInput = ''
      toast.success($t('wf.toast.rerunStarted', { node: selectedNode.label }))
      if (rerun) {
        dispatch('runStarted', { run: rerun, workflow: draft })
      }
    } catch (err) {
      toast.error($t('wf.toast.rerunFailed', { error: err?.message || String(err) }))
    } finally {
      steeringAction = false
    }
  }

  async function handleCopyArtifact(art) {
    await copyTextWithFeedback(art, {
      maskPrivacy: true,
      label: $t('wf.toast.artifactCopied'),
    })
  }

  async function handleOpenArtifact(art) {
    const clean = String(art || '').trim()
    if (!clean) return
    if (/^https?:\/\//i.test(clean)) {
      await openExternalURL(clean)
      return
    }
    await revealPathInSystem(clean)
  }

  function artifactIconName(art) {
    const low = String(art || '').trim().toLowerCase()
    if (/^https?:\/\//.test(low)) return 'globe'
    if (/\.(html?|json|py|js|mjs|ts|go|java|c|cpp|h|sh|yml|yaml)$/.test(low)) return 'file-code'
    return 'file-text'
  }

  function handleOpenSwarm() {
    dispatch('openSwarm', {
      sessionId: currentRun?.session_id || '',
      runId: currentRun?.id || '',
      workflowId: draft?.id || '',
    })
  }
</script>

<div class="wf-studio" class:embedded>
  <input
    bind:this={importInputEl}
    type="file"
    accept=".json,application/json"
    class="sr-only-input"
    on:change={handleImportFileChange}
  />

  <!-- Calm Top Control Strip -->
  <header class="studio-topbar">
    <div class="topbar-left">
      <button
        type="button"
        class="icon-btn"
        class:active={leftRailOpen}
        title={$t('wf.toolbar.toggleLeftRail')}
        aria-label={$t('wf.toolbar.toggleLeftRail')}
        on:click={() => (leftRailOpen = !leftRailOpen)}
      >
        <Icon name="panel-left" size={14} />
      </button>

      <SegmentedTabs
        items={modeTabs}
        active={mode}
        variant="segmented"
        size="sm"
        ariaLabel={$t('wf.title')}
        on:change={handleModeChange}
      />

      <div class="wf-select-wrap">
        <select
          class="cap-select wf-select"
          aria-label={$t('wf.toolbar.selectWorkflow')}
          value={draft?.id || ''}
          on:change={handleSelectWorkflowChange}
        >
          {#if $builtinWorkflows.length > 0}
            <optgroup label={$t('wf.groups.presets')}>
              {#each $builtinWorkflows as wf (wf.id)}
                <option value={wf.id}>{wf.name}</option>
              {/each}
            </optgroup>
          {/if}
          {#if $customWorkflows.length > 0}
            <optgroup label={$t('wf.groups.custom')}>
              {#each $customWorkflows as wf (wf.id)}
                <option value={wf.id}>{wf.name}</option>
              {/each}
            </optgroup>
          {/if}
          {#if draft && !$workflows.some((w) => w.id === draft.id)}
            <option value={draft.id}>{draft.name}</option>
          {/if}
        </select>

        {#if draft}
          <span class="origin-pill" class:custom={!draft.builtin}>
            {draft.builtin ? $t('wf.toolbar.builtinBadge') : $t('wf.toolbar.customBadge')}
          </span>
        {/if}
      </div>
    </div>

    <div class="topbar-right">
      <button type="button" class="tool-btn" on:click={handleNewWorkflow}>
        <Icon name="plus" size={13} />
        <span>{$t('wf.toolbar.newBtn')}</span>
      </button>

      <button type="button" class="tool-btn" disabled={!draft} on:click={handleCloneWorkflow}>
        <Icon name="copy" size={13} />
        <span>{$t('wf.toolbar.cloneBtn')}</span>
      </button>

      <button
        type="button"
        class="tool-btn"
        class:dirty-btn={isDirty}
        disabled={!draft || saving}
        on:click={handleSaveWorkflow}
      >
        {#if isDirty}
          <span class="dirty-dot" aria-hidden="true"></span>
        {/if}
        <Icon name="save" size={13} />
        <span>{$t('wf.toolbar.saveBtn')}</span>
      </button>

      <span class="bar-sep" aria-hidden="true"></span>

      <button
        type="button"
        class="icon-btn"
        title={$t('wf.toolbar.exportBtn')}
        aria-label={$t('wf.toolbar.exportBtn')}
        disabled={!draft}
        on:click={handleExportJson}
      >
        <Icon name="download" size={14} />
      </button>

      <button
        type="button"
        class="icon-btn"
        title={$t('wf.toolbar.importBtn')}
        aria-label={$t('wf.toolbar.importBtn')}
        on:click={triggerImportJson}
      >
        <Icon name="upload" size={14} />
      </button>

      <span class="bar-sep" aria-hidden="true"></span>

      {#if progress.isActive}
        <button
          type="button"
          class="cta-btn danger"
          disabled={runningAction}
          on:click={handleCancelRun}
        >
          <Icon name="square" size={12} />
          <span>{$t('wf.toolbar.cancelBtn')}</span>
        </button>
      {:else}
        <button
          type="button"
          class="cta-btn primary"
          disabled={!draft || runningAction}
          on:click={handleRunWorkflow}
        >
          <Icon name="play" size={12} />
          <span>{$t('wf.toolbar.runBtn')}</span>
        </button>
      {/if}

      <button
        type="button"
        class="icon-btn"
        class:active={inspectorOpen}
        title={$t('wf.toolbar.toggleInspector')}
        aria-label={$t('wf.toolbar.toggleInspector')}
        on:click={() => (inspectorOpen = !inspectorOpen)}
      >
        <Icon name="sliders" size={14} />
      </button>

      {#if !embedded}
        <button
          type="button"
          class="icon-btn"
          title={$t('wf.toolbar.closeBtn')}
          aria-label={$t('wf.toolbar.closeBtn')}
          on:click={() => dispatch('close')}
        >
          <Icon name="x" size={14} />
        </button>
      {/if}
    </div>
  </header>

  <!-- Live Mode Compact MetricStrip + Slim Goal Bar -->
  {#if mode === 'live'}
    <div class="live-subbar">
      <MetricStrip items={liveMetricItems} compact={true}>
        <div slot="right" class="metric-actions">
          <button type="button" class="swarm-jump-btn" on:click={handleOpenSwarm}>
            <Icon name="radar" size={12} />
            <span>{$t('wf.toolbar.openSwarmBtn')}</span>
          </button>
        </div>
      </MetricStrip>

      <div class="goal-strip">
        <label class="goal-label" for="wf-launch-goal">
          <Icon name="target" size={12} />
          <span>{$t('wf.toolbar.goalLabel')}</span>
        </label>
        <input
          id="wf-launch-goal"
          type="text"
          class="cap-input goal-input"
          bind:value={launchGoal}
          placeholder={$t('wf.toolbar.goalPlaceholder')}
          on:keydown={handleGoalKeyDown}
        />
        <select
          class="cap-select plat-select"
          aria-label={$t('wf.toolbar.platformLabel')}
          bind:value={launchPlatform}
        >
          {#each WORKFLOW_PLATFORMS as plat (plat)}
            <option value={plat}>{$t(`wf.platforms.${plat}`)}</option>
          {/each}
        </select>
      </div>
    </div>
  {/if}

  <!-- 3-Pane Workspace -->
  <div class="studio-workspace">
    <!-- Left Rail (220px, collapsible) -->
    {#if leftRailOpen}
      <aside class="left-rail">
        {#if mode === 'builder'}
          <div class="rail-section">
            <div class="rail-head">
              <span class="rail-title">{$t('wf.palette.title')}</span>
              <span class="rail-sub">{$t('wf.palette.subtitle')}</span>
            </div>

            <div class="palette-list">
              {#each paletteItems as item (item.kind)}
                <button
                  type="button"
                  class="palette-item"
                  title={$t('wf.palette.addNodeTip', { label: item.label })}
                  on:click={() => handleAddNode(item.kind)}
                >
                  <span class="palette-icon tone-{item.tone}" aria-hidden="true">
                    <Icon name={item.icon} size={13} />
                  </span>
                  <span class="palette-copy">
                    <span class="palette-label truncate">{item.label}</span>
                    <span class="palette-role truncate">{item.role}</span>
                  </span>
                  <Icon name="plus" size={12} />
                </button>
              {/each}
            </div>
          </div>

          <div class="rail-section border-top">
            <div class="rail-head">
              <span class="rail-title">{$t('wf.palette.connectHeading')}</span>
            </div>
            <div class="tool-stack">
              <button
                type="button"
                class="stack-btn"
                class:active={connectMode === 'forward'}
                on:click={() => toggleConnectMode('forward')}
              >
                <Icon name="arrow-right" size={13} />
                <span>{$t('wf.canvas.connectForward')}</span>
              </button>
              <button
                type="button"
                class="stack-btn loop-btn"
                class:active={connectMode === 'loop_back'}
                on:click={() => toggleConnectMode('loop_back')}
              >
                <Icon name="repeat" size={13} />
                <span>{$t('wf.canvas.connectLoopBack')}</span>
              </button>
              <button type="button" class="stack-btn" on:click={handleAutoLayout}>
                <Icon name="layers" size={13} />
                <span>{$t('wf.canvas.autoLayout')}</span>
              </button>
            </div>
            <p class="rail-hint">{$t('wf.palette.loopHint')}</p>
          </div>
        {:else}
          <!-- Live Mode Left Rail: Run History + Iteration Reflections -->
          <div class="rail-section">
            <div class="rail-head">
              <span class="rail-title">{$t('wf.history.title')}</span>
              <span class="count-pill tabular-nums">{runHistoryItems.length}</span>
            </div>

            {#if runHistoryItems.length === 0}
              <p class="empty-copy">{$t('wf.history.emptyRuns')}</p>
            {:else}
              <div class="history-list">
                {#each runHistoryItems as item (item.id)}
                  <button
                    type="button"
                    class="history-card"
                    class:selected={item.selected}
                    title={$t('wf.history.selectRunTip')}
                    on:click={() => handleSelectHistoryRun(item.id)}
                  >
                    <div class="history-top">
                      <span
                        class="run-dot status-{item.status}"
                        class:pulse={item.isActive}
                        aria-hidden="true"
                      ></span>
                      <span class="history-name truncate">{item.workflowName}</span>
                    </div>
                    <div class="history-meta">
                      <span>{item.statusLabel}</span>
                      <span class="tabular-nums">{item.iterText}</span>
                      {#if item.timeText}
                        <span class="tabular-nums">{item.timeText}</span>
                      {/if}
                    </div>
                  </button>
                {/each}
              </div>
            {/if}
          </div>

          <div class="rail-section border-top">
            <div class="rail-head">
              <span class="rail-title">
                {$t('wf.history.iterationsHeading', { count: iterationCards.length })}
              </span>
            </div>

            {#if iterationCards.length === 0}
              <p class="empty-copy">{$t('wf.history.noIterations')}</p>
            {:else}
              <div class="iter-list">
                {#each iterationCards as card (card.key)}
                  <article class="iter-card">
                    <div class="iter-card-head">
                      <span class="iter-chip tabular-nums">
                        <Icon name="repeat" size={10} />
                        <span>{$t('wf.history.iterLabel', { n: card.iteration })}</span>
                      </span>
                      {#if card.timeText}
                        <span class="iter-time tabular-nums">{card.timeText}</span>
                      {/if}
                    </div>

                    <div class="iter-route">
                      <span class="truncate">{card.triggerLabel}</span>
                      <Icon name="arrow-right" size={11} />
                      <span class="truncate">{card.targetLabel}</span>
                    </div>

                    {#if card.failureSummary || card.reason}
                      <div class="iter-block">
                        <span class="iter-block-label">{$t('wf.history.failureLabel')}</span>
                        <p class="iter-block-text">{card.failureSummary || card.reason}</p>
                      </div>
                    {/if}

                    {#if card.nextDirective}
                      <div class="iter-block directive">
                        <span class="iter-block-label">{$t('wf.history.directiveLabel')}</span>
                        <p class="iter-block-text">{card.nextDirective}</p>
                      </div>
                    {/if}
                  </article>
                {/each}
              </div>
            {/if}
          </div>
        {/if}
      </aside>
    {/if}

    <!-- Center Canvas -->
    <main class="canvas-pane">
      <WorkflowCanvas
        bind:this={canvasRef}
        workflow={draft}
        run={mode === 'live' ? currentRun : null}
        {mode}
        bind:selectedNodeId
        bind:selectedEdgeId
        bind:connectMode
        on:selectNode={() => (inspectorOpen = true)}
        on:change={handleCanvasChange}
        on:createEdge={handleCreateEdge}
        on:autoLayout={handleAutoLayout}
      />
    </main>

    <!-- Right Inspector (300px, collapsible) -->
    {#if inspectorOpen}
      <aside class="right-inspector">
        {#if mode === 'builder'}
          {#if selectedNode}
            <div class="insp-section">
              <div class="insp-head">
                <span class="insp-title">
                  <Icon name={selectedNodeMeta?.icon || 'sliders'} size={13} />
                  <span>{$t('wf.inspector.nodeHeading')}</span>
                </span>
                <span class="mono-id">{selectedNode.id}</span>
              </div>

              <div class="field">
                <label class="field-label" for="wf-node-label">{$t('wf.inspector.label')}</label>
                <input
                  id="wf-node-label"
                  type="text"
                  class="cap-input"
                  value={selectedNode.label}
                  on:input={(e) => patchSelectedNode({ label: e.currentTarget.value })}
                />
              </div>

              <div class="field">
                <label class="field-label" for="wf-node-kind">{$t('wf.inspector.kind')}</label>
                <select
                  id="wf-node-kind"
                  class="cap-select"
                  value={selectedNode.kind}
                  on:change={handleNodeKindChange}
                >
                  {#each WORKFLOW_NODE_KINDS as nk (nk.kind)}
                    <option value={nk.kind}>{$t(nk.labelKey)}</option>
                  {/each}
                </select>
              </div>

              <div class="field">
                <label class="field-label" for="wf-node-role">{$t('wf.inspector.role')}</label>
                <select
                  id="wf-node-role"
                  class="cap-select"
                  value={selectedNode.role}
                  on:change={(e) => patchSelectedNode({ role: e.currentTarget.value })}
                >
                  {#each WORKFLOW_SWARM_ROLES as roleId (roleId)}
                    <option value={roleId}>{$t(`wf.roles.${roleId}`)}</option>
                  {/each}
                </select>
              </div>

              <div class="field">
                <label class="field-label" for="wf-node-model">
                  {$t('wf.inspector.modelOverride')}
                </label>
                <input
                  id="wf-node-model"
                  type="text"
                  class="cap-input"
                  value={selectedNode.model_override}
                  placeholder={$t('wf.inspector.modelPlaceholder')}
                  on:input={(e) => patchSelectedNode({ model_override: e.currentTarget.value })}
                />
              </div>

              {#if selectedNode.kind === 'prompt_node' && selectedPromptConfig}
                <div class="policy-divider">
                  <Icon name="sparkles" size={12} />
                  <span>{$t('wf.inspector.promptSectionHeading')}</span>
                </div>

                <div class="field">
                  <span class="field-label">{$t('wf.inspector.promptStarterLabel')}</span>
                  <Select
                    id="wf-prompt-starter"
                    fullWidth={true}
                    size="sm"
                    options={promptStarterOptions}
                    value={selectedPromptConfig.starter_preset}
                    placeholder={$t('wf.inspector.promptStarterPlaceholder')}
                    ariaLabel={$t('wf.inspector.promptStarterLabel')}
                    on:change={handleApplyPromptStarter}
                  />
                </div>

                <div class="field">
                  <span class="field-label">{$t('wf.inspector.execModeLabel')}</span>
                  <SegmentedTabs
                    items={promptExecModeTabs}
                    active={selectedPromptConfig.exec_mode}
                    variant="segmented"
                    size="xs"
                    ariaLabel={$t('wf.inspector.execModeLabel')}
                    on:change={(e) =>
                      patchSelectedNodeConfig({ exec_mode: e.detail?.id || 'direct_llm' })}
                  />
                </div>

                <div class="field">
                  <label class="field-label" for="wf-prompt-system">
                    {$t('wf.inspector.systemPromptLabel')}
                  </label>
                  <textarea
                    id="wf-prompt-system"
                    class="cap-textarea"
                    rows="3"
                    value={selectedPromptConfig.system_prompt}
                    placeholder={$t('wf.inspector.systemPromptPlaceholder')}
                    on:input={(e) =>
                      patchSelectedNodeConfig({ system_prompt: e.currentTarget.value })}
                  ></textarea>
                </div>

                <div class="field">
                  <label class="field-label" for="wf-node-prompt">
                    {$t('wf.inspector.userPromptLabel')}
                  </label>
                  <textarea
                    bind:this={promptTextareaEl}
                    id="wf-node-prompt"
                    class="cap-textarea"
                    rows="5"
                    value={selectedNode.prompt}
                    placeholder={$t('wf.inspector.userPromptPlaceholder')}
                    on:input={(e) => patchSelectedNode({ prompt: e.currentTarget.value })}
                  ></textarea>
                  <div class="var-chip-block">
                    <span class="var-chip-caption">{$t('wf.inspector.insertVarHeading')}</span>
                    <div class="var-chips">
                      {#each PROMPT_TEMPLATE_VARIABLES as token (token)}
                        <button
                          type="button"
                          class="var-chip mono"
                          on:click={() => insertPromptVariable(token)}
                        >
                          {token}
                        </button>
                      {/each}
                    </div>
                  </div>
                </div>

                <div class="field">
                  <span class="field-label">{$t('wf.inspector.outputFormatLabel')}</span>
                  <Select
                    id="wf-prompt-output-fmt"
                    fullWidth={true}
                    size="sm"
                    options={promptOutputFormatOptions}
                    value={selectedPromptConfig.output_format}
                    ariaLabel={$t('wf.inspector.outputFormatLabel')}
                    on:change={(e) =>
                      patchSelectedNodeConfig({ output_format: e.detail?.value || 'markdown' })}
                  />
                </div>

                <div class="field">
                  <label class="field-label" for="wf-prompt-pass-gate">
                    {$t('wf.inspector.passGateLabel')}
                  </label>
                  <input
                    id="wf-prompt-pass-gate"
                    type="text"
                    class="cap-input"
                    value={selectedPromptConfig.require_keyword}
                    placeholder={$t('wf.inspector.passGatePlaceholder')}
                    on:input={(e) =>
                      patchSelectedNodeConfig({ require_keyword: e.currentTarget.value })}
                  />
                  <span class="field-hint">{$t('wf.inspector.passGateHint')}</span>
                </div>

                {#if selectedPromptConfig.exec_mode === 'agent_tools'}
                  <div class="field">
                    <ToggleSwitch
                      checked={selectedNode.allow_intel}
                      label={$t('wf.inspector.allowIntel')}
                      description={$t('wf.inspector.allowIntelDesc')}
                      on:change={(e) => patchSelectedNode({ allow_intel: Boolean(e.detail?.checked) })}
                    />
                  </div>
                {/if}
              {:else if selectedNode.kind === 're_writeup' && selectedWriteupConfig}
                <div class="policy-divider">
                  <Icon name="file-text" size={12} />
                  <span>{$t('wf.inspector.writeupSectionHeading')}</span>
                </div>

                <div class="field">
                  <span class="field-label">{$t('wf.inspector.writeupFormatLabel')}</span>
                  <Select
                    id="wf-writeup-format"
                    fullWidth={true}
                    size="sm"
                    options={writeupFormatOptions}
                    value={selectedWriteupConfig.format}
                    ariaLabel={$t('wf.inspector.writeupFormatLabel')}
                    on:change={(e) =>
                      patchSelectedNodeConfig({ format: e.detail?.value || 'markdown' })}
                  />
                </div>

                <div class="field">
                  <ToggleSwitch
                    checked={selectedWriteupConfig.include_evidence}
                    label={$t('wf.inspector.includeEvidenceLabel')}
                    description={$t('wf.inspector.includeEvidenceDesc')}
                    on:change={(e) =>
                      patchSelectedNodeConfig({ include_evidence: Boolean(e.detail?.checked) })}
                  />
                </div>

                <div class="field">
                  <ToggleSwitch
                    checked={selectedWriteupConfig.save_to_notes}
                    label={$t('wf.inspector.saveToNotesLabel')}
                    description={$t('wf.inspector.saveToNotesDesc')}
                    on:change={(e) =>
                      patchSelectedNodeConfig({ save_to_notes: Boolean(e.detail?.checked) })}
                  />
                </div>

                <div class="field">
                  <label class="field-label" for="wf-node-prompt">
                    {$t('wf.inspector.writeupInstructionsLabel')}
                  </label>
                  <textarea
                    id="wf-node-prompt"
                    class="cap-textarea"
                    rows="4"
                    value={selectedNode.prompt}
                    placeholder={$t('wf.inspector.writeupInstructionsPlaceholder')}
                    on:input={(e) => patchSelectedNode({ prompt: e.currentTarget.value })}
                  ></textarea>
                </div>
              {:else}
                <div class="field">
                  <label class="field-label" for="wf-node-prompt">{$t('wf.inspector.prompt')}</label>
                  <textarea
                    id="wf-node-prompt"
                    class="cap-textarea"
                    rows="4"
                    value={selectedNode.prompt}
                    placeholder={$t('wf.inspector.promptPlaceholder')}
                    on:input={(e) => patchSelectedNode({ prompt: e.currentTarget.value })}
                  ></textarea>
                </div>

                <div class="field">
                  <ToggleSwitch
                    checked={selectedNode.allow_intel}
                    label={$t('wf.inspector.allowIntel')}
                    description={$t('wf.inspector.allowIntelDesc')}
                    on:change={(e) => patchSelectedNode({ allow_intel: Boolean(e.detail?.checked) })}
                  />
                </div>
              {/if}

              <div class="field-row">
                <div class="field">
                  <label class="field-label" for="wf-node-timeout">
                    {$t('wf.inspector.timeoutSec')}
                  </label>
                  <input
                    id="wf-node-timeout"
                    type="number"
                    min="10"
                    max="3600"
                    class="cap-input"
                    value={selectedNode.timeout_sec}
                    on:change={(e) =>
                      patchSelectedNode({
                        timeout_sec: Math.max(10, Math.min(3600, Number(e.currentTarget.value) || 180)),
                      })}
                  />
                </div>
                <div class="field">
                  <span class="field-label">{$t('wf.inspector.positionLabel')}</span>
                  <div class="pos-readout tabular-nums">
                    {Math.round(selectedNode.x)}, {Math.round(selectedNode.y)}
                  </div>
                </div>
              </div>

              <div class="insp-actions">
                <button
                  type="button"
                  class="danger-btn"
                  disabled={draftNodes.length <= 1}
                  on:click={handleDeleteSelectedNode}
                >
                  <Icon name="trash" size={13} />
                  <span>{$t('wf.inspector.deleteNode')}</span>
                </button>
              </div>
            </div>
          {:else if selectedEdge}
            <div class="insp-section">
              <div class="insp-head">
                <span class="insp-title">
                  <Icon name={selectedEdge.kind === 'loop_back' ? 'repeat' : 'arrow-right'} size={13} />
                  <span>{$t('wf.inspector.edgeHeading')}</span>
                </span>
                <span class="mono-id">{selectedEdge.id}</span>
              </div>

              <div class="route-pill">
                <span class="truncate">{selectedEdgeSourceLabel}</span>
                <Icon name="arrow-right" size={12} />
                <span class="truncate">{selectedEdgeTargetLabel}</span>
              </div>

              <div class="field">
                <label class="field-label" for="wf-edge-kind">{$t('wf.inspector.edgeKind')}</label>
                <select
                  id="wf-edge-kind"
                  class="cap-select"
                  value={selectedEdge.kind}
                  on:change={(e) => patchSelectedEdge({ kind: e.currentTarget.value })}
                >
                  {#each WORKFLOW_EDGE_KINDS as ek (ek)}
                    <option value={ek}>{$t(`wf.edgeKinds.${ek}`)}</option>
                  {/each}
                </select>
              </div>

              <div class="field">
                <label class="field-label" for="wf-edge-cond">{$t('wf.inspector.condition')}</label>
                <select
                  id="wf-edge-cond"
                  class="cap-select"
                  value={selectedEdge.condition}
                  on:change={(e) => patchSelectedEdge({ condition: e.currentTarget.value })}
                >
                  {#each WORKFLOW_EDGE_CONDITIONS as ec (ec)}
                    <option value={ec}>{$t(`wf.edgeConditions.${ec}`)}</option>
                  {/each}
                </select>
              </div>

              <div class="field">
                <label class="field-label" for="wf-edge-label">{$t('wf.inspector.edgeLabel')}</label>
                <input
                  id="wf-edge-label"
                  type="text"
                  class="cap-input"
                  value={selectedEdge.label}
                  placeholder={$t('wf.inspector.edgeLabelPlaceholder')}
                  on:input={(e) => patchSelectedEdge({ label: e.currentTarget.value })}
                />
              </div>

              <div class="insp-actions">
                <button type="button" class="danger-btn" on:click={handleDeleteSelectedEdge}>
                  <Icon name="trash" size={13} />
                  <span>{$t('wf.inspector.deleteEdge')}</span>
                </button>
              </div>
            </div>
          {:else if draft}
            <div class="insp-section">
              <div class="insp-head">
                <span class="insp-title">
                  <Icon name="settings" size={13} />
                  <span>{$t('wf.inspector.workflowHeading')}</span>
                </span>
              </div>

              {#if draft.builtin}
                <div class="callout info">
                  <Icon name="info" size={13} />
                  <span>{$t('wf.inspector.builtinReadonlyHint')}</span>
                </div>
              {/if}

              {#if !validation.valid}
                <div class="callout danger">
                  <div class="callout-head">
                    <Icon name="alert-triangle" size={13} />
                    <span>{$t('wf.inspector.validationErrors', { count: validation.errors.length })}</span>
                  </div>
                  <ul class="err-list">
                    {#each validation.errors as err, idx (`${err.code}-${idx}`)}
                      <li>{err.message}</li>
                    {/each}
                  </ul>
                </div>
              {/if}

              <div class="field">
                <label class="field-label" for="wf-meta-name">{$t('wf.inspector.name')}</label>
                <input
                  id="wf-meta-name"
                  type="text"
                  class="cap-input"
                  value={draft.name}
                  on:input={(e) => patchDraftMeta({ name: e.currentTarget.value })}
                />
              </div>

              <div class="field">
                <label class="field-label" for="wf-meta-desc">{$t('wf.inspector.description')}</label>
                <textarea
                  id="wf-meta-desc"
                  class="cap-textarea"
                  rows="3"
                  value={draft.description}
                  placeholder={$t('wf.inspector.descriptionPlaceholder')}
                  on:input={(e) => patchDraftMeta({ description: e.currentTarget.value })}
                ></textarea>
              </div>

              <div class="field">
                <span class="field-label">{$t('wf.inspector.platforms')}</span>
                <div class="plat-chips">
                  {#each WORKFLOW_PLATFORMS as plat (plat)}
                    <button
                      type="button"
                      class="plat-chip"
                      class:active={draft.platforms.includes(plat)}
                      on:click={() => toggleDraftPlatform(plat)}
                    >
                      {$t(`wf.platforms.${plat}`)}
                    </button>
                  {/each}
                </div>
              </div>

              <div class="policy-divider">
                <Icon name="repeat" size={12} />
                <span>{$t('wf.inspector.loopPolicyHeading')}</span>
              </div>

              <div class="field">
                <ToggleSwitch
                  checked={draft.loop_policy.enabled}
                  label={$t('wf.inspector.loopEnabled')}
                  description={$t('wf.inspector.loopEnabledDesc')}
                  on:change={(e) => patchLoopPolicy({ enabled: Boolean(e.detail?.checked) })}
                />
              </div>

              <div class="field-row">
                <div class="field">
                  <label class="field-label" for="wf-loop-max">
                    {$t('wf.inspector.maxIterations')}
                  </label>
                  <input
                    id="wf-loop-max"
                    type="number"
                    min={WORKFLOW_MIN_ITERATIONS}
                    max={WORKFLOW_MAX_ITERATIONS}
                    class="cap-input"
                    value={draft.loop_policy.max_iterations}
                    on:change={(e) =>
                      patchLoopPolicy({
                        max_iterations: Math.max(
                          WORKFLOW_MIN_ITERATIONS,
                          Math.min(
                            WORKFLOW_MAX_ITERATIONS,
                            Math.round(Number(e.currentTarget.value) || WORKFLOW_MIN_ITERATIONS),
                          ),
                        ),
                      })}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="wf-loop-score">
                    {$t('wf.inspector.targetScore')}
                  </label>
                  <input
                    id="wf-loop-score"
                    type="number"
                    min="0.1"
                    max="1.0"
                    step="0.05"
                    class="cap-input"
                    value={draft.loop_policy.target_score}
                    on:change={(e) =>
                      patchLoopPolicy({
                        target_score: Math.max(0.1, Math.min(1, Number(e.currentTarget.value) || 0.85)),
                      })}
                  />
                </div>
              </div>

              <div class="iter-quick-row">
                <span class="iter-quick-label">{$t('wf.inspector.maxIterationsQuickLabel')}</span>
                <div
                  class="iter-preset-pills"
                  role="group"
                  aria-label={$t('wf.inspector.maxIterationsQuickAria')}
                >
                  {#each WORKFLOW_ITERATION_PRESETS as cap (cap)}
                    <button
                      type="button"
                      class="iter-preset-pill tabular-nums"
                      class:active={Number(draft.loop_policy.max_iterations) === cap}
                      on:click={() => patchLoopPolicy({ max_iterations: cap })}
                    >
                      {cap}
                    </button>
                  {/each}
                </div>
              </div>

              <div class="field">
                <label class="field-label" for="wf-loop-exit">
                  {$t('wf.inspector.exitCondition')}
                </label>
                <select
                  id="wf-loop-exit"
                  class="cap-select"
                  value={draft.loop_policy.exit_condition}
                  on:change={(e) => patchLoopPolicy({ exit_condition: e.currentTarget.value })}
                >
                  {#each WORKFLOW_EXIT_CONDITIONS as cond (cond)}
                    <option value={cond}>{$t(`wf.exitConditions.${cond}`)}</option>
                  {/each}
                </select>
              </div>

              <div class="field">
                <label class="field-label" for="wf-loop-prompt">
                  {$t('wf.inspector.feedbackPrompt')}
                </label>
                <textarea
                  id="wf-loop-prompt"
                  class="cap-textarea"
                  rows="3"
                  value={draft.loop_policy.feedback_prompt}
                  placeholder={$t('wf.inspector.feedbackPromptPlaceholder')}
                  on:input={(e) => patchLoopPolicy({ feedback_prompt: e.currentTarget.value })}
                ></textarea>
              </div>

              {#if !draft.builtin}
                <div class="insp-actions">
                  <button type="button" class="danger-btn" on:click={handleDeleteWorkflow}>
                    <Icon name="trash" size={13} />
                    <span>{$t('wf.inspector.deleteWorkflow')}</span>
                  </button>
                </div>
              {/if}
            </div>
          {/if}
        {:else}
          <!-- Live Mode Inspector -->
          {#if selectedNode}
            <div class="insp-section">
              <div class="insp-head">
                <span class="insp-title">
                  <Icon name={selectedNodeMeta?.icon || 'activity'} size={13} />
                  <span class="truncate">{selectedNode.label}</span>
                </span>
                <span class="status-pill status-{selectedNodeState?.status || 'pending'}">
                  {$t(`wf.status.${selectedNodeState?.status || 'pending'}`)}
                </span>
              </div>

              <div class="kv-grid">
                <div class="kv-cell">
                  <span class="kv-key">{$t('wf.inspector.iteration')}</span>
                  <span class="kv-val tabular-nums">
                    {selectedNodeState?.iteration || 0} / {progress.maxIterations}
                  </span>
                </div>
                <div class="kv-cell">
                  <span class="kv-key">{$t('wf.inspector.duration')}</span>
                  <span class="kv-val tabular-nums">{selectedNodeDurationText}</span>
                </div>
                <div class="kv-cell">
                  <span class="kv-key">{$t('wf.inspector.evidence')}</span>
                  <span class="kv-val tabular-nums">{selectedNodeState?.evidence_count || 0}</span>
                </div>
                <div class="kv-cell">
                  <span class="kv-key">{$t('wf.inspector.swarmLane')}</span>
                  <span class="kv-val truncate">{selectedNodeState?.swarm_lane_id || selectedNode.role}</span>
                </div>
              </div>

              <div class="live-block">
                <span class="field-label">{$t('wf.inspector.summary')}</span>
                <p class="live-copy">
                  {selectedNodeState?.summary || $t('wf.inspector.noSummary')}
                </p>
              </div>

              {#if selectedNodeState?.error}
                <div class="callout danger">
                  <div class="callout-head">
                    <Icon name="alert-circle" size={13} />
                    <span>{$t('wf.inspector.error')}</span>
                  </div>
                  <p class="callout-copy">{selectedNodeState.error}</p>
                </div>
              {/if}

              {#if selectedNodeState?.reflection}
                <div class="callout warning">
                  <div class="callout-head">
                    <Icon name="repeat" size={13} />
                    <span>{$t('wf.inspector.reflection')}</span>
                  </div>
                  <p class="callout-copy">{selectedNodeState.reflection}</p>
                </div>
              {/if}

              <div class="live-block logs-block">
                <div class="logs-head">
                  <span class="logs-title">
                    <Icon name="terminal" size={12} />
                    <span>{$t('wf.inspector.logsHeading', { count: selectedNodeLogs.length })}</span>
                  </span>
                </div>

                <SegmentedTabs
                  items={nodeLogFilterTabs}
                  active={nodeLogFilter}
                  variant="segmented"
                  size="xs"
                  ariaLabel={$t('wf.inspector.logsFilterAria')}
                  on:change={(e) => (nodeLogFilter = e.detail?.id || 'all')}
                />

                {#if selectedNodeLogs.length === 0}
                  <p class="empty-copy logs-empty-hint">{$t('wf.inspector.logsEmptyPending')}</p>
                {:else}
                  <CodePayloadViewer
                    tone="terminal"
                    searchable={true}
                    wrap={true}
                    privacyMask={true}
                    compact={true}
                    maxHeight="280px"
                    filename={`workflow-${selectedNode.id}-logs.log`}
                    content={formattedSelectedNodeLogs}
                    emptyText={$t('wf.inspector.logsEmptyFiltered')}
                  />
                {/if}
              </div>

              <div class="live-block">
                <span class="field-label">
                  {$t('wf.inspector.artifacts', { count: selectedNodeState?.artifacts?.length || 0 })}
                </span>
                {#if !selectedNodeState?.artifacts?.length}
                  <p class="empty-copy">{$t('wf.inspector.noArtifacts')}</p>
                {:else}
                  <div class="artifact-list">
                    {#each selectedNodeState.artifacts as art, idx (`${art}-${idx}`)}
                      <div class="artifact-card">
                        <div class="artifact-path-row">
                          <Icon name={artifactIconName(art)} size={12} />
                          <span class="artifact-path truncate mono" title={art}>{art}</span>
                        </div>
                        <div class="artifact-actions">
                          <button
                            type="button"
                            class="artifact-act-btn open"
                            title={$t('wf.inspector.openArtifactTip')}
                            on:click={() => handleOpenArtifact(art)}
                          >
                            <Icon name="external-link" size={11} />
                            <span>{$t('wf.inspector.openArtifactBtn')}</span>
                          </button>
                          <button
                            type="button"
                            class="artifact-act-btn"
                            title={$t('wf.inspector.copyArtifactTip')}
                            on:click={() => handleCopyArtifact(art)}
                          >
                            <Icon name="copy" size={11} />
                            <span>{$t('wf.inspector.copyPathBtn')}</span>
                          </button>
                        </div>
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>

              <div class="policy-divider">
                <Icon name="send" size={12} />
                <span>{$t('wf.inspector.steerHeading')}</span>
              </div>

              <div class="field">
                <textarea
                  id="wf-steer-input"
                  class="cap-textarea"
                  rows="3"
                  bind:value={steerInput}
                  placeholder={$t('wf.inspector.steerPlaceholder')}
                  disabled={!currentRun?.id || steeringAction}
                ></textarea>
              </div>

              <div class="steer-actions">
                <button
                  type="button"
                  class="tool-btn primary-soft"
                  disabled={!currentRun?.id || steeringAction || !steerInput.trim()}
                  on:click={handleSteerNode}
                >
                  <Icon name="send" size={12} />
                  <span>{$t('wf.inspector.steerBtn')}</span>
                </button>
                <button
                  type="button"
                  class="tool-btn"
                  disabled={!currentRun?.id || steeringAction}
                  on:click={handleRerunFromNode}
                >
                  <Icon name="refresh" size={12} />
                  <span>{$t('wf.inspector.rerunBtn')}</span>
                </button>
              </div>
            </div>
          {:else}
            <div class="insp-section">
              <div class="insp-head">
                <span class="insp-title">
                  <Icon name="activity" size={13} />
                  <span>{$t('wf.inspector.liveOverviewHeading')}</span>
                </span>
              </div>

              {#if currentRun}
                <div class="kv-grid">
                  <div class="kv-cell">
                    <span class="kv-key">{$t('wf.inspector.workflowLabel')}</span>
                    <span class="kv-val truncate">{currentRun.workflow_name || draft?.name || '—'}</span>
                  </div>
                  <div class="kv-cell">
                    <span class="kv-key">{$t('wf.inspector.platformLabel')}</span>
                    <span class="kv-val">{currentRun.platform || '—'}</span>
                  </div>
                  <div class="kv-cell">
                    <span class="kv-key">{$t('wf.inspector.status')}</span>
                    <span class="kv-val">{$t(`wf.status.${currentRun.status}`)}</span>
                  </div>
                  <div class="kv-cell">
                    <span class="kv-key">{$t('wf.inspector.loopBudgetLabel')}</span>
                    <span class="kv-val tabular-nums">
                      {currentRun.current_iteration} / {currentRun.max_iterations}
                    </span>
                  </div>
                </div>
                {#if currentRun.goal}
                  <div class="live-block">
                    <span class="field-label">{$t('wf.inspector.goalLabel')}</span>
                    <p class="live-copy">{currentRun.goal}</p>
                  </div>
                {/if}
              {/if}

              <div class="callout info">
                <Icon name="info" size={13} />
                <span>{$t('wf.inspector.selectNodeHint')}</span>
              </div>
            </div>
          {/if}
        {/if}
      </aside>
    {/if}
  </div>
</div>

<style>
  .wf-studio {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    min-height: 460px;
    background: var(--bg-app);
    color: var(--text-primary);
    overflow: hidden;
  }

  .wf-studio.embedded {
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
  }

  .sr-only-input {
    display: none;
  }

  .studio-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 44px;
    padding: 6px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .topbar-left,
  .topbar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .wf-select-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .wf-select {
    height: 28px;
    min-width: 190px;
    max-width: 268px;
    font-size: var(--text-xs);
  }

  .origin-pill {
    font-size: 10px;
    font-weight: 600;
    padding: 2px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    border: 1px solid var(--border-subtle);
    white-space: nowrap;
  }

  .origin-pill.custom {
    background: var(--accent-soft);
    color: var(--accent);
    border-color: var(--accent-border);
  }

  .icon-btn,
  .tool-btn,
  .cta-btn,
  .swarm-jump-btn,
  .danger-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 28px;
    border-radius: var(--radius-sm);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .icon-btn {
    width: 28px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
  }

  .icon-btn:hover:not(:disabled),
  .icon-btn.active {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .tool-btn {
    padding: 0 9px;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .tool-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .tool-btn.dirty-btn {
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .tool-btn.primary-soft {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .dirty-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-warning);
  }

  .cta-btn {
    padding: 0 11px;
    font-weight: 600;
    border: 1px solid transparent;
  }

  .cta-btn.primary {
    background: var(--accent);
    color: var(--text-inverse);
  }

  .cta-btn.primary:hover:not(:disabled) {
    background: var(--accent-hover);
  }

  .cta-btn.danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .swarm-jump-btn {
    height: 24px;
    padding: 0 8px;
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 11px;
    font-weight: 600;
  }

  .swarm-jump-btn:hover {
    background: var(--accent);
    color: var(--text-inverse);
  }

  .danger-btn {
    width: 100%;
    border: 1px solid var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .icon-btn:disabled,
  .tool-btn:disabled,
  .cta-btn:disabled,
  .danger-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .bar-sep {
    width: 1px;
    height: 16px;
    background: var(--border-subtle);
    margin: 0 2px;
  }

  .live-subbar {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 10px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .metric-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .goal-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .goal-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .goal-input {
    flex: 1 1 auto;
    height: 28px;
    min-width: 140px;
  }

  .plat-select {
    height: 28px;
    width: 124px;
    flex-shrink: 0;
    font-size: var(--text-xs);
  }

  .studio-workspace {
    display: flex;
    flex: 1 1 auto;
    min-height: 0;
    overflow: hidden;
  }

  .left-rail {
    width: 220px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-subtle);
    overflow-y: auto;
  }

  .canvas-pane {
    flex: 1 1 auto;
    min-width: 0;
    position: relative;
    overflow: hidden;
  }

  .right-inspector {
    width: 340px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border-left: 1px solid var(--border-subtle);
    overflow-y: auto;
  }

  .rail-section,
  .insp-section {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px;
  }

  .rail-section.border-top {
    border-top: 1px solid var(--border-subtle);
  }

  .rail-head,
  .insp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .rail-title,
  .insp-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .rail-sub {
    font-size: 10px;
    color: var(--text-muted);
  }

  .count-pill {
    font-size: 10px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .palette-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .palette-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    text-align: left;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .palette-item:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .palette-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    flex-shrink: 0;
  }

  .palette-icon.tone-accent {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .palette-icon.tone-info {
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .palette-icon.tone-warning {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .palette-icon.tone-success {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .palette-icon.tone-purple {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .palette-copy {
    display: flex;
    flex-direction: column;
    flex: 1 1 auto;
    min-width: 0;
  }

  .palette-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.25;
  }

  .palette-role {
    font-size: 10px;
    color: var(--text-muted);
    line-height: 1.2;
  }

  .tool-stack {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .stack-btn {
    display: flex;
    align-items: center;
    gap: 7px;
    width: 100%;
    height: 28px;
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

  .stack-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .stack-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .stack-btn.loop-btn.active {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .rail-hint,
  .empty-copy {
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-muted);
  }

  .history-list,
  .iter-list,
  .artifact-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .history-card {
    display: flex;
    flex-direction: column;
    gap: 4px;
    width: 100%;
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    text-align: left;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .history-card:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
  }

  .history-card.selected {
    border-color: var(--accent-border);
    background: var(--bg-active);
  }

  .history-top {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .history-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .history-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 10px;
    color: var(--text-muted);
  }

  .run-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--text-muted);
    flex-shrink: 0;
  }

  .run-dot.pulse {
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .run-dot.status-running {
    background: var(--accent);
  }

  .run-dot.status-looping {
    background: var(--status-warning);
  }

  .run-dot.status-completed {
    background: var(--status-success);
  }

  .run-dot.status-failed {
    background: var(--status-danger);
  }

  .iter-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-warning-border);
    background: var(--bg-surface);
  }

  .iter-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .iter-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--status-warning-bg);
    color: var(--status-warning);
    font-size: 10px;
    font-weight: 600;
  }

  .iter-time {
    font-size: 10px;
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .iter-route,
  .route-pill {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
    color: var(--text-secondary);
  }

  .iter-block {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .iter-block.directive {
    padding-top: 4px;
    border-top: 1px dashed var(--border-subtle);
  }

  .iter-block-label {
    font-size: 10px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .iter-block-text {
    font-size: 11px;
    line-height: 1.4;
    color: var(--text-primary);
    word-break: break-word;
  }

  .mono-id {
    font-family: var(--font-mono);
    font-size: 10px;
    color: var(--text-muted);
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .field-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }

  .field-label {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-muted);
  }

  .pos-readout {
    display: flex;
    align-items: center;
    height: 30px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
  }

  .plat-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .plat-chip {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .plat-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .policy-divider {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .insp-actions {
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .callout {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    line-height: 1.45;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }

  .callout.info {
    flex-direction: row;
    align-items: flex-start;
    gap: 7px;
    border-color: var(--status-info-border);
    background: var(--status-info-bg);
    color: var(--text-primary);
  }

  .callout.warning {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
    color: var(--text-primary);
  }

  .callout.danger {
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--text-primary);
  }

  .callout-head {
    display: flex;
    align-items: center;
    gap: 5px;
    font-weight: 600;
    font-size: 11px;
  }

  .callout-copy {
    font-size: 11px;
    line-height: 1.45;
    word-break: break-word;
  }

  .err-list {
    margin-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11px;
  }

  .status-pill {
    font-size: 10px;
    font-weight: 600;
    padding: 2px 7px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .status-pill.status-running {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .status-pill.status-looping {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .status-pill.status-passed {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .status-pill.status-failed {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .kv-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }

  .kv-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .kv-key {
    font-size: 10px;
    color: var(--text-muted);
  }

  .kv-val {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .live-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .live-copy {
    font-size: var(--text-xs);
    line-height: 1.5;
    color: var(--text-secondary);
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    word-break: break-word;
  }

  .field-hint {
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--text-muted);
  }

  .var-chip-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
    margin-top: 2px;
  }

  .var-chip-caption {
    font-size: 10px;
    font-weight: 500;
    color: var(--text-muted);
  }

  .var-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }

  .var-chip {
    display: inline-flex;
    align-items: center;
    height: 22px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--accent);
    font-size: 10.5px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .var-chip:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .artifact-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-secondary);
  }

  .artifact-path-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .artifact-path {
    flex: 1 1 auto;
    min-width: 0;
    font-size: 11px;
    color: var(--text-primary);
  }

  .artifact-actions {
    display: flex;
    align-items: center;
    gap: 5px;
  }

  .artifact-act-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .artifact-act-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .artifact-act-btn.open {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .artifact-act-btn.open:hover {
    background: var(--accent);
    color: var(--text-inverse);
  }

  .steer-actions {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }

  .iter-quick-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    margin-top: -2px;
  }

  .iter-quick-label {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .iter-preset-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .iter-preset-pill {
    height: 22px;
    min-width: 28px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .iter-preset-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .iter-preset-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .logs-block {
    gap: 6px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .logs-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .logs-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .logs-empty-hint {
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px dashed var(--border-default);
  }
</style>
