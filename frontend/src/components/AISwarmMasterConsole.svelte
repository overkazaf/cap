<script>
  import { tick, onDestroy } from 'svelte'
  import '../lib/locales/swarmMaster.js'
  import '../lib/locales/oneShotIntel.js'
  import '../lib/locales/aiSwarm.js'
  import '../lib/locales/preflight.js'
  import { t } from '../lib/i18n.js'
  import { formatTime } from '../lib/format.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import {
    INTEL_SOURCES,
    ONESHOT_DEFAULT_STATIC_ROLES,
    createDefaultIntelPolicy,
    normalizeIntelPolicy,
    isIntelEnabledForRole,
    toggleRoleIntelOverride,
    toggleIntelSource,
  } from '../lib/intelState.js'
  import {
    resolveModulePhaseState,
    resolvePipelineConnectors,
    summarizeSwarmCheckpoint,
    formatModulePhaseBadge,
    formatModulePhaseHandoff,
  } from '../lib/swarmPhaseState.js'
  import Icon from './Icon.svelte'
  import SegmentedTabs from './ui/SegmentedTabs.svelte'

  export let compact = false
  export let fullscreen = false
  export let caseId = ''
  export let caseName = ''
  export let session = null
  export let lanes = []
  export let running = false
  export let launching = false
  export let stopping = false

  export let goal = ''
  export let executionMode = 'adaptive'
  export let infiniteMode = true
  export let maxConcurrency = 4
  export let selectedRoles = []
  export let roleModels = {}
  export let roleTasks = {}
  export let intelPolicy = createDefaultIntelPolicy()

  export let enabledProfiles = []
  export let activeBreakthrough = null
  export let targetAPKName = ''
  export let deviceSerial = ''
  export let targetHealth = null

  export let onLaunchAll = null
  export let onLaunchFresh = null
  export let onCancelAll = null
  export let onPlanTasks = null
  export let onDispatchRole = null
  export let onCancelRole = null
  export let onBroadcastCommand = null
  export let onFocusRole = null
  export let onInspectStage = null
  export let onApplyGoalPreset = null
  export let onPickAPK = null
  export let onToggleDevicePicker = null
  export let onOpenTargetPreflight = null
  export let onUnbindTarget = null

  const MASTER_ROLES = [
    {
      id: 'static-analyst',
      phaseLabel: '01',
      icon: 'file-code',
      tone: 'info',
      localeKey: 'staticAnalyst',
    },
    {
      id: 'dynamic-debugger',
      phaseLabel: '02',
      icon: 'smartphone',
      tone: 'warning',
      localeKey: 'dynamicDebugger',
    },
    {
      id: 'algo-restorer',
      phaseLabel: '03',
      icon: 'cpu',
      tone: 'purple',
      localeKey: 'algoRestorer',
    },
    {
      id: 'service-deployer',
      phaseLabel: '04',
      icon: 'globe',
      tone: 'success',
      localeKey: 'serviceDeployer',
    },
  ]

  const ROLE_IDS = MASTER_ROLES.map((r) => r.id)
  const ROLE_BY_ID = new Map(MASTER_ROLES.map((r) => [r.id, r]))
  const EXEC_MODES = [
    { id: 'oneshot', labelKey: 'swarmMaster.header.modeOneShot', titleKey: 'swarmMaster.header.modeOneShotTitle' },
    { id: 'adaptive', labelKey: 'swarmMaster.header.modeAdaptive', titleKey: 'swarmMaster.header.modeAdaptiveTitle' },
    { id: 'staged', labelKey: 'swarmMaster.header.modeStaged', titleKey: 'swarmMaster.header.modeStagedTitle' },
    { id: 'concurrent', labelKey: 'swarmMaster.header.modeConcurrent', titleKey: 'swarmMaster.header.modeConcurrentTitle' },
  ]
  const CONCURRENCY_STEPS = [2, 3, 4]

  // Local transient state (reset when active case changes)
  let lastCaseKey = '__init__'
  let planning = false
  let planSummary = ''
  let planRecommendedMode = ''
  let planRationales = {}
  let planError = ''

  let dispatchingRole = ''
  let cancellingRole = ''
  let quickSteerRole = ''
  let quickSteerText = ''
  let quickSteerBusy = false
  let quickSteerInputEl = null

  let commandScope = 'all'
  export let commandText = ''
  let commandBusy = false
  let commandInputEl = null
  let logExpanded = false
  let localDispatchLog = []

  let roleCardEls = {}
  let focusedRailRole = ''
  let railFocusTimer = null
  let confirmFreshRun = false
  let confirmFreshTimer = null
  let intelPopoverOpen = false
  let intelPopoverEl = null

  function handleIntelPopoverOutside(e) {
    if (!intelPopoverOpen) return
    if (intelPopoverEl && !intelPopoverEl.contains(e.target)) {
      intelPopoverOpen = false
    }
  }

  function handleIntelPopoverKeydown(e) {
    if (intelPopoverOpen && e.key === 'Escape') {
      intelPopoverOpen = false
    }
  }

  onDestroy(() => {
    if (railFocusTimer) {
      clearTimeout(railFocusTimer)
      railFocusTimer = null
    }
    if (confirmFreshTimer) {
      clearTimeout(confirmFreshTimer)
      confirmFreshTimer = null
    }
  })

  export async function prefillCommand(text, scope = 'all') {
    const clean = String(text || '').trim()
    if (!clean) return
    if (scope === 'all' || ROLE_BY_ID.has(scope)) {
      commandScope = scope
    }
    commandText = clean
    await tick()
    if (commandInputEl) {
      commandInputEl.focus()
      commandInputEl.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' })
    }
  }

  $: {
    const cleanCaseKey = String(caseId || '').trim()
    if (lastCaseKey !== cleanCaseKey) {
      lastCaseKey = cleanCaseKey
      planSummary = ''
      planRecommendedMode = ''
      planRationales = {}
      planError = ''
      quickSteerRole = ''
      quickSteerText = ''
      localDispatchLog = []
      confirmFreshRun = false
    }
  }

  $: if (running || launching) {
    confirmFreshRun = false
  }

  $: safeLanes = Array.isArray(lanes) ? lanes : []
  $: laneByRole = new Map(safeLanes.filter((l) => l && l.role).map((l) => [l.role, l]))
  $: effectiveSessionForPhase =
    session || (String(goal || '').trim() ? { goal: String(goal).trim(), status: 'idle' } : null)
  $: phaseByRole = new Map(
    MASTER_ROLES.map((r) => [
      r.id,
      resolveModulePhaseState(r.id, safeLanes, effectiveSessionForPhase),
    ]),
  )
  $: pipelineConnectors = resolvePipelineConnectors(safeLanes, effectiveSessionForPhase)
  $: checkpointInfo = summarizeSwarmCheckpoint(session, safeLanes)
  $: hasResumableCheckpoint = checkpointInfo.resumable
  $: if (!hasResumableCheckpoint && confirmFreshRun) {
    confirmFreshRun = false
  }
  $: safeSelectedRoles = Array.isArray(selectedRoles)
    ? selectedRoles.filter((id) => ROLE_BY_ID.has(id))
    : []
  $: selectedRoleSet = new Set(safeSelectedRoles)
  $: safeProfiles = Array.isArray(enabledProfiles) ? enabledProfiles.filter(Boolean) : []
  $: activeLaneCount = safeLanes.filter((l) => l && l.status === 'running').length
  $: totalTrackedLanes = safeLanes.length > 0 ? safeLanes.length : MASTER_ROLES.length

  $: masterStatus = computeMasterStatus(running, activeLaneCount, safeLanes, session, phaseByRole)
  $: maskedCaseName = caseName ? maskPathsInText(String(caseName).trim(), $privacyConfig) : ''
  $: breakthroughInfo = extractBreakthroughSummary(activeBreakthrough, $privacyConfig)
  $: maskedAPKName = targetAPKName ? maskPathsInText(String(targetAPKName).trim(), $privacyConfig) : ''
  $: maskedDeviceSerial = deviceSerial ? maskPathsInText(String(deviceSerial).trim(), $privacyConfig) : ''
  $: showContextRow = Boolean(
    breakthroughInfo ||
      maskedAPKName ||
      maskedDeviceSerial ||
      typeof onPickAPK === 'function' ||
      typeof onToggleDevicePicker === 'function',
  )

  $: dispatchLogEntries = buildDispatchLog(
    localDispatchLog,
    session,
    safeLanes,
    $t,
    $privacyConfig,
  )

  $: canLaunchBatch = Boolean(
    !running &&
      !launching &&
      safeSelectedRoles.length > 0 &&
      typeof onLaunchAll === 'function',
  )

  function normalizeMode(raw) {
    const clean = String(raw || '').trim().toLowerCase()
    if (clean === 'oneshot' || clean === 'adaptive' || clean === 'staged' || clean === 'concurrent') {
      return clean
    }
    return ''
  }

  function modeLabel(mode, tr) {
    const norm = normalizeMode(mode)
    if (norm === 'oneshot') return tr('swarmMaster.header.modeOneShot')
    if (norm === 'staged') return tr('swarmMaster.header.modeStaged')
    if (norm === 'concurrent') return tr('swarmMaster.header.modeConcurrent')
    return tr('swarmMaster.header.modeAdaptive')
  }

  function roleTitle(roleId, tr) {
    const meta = ROLE_BY_ID.get(roleId)
    if (!meta) return roleId || tr('swarmMaster.command.scopeAll')
    return tr(`swarmMaster.roles.${meta.localeKey}.title`)
  }

  function roleShort(roleId, tr) {
    const meta = ROLE_BY_ID.get(roleId)
    if (!meta) return tr('swarmMaster.command.scopeAll')
    return tr(`swarmMaster.roles.${meta.localeKey}.short`)
  }

  function computeMasterStatus(isRunning, activeCount, laneList, sess, phaseMap) {
    if (isRunning || activeCount > 0) {
      return {
        tone: 'running',
        active: Math.max(activeCount, isRunning ? 1 : 0),
        total: laneList.length > 0 ? laneList.length : MASTER_ROLES.length,
      }
    }
    const phases = phaseMap ? Array.from(phaseMap.values()) : []
    const hasPausedOrErrorPhase = phases.some(
      (p) => p && (p.isStagePaused || p.state === 'error'),
    )
    const hasPendingQuestions =
      Array.isArray(sess?.pending_questions) && sess.pending_questions.length > 0
    if (hasPausedOrErrorPhase || hasPendingQuestions || sess?.status === 'error') {
      return { tone: 'blocked', active: 0, total: MASTER_ROLES.length }
    }
    if (
      laneList.length > 0 &&
      laneList.every(
        (l) => l && l.status === 'completed' && String(l.verdict || '').trim().toLowerCase() !== 'unproven',
      )
    ) {
      return { tone: 'completed', active: 0, total: MASTER_ROLES.length }
    }
    if (sess?.status === 'completed') {
      return { tone: 'completed', active: 0, total: MASTER_ROLES.length }
    }
    if (sess?.status === 'cancelled' || sess?.status === 'paused') {
      return { tone: 'stopped', active: 0, total: MASTER_ROLES.length }
    }
    return { tone: 'idle', active: 0, total: MASTER_ROLES.length }
  }

  function extractBreakthroughSummary(bt, privCfg) {
    if (!bt || typeof bt !== 'object') return null
    const method = String(bt.method || '').trim().toUpperCase()
    const host = String(bt.host || '').trim()
    const path = String(bt.path || '').trim()
    let rawEndpoint = ''
    if (host || path) {
      rawEndpoint = `${method ? `${method} ` : ''}${host}${path}`.trim()
    } else {
      rawEndpoint = String(bt.endpoint || bt.url || bt.title || bt.goal || '').trim()
    }
    if (!rawEndpoint) return null
    let sigCount = 0
    if (Array.isArray(bt.params)) {
      sigCount = bt.params.filter((p) => p && p.category === 'signature').length
    } else if (Array.isArray(bt.sign_params)) {
      sigCount = bt.sign_params.length
    }
    return {
      label: maskPathsInText(rawEndpoint, privCfg),
      sigCount,
    }
  }

  function profileOptionLabel(profile) {
    if (!profile) return ''
    const name = String(profile.name || '').trim()
    const model = String(profile.model || '').trim()
    if (name && model && name.toLowerCase() !== model.toLowerCase()) {
      return `${name} · ${model}`
    }
    return model || name || String(profile.id || '')
  }

  function railStageShortKey(phase) {
    if (!phase) return 'swarmMaster.phaseRail.stageShort.standby'
    if (phase.state === 'running') return 'swarmMaster.phaseRail.stageShort.running'
    if (phase.isStagePaused) return 'swarmMaster.phaseRail.stageShort.paused'
    if (phase.canAdvanceNext) return 'swarmMaster.phaseRail.stageShort.advance'
    if (phase.canStartNow) return 'swarmMaster.phaseRail.stageShort.ready'
    if (phase.category === 'advance') return 'swarmMaster.phaseRail.stageShort.passed'
    if (phase.state === 'waiting_upstream') return 'swarmMaster.phaseRail.stageShort.waiting'
    if (phase.state === 'error') return 'swarmMaster.phaseRail.stageShort.error'
    return 'swarmMaster.phaseRail.stageShort.standby'
  }

  function connectorIconName(connStatus) {
    if (connStatus === 'unlocked') return 'check'
    if (connStatus === 'paused') return 'pause'
    if (connStatus === 'running') return 'arrow-right'
    return 'chevron-right'
  }

  function handleRailStageClick(roleId, phase) {
    const cardEl = roleCardEls[roleId]
    if (cardEl && typeof cardEl.scrollIntoView === 'function') {
      cardEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
    }
    focusedRailRole = roleId
    if (railFocusTimer) clearTimeout(railFocusTimer)
    railFocusTimer = setTimeout(() => {
      focusedRailRole = ''
      railFocusTimer = null
    }, 1600)

    const lane = laneByRole.get(roleId)
    const hasStageSteps = Boolean((lane?.steps?.length || 0) > 0 || (phase?.steps || 0) > 0)
    if (hasStageSteps && typeof onInspectStage === 'function') {
      onInspectStage(roleId)
      return
    }

    if (
      phase?.canStartNow &&
      !running &&
      !launching &&
      !dispatchingRole &&
      typeof onDispatchRole === 'function'
    ) {
      handleDispatchRole(roleId)
    }
  }

  function resolveLaneLiveLine(lane, tr, privCfg) {
    if (!lane) return null
    const status = String(lane.status || '').trim().toLowerCase()
    const steps = Array.isArray(lane.steps) ? lane.steps : []
    const lastStep = steps.length > 0 ? steps[steps.length - 1] : null

    if (lane.error) {
      return {
        tone: 'error',
        icon: 'alert-circle',
        text: maskPathsInText(String(lane.error).trim(), privCfg),
      }
    }
    if (status === 'running' && lastStep) {
      if (lastStep.tool) {
        const toolText = tr('swarmMaster.matrix.runningTool', { tool: String(lastStep.tool).trim() })
        return { tone: 'running', icon: 'terminal', text: maskPathsInText(toolText, privCfg) }
      }
      const snippet = String(lastStep.plan || lastStep.thinking || '').trim()
      if (snippet) {
        return { tone: 'running', icon: 'activity', text: maskPathsInText(snippet, privCfg) }
      }
    }
    if ((status === 'waiting_deps' || status === 'blocked_deps') && lane.gate_reason) {
      return {
        tone: status === 'blocked_deps' ? 'blocked' : 'waiting',
        icon: status === 'blocked_deps' ? 'alert-triangle' : 'clock',
        text: maskPathsInText(String(lane.gate_reason).trim(), privCfg),
      }
    }
    if (lane.conclusion) {
      return {
        tone: 'completed',
        icon: 'check-circle',
        text: maskPathsInText(String(lane.conclusion).trim(), privCfg),
      }
    }
    if (Array.isArray(lane.key_findings) && lane.key_findings.length > 0) {
      return {
        tone: 'info',
        icon: 'info',
        text: maskPathsInText(String(lane.key_findings[0]).trim(), privCfg),
      }
    }
    if (lastStep) {
      const fallback = lastStep.tool
        ? tr('swarmMaster.matrix.runningTool', { tool: String(lastStep.tool).trim() })
        : String(lastStep.plan || lastStep.output || '').trim()
      if (fallback) {
        return { tone: 'muted', icon: 'activity', text: maskPathsInText(fallback, privCfg) }
      }
    }
    return null
  }

  function parseTimestampMs(ts, fallbackOrder = 0) {
    if (!ts) return fallbackOrder
    const ms = Date.parse(ts)
    return Number.isFinite(ms) ? ms : fallbackOrder
  }

  function buildDispatchLog(localItems, sess, laneList, tr, privCfg) {
    const entries = []
    const seen = new Set()

    const pushEntry = (entry) => {
      if (!entry || !entry.text) return
      const dedupeKey = entry.dedupeKey || `${entry.kind}|${entry.scope}|${entry.text}`
      if (seen.has(dedupeKey)) return
      seen.add(dedupeKey)
      entries.push({
        ...entry,
        text: maskPathsInText(entry.text, privCfg),
      })
    }

    // 1. Local commander dispatches
    for (let i = 0; i < localItems.length; i += 1) {
      const item = localItems[i]
      if (!item) continue
      pushEntry({
        id: item.id || `local-${i}`,
        kind: item.kind || 'dispatch',
        scope: item.scope || 'all',
        text: item.text,
        timestamp: item.timestamp || '',
        sortMs: parseTimestampMs(item.timestamp, 100000 + i),
        dedupeKey: `${item.kind}|${item.scope}|${item.text}|${item.timestamp || ''}`,
      })
    }

    // 2. Steering notes / steering history from session (supports both field names)
    const rawSteering = [
      ...(Array.isArray(sess?.steering_notes) ? sess.steering_notes : []),
      ...(Array.isArray(sess?.steering_history) ? sess.steering_history : []),
    ]
    for (let i = 0; i < rawSteering.length; i += 1) {
      const note = rawSteering[i]
      if (!note) continue
      const msg =
        typeof note === 'string'
          ? note.trim()
          : String(note.message || note.content || note.text || '').trim()
      if (!msg) continue
      const scope = typeof note === 'object' ? String(note.role || 'all').trim() || 'all' : 'all'
      const ts = typeof note === 'object' ? String(note.timestamp || '') : ''
      pushEntry({
        id: (typeof note === 'object' && note.id) || `steer-${i}`,
        kind: 'steer',
        scope,
        text: msg,
        timestamp: ts,
        sortMs: parseTimestampMs(ts, 1000 + i),
        dedupeKey: `steer|${scope}|${msg}`,
      })
    }

    // 3. Session conversation prompts
    const conversation = Array.isArray(sess?.conversation) ? sess.conversation : []
    for (let i = 0; i < conversation.length; i += 1) {
      const msg = conversation[i]
      if (!msg) continue
      const content = String(msg.content || '').trim()
      if (!content) continue
      const targetRoles = Array.isArray(msg.target_roles) ? msg.target_roles : []
      const scope =
        targetRoles.length === 1
          ? targetRoles[0]
          : String(msg.role || 'all').trim() || 'all'
      const ts = String(msg.timestamp || '')
      pushEntry({
        id: msg.id || `chat-${i}`,
        kind: 'chat',
        scope,
        text: content,
        timestamp: ts,
        sortMs: parseTimestampMs(ts, 2000 + i),
        dedupeKey: `chat|${scope}|${content}`,
      })
    }

    // 4. Lane status milestones
    for (let i = 0; i < laneList.length; i += 1) {
      const lane = laneList[i]
      if (!lane || !lane.role) continue
      const rName = roleTitle(lane.role, tr)
      const stepCount = Array.isArray(lane.steps) ? lane.steps.length : 0
      const status = String(lane.status || '').trim().toLowerCase()

      if (lane.started_at && (status === 'running' || status === 'completed')) {
        pushEntry({
          id: `lane-start-${lane.role}`,
          kind: 'milestone',
          scope: lane.role,
          text: tr('swarmMaster.log.laneStarted', { role: rName }),
          timestamp: lane.started_at,
          sortMs: parseTimestampMs(lane.started_at, 3000 + i * 2),
          dedupeKey: `milestone-start|${lane.role}|${lane.started_at}`,
        })
      }

      if (status === 'completed') {
        const ts = lane.completed_at || lane.started_at || ''
        pushEntry({
          id: `lane-done-${lane.role}`,
          kind: 'milestone',
          scope: lane.role,
          text: tr('swarmMaster.log.laneCompleted', { role: rName, steps: stepCount }),
          timestamp: ts,
          sortMs: parseTimestampMs(ts, 3001 + i * 2),
          dedupeKey: `milestone-done|${lane.role}|${stepCount}`,
        })
      } else if (status === 'blocked_deps') {
        pushEntry({
          id: `lane-blocked-${lane.role}`,
          kind: 'milestone',
          scope: lane.role,
          text: tr('swarmMaster.log.laneBlocked', { role: rName }),
          timestamp: lane.completed_at || lane.started_at || '',
          sortMs: parseTimestampMs(lane.completed_at || lane.started_at, 3001 + i * 2),
          dedupeKey: `milestone-blocked|${lane.role}`,
        })
      } else if (status === 'error') {
        pushEntry({
          id: `lane-err-${lane.role}`,
          kind: 'milestone',
          scope: lane.role,
          text: tr('swarmMaster.log.laneError', {
            role: rName,
            error: String(lane.error || 'unknown').trim(),
          }),
          timestamp: lane.completed_at || lane.started_at || '',
          sortMs: parseTimestampMs(lane.completed_at || lane.started_at, 3001 + i * 2),
          dedupeKey: `milestone-err|${lane.role}|${lane.error || ''}`,
        })
      } else if (status === 'cancelled' || status === 'paused') {
        pushEntry({
          id: `lane-stop-${lane.role}`,
          kind: 'milestone',
          scope: lane.role,
          text: tr('swarmMaster.log.laneStopped', { role: rName }),
          timestamp: lane.completed_at || lane.started_at || '',
          sortMs: parseTimestampMs(lane.completed_at || lane.started_at, 3001 + i * 2),
          dedupeKey: `milestone-stop|${lane.role}`,
        })
      }
    }

    entries.sort((a, b) => a.sortMs - b.sortMs)
    return entries.slice(-40)
  }

  function appendLocalLog(kind, scope, text) {
    const cleanText = String(text || '').trim()
    if (!cleanText) return
    const nowIso = new Date().toISOString()
    localDispatchLog = [
      ...localDispatchLog.slice(-29),
      {
        id: `cmd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        kind,
        scope: scope || 'all',
        text: cleanText,
        timestamp: nowIso,
      },
    ]
  }

  function logKindLabel(kind, tr) {
    switch (kind) {
      case 'plan':
        return tr('swarmMaster.log.kindPlan')
      case 'steer':
        return tr('swarmMaster.log.kindSteer')
      case 'stop':
        return tr('swarmMaster.log.kindStop')
      case 'chat':
        return tr('swarmMaster.log.kindChat')
      case 'milestone':
        return tr('swarmMaster.log.kindMilestone')
      default:
        return tr('swarmMaster.log.kindDispatch')
    }
  }

  function toggleRoleSelection(roleId) {
    const next = new Set(safeSelectedRoles)
    if (next.has(roleId)) {
      next.delete(roleId)
    } else {
      next.add(roleId)
    }
    selectedRoles = ROLE_IDS.filter((id) => next.has(id))
  }

  function selectAllRoles() {
    selectedRoles = [...ROLE_IDS]
  }

  function setRoleModel(roleId, profileId) {
    roleModels = { ...(roleModels || {}), [roleId]: String(profileId || '') }
  }

  function setRoleTask(roleId, value) {
    roleTasks = { ...(roleTasks || {}), [roleId]: value }
  }

  function cycleConcurrency() {
    const current = Number(maxConcurrency) || 4
    const idx = CONCURRENCY_STEPS.indexOf(current)
    maxConcurrency = CONCURRENCY_STEPS[(idx + 1) % CONCURRENCY_STEPS.length]
  }

  $: normalizedIntelPolicy = normalizeIntelPolicy(intelPolicy)

  function isIntelSourceChecked(policy, sourceId) {
    return Array.isArray(policy?.sources) && policy.sources.includes(sourceId)
  }

  function handleToggleMasterIntel() {
    if (running || launching) return
    const cur = normalizeIntelPolicy(intelPolicy)
    intelPolicy = {
      ...cur,
      enabled: !cur.enabled,
    }
  }

  function handleToggleAutoScout() {
    if (running || launching) return
    const cur = normalizeIntelPolicy(intelPolicy)
    const nextScout = !cur.auto_scout_first
    intelPolicy = {
      ...cur,
      enabled: nextScout ? true : cur.enabled,
      auto_scout_first: nextScout,
    }
  }

  function handleToggleIntelSource(sourceId) {
    if (running || launching) return
    intelPolicy = toggleIntelSource(intelPolicy, sourceId)
  }

  function handleToggleRoleIntel(roleId) {
    if (launching) return
    intelPolicy = toggleRoleIntelOverride(intelPolicy, roleId)
  }

  function selectExecutionMode(modeId) {
    if (running || launching) return
    executionMode = modeId
    if (modeId === 'oneshot') {
      const cur = normalizeIntelPolicy(intelPolicy)
      intelPolicy = {
        ...cur,
        enabled: true,
        auto_scout_first: true,
      }
      selectedRoles = [...ONESHOT_DEFAULT_STATIC_ROLES]
    }
  }

  async function handlePlanTasks() {
    if (planning || running || typeof onPlanTasks !== 'function') return
    planning = true
    planError = ''
    try {
      const res = await onPlanTasks()
      if (res && typeof res === 'object') {
        if (res._error) {
          planError = String(res._error)
          return
        }
        const nextSummary = String(res.summary || '').trim()
        const recMode = normalizeMode(res.recommended_mode)
        const nextTasks = { ...(roleTasks || {}) }
        let populatedCount = 0

        if (!running && res.role_tasks && typeof res.role_tasks === 'object') {
          for (const roleId of ROLE_IDS) {
            const planned = res.role_tasks[roleId]
            if (typeof planned === 'string' && planned.trim()) {
              nextTasks[roleId] = planned.trim()
              populatedCount += 1
            }
          }
        }
        if (!running && populatedCount > 0) {
          roleTasks = nextTasks
        }

        const nextRationales = {}
        if (res.role_rationales && typeof res.role_rationales === 'object') {
          for (const roleId of ROLE_IDS) {
            const rat = res.role_rationales[roleId]
            if (typeof rat === 'string' && rat.trim()) {
              nextRationales[roleId] = rat.trim()
            }
          }
        }
        planRationales = nextRationales
        planSummary = nextSummary
        planRecommendedMode = recMode
        if (recMode && !running) {
          executionMode = recMode
        }

        appendLocalLog(
          'plan',
          'all',
          $t('swarmMaster.log.planEntry', {
            mode: modeLabel(recMode || executionMode, $t),
          }),
        )
      }
    } catch (err) {
      planError = $t('swarmMaster.mission.planFallbackError', {
        error: err?.message || String(err || 'unknown'),
      })
    } finally {
      planning = false
    }
  }

  function handleLaunchAll() {
    if (!canLaunchBatch) return
    confirmFreshRun = false
    onLaunchAll(false)
  }

  function handleRequestFreshRun() {
    if (!canLaunchBatch) return
    if (!confirmFreshRun) {
      confirmFreshRun = true
      if (confirmFreshTimer) clearTimeout(confirmFreshTimer)
      confirmFreshTimer = setTimeout(() => {
        confirmFreshRun = false
        confirmFreshTimer = null
      }, 5000)
      return
    }
    confirmFreshRun = false
    if (confirmFreshTimer) {
      clearTimeout(confirmFreshTimer)
      confirmFreshTimer = null
    }
    if (typeof onLaunchFresh === 'function') {
      onLaunchFresh()
    } else if (typeof onLaunchAll === 'function') {
      onLaunchAll(true)
    }
  }

  function cancelFreshConfirm() {
    confirmFreshRun = false
    if (confirmFreshTimer) {
      clearTimeout(confirmFreshTimer)
      confirmFreshTimer = null
    }
  }

  function handleCancelAll() {
    if (stopping || typeof onCancelAll !== 'function') return
    onCancelAll()
  }

  async function handleDispatchRole(roleId) {
    if (dispatchingRole || typeof onDispatchRole !== 'function') return
    const taskText = String(roleTasks?.[roleId] || '').trim()
    dispatchingRole = roleId
    try {
      await onDispatchRole(roleId, taskText)
      const rName = roleTitle(roleId, $t)
      appendLocalLog(
        'dispatch',
        roleId,
        taskText
          ? $t('swarmMaster.log.dispatchRoleEntry', { role: rName, task: taskText })
          : $t('swarmMaster.log.dispatchRoleDefault', { role: rName }),
      )
    } finally {
      dispatchingRole = ''
    }
  }

  async function handleCancelRole(roleId) {
    if (cancellingRole || typeof onCancelRole !== 'function') return
    cancellingRole = roleId
    try {
      await onCancelRole(roleId)
      appendLocalLog('stop', roleId, $t('swarmMaster.log.stopRoleEntry', { role: roleTitle(roleId, $t) }))
    } finally {
      cancellingRole = ''
    }
  }

  async function toggleQuickSteer(roleId) {
    if (quickSteerRole === roleId) {
      quickSteerRole = ''
      quickSteerText = ''
      return
    }
    quickSteerRole = roleId
    quickSteerText = ''
    await tick()
    if (quickSteerInputEl) {
      quickSteerInputEl.focus()
    }
  }

  async function submitQuickSteer(roleId) {
    const clean = String(quickSteerText || '').trim()
    if (!clean || quickSteerBusy) return
    const handler =
      typeof onDispatchRole === 'function'
        ? onDispatchRole
        : typeof onBroadcastCommand === 'function'
          ? onBroadcastCommand
          : null
    if (!handler) return
    quickSteerBusy = true
    try {
      await handler(roleId, clean)
      appendLocalLog('steer', roleId, clean)
      quickSteerText = ''
      quickSteerRole = ''
    } finally {
      quickSteerBusy = false
    }
  }

  async function handleBroadcastCommand() {
    const clean = String(commandText || '').trim()
    if (!clean || commandBusy || typeof onBroadcastCommand !== 'function') return
    commandBusy = true
    try {
      await onBroadcastCommand(commandScope, clean)
      appendLocalLog('steer', commandScope, clean)
      commandText = ''
    } finally {
      commandBusy = false
    }
  }

  function handleGoalKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      handleLaunchAll()
    }
  }

  function handleRolePromptKeydown(e, roleId, isRunning) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      if (!isRunning) {
        handleDispatchRole(roleId)
      }
    }
  }

  function handleQuickSteerKeydown(e, roleId) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      submitQuickSteer(roleId)
    } else if (e.key === 'Escape') {
      e.preventDefault()
      quickSteerRole = ''
      quickSteerText = ''
    }
  }

  function handleCommandKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      handleBroadcastCommand()
    }
  }
  $: execModeTabs = EXEC_MODES.map((m) => ({
    id: m.id,
    label: $t(m.labelKey),
    title: $t(m.titleKey),
    disabled: running || launching,
  }))
  $: activeIntelSourceCount = Array.isArray(normalizedIntelPolicy?.sources)
    ? normalizedIntelPolicy.sources.length
    : 0
</script>

<svelte:window
  on:mousedown={handleIntelPopoverOutside}
  on:keydown={handleIntelPopoverKeydown}
/>

<section
  class="mc-console"
  class:compact
  class:fullscreen
  aria-label={$t('swarmMaster.header.title')}
>
  <!-- Header Strip -->
  <header class="mc-header">
    <div class="mc-header-left">
      <span class="mc-brand-icon" aria-hidden="true">
        <Icon name="command" size={14} />
      </span>
      <div class="mc-title-group">
        <h2 class="mc-title">{$t('swarmMaster.header.title')}</h2>
        {#if maskedCaseName && !compact}
          <span class="mc-case-tag truncate privacy-blur-target" title={maskedCaseName}>
            {maskedCaseName}
          </span>
        {/if}
      </div>

      <span class="mc-status-pill tone-{masterStatus.tone}">
        <span class="mc-status-dot" aria-hidden="true"></span>
        {#if masterStatus.tone === 'running'}
          {$t('swarmMaster.header.statusRunning', {
            active: masterStatus.active,
            total: totalTrackedLanes,
          })}
        {:else if masterStatus.tone === 'blocked'}
          {$t('swarmMaster.header.statusBlocked')}
        {:else if masterStatus.tone === 'completed'}
          {$t('swarmMaster.header.statusCompleted')}
        {:else if masterStatus.tone === 'stopped'}
          {$t('swarmMaster.header.statusStopped')}
        {:else}
          {$t('swarmMaster.header.statusIdle')}
        {/if}
      </span>
    </div>

    <div class="mc-header-controls">
      <SegmentedTabs
        items={execModeTabs}
        active={executionMode}
        variant="segmented"
        size="xs"
        ariaLabel={$t('swarmMaster.header.modeAdaptive')}
        on:change={(e) => selectExecutionMode(e.detail.id)}
      />

      {#if !compact && executionMode !== 'staged'}
        <button
          type="button"
          class="mc-chip-btn tabular-nums"
          disabled={running || launching}
          title={$t('swarmMaster.header.concurrencyTitle', { n: maxConcurrency })}
          on:click={cycleConcurrency}
        >
          <Icon name="sliders" size={11} />
          <span>{$t('swarmMaster.header.concurrencyBadge', { n: maxConcurrency })}</span>
        </button>
      {/if}

      <button
        type="button"
        class="mc-inf-btn"
        class:active={infiniteMode}
        disabled={running || launching}
        title={$t('swarmMaster.header.infiniteTitle')}
        aria-pressed={infiniteMode}
        on:click={() => (infiniteMode = !infiniteMode)}
      >
        {$t('swarmMaster.header.infiniteLabel')}
      </button>
    </div>
  </header>

  <!-- Section A: Mission & Commander Task Split -->
  <div class="mc-section mc-mission">
    <div class="mc-section-head">
      <div class="mc-section-title">
        <span class="mc-section-code">A</span>
        <span>{$t('swarmMaster.mission.sectionTitle')}</span>
      </div>
      <div class="mc-section-head-right">
        {#if typeof onApplyGoalPreset === 'function' && !running}
          <button
            type="button"
            class="mc-preset-btn"
            disabled={launching}
            on:click={() => onApplyGoalPreset()}
          >
            <Icon name="zap" size={11} />
            <span>{$t('aiSwarm.setup.presetBtn')}</span>
          </button>
        {/if}
        {#if !compact && !running}
          <span class="mc-shortcut-hint">{$t('swarmMaster.mission.goalShortcutHint')}</span>
        {/if}
      </div>
    </div>

    <textarea
      class="mc-goal-input"
      rows={compact ? 2 : 3}
      bind:value={goal}
      disabled={launching}
      placeholder={$t('swarmMaster.mission.goalPlaceholder')}
      aria-label={$t('swarmMaster.mission.sectionTitle')}
      on:keydown={handleGoalKeydown}
    ></textarea>

    {#if showContextRow}
      <div class="mc-context-row">
        {#if breakthroughInfo}
          <span class="mc-ctx-chip tone-accent" title={breakthroughInfo.label}>
            <Icon name="target" size={12} />
            <span class="mc-ctx-key">{$t('swarmMaster.mission.breakthroughLabel')}</span>
            <span class="mc-ctx-val truncate privacy-blur-target">{breakthroughInfo.label}</span>
            {#if breakthroughInfo.sigCount > 0}
              <span class="mc-ctx-sub">
                {$t('swarmMaster.mission.breakthroughSigs', { count: breakthroughInfo.sigCount })}
              </span>
            {/if}
          </span>
        {/if}

        {#if maskedAPKName || typeof onPickAPK === 'function'}
          {@const hasTargetIssue = Boolean(targetHealth && targetHealth.status && targetHealth.status !== 'ok')}
          {@const isTargetMissing = targetHealth?.status === 'missing'}
          <span class="mc-target-chip-group">
            {#if typeof onPickAPK === 'function'}
              <button
                type="button"
                class="mc-ctx-chip interactive"
                class:has-val={Boolean(maskedAPKName)}
                class:tone-danger={isTargetMissing}
                class:tone-warning={hasTargetIssue && !isTargetMissing}
                title={hasTargetIssue
                  ? (targetHealth.detail || $t('preflight.targetChip.staleTitle'))
                  : (maskedAPKName || $t('swarmMaster.mission.pickApk'))}
                on:click={() => (hasTargetIssue && typeof onOpenTargetPreflight === 'function' ? onOpenTargetPreflight() : onPickAPK())}
              >
                <Icon name={hasTargetIssue ? (isTargetMissing ? 'x-circle' : 'alert-triangle') : 'box'} size={12} />
                <span class="mc-ctx-key">{$t('swarmMaster.mission.apkLabel')}</span>
                <span class="mc-ctx-val truncate" class:privacy-blur-target={Boolean(maskedAPKName)}>
                  {maskedAPKName || $t('swarmMaster.mission.pickApk')}
                </span>
                {#if hasTargetIssue}
                  <span class="mc-ctx-issue-badge" class:is-missing={isTargetMissing}>
                    {isTargetMissing
                      ? $t('preflight.targetChip.missingBadge')
                      : $t('preflight.targetChip.mismatchBadge')}
                  </span>
                {/if}
              </button>
            {:else}
              <span
                class="mc-ctx-chip has-val"
                class:tone-danger={isTargetMissing}
                class:tone-warning={hasTargetIssue && !isTargetMissing}
                title={hasTargetIssue
                  ? (targetHealth.detail || $t('preflight.targetChip.staleTitle'))
                  : maskedAPKName}
              >
                <Icon name={hasTargetIssue ? (isTargetMissing ? 'x-circle' : 'alert-triangle') : 'box'} size={12} />
                <span class="mc-ctx-key">{$t('swarmMaster.mission.apkLabel')}</span>
                <span class="mc-ctx-val truncate privacy-blur-target">{maskedAPKName}</span>
                {#if hasTargetIssue}
                  <span class="mc-ctx-issue-badge" class:is-missing={isTargetMissing}>
                    {isTargetMissing
                      ? $t('preflight.targetChip.missingBadge')
                      : $t('preflight.targetChip.mismatchBadge')}
                  </span>
                {/if}
              </span>
            {/if}

            {#if hasTargetIssue && (typeof onOpenTargetPreflight === 'function' || typeof onUnbindTarget === 'function') && !running}
              <button
                type="button"
                class="mc-ctx-fix-btn"
                class:is-missing={isTargetMissing}
                title={$t('preflight.targetChip.staleTitle')}
                on:click={() => (typeof onOpenTargetPreflight === 'function' ? onOpenTargetPreflight() : onUnbindTarget())}
              >
                <Icon name="unlock" size={10} />
                <span>{$t('preflight.targetChip.switchOrUnbind')}</span>
              </button>
            {:else if maskedAPKName && typeof onUnbindTarget === 'function' && !running}
              <button
                type="button"
                class="mc-ctx-unbind-btn"
                title={$t('preflight.targetChip.unbindBtn')}
                aria-label={$t('preflight.targetChip.unbindBtn')}
                on:click={() => onUnbindTarget()}
              >
                <Icon name="x" size={10} />
              </button>
            {/if}
          </span>
        {/if}

        {#if maskedDeviceSerial || typeof onToggleDevicePicker === 'function'}
          {#if typeof onToggleDevicePicker === 'function'}
            <button
              type="button"
              class="mc-ctx-chip interactive"
              class:has-val={Boolean(maskedDeviceSerial)}
              title={maskedDeviceSerial || $t('swarmMaster.mission.pickDevice')}
              on:click={() => onToggleDevicePicker()}
            >
              <Icon name="smartphone" size={12} />
              <span class="mc-ctx-key">{$t('swarmMaster.mission.deviceLabel')}</span>
              <span class="mc-ctx-val truncate" class:privacy-blur-target={Boolean(maskedDeviceSerial)}>
                {maskedDeviceSerial || $t('swarmMaster.mission.pickDevice')}
              </span>
            </button>
          {:else}
            <span class="mc-ctx-chip has-val" title={maskedDeviceSerial}>
              <Icon name="smartphone" size={12} />
              <span class="mc-ctx-key">{$t('swarmMaster.mission.deviceLabel')}</span>
              <span class="mc-ctx-val truncate privacy-blur-target">{maskedDeviceSerial}</span>
            </span>
          {/if}
        {/if}
      </div>
    {/if}

    {#if hasResumableCheckpoint && !running}
      <div class="mc-checkpoint-strip">
        <span class="mc-checkpoint-badge tabular-nums">
          <Icon name="bookmark" size={11} />
          <span>
            {$t('swarmMaster.mission.checkpointBadge', {
              done: checkpointInfo.passedCount,
              total: checkpointInfo.totalCount,
            })}
          </span>
        </span>
      </div>
    {/if}

    <div class="mc-action-row">
      <button
        type="button"
        class="mc-btn mc-btn-secondary"
        disabled={planning || running || typeof onPlanTasks !== 'function'}
        on:click={handlePlanTasks}
      >
        {#if planning}
          <span class="mc-spinner" aria-hidden="true"></span>
          <span>{$t('swarmMaster.mission.planningBtn')}</span>
        {:else}
          <Icon name="sparkles" size={13} />
          <span>{$t('swarmMaster.mission.planBtn')}</span>
        {/if}
      </button>

      {#if running}
        <button
          type="button"
          class="mc-btn mc-btn-danger"
          disabled={stopping || typeof onCancelAll !== 'function'}
          on:click={handleCancelAll}
        >
          {#if stopping}
            <span class="mc-spinner" aria-hidden="true"></span>
            <span>{$t('swarmMaster.mission.stoppingBtn')}</span>
          {:else}
            <Icon name="square" size={12} />
            <span>{$t('swarmMaster.mission.stopAllBtn')}</span>
          {/if}
        </button>
      {:else}
        <button
          type="button"
          class="mc-btn mc-btn-primary"
          disabled={!canLaunchBatch}
          on:click={handleLaunchAll}
        >
          {#if launching}
            <span class="mc-spinner dark" aria-hidden="true"></span>
            <span>{$t('swarmMaster.mission.launchingBtn')}</span>
          {:else}
            <Icon name="play" size={12} />
            <span>
              {hasResumableCheckpoint
                ? $t('swarmMaster.mission.resumeCheckpointBtn', {
                    count: safeSelectedRoles.length,
                  })
                : $t('swarmMaster.mission.dispatchSelectedBtn', {
                    count: safeSelectedRoles.length,
                  })}
            </span>
          {/if}
        </button>

        {#if hasResumableCheckpoint}
          <div class="mc-fresh-group">
            <button
              type="button"
              class="mc-btn"
              class:mc-btn-ghost={!confirmFreshRun}
              class:mc-btn-danger-outline={confirmFreshRun}
              disabled={!canLaunchBatch}
              title={$t('swarmMaster.mission.freshRunTitle')}
              on:click={handleRequestFreshRun}
            >
              <Icon name="refresh" size={11} />
              <span>
                {confirmFreshRun
                  ? $t('swarmMaster.mission.freshRunConfirmBtn')
                  : $t('swarmMaster.mission.freshRunBtn')}
              </span>
            </button>
            {#if confirmFreshRun}
              <button
                type="button"
                class="mc-btn mc-btn-icon-cancel"
                aria-label={$t('swarmMaster.mission.freshRunCancelAria')}
                title={$t('swarmMaster.mission.freshRunCancelAria')}
                on:click={cancelFreshConfirm}
              >
                <Icon name="x" size={11} />
              </button>
            {/if}
          </div>
        {/if}
      {/if}

      <!-- Compact External Intel Policy Popover -->
      <div class="mc-intel-popover-wrap" bind:this={intelPopoverEl}>
        <button
          type="button"
          class="mc-intel-trigger"
          class:active={normalizedIntelPolicy.enabled}
          class:open={intelPopoverOpen}
          aria-haspopup="true"
          aria-expanded={intelPopoverOpen}
          title={$t('oneShotIntel.policy.stripTitle')}
          on:click={() => (intelPopoverOpen = !intelPopoverOpen)}
        >
          <Icon name="globe" size={11} />
          <span>{$t('oneShotIntel.policy.masterToggle')}</span>
          <span class="mc-intel-count mono tabular-nums">
            {normalizedIntelPolicy.enabled ? `${activeIntelSourceCount}/${INTEL_SOURCES.length}` : '0'}
          </span>
          <Icon name={intelPopoverOpen ? 'chevron-up' : 'chevron-down'} size={10} />
        </button>

        {#if intelPopoverOpen}
          <div class="mc-intel-popover" role="dialog" aria-label={$t('oneShotIntel.policy.stripTitle')}>
            <div class="mc-intel-strip" class:is-enabled={normalizedIntelPolicy.enabled}>
              <button
                type="button"
                class="mc-intel-master-btn"
                class:active={normalizedIntelPolicy.enabled}
                disabled={running || launching}
                aria-pressed={normalizedIntelPolicy.enabled}
                on:click={handleToggleMasterIntel}
              >
                <Icon name="globe" size={11} />
                <span>{$t('oneShotIntel.policy.masterToggle')}</span>
              </button>

              <button
                type="button"
                class="mc-intel-scout-btn"
                class:active={normalizedIntelPolicy.auto_scout_first}
                disabled={running || launching}
                aria-pressed={normalizedIntelPolicy.auto_scout_first}
                on:click={handleToggleAutoScout}
              >
                <Icon name="radar" size={10} />
                <span>{$t('oneShotIntel.policy.autoScout')}</span>
              </button>

              <div class="mc-intel-sources" role="group" aria-label={$t('oneShotIntel.policy.stripTitle')}>
                {#each INTEL_SOURCES as src (src.id)}
                  {@const srcActive = isIntelSourceChecked(normalizedIntelPolicy, src.id)}
                  <button
                    type="button"
                    class="mc-intel-src-pill tone-{src.tone}"
                    class:active={srcActive}
                    disabled={running || launching}
                    aria-pressed={srcActive}
                    on:click={() => handleToggleIntelSource(src.id)}
                  >
                    <Icon name={src.icon} size={10} />
                    <span>{$t(src.labelKey)}</span>
                  </button>
                {/each}
              </div>
            </div>
          </div>
        {/if}
      </div>
    </div>

    {#if planSummary || planRecommendedMode}
      <div class="mc-plan-banner">
        <div class="mc-plan-banner-head">
          <span class="mc-plan-label">
            <Icon name="sparkles" size={12} />
            <span>{$t('swarmMaster.mission.planBannerLabel')}</span>
          </span>
          <div class="mc-plan-banner-meta">
            {#if planRecommendedMode}
              <span class="mc-plan-mode-pill">
                {$t('swarmMaster.mission.planRecommendedMode', {
                  mode: modeLabel(planRecommendedMode, $t),
                })}
              </span>
            {/if}
            <button
              type="button"
              class="mc-dismiss-btn"
              title={$t('swarmMaster.mission.dismiss')}
              aria-label={$t('swarmMaster.mission.dismiss')}
              on:click={() => {
                planSummary = ''
                planRecommendedMode = ''
              }}
            >
              <Icon name="x" size={12} />
            </button>
          </div>
        </div>
        {#if planSummary}
          <p class="mc-plan-text">{maskPathsInText(planSummary, $privacyConfig)}</p>
        {/if}
      </div>
    {/if}

    {#if planError}
      <div class="mc-error-banner" role="alert">
        <Icon name="alert-circle" size={13} />
        <span class="mc-error-text">{maskPathsInText(planError, $privacyConfig)}</span>
        <button
          type="button"
          class="mc-dismiss-btn"
          title={$t('swarmMaster.mission.dismiss')}
          aria-label={$t('swarmMaster.mission.dismiss')}
          on:click={() => (planError = '')}
        >
          <Icon name="x" size={12} />
        </button>
      </div>
    {/if}
  </div>

  <!-- Horizontal 4-Stage Progression & Handoff Rail -->
  <div class="mc-phase-rail-wrap" role="region" aria-label={$t('swarmMaster.phaseRail.ariaLabel')}>
    <div class="mc-phase-rail-head">
      <span class="mc-phase-rail-title">
        <Icon name="git-branch" size={11} />
        <span>{$t('swarmMaster.phaseRail.title')}</span>
      </span>
      <div class="mc-phase-legend">
        <span class="mc-legend-item">
          <span class="mc-legend-dot tone-warning" aria-hidden="true"></span>
          <span>{$t('swarmMaster.phaseRail.legendPaused')}</span>
        </span>
        <span class="mc-legend-item">
          <span class="mc-legend-dot tone-success" aria-hidden="true"></span>
          <span>{$t('swarmMaster.phaseRail.legendAdvance')}</span>
        </span>
        <span class="mc-legend-item">
          <span class="mc-legend-dot tone-accent" aria-hidden="true"></span>
          <span>{$t('swarmMaster.phaseRail.legendRunning')}</span>
        </span>
      </div>
    </div>

    <div class="mc-phase-rail-track">
      {#each MASTER_ROLES as role, idx (role.id)}
        {@const railPhase = phaseByRole.get(role.id)}
        {@const railLane = laneByRole.get(role.id) || null}
        {@const railHasSteps = Boolean((railLane?.steps?.length || 0) > 0 || (railPhase?.steps || 0) > 0)}
        {@const railRoleTitle = $t(`swarmMaster.roles.${role.localeKey}.title`)}
        {@const railRoleShort = $t(`swarmMaster.roles.${role.localeKey}.short`)}
        {@const railHandoff = formatModulePhaseHandoff(railPhase, $t, (id) => roleTitle(id, $t))}
        {@const railActionHint = railHasSteps && typeof onInspectStage === 'function'
          ? $t('swarmMaster.phaseRail.clickDossierHint', { role: railRoleTitle })
          : railPhase.canStartNow
            ? $t('swarmMaster.phaseRail.clickStartHint', { role: railRoleTitle })
            : $t('swarmMaster.phaseRail.clickFocusHint', { role: railRoleTitle })}

        <button
          type="button"
          class="mc-rail-stage tone-{railPhase.tone}"
          class:is-running={railPhase.state === 'running'}
          class:is-stage-paused={railPhase.isStagePaused}
          class:is-ready-advance={railPhase.canAdvanceNext || railPhase.canStartNow}
          title={`${role.phaseLabel} ${railRoleTitle} — ${railHandoff} (${railActionHint})`}
          on:click={() => handleRailStageClick(role.id, railPhase)}
        >
          <span class="mc-rail-stage-top">
            <span class="mc-rail-num tabular-nums">{role.phaseLabel}</span>
            <span class="mc-rail-name truncate">{railRoleShort}</span>
          </span>
          <span class="mc-rail-state">
            {#if railPhase.state === 'running'}
              <span class="mc-live-dot" aria-hidden="true"></span>
            {:else if railPhase.state !== 'standby'}
              <Icon name={railPhase.icon} size={9} />
            {:else}
              <span class="mc-rail-idle-dot" aria-hidden="true"></span>
            {/if}
            <span class="truncate">{$t(railStageShortKey(railPhase))}</span>
          </span>
        </button>

        {#if idx < pipelineConnectors.length}
          {@const conn = pipelineConnectors[idx]}
          {@const connTitle = $t(`swarmMaster.phaseRail.connectorTitle.${conn.status}`, {
            from: roleTitle(conn.fromRole, $t),
            to: roleTitle(conn.toRole, $t),
          })}
          <span
            class="mc-rail-connector conn-{conn.status}"
            title={connTitle}
            aria-label={connTitle}
          >
            <span class="mc-rail-line" aria-hidden="true"></span>
            <span class="mc-rail-conn-badge" aria-hidden="true">
              <Icon name={connectorIconName(conn.status)} size={9} strokeWidth={2.2} />
            </span>
            <span class="mc-rail-line" aria-hidden="true"></span>
          </span>
        {/if}
      {/each}
    </div>
  </div>

  <!-- Section B: Sub-Module Dispatch Matrix -->
  <div class="mc-section mc-matrix-section">
    <div class="mc-section-head">
      <div class="mc-section-title">
        <span class="mc-section-code">B</span>
        <span>{$t('swarmMaster.matrix.sectionTitle')}</span>
      </div>
      <div class="mc-matrix-meta">
        <span class="mc-count-pill tabular-nums">
          {$t('swarmMaster.matrix.selectedCount', {
            selected: safeSelectedRoles.length,
            total: MASTER_ROLES.length,
          })}
        </span>
        {#if safeSelectedRoles.length < MASTER_ROLES.length && !running}
          <button type="button" class="mc-link-btn" on:click={selectAllRoles}>
            {$t('swarmMaster.matrix.selectAll')}
          </button>
        {/if}
      </div>
    </div>

    <div class="mc-matrix">
      {#each MASTER_ROLES as role (role.id)}
        {@const lane = laneByRole.get(role.id) || null}
        {@const phase = phaseByRole.get(role.id)}
        {@const badgeText = formatModulePhaseBadge(phase, $t)}
        {@const handoffText = formatModulePhaseHandoff(phase, $t, (id) => roleTitle(id, $t))}
        {@const liveLine = resolveLaneLiveLine(lane, $t, $privacyConfig)}
        {@const isSelected = selectedRoleSet.has(role.id)}
        {@const isLaneRunning = phase.state === 'running'}
        {@const rTitle = $t(`swarmMaster.roles.${role.localeKey}.title`)}
        {@const rPlaceholder = $t(`swarmMaster.roles.${role.localeKey}.taskPlaceholder`)}
        {@const rationale = planRationales[role.id] || ''}
        {@const roleIntelOn = isIntelEnabledForRole(normalizedIntelPolicy, role.id)}
        {@const dossierProminent = Boolean(
          lane?.status === 'completed' ||
            lane?.status === 'paused' ||
            phase.isStagePaused ||
            (lane?.steps?.length || 0) > 0,
        )}

        <article
          bind:this={roleCardEls[role.id]}
          class="mc-role-card tone-{role.tone}"
          class:selected={isSelected}
          class:is-running={isLaneRunning}
          class:is-stage-paused={phase.isStagePaused}
          class:is-ready-advance={phase.canAdvanceNext || phase.canStartNow}
          class:is-passed={phase.category === 'advance' && !phase.canAdvanceNext && !phase.canStartNow}
          class:is-error={phase.state === 'error'}
          class:is-rail-focused={focusedRailRole === role.id}
        >
          <!-- Card Top Row -->
          <div class="mc-role-top">
            <div class="mc-role-id">
              <label class="mc-check-wrap" title={$t('swarmMaster.matrix.enableRoleAria', { role: rTitle })}>
                <input
                  type="checkbox"
                  class="mc-checkbox"
                  checked={isSelected}
                  disabled={launching || isLaneRunning}
                  aria-label={$t('swarmMaster.matrix.enableRoleAria', { role: rTitle })}
                  on:change={() => toggleRoleSelection(role.id)}
                />
                <span class="mc-check-box" aria-hidden="true">
                  {#if isSelected}
                    <Icon name="check" size={10} strokeWidth={2.5} />
                  {/if}
                </span>
              </label>

              <span class="mc-phase-badge tabular-nums">{role.phaseLabel}</span>
              <span class="mc-role-icon" aria-hidden="true">
                <Icon name={role.icon} size={13} />
              </span>
              <span class="mc-role-name truncate">{rTitle}</span>
              {#if lane?.injected_context}
                <button
                  type="button"
                  class="mc-curated-badge"
                  title={$t('swarmMaster.matrix.curatedContextTitle', {
                    source: roleShort(lane.injected_context.source_role, $t),
                    ev: lane.injected_context.evidence?.length || 0,
                    art: lane.injected_context.artifacts?.length || 0,
                  })}
                  on:click={() => onInspectStage && onInspectStage(role.id)}
                >
                  <Icon name="git-branch" size={10} />
                  <span>{$t('swarmMaster.matrix.curatedContextBadge')}</span>
                </button>
              {/if}
            </div>

            <div class="mc-role-controls">
              <span class="mc-lane-badge tone-{phase.tone} tabular-nums" title={handoffText}>
                {#if isLaneRunning}
                  <span class="mc-live-dot" aria-hidden="true"></span>
                {:else if phase.state !== 'standby'}
                  <Icon name={phase.icon} size={10} />
                {/if}
                <span>{badgeText}</span>
              </span>

              <select
                class="mc-model-select"
                value={roleModels?.[role.id] || ''}
                disabled={isLaneRunning || launching}
                aria-label={$t('swarmMaster.matrix.modelAria', { role: rTitle })}
                on:change={(e) => setRoleModel(role.id, e.currentTarget.value)}
              >
                <option value="">{$t('swarmMaster.matrix.defaultModel')}</option>
                {#each safeProfiles as profile (profile.id)}
                  <option value={profile.id}>{profileOptionLabel(profile)}</option>
                {/each}
              </select>
            </div>
          </div>

          {#if rationale}
            <div class="mc-rationale-line truncate" title={maskPathsInText(rationale, $privacyConfig)}>
              <Icon name="sparkles" size={11} />
              <span class="truncate">{maskPathsInText(rationale, $privacyConfig)}</span>
            </div>
          {/if}

          <!-- Sub-Task Prompt Textarea -->
          <textarea
            class="mc-role-textarea"
            rows="2"
            value={roleTasks?.[role.id] || ''}
            disabled={launching}
            placeholder={rPlaceholder}
            aria-label={$t('swarmMaster.matrix.taskPromptAria', { role: rTitle })}
            on:input={(e) => setRoleTask(role.id, e.currentTarget.value)}
            on:keydown={(e) => handleRolePromptKeydown(e, role.id, isLaneRunning)}
          ></textarea>

          <!-- Live Mini Status Line -->
          {#if liveLine}
            <div class="mc-role-live live-{liveLine.tone}" title={liveLine.text}>
              <Icon name={liveLine.icon} size={11} />
              <span class="truncate privacy-blur-target">{liveLine.text}</span>
            </div>
          {/if}

          <!-- 1-Line Stage Handoff / Progression Cue -->
          <div class="mc-handoff-banner tone-{phase.tone}" title={handoffText}>
            <Icon name={phase.icon} size={11} />
            <span class="truncate">{handoffText}</span>
          </div>

          <!-- Inline Quick-Steer Input (when toggled on a running module) -->
          {#if isLaneRunning && quickSteerRole === role.id}
            <div class="mc-quick-steer">
              <input
                bind:this={quickSteerInputEl}
                type="text"
                class="mc-steer-input"
                bind:value={quickSteerText}
                disabled={quickSteerBusy}
                placeholder={$t('swarmMaster.matrix.steerPlaceholder', { role: rTitle })}
                aria-label={$t('swarmMaster.matrix.steerPlaceholder', { role: rTitle })}
                on:keydown={(e) => handleQuickSteerKeydown(e, role.id)}
              />
              <button
                type="button"
                class="mc-mini-btn accent"
                disabled={quickSteerBusy || !quickSteerText.trim()}
                on:click={() => submitQuickSteer(role.id)}
              >
                <Icon name="send" size={11} />
                <span>{$t('swarmMaster.matrix.steerSend')}</span>
              </button>
            </div>
          {/if}

          <!-- Per-Module Action Row -->
          <div class="mc-role-actions">
            {#if isLaneRunning}
              <button
                type="button"
                class="mc-mini-btn accent"
                class:active={quickSteerRole === role.id}
                disabled={typeof onDispatchRole !== 'function' && typeof onBroadcastCommand !== 'function'}
                on:click={() => toggleQuickSteer(role.id)}
              >
                <Icon name={quickSteerRole === role.id ? 'x' : 'send'} size={11} />
                <span>
                  {quickSteerRole === role.id
                    ? $t('swarmMaster.matrix.steerClose')
                    : $t('swarmMaster.matrix.steerBtn')}
                </span>
              </button>

              <button
                type="button"
                class="mc-mini-btn danger"
                disabled={cancellingRole === role.id || typeof onCancelRole !== 'function'}
                on:click={() => handleCancelRole(role.id)}
              >
                <Icon name="square" size={10} />
                <span>{$t('swarmMaster.matrix.stopRoleBtn')}</span>
              </button>
            {:else if phase.canAdvanceNext && phase.nextRoleId}
              <button
                type="button"
                class="mc-mini-btn success-solid"
                disabled={Boolean(dispatchingRole) || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(phase.nextRoleId)}
              >
                {#if dispatchingRole === phase.nextRoleId}
                  <span class="mc-spinner sm dark" aria-hidden="true"></span>
                  <span>{$t('swarmMaster.matrix.dispatchingRoleBtn')}</span>
                {:else}
                  <Icon name="arrow-right" size={11} />
                  <span>
                    {$t('swarmMaster.matrix.advanceNextBtn', {
                      next: roleShort(phase.nextRoleId, $t),
                    })}
                  </span>
                {/if}
              </button>

              <button
                type="button"
                class="mc-mini-btn"
                disabled={Boolean(dispatchingRole) || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(role.id)}
              >
                <Icon name="refresh" size={10} />
                <span>{$t('swarmMaster.matrix.rerunRoleBtn')}</span>
              </button>
            {:else if phase.canStartNow}
              <button
                type="button"
                class="mc-mini-btn success-solid"
                disabled={dispatchingRole === role.id || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(role.id)}
              >
                {#if dispatchingRole === role.id}
                  <span class="mc-spinner sm dark" aria-hidden="true"></span>
                  <span>{$t('swarmMaster.matrix.dispatchingRoleBtn')}</span>
                {:else}
                  <Icon name="play" size={10} />
                  <span>{$t('swarmMaster.matrix.startStageBtn')}</span>
                {/if}
              </button>
            {:else if phase.isStagePaused}
              <button
                type="button"
                class="mc-mini-btn warning"
                disabled={dispatchingRole === role.id || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(role.id)}
              >
                {#if dispatchingRole === role.id}
                  <span class="mc-spinner sm" aria-hidden="true"></span>
                  <span>{$t('swarmMaster.matrix.dispatchingRoleBtn')}</span>
                {:else}
                  <Icon name="play" size={10} />
                  <span>{$t('swarmMaster.matrix.resumeRoleBtn')}</span>
                {/if}
              </button>
            {:else if phase.state === 'error'}
              <button
                type="button"
                class="mc-mini-btn danger"
                disabled={dispatchingRole === role.id || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(role.id)}
              >
                {#if dispatchingRole === role.id}
                  <span class="mc-spinner sm" aria-hidden="true"></span>
                  <span>{$t('swarmMaster.matrix.dispatchingRoleBtn')}</span>
                {:else}
                  <Icon name="refresh" size={10} />
                  <span>{$t('swarmMaster.matrix.retryRoleBtn')}</span>
                {/if}
              </button>
            {:else}
              <button
                type="button"
                class="mc-mini-btn accent"
                disabled={dispatchingRole === role.id || launching || typeof onDispatchRole !== 'function'}
                on:click={() => handleDispatchRole(role.id)}
              >
                {#if dispatchingRole === role.id}
                  <span class="mc-spinner sm" aria-hidden="true"></span>
                  <span>{$t('swarmMaster.matrix.dispatchingRoleBtn')}</span>
                {:else}
                  <Icon name="play" size={10} />
                  <span>{$t('swarmMaster.matrix.dispatchRoleBtn')}</span>
                {/if}
              </button>
            {/if}

            <button
              type="button"
              class="mc-mini-btn mc-role-intel-pill"
              class:intel-on={roleIntelOn}
              class:intel-off={!roleIntelOn}
              disabled={launching}
              aria-pressed={roleIntelOn}
              title={roleIntelOn
                ? $t('oneShotIntel.policy.roleIntelTitleOn', { role: rTitle })
                : $t('oneShotIntel.policy.roleIntelTitleOff', { role: rTitle })}
              on:click={() => handleToggleRoleIntel(role.id)}
            >
              <Icon name="globe" size={10} />
              <span>
                {roleIntelOn
                  ? $t('oneShotIntel.policy.roleIntelOn')
                  : $t('oneShotIntel.policy.roleIntelOff')}
              </span>
            </button>

            <button
              type="button"
              class="mc-mini-btn"
              class:accent={dossierProminent}
              disabled={typeof onInspectStage !== 'function'}
              title={$t('swarmMaster.matrix.inspectDossierTitle')}
              on:click={() => onInspectStage && onInspectStage(role.id)}
            >
              <Icon name="shield-check" size={11} />
              <span>{$t('swarmMaster.matrix.inspectDossierBtn')}</span>
            </button>

            <button
              type="button"
              class="mc-mini-btn ghost mc-logs-btn"
              disabled={typeof onFocusRole !== 'function'}
              on:click={() => onFocusRole && onFocusRole(role.id)}
            >
              <Icon name="terminal" size={11} />
              <span>{$t('swarmMaster.matrix.viewLogsBtn')}</span>
            </button>
          </div>
        </article>
      {/each}
    </div>
  </div>

  <!-- Section C: Commander Command Bar & Collapsible Dispatch Log -->
  <div class="mc-section mc-command-section">
    <div class="mc-section-head">
      <div class="mc-section-title">
        <span class="mc-section-code">C</span>
        <span>{$t('swarmMaster.command.sectionTitle')}</span>
      </div>
    </div>

    <div class="mc-scope-pills" role="group" aria-label={$t('swarmMaster.command.sectionTitle')}>
      <button
        type="button"
        class="mc-scope-pill"
        class:active={commandScope === 'all'}
        on:click={() => (commandScope = 'all')}
      >
        <Icon name="radio" size={11} />
        <span>{$t('swarmMaster.command.scopeAll')}</span>
      </button>
      {#each MASTER_ROLES as role (role.id)}
        <button
          type="button"
          class="mc-scope-pill tone-{role.tone}"
          class:active={commandScope === role.id}
          on:click={() => (commandScope = role.id)}
        >
          <span>{$t(`swarmMaster.roles.${role.localeKey}.short`)}</span>
        </button>
      {/each}
    </div>

    <div class="mc-cmd-input-row">
      <input
        bind:this={commandInputEl}
        type="text"
        class="mc-cmd-input"
        bind:value={commandText}
        disabled={commandBusy || typeof onBroadcastCommand !== 'function'}
        placeholder={commandScope === 'all'
          ? $t('swarmMaster.command.inputPlaceholderAll')
          : $t('swarmMaster.command.inputPlaceholderRole', {
              role: roleTitle(commandScope, $t),
            })}
        aria-label={$t('swarmMaster.command.sectionTitle')}
        on:keydown={handleCommandKeydown}
      />
      <button
        type="button"
        class="mc-btn mc-btn-accent mc-cmd-send"
        disabled={commandBusy || !commandText.trim() || typeof onBroadcastCommand !== 'function'}
        on:click={handleBroadcastCommand}
      >
        {#if commandBusy}
          <span class="mc-spinner sm" aria-hidden="true"></span>
          <span>{$t('swarmMaster.command.sendingBtn')}</span>
        {:else}
          <Icon name="send" size={12} />
          <span>{$t('swarmMaster.command.sendBtn')}</span>
        {/if}
      </button>
    </div>

    <!-- Collapsible Dispatch Log -->
    <div class="mc-log-box">
      <button
        type="button"
        class="mc-log-toggle"
        aria-expanded={logExpanded}
        on:click={() => (logExpanded = !logExpanded)}
      >
        <span class="mc-log-toggle-left">
          <Icon name="list" size={12} />
          <span>{$t('swarmMaster.log.title')}</span>
          <span class="mc-log-count tabular-nums">{dispatchLogEntries.length}</span>
        </span>
        <Icon name={logExpanded ? 'chevron-up' : 'chevron-down'} size={13} />
      </button>

      {#if logExpanded}
        <div class="mc-log-body">
          {#if dispatchLogEntries.length === 0}
            <div class="mc-log-empty">{$t('swarmMaster.log.empty')}</div>
          {:else}
            <ul class="mc-log-list">
              {#each dispatchLogEntries as item (item.id)}
                <li class="mc-log-item">
                  <span class="mc-log-time tabular-nums">
                    {item.timestamp ? formatTime(item.timestamp) : '--:--:--'}
                  </span>
                  <span class="mc-log-kind kind-{item.kind}">
                    {logKindLabel(item.kind, $t)}
                  </span>
                  <span class="mc-log-scope">
                    {item.scope === 'all'
                      ? $t('swarmMaster.command.scopeAll')
                      : roleShort(item.scope, $t)}
                  </span>
                  <span class="mc-log-msg truncate privacy-blur-target" title={item.text}>
                    {item.text}
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      {/if}
    </div>
  </div>
</section>

<style>
  .mc-console {
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    padding: 12px;
    color: var(--text-primary);
    min-width: 0;
  }

  .mc-console.compact {
    gap: 8px;
    padding: 9px;
    border-radius: var(--radius-md);
  }

  .mc-console.fullscreen {
    height: 100%;
    overflow-y: auto;
    border-radius: var(--radius-md);
  }

  /* ==================== Header Strip ==================== */
  .mc-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding-bottom: 9px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .mc-header-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1 1 auto;
    flex-wrap: wrap;
  }

  .mc-brand-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .mc-title-group {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .mc-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: 0.01em;
    white-space: nowrap;
  }

  .mc-case-tag {
    max-width: 140px;
    font-size: var(--text-2xs);
    font-family: var(--font-mono);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-full);
    padding: 1px 7px;
  }

  .mc-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 20px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    white-space: nowrap;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }

  .mc-status-dot {
    width: 6px;
    height: 6px;
    border-radius: var(--radius-full);
    background: var(--text-muted);
    flex-shrink: 0;
  }

  .mc-status-pill.tone-running {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-status-pill.tone-running .mc-status-dot {
    background: var(--accent);
    animation: cap-pulse 1.4s ease-in-out infinite;
  }

  .mc-status-pill.tone-blocked {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-status-pill.tone-blocked .mc-status-dot {
    background: var(--status-warning);
  }

  .mc-status-pill.tone-completed {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .mc-status-pill.tone-completed .mc-status-dot {
    background: var(--status-success);
  }

  .mc-status-pill.tone-stopped {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .mc-status-pill.tone-stopped .mc-status-dot {
    background: var(--status-danger);
  }

  .mc-header-controls {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .mc-chip-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast);
  }

  .mc-chip-btn:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mc-chip-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .mc-inf-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 24px;
    height: 24px;
    padding: 0 6px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: var(--text-md);
    line-height: 1;
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .mc-inf-btn:hover:not(:disabled) {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .mc-inf-btn.active {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .mc-inf-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  /* ==================== Sections ==================== */
  .mc-section {
    display: flex;
    flex-direction: column;
    gap: 7px;
    min-width: 0;
  }

  .mc-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .mc-section-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    letter-spacing: 0.01em;
  }

  .mc-section-code {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 16px;
    height: 16px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    font-family: var(--font-mono);
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--text-muted);
  }

  .mc-section-head-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .mc-preset-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .mc-preset-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mc-preset-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .mc-shortcut-hint {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    font-family: var(--font-mono);
  }

  /* ==================== Section A: Mission ==================== */
  .mc-goal-input {
    width: 100%;
    padding: 8px 10px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    resize: vertical;
    min-height: 54px;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .mc-console.compact .mc-goal-input {
    min-height: 44px;
    padding: 6px 8px;
    font-size: var(--text-xs);
  }

  .mc-goal-input::placeholder {
    color: var(--text-faint);
  }

  .mc-goal-input:hover:not(:disabled) {
    border-color: var(--border-strong);
  }

  .mc-goal-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .mc-context-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .mc-ctx-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 100%;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    min-width: 0;
  }

  .mc-ctx-chip.interactive {
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .mc-ctx-chip.interactive:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-ctx-chip.has-val {
    color: var(--text-secondary);
    border-color: var(--border-strong);
  }

  .mc-ctx-chip.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-ctx-chip.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .mc-ctx-chip.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-target-chip-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 100%;
    min-width: 0;
  }

  .mc-ctx-issue-badge {
    padding: 1px 5px;
    border-radius: var(--radius-full);
    font-size: 9px;
    font-weight: 700;
    line-height: 1.2;
    flex-shrink: 0;
    background: color-mix(in srgb, var(--status-warning) 20%, var(--bg-surface));
    color: var(--status-warning);
  }

  .mc-ctx-issue-badge.is-missing {
    background: color-mix(in srgb, var(--status-danger) 20%, var(--bg-surface));
    color: var(--status-danger);
  }

  .mc-ctx-fix-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-warning-border);
    background: var(--status-warning-bg);
    color: var(--status-warning);
    font-size: 10px;
    font-weight: 600;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .mc-ctx-fix-btn.is-missing {
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .mc-ctx-fix-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-ctx-unbind-btn {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .mc-ctx-unbind-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-ctx-key {
    font-weight: 600;
    opacity: 0.85;
    flex-shrink: 0;
  }

  .mc-ctx-val {
    font-family: var(--font-mono);
    max-width: 180px;
  }

  .mc-ctx-sub {
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    flex-shrink: 0;
  }

  .mc-action-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .mc-checkpoint-strip {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .mc-checkpoint-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 20px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .mc-fresh-group {
    display: inline-flex;
    align-items: center;
    gap: 3px;
  }

  .mc-btn-ghost {
    background: transparent;
    border-color: var(--border-subtle);
    color: var(--text-muted);
    padding: 0 8px;
  }

  .mc-btn-ghost:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .mc-btn-danger-outline {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
    padding: 0 8px;
  }

  .mc-btn-danger-outline:hover:not(:disabled) {
    border-color: var(--status-danger);
  }

  .mc-btn-icon-cancel {
    width: 24px;
    padding: 0;
    background: transparent;
    border-color: var(--border-subtle);
    color: var(--text-muted);
  }

  .mc-btn-icon-cancel:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 28px;
    padding: 0 11px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast),
      opacity var(--transition-fast);
  }

  .mc-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .mc-btn-primary {
    background: var(--accent);
    color: var(--text-inverse);
    flex: 1 1 auto;
  }

  .mc-btn-primary:hover:not(:disabled) {
    background: var(--accent-hover);
  }

  .mc-btn-secondary {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .mc-btn-secondary:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .mc-btn-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-btn-accent:hover:not(:disabled) {
    background: var(--bg-active);
  }

  .mc-btn-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
    flex: 1 1 auto;
  }

  .mc-btn-danger:hover:not(:disabled) {
    border-color: var(--status-danger);
  }

  .mc-plan-banner {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-purple-bg);
    border: 1px solid var(--status-purple-border);
  }

  .mc-plan-banner-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .mc-plan-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--status-purple);
  }

  .mc-plan-banner-meta {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .mc-plan-mode-pill {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .mc-plan-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .mc-error-banner {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
  }

  .mc-error-text {
    flex: 1 1 auto;
    min-width: 0;
  }

  .mc-dismiss-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: inherit;
    opacity: 0.7;
    cursor: pointer;
    flex-shrink: 0;
  }

  .mc-dismiss-btn:hover {
    opacity: 1;
    background: var(--bg-subtle);
  }

  /* ==================== 4-Stage Progression & Handoff Rail ==================== */
  .mc-phase-rail-wrap {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .mc-console.compact .mc-phase-rail-wrap {
    padding: 6px 7px;
    gap: 5px;
  }

  .mc-phase-rail-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px;
  }

  .mc-phase-rail-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-secondary);
    letter-spacing: 0.01em;
  }

  .mc-phase-legend {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .mc-legend-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    white-space: nowrap;
  }

  .mc-legend-dot {
    width: 6px;
    height: 6px;
    border-radius: var(--radius-full);
    flex-shrink: 0;
  }

  .mc-legend-dot.tone-warning {
    background: var(--status-warning);
  }

  .mc-legend-dot.tone-success {
    background: var(--status-success);
  }

  .mc-legend-dot.tone-accent {
    background: var(--accent);
  }

  .mc-phase-rail-track {
    display: flex;
    align-items: center;
    gap: 2px;
    min-width: 0;
  }

  .mc-rail-stage {
    flex: 1 1 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    padding: 5px 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-secondary);
    cursor: pointer;
    text-align: left;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .mc-console.compact .mc-rail-stage {
    padding: 4px 5px;
  }

  .mc-rail-stage:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-rail-stage.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-rail-stage.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-rail-stage.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .mc-rail-stage.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-rail-stage.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .mc-rail-stage.is-stage-paused {
    border-style: dashed;
  }

  .mc-rail-stage.is-ready-advance {
    border-color: var(--status-success);
  }

  .mc-rail-stage-top {
    display: flex;
    align-items: center;
    gap: 4px;
    width: 100%;
    min-width: 0;
  }

  .mc-rail-num {
    font-family: var(--font-mono);
    font-size: 9.5px;
    font-weight: 700;
    opacity: 0.85;
    flex-shrink: 0;
  }

  .mc-rail-name {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .mc-rail-state {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 9.5px;
    font-weight: 600;
    width: 100%;
    min-width: 0;
    color: inherit;
  }

  .mc-rail-stage.tone-neutral .mc-rail-state {
    color: var(--text-muted);
  }

  .mc-rail-idle-dot {
    width: 4px;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--text-faint);
    flex-shrink: 0;
  }

  .mc-rail-connector {
    display: inline-flex;
    align-items: center;
    width: 24px;
    flex-shrink: 0;
    color: var(--text-faint);
  }

  .mc-console.compact .mc-rail-connector {
    width: 18px;
  }

  .mc-rail-line {
    flex: 1 1 auto;
    height: 0;
    border-top: 1.5px solid var(--border-default);
  }

  .mc-rail-conn-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .mc-rail-connector.conn-unlocked {
    color: var(--status-success);
  }

  .mc-rail-connector.conn-unlocked .mc-rail-line {
    border-top-color: var(--status-success);
  }

  .mc-rail-connector.conn-unlocked .mc-rail-conn-badge {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .mc-rail-connector.conn-paused {
    color: var(--status-warning);
  }

  .mc-rail-connector.conn-paused .mc-rail-line {
    border-top-style: dashed;
    border-top-color: var(--status-warning);
  }

  .mc-rail-connector.conn-paused .mc-rail-conn-badge {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .mc-rail-connector.conn-running {
    color: var(--accent);
  }

  .mc-rail-connector.conn-running .mc-rail-line {
    border-top-color: var(--accent);
  }

  .mc-rail-connector.conn-running .mc-rail-conn-badge {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  /* ==================== Section B: Sub-Module Matrix ==================== */
  .mc-matrix-meta {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }

  .mc-count-pill {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-full);
    padding: 1px 7px;
  }

  .mc-link-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .mc-link-btn:hover {
    text-decoration: underline;
  }

  .mc-matrix {
    display: grid;
    grid-template-columns: 1fr;
    gap: 7px;
  }

  .mc-console.fullscreen:not(.compact) .mc-matrix {
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
  }

  .mc-role-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-left: 2px solid var(--border-strong);
    border-radius: var(--radius-md);
    min-width: 0;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .mc-role-card.selected {
    border-color: var(--border-default);
  }

  .mc-role-card.tone-info.selected {
    border-left-color: var(--status-info);
  }

  .mc-role-card.tone-warning.selected {
    border-left-color: var(--status-warning);
  }

  .mc-role-card.tone-purple.selected {
    border-left-color: var(--status-purple);
  }

  .mc-role-card.tone-success.selected {
    border-left-color: var(--status-success);
  }

  .mc-role-card.is-running {
    background: var(--bg-active);
    border-color: var(--accent-border);
    border-left-color: var(--accent);
  }

  .mc-role-card.is-stage-paused {
    border-color: var(--status-warning-border);
    border-left: 3px solid var(--status-warning);
    background: color-mix(in srgb, var(--status-warning) 5%, var(--bg-elevated));
  }

  .mc-role-card.is-ready-advance {
    border-color: var(--status-success-border);
    border-left: 3px solid var(--status-success);
    background: color-mix(in srgb, var(--status-success) 5%, var(--bg-elevated));
  }

  .mc-role-card.is-passed {
    border-left-color: var(--status-success);
  }

  .mc-role-card.is-error {
    border-color: var(--status-danger-border);
    border-left: 3px solid var(--status-danger);
  }

  .mc-role-card.is-rail-focused {
    box-shadow: var(--focus-ring);
  }

  .mc-role-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .mc-role-id {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .mc-check-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 15px;
    height: 15px;
    flex-shrink: 0;
    cursor: pointer;
  }

  .mc-checkbox {
    position: absolute;
    inset: 0;
    opacity: 0;
    margin: 0;
    cursor: pointer;
  }

  .mc-checkbox:disabled {
    cursor: not-allowed;
  }

  .mc-check-box {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-strong);
    background: var(--bg-input);
    color: var(--text-inverse);
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .mc-role-card.selected .mc-check-box {
    background: var(--accent);
    border-color: var(--accent);
  }

  .mc-phase-badge {
    font-family: var(--font-mono);
    font-size: var(--text-2xs);
    font-weight: 700;
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .mc-role-card.tone-info .mc-phase-badge,
  .mc-role-card.tone-info .mc-role-icon {
    color: var(--status-info);
  }

  .mc-role-card.tone-warning .mc-phase-badge,
  .mc-role-card.tone-warning .mc-role-icon {
    color: var(--status-warning);
  }

  .mc-role-card.tone-purple .mc-phase-badge,
  .mc-role-card.tone-purple .mc-role-icon {
    color: var(--status-purple);
  }

  .mc-role-card.tone-success .mc-phase-badge,
  .mc-role-card.tone-success .mc-role-icon {
    color: var(--status-success);
  }

  .mc-role-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .mc-role-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .mc-role-controls {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
    margin-left: auto;
  }

  .mc-lane-badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    white-space: nowrap;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .mc-lane-badge.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-lane-badge.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-lane-badge.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-lane-badge.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .mc-lane-badge.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .mc-lane-badge.tone-neutral {
    background: var(--bg-input);
    border-color: var(--border-subtle);
    color: var(--text-muted);
  }

  .mc-live-dot {
    width: 5px;
    height: 5px;
    border-radius: var(--radius-full);
    background: currentColor;
    animation: cap-pulse 1.3s ease-in-out infinite;
  }

  .mc-model-select {
    height: 20px;
    max-width: 126px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    outline: none;
    cursor: pointer;
  }

  .mc-console.compact .mc-model-select {
    max-width: 102px;
  }

  .mc-model-select:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mc-model-select:focus {
    border-color: var(--accent);
  }

  .mc-model-select:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .mc-rationale-line {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    color: var(--status-purple);
    min-width: 0;
  }

  .mc-role-textarea {
    width: 100%;
    padding: 6px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    resize: none;
    min-height: 44px;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .mc-role-textarea::placeholder {
    color: var(--text-faint);
  }

  .mc-role-textarea:hover:not(:disabled) {
    border-color: var(--border-default);
  }

  .mc-role-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .mc-role-live {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 3px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    font-size: var(--text-2xs);
    font-family: var(--font-mono);
    color: var(--text-muted);
    min-width: 0;
  }

  .mc-role-live.live-running {
    color: var(--accent);
  }

  .mc-role-live.live-completed {
    color: var(--status-success);
  }

  .mc-role-live.live-blocked,
  .mc-role-live.live-waiting {
    color: var(--status-warning);
  }

  .mc-role-live.live-error {
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .mc-role-live.live-info {
    color: var(--status-info);
  }

  .mc-handoff-banner {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    min-width: 0;
  }

  .mc-handoff-banner.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
    font-weight: 600;
  }

  .mc-handoff-banner.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
    font-weight: 600;
  }

  .mc-handoff-banner.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-handoff-banner.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-handoff-banner.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
    font-weight: 600;
  }

  .mc-quick-steer {
    display: flex;
    align-items: center;
    gap: 5px;
  }

  .mc-steer-input {
    flex: 1 1 auto;
    min-width: 0;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--accent-border);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .mc-steer-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .mc-role-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .mc-mini-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .mc-mini-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .mc-mini-btn.accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .mc-mini-btn.accent:hover:not(:disabled),
  .mc-mini-btn.accent.active {
    background: var(--bg-active);
    border-color: var(--accent);
  }

  .mc-mini-btn.success-solid {
    background: var(--status-success);
    border-color: var(--status-success);
    color: var(--text-inverse);
    font-weight: 600;
  }

  .mc-mini-btn.success-solid:hover:not(:disabled) {
    filter: brightness(1.06);
  }

  .mc-mini-btn.warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
    font-weight: 600;
  }

  .mc-mini-btn.warning:hover:not(:disabled) {
    border-color: var(--status-warning);
  }

  .mc-mini-btn.danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .mc-mini-btn.danger:hover:not(:disabled) {
    border-color: var(--status-danger);
  }

  .mc-mini-btn.ghost {
    background: transparent;
    border-color: transparent;
    color: var(--text-muted);
  }

  .mc-mini-btn.ghost:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-logs-btn {
    margin-left: auto;
  }

  .mc-curated-badge {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 9.5px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
  }

  .mc-curated-badge:hover {
    background: var(--bg-active);
    border-color: var(--accent);
  }

  /* ==================== Section C: Command Bar & Dispatch Log ==================== */
  .mc-command-section {
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .mc-scope-pills {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .mc-scope-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .mc-scope-pill:hover {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .mc-scope-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .mc-scope-pill.tone-info.active {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-scope-pill.tone-warning.active {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-scope-pill.tone-purple.active {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .mc-scope-pill.tone-success.active {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .mc-cmd-input-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .mc-cmd-input {
    flex: 1 1 auto;
    min-width: 0;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .mc-cmd-input::placeholder {
    color: var(--text-faint);
  }

  .mc-cmd-input:hover:not(:disabled) {
    border-color: var(--border-strong);
  }

  .mc-cmd-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .mc-cmd-send {
    flex-shrink: 0;
  }

  .mc-log-box {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    overflow: hidden;
  }

  .mc-log-toggle {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    height: 26px;
    padding: 0 8px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .mc-log-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-log-toggle-left {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .mc-log-count {
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  .mc-log-body {
    border-top: 1px solid var(--border-subtle);
    max-height: 170px;
    overflow-y: auto;
    padding: 5px 7px;
  }

  .mc-console.compact .mc-log-body {
    max-height: 130px;
  }

  .mc-log-empty {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    padding: 6px 2px;
    text-align: center;
  }

  .mc-log-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .mc-log-item {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-2xs);
    min-width: 0;
    line-height: var(--leading-tight);
  }

  .mc-log-time {
    font-family: var(--font-mono);
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .mc-log-kind {
    padding: 0 4px;
    border-radius: var(--radius-xs);
    font-weight: 600;
    flex-shrink: 0;
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }

  .mc-log-kind.kind-plan {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .mc-log-kind.kind-dispatch {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .mc-log-kind.kind-steer,
  .mc-log-kind.kind-chat {
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .mc-log-kind.kind-stop {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .mc-log-kind.kind-milestone {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .mc-log-scope {
    color: var(--text-muted);
    font-weight: 600;
    flex-shrink: 0;
  }

  .mc-log-msg {
    color: var(--text-secondary);
    min-width: 0;
    flex: 1 1 auto;
  }

  /* ==================== External Resource Lookup Policy Popover ==================== */
  .mc-intel-popover-wrap {
    position: relative;
    margin-left: auto;
    display: inline-flex;
    align-items: center;
  }

  .mc-intel-trigger {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .mc-intel-trigger:hover,
  .mc-intel-trigger.open {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .mc-intel-trigger.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mc-intel-count {
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 10px;
  }

  .mc-intel-trigger.active .mc-intel-count {
    background: color-mix(in srgb, var(--accent) 16%, transparent);
    color: var(--accent);
  }

  .mc-intel-popover {
    position: absolute;
    top: calc(100% + 5px);
    right: 0;
    z-index: var(--z-dropdown);
    width: min(320px, 82vw);
    box-shadow: var(--shadow-md);
    border-radius: var(--radius-md);
  }

  .mc-intel-strip {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
  }

  .mc-intel-strip.is-enabled {
    border-color: var(--accent-border);
  }

  .mc-intel-master-btn,
  .mc-intel-scout-btn,
  .mc-intel-src-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .mc-intel-master-btn:hover:not(:disabled),
  .mc-intel-scout-btn:hover:not(:disabled),
  .mc-intel-src-pill:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mc-intel-master-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 650;
  }

  .mc-intel-scout-btn.active {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-intel-sources {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .mc-intel-src-pill.active.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-intel-src-pill.active.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .mc-intel-src-pill.active.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .mc-intel-src-pill.active.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .mc-intel-master-btn:disabled,
  .mc-intel-scout-btn:disabled,
  .mc-intel-src-pill:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .mc-role-intel-pill.intel-on {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .mc-role-intel-pill.intel-off {
    background: transparent;
    border-color: var(--border-subtle);
    color: var(--text-faint);
  }

  /* ==================== Spinner ==================== */
  .mc-spinner {
    width: 12px;
    height: 12px;
    border-radius: var(--radius-full);
    border: 1.75px solid currentColor;
    border-top-color: transparent;
    animation: cap-spin 0.7s linear infinite;
    flex-shrink: 0;
  }

  .mc-spinner.sm {
    width: 10px;
    height: 10px;
  }

  .mc-spinner.dark {
    border-color: var(--text-inverse);
    border-top-color: transparent;
  }
</style>
