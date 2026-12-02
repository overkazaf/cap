<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/aiSwarm.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatCount, formatDuration, formatTime } from '../lib/format.js'
  import {
    aiConfig,
    refreshAIConfig,
    requestOpenAISettings,
  } from '../lib/aiState.js'
  import { activeRECase, refreshRECases } from '../lib/notebookState.js'
  import { navigate, pipelineHubTab } from '../lib/navigation.js'
  import {
    agentSkills,
    selectedAgentSkillIds,
    refreshRESkills,
    toggleSelectedAgentSkill,
    setSelectedAgentSkillIds,
  } from '../lib/reHarnessState.js'
  import {
    SWARM_ROLES,
    SWARM_ROLE_IDS,
    SWARM_MILESTONES,
    SWARM_STEP_OPTIONS,
    SWARM_STEPS_UNLIMITED,
    SWARM_ROUNDS_UNLIMITED,
    SWARM_CONCURRENCY_OPTIONS,
    SWARM_REPORTER_INTERVALS,
    getSwarmRoleMeta,
    formatSwarmLiveMessage,
    aiSwarmSession,
    aiSwarmRunning,
    aiSwarmLiveMessage,
    aiSwarmLiveEvent,
    aiSwarmActiveRoleFilter,
    aiSwarmPhase,
    aiSwarmLaneActivity,
    loadAISwarmSession,
    startAISwarm,
    cancelAISwarm,
    steerAISwarm,
    triggerAISwarmReport,
    clearAISwarmSession,
    applySwarmEvent,
  } from '../lib/aiSwarmState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  export let compact = false
  export let onOpenWriteup = null

  const THINKING_COLLAPSE_CHARS = 260
  const THINKING_COLLAPSE_LINES = 4
  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let destroyed = false
  let unsubSwarmEvent = null
  let lastLoadedCaseId = '__init__'

  // Setup state
  let setupExpanded = true
  let wasRunning = false
  let goal = ''
  let infiniteMode = true
  let executionMode = 'staged' // 'staged' | 'concurrent'
  let maxConcurrency = 4
  let maxStepsPerAgent = SWARM_STEPS_UNLIMITED
  let synthesisProfileId = ''
  let reporterEnabled = true
  let reporterIntervalSec = 45
  let reporterProfileId = ''
  let selectedRoles = [...SWARM_ROLE_IDS]
  let roleModels = {
    'static-analyst': '',
    'dynamic-debugger': '',
    'algo-restorer': '',
    'service-deployer': '',
  }

  // Blackboard, milestone, memory, sidecar briefing & lane UI state
  let blackboardExpanded = true
  let workingMemoryOpen = false
  let briefingExpanded = true
  let briefingUserToggled = false
  let selectedReportId = ''
  let lastReportCount = 0
  let triggeringReport = false
  let laneStepsExpanded = {}
  let expandedThinking = {}
  let expandedOutputs = {}

  // Action busy flags & live steering state
  let launching = false
  let resuming = false
  let stopping = false
  let refreshing = false
  let clearing = false
  let confirmClear = false
  let savingNote = false
  let savedNoteSessionId = ''
  let followUpInput = ''
  let followUpInputEl = null
  let steerRole = ''
  let steerInput = ''
  let steerInputEl = null
  let steeringBusy = false
  let recentSteerFeedback = null

  // 200ms live ticking timer state
  let runStartedAt = 0
  let liveElapsedMs = 0
  let elapsedTimer = null

  $: profiles = Array.isArray($aiConfig?.profiles) ? $aiConfig.profiles : []
  $: enabledProfiles = profiles.filter((p) => p && p.enabled)
  $: availableSkills = Array.isArray($agentSkills) ? $agentSkills : []
  $: selectedSkillSet = new Set(Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [])

  $: currentCase = $activeRECase || null
  $: currentCaseId = String(currentCase?.id || $aiSwarmSession?.case_id || '').trim()
  $: currentCaseName = String(
    currentCase?.name || currentCase?.package_name || $aiSwarmSession?.case_name || '',
  ).trim()

  $: session = $aiSwarmSession
  $: lanes = Array.isArray(session?.lanes)
    ? [...session.lanes].sort((a, b) => (a.phase || 0) - (b.phase || 0))
    : []
  $: blackboard = Array.isArray(session?.blackboard) ? session.blackboard : []
  $: synthesis = session?.synthesis || null
  $: showSynthesisSection = Boolean(
    synthesis || $aiSwarmPhase === 'synthesizing' || session?.status === 'synthesizing',
  )

  $: activeFilter = $aiSwarmActiveRoleFilter || 'all'
  $: visibleLanes =
    activeFilter === 'all' ? lanes : lanes.filter((lane) => lane.role === activeFilter)

  $: activeLaneCount = lanes.filter((lane) => lane.status === 'running').length
  $: laneByRole = new Map(lanes.map((lane) => [lane.role, lane]))

  $: totalPromptTokens = Number(session?.total_prompt_tokens) || 0
  $: totalCompletionTokens = Number(session?.total_completion_tokens) || 0
  $: totalTokens =
    Number(session?.total_tokens) || totalPromptTokens + totalCompletionTokens

  $: canLaunch = Boolean(
    !launching && !$aiSwarmRunning && enabledProfiles.length > 0 && selectedRoles.length > 0,
  )
  $: showStickyFollowUp = Boolean(!$aiSwarmRunning && session)

  // Infinite Session, Milestones, Working Memory & Steering reactives
  $: effectiveInfiniteMode = session ? Boolean(session.infinite_mode) : infiniteMode
  $: currentRound = Math.max(1, Number(session?.current_round) || 1)
  $: compactionCount = Math.max(0, Number(session?.compaction_count) || 0)
  $: workingMemory = session?.working_memory || null
  $: hasWorkingMemoryData = Boolean(
    workingMemory &&
      (workingMemory.summary ||
        workingMemory.confirmed_facts?.length > 0 ||
        workingMemory.artifact_paths?.length > 0 ||
        workingMemory.rejected_hypotheses?.length > 0 ||
        workingMemory.open_questions?.length > 0),
  )
  $: showMemoryButton = Boolean(compactionCount > 0 || hasWorkingMemoryData)
  $: milestoneItems = SWARM_MILESTONES.map((key) => ({
    key,
    label: $t(`aiSwarm.milestones.${key}`),
    status: session?.milestones?.[key] || 'pending',
  }))
  $: steeringHistory = Array.isArray(session?.steering_history) ? session.steering_history : []
  $: latestSteering =
    steeringHistory.length > 0
      ? steeringHistory[steeringHistory.length - 1]
      : recentSteerFeedback

  // Sidecar Progress Reporter reactives
  $: progressReports = Array.isArray(session?.progress_reports) ? session.progress_reports : []
  $: effectiveReporterEnabled = session ? Boolean(session.reporter_enabled) : reporterEnabled
  $: effectiveReporterInterval = Number(session?.reporter_interval_sec) || reporterIntervalSec || 45
  $: showBriefingSection = Boolean(
    (session && effectiveReporterEnabled && $aiSwarmRunning) || progressReports.length > 0,
  )
  $: latestReport = progressReports.length > 0 ? progressReports[progressReports.length - 1] : null
  $: activeReport = selectedReportId
    ? progressReports.find((r) => r.id === selectedReportId) || latestReport
    : latestReport
  $: activeReportHasDigests = Boolean(
    activeReport &&
      activeReport.lane_digests &&
      Object.keys(activeReport.lane_digests).length > 0,
  )
  $: activeReportHasGuidance = Boolean(
    activeReport && (activeReport.blockers.length > 0 || activeReport.recommended_action),
  )

  // Auto-expand when first briefing arrives (respecting user manual collapse)
  $: {
    const count = progressReports.length
    if (count > lastReportCount) {
      if (lastReportCount === 0 && !briefingUserToggled) {
        briefingExpanded = true
      }
      lastReportCount = count
    } else if (count < lastReportCount) {
      lastReportCount = count
      if (selectedReportId && !progressReports.some((r) => r.id === selectedReportId)) {
        selectedReportId = ''
      }
    }
  }

  // Prune stale per-role, synthesis, or reporter profile selections if a profile is disabled/deleted
  $: {
    const validIds = new Set(enabledProfiles.map((p) => p.id))
    if (synthesisProfileId && !validIds.has(synthesisProfileId)) {
      synthesisProfileId = ''
    }
    if (reporterProfileId && !validIds.has(reporterProfileId)) {
      reporterProfileId = ''
    }
    let changed = false
    const nextModels = { ...roleModels }
    for (const roleId of SWARM_ROLE_IDS) {
      if (nextModels[roleId] && !validIds.has(nextModels[roleId])) {
        nextModels[roleId] = ''
        changed = true
      }
    }
    if (changed) {
      roleModels = nextModels
    }
  }

  // Auto-collapse setup bar whenever the swarm transitions into running
  $: {
    const runningNow = Boolean($aiSwarmRunning)
    if (runningNow && !wasRunning) {
      setupExpanded = false
      confirmClear = false
      runStartedAt = Date.now()
      liveElapsedMs = Number(session?.elapsed_ms) || 0
      startElapsedTimer()
    } else if (!runningNow && wasRunning) {
      stopElapsedTimer()
      if (session?.elapsed_ms) {
        liveElapsedMs = Number(session.elapsed_ms)
      }
    }
    wasRunning = runningNow
  }

  // Reload swarm session whenever active case switches
  $: if (lastLoadedCaseId !== currentCaseId) {
    lastLoadedCaseId = currentCaseId
    confirmClear = false
    savedNoteSessionId = ''
    workingMemoryOpen = false
    recentSteerFeedback = null
    selectedReportId = ''
    lastReportCount = 0
    briefingUserToggled = false
    briefingExpanded = true
    loadAISwarmSession(currentCaseId).then((loaded) => {
      if (destroyed) return
      if (!loaded) {
        setupExpanded = true
        return
      }
      if (loaded.goal && !goal) {
        goal = loaded.goal
      }
      if (loaded.execution_mode === 'concurrent' || loaded.execution_mode === 'staged') {
        executionMode = loaded.execution_mode
      }
      if (loaded.max_concurrency) {
        maxConcurrency = loaded.max_concurrency
      }
      if (typeof loaded.infinite_mode === 'boolean') {
        infiniteMode = loaded.infinite_mode
      }
      if (loaded.max_steps_per_agent) {
        maxStepsPerAgent = loaded.max_steps_per_agent
      }
      if (typeof loaded.reporter_enabled === 'boolean') {
        reporterEnabled = loaded.reporter_enabled
      }
      if (loaded.reporter_interval_sec) {
        reporterIntervalSec = loaded.reporter_interval_sec
      }
      if (typeof loaded.reporter_profile_id === 'string') {
        reporterProfileId = loaded.reporter_profile_id
      }
      if (loaded.lanes?.length > 0 || loaded.blackboard?.length > 0 || loaded.synthesis) {
        setupExpanded = false
      }
    })
  }

  $: collapsedModeLabel =
    executionMode === 'concurrent'
      ? $t('aiSwarm.setup.modeConcurrent')
      : $t('aiSwarm.setup.modeStaged')
  $: collapsedStepsLabel =
    maxStepsPerAgent === SWARM_STEPS_UNLIMITED
      ? $t('aiSwarm.setup.stepsUnlimited')
      : $t('aiSwarm.setup.stepsFinite', { n: maxStepsPerAgent })
  $: compactStepsLabel =
    maxStepsPerAgent === SWARM_STEPS_UNLIMITED
      ? $t('aiSwarm.setup.stepsUnlimitedShort')
      : $t('aiSwarm.setup.stepsFinite', { n: maxStepsPerAgent })
  $: collapsedSummaryText = $t('aiSwarm.setup.collapsedSummary', {
    roles: selectedRoles.length,
    mode: collapsedModeLabel,
    concurrency: maxConcurrency,
    steps: collapsedStepsLabel,
  })
  $: compactSummaryText = $t('aiSwarm.setup.compactSummary', {
    roles: selectedRoles.length,
    mode: collapsedModeLabel,
    steps: compactStepsLabel,
  })

  $: displayElapsedText = formatLiveClock(
    $aiSwarmRunning ? liveElapsedMs : Number(session?.elapsed_ms) || 0,
  )

  $: liveDockMessage = resolveLiveDockMessage(
    $aiSwarmLiveEvent,
    $aiSwarmLiveMessage,
    $aiSwarmLaneActivity,
    lanes,
    $t,
  )

  $: synthesisPhaseItems = SWARM_ROLES.map((roleMeta) => {
    const lane = laneByRole.get(roleMeta.id)
    const progressText =
      synthesis?.phase_progress?.[roleMeta.phaseKey] ||
      synthesis?.phase_progress?.[roleMeta.id] ||
      (lane ? formatStatusText(lane.status) : $t('aiSwarm.status.idle'))
    const variant = lane ? statusBadgeVariant(lane.status) : 'neutral'
    return {
      roleMeta,
      label: $t(`aiSwarm.synthesis.phases.${roleMeta.phaseKey}`),
      progressText,
      variant,
    }
  })

  function resolveLiveDockMessage(liveEv, liveMsg, activityMap, laneList, tr) {
    if (liveEv) {
      const formatted = formatSwarmLiveMessage(liveEv, tr)
      if (formatted) return formatted
    }
    const activities = activityMap ? Object.values(activityMap) : []
    const latestToolAct = activities.find((a) => a && a.phase === 'agent_tool_start' && a.tool)
    if (latestToolAct) {
      return tr('aiSwarm.live.callingTool', { tool: latestToolAct.tool })
    }
    for (const lane of laneList || []) {
      if (lane.status === 'running' && Array.isArray(lane.steps) && lane.steps.length > 0) {
        const last = lane.steps[lane.steps.length - 1]
        if (last?.status === 'running' && last?.tool) {
          return tr('aiSwarm.live.callingTool', { tool: last.tool })
        }
      }
    }
    if (liveMsg) {
      const formatted = formatSwarmLiveMessage(liveMsg, tr)
      if (formatted) return formatted
    }
    return tr('aiSwarm.dock.liveFallback')
  }

  function startElapsedTimer() {
    if (elapsedTimer) return
    const baseMs = Number(session?.elapsed_ms) || 0
    if (!runStartedAt) runStartedAt = Date.now()
    elapsedTimer = setInterval(() => {
      if (destroyed) {
        stopElapsedTimer()
        return
      }
      liveElapsedMs = Math.max(baseMs, Date.now() - runStartedAt)
    }, 200)
  }

  function stopElapsedTimer() {
    if (elapsedTimer) {
      clearInterval(elapsedTimer)
      elapsedTimer = null
    }
  }

  function formatLiveClock(ms) {
    const n = Math.max(0, Number(ms) || 0)
    const totalSeconds = n / 1000
    if (totalSeconds < 60) {
      return `${totalSeconds.toFixed(1)}s`
    }
    const mins = Math.floor(totalSeconds / 60)
    const secs = (totalSeconds % 60).toFixed(1).padStart(4, '0')
    return `${String(mins).padStart(2, '0')}:${secs}`
  }

  function autoScrollLatest(node, key) {
    let prevKey = key
    const scrollToBottom = () => {
      if (node && node.scrollHeight > node.clientHeight) {
        node.scrollTop = node.scrollHeight
      }
    }
    scrollToBottom()
    return {
      update(nextKey) {
        if (nextKey !== prevKey) {
          prevKey = nextKey
          scrollToBottom()
        }
      },
    }
  }

  function profileOptionLabel(profile) {
    if (!profile) return ''
    const name = String(profile.name || '').trim()
    const model = String(profile.model || '').trim()
    if (name && model && name.toLowerCase() !== model.toLowerCase()) {
      return `${name} · ${model}`
    }
    return model || name || profile.id
  }

  function roleTitle(laneOrMeta) {
    if (laneOrMeta && typeof laneOrMeta === 'object') {
      if ($locale === 'zh-CN' && laneOrMeta.title_zh) return laneOrMeta.title_zh
      if ($locale !== 'zh-CN' && laneOrMeta.title_en) return laneOrMeta.title_en
      const meta = getSwarmRoleMeta(laneOrMeta.role || laneOrMeta.id)
      return $t(meta.titleKey)
    }
    return $t(getSwarmRoleMeta(laneOrMeta).titleKey)
  }

  function roleShortLabel(roleId) {
    return $t(getSwarmRoleMeta(roleId).shortKey)
  }

  function statusBadgeVariant(status) {
    switch (status) {
      case 'completed':
        return 'success'
      case 'running':
      case 'started':
      case 'synthesizing':
      case 'thinking':
      case 'agent_started':
      case 'agent_thinking':
      case 'agent_tool_start':
      case 'agent_tool_done':
        return 'accent'
      case 'paused':
      case 'cancelled':
        return 'warning'
      case 'error':
        return 'danger'
      default:
        return 'neutral'
    }
  }

  function verdictBadgeVariant(verdict) {
    if (verdict === 'confirmed') return 'success'
    if (verdict === 'conditional') return 'warning'
    return 'neutral'
  }

  function blackboardKindVariant(kind) {
    switch (String(kind || '').toLowerCase()) {
      case 'symbol':
        return 'info'
      case 'endpoint':
      case 'gateway':
        return 'accent'
      case 'crypto':
        return 'purple'
      case 'hook':
        return 'warning'
      case 'parity':
      case 'deploy':
        return 'success'
      default:
        return 'neutral'
    }
  }

  function formatKindLabel(kind) {
    const clean = String(kind || 'finding').toLowerCase()
    const key = `aiSwarm.blackboard.kinds.${clean}`
    const translated = $t(key)
    return translated === key ? clean : translated
  }

  function formatStatusText(status) {
    const clean = String(status || 'idle').toLowerCase()
    const key = `aiSwarm.status.${clean}`
    const translated = $t(key)
    return translated === key ? clean : translated
  }

  function formatVerdictText(verdict) {
    const clean = String(verdict || '').toLowerCase()
    if (!clean) return ''
    const key = `aiSwarm.verdicts.${clean}`
    const translated = $t(key)
    return translated === key ? clean : translated
  }

  function toolIcon(toolName) {
    const name = String(toolName || '').toLowerCase()
    if (name.includes('jadx') || name.includes('search') || name.includes('grep') || name.includes('find')) {
      return 'search'
    }
    if (name.includes('apk') || name.includes('tls') || name.includes('deobf')) return 'shield-check'
    if (name.includes('device') || name.includes('android') || name.includes('adb')) return 'smartphone'
    if (name.includes('frida') || name.includes('hook')) return 'zap'
    if (
      name.includes('static') ||
      name.includes('so') ||
      name.includes('emul') ||
      name.includes('sign') ||
      name.includes('r2') ||
      name.includes('elf')
    ) {
      return 'cpu'
    }
    if (name.includes('shell') || name.includes('cmd') || name.includes('exec')) return 'terminal'
    if (name.includes('note') || name.includes('case') || name.includes('blackboard')) return 'bookmark'
    if (name.includes('recon') || name.includes('domain')) return 'radar'
    if (name.includes('flow') || name.includes('traffic') || name.includes('capture')) return 'activity'
    if (name.includes('gateway') || name.includes('deploy') || name.includes('docker')) return 'box'
    return 'code'
  }

  function formatToolArgEntries(args) {
    if (!args || typeof args !== 'object') return []
    const entries = Object.entries(args)
    if (entries.length === 0) return []
    return entries.map(([key, val]) => {
      if (typeof val === 'string') {
        const trimmed = val.trim()
        const looksLikePath =
          (/^(?:\/|~\/|[A-Za-z]:\\)/.test(trimmed) || trimmed.split('/').length >= 4) &&
          /[\\/]/.test(trimmed)
        if (looksLikePath) {
          const segs = trimmed.split(/[\\/]/).filter(Boolean)
          const base = segs[segs.length - 1] || trimmed
          const displayBase = base.length > 36 ? `${base.slice(0, 33)}…` : base
          return {
            key,
            display: `"${displayBase}"`,
            full: trimmed,
            isPath: true,
          }
        }
        const compactVal = trimmed.length > 44 ? `${trimmed.slice(0, 41)}…` : trimmed
        return {
          key,
          display: `"${compactVal}"`,
          full: trimmed,
          isPath: false,
        }
      }
      if (typeof val === 'number' || typeof val === 'boolean' || val === null) {
        return {
          key,
          display: String(val),
          full: String(val),
          isPath: false,
        }
      }
      if (Array.isArray(val)) {
        let fullJson = ''
        try {
          fullJson = JSON.stringify(val)
        } catch (_) {
          fullJson = String(val)
        }
        const display =
          fullJson.length <= 36 ? fullJson : `[${val.length} items]`
        return { key, display, full: fullJson, isPath: false }
      }
      let fullJson = ''
      try {
        fullJson = JSON.stringify(val)
      } catch (_) {
        fullJson = String(val)
      }
      const display = fullJson.length > 40 ? `${fullJson.slice(0, 37)}…` : fullJson
      return { key, display, full: fullJson, isPath: false }
    })
  }

  function formatByteSize(text) {
    const bytes = new TextEncoder().encode(String(text || '')).length
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  function formatOutputMeta(text) {
    const str = String(text || '')
    const lines = str ? str.split('\n').length : 0
    return $t('aiSwarm.lanes.outputPreviewMeta', {
      lines,
      size: formatByteSize(str),
    })
  }

  function isLongThinking(text) {
    if (!text) return false
    return text.length > THINKING_COLLAPSE_CHARS || text.split('\n').length > THINKING_COLLAPSE_LINES
  }

  function toggleThinkingExpand(key) {
    expandedThinking = {
      ...expandedThinking,
      [key]: !expandedThinking[key],
    }
  }

  function isOutputOpen(key, step) {
    if (key in expandedOutputs) {
      return Boolean(expandedOutputs[key])
    }
    return Boolean(step?.error)
  }

  function toggleOutputExpand(key, step) {
    const cur = isOutputOpen(key, step)
    expandedOutputs = {
      ...expandedOutputs,
      [key]: !cur,
    }
  }

  function laneLiveStatusInfo(lane, activityMap) {
    const act = activityMap?.[lane.role]
    if (lane.status === 'running' || (act && $aiSwarmRunning)) {
      if (act?.phase === 'retrying') {
        const attempt = Math.max(1, Number(act.retryAttempt) || Number(lane.retry_count) || 1)
        const label = $t('aiSwarm.lanes.retryingStatus', { attempt })
        return {
          text: $t('aiSwarm.live.retrying', { attempt }),
          chipText: label,
          variant: 'warning',
          pulse: true,
          isTool: false,
        }
      }
      const lastStep =
        Array.isArray(lane.steps) && lane.steps.length > 0
          ? lane.steps[lane.steps.length - 1]
          : null
      const activeTool =
        (act?.phase === 'agent_tool_start' ? act.tool : '') ||
        (lastStep?.status === 'running' ? lastStep.tool : '')
      if (activeTool) {
        return {
          text: $t('aiSwarm.live.callingTool', { tool: activeTool }),
          chipText: activeTool,
          variant: 'accent',
          pulse: true,
          isTool: true,
        }
      }
      return {
        text: $t('aiSwarm.status.thinking'),
        chipText: $t('aiSwarm.status.thinking'),
        variant: 'accent',
        pulse: true,
        isTool: false,
      }
    }
    const label = formatStatusText(lane.status)
    return {
      text: label,
      chipText: label,
      variant: statusBadgeVariant(lane.status),
      pulse: false,
      isTool: false,
    }
  }

  function laneStepProgressText(lane) {
    const done = Array.isArray(lane?.steps) ? lane.steps.length : 0
    const limit = session?.max_steps_per_agent ?? maxStepsPerAgent
    if (limit === SWARM_STEPS_UNLIMITED || limit < 0) {
      return $t('aiSwarm.lanes.stepProgressUnlimited', { done })
    }
    return $t('aiSwarm.lanes.stepProgress', { done, max: limit })
  }

  function isLaneStepsOpen(lane) {
    if (lane.role in laneStepsExpanded) {
      return Boolean(laneStepsExpanded[lane.role])
    }
    return (
      lane.status === 'running' ||
      (Array.isArray(lane.steps) && lane.steps.length > 0 && lane.steps.length <= 4)
    )
  }

  function toggleLaneSteps(roleId) {
    const lane = laneByRole.get(roleId)
    const current = lane ? isLaneStepsOpen(lane) : false
    laneStepsExpanded = {
      ...laneStepsExpanded,
      [roleId]: !current,
    }
  }

  function toggleRoleSelection(roleId) {
    if (selectedRoles.includes(roleId)) {
      selectedRoles = selectedRoles.filter((id) => id !== roleId)
    } else {
      const ordered = SWARM_ROLE_IDS.filter(
        (id) => id === roleId || selectedRoles.includes(id),
      )
      selectedRoles = ordered
    }
  }

  function setRoleModel(roleId, profileId) {
    roleModels = {
      ...roleModels,
      [roleId]: String(profileId || '').trim(),
    }
  }

  function toggleInfiniteMode() {
    if ($aiSwarmRunning) return
    infiniteMode = !infiniteMode
    if (infiniteMode) {
      maxStepsPerAgent = SWARM_STEPS_UNLIMITED
    } else if (maxStepsPerAgent === SWARM_STEPS_UNLIMITED) {
      maxStepsPerAgent = 30
    }
  }

  function toggleReporterEnabled() {
    if ($aiSwarmRunning) return
    reporterEnabled = !reporterEnabled
  }

  function toggleBriefingExpanded() {
    briefingExpanded = !briefingExpanded
    briefingUserToggled = true
  }

  function selectBriefingReport(report) {
    if (!report) return
    if (latestReport && report.id === latestReport.id) {
      selectedReportId = ''
    } else {
      selectedReportId = report.id
    }
  }

  function reportTriggerVariant(trigger) {
    if (trigger === 'manual') return 'info'
    if (trigger === 'round_end') return 'purple'
    return 'neutral'
  }

  function formatReportTrigger(trigger) {
    const clean = String(trigger || 'timer').toLowerCase()
    const key = `aiSwarm.reporter.triggers.${clean}`
    const translated = $t(key)
    return translated === key ? clean : translated
  }

  async function handleTriggerReport() {
    if (triggeringReport || !session) return
    triggeringReport = true
    try {
      const report = await triggerAISwarmReport(currentCaseId)
      if (destroyed) return
      if (report) {
        selectedReportId = ''
        briefingExpanded = true
        toast.success(translate('aiSwarm.toast.reportTriggered', { seq: report.seq || 1 }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.reportFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) triggeringReport = false
    }
  }

  async function handleFillRecommendedAction(actionText) {
    const clean = String(actionText || '').trim()
    if (!clean) return
    if ($aiSwarmRunning) {
      steerInput = clean
      await tick()
      if (steerInputEl) {
        steerInputEl.focus()
        steerInputEl.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' })
      }
      toast.info(translate('aiSwarm.toast.steeringPrefilled'))
    } else {
      followUpInput = clean
      await tick()
      if (followUpInputEl) {
        followUpInputEl.focus()
        followUpInputEl.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' })
      }
      toast.info(translate('aiSwarm.toast.steeringPrefilled'))
    }
  }

  function applyGoalPreset() {
    goal = translate('aiSwarm.setup.presetGoal')
    selectedRoles = [...SWARM_ROLE_IDS]
    executionMode = 'staged'
  }

  function openAISettings() {
    requestOpenAISettings()
    navigate('settings')
  }

  async function handleRefresh() {
    if (refreshing) return
    refreshing = true
    try {
      await Promise.all([refreshAIConfig(), refreshRESkills(), loadAISwarmSession(currentCaseId)])
    } finally {
      if (!destroyed) refreshing = false
    }
  }

  function buildRoleModelsPayload() {
    const payload = {}
    for (const roleId of selectedRoles) {
      const pid = String(roleModels[roleId] || '').trim()
      if (pid) payload[roleId] = pid
    }
    return payload
  }

  async function handleLaunchSwarm() {
    if (launching || $aiSwarmRunning) return
    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return
    }
    if (selectedRoles.length === 0) {
      toast.error(translate('aiSwarm.validation.selectRole'))
      return
    }
    const cleanGoal = String(goal || '').trim()
    if (!cleanGoal) {
      toast.error(translate('aiSwarm.validation.goalRequired'))
      return
    }

    launching = true
    confirmClear = false
    recentSteerFeedback = null
    selectedReportId = ''
    lastReportCount = 0
    briefingUserToggled = false
    briefingExpanded = true
    try {
      const res = await startAISwarm({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: cleanGoal,
        follow_up: '',
        execution_mode: executionMode,
        max_concurrency: maxConcurrency,
        max_steps_per_agent: maxStepsPerAgent,
        infinite_mode: infiniteMode,
        max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
        roles: selectedRoles,
        role_models: buildRoleModelsPayload(),
        synthesis_profile_id: synthesisProfileId,
        reporter_enabled: reporterEnabled,
        reporter_interval_sec: reporterIntervalSec,
        reporter_profile_id: reporterProfileId,
        skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
        target_apk: currentCase?.target_apk || '',
        package_name: currentCase?.package_name || '',
        target_so: currentCase?.target_so || '',
        device_serial: '',
        locale: $locale,
        resume: false,
      })
      if (destroyed) return
      const laneCount = Array.isArray(res?.lanes) ? res.lanes.length : selectedRoles.length
      toast.success(translate('aiSwarm.toast.started', { count: laneCount }))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) launching = false
    }
  }

  async function handleContinueSwarm() {
    if (resuming || $aiSwarmRunning) return
    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return
    }

    const effectiveGoal = String(goal || session?.goal || '').trim()
    const cleanFollowUp = String(followUpInput || '').trim()
    const effectiveRoles =
      selectedRoles.length > 0
        ? selectedRoles
        : lanes.length > 0
          ? lanes.map((l) => l.role)
          : [...SWARM_ROLE_IDS]

    resuming = true
    confirmClear = false
    try {
      await startAISwarm({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: effectiveGoal,
        follow_up: cleanFollowUp,
        execution_mode: executionMode,
        max_concurrency: maxConcurrency,
        max_steps_per_agent: maxStepsPerAgent,
        infinite_mode: infiniteMode,
        max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
        roles: effectiveRoles,
        role_models: buildRoleModelsPayload(),
        synthesis_profile_id: synthesisProfileId,
        reporter_enabled: reporterEnabled,
        reporter_interval_sec: reporterIntervalSec,
        reporter_profile_id: reporterProfileId,
        skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
        target_apk: currentCase?.target_apk || session?.target_apk || '',
        package_name: currentCase?.package_name || session?.package_name || '',
        target_so: currentCase?.target_so || session?.target_so || '',
        device_serial: session?.device_serial || '',
        locale: $locale,
        resume: true,
      })
      if (destroyed) return
      followUpInput = ''
      toast.success(translate('aiSwarm.toast.resumed'))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) resuming = false
    }
  }

  async function handleStopAll() {
    if (stopping) return
    stopping = true
    try {
      await cancelAISwarm(currentCaseId)
      if (!destroyed) {
        toast.info(translate('aiSwarm.toast.cancelled'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.cancelFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) stopping = false
    }
  }

  async function handleConfirmClear() {
    if (clearing) return
    clearing = true
    try {
      await clearAISwarmSession(currentCaseId)
      if (destroyed) return
      confirmClear = false
      laneStepsExpanded = {}
      expandedThinking = {}
      expandedOutputs = {}
      followUpInput = ''
      steerInput = ''
      recentSteerFeedback = null
      workingMemoryOpen = false
      selectedReportId = ''
      lastReportCount = 0
      briefingUserToggled = false
      briefingExpanded = true
      savedNoteSessionId = ''
      setupExpanded = true
      toast.success(translate('aiSwarm.toast.cleared'))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.clearFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) clearing = false
    }
  }

  async function handleSendSteering() {
    if (steeringBusy || !$aiSwarmRunning) return
    const cleanText = String(steerInput || '').trim()
    if (!cleanText) {
      toast.info(translate('aiSwarm.steering.emptyHint'))
      return
    }
    steeringBusy = true
    try {
      const ok = await steerAISwarm(currentCaseId, steerRole, cleanText)
      if (destroyed) return
      if (ok === false) {
        toast.error(
          translate('aiSwarm.steering.failedToast', {
            error: translate('aiSwarm.toast.steeringUnavailable'),
          }),
        )
        return
      }
      recentSteerFeedback = {
        id: `local-${Date.now()}`,
        role: steerRole,
        message: cleanText,
        round: currentRound,
        applied: false,
        timestamp: new Date().toISOString(),
      }
      steerInput = ''
      toast.success(translate('aiSwarm.steering.sentToast'))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.steering.failedToast', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) steeringBusy = false
    }
  }

  function handleSteeringKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSendSteering()
    }
  }

  function handleFollowUpKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleContinueSwarm()
    }
  }

  async function handleCopyText(text, isPath = false) {
    const clean = String(text || '').trim()
    if (!clean) return
    const msg = isPath
      ? translate('aiSwarm.toast.copiedPath', { path: clean })
      : translate('aiSwarm.toast.copied')
    await copyToClipboard(clean, msg)
  }

  async function handleSaveSynthesisToNote() {
    if (!synthesis || savingNote) return
    const app = api()
    if (!app?.UpsertRENote) {
      toast.error(translate('aiSwarm.toast.backendUnavailable'))
      return
    }

    savingNote = true
    try {
      const targetNoteCaseId = currentCaseId === 'scratchpad' ? '' : currentCaseId
      const lines = [
        `# RE Swarm Synthesis (${session?.case_name || currentCaseName || 'Case'})`,
        '',
        synthesis.executive_summary || '',
      ]
      if (synthesis.verified_endpoints?.length) {
        lines.push('', '## Verified Endpoints')
        for (const ep of synthesis.verified_endpoints) lines.push(`- \`${ep}\``)
      }
      if (synthesis.recovered_algo) {
        lines.push('', '## Recovered Algorithm', '', synthesis.recovered_algo)
      }
      if (synthesis.deployment_paths?.length) {
        lines.push('', '## Deployment Artifacts')
        for (const p of synthesis.deployment_paths) lines.push(`- \`${p}\``)
      }
      if (synthesis.remaining_gaps?.length) {
        lines.push('', '## Remaining Gaps')
        for (const g of synthesis.remaining_gaps) lines.push(`- ${g}`)
      }
      if (blackboard.length > 0) {
        lines.push('', `## Shared Evidence Blackboard (${blackboard.length})`)
        for (const entry of blackboard.slice(0, 20)) {
          lines.push(`- [${entry.kind}] **${entry.title}**: \`${entry.value}\``)
        }
      }

      await app.UpsertRENote(targetNoteCaseId, {
        id: '',
        title: `RE Swarm Synthesis · ${currentCaseName || session?.id || 'Session'}`,
        category: 'finding',
        module: 'general',
        tags: ['ai-swarm', 'multi-agent', synthesis.deployment_ready ? 'deploy-ready' : 'analysis'],
        content: lines.join('\n'),
        pinned: true,
      })
      await refreshRECases()
      if (!destroyed) {
        savedNoteSessionId = session?.id || 'saved'
        toast.success(translate('aiSwarm.toast.noteSaved'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.noteSaveFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) savingNote = false
    }
  }

  function handleOpenWriteup() {
    if (typeof onOpenWriteup === 'function') {
      onOpenWriteup(session)
      return
    }
    pipelineHubTab.set('harness')
    navigate('pipeline')
  }

  onMount(() => {
    refreshAIConfig()
    refreshRESkills()
    refreshRECases()

    const rt = runtimeApi()
    if (rt?.EventsOn) {
      unsubSwarmEvent = rt.EventsOn('ai:agent-swarm', (ev) => {
        if (!destroyed) {
          applySwarmEvent(ev)
        }
      })
    }
  })

  onDestroy(() => {
    destroyed = true
    stopElapsedTimer()
    if (typeof unsubSwarmEvent === 'function') {
      unsubSwarmEvent()
      unsubSwarmEvent = null
    }
  })
</script>

<div class="swarm-panel" class:compact>
  <!-- Top Bar: Slim Context & Config Strip in compact drawer mode, Full Header in standalone mode -->
  {#if compact}
    <div class="compact-context-strip">
      <div class="context-left">
        <span
          class="case-pill mono truncate"
          title={currentCaseName || $t('aiSwarm.header.noCase')}
        >
          <Icon name="folder" size={11} />
          <span class="truncate">{currentCaseName || $t('aiSwarm.header.noCase')}</span>
        </span>
        <span class="context-summary truncate" title={collapsedSummaryText}>
          {compactSummaryText}
        </span>
        {#if effectiveInfiniteMode}
          <span class="tonal-pill v-accent infinite-strip-badge">
            {$t('aiSwarm.setup.infiniteBadge')}
          </span>
        {/if}
        {#if session?.status && session.status !== 'idle' && !$aiSwarmRunning}
          <span class="tonal-pill v-{statusBadgeVariant(session.status)}">
            <span class="pill-dot"></span>
            <span>{formatStatusText(session.status)}</span>
          </span>
        {/if}
      </div>

      <div class="context-right">
        <button
          type="button"
          class="strip-btn"
          class:active={setupExpanded}
          on:click={() => (setupExpanded = !setupExpanded)}
        >
          <span>{setupExpanded ? $t('aiSwarm.setup.collapse') : $t('aiSwarm.setup.expand')}</span>
          <Icon name={setupExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
        </button>

        <button
          type="button"
          class="strip-icon-btn"
          class:spinning={refreshing}
          disabled={refreshing}
          title={$t('aiSwarm.header.refresh')}
          aria-label={$t('aiSwarm.header.refresh')}
          on:click={handleRefresh}
        >
          <Icon name="refresh" size={12} />
        </button>

        <button
          type="button"
          class="strip-btn"
          title={$t('aiSwarm.header.configureAI')}
          on:click={openAISettings}
        >
          <Icon name="settings" size={12} />
          <span>{$t('aiSwarm.header.aiShort')}</span>
        </button>
      </div>
    </div>
  {:else}
    <header class="swarm-header">
      <div class="header-main">
        <div class="header-title-row">
          <span class="aurora-mark" aria-hidden="true">
            <Icon name="sparkles" size={14} />
          </span>
          <h3 class="header-title">{$t('aiSwarm.header.title')}</h3>
          <span class="case-pill mono">
            {currentCaseName || $t('aiSwarm.header.noCase')}
          </span>
          {#if effectiveInfiniteMode}
            <span class="tonal-pill v-accent infinite-strip-badge">
              {$t('aiSwarm.setup.infiniteBadge')}
            </span>
          {/if}
          {#if session?.status && session.status !== 'idle'}
            <span class="tonal-pill v-{statusBadgeVariant(session.status)}">
              <span class="pill-dot" class:pulse={$aiSwarmRunning}></span>
              <span>{formatStatusText(session.status)}</span>
            </span>
          {/if}
        </div>
        <p class="header-subtitle">{$t('aiSwarm.header.subtitle')}</p>
      </div>

      <div class="header-actions">
        <Button
          variant="ghost"
          size="xs"
          icon="refresh"
          loading={refreshing}
          title={$t('aiSwarm.header.refresh')}
          on:click={handleRefresh}
        >
          {$t('aiSwarm.header.refresh')}
        </Button>
        <Button
          variant="secondary"
          size="xs"
          icon="settings"
          on:click={openAISettings}
        >
          {$t('aiSwarm.header.configureAI')}
        </Button>
      </div>
    </header>
  {/if}

  <!-- Slim 5-Stage Live Milestone Progress Strip + Expandable Working Memory Inspector -->
  {#if session}
    <div class="milestone-rail-wrap" class:compact-rail={compact}>
      <div class="milestone-strip" aria-label={$t('aiSwarm.milestones.ariaLabel')}>
        <div class="milestone-chips">
          {#each milestoneItems as item, mIdx (item.key)}
            <span
              class="milestone-chip s-{item.status}"
              title={`${item.label} · ${$t(`aiSwarm.milestoneStatus.${item.status}`)}`}
            >
              {#if item.status === 'verified'}
                <Icon name="check" size={10} />
              {:else if item.status === 'running'}
                <span class="pill-dot pulse"></span>
              {:else if item.status === 'gap'}
                <Icon name="alert-triangle" size={10} />
              {:else}
                <span class="pill-dot pending-dot"></span>
              {/if}
              <span>{item.label}</span>
            </span>
            {#if mIdx < milestoneItems.length - 1}
              <span class="milestone-arrow" aria-hidden="true">
                <Icon name="chevron-right" size={10} />
              </span>
            {/if}
          {/each}
        </div>

        <div class="milestone-meta">
          <span class="tonal-pill v-neutral mono tabular-nums">
            {$t('aiSwarm.milestones.roundBadge', { round: currentRound })}
          </span>
          {#if showMemoryButton}
            <button
              type="button"
              class="memory-pill-btn"
              class:active={workingMemoryOpen}
              aria-expanded={workingMemoryOpen}
              on:click={() => (workingMemoryOpen = !workingMemoryOpen)}
            >
              <Icon name="layers" size={11} />
              <span>
                {compactionCount > 0
                  ? $t('aiSwarm.milestones.compactionBtn', { count: compactionCount })
                  : $t('aiSwarm.milestones.memoryBtn')}
              </span>
              <Icon name={workingMemoryOpen ? 'chevron-up' : 'chevron-down'} size={10} />
            </button>
          {/if}
        </div>
      </div>

      {#if workingMemoryOpen}
        <div class="memory-inspector">
          <div class="memory-inspector-head">
            <div class="memory-head-left">
              <Icon name="layers" size={12} />
              <span class="memory-title">{$t('aiSwarm.memory.title')}</span>
              {#if workingMemory?.compacted_up_to_step > 0}
                <span class="memory-caption mono tabular-nums">
                  {$t('aiSwarm.memory.compactedUpTo', { step: workingMemory.compacted_up_to_step })}
                </span>
              {/if}
            </div>
            <button
              type="button"
              class="strip-icon-btn"
              title={$t('aiSwarm.memory.close')}
              aria-label={$t('aiSwarm.memory.close')}
              on:click={() => (workingMemoryOpen = false)}
            >
              <Icon name="x" size={12} />
            </button>
          </div>

          {#if !hasWorkingMemoryData}
            <p class="memory-empty">{$t('aiSwarm.memory.empty')}</p>
          {:else}
            <div class="memory-sections">
              {#if workingMemory.summary}
                <div class="memory-block">
                  <span class="memory-sub-label">{$t('aiSwarm.memory.summary')}</span>
                  <p class="memory-summary-text">{workingMemory.summary}</p>
                </div>
              {/if}

              {#if workingMemory.confirmed_facts.length > 0}
                <div class="memory-block">
                  <span class="memory-sub-label">
                    {$t('aiSwarm.memory.confirmedFacts', { count: workingMemory.confirmed_facts.length })}
                  </span>
                  <ul class="memory-list">
                    {#each workingMemory.confirmed_facts as fact, fIdx (`wm-fact-${fIdx}`)}
                      <li>{fact}</li>
                    {/each}
                  </ul>
                </div>
              {/if}

              {#if workingMemory.artifact_paths.length > 0}
                <div class="memory-block">
                  <span class="memory-sub-label">
                    {$t('aiSwarm.memory.artifactPaths', { count: workingMemory.artifact_paths.length })}
                  </span>
                  <div class="memory-paths">
                    {#each workingMemory.artifact_paths as artPath, aIdx (`wm-art-${aIdx}`)}
                      <div class="copy-row">
                        <Icon name="file-code" size={11} />
                        <code class="mono truncate">{artPath}</code>
                        <button
                          type="button"
                          class="row-copy-btn always-soft"
                          title={$t('aiSwarm.synthesis.copyPath')}
                          aria-label={$t('aiSwarm.synthesis.copyPath')}
                          on:click={() => handleCopyText(artPath, true)}
                        >
                          <Icon name="copy" size={11} />
                        </button>
                      </div>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if workingMemory.rejected_hypotheses.length > 0 || workingMemory.open_questions.length > 0}
                <div class="memory-two-col" class:single-col={compact}>
                  {#if workingMemory.rejected_hypotheses.length > 0}
                    <div class="memory-block muted-block">
                      <span class="memory-sub-label">
                        {$t('aiSwarm.memory.rejectedHypotheses', {
                          count: workingMemory.rejected_hypotheses.length,
                        })}
                      </span>
                      <ul class="memory-list muted">
                        {#each workingMemory.rejected_hypotheses as rej, rIdx (`wm-rej-${rIdx}`)}
                          <li>{rej}</li>
                        {/each}
                      </ul>
                    </div>
                  {/if}

                  {#if workingMemory.open_questions.length > 0}
                    <div class="memory-block warn-block">
                      <span class="memory-sub-label">
                        {$t('aiSwarm.memory.openQuestions', {
                          count: workingMemory.open_questions.length,
                        })}
                      </span>
                      <ul class="memory-list">
                        {#each workingMemory.open_questions as q, qIdx (`wm-q-${qIdx}`)}
                          <li>{q}</li>
                        {/each}
                      </ul>
                    </div>
                  {/if}
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {/if}
    </div>
  {/if}

  <!-- Scrollable Content Area -->
  <div class="swarm-body">
    {#if enabledProfiles.length === 0}
      <div class="no-profile-banner">
        <Icon name="alert-triangle" size={14} />
        <span class="banner-text">{$t('aiSwarm.header.noProfileBanner')}</span>
        <Button variant="primary" size="xs" icon="settings" on:click={openAISettings}>
          {$t('aiSwarm.header.configureAI')}
        </Button>
      </div>
    {/if}

    <!-- Section 1: Expert 4-Role Swarm Setup (In compact mode, only shown when expanded via top strip) -->
    {#if !compact || setupExpanded}
      <section class="surface-section setup-section" class:collapsed={!compact && !setupExpanded}>
        {#if !compact}
          <div class="section-bar">
            <div class="section-bar-left">
              <Icon name="sliders" size={13} />
              <span class="section-title">{$t('aiSwarm.setup.title')}</span>
              {#if !setupExpanded}
                <span class="muted-summary mono">{collapsedSummaryText}</span>
              {:else}
                <span class="tonal-pill v-neutral mono">
                  {$t('aiSwarm.setup.rolesSelected', { count: selectedRoles.length })}
                </span>
              {/if}
            </div>
            <div class="section-bar-right">
              {#if !setupExpanded && goal}
                <span class="collapsed-goal truncate" title={goal}>{goal}</span>
              {/if}
              <button
                type="button"
                class="section-toggle-btn"
                on:click={() => (setupExpanded = !setupExpanded)}
              >
                <span>{setupExpanded ? $t('aiSwarm.setup.collapse') : $t('aiSwarm.setup.expand')}</span>
                <Icon name={setupExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
              </button>
            </div>
          </div>
        {/if}

        {#if setupExpanded}
          <div class="setup-body" class:has-top-divider={!compact}>
            <!-- Mission Goal + 1-Click Full Lifecycle Preset -->
            <div class="goal-block">
              <div class="field-head">
                <label class="field-label" for="swarm-goal-input">
                  {$t('aiSwarm.setup.goalLabel')}
                </label>
                <button
                  type="button"
                  class="subtle-action-btn"
                  disabled={$aiSwarmRunning}
                  on:click={applyGoalPreset}
                >
                  <Icon name="zap" size={11} />
                  <span>{$t('aiSwarm.setup.presetBtn')}</span>
                </button>
              </div>
              <textarea
                id="swarm-goal-input"
                class="cap-input goal-textarea"
                rows={compact ? 2 : 3}
                disabled={$aiSwarmRunning}
                placeholder={$t('aiSwarm.setup.goalPlaceholder')}
                bind:value={goal}
              ></textarea>
            </div>

            <!-- 4 Specialist Role Cards Grid with Per-Role Model Picker -->
            <div class="roles-section">
              <div class="field-head">
                <span class="field-label">{$t('aiSwarm.setup.rolesHeader')}</span>
                {#if selectedRoles.length === 0}
                  <span class="warn-hint">{$t('aiSwarm.setup.selectRoleHint')}</span>
                {:else}
                  <span class="tonal-pill v-neutral mono">
                    {$t('aiSwarm.setup.rolesSelected', { count: selectedRoles.length })}
                  </span>
                {/if}
              </div>

              <div class="role-cards-grid" class:compact-grid={compact}>
                {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                  {@const checked = selectedRoles.includes(roleMeta.id)}
                  <div
                    class="role-card tone-{roleMeta.tone}"
                    class:selected={checked}
                  >
                    <div class="role-card-top">
                      <label class="role-toggle-label">
                        <input
                          type="checkbox"
                          class="role-checkbox"
                          checked={checked}
                          disabled={$aiSwarmRunning}
                          on:change={() => toggleRoleSelection(roleMeta.id)}
                        />
                        <span class="phase-num mono">{roleMeta.phaseLabel}</span>
                        <span class="role-icon-wrap tone-{roleMeta.tone}">
                          <Icon name={roleMeta.icon} size={12} />
                        </span>
                        <span class="role-name">{$t(roleMeta.titleKey)}</span>
                      </label>
                    </div>

                    {#if !compact}
                      <p class="role-desc">{$t(roleMeta.descKey)}</p>
                    {/if}

                    <div class="role-model-row">
                      <label class="role-model-label" for={`role-model-${roleMeta.id}`}>
                        {$t('aiSwarm.setup.modelLabel')}
                      </label>
                      <select
                        id={`role-model-${roleMeta.id}`}
                        class="cap-input role-model-select"
                        disabled={!checked || $aiSwarmRunning}
                        value={roleModels[roleMeta.id] || ''}
                        on:change={(e) => setRoleModel(roleMeta.id, e.currentTarget.value)}
                      >
                        <option value="">{$t('aiSwarm.setup.modelAuto')}</option>
                        {#each enabledProfiles as profile (profile.id)}
                          <option value={profile.id}>{profileOptionLabel(profile)}</option>
                        {/each}
                      </select>
                    </div>
                  </div>
                {/each}
              </div>
            </div>

            <!-- Infinite Session Mode & Sidecar Progress Reporter Row -->
            <div class="setup-toggles-stack">
              <div class="infinite-mode-row" class:enabled={infiniteMode}>
                <div class="infinite-mode-copy">
                  <span class="infinite-mode-title">{$t('aiSwarm.setup.infiniteTitle')}</span>
                  <span class="infinite-mode-hint">{$t('aiSwarm.setup.infiniteHint')}</span>
                </div>
                <div class="infinite-mode-control">
                  <span class="infinite-mode-state">
                    {infiniteMode ? $t('aiSwarm.setup.infiniteOn') : $t('aiSwarm.setup.infiniteOff')}
                  </span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={infiniteMode}
                    aria-label={$t('aiSwarm.setup.infiniteTitle')}
                    class="aurora-switch"
                    class:checked={infiniteMode}
                    disabled={$aiSwarmRunning}
                    on:click={toggleInfiniteMode}
                  >
                    <span class="aurora-switch-thumb"></span>
                  </button>
                </div>
              </div>

              <div class="sidecar-config-row" class:enabled={reporterEnabled}>
                <div class="sidecar-config-top">
                  <div class="infinite-mode-copy">
                    <span class="sidecar-config-title">
                      <Icon name="radar" size={12} />
                      <span>{$t('aiSwarm.setup.reporterTitle')}</span>
                    </span>
                    <span class="infinite-mode-hint">{$t('aiSwarm.setup.reporterHint')}</span>
                  </div>
                  <div class="infinite-mode-control">
                    <span class="infinite-mode-state">
                      {reporterEnabled
                        ? $t('aiSwarm.setup.reporterOn')
                        : $t('aiSwarm.setup.reporterOff')}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={reporterEnabled}
                      aria-label={$t('aiSwarm.setup.reporterTitle')}
                      class="aurora-switch"
                      class:checked={reporterEnabled}
                      disabled={$aiSwarmRunning}
                      on:click={toggleReporterEnabled}
                    >
                      <span class="aurora-switch-thumb"></span>
                    </button>
                  </div>
                </div>

                {#if reporterEnabled}
                  <div class="sidecar-config-options">
                    <div class="sidecar-opt-group">
                      <span class="sidecar-opt-label">{$t('aiSwarm.setup.reporterIntervalLabel')}</span>
                      <div class="pill-group">
                        {#each SWARM_REPORTER_INTERVALS as sec (sec)}
                          <button
                            type="button"
                            class="mini-pill reporter-interval-pill mono tabular-nums"
                            class:active={reporterIntervalSec === sec}
                            disabled={$aiSwarmRunning}
                            on:click={() => (reporterIntervalSec = sec)}
                          >
                            {$t('aiSwarm.setup.reporterIntervalValue', { sec })}
                          </button>
                        {/each}
                      </div>
                    </div>

                    <div class="sidecar-opt-group sidecar-model-group">
                      <label class="sidecar-opt-label" for="swarm-reporter-model-select">
                        {$t('aiSwarm.setup.reporterModelLabel')}
                      </label>
                      <select
                        id="swarm-reporter-model-select"
                        class="cap-input sidecar-model-select"
                        disabled={$aiSwarmRunning}
                        bind:value={reporterProfileId}
                      >
                        <option value="">{$t('aiSwarm.setup.reporterModelAuto')}</option>
                        {#each enabledProfiles as profile (profile.id)}
                          <option value={profile.id}>{profileOptionLabel(profile)}</option>
                        {/each}
                      </select>
                    </div>
                  </div>
                {/if}
              </div>
            </div>

            <!-- Compact Control Row: Mode, Concurrency, Steps, Synthesis Model -->
            <div class="controls-bar">
              <div class="control-group mode-group">
                <span class="control-label">{$t('aiSwarm.setup.modeLabel')}</span>
                <div class="segmented">
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'staged'}
                    disabled={$aiSwarmRunning}
                    on:click={() => (executionMode = 'staged')}
                  >
                    <Icon name="git-branch" size={11} />
                    <span>{$t('aiSwarm.setup.modeStaged')}</span>
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'concurrent'}
                    disabled={$aiSwarmRunning}
                    on:click={() => (executionMode = 'concurrent')}
                  >
                    <Icon name="zap" size={11} />
                    <span>{$t('aiSwarm.setup.modeConcurrent')}</span>
                  </button>
                </div>
                <span class="mode-hint">
                  {executionMode === 'staged'
                    ? $t('aiSwarm.setup.modeStagedHint')
                    : $t('aiSwarm.setup.modeConcurrentHint')}
                </span>
              </div>

              <div class="control-group">
                <span class="control-label">{$t('aiSwarm.setup.concurrencyLabel')}</span>
                <div class="pill-group">
                  {#each SWARM_CONCURRENCY_OPTIONS as n (n)}
                    <button
                      type="button"
                      class="mini-pill mono"
                      class:active={maxConcurrency === n}
                      disabled={$aiSwarmRunning}
                      on:click={() => (maxConcurrency = n)}
                    >
                      {n}∥
                    </button>
                  {/each}
                </div>
              </div>

              <div class="control-group">
                <label class="control-label" for="swarm-steps-select">
                  {$t('aiSwarm.setup.stepsLabel')}
                </label>
                <select
                  id="swarm-steps-select"
                  class="cap-input compact-select mono"
                  disabled={$aiSwarmRunning}
                  bind:value={maxStepsPerAgent}
                >
                  {#each SWARM_STEP_OPTIONS as stepOpt (stepOpt)}
                    <option value={stepOpt}>{$t('aiSwarm.setup.stepsFinite', { n: stepOpt })}</option>
                  {/each}
                  <option value={SWARM_STEPS_UNLIMITED}>{$t('aiSwarm.setup.stepsUnlimited')}</option>
                </select>
              </div>

              <div class="control-group">
                <label class="control-label" for="swarm-synth-select">
                  {$t('aiSwarm.setup.synthesisModelLabel')}
                </label>
                <select
                  id="swarm-synth-select"
                  class="cap-input compact-select"
                  disabled={$aiSwarmRunning}
                  bind:value={synthesisProfileId}
                >
                  <option value="">{$t('aiSwarm.setup.modelAuto')}</option>
                  {#each enabledProfiles as profile (profile.id)}
                    <option value={profile.id}>{profileOptionLabel(profile)}</option>
                  {/each}
                </select>
              </div>
            </div>

            <!-- Active RE Skills + Launch CTA -->
            <div class="skills-launch-row">
              <div class="skills-block">
                <div class="skills-head">
                  <span class="control-label">{$t('aiSwarm.setup.skillsLabel')}</span>
                  {#if availableSkills.length > 0}
                    <div class="skills-quick-actions">
                      <button
                        type="button"
                        class="link-btn"
                        disabled={$aiSwarmRunning}
                        on:click={() => setSelectedAgentSkillIds(availableSkills.map((s) => s.id))}
                      >
                        {$t('aiSwarm.setup.skillsSelectAll')}
                      </button>
                      <span class="dot-sep">·</span>
                      <button
                        type="button"
                        class="link-btn"
                        disabled={$aiSwarmRunning}
                        on:click={() => setSelectedAgentSkillIds([])}
                      >
                        {$t('aiSwarm.setup.skillsClear')}
                      </button>
                    </div>
                  {/if}
                </div>

                {#if availableSkills.length > 0}
                  <div class="skill-chips">
                    {#each availableSkills as skill (skill.id)}
                      {@const activeSkill = selectedSkillSet.has(skill.id)}
                      <button
                        type="button"
                        class="skill-chip"
                        class:active={activeSkill}
                        disabled={$aiSwarmRunning}
                        title={skill.description || skill.name}
                        on:click={() => toggleSelectedAgentSkill(skill.id)}
                      >
                        <Icon name={activeSkill ? 'check' : 'puzzle'} size={11} />
                        <span>{skill.name}</span>
                      </button>
                    {/each}
                  </div>
                {:else}
                  <span class="muted-inline">{$t('aiSwarm.setup.skillsEmpty')}</span>
                {/if}
              </div>

              <div class="launch-cta-wrap">
                <Button
                  variant="primary"
                  size="sm"
                  icon="zap"
                  loading={launching}
                  disabled={!canLaunch}
                  on:click={handleLaunchSwarm}
                >
                  {launching ? $t('aiSwarm.setup.launching') : $t('aiSwarm.setup.launchBtn')}
                </Button>
              </div>
            </div>
          </div>
        {/if}
      </section>
    {/if}

    <!-- Live 3D Sidecar Progress Briefing Section -->
    {#if showBriefingSection}
      <section
        class="surface-section briefing-section"
        aria-label={$t('aiSwarm.reporter.ariaLabel')}
      >
        <div class="briefing-head">
          <div class="briefing-head-left">
            {#if activeReport}
              <span class="tonal-pill v-accent briefing-seq-pill mono tabular-nums">
                <Icon name="radar" size={11} />
                <span>{$t('aiSwarm.reporter.badge', { seq: activeReport.seq })}</span>
              </span>

              <div
                class="briefing-progress"
                aria-label={`${activeReport.progress_pct}%`}
                title={`${activeReport.progress_pct}%`}
              >
                <span class="briefing-progress-track">
                  <span
                    class="briefing-progress-fill"
                    class:complete={activeReport.progress_pct >= 100}
                    style={`width: ${activeReport.progress_pct}%`}
                  ></span>
                </span>
                <span class="briefing-progress-pct mono tabular-nums">
                  {activeReport.progress_pct}%
                </span>
              </div>

              {#if activeReport.headline}
                <span class="briefing-headline truncate" title={activeReport.headline}>
                  {activeReport.headline}
                </span>
              {/if}
            {:else}
              <span class="tonal-pill v-accent briefing-seq-pill">
                <span class="pill-dot pulse"></span>
                <span>{$t('aiSwarm.reporter.waitingBadge')}</span>
              </span>
              <span class="briefing-waiting-copy truncate">
                {$t('aiSwarm.reporter.waitingHeadline', { sec: effectiveReporterInterval })}
              </span>
            {/if}
          </div>

          <div class="briefing-head-right">
            {#if activeReport}
              <span class="tonal-pill v-{reportTriggerVariant(activeReport.trigger)}">
                {formatReportTrigger(activeReport.trigger)}
              </span>
              {#if activeReport.timestamp}
                <span class="briefing-time mono tabular-nums">
                  {formatTime(activeReport.timestamp)}
                </span>
              {/if}
            {/if}

            {#if session}
              <button
                type="button"
                class="briefing-trigger-btn"
                disabled={triggeringReport}
                on:click={handleTriggerReport}
              >
                {#if triggeringReport}
                  <span class="mini-spinner" aria-hidden="true"></span>
                {:else}
                  <Icon name="refresh" size={11} />
                {/if}
                <span>
                  {triggeringReport
                    ? $t('aiSwarm.reporter.triggering')
                    : $t('aiSwarm.reporter.triggerNow')}
                </span>
              </button>
            {/if}

            {#if activeReport}
              <button
                type="button"
                class="strip-icon-btn"
                aria-expanded={briefingExpanded}
                title={briefingExpanded
                  ? $t('aiSwarm.reporter.collapse')
                  : $t('aiSwarm.reporter.expand')}
                aria-label={briefingExpanded
                  ? $t('aiSwarm.reporter.collapse')
                  : $t('aiSwarm.reporter.expand')}
                on:click={toggleBriefingExpanded}
              >
                <Icon name={briefingExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
              </button>
            {/if}
          </div>
        </div>

        {#if activeReport && briefingExpanded}
          <div class="briefing-body">
            <!-- History Scrubber -->
            {#if progressReports.length > 1}
              <div class="briefing-scrubber" aria-label={$t('aiSwarm.reporter.historyLabel')}>
                <span class="scrubber-label">
                  <Icon name="clock" size={11} />
                  <span>{$t('aiSwarm.reporter.historyLabel')}</span>
                </span>
                <div class="scrubber-pills">
                  {#each progressReports as rep, rIdx (rep.id)}
                    {@const isLatest = rIdx === progressReports.length - 1}
                    {@const isActive = activeReport.id === rep.id}
                    <button
                      type="button"
                      class="scrubber-pill mono tabular-nums"
                      class:active={isActive}
                      on:click={() => selectBriefingReport(rep)}
                    >
                      <span>#{rep.seq}</span>
                      {#if isLatest}
                        <span class="scrubber-latest-tag">({$t('aiSwarm.reporter.latestTag')})</span>
                      {/if}
                    </button>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Overall Summary -->
            {#if activeReport.overall_summary}
              <div class="briefing-block">
                <span class="briefing-sub-label">{$t('aiSwarm.reporter.overallSummary')}</span>
                <p class="briefing-summary">{activeReport.overall_summary}</p>
              </div>
            {/if}

            <!-- New Breakthroughs -->
            {#if activeReport.new_breakthroughs.length > 0}
              <div class="briefing-block">
                <span class="briefing-sub-label">
                  <Icon name="sparkles" size={11} />
                  <span>
                    {$t('aiSwarm.reporter.breakthroughs', {
                      count: activeReport.new_breakthroughs.length,
                    })}
                  </span>
                </span>
                <ul class="breakthrough-list">
                  {#each activeReport.new_breakthroughs as bt, bIdx (`bt-${activeReport.id}-${bIdx}`)}
                    <li class="breakthrough-item">
                      <span class="breakthrough-dot" aria-hidden="true"></span>
                      <span>{bt}</span>
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}

            <!-- 4 Specialist One-Line Digests (2x2 Tonal Mini-Grid) -->
            {#if activeReportHasDigests}
              <div class="briefing-block">
                <span class="briefing-sub-label">{$t('aiSwarm.reporter.laneDigests')}</span>
                <div class="lane-digest-grid">
                  {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                    {@const digestText = activeReport.lane_digests?.[roleMeta.id] || ''}
                    <div class="lane-digest-tile" class:empty={!digestText}>
                      <div class="lane-digest-head">
                        <span class="role-icon-inline tone-{roleMeta.tone}">
                          <Icon name={roleMeta.icon} size={11} />
                        </span>
                        <span class="lane-digest-role">{$t(roleMeta.shortKey)}</span>
                      </div>
                      <p
                        class="lane-digest-text"
                        title={digestText || $t('aiSwarm.reporter.laneNoDigest')}
                      >
                        {digestText || $t('aiSwarm.reporter.laneNoDigest')}
                      </p>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Blockers & Recommended Action Callout -->
            {#if activeReportHasGuidance}
              <div class="briefing-callout">
                <div class="briefing-callout-head">
                  <span class="briefing-callout-title">
                    <Icon name="alert-triangle" size={12} />
                    <span>{$t('aiSwarm.reporter.blockersTitle')}</span>
                  </span>

                  {#if activeReport.recommended_action}
                    <button
                      type="button"
                      class="briefing-steer-btn"
                      on:click={() => handleFillRecommendedAction(activeReport.recommended_action)}
                    >
                      <Icon name="send" size={11} />
                      <span>
                        {$aiSwarmRunning
                          ? $t('aiSwarm.reporter.fillSteeringBtn')
                          : $t('aiSwarm.reporter.fillFollowUpBtn')}
                      </span>
                    </button>
                  {/if}
                </div>

                {#if activeReport.blockers.length > 0}
                  <ul class="blocker-list">
                    {#each activeReport.blockers as blocker, blIdx (`bl-${activeReport.id}-${blIdx}`)}
                      <li>{blocker}</li>
                    {/each}
                  </ul>
                {/if}

                {#if activeReport.recommended_action}
                  <div class="recommended-action-row">
                    <span class="recommended-action-label">
                      {$t('aiSwarm.reporter.recommendedActionLabel')}
                    </span>
                    <span class="recommended-action-text">{activeReport.recommended_action}</span>
                  </div>
                {/if}
              </div>
            {/if}

            <!-- Tiny Footer Meta -->
            <div class="briefing-footer mono tabular-nums">
              <span class="briefing-meta-model truncate">
                {activeReport.fallback
                  ? $t('aiSwarm.reporter.modelDeterministic')
                  : activeReport.model || $t('aiSwarm.reporter.modelDeterministic')}
              </span>
              <div class="briefing-meta-right">
                <span>{$t('aiSwarm.reporter.metaRound', { round: activeReport.round || 1 })}</span>
                {#if activeReport.elapsed_ms > 0}
                  <span class="metric-sep">·</span>
                  <span>{formatDuration(activeReport.elapsed_ms)}</span>
                {/if}
                {#if activeReport.prompt_tokens + activeReport.completion_tokens > 0}
                  <span class="metric-sep">·</span>
                  <span>
                    {formatCount(activeReport.prompt_tokens + activeReport.completion_tokens)} tok
                  </span>
                {/if}
              </div>
            </div>
          </div>
        {/if}
      </section>
    {/if}

    <!-- Section 2: Compact Scannable Shared Evidence Blackboard -->
    {#if session || blackboard.length > 0}
      <section class="surface-section blackboard-section">
        <div class="section-bar">
          <div class="section-bar-left">
            <Icon name="database" size={13} />
            <span class="section-title">{$t('aiSwarm.blackboard.title')}</span>
            <span class="count-pill mono tabular-nums">{blackboard.length}</span>
          </div>
          <button
            type="button"
            class="section-toggle-btn"
            on:click={() => (blackboardExpanded = !blackboardExpanded)}
          >
            <span>
              {blackboardExpanded ? $t('aiSwarm.blackboard.collapse') : $t('aiSwarm.blackboard.expand')}
            </span>
            <Icon name={blackboardExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
          </button>
        </div>

        {#if blackboardExpanded}
          {#if blackboard.length === 0}
            <p class="blackboard-empty">{$t('aiSwarm.blackboard.empty')}</p>
          {:else}
            <div class="blackboard-feed" use:autoScrollLatest={blackboard.length}>
              {#each blackboard as entry (entry.id)}
                <div class="bb-row">
                  <div class="bb-row-top">
                    <span class="tonal-pill v-{blackboardKindVariant(entry.kind)}">
                      {formatKindLabel(entry.kind)}
                    </span>
                    <span class="bb-role-tag">{roleShortLabel(entry.role)}</span>
                    <span class="bb-title">{entry.title}</span>
                    <div class="bb-row-right">
                      {#if entry.timestamp}
                        <span class="bb-time mono tabular-nums">{formatTime(entry.timestamp)}</span>
                      {/if}
                      <button
                        type="button"
                        class="row-copy-btn"
                        title={$t('aiSwarm.blackboard.copyValue')}
                        aria-label={$t('aiSwarm.blackboard.copyValue')}
                        on:click={() => handleCopyText(entry.value, false)}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    </div>
                  </div>

                  <code class="bb-code mono">{entry.value}</code>

                  {#if entry.evidence}
                    <p class="bb-detail">{entry.evidence}</p>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        {/if}
      </section>
    {/if}

    <!-- Section 3: Concurrent Agent Lanes & Structured Step Timeline -->
    <section class="lanes-section">
      <div class="lanes-header-bar">
        <div class="section-bar-left">
          <Icon name="layers" size={13} />
          <span class="section-title">{$t('aiSwarm.lanes.sectionTitle')}</span>
        </div>
      </div>

      {#if lanes.length > 0}
        <div class="lane-tabs" role="tablist" aria-label={$t('aiSwarm.lanes.sectionTitle')}>
          <button
            type="button"
            role="tab"
            aria-selected={activeFilter === 'all'}
            class="lane-tab"
            class:active={activeFilter === 'all'}
            on:click={() => aiSwarmActiveRoleFilter.set('all')}
          >
            <span>{$t('aiSwarm.lanes.filterAllShort')}</span>
            <span class="tab-count mono tabular-nums">{lanes.length}</span>
          </button>

          {#each SWARM_ROLES as roleMeta (roleMeta.id)}
            {@const lane = laneByRole.get(roleMeta.id)}
            {#if lane}
              {@const laneRunning = lane.status === 'running'}
              <button
                type="button"
                role="tab"
                aria-selected={activeFilter === roleMeta.id}
                class="lane-tab"
                class:active={activeFilter === roleMeta.id}
                on:click={() => aiSwarmActiveRoleFilter.set(roleMeta.id)}
              >
                <span
                  class="status-dot v-{statusBadgeVariant(lane.status)}"
                  class:pulse={laneRunning}
                ></span>
                <span>{$t(roleMeta.shortKey)}</span>
                <span class="tab-count mono tabular-nums">{lane.steps.length}</span>
              </button>
            {/if}
          {/each}
        </div>
      {/if}

      {#if lanes.length === 0}
        <div class="surface-section empty-wrap">
          <EmptyState
            icon="sparkles"
            title={$t('aiSwarm.lanes.emptyTitle')}
            description={$t('aiSwarm.lanes.emptyDesc')}
          />
        </div>
      {:else}
        <div
          class="lanes-grid"
          class:single-col={compact || activeFilter !== 'all' || visibleLanes.length === 1}
        >
          {#each visibleLanes as lane (lane.role)}
            {@const meta = getSwarmRoleMeta(lane.role)}
            {@const liveStatus = laneLiveStatusInfo(lane, $aiSwarmLaneActivity)}
            {@const stepsOpen = isLaneStepsOpen(lane)}
            {@const laneStepSig = `${lane.role}:${lane.steps.length}:${liveStatus.text}:${lane.steps[lane.steps.length - 1]?.output?.length || 0}`}
            <article class="surface-section lane-card">
              <!-- Lane Header -->
              <div class="lane-head">
                <div class="lane-identity">
                  <span class="role-badge tone-{meta.tone}">
                    <span class="mono">{String(lane.phase || meta.phase).padStart(2, '0')}</span>
                    <Icon name={meta.icon} size={12} />
                    <span>{roleTitle(lane)}</span>
                  </span>
                  {#if lane.model}
                    <span class="model-tag mono" title={lane.model}>{lane.model}</span>
                  {/if}
                  {#if lane.current_round > 1}
                    <span class="tonal-pill v-neutral mono tabular-nums lane-micro-pill">
                      {$t('aiSwarm.lanes.roundMicro', { round: lane.current_round })}
                    </span>
                  {/if}
                  {#if lane.compaction_count > 0}
                    <span class="tonal-pill v-purple mono tabular-nums lane-micro-pill">
                      <Icon name="layers" size={10} />
                      <span>{$t('aiSwarm.lanes.compactedMicro', { count: lane.compaction_count })}</span>
                    </span>
                  {/if}
                  {#if lane.retry_count > 0}
                    <span class="tonal-pill v-warning mono tabular-nums lane-micro-pill">
                      <Icon name="repeat" size={10} />
                      <span>{$t('aiSwarm.lanes.retriedMicro', { count: lane.retry_count })}</span>
                    </span>
                  {/if}
                </div>

                <span
                  class="lane-status-chip v-{liveStatus.variant}"
                  class:mono={liveStatus.isTool}
                  title={liveStatus.text}
                >
                  {#if liveStatus.pulse}
                    <span class="mini-spinner" aria-hidden="true"></span>
                  {:else}
                    <span class="pill-dot"></span>
                  {/if}
                  <span class="truncate">{liveStatus.chipText}</span>
                </span>
              </div>

              <!-- Compact Inline Metrics Row -->
              <div class="lane-metrics-inline tabular-nums">
                <span>{laneStepProgressText(lane)}</span>
                <span class="metric-sep">·</span>
                <span>
                  {$t('aiSwarm.lanes.tokensShort', { total: formatCount(lane.total_tokens) })}
                  {#if lane.total_tokens > 0}
                    <span class="tok-breakdown mono">
                      (↑{formatCount(lane.prompt_tokens)} ↓{formatCount(lane.completion_tokens)})
                    </span>
                  {/if}
                </span>
                <span class="metric-sep">·</span>
                <span class="mono">
                  {lane.elapsed_ms > 0
                    ? formatDuration(lane.elapsed_ms)
                    : lane.status === 'running'
                      ? displayElapsedText
                      : '—'}
                </span>
              </div>

              {#if lane.error}
                <div class="lane-error-row">
                  <Icon name="alert-circle" size={13} />
                  <span>{lane.error}</span>
                </div>
              {/if}

              <!-- Structured Step Timeline Accordion -->
              <div class="lane-steps-section">
                <button
                  type="button"
                  class="steps-accordion-btn"
                  on:click={() => toggleLaneSteps(lane.role)}
                >
                  <Icon name={stepsOpen ? 'chevron-down' : 'chevron-right'} size={13} />
                  <span>{$t('aiSwarm.lanes.thinkingSteps', { count: lane.steps.length })}</span>
                </button>

                {#if stepsOpen}
                  <div class="steps-timeline-scroll" use:autoScrollLatest={laneStepSig}>
                    {#if lane.steps.length === 0}
                      <div class="step-placeholder">
                        <span class="status-dot v-accent" class:pulse={lane.status === 'running'}></span>
                        <span>{$t('aiSwarm.lanes.noStepsYet')}</span>
                      </div>
                    {:else}
                      <div class="timeline-rail">
                        {#each lane.steps as step, idx (`${lane.role}-${step.index}-${idx}`)}
                          {@const stepKey = `${lane.role}:${step.index}:${idx}`}
                          {@const longThinking = isLongThinking(step.thinking)}
                          {@const thinkingOpen = Boolean(expandedThinking[stepKey])}
                          {@const argEntries = formatToolArgEntries(step.tool_args)}
                          {@const obsOpen = isOutputOpen(stepKey, step)}
                          {@const isStepActive = step.status === 'running' || step.status === 'thinking'}
                          <div class="timeline-item" class:active={isStepActive}>
                            <span
                              class="timeline-node"
                              class:active={isStepActive}
                              class:error={Boolean(step.error)}
                              aria-hidden="true"
                            ></span>

                            <div class="step-head">
                              <span class="step-num mono">#{step.index}</span>
                              {#if step.cached}
                                <span class="tonal-pill v-neutral">{$t('aiSwarm.lanes.cachedBadge')}</span>
                              {/if}
                              <span class="step-meta mono tabular-nums">
                                {#if step.duration_ms > 0}{formatDuration(step.duration_ms)}{/if}
                                {#if step.prompt_tokens + step.completion_tokens > 0}
                                  {#if step.duration_ms > 0} · {/if}{formatCount(
                                    step.prompt_tokens + step.completion_tokens,
                                  )} tok
                                {/if}
                              </span>
                            </div>

                            {#if step.thinking}
                              <div class="thinking-block">
                                <p
                                  class="thinking-prose"
                                  class:clamped={longThinking && !thinkingOpen}
                                >
                                  {step.thinking}
                                </p>
                                {#if longThinking}
                                  <button
                                    type="button"
                                    class="inline-expand-btn"
                                    on:click={() => toggleThinkingExpand(stepKey)}
                                  >
                                    <span>
                                      {thinkingOpen
                                        ? $t('aiSwarm.lanes.showLessThinking')
                                        : $t('aiSwarm.lanes.showMoreThinking')}
                                    </span>
                                    <Icon name={thinkingOpen ? 'chevron-up' : 'chevron-down'} size={11} />
                                  </button>
                                {/if}
                              </div>
                            {/if}

                            {#if step.plan}
                              <p class="step-plan">
                                <span class="plan-label">{$t('aiSwarm.lanes.planLabel')}</span>
                                <span class="plan-text">{step.plan}</span>
                              </p>
                            {/if}

                            {#if step.tool}
                              <div class="tool-call-bar">
                                <span class="tool-name-group">
                                  <Icon name={toolIcon(step.tool)} size={12} />
                                  <code class="tool-name mono">{step.tool}</code>
                                </span>
                                {#if argEntries.length > 0}
                                  <div class="arg-chips">
                                    {#each argEntries as arg (`${stepKey}-arg-${arg.key}`)}
                                      <span class="arg-chip mono" title={`${arg.key}=${arg.full}`}>
                                        <span class="arg-key">{arg.key}</span><span class="arg-eq">=</span><span class="arg-val">{arg.display}</span>
                                      </span>
                                    {/each}
                                  </div>
                                {/if}
                              </div>
                            {/if}

                            {#if step.output || step.error}
                              <div class="step-obs" class:is-error={Boolean(step.error)}>
                                <div class="obs-head-row">
                                  <button
                                    type="button"
                                    class="obs-toggle-btn"
                                    on:click={() => toggleOutputExpand(stepKey, step)}
                                  >
                                    <span class="obs-status-icon" class:err={Boolean(step.error)}>
                                      <Icon name={step.error ? 'alert-circle' : 'check'} size={11} />
                                    </span>
                                    <span class="obs-label">
                                      {step.error
                                        ? $t('aiSwarm.lanes.outputFailed')
                                        : $t('aiSwarm.lanes.outputSuccess')}
                                    </span>
                                    {#if step.output}
                                      <span class="obs-meta mono tabular-nums">
                                        {formatOutputMeta(step.output)}
                                      </span>
                                    {/if}
                                    <Icon name={obsOpen ? 'chevron-up' : 'chevron-down'} size={11} />
                                  </button>
                                  {#if step.output || step.error}
                                    <button
                                      type="button"
                                      class="row-copy-btn always-soft"
                                      title={$t('aiSwarm.blackboard.copyValue')}
                                      aria-label={$t('aiSwarm.blackboard.copyValue')}
                                      on:click={() => handleCopyText(step.error || step.output, false)}
                                    >
                                      <Icon name="copy" size={11} />
                                    </button>
                                  {/if}
                                </div>

                                {#if obsOpen}
                                  {#if step.error}
                                    <pre class="obs-pre error-pre mono">{step.error}</pre>
                                  {/if}
                                  {#if step.output}
                                    <pre class="obs-pre mono">{step.output}</pre>
                                  {/if}
                                {/if}
                              </div>
                            {/if}
                          </div>
                        {/each}

                        {#if lane.status === 'running'}
                          <div class="timeline-live-row">
                            <span class="mini-spinner" aria-hidden="true"></span>
                            <span>{liveStatus.text}</span>
                          </div>
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/if}
              </div>

              <!-- Key Findings -->
              {#if lane.key_findings.length > 0}
                <div class="lane-sub-section">
                  <div class="sub-label">
                    <Icon name="target" size={12} />
                    <span>{$t('aiSwarm.lanes.keyFindings', { count: lane.key_findings.length })}</span>
                  </div>
                  <ul class="findings-list">
                    {#each lane.key_findings as finding, fIdx (`${lane.role}-f-${fIdx}`)}
                      <li>{finding}</li>
                    {/each}
                  </ul>
                </div>
              {/if}

              <!-- Conclusion -->
              {#if lane.conclusion}
                <div class="lane-sub-section">
                  <div class="conclusion-head">
                    <span class="sub-label">
                      <Icon name="check-circle" size={12} />
                      <span>{$t('aiSwarm.lanes.conclusion')}</span>
                    </span>
                    <div class="conclusion-badges">
                      {#if lane.verdict}
                        <span class="tonal-pill v-{verdictBadgeVariant(lane.verdict)}">
                          {formatVerdictText(lane.verdict)}
                        </span>
                      {/if}
                      {#if lane.confidence > 0}
                        <span class="tonal-pill v-neutral mono tabular-nums">
                          {$t('aiSwarm.lanes.confidence', {
                            pct: Math.round(lane.confidence > 1 ? lane.confidence : lane.confidence * 100),
                          })}
                        </span>
                      {/if}
                    </div>
                  </div>
                  <p class="conclusion-text">{lane.conclusion}</p>
                </div>
              {/if}
            </article>
          {/each}
        </div>
      {/if}
    </section>

    <!-- Section 4: 4-Phase Lead Synthesis & Deployment Ready Card -->
    {#if showSynthesisSection}
      <section class="surface-section synthesis-section">
        <div class="section-bar">
          <div class="section-bar-left">
            <span class="synth-icon" aria-hidden="true">
              <Icon name="shield-check" size={13} />
            </span>
            <span class="section-title">{$t('aiSwarm.synthesis.title')}</span>
            {#if synthesis?.overall_verdict}
              <span class="tonal-pill v-{verdictBadgeVariant(synthesis.overall_verdict)}">
                {formatVerdictText(synthesis.overall_verdict)}
              </span>
            {/if}
            {#if synthesis}
              <span class="tonal-pill v-{synthesis.deployment_ready ? 'success' : 'neutral'}">
                <span class="pill-dot"></span>
                <span>
                  {synthesis.deployment_ready
                    ? $t('aiSwarm.synthesis.deploymentReady')
                    : $t('aiSwarm.synthesis.deploymentPending')}
                </span>
              </span>
            {/if}
          </div>

          {#if synthesis?.synthesis_model}
            <span class="synth-model-tag mono">
              {$t('aiSwarm.synthesis.modelTag', { model: synthesis.synthesis_model })}
            </span>
          {/if}
        </div>

        {#if !synthesis}
          <div class="synthesizing-banner">
            <span class="mini-spinner" aria-hidden="true"></span>
            <span>{$t('aiSwarm.synthesis.synthesizingBanner')}</span>
          </div>
        {:else}
          <div class="synthesis-body">
            {#if synthesis.executive_summary}
              <div class="synth-block">
                <div class="sub-label">{$t('aiSwarm.synthesis.executiveSummary')}</div>
                <p class="exec-summary">{synthesis.executive_summary}</p>
              </div>
            {/if}

            <!-- 4-Phase Status Chips -->
            <div class="synth-block">
              <div class="sub-label">{$t('aiSwarm.synthesis.phaseStatusTitle')}</div>
              <div class="phase-status-grid" class:compact-phases={compact}>
                {#each synthesisPhaseItems as item (item.roleMeta.id)}
                  <div class="phase-status-chip">
                    <div class="phase-chip-top">
                      <span class="phase-num mono">{item.roleMeta.phaseLabel}</span>
                      <span class="role-icon-inline tone-{item.roleMeta.tone}">
                        <Icon name={item.roleMeta.icon} size={12} />
                      </span>
                      <span class="phase-chip-name">{item.label}</span>
                    </div>
                    <span class="phase-chip-val">{item.progressText}</span>
                  </div>
                {/each}
              </div>
            </div>

            <!-- Verified Endpoints -->
            {#if synthesis.verified_endpoints.length > 0}
              <div class="synth-block">
                <div class="sub-label">
                  <Icon name="link" size={12} />
                  <span>
                    {$t('aiSwarm.synthesis.verifiedEndpoints', {
                      count: synthesis.verified_endpoints.length,
                    })}
                  </span>
                </div>
                <div class="copy-list">
                  {#each synthesis.verified_endpoints as ep, idx (`ep-${idx}`)}
                    <div class="copy-row">
                      <code class="mono truncate">{ep}</code>
                      <button
                        type="button"
                        class="row-copy-btn always-soft"
                        title={$t('aiSwarm.blackboard.copyValue')}
                        aria-label={$t('aiSwarm.blackboard.copyValue')}
                        on:click={() => handleCopyText(ep, false)}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Recovered Algorithm -->
            {#if synthesis.recovered_algo}
              <div class="synth-block">
                <div class="field-head">
                  <span class="sub-label">
                    <Icon name="code" size={12} />
                    <span>{$t('aiSwarm.synthesis.recoveredAlgo')}</span>
                  </span>
                  <button
                    type="button"
                    class="subtle-action-btn"
                    on:click={() => handleCopyText(synthesis.recovered_algo, false)}
                  >
                    <Icon name="copy" size={11} />
                    <span>{$t('aiSwarm.synthesis.copyAlgo')}</span>
                  </button>
                </div>
                <pre class="algo-pre mono">{synthesis.recovered_algo}</pre>
              </div>
            {/if}

            <!-- Deployment Artifacts & Copyable File Paths -->
            {#if synthesis.deployment_paths.length > 0}
              <div class="synth-block">
                <div class="sub-label">
                  <Icon name="box" size={12} />
                  <span>{$t('aiSwarm.synthesis.deploymentPaths')}</span>
                </div>
                <div class="copy-list">
                  {#each synthesis.deployment_paths as pathItem, idx (`path-${idx}`)}
                    <div class="copy-row deploy-row">
                      <Icon name="file-code" size={12} />
                      <code class="mono truncate">{pathItem}</code>
                      <button
                        type="button"
                        class="row-copy-btn always-soft"
                        title={$t('aiSwarm.synthesis.copyPath')}
                        aria-label={$t('aiSwarm.synthesis.copyPath')}
                        on:click={() => handleCopyText(pathItem, true)}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Remaining Gaps & Recommended Next -->
            {#if synthesis.remaining_gaps.length > 0 || synthesis.recommended_next.length > 0}
              <div class="gaps-next-grid" class:single-col={compact}>
                {#if synthesis.remaining_gaps.length > 0}
                  <div class="synth-subcard warn-card">
                    <div class="sub-label">
                      <Icon name="alert-triangle" size={12} />
                      <span>{$t('aiSwarm.synthesis.remainingGaps')}</span>
                    </div>
                    <ul class="findings-list">
                      {#each synthesis.remaining_gaps as gap, idx (`gap-${idx}`)}
                        <li>{gap}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}
                {#if synthesis.recommended_next.length > 0}
                  <div class="synth-subcard">
                    <div class="sub-label">
                      <Icon name="arrow-right" size={12} />
                      <span>{$t('aiSwarm.synthesis.recommendedNext')}</span>
                    </div>
                    <ul class="findings-list">
                      {#each synthesis.recommended_next as rec, idx (`rec-${idx}`)}
                        <li>{rec}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}
              </div>
            {/if}

            <!-- Synthesis Actions Footer -->
            <div class="synthesis-actions">
              <Button
                variant="secondary"
                size="xs"
                icon={savedNoteSessionId && savedNoteSessionId === (session?.id || 'saved') ? 'check' : 'pin'}
                loading={savingNote}
                on:click={handleSaveSynthesisToNote}
              >
                {#if savingNote}
                  {$t('aiSwarm.synthesis.savingNote')}
                {:else if savedNoteSessionId && savedNoteSessionId === (session?.id || 'saved')}
                  {$t('aiSwarm.synthesis.noteSaved')}
                {:else}
                  {$t('aiSwarm.synthesis.saveToNote')}
                {/if}
              </Button>

              <Button
                variant="primary"
                size="xs"
                icon="file-text"
                on:click={handleOpenWriteup}
              >
                {$t('aiSwarm.synthesis.openWriteup')}
              </Button>
            </div>
          </div>
        {/if}
      </section>
    {/if}

    {#if session?.last_error && !$aiSwarmRunning}
      <div class="session-error-banner">
        <Icon name="alert-circle" size={14} />
        <span>{session.last_error}</span>
      </div>
    {/if}
  </div>

  <!-- Sleek Docked Footer Bar (Live Status + Mid-Flight Steering while running, Follow-up & Continue when idle) -->
  {#if $aiSwarmRunning}
    <footer class="bottom-dock live-dock" class:edge-dock={compact}>
      <div class="dock-status-row">
        <div class="dock-left">
          <span class="status-dot v-accent pulse"></span>
          <span class="dock-active-count tabular-nums">
            {$t('aiSwarm.dock.activeLanesCompact', {
              active: Math.max(activeLaneCount, 1),
              total: lanes.length || selectedRoles.length,
            })}
          </span>
          <span class="metric-sep">·</span>
          <span class="dock-message truncate" title={liveDockMessage}>
            {liveDockMessage}
          </span>
        </div>

        <div class="dock-right">
          <span class="dock-telemetry mono tabular-nums">
            {displayElapsedText} · {$t('aiSwarm.dock.tokShort', { count: formatCount(totalTokens) })}
          </span>

          <button
            type="button"
            class="soft-danger-btn"
            disabled={stopping}
            on:click={handleStopAll}
          >
            {#if stopping}
              <span class="mini-spinner" aria-hidden="true"></span>
            {:else}
              <Icon name="square" size={11} />
            {/if}
            <span>{stopping ? $t('aiSwarm.dock.stopping') : $t('aiSwarm.dock.stopAllShort')}</span>
          </button>
        </div>
      </div>

      <!-- Live Mid-Flight Steering Input (injects guidance WITHOUT stopping running swarm) -->
      <div class="dock-steering-row">
        <select
          class="cap-input steering-role-select"
          aria-label={$t('aiSwarm.steering.targetAria')}
          disabled={steeringBusy}
          bind:value={steerRole}
        >
          <option value="">{$t('aiSwarm.steering.targetAll')}</option>
          {#each SWARM_ROLES as roleMeta (roleMeta.id)}
            <option value={roleMeta.id}>{$t(roleMeta.shortKey)}</option>
          {/each}
        </select>

        <input
          type="text"
          class="cap-input steering-input"
          placeholder={$t('aiSwarm.steering.placeholder')}
          disabled={steeringBusy}
          bind:this={steerInputEl}
          bind:value={steerInput}
          on:keydown={handleSteeringKeydown}
        />

        <button
          type="button"
          class="steer-send-btn"
          disabled={steeringBusy || !steerInput.trim()}
          on:click={handleSendSteering}
        >
          {#if steeringBusy}
            <span class="mini-spinner" aria-hidden="true"></span>
          {:else}
            <Icon name="send" size={11} />
          {/if}
          <span>{steeringBusy ? $t('aiSwarm.steering.sending') : $t('aiSwarm.steering.sendBtn')}</span>
        </button>
      </div>

      {#if latestSteering}
        <div class="dock-steering-feedback">
          <span class="tonal-pill v-success steering-ack-pill">
            <Icon name="check" size={10} />
            <span>
              {latestSteering.applied
                ? $t('aiSwarm.steering.appliedPill', { round: latestSteering.round || currentRound })
                : $t('aiSwarm.steering.queuedPill')}
            </span>
          </span>
          {#if latestSteering.role}
            <span class="bb-role-tag">{roleShortLabel(latestSteering.role)}</span>
          {/if}
          <span class="steering-ack-text truncate" title={latestSteering.message}>
            {latestSteering.message}
          </span>
        </div>
      {/if}
    </footer>
  {:else if showStickyFollowUp}
    <footer class="bottom-dock followup-dock" class:edge-dock={compact}>
      <input
        type="text"
        class="cap-input followup-input"
        placeholder={$t('aiSwarm.dock.followUpPlaceholder')}
        disabled={resuming}
        bind:this={followUpInputEl}
        bind:value={followUpInput}
        on:keydown={handleFollowUpKeydown}
      />

      <div class="followup-actions">
        <Button
          variant="primary"
          size="sm"
          icon="play"
          loading={resuming}
          disabled={enabledProfiles.length === 0}
          on:click={handleContinueSwarm}
        >
          {resuming
            ? $t('aiSwarm.dock.continuing')
            : compact
              ? $t('aiSwarm.dock.continueShort')
              : $t('aiSwarm.dock.continueBtn')}
        </Button>

        {#if confirmClear}
          <Button
            variant="danger"
            size="sm"
            icon="trash"
            loading={clearing}
            on:click={handleConfirmClear}
          >
            {$t('aiSwarm.dock.confirmClearBtn')}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            disabled={clearing}
            on:click={() => (confirmClear = false)}
          >
            {$t('aiSwarm.dock.cancelClearBtn')}
          </Button>
        {:else}
          <Button
            variant="ghost"
            size="sm"
            icon="trash"
            title={$t('aiSwarm.dock.clearBtn')}
            on:click={() => (confirmClear = true)}
          >
            {#if !compact}{$t('aiSwarm.dock.clearBtn')}{:else}{$t('aiSwarm.dock.clearShort')}{/if}
          </Button>
        {/if}
      </div>
    </footer>
  {/if}
</div>

<style>
  .swarm-panel {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 100%;
    color: var(--text-primary);
  }

  .swarm-panel.compact {
    height: 100%;
    min-height: 0;
    gap: 0;
    overflow: hidden;
    background: var(--bg-app);
  }

  /* ==================== Compact Context & Config Strip ==================== */
  .compact-context-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 38px;
    padding: 6px 16px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .context-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .case-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 220px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-primary);
    font-size: 11px;
    font-weight: 500;
    flex-shrink: 0;
  }

  .context-summary {
    font-size: 11.5px;
    color: var(--text-muted);
    min-width: 0;
  }

  .context-right {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .strip-btn,
  .strip-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 24px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .strip-btn {
    padding: 0 7px;
  }

  .strip-icon-btn {
    width: 24px;
    padding: 0;
  }

  .strip-btn:hover,
  .strip-icon-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-primary);
  }

  .strip-btn.active {
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .strip-icon-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .strip-icon-btn.spinning :global(svg) {
    animation: cap-spin 0.8s linear infinite;
  }

  .infinite-strip-badge {
    font-weight: 600;
    letter-spacing: -0.005em;
  }

  /* ==================== 5-Stage Live Milestone Progress Strip & Working Memory ==================== */
  .milestone-rail-wrap {
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    overflow: hidden;
    flex-shrink: 0;
  }

  .milestone-rail-wrap.compact-rail {
    border-radius: 0;
    border-left: none;
    border-right: none;
    border-top: none;
    border-bottom: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--bg-surface) 88%, var(--bg-app));
  }

  .milestone-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 34px;
    padding: 5px 12px;
  }

  .compact-rail .milestone-strip {
    padding: 5px 16px;
  }

  .milestone-chips {
    display: flex;
    align-items: center;
    gap: 3px;
    min-width: 0;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .milestone-chips::-webkit-scrollbar {
    display: none;
  }

  .milestone-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: none;
    font-size: 10.5px;
    font-weight: 500;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .milestone-chip.s-verified {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
    font-weight: 600;
  }

  .milestone-chip.s-running {
    background: color-mix(in srgb, var(--accent) 11%, transparent);
    color: var(--accent);
    font-weight: 600;
  }

  .milestone-chip.s-gap {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
    font-weight: 600;
  }

  .milestone-chip.s-pending {
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    color: var(--text-muted);
  }

  .pending-dot {
    opacity: 0.45;
  }

  .milestone-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--text-faint);
    flex-shrink: 0;
    opacity: 0.65;
  }

  .milestone-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .memory-pill-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--status-purple) 11%, transparent);
    color: var(--status-purple);
    font-size: 10.5px;
    font-weight: 550;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .memory-pill-btn:hover,
  .memory-pill-btn.active {
    background: color-mix(in srgb, var(--status-purple) 18%, transparent);
  }

  .memory-inspector {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px 12px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    max-height: 220px;
    overflow-y: auto;
  }

  .compact-rail .memory-inspector {
    padding: 10px 16px 12px;
  }

  .memory-inspector-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .memory-head-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    color: var(--status-purple);
  }

  .memory-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .memory-caption {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .memory-empty {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .memory-sections {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .memory-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 9px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 2.6%, transparent);
  }

  .memory-block.muted-block {
    background: color-mix(in srgb, var(--text-primary) 2%, transparent);
  }

  .memory-block.warn-block {
    background: color-mix(in srgb, var(--status-warning) 7%, transparent);
  }

  .memory-sub-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .memory-summary-text {
    font-size: 11.5px;
    color: var(--text-primary);
    line-height: 1.55;
    white-space: pre-wrap;
  }

  .memory-list {
    padding-left: 15px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11.5px;
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .memory-list.muted {
    color: var(--text-muted);
  }

  .memory-paths {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .memory-two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .memory-two-col.single-col {
    grid-template-columns: 1fr;
  }

  /* ==================== Standalone Header ==================== */
  .swarm-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .header-main {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .header-title-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .aurora-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
    flex-shrink: 0;
  }

  .header-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.01em;
  }

  .header-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: var(--space-1);
    flex-shrink: 0;
  }

  /* ==================== Scrollable Body ==================== */
  .swarm-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .compact .swarm-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 16px 16px;
    gap: 12px;
  }

  /* ==================== Soft Tonal Pills (Zero Heavy Borders) ==================== */
  .tonal-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: none;
    font-size: 10.5px;
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .tonal-pill.v-neutral {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-secondary);
  }

  .tonal-pill.v-accent {
    background: color-mix(in srgb, var(--accent) 11%, transparent);
    color: var(--accent);
  }

  .tonal-pill.v-info {
    background: color-mix(in srgb, var(--status-info) 11%, transparent);
    color: var(--status-info);
  }

  .tonal-pill.v-success {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
  }

  .tonal-pill.v-warning {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
  }

  .tonal-pill.v-danger {
    background: color-mix(in srgb, var(--status-danger) 12%, transparent);
    color: var(--status-danger);
  }

  .tonal-pill.v-purple {
    background: color-mix(in srgb, var(--status-purple) 11%, transparent);
    color: var(--status-purple);
  }

  .pill-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    flex-shrink: 0;
  }

  .pill-dot.pulse {
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .count-pill {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 7%, transparent);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 600;
  }

  /* ==================== Banners ==================== */
  .no-profile-banner {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: 8px 12px;
    border-radius: var(--radius-md);
    background: var(--status-warning-bg);
    border: 1px solid color-mix(in srgb, var(--status-warning) 22%, transparent);
    color: var(--status-warning);
    font-size: var(--text-xs);
  }

  .banner-text {
    flex: 1;
    color: var(--text-primary);
  }

  .session-error-banner {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 9px 12px;
    border-radius: var(--radius-md);
    background: var(--status-danger-bg);
    border: 1px solid color-mix(in srgb, var(--status-danger) 24%, transparent);
    color: var(--status-danger);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
  }

  /* ==================== Surface Sections (Single Hairline Elevation) ==================== */
  .surface-section {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .section-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 8px 12px;
    min-height: 36px;
  }

  .section-bar-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex-wrap: wrap;
    color: var(--text-muted);
  }

  .section-bar-right {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
  }

  .section-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .muted-summary {
    font-size: 11px;
    color: var(--text-muted);
  }

  .collapsed-goal {
    max-width: 240px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .section-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 22px;
    padding: 0 6px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .section-toggle-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-primary);
  }

  /* ==================== Setup Section ==================== */
  .setup-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
  }

  .setup-body.has-top-divider {
    border-top: 1px solid var(--border-subtle);
  }

  .goal-block,
  .roles-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .field-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
  }

  .field-label,
  .control-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .warn-hint {
    font-size: var(--text-xs);
    color: var(--status-warning);
  }

  .subtle-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .subtle-action-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--text-primary) 9%, transparent);
    color: var(--text-primary);
  }

  .subtle-action-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .goal-textarea {
    width: 100%;
    height: auto;
    padding: 8px 10px;
    resize: vertical;
    line-height: var(--leading-normal);
    font-size: 12px;
    border-color: var(--border-subtle);
  }

  .role-cards-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .role-cards-grid.compact-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  @media (max-width: 680px) {
    .role-cards-grid,
    .role-cards-grid.compact-grid {
      grid-template-columns: 1fr;
    }
  }

  .role-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    border: 1px solid var(--border-subtle);
    opacity: 0.58;
    transition: opacity var(--transition-fast), background var(--transition-fast), border-color var(--transition-fast);
  }

  .role-card.selected {
    opacity: 1;
    background: var(--bg-elevated);
    border-color: var(--border-default);
  }

  .role-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .role-toggle-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }

  .role-checkbox {
    accent-color: var(--accent);
    width: 13px;
    height: 13px;
    cursor: pointer;
  }

  .phase-num {
    font-size: 10px;
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.03em;
  }

  .role-icon-wrap {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
  }

  .role-icon-wrap.tone-info,
  .role-icon-inline.tone-info {
    color: var(--status-info);
  }

  .role-icon-wrap.tone-warning,
  .role-icon-inline.tone-warning {
    color: var(--status-warning);
  }

  .role-icon-wrap.tone-purple,
  .role-icon-inline.tone-purple {
    color: var(--status-purple);
  }

  .role-icon-wrap.tone-success,
  .role-icon-inline.tone-success {
    color: var(--status-success);
  }

  .role-name {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .role-desc {
    font-size: 11px;
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .role-model-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .role-model-label {
    font-size: 10.5px;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .role-model-select {
    flex: 1;
    min-width: 0;
    height: 25px;
    font-size: 11px;
    padding: 0 7px;
    border-color: var(--border-subtle);
  }

  .setup-toggles-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .infinite-mode-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    transition: background var(--transition-fast);
  }

  .infinite-mode-row.enabled {
    background: color-mix(in srgb, var(--accent) 7%, transparent);
  }

  .sidecar-config-row {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    transition: background var(--transition-fast);
  }

  .sidecar-config-row.enabled {
    background: color-mix(in srgb, var(--accent) 5.5%, transparent);
  }

  .sidecar-config-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .sidecar-config-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sidecar-config-options {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px 14px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .sidecar-opt-group {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .sidecar-model-group {
    flex: 1 1 180px;
  }

  .sidecar-opt-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .reporter-interval-pill {
    height: 23px;
    min-width: 36px;
    padding: 0 7px;
    font-size: 10.5px;
  }

  .sidecar-model-select {
    flex: 1;
    min-width: 132px;
    max-width: 240px;
    height: 24px;
    font-size: 11px;
    padding: 0 7px;
    border-color: var(--border-subtle);
  }

  .infinite-mode-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .infinite-mode-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .infinite-mode-hint {
    font-size: 11px;
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .infinite-mode-control {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    flex-shrink: 0;
  }

  .infinite-mode-state {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .aurora-switch {
    position: relative;
    display: inline-flex;
    align-items: center;
    width: 34px;
    height: 19px;
    padding: 2px;
    border: none;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 16%, transparent);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast);
  }

  .aurora-switch.checked {
    background: var(--accent);
  }

  .aurora-switch:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .aurora-switch-thumb {
    width: 15px;
    height: 15px;
    border-radius: 50%;
    background: var(--bg-surface);
    box-shadow: var(--shadow-sm);
    transform: translateX(0);
    transition: transform var(--transition-fast);
  }

  .aurora-switch.checked .aurora-switch-thumb {
    transform: translateX(15px);
  }

  .controls-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: 12px;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
  }

  .control-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .mode-group {
    flex: 1 1 220px;
  }

  .segmented {
    display: inline-flex;
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
    width: fit-content;
  }

  .seg-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 23px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: calc(var(--radius-sm) - 2px);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .seg-btn.active {
    background: var(--bg-elevated);
    border-color: var(--border-subtle);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .seg-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .mode-hint {
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: var(--leading-tight);
  }

  .pill-group {
    display: inline-flex;
    gap: 3px;
  }

  .mini-pill {
    height: 26px;
    min-width: 32px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: none;
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .mini-pill.active {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    color: var(--accent);
  }

  .mini-pill:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .compact-select {
    height: 26px;
    font-size: 11px;
    min-width: 112px;
    border-color: var(--border-subtle);
  }

  .skills-launch-row {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 2px;
  }

  .skills-block {
    flex: 1 1 220px;
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .skills-head {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .skills-quick-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .link-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    padding: 0;
  }

  .link-btn:hover:not(:disabled) {
    color: var(--text-primary);
    text-decoration: underline;
  }

  .link-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .dot-sep,
  .metric-sep {
    color: var(--text-faint);
  }

  .skill-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }

  .skill-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: none;
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .skill-chip:hover:not(:disabled) {
    color: var(--text-primary);
  }

  .skill-chip.active {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
    font-weight: 500;
  }

  .skill-chip:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .muted-inline {
    font-size: 11px;
    color: var(--text-faint);
  }

  .launch-cta-wrap {
    flex-shrink: 0;
  }

  /* ==================== Live 3D Sidecar Progress Briefing ==================== */
  .briefing-section {
    background: var(--bg-surface);
  }

  .briefing-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 12px;
    min-height: 36px;
    flex-wrap: wrap;
  }

  .briefing-head-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1 1 240px;
  }

  .briefing-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .briefing-seq-pill {
    font-weight: 600;
    height: 20px;
    padding: 0 7px;
  }

  .briefing-progress {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .briefing-progress-track {
    width: 48px;
    height: 4px;
    border-radius: var(--radius-full);
    background: color-mix(in srgb, var(--text-primary) 10%, transparent);
    overflow: hidden;
  }

  .briefing-progress-fill {
    display: block;
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .briefing-progress-fill.complete {
    background: var(--status-success);
  }

  .briefing-progress-pct {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .briefing-headline {
    font-size: 12px;
    font-weight: 550;
    color: var(--text-primary);
    min-width: 0;
    flex: 1;
  }

  .briefing-waiting-copy {
    font-size: 11.5px;
    color: var(--text-muted);
    min-width: 0;
    flex: 1;
  }

  .briefing-time {
    font-size: 10.5px;
    color: var(--text-faint);
    white-space: nowrap;
  }

  .briefing-trigger-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5.5%, transparent);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 550;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .briefing-trigger-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 13%, transparent);
    color: var(--accent);
  }

  .briefing-trigger-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .briefing-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px 12px 11px;
    border-top: 1px solid var(--border-subtle);
  }

  .briefing-scrubber {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .scrubber-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-faint);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .scrubber-pills {
    display: flex;
    align-items: center;
    gap: 4px;
    overflow-x: auto;
    scrollbar-width: none;
    min-width: 0;
  }

  .scrubber-pills::-webkit-scrollbar {
    display: none;
  }

  .scrubber-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 20px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 550;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .scrubber-pill:hover {
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .scrubber-pill.active {
    background: color-mix(in srgb, var(--accent) 13%, transparent);
    color: var(--accent);
    font-weight: 600;
  }

  .scrubber-latest-tag {
    font-family: var(--font-sans);
    font-size: 10px;
    opacity: 0.9;
  }

  .briefing-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .briefing-sub-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .briefing-summary {
    font-size: 12px;
    line-height: 1.6;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .breakthrough-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .breakthrough-item {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--text-secondary);
  }

  .breakthrough-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    margin-top: 6px;
    flex-shrink: 0;
  }

  .lane-digest-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }

  @media (max-width: 560px) {
    .lane-digest-grid {
      grid-template-columns: 1fr;
    }
  }

  .lane-digest-tile {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.6%, transparent);
    min-width: 0;
  }

  .lane-digest-tile.empty {
    opacity: 0.58;
  }

  .lane-digest-head {
    display: flex;
    align-items: center;
    gap: 5px;
  }

  .lane-digest-role {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .lane-digest-text {
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--text-primary);
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    word-break: break-word;
  }

  .lane-digest-tile.empty .lane-digest-text {
    color: var(--text-faint);
  }

  .briefing-callout {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-warning) 7.5%, transparent);
    border: 1px solid color-mix(in srgb, var(--status-warning) 18%, transparent);
  }

  .briefing-callout-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .briefing-callout-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    color: var(--status-warning);
  }

  .briefing-steer-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--status-warning) 16%, transparent);
    color: var(--status-warning);
    font-size: 10.5px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .briefing-steer-btn:hover {
    background: color-mix(in srgb, var(--status-warning) 24%, transparent);
  }

  .blocker-list {
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .recommended-action-row {
    display: flex;
    align-items: baseline;
    gap: 6px;
    font-size: 11.5px;
    line-height: 1.5;
  }

  .recommended-action-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--status-warning);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .recommended-action-text {
    color: var(--text-primary);
    word-break: break-word;
  }

  .briefing-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 7px;
    border-top: 1px solid var(--border-subtle);
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .briefing-meta-model {
    min-width: 0;
  }

  .briefing-meta-right {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  /* ==================== Section 2: Compact Scannable Evidence Blackboard ==================== */
  .blackboard-empty {
    font-size: 11.5px;
    color: var(--text-muted);
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .blackboard-feed {
    display: flex;
    flex-direction: column;
    max-height: 190px;
    overflow-y: auto;
    border-top: 1px solid var(--border-subtle);
  }

  .bb-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 12px;
    border-bottom: 1px solid var(--border-subtle);
    transition: background var(--transition-fast);
  }

  .bb-row:last-child {
    border-bottom: none;
  }

  .bb-row:hover {
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
  }

  .bb-row-top {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .bb-role-tag {
    display: inline-flex;
    align-items: center;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5.5%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .bb-title {
    font-size: 12.5px;
    font-weight: 550;
    color: var(--text-primary);
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .bb-row-right {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .bb-time {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .row-copy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    opacity: 0.25;
    cursor: pointer;
    flex-shrink: 0;
    transition: opacity var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .bb-row:hover .row-copy-btn,
  .row-copy-btn:focus-visible,
  .row-copy-btn.always-soft {
    opacity: 0.7;
  }

  .row-copy-btn:hover {
    opacity: 1;
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .bb-code {
    display: block;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--text-secondary);
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    padding: 4px 8px;
    border-radius: 6px;
    overflow-wrap: anywhere;
    word-break: break-word;
  }

  .bb-detail {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.45;
  }

  /* ==================== Section 3: Concurrent Agent Lanes ==================== */
  .lanes-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .lanes-header-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 2px;
  }

  .lane-tabs {
    display: flex;
    align-items: center;
    gap: 2px;
    border-bottom: 1px solid var(--border-subtle);
    overflow-x: auto;
    scrollbar-width: none;
  }

  .lane-tabs::-webkit-scrollbar {
    display: none;
  }

  .lane-tab {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 10px;
    border: none;
    border-radius: var(--radius-xs) var(--radius-xs) 0 0;
    background: transparent;
    color: var(--text-muted);
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    transition: color var(--transition-fast), background var(--transition-fast);
  }

  .lane-tab:hover {
    color: var(--text-primary);
    background: color-mix(in srgb, var(--text-primary) 3.5%, transparent);
  }

  .lane-tab.active {
    color: var(--text-primary);
    font-weight: 600;
    background: color-mix(in srgb, var(--accent) 7%, transparent);
  }

  .lane-tab.active::after {
    content: '';
    position: absolute;
    left: 6px;
    right: 6px;
    bottom: 0;
    height: 2px;
    border-radius: 2px 2px 0 0;
    background: var(--accent);
  }

  .tab-count {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .lane-tab.active .tab-count {
    color: var(--text-secondary);
  }

  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--text-faint);
  }

  .status-dot.v-accent {
    background: var(--accent);
  }

  .status-dot.v-success {
    background: var(--status-success);
  }

  .status-dot.v-warning {
    background: var(--status-warning);
  }

  .status-dot.v-danger {
    background: var(--status-danger);
  }

  .status-dot.pulse {
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .empty-wrap {
    padding: var(--space-4);
  }

  .lanes-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .lanes-grid.single-col {
    grid-template-columns: 1fr;
  }

  @media (max-width: 900px) {
    .lanes-grid {
      grid-template-columns: 1fr;
    }
  }

  /* ==================== Clean Lane Card ==================== */
  .lane-card {
    gap: 0;
  }

  .lane-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 12px 6px;
    flex-wrap: wrap;
  }

  .lane-identity {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .role-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
  }

  .role-badge.tone-info {
    background: color-mix(in srgb, var(--status-info) 11%, transparent);
    color: var(--status-info);
  }

  .role-badge.tone-warning {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
  }

  .role-badge.tone-purple {
    background: color-mix(in srgb, var(--status-purple) 11%, transparent);
    color: var(--status-purple);
  }

  .role-badge.tone-success {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
  }

  .model-tag {
    display: inline-flex;
    align-items: center;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5.5%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    max-width: 180px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .lane-micro-pill {
    height: 18px;
    padding: 0 5px;
    font-size: 10px;
  }

  .lane-status-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    max-width: 240px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: none;
    font-size: 11px;
    font-weight: 500;
    flex-shrink: 0;
  }

  .lane-status-chip.v-accent {
    background: color-mix(in srgb, var(--accent) 11%, transparent);
    color: var(--accent);
  }

  .lane-status-chip.v-success {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
  }

  .lane-status-chip.v-warning {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
  }

  .lane-status-chip.v-danger {
    background: color-mix(in srgb, var(--status-danger) 12%, transparent);
    color: var(--status-danger);
  }

  .lane-status-chip.v-neutral {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-muted);
  }

  .mini-spinner {
    width: 10px;
    height: 10px;
    border: 1.5px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    flex-shrink: 0;
    animation: cap-spin 0.7s linear infinite;
  }

  .lane-metrics-inline {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 0 12px 9px;
    font-size: 11.5px;
    color: var(--text-muted);
  }

  .tok-breakdown {
    font-size: 10.5px;
    color: var(--text-faint);
    margin-left: 2px;
  }

  .lane-error-row {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 8px 12px;
    border-top: 1px solid var(--border-subtle);
    background: var(--status-danger-bg);
    color: var(--status-danger);
    font-size: 11.5px;
    line-height: 1.45;
  }

  /* ==================== Structured Step Timeline ==================== */
  .lane-steps-section {
    border-top: 1px solid var(--border-subtle);
  }

  .steps-accordion-btn {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 7px 12px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .steps-accordion-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    color: var(--text-primary);
  }

  .steps-timeline-scroll {
    max-height: 360px;
    overflow-y: auto;
    padding: 4px 12px 12px;
  }

  .step-placeholder {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 11.5px;
    color: var(--text-muted);
    padding: 6px 4px;
  }

  .timeline-rail {
    position: relative;
    margin-left: 6px;
    padding-left: 15px;
    border-left: 1.5px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .timeline-item {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .timeline-node {
    position: absolute;
    left: -20px;
    top: 4px;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--bg-surface);
    border: 1.5px solid var(--border-strong);
  }

  .timeline-node.active {
    background: var(--accent);
    border-color: var(--accent);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .timeline-node.error {
    background: var(--status-danger);
    border-color: var(--status-danger);
  }

  .step-head {
    display: flex;
    align-items: center;
    gap: 6px;
    min-height: 18px;
  }

  .step-num {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .step-meta {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .thinking-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 10px;
    border-left: 2px solid color-mix(in srgb, var(--accent) 45%, transparent);
    background: color-mix(in srgb, var(--text-primary) 2.2%, transparent);
    border-radius: 0 6px 6px 0;
  }

  .thinking-prose {
    font-size: 12px;
    line-height: 1.65;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .thinking-prose.clamped {
    max-height: 82px;
    overflow: hidden;
    -webkit-mask-image: linear-gradient(180deg, #000 58%, transparent 100%);
    mask-image: linear-gradient(180deg, #000 58%, transparent 100%);
  }

  .inline-expand-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    align-self: flex-start;
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    padding: 1px 0;
    transition: color var(--transition-fast);
  }

  .inline-expand-btn:hover {
    color: var(--text-primary);
  }

  .step-plan {
    display: flex;
    align-items: baseline;
    gap: 6px;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--text-muted);
  }

  .plan-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-faint);
    text-transform: uppercase;
    flex-shrink: 0;
  }

  .plan-text {
    color: var(--text-secondary);
    word-break: break-word;
  }

  /* Formatted Tool Call Bar + Key-Value Argument Chips */
  .tool-call-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding: 6px 9px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3.5%, transparent);
  }

  .tool-name-group {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .tool-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .arg-chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }

  .arg-chip {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    padding: 1px 6px;
    border-radius: 4px;
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    font-size: 11px;
    line-height: 1.45;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .arg-key {
    color: var(--text-muted);
  }

  .arg-eq {
    color: var(--text-faint);
    margin: 0 1px;
  }

  .arg-val {
    color: var(--text-secondary);
  }

  /* Collapsible Tool Observation Row */
  .step-obs {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .obs-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .obs-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 6px 0 4px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .obs-toggle-btn:hover {
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-primary);
  }

  .obs-status-icon {
    display: inline-flex;
    align-items: center;
    color: var(--status-success);
  }

  .obs-status-icon.err {
    color: var(--status-danger);
  }

  .obs-label {
    font-weight: 500;
    color: var(--text-secondary);
  }

  .obs-meta {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .obs-pre {
    width: 100%;
    padding: 8px 10px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    font-size: 11px;
    line-height: 1.5;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
  }

  .obs-pre.error-pre {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .timeline-live-row {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 11.5px;
    color: var(--accent);
    padding-top: 2px;
  }

  /* ==================== Lane Findings & Conclusion ==================== */
  .lane-sub-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .sub-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .findings-list {
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.55;
  }

  .conclusion-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .conclusion-badges {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .conclusion-text {
    font-size: 12px;
    color: var(--text-primary);
    line-height: 1.6;
    white-space: pre-wrap;
  }

  /* ==================== Section 4: Lead Synthesis Card ==================== */
  .synth-icon {
    display: inline-flex;
    align-items: center;
    color: var(--status-success);
  }

  .synth-model-tag {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .synthesizing-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
    font-size: 12px;
    color: var(--accent);
  }

  .synthesis-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .synth-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .exec-summary {
    font-size: 12.5px;
    color: var(--text-primary);
    line-height: 1.65;
    white-space: pre-wrap;
  }

  .phase-status-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px;
  }

  .phase-status-grid.compact-phases {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  @media (max-width: 720px) {
    .phase-status-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .phase-status-chip {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 7px 9px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
  }

  .phase-chip-top {
    display: flex;
    align-items: center;
    gap: 5px;
    color: var(--text-secondary);
  }

  .role-icon-inline {
    display: inline-flex;
    align-items: center;
  }

  .phase-chip-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .phase-chip-val {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.35;
  }

  .copy-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .copy-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3.5%, transparent);
    font-size: 11.5px;
    color: var(--text-secondary);
  }

  .copy-row code {
    flex: 1;
    min-width: 0;
  }

  .deploy-row {
    color: var(--status-success);
    background: color-mix(in srgb, var(--status-success) 8%, transparent);
  }

  .algo-pre {
    padding: 9px 10px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
  }

  .gaps-next-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .gaps-next-grid.single-col {
    grid-template-columns: 1fr;
  }

  .synth-subcard {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: 6px;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
  }

  .synth-subcard.warn-card {
    background: color-mix(in srgb, var(--status-warning) 8%, transparent);
  }

  .synthesis-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    flex-wrap: wrap;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  /* ==================== Sleek Docked Bottom Footer Bar ==================== */
  .bottom-dock {
    position: sticky;
    bottom: 0;
    z-index: var(--z-sticky);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--shadow-sm);
    flex-shrink: 0;
  }

  .bottom-dock.edge-dock {
    position: relative;
    border-radius: 0;
    border-left: none;
    border-right: none;
    border-bottom: none;
    border-top: 1px solid var(--border-subtle);
    padding: 9px 16px;
    box-shadow: none;
  }

  .bottom-dock.live-dock {
    flex-direction: column;
    align-items: stretch;
    gap: 7px;
  }

  .dock-status-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-width: 0;
  }

  .dock-steering-row {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-top: 7px;
    border-top: 1px solid var(--border-subtle);
  }

  .steering-role-select {
    width: auto;
    min-width: 84px;
    max-width: 108px;
    height: 27px;
    padding: 0 6px;
    font-size: 11px;
    border-color: var(--border-subtle);
    flex-shrink: 0;
  }

  .steering-input {
    flex: 1 1 160px;
    min-width: 0;
    height: 27px;
    font-size: 11.5px;
    padding: 0 8px;
    border-color: var(--border-subtle);
  }

  .steer-send-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 27px;
    padding: 0 9px;
    border: none;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    color: var(--accent);
    font-size: 11.5px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .steer-send-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .steer-send-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .dock-steering-feedback {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .steering-ack-pill {
    flex-shrink: 0;
  }

  .steering-ack-text {
    font-size: 11px;
    color: var(--text-muted);
    min-width: 0;
    flex: 1;
  }

  .dock-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1;
  }

  .dock-active-count {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .dock-message {
    font-size: 12px;
    color: var(--text-secondary);
    min-width: 0;
    flex: 1;
  }

  .dock-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .dock-telemetry {
    font-size: 11.5px;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .soft-danger-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid color-mix(in srgb, var(--status-danger) 26%, transparent);
    color: var(--status-danger);
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .soft-danger-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--status-danger) 20%, transparent);
    border-color: color-mix(in srgb, var(--status-danger) 40%, transparent);
  }

  .soft-danger-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .followup-input {
    flex: 1 1 200px;
    min-width: 0;
    height: 30px;
    font-size: 12px;
    border-color: var(--border-subtle);
  }

  .followup-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
</style>
