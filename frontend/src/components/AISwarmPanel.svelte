<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/aiSwarm.js'
  import '../lib/locales/swarmMaster.js'
  import '../lib/locales/oneShotIntel.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import {
    resolveModulePhaseState,
    hasResumableSwarmProgress,
    formatModulePhaseBadge,
    formatModulePhaseHandoff,
  } from '../lib/swarmPhaseState.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatBytes, formatCount, formatDuration, formatTime } from '../lib/format.js'
  import {
    ONESHOT_DEFAULT_STATIC_ROLES,
    createDefaultIntelPolicy,
    normalizeIntelPolicy,
    getIntelSourceMeta,
    formatIntelRelevancePct,
    isSafeExternalUrl,
    fetchExternalIntelDoc,
    shouldPreserveRunningSwarmSession,
  } from '../lib/intelState.js'
  import {
    aiConfig,
    refreshAIConfig,
    requestOpenAISettings,
  } from '../lib/aiState.js'
  import { activeRECase, refreshRECases } from '../lib/notebookState.js'
  import { openAICopilot, closeAIAgentDrawer } from '../lib/aiAgentState.js'
  import { pendingPlatformCopilotPrompt, activeTargetPlatform } from '../lib/platformWorkflow.js'
  import { breakthroughDossier } from '../lib/breakthroughState.js'
  import { navigate, pipelineHubTab } from '../lib/navigation.js'
  import { openFridaStudio } from '../lib/fridaState.js'
  import { openRELab } from '../lib/reLabState.js'
  import { openGatewayPublishFlow } from '../lib/gatewayState.js'
  import { privacyConfig, maskPathsInText, maskLocalPath } from '../lib/privacyState.js'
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
    SWARM_BLACKBOARD_KINDS,
    getSwarmRoleMeta,
    getDefaultRerunRolesForPhase,
    normalizeExecutionMode,
    formatSwarmLiveMessage,
    aiSwarmSession,
    aiSwarmRunning,
    aiSwarmLiveMessage,
    aiSwarmLiveEvent,
    aiSwarmActiveRoleFilter,
    aiSwarmPhase,
    aiSwarmLaneActivity,
    aiSwarmArchive,
    aiSwarmDigest,
    aiSwarmDistilling,
    aiSwarmPrefillGoal,
    aiDrawerFullscreen,
    aiSwarmExpandedPane,
    openSwarmExpandedPane,
    closeSwarmExpandedPane,
    toggleSwarmExpandedPane,
    isSwarmPaneExpanded,
    loadAISwarmSession,
    loadAISwarmDigest,
    distillAISwarmBriefing,
    planAISwarmTasks,
    launchAISwarmAsync,
    buildHydratedSwarmRequest,
    cancelAISwarm,
    cancelAISwarmRole,
    steerAISwarm,
    triggerAISwarmReport,
    updateAISwarmBlackboard,
    pickAPKFile,
    listConnectedDevices,
    clearAISwarmSession,
    applySwarmEvent,
  } from '../lib/aiSwarmState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'
  import AISwarmSynthesisCard from './AISwarmSynthesisCard.svelte'
  import AISwarmCallGraph from './AISwarmCallGraph.svelte'
  import AISwarmAuditArchive from './AISwarmAuditArchive.svelte'
  import AISwarmMasterConsole from './AISwarmMasterConsole.svelte'
  import AISwarmDigestCard from './AISwarmDigestCard.svelte'
  import CaseBlackboard3D from './CaseBlackboard3D.svelte'
  import StageEvidenceHandoffDrawer from './StageEvidenceHandoffDrawer.svelte'

  export let compact = false
  export let fullscreen = false
  export let onOpenWriteup = null

  const THINKING_COLLAPSE_CHARS = 260
  const THINKING_COLLAPSE_LINES = 4
  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let destroyed = false
  let unsubSwarmEvent = null
  let lastLoadedCaseId = '__init__'

  // War-room fullscreen layout state
  let warroomLayout = 'grid-2x2' // 'master' | 'grid-2x2' | 'grid-4col' | 'focus' | 'graph'
  let masterDeckOpen = true
  let drawerMasterExpanded = true
  let masterConsoleRef = null
  let masterCommandText = ''
  let intelDockOpen = true
  let intelTab = 'briefing' // 'briefing' | 'blackboard' | 'synthesis' | 'audit'
  let rawBriefingExpanded = false
  let sidebarAuditExpanded = false
  let sidebarAuditUserToggled = false

  // Conversational unblock & mid-session material swap state
  let replyTargetScope = 'all'
  let overrideAPK = ''
  let overrideDevice = ''
  let pickingAPK = false
  let devicePickerOpen = false
  let loadingDevices = false
  let availableDevices = []
  let conversationOpen = false

  // Setup state (Master Console is primary top commander; advanced settings stay collapsible)
  let setupExpanded = false
  let wasRunning = false
  let goal = ''
  let hasExternalPrefillGoal = false
  let infiniteMode = true
  let executionMode = 'adaptive' // 'oneshot' | 'adaptive' | 'staged' | 'concurrent'
  let intelPolicy = createDefaultIntelPolicy()
  let intelLeadsExpanded = false
  let intelLeadDocUrl = ''
  let intelLeadDocCache = {}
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
  let roleTasks = {
    'static-analyst': '',
    'dynamic-debugger': '',
    'algo-restorer': '',
    'service-deployer': '',
  }

  // Blackboard, milestone, memory, sidecar briefing & lane UI state
  let blackboardExpanded = true
  let bbSurfaceMode = 'list' // 'list' | '3d'
  let bbPhaseFilter = 'all' // 'all' | 1 | 2 | 3 | 4
  let bbViewMode = 'grouped' // 'grouped' | 'timeline'
  let bbCollapsedPhases = {}
  let bbExpandedRevisions = {}
  let editingEntryId = ''
  let bbEditKind = 'finding'
  let bbEditTitle = ''
  let bbEditValue = ''
  let bbEditEvidence = ''
  let bbEditReason = ''
  let bbEditAutoRerun = true
  let bbEditRerunRoles = []
  let bbEditValidationError = null
  let bbEditLocalHint = ''
  let bbSubmitting = false
  let bbSubmittingPhase = '' // '' | 'validating' | 'rerunning'
  let planningSwarmTasks = false
  let workingMemoryOpen = false
  let briefingExpanded = true
  let briefingUserToggled = false
  let selectedReportId = ''
  let lastReportCount = 0
  let triggeringReport = false
  let laneStepsExpanded = {}
  let expandedThinking = {}
  let expandedOutputs = {}
  let dossierRole = ''

  // Action busy flags & live steering state
  let launching = false
  let phaseDispatchingRole = ''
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
  $: caseArtifacts = Array.isArray(currentCase?.artifacts) ? currentCase.artifacts : []
  $: caseNotes = Array.isArray(currentCase?.notes) ? currentCase.notes : []

  $: session = $aiSwarmSession
  $: lanes = Array.isArray(session?.lanes)
    ? [...session.lanes].sort((a, b) => (a.phase || 0) - (b.phase || 0))
    : []
  $: blackboard = Array.isArray(session?.blackboard) ? session.blackboard : []
  $: bbPhaseCounts = computeBlackboardPhaseCounts(blackboard)
  $: filteredBlackboard =
    bbPhaseFilter === 'all'
      ? blackboard
      : blackboard.filter((entry) => resolveEntryPhase(entry) === bbPhaseFilter)
  $: bbPhaseGroups = SWARM_ROLES.map((roleMeta) => ({
    key: `phase-${roleMeta.phase}`,
    showHeader: true,
    phase: roleMeta.phase,
    phaseLabel: roleMeta.phaseLabel,
    roleMeta,
    entries: blackboard.filter((entry) => resolveEntryPhase(entry) === roleMeta.phase),
  })).filter((group) => group.entries.length > 0)
  $: bbDisplayGroups =
    bbPhaseFilter === 'all' && bbViewMode === 'grouped'
      ? bbPhaseGroups
      : filteredBlackboard.length > 0
        ? [
            {
              key: `flat-${bbPhaseFilter}`,
              showHeader: false,
              phase: 0,
              phaseLabel: '',
              roleMeta: null,
              entries: filteredBlackboard,
            },
          ]
        : []
  $: if (!bbSubmitting && editingEntryId && !blackboard.some((entry) => entry.id === editingEntryId)) {
    editingEntryId = ''
    bbEditValidationError = null
    bbEditLocalHint = ''
  }
  $: synthesis = session?.synthesis || null
  $: showSynthesisSection = Boolean(
    synthesis || $aiSwarmPhase === 'synthesizing' || session?.status === 'synthesizing',
  )

  $: activeFilter = $aiSwarmActiveRoleFilter || 'all'
  $: visibleLanes =
    activeFilter === 'all' ? lanes : lanes.filter((lane) => lane.role === activeFilter)
  $: renderedLanes =
    fullscreen && warroomLayout !== 'focus' ? lanes : visibleLanes

  $: activeLaneCount = lanes.filter((lane) => lane.status === 'running').length
  $: laneByRole = new Map(lanes.map((lane) => [lane.role, lane]))
  $: lanePhaseByRole = new Map(
    SWARM_ROLE_IDS.map((roleId) => [roleId, resolveModulePhaseState(roleId, lanes, session)]),
  )

  $: totalPromptTokens = Number(session?.total_prompt_tokens) || 0
  $: totalCompletionTokens = Number(session?.total_completion_tokens) || 0
  $: totalTokens =
    Number(session?.total_tokens) || totalPromptTokens + totalCompletionTokens

  $: canLaunch = Boolean(
    !launching && !$aiSwarmRunning && enabledProfiles.length > 0 && selectedRoles.length > 0,
  )
  $: showStickyFollowUp = Boolean(!$aiSwarmRunning && session)

  // Conversational thread, pending blockers & active materials
  $: effectiveTargetAPK = String(
    overrideAPK || session?.target_apk || currentCase?.target_apk || '',
  ).trim()
  $: effectiveTargetAPKName = baseNamePath(effectiveTargetAPK)
  $: overrideAPKName = baseNamePath(overrideAPK)
  $: effectiveDeviceSerial = String(overrideDevice || session?.device_serial || '').trim()
  $: conversation = Array.isArray(session?.conversation) ? session.conversation : []
  $: blockerItems = buildBlockerItems(session, lanes, $aiSwarmRunning)
  $: showBlockerBanner = Boolean(!$aiSwarmRunning && blockerItems.length > 0)
  $: hasReplyOrSwap = Boolean(
    String(followUpInput || '').trim() || overrideAPK || overrideDevice,
  )
  $: activeArchiveAudit =
    $aiSwarmArchive?.audit &&
    (!currentCaseId ||
      !$aiSwarmArchive.audit.case_id ||
      $aiSwarmArchive.audit.case_id === currentCaseId)
      ? $aiSwarmArchive.audit
      : null
  $: latestAudit = session?.last_audit || activeArchiveAudit || null
  $: if (latestAudit?.fixation_risk_level === 'high' && !sidebarAuditUserToggled) {
    sidebarAuditExpanded = true
  }
  $: hasIntelContent = Boolean(
    session || $aiSwarmDigest || blackboard.length > 0 || showSynthesisSection || latestAudit,
  )
  $: showIntelColumn = Boolean(!fullscreen || (intelDockOpen && hasIntelContent))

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
    $aiSwarmDigest ||
      (session && effectiveReporterEnabled && $aiSwarmRunning) ||
      progressReports.length > 0 ||
      (fullscreen && session),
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
    const prevLoadedCaseId = lastLoadedCaseId
    lastLoadedCaseId = currentCaseId
    const activeSess = $aiSwarmSession
    if (
      shouldPreserveRunningSwarmSession({
        running: $aiSwarmRunning,
        prevCaseId: prevLoadedCaseId,
        targetCaseId: currentCaseId,
        sessionCaseId: activeSess?.case_id || '',
      })
    ) {
      // Swarm / One-Shot is already actively running (e.g. OneShotLaunchCard just mounted
      // this War-Room or a goal-only run auto-created session.case_id): hydrate safely
      // without calling loadAISwarmSession or bumping loadSessionGen!
      if (activeSess) {
        if (activeSess.goal && !goal) {
          goal = activeSess.goal
        }
        if (
          activeSess.execution_mode === 'oneshot' ||
          activeSess.execution_mode === 'adaptive' ||
          activeSess.execution_mode === 'staged' ||
          activeSess.execution_mode === 'concurrent'
        ) {
          executionMode = activeSess.execution_mode
        }
        if (activeSess.intel_policy && typeof activeSess.intel_policy === 'object') {
          intelPolicy = normalizeIntelPolicy(activeSess.intel_policy)
        }
      }
    } else {
      closeSwarmExpandedPane()
      dossierRole = ''
      confirmClear = false
      savedNoteSessionId = ''
      workingMemoryOpen = false
      recentSteerFeedback = null
      selectedReportId = ''
      lastReportCount = 0
      briefingUserToggled = false
      briefingExpanded = true
      rawBriefingExpanded = false
      masterCommandText = ''
      intelPolicy = createDefaultIntelPolicy()
      intelLeadsExpanded = false
      intelLeadDocUrl = ''
      intelLeadDocCache = {}
      roleTasks = {
        'static-analyst': '',
        'dynamic-debugger': '',
        'algo-restorer': '',
        'service-deployer': '',
      }
      replyTargetScope = 'all'
      overrideAPK = ''
      overrideDevice = ''
      devicePickerOpen = false
      conversationOpen = false
      intelTab = 'briefing'
      sidebarAuditExpanded = false
      sidebarAuditUserToggled = false
      bbPhaseFilter = 'all'
      bbCollapsedPhases = {}
      bbExpandedRevisions = {}
      editingEntryId = ''
      bbEditValidationError = null
      bbEditLocalHint = ''
      bbSubmitting = false
      bbSubmittingPhase = ''
      void loadAISwarmDigest(currentCaseId)
      loadAISwarmSession(currentCaseId).then((loaded) => {
        if (destroyed) return
        if (!loaded) {
          return
        }
        if (loaded.goal && !goal) {
          goal = loaded.goal
        }
        const hydratedTasks = {
          'static-analyst': '',
          'dynamic-debugger': '',
          'algo-restorer': '',
          'service-deployer': '',
        }
        if (loaded.role_tasks && typeof loaded.role_tasks === 'object') {
          for (const rId of SWARM_ROLE_IDS) {
            if (typeof loaded.role_tasks[rId] === 'string' && loaded.role_tasks[rId].trim()) {
              hydratedTasks[rId] = loaded.role_tasks[rId].trim()
            }
          }
        }
        if (Array.isArray(loaded.lanes)) {
          for (const ln of loaded.lanes) {
            if (ln?.role && !hydratedTasks[ln.role] && typeof ln.assigned_task === 'string' && ln.assigned_task.trim()) {
              hydratedTasks[ln.role] = ln.assigned_task.trim()
            }
          }
        }
        roleTasks = hydratedTasks
        if (
          loaded.execution_mode === 'oneshot' ||
          loaded.execution_mode === 'adaptive' ||
          loaded.execution_mode === 'staged' ||
          loaded.execution_mode === 'concurrent'
        ) {
          executionMode = loaded.execution_mode
        }
        if (loaded.intel_policy && typeof loaded.intel_policy === 'object') {
          intelPolicy = normalizeIntelPolicy(loaded.intel_policy)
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
        if ((loaded.lanes?.length > 0 || loaded.blackboard?.length > 0 || loaded.synthesis) && !hasExternalPrefillGoal) {
          setupExpanded = false
        }
      })
    }
  }

  // Apply external prefill goal handed off from Gateway Restoration Wizard or other modules
  $: if ($aiSwarmPrefillGoal) {
    goal = $aiSwarmPrefillGoal
    hasExternalPrefillGoal = true
    if (fullscreen) {
      masterDeckOpen = true
    } else {
      drawerMasterExpanded = true
    }
    aiSwarmPrefillGoal.set('')
  }

  $: sessionIntelLeads = Array.isArray(session?.intel_leads) ? session.intel_leads : []

  $: activeDisplayMode =
    $aiSwarmRunning && session?.execution_mode
      ? normalizeExecutionMode(session.execution_mode, 'adaptive')
      : normalizeExecutionMode(executionMode, 'adaptive')
  $: collapsedModeLabel = formatExecutionModeLabel(executionMode, $t)
  $: ribbonModeLabel = formatExecutionModeLabel(activeDisplayMode, $t)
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

  $: expandedPane = $aiSwarmExpandedPane
  $: expandedLane =
    expandedPane?.type === 'lane' ? laneByRole.get(expandedPane.role) || null : null
  $: expandedLaneMeta = expandedPane?.type === 'lane' ? getSwarmRoleMeta(expandedPane.role) : null
  $: expandedLanePhase = expandedLane
    ? lanePhaseByRole.get(expandedLane.role) ||
      resolveModulePhaseState(expandedLane.role, lanes, session)
    : null
  $: expandedLaneLiveStatus = expandedLane
    ? laneLiveStatusInfo(expandedLane, $aiSwarmLaneActivity)
    : null
  $: expandedLaneGateKind = expandedLane ? laneGateKind(expandedLane) : ''
  $: expandedLaneShowGateEmptyCard = Boolean(
    expandedLane && expandedLaneGateKind && expandedLane.steps.length === 0,
  )
  $: expandedLaneShowGateInlineBanner = Boolean(
    expandedLane &&
      expandedLaneGateKind &&
      expandedLane.steps.length > 0 &&
      (expandedLane.gate_reason ||
        (Array.isArray(expandedLane.depends_on) && expandedLane.depends_on.length > 0)),
  )
  $: expandedLaneDeps =
    expandedLane && Array.isArray(expandedLane.depends_on)
      ? expandedLane.depends_on.map((depRole) => laneDepInfo(depRole, laneByRole))
      : []
  $: expandedPaneHeader = buildExpandedPaneHeader(
    expandedPane,
    expandedLane,
    blackboard.length,
    activeReport,
    latestAudit,
    workingMemory,
    synthesis,
    $t,
    $locale,
  )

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

  function buildExpandedPaneHeader(
    pane,
    laneObj,
    bbCount,
    reportObj,
    auditObj,
    wmObj,
    synthObj,
    tr,
    currentLoc,
  ) {
    if (!pane) {
      return { icon: 'sparkles', tone: 'accent', title: '', subtitle: '' }
    }
    if (pane.type === 'lane') {
      const meta = getSwarmRoleMeta(pane.role)
      const phaseNum = String(laneObj?.phase || meta.phase).padStart(2, '0')
      const titleText =
        laneObj && currentLoc === 'zh-CN' && laneObj.title_zh
          ? laneObj.title_zh
          : laneObj && currentLoc !== 'zh-CN' && laneObj.title_en
            ? laneObj.title_en
            : tr(meta.titleKey)
      return {
        icon: meta.icon,
        tone: meta.tone,
        title: `${phaseNum} ${titleText}`,
        subtitle: laneObj?.model || '',
      }
    }
    if (pane.type === 'briefing') {
      return {
        icon: 'radar',
        tone: 'accent',
        title: tr('aiSwarm.zoom.titles.briefing'),
        subtitle: reportObj
          ? `${tr('aiSwarm.reporter.badge', { seq: reportObj.seq })} · ${reportObj.progress_pct}%`
          : '',
      }
    }
    if (pane.type === 'blackboard') {
      return {
        icon: 'database',
        tone: 'info',
        title: tr('aiSwarm.zoom.titles.blackboard', { count: bbCount }),
        subtitle: '',
      }
    }
    if (pane.type === 'synthesis') {
      return {
        icon: 'shield-check',
        tone: 'success',
        title: tr('aiSwarm.zoom.titles.synthesis'),
        subtitle: synthObj?.synthesis_model || '',
      }
    }
    if (pane.type === 'audit') {
      return {
        icon: auditObj?.fixation_risk_level === 'high' ? 'alert-triangle' : 'shield-check',
        tone: auditObj ? auditRibbonTone(auditObj) : 'success',
        title: tr('aiSwarm.zoom.titles.audit'),
        subtitle: auditObj ? `${auditObj.overall_score}/100` : '',
      }
    }
    if (pane.type === 'graph') {
      return {
        icon: 'git-branch',
        tone: 'accent',
        title: tr('aiSwarm.zoom.titles.graph'),
        subtitle: '',
      }
    }
    if (pane.type === 'memory') {
      return {
        icon: 'layers',
        tone: 'purple',
        title: tr('aiSwarm.zoom.titles.memory'),
        subtitle:
          wmObj?.compacted_up_to_step > 0
            ? tr('aiSwarm.memory.compactedUpTo', { step: wmObj.compacted_up_to_step })
            : '',
      }
    }
    return { icon: 'sparkles', tone: 'accent', title: '', subtitle: '' }
  }

  function handleSelectLaneFromZoomedGraph(role) {
    if (role && laneByRole.has(role)) {
      openSwarmExpandedPane({ type: 'lane', role })
      return
    }
    closeSwarmExpandedPane()
    handleSelectLaneFromGraph(role)
  }

  function handleOpenCallGraphFromZoom() {
    openSwarmExpandedPane({ type: 'graph' })
  }

  async function handleFalsificationRerunFromZoom(prompt, targetRoles = []) {
    const triggered = await handleFalsificationRerun(prompt, targetRoles)
    if (triggered !== false) {
      closeSwarmExpandedPane()
    }
    return triggered
  }

  async function handleFillRecommendedActionFromZoom(actionText) {
    closeSwarmExpandedPane()
    await tick()
    await handleFillRecommendedAction(actionText)
  }

  async function handleApplyDigestNextActionFromZoom(actionText) {
    closeSwarmExpandedPane()
    await tick()
    await handleApplyDigestNextAction(actionText)
  }

  async function handleReplyLaneFromZoom(roleId) {
    closeSwarmExpandedPane()
    await tick()
    await focusReplyForRole(roleId, false)
  }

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

  function autoScrollLatest(node, param) {
    const normalize = (p) =>
      p && typeof p === 'object' ? p : { key: p, onMount: true, enabled: true }
    let state = normalize(param)
    const scrollToBottom = () => {
      if (node && node.scrollHeight > node.clientHeight) {
        node.scrollTop = node.scrollHeight
      }
    }
    if (state.enabled && state.onMount) {
      scrollToBottom()
    }
    return {
      update(nextParam) {
        const next = normalize(nextParam)
        if (next.key !== state.key && next.enabled) {
          scrollToBottom()
        }
        state = next
      },
    }
  }

  function setWarroomLayout(nextLayout) {
    warroomLayout = nextLayout
    if (nextLayout === 'focus' && activeFilter === 'all' && lanes.length > 0) {
      const runningLane = lanes.find((l) => l.status === 'running')
      aiSwarmActiveRoleFilter.set((runningLane || lanes[0]).role)
    }
  }

  function handleSelectLaneFromGraph(role) {
    if (role) {
      aiSwarmActiveRoleFilter.set(role)
    }
    setWarroomLayout('focus')
  }

  function openCallGraphWarRoom() {
    warroomLayout = 'graph'
    if (!fullscreen) {
      aiDrawerFullscreen.set(true)
    }
  }

  function openSynthesisInIntelRail() {
    intelDockOpen = true
    intelTab = 'synthesis'
  }

  function openAuditInIntelRail() {
    intelDockOpen = true
    intelTab = 'audit'
  }

  function toggleSidebarAudit() {
    sidebarAuditUserToggled = true
    sidebarAuditExpanded = !sidebarAuditExpanded
  }

  function auditRibbonTone(auditObj) {
    if (!auditObj) return 'neutral'
    if (auditObj.fixation_risk_level === 'high') return 'danger'
    if (auditObj.fixation_risk_level === 'moderate') return 'warning'
    if (auditObj.overall_verdict === 'verified') return 'success'
    return 'neutral'
  }

  async function launchFalsificationPayload(payload, { silentErrorToast = false } = {}) {
    const onAsyncError = (err) => {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.toast.startFailed', {
            error: err?.message || err,
          }),
        )
      }
    }
    try {
      await launchAISwarmAsync(payload, { onAsyncError })
      return true
    } catch (firstErr) {
      const msg = String(firstErr?.message || firstErr || '').toLowerCase()
      if (
        !destroyed &&
        (msg.includes('already running') ||
          msg.includes('in progress') ||
          msg.includes('正在运行'))
      ) {
        await new Promise((resolve) => setTimeout(resolve, 450))
        if (destroyed) return false
        try {
          await launchAISwarmAsync(payload, { onAsyncError })
          return true
        } catch (retryErr) {
          if (!silentErrorToast && !destroyed) {
            toast.error(
              translate('aiSwarm.toast.startFailed', {
                error: retryErr?.message || retryErr,
              }),
            )
          }
          if (silentErrorToast) throw retryErr
          return false
        }
      }
      if (!silentErrorToast && !destroyed) {
        toast.error(
          translate('aiSwarm.toast.startFailed', {
            error: firstErr?.message || firstErr,
          }),
        )
      }
      if (silentErrorToast) throw firstErr
      return false
    }
  }

  async function handleFalsificationRerun(prompt, targetRoles = []) {
    const cleanPrompt = String(prompt || '').trim()
    if (!cleanPrompt) return false
    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return false
    }
    if (!api()?.StartAISwarm) {
      throw new Error(translate('aiSwarm.toast.backendUnavailable'))
    }

    if ($aiSwarmRunning) {
      try {
        await cancelAISwarm(currentCaseId)
      } catch (_) {}
      await new Promise((resolve) => setTimeout(resolve, 450))
      if (destroyed) return false
    }

    const effectiveGoal = String(goal || session?.goal || '').trim()
    const effectiveRoles =
      selectedRoles.length > 0
        ? selectedRoles
        : lanes.length > 0
          ? lanes.map((l) => l.role)
          : [...SWARM_ROLE_IDS]
    const validTargets = Array.isArray(targetRoles)
      ? targetRoles.map((r) => String(r || '').trim()).filter((r) => SWARM_ROLE_IDS.includes(r))
      : []

    const payload = {
      case_id: currentCaseId,
      case_name: currentCaseName,
      goal: effectiveGoal,
      follow_up: cleanPrompt,
      target_roles: validTargets,
      execution_mode: executionMode,
      intel_policy: normalizeIntelPolicy(intelPolicy),
      max_concurrency: maxConcurrency,
      max_steps_per_agent: maxStepsPerAgent,
      infinite_mode: infiniteMode,
      max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
      roles: effectiveRoles,
      role_models: buildRoleModelsPayload(),
      role_tasks: buildRoleTasksPayload(),
      synthesis_profile_id: synthesisProfileId,
      reporter_enabled: reporterEnabled,
      reporter_interval_sec: reporterIntervalSec,
      reporter_profile_id: reporterProfileId,
      skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
      target_apk: overrideAPK || '',
      package_name: '',
      target_so: '',
      device_serial: overrideDevice || '',
      locale: $locale,
      resume: true,
    }

    confirmClear = false
    devicePickerOpen = false
    return await launchFalsificationPayload(payload, { silentErrorToast: true })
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

  function selectSetupExecutionMode(modeId) {
    if ($aiSwarmRunning) return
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

  async function handleInspectLeadDoc(item) {
    const url = String(item?.url || '').trim()
    if (!url) return
    if (intelLeadDocUrl === url) {
      intelLeadDocUrl = ''
      return
    }
    intelLeadDocUrl = url
    if (intelLeadDocCache[url]?.data || intelLeadDocCache[url]?.loading) return
    intelLeadDocCache = {
      ...intelLeadDocCache,
      [url]: { loading: true, data: null, error: '' },
    }
    try {
      const doc = await fetchExternalIntelDoc(url)
      if (destroyed) return
      intelLeadDocCache = {
        ...intelLeadDocCache,
        [url]: { loading: false, data: doc, error: '' },
      }
    } catch (err) {
      if (destroyed) return
      const errMsg = err?.message || String(err || 'unknown')
      intelLeadDocCache = {
        ...intelLeadDocCache,
        [url]: { loading: false, data: null, error: errMsg },
      }
      toast.error(translate('oneShotIntel.card.docFailedToast', { error: errMsg }))
    }
  }

  function formatExecutionModeLabel(mode, tr = $t) {
    const norm = normalizeExecutionMode(mode, 'adaptive')
    if (norm === 'oneshot') return tr('aiSwarm.setup.modeOneShot')
    if (norm === 'concurrent') return tr('aiSwarm.setup.modeConcurrent')
    if (norm === 'staged') return tr('aiSwarm.setup.modeStaged')
    return tr('aiSwarm.setup.modeAdaptive')
  }

  function executionModeIcon(mode) {
    const norm = normalizeExecutionMode(mode, 'adaptive')
    if (norm === 'oneshot') return 'sparkles'
    if (norm === 'concurrent') return 'zap'
    if (norm === 'staged') return 'layers'
    return 'git-branch'
  }

  function executionModeVariant(mode) {
    const norm = normalizeExecutionMode(mode, 'adaptive')
    if (norm === 'oneshot') return 'accent'
    if (norm === 'concurrent') return 'warning'
    if (norm === 'staged') return 'neutral'
    return 'info'
  }

  function statusBadgeVariant(status) {
    switch (status) {
      case 'completed':
        return 'success'
      case 'waiting_deps':
        return 'info'
      case 'blocked_deps':
        return 'warning'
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
      case 'crypto_key':
        return 'purple'
      case 'hook':
      case 'hook_finding':
        return 'warning'
      case 'parity':
      case 'deploy':
        return 'success'
      default:
        return 'neutral'
    }
  }

  function formatKindLabel(kind, tr = translate) {
    const clean = String(kind || 'finding').toLowerCase()
    const key = `aiSwarm.blackboard.kinds.${clean}`
    const translated = tr(key)
    return translated === key ? clean : translated
  }

  function collapseSwarmOverlays({ closeDrawer = true } = {}) {
    dossierRole = ''
    closeSwarmExpandedPane()
    aiDrawerFullscreen.set(false)
    if (closeDrawer) {
      closeAIAgentDrawer()
    }
  }

  function parseEndpointForGateway(rawEndpoint) {
    const raw = String(rawEndpoint || '').trim()
    let method = 'GET'
    let candidate = raw
    const methodMatch = raw.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(.+)$/i)
    if (methodMatch) {
      method = methodMatch[1].toUpperCase()
      candidate = methodMatch[2].trim()
    }
    let url = ''
    let host = ''
    let path = ''
    if (/^https?:\/\//i.test(candidate)) {
      url = candidate
      try {
        const u = new URL(candidate)
        host = u.host
        path = u.pathname || '/'
      } catch (_) {}
    } else if (candidate.startsWith('/')) {
      path = candidate
    } else if (candidate) {
      path = `/${candidate.replace(/^\/+/, '')}`
    }
    return { method, url, host, path }
  }

  function handleOpenEndpointInGateway(endpointText = '') {
    collapseSwarmOverlays({ closeDrawer: true })
    const parsed = parseEndpointForGateway(endpointText)
    if (parsed.url || parsed.path) {
      openGatewayPublishFlow({
        caseId: currentCaseId,
        method: parsed.method,
        url: parsed.url,
        host: parsed.host,
        path: parsed.path,
      })
      return
    }
    navigate('gateway')
  }

  function handleOpenAlgoInRELab() {
    collapseSwarmOverlays({ closeDrawer: true })
    openRELab({
      subTab: 'emulate',
      binaryPath: String(session?.target_so || currentCase?.target_so || '').trim(),
      apkPath: effectiveTargetAPK,
      packageName: String(session?.package_name || currentCase?.package_name || '').trim(),
    })
  }

  async function handleExportCallGraphHTML({ html = '', filename = 'cap-callchain.html' } = {}) {
    if (!html) return
    const saveDialog = api()?.SaveTextWithDialog
    if (typeof saveDialog === 'function') {
      try {
        const savedPath = await saveDialog(filename, html)
        if (destroyed) return
        if (savedPath) {
          toast.success(
            translate('callGraph.toast.htmlSaved', {
              path: maskLocalPath(String(savedPath), $privacyConfig, { isDir: false }),
            }),
          )
        }
        return
      } catch (err) {
        if (!destroyed) {
          toast.error(
            translate('callGraph.toast.htmlExportFailed', {
              error: err?.message || String(err),
            }),
          )
        }
        return
      }
    }

    try {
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
      toast.error(
        translate('callGraph.toast.htmlExportFailed', {
          error: err?.message || String(err),
        }),
      )
    }
  }

  function resolveEntryPhase(entry) {
    const p = Number(entry?.phase)
    if (Number.isFinite(p) && p >= 1 && p <= 4) return Math.round(p)
    return getSwarmRoleMeta(entry?.role).phase || 1
  }

  function computeBlackboardPhaseCounts(entries) {
    const counts = { 1: 0, 2: 0, 3: 0, 4: 0 }
    for (const entry of entries || []) {
      const p = resolveEntryPhase(entry)
      if (p >= 1 && p <= 4) {
        counts[p] += 1
      }
    }
    return counts
  }

  function handleSwarm3DNavigateModule(mod) {
    if (!mod) return
    collapseSwarmOverlays({ closeDrawer: true })
    navigate(mod)
  }

  function handleSwarm3DAskCipher(promptText) {
    const cid = currentCaseId
    collapseSwarmOverlays({ closeDrawer: false })
    pendingPlatformCopilotPrompt.set({
      caseId: cid,
      module: 'pipeline',
      prompt: String(promptText || '').trim(),
      ts: Date.now(),
    })
    openAICopilot({ caseId: cid, module: 'pipeline' })
  }

  async function handleSwarm3DBlackboardChanged(ev) {
    await Promise.all([
      ev?.session ? Promise.resolve() : (currentCaseId ? loadAISwarmSession(currentCaseId) : Promise.resolve()),
      refreshRECases(),
    ])
  }

  async function handleSwarm3DRerunPipeline({ roles = [], instruction = '' } = {}) {
    const cid = currentCaseId
    const validRoles = Array.isArray(roles)
      ? roles.map((r) => String(r || '').trim()).filter((r) => SWARM_ROLE_IDS.includes(r))
      : []
    try {
      if ($aiSwarmRunning) {
        if (validRoles.length > 1) {
          await Promise.all(validRoles.map((r) => steerAISwarm(cid, r, instruction)))
        } else {
          const targetRole = validRoles.length === 1 ? validRoles[0] : ''
          await steerAISwarm(cid, targetRole, instruction)
        }
        toast.success(translate('blackboard3d.toast.rerunSteered'))
        return
      }
      const effectiveRoles =
        selectedRoles.length > 0
          ? Array.from(new Set([...selectedRoles, ...validRoles]))
          : lanes.length > 0
            ? Array.from(new Set([...lanes.map((l) => l.role), ...validRoles]))
            : [...SWARM_ROLE_IDS]
      const payload = buildHydratedSwarmRequest({
        case_id: cid,
        case_name: currentCaseName,
        goal: session?.goal ? '' : instruction,
        follow_up: instruction,
        target_roles: validRoles,
        roles: effectiveRoles,
        execution_mode: executionMode,
        intel_policy: normalizeIntelPolicy(intelPolicy),
        max_concurrency: maxConcurrency,
        max_steps_per_agent: maxStepsPerAgent,
        infinite_mode: infiniteMode,
        max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
        role_models: buildRoleModelsPayload(),
        role_tasks: buildRoleTasksPayload(),
        synthesis_profile_id: synthesisProfileId,
        reporter_enabled: reporterEnabled,
        reporter_interval_sec: reporterIntervalSec,
        reporter_profile_id: reporterProfileId,
        skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
        target_apk: overrideAPK || effectiveTargetAPK || '',
        device_serial: overrideDevice || effectiveDeviceSerial || '',
        resume: true,
        locale: $locale,
      })
      await launchAISwarmAsync(payload, {
        onAsyncError: (err) => {
          if (!destroyed) {
            toast.error(
              translate('blackboard3d.toast.rerunFailed', {
                error: err?.message || err,
              }),
            )
          }
        },
      })
      toast.success(
        translate('blackboard3d.toast.rerunStarted', {
          roles: (validRoles.length > 0 ? validRoles : effectiveRoles).join(', '),
        }),
      )
    } catch (err) {
      toast.error(
        translate('blackboard3d.toast.rerunFailed', {
          error: err?.message || err,
        }),
      )
    }
  }

  function selectBlackboardPhaseFilter(nextPhase) {
    bbPhaseFilter = nextPhase
    if (!bbSubmitting && editingEntryId && nextPhase !== 'all') {
      const activeEntry = blackboard.find((entry) => entry.id === editingEntryId)
      if (activeEntry && resolveEntryPhase(activeEntry) !== nextPhase) {
        closeBlackboardEditor()
      }
    }
  }

  function toggleBlackboardPhaseGroup(phase) {
    bbCollapsedPhases = {
      ...bbCollapsedPhases,
      [phase]: !bbCollapsedPhases[phase],
    }
  }

  function toggleRevisionDetails(entryId) {
    if (!entryId) return
    bbExpandedRevisions = {
      ...bbExpandedRevisions,
      [entryId]: !bbExpandedRevisions[entryId],
    }
  }

  function openBlackboardEditor(entry) {
    if (!entry || bbSubmitting) return
    if (editingEntryId === entry.id) {
      closeBlackboardEditor()
      return
    }
    editingEntryId = entry.id
    const normKind = String(entry.kind || 'finding').trim().toLowerCase()
    bbEditKind = SWARM_BLACKBOARD_KINDS.includes(normKind) ? normKind : 'finding'
    bbEditTitle = entry.title || ''
    bbEditValue = entry.value || ''
    bbEditEvidence = entry.evidence || ''
    bbEditReason = ''
    bbEditAutoRerun = true
    const availableLaneRoles = lanes.length > 0 ? lanes.map((l) => l.role) : SWARM_ROLE_IDS
    bbEditRerunRoles = getDefaultRerunRolesForPhase(resolveEntryPhase(entry), availableLaneRoles)
    bbEditValidationError = null
    bbEditLocalHint = ''
  }

  function closeBlackboardEditor() {
    if (bbSubmitting) return
    editingEntryId = ''
    bbEditValidationError = null
    bbEditLocalHint = ''
  }

  function toggleBlackboardRerunRole(roleId) {
    if (bbSubmitting) return
    if (bbEditRerunRoles.includes(roleId)) {
      bbEditRerunRoles = bbEditRerunRoles.filter((id) => id !== roleId)
    } else {
      bbEditRerunRoles = SWARM_ROLE_IDS.filter(
        (id) => id === roleId || bbEditRerunRoles.includes(id),
      )
    }
    if (bbEditLocalHint) bbEditLocalHint = ''
  }

  function handleBlackboardEditorKeydown(e, entry) {
    if (e.key === 'Escape' && !bbSubmitting) {
      e.preventDefault()
      closeBlackboardEditor()
    } else if (e.key === 'Enter' && (e.metaKey || e.ctrlKey) && !bbSubmitting) {
      e.preventDefault()
      handleSubmitBlackboardUpdate(entry)
    }
  }

  async function triggerPostUpdateRerun(rerunRoles, rerunPrompt) {
    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return
    }
    const effectiveGoal = String(goal || session?.goal || '').trim()
    const effectiveRoles =
      selectedRoles.length > 0
        ? selectedRoles
        : lanes.length > 0
          ? lanes.map((l) => l.role)
          : [...SWARM_ROLE_IDS]
    const payload = {
      case_id: currentCaseId,
      case_name: currentCaseName,
      goal: effectiveGoal,
      follow_up: rerunPrompt,
      target_roles: rerunRoles,
      execution_mode: executionMode,
      intel_policy: normalizeIntelPolicy(intelPolicy),
      max_concurrency: maxConcurrency,
      max_steps_per_agent: maxStepsPerAgent,
      infinite_mode: infiniteMode,
      max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
      roles: effectiveRoles,
      role_models: buildRoleModelsPayload(),
      role_tasks: buildRoleTasksPayload(),
      synthesis_profile_id: synthesisProfileId,
      reporter_enabled: reporterEnabled,
      reporter_interval_sec: reporterIntervalSec,
      reporter_profile_id: reporterProfileId,
      skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
      target_apk: overrideAPK || '',
      package_name: '',
      target_so: '',
      device_serial: overrideDevice || '',
      locale: $locale,
      resume: true,
    }
    const onAsyncError = (err) => {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.toast.blackboardRerunFailed', {
            error: err?.message || err,
          }),
        )
      }
    }
    try {
      await launchAISwarmAsync(payload, { onAsyncError })
    } catch (firstErr) {
      const msg = String(firstErr?.message || firstErr || '').toLowerCase()
      if (
        !destroyed &&
        (msg.includes('already running') ||
          msg.includes('in progress') ||
          msg.includes('正在运行'))
      ) {
        await new Promise((resolve) => setTimeout(resolve, 450))
        if (destroyed) return
        try {
          await launchAISwarmAsync(payload, { onAsyncError })
          return
        } catch (retryErr) {
          if (!destroyed) {
            toast.error(
              translate('aiSwarm.toast.blackboardRerunFailed', {
                error: retryErr?.message || retryErr,
              }),
            )
          }
          return
        }
      }
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.toast.blackboardRerunFailed', {
            error: firstErr?.message || firstErr,
          }),
        )
      }
    }
  }

  async function handleSubmitBlackboardUpdate(entry) {
    if (!entry || bbSubmitting) return
    bbEditLocalHint = ''
    bbEditValidationError = null

    const cleanKind = String(bbEditKind || entry.kind || 'finding').trim().toLowerCase()
    const cleanTitle = String(bbEditTitle || '').trim()
    const cleanValue = String(bbEditValue || '').trim()
    const cleanEvidence = String(bbEditEvidence || '').trim()
    const cleanReason = String(bbEditReason || '').trim()

    if (!cleanTitle || !cleanValue) {
      bbEditLocalHint = translate('aiSwarm.blackboard.titleValueRequiredHint')
      return
    }
    if (
      cleanKind === String(entry.kind || 'finding').trim().toLowerCase() &&
      cleanTitle === String(entry.title || '').trim() &&
      cleanValue === String(entry.value || '').trim() &&
      cleanEvidence === String(entry.evidence || '').trim()
    ) {
      bbEditLocalHint = translate('aiSwarm.blackboard.noChangesHint')
      return
    }
    if (!cleanReason) {
      bbEditLocalHint = translate('aiSwarm.blackboard.reasonRequiredHint')
      return
    }
    if (bbEditAutoRerun && bbEditRerunRoles.length === 0) {
      bbEditLocalHint = translate('aiSwarm.blackboard.rerunRolesEmptyHint')
      return
    }

    bbSubmitting = true
    bbSubmittingPhase = 'validating'
    try {
      const res = await updateAISwarmBlackboard({
        case_id: currentCaseId,
        entry_id: entry.id,
        kind: cleanKind,
        title: cleanTitle,
        value: cleanValue,
        evidence: cleanEvidence,
        reason: cleanReason,
        auto_rerun: bbEditAutoRerun,
        rerun_roles: bbEditAutoRerun ? [...bbEditRerunRoles] : [],
        locale: $locale,
      })
      if (destroyed) return

      if (!res.updated || !res.validation?.approved) {
        bbEditValidationError = res.validation
        return
      }

      const score = res.validation?.score ?? 100
      const summary = res.validation?.summary || ''
      const rerunRoles = Array.isArray(res.rerun_roles) ? res.rerun_roles : []
      const shouldRerun = Boolean(bbEditAutoRerun && rerunRoles.length > 0)

      if (shouldRerun) {
        bbSubmittingPhase = 'rerunning'
        const rolesLabel = rerunRoles.map((r) => roleShortLabel(r)).join(', ')
        toast.success(
          summary
            ? translate('aiSwarm.toast.blackboardUpdatedRerunningSummary', {
                score,
                summary,
                roles: rolesLabel,
              })
            : translate('aiSwarm.toast.blackboardUpdatedRerunning', {
                score,
                roles: rolesLabel,
              }),
        )
        editingEntryId = ''
        bbEditValidationError = null
        bbEditLocalHint = ''
        if (res.cancelled) {
          await tick()
        }
        await triggerPostUpdateRerun(rerunRoles, res.rerun_prompt || '')
      } else {
        editingEntryId = ''
        bbEditValidationError = null
        bbEditLocalHint = ''
        if (summary) {
          toast.success(translate('aiSwarm.toast.blackboardUpdated', { score, summary }))
        } else {
          toast.success(translate('aiSwarm.toast.blackboardUpdatedSimple', { score }))
        }
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.toast.blackboardUpdateFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) {
        bbSubmitting = false
        bbSubmittingPhase = ''
      }
    }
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

  function laneGateKind(lane) {
    if (!lane || lane.status === 'running') return ''
    if (lane.status === 'blocked_deps' || lane.gate_status === 'blocked') return 'blocked'
    if (lane.status === 'waiting_deps' || lane.gate_status === 'waiting') return 'waiting'
    return ''
  }

  function laneDepInfo(depRoleId, roleMap) {
    const depLane = roleMap?.get(depRoleId)
    const status = depLane?.status || 'pending'
    return {
      role: depRoleId,
      label: roleShortLabel(depRoleId),
      status,
      completed: status === 'completed',
      variant: statusBadgeVariant(status),
    }
  }

  function laneLiveStatusInfo(lane, activityMap) {
    if (lane.status === 'waiting_deps') {
      const label = formatStatusText('waiting_deps')
      return {
        text: lane.gate_reason || label,
        chipText: label,
        variant: 'info',
        pulse: false,
        isTool: false,
        icon: 'clock',
      }
    }
    if (lane.status === 'blocked_deps') {
      const label = formatStatusText('blocked_deps')
      return {
        text: lane.gate_reason || label,
        chipText: label,
        variant: 'warning',
        pulse: false,
        isTool: false,
        icon: 'alert-triangle',
      }
    }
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
          icon: '',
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
          icon: '',
        }
      }
      return {
        text: $t('aiSwarm.status.thinking'),
        chipText: $t('aiSwarm.status.thinking'),
        variant: 'accent',
        pulse: true,
        isTool: false,
        icon: '',
      }
    }
    const label = formatStatusText(lane.status)
    return {
      text: label,
      chipText: label,
      variant: statusBadgeVariant(lane.status),
      pulse: false,
      isTool: false,
      icon: '',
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
    if (fullscreen && warroomLayout !== 'focus') {
      return true
    }
    return (
      lane.status === 'running' ||
      (Array.isArray(lane.steps) && lane.steps.length > 0 && lane.steps.length <= 4)
    )
  }

  function baseNamePath(rawPath) {
    const clean = String(rawPath || '').trim()
    if (!clean) return ''
    const parts = clean.split(/[\\/]/).filter(Boolean)
    return parts[parts.length - 1] || clean
  }

  function buildBlockerItems(sess, laneList, isRunning) {
    if (!sess || isRunning) return []
    const out = []
    const seen = new Set()
    const rawPending = Array.isArray(sess.pending_questions) ? sess.pending_questions : []
    for (const q of rawPending) {
      if (!q?.role || !q?.question) continue
      seen.add(q.role)
      out.push(q)
    }
    for (const ln of laneList || []) {
      if (!ln?.role || seen.has(ln.role)) continue
      const isPaused = ln.status === 'paused'
      const isErr = ln.status === 'error'
      const isUnproven = ln.verdict === 'unproven' && Boolean(ln.conclusion || ln.error)
      if (isPaused || isErr || isUnproven) {
        const text = String(isErr ? ln.error || ln.conclusion : ln.conclusion || ln.error || '').trim()
        if (!text) continue
        seen.add(ln.role)
        out.push({
          role: ln.role,
          title: ln.title_en || ln.role,
          question: text,
          kind: isPaused ? 'ask_user' : isErr ? 'error' : 'blocker',
          timestamp: ln.completed_at || '',
        })
      }
    }
    return out
  }

  function blockerKindLabel(kind) {
    if (kind === 'ask_user') return $t('aiSwarm.conversation.blockerKindAskUser')
    if (kind === 'error') return $t('aiSwarm.conversation.blockerKindError')
    return $t('aiSwarm.conversation.blockerKindBlocker')
  }

  function blockerKindVariant(kind) {
    if (kind === 'error') return 'danger'
    return 'warning'
  }

  function resolveTargetRolesFromScope(scope) {
    switch (scope) {
      case 'dynamic_downstream':
        return ['dynamic-debugger', 'algo-restorer', 'service-deployer']
      case 'algo_downstream':
        return ['algo-restorer', 'service-deployer']
      case 'static-analyst':
      case 'dynamic-debugger':
      case 'algo-restorer':
      case 'service-deployer':
        return [scope]
      default:
        return []
    }
  }

  function scopeDisplayLabel(scope) {
    switch (scope) {
      case 'dynamic_downstream':
        return translate('aiSwarm.conversation.scopeDynamicDownstream')
      case 'algo_downstream':
        return translate('aiSwarm.conversation.scopeAlgoDownstream')
      case 'static-analyst':
        return translate('aiSwarm.conversation.scopeOnlyStatic')
      case 'dynamic-debugger':
        return translate('aiSwarm.conversation.scopeOnlyDynamic')
      case 'algo-restorer':
        return translate('aiSwarm.conversation.scopeOnlyAlgo')
      case 'service-deployer':
        return translate('aiSwarm.conversation.scopeOnlyDeploy')
      default:
        return translate('aiSwarm.conversation.scopeAll')
    }
  }

  async function focusReplyForRole(roleId, includeDownstream = true) {
    let nextScope = 'all'
    if (roleId === 'dynamic-debugger') {
      nextScope = includeDownstream ? 'dynamic_downstream' : 'dynamic-debugger'
    } else if (roleId === 'algo-restorer') {
      nextScope = includeDownstream ? 'algo_downstream' : 'algo-restorer'
    } else if (roleId === 'static-analyst' || roleId === 'service-deployer') {
      nextScope = roleId
    }
    replyTargetScope = nextScope
    await tick()
    if (followUpInputEl) {
      followUpInputEl.focus()
      followUpInputEl.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' })
    }
    toast.info(
      translate('aiSwarm.conversation.targetScopedHint', { scope: scopeDisplayLabel(nextScope) }),
    )
  }

  async function handlePickAPK() {
    if (pickingAPK || $aiSwarmRunning) return
    pickingAPK = true
    try {
      const picked = await pickAPKFile()
      if (destroyed) return
      if (picked) {
        overrideAPK = picked
        toast.success(
          translate('aiSwarm.conversation.apkPickedToast', { name: baseNamePath(picked) }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.conversation.apkPickFailedToast', { error: err?.message || err }),
        )
      }
    } finally {
      if (!destroyed) pickingAPK = false
    }
  }

  async function refreshAvailableDevices() {
    if (loadingDevices) return
    loadingDevices = true
    try {
      const list = await listConnectedDevices()
      if (!destroyed) {
        availableDevices = list
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.conversation.devicesLoadFailedToast', { error: err?.message || err }),
        )
      }
    } finally {
      if (!destroyed) loadingDevices = false
    }
  }

  async function handleToggleDevicePicker() {
    if ($aiSwarmRunning) return
    devicePickerOpen = !devicePickerOpen
    if (devicePickerOpen) {
      await refreshAvailableDevices()
    }
  }

  function handleSelectDevice(serial) {
    const clean = String(serial || '').trim()
    if (!clean) return
    overrideDevice = clean
    devicePickerOpen = false
    toast.success(translate('aiSwarm.conversation.deviceSwappedToast', { serial: clean }))
  }

  function chatSenderLabel(sender) {
    if (sender === 'agent') return $t('aiSwarm.conversation.senderAgent')
    if (sender === 'system') return $t('aiSwarm.conversation.senderSystem')
    return $t('aiSwarm.conversation.senderUser')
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
        if (fullscreen) {
          intelDockOpen = true
          intelTab = 'briefing'
        }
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
    executionMode = 'adaptive'
  }

  function openAISettings() {
    collapseSwarmOverlays({ closeDrawer: true })
    requestOpenAISettings()
    navigate('settings')
  }

  async function handleRefresh() {
    if (refreshing) return
    refreshing = true
    try {
      await Promise.all([
        refreshAIConfig(),
        refreshRESkills(),
        loadAISwarmSession(currentCaseId),
        loadAISwarmDigest(currentCaseId),
      ])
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

  function buildRoleTasksPayload(overrides = null) {
    const src = overrides && typeof overrides === 'object' ? { ...roleTasks, ...overrides } : roleTasks
    const payload = {}
    for (const roleId of SWARM_ROLE_IDS) {
      const text = String(src?.[roleId] || '').trim()
      if (text) payload[roleId] = text
    }
    return payload
  }

  function handleToggleFullscreen() {
    aiDrawerFullscreen.update((v) => !v)
  }

  async function handlePlanSwarmTasks() {
    if ($aiSwarmRunning || planningSwarmTasks) return null
    const cleanGoal = String(goal || session?.goal || '').trim()
    if (!cleanGoal) {
      const errMsg = translate('aiSwarm.validation.goalRequired')
      toast.error(errMsg)
      return { _error: errMsg }
    }
    const targetRoles = selectedRoles.length > 0 ? [...selectedRoles] : [...SWARM_ROLE_IDS]
    planningSwarmTasks = true
    try {
      const res = await planAISwarmTasks({
        case_id: currentCaseId,
        goal: cleanGoal,
        target_platform: $activeTargetPlatform || '',
        roles: targetRoles,
        target_apk: effectiveTargetAPK,
        package_name: currentCase?.package_name || session?.package_name || '',
        device_serial: effectiveDeviceSerial,
        locale: $locale,
      })
      if (destroyed || !res) return res
      const nextTasks = { ...roleTasks }
      let count = 0
      if (!$aiSwarmRunning && res.role_tasks && typeof res.role_tasks === 'object') {
        for (const rId of SWARM_ROLE_IDS) {
          const tText = String(res.role_tasks[rId] || '').trim()
          if (tText) {
            nextTasks[rId] = tText
            count += 1
          }
        }
        if (count > 0) {
          roleTasks = nextTasks
        }
      }
      if (res.recommended_mode && !$aiSwarmRunning) {
        executionMode = normalizeExecutionMode(res.recommended_mode, executionMode)
      }
      toast.success(
        translate('aiSwarm.toast.planApplied', {
          count: count || targetRoles.length,
          mode: formatExecutionModeLabel(res.recommended_mode || executionMode, translate),
        }),
      )
      return res
    } catch (err) {
      const errMsg = translate('aiSwarm.toast.planFailed', { error: err?.message || err })
      if (!destroyed) {
        toast.error(errMsg)
      }
      return { _error: errMsg }
    } finally {
      planningSwarmTasks = false
    }
  }

  function roleTitleById(roleId, tr) {
    const meta = getSwarmRoleMeta(roleId)
    return tr(meta.titleKey)
  }

  function roleShortById(roleId, tr) {
    const meta = getSwarmRoleMeta(roleId)
    return tr(meta.shortKey)
  }

  async function handlePhaseQuickDispatch(roleId) {
    if (!roleId || phaseDispatchingRole || launching) return
    phaseDispatchingRole = roleId
    try {
      await handleDispatchRole(roleId)
    } finally {
      phaseDispatchingRole = ''
    }
  }

  async function handleDispatchRole(roleId, taskText = '') {
    const cleanRole = String(roleId || '').trim()
    if (!cleanRole || !SWARM_ROLE_IDS.includes(cleanRole)) return
    const cleanTask = String(taskText || roleTasks?.[cleanRole] || '').trim()
    if (cleanTask) {
      roleTasks = { ...roleTasks, [cleanRole]: cleanTask }
    }

    if ($aiSwarmRunning) {
      const directive = cleanTask || String(goal || session?.goal || '').trim()
      if (!directive) {
        toast.info(translate('aiSwarm.steering.emptyHint'))
        return
      }
      try {
        await steerAISwarm(currentCaseId, cleanRole, directive)
        if (!destroyed) {
          toast.success(translate('aiSwarm.toast.roleSteered', { role: roleShortLabel(cleanRole) }))
        }
      } catch (err) {
        if (!destroyed) {
          toast.error(
            translate('aiSwarm.steering.failedToast', { error: err?.message || err }),
          )
        }
      }
      return
    }

    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return
    }
    const effectiveGoal = String(goal || session?.goal || cleanTask || '').trim()
    if (!effectiveGoal) {
      toast.error(translate('aiSwarm.validation.goalRequired'))
      return
    }
    const effectiveRoles =
      selectedRoles.length > 0
        ? Array.from(new Set([...selectedRoles, cleanRole]))
        : [cleanRole]

    try {
      await launchAISwarmAsync(
        {
          case_id: currentCaseId,
          case_name: currentCaseName,
          goal: effectiveGoal,
          follow_up: cleanTask,
          target_roles: [cleanRole],
          execution_mode: executionMode,
          intel_policy: normalizeIntelPolicy(intelPolicy),
          max_concurrency: maxConcurrency,
          max_steps_per_agent: maxStepsPerAgent,
          infinite_mode: infiniteMode,
          max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
          roles: session ? effectiveRoles : [cleanRole],
          role_models: buildRoleModelsPayload(),
          role_tasks: buildRoleTasksPayload(cleanTask ? { [cleanRole]: cleanTask } : null),
          synthesis_profile_id: synthesisProfileId,
          reporter_enabled: reporterEnabled,
          reporter_interval_sec: reporterIntervalSec,
          reporter_profile_id: reporterProfileId,
          skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
          target_apk: overrideAPK || (!session ? currentCase?.target_apk || '' : ''),
          package_name: !session ? currentCase?.package_name || '' : '',
          target_so: !session ? currentCase?.target_so || '' : '',
          device_serial: overrideDevice || '',
          locale: $locale,
          resume: Boolean(session),
        },
        {
          onAsyncError: (err) => {
            if (!destroyed) {
              toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
            }
          },
        },
      )
      if (!destroyed) {
        toast.success(translate('aiSwarm.toast.roleDispatched', { role: roleShortLabel(cleanRole) }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
      }
    }
  }

  async function handleCancelRole(roleId) {
    const cleanRole = String(roleId || '').trim()
    if (!cleanRole) return
    try {
      const stopped = await cancelAISwarmRole(currentCaseId, cleanRole)
      if (destroyed) return
      if (stopped) {
        toast.info(translate('aiSwarm.toast.roleCancelled', { role: roleShortLabel(cleanRole) }))
      } else {
        toast.info(translate('aiSwarm.toast.roleNotRunning', { role: roleShortLabel(cleanRole) }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('aiSwarm.toast.roleCancelFailed', {
            role: roleShortLabel(cleanRole),
            error: err?.message || err,
          }),
        )
      }
    }
  }

  async function handleBroadcastCommand(scope = 'all', message = '') {
    const cleanMsg = String(message || '').trim()
    if (!cleanMsg) return
    const cleanScope = scope && scope !== 'all' && SWARM_ROLE_IDS.includes(scope) ? scope : 'all'

    if ($aiSwarmRunning) {
      try {
        await steerAISwarm(currentCaseId, cleanScope === 'all' ? '' : cleanScope, cleanMsg)
        if (!destroyed) {
          toast.success(
            cleanScope === 'all'
              ? translate('aiSwarm.steering.sentToast')
              : translate('aiSwarm.toast.roleSteered', { role: roleShortLabel(cleanScope) }),
          )
        }
      } catch (err) {
        if (!destroyed) {
          toast.error(translate('aiSwarm.steering.failedToast', { error: err?.message || err }))
        }
      }
      return
    }

    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return
    }
    const effectiveRoles =
      selectedRoles.length > 0
        ? [...selectedRoles]
        : lanes.length > 0
          ? lanes.map((l) => l.role)
          : [...SWARM_ROLE_IDS]
    const targetRoles = cleanScope === 'all' ? effectiveRoles : [cleanScope]

    try {
      await launchAISwarmAsync(
        {
          case_id: currentCaseId,
          case_name: currentCaseName,
          goal: String(goal || session?.goal || cleanMsg).trim(),
          follow_up: cleanMsg,
          target_roles: targetRoles,
          execution_mode: executionMode,
          intel_policy: normalizeIntelPolicy(intelPolicy),
          max_concurrency: maxConcurrency,
          max_steps_per_agent: maxStepsPerAgent,
          infinite_mode: infiniteMode,
          max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
          roles: effectiveRoles,
          role_models: buildRoleModelsPayload(),
          role_tasks: buildRoleTasksPayload(),
          synthesis_profile_id: synthesisProfileId,
          reporter_enabled: reporterEnabled,
          reporter_interval_sec: reporterIntervalSec,
          reporter_profile_id: reporterProfileId,
          skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
          target_apk: overrideAPK || (!session ? currentCase?.target_apk || '' : ''),
          package_name: !session ? currentCase?.package_name || '' : '',
          target_so: !session ? currentCase?.target_so || '' : '',
          device_serial: overrideDevice || '',
          locale: $locale,
          resume: Boolean(session),
        },
        {
          onAsyncError: (err) => {
            if (!destroyed) {
              toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
            }
          },
        },
      )
      if (!destroyed) {
        const scopeLabel =
          cleanScope === 'all'
            ? translate('aiSwarm.conversation.scopeAll')
            : roleShortLabel(cleanScope)
        toast.success(translate('aiSwarm.toast.broadcastDispatched', { scope: scopeLabel }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
      }
    }
  }

  async function handleFocusRole(roleId) {
    const cleanRole = String(roleId || '').trim()
    if (!cleanRole) return
    aiSwarmActiveRoleFilter.set(cleanRole)
    if (fullscreen && (warroomLayout === 'master' || warroomLayout === 'graph')) {
      warroomLayout = 'focus'
    }
    await tick()
    if (typeof document !== 'undefined') {
      const targetEl = document.querySelector(`[data-swarm-lane="${cleanRole}"]`)
      targetEl?.scrollIntoView?.({ block: 'nearest', behavior: 'smooth' })
    }
  }

  function openStageDossier(roleId) {
    const cleanRole = String(roleId || '').trim()
    if (!cleanRole || !SWARM_ROLE_IDS.includes(cleanRole)) return
    dossierRole = cleanRole
  }

  function closeStageDossier() {
    dossierRole = ''
  }

  async function launchCuratedContextPayload(payload, shouldCancelFirst = false) {
    if (shouldCancelFirst) {
      try {
        await cancelAISwarm(currentCaseId)
      } catch (_) {}
      await new Promise((resolve) => setTimeout(resolve, 450))
      if (destroyed) return
    }
    await launchFalsificationPayload(payload)
  }

  function handleDispatchCuratedContext({ targetRoles = [], curatedContext = null } = {}) {
    const validTargets = Array.isArray(targetRoles)
      ? targetRoles.map((r) => String(r || '').trim()).filter((r) => SWARM_ROLE_IDS.includes(r))
      : []
    if (validTargets.length === 0) {
      toast.error(translate('aiSwarm.toast.curatedContextNoTargets'))
      return false
    }
    if (enabledProfiles.length === 0) {
      toast.error(translate('aiSwarm.validation.noEnabledProfile'))
      return false
    }
    if (!api()?.StartAISwarm) {
      toast.error(translate('aiSwarm.toast.backendUnavailable'))
      return false
    }

    const effectiveGoal = String(goal || session?.goal || '').trim()
    const effectiveRoles = Array.from(
      new Set([
        ...(selectedRoles.length > 0
          ? selectedRoles
          : lanes.length > 0
            ? lanes.map((l) => l.role)
            : SWARM_ROLE_IDS),
        ...validTargets,
      ]),
    )
    const noteText = String(curatedContext?.operator_note || '').trim()
    const shouldCancelFirst = Boolean($aiSwarmRunning)

    const payload = {
      case_id: currentCaseId,
      case_name: currentCaseName,
      goal: effectiveGoal,
      follow_up: noteText,
      target_roles: validTargets,
      curated_context: curatedContext,
      execution_mode: executionMode,
      intel_policy: normalizeIntelPolicy(intelPolicy),
      max_concurrency: maxConcurrency,
      max_steps_per_agent: maxStepsPerAgent,
      infinite_mode: infiniteMode,
      max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
      roles: effectiveRoles,
      role_models: buildRoleModelsPayload(),
      role_tasks: buildRoleTasksPayload(),
      synthesis_profile_id: synthesisProfileId,
      reporter_enabled: reporterEnabled,
      reporter_interval_sec: reporterIntervalSec,
      reporter_profile_id: reporterProfileId,
      skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
      target_apk: overrideAPK || '',
      package_name: '',
      target_so: '',
      device_serial: overrideDevice || '',
      locale: $locale,
      resume: true,
    }

    // Close the drawer and toast immediately; StartAISwarm runs until the whole Swarm finishes!
    confirmClear = false
    devicePickerOpen = false
    dossierRole = ''

    const sourceLabel = roleShortById(curatedContext?.source_role || 'static-analyst', translate)
    const targetsLabel = validTargets.map((r) => roleShortById(r, translate)).join(', ')
    const evCount = Array.isArray(curatedContext?.evidence) ? curatedContext.evidence.length : 0
    const artCount = Array.isArray(curatedContext?.artifacts) ? curatedContext.artifacts.length : 0
    const intelCount = Array.isArray(curatedContext?.selected_intel)
      ? curatedContext.selected_intel.length
      : 0
    toast.success(
      intelCount > 0
        ? translate('aiSwarm.toast.curatedContextDispatchedWithIntel', {
            source: sourceLabel,
            roles: targetsLabel,
            ev: evCount,
            art: artCount,
            intel: intelCount,
          })
        : translate('aiSwarm.toast.curatedContextDispatched', {
            source: sourceLabel,
            roles: targetsLabel,
            ev: evCount,
            art: artCount,
          }),
    )

    void launchCuratedContextPayload(payload, shouldCancelFirst)
    return true
  }

  function handleQuickSendFromDossier({ module = '', curatedContext = null } = {}) {
    dossierRole = ''
    const packageName = String(session?.package_name || currentCase?.package_name || '').trim()
    if (module === 'frida') {
      collapseSwarmOverlays({ closeDrawer: true })
      openFridaStudio({
        serial: effectiveDeviceSerial,
        target: packageName,
        leftTab: 'scripts',
      })
      return
    }
    if (module === 'emulate') {
      const selectedBin = Array.isArray(curatedContext?.artifacts)
        ? curatedContext.artifacts.find(
            (a) => a && (a.category === 'binaries' || /\.so$/i.test(a.path || '')),
          )
        : null
      const binaryPath = String(
        selectedBin?.path || session?.target_so || currentCase?.target_so || '',
      ).trim()
      collapseSwarmOverlays({ closeDrawer: true })
      openRELab({
        subTab: 'emulate',
        binaryPath,
        apkPath: effectiveTargetAPK,
        packageName,
      })
      return
    }
    if (module === 'gateway') {
      const evEndpoint = Array.isArray(curatedContext?.evidence)
        ? curatedContext.evidence.find(
            (e) =>
              e &&
              (String(e.kind || '').toLowerCase() === 'endpoint' ||
                String(e.category || '').toLowerCase() === 'endpoints' ||
                /^((GET|POST|PUT|DELETE|PATCH)\s+)?https?:\/\//i.test(String(e.value || '').trim())),
          )
        : null
      const fallbackEndpoint =
        (Array.isArray(synthesis?.verified_endpoints) && synthesis.verified_endpoints[0]) || ''
      handleOpenEndpointInGateway(evEndpoint?.value || fallbackEndpoint)
      return
    }
    if (module === 'blackboard3d') {
      bbSurfaceMode = '3d'
      openSwarmExpandedPane({ type: 'blackboard' })
    }
  }

  async function handleDistillBriefing(caseId = '', loc = '') {
    const res = await distillAISwarmBriefing(caseId || currentCaseId, loc || $locale)
    if (!destroyed && res) {
      const cnt = Array.isArray(res.conclusions) ? Math.min(res.conclusions.length, 5) : 0
      toast.success(translate('swarmDigest.toastDistilled', { count: cnt }))
    }
    return res
  }

  async function handleApplyDigestNextAction(actionText) {
    const clean = String(actionText || '').trim()
    if (!clean) return
    if (fullscreen) {
      if (!masterDeckOpen && warroomLayout !== 'master') {
        masterDeckOpen = true
      }
    } else if (!drawerMasterExpanded) {
      drawerMasterExpanded = true
    }
    masterCommandText = clean
    await tick()
    if (masterConsoleRef?.prefillCommand) {
      await masterConsoleRef.prefillCommand(clean, 'all')
      toast.info(translate('aiSwarm.toast.digestNextApplied'))
      return
    }
    await handleFillRecommendedAction(clean)
  }

  async function handleLaunchSwarm(forceFresh = false) {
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

    const isForceFresh = forceFresh === true
    const shouldResume = !isForceFresh && hasResumableSwarmProgress(session)

    launching = true
    confirmClear = false
    recentSteerFeedback = null
    selectedReportId = ''
    lastReportCount = 0
    briefingUserToggled = false
    briefingExpanded = true
    try {
      const res = await launchAISwarmAsync(
        {
          case_id: currentCaseId,
          case_name: currentCaseName,
          goal: cleanGoal,
          follow_up: '',
          execution_mode: executionMode,
          intel_policy: normalizeIntelPolicy(intelPolicy),
          max_concurrency: maxConcurrency,
          max_steps_per_agent: maxStepsPerAgent,
          infinite_mode: infiniteMode,
          max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
          roles: selectedRoles,
          role_models: buildRoleModelsPayload(),
          role_tasks: buildRoleTasksPayload(),
          synthesis_profile_id: synthesisProfileId,
          reporter_enabled: reporterEnabled,
          reporter_interval_sec: reporterIntervalSec,
          reporter_profile_id: reporterProfileId,
          skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
          target_apk: overrideAPK || currentCase?.target_apk || '',
          package_name: currentCase?.package_name || '',
          target_so: currentCase?.target_so || '',
          device_serial: overrideDevice || '',
          locale: $locale,
          resume: shouldResume,
        },
        {
          onAsyncError: (err) => {
            if (!destroyed) {
              toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
            }
          },
        },
      )
      if (destroyed) return
      const laneCount = Array.isArray(res?.session?.lanes)
        ? res.session.lanes.length
        : selectedRoles.length
      toast.success(
        shouldResume
          ? translate('aiSwarm.toast.resumed')
          : translate('aiSwarm.toast.started', { count: laneCount }),
      )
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
    const targetRoles = resolveTargetRolesFromScope(replyTargetScope)
    const effectiveRoles =
      selectedRoles.length > 0
        ? selectedRoles
        : lanes.length > 0
          ? lanes.map((l) => l.role)
          : [...SWARM_ROLE_IDS]

    resuming = true
    confirmClear = false
    devicePickerOpen = false
    try {
      await launchAISwarmAsync(
        {
          case_id: currentCaseId,
          case_name: currentCaseName,
          goal: effectiveGoal,
          follow_up: cleanFollowUp,
          target_roles: targetRoles,
          execution_mode: executionMode,
          intel_policy: normalizeIntelPolicy(intelPolicy),
          max_concurrency: maxConcurrency,
          max_steps_per_agent: maxStepsPerAgent,
          infinite_mode: infiniteMode,
          max_rounds: infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1,
          roles: effectiveRoles,
          role_models: buildRoleModelsPayload(),
          role_tasks: buildRoleTasksPayload(),
          synthesis_profile_id: synthesisProfileId,
          reporter_enabled: reporterEnabled,
          reporter_interval_sec: reporterIntervalSec,
          reporter_profile_id: reporterProfileId,
          skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
          target_apk: overrideAPK || '',
          package_name: '',
          target_so: '',
          device_serial: overrideDevice || '',
          locale: $locale,
          resume: true,
        },
        {
          onAsyncError: (err) => {
            if (!destroyed) {
              toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
            }
          },
        },
      )
      if (destroyed) return
      followUpInput = ''
      overrideAPK = ''
      overrideDevice = ''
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
      dossierRole = ''
      laneStepsExpanded = {}
      expandedThinking = {}
      expandedOutputs = {}
      followUpInput = ''
      steerInput = ''
      overrideAPK = ''
      overrideDevice = ''
      replyTargetScope = 'all'
      devicePickerOpen = false
      conversationOpen = false
      recentSteerFeedback = null
      workingMemoryOpen = false
      selectedReportId = ''
      lastReportCount = 0
      briefingUserToggled = false
      briefingExpanded = true
      rawBriefingExpanded = false
      masterCommandText = ''
      roleTasks = {
        'static-analyst': '',
        'dynamic-debugger': '',
        'algo-restorer': '',
        'service-deployer': '',
      }
      intelTab = 'briefing'
      sidebarAuditExpanded = false
      sidebarAuditUserToggled = false
      bbPhaseFilter = 'all'
      bbCollapsedPhases = {}
      bbExpandedRevisions = {}
      editingEntryId = ''
      bbEditValidationError = null
      bbEditLocalHint = ''
      bbSubmitting = false
      bbSubmittingPhase = ''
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
    const displayPath = isPath ? maskLocalPath(clean, $privacyConfig, { isDir: false }) : clean
    const msg = isPath
      ? translate('aiSwarm.toast.copiedPath', { path: displayPath })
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
    collapseSwarmOverlays({ closeDrawer: true })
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
    closeSwarmExpandedPane()
    if (typeof unsubSwarmEvent === 'function') {
      unsubSwarmEvent()
      unsubSwarmEvent = null
    }
  })
</script>

<div class="swarm-panel" class:compact class:fullscreen>
  <!-- Top Bar: Fullscreen War-Room Command Ribbon | Compact Context Strip | Standalone Header -->
  {#if fullscreen}
    <div class="warroom-ribbon">
      <div class="warroom-ribbon-left">
        <span
          class="case-pill mono truncate"
          title={currentCaseName || $t('aiSwarm.header.noCase')}
        >
          <Icon name="folder" size={11} />
          <span class="truncate">{currentCaseName || $t('aiSwarm.header.noCase')}</span>
        </span>

        <span
          class="tonal-pill v-{executionModeVariant(activeDisplayMode)} mode-ribbon-pill"
          title={$t('aiSwarm.setup.modeLabel') + ': ' + ribbonModeLabel}
        >
          <Icon name={executionModeIcon(activeDisplayMode)} size={10} />
          <span>{ribbonModeLabel}</span>
        </span>

        {#if effectiveTargetAPKName}
          <span
            class="material-chip mono truncate"
            class:swapped={Boolean(overrideAPK)}
            title={effectiveTargetAPK}
          >
            <Icon name="file-code" size={11} />
            <span class="truncate">{effectiveTargetAPKName}</span>
          </span>
        {/if}

        {#if effectiveDeviceSerial}
          <span
            class="material-chip mono truncate"
            class:swapped={Boolean(overrideDevice)}
            title={effectiveDeviceSerial}
          >
            <Icon name="smartphone" size={11} />
            <span class="truncate">{effectiveDeviceSerial}</span>
          </span>
        {/if}

        {#if session}
          <span class="ribbon-sep" aria-hidden="true"></span>
          <div class="milestone-chips ribbon-milestones" aria-label={$t('aiSwarm.milestones.ariaLabel')}>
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
        {:else if effectiveInfiniteMode}
          <span class="tonal-pill v-accent infinite-strip-badge">
            {$t('aiSwarm.setup.infiniteBadge')}
          </span>
        {/if}
      </div>

      <div class="warroom-ribbon-right">
        <div
          class="warroom-layout-switch"
          role="group"
          aria-label={$t('aiSwarm.warroom.layoutAria')}
        >
          <button
            type="button"
            class="layout-switch-btn"
            class:active={warroomLayout === 'master'}
            title={$t('aiSwarm.warroom.layoutMasterTitle')}
            on:click={() => setWarroomLayout('master')}
          >
            <Icon name="command" size={11} />
            <span>{$t('aiSwarm.warroom.layoutMaster')}</span>
          </button>
          <button
            type="button"
            class="layout-switch-btn"
            class:active={warroomLayout === 'grid-2x2'}
            on:click={() => setWarroomLayout('grid-2x2')}
          >
            <Icon name="layers" size={11} />
            <span>{$t('aiSwarm.warroom.layoutGrid2x2')}</span>
          </button>
          <button
            type="button"
            class="layout-switch-btn"
            class:active={warroomLayout === 'grid-4col'}
            on:click={() => setWarroomLayout('grid-4col')}
          >
            <Icon name="columns" size={11} />
            <span>{$t('aiSwarm.warroom.layoutGrid4Col')}</span>
          </button>
          <button
            type="button"
            class="layout-switch-btn"
            class:active={warroomLayout === 'focus'}
            on:click={() => setWarroomLayout('focus')}
          >
            <Icon name="maximize" size={11} />
            <span>{$t('aiSwarm.warroom.layoutFocus')}</span>
          </button>
          <button
            type="button"
            class="layout-switch-btn"
            class:active={warroomLayout === 'graph'}
            title={$t('aiSwarm.warroom.layoutGraphTitle')}
            on:click={() => setWarroomLayout('graph')}
          >
            <Icon name="git-branch" size={11} />
            <span>{$t('aiSwarm.warroom.layoutGraph')}</span>
          </button>
        </div>

        {#if latestAudit}
          {@const auditTone = auditRibbonTone(latestAudit)}
          <button
            type="button"
            class="strip-btn audit-ribbon-pill tone-{auditTone}"
            class:active={intelDockOpen && intelTab === 'audit'}
            title={$t('aiSwarm.warroom.auditRibbonTitle', {
              score: latestAudit.overall_score,
            })}
            on:click={openAuditInIntelRail}
          >
            <Icon
              name={latestAudit.fixation_risk_level === 'high' ? 'alert-triangle' : 'shield-check'}
              size={11}
            />
            <span class="tabular-nums">
              {latestAudit.fixation_risk_level === 'high'
                ? $t('aiSwarm.warroom.auditRiskPill')
                : $t('aiSwarm.warroom.auditScorePill', { score: latestAudit.overall_score })}
            </span>
            {#if latestAudit.fixation_risk_level === 'high'}
              <span class="audit-status-dot tone-danger" aria-hidden="true"></span>
            {:else if latestAudit.fixation_risk_level === 'moderate'}
              <span class="audit-status-dot tone-warning" aria-hidden="true"></span>
            {:else if latestAudit.overall_verdict === 'verified'}
              <span class="emerald-ready-dot" aria-hidden="true"></span>
            {/if}
          </button>
        {/if}

        {#if showSynthesisSection}
          <button
            type="button"
            class="strip-btn synthesis-ribbon-pill"
            class:active={intelDockOpen && intelTab === 'synthesis'}
            class:ready={Boolean(synthesis)}
            title={$t('aiSwarm.warroom.synthesisReadyTitle')}
            on:click={openSynthesisInIntelRail}
          >
            <Icon name="shield-check" size={12} />
            <span>{$t('aiSwarm.warroom.synthesisReadyPill')}</span>
            {#if synthesis}
              <span class="emerald-ready-dot" aria-hidden="true"></span>
            {:else}
              <span class="mini-spinner" aria-hidden="true"></span>
            {/if}
          </button>
        {/if}

        {#if warroomLayout !== 'master'}
          <button
            type="button"
            class="strip-btn"
            class:active={masterDeckOpen}
            title={$t('aiSwarm.warroom.masterDeckTitle')}
            on:click={() => (masterDeckOpen = !masterDeckOpen)}
          >
            <Icon name="command" size={12} />
            <span>{$t('aiSwarm.warroom.masterDeckBtn')}</span>
          </button>
        {/if}

        {#if hasIntelContent}
          <button
            type="button"
            class="strip-btn intel-toggle-btn"
            class:active={intelDockOpen}
            title={$t('aiSwarm.warroom.intelRailTitle')}
            on:click={() => (intelDockOpen = !intelDockOpen)}
          >
            <Icon name="panel-left" size={12} />
            <span>{$t('aiSwarm.warroom.intelRailBtn')}</span>
            {#if progressReports.length > 0 || blackboard.length > 0}
              <span class="intel-count mono tabular-nums">
                {progressReports.length + blackboard.length}
              </span>
            {/if}
          </button>
        {/if}

        <button
          type="button"
          class="strip-btn"
          class:active={setupExpanded}
          on:click={() => (setupExpanded = !setupExpanded)}
        >
          <span>{$t('aiSwarm.warroom.advancedSetupBtn')}</span>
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
  {:else if compact}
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
        {#if session}
          <button
            type="button"
            class="strip-btn callgraph-strip-btn"
            title={$t('aiSwarm.warroom.openCallGraphTitle')}
            on:click={openCallGraphWarRoom}
          >
            <Icon name="git-branch" size={12} />
            <span>{$t('aiSwarm.warroom.openCallGraph')}</span>
          </button>
        {/if}

        <button
          type="button"
          class="strip-btn"
          class:active={drawerMasterExpanded}
          on:click={() => (drawerMasterExpanded = !drawerMasterExpanded)}
        >
          <Icon name="command" size={11} />
          <span>
            {drawerMasterExpanded
              ? $t('aiSwarm.warroom.drawerMasterHide')
              : $t('aiSwarm.warroom.drawerMasterShow')}
          </span>
        </button>

        <button
          type="button"
          class="strip-btn"
          class:active={setupExpanded}
          on:click={() => (setupExpanded = !setupExpanded)}
        >
          <span>{$t('aiSwarm.warroom.advancedSetupBtn')}</span>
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
          <span class="tonal-pill v-{executionModeVariant(activeDisplayMode)} mode-ribbon-pill">
            <Icon name={executionModeIcon(activeDisplayMode)} size={10} />
            <span>{ribbonModeLabel}</span>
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
        {#if session}
          <Button
            variant="secondary"
            size="xs"
            icon="git-branch"
            title={$t('aiSwarm.warroom.openCallGraphTitle')}
            on:click={openCallGraphWarRoom}
          >
            {$t('aiSwarm.warroom.openCallGraph')}
          </Button>
        {/if}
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
  {#if session && (!fullscreen || workingMemoryOpen)}
    <div
      class="milestone-rail-wrap"
      class:compact-rail={compact}
      class:fullscreen-drawer={fullscreen}
    >
      {#if !fullscreen}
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
      {/if}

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
            <div class="memory-head-actions">
              <button
                type="button"
                class="pane-zoom-btn"
                title={$t('aiSwarm.zoom.expandTooltip')}
                aria-label={$t('aiSwarm.zoom.expandPaneAria', {
                  pane: $t('aiSwarm.zoom.switcher.memory'),
                })}
                on:click={() => openSwarmExpandedPane({ type: 'memory' })}
              >
                <Icon name="maximize" size={11} />
              </button>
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

  <!-- Scrollable Content Area (Sidebar) / Bounded War-Room Shell (Fullscreen) -->
  <div class="swarm-body">
    {#if enabledProfiles.length === 0}
      <div class="no-profile-banner" class:fullscreen-banner={fullscreen}>
        <Icon name="alert-triangle" size={14} />
        <span class="banner-text">{$t('aiSwarm.header.noProfileBanner')}</span>
        <Button variant="primary" size="xs" icon="settings" on:click={openAISettings}>
          {$t('aiSwarm.header.configureAI')}
        </Button>
      </div>
    {/if}

    {#if !fullscreen}
      {#if drawerMasterExpanded}
        <div class="drawer-master-wrap">
          <AISwarmMasterConsole
            bind:this={masterConsoleRef}
            compact={true}
            fullscreen={false}
            caseId={currentCaseId}
            caseName={currentCaseName}
            {session}
            {lanes}
            running={$aiSwarmRunning}
            {launching}
            {stopping}
            bind:goal
            bind:executionMode
            bind:infiniteMode
            bind:maxConcurrency
            bind:selectedRoles
            bind:roleModels
            bind:roleTasks
            bind:intelPolicy
            bind:commandText={masterCommandText}
            {enabledProfiles}
            activeBreakthrough={$breakthroughDossier}
            targetAPKName={effectiveTargetAPKName}
            deviceSerial={effectiveDeviceSerial}
            onLaunchAll={handleLaunchSwarm}
            onLaunchFresh={() => handleLaunchSwarm(true)}
            onCancelAll={handleStopAll}
            onPlanTasks={handlePlanSwarmTasks}
            onDispatchRole={handleDispatchRole}
            onCancelRole={handleCancelRole}
            onBroadcastCommand={handleBroadcastCommand}
            onFocusRole={handleFocusRole}
            onInspectStage={openStageDossier}
            onOpenFullscreen={handleToggleFullscreen}
            onPickAPK={handlePickAPK}
            onToggleDevicePicker={handleToggleDevicePicker}
          />
        </div>
      {:else}
        <button
          type="button"
          class="drawer-master-collapsed-bar"
          on:click={() => (drawerMasterExpanded = true)}
        >
          <span class="drawer-master-collapsed-left">
            <Icon name="command" size={12} />
            <span>{$t('swarmMaster.header.title')}</span>
          </span>
          <span class="drawer-master-collapsed-right">
            <span>{$t('aiSwarm.warroom.drawerMasterShow')}</span>
            <Icon name="chevron-down" size={12} />
          </span>
        </button>
      {/if}
    {/if}

    <!-- Section 1: Expert 4-Role Swarm Setup (In compact/fullscreen mode, only shown when expanded via top strip) -->
    {#if !compact || setupExpanded}
      <section
        class="surface-section setup-section"
        class:collapsed={!compact && !setupExpanded}
        class:fullscreen-drawer={fullscreen}
        class:no-session={fullscreen && !session}
      >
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
                <div class="segmented mode-segmented">
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'oneshot'}
                    disabled={$aiSwarmRunning}
                    on:click={() => selectSetupExecutionMode('oneshot')}
                  >
                    <Icon name="sparkles" size={11} />
                    <span>{$t('aiSwarm.setup.modeOneShot')}</span>
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'adaptive'}
                    disabled={$aiSwarmRunning}
                    on:click={() => selectSetupExecutionMode('adaptive')}
                  >
                    <Icon name="git-branch" size={11} />
                    <span>{$t('aiSwarm.setup.modeAdaptive')}</span>
                    <span class="seg-rec-badge">{$t('aiSwarm.setup.modeRecommended')}</span>
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'staged'}
                    disabled={$aiSwarmRunning}
                    on:click={() => selectSetupExecutionMode('staged')}
                  >
                    <Icon name="layers" size={11} />
                    <span>{$t('aiSwarm.setup.modeStaged')}</span>
                  </button>
                  <button
                    type="button"
                    class="seg-btn"
                    class:active={executionMode === 'concurrent'}
                    disabled={$aiSwarmRunning}
                    on:click={() => selectSetupExecutionMode('concurrent')}
                  >
                    <Icon name="zap" size={11} />
                    <span>{$t('aiSwarm.setup.modeConcurrent')}</span>
                  </button>
                </div>
                <span class="mode-hint" class:mode-hint-warn={executionMode === 'concurrent'}>
                  {#if executionMode === 'concurrent'}
                    <Icon name="alert-triangle" size={11} />
                  {/if}
                  <span>
                    {executionMode === 'oneshot'
                      ? $t('aiSwarm.setup.modeOneShotHint')
                      : executionMode === 'adaptive'
                        ? $t('aiSwarm.setup.modeAdaptiveHint')
                        : executionMode === 'staged'
                          ? $t('aiSwarm.setup.modeStagedHint')
                          : $t('aiSwarm.setup.modeConcurrentHint')}
                  </span>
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
                  on:click={() => handleLaunchSwarm(false)}
                >
                  {launching ? $t('aiSwarm.setup.launching') : $t('aiSwarm.setup.launchBtn')}
                </Button>
              </div>
            </div>
          </div>
        {/if}
      </section>
    {/if}

    <!-- Human-in-the-Loop Blocker / Pending Questions Banner (Sidebar Mode: sits above Intel + Lanes in flow) -->
    {#if showBlockerBanner && !fullscreen}
      <section class="blocker-banner" aria-label={$t('aiSwarm.conversation.blockerBannerTitle')}>
        <div class="blocker-banner-head">
          <span class="blocker-banner-title">
            <Icon name="alert-triangle" size={13} />
            <span>{$t('aiSwarm.conversation.blockerBannerTitle')}</span>
          </span>
          <span class="tonal-pill v-warning mono tabular-nums">
            {$t('aiSwarm.conversation.blockerCount', { count: blockerItems.length })}
          </span>
        </div>

        <div class="blocker-items-list">
          {#each blockerItems as item (`blocker-${item.role}`)}
            {@const bMeta = getSwarmRoleMeta(item.role)}
            <div class="blocker-item-row">
              <div class="blocker-item-main">
                <div class="blocker-item-meta">
                  <span class="role-badge tone-{bMeta.tone}">
                    <span class="mono">{bMeta.phaseLabel}</span>
                    <Icon name={bMeta.icon} size={11} />
                    <span>{roleShortLabel(item.role)}</span>
                  </span>
                  <span class="tonal-pill v-{blockerKindVariant(item.kind)}">
                    {blockerKindLabel(item.kind)}
                  </span>
                </div>
                <p class="blocker-item-question">{item.question}</p>
              </div>
              <button
                type="button"
                class="blocker-reply-btn"
                on:click={() => focusReplyForRole(item.role, true)}
              >
                <Icon name="send" size={11} />
                <span>{$t('aiSwarm.conversation.replyToSpecialistBtn')}</span>
              </button>
            </div>
          {/each}
        </div>
      </section>
    {/if}

    <!-- Discovered Community Intel Leads Compact Banner -->
    {#if sessionIntelLeads.length > 0}
      <section class="intel-leads-banner" class:fullscreen-banner={fullscreen} aria-label={$t('oneShotIntel.leadsBanner.title')}>
        <div class="intel-leads-head">
          <div class="intel-leads-title-wrap">
            <Icon name="globe" size={13} />
            <span class="intel-leads-title">{$t('oneShotIntel.leadsBanner.title')}</span>
            <span class="tonal-pill v-info mono tabular-nums">
              {$t('oneShotIntel.leadsBanner.count', { count: sessionIntelLeads.length })}
            </span>
          </div>

          {#if !intelLeadsExpanded}
            <div class="intel-leads-inline-chips">
              {#each sessionIntelLeads.slice(0, 3) as lead (lead.id || lead.url)}
                {@const sMeta = getIntelSourceMeta(lead.source)}
                <span class="intel-lead-chip tone-{sMeta.tone}" title={maskPathsInText(lead.title, $privacyConfig)}>
                  <Icon name={sMeta.icon} size={10} />
                  <span class="truncate">{maskPathsInText(lead.title, $privacyConfig)}</span>
                </span>
              {/each}
            </div>
          {/if}

          <button
            type="button"
            class="intel-leads-toggle-btn"
            aria-expanded={intelLeadsExpanded}
            on:click={() => (intelLeadsExpanded = !intelLeadsExpanded)}
          >
            <span>
              {intelLeadsExpanded
                ? $t('oneShotIntel.leadsBanner.collapse')
                : $t('oneShotIntel.leadsBanner.expand')}
            </span>
            <Icon name={intelLeadsExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
          </button>
        </div>

        {#if intelLeadsExpanded}
          <div class="intel-leads-list">
            {#each sessionIntelLeads as lead (lead.id || lead.url)}
              {@const sMeta = getIntelSourceMeta(lead.source)}
              {@const relPct = formatIntelRelevancePct(lead.relevance)}
              {@const docState = lead.url ? intelLeadDocCache[lead.url] : null}
              {@const docOpen = Boolean(lead.url && intelLeadDocUrl === lead.url)}

              <div class="intel-lead-row">
                <div class="intel-lead-row-top">
                  <div class="intel-lead-main">
                    <div class="intel-lead-meta-line">
                      <span class="intel-lead-src tone-{sMeta.tone}">
                        <Icon name={sMeta.icon} size={10} />
                        <span>{$t(sMeta.labelKey)}</span>
                      </span>
                      <span class="intel-lead-name">{maskPathsInText(lead.title, $privacyConfig)}</span>
                      {#if lead.stars > 0}
                        <span class="tonal-pill v-neutral mono tabular-nums">
                          {$t('oneShotIntel.card.starsLabel', { count: lead.stars })}
                        </span>
                      {/if}
                      {#if lead.language}
                        <span class="tonal-pill v-neutral mono">{lead.language}</span>
                      {/if}
                      {#if relPct > 0}
                        <span class="tonal-pill v-accent mono tabular-nums">{relPct}%</span>
                      {/if}
                    </div>
                    {#if lead.summary || lead.snippet}
                      <p class="intel-lead-summary">
                        {maskPathsInText(lead.summary || lead.snippet, $privacyConfig)}
                      </p>
                    {/if}
                    {#if isSafeExternalUrl(lead.url)}
                      <span class="intel-lead-url mono truncate" title={lead.url}>{lead.url}</span>
                    {/if}
                  </div>

                  {#if lead.url}
                    <div class="intel-lead-actions">
                      <button
                        type="button"
                        class="intel-lead-btn"
                        on:click={() => copyToClipboard(lead.url, $t('oneShotIntel.leadsBanner.copyUrl'))}
                      >
                        <Icon name="copy" size={10} />
                        <span>{$t('oneShotIntel.leadsBanner.copyUrl')}</span>
                      </button>
                      <button
                        type="button"
                        class="intel-lead-btn"
                        class:active={docOpen}
                        disabled={Boolean(docState?.loading)}
                        on:click={() => handleInspectLeadDoc(lead)}
                      >
                        <Icon name={docOpen ? 'eye-off' : 'eye'} size={10} />
                        <span>
                          {docState?.loading
                            ? $t('oneShotIntel.leadsBanner.loadingDoc')
                            : docOpen
                              ? $t('oneShotIntel.leadsBanner.closeDoc')
                              : $t('oneShotIntel.leadsBanner.inspectDoc')}
                        </span>
                      </button>
                    </div>
                  {/if}
                </div>

                {#if docOpen}
                  <div class="intel-lead-doc-box">
                    {#if docState?.loading}
                      <span class="intel-lead-doc-note">{$t('oneShotIntel.leadsBanner.loadingDoc')}</span>
                    {:else if docState?.error}
                      <span class="intel-lead-doc-error">{maskPathsInText(docState.error, $privacyConfig)}</span>
                    {:else if docState?.data}
                      {#if docState.data.truncated}
                        <span class="tonal-pill v-warning mono">
                          {$t('oneShotIntel.leadsBanner.docTruncated', {
                            bytes: formatBytes(docState.data.bytes_read || 0),
                          })}
                        </span>
                      {/if}
                      <pre class="intel-lead-doc-pre mono">{maskPathsInText(
                          docState.data.content || '',
                          $privacyConfig,
                        )}</pre>
                    {/if}
                  </div>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </section>
    {/if}

    <!-- Unified Workspace Split: vertical stack in sidebar mode, War-Room Left Master Rail + Multi-Agent Grid + 4-Tab Right Intel Rail in fullscreen -->
    <div
      class="workspace-split"
      class:warroom-split={fullscreen}
      class:intel-closed={fullscreen && !showIntelColumn}
    >
      {#if fullscreen && masterDeckOpen && warroomLayout !== 'master'}
        <aside
          class="workspace-master-rail"
          aria-label={$t('swarmMaster.header.title')}
        >
          <AISwarmMasterConsole
            bind:this={masterConsoleRef}
            compact={true}
            fullscreen={true}
            caseId={currentCaseId}
            caseName={currentCaseName}
            {session}
            {lanes}
            running={$aiSwarmRunning}
            {launching}
            {stopping}
            bind:goal
            bind:executionMode
            bind:infiniteMode
            bind:maxConcurrency
            bind:selectedRoles
            bind:roleModels
            bind:roleTasks
            bind:intelPolicy
            bind:commandText={masterCommandText}
            {enabledProfiles}
            activeBreakthrough={$breakthroughDossier}
            targetAPKName={effectiveTargetAPKName}
            deviceSerial={effectiveDeviceSerial}
            onLaunchAll={handleLaunchSwarm}
            onLaunchFresh={() => handleLaunchSwarm(true)}
            onCancelAll={handleStopAll}
            onPlanTasks={handlePlanSwarmTasks}
            onDispatchRole={handleDispatchRole}
            onCancelRole={handleCancelRole}
            onBroadcastCommand={handleBroadcastCommand}
            onFocusRole={handleFocusRole}
            onInspectStage={openStageDossier}
            onOpenFullscreen={handleToggleFullscreen}
            onPickAPK={handlePickAPK}
            onToggleDevicePicker={handleToggleDevicePicker}
          />
        </aside>
      {/if}

      <aside
        class="workspace-intel"
        class:warroom-intel-rail={fullscreen}
        class:intel-hidden={fullscreen && !showIntelColumn}
      >
        {#if fullscreen}
          <div
            class="intel-rail-tabs"
            role="tablist"
            aria-label={$t('aiSwarm.warroom.intelTabsAria')}
          >
            <button
              type="button"
              role="tab"
              aria-selected={intelTab === 'briefing'}
              class="intel-rail-tab"
              class:active={intelTab === 'briefing'}
              title={$t('aiSwarm.warroom.intelTabBriefing')}
              on:click={() => (intelTab = 'briefing')}
            >
              <Icon name="radar" size={11} />
              <span class="truncate">{$t('aiSwarm.warroom.intelTabBriefing')}</span>
              {#if progressReports.length > 0}
                <span class="intel-tab-count mono tabular-nums">{progressReports.length}</span>
              {/if}
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={intelTab === 'blackboard'}
              class="intel-rail-tab"
              class:active={intelTab === 'blackboard'}
              title={$t('aiSwarm.warroom.intelTabBlackboard')}
              on:click={() => (intelTab = 'blackboard')}
            >
              <Icon name="database" size={11} />
              <span class="truncate">{$t('aiSwarm.warroom.intelTabBlackboard')}</span>
              <span class="intel-tab-count mono tabular-nums">({blackboard.length})</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={intelTab === 'synthesis'}
              class="intel-rail-tab"
              class:active={intelTab === 'synthesis'}
              title={$t('aiSwarm.warroom.intelTabSynthesis')}
              on:click={() => (intelTab = 'synthesis')}
            >
              <Icon name="file-text" size={11} />
              <span class="truncate">{$t('aiSwarm.warroom.intelTabSynthesis')}</span>
              {#if synthesis}
                <span class="emerald-ready-dot" aria-hidden="true"></span>
              {:else if showSynthesisSection}
                <span class="mini-spinner" aria-hidden="true"></span>
              {/if}
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={intelTab === 'audit'}
              class="intel-rail-tab"
              class:active={intelTab === 'audit'}
              title={$t('aiSwarm.warroom.intelTabAudit')}
              on:click={() => (intelTab = 'audit')}
            >
              <Icon
                name={latestAudit?.fixation_risk_level === 'high' ? 'alert-triangle' : 'shield-check'}
                size={11}
              />
              <span class="truncate">{$t('aiSwarm.warroom.intelTabAudit')}</span>
              {#if latestAudit?.fixation_risk_level === 'high'}
                <span class="audit-status-dot tone-danger" aria-hidden="true"></span>
              {:else if latestAudit?.fixation_risk_level === 'moderate'}
                <span class="audit-status-dot tone-warning" aria-hidden="true"></span>
              {:else if latestAudit?.overall_verdict === 'verified'}
                <span class="emerald-ready-dot" aria-hidden="true"></span>
              {/if}
            </button>
          </div>
        {/if}

        <div class:intel-rail-scroll={fullscreen} class:sidebar-intel-stack={!fullscreen}>
    <!-- Live 3D Sidecar Progress Briefing Section (<= 5 Distilled Conclusions First, Raw Feed Collapsed) -->
    {#if showBriefingSection && (!fullscreen || intelTab === 'briefing')}
      <div class="briefing-stack">
        <AISwarmDigestCard
          caseId={currentCaseId}
          digest={$aiSwarmDigest}
          loading={$aiSwarmDistilling}
          running={$aiSwarmRunning}
          compact={!fullscreen}
          autoLoad={false}
          onDistill={handleDistillBriefing}
          onApplyNextAction={handleApplyDigestNextAction}
          onCopyText={handleCopyText}
        />

        <section
          class="surface-section briefing-section"
          aria-label={$t('aiSwarm.reporter.ariaLabel')}
        >
          <div class="raw-briefing-bar">
            <button
              type="button"
              class="raw-briefing-toggle"
              aria-expanded={rawBriefingExpanded}
              on:click={() => (rawBriefingExpanded = !rawBriefingExpanded)}
            >
              <Icon name={rawBriefingExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
              <span>
                {rawBriefingExpanded
                  ? $t('aiSwarm.reporter.rawFeedCollapse', { count: progressReports.length })
                  : $t('aiSwarm.reporter.rawFeedExpand', { count: progressReports.length })}
              </span>
            </button>

            <div class="raw-briefing-actions">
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

              <button
                type="button"
                class="pane-zoom-btn"
                title={$t('aiSwarm.zoom.expandTooltip')}
                aria-label={$t('aiSwarm.zoom.expandPaneAria', {
                  pane: $t('aiSwarm.zoom.switcher.briefing'),
                })}
                on:click={() => openSwarmExpandedPane({ type: 'briefing' })}
              >
                <Icon name="maximize" size={11} />
              </button>
            </div>
          </div>

          {#if rawBriefingExpanded}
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

            {#if activeReport && !fullscreen}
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

            <button
              type="button"
              class="pane-zoom-btn"
              title={$t('aiSwarm.zoom.expandTooltip')}
              aria-label={$t('aiSwarm.zoom.expandPaneAria', {
                pane: $t('aiSwarm.zoom.switcher.briefing'),
              })}
              on:click={() => openSwarmExpandedPane({ type: 'briefing' })}
            >
              <Icon name="maximize" size={11} />
            </button>
          </div>
        </div>

        {#if activeReport && (briefingExpanded || fullscreen)}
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
          {/if}
        </section>
      </div>
    {/if}

    <!-- Section 2: Compact Scannable Shared Evidence Blackboard (Phase-Filtered & Reason-Validated Editor) -->
    {#if (!fullscreen && (session || blackboard.length > 0)) || (fullscreen && intelTab === 'blackboard')}
      <section class="surface-section blackboard-section" class:in-intel-rail={fullscreen}>
        <div class="section-bar">
          <div class="section-bar-left">
            <Icon name="database" size={13} />
            <span class="section-title">{$t('aiSwarm.blackboard.title')}</span>
            <span class="count-pill mono tabular-nums">{blackboard.length}</span>
          </div>
          <div class="section-bar-right">
            <div
              class="bb-view-toggle bb-surface-toggle"
              role="group"
              aria-label={$t('aiSwarm.blackboard.surfaceModeAria')}
            >
              <button
                type="button"
                class="bb-view-btn"
                class:active={bbSurfaceMode === 'list'}
                aria-pressed={bbSurfaceMode === 'list'}
                on:click={() => (bbSurfaceMode = 'list')}
              >
                <Icon name="list" size={10} />
                <span>{$t('aiSwarm.blackboard.surfaceList')}</span>
              </button>
              <button
                type="button"
                class="bb-view-btn"
                class:active={bbSurfaceMode === '3d'}
                aria-pressed={bbSurfaceMode === '3d'}
                on:click={() => {
                  bbSurfaceMode = '3d'
                  blackboardExpanded = true
                }}
              >
                <Icon name="layers" size={10} />
                <span>{$t('aiSwarm.blackboard.surface3D')}</span>
              </button>
            </div>
            {#if !fullscreen}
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
            {/if}
            <button
              type="button"
              class="pane-zoom-btn"
              title={$t('aiSwarm.zoom.expandTooltip')}
              aria-label={$t('aiSwarm.zoom.expandPaneAria', {
                pane: $t('aiSwarm.zoom.switcher.blackboard'),
              })}
              on:click={() => openSwarmExpandedPane({ type: 'blackboard' })}
            >
              <Icon name="maximize" size={11} />
            </button>
          </div>
        </div>

        {#if blackboardExpanded || fullscreen}
          {#if bbSurfaceMode === '3d'}
            {#if expandedPane?.type === 'blackboard'}
              <div class="bb-3d-embed-wrap bb-3d-zoomed-placeholder" class:is-fullscreen-rail={fullscreen}>
                <Icon name="layers" size={18} />
                <span>{$t('aiSwarm.zoom.switcher.blackboard')}</span>
              </div>
            {:else}
              <div class="bb-3d-embed-wrap" class:is-fullscreen-rail={fullscreen}>
                <CaseBlackboard3D
                  caseId={currentCaseId}
                  {blackboard}
                  artifacts={caseArtifacts}
                  notes={caseNotes}
                  swarmRunning={$aiSwarmRunning}
                  compact={true}
                  onBlackboardChanged={handleSwarm3DBlackboardChanged}
                  onRerunPipeline={handleSwarm3DRerunPipeline}
                  onAskCipher={handleSwarm3DAskCipher}
                  onNavigateModule={handleSwarm3DNavigateModule}
                />
              </div>
            {/if}
          {:else if blackboard.length === 0}
            <p class="blackboard-empty">{$t('aiSwarm.blackboard.empty')}</p>
          {:else}
            <!-- Phase Filter Strip + View Grouping Toggle -->
            <div class="bb-controls-bar">
              <div
                class="bb-phase-strip"
                role="tablist"
                aria-label={$t('aiSwarm.blackboard.phaseFilterAria')}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={bbPhaseFilter === 'all'}
                  class="bb-phase-chip"
                  class:active={bbPhaseFilter === 'all'}
                  on:click={() => selectBlackboardPhaseFilter('all')}
                >
                  <span>{$t('aiSwarm.blackboard.filterAll')}</span>
                  <span class="bb-phase-count mono tabular-nums">({blackboard.length})</span>
                </button>

                {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                  {@const phaseCount = bbPhaseCounts[roleMeta.phase] || 0}
                  <button
                    type="button"
                    role="tab"
                    aria-selected={bbPhaseFilter === roleMeta.phase}
                    class="bb-phase-chip"
                    class:active={bbPhaseFilter === roleMeta.phase}
                    class:is-empty={phaseCount === 0}
                    on:click={() => selectBlackboardPhaseFilter(roleMeta.phase)}
                  >
                    <span class="bb-phase-dot tone-{roleMeta.tone}" aria-hidden="true"></span>
                    <span>{$t(roleMeta.shortKey)}</span>
                    <span class="bb-phase-count mono tabular-nums">({phaseCount})</span>
                  </button>
                {/each}
              </div>

              {#if bbPhaseFilter === 'all'}
                <div class="bb-view-row">
                  <div
                    class="bb-view-toggle"
                    role="group"
                    aria-label={$t('aiSwarm.blackboard.viewModeAria')}
                  >
                    <button
                      type="button"
                      class="bb-view-btn"
                      class:active={bbViewMode === 'grouped'}
                      aria-pressed={bbViewMode === 'grouped'}
                      on:click={() => (bbViewMode = 'grouped')}
                    >
                      <Icon name="layers" size={10} />
                      <span>{$t('aiSwarm.blackboard.viewGrouped')}</span>
                    </button>
                    <button
                      type="button"
                      class="bb-view-btn"
                      class:active={bbViewMode === 'timeline'}
                      aria-pressed={bbViewMode === 'timeline'}
                      on:click={() => (bbViewMode = 'timeline')}
                    >
                      <Icon name="clock" size={10} />
                      <span>{$t('aiSwarm.blackboard.viewTimeline')}</span>
                    </button>
                  </div>
                </div>
              {/if}
            </div>

            {#if bbDisplayGroups.length === 0}
              <p class="blackboard-empty">{$t('aiSwarm.blackboard.phaseEmpty')}</p>
            {:else}
              <div
                class="blackboard-feed"
                class:rail-feed={fullscreen}
                class:has-editor={Boolean(editingEntryId)}
                use:autoScrollLatest={{
                  key: blackboard.length,
                  onMount: false,
                  enabled:
                    $aiSwarmRunning &&
                    !editingEntryId &&
                    bbPhaseFilter === 'all' &&
                    bbViewMode === 'timeline',
                }}
              >
                {#each bbDisplayGroups as group (group.key)}
                  {@const isGroupCollapsed = group.showHeader && Boolean(bbCollapsedPhases[group.phase])}
                  <div class="bb-group-block" class:has-header={group.showHeader}>
                    {#if group.showHeader}
                      <button
                        type="button"
                        class="bb-phase-group-head"
                        aria-expanded={!isGroupCollapsed}
                        on:click={() => toggleBlackboardPhaseGroup(group.phase)}
                      >
                        <Icon name={isGroupCollapsed ? 'chevron-right' : 'chevron-down'} size={12} />
                        <span class="role-icon-inline tone-{group.roleMeta.tone}">
                          <Icon name={group.roleMeta.icon} size={11} />
                        </span>
                        <span class="bb-phase-group-title truncate">
                          {$t('aiSwarm.blackboard.phaseGroupHeader', {
                            num: group.phaseLabel,
                            title: $t(`aiSwarm.blackboard.phaseTitles.${group.roleMeta.phaseKey}`),
                          })}
                        </span>
                        <span class="count-pill mono tabular-nums">{group.entries.length}</span>
                      </button>
                    {/if}

                    {#if !isGroupCollapsed}
                      {#each group.entries as entry (entry.id)}
                        {@const isEditing = editingEntryId === entry.id}
                        {@const hasRevision = Number(entry.revision) > 0}
                        {@const revOpen = Boolean(bbExpandedRevisions[entry.id])}
                        <div class="bb-row" class:is-editing={isEditing} class:is-revised={hasRevision}>
                          <div class="bb-row-top">
                            <span class="tonal-pill v-{blackboardKindVariant(entry.kind)}">
                              {formatKindLabel(entry.kind, $t)}
                            </span>
                            {#if !group.showHeader}
                              <span class="bb-role-tag">{roleShortLabel(entry.role)}</span>
                            {/if}
                            <span class="bb-title" title={entry.title}>{entry.title}</span>
                            <div class="bb-row-right">
                              {#if entry.timestamp}
                                <span class="bb-time mono tabular-nums">{formatTime(entry.timestamp)}</span>
                              {/if}
                              <button
                                type="button"
                                class="bb-edit-btn"
                                class:active={isEditing}
                                disabled={bbSubmitting && !isEditing}
                                title={$t('aiSwarm.blackboard.editBtnTitle')}
                                aria-label={$t('aiSwarm.blackboard.editBtnTitle')}
                                aria-expanded={isEditing}
                                on:click={() => openBlackboardEditor(entry)}
                              >
                                <Icon name="edit" size={11} />
                                <span>{$t('aiSwarm.blackboard.editBtn')}</span>
                              </button>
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

                          {#if hasRevision}
                            <div class="bb-rev-strip">
                              <button
                                type="button"
                                class="bb-rev-pill"
                                class:open={revOpen}
                                aria-expanded={revOpen}
                                title={$t('aiSwarm.blackboard.revisionBadgeTitle')}
                                on:click={() => toggleRevisionDetails(entry.id)}
                              >
                                <Icon name="shield-check" size={10} />
                                <span class="tabular-nums">
                                  {$t('aiSwarm.blackboard.revisionBadge', { rev: entry.revision })}
                                </span>
                                <Icon name={revOpen ? 'chevron-up' : 'chevron-down'} size={10} />
                              </button>
                              {#if entry.updated_by === 'user'}
                                <span class="bb-rev-author">{$t('aiSwarm.blackboard.updatedByUser')}</span>
                              {/if}
                              {#if entry.updated_at}
                                <span class="bb-rev-time mono tabular-nums">{formatTime(entry.updated_at)}</span>
                              {/if}
                            </div>

                            {#if revOpen}
                              <div class="bb-rev-drawer">
                                {#if entry.previous_value}
                                  <div class="bb-rev-field">
                                    <span class="bb-rev-label">{$t('aiSwarm.blackboard.previousValueLabel')}</span>
                                    <code class="bb-rev-prev mono">{entry.previous_value}</code>
                                  </div>
                                {/if}
                                {#if entry.update_reason}
                                  <div class="bb-rev-field">
                                    <span class="bb-rev-label">{$t('aiSwarm.blackboard.reasonLabel')}</span>
                                    <p class="bb-rev-copy">{entry.update_reason}</p>
                                  </div>
                                {/if}
                                {#if entry.validation_summary}
                                  <div class="bb-rev-field">
                                    <span class="bb-rev-label">{$t('aiSwarm.blackboard.validatorSummaryLabel')}</span>
                                    <p class="bb-rev-summary">{entry.validation_summary}</p>
                                  </div>
                                {/if}
                                {#if Array.isArray(entry.history) && entry.history.length > 0}
                                  <div class="bb-rev-history">
                                    <span class="bb-rev-label">
                                      {$t('aiSwarm.blackboard.historyTitle', { count: entry.history.length })}
                                    </span>
                                    <div class="bb-rev-history-list">
                                      {#each entry.history as hist, hIdx (`${entry.id}-h-${hist.revision}-${hIdx}`)}
                                        <div class="bb-rev-history-item">
                                          <div class="bb-rev-history-meta mono tabular-nums">
                                            <span class="bb-rev-hist-ver">v{hist.revision}</span>
                                            {#if hist.validation_score > 0}
                                              <span class="bb-rev-hist-score">
                                                {$t('aiSwarm.blackboard.historyScore', { score: hist.validation_score })}
                                              </span>
                                            {/if}
                                            {#if hist.timestamp}
                                              <span class="bb-rev-hist-time">{formatTime(hist.timestamp)}</span>
                                            {/if}
                                          </div>
                                          {#if hist.value}
                                            <code class="bb-rev-hist-val mono">{hist.value}</code>
                                          {/if}
                                          {#if hist.reason}
                                            <p class="bb-rev-hist-reason">{hist.reason}</p>
                                          {/if}
                                        </div>
                                      {/each}
                                    </div>
                                  </div>
                                {/if}
                              </div>
                            {/if}
                          {/if}

                          {#if !isEditing}
                            <code class="bb-code mono">{entry.value}</code>
                            {#if entry.evidence}
                              <p class="bb-detail">{entry.evidence}</p>
                            {/if}
                          {:else}
                            <div
                              class="bb-editor"
                              role="region"
                              aria-label={$t('aiSwarm.blackboard.editorTitle')}
                            >
                              <div class="bb-editor-head">
                                <span class="bb-editor-title">
                                  <Icon name="shield-check" size={12} />
                                  <span>{$t('aiSwarm.blackboard.editorTitle')}</span>
                                </span>
                                <button
                                  type="button"
                                  class="strip-icon-btn"
                                  disabled={bbSubmitting}
                                  title={$t('aiSwarm.blackboard.cancelBtn')}
                                  aria-label={$t('aiSwarm.blackboard.cancelBtn')}
                                  on:click={closeBlackboardEditor}
                                >
                                  <Icon name="x" size={12} />
                                </button>
                              </div>

                              <div class="bb-editor-grid">
                                <label class="bb-editor-field">
                                  <span class="bb-editor-label">{$t('aiSwarm.blackboard.fieldKind')}</span>
                                  <select
                                    class="cap-input bb-edit-select"
                                    disabled={bbSubmitting}
                                    bind:value={bbEditKind}
                                  >
                                    {#each SWARM_BLACKBOARD_KINDS as kindOpt (kindOpt)}
                                      <option value={kindOpt}>{formatKindLabel(kindOpt, $t)}</option>
                                    {/each}
                                  </select>
                                </label>

                                <label class="bb-editor-field">
                                  <span class="bb-editor-label">{$t('aiSwarm.blackboard.fieldTitle')}</span>
                                  <input
                                    type="text"
                                    class="cap-input bb-edit-input"
                                    placeholder={$t('aiSwarm.blackboard.fieldTitlePlaceholder')}
                                    disabled={bbSubmitting}
                                    bind:value={bbEditTitle}
                                    on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                  />
                                </label>
                              </div>

                              <label class="bb-editor-field">
                                <span class="bb-editor-label">{$t('aiSwarm.blackboard.fieldValue')}</span>
                                <textarea
                                  rows="2"
                                  class="cap-input bb-edit-textarea mono"
                                  placeholder={$t('aiSwarm.blackboard.fieldValuePlaceholder')}
                                  disabled={bbSubmitting}
                                  bind:value={bbEditValue}
                                  on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                ></textarea>
                              </label>

                              <label class="bb-editor-field">
                                <span class="bb-editor-label">{$t('aiSwarm.blackboard.fieldEvidence')}</span>
                                <textarea
                                  rows="2"
                                  class="cap-input bb-edit-textarea"
                                  placeholder={$t('aiSwarm.blackboard.fieldEvidencePlaceholder')}
                                  disabled={bbSubmitting}
                                  bind:value={bbEditEvidence}
                                  on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                ></textarea>
                              </label>

                              <label class="bb-editor-field">
                                <span class="bb-editor-label-row">
                                  <span class="bb-editor-label">{$t('aiSwarm.blackboard.fieldReason')}</span>
                                  <span class="bb-required-pill">{$t('aiSwarm.blackboard.requiredTag')}</span>
                                </span>
                                <textarea
                                  rows="3"
                                  class="cap-input bb-edit-textarea bb-reason-textarea"
                                  required
                                  placeholder={$t('aiSwarm.blackboard.fieldReasonPlaceholder')}
                                  disabled={bbSubmitting}
                                  bind:value={bbEditReason}
                                  on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                ></textarea>
                              </label>

                              <!-- Auto-Rerun & Toggleable Affected Role Chips -->
                              <div class="bb-rerun-box">
                                <label class="bb-rerun-toggle">
                                  <input
                                    type="checkbox"
                                    class="role-checkbox"
                                    disabled={bbSubmitting}
                                    bind:checked={bbEditAutoRerun}
                                  />
                                  <span class="bb-rerun-toggle-text">
                                    {$t('aiSwarm.blackboard.autoRerunLabel')}
                                  </span>
                                </label>

                                {#if bbEditAutoRerun}
                                  <div class="bb-rerun-roles-wrap">
                                    <span class="bb-rerun-roles-label">
                                      {$t('aiSwarm.blackboard.rerunRolesLabel')}
                                    </span>
                                    <div class="bb-rerun-role-chips">
                                      {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                                        {@const roleActive = bbEditRerunRoles.includes(roleMeta.id)}
                                        <button
                                          type="button"
                                          class="bb-rerun-role-chip"
                                          class:active={roleActive}
                                          disabled={bbSubmitting}
                                          aria-pressed={roleActive}
                                          on:click={() => toggleBlackboardRerunRole(roleMeta.id)}
                                        >
                                          {#if roleActive}
                                            <Icon name="check" size={10} />
                                          {:else}
                                            <span class="bb-phase-dot tone-{roleMeta.tone}" aria-hidden="true"></span>
                                          {/if}
                                          <span>{$t(roleMeta.shortKey)}</span>
                                        </button>
                                      {/each}
                                    </div>
                                  </div>
                                {/if}
                              </div>

                              {#if bbEditLocalHint}
                                <div class="bb-local-hint" role="alert">
                                  <Icon name="alert-triangle" size={12} />
                                  <span>{bbEditLocalHint}</span>
                                </div>
                              {/if}

                              {#if bbEditValidationError}
                                <div
                                  class="bb-validation-card"
                                  class:is-severe={(bbEditValidationError.score || 0) < 40}
                                  role="alert"
                                >
                                  <div class="bb-validation-head">
                                    <span class="bb-validation-title">
                                      <Icon name="alert-triangle" size={13} />
                                      <span class="tabular-nums">
                                        {$t('aiSwarm.blackboard.rejectedTitle', {
                                          score: bbEditValidationError.score ?? 0,
                                        })}
                                      </span>
                                    </span>
                                    {#if bbEditValidationError.validator_model || bbEditValidationError.fallback}
                                      <span class="tonal-pill v-neutral mono bb-validator-tag">
                                        {bbEditValidationError.fallback
                                          ? $t('aiSwarm.blackboard.validatorFallbackTag')
                                          : bbEditValidationError.validator_model}
                                      </span>
                                    {/if}
                                  </div>

                                  {#if bbEditValidationError.summary}
                                    <p class="bb-validation-summary">{bbEditValidationError.summary}</p>
                                  {/if}

                                  {#if Array.isArray(bbEditValidationError.issues) && bbEditValidationError.issues.length > 0}
                                    <div class="bb-validation-issues-wrap">
                                      <span class="bb-validation-issues-heading">
                                        {$t('aiSwarm.blackboard.issuesHeading')}
                                      </span>
                                      <ul class="bb-validation-issues">
                                        {#each bbEditValidationError.issues as issue, iIdx (`bb-issue-${entry.id}-${iIdx}`)}
                                          <li>{issue}</li>
                                        {/each}
                                      </ul>
                                    </div>
                                  {/if}
                                </div>
                              {/if}

                              <div class="bb-editor-actions">
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  disabled={bbSubmitting}
                                  on:click={closeBlackboardEditor}
                                >
                                  {$t('aiSwarm.blackboard.cancelBtn')}
                                </Button>
                                <Button
                                  variant="primary"
                                  size="xs"
                                  icon="shield-check"
                                  loading={bbSubmitting}
                                  disabled={bbSubmitting}
                                  on:click={() => handleSubmitBlackboardUpdate(entry)}
                                >
                                  {#if bbSubmitting && bbSubmittingPhase === 'rerunning'}
                                    {$t('aiSwarm.blackboard.rerunningBtn')}
                                  {:else if bbSubmitting}
                                    {$t('aiSwarm.blackboard.validatingBtn')}
                                  {:else if bbEditAutoRerun}
                                    {$t('aiSwarm.blackboard.submitUpdateAndRerun')}
                                  {:else}
                                    {$t('aiSwarm.blackboard.submitUpdateOnly')}
                                  {/if}
                                </Button>
                              </div>
                            </div>
                          {/if}
                        </div>
                      {/each}
                    {/if}
                  </div>
                {/each}
              </div>
            {/if}
          {/if}
        {/if}
      </section>
    {/if}

    <!-- Fullscreen Intel Rail Tab 3: 4-Phase Lead Synthesis & Deployment Delivery -->
    {#if fullscreen && intelTab === 'synthesis'}
      {#if showSynthesisSection}
        <AISwarmSynthesisCard
          {synthesis}
          {session}
          {synthesisPhaseItems}
          {compact}
          inRail={true}
          isZoomed={false}
          onToggleZoom={() => openSwarmExpandedPane({ type: 'synthesis' })}
          {savingNote}
          {savedNoteSessionId}
          onCopyText={handleCopyText}
          onSaveToNote={handleSaveSynthesisToNote}
          onOpenWriteup={handleOpenWriteup}
          onOpenCallGraph={openCallGraphWarRoom}
          onOpenInGateway={handleOpenEndpointInGateway}
          onOpenInRELab={handleOpenAlgoInRELab}
        />
      {:else}
        <div class="surface-section rail-empty-card">
          <EmptyState
            icon="shield-check"
            title={$t('aiSwarm.warroom.synthesisEmptyTitle')}
            description={$t('aiSwarm.warroom.synthesisEmptyDesc')}
          />
        </div>
      {/if}
    {/if}

    <!-- Fullscreen Intel Rail Tab 4: 4D Anti-Narrative-Fixation Audit & SHA-256 Case Archive Vault -->
    {#if fullscreen && intelTab === 'audit'}
      <AISwarmAuditArchive
        {session}
        caseId={currentCaseId}
        compact={true}
        isZoomed={false}
        onToggleZoom={() => openSwarmExpandedPane({ type: 'audit' })}
        onFalsificationRerun={handleFalsificationRerun}
      />
    {/if}
        </div>
      </aside>

      <div class="workspace-primary" class:warroom-main={fullscreen}>
        <!-- Fullscreen Slim Blocker Banner (strictly bounded max-height: 110px above the specialist grid) -->
        {#if showBlockerBanner && fullscreen}
          <section
            class="blocker-banner warroom-blocker"
            aria-label={$t('aiSwarm.conversation.blockerBannerTitle')}
          >
            <div class="blocker-banner-head">
              <span class="blocker-banner-title">
                <Icon name="alert-triangle" size={13} />
                <span>{$t('aiSwarm.conversation.blockerBannerTitle')}</span>
              </span>
              <span class="tonal-pill v-warning mono tabular-nums">
                {$t('aiSwarm.conversation.blockerCount', { count: blockerItems.length })}
              </span>
            </div>

            <div class="blocker-items-list">
              {#each blockerItems as item (`warroom-blocker-${item.role}`)}
                {@const bMeta = getSwarmRoleMeta(item.role)}
                <div class="blocker-item-row">
                  <div class="blocker-item-main">
                    <div class="blocker-item-meta">
                      <span class="role-badge tone-{bMeta.tone}">
                        <span class="mono">{bMeta.phaseLabel}</span>
                        <Icon name={bMeta.icon} size={11} />
                        <span>{roleShortLabel(item.role)}</span>
                      </span>
                      <span class="tonal-pill v-{blockerKindVariant(item.kind)}">
                        {blockerKindLabel(item.kind)}
                      </span>
                    </div>
                    <p class="blocker-item-question">{item.question}</p>
                  </div>
                  <button
                    type="button"
                    class="blocker-reply-btn"
                    on:click={() => focusReplyForRole(item.role, true)}
                  >
                    <Icon name="send" size={11} />
                    <span>{$t('aiSwarm.conversation.replyToSpecialistBtn')}</span>
                  </button>
                </div>
              {/each}
            </div>
          </section>
        {/if}

        {#if fullscreen && session?.last_error && !$aiSwarmRunning}
          <div class="session-error-banner warroom-error-banner">
            <Icon name="alert-circle" size={14} />
            <span>{session.last_error}</span>
          </div>
        {/if}
    <!-- Section 3: Concurrent Agent Lanes & Structured Step Timeline -->
    <section class="lanes-section" class:warroom-lanes-section={fullscreen}>
      {#if !fullscreen}
        <div class="lanes-header-bar">
          <div class="section-bar-left">
            <Icon name="layers" size={13} />
            <span class="section-title">{$t('aiSwarm.lanes.sectionTitle')}</span>
          </div>
        </div>
      {/if}

      {#if lanes.length > 0 && (!fullscreen || warroomLayout === 'focus')}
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
              {@const tabPhase =
                lanePhaseByRole.get(roleMeta.id) ||
                resolveModulePhaseState(roleMeta.id, lanes, session)}
              {@const laneRunning = tabPhase.state === 'running'}
              <button
                type="button"
                role="tab"
                aria-selected={activeFilter === roleMeta.id}
                class="lane-tab"
                class:active={activeFilter === roleMeta.id}
                title={formatModulePhaseHandoff(tabPhase, $t, (id) => roleTitleById(id, $t))}
                on:click={() => aiSwarmActiveRoleFilter.set(roleMeta.id)}
              >
                <span
                  class="status-dot v-{tabPhase.tone}"
                  class:pulse={laneRunning}
                ></span>
                <span>{$t(roleMeta.shortKey)}</span>
                <span class="tab-count mono tabular-nums">{lane.steps.length}</span>
              </button>
            {/if}
          {/each}
        </div>
      {/if}

      {#if fullscreen && warroomLayout === 'master'}
        <div class="warroom-master-stage">
          <AISwarmMasterConsole
            bind:this={masterConsoleRef}
            compact={false}
            fullscreen={true}
            caseId={currentCaseId}
            caseName={currentCaseName}
            {session}
            {lanes}
            running={$aiSwarmRunning}
            {launching}
            {stopping}
            bind:goal
            bind:executionMode
            bind:infiniteMode
            bind:maxConcurrency
            bind:selectedRoles
            bind:roleModels
            bind:roleTasks
            bind:intelPolicy
            bind:commandText={masterCommandText}
            {enabledProfiles}
            activeBreakthrough={$breakthroughDossier}
            targetAPKName={effectiveTargetAPKName}
            deviceSerial={effectiveDeviceSerial}
            onLaunchAll={handleLaunchSwarm}
            onLaunchFresh={() => handleLaunchSwarm(true)}
            onCancelAll={handleStopAll}
            onPlanTasks={handlePlanSwarmTasks}
            onDispatchRole={handleDispatchRole}
            onCancelRole={handleCancelRole}
            onBroadcastCommand={handleBroadcastCommand}
            onFocusRole={handleFocusRole}
            onInspectStage={openStageDossier}
            onOpenFullscreen={handleToggleFullscreen}
            onPickAPK={handlePickAPK}
            onToggleDevicePicker={handleToggleDevicePicker}
          />
        </div>
      {:else if fullscreen && warroomLayout === 'graph'}
        <div class="warroom-graph-stage">
          <AISwarmCallGraph
            session={$aiSwarmSession}
            compact={false}
            isZoomed={false}
            onToggleZoom={() => openSwarmExpandedPane({ type: 'graph' })}
            onSelectLane={handleSelectLaneFromGraph}
            onExportHTML={handleExportCallGraphHTML}
          />
        </div>
      {:else if lanes.length === 0}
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
          class:single-col={(!fullscreen && (compact || activeFilter !== 'all' || renderedLanes.length === 1)) || (fullscreen && warroomLayout === 'focus')}
          class:warroom-2x2={fullscreen && warroomLayout === 'grid-2x2'}
          class:warroom-4col={fullscreen && warroomLayout === 'grid-4col'}
          class:warroom-focus={fullscreen && warroomLayout === 'focus'}
          class:multi-focus={fullscreen && warroomLayout === 'focus' && renderedLanes.length > 1}
        >
          {#each renderedLanes as lane (lane.role)}
            {@const meta = getSwarmRoleMeta(lane.role)}
            {@const liveStatus = laneLiveStatusInfo(lane, $aiSwarmLaneActivity)}
            {@const lanePhase =
              lanePhaseByRole.get(lane.role) || resolveModulePhaseState(lane.role, lanes, session)}
            {@const phaseBadgeText = formatModulePhaseBadge(lanePhase, $t)}
            {@const phaseHandoffText = formatModulePhaseHandoff(lanePhase, $t, (id) =>
              roleTitleById(id, $t),
            )}
            {@const stepsOpen = isLaneStepsOpen(lane)}
            {@const gateKind = laneGateKind(lane)}
            {@const showGateEmptyCard = Boolean(gateKind) && lane.steps.length === 0}
            {@const showGateInlineBanner =
              Boolean(gateKind) &&
              lane.steps.length > 0 &&
              Boolean(lane.gate_reason || (Array.isArray(lane.depends_on) && lane.depends_on.length > 0))}
            {@const laneDeps = Array.isArray(lane.depends_on)
              ? lane.depends_on.map((depRole) => laneDepInfo(depRole, laneByRole))
              : []}
            {@const laneStepSig = `${lane.role}:${lane.steps.length}:${liveStatus.text}:${lane.steps[lane.steps.length - 1]?.output?.length || 0}`}
            <article
              data-swarm-lane={lane.role}
              class="surface-section lane-card"
              class:warroom-pane={fullscreen && (warroomLayout !== 'focus' || renderedLanes.length === 1)}
              class:phase-stage-paused={lanePhase.isStagePaused}
              class:phase-ready-advance={lanePhase.canAdvanceNext || lanePhase.canStartNow}
            >
              <!-- Lane Header -->
              <div class="lane-head">
                <div class="lane-identity">
                  <button
                    type="button"
                    class="role-badge role-badge-trigger tone-{meta.tone}"
                    title={$t('aiSwarm.zoom.dblClickHint')}
                    on:dblclick={() => toggleSwarmExpandedPane({ type: 'lane', role: lane.role })}
                  >
                    <span class="mono">{String(lane.phase || meta.phase).padStart(2, '0')}</span>
                    <Icon name={meta.icon} size={12} />
                    <span>{roleTitle(lane)}</span>
                  </button>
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
                  {#if lane.injected_context}
                    <button
                      type="button"
                      class="lane-curated-pill"
                      title={$t('aiSwarm.lanes.curatedContextTitle', {
                        source: roleShortById(lane.injected_context.source_role, $t),
                        ev: lane.injected_context.evidence?.length || 0,
                        art: lane.injected_context.artifacts?.length || 0,
                      })}
                      on:click={() => openStageDossier(lane.role)}
                    >
                      <Icon name="git-branch" size={10} />
                      <span>{$t('aiSwarm.lanes.curatedContextBadge')}</span>
                    </button>
                  {/if}
                </div>

                <div class="lane-head-right">
                  <button
                    type="button"
                    class="lane-dossier-btn"
                    class:prominent={lane.status === 'completed' ||
                      lane.status === 'paused' ||
                      lane.steps.length > 0}
                    title={$t('aiSwarm.lanes.dossierBtnTitle')}
                    on:click={() => openStageDossier(lane.role)}
                  >
                    <Icon name="shield-check" size={11} />
                    <span>{$t('aiSwarm.lanes.dossierBtn')}</span>
                  </button>

                  {#if !$aiSwarmRunning && session}
                    <button
                      type="button"
                      class="lane-reply-btn"
                      title={$t('aiSwarm.warroom.replyLaneTitle', { role: roleTitle(lane) })}
                      on:click={() => focusReplyForRole(lane.role, false)}
                    >
                      <Icon name="send" size={10} />
                      <span>{$t('aiSwarm.warroom.replyLaneBtn')}</span>
                    </button>
                  {/if}

                  {#if lanePhase.state === 'running'}
                    <span
                      class="lane-status-chip v-{liveStatus.variant}"
                      class:mono={liveStatus.isTool}
                      title={liveStatus.text}
                    >
                      {#if liveStatus.pulse}
                        <span class="mini-spinner" aria-hidden="true"></span>
                      {:else if liveStatus.icon}
                        <Icon name={liveStatus.icon} size={11} />
                      {:else}
                        <span class="pill-dot"></span>
                      {/if}
                      <span class="truncate">{liveStatus.chipText}</span>
                    </span>
                  {:else}
                    <span
                      class="lane-phase-pill v-{lanePhase.tone}"
                      title={phaseHandoffText}
                    >
                      {#if lanePhase.state !== 'standby'}
                        <Icon name={lanePhase.icon} size={11} />
                      {:else}
                        <span class="pill-dot"></span>
                      {/if}
                      <span class="truncate">{phaseBadgeText}</span>
                    </span>
                  {/if}

                  {#if lanePhase.canAdvanceNext && lanePhase.nextRoleId}
                    <button
                      type="button"
                      class="lane-phase-cta v-advance"
                      disabled={Boolean(phaseDispatchingRole) || launching}
                      title={$t('aiSwarm.lanes.phaseAdvanceTitle', {
                        next: roleTitleById(lanePhase.nextRoleId, $t),
                      })}
                      on:click={() => handlePhaseQuickDispatch(lanePhase.nextRoleId)}
                    >
                      {#if phaseDispatchingRole === lanePhase.nextRoleId}
                        <span class="mini-spinner" aria-hidden="true"></span>
                      {:else}
                        <Icon name="arrow-right" size={10} />
                      {/if}
                      <span>
                        {$t('aiSwarm.lanes.phaseAdvanceBtn', {
                          next: roleShortById(lanePhase.nextRoleId, $t),
                        })}
                      </span>
                    </button>
                  {:else if lanePhase.canStartNow}
                    <button
                      type="button"
                      class="lane-phase-cta v-advance"
                      disabled={Boolean(phaseDispatchingRole) || launching}
                      title={$t('aiSwarm.lanes.phaseStartNowTitle', {
                        role: roleTitleById(lane.role, $t),
                      })}
                      on:click={() => handlePhaseQuickDispatch(lane.role)}
                    >
                      {#if phaseDispatchingRole === lane.role}
                        <span class="mini-spinner" aria-hidden="true"></span>
                      {:else}
                        <Icon name="play" size={10} />
                      {/if}
                      <span>{$t('aiSwarm.lanes.phaseStartNowBtn')}</span>
                    </button>
                  {:else if lanePhase.isStagePaused && !$aiSwarmRunning}
                    <button
                      type="button"
                      class="lane-phase-cta v-resume"
                      disabled={Boolean(phaseDispatchingRole) || launching}
                      title={$t('aiSwarm.lanes.phaseResumeTitle', {
                        role: roleTitleById(lane.role, $t),
                      })}
                      on:click={() => handlePhaseQuickDispatch(lane.role)}
                    >
                      {#if phaseDispatchingRole === lane.role}
                        <span class="mini-spinner" aria-hidden="true"></span>
                      {:else}
                        <Icon name="play" size={10} />
                      {/if}
                      <span>{$t('aiSwarm.lanes.phaseResumeBtn')}</span>
                    </button>
                  {/if}

                  <button
                    type="button"
                    class="pane-zoom-btn"
                    title={$t('aiSwarm.zoom.expandTooltip')}
                    aria-label={$t('aiSwarm.zoom.expandRoleAria', { role: roleTitle(lane) })}
                    on:click={() => openSwarmExpandedPane({ type: 'lane', role: lane.role })}
                  >
                    <Icon name="maximize" size={11} />
                  </button>
                </div>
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

              {#if lanePhase.isStagePaused || lanePhase.canAdvanceNext || lanePhase.canStartNow}
                <div class="lane-phase-cue v-{lanePhase.tone}" title={phaseHandoffText}>
                  <Icon name={lanePhase.icon} size={11} />
                  <span class="truncate">{phaseHandoffText}</span>
                </div>
              {/if}

              <div
                class="lane-scroll-area"
                use:autoScrollLatest={{ key: laneStepSig, onMount: $aiSwarmRunning, enabled: fullscreen && $aiSwarmRunning }}
              >

              {#if lane.error}
                <div class="lane-error-row">
                  <Icon name="alert-circle" size={13} />
                  <span>{lane.error}</span>
                </div>
              {/if}

              <!-- Precondition Gate Empty-State Card (when lane is waiting/blocked on upstream deps with 0 steps) -->
              {#if showGateEmptyCard}
                <div
                  class="lane-gate-card"
                  class:is-waiting={gateKind === 'waiting'}
                  class:is-blocked={gateKind === 'blocked'}
                >
                  <div class="lane-gate-head">
                    <span class="lane-gate-icon">
                      <Icon name={gateKind === 'blocked' ? 'alert-triangle' : 'clock'} size={13} />
                    </span>
                    <span class="lane-gate-title">
                      {gateKind === 'blocked'
                        ? $t('aiSwarm.lanes.gateBlockedTitle')
                        : $t('aiSwarm.lanes.gateWaitingTitle')}
                    </span>
                  </div>

                  {#if laneDeps.length > 0}
                    <div class="gate-dep-row">
                      <span class="gate-dep-label">{$t('aiSwarm.lanes.dependsOn')}</span>
                      <div class="gate-dep-chips">
                        {#each laneDeps as dep (`${lane.role}-dep-${dep.role}`)}
                          <span
                            class="gate-dep-chip v-{dep.variant}"
                            title={`${dep.label} · ${formatStatusText(dep.status)}`}
                          >
                            {#if dep.completed}
                              <Icon name="check" size={10} />
                            {:else}
                              <span
                                class="status-dot v-{dep.variant}"
                                class:pulse={dep.status === 'running'}
                              ></span>
                            {/if}
                            <span>{dep.label}</span>
                          </span>
                        {/each}
                      </div>
                    </div>
                  {/if}

                  <p class="lane-gate-reason">
                    {lane.gate_reason ||
                      (gateKind === 'blocked'
                        ? $t('aiSwarm.lanes.gateBlockedFallback')
                        : $t('aiSwarm.lanes.gateWaitingFallback'))}
                  </p>
                </div>
              {:else if showGateInlineBanner}
                <!-- Compact Inline Precondition Gate Banner (Round 2 / Resume when previous steps already exist) -->
                <div
                  class="lane-gate-banner"
                  class:is-waiting={gateKind === 'waiting'}
                  class:is-blocked={gateKind === 'blocked'}
                >
                  <div class="lane-gate-banner-top">
                    <span class="lane-gate-banner-tag">
                      <Icon name={gateKind === 'blocked' ? 'alert-triangle' : 'clock'} size={11} />
                      <span>
                        {gateKind === 'blocked'
                          ? $t('aiSwarm.lanes.gateBlockedShort')
                          : $t('aiSwarm.lanes.gateWaitingShort')}
                      </span>
                    </span>
                    {#if laneDeps.length > 0}
                      <div class="gate-dep-chips compact-deps">
                        {#each laneDeps as dep (`${lane.role}-ib-dep-${dep.role}`)}
                          <span
                            class="gate-dep-chip v-{dep.variant}"
                            title={`${dep.label} · ${formatStatusText(dep.status)}`}
                          >
                            {#if dep.completed}
                              <Icon name="check" size={9} />
                            {:else}
                              <span
                                class="status-dot v-{dep.variant}"
                                class:pulse={dep.status === 'running'}
                              ></span>
                            {/if}
                            <span>{dep.label}</span>
                          </span>
                        {/each}
                      </div>
                    {/if}
                  </div>
                  {#if lane.gate_reason}
                    <p class="lane-gate-banner-reason">{lane.gate_reason}</p>
                  {/if}
                </div>
              {/if}

              <!-- Structured Step Timeline Accordion -->
              {#if !showGateEmptyCard}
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
                  <div
                    class="steps-timeline-scroll"
                    use:autoScrollLatest={{ key: laneStepSig, onMount: $aiSwarmRunning, enabled: !fullscreen && $aiSwarmRunning }}
                  >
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
                                      <span class="arg-chip mono" title={`${arg.key}=${maskPathsInText(arg.full, $privacyConfig)}`}>
                                        <span class="arg-key">{arg.key}</span><span class="arg-eq">=</span><span class="arg-val">{maskPathsInText(arg.display, $privacyConfig)}</span>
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
                                    <pre class="obs-pre error-pre mono">{maskPathsInText(step.error, $privacyConfig)}</pre>
                                  {/if}
                                  {#if step.output}
                                    <pre class="obs-pre mono">{maskPathsInText(step.output, $privacyConfig)}</pre>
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
              {/if}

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
              </div>
            </article>
          {/each}
        </div>
      {/if}
    </section>

    <!-- Section 4: 4-Phase Lead Synthesis & Deployment Ready Card (Sidebar/Standalone flow ONLY; Fullscreen displays it cleanly in Right Intel Rail Tab 3) -->
    {#if !fullscreen && showSynthesisSection}
      <AISwarmSynthesisCard
        {synthesis}
        {session}
        {synthesisPhaseItems}
        {compact}
        inRail={false}
        isZoomed={false}
        onToggleZoom={() => openSwarmExpandedPane({ type: 'synthesis' })}
        {savingNote}
        {savedNoteSessionId}
        onCopyText={handleCopyText}
        onSaveToNote={handleSaveSynthesisToNote}
        onOpenWriteup={handleOpenWriteup}
        onOpenCallGraph={openCallGraphWarRoom}
        onOpenInGateway={handleOpenEndpointInGateway}
        onOpenInRELab={handleOpenAlgoInRELab}
      />
    {/if}

    <!-- Section 5: Collapsible 4D Artifact Verification & Case Archive Vault (Sidebar/Standalone flow ONLY; Fullscreen displays it in Right Intel Rail Tab 4) -->
    {#if !fullscreen && (session || latestAudit)}
      {@const sidebarAuditTone = auditRibbonTone(latestAudit)}
      <section class="surface-section sidebar-audit-section">
        <div class="sidebar-audit-bar">
          <button
            type="button"
            class="sidebar-audit-trigger"
            aria-expanded={sidebarAuditExpanded}
            title={sidebarAuditExpanded
              ? $t('aiSwarm.auditArchive.sidebarCollapse')
              : $t('aiSwarm.auditArchive.sidebarExpand')}
            on:click={toggleSidebarAudit}
          >
            <span class="sidebar-audit-title-group">
              <span class="sidebar-audit-icon tone-{sidebarAuditTone}" aria-hidden="true">
                <Icon
                  name={latestAudit?.fixation_risk_level === 'high' ? 'alert-triangle' : 'shield-check'}
                  size={13}
                />
              </span>
              <span class="sidebar-audit-title truncate">{$t('aiSwarm.auditArchive.sidebarTitle')}</span>
            </span>

            <span class="sidebar-audit-meta">
              {#if latestAudit}
                <span class="tonal-pill v-{sidebarAuditTone} mono tabular-nums">
                  {latestAudit.fixation_risk_level === 'high'
                    ? $t('aiSwarm.warroom.auditRiskPill')
                    : $t('aiSwarm.warroom.auditScorePill', { score: latestAudit.overall_score })}
                </span>
              {/if}
              <Icon name={sidebarAuditExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
            </span>
          </button>

          <button
            type="button"
            class="pane-zoom-btn sidebar-audit-zoom-btn"
            title={$t('aiSwarm.zoom.expandTooltip')}
            aria-label={$t('aiSwarm.zoom.expandPaneAria', {
              pane: $t('aiSwarm.zoom.switcher.audit'),
            })}
            on:click={() => openSwarmExpandedPane({ type: 'audit' })}
          >
            <Icon name="maximize" size={11} />
          </button>
        </div>

        {#if sidebarAuditExpanded}
          <div class="sidebar-audit-body">
            <AISwarmAuditArchive
              {session}
              caseId={currentCaseId}
              compact={true}
              isZoomed={false}
              onToggleZoom={() => openSwarmExpandedPane({ type: 'audit' })}
              onFalsificationRerun={handleFalsificationRerun}
            />
          </div>
        {/if}
      </section>
    {/if}

    {#if !fullscreen && session?.last_error && !$aiSwarmRunning}
      <div class="session-error-banner">
        <Icon name="alert-circle" size={14} />
        <span>{session.last_error}</span>
      </div>
    {/if}
      </div>
    </div>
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
    <footer class="bottom-dock followup-dock convo-dock" class:edge-dock={compact}>
      <!-- Collapsible Human-Agent Conversation History Strip -->
      {#if conversationOpen && conversation.length > 0}
        <div class="convo-history-drawer">
          <div class="convo-history-head">
            <span class="convo-history-title">
              <Icon name="list" size={12} />
              <span>{$t('aiSwarm.conversation.historyTitle')}</span>
              <span class="count-pill mono tabular-nums">{conversation.length}</span>
            </span>
            <button
              type="button"
              class="strip-icon-btn"
              title={$t('aiSwarm.memory.close')}
              aria-label={$t('aiSwarm.memory.close')}
              on:click={() => (conversationOpen = false)}
            >
              <Icon name="x" size={12} />
            </button>
          </div>
          <div class="convo-history-list" use:autoScrollLatest={conversation.length}>
            {#each conversation as msg (msg.id)}
              <div class="convo-msg sender-{msg.sender}">
                <div class="convo-msg-meta">
                  <span class="tonal-pill v-{msg.sender === 'user' ? 'accent' : msg.sender === 'agent' ? 'warning' : 'neutral'}">
                    {chatSenderLabel(msg.sender)}
                  </span>
                  {#if msg.role}
                    <span class="bb-role-tag">{roleShortLabel(msg.role)}</span>
                  {/if}
                  {#if Array.isArray(msg.target_roles) && msg.target_roles.length > 0}
                    <span class="convo-targets mono">
                      → {msg.target_roles.map((r) => roleShortLabel(r)).join(', ')}
                    </span>
                  {/if}
                  {#if msg.updated_apk}
                    <span class="material-chip swapped mono" title={msg.updated_apk}>
                      <Icon name="file-code" size={10} />
                      <span>{baseNamePath(msg.updated_apk)}</span>
                    </span>
                  {/if}
                  {#if msg.updated_device}
                    <span class="material-chip swapped mono" title={msg.updated_device}>
                      <Icon name="smartphone" size={10} />
                      <span>{msg.updated_device}</span>
                    </span>
                  {/if}
                  {#if msg.timestamp}
                    <span class="convo-time mono tabular-nums">{formatTime(msg.timestamp)}</span>
                  {/if}
                </div>
                <p class="convo-msg-body">{maskPathsInText(msg.content, $privacyConfig)}</p>
              </div>
            {/each}
          </div>
        </div>
      {/if}

      <!-- Conversational Scope + Material Swap + Thread Controls Row -->
      <div class="convo-tools-row">
        <div class="convo-tools-left">
          <select
            class="cap-input reply-scope-select"
            aria-label={$t('aiSwarm.conversation.scopeAria')}
            disabled={resuming}
            bind:value={replyTargetScope}
          >
            <option value="all">{$t('aiSwarm.conversation.scopeAll')}</option>
            <option value="dynamic_downstream">{$t('aiSwarm.conversation.scopeDynamicDownstream')}</option>
            <option value="algo_downstream">{$t('aiSwarm.conversation.scopeAlgoDownstream')}</option>
            <option value="static-analyst">{$t('aiSwarm.conversation.scopeOnlyStatic')}</option>
            <option value="dynamic-debugger">{$t('aiSwarm.conversation.scopeOnlyDynamic')}</option>
            <option value="algo-restorer">{$t('aiSwarm.conversation.scopeOnlyAlgo')}</option>
            <option value="service-deployer">{$t('aiSwarm.conversation.scopeOnlyDeploy')}</option>
          </select>

          <!-- Swap APK Button & Active Chip -->
          <button
            type="button"
            class="swap-pill-btn"
            class:active={Boolean(overrideAPK)}
            disabled={resuming || pickingAPK}
            title={$t('aiSwarm.conversation.swapApkTitle')}
            on:click={handlePickAPK}
          >
            {#if pickingAPK}
              <span class="mini-spinner" aria-hidden="true"></span>
            {:else}
              <Icon name="file-code" size={11} />
            {/if}
            <span>{$t('aiSwarm.conversation.swapApkBtn')}</span>
          </button>

          {#if overrideAPK}
            <span class="override-chip mono" title={overrideAPK}>
              <span class="truncate">{overrideAPKName}</span>
              <button
                type="button"
                class="override-chip-clear"
                aria-label={$t('aiSwarm.conversation.removeOverrideAria')}
                on:click={() => (overrideAPK = '')}
              >
                <Icon name="x" size={10} />
              </button>
            </span>
          {/if}

          <!-- Switch Device Button + Popover & Active Chip -->
          <div class="device-picker-wrap">
            <button
              type="button"
              class="swap-pill-btn"
              class:active={Boolean(overrideDevice) || devicePickerOpen}
              disabled={resuming}
              title={$t('aiSwarm.conversation.swapDeviceTitle')}
              on:click={handleToggleDevicePicker}
            >
              <Icon name="smartphone" size={11} />
              <span>{$t('aiSwarm.conversation.swapDeviceBtn')}</span>
              <Icon name={devicePickerOpen ? 'chevron-up' : 'chevron-down'} size={10} />
            </button>

            {#if devicePickerOpen}
              <div class="device-picker-popover">
                <div class="device-popover-head">
                  <span class="device-popover-title">{$t('aiSwarm.conversation.swapDeviceBtn')}</span>
                  <button
                    type="button"
                    class="link-btn"
                    disabled={loadingDevices}
                    on:click={refreshAvailableDevices}
                  >
                    {$t('aiSwarm.conversation.devicesRefresh')}
                  </button>
                </div>
                {#if loadingDevices}
                  <div class="device-popover-state">
                    <span class="mini-spinner" aria-hidden="true"></span>
                    <span>{$t('aiSwarm.conversation.devicesLoading')}</span>
                  </div>
                {:else if availableDevices.length === 0}
                  <p class="device-popover-empty">{$t('aiSwarm.conversation.devicesEmpty')}</p>
                {:else}
                  <div class="device-popover-list">
                    {#each availableDevices as dev (dev.serial)}
                      <button
                        type="button"
                        class="device-option-btn mono"
                        class:selected={overrideDevice === dev.serial}
                        on:click={() => handleSelectDevice(dev.serial)}
                      >
                        <Icon name="smartphone" size={11} />
                        <span class="truncate">{dev.serial}</span>
                        <span class="tonal-pill v-{dev.state === 'device' ? 'success' : 'warning'}">
                          {dev.state}
                        </span>
                      </button>
                    {/each}
                  </div>
                {/if}
              </div>
            {/if}
          </div>

          {#if overrideDevice}
            <span class="override-chip mono" title={overrideDevice}>
              <span class="truncate">{overrideDevice}</span>
              <button
                type="button"
                class="override-chip-clear"
                aria-label={$t('aiSwarm.conversation.removeOverrideAria')}
                on:click={() => (overrideDevice = '')}
              >
                <Icon name="x" size={10} />
              </button>
            </span>
          {/if}
        </div>

        <div class="convo-tools-right">
          {#if conversation.length > 0}
            <button
              type="button"
              class="swap-pill-btn"
              class:active={conversationOpen}
              aria-expanded={conversationOpen}
              on:click={() => (conversationOpen = !conversationOpen)}
            >
              <Icon name="list" size={11} />
              <span>{$t('aiSwarm.conversation.historyBtn', { count: conversation.length })}</span>
            </button>
          {/if}

          <button
            type="button"
            class="swap-pill-btn"
            title={$t('aiSwarm.synthesis.openWriteup')}
            on:click={handleOpenWriteup}
          >
            <Icon name="file-text" size={11} />
            <span>{$t('aiSwarm.conversation.openReportShort')}</span>
          </button>
        </div>
      </div>

      <!-- Reply Input & Primary Continue / Clear CTA Row -->
      <div class="convo-input-row">
        <input
          type="text"
          class="cap-input followup-input"
          placeholder={showBlockerBanner
            ? $t('aiSwarm.conversation.replyPlaceholder')
            : $t('aiSwarm.dock.followUpPlaceholder')}
          disabled={resuming}
          bind:this={followUpInputEl}
          bind:value={followUpInput}
          on:keydown={handleFollowUpKeydown}
        />

        <div class="followup-actions">
          <Button
            variant="primary"
            size="sm"
            icon={hasReplyOrSwap ? 'send' : 'play'}
            loading={resuming}
            disabled={enabledProfiles.length === 0}
            on:click={handleContinueSwarm}
          >
            {#if resuming}
              {$t('aiSwarm.dock.continuing')}
            {:else if hasReplyOrSwap}
              {compact && !fullscreen
                ? $t('aiSwarm.conversation.replyAndContinueShort')
                : $t('aiSwarm.conversation.replyAndContinueBtn')}
            {:else}
              {compact && !fullscreen
                ? $t('aiSwarm.dock.continueShort')
                : $t('aiSwarm.dock.continueBtn')}
            {/if}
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
              {#if !compact || fullscreen}{$t('aiSwarm.dock.clearBtn')}{:else}{$t('aiSwarm.dock.clearShort')}{/if}
            </Button>
          {/if}
        </div>
      </div>
    </footer>
  {/if}
</div>

<!-- Full-Viewport Sub-Block Focus Overlay (works from BOTH Sidebar AND Fullscreen War-Room) -->
{#if expandedPane}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div
    class="subpane-focus-backdrop"
    use:portalToBody
    on:click|self={closeSwarmExpandedPane}
  >
    <div
      class="subpane-focus-shell"
      role="dialog"
      aria-modal="true"
      aria-label={expandedPaneHeader.title}
    >
      <!-- Slim 46px Focus Header -->
      <header class="focus-header">
        <div class="focus-header-left">
          <span class="focus-icon-badge tone-{expandedPaneHeader.tone}" aria-hidden="true">
            <Icon name={expandedPaneHeader.icon} size={13} />
          </span>
          <span class="focus-title truncate" title={expandedPaneHeader.title}>
            {expandedPaneHeader.title}
          </span>
          {#if expandedPaneHeader.subtitle}
            <span class="focus-title-sep" aria-hidden="true">·</span>
            <span class="focus-subtitle mono truncate" title={expandedPaneHeader.subtitle}>
              {expandedPaneHeader.subtitle}
            </span>
          {/if}
        </div>

        <!-- Center Compact Scrollable 1-Click Sub-Block Switcher Pills -->
        <div
          class="focus-switcher-rail"
          role="tablist"
          aria-label={$t('aiSwarm.zoom.switcherAria')}
        >
          {#each SWARM_ROLES as roleMeta (roleMeta.id)}
            {@const swLane = laneByRole.get(roleMeta.id)}
            {#if swLane}
              {@const swPhase =
                lanePhaseByRole.get(roleMeta.id) ||
                resolveModulePhaseState(roleMeta.id, lanes, session)}
              {@const swActive = isSwarmPaneExpanded(expandedPane, { type: 'lane', role: roleMeta.id })}
              <button
                type="button"
                role="tab"
                aria-selected={swActive}
                class="focus-switch-pill"
                class:active={swActive}
                title={formatModulePhaseHandoff(swPhase, $t, (id) => roleTitleById(id, $t))}
                on:click={() => openSwarmExpandedPane({ type: 'lane', role: roleMeta.id })}
              >
                <span
                  class="status-dot v-{swPhase.tone}"
                  class:pulse={swPhase.state === 'running'}
                ></span>
                <span>{$t(roleMeta.shortKey)}</span>
              </button>
            {/if}
          {/each}

          {#if lanes.length > 0}
            <span class="focus-switcher-sep" aria-hidden="true"></span>
          {/if}

          {#if showBriefingSection || session || expandedPane.type === 'briefing'}
            {@const swBriefActive = expandedPane.type === 'briefing'}
            <button
              type="button"
              role="tab"
              aria-selected={swBriefActive}
              class="focus-switch-pill"
              class:active={swBriefActive}
              on:click={() => openSwarmExpandedPane({ type: 'briefing' })}
            >
              <Icon name="radar" size={11} />
              <span>{$t('aiSwarm.zoom.switcher.briefing')}</span>
              {#if progressReports.length > 0}
                <span class="focus-pill-count mono tabular-nums">{progressReports.length}</span>
              {/if}
            </button>
          {/if}

          {#if session || blackboard.length > 0 || expandedPane.type === 'blackboard'}
            {@const swBbActive = expandedPane.type === 'blackboard'}
            <button
              type="button"
              role="tab"
              aria-selected={swBbActive}
              class="focus-switch-pill"
              class:active={swBbActive}
              on:click={() => openSwarmExpandedPane({ type: 'blackboard' })}
            >
              <Icon name="database" size={11} />
              <span>{$t('aiSwarm.zoom.switcher.blackboard')}</span>
              <span class="focus-pill-count mono tabular-nums">{blackboard.length}</span>
            </button>
          {/if}

          {#if showSynthesisSection || session || expandedPane.type === 'synthesis'}
            {@const swSynthActive = expandedPane.type === 'synthesis'}
            <button
              type="button"
              role="tab"
              aria-selected={swSynthActive}
              class="focus-switch-pill"
              class:active={swSynthActive}
              on:click={() => openSwarmExpandedPane({ type: 'synthesis' })}
            >
              <Icon name="file-text" size={11} />
              <span>{$t('aiSwarm.zoom.switcher.synthesis')}</span>
              {#if synthesis}
                <span class="emerald-ready-dot" aria-hidden="true"></span>
              {:else if showSynthesisSection}
                <span class="mini-spinner" aria-hidden="true"></span>
              {/if}
            </button>
          {/if}

          {#if session || latestAudit || expandedPane.type === 'audit'}
            {@const swAuditActive = expandedPane.type === 'audit'}
            <button
              type="button"
              role="tab"
              aria-selected={swAuditActive}
              class="focus-switch-pill"
              class:active={swAuditActive}
              on:click={() => openSwarmExpandedPane({ type: 'audit' })}
            >
              <Icon
                name={latestAudit?.fixation_risk_level === 'high' ? 'alert-triangle' : 'shield-check'}
                size={11}
              />
              <span>{$t('aiSwarm.zoom.switcher.audit')}</span>
              {#if latestAudit?.fixation_risk_level === 'high'}
                <span class="audit-status-dot tone-danger" aria-hidden="true"></span>
              {:else if latestAudit?.fixation_risk_level === 'moderate'}
                <span class="audit-status-dot tone-warning" aria-hidden="true"></span>
              {:else if latestAudit?.overall_verdict === 'verified'}
                <span class="emerald-ready-dot" aria-hidden="true"></span>
              {/if}
            </button>
          {/if}

          {#if session || expandedPane.type === 'graph'}
            {@const swGraphActive = expandedPane.type === 'graph'}
            <button
              type="button"
              role="tab"
              aria-selected={swGraphActive}
              class="focus-switch-pill"
              class:active={swGraphActive}
              on:click={() => openSwarmExpandedPane({ type: 'graph' })}
            >
              <Icon name="git-branch" size={11} />
              <span>{$t('aiSwarm.zoom.switcher.graph')}</span>
            </button>
          {/if}

          {#if showMemoryButton || workingMemoryOpen || expandedPane.type === 'memory'}
            {@const swMemActive = expandedPane.type === 'memory'}
            <button
              type="button"
              role="tab"
              aria-selected={swMemActive}
              class="focus-switch-pill"
              class:active={swMemActive}
              on:click={() => openSwarmExpandedPane({ type: 'memory' })}
            >
              <Icon name="layers" size={11} />
              <span>{$t('aiSwarm.zoom.switcher.memory')}</span>
            </button>
          {/if}
        </div>

        <!-- Right Esc Badge + Restore Button -->
        <div class="focus-header-right">
          <kbd class="focus-esc-kbd mono">{$t('aiSwarm.zoom.escHint')}</kbd>
          <button
            type="button"
            class="focus-restore-btn"
            title={$t('aiSwarm.zoom.restoreTooltip')}
            on:click={closeSwarmExpandedPane}
          >
            <Icon name="minimize" size={12} />
            <span>{$t('aiSwarm.zoom.restoreBtn')}</span>
          </button>
        </div>
      </header>

      <!-- Full-Space Focus Body -->
      <div class="focus-body">
        {#if expandedPane.type === 'graph'}
          <div class="focus-graph-stage">
            <AISwarmCallGraph
              session={$aiSwarmSession}
              compact={false}
              isZoomed={true}
              onToggleZoom={closeSwarmExpandedPane}
              onSelectLane={handleSelectLaneFromZoomedGraph}
              onExportHTML={handleExportCallGraphHTML}
            />
          </div>
        {:else}
          <div class="focus-scroll-stage">
            <div class="focus-content-container">
              <!-- 1. Zoomed Specialist Lane View -->
              {#if expandedPane.type === 'lane'}
                {#if expandedLane && expandedLaneMeta && expandedLaneLiveStatus && expandedLanePhase}
                  {@const expandedPhaseBadge = formatModulePhaseBadge(expandedLanePhase, $t)}
                  {@const expandedPhaseHandoff = formatModulePhaseHandoff(
                    expandedLanePhase,
                    $t,
                    (id) => roleTitleById(id, $t),
                  )}
                  <article
                    class="surface-section lane-card focus-lane-card"
                    class:phase-stage-paused={expandedLanePhase.isStagePaused}
                    class:phase-ready-advance={expandedLanePhase.canAdvanceNext ||
                      expandedLanePhase.canStartNow}
                  >
                    <div class="lane-head">
                      <div class="lane-identity">
                        <span class="role-badge tone-{expandedLaneMeta.tone}">
                          <span class="mono">
                            {String(expandedLane.phase || expandedLaneMeta.phase).padStart(2, '0')}
                          </span>
                          <Icon name={expandedLaneMeta.icon} size={12} />
                          <span>{roleTitle(expandedLane)}</span>
                        </span>
                        {#if expandedLane.model}
                          <span class="model-tag mono" title={expandedLane.model}>
                            {expandedLane.model}
                          </span>
                        {/if}
                        {#if expandedLane.current_round > 1}
                          <span class="tonal-pill v-neutral mono tabular-nums lane-micro-pill">
                            {$t('aiSwarm.lanes.roundMicro', { round: expandedLane.current_round })}
                          </span>
                        {/if}
                        {#if expandedLane.compaction_count > 0}
                          <span class="tonal-pill v-purple mono tabular-nums lane-micro-pill">
                            <Icon name="layers" size={10} />
                            <span>
                              {$t('aiSwarm.lanes.compactedMicro', {
                                count: expandedLane.compaction_count,
                              })}
                            </span>
                          </span>
                        {/if}
                        {#if expandedLane.retry_count > 0}
                          <span class="tonal-pill v-warning mono tabular-nums lane-micro-pill">
                            <Icon name="repeat" size={10} />
                            <span>
                              {$t('aiSwarm.lanes.retriedMicro', { count: expandedLane.retry_count })}
                            </span>
                          </span>
                        {/if}
                        {#if expandedLane.injected_context}
                          <button
                            type="button"
                            class="lane-curated-pill"
                            title={$t('aiSwarm.lanes.curatedContextTitle', {
                              source: roleShortById(expandedLane.injected_context.source_role, $t),
                              ev: expandedLane.injected_context.evidence?.length || 0,
                              art: expandedLane.injected_context.artifacts?.length || 0,
                            })}
                            on:click={() => openStageDossier(expandedLane.role)}
                          >
                            <Icon name="git-branch" size={10} />
                            <span>{$t('aiSwarm.lanes.curatedContextBadge')}</span>
                          </button>
                        {/if}
                      </div>

                      <div class="lane-head-right">
                        <button
                          type="button"
                          class="lane-dossier-btn"
                          class:prominent={expandedLane.status === 'completed' ||
                            expandedLane.status === 'paused' ||
                            expandedLane.steps.length > 0}
                          title={$t('aiSwarm.lanes.dossierBtnTitle')}
                          on:click={() => openStageDossier(expandedLane.role)}
                        >
                          <Icon name="shield-check" size={11} />
                          <span>{$t('aiSwarm.lanes.dossierBtn')}</span>
                        </button>

                        {#if !$aiSwarmRunning && session}
                          <button
                            type="button"
                            class="lane-reply-btn"
                            title={$t('aiSwarm.warroom.replyLaneTitle', {
                              role: roleTitle(expandedLane),
                            })}
                            on:click={() => handleReplyLaneFromZoom(expandedLane.role)}
                          >
                            <Icon name="send" size={10} />
                            <span>{$t('aiSwarm.warroom.replyLaneBtn')}</span>
                          </button>
                        {/if}

                        {#if expandedLanePhase.state === 'running'}
                          <span
                            class="lane-status-chip v-{expandedLaneLiveStatus.variant}"
                            class:mono={expandedLaneLiveStatus.isTool}
                            title={expandedLaneLiveStatus.text}
                          >
                            {#if expandedLaneLiveStatus.pulse}
                              <span class="mini-spinner" aria-hidden="true"></span>
                            {:else if expandedLaneLiveStatus.icon}
                              <Icon name={expandedLaneLiveStatus.icon} size={11} />
                            {:else}
                              <span class="pill-dot"></span>
                            {/if}
                            <span class="truncate">{expandedLaneLiveStatus.chipText}</span>
                          </span>
                        {:else}
                          <span
                            class="lane-phase-pill v-{expandedLanePhase.tone}"
                            title={expandedPhaseHandoff}
                          >
                            {#if expandedLanePhase.state !== 'standby'}
                              <Icon name={expandedLanePhase.icon} size={11} />
                            {:else}
                              <span class="pill-dot"></span>
                            {/if}
                            <span class="truncate">{expandedPhaseBadge}</span>
                          </span>
                        {/if}

                        {#if expandedLanePhase.canAdvanceNext && expandedLanePhase.nextRoleId}
                          <button
                            type="button"
                            class="lane-phase-cta v-advance"
                            disabled={Boolean(phaseDispatchingRole) || launching}
                            title={$t('aiSwarm.lanes.phaseAdvanceTitle', {
                              next: roleTitleById(expandedLanePhase.nextRoleId, $t),
                            })}
                            on:click={() => handlePhaseQuickDispatch(expandedLanePhase.nextRoleId)}
                          >
                            {#if phaseDispatchingRole === expandedLanePhase.nextRoleId}
                              <span class="mini-spinner" aria-hidden="true"></span>
                            {:else}
                              <Icon name="arrow-right" size={10} />
                            {/if}
                            <span>
                              {$t('aiSwarm.lanes.phaseAdvanceBtn', {
                                next: roleShortById(expandedLanePhase.nextRoleId, $t),
                              })}
                            </span>
                          </button>
                        {:else if expandedLanePhase.canStartNow}
                          <button
                            type="button"
                            class="lane-phase-cta v-advance"
                            disabled={Boolean(phaseDispatchingRole) || launching}
                            title={$t('aiSwarm.lanes.phaseStartNowTitle', {
                              role: roleTitleById(expandedLane.role, $t),
                            })}
                            on:click={() => handlePhaseQuickDispatch(expandedLane.role)}
                          >
                            {#if phaseDispatchingRole === expandedLane.role}
                              <span class="mini-spinner" aria-hidden="true"></span>
                            {:else}
                              <Icon name="play" size={10} />
                            {/if}
                            <span>{$t('aiSwarm.lanes.phaseStartNowBtn')}</span>
                          </button>
                        {:else if expandedLanePhase.isStagePaused && !$aiSwarmRunning}
                          <button
                            type="button"
                            class="lane-phase-cta v-resume"
                            disabled={Boolean(phaseDispatchingRole) || launching}
                            title={$t('aiSwarm.lanes.phaseResumeTitle', {
                              role: roleTitleById(expandedLane.role, $t),
                            })}
                            on:click={() => handlePhaseQuickDispatch(expandedLane.role)}
                          >
                            {#if phaseDispatchingRole === expandedLane.role}
                              <span class="mini-spinner" aria-hidden="true"></span>
                            {:else}
                              <Icon name="play" size={10} />
                            {/if}
                            <span>{$t('aiSwarm.lanes.phaseResumeBtn')}</span>
                          </button>
                        {/if}
                      </div>
                    </div>

                    <div class="lane-metrics-inline tabular-nums">
                      <span>{laneStepProgressText(expandedLane)}</span>
                      <span class="metric-sep">·</span>
                      <span>
                        {$t('aiSwarm.lanes.tokensShort', {
                          total: formatCount(expandedLane.total_tokens),
                        })}
                        {#if expandedLane.total_tokens > 0}
                          <span class="tok-breakdown mono">
                            (↑{formatCount(expandedLane.prompt_tokens)} ↓{formatCount(
                              expandedLane.completion_tokens,
                            )})
                          </span>
                        {/if}
                      </span>
                      <span class="metric-sep">·</span>
                      <span class="mono">
                        {expandedLane.elapsed_ms > 0
                          ? formatDuration(expandedLane.elapsed_ms)
                          : expandedLane.status === 'running'
                            ? displayElapsedText
                            : '—'}
                      </span>
                    </div>

                    {#if expandedLanePhase.isStagePaused || expandedLanePhase.canAdvanceNext || expandedLanePhase.canStartNow}
                      <div
                        class="lane-phase-cue v-{expandedLanePhase.tone}"
                        title={expandedPhaseHandoff}
                      >
                        <Icon name={expandedLanePhase.icon} size={11} />
                        <span class="truncate">{expandedPhaseHandoff}</span>
                      </div>
                    {/if}

                    <div class="focus-lane-content">
                      {#if expandedLane.error}
                        <div class="lane-error-row">
                          <Icon name="alert-circle" size={13} />
                          <span>{expandedLane.error}</span>
                        </div>
                      {/if}

                      {#if expandedLaneShowGateEmptyCard}
                        <div
                          class="lane-gate-card"
                          class:is-waiting={expandedLaneGateKind === 'waiting'}
                          class:is-blocked={expandedLaneGateKind === 'blocked'}
                        >
                          <div class="lane-gate-head">
                            <span class="lane-gate-icon">
                              <Icon
                                name={expandedLaneGateKind === 'blocked' ? 'alert-triangle' : 'clock'}
                                size={13}
                              />
                            </span>
                            <span class="lane-gate-title">
                              {expandedLaneGateKind === 'blocked'
                                ? $t('aiSwarm.lanes.gateBlockedTitle')
                                : $t('aiSwarm.lanes.gateWaitingTitle')}
                            </span>
                          </div>

                          {#if expandedLaneDeps.length > 0}
                            <div class="gate-dep-row">
                              <span class="gate-dep-label">{$t('aiSwarm.lanes.dependsOn')}</span>
                              <div class="gate-dep-chips">
                                {#each expandedLaneDeps as dep (`focus-${expandedLane.role}-dep-${dep.role}`)}
                                  <span
                                    class="gate-dep-chip v-{dep.variant}"
                                    title={`${dep.label} · ${formatStatusText(dep.status)}`}
                                  >
                                    {#if dep.completed}
                                      <Icon name="check" size={10} />
                                    {:else}
                                      <span
                                        class="status-dot v-{dep.variant}"
                                        class:pulse={dep.status === 'running'}
                                      ></span>
                                    {/if}
                                    <span>{dep.label}</span>
                                  </span>
                                {/each}
                              </div>
                            </div>
                          {/if}

                          <p class="lane-gate-reason">
                            {expandedLane.gate_reason ||
                              (expandedLaneGateKind === 'blocked'
                                ? $t('aiSwarm.lanes.gateBlockedFallback')
                                : $t('aiSwarm.lanes.gateWaitingFallback'))}
                          </p>
                        </div>
                      {:else if expandedLaneShowGateInlineBanner}
                        <div
                          class="lane-gate-banner"
                          class:is-waiting={expandedLaneGateKind === 'waiting'}
                          class:is-blocked={expandedLaneGateKind === 'blocked'}
                        >
                          <div class="lane-gate-banner-top">
                            <span class="lane-gate-banner-tag">
                              <Icon
                                name={expandedLaneGateKind === 'blocked' ? 'alert-triangle' : 'clock'}
                                size={11}
                              />
                              <span>
                                {expandedLaneGateKind === 'blocked'
                                  ? $t('aiSwarm.lanes.gateBlockedShort')
                                  : $t('aiSwarm.lanes.gateWaitingShort')}
                              </span>
                            </span>
                            {#if expandedLaneDeps.length > 0}
                              <div class="gate-dep-chips compact-deps">
                                {#each expandedLaneDeps as dep (`focus-${expandedLane.role}-ib-dep-${dep.role}`)}
                                  <span
                                    class="gate-dep-chip v-{dep.variant}"
                                    title={`${dep.label} · ${formatStatusText(dep.status)}`}
                                  >
                                    {#if dep.completed}
                                      <Icon name="check" size={9} />
                                    {:else}
                                      <span
                                        class="status-dot v-{dep.variant}"
                                        class:pulse={dep.status === 'running'}
                                      ></span>
                                    {/if}
                                    <span>{dep.label}</span>
                                  </span>
                                {/each}
                              </div>
                            {/if}
                          </div>
                          {#if expandedLane.gate_reason}
                            <p class="lane-gate-banner-reason">{expandedLane.gate_reason}</p>
                          {/if}
                        </div>
                      {/if}

                      <!-- Full Unclipped Step Timeline -->
                      {#if !expandedLaneShowGateEmptyCard}
                        <div class="lane-steps-section focus-steps-section">
                          <div class="focus-steps-heading">
                            <Icon name="layers" size={12} />
                            <span>
                              {$t('aiSwarm.lanes.thinkingSteps', {
                                count: expandedLane.steps.length,
                              })}
                            </span>
                          </div>

                          <div class="focus-steps-timeline">
                            {#if expandedLane.steps.length === 0}
                              <div class="step-placeholder">
                                <span
                                  class="status-dot v-accent"
                                  class:pulse={expandedLane.status === 'running'}
                                ></span>
                                <span>{$t('aiSwarm.lanes.noStepsYet')}</span>
                              </div>
                            {:else}
                              <div class="timeline-rail">
                                {#each expandedLane.steps as step, idx (`focus-${expandedLane.role}-${step.index}-${idx}`)}
                                  {@const stepKey = `${expandedLane.role}:${step.index}:${idx}`}
                                  {@const argEntries = formatToolArgEntries(step.tool_args)}
                                  {@const obsOpen = isOutputOpen(stepKey, step)}
                                  {@const isStepActive =
                                    step.status === 'running' || step.status === 'thinking'}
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
                                        <span class="tonal-pill v-neutral">
                                          {$t('aiSwarm.lanes.cachedBadge')}
                                        </span>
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
                                        <p class="thinking-prose focus-thinking-prose">
                                          {step.thinking}
                                        </p>
                                      </div>
                                    {/if}

                                    {#if step.plan}
                                      <p class="step-plan">
                                        <span class="plan-label">{$t('aiSwarm.lanes.planLabel')}</span>
                                        <span class="plan-text">{maskPathsInText(step.plan, $privacyConfig)}</span>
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
                                            {#each argEntries as arg (`focus-${stepKey}-arg-${arg.key}`)}
                                              <span
                                                class="arg-chip mono"
                                                title={`${arg.key}=${maskPathsInText(arg.full, $privacyConfig)}`}
                                              >
                                                <span class="arg-key">{arg.key}</span><span
                                                  class="arg-eq">=</span
                                                ><span class="arg-val">{maskPathsInText(arg.display, $privacyConfig)}</span>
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
                                            <span
                                              class="obs-status-icon"
                                              class:err={Boolean(step.error)}
                                            >
                                              <Icon
                                                name={step.error ? 'alert-circle' : 'check'}
                                                size={11}
                                              />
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
                                            <Icon
                                              name={obsOpen ? 'chevron-up' : 'chevron-down'}
                                              size={11}
                                            />
                                          </button>
                                          <button
                                            type="button"
                                            class="row-copy-btn always-soft"
                                            title={$t('aiSwarm.blackboard.copyValue')}
                                            aria-label={$t('aiSwarm.blackboard.copyValue')}
                                            on:click={() =>
                                              handleCopyText(step.error || step.output, false)}
                                          >
                                            <Icon name="copy" size={11} />
                                          </button>
                                        </div>

                                        {#if obsOpen}
                                          {#if step.error}
                                            <pre class="obs-pre focus-obs-pre error-pre mono">{maskPathsInText(step.error, $privacyConfig)}</pre>
                                          {/if}
                                          {#if step.output}
                                            <pre class="obs-pre focus-obs-pre mono">{maskPathsInText(step.output, $privacyConfig)}</pre>
                                          {/if}
                                        {/if}
                                      </div>
                                    {/if}
                                  </div>
                                {/each}

                                {#if expandedLane.status === 'running'}
                                  <div class="timeline-live-row">
                                    <span class="mini-spinner" aria-hidden="true"></span>
                                    <span>{expandedLaneLiveStatus.text}</span>
                                  </div>
                                {/if}
                              </div>
                            {/if}
                          </div>
                        </div>
                      {/if}

                      <!-- Full Key Findings -->
                      {#if expandedLane.key_findings.length > 0}
                        <div class="lane-sub-section focus-sub-section">
                          <div class="sub-label">
                            <Icon name="target" size={12} />
                            <span>
                              {$t('aiSwarm.lanes.keyFindings', {
                                count: expandedLane.key_findings.length,
                              })}
                            </span>
                          </div>
                          <ul class="findings-list">
                            {#each expandedLane.key_findings as finding, fIdx (`focus-${expandedLane.role}-f-${fIdx}`)}
                              <li>{finding}</li>
                            {/each}
                          </ul>
                        </div>
                      {/if}

                      <!-- Full Conclusion -->
                      {#if expandedLane.conclusion}
                        <div class="lane-sub-section focus-sub-section">
                          <div class="conclusion-head">
                            <span class="sub-label">
                              <Icon name="check-circle" size={12} />
                              <span>{$t('aiSwarm.lanes.conclusion')}</span>
                            </span>
                            <div class="conclusion-badges">
                              {#if expandedLane.verdict}
                                <span
                                  class="tonal-pill v-{verdictBadgeVariant(expandedLane.verdict)}"
                                >
                                  {formatVerdictText(expandedLane.verdict)}
                                </span>
                              {/if}
                              {#if expandedLane.confidence > 0}
                                <span class="tonal-pill v-neutral mono tabular-nums">
                                  {$t('aiSwarm.lanes.confidence', {
                                    pct: Math.round(
                                      expandedLane.confidence > 1
                                        ? expandedLane.confidence
                                        : expandedLane.confidence * 100,
                                    ),
                                  })}
                                </span>
                              {/if}
                            </div>
                          </div>
                          <p class="conclusion-text focus-conclusion-text">
                            {expandedLane.conclusion}
                          </p>
                        </div>
                      {/if}
                    </div>
                  </article>
                {:else}
                  <div class="surface-section focus-empty-card">
                    <EmptyState
                      icon="layers"
                      title={$t('aiSwarm.zoom.laneUnavailableTitle')}
                      description={$t('aiSwarm.zoom.laneUnavailableDesc')}
                    />
                  </div>
                {/if}

              <!-- 2. Zoomed 3D Sidecar Progress Briefing View -->
              {:else if expandedPane.type === 'briefing'}
                <div class="focus-briefing-stack">
                  <AISwarmDigestCard
                    caseId={currentCaseId}
                    digest={$aiSwarmDigest}
                    loading={$aiSwarmDistilling}
                    running={$aiSwarmRunning}
                    compact={false}
                    autoLoad={false}
                    onDistill={handleDistillBriefing}
                    onApplyNextAction={handleApplyDigestNextActionFromZoom}
                    onCopyText={handleCopyText}
                  />

                  <section
                    class="surface-section briefing-section focus-briefing-card"
                    aria-label={$t('aiSwarm.reporter.ariaLabel')}
                  >
                    <div class="raw-briefing-bar">
                      <button
                        type="button"
                        class="raw-briefing-toggle"
                        aria-expanded={rawBriefingExpanded}
                        on:click={() => (rawBriefingExpanded = !rawBriefingExpanded)}
                      >
                        <Icon name={rawBriefingExpanded ? 'chevron-up' : 'chevron-down'} size={12} />
                        <span>
                          {rawBriefingExpanded
                            ? $t('aiSwarm.reporter.rawFeedCollapse', { count: progressReports.length })
                            : $t('aiSwarm.reporter.rawFeedExpand', { count: progressReports.length })}
                        </span>
                      </button>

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
                    </div>

                    {#if rawBriefingExpanded}
                      <div class="briefing-head focus-briefing-head">
                    <div class="briefing-head-left">
                      {#if activeReport}
                        <span class="tonal-pill v-accent briefing-seq-pill mono tabular-nums">
                          <Icon name="radar" size={11} />
                          <span>{$t('aiSwarm.reporter.badge', { seq: activeReport.seq })}</span>
                        </span>

                        <div
                          class="briefing-progress focus-briefing-progress"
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
                          <span class="briefing-headline focus-briefing-headline">
                            {activeReport.headline}
                          </span>
                        {/if}
                      {:else}
                        <span class="tonal-pill v-accent briefing-seq-pill">
                          <span class="pill-dot pulse"></span>
                          <span>{$t('aiSwarm.reporter.waitingBadge')}</span>
                        </span>
                        <span class="briefing-waiting-copy">
                          {$t('aiSwarm.reporter.waitingHeadline', {
                            sec: effectiveReporterInterval,
                          })}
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
                    </div>
                  </div>

                  {#if activeReport}
                    <div class="briefing-body focus-briefing-body">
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
                                  <span class="scrubber-latest-tag">
                                    ({$t('aiSwarm.reporter.latestTag')})
                                  </span>
                                {/if}
                              </button>
                            {/each}
                          </div>
                        </div>
                      {/if}

                      {#if activeReport.overall_summary}
                        <div class="briefing-block">
                          <span class="briefing-sub-label">
                            {$t('aiSwarm.reporter.overallSummary')}
                          </span>
                          <p class="briefing-summary focus-briefing-summary">
                            {activeReport.overall_summary}
                          </p>
                        </div>
                      {/if}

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
                            {#each activeReport.new_breakthroughs as bt, bIdx (`focus-bt-${activeReport.id}-${bIdx}`)}
                              <li class="breakthrough-item">
                                <span class="breakthrough-dot" aria-hidden="true"></span>
                                <span>{bt}</span>
                              </li>
                            {/each}
                          </ul>
                        </div>
                      {/if}

                      {#if activeReportHasDigests}
                        <div class="briefing-block">
                          <span class="briefing-sub-label">
                            {$t('aiSwarm.reporter.laneDigests')}
                          </span>
                          <div class="lane-digest-grid focus-digest-grid">
                            {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                              {@const digestText = activeReport.lane_digests?.[roleMeta.id] || ''}
                              <div class="lane-digest-tile" class:empty={!digestText}>
                                <div class="lane-digest-head">
                                  <span class="role-icon-inline tone-{roleMeta.tone}">
                                    <Icon name={roleMeta.icon} size={11} />
                                  </span>
                                  <span class="lane-digest-role">{$t(roleMeta.shortKey)}</span>
                                </div>
                                <p class="lane-digest-text focus-digest-text">
                                  {digestText || $t('aiSwarm.reporter.laneNoDigest')}
                                </p>
                              </div>
                            {/each}
                          </div>
                        </div>
                      {/if}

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
                                on:click={() =>
                                  handleFillRecommendedActionFromZoom(
                                    activeReport.recommended_action,
                                  )}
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
                              {#each activeReport.blockers as blocker, blIdx (`focus-bl-${activeReport.id}-${blIdx}`)}
                                <li>{blocker}</li>
                              {/each}
                            </ul>
                          {/if}

                          {#if activeReport.recommended_action}
                            <div class="recommended-action-row">
                              <span class="recommended-action-label">
                                {$t('aiSwarm.reporter.recommendedActionLabel')}
                              </span>
                              <span class="recommended-action-text">
                                {activeReport.recommended_action}
                              </span>
                            </div>
                          {/if}
                        </div>
                      {/if}

                      <div class="briefing-footer mono tabular-nums">
                        <span class="briefing-meta-model truncate">
                          {activeReport.fallback
                            ? $t('aiSwarm.reporter.modelDeterministic')
                            : activeReport.model || $t('aiSwarm.reporter.modelDeterministic')}
                        </span>
                        <div class="briefing-meta-right">
                          <span>
                            {$t('aiSwarm.reporter.metaRound', { round: activeReport.round || 1 })}
                          </span>
                          {#if activeReport.elapsed_ms > 0}
                            <span class="metric-sep">·</span>
                            <span>{formatDuration(activeReport.elapsed_ms)}</span>
                          {/if}
                          {#if activeReport.prompt_tokens + activeReport.completion_tokens > 0}
                            <span class="metric-sep">·</span>
                            <span>
                              {formatCount(
                                activeReport.prompt_tokens + activeReport.completion_tokens,
                              )} tok
                            </span>
                          {/if}
                        </div>
                      </div>
                    </div>
                  {:else}
                    <div class="focus-empty-card">
                      <EmptyState
                        icon="radar"
                        title={$t('aiSwarm.zoom.briefingEmptyTitle')}
                        description={$t('aiSwarm.zoom.briefingEmptyDesc')}
                      />
                    </div>
                  {/if}
                    {/if}
                  </section>
                </div>

              <!-- 3. Zoomed Shared Evidence Blackboard View -->
              {:else if expandedPane.type === 'blackboard'}
                <section class="surface-section blackboard-section focus-blackboard-card">
                  <div class="focus-bb-surface-bar">
                    <div
                      class="bb-view-toggle bb-surface-toggle"
                      role="group"
                      aria-label={$t('aiSwarm.blackboard.surfaceModeAria')}
                    >
                      <button
                        type="button"
                        class="bb-view-btn"
                        class:active={bbSurfaceMode === 'list'}
                        aria-pressed={bbSurfaceMode === 'list'}
                        on:click={() => (bbSurfaceMode = 'list')}
                      >
                        <Icon name="list" size={10} />
                        <span>{$t('aiSwarm.blackboard.surfaceList')}</span>
                      </button>
                      <button
                        type="button"
                        class="bb-view-btn"
                        class:active={bbSurfaceMode === '3d'}
                        aria-pressed={bbSurfaceMode === '3d'}
                        on:click={() => (bbSurfaceMode = '3d')}
                      >
                        <Icon name="layers" size={10} />
                        <span>{$t('aiSwarm.blackboard.surface3D')}</span>
                      </button>
                    </div>
                  </div>
                  {#if bbSurfaceMode === '3d'}
                    <div class="bb-3d-embed-wrap is-focus-zoom">
                      <CaseBlackboard3D
                        caseId={currentCaseId}
                        {blackboard}
                        artifacts={caseArtifacts}
                        notes={caseNotes}
                        swarmRunning={$aiSwarmRunning}
                        compact={false}
                        onBlackboardChanged={handleSwarm3DBlackboardChanged}
                        onRerunPipeline={handleSwarm3DRerunPipeline}
                        onAskCipher={handleSwarm3DAskCipher}
                        onNavigateModule={handleSwarm3DNavigateModule}
                      />
                    </div>
                  {:else if blackboard.length === 0}
                    <p class="blackboard-empty">{$t('aiSwarm.blackboard.empty')}</p>
                  {:else}
                    <div class="bb-controls-bar focus-bb-controls">
                      <div
                        class="bb-phase-strip"
                        role="tablist"
                        aria-label={$t('aiSwarm.blackboard.phaseFilterAria')}
                      >
                        <button
                          type="button"
                          role="tab"
                          aria-selected={bbPhaseFilter === 'all'}
                          class="bb-phase-chip"
                          class:active={bbPhaseFilter === 'all'}
                          on:click={() => selectBlackboardPhaseFilter('all')}
                        >
                          <span>{$t('aiSwarm.blackboard.filterAll')}</span>
                          <span class="bb-phase-count mono tabular-nums">
                            ({blackboard.length})
                          </span>
                        </button>

                        {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                          {@const phaseCount = bbPhaseCounts[roleMeta.phase] || 0}
                          <button
                            type="button"
                            role="tab"
                            aria-selected={bbPhaseFilter === roleMeta.phase}
                            class="bb-phase-chip"
                            class:active={bbPhaseFilter === roleMeta.phase}
                            class:is-empty={phaseCount === 0}
                            on:click={() => selectBlackboardPhaseFilter(roleMeta.phase)}
                          >
                            <span class="bb-phase-dot tone-{roleMeta.tone}" aria-hidden="true"></span>
                            <span>{$t(roleMeta.shortKey)}</span>
                            <span class="bb-phase-count mono tabular-nums">({phaseCount})</span>
                          </button>
                        {/each}
                      </div>

                      {#if bbPhaseFilter === 'all'}
                        <div class="bb-view-row">
                          <div
                            class="bb-view-toggle"
                            role="group"
                            aria-label={$t('aiSwarm.blackboard.viewModeAria')}
                          >
                            <button
                              type="button"
                              class="bb-view-btn"
                              class:active={bbViewMode === 'grouped'}
                              aria-pressed={bbViewMode === 'grouped'}
                              on:click={() => (bbViewMode = 'grouped')}
                            >
                              <Icon name="layers" size={10} />
                              <span>{$t('aiSwarm.blackboard.viewGrouped')}</span>
                            </button>
                            <button
                              type="button"
                              class="bb-view-btn"
                              class:active={bbViewMode === 'timeline'}
                              aria-pressed={bbViewMode === 'timeline'}
                              on:click={() => (bbViewMode = 'timeline')}
                            >
                              <Icon name="clock" size={10} />
                              <span>{$t('aiSwarm.blackboard.viewTimeline')}</span>
                            </button>
                          </div>
                        </div>
                      {/if}
                    </div>

                    {#if bbDisplayGroups.length === 0}
                      <p class="blackboard-empty">{$t('aiSwarm.blackboard.phaseEmpty')}</p>
                    {:else}
                      <div class="blackboard-feed focus-bb-feed">
                        {#each bbDisplayGroups as group (`focus-${group.key}`)}
                          {@const isGroupCollapsed =
                            group.showHeader && Boolean(bbCollapsedPhases[group.phase])}
                          <div class="bb-group-block" class:has-header={group.showHeader}>
                            {#if group.showHeader}
                              <button
                                type="button"
                                class="bb-phase-group-head"
                                aria-expanded={!isGroupCollapsed}
                                on:click={() => toggleBlackboardPhaseGroup(group.phase)}
                              >
                                <Icon
                                  name={isGroupCollapsed ? 'chevron-right' : 'chevron-down'}
                                  size={12}
                                />
                                <span class="role-icon-inline tone-{group.roleMeta.tone}">
                                  <Icon name={group.roleMeta.icon} size={11} />
                                </span>
                                <span class="bb-phase-group-title truncate">
                                  {$t('aiSwarm.blackboard.phaseGroupHeader', {
                                    num: group.phaseLabel,
                                    title: $t(
                                      `aiSwarm.blackboard.phaseTitles.${group.roleMeta.phaseKey}`,
                                    ),
                                  })}
                                </span>
                                <span class="count-pill mono tabular-nums">
                                  {group.entries.length}
                                </span>
                              </button>
                            {/if}

                            {#if !isGroupCollapsed}
                              {#each group.entries as entry (`focus-${entry.id}`)}
                                {@const isEditing = editingEntryId === entry.id}
                                {@const hasRevision = Number(entry.revision) > 0}
                                {@const revOpen = Boolean(bbExpandedRevisions[entry.id])}
                                <div
                                  class="bb-row"
                                  class:is-editing={isEditing}
                                  class:is-revised={hasRevision}
                                >
                                  <div class="bb-row-top">
                                    <span class="tonal-pill v-{blackboardKindVariant(entry.kind)}">
                                      {formatKindLabel(entry.kind, $t)}
                                    </span>
                                    {#if !group.showHeader}
                                      <span class="bb-role-tag">{roleShortLabel(entry.role)}</span>
                                    {/if}
                                    <span class="bb-title" title={entry.title}>{entry.title}</span>
                                    <div class="bb-row-right">
                                      {#if entry.timestamp}
                                        <span class="bb-time mono tabular-nums">
                                          {formatTime(entry.timestamp)}
                                        </span>
                                      {/if}
                                      <button
                                        type="button"
                                        class="bb-edit-btn"
                                        class:active={isEditing}
                                        disabled={bbSubmitting && !isEditing}
                                        title={$t('aiSwarm.blackboard.editBtnTitle')}
                                        aria-label={$t('aiSwarm.blackboard.editBtnTitle')}
                                        aria-expanded={isEditing}
                                        on:click={() => openBlackboardEditor(entry)}
                                      >
                                        <Icon name="edit" size={11} />
                                        <span>{$t('aiSwarm.blackboard.editBtn')}</span>
                                      </button>
                                      <button
                                        type="button"
                                        class="row-copy-btn always-soft"
                                        title={$t('aiSwarm.blackboard.copyValue')}
                                        aria-label={$t('aiSwarm.blackboard.copyValue')}
                                        on:click={() => handleCopyText(entry.value, false)}
                                      >
                                        <Icon name="copy" size={11} />
                                      </button>
                                    </div>
                                  </div>

                                  {#if hasRevision}
                                    <div class="bb-rev-strip">
                                      <button
                                        type="button"
                                        class="bb-rev-pill"
                                        class:open={revOpen}
                                        aria-expanded={revOpen}
                                        title={$t('aiSwarm.blackboard.revisionBadgeTitle')}
                                        on:click={() => toggleRevisionDetails(entry.id)}
                                      >
                                        <Icon name="shield-check" size={10} />
                                        <span class="tabular-nums">
                                          {$t('aiSwarm.blackboard.revisionBadge', {
                                            rev: entry.revision,
                                          })}
                                        </span>
                                        <Icon name={revOpen ? 'chevron-up' : 'chevron-down'} size={10} />
                                      </button>
                                      {#if entry.updated_by === 'user'}
                                        <span class="bb-rev-author">
                                          {$t('aiSwarm.blackboard.updatedByUser')}
                                        </span>
                                      {/if}
                                      {#if entry.updated_at}
                                        <span class="bb-rev-time mono tabular-nums">
                                          {formatTime(entry.updated_at)}
                                        </span>
                                      {/if}
                                    </div>

                                    {#if revOpen}
                                      <div class="bb-rev-drawer">
                                        {#if entry.previous_value}
                                          <div class="bb-rev-field">
                                            <span class="bb-rev-label">
                                              {$t('aiSwarm.blackboard.previousValueLabel')}
                                            </span>
                                            <code class="bb-rev-prev mono">
                                              {entry.previous_value}
                                            </code>
                                          </div>
                                        {/if}
                                        {#if entry.update_reason}
                                          <div class="bb-rev-field">
                                            <span class="bb-rev-label">
                                              {$t('aiSwarm.blackboard.reasonLabel')}
                                            </span>
                                            <p class="bb-rev-copy">{entry.update_reason}</p>
                                          </div>
                                        {/if}
                                        {#if entry.validation_summary}
                                          <div class="bb-rev-field">
                                            <span class="bb-rev-label">
                                              {$t('aiSwarm.blackboard.validatorSummaryLabel')}
                                            </span>
                                            <p class="bb-rev-summary">{entry.validation_summary}</p>
                                          </div>
                                        {/if}
                                        {#if Array.isArray(entry.history) && entry.history.length > 0}
                                          <div class="bb-rev-history">
                                            <span class="bb-rev-label">
                                              {$t('aiSwarm.blackboard.historyTitle', {
                                                count: entry.history.length,
                                              })}
                                            </span>
                                            <div class="bb-rev-history-list">
                                              {#each entry.history as hist, hIdx (`focus-${entry.id}-h-${hist.revision}-${hIdx}`)}
                                                <div class="bb-rev-history-item">
                                                  <div class="bb-rev-history-meta mono tabular-nums">
                                                    <span class="bb-rev-hist-ver">
                                                      v{hist.revision}
                                                    </span>
                                                    {#if hist.validation_score > 0}
                                                      <span class="bb-rev-hist-score">
                                                        {$t('aiSwarm.blackboard.historyScore', {
                                                          score: hist.validation_score,
                                                        })}
                                                      </span>
                                                    {/if}
                                                    {#if hist.timestamp}
                                                      <span class="bb-rev-hist-time">
                                                        {formatTime(hist.timestamp)}
                                                      </span>
                                                    {/if}
                                                  </div>
                                                  {#if hist.value}
                                                    <code class="bb-rev-hist-val mono">
                                                      {hist.value}
                                                    </code>
                                                  {/if}
                                                  {#if hist.reason}
                                                    <p class="bb-rev-hist-reason">{hist.reason}</p>
                                                  {/if}
                                                </div>
                                              {/each}
                                            </div>
                                          </div>
                                        {/if}
                                      </div>
                                    {/if}
                                  {/if}

                                  {#if !isEditing}
                                    <code class="bb-code mono">{entry.value}</code>
                                    {#if entry.evidence}
                                      <p class="bb-detail">{entry.evidence}</p>
                                    {/if}
                                  {:else}
                                    <div
                                      class="bb-editor focus-bb-editor"
                                      role="region"
                                      aria-label={$t('aiSwarm.blackboard.editorTitle')}
                                    >
                                      <div class="bb-editor-head">
                                        <span class="bb-editor-title">
                                          <Icon name="shield-check" size={12} />
                                          <span>{$t('aiSwarm.blackboard.editorTitle')}</span>
                                        </span>
                                        <button
                                          type="button"
                                          class="strip-icon-btn"
                                          disabled={bbSubmitting}
                                          title={$t('aiSwarm.blackboard.cancelBtn')}
                                          aria-label={$t('aiSwarm.blackboard.cancelBtn')}
                                          on:click={closeBlackboardEditor}
                                        >
                                          <Icon name="x" size={12} />
                                        </button>
                                      </div>

                                      <div class="bb-editor-grid">
                                        <label class="bb-editor-field">
                                          <span class="bb-editor-label">
                                            {$t('aiSwarm.blackboard.fieldKind')}
                                          </span>
                                          <select
                                            class="cap-input bb-edit-select"
                                            disabled={bbSubmitting}
                                            bind:value={bbEditKind}
                                          >
                                            {#each SWARM_BLACKBOARD_KINDS as kindOpt (kindOpt)}
                                              <option value={kindOpt}>
                                                {formatKindLabel(kindOpt, $t)}
                                              </option>
                                            {/each}
                                          </select>
                                        </label>

                                        <label class="bb-editor-field">
                                          <span class="bb-editor-label">
                                            {$t('aiSwarm.blackboard.fieldTitle')}
                                          </span>
                                          <input
                                            type="text"
                                            class="cap-input bb-edit-input"
                                            placeholder={$t(
                                              'aiSwarm.blackboard.fieldTitlePlaceholder',
                                            )}
                                            disabled={bbSubmitting}
                                            bind:value={bbEditTitle}
                                            on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                          />
                                        </label>
                                      </div>

                                      <div class="focus-bb-two-col">
                                        <label class="bb-editor-field">
                                          <span class="bb-editor-label">
                                            {$t('aiSwarm.blackboard.fieldValue')}
                                          </span>
                                          <textarea
                                            rows="3"
                                            class="cap-input bb-edit-textarea mono"
                                            placeholder={$t(
                                              'aiSwarm.blackboard.fieldValuePlaceholder',
                                            )}
                                            disabled={bbSubmitting}
                                            bind:value={bbEditValue}
                                            on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                          ></textarea>
                                        </label>

                                        <label class="bb-editor-field">
                                          <span class="bb-editor-label">
                                            {$t('aiSwarm.blackboard.fieldEvidence')}
                                          </span>
                                          <textarea
                                            rows="3"
                                            class="cap-input bb-edit-textarea"
                                            placeholder={$t(
                                              'aiSwarm.blackboard.fieldEvidencePlaceholder',
                                            )}
                                            disabled={bbSubmitting}
                                            bind:value={bbEditEvidence}
                                            on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                          ></textarea>
                                        </label>
                                      </div>

                                      <label class="bb-editor-field">
                                        <span class="bb-editor-label-row">
                                          <span class="bb-editor-label">
                                            {$t('aiSwarm.blackboard.fieldReason')}
                                          </span>
                                          <span class="bb-required-pill">
                                            {$t('aiSwarm.blackboard.requiredTag')}
                                          </span>
                                        </span>
                                        <textarea
                                          rows="3"
                                          class="cap-input bb-edit-textarea bb-reason-textarea"
                                          required
                                          placeholder={$t(
                                            'aiSwarm.blackboard.fieldReasonPlaceholder',
                                          )}
                                          disabled={bbSubmitting}
                                          bind:value={bbEditReason}
                                          on:keydown={(e) => handleBlackboardEditorKeydown(e, entry)}
                                        ></textarea>
                                      </label>

                                      <div class="bb-rerun-box">
                                        <label class="bb-rerun-toggle">
                                          <input
                                            type="checkbox"
                                            class="role-checkbox"
                                            disabled={bbSubmitting}
                                            bind:checked={bbEditAutoRerun}
                                          />
                                          <span class="bb-rerun-toggle-text">
                                            {$t('aiSwarm.blackboard.autoRerunLabel')}
                                          </span>
                                        </label>

                                        {#if bbEditAutoRerun}
                                          <div class="bb-rerun-roles-wrap">
                                            <span class="bb-rerun-roles-label">
                                              {$t('aiSwarm.blackboard.rerunRolesLabel')}
                                            </span>
                                            <div class="bb-rerun-role-chips">
                                              {#each SWARM_ROLES as roleMeta (roleMeta.id)}
                                                {@const roleActive = bbEditRerunRoles.includes(
                                                  roleMeta.id,
                                                )}
                                                <button
                                                  type="button"
                                                  class="bb-rerun-role-chip"
                                                  class:active={roleActive}
                                                  disabled={bbSubmitting}
                                                  aria-pressed={roleActive}
                                                  on:click={() =>
                                                    toggleBlackboardRerunRole(roleMeta.id)}
                                                >
                                                  {#if roleActive}
                                                    <Icon name="check" size={10} />
                                                  {:else}
                                                    <span
                                                      class="bb-phase-dot tone-{roleMeta.tone}"
                                                      aria-hidden="true"
                                                    ></span>
                                                  {/if}
                                                  <span>{$t(roleMeta.shortKey)}</span>
                                                </button>
                                              {/each}
                                            </div>
                                          </div>
                                        {/if}
                                      </div>

                                      {#if bbEditLocalHint}
                                        <div class="bb-local-hint" role="alert">
                                          <Icon name="alert-triangle" size={12} />
                                          <span>{bbEditLocalHint}</span>
                                        </div>
                                      {/if}

                                      {#if bbEditValidationError}
                                        <div
                                          class="bb-validation-card"
                                          class:is-severe={(bbEditValidationError.score || 0) < 40}
                                          role="alert"
                                        >
                                          <div class="bb-validation-head">
                                            <span class="bb-validation-title">
                                              <Icon name="alert-triangle" size={13} />
                                              <span class="tabular-nums">
                                                {$t('aiSwarm.blackboard.rejectedTitle', {
                                                  score: bbEditValidationError.score ?? 0,
                                                })}
                                              </span>
                                            </span>
                                            {#if bbEditValidationError.validator_model || bbEditValidationError.fallback}
                                              <span class="tonal-pill v-neutral mono bb-validator-tag">
                                                {bbEditValidationError.fallback
                                                  ? $t('aiSwarm.blackboard.validatorFallbackTag')
                                                  : bbEditValidationError.validator_model}
                                              </span>
                                            {/if}
                                          </div>

                                          {#if bbEditValidationError.summary}
                                            <p class="bb-validation-summary">
                                              {bbEditValidationError.summary}
                                            </p>
                                          {/if}

                                          {#if Array.isArray(bbEditValidationError.issues) && bbEditValidationError.issues.length > 0}
                                            <div class="bb-validation-issues-wrap">
                                              <span class="bb-validation-issues-heading">
                                                {$t('aiSwarm.blackboard.issuesHeading')}
                                              </span>
                                              <ul class="bb-validation-issues">
                                                {#each bbEditValidationError.issues as issue, iIdx (`focus-bb-issue-${entry.id}-${iIdx}`)}
                                                  <li>{issue}</li>
                                                {/each}
                                              </ul>
                                            </div>
                                          {/if}
                                        </div>
                                      {/if}

                                      <div class="bb-editor-actions">
                                        <Button
                                          variant="ghost"
                                          size="xs"
                                          disabled={bbSubmitting}
                                          on:click={closeBlackboardEditor}
                                        >
                                          {$t('aiSwarm.blackboard.cancelBtn')}
                                        </Button>
                                        <Button
                                          variant="primary"
                                          size="xs"
                                          icon="shield-check"
                                          loading={bbSubmitting}
                                          disabled={bbSubmitting}
                                          on:click={() => handleSubmitBlackboardUpdate(entry)}
                                        >
                                          {#if bbSubmitting && bbSubmittingPhase === 'rerunning'}
                                            {$t('aiSwarm.blackboard.rerunningBtn')}
                                          {:else if bbSubmitting}
                                            {$t('aiSwarm.blackboard.validatingBtn')}
                                          {:else if bbEditAutoRerun}
                                            {$t('aiSwarm.blackboard.submitUpdateAndRerun')}
                                          {:else}
                                            {$t('aiSwarm.blackboard.submitUpdateOnly')}
                                          {/if}
                                        </Button>
                                      </div>
                                    </div>
                                  {/if}
                                </div>
                              {/each}
                            {/if}
                          </div>
                        {/each}
                      </div>
                    {/if}
                  {/if}
                </section>

              <!-- 4. Zoomed 4-Phase Synthesis View -->
              {:else if expandedPane.type === 'synthesis'}
                {#if showSynthesisSection}
                  <AISwarmSynthesisCard
                    {synthesis}
                    {session}
                    {synthesisPhaseItems}
                    compact={false}
                    inRail={false}
                    isZoomed={true}
                    onToggleZoom={closeSwarmExpandedPane}
                    {savingNote}
                    {savedNoteSessionId}
                    onCopyText={handleCopyText}
                    onSaveToNote={handleSaveSynthesisToNote}
                    onOpenWriteup={handleOpenWriteup}
                    onOpenCallGraph={handleOpenCallGraphFromZoom}
                    onOpenInGateway={handleOpenEndpointInGateway}
                    onOpenInRELab={handleOpenAlgoInRELab}
                  />
                {:else}
                  <div class="surface-section focus-empty-card">
                    <EmptyState
                      icon="shield-check"
                      title={$t('aiSwarm.warroom.synthesisEmptyTitle')}
                      description={$t('aiSwarm.warroom.synthesisEmptyDesc')}
                    />
                  </div>
                {/if}

              <!-- 5. Zoomed 4D Anti-Fixation Audit & Archive Vault View -->
              {:else if expandedPane.type === 'audit'}
                <AISwarmAuditArchive
                  {session}
                  caseId={currentCaseId}
                  compact={false}
                  isZoomed={true}
                  onToggleZoom={closeSwarmExpandedPane}
                  onFalsificationRerun={handleFalsificationRerunFromZoom}
                />

              <!-- 6. Zoomed Working Memory Inspector View -->
              {:else if expandedPane.type === 'memory'}
                <section class="surface-section focus-memory-card">
                  <div class="memory-inspector focus-memory-body">
                    <div class="memory-inspector-head">
                      <div class="memory-head-left">
                        <Icon name="layers" size={13} />
                        <span class="memory-title">{$t('aiSwarm.memory.title')}</span>
                        {#if workingMemory?.compacted_up_to_step > 0}
                          <span class="memory-caption mono tabular-nums">
                            {$t('aiSwarm.memory.compactedUpTo', {
                              step: workingMemory.compacted_up_to_step,
                            })}
                          </span>
                        {/if}
                      </div>
                      {#if compactionCount > 0}
                        <span class="tonal-pill v-purple mono tabular-nums">
                          {$t('aiSwarm.milestones.compactionBtn', { count: compactionCount })}
                        </span>
                      {/if}
                    </div>

                    {#if !hasWorkingMemoryData}
                      <p class="memory-empty">{$t('aiSwarm.memory.empty')}</p>
                    {:else}
                      <div class="memory-sections focus-memory-sections">
                        {#if workingMemory.summary}
                          <div class="memory-block">
                            <span class="memory-sub-label">{$t('aiSwarm.memory.summary')}</span>
                            <p class="memory-summary-text focus-memory-summary">
                              {workingMemory.summary}
                            </p>
                          </div>
                        {/if}

                        {#if workingMemory.confirmed_facts.length > 0}
                          <div class="memory-block">
                            <span class="memory-sub-label">
                              {$t('aiSwarm.memory.confirmedFacts', {
                                count: workingMemory.confirmed_facts.length,
                              })}
                            </span>
                            <ul class="memory-list">
                              {#each workingMemory.confirmed_facts as fact, fIdx (`focus-wm-fact-${fIdx}`)}
                                <li>{fact}</li>
                              {/each}
                            </ul>
                          </div>
                        {/if}

                        {#if workingMemory.artifact_paths.length > 0}
                          <div class="memory-block">
                            <span class="memory-sub-label">
                              {$t('aiSwarm.memory.artifactPaths', {
                                count: workingMemory.artifact_paths.length,
                              })}
                            </span>
                            <div class="memory-paths">
                              {#each workingMemory.artifact_paths as artPath, aIdx (`focus-wm-art-${aIdx}`)}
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
                          <div class="memory-two-col">
                            {#if workingMemory.rejected_hypotheses.length > 0}
                              <div class="memory-block muted-block">
                                <span class="memory-sub-label">
                                  {$t('aiSwarm.memory.rejectedHypotheses', {
                                    count: workingMemory.rejected_hypotheses.length,
                                  })}
                                </span>
                                <ul class="memory-list muted">
                                  {#each workingMemory.rejected_hypotheses as rej, rIdx (`focus-wm-rej-${rIdx}`)}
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
                                  {#each workingMemory.open_questions as q, qIdx (`focus-wm-q-${qIdx}`)}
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
                </section>
              {/if}
            </div>
          </div>
        {/if}
      </div>
    </div>
  </div>
{/if}

<StageEvidenceHandoffDrawer
  open={Boolean(dossierRole)}
  caseId={currentCaseId}
  role={dossierRole}
  {session}
  reCase={currentCase}
  running={$aiSwarmRunning}
  onClose={closeStageDossier}
  onDispatchCuratedContext={handleDispatchCuratedContext}
  onQuickSendModule={handleQuickSendFromDossier}
/>

<style>
  .swarm-panel {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 100%;
    color: var(--text-primary);
  }

  .swarm-panel.compact {
    flex: 1 1 0;
    width: 100%;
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

  .milestone-rail-wrap.fullscreen-drawer {
    flex-shrink: 0;
    max-height: 40vh;
    overflow-y: auto;
    overflow-x: hidden;
    border-radius: 0;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    position: relative;
    z-index: 5;
  }

  .milestone-rail-wrap.fullscreen-drawer .memory-inspector {
    max-height: none;
    overflow: visible;
    border-top: none;
    background: transparent;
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
    min-height: 0;
  }

  .compact .swarm-body {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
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
    flex-shrink: 0;
  }

  .no-profile-banner.fullscreen-banner {
    margin: 10px 14px 0;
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
    flex-shrink: 0;
  }

  .session-error-banner.warroom-error-banner {
    max-height: 84px;
    overflow-y: auto;
    overflow-x: hidden;
  }

  /* ==================== Surface Sections (Single Hairline Elevation) ==================== */
  .surface-section {
    position: relative;
    isolation: isolate;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    flex-shrink: 0;
  }

  .setup-section.fullscreen-drawer {
    flex-shrink: 0;
    max-height: 40vh;
    overflow-y: auto;
    overflow-x: hidden;
    border-radius: 0;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    position: relative;
    z-index: 5;
  }

  .setup-section.fullscreen-drawer.no-session {
    max-height: 62vh;
  }

  .section-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 8px 12px;
    min-height: 36px;
    flex-shrink: 0;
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
    flex: 1 1 280px;
  }

  .mode-ribbon-pill {
    font-weight: 550;
  }

  .segmented {
    display: inline-flex;
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
    width: fit-content;
    max-width: 100%;
  }

  .mode-segmented {
    flex-wrap: wrap;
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
    white-space: nowrap;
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

  .seg-rec-badge {
    display: inline-flex;
    align-items: center;
    height: 15px;
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--status-info) 13%, transparent);
    color: var(--status-info);
    font-size: 9.5px;
    font-weight: 600;
    line-height: 1;
  }

  .mode-hint {
    display: inline-flex;
    align-items: flex-start;
    gap: 4px;
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .mode-hint.mode-hint-warn {
    color: var(--status-warning);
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
    flex-shrink: 0;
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
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .bb-controls-bar {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 10px;
    border-top: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 1.8%, transparent);
    flex-shrink: 0;
  }

  .bb-phase-strip {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .bb-phase-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast), opacity var(--transition-fast);
  }

  .bb-phase-chip:hover {
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
    color: var(--text-primary);
  }

  .bb-phase-chip.is-empty {
    opacity: 0.52;
  }

  .bb-phase-chip.is-empty:hover {
    opacity: 0.85;
  }

  .bb-phase-chip.active {
    opacity: 1;
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .bb-phase-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--text-faint);
  }

  .bb-phase-dot.tone-info {
    background: var(--status-info);
  }

  .bb-phase-dot.tone-warning {
    background: var(--status-warning);
  }

  .bb-phase-dot.tone-purple {
    background: var(--status-purple);
  }

  .bb-phase-dot.tone-success {
    background: var(--status-success);
  }

  .bb-phase-count {
    font-size: 10px;
    color: var(--text-muted);
  }

  .bb-phase-chip.active .bb-phase-count {
    color: var(--text-secondary);
  }

  .bb-view-row {
    display: flex;
    align-items: center;
    justify-content: flex-end;
  }

  .bb-view-toggle {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 2px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    border: 1px solid var(--border-subtle);
  }

  .bb-view-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: 3px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .bb-view-btn:hover {
    color: var(--text-primary);
  }

  .bb-view-btn.active {
    background: var(--bg-elevated);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .bb-surface-toggle {
    flex-shrink: 0;
  }

  .focus-bb-surface-bar {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 0 0 8px;
  }

  .bb-3d-embed-wrap {
    width: 100%;
    height: 460px;
    min-height: 420px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .bb-3d-embed-wrap.is-fullscreen-rail {
    flex: 1;
    height: 100%;
    min-height: 480px;
  }

  .bb-3d-embed-wrap.is-focus-zoom {
    flex: 1;
    height: calc(100vh - 210px);
    min-height: 540px;
  }

  .bb-3d-zoomed-placeholder {
    align-items: center;
    justify-content: center;
    gap: 8px;
    background: var(--bg-app);
    border: 1px dashed var(--border-default);
    border-radius: var(--radius-lg);
    color: var(--text-muted);
    font-size: var(--text-xs);
  }

  .blackboard-feed {
    display: flex;
    flex-direction: column;
    max-height: 320px;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 2px 0;
    border-top: 1px solid var(--border-subtle);
  }

  .blackboard-feed.has-editor {
    max-height: 540px;
  }

  .blackboard-feed.rail-feed {
    max-height: none;
    overflow: visible;
    padding: 2px 0;
  }

  .bb-group-block {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .bb-group-block.has-header + .bb-group-block.has-header {
    border-top: 1px solid var(--border-subtle);
  }

  .bb-phase-group-head {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 7px 11px;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 2.5%, var(--bg-surface));
    color: var(--text-secondary);
    font-size: 11.5px;
    font-weight: 600;
    text-align: left;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .bb-phase-group-head:hover {
    background: color-mix(in srgb, var(--text-primary) 5%, var(--bg-surface));
    color: var(--text-primary);
  }

  .bb-phase-group-title {
    flex: 1;
    min-width: 0;
    letter-spacing: -0.005em;
  }

  .bb-row {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    transition: background var(--transition-fast);
  }

  .bb-row:last-child {
    border-bottom: none;
  }

  .bb-row:hover {
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
  }

  .bb-row.is-revised {
    background: color-mix(in srgb, var(--status-purple) 2.5%, transparent);
  }

  .bb-row.is-editing {
    background: color-mix(in srgb, var(--bg-elevated) 55%, var(--bg-surface));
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
    flex: 1 1 80px;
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

  .bb-edit-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: color-mix(in srgb, var(--text-primary) 4.5%, transparent);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast), opacity var(--transition-fast);
  }

  .bb-edit-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--text-primary) 9%, transparent);
    color: var(--text-primary);
  }

  .bb-edit-btn.active {
    background: color-mix(in srgb, var(--status-purple) 12%, transparent);
    border-color: color-mix(in srgb, var(--status-purple) 26%, transparent);
    color: var(--status-purple);
    font-weight: 600;
  }

  .bb-edit-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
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

  .bb-rev-strip {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb-rev-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid color-mix(in srgb, var(--status-purple) 20%, transparent);
    background: color-mix(in srgb, var(--status-purple) 11%, transparent);
    color: var(--status-purple);
    font-size: 10.5px;
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .bb-rev-pill:hover,
  .bb-rev-pill.open {
    background: color-mix(in srgb, var(--status-purple) 17%, transparent);
    border-color: color-mix(in srgb, var(--status-purple) 32%, transparent);
  }

  .bb-rev-author {
    font-size: 10px;
    color: var(--text-muted);
  }

  .bb-rev-time {
    font-size: 10px;
    color: var(--text-faint);
  }

  .bb-rev-drawer {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-purple) 5%, var(--bg-elevated));
    border: 1px solid color-mix(in srgb, var(--status-purple) 20%, var(--border-subtle));
  }

  .bb-rev-field {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .bb-rev-label {
    font-size: 10px;
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.01em;
  }

  .bb-rev-prev {
    display: block;
    font-size: 11px;
    line-height: 1.4;
    color: var(--text-muted);
    text-decoration: line-through;
    background: color-mix(in srgb, var(--text-primary) 3%, transparent);
    padding: 3px 6px;
    border-radius: var(--radius-xs);
    overflow-wrap: anywhere;
    word-break: break-word;
  }

  .bb-rev-copy,
  .bb-rev-summary {
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .bb-rev-summary {
    color: var(--status-purple);
  }

  .bb-rev-history {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding-top: 5px;
    border-top: 1px solid var(--border-subtle);
  }

  .bb-rev-history-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .bb-rev-history-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 5px 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    border: 1px solid var(--border-subtle);
  }

  .bb-rev-history-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10px;
    color: var(--text-muted);
  }

  .bb-rev-hist-ver {
    font-weight: 600;
    color: var(--status-purple);
  }

  .bb-rev-hist-score {
    color: var(--status-success);
  }

  .bb-rev-hist-time {
    margin-left: auto;
    color: var(--text-faint);
  }

  .bb-rev-hist-val {
    font-size: 10.5px;
    color: var(--text-secondary);
    overflow-wrap: anywhere;
    word-break: break-word;
  }

  .bb-rev-hist-reason {
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: 1.4;
    word-break: break-word;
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

  /* Inline Reason-Validated Evidence Editor */
  .bb-editor {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 3px;
    padding: 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    box-shadow: var(--shadow-sm);
  }

  .bb-editor-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .bb-editor-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .bb-editor-grid {
    display: grid;
    grid-template-columns: 104px minmax(0, 1fr);
    gap: 7px;
  }

  .bb-editor-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .bb-editor-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .bb-editor-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .bb-required-pill {
    display: inline-flex;
    align-items: center;
    height: 16px;
    padding: 0 5px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
    font-size: 10px;
    font-weight: 600;
  }

  .bb-edit-select,
  .bb-edit-input {
    width: 100%;
    height: 27px;
    padding: 0 8px;
    font-size: 11.5px;
    border-color: var(--border-subtle);
  }

  .bb-edit-textarea {
    width: 100%;
    height: auto;
    padding: 6px 8px;
    resize: vertical;
    font-size: 11.5px;
    line-height: var(--leading-normal);
    border-color: var(--border-subtle);
  }

  .bb-reason-textarea {
    border-color: color-mix(in srgb, var(--status-warning) 26%, var(--border-default));
  }

  .bb-rerun-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 9px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 2.5%, var(--bg-surface));
    border: 1px solid var(--border-subtle);
  }

  .bb-rerun-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }

  .bb-rerun-toggle-text {
    font-size: 11.5px;
    font-weight: 550;
    color: var(--text-primary);
  }

  .bb-rerun-roles-wrap {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-top: 2px;
  }

  .bb-rerun-roles-label {
    font-size: 10px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .bb-rerun-role-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .bb-rerun-role-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .bb-rerun-role-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .bb-rerun-role-chip.active {
    background: color-mix(in srgb, var(--accent) 11%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--accent) 26%, var(--border-subtle));
    color: var(--text-primary);
    font-weight: 600;
  }

  .bb-rerun-role-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .bb-local-hint {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-xs);
    background: var(--status-warning-bg);
    border: 1px solid color-mix(in srgb, var(--status-warning) 28%, transparent);
    color: var(--status-warning);
    font-size: 11px;
    line-height: 1.4;
  }

  .bb-validation-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--status-warning) 8%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--status-warning) 30%, var(--border-subtle));
  }

  .bb-validation-card.is-severe {
    background: color-mix(in srgb, var(--status-danger) 8%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--status-danger) 30%, var(--border-subtle));
  }

  .bb-validation-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb-validation-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--status-warning);
  }

  .bb-validation-card.is-severe .bb-validation-title {
    color: var(--status-danger);
  }

  .bb-validator-tag {
    max-width: 140px;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .bb-validation-summary {
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--text-primary);
    word-break: break-word;
  }

  .bb-validation-issues-wrap {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .bb-validation-issues-heading {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .bb-validation-issues {
    margin: 0;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .bb-editor-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
    padding-top: 2px;
  }

  /* ==================== Section 3: Concurrent Agent Lanes ==================== */
  .lanes-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
    min-width: 0;
  }

  .lanes-header-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 2px;
    flex-shrink: 0;
  }

  .lane-tabs {
    display: flex;
    align-items: center;
    gap: 2px;
    border-bottom: 1px solid var(--border-subtle);
    overflow-x: auto;
    scrollbar-width: none;
    flex-shrink: 0;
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

  .status-dot.v-info {
    background: var(--status-info);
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

  .lane-card.phase-stage-paused {
    border-color: var(--status-warning-border);
    box-shadow: inset 3px 0 0 var(--status-warning);
  }

  .lane-card.phase-ready-advance {
    border-color: var(--status-success-border);
    box-shadow: inset 3px 0 0 var(--status-success);
  }

  .lane-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 12px 6px;
    flex-wrap: wrap;
    flex-shrink: 0;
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

  .lane-status-chip.v-info {
    background: color-mix(in srgb, var(--status-info) 11%, transparent);
    color: var(--status-info);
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

  .lane-phase-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    max-width: 220px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
    font-weight: 600;
    flex-shrink: 0;
    white-space: nowrap;
  }

  .lane-phase-pill.v-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .lane-phase-pill.v-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .lane-phase-pill.v-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .lane-phase-pill.v-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .lane-phase-pill.v-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .lane-phase-pill.v-neutral {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    border-color: var(--border-subtle);
    color: var(--text-muted);
  }

  .lane-phase-cta {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      filter var(--transition-fast);
  }

  .lane-phase-cta:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .lane-phase-cta.v-advance {
    background: var(--status-success);
    border-color: var(--status-success);
    color: var(--text-inverse);
  }

  .lane-phase-cta.v-advance:hover:not(:disabled) {
    filter: brightness(1.06);
  }

  .lane-phase-cta.v-resume {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .lane-phase-cta.v-resume:hover:not(:disabled) {
    border-color: var(--status-warning);
  }

  .lane-phase-cue {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 0 12px 8px;
    padding: 5px 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    min-width: 0;
    flex-shrink: 0;
  }

  .lane-phase-cue.v-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
    font-weight: 600;
  }

  .lane-phase-cue.v-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
    font-weight: 600;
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
    flex-shrink: 0;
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
    flex-shrink: 0;
  }

  /* ==================== Lane Precondition Gate Card & Inline Banner ==================== */
  .lane-gate-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin: 10px 12px;
    padding: 12px 13px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--text-primary) 2.6%, var(--bg-elevated));
    border: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .lane-gate-card.is-waiting {
    background: color-mix(in srgb, var(--status-info) 6%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--status-info) 20%, var(--border-subtle));
  }

  .lane-gate-card.is-blocked {
    background: color-mix(in srgb, var(--status-warning) 6.5%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--status-warning) 24%, var(--border-subtle));
  }

  .lane-gate-head {
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .lane-gate-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    flex-shrink: 0;
  }

  .lane-gate-card.is-waiting .lane-gate-icon {
    background: color-mix(in srgb, var(--status-info) 13%, transparent);
    color: var(--status-info);
  }

  .lane-gate-card.is-blocked .lane-gate-icon {
    background: color-mix(in srgb, var(--status-warning) 14%, transparent);
    color: var(--status-warning);
  }

  .lane-gate-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .gate-dep-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .gate-dep-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .gate-dep-chips {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .gate-dep-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5.5%, transparent);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 550;
    white-space: nowrap;
  }

  .gate-dep-chips.compact-deps .gate-dep-chip {
    height: 18px;
    padding: 0 6px;
    font-size: 10px;
  }

  .gate-dep-chip.v-success {
    background: color-mix(in srgb, var(--status-success) 11%, transparent);
    color: var(--status-success);
  }

  .gate-dep-chip.v-accent {
    background: color-mix(in srgb, var(--accent) 10%, transparent);
    color: var(--accent);
  }

  .gate-dep-chip.v-info {
    background: color-mix(in srgb, var(--status-info) 11%, transparent);
    color: var(--status-info);
  }

  .gate-dep-chip.v-warning {
    background: color-mix(in srgb, var(--status-warning) 12%, transparent);
    color: var(--status-warning);
  }

  .gate-dep-chip.v-danger {
    background: color-mix(in srgb, var(--status-danger) 12%, transparent);
    color: var(--status-danger);
  }

  .lane-gate-reason {
    margin: 0;
    font-size: 11.5px;
    line-height: var(--leading-relaxed);
    color: var(--text-secondary);
    word-break: break-word;
  }

  .lane-gate-banner {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin: 8px 12px 2px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 3%, var(--bg-elevated));
    border: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .lane-gate-banner.is-waiting {
    background: color-mix(in srgb, var(--status-info) 6%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--status-info) 20%, var(--border-subtle));
  }

  .lane-gate-banner.is-blocked {
    background: color-mix(in srgb, var(--status-warning) 6.5%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--status-warning) 24%, var(--border-subtle));
  }

  .lane-gate-banner-top {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .lane-gate-banner-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    font-weight: 600;
    white-space: nowrap;
  }

  .lane-gate-banner.is-waiting .lane-gate-banner-tag {
    color: var(--status-info);
  }

  .lane-gate-banner.is-blocked .lane-gate-banner-tag {
    color: var(--status-warning);
  }

  .lane-gate-banner-reason {
    margin: 0;
    font-size: 11px;
    line-height: var(--leading-normal);
    color: var(--text-secondary);
    word-break: break-word;
  }

  /* ==================== Structured Step Timeline ==================== */
  .lane-steps-section {
    border-top: 1px solid var(--border-subtle);
    flex-shrink: 0;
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
    flex-shrink: 0;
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

  /* ==================== Shared Inline Icon & Copy Row Utilities ==================== */
  .role-icon-inline {
    display: inline-flex;
    align-items: center;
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

  /* ==================== Fullscreen War-Room Command Ribbon ==================== */
  .swarm-panel.fullscreen {
    flex: 1 1 0;
    width: 100%;
    height: 100%;
    min-height: 0;
    gap: 0;
    overflow: hidden;
    background: var(--bg-app);
  }

  .warroom-ribbon {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 40px;
    padding: 6px 14px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .warroom-ribbon-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1 1 auto;
    flex-wrap: wrap;
  }

  .warroom-ribbon-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .ribbon-sep {
    width: 1px;
    height: 14px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .ribbon-milestones {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-wrap: wrap;
  }

  .material-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 180px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }

  .material-chip.swapped {
    background: color-mix(in srgb, var(--status-success) 10%, var(--bg-elevated));
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .warroom-layout-switch {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    border: 1px solid var(--border-subtle);
  }

  .layout-switch-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: calc(var(--radius-sm) - 2px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .layout-switch-btn:hover {
    color: var(--text-primary);
  }

  .layout-switch-btn.active {
    background: var(--bg-elevated);
    border-color: var(--border-subtle);
    color: var(--text-primary);
    font-weight: 600;
  }

  .synthesis-ribbon-pill {
    border: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-secondary);
  }

  .synthesis-ribbon-pill.ready {
    border-color: color-mix(in srgb, var(--status-success) 28%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-success) 9%, var(--bg-elevated));
    color: var(--status-success);
  }

  .synthesis-ribbon-pill.active {
    border-color: color-mix(in srgb, var(--status-success) 45%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-success) 16%, var(--bg-elevated));
    color: var(--status-success);
    font-weight: 600;
  }

  .emerald-ready-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--status-success) 24%, transparent);
    flex-shrink: 0;
  }

  .audit-status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .audit-status-dot.tone-warning {
    background: var(--status-warning);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--status-warning) 24%, transparent);
  }

  .audit-status-dot.tone-danger {
    background: var(--status-danger);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--status-danger) 28%, transparent);
  }

  .audit-ribbon-pill {
    border: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-secondary);
  }

  .audit-ribbon-pill.tone-success {
    border-color: color-mix(in srgb, var(--status-success) 28%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-success) 9%, var(--bg-elevated));
    color: var(--status-success);
  }

  .audit-ribbon-pill.tone-warning {
    border-color: color-mix(in srgb, var(--status-warning) 30%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-warning) 10%, var(--bg-elevated));
    color: var(--status-warning);
  }

  .audit-ribbon-pill.tone-danger {
    border-color: color-mix(in srgb, var(--status-danger) 36%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-danger) 12%, var(--bg-elevated));
    color: var(--status-danger);
    font-weight: 600;
  }

  .audit-ribbon-pill.active {
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .audit-ribbon-pill.tone-success.active {
    border-color: color-mix(in srgb, var(--status-success) 45%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-success) 16%, var(--bg-elevated));
  }

  .audit-ribbon-pill.tone-warning.active {
    border-color: color-mix(in srgb, var(--status-warning) 48%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-warning) 18%, var(--bg-elevated));
  }

  .audit-ribbon-pill.tone-danger.active {
    border-color: color-mix(in srgb, var(--status-danger) 55%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-danger) 20%, var(--bg-elevated));
  }

  .audit-ribbon-pill.tone-neutral.active {
    border-color: var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .sidebar-audit-section {
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .sidebar-audit-trigger {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 12px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    cursor: pointer;
    text-align: left;
    transition: background var(--transition-fast);
  }

  .sidebar-audit-trigger:hover {
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
  }

  .sidebar-audit-title-group {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .sidebar-audit-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    color: var(--text-muted);
  }

  .sidebar-audit-icon.tone-success {
    color: var(--status-success);
  }

  .sidebar-audit-icon.tone-warning {
    color: var(--status-warning);
  }

  .sidebar-audit-icon.tone-danger {
    color: var(--status-danger);
  }

  .sidebar-audit-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sidebar-audit-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    color: var(--text-muted);
  }

  .sidebar-audit-body {
    padding: 0 10px 10px;
    border-top: 1px solid var(--border-subtle);
    padding-top: 10px;
  }

  .intel-toggle-btn.active {
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--accent) 30%, var(--border-subtle));
    color: var(--accent);
  }

  .intel-count {
    font-size: var(--text-2xs);
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 8%, transparent);
  }

  /* ==================== Fullscreen Multi-Agent War-Room Stage ==================== */
  .workspace-split {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
    flex-shrink: 0;
  }

  .workspace-intel,
  .workspace-primary {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
    flex-shrink: 0;
  }

  .sidebar-intel-stack {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }

  .swarm-panel.fullscreen .swarm-body {
    flex: 1 1 0;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    gap: 0;
    padding: 0;
  }

  .workspace-split.warroom-split {
    flex-direction: row;
    align-items: stretch;
    gap: 0;
    flex: 1 1 0;
    min-height: 0;
    overflow: hidden;
  }

  .workspace-split.warroom-split .workspace-primary.warroom-main {
    order: 1;
    flex: 1 1 0;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px 14px;
  }

  .workspace-split.warroom-split .workspace-intel.warroom-intel-rail {
    order: 2;
    width: 380px;
    min-width: 360px;
    max-width: 400px;
    flex-shrink: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 0;
    overflow: hidden;
    border-left: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--bg-surface) 42%, var(--bg-app));
    position: relative;
    isolation: isolate;
  }

  .workspace-intel.intel-hidden {
    display: none;
  }

  /* 4-Tab Segmented Right Intelligence Rail */
  .intel-rail-tabs {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 3px;
    padding: 7px 8px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .intel-rail-tab {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 28px;
    padding: 0 5px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    min-width: 0;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .intel-rail-tab:hover {
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    color: var(--text-primary);
  }

  .intel-rail-tab.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .intel-tab-count {
    font-size: 10.5px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .intel-rail-tab.active .intel-tab-count {
    color: var(--text-secondary);
  }

  .intel-rail-scroll {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .rail-empty-card {
    padding: 20px 14px;
  }

  .warroom-lanes-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex: 1 1 0;
    min-height: 0;
    overflow: hidden;
  }

  .warroom-graph-stage {
    display: flex;
    flex-direction: column;
    flex: 1 1 0;
    min-height: 0;
    min-width: 0;
    overflow: hidden;
    position: relative;
    isolation: isolate;
  }

  .warroom-graph-stage :global(.call-graph-root) {
    flex: 1 1 0;
    min-height: 0;
    height: 100%;
  }

  .callgraph-strip-btn {
    border-color: color-mix(in srgb, var(--accent) 28%, var(--border-subtle));
    background: color-mix(in srgb, var(--accent) 10%, transparent);
    color: var(--accent);
  }

  .callgraph-strip-btn:hover {
    border-color: color-mix(in srgb, var(--accent) 44%, var(--border-subtle));
    background: color-mix(in srgb, var(--accent) 18%, transparent);
    color: var(--accent);
  }

  .lanes-grid.warroom-2x2 {
    display: grid;
    flex: 1 1 0;
    min-height: 0;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    grid-template-rows: repeat(2, minmax(0, 1fr));
    gap: 10px;
    overflow: hidden;
  }

  .lanes-grid.warroom-4col {
    display: grid;
    flex: 1 1 0;
    min-height: 0;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    grid-template-rows: minmax(0, 1fr);
    gap: 10px;
    overflow: hidden;
  }

  @media (max-width: 1280px) {
    .lanes-grid.warroom-4col {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      grid-template-rows: repeat(2, minmax(0, 1fr));
    }
    .workspace-split.warroom-split .workspace-intel.warroom-intel-rail {
      width: 340px;
      min-width: 320px;
    }
  }

  .lanes-grid.warroom-focus {
    display: flex;
    flex-direction: column;
    flex: 1 1 0;
    min-height: 0;
    gap: 10px;
    overflow: hidden;
  }

  .lanes-grid.warroom-focus.multi-focus {
    overflow-y: auto;
    overflow-x: hidden;
  }

  .lane-card.warroom-pane {
    display: flex;
    flex-direction: column;
    min-height: 0;
    height: 100%;
    overflow: hidden;
    position: relative;
    isolation: isolate;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
  }

  .lane-scroll-area {
    display: flex;
    flex-direction: column;
    gap: 0;
    min-height: 0;
  }

  .lane-card.warroom-pane .lane-scroll-area {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
    gap: 10px;
  }

  .lane-card.warroom-pane .lane-steps-section {
    border-top: none;
  }

  .lane-card.warroom-pane .steps-accordion-btn {
    padding: 4px 0 6px;
  }

  .lane-card.warroom-pane .steps-timeline-scroll {
    max-height: none;
    overflow-y: visible;
    padding: 4px 0 2px;
  }

  .lane-card.warroom-pane .lane-sub-section {
    padding: 10px 0 0;
  }

  .lane-card.warroom-pane .lane-error-row {
    border-top: none;
    border-radius: var(--radius-sm);
    padding: 8px 10px;
  }

  .lane-card.warroom-pane .lane-gate-card,
  .lane-card.warroom-pane .lane-gate-banner {
    margin: 0;
  }

  .blocker-banner.warroom-blocker {
    flex-shrink: 0;
    max-height: 110px;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 8px 10px;
    gap: 6px;
  }

  .lane-head-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .lane-reply-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .lane-reply-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .lane-dossier-btn {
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
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .lane-dossier-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .lane-dossier-btn.prominent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .lane-dossier-btn.prominent:hover {
    background: var(--bg-active);
    border-color: var(--accent);
  }

  .lane-curated-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
  }

  .lane-curated-pill:hover {
    background: var(--bg-active);
    border-color: var(--accent);
  }

  /* ==================== Human-in-the-Loop Blocker Strip ==================== */
  .blocker-banner {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--status-warning) 7%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--status-warning) 26%, var(--border-subtle));
    flex-shrink: 0;
  }

  .blocker-banner-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-shrink: 0;
  }

  .blocker-banner-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--status-warning);
  }

  .blocker-items-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .blocker-item-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--bg-elevated) 84%, transparent);
    border: 1px solid var(--border-subtle);
  }

  .blocker-item-main {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1;
  }

  .blocker-item-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .blocker-item-question {
    margin: 0;
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .blocker-reply-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid color-mix(in srgb, var(--status-warning) 34%, var(--border-subtle));
    background: color-mix(in srgb, var(--status-warning) 12%, var(--bg-surface));
    color: var(--status-warning);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .blocker-reply-btn:hover {
    background: color-mix(in srgb, var(--status-warning) 20%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--status-warning) 48%, transparent);
  }

  /* ==================== Conversational Reply-to-Continue Command Bar ==================== */
  .bottom-dock.convo-dock {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 7px;
    position: relative;
  }

  .convo-history-drawer {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    max-height: 210px;
  }

  .convo-history-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .convo-history-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .convo-history-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    overflow-y: auto;
    min-height: 0;
  }

  .convo-msg {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 3%, var(--bg-surface));
    border: 1px solid var(--border-subtle);
  }

  .convo-msg.sender-user {
    background: color-mix(in srgb, var(--accent) 6%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--accent) 18%, var(--border-subtle));
  }

  .convo-msg-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .convo-targets {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .convo-time {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .convo-msg-body {
    margin: 0;
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .convo-tools-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .convo-tools-left,
  .convo-tools-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .reply-scope-select {
    height: 26px;
    max-width: 230px;
    padding: 0 8px;
    font-size: var(--text-xs);
    border-color: var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-primary);
  }

  .swap-pill-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--text-primary) 4%, transparent);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .swap-pill-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .swap-pill-btn.active {
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--accent) 30%, var(--border-subtle));
    color: var(--accent);
  }

  .swap-pill-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .override-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 170px;
    height: 24px;
    padding: 0 4px 0 7px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-xs);
  }

  .override-chip-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 16px;
    height: 16px;
    padding: 0;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: inherit;
    cursor: pointer;
  }

  .override-chip-clear:hover {
    background: color-mix(in srgb, var(--status-success) 20%, transparent);
  }

  .device-picker-wrap {
    position: relative;
  }

  .device-picker-popover {
    position: absolute;
    bottom: calc(100% + 6px);
    left: 0;
    z-index: var(--z-dropdown);
    width: 260px;
    padding: 8px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .device-popover-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .device-popover-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .device-popover-state,
  .device-popover-empty {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 2px 0;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .device-popover-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    max-height: 160px;
    overflow-y: auto;
  }

  .device-option-btn {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    width: 100%;
    padding: 5px 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: var(--text-xs);
    cursor: pointer;
    text-align: left;
  }

  .device-option-btn:hover,
  .device-option-btn.selected {
    background: var(--bg-hover);
    border-color: var(--accent-border);
  }

  .convo-input-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  /* ==================== Uniform Sub-Block 1-Click Zoom Controls ==================== */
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

  .role-badge-trigger {
    border: 1px solid transparent;
    cursor: pointer;
    user-select: none;
    transition: filter var(--transition-fast), border-color var(--transition-fast);
  }

  .role-badge-trigger:hover {
    border-color: color-mix(in srgb, currentColor 28%, transparent);
    filter: brightness(1.06);
  }

  .memory-head-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .sidebar-audit-bar {
    display: flex;
    align-items: center;
    min-width: 0;
    padding-right: 8px;
  }

  .sidebar-audit-bar .sidebar-audit-trigger {
    flex: 1 1 0;
    min-width: 0;
    padding-right: 8px;
  }

  .sidebar-audit-zoom-btn {
    margin-left: 2px;
  }

  /* ==================== Full-Viewport Sub-Block Focus Overlay ==================== */
  .subpane-focus-backdrop {
    position: fixed;
    inset: 0;
    z-index: 120;
    padding: 10px;
    background: rgba(6, 10, 18, 0.84);
    display: flex;
    align-items: stretch;
    justify-content: stretch;
    animation: subpaneFadeIn 130ms ease-out;
  }

  @keyframes subpaneFadeIn {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  .subpane-focus-shell {
    flex: 1 1 0;
    width: 100%;
    height: 100%;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
    isolation: isolate;
    background: var(--bg-app);
    color: var(--text-primary);
    font-family: var(--font-sans);
    border: 1px solid var(--border-strong);
    border-radius: 14px;
    box-shadow: 0 24px 64px rgba(0, 0, 0, 0.56);
    animation: subpaneScaleIn 150ms cubic-bezier(0.2, 0, 0, 1);
  }

  @keyframes subpaneScaleIn {
    from {
      opacity: 0.92;
      transform: scale(0.985);
    }
    to {
      opacity: 1;
      transform: scale(1);
    }
  }

  /* Slim 46px Focus Header */
  .focus-header {
    height: 46px;
    min-height: 46px;
    padding: 0 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .focus-header-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 0 1 auto;
    max-width: 34%;
  }

  .focus-icon-badge {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    background: color-mix(in srgb, var(--accent) 13%, transparent);
    color: var(--accent);
  }

  .focus-icon-badge.tone-info {
    background: color-mix(in srgb, var(--status-info) 13%, transparent);
    color: var(--status-info);
  }

  .focus-icon-badge.tone-warning {
    background: color-mix(in srgb, var(--status-warning) 13%, transparent);
    color: var(--status-warning);
  }

  .focus-icon-badge.tone-purple {
    background: color-mix(in srgb, var(--status-purple) 13%, transparent);
    color: var(--status-purple);
  }

  .focus-icon-badge.tone-success {
    background: color-mix(in srgb, var(--status-success) 13%, transparent);
    color: var(--status-success);
  }

  .focus-icon-badge.tone-danger {
    background: color-mix(in srgb, var(--status-danger) 13%, transparent);
    color: var(--status-danger);
  }

  .focus-icon-badge.tone-neutral {
    background: color-mix(in srgb, var(--text-primary) 7%, transparent);
    color: var(--text-secondary);
  }

  .focus-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.01em;
    min-width: 0;
  }

  .focus-title-sep {
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .focus-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    min-width: 0;
  }

  /* Center Compact Scrollable Switcher Pills */
  .focus-switcher-rail {
    display: flex;
    align-items: center;
    gap: 3px;
    padding: 3px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--text-primary) 4.5%, var(--bg-surface));
    border: 1px solid var(--border-subtle);
    min-width: 0;
    flex: 1 1 auto;
    max-width: fit-content;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .focus-switcher-rail::-webkit-scrollbar {
    display: none;
  }

  .focus-switch-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 8px;
    border-radius: calc(var(--radius-md) - 3px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .focus-switch-pill:hover {
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-primary);
  }

  .focus-switch-pill.active {
    background: var(--bg-elevated);
    border-color: color-mix(in srgb, var(--accent) 34%, var(--border-default));
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .focus-pill-count {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 7%, transparent);
  }

  .focus-switch-pill.active .focus-pill-count {
    color: var(--text-secondary);
  }

  .focus-switcher-sep {
    width: 1px;
    height: 14px;
    background: var(--border-default);
    margin: 0 2px;
    flex-shrink: 0;
  }

  /* Right Esc + Restore */
  .focus-header-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .focus-esc-kbd {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    line-height: 1;
  }

  .focus-restore-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid color-mix(in srgb, var(--accent) 30%, var(--border-default));
    background: color-mix(in srgb, var(--accent) 11%, var(--bg-elevated));
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .focus-restore-btn:hover {
    background: color-mix(in srgb, var(--accent) 18%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--accent) 46%, var(--border-default));
  }

  /* Full-Space Focus Body (Strict Layout Isolation) */
  .focus-body {
    flex: 1 1 0;
    min-height: 0;
    min-width: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    background: var(--bg-app);
  }

  .focus-graph-stage {
    flex: 1 1 0;
    min-height: 0;
    min-width: 0;
    width: 100%;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .focus-graph-stage :global(.call-graph-root) {
    flex: 1 1 0;
    min-height: 0;
    height: 100%;
  }

  .focus-scroll-stage {
    flex: 1 1 0;
    min-height: 0;
    min-width: 0;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 18px 24px 32px;
  }

  .focus-content-container {
    max-width: 1180px;
    width: 100%;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
    min-width: 0;
  }

  .focus-empty-card {
    padding: 36px 20px;
  }

  /* Zoomed Lane Ergonomics */
  .focus-lane-content {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding: 14px 16px 18px;
    border-top: 1px solid var(--border-subtle);
  }

  .focus-steps-section {
    border-top: none;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .focus-steps-heading {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .focus-steps-timeline {
    padding: 4px 0 2px;
  }

  .focus-thinking-prose {
    font-size: 12.5px;
    line-height: 1.65;
  }

  .focus-obs-pre {
    max-height: 460px;
    font-size: 11.5px;
  }

  .focus-sub-section {
    padding: 12px 0 0;
  }

  .focus-conclusion-text {
    font-size: 13px;
    line-height: 1.7;
  }

  /* Zoomed Briefing Ergonomics */
  .focus-briefing-head {
    padding: 12px 16px;
  }

  .focus-briefing-progress {
    width: 124px;
  }

  .focus-briefing-headline {
    white-space: normal;
    line-height: 1.4;
  }

  .focus-briefing-body {
    padding: 14px 16px 16px;
    gap: 14px;
  }

  .focus-briefing-summary {
    font-size: 13px;
    line-height: 1.7;
  }

  .focus-digest-grid {
    gap: 10px;
  }

  .focus-digest-text {
    display: block;
    -webkit-line-clamp: unset;
    overflow: visible;
    font-size: 12.5px;
    line-height: 1.55;
  }

  /* Zoomed Blackboard Ergonomics */
  .focus-bb-controls {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    padding: 10px 14px;
    border-top: none;
  }

  .focus-bb-feed {
    max-height: none;
    overflow: visible;
    padding: 4px 0;
  }

  .focus-bb-editor {
    padding: 12px 14px;
    gap: 10px;
  }

  .focus-bb-two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  @media (max-width: 780px) {
    .focus-bb-two-col {
      grid-template-columns: 1fr;
    }
    .focus-header-left {
      max-width: 28%;
    }
    .focus-esc-kbd {
      display: none;
    }
  }

  /* Zoomed Working Memory Ergonomics */
  .focus-memory-body {
    max-height: none;
    overflow: visible;
    border-top: none;
    padding: 16px 18px 20px;
    gap: 12px;
  }

  .focus-memory-sections {
    gap: 12px;
  }

  .focus-memory-summary {
    font-size: 13px;
    line-height: 1.7;
  }

  /* Master Orchestrator Console & Distilled Sidecar Briefing Integration */
  .workspace-split.warroom-split .workspace-master-rail {
    order: 0;
    width: 396px;
    min-width: 356px;
    max-width: 432px;
    flex-shrink: 0;
    min-height: 0;
    overflow-y: auto;
    border-right: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--bg-surface) 44%, var(--bg-app));
    padding: 10px;
  }

  .warroom-master-stage {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    padding-right: 2px;
  }

  .drawer-master-wrap {
    min-width: 0;
  }

  .drawer-master-collapsed-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    padding: 8px 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .drawer-master-collapsed-bar:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
  }

  .drawer-master-collapsed-left,
  .drawer-master-collapsed-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .drawer-master-collapsed-right {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-secondary);
  }

  .briefing-stack,
  .focus-briefing-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  .raw-briefing-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    background: color-mix(in srgb, var(--bg-surface) 82%, var(--bg-app));
  }

  .raw-briefing-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 6px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-secondary);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    min-width: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .raw-briefing-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .raw-briefing-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  /* ==================== Discovered Community Intel Leads Strip ==================== */
  .intel-leads-banner {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 8px 11px;
    background: var(--bg-surface);
    border: 1px solid var(--status-info-border);
    border-radius: var(--radius-md);
  }

  .intel-leads-banner.fullscreen-banner {
    margin: 0 12px 8px;
  }

  .intel-leads-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .intel-leads-title-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--status-info);
  }

  .intel-leads-title {
    font-size: var(--text-xs);
    font-weight: 650;
    color: var(--text-primary);
  }

  .intel-leads-inline-chips {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    flex: 1;
    min-width: 0;
  }

  .intel-lead-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 220px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 10.5px;
  }

  .intel-lead-chip.tone-info {
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .intel-lead-chip.tone-purple {
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .intel-lead-chip.tone-warning {
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .intel-lead-chip.tone-success {
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .intel-leads-toggle-btn {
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
    cursor: pointer;
  }

  .intel-leads-toggle-btn:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .intel-leads-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 240px;
    overflow-y: auto;
  }

  .intel-lead-row {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .intel-lead-row-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }

  .intel-lead-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .intel-lead-meta-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .intel-lead-src {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    font-size: 10px;
    font-weight: 650;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
  }

  .intel-lead-src.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .intel-lead-src.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .intel-lead-src.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .intel-lead-src.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .intel-lead-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .intel-lead-summary {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .intel-lead-url {
    font-size: 10px;
    color: var(--text-faint);
  }

  .intel-lead-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .intel-lead-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 10px;
    cursor: pointer;
  }

  .intel-lead-btn:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .intel-lead-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .intel-lead-doc-box {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 7px 9px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
  }

  .intel-lead-doc-pre {
    margin: 0;
    max-height: 180px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    font-size: 10.5px;
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .intel-lead-doc-note {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .intel-lead-doc-error {
    font-size: var(--text-2xs);
    color: var(--status-danger);
  }
</style>
