<script>
  import { onMount, onDestroy } from 'svelte'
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
    SWARM_STEP_OPTIONS,
    SWARM_STEPS_UNLIMITED,
    SWARM_CONCURRENCY_OPTIONS,
    getSwarmRoleMeta,
    aiSwarmSession,
    aiSwarmRunning,
    aiSwarmLiveMessage,
    aiSwarmActiveRoleFilter,
    aiSwarmPhase,
    aiSwarmLaneActivity,
    loadAISwarmSession,
    startAISwarm,
    cancelAISwarm,
    clearAISwarmSession,
    applySwarmEvent,
  } from '../lib/aiSwarmState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  export let compact = false
  export let onOpenWriteup = null

  const OUTPUT_PREVIEW_LIMIT = 420
  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let destroyed = false
  let unsubSwarmEvent = null
  let lastLoadedCaseId = '__init__'

  // Setup state
  let setupExpanded = true
  let wasRunning = false
  let goal = ''
  let executionMode = 'staged' // 'staged' | 'concurrent'
  let maxConcurrency = 4
  let maxStepsPerAgent = 30
  let synthesisProfileId = ''
  let selectedRoles = [...SWARM_ROLE_IDS]
  let roleModels = {
    'static-analyst': '',
    'dynamic-debugger': '',
    'algo-restorer': '',
    'service-deployer': '',
  }

  // Blackboard & lane UI state
  let blackboardExpanded = true
  let laneStepsExpanded = {}
  let expandedOutputs = {}

  // Action busy flags
  let launching = false
  let resuming = false
  let stopping = false
  let refreshing = false
  let clearing = false
  let confirmClear = false
  let savingNote = false
  let savedNoteSessionId = ''
  let followUpInput = ''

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

  // Prune stale per-role or synthesis profile selections if a profile is disabled/deleted
  $: {
    const validIds = new Set(enabledProfiles.map((p) => p.id))
    if (synthesisProfileId && !validIds.has(synthesisProfileId)) {
      synthesisProfileId = ''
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
    loadAISwarmSession(currentCaseId).then((loaded) => {
      if (destroyed || !loaded) return
      if (loaded.goal && !goal) {
        goal = loaded.goal
      }
      if (loaded.execution_mode === 'concurrent' || loaded.execution_mode === 'staged') {
        executionMode = loaded.execution_mode
      }
      if (loaded.max_concurrency) {
        maxConcurrency = loaded.max_concurrency
      }
      if (loaded.max_steps_per_agent) {
        maxStepsPerAgent = loaded.max_steps_per_agent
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
  $: collapsedSummaryText = $t('aiSwarm.setup.collapsedSummary', {
    roles: selectedRoles.length,
    mode: collapsedModeLabel,
    concurrency: maxConcurrency,
    steps: collapsedStepsLabel,
  })

  $: displayElapsedText = formatLiveClock($aiSwarmRunning ? liveElapsedMs : Number(session?.elapsed_ms) || 0)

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

  function laneLiveStatusInfo(lane, activityMap) {
    const act = activityMap?.[lane.role]
    if (lane.status === 'running' || (act && $aiSwarmRunning)) {
      const lastStep =
        Array.isArray(lane.steps) && lane.steps.length > 0
          ? lane.steps[lane.steps.length - 1]
          : null
      const activeTool =
        (act?.phase === 'agent_tool_start' ? act.tool : '') ||
        (lastStep?.status === 'running' ? lastStep.tool : '')
      if (activeTool) {
        return {
          text: $t('aiSwarm.status.toolRunning', { tool: activeTool }),
          variant: 'accent',
          pulse: true,
        }
      }
      return {
        text: $t('aiSwarm.status.thinking'),
        variant: 'accent',
        pulse: true,
      }
    }
    return {
      text: formatStatusText(lane.status),
      variant: statusBadgeVariant(lane.status),
      pulse: false,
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
    return lane.status === 'running' || (Array.isArray(lane.steps) && lane.steps.length > 0 && lane.steps.length <= 4)
  }

  function toggleLaneSteps(roleId) {
    const lane = laneByRole.get(roleId)
    const current = lane ? isLaneStepsOpen(lane) : false
    laneStepsExpanded = {
      ...laneStepsExpanded,
      [roleId]: !current,
    }
  }

  function toggleOutputExpand(key) {
    expandedOutputs = {
      ...expandedOutputs,
      [key]: !expandedOutputs[key],
    }
  }

  function formatArgsInline(args) {
    if (!args || typeof args !== 'object') return ''
    try {
      const text = JSON.stringify(args)
      return text.length > 180 ? `${text.slice(0, 180)}...` : text
    } catch (_) {
      return ''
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
    try {
      const res = await startAISwarm({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: cleanGoal,
        follow_up: '',
        execution_mode: executionMode,
        max_concurrency: maxConcurrency,
        max_steps_per_agent: maxStepsPerAgent,
        roles: selectedRoles,
        role_models: buildRoleModelsPayload(),
        synthesis_profile_id: synthesisProfileId,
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
        roles: effectiveRoles,
        role_models: buildRoleModelsPayload(),
        synthesis_profile_id: synthesisProfileId,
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
      expandedOutputs = {}
      followUpInput = ''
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
  <!-- Top Header -->
  <header class="swarm-header">
    <div class="header-main">
      <div class="header-title-row">
        <span class="aurora-mark" aria-hidden="true">
          <Icon name="sparkles" size={14} />
        </span>
        <h3 class="header-title">{$t('aiSwarm.header.title')}</h3>
        <Badge variant="neutral" size="xs" mono>
          {currentCaseName || $t('aiSwarm.header.noCase')}
        </Badge>
        {#if session?.status && session.status !== 'idle'}
          <Badge
            variant={statusBadgeVariant(session.status)}
            size="xs"
            dot
            pulse={$aiSwarmRunning}
          >
            {formatStatusText(session.status)}
          </Badge>
        {/if}
      </div>
      {#if !compact}
        <p class="header-subtitle">{$t('aiSwarm.header.subtitle')}</p>
      {/if}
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
        {#if !compact}{$t('aiSwarm.header.refresh')}{/if}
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

  {#if enabledProfiles.length === 0}
    <div class="no-profile-banner">
      <Icon name="alert-triangle" size={15} />
      <span class="banner-text">{$t('aiSwarm.header.noProfileBanner')}</span>
      <Button variant="primary" size="xs" icon="settings" on:click={openAISettings}>
        {$t('aiSwarm.header.configureAI')}
      </Button>
    </div>
  {/if}

  <!-- Section 1: Expert 4-Role Swarm Setup (Auto-collapses while running) -->
  <section class="swarm-card setup-card" class:collapsed={!setupExpanded}>
    <div class="section-head">
      <div class="section-title-group">
        <Icon name="sliders" size={14} />
        <span class="section-title">{$t('aiSwarm.setup.title')}</span>
        {#if !setupExpanded}
          <span class="collapsed-summary mono">{collapsedSummaryText}</span>
        {:else}
          <Badge variant="accent" size="xs" mono>
            {$t('aiSwarm.setup.rolesSelected', { count: selectedRoles.length })}
          </Badge>
        {/if}
      </div>

      <div class="section-head-actions">
        {#if !setupExpanded && goal}
          <span class="collapsed-goal truncate" title={goal}>{goal}</span>
        {/if}
        <Button
          variant="ghost"
          size="xs"
          icon={setupExpanded ? 'chevron-up' : 'chevron-down'}
          on:click={() => (setupExpanded = !setupExpanded)}
        >
          {setupExpanded ? $t('aiSwarm.setup.collapse') : $t('aiSwarm.setup.expand')}
        </Button>
      </div>
    </div>

    {#if setupExpanded}
      <div class="setup-body">
        <!-- Mission Goal + 1-Click Full Lifecycle Preset -->
        <div class="goal-block">
          <div class="field-head">
            <label class="field-label" for="swarm-goal-input">
              {$t('aiSwarm.setup.goalLabel')}
            </label>
            <Button
              variant="subtle"
              size="xs"
              icon="zap"
              disabled={$aiSwarmRunning}
              on:click={applyGoalPreset}
            >
              {$t('aiSwarm.setup.presetBtn')}
            </Button>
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
                      <Icon name={roleMeta.icon} size={13} />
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

        <!-- Compact Control Row: Mode, Concurrency, Steps, Synthesis Model, Launch -->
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
                <Icon name="git-branch" size={12} />
                <span>{$t('aiSwarm.setup.modeStaged')}</span>
              </button>
              <button
                type="button"
                class="seg-btn"
                class:active={executionMode === 'concurrent'}
                disabled={$aiSwarmRunning}
                on:click={() => (executionMode = 'concurrent')}
              >
                <Icon name="zap" size={12} />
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
              size="md"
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

  <!-- Section 2: Live Shared Evidence Blackboard -->
  {#if session || blackboard.length > 0}
    <section class="swarm-card blackboard-card">
      <div class="section-head">
        <div class="section-title-group">
          <Icon name="database" size={14} />
          <span class="section-title">{$t('aiSwarm.blackboard.title')}</span>
          <Badge variant={blackboard.length > 0 ? 'accent' : 'neutral'} size="xs" mono>
            {$t('aiSwarm.blackboard.count', { count: blackboard.length })}
          </Badge>
        </div>
        <Button
          variant="ghost"
          size="xs"
          icon={blackboardExpanded ? 'chevron-up' : 'chevron-down'}
          on:click={() => (blackboardExpanded = !blackboardExpanded)}
        >
          {blackboardExpanded ? $t('aiSwarm.blackboard.collapse') : $t('aiSwarm.blackboard.expand')}
        </Button>
      </div>

      {#if blackboardExpanded}
        {#if blackboard.length === 0}
          <p class="blackboard-empty">{$t('aiSwarm.blackboard.empty')}</p>
        {:else}
          <div class="blackboard-strip" use:autoScrollLatest={blackboard.length}>
            {#each blackboard as entry (entry.id)}
              {@const entryMeta = getSwarmRoleMeta(entry.role)}
              <div class="bb-item">
                <div class="bb-item-meta">
                  <Badge variant={blackboardKindVariant(entry.kind)} size="xs">
                    {formatKindLabel(entry.kind)}
                  </Badge>
                  <span class="bb-role-pill tone-{entryMeta.tone}">
                    {roleShortLabel(entry.role)}
                  </span>
                  <span class="bb-title">{entry.title}</span>
                  {#if entry.timestamp}
                    <span class="bb-time mono">{formatTime(entry.timestamp)}</span>
                  {/if}
                </div>
                <div class="bb-value-row">
                  <code class="bb-value mono">{entry.value}</code>
                  <button
                    type="button"
                    class="icon-copy-btn"
                    title={$t('aiSwarm.blackboard.copyValue')}
                    on:click={() => handleCopyText(entry.value, false)}
                  >
                    <Icon name="copy" size={12} />
                  </button>
                </div>
                {#if entry.evidence}
                  <p class="bb-evidence">{entry.evidence}</p>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      {/if}
    </section>
  {/if}

  <!-- Section 3: Live Concurrent Agent Lanes -->
  <section class="lanes-section">
    <div class="lanes-toolbar">
      <div class="section-title-group">
        <Icon name="layers" size={14} />
        <span class="section-title">{$t('aiSwarm.lanes.sectionTitle')}</span>
      </div>

      {#if lanes.length > 0}
        <div class="role-filter-pills">
          <button
            type="button"
            class="filter-pill"
            class:active={activeFilter === 'all'}
            on:click={() => aiSwarmActiveRoleFilter.set('all')}
          >
            <span>{$t('aiSwarm.lanes.filterAll')}</span>
            <span class="pill-count mono">{lanes.length}</span>
          </button>

          {#each SWARM_ROLES as roleMeta (roleMeta.id)}
            {@const lane = laneByRole.get(roleMeta.id)}
            {#if lane}
              {@const laneRunning = lane.status === 'running'}
              <button
                type="button"
                class="filter-pill tone-{roleMeta.tone}"
                class:active={activeFilter === roleMeta.id}
                on:click={() => aiSwarmActiveRoleFilter.set(roleMeta.id)}
              >
                <span
                  class="status-dot v-{statusBadgeVariant(lane.status)}"
                  class:pulse={laneRunning}
                ></span>
                <span>{$t(roleMeta.shortKey)}</span>
                <span class="pill-count mono">{lane.steps.length}</span>
              </button>
            {/if}
          {/each}
        </div>
      {/if}
    </div>

    {#if lanes.length === 0}
      <div class="swarm-card empty-wrap">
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
          <article class="swarm-card lane-card tone-{meta.tone}">
            <div class="lane-accent-bar tone-{meta.tone}" aria-hidden="true"></div>

            <div class="lane-header">
              <div class="lane-identity">
                <span class="phase-chip mono tone-{meta.tone}">
                  {$t('aiSwarm.lanes.phaseBadge', { phase: String(lane.phase || meta.phase).padStart(2, '0') })}
                </span>
                <span class="lane-icon tone-{meta.tone}">
                  <Icon name={meta.icon} size={14} />
                </span>
                <span class="lane-title">{roleTitle(lane)}</span>
                {#if lane.model}
                  <Badge variant="neutral" size="xs" mono>{lane.model}</Badge>
                {/if}
              </div>

              <Badge variant={liveStatus.variant} size="xs" dot pulse={liveStatus.pulse}>
                {liveStatus.text}
              </Badge>
            </div>

            <!-- Telemetry Strip -->
            <div class="lane-metrics mono tabular-nums">
              <span class="metric-item">
                <Icon name="activity" size={11} />
                <span>{laneStepProgressText(lane)}</span>
              </span>
              <span class="metric-sep">·</span>
              <span class="metric-item">
                {$t('aiSwarm.lanes.tokensIn')} {formatCount(lane.prompt_tokens)}
              </span>
              <span class="metric-sep">·</span>
              <span class="metric-item">
                {$t('aiSwarm.lanes.tokensOut')} {formatCount(lane.completion_tokens)}
              </span>
              <span class="metric-sep">·</span>
              <span class="metric-item strong-metric">
                {$t('aiSwarm.lanes.tokensTotal')} {formatCount(lane.total_tokens)}
              </span>
              <span class="metric-sep">·</span>
              <span class="metric-item">
                <Icon name="clock" size={11} />
                <span>{lane.elapsed_ms > 0 ? formatDuration(lane.elapsed_ms) : (lane.status === 'running' ? displayElapsedText : '—')}</span>
              </span>
            </div>

            {#if lane.error}
              <div class="lane-error-box">
                <Icon name="alert-circle" size={13} />
                <span>{lane.error}</span>
              </div>
            {/if}

            <!-- Expandable AI Thinking & Tool Steps -->
            <div class="steps-accordion">
              <button
                type="button"
                class="steps-toggle-btn"
                on:click={() => toggleLaneSteps(lane.role)}
              >
                <Icon name={stepsOpen ? 'chevron-down' : 'chevron-right'} size={13} />
                <Icon name="terminal" size={12} />
                <span>{$t('aiSwarm.lanes.thinkingSteps', { count: lane.steps.length })}</span>
              </button>

              {#if stepsOpen}
                <div class="steps-scroll" use:autoScrollLatest={laneStepSig}>
                  {#if lane.steps.length === 0}
                    <div class="step-placeholder">
                      <span class="status-dot v-accent" class:pulse={lane.status === 'running'}></span>
                      <span>{$t('aiSwarm.lanes.noStepsYet')}</span>
                    </div>
                  {:else}
                    {#each lane.steps as step, idx (`${lane.role}-${step.index}-${idx}`)}
                      {@const outKey = `${lane.role}:${step.index}:${idx}`}
                      {@const isLongOut = step.output && step.output.length > OUTPUT_PREVIEW_LIMIT}
                      {@const isOutExpanded = Boolean(expandedOutputs[outKey])}
                      {@const argsText = formatArgsInline(step.tool_args)}
                      <div class="step-row">
                        <div class="step-row-head">
                          <span class="step-idx mono">#{step.index}</span>
                          {#if step.tool}
                            <Badge variant="accent" size="xs" mono>{step.tool}</Badge>
                          {/if}
                          {#if step.cached}
                            <Badge variant="neutral" size="xs">{$t('aiSwarm.lanes.cachedBadge')}</Badge>
                          {/if}
                          <span class="step-meta mono tabular-nums">
                            {#if step.duration_ms > 0}{formatDuration(step.duration_ms)}{/if}
                            {#if step.prompt_tokens + step.completion_tokens > 0}
                              · {formatCount(step.prompt_tokens + step.completion_tokens)} tok
                            {/if}
                          </span>
                        </div>

                        {#if step.thinking}
                          <p class="step-thinking">{step.thinking}</p>
                        {/if}

                        {#if step.plan}
                          <p class="step-plan">
                            <span class="step-kv-label">{$t('aiSwarm.lanes.planLabel')}:</span>
                            <span>{step.plan}</span>
                          </p>
                        {/if}

                        {#if argsText}
                          <div class="step-args mono">
                            <span class="step-kv-label">{$t('aiSwarm.lanes.argsLabel')}:</span>
                            <span>{argsText}</span>
                          </div>
                        {/if}

                        {#if step.output}
                          <div class="step-output-wrap">
                            <pre class="step-output mono">{isLongOut && !isOutExpanded
                                ? `${step.output.slice(0, OUTPUT_PREVIEW_LIMIT)}...`
                                : step.output}</pre>
                            {#if isLongOut}
                              <button
                                type="button"
                                class="link-btn"
                                on:click={() => toggleOutputExpand(outKey)}
                              >
                                {isOutExpanded
                                  ? $t('aiSwarm.lanes.showLess')
                                  : $t('aiSwarm.lanes.showMore')}
                              </button>
                            {/if}
                          </div>
                        {/if}

                        {#if step.error}
                          <div class="step-error mono">{step.error}</div>
                        {/if}
                      </div>
                    {/each}
                  {/if}

                  {#if lane.status === 'running'}
                    <div class="step-live-pulse">
                      <span class="status-dot v-accent pulse"></span>
                      <span>{liveStatus.text}</span>
                    </div>
                  {/if}
                </div>
              {/if}
            </div>

            <!-- Key Findings -->
            {#if lane.key_findings.length > 0}
              <div class="lane-findings">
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
              <div class="lane-conclusion">
                <div class="conclusion-head">
                  <span class="sub-label">
                    <Icon name="check-circle" size={12} />
                    <span>{$t('aiSwarm.lanes.conclusion')}</span>
                  </span>
                  <div class="conclusion-badges">
                    {#if lane.verdict}
                      <Badge variant={verdictBadgeVariant(lane.verdict)} size="xs">
                        {formatVerdictText(lane.verdict)}
                      </Badge>
                    {/if}
                    {#if lane.confidence > 0}
                      <Badge variant="neutral" size="xs" mono>
                        {$t('aiSwarm.lanes.confidence', {
                          pct: Math.round(lane.confidence > 1 ? lane.confidence : lane.confidence * 100),
                        })}
                      </Badge>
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
    <section class="swarm-card synthesis-card">
      <div class="section-head">
        <div class="section-title-group">
          <span class="aurora-mark small" aria-hidden="true">
            <Icon name="shield-check" size={13} />
          </span>
          <span class="section-title">{$t('aiSwarm.synthesis.title')}</span>
          {#if synthesis?.overall_verdict}
            <Badge variant={verdictBadgeVariant(synthesis.overall_verdict)} size="xs">
              {formatVerdictText(synthesis.overall_verdict)}
            </Badge>
          {/if}
          {#if synthesis}
            <Badge
              variant={synthesis.deployment_ready ? 'success' : 'neutral'}
              size="xs"
              dot
            >
              {synthesis.deployment_ready
                ? $t('aiSwarm.synthesis.deploymentReady')
                : $t('aiSwarm.synthesis.deploymentPending')}
            </Badge>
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
          <span class="status-dot v-accent pulse"></span>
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
                <div class="phase-status-chip tone-{item.roleMeta.tone}">
                  <div class="phase-chip-top">
                    <span class="phase-num mono">{item.roleMeta.phaseLabel}</span>
                    <Icon name={item.roleMeta.icon} size={12} />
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
                      class="icon-copy-btn"
                      title={$t('aiSwarm.blackboard.copyValue')}
                      on:click={() => handleCopyText(ep, false)}
                    >
                      <Icon name="copy" size={12} />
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
                <Button
                  variant="ghost"
                  size="xs"
                  icon="copy"
                  on:click={() => handleCopyText(synthesis.recovered_algo, false)}
                >
                  {$t('aiSwarm.synthesis.copyAlgo')}
                </Button>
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
                    <Icon name="file-code" size={13} />
                    <code class="mono truncate">{pathItem}</code>
                    <button
                      type="button"
                      class="icon-copy-btn"
                      title={$t('aiSwarm.synthesis.copyPath')}
                      on:click={() => handleCopyText(pathItem, true)}
                    >
                      <Icon name="copy" size={12} />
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
              size="sm"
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
              size="sm"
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

  <!-- Pinned Bottom Live Dock & Sticky Follow-up / 1-Click Continue Bar -->
  {#if $aiSwarmRunning}
    <div class="bottom-dock live-dock">
      <div class="dock-left">
        <span class="status-dot v-accent pulse"></span>
        <span class="dock-title">{$t('aiSwarm.dock.liveTitle')}</span>
        <Badge variant="accent" size="xs" mono>
          {$t('aiSwarm.dock.activeLanes', {
            active: Math.max(activeLaneCount, 1),
            total: lanes.length || selectedRoles.length,
          })}
        </Badge>
        <span class="dock-message truncate">
          {$aiSwarmLiveMessage || $t('aiSwarm.dock.liveFallback')}
        </span>
      </div>

      <div class="dock-right">
        <div class="dock-stats mono tabular-nums">
          <span class="dock-stat">
            <Icon name="clock" size={12} />
            <span>{displayElapsedText}</span>
          </span>
          <span class="metric-sep">·</span>
          <span class="dock-stat">
            {$t('aiSwarm.dock.tokens')}: {formatCount(totalTokens)}
          </span>
        </div>

        <Button
          variant="danger"
          size="sm"
          icon="square"
          loading={stopping}
          on:click={handleStopAll}
        >
          {stopping ? $t('aiSwarm.dock.stopping') : $t('aiSwarm.dock.stopAll')}
        </Button>
      </div>
    </div>
  {:else if showStickyFollowUp}
    <div class="bottom-dock followup-dock">
      <input
        type="text"
        class="cap-input followup-input"
        placeholder={$t('aiSwarm.dock.followUpPlaceholder')}
        disabled={resuming}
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
          {resuming ? $t('aiSwarm.dock.continuing') : $t('aiSwarm.dock.continueBtn')}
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
            on:click={() => (confirmClear = true)}
          >
            {$t('aiSwarm.dock.clearBtn')}
          </Button>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .swarm-panel {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    min-height: 100%;
    color: var(--text-primary);
  }

  .swarm-panel.compact {
    gap: var(--space-2);
  }

  /* Header */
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
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    background: linear-gradient(135deg, var(--accent-soft), var(--status-purple-bg));
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .aurora-mark.small {
    width: 22px;
    height: 22px;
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

  .no-profile-banner {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    border-radius: var(--radius-md);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-xs);
  }

  .banner-text {
    flex: 1;
    color: var(--text-primary);
  }

  /* Cards */
  .swarm-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    padding: var(--space-3);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .compact .swarm-card {
    padding: 10px;
    gap: var(--space-2);
  }

  .setup-card.collapsed {
    padding: var(--space-2) var(--space-3);
    gap: 0;
    background: linear-gradient(90deg, var(--bg-surface), var(--bg-elevated));
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    min-height: 24px;
  }

  .section-title-group {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
    flex-wrap: wrap;
    color: var(--text-secondary);
  }

  .section-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .section-head-actions {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
  }

  .collapsed-summary {
    font-size: var(--text-xs);
    color: var(--accent);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    padding: 2px 7px;
    border-radius: var(--radius-xs);
  }

  .collapsed-goal {
    max-width: 240px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Setup Body */
  .setup-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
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
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .warn-hint {
    font-size: var(--text-xs);
    color: var(--status-warning);
  }

  .goal-textarea {
    width: 100%;
    height: auto;
    padding: 8px 10px;
    resize: vertical;
    line-height: var(--leading-normal);
    font-size: var(--text-sm);
  }

  /* 4 Role Cards Grid */
  .role-cards-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-2);
  }

  .role-cards-grid.compact-grid {
    grid-template-columns: 1fr;
  }

  @media (max-width: 720px) {
    .role-cards-grid {
      grid-template-columns: 1fr;
    }
  }

  .role-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    opacity: 0.65;
    transition: border-color var(--transition-fast), opacity var(--transition-fast), background var(--transition-fast);
  }

  .role-card.selected {
    opacity: 1;
    border-color: var(--border-strong);
  }

  .role-card.selected.tone-info {
    border-color: var(--status-info-border);
    background: linear-gradient(180deg, var(--status-info-bg), var(--bg-elevated) 55%);
  }

  .role-card.selected.tone-warning {
    border-color: var(--status-warning-border);
    background: linear-gradient(180deg, var(--status-warning-bg), var(--bg-elevated) 55%);
  }

  .role-card.selected.tone-purple {
    border-color: var(--status-purple-border);
    background: linear-gradient(180deg, var(--status-purple-bg), var(--bg-elevated) 55%);
  }

  .role-card.selected.tone-success {
    border-color: var(--status-success-border);
    background: linear-gradient(180deg, var(--status-success-bg), var(--bg-elevated) 55%);
  }

  .role-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .role-toggle-label {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
    user-select: none;
  }

  .role-checkbox {
    accent-color: var(--accent);
    width: 14px;
    height: 14px;
    cursor: pointer;
  }

  .phase-num {
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--text-muted);
    letter-spacing: 0.04em;
  }

  .role-icon-wrap {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
  }

  .role-icon-wrap.tone-info,
  .lane-icon.tone-info {
    color: var(--status-info);
  }

  .role-icon-wrap.tone-warning,
  .lane-icon.tone-warning {
    color: var(--status-warning);
  }

  .role-icon-wrap.tone-purple,
  .lane-icon.tone-purple {
    color: var(--status-purple);
  }

  .role-icon-wrap.tone-success,
  .lane-icon.tone-success {
    color: var(--status-success);
  }

  .role-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .role-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .role-model-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .role-model-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    white-space: nowrap;
  }

  .role-model-select {
    flex: 1;
    min-width: 0;
    height: 26px;
    font-size: var(--text-xs);
    padding: 0 7px;
  }

  /* Controls Bar */
  .controls-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: var(--space-3);
    padding: 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .control-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .mode-group {
    flex: 1 1 240px;
  }

  .segmented {
    display: inline-flex;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
    width: fit-content;
  }

  .seg-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .seg-btn.active {
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .seg-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .mode-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-tight);
  }

  .pill-group {
    display: inline-flex;
    gap: 4px;
  }

  .mini-pill {
    height: 28px;
    min-width: 34px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .mini-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .mini-pill:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .compact-select {
    height: 28px;
    font-size: var(--text-xs);
    min-width: 118px;
  }

  /* Skills & Launch Row */
  .skills-launch-row {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .skills-block {
    flex: 1 1 240px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .skills-head {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .skills-quick-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .link-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-xs);
    cursor: pointer;
    padding: 0;
  }

  .link-btn:hover:not(:disabled) {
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
    gap: 5px;
  }

  .skill-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .skill-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 500;
  }

  .skill-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .muted-inline {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  .launch-cta-wrap {
    flex-shrink: 0;
  }

  /* Section 2: Blackboard */
  .blackboard-card {
    border-color: var(--accent-border);
    background: linear-gradient(180deg, var(--bg-surface), var(--bg-elevated));
  }

  .blackboard-empty {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding: 4px 0;
  }

  .blackboard-strip {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 210px;
    overflow-y: auto;
    padding-right: 4px;
  }

  .bb-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .bb-item-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bb-role-pill {
    font-size: var(--text-2xs);
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .bb-role-pill.tone-info {
    color: var(--status-info);
    border-color: var(--status-info-border);
    background: var(--status-info-bg);
  }

  .bb-role-pill.tone-warning {
    color: var(--status-warning);
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
  }

  .bb-role-pill.tone-purple {
    color: var(--status-purple);
    border-color: var(--status-purple-border);
    background: var(--status-purple-bg);
  }

  .bb-role-pill.tone-success {
    color: var(--status-success);
    border-color: var(--status-success-border);
    background: var(--status-success-bg);
  }

  .bb-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bb-time {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .bb-value-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bb-value {
    font-size: var(--text-xs);
    color: var(--accent);
    word-break: break-all;
  }

  .bb-evidence {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .icon-copy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
  }

  .icon-copy-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  /* Section 3: Lanes */
  .lanes-section {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .lanes-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .role-filter-pills {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .filter-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .filter-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .filter-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .pill-count {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .status-dot {
    width: 7px;
    height: 7px;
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
    gap: var(--space-3);
  }

  .lanes-grid.single-col {
    grid-template-columns: 1fr;
  }

  @media (max-width: 900px) {
    .lanes-grid {
      grid-template-columns: 1fr;
    }
  }

  .lane-card {
    position: relative;
    overflow: hidden;
    gap: 10px;
  }

  .lane-accent-bar {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: var(--accent);
  }

  .lane-accent-bar.tone-info {
    background: var(--status-info);
  }

  .lane-accent-bar.tone-warning {
    background: var(--status-warning);
  }

  .lane-accent-bar.tone-purple {
    background: var(--status-purple);
  }

  .lane-accent-bar.tone-success {
    background: var(--status-success);
  }

  .lane-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
  }

  .lane-identity {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .phase-chip {
    font-size: var(--text-2xs);
    font-weight: 700;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .phase-chip.tone-info {
    color: var(--status-info);
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
  }

  .phase-chip.tone-warning {
    color: var(--status-warning);
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .phase-chip.tone-purple {
    color: var(--status-purple);
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
  }

  .phase-chip.tone-success {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .lane-icon {
    display: inline-flex;
    align-items: center;
  }

  .lane-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .lane-metrics {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .metric-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .strong-metric {
    color: var(--text-secondary);
    font-weight: 600;
  }

  .lane-error-box,
  .session-error-banner {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
  }

  /* Steps Accordion */
  .steps-accordion {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .steps-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    width: 100%;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    text-align: left;
  }

  .steps-toggle-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .steps-scroll {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 280px;
    overflow-y: auto;
    padding: 6px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .step-placeholder,
  .step-live-pulse {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding: 4px 2px;
  }

  .step-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .step-row-head {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .step-idx {
    font-size: var(--text-2xs);
    font-weight: 700;
    color: var(--text-muted);
  }

  .step-meta {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .step-thinking {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .step-plan {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .step-kv-label {
    font-weight: 600;
    color: var(--text-secondary);
    margin-right: 4px;
  }

  .step-args {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    word-break: break-all;
  }

  .step-output-wrap {
    display: flex;
    flex-direction: column;
    gap: 3px;
    align-items: flex-start;
  }

  .step-output {
    width: 100%;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
  }

  .step-error {
    font-size: var(--text-2xs);
    color: var(--status-danger);
    word-break: break-word;
  }

  /* Findings & Conclusion */
  .lane-findings,
  .lane-conclusion {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .sub-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .findings-list {
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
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
    gap: 4px;
  }

  .conclusion-text {
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
  }

  /* Section 4: Lead Synthesis Card */
  .synthesis-card {
    border-color: var(--status-success-border);
    background: linear-gradient(180deg, var(--bg-surface), var(--bg-elevated));
  }

  .synth-model-tag {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .synthesizing-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    font-size: var(--text-xs);
    color: var(--accent);
  }

  .synthesis-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .synth-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .exec-summary {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: var(--leading-relaxed);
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
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .phase-status-chip.tone-info {
    border-color: var(--status-info-border);
  }

  .phase-status-chip.tone-warning {
    border-color: var(--status-warning-border);
  }

  .phase-status-chip.tone-purple {
    border-color: var(--status-purple-border);
  }

  .phase-status-chip.tone-success {
    border-color: var(--status-success-border);
  }

  .phase-chip-top {
    display: flex;
    align-items: center;
    gap: 5px;
    color: var(--text-secondary);
  }

  .phase-chip-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .phase-chip-val {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-tight);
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
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .copy-row code {
    flex: 1;
    min-width: 0;
  }

  .deploy-row {
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .algo-pre {
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 220px;
    overflow-y: auto;
  }

  .gaps-next-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-2);
  }

  .gaps-next-grid.single-col {
    grid-template-columns: 1fr;
  }

  .synth-subcard {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .synth-subcard.warn-card {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
  }

  .synthesis-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: var(--space-2);
    flex-wrap: wrap;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle);
  }

  /* Pinned Bottom Live Dock & Follow-up Bar */
  .bottom-dock {
    position: sticky;
    bottom: 0;
    z-index: var(--z-sticky);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    flex-wrap: wrap;
    padding: 9px 12px;
    border-radius: var(--radius-lg);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow-md);
  }

  .live-dock {
    border-color: var(--accent-border);
    background: linear-gradient(90deg, var(--bg-elevated), var(--bg-active));
  }

  .dock-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1 1 220px;
  }

  .dock-title {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--accent);
    white-space: nowrap;
  }

  .dock-message {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    min-width: 0;
    flex: 1;
  }

  .dock-right {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex-shrink: 0;
  }

  .dock-stats {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .dock-stat {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .followup-input {
    flex: 1 1 220px;
    min-width: 0;
    height: 30px;
  }

  .followup-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
</style>
