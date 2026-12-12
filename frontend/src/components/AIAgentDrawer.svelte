<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import { fade, fly } from 'svelte/transition'
  import '../lib/locales/aiAgent.js'
  import '../lib/locales/aiSwarm.js'
  import '../lib/locales/copilot.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { navigate, pipelineHubTab } from '../lib/navigation.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatCount, formatDuration, formatTime } from '../lib/format.js'
  import { activeAIProfile, isAIConfigured, refreshAIConfig, requestOpenAISettings } from '../lib/aiState.js'
  import { activeRECase, refreshRECases, selectRECase } from '../lib/notebookState.js'
  import { privacyConfig, maskTooltipPath, maskPathsInText } from '../lib/privacyState.js'
  import {
    agentSkills,
    selectedAgentSkillIds,
    refreshRESkills,
    toggleSelectedAgentSkill,
  } from '../lib/reHarnessState.js'
  import {
    AGENT_GOAL_PRESETS,
    AGENT_MIN_STEPS,
    AGENT_DEFAULT_MAX_STEPS,
    AGENT_MAX_STEPS_LIMIT,
    AGENT_MAX_STEPS_UNLIMITED,
    AGENT_MAX_STEPS_OPTIONS,
    clampAgentMaxSteps,
    aiAgentDrawerOpen,
    aiDrawerMode,
    aiAgentSession,
    aiAgentRunning,
    aiAgentPhase,
    aiAgentStepIndex,
    aiAgentLiveMessage,
    aiAgentPrefillGoal,
    aiAgentFocusRequest,
    aiAgentImportedCaseHint,
    closeAIAgentDrawer,
    loadAIAgentSession,
    runAIAgent,
    approveAgentStep,
    steerAIAgent,
    cancelAIAgent,
    clearAIAgentCache,
    applyAgentEvent,
  } from '../lib/aiAgentState.js'
  import {
    aiDrawerFullscreen,
    aiSwarmExpandedPane,
    aiSwarmRunning,
    applySwarmEvent,
    closeSwarmExpandedPane,
    buildHydratedSwarmRequest,
    launchAISwarmAsync,
  } from '../lib/aiSwarmState.js'
  import { openFridaStudio } from '../lib/fridaState.js'
  import {
    EVENT_AI_COPILOT,
    copilotRunning,
    copilotContextModule,
    applyCopilotEvent,
  } from '../lib/copilotState.js'
  import AISwarmPanel from './AISwarmPanel.svelte'
  import AICopilotPanel from './AICopilotPanel.svelte'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let destroyed = false
  let unsubAgentEvent = null
  let unsubSwarmEvent = null
  let unsubCopilotEvent = null

  // Local form & UI state
  let mode = 'auto' // 'auto' | 'step'
  let maxSteps = AGENT_DEFAULT_MAX_STEPS
  let lastFiniteMaxSteps = AGENT_DEFAULT_MAX_STEPS
  let goalEditorExpanded = true
  let goalInput = ''
  let selectedPresetId = ''
  let followUpInput = ''
  let steeringInput = ''
  let steeringSending = false

  let starting = false
  let startingKind = '' // 'start' | 'continue' | 'followup'
  let approving = false
  let approvingAuto = false
  let skipping = false
  let stopping = false
  let clearing = false
  let confirmingClear = false
  let savingNote = false
  let noteSaved = false
  let lastSummarySaved = ''

  let thinkingOverrides = {}
  let outputOverrides = {}
  let goalTextareaEl = null
  let scrollBodyEl = null

  // Smart sticky-bottom auto-scroll state
  let isNearBottom = true
  let autoFollow = true
  let hasUnreadUpdates = false
  let unreadStepDelta = 0
  let programmaticScroll = false
  let scrollGuardRaf = 0
  let lastAutoScrollSig = ''

  // Live ticking elapsed timer state (200ms interval, cleaned up in onDestroy)
  let phaseStartedAt = 0
  let elapsedMs = 0
  let elapsedTimer = null
  let lastTimerKey = ''
  let wasRunning = false

  let wasOpen = false
  let lastLoadedCaseId = '__init__'
  let lastFocusReq = 0
  let lastAppliedSessionSig = ''
  let lastStepCount = 0
  let caseUsageSummary = null
  let usageReqSeq = 0

  $: currentCase = $activeRECase || null
  $: currentCaseId = String(currentCase?.id || $aiAgentSession?.case_id || '').trim()
  $: currentCaseName = String(currentCase?.name || $aiAgentSession?.case_name || '').trim()
  $: session = $aiAgentSession
  $: steps = Array.isArray(session?.steps) ? session.steps : []
  $: hasCachedSession = Boolean(session && (steps.length > 0 || session.final_summary || session.goal))
  $: cachedStepCount = steps.length
  $: stepPromptSum = steps.reduce((acc, s) => acc + (Number(s?.prompt_tokens) || 0), 0)
  $: stepCompletionSum = steps.reduce((acc, s) => acc + (Number(s?.completion_tokens) || 0), 0)
  $: totalPromptTokens = Math.max(Number(session?.total_prompt_tokens) || 0, stepPromptSum)
  $: totalCompletionTokens = Math.max(Number(session?.total_completion_tokens) || 0, stepCompletionSum)
  $: totalSessionTokens = totalPromptTokens + totalCompletionTokens
  $: hasTokens = totalSessionTokens > 0
  $: caseUsageTokens = Math.max(Number(caseUsageSummary?.total_tokens) || 0, totalSessionTokens)
  $: showCaseTotalBadge = Boolean(currentCaseId && Number(caseUsageSummary?.total_tokens) > totalSessionTokens)
  $: showTelemetryStrip = Boolean(hasCachedSession || $aiAgentRunning || hasTokens || (currentCaseId && Number(caseUsageSummary?.total_tokens) > 0))

  $: awaitingStepIdx = steps.findIndex((s) => s && s.status === 'awaiting_approval')
  $: hasPendingApproval = Boolean(
    !($aiAgentRunning) &&
    session &&
    (session.status === 'awaiting_approval' || Boolean(session.pending_approval) || awaitingStepIdx >= 0)
  )
  $: showStandaloneApprovalCard = Boolean(hasPendingApproval && awaitingStepIdx < 0)
  $: pendingStepObj = session?.pending_approval || (awaitingStepIdx >= 0 ? steps[awaitingStepIdx] : null)
  $: pendingToolName = String(pendingStepObj?.tool || '').trim()
  $: pendingToolArgs = pendingStepObj?.args || pendingStepObj?.tool_args || null
  $: pendingArgsSummary = formatArgsOneLine(pendingToolArgs)

  $: showImportBanner = Boolean(
    $aiAgentImportedCaseHint &&
    (!currentCaseId || $aiAgentImportedCaseHint.id === currentCaseId)
  )

  $: sessionStatus = $aiAgentRunning
    ? ($aiAgentPhase || 'running')
    : (session?.status || '')

  $: isUnlimitedSteps = maxSteps === AGENT_MAX_STEPS_UNLIMITED
  $: sessionMaxSteps = session ? clampAgentMaxSteps(session.max_steps, maxSteps) : maxSteps
  $: isSessionUnlimited = sessionMaxSteps === AGENT_MAX_STEPS_UNLIMITED
  $: isPausedWithoutApproval = Boolean(
    !$aiAgentRunning &&
    !hasPendingApproval &&
    session?.status === 'paused'
  )
  $: pausedBannerText = String($aiAgentLiveMessage || '').trim() || $t('aiAgent.live.pausedDefaultMsg')
  $: stepProgressLabel = isSessionUnlimited
    ? $t('aiAgent.timeline.stepProgressUnlimited', { done: steps.length })
    : $t('aiAgent.timeline.stepProgress', { done: steps.length, max: sessionMaxSteps })
  $: stepBudgetShortLabel = isSessionUnlimited
    ? $t('aiAgent.goal.stepBudgetUnlimited', { done: steps.length })
    : $t('aiAgent.goal.stepBudgetShort', { done: steps.length, max: sessionMaxSteps })

  $: lastStep = steps.length > 0 ? steps[steps.length - 1] : null
  $: hasActiveStepInList = Boolean(
    lastStep && (lastStep.status === 'thinking' || lastStep.status === 'running')
  )
  $: activeStepNumber = hasActiveStepInList
    ? (lastStep.index || steps.length)
    : Math.max(steps.length + 1, Number($aiAgentStepIndex) || 0)
  $: activeToolName = String(
    (lastStep && (lastStep.status === 'running' || $aiAgentPhase === 'tool_start') ? lastStep.tool : '') ||
    session?.pending_approval?.tool ||
    ''
  ).trim()
  $: isToolPhase = Boolean(
    $aiAgentRunning &&
    ($aiAgentPhase === 'tool_start' || lastStep?.status === 'running') &&
    activeToolName
  )
  $: liveStepCounterLabel = isSessionUnlimited
    ? $t('aiAgent.live.stepCounterUnlimited', { step: activeStepNumber })
    : $t('aiAgent.live.stepCounter', { step: activeStepNumber, max: sessionMaxSteps })
  $: livePhaseBadgeText = isToolPhase
    ? $t('aiAgent.live.phaseToolBadge', { tool: activeToolName })
    : $t('aiAgent.live.phaseThinkingBadge')
  $: showLiveThinkingCard = Boolean(
    $aiAgentRunning &&
    !hasActiveStepInList &&
    ($aiAgentPhase === 'thinking' || $aiAgentPhase === 'started' || $aiAgentPhase === 'step_saved' || $aiAgentPhase === 'tool_done')
  )

  $: if (!hasCachedSession && !$aiAgentRunning) {
    goalEditorExpanded = true
  }

  // Auto-collapse goal card and re-enable auto-follow whenever a run starts
  $: {
    const runningNow = Boolean($aiAgentRunning)
    if (runningNow && !wasRunning) {
      goalEditorExpanded = false
      autoFollow = true
      hasUnreadUpdates = false
      unreadStepDelta = 0
    }
    wasRunning = runningNow
  }

  // Manage live ticking elapsed timer (200ms) during active execution
  $: {
    if ($aiAgentRunning) {
      const nextTimerKey = `${isToolPhase ? 'tool' : 'thinking'}:${activeStepNumber}:${isToolPhase ? activeToolName : ''}`
      if (nextTimerKey !== lastTimerKey) {
        lastTimerKey = nextTimerKey
        phaseStartedAt = Date.now()
        elapsedMs = 0
      }
      startElapsedTimer()
    } else {
      stopElapsedTimer()
    }
  }

  $: liveElapsedText = formatLiveSeconds(elapsedMs)
  $: showJumpToLatest = Boolean(!autoFollow && ($aiAgentRunning || hasPendingApproval || hasUnreadUpdates))

  $: autoScrollSig = [
    steps.length,
    lastStep?.index ?? 0,
    lastStep?.status ?? '',
    lastStep?.thinking?.length ?? 0,
    lastStep?.output?.length ?? 0,
    lastStep?.error?.length ?? 0,
    $aiAgentRunning ? 1 : 0,
    $aiAgentPhase || '',
    showLiveThinkingCard ? 1 : 0,
    hasPendingApproval ? 1 : 0,
    session?.final_summary?.length ?? 0,
    session?.last_error?.length ?? 0,
  ].join('|')

  $: apkBasename = baseName(currentCase?.target_apk || session?.target_apk || '')
  $: soBasename = baseName(currentCase?.target_so || session?.target_so || '')
  $: pkgName = String(currentCase?.package_name || session?.package_name || '').trim()

  // React to drawer opening and active case switching while open
  $: {
    const open = Boolean($aiAgentDrawerOpen)
    const activeId = String($activeRECase?.id || '').trim()
    if (open && (!wasOpen || activeId !== lastLoadedCaseId)) {
      const caseChanged = lastLoadedCaseId !== '__init__' && activeId !== lastLoadedCaseId
      wasOpen = true
      lastLoadedCaseId = activeId
      if (caseChanged) {
        closeSwarmExpandedPane()
      }
      resetTransientUI(caseChanged)
      refreshAIConfig()
      refreshRESkills()
      loadAIAgentSession(activeId)
      refreshCaseUsage(activeId)
    } else if (!open && wasOpen) {
      wasOpen = false
      confirmingClear = false
      closeSwarmExpandedPane()
    }
  }

  // Clear sub-block fullscreen zoom when switching away from swarm mode
  $: if ($aiDrawerMode !== 'swarm' && $aiSwarmExpandedPane) {
    closeSwarmExpandedPane()
  }

  // Apply external prefill goal if provided
  $: if ($aiAgentDrawerOpen && $aiAgentPrefillGoal) {
    goalInput = $aiAgentPrefillGoal
    selectedPresetId = ''
    goalEditorExpanded = true
    aiAgentPrefillGoal.set('')
  }

  // Auto-focus goal textarea when requested (e.g., right after APK import)
  $: if ($aiAgentDrawerOpen && $aiAgentFocusRequest && $aiAgentFocusRequest !== lastFocusReq) {
    lastFocusReq = $aiAgentFocusRequest
    goalEditorExpanded = true
    focusGoalTextarea()
  }

  // Hydrate form defaults from loaded cached session (once per distinct session load)
  $: {
    const sig = session ? `${session.case_id}:${session.created_at}:${session.goal}` : ''
    if (sig && sig !== lastAppliedSessionSig) {
      lastAppliedSessionSig = sig
      if (!goalInput.trim() && session.goal) {
        goalInput = session.goal
      }
      if (session.mode === 'step' || session.mode === 'auto') {
        mode = session.mode
      }
      const sessMaxSteps = Number(session.max_steps)
      if (sessMaxSteps === AGENT_MAX_STEPS_UNLIMITED) {
        maxSteps = AGENT_MAX_STEPS_UNLIMITED
      } else if (
        Number.isInteger(sessMaxSteps) &&
        sessMaxSteps >= AGENT_MIN_STEPS &&
        sessMaxSteps <= AGENT_MAX_STEPS_LIMIT
      ) {
        maxSteps = sessMaxSteps
        lastFiniteMaxSteps = sessMaxSteps
      }
      if ((steps.length > 0 || $aiAgentRunning) && !$aiAgentPrefillGoal) {
        goalEditorExpanded = false
      }
    } else if (!sig) {
      lastAppliedSessionSig = ''
    }
  }

  // Reset saved-note indicator when a new summary arrives
  $: if (session?.final_summary && session.final_summary !== lastSummarySaved) {
    noteSaved = false
  }

  // Smart sticky-bottom auto-scroll when live activity, steps, approval, or summary updates
  $: if ($aiAgentDrawerOpen && autoScrollSig !== lastAutoScrollSig) {
    const hadPrevious = lastAutoScrollSig !== ''
    const grew = steps.length > lastStepCount
    const delta = grew ? steps.length - lastStepCount : 0
    lastStepCount = steps.length
    lastAutoScrollSig = autoScrollSig
    if (autoFollow) {
      scrollToBottom()
    } else if (hadPrevious) {
      hasUnreadUpdates = true
      if (delta > 0) {
        unreadStepDelta += delta
      }
    }
  }

  function resetTransientUI(clearDraft = false) {
    confirmingClear = false
    goalEditorExpanded = true
    noteSaved = false
    lastSummarySaved = ''
    thinkingOverrides = {}
    outputOverrides = {}
    lastAppliedSessionSig = ''
    lastAutoScrollSig = ''
    lastStepCount = 0
    isNearBottom = true
    autoFollow = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    if (clearDraft) {
      goalInput = ''
      selectedPresetId = ''
      followUpInput = ''
    }
  }

  function startElapsedTimer() {
    if (elapsedTimer || destroyed) return
    if (phaseStartedAt <= 0) {
      phaseStartedAt = Date.now()
    }
    elapsedTimer = setInterval(() => {
      if (destroyed) {
        stopElapsedTimer()
        return
      }
      if (phaseStartedAt > 0) {
        elapsedMs = Math.max(0, Date.now() - phaseStartedAt)
      }
    }, 200)
  }

  function stopElapsedTimer() {
    if (elapsedTimer) {
      clearInterval(elapsedTimer)
      elapsedTimer = null
    }
    lastTimerKey = ''
    phaseStartedAt = 0
    elapsedMs = 0
  }

  function formatLiveSeconds(ms) {
    const secs = Math.max(0, Number(ms) || 0) / 1000
    if (secs < 60) {
      return `${secs < 10 ? '0' : ''}${secs.toFixed(1)}s`
    }
    const mins = Math.floor(secs / 60)
    const rem = (secs % 60).toFixed(1).padStart(4, '0')
    return `${mins}m ${rem}s`
  }

  async function focusGoalTextarea() {
    await tick()
    if (!destroyed && goalTextareaEl) {
      goalTextareaEl.focus()
    }
  }

  function handleBodyScroll() {
    if (!scrollBodyEl || programmaticScroll) return
    const distanceFromBottom =
      scrollBodyEl.scrollHeight - scrollBodyEl.scrollTop - scrollBodyEl.clientHeight
    const near = distanceFromBottom <= 90
    isNearBottom = near
    if (near) {
      if (!autoFollow) {
        autoFollow = true
      }
      hasUnreadUpdates = false
      unreadStepDelta = 0
    } else if (autoFollow) {
      autoFollow = false
    }
  }

  async function scrollToBottom() {
    await tick()
    if (destroyed || !scrollBodyEl) return
    programmaticScroll = true
    scrollBodyEl.scrollTop = scrollBodyEl.scrollHeight
    isNearBottom = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    if (scrollGuardRaf) {
      cancelAnimationFrame(scrollGuardRaf)
      scrollGuardRaf = 0
    }
    scrollGuardRaf = requestAnimationFrame(() => {
      scrollGuardRaf = 0
      programmaticScroll = false
    })
  }

  function handleJumpToLatest() {
    autoFollow = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    scrollToBottom()
  }

  function baseName(p) {
    const clean = String(p || '').trim()
    if (!clean) return ''
    const parts = clean.split(/[\\/]/)
    return parts[parts.length - 1] || clean
  }

  function formatArgsOneLine(args) {
    if (!args || typeof args !== 'object') return ''
    const entries = Object.entries(args)
    if (entries.length === 0) return ''
    const parts = entries.map(([k, v]) => {
      let rendered = ''
      if (typeof v === 'string') {
        rendered = v.length > 48 ? `"${v.slice(0, 45)}…"` : `"${v}"`
      } else {
        try {
          rendered = JSON.stringify(v)
        } catch (_) {
          rendered = String(v)
        }
      }
      return `${k}=${rendered}`
    })
    const joined = parts.join(', ')
    return joined.length > 130 ? `${joined.slice(0, 127)}…` : joined
  }

  function statusVariant(st) {
    switch (String(st || '').toLowerCase()) {
      case 'completed':
      case 'done':
      case 'tool_done':
        return 'success'
      case 'running':
      case 'started':
      case 'tool_start':
      case 'step_saved':
        return 'accent'
      case 'thinking':
        return 'purple'
      case 'awaiting_approval':
      case 'paused':
        return 'warning'
      case 'error':
        return 'danger'
      case 'skipped':
      default:
        return 'neutral'
    }
  }

  function statusLabel(st, tr = translate) {
    const norm = String(st || '').toLowerCase()
    if (!norm) return ''
    const key = `aiAgent.status.${norm}`
    const val = tr(key)
    return val === key ? norm : val
  }

  function toolIcon(toolName) {
    const name = String(toolName || '').toLowerCase()
    if (name.includes('apk') || name.includes('tls') || name.includes('deobf')) return 'shield-check'
    if (name.includes('device') || name.includes('android') || name.includes('adb')) return 'smartphone'
    if (name.includes('frida') || name.includes('hook')) return 'zap'
    if (name.includes('static') || name.includes('so') || name.includes('emul') || name.includes('sign')) return 'cpu'
    if (name.includes('shell') || name.includes('cmd') || name.includes('exec')) return 'terminal'
    if (name.includes('note') || name.includes('case') || name.includes('artifact')) return 'bookmark'
    if (name.includes('recon') || name.includes('domain') || name.includes('site')) return 'radar'
    if (name.includes('flow') || name.includes('traffic') || name.includes('capture')) return 'activity'
    return 'sliders'
  }

  function formatArgs(args) {
    if (!args || typeof args !== 'object') return ''
    const keys = Object.keys(args)
    if (keys.length === 0) return ''
    try {
      return JSON.stringify(args, null, 2)
    } catch (_) {
      return String(args)
    }
  }

  function isThinkingExpanded(step, idx, total) {
    const key = `${step.index}:${idx}`
    if (key in thinkingOverrides) {
      return Boolean(thinkingOverrides[key])
    }
    return (
      idx === total - 1 ||
      step.status === 'thinking' ||
      step.status === 'running' ||
      step.status === 'awaiting_approval'
    )
  }

  function toggleThinking(step, idx, total) {
    const key = `${step.index}:${idx}`
    const next = !isThinkingExpanded(step, idx, total)
    thinkingOverrides = { ...thinkingOverrides, [key]: next }
  }

  function isOutputExpanded(step, idx, total) {
    const key = `${step.index}:${idx}`
    if (key in outputOverrides) {
      return Boolean(outputOverrides[key])
    }
    if (step.error) return true
    if (idx === total - 1 && step.output) return true
    return Boolean(step.output && step.output.length <= 320)
  }

  function toggleOutput(step, idx, total) {
    const key = `${step.index}:${idx}`
    const next = !isOutputExpanded(step, idx, total)
    outputOverrides = { ...outputOverrides, [key]: next }
  }

  function selectFiniteMaxSteps(val) {
    const clamped = Math.min(AGENT_MAX_STEPS_LIMIT, Math.max(AGENT_MIN_STEPS, Math.round(Number(val))))
    maxSteps = clamped
    lastFiniteMaxSteps = clamped
  }

  function toggleUnlimitedSteps() {
    if ($aiAgentRunning) return
    if (maxSteps === AGENT_MAX_STEPS_UNLIMITED) {
      const next = Number.isFinite(Number(lastFiniteMaxSteps)) && Number(lastFiniteMaxSteps) >= AGENT_MIN_STEPS
        ? Math.min(AGENT_MAX_STEPS_LIMIT, Math.round(Number(lastFiniteMaxSteps)))
        : AGENT_DEFAULT_MAX_STEPS
      maxSteps = next
    } else {
      if (Number.isFinite(Number(maxSteps)) && Number(maxSteps) >= AGENT_MIN_STEPS) {
        lastFiniteMaxSteps = Math.min(AGENT_MAX_STEPS_LIMIT, Math.round(Number(maxSteps)))
      }
      maxSteps = AGENT_MAX_STEPS_UNLIMITED
    }
  }

  function handleSelectPreset(preset) {
    selectedPresetId = preset.id
    goalInput = translate(preset.goalKey)
    if (preset.defaultMode === 'step' || preset.defaultMode === 'auto') {
      mode = preset.defaultMode
    }
    if (Number.isFinite(Number(preset.maxSteps)) && Number(preset.maxSteps) > 0) {
      selectFiniteMaxSteps(preset.maxSteps)
    }
    focusGoalTextarea()
  }

  function handleMaxStepsInput(ev) {
    const raw = String(ev.currentTarget.value ?? '').trim()
    if (raw === '') return
    const parsed = Number(raw)
    if (!Number.isFinite(parsed)) return
    const clamped = Math.min(AGENT_MAX_STEPS_LIMIT, Math.max(AGENT_MIN_STEPS, Math.trunc(parsed)))
    maxSteps = clamped
    lastFiniteMaxSteps = clamped
    if (clamped !== parsed || raw !== String(clamped)) {
      ev.currentTarget.value = String(clamped)
    }
  }

  function handleMaxStepsBlur(ev) {
    const raw = String(ev.currentTarget.value ?? '').trim()
    if (raw === '') {
      ev.currentTarget.value = maxSteps === AGENT_MAX_STEPS_UNLIMITED ? '' : String(maxSteps)
      return
    }
    const parsed = Number(raw)
    if (!Number.isFinite(parsed)) {
      ev.currentTarget.value = maxSteps === AGENT_MAX_STEPS_UNLIMITED ? '' : String(maxSteps)
      return
    }
    const clamped = Math.min(AGENT_MAX_STEPS_LIMIT, Math.max(AGENT_MIN_STEPS, Math.round(parsed)))
    maxSteps = clamped
    lastFiniteMaxSteps = clamped
    ev.currentTarget.value = String(clamped)
  }

  function handleGoToAISettings() {
    closeAIAgentDrawer()
    requestOpenAISettings()
    navigate('settings')
  }

  function handleDismissImportBanner() {
    aiAgentImportedCaseHint.set(null)
  }

  function handleKeydown(ev) {
    if (!$aiAgentDrawerOpen) return
    if (ev.key === 'Escape') {
      const target = ev.target
      const tag = target?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) {
        return
      }
      ev.preventDefault()
      if ($aiSwarmExpandedPane) {
        closeSwarmExpandedPane()
        return
      }
      if ($aiDrawerFullscreen) {
        aiDrawerFullscreen.set(false)
        return
      }
      closeAIAgentDrawer()
    }
  }

  function toggleDrawerFullscreen() {
    aiDrawerFullscreen.update((v) => !v)
  }

  function handleGoalKeydown(ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === 'Enter') {
      ev.preventDefault()
      handleStartOrResume(false)
    }
  }

  function handleFollowUpKeydown(ev) {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault()
      handleSendFollowUp()
    }
  }

  async function refreshCaseUsage(caseId = currentCaseId) {
    const a = api()
    const targetId = String(caseId || '').trim()
    if (!targetId || !a?.GetAIUsageSummary) {
      caseUsageSummary = null
      return
    }
    const seq = ++usageReqSeq
    try {
      const res = await a.GetAIUsageSummary(targetId, 1)
      if (!destroyed && seq === usageReqSeq) {
        caseUsageSummary = res && typeof res === 'object' ? res : null
      }
    } catch (_) {
      if (!destroyed && seq === usageReqSeq) {
        caseUsageSummary = null
      }
    }
  }

  function handleAgentEvent(ev) {
    if (destroyed) return
    applyAgentEvent(ev)
    const phase = String(ev?.phase || '')
    if (
      phase === 'thinking' ||
      phase === 'step_saved' ||
      phase === 'awaiting_approval' ||
      phase === 'completed' ||
      phase === 'paused' ||
      phase === 'error'
    ) {
      refreshCaseUsage(ev?.case_id || currentCaseId)
    }
  }

  async function handleReloadSession() {
    if ($aiAgentRunning) return
    await Promise.all([loadAIAgentSession(currentCaseId), refreshCaseUsage(currentCaseId)])
  }

  async function handleStartOrResume(resume = false) {
    if (!$isAIConfigured || $aiAgentRunning || starting) return
    const cleanGoal = String(goalInput || session?.goal || '').trim()
    const typedFollowUp = resume ? String(followUpInput || '').trim() : ''
    if (!resume && !cleanGoal) {
      toast.warning(translate('aiAgent.toast.goalRequired'))
      focusGoalTextarea()
      return
    }

    starting = true
    startingKind = resume ? 'continue' : 'start'
    confirmingClear = false
    goalEditorExpanded = false
    autoFollow = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    aiAgentImportedCaseHint.set(null)
    if (typedFollowUp) {
      followUpInput = ''
    }
    scrollToBottom()
    try {
      maxSteps = clampAgentMaxSteps(maxSteps)
      const result = await runAIAgent({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: cleanGoal || typedFollowUp,
        follow_up: typedFollowUp,
        mode,
        profile_id: $activeAIProfile?.id || '',
        locale: $locale || 'en',
        max_steps: maxSteps,
        target_apk: currentCase?.target_apk || session?.target_apk || '',
        package_name: currentCase?.package_name || session?.package_name || '',
        target_so: currentCase?.target_so || session?.target_so || '',
        device_serial: session?.device_serial || '',
        skill_ids: $selectedAgentSkillIds,
        resume,
      })
      if (!destroyed && result) {
        if (result.status === 'completed') {
          toast.success(translate('aiAgent.toast.completed'))
        } else if (result.status === 'paused') {
          toast.info(translate('aiAgent.toast.paused'))
        }
      }
    } catch (err) {
      if (!destroyed) {
        if (typedFollowUp && !followUpInput) {
          followUpInput = typedFollowUp
        }
        toast.error(translate('aiAgent.toast.startFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) {
        starting = false
        startingKind = ''
      }
    }
  }

  async function handleSendFollowUp() {
    if (!$isAIConfigured || $aiAgentRunning || starting) return
    const text = String(followUpInput || '').trim()
    if (!text) {
      toast.warning(translate('aiAgent.toast.followUpRequired'))
      return
    }

    starting = true
    startingKind = 'followup'
    confirmingClear = false
    goalEditorExpanded = false
    autoFollow = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    const submitted = text
    followUpInput = ''
    scrollToBottom()
    try {
      maxSteps = clampAgentMaxSteps(maxSteps)
      const result = await runAIAgent({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: String(session?.goal || goalInput || submitted).trim(),
        follow_up: submitted,
        mode,
        profile_id: $activeAIProfile?.id || '',
        locale: $locale || 'en',
        max_steps: maxSteps,
        target_apk: currentCase?.target_apk || session?.target_apk || '',
        package_name: currentCase?.package_name || session?.package_name || '',
        target_so: currentCase?.target_so || session?.target_so || '',
        device_serial: session?.device_serial || '',
        skill_ids: $selectedAgentSkillIds,
        resume: true,
      })
      if (!destroyed && result?.status === 'completed') {
        toast.success(translate('aiAgent.toast.completed'))
      }
    } catch (err) {
      if (!destroyed) {
        followUpInput = submitted
        toast.error(translate('aiAgent.toast.startFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) {
        starting = false
        startingKind = ''
      }
    }
  }

  async function handleApprove(approve, switchToAuto = false) {
    if ($aiAgentRunning || approving || skipping) return
    if (approve) {
      approving = true
      approvingAuto = Boolean(switchToAuto)
      if (switchToAuto) {
        mode = 'auto'
      }
    } else {
      skipping = true
    }
    goalEditorExpanded = false
    autoFollow = true
    hasUnreadUpdates = false
    unreadStepDelta = 0
    scrollToBottom()
    try {
      const result = await approveAgentStep(currentCaseId, approve, { switchToAuto })
      if (!destroyed) {
        if (result?.mode === 'auto' || result?.mode === 'step') {
          mode = result.mode
        }
        if (result?.status === 'completed') {
          toast.success(translate('aiAgent.toast.completed'))
        } else if (approve && switchToAuto) {
          toast.info(translate('aiAgent.toast.approvedAuto'))
        } else {
          toast.info(translate(approve ? 'aiAgent.toast.approved' : 'aiAgent.toast.skipped'))
        }
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiAgent.toast.approveFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) {
        approving = false
        approvingAuto = false
        skipping = false
      }
    }
  }

  async function handleSendSteering() {
    if (!$aiAgentRunning || steeringSending) return
    const text = String(steeringInput || '').trim()
    if (!text) {
      toast.warning(translate('aiAgent.steering.emptyHint'))
      return
    }
    steeringSending = true
    try {
      const ok = await steerAIAgent(currentCaseId, text)
      if (!destroyed) {
        if (ok) {
          steeringInput = ''
          toast.info(translate('aiAgent.steering.sentToast'))
        } else {
          toast.error(translate('aiAgent.steering.failedToast', { error: translate('aiAgent.toast.backendUnavailable') }))
        }
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiAgent.steering.failedToast', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) steeringSending = false
    }
  }

  function handleSteeringKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault()
      handleSendSteering()
    }
  }

  async function handleStop() {
    if (stopping) return
    stopping = true
    try {
      const ok = await cancelAIAgent(currentCaseId)
      if (!destroyed && ok) {
        toast.info(translate('aiAgent.toast.stopped'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiAgent.toast.stopFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) stopping = false
    }
  }

  async function handleConfirmClearCache() {
    if (clearing || $aiAgentRunning) return
    clearing = true
    try {
      await clearAIAgentCache(currentCaseId)
      if (!destroyed) {
        confirmingClear = false
        thinkingOverrides = {}
        outputOverrides = {}
        noteSaved = false
        lastSummarySaved = ''
        toast.success(translate('aiAgent.toast.cacheCleared'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiAgent.toast.clearFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) clearing = false
    }
  }

  async function handleOpenWriteupStudio(swarmSess = null) {
    const targetCaseId = String(swarmSess?.case_id || '').trim()
    if (targetCaseId && targetCaseId !== 'scratchpad' && targetCaseId !== String($activeRECase?.id || '').trim()) {
      try {
        await selectRECase(targetCaseId)
      } catch (_) {}
    }
    closeAIAgentDrawer()
    pipelineHubTab.set('harness')
    navigate('pipeline')
  }

  async function handleSaveSummaryToNote() {
    if (!session?.final_summary || savingNote) return
    const a = api()
    if (!a?.UpsertRENote) {
      toast.error(translate('aiAgent.toast.backendUnavailable'))
      return
    }

    savingNote = true
    try {
      const goalLine = session.goal ? `Goal: ${session.goal}\n` : ''
      const modelLine = session.model ? `Model: ${session.model} · Steps: ${steps.length}\n` : ''
      const headerBlock = goalLine || modelLine ? `${goalLine}${modelLine}\n` : ''
      const titleSuffix = (session.goal || currentCaseName || '').slice(0, 48).trim()
      const noteTitle = titleSuffix
        ? `${translate('aiAgent.summary.noteTitlePrefix')} — ${titleSuffix}`
        : translate('aiAgent.summary.noteTitlePrefix')

      const targetNoteCaseId = currentCaseId === 'scratchpad' ? '' : currentCaseId
      await a.UpsertRENote(targetNoteCaseId, {
        id: '',
        title: noteTitle,
        category: 'finding',
        module: 'general',
        tags: ['ai-agent', 'summary'],
        content: `${headerBlock}${session.final_summary}`,
        pinned: true,
      })
      await refreshRECases()
      if (!destroyed) {
        noteSaved = true
        lastSummarySaved = session.final_summary
        toast.success(translate('aiAgent.toast.noteSaved'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiAgent.toast.saveNoteFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) savingNote = false
    }
  }

  function handleCopilotCheckFrida(payload = {}) {
    aiDrawerFullscreen.set(false)
    closeSwarmExpandedPane()
    openFridaStudio({
      target: String(payload?.package_name || '').trim(),
      mode: String(payload?.mode || '').trim(),
    })
  }

  async function handleCopilotResumeSwarm(payload = {}) {
    const cid = String(payload?.case_id || currentCaseId || '').trim()
    aiDrawerMode.set('swarm')
    await tick()
    try {
      const req = buildHydratedSwarmRequest({
        case_id: cid,
        resume: true,
        target_roles: Array.isArray(payload?.target_roles) ? payload.target_roles : [],
        follow_up: String(payload?.follow_up || '').trim(),
        skill_ids: Array.isArray($selectedAgentSkillIds) && $selectedAgentSkillIds.length > 0
          ? $selectedAgentSkillIds
          : undefined,
      })
      await launchAISwarmAsync(req, {
        onAsyncError: (err) => {
          if (!destroyed) {
            toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
          }
        },
      })
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('aiSwarm.toast.startFailed', { error: err?.message || err }))
      }
      throw err
    }
  }

  onMount(() => {
    refreshAIConfig()
    const rt = runtimeApi()
    if (rt?.EventsOn) {
      unsubAgentEvent = rt.EventsOn('ai:agent', handleAgentEvent)
      unsubSwarmEvent = rt.EventsOn('ai:agent-swarm', (ev) => {
        if (destroyed) return
        if (!($aiAgentDrawerOpen && $aiDrawerMode === 'swarm')) {
          applySwarmEvent(ev)
        }
      })
      unsubCopilotEvent = rt.EventsOn(EVENT_AI_COPILOT, (ev) => {
        if (destroyed) return
        if (!($aiAgentDrawerOpen && $aiDrawerMode === 'copilot')) {
          applyCopilotEvent(ev, {
            caseId: String($activeRECase?.id || '').trim(),
            onSwitchToSwarm: () => aiDrawerMode.set('swarm'),
            onResumeSwarm: handleCopilotResumeSwarm,
            onCheckFrida: handleCopilotCheckFrida,
          })
        }
      })
    }
    if ($aiAgentDrawerOpen) {
      wasOpen = true
      lastLoadedCaseId = String($activeRECase?.id || '').trim()
      loadAIAgentSession(lastLoadedCaseId)
      refreshCaseUsage(lastLoadedCaseId)
    }
  })

  onDestroy(() => {
    destroyed = true
    stopElapsedTimer()
    if (scrollGuardRaf) {
      cancelAnimationFrame(scrollGuardRaf)
      scrollGuardRaf = 0
    }
    if (typeof unsubAgentEvent === 'function') {
      try {
        unsubAgentEvent()
      } catch (_) {}
      unsubAgentEvent = null
    }
    if (typeof unsubSwarmEvent === 'function') {
      try {
        unsubSwarmEvent()
      } catch (_) {}
      unsubSwarmEvent = null
    }
    if (typeof unsubCopilotEvent === 'function') {
      try {
        unsubCopilotEvent()
      } catch (_) {}
      unsubCopilotEvent = null
    }
  })
</script>

<svelte:window on:keydown={handleKeydown} />

{#if $aiAgentDrawerOpen}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div
    class="agent-backdrop"
    class:is-fullscreen={$aiDrawerFullscreen}
    transition:fade={{ duration: 130 }}
    on:click|self={closeAIAgentDrawer}
  >
    <div
      class="agent-drawer"
      class:drawer-wide={$aiDrawerMode === 'swarm'}
      class:fullscreen={$aiDrawerFullscreen}
      role="dialog"
      aria-modal="true"
      aria-label={$t('aiAgent.header.title')}
      transition:fly={{ x: 44, duration: 170 }}
    >
      <!-- Header -->
      <header class="drawer-header" class:swarm-mode={$aiDrawerMode === 'swarm'}>
        <div class="header-left">
          <div class="header-title-row">
            <span class="agent-emblem" aria-hidden="true">
              <Icon
                name={$aiDrawerMode === 'swarm' ? 'zap' : $aiDrawerMode === 'copilot' ? 'sparkles' : 'cpu'}
                size={14}
              />
            </span>
            <h2 class="drawer-title truncate">
              {$aiDrawerMode === 'swarm'
                ? $t('aiSwarm.header.title')
                : $aiDrawerMode === 'copilot'
                  ? $t('copilot.title')
                  : $t('aiAgent.header.title')}
            </h2>

            <!-- Segmented Copilot | Single Agent | Concurrent Swarm Switcher -->
            <div
              class="drawer-mode-switcher"
              role="tablist"
              aria-label={$t('aiSwarm.drawer.modeAria')}
            >
              <button
                type="button"
                role="tab"
                aria-selected={$aiDrawerMode === 'copilot'}
                class="drawer-mode-btn"
                class:active={$aiDrawerMode === 'copilot'}
                on:click={() => aiDrawerMode.set('copilot')}
              >
                <Icon name="sparkles" size={11} />
                <span>{$t('copilot.drawer.tab')}</span>
                {#if $copilotRunning}
                  <span class="mode-live-dot copilot" aria-hidden="true"></span>
                {/if}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={$aiDrawerMode === 'single'}
                class="drawer-mode-btn"
                class:active={$aiDrawerMode === 'single'}
                on:click={() => aiDrawerMode.set('single')}
              >
                <Icon name="cpu" size={11} />
                <span>{$t('aiSwarm.drawer.singleTab')}</span>
                {#if $aiAgentRunning}
                  <span class="mode-live-dot" aria-hidden="true"></span>
                {/if}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={$aiDrawerMode === 'swarm'}
                class="drawer-mode-btn"
                class:active={$aiDrawerMode === 'swarm'}
                on:click={() => aiDrawerMode.set('swarm')}
              >
                <Icon name="zap" size={11} />
                <span>{$t('aiSwarm.drawer.swarmTab')}</span>
                {#if $aiSwarmRunning}
                  <span class="mode-live-dot swarm" aria-hidden="true"></span>
                {/if}
              </button>
            </div>

            {#if $aiDrawerMode === 'single' && sessionStatus}
              <Badge
                variant={statusVariant(sessionStatus)}
                size="xs"
                dot
                pulse={$aiAgentRunning}
              >
                {statusLabel(sessionStatus, $t)}
              </Badge>
            {/if}
          </div>

          {#if $aiDrawerMode === 'single'}
            <div class="header-meta-row">
              <span class="case-chip truncate" title={currentCaseName || $t('aiAgent.header.noCase')}>
                <Icon name="folder" size={11} />
                <span class="chip-k">{$t('aiAgent.header.activeCase')}:</span>
                <span class="chip-v truncate">{currentCaseName || $t('aiAgent.header.noCase')}</span>
              </span>

              {#if $isAIConfigured && $activeAIProfile}
                <span class="model-pill mono">
                  <Icon name="cpu" size={11} />
                  <span>{$activeAIProfile.name || $activeAIProfile.provider}</span>
                  <span class="pill-sep">·</span>
                  <span class="pill-model">{$activeAIProfile.model}</span>
                </span>
              {:else}
                <Button
                  variant="primary"
                  size="xs"
                  icon="settings"
                  iconRight="arrow-right"
                  on:click={handleGoToAISettings}
                >
                  {$t('aiAgent.header.configureCta')}
                </Button>
              {/if}
            </div>
          {/if}
        </div>

        <div class="header-actions">
          {#if $aiDrawerMode === 'single'}
            <Button
              variant="ghost"
              size="xs"
              iconOnly
              icon="refresh"
              disabled={$aiAgentRunning}
              title={$t('aiAgent.header.refreshAria')}
              aria-label={$t('aiAgent.header.refreshAria')}
              on:click={handleReloadSession}
            />
          {/if}
          <button
            type="button"
            class="fullscreen-toggle-btn"
            class:active={$aiDrawerFullscreen}
            title={$aiDrawerFullscreen
              ? $t('aiSwarm.drawer.sidebarTitle')
              : $t('aiSwarm.drawer.fullscreenTitle')}
            aria-label={$aiDrawerFullscreen
              ? $t('aiSwarm.drawer.sidebarTitle')
              : $t('aiSwarm.drawer.fullscreenTitle')}
            on:click={toggleDrawerFullscreen}
          >
            <Icon name={$aiDrawerFullscreen ? 'minimize' : 'maximize'} size={12} />
            <span>
              {$aiDrawerFullscreen
                ? $t('aiSwarm.drawer.collapseSidebar')
                : $t('aiSwarm.drawer.expandFullscreen')}
            </span>
          </button>
          <Button
            variant="ghost"
            size="xs"
            iconOnly
            icon="x"
            title={$t('aiAgent.header.closeAria')}
            aria-label={$t('aiAgent.header.closeAria')}
            on:click={closeAIAgentDrawer}
          />
        </div>
      </header>

      {#if $aiDrawerMode === 'copilot'}
        <div class="copilot-drawer-host">
          <AICopilotPanel
            caseId={String($activeRECase?.id || '').trim()}
            activeModule={$copilotContextModule}
            compact={!$aiDrawerFullscreen}
            onSwitchToSwarm={() => aiDrawerMode.set('swarm')}
            onResumeSwarm={handleCopilotResumeSwarm}
            onCheckFrida={handleCopilotCheckFrida}
          />
        </div>
      {:else if $aiDrawerMode === 'swarm'}
        <div class="swarm-drawer-host">
          <AISwarmPanel
            compact={true}
            fullscreen={$aiDrawerFullscreen}
            onOpenWriteup={handleOpenWriteupStudio}
          />
        </div>
      {:else}
      <!-- Scrollable Body + Floating Jump-to-Latest Pill -->
      <div class="drawer-body-wrap">
        <div
          class="drawer-body"
          bind:this={scrollBodyEl}
          on:scroll={handleBodyScroll}
        >
        <!-- Unconfigured AI Banner -->
        {#if !$isAIConfigured}
          <section class="cap-card unconfigured-card">
            <div class="unconfigured-icon">
              <Icon name="sparkles" size={20} />
            </div>
            <div class="unconfigured-title">{$t('aiAgent.unconfigured.title')}</div>
            <p class="unconfigured-desc">{$t('aiAgent.unconfigured.desc')}</p>
            <Button
              variant="primary"
              size="sm"
              icon="settings"
              iconRight="arrow-right"
              on:click={handleGoToAISettings}
            >
              {$t('aiAgent.unconfigured.cta')}
            </Button>
          </section>
        {/if}

        <!-- Post-APK Import Prompt Banner -->
        {#if showImportBanner}
          <div class="import-banner">
            <div class="import-banner-left">
              <Icon name="info" size={14} />
              <span>
                {$t('aiAgent.goal.apkImportedBanner', { name: $aiAgentImportedCaseHint.name })}
              </span>
            </div>
            <Button
              variant="ghost"
              size="xs"
              iconOnly
              icon="x"
              aria-label={$t('aiAgent.goal.dismissBannerAria')}
              on:click={handleDismissImportBanner}
            />
          </div>
        {/if}

        <!-- Goal & Execution Mode Control Deck -->
        <section class="cap-card goal-deck" class:goal-deck-collapsed={!goalEditorExpanded && (hasCachedSession || $aiAgentRunning)}>
          {#if !goalEditorExpanded && (hasCachedSession || $aiAgentRunning)}
            <div class="goal-collapsed-bar">
              <button
                type="button"
                class="goal-collapse-btn"
                aria-expanded="false"
                on:click={() => (goalEditorExpanded = true)}
              >
                <span class="goal-target-icon" aria-hidden="true">
                  <Icon name="target" size={13} />
                </span>
                <span class="goal-collapsed-text truncate" title={goalInput.trim() || session?.goal || ''}>
                  {goalInput.trim() || session?.goal || $t('aiAgent.goal.expandConfig')}
                </span>
              </button>

              <div class="goal-collapsed-controls">
                <span class="step-budget-chip mono tabular-nums" title={$t('aiAgent.goal.maxStepsLabel')}>
                  {stepBudgetShortLabel}
                </span>
                <button
                  type="button"
                  class="goal-expand-pill"
                  on:click={() => (goalEditorExpanded = true)}
                >
                  <Icon name="edit" size={11} />
                  <span>{$t('aiAgent.goal.editGoalBtn')}</span>
                </button>
              </div>
            </div>
          {:else}
            <!-- Mode Segmented Toggle -->
            <div class="mode-row">
              <div class="mode-label-col">
                <span class="micro-label">{$t('aiAgent.mode.label')}</span>
                <span class="mode-desc">
                  {mode === 'auto' ? $t('aiAgent.mode.autoDesc') : $t('aiAgent.mode.stepDesc')}
                </span>
              </div>
              <div class="mode-right-controls">
                <div class="mode-toggle" role="group" aria-label={$t('aiAgent.mode.label')}>
                  <button
                    type="button"
                    class="mode-btn"
                    class:active={mode === 'auto'}
                    disabled={$aiAgentRunning}
                    on:click={() => (mode = 'auto')}
                  >
                    {$t('aiAgent.mode.auto')}
                  </button>
                  <button
                    type="button"
                    class="mode-btn"
                    class:active={mode === 'step'}
                    disabled={$aiAgentRunning}
                    on:click={() => (mode = 'step')}
                  >
                    {$t('aiAgent.mode.step')}
                  </button>
                </div>
                {#if hasCachedSession || $aiAgentRunning}
                  <button
                    type="button"
                    class="goal-expand-pill"
                    aria-expanded="true"
                    title={$t('aiAgent.goal.collapseConfig')}
                    on:click={() => (goalEditorExpanded = false)}
                  >
                    <Icon name="chevron-up" size={12} />
                    <span>{$t('aiAgent.goal.collapseConfig')}</span>
                  </button>
                {/if}
              </div>
            </div>

            <!-- Context Chips (APK / Pkg / SO) -->
            {#if apkBasename || pkgName || soBasename}
              <div class="context-strip mono">
                {#if apkBasename}
                  <span
                    class="ctx-tag"
                    title={maskTooltipPath(currentCase?.target_apk || session?.target_apk, $privacyConfig, { isDir: false })}
                  >
                    <span class="ctx-k">{$t('aiAgent.goal.contextApk')}</span>
                    <span class="ctx-v truncate">{maskPathsInText(apkBasename, $privacyConfig)}</span>
                  </span>
                {/if}
                {#if pkgName}
                  <span class="ctx-tag" title={pkgName}>
                    <span class="ctx-k">{$t('aiAgent.goal.contextPkg')}</span>
                    <span class="ctx-v truncate">{pkgName}</span>
                  </span>
                {/if}
                {#if soBasename}
                  <span
                    class="ctx-tag"
                    title={maskTooltipPath(currentCase?.target_so || session?.target_so, $privacyConfig, { isDir: false })}
                  >
                    <span class="ctx-k">{$t('aiAgent.goal.contextSo')}</span>
                    <span class="ctx-v truncate">{maskPathsInText(soBasename, $privacyConfig)}</span>
                  </span>
                {/if}
              </div>
            {/if}

            <!-- Goal Prompt + Curated Presets -->
            <div class="goal-field-group">
              <label class="goal-prompt-label" for="ai-agent-goal-input">
                <Icon name="sparkles" size={13} />
                <span>{$t('aiAgent.goal.prompt')}</span>
              </label>

              <div class="preset-grid" aria-label={$t('aiAgent.goal.presetsLabel')}>
                {#each AGENT_GOAL_PRESETS as preset (preset.id)}
                  <button
                    type="button"
                    class="preset-chip"
                    class:selected={selectedPresetId === preset.id}
                    disabled={$aiAgentRunning}
                    title={$t(preset.descKey)}
                    on:click={() => handleSelectPreset(preset)}
                  >
                    <span class="preset-head">
                      <Icon name={preset.icon} size={13} />
                      <span class="preset-name truncate">{$t(preset.labelKey)}</span>
                    </span>
                    <span class="preset-desc">{$t(preset.descKey)}</span>
                  </button>
                {/each}
              </div>

              <textarea
                id="ai-agent-goal-input"
                class="goal-textarea"
                rows="3"
                bind:this={goalTextareaEl}
                bind:value={goalInput}
                disabled={$aiAgentRunning}
                placeholder={$t('aiAgent.goal.placeholder')}
                on:keydown={handleGoalKeydown}
              ></textarea>
            </div>

            {#if $agentSkills.length > 0}
              <div class="agent-skills-bar">
                <div class="agent-skills-head">
                  <span class="micro-label">{$t('aiAgent.goal.skillsLabel')}</span>
                  {#if $selectedAgentSkillIds.length > 0}
                    <span class="skills-count-pill mono tabular-nums">
                      {$t('aiAgent.goal.skillsCount', { count: $selectedAgentSkillIds.length })}
                    </span>
                  {/if}
                </div>
                <div class="agent-skills-chips">
                  {#each $agentSkills as sk (sk.id)}
                    {@const isActiveSkill = $selectedAgentSkillIds.includes(sk.id)}
                    <button
                      type="button"
                      class="agent-skill-chip"
                      class:active={isActiveSkill}
                      disabled={$aiAgentRunning}
                      title={sk.description || sk.name}
                      aria-pressed={isActiveSkill}
                      on:click={() => toggleSelectedAgentSkill(sk.id)}
                    >
                      <Icon name={isActiveSkill ? 'check' : 'sliders'} size={11} />
                      <span class="truncate">{sk.name}</span>
                    </button>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- Controls Row: Max Steps + Start / Resume -->
            <div class="goal-controls-row">
              <div class="max-steps-wrap">
                <span class="micro-label">{$t('aiAgent.goal.maxStepsLabel')}</span>
                <div class="steps-pills">
                  {#each AGENT_MAX_STEPS_OPTIONS as opt (opt)}
                    <button
                      type="button"
                      class="step-opt-btn tabular-nums"
                      class:active={!isUnlimitedSteps && maxSteps === opt}
                      disabled={$aiAgentRunning}
                      on:click={() => selectFiniteMaxSteps(opt)}
                    >
                      {$t('aiAgent.goal.maxStepsOption', { n: opt })}
                    </button>
                  {/each}
                  <button
                    type="button"
                    class="step-opt-btn unlimited-pill"
                    class:active={isUnlimitedSteps}
                    disabled={$aiAgentRunning}
                    title={$t('aiAgent.goal.unlimitedTooltip')}
                    aria-pressed={isUnlimitedSteps}
                    on:click={toggleUnlimitedSteps}
                  >
                    {$t('aiAgent.goal.unlimitedOption')}
                  </button>
                  <input
                    type="number"
                    class="step-custom-input mono tabular-nums"
                    class:active={!isUnlimitedSteps && !AGENT_MAX_STEPS_OPTIONS.includes(maxSteps)}
                    min={AGENT_MIN_STEPS}
                    max={AGENT_MAX_STEPS_LIMIT}
                    step="1"
                    inputmode="numeric"
                    placeholder={$t('aiAgent.goal.customStepsPlaceholder')}
                    value={isUnlimitedSteps ? '' : maxSteps}
                    disabled={$aiAgentRunning}
                    aria-label={$t('aiAgent.goal.maxStepsLabel')}
                    title={$t('aiAgent.goal.customStepsTooltip')}
                    on:input={handleMaxStepsInput}
                    on:blur={handleMaxStepsBlur}
                  />
                </div>
              </div>

              <div class="launch-actions">
                {#if hasCachedSession && !$aiAgentRunning && !hasPendingApproval}
                  <Button
                    variant="secondary"
                    size="sm"
                    icon="play"
                    disabled={!$isAIConfigured || starting || !goalInput.trim()}
                    on:click={() => handleStartOrResume(false)}
                  >
                    {$t('aiAgent.goal.restartBtn')}
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    icon="repeat"
                    loading={starting && startingKind === 'continue'}
                    disabled={!$isAIConfigured || starting}
                    on:click={() => handleStartOrResume(true)}
                  >
                    {starting && startingKind === 'continue' ? $t('aiAgent.followup.continuingBtn') : $t('aiAgent.goal.resumeBtn')}
                  </Button>
                {:else}
                  <Button
                    variant="primary"
                    size="sm"
                    icon="play"
                    loading={starting && startingKind === 'start'}
                    disabled={!$isAIConfigured || $aiAgentRunning || hasPendingApproval || starting || !goalInput.trim()}
                    on:click={() => handleStartOrResume(false)}
                  >
                    {starting && startingKind === 'start' ? $t('aiAgent.goal.startingBtn') : $t('aiAgent.goal.startBtn')}
                  </Button>
                {/if}
              </div>
            </div>
          {/if}

          <!-- Resumable Session Cache & Live Token Telemetry Strip -->
          {#if showTelemetryStrip}
            <div class="cache-bar">
              <div class="cache-meta">
                <Icon name="database" size={12} />
                {#if hasCachedSession}
                  <span class="cache-label">
                    {$t('aiAgent.cache.resumable', { count: cachedStepCount })}
                  </span>
                {:else}
                  <span class="cache-label">{$t('aiAgent.cache.telemetryLabel')}</span>
                {/if}
                {#if hasTokens}
                  <span class="cache-sep">·</span>
                  <span
                    class="token-telemetry-pill mono tabular-nums"
                    title={$t('aiAgent.cache.tokensBurn', {
                      prompt: totalPromptTokens.toLocaleString(),
                      completion: totalCompletionTokens.toLocaleString(),
                      total: totalSessionTokens.toLocaleString(),
                    })}
                  >
                    <Icon name="zap" size={11} />
                    <span>
                      {$t('aiAgent.cache.tokensBurn', {
                        prompt: formatCount(totalPromptTokens),
                        completion: formatCount(totalCompletionTokens),
                        total: formatCount(totalSessionTokens),
                      })}
                    </span>
                  </span>
                {/if}
                {#if showCaseTotalBadge}
                  <span
                    class="case-token-pill mono tabular-nums"
                    title={$t('aiAgent.cache.caseTokensTotal', {
                      total: caseUsageTokens.toLocaleString(),
                    })}
                  >
                    {$t('aiAgent.cache.caseTokensTotal', {
                      total: formatCount(caseUsageTokens),
                    })}
                  </span>
                {/if}
                {#if session?.updated_at}
                  <span class="cache-sep">·</span>
                  <span class="cache-stat mono tabular-nums">
                    {$t('aiAgent.cache.updatedAt', { time: formatTime(session.updated_at) })}
                  </span>
                {/if}
              </div>

              {#if hasCachedSession}
                <div class="cache-actions">
                  {#if confirmingClear}
                    <Button
                      variant="danger"
                      size="xs"
                      icon="trash"
                      loading={clearing}
                      on:click={handleConfirmClearCache}
                    >
                      {$t('aiAgent.cache.clearConfirm')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      disabled={clearing}
                      on:click={() => (confirmingClear = false)}
                    >
                      {$t('aiAgent.cache.clearCancel')}
                    </Button>
                  {:else}
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="trash"
                      disabled={$aiAgentRunning}
                      on:click={() => (confirmingClear = true)}
                    >
                      {$t('aiAgent.cache.clearBtn')}
                    </Button>
                  {/if}
                </div>
              {/if}
            </div>
          {/if}
        </section>

        <!-- Paused Status Callout -->
        {#if isPausedWithoutApproval}
          <div class="paused-status-banner" role="status" aria-live="polite">
            <div class="paused-left">
              <Icon name="pause" size={14} />
              <div class="live-text-col">
                <span class="paused-phase-tag">{$t('aiAgent.live.pausedHeading')}</span>
                <span class="live-message">{pausedBannerText}</span>
              </div>
            </div>
            <div class="paused-actions">
              {#if !isUnlimitedSteps}
                <button
                  type="button"
                  class="step-opt-btn unlimited-pill"
                  title={$t('aiAgent.goal.unlimitedTooltip')}
                  on:click={toggleUnlimitedSteps}
                >
                  {$t('aiAgent.goal.unlimitedOption')}
                </button>
              {/if}
              <Button
                variant="primary"
                size="xs"
                icon="play"
                loading={starting && startingKind === 'continue'}
                disabled={!$isAIConfigured || starting}
                on:click={() => handleStartOrResume(true)}
              >
                {starting && startingKind === 'continue' ? $t('aiAgent.followup.continuingBtn') : $t('aiAgent.followup.continueBtn')}
              </Button>
            </div>
          </div>
        {/if}

        <!-- Standalone Approval Card (when pending_approval exists without an awaiting step row) -->
        {#if showStandaloneApprovalCard}
          <section class="approval-card" role="alert">
            <div class="approval-head">
              <div class="approval-title-row">
                <Icon name="shield" size={15} />
                <span>{$t('aiAgent.approval.title')}</span>
              </div>
              {#if pendingToolName}
                <span class="tool-pill mono">
                  <Icon name={toolIcon(pendingToolName)} size={11} />
                  <span>{pendingToolName}</span>
                </span>
              {/if}
            </div>
            <p class="approval-desc">{$t('aiAgent.approval.desc')}</p>
            {#if formatArgs(pendingToolArgs)}
              <pre class="code-pre compact mono">{formatArgs(pendingToolArgs)}</pre>
            {/if}
            <div class="approval-actions">
              <Button
                variant="success"
                size="sm"
                icon="check"
                loading={approving && !approvingAuto}
                disabled={skipping || approving}
                on:click={() => handleApprove(true, false)}
              >
                {approving && !approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveBtn')}
              </Button>
              <Button
                variant="primary"
                size="sm"
                icon="zap"
                loading={approving && approvingAuto}
                disabled={skipping || approving}
                title={$t('aiAgent.approval.approveAutoTooltip')}
                on:click={() => handleApprove(true, true)}
              >
                {approving && approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveAutoBtn')}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                icon="x"
                loading={skipping}
                disabled={approving}
                on:click={() => handleApprove(false, false)}
              >
                {skipping ? $t('aiAgent.approval.skippingBtn') : $t('aiAgent.approval.skipBtn')}
              </Button>
            </div>
          </section>
        {/if}

        <!-- Live Execution Timeline -->
        <section class="timeline-section">
          <div class="timeline-header">
            <div class="timeline-title">
              <Icon name="layers" size={14} />
              <span>{$t('aiAgent.timeline.heading')}</span>
            </div>
            {#if steps.length > 0}
              <Badge variant="neutral" size="xs" mono>
                {stepProgressLabel}
              </Badge>
            {/if}
          </div>

          {#if steps.length === 0 && !$aiAgentRunning}
            <div class="cap-card empty-timeline">
              <div class="empty-icon">
                <Icon name="sparkles" size={18} />
              </div>
              <div class="empty-title">{$t('aiAgent.timeline.emptyTitle')}</div>
              <p class="empty-desc">{$t('aiAgent.timeline.emptyDesc')}</p>
            </div>
          {:else}
            <div class="step-list">
              {#each steps as step, idx (`${step.index}-${idx}`)}
                {@const thinkingOpen = isThinkingExpanded(step, idx, steps.length)}
                {@const outputOpen = isOutputExpanded(step, idx, steps.length)}
                {@const argsJson = formatArgs(step.tool_args)}
                {@const stepTokens = (step.prompt_tokens || 0) + (step.completion_tokens || 0)}
                {@const isAwaiting = step.status === 'awaiting_approval'}
                <article
                  class="cap-card step-card"
                  class:step-awaiting={isAwaiting}
                  class:step-error={step.status === 'error' || Boolean(step.error)}
                  class:step-active={step.status === 'thinking' || step.status === 'running'}
                >
                  <!-- Step Header -->
                  <div class="step-head">
                    <div class="step-head-left">
                      <span class="step-num mono tabular-nums">
                        {$t('aiAgent.timeline.stepIndex', { index: step.index || idx + 1 })}
                      </span>

                      <Badge
                        variant={statusVariant(step.status)}
                        size="xs"
                        dot
                        pulse={step.status === 'thinking' || step.status === 'running'}
                      >
                        {statusLabel(step.status, $t)}
                      </Badge>

                      {#if step.tool}
                        <span class="tool-pill mono" title={$t('aiAgent.timeline.toolCallLabel')}>
                          <Icon name={toolIcon(step.tool)} size={11} />
                          <span>{step.tool}</span>
                        </span>
                      {/if}

                      {#if step.cached}
                        <Badge variant="neutral" size="xs">
                          {$t('aiAgent.timeline.cachedBadge')}
                        </Badge>
                      {/if}
                    </div>

                    <div class="step-head-right mono tabular-nums">
                      {#if step.duration_ms > 0}
                        <span class="telemetry-item">
                          <Icon name="clock" size={11} />
                          <span>{formatDuration(step.duration_ms)}</span>
                        </span>
                      {/if}
                      {#if stepTokens > 0}
                        <span
                          class="telemetry-item"
                          title={$t('aiAgent.timeline.tokensBreakdown', {
                            prompt: (step.prompt_tokens || 0).toLocaleString(),
                            completion: (step.completion_tokens || 0).toLocaleString(),
                            total: stepTokens.toLocaleString(),
                          })}
                        >
                          {$t('aiAgent.timeline.tokensShort', { total: formatCount(stepTokens) })}
                        </span>
                      {/if}
                    </div>
                  </div>

                  <!-- Collapsible AI Thinking & Plan -->
                  {#if step.thinking || step.plan}
                    <div class="thinking-box">
                      <button
                        type="button"
                        class="thinking-toggle"
                        aria-expanded={thinkingOpen}
                        on:click={() => toggleThinking(step, idx, steps.length)}
                      >
                        <span class="thinking-toggle-left">
                          <Icon name={thinkingOpen ? 'chevron-down' : 'chevron-right'} size={13} />
                          <Icon name="sparkles" size={12} />
                          <span>{$t('aiAgent.timeline.thinkingHeader')}</span>
                        </span>
                        {#if !thinkingOpen && step.plan}
                          <span class="thinking-preview truncate">{step.plan}</span>
                        {/if}
                      </button>

                      {#if thinkingOpen}
                        <div class="thinking-body">
                          {#if step.thinking}
                            <div class="thinking-text">{step.thinking}</div>
                          {/if}
                          {#if step.plan}
                            <div class="plan-callout">
                              <span class="plan-tag">{$t('aiAgent.timeline.planLabel')}</span>
                              <span class="plan-text">{step.plan}</span>
                            </div>
                          {/if}
                        </div>
                      {/if}
                    </div>
                  {/if}

                  <!-- Tool Arguments Preview -->
                  {#if argsJson}
                    <div class="sub-block">
                      <div class="sub-block-head">
                        <span class="micro-label">{$t('aiAgent.timeline.argsLabel')}</span>
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="copy"
                          on:click={() => copyToClipboard(argsJson, translate('aiAgent.toast.argsCopied'))}
                        >
                          {$t('aiAgent.timeline.copyArgs')}
                        </Button>
                      </div>
                      <pre class="code-pre compact mono">{argsJson}</pre>
                    </div>
                  {/if}

                  <!-- Tool Output / Error Block -->
                  {#if step.output || step.error}
                    <div class="sub-block">
                      <div class="sub-block-head">
                        <button
                          type="button"
                          class="output-toggle-btn"
                          aria-expanded={outputOpen}
                          on:click={() => toggleOutput(step, idx, steps.length)}
                        >
                          <Icon name={outputOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                          <span class="micro-label" class:err-label={Boolean(step.error && !step.output)}>
                            {step.error && !step.output
                              ? $t('aiAgent.timeline.errorLabel')
                              : $t('aiAgent.timeline.outputLabel')}
                          </span>
                          <span class="toggle-hint">
                            {outputOpen ? $t('aiAgent.timeline.hideOutput') : $t('aiAgent.timeline.showOutput')}
                          </span>
                        </button>

                        <Button
                          variant="ghost"
                          size="xs"
                          icon="copy"
                          on:click={() =>
                            copyToClipboard(
                              step.error ? `${step.error}${step.output ? `\n\n${step.output}` : ''}` : step.output,
                              translate('aiAgent.toast.outputCopied')
                            )
                          }
                        >
                          {$t('aiAgent.timeline.copyOutput')}
                        </Button>
                      </div>

                      {#if outputOpen}
                        {#if step.error}
                          <pre class="code-pre error-pre mono">{maskPathsInText(step.error, $privacyConfig)}</pre>
                        {/if}
                        {#if step.output}
                          <pre class="code-pre mono">{maskPathsInText(step.output, $privacyConfig)}</pre>
                        {/if}
                      {/if}
                    </div>
                  {/if}

                  <!-- Inline Highlighted Amber Approval Bar -->
                  {#if isAwaiting && !$aiAgentRunning}
                    <div class="inline-approval-bar" role="alert">
                      <div class="approval-info">
                        <Icon name="shield" size={14} />
                        <span>{$t('aiAgent.approval.desc')}</span>
                      </div>
                      <div class="approval-actions">
                        <Button
                          variant="success"
                          size="xs"
                          icon="check"
                          loading={approving && !approvingAuto}
                          disabled={skipping || approving}
                          on:click={() => handleApprove(true, false)}
                        >
                          {approving && !approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveBtn')}
                        </Button>
                        <Button
                          variant="primary"
                          size="xs"
                          icon="zap"
                          loading={approving && approvingAuto}
                          disabled={skipping || approving}
                          title={$t('aiAgent.approval.approveAutoTooltip')}
                          on:click={() => handleApprove(true, true)}
                        >
                          {approving && approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveAutoBtn')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="xs"
                          icon="x"
                          loading={skipping}
                          disabled={approving}
                          on:click={() => handleApprove(false, false)}
                        >
                          {skipping ? $t('aiAgent.approval.skippingBtn') : $t('aiAgent.approval.skipBtn')}
                        </Button>
                      </div>
                    </div>
                  {/if}
                </article>
              {/each}

              <!-- Live In-Progress Thinking Step Card (when next step hasn't landed yet) -->
              {#if showLiveThinkingCard}
                <article class="cap-card step-card step-thinking-live" aria-live="polite">
                  <div class="step-head">
                    <div class="step-head-left">
                      <span class="step-num mono tabular-nums">
                        {$t('aiAgent.timeline.stepIndex', { index: activeStepNumber })}
                      </span>
                      <Badge variant="purple" size="xs" dot pulse>
                        {$t('aiAgent.live.phaseThinkingBadge')}
                      </Badge>
                    </div>
                    <div class="step-head-right mono tabular-nums">
                      <span class="telemetry-item live-timer-chip">
                        <Icon name="clock" size={11} />
                        <span>{liveElapsedText}</span>
                      </span>
                    </div>
                  </div>
                  <div class="thinking-live-skeleton">
                    <div class="thinking-live-caption">
                      <Icon name="sparkles" size={12} />
                      <span>{$t('aiAgent.live.thinkingCardHint')}</span>
                    </div>
                    <div class="shimmer-line w-92" aria-hidden="true"></div>
                    <div class="shimmer-line w-74" aria-hidden="true"></div>
                    <div class="shimmer-line w-56" aria-hidden="true"></div>
                  </div>
                </article>
              {/if}
            </div>
          {/if}
        </section>

        <!-- Session Error Banner -->
        {#if session?.last_error && !$aiAgentRunning}
          <section class="cap-card session-error-card" role="alert">
            <div class="session-error-head">
              <Icon name="alert-circle" size={14} />
              <span>{$t('aiAgent.summary.errorHeading')}</span>
            </div>
            <pre class="code-pre error-pre mono">{session.last_error}</pre>
          </section>
        {/if}

        <!-- Final Summary Card -->
        {#if session?.final_summary}
          <section class="cap-card summary-card">
            <div class="summary-head">
              <div class="summary-title-row">
                <Icon name="check-circle" size={15} />
                <span>{$t('aiAgent.summary.title')}</span>
              </div>
              <div class="summary-actions">
                <Button
                  variant="ghost"
                  size="xs"
                  icon="copy"
                  on:click={() => copyToClipboard(session.final_summary, translate('aiAgent.toast.summaryCopied'))}
                >
                  {$t('aiAgent.summary.copyBtn')}
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  icon="file-text"
                  on:click={handleOpenWriteupStudio}
                >
                  {$t('aiAgent.summary.writeupBtn')}
                </Button>
                <Button
                  variant={noteSaved ? 'success' : 'primary'}
                  size="xs"
                  icon={noteSaved ? 'check' : 'pin'}
                  loading={savingNote}
                  on:click={handleSaveSummaryToNote}
                >
                  {#if savingNote}
                    {$t('aiAgent.summary.savingNoteBtn')}
                  {:else if noteSaved}
                    {$t('aiAgent.summary.savedNoteBtn')}
                  {:else}
                    {$t('aiAgent.summary.saveNoteBtn')}
                  {/if}
                </Button>
              </div>
            </div>

            <div class="summary-body">{session.final_summary}</div>
          </section>
        {/if}
        </div>

        <!-- Floating Jump-to-Latest Pill (shown when user scrolled up to read history) -->
        {#if showJumpToLatest}
          <div class="jump-latest-wrap" transition:fade={{ duration: 130 }}>
            <button
              type="button"
              class="jump-latest-pill"
              on:click={handleJumpToLatest}
            >
              <Icon name="arrow-down" size={12} />
              <span>{$t('aiAgent.live.jumpToLatest')}</span>
              {#if unreadStepDelta > 0}
                <span class="jump-unread-badge mono tabular-nums">+{unreadStepDelta}</span>
              {/if}
            </button>
          </div>
        {/if}
      </div>

      <!-- Pinned Live Thinking & Execution Dock (always visible above footer while running) -->
      {#if $aiAgentRunning}
        <div class="live-activity-dock" role="status" aria-live="polite">
          <div class="live-dock-aurora-bar" aria-hidden="true"></div>
          <div class="live-dock-row">
            <div class="live-dock-left">
              <span class="live-aurora-dot" aria-hidden="true"></span>
              <span class="live-step-badge mono tabular-nums">{liveStepCounterLabel}</span>
              <span class="live-phase-pill" class:is-tool={isToolPhase}>
                {livePhaseBadgeText}
              </span>
              <span class="live-elapsed-pill mono tabular-nums">
                <Icon name="clock" size={11} />
                <span>{liveElapsedText}</span>
              </span>
            </div>
            <div class="live-dock-right">
              {#if hasTokens}
                <span
                  class="token-telemetry-pill mono tabular-nums"
                  title={$t('aiAgent.cache.tokensBurn', {
                    prompt: totalPromptTokens.toLocaleString(),
                    completion: totalCompletionTokens.toLocaleString(),
                    total: totalSessionTokens.toLocaleString(),
                  })}
                >
                  <Icon name="zap" size={11} />
                  <span>
                    {$t('aiAgent.cache.tokensBurn', {
                      prompt: formatCount(totalPromptTokens),
                      completion: formatCount(totalCompletionTokens),
                      total: formatCount(totalSessionTokens),
                    })}
                  </span>
                </span>
              {/if}
              <Button
                variant="danger"
                size="xs"
                icon="square"
                loading={stopping}
                on:click={handleStop}
              >
                {stopping ? $t('aiAgent.live.stoppingBtn') : $t('aiAgent.live.stopBtn')}
              </Button>
            </div>
          </div>
          {#if $aiAgentLiveMessage && $aiAgentLiveMessage.trim()}
            <div class="live-dock-sub truncate" title={$aiAgentLiveMessage}>
              {$aiAgentLiveMessage}
            </div>
          {/if}
        </div>
      {/if}

      <!-- Pinned Sticky Pending Approval Dock (Step-by-Step mode — zero scrolling to approve) -->
      {#if hasPendingApproval && !$aiAgentRunning}
        <div class="sticky-approval-dock" role="alert">
          <div class="sticky-approval-info">
            <span class="sticky-approval-label">
              <Icon name="shield" size={13} />
              <span>{$t('aiAgent.approval.stickyLabel')}</span>
            </span>
            {#if pendingToolName}
              <span class="tool-pill mono">
                <Icon name={toolIcon(pendingToolName)} size={11} />
                <span>{pendingToolName}</span>
              </span>
            {/if}
            {#if pendingArgsSummary}
              <span
                class="sticky-approval-args mono truncate"
                title={formatArgs(pendingToolArgs)}
              >
                {pendingArgsSummary}
              </span>
            {/if}
          </div>
          <div class="sticky-approval-actions">
            <Button
              variant="success"
              size="xs"
              icon="check"
              loading={approving && !approvingAuto}
              disabled={skipping || approving}
              on:click={() => handleApprove(true, false)}
            >
              {approving && !approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveBtn')}
            </Button>
            <Button
              variant="primary"
              size="xs"
              icon="zap"
              loading={approving && approvingAuto}
              disabled={skipping || approving}
              title={$t('aiAgent.approval.approveAutoTooltip')}
              on:click={() => handleApprove(true, true)}
            >
              {approving && approvingAuto ? $t('aiAgent.approval.approvingBtn') : $t('aiAgent.approval.approveAutoBtn')}
            </Button>
            <Button
              variant="secondary"
              size="xs"
              icon="x"
              loading={skipping}
              disabled={approving}
              on:click={() => handleApprove(false, false)}
            >
              {skipping ? $t('aiAgent.approval.skippingBtn') : $t('aiAgent.approval.skipBtn')}
            </Button>
          </div>
        </div>
      {/if}

      <!-- Sticky Footer: Step Budget Controls + 1-Click Continue + Follow-up / Stop -->
      {#if hasCachedSession || $aiAgentRunning}
        <footer class="drawer-footer">
          <div class="footer-budget-bar">
            <div class="footer-budget-left">
              <span class="step-budget-chip mono tabular-nums" title={$t('aiAgent.goal.maxStepsLabel')}>
                {stepBudgetShortLabel}
              </span>
              <span class="footer-mode-tag">
                {mode === 'auto' ? $t('aiAgent.mode.auto') : $t('aiAgent.mode.step')}
              </span>
            </div>

            <div class="footer-budget-right">
              <span class="micro-label">{$t('aiAgent.followup.stepLimitLabel')}</span>
              <button
                type="button"
                class="step-opt-btn unlimited-pill compact"
                class:active={isUnlimitedSteps}
                disabled={$aiAgentRunning}
                title={$t('aiAgent.goal.unlimitedTooltip')}
                aria-pressed={isUnlimitedSteps}
                on:click={toggleUnlimitedSteps}
              >
                {$t('aiAgent.goal.unlimitedOption')}
              </button>
              <input
                type="number"
                class="step-custom-input compact mono tabular-nums"
                class:active={!isUnlimitedSteps && !AGENT_MAX_STEPS_OPTIONS.includes(maxSteps)}
                min={AGENT_MIN_STEPS}
                max={AGENT_MAX_STEPS_LIMIT}
                step="1"
                inputmode="numeric"
                placeholder={$t('aiAgent.goal.customStepsPlaceholder')}
                value={isUnlimitedSteps ? '' : maxSteps}
                disabled={$aiAgentRunning}
                aria-label={$t('aiAgent.goal.maxStepsLabel')}
                title={$t('aiAgent.goal.customStepsTooltip')}
                on:input={handleMaxStepsInput}
                on:blur={handleMaxStepsBlur}
              />
            </div>
          </div>

          <div class="followup-row">
            {#if $aiAgentRunning}
              <label class="sr-only" for="ai-agent-steering-input">
                {$t('aiAgent.steering.label')}
              </label>
              <input
                id="ai-agent-steering-input"
                type="text"
                class="cap-input followup-input steering-live-input"
                bind:value={steeringInput}
                disabled={steeringSending}
                placeholder={$t('aiAgent.steering.placeholder')}
                on:keydown={handleSteeringKeydown}
              />
              <Button
                variant="primary"
                size="sm"
                icon="send"
                loading={steeringSending}
                disabled={steeringSending || !steeringInput.trim()}
                on:click={handleSendSteering}
              >
                {steeringSending ? $t('aiAgent.steering.sendingBtn') : $t('aiAgent.steering.sendBtn')}
              </Button>
              <Button
                variant="danger"
                size="sm"
                icon="square"
                loading={stopping}
                on:click={handleStop}
              >
                {stopping ? $t('aiAgent.live.stoppingBtn') : $t('aiAgent.live.stopBtn')}
              </Button>
            {:else}
              <label class="sr-only" for="ai-agent-followup-input">
                {$t('aiAgent.followup.label')}
              </label>
              <input
                id="ai-agent-followup-input"
                type="text"
                class="cap-input followup-input"
                bind:value={followUpInput}
                disabled={!$isAIConfigured || hasPendingApproval}
                placeholder={$t('aiAgent.followup.placeholder')}
                on:keydown={handleFollowUpKeydown}
              />
              <Button
                variant={followUpInput.trim() ? 'secondary' : 'primary'}
                size="sm"
                icon="play"
                loading={starting && startingKind === 'continue'}
                disabled={!$isAIConfigured || hasPendingApproval || starting}
                title={$t('aiAgent.followup.continueTooltip')}
                on:click={() => handleStartOrResume(true)}
              >
                {starting && startingKind === 'continue'
                  ? $t('aiAgent.followup.continuingBtn')
                  : $t('aiAgent.followup.continueBtn')}
              </Button>
              <Button
                variant={followUpInput.trim() ? 'primary' : 'secondary'}
                size="sm"
                icon="send"
                loading={starting && startingKind === 'followup'}
                disabled={!$isAIConfigured || hasPendingApproval || starting || !followUpInput.trim()}
                on:click={handleSendFollowUp}
              >
                {starting && startingKind === 'followup'
                  ? $t('aiAgent.followup.sendingBtn')
                  : $t('aiAgent.followup.sendOnlyBtn')}
              </Button>
            {/if}
          </div>
        </footer>
      {/if}
      {/if}
    </div>
  </div>
{/if}

<style>
  .agent-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(8, 10, 16, 0.72);
    display: flex;
    justify-content: flex-end;
  }

  .agent-drawer {
    width: min(760px, calc(100vw - 24px));
    height: 100%;
    background: var(--bg-app);
    border-left: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
    position: relative;
    isolation: isolate;
    transition: width 160ms ease;
  }

  .agent-drawer.drawer-wide {
    width: min(920px, calc(100vw - 24px));
  }

  .agent-backdrop.is-fullscreen {
    justify-content: center;
    align-items: center;
  }

  .agent-drawer.fullscreen {
    position: fixed;
    inset: 10px;
    width: auto;
    max-width: none;
    height: calc(100vh - 20px);
    display: flex;
    flex-direction: column;
    min-height: 0;
    border: 1px solid var(--border-strong);
    border-radius: 14px;
    box-shadow: 0 24px 64px rgba(0, 0, 0, 0.56);
    overflow: hidden;
  }

  .fullscreen-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 9px;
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

  .fullscreen-toggle-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .fullscreen-toggle-btn.active {
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-elevated));
    border-color: color-mix(in srgb, var(--accent) 30%, var(--border-subtle));
    color: var(--accent);
  }

  .drawer-mode-switcher {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 5%, transparent);
    border: 1px solid var(--border-subtle);
    margin-left: 4px;
    flex-shrink: 0;
  }

  .drawer-mode-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: calc(var(--radius-sm) - 2px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .drawer-mode-btn:hover {
    color: var(--text-primary);
  }

  .drawer-mode-btn.active {
    background: var(--bg-elevated);
    border-color: var(--border-subtle);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: var(--shadow-sm);
  }

  .mode-live-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    animation: drawerModePulse 1.4s ease-in-out infinite;
  }

  .mode-live-dot.swarm {
    background: var(--status-success);
  }

  .mode-live-dot.copilot {
    background: var(--accent);
  }

  @keyframes drawerModePulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.4; transform: scale(0.82); }
  }

  .swarm-drawer-host,
  .copilot-drawer-host {
    flex: 1 1 0;
    min-height: 0;
    width: 100%;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
    padding: 0;
    border: none;
  }

  /* Header */
  .drawer-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 13px 16px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .drawer-header.swarm-mode {
    align-items: center;
    padding: 10px 16px;
  }

  .header-left {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .header-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .agent-emblem {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    border: none;
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .drawer-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .header-meta-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .case-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 260px;
    padding: 3px 8px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }

  .chip-k {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .chip-v {
    color: var(--text-primary);
    font-weight: 500;
  }

  .model-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  .pill-sep {
    opacity: 0.55;
  }

  .pill-model {
    color: var(--text-primary);
    font-weight: 600;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  /* Scrollable Body & Floating Jump Pill */
  .drawer-body-wrap {
    position: relative;
    flex: 1 1 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .drawer-body {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 16px 18px 24px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .jump-latest-wrap {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 12px;
    display: flex;
    justify-content: center;
    pointer-events: none;
    z-index: var(--z-sticky);
  }

  .jump-latest-pill {
    pointer-events: auto;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 13px;
    border-radius: var(--radius-full);
    border: 1px solid var(--accent-border);
    background: var(--bg-elevated);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
    box-shadow: var(--shadow-md);
    cursor: pointer;
    transition:
      transform var(--transition-fast),
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .jump-latest-pill:hover {
    transform: translateY(-1px);
    border-color: var(--accent);
    background: color-mix(in srgb, var(--bg-elevated) 82%, var(--accent));
  }

  .jump-unread-badge {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--accent);
    color: var(--text-inverse);
    font-size: var(--text-2xs);
    font-weight: 700;
    line-height: 1.3;
  }

  .goal-target-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
    flex-shrink: 0;
  }

  /* Unconfigured State */
  .unconfigured-card {
    padding: 20px 18px;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent) 5%, var(--bg-surface));
  }

  .unconfigured-icon {
    width: 38px;
    height: 38px;
    border-radius: var(--radius-lg);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .unconfigured-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .unconfigured-desc {
    max-width: 460px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-relaxed);
  }

  /* Post-APK Import Banner */
  .import-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 12px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .import-banner-left {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--accent);
    min-width: 0;
  }

  .import-banner-left span {
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  /* Goal & Control Deck */
  .goal-deck {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .goal-deck-collapsed {
    padding: 10px 14px;
    gap: 8px;
  }

  .goal-collapsed-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .goal-collapse-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    border: none;
    background: transparent;
    padding: 2px 0;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
    text-align: left;
    cursor: pointer;
  }

  .goal-collapse-btn:hover {
    color: var(--accent);
  }

  .goal-collapsed-text {
    min-width: 0;
  }

  .goal-collapsed-controls {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .goal-expand-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .goal-expand-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mode-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .mode-right-controls {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .mode-label-col {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .micro-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
  }

  .mode-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .mode-toggle {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    gap: 2px;
    flex-shrink: 0;
  }

  .mode-btn {
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    padding: 5px 10px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .mode-btn:hover:not(:disabled):not(.active) {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .mode-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .mode-btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  /* Active Case Context Strip */
  .context-strip {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .ctx-tag {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 220px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
  }

  .ctx-k {
    color: var(--text-muted);
    font-weight: 600;
    flex-shrink: 0;
  }

  .ctx-v {
    color: var(--text-secondary);
  }

  /* Goal Prompt & Presets */
  .goal-field-group {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .goal-prompt-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .preset-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }

  .preset-chip {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    text-align: left;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .preset-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .preset-chip.selected {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .preset-chip:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .preset-head {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    width: 100%;
    min-width: 0;
  }

  .preset-name {
    color: var(--text-primary);
  }

  .preset-desc {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.35;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  .goal-textarea {
    width: 100%;
    min-height: 70px;
    max-height: 180px;
    resize: vertical;
    padding: 9px 11px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    outline: none;
    transition:
      border-color var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .goal-textarea::placeholder {
    color: var(--text-faint);
  }

  .goal-textarea:hover:not(:disabled) {
    border-color: var(--border-strong);
  }

  .goal-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .goal-textarea:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .goal-controls-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .max-steps-wrap {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .steps-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .step-opt-btn {
    padding: 3px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .step-opt-btn:hover:not(:disabled):not(.active) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .step-opt-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .step-opt-btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .step-opt-btn.unlimited-pill {
    border-color: var(--status-purple-border);
    color: var(--status-purple);
    background: color-mix(in srgb, var(--status-purple) 6%, var(--bg-elevated));
    font-weight: 500;
  }

  .step-opt-btn.unlimited-pill:hover:not(:disabled):not(.active) {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .step-opt-btn.unlimited-pill.active {
    background: var(--status-purple-bg);
    border-color: var(--status-purple);
    color: var(--status-purple);
    font-weight: 600;
  }

  .step-opt-btn.compact {
    padding: 2px 7px;
    font-size: var(--text-2xs);
    line-height: 1.4;
  }

  .step-custom-input {
    width: 56px;
    height: 24px;
    padding: 0 6px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: center;
    outline: none;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .step-custom-input.compact {
    width: 52px;
    height: 22px;
    font-size: var(--text-2xs);
  }

  .step-budget-chip {
    display: inline-flex;
    align-items: center;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    white-space: nowrap;
  }

  .step-custom-input:hover:not(:disabled) {
    border-color: var(--border-strong);
  }

  .step-custom-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .step-custom-input.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .step-custom-input:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .launch-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  /* Cache Indicator Bar */
  .cache-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
  }

  .cache-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .cache-label {
    color: var(--text-secondary);
    font-weight: 500;
  }

  .cache-sep {
    opacity: 0.45;
  }

  .cache-stat {
    color: var(--text-muted);
  }

  .token-telemetry-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
    line-height: 1.3;
    white-space: nowrap;
  }

  .case-token-pill {
    display: inline-flex;
    align-items: center;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    line-height: 1.3;
    white-space: nowrap;
  }

  .cache-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  /* Shared Status Text Helpers */
  .live-text-col {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .live-message {
    font-size: var(--text-sm);
    color: var(--text-primary);
    font-weight: 500;
    word-break: break-word;
  }

  /* Pinned Live Thinking & Execution Dock (Nordic Aurora) */
  .live-activity-dock {
    position: relative;
    flex-shrink: 0;
    padding: 9px 18px 10px;
    background: color-mix(in srgb, var(--accent) 7%, var(--bg-header));
    border-top: 1px solid var(--accent-border);
    display: flex;
    flex-direction: column;
    gap: 5px;
    overflow: hidden;
  }

  .live-dock-aurora-bar {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: linear-gradient(
      90deg,
      var(--accent),
      var(--status-purple),
      var(--status-success),
      var(--accent)
    );
    background-size: 240% 100%;
    animation: cap-aurora-flow 3.2s linear infinite;
  }

  .live-dock-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .live-dock-left {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .live-dock-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .live-aurora-dot {
    width: 9px;
    height: 9px;
    border-radius: var(--radius-full);
    background: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
    animation: cap-pulse 1.4s ease-in-out infinite;
    flex-shrink: 0;
  }

  .live-step-badge {
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-2xs);
    font-weight: 700;
    white-space: nowrap;
  }

  .live-phase-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 8px;
    border-radius: var(--radius-full);
    background: var(--status-purple-bg);
    border: 1px solid var(--status-purple-border);
    color: var(--status-purple);
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
  }

  .live-phase-pill.is-tool {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .live-elapsed-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
    white-space: nowrap;
  }

  .live-dock-sub {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    padding-left: 17px;
  }

  /* Pinned Sticky Pending Approval Dock */
  .sticky-approval-dock {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 9px 18px;
    background: color-mix(in srgb, var(--status-warning) 10%, var(--bg-header));
    border-top: 1px solid var(--status-warning-border);
  }

  .sticky-approval-info {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
    flex-wrap: wrap;
  }

  .sticky-approval-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--status-warning);
    white-space: nowrap;
  }

  .sticky-approval-args {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    max-width: 280px;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .sticky-approval-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  /* In-Progress Live Thinking Step Card */
  .step-card.step-thinking-live {
    border-color: var(--status-purple-border);
    background: color-mix(in srgb, var(--status-purple) 6%, var(--bg-surface));
  }

  .live-timer-chip {
    color: var(--status-purple);
    font-weight: 600;
  }

  .thinking-live-skeleton {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--status-purple) 5%, var(--bg-elevated));
    border: 1px solid color-mix(in srgb, var(--status-purple) 20%, var(--border-subtle));
  }

  .thinking-live-caption {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .shimmer-line {
    height: 8px;
    border-radius: var(--radius-full);
    background: linear-gradient(
      90deg,
      var(--bg-subtle) 0%,
      color-mix(in srgb, var(--status-purple) 22%, var(--bg-hover)) 50%,
      var(--bg-subtle) 100%
    );
    background-size: 220% 100%;
    animation: cap-shimmer 1.6s ease-in-out infinite;
  }

  .shimmer-line.w-92 {
    width: 92%;
  }

  .shimmer-line.w-74 {
    width: 74%;
  }

  .shimmer-line.w-56 {
    width: 56%;
  }

  @keyframes cap-aurora-flow {
    0% {
      background-position: 0% 50%;
    }
    100% {
      background-position: 240% 50%;
    }
  }

  @keyframes cap-shimmer {
    0% {
      background-position: 100% 0;
    }
    100% {
      background-position: -100% 0;
    }
  }

  /* Paused Status Banner */
  .paused-status-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 10px 14px;
    border-radius: var(--radius-lg);
    background: color-mix(in srgb, var(--status-warning) 8%, var(--bg-surface));
    border: 1px solid var(--status-warning-border);
  }

  .paused-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex: 1;
    color: var(--status-warning);
  }

  .paused-phase-tag {
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--status-warning);
  }

  .paused-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  /* Approval Card */
  .approval-card {
    padding: 13px 15px;
    border-radius: var(--radius-lg);
    background: color-mix(in srgb, var(--status-warning) 8%, var(--bg-surface));
    border: 1px solid var(--status-warning-border);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .approval-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .approval-title-row {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--status-warning);
  }

  .approval-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .approval-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  /* Timeline Section */
  .timeline-section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .timeline-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .timeline-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .empty-timeline {
    padding: 24px 18px;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 7px;
  }

  .empty-icon {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .empty-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .empty-desc {
    max-width: 420px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-relaxed);
  }

  .step-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .step-card {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    transition: border-color var(--transition-fast);
  }

  .step-card.step-active {
    border-color: var(--accent-border);
  }

  .step-card.step-awaiting {
    border-color: var(--status-warning-border);
    background: color-mix(in srgb, var(--status-warning) 5%, var(--bg-surface));
  }

  .step-card.step-error {
    border-color: var(--status-danger-border);
  }

  .step-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .step-head-left {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .step-num {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
  }

  .tool-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--status-info-bg);
    border: 1px solid var(--status-info-border);
    color: var(--status-info);
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .step-head-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .telemetry-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  /* Collapsible Thinking Panel */
  .thinking-box {
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--status-purple) 6%, var(--bg-elevated));
    border: 1px solid color-mix(in srgb, var(--status-purple) 24%, var(--border-subtle));
    overflow: hidden;
  }

  .thinking-toggle {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 7px 10px;
    background: transparent;
    border: none;
    color: var(--status-purple);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    text-align: left;
  }

  .thinking-toggle:hover {
    background: var(--bg-subtle);
  }

  .thinking-toggle-left {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .thinking-preview {
    color: var(--text-muted);
    font-weight: 400;
    font-size: var(--text-xs);
    min-width: 0;
  }

  .thinking-body {
    padding: 0 10px 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .thinking-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .plan-callout {
    display: flex;
    align-items: baseline;
    gap: 7px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
  }

  .plan-tag {
    color: var(--accent);
    font-weight: 600;
    flex-shrink: 0;
  }

  .plan-text {
    color: var(--text-primary);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  /* Sub-blocks (Args / Output / Error) */
  .sub-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .sub-block-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .output-toggle-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    background: transparent;
    border: none;
    padding: 2px 0;
    color: var(--text-muted);
    cursor: pointer;
  }

  .output-toggle-btn:hover {
    color: var(--text-primary);
  }

  .err-label {
    color: var(--status-danger);
  }

  .toggle-hint {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .code-pre {
    margin: 0;
    padding: 9px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    max-height: 240px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .code-pre.compact {
    max-height: 130px;
    color: var(--text-secondary);
  }

  .code-pre.error-pre {
    background: color-mix(in srgb, var(--status-danger) 8%, var(--bg-input));
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  /* Inline Approval Bar inside awaiting step */
  .inline-approval-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
  }

  .approval-info {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--status-warning);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  /* Session Error Card */
  .session-error-card {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    border-color: var(--status-danger-border);
    background: color-mix(in srgb, var(--status-danger) 6%, var(--bg-surface));
  }

  .session-error-head {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--status-danger);
  }

  /* Final Summary Card */
  .summary-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    border-color: var(--status-success-border);
    background: color-mix(in srgb, var(--status-success) 5%, var(--bg-surface));
  }

  .summary-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .summary-title-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--status-success);
  }

  .summary-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .summary-body {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    word-break: break-word;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  /* Sticky Footer */
  .drawer-footer {
    padding: 10px 18px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-default);
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .footer-budget-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .footer-budget-left {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .footer-mode-tag {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .footer-budget-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .followup-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .followup-input {
    flex: 1;
    height: 32px;
  }

  .steering-live-input {
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent) 4%, var(--bg-surface));
  }

  .steering-live-input:focus {
    border-color: var(--accent);
  }

  .agent-skills-bar {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .agent-skills-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .skills-count-pill {
    font-size: var(--text-2xs);
    color: var(--accent);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-full);
    padding: 1px 7px;
  }

  .agent-skills-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .agent-skill-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 220px;
    padding: 3px 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition: all 0.14s ease;
  }

  .agent-skill-chip:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .agent-skill-chip.active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .agent-skill-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  @media (max-width: 640px) {
    .preset-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
