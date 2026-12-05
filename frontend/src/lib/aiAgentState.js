import { writable, get } from 'svelte/store'
import './locales/aiAgent.js'
import { isAIConfigured, activeAIProfile } from './aiState.js'
import { activeRECase } from './notebookState.js'
import { locale, translate } from './i18n.js'
import {
  setCopilotContextModule,
  setCopilotSelectedFlowId,
  loadAICopilotSession,
} from './copilotState.js'
import { aiSwarmPrefillGoal } from './aiSwarmState.js'

export const aiAgentDrawerOpen = writable(false)
export const aiDrawerMode = writable('single') // 'copilot' | 'single' | 'swarm'
export const aiAgentSession = writable(null)
export const aiAgentRunning = writable(false)
export const aiAgentPhase = writable('')
export const aiAgentStepIndex = writable(0)
export const aiAgentLiveMessage = writable('')
export const aiAgentPrefillGoal = writable('')
export const aiAgentFocusRequest = writable(0)
export const aiAgentImportedCaseHint = writable(null)
export const aiAgentActiveCaseId = writable('')

// In-memory Set of case IDs already auto-prompted in this launch so we don't nag repeatedly.
export const aiAgentAutoPromptedCases = new Set()

export const AGENT_MIN_STEPS = 1
export const AGENT_DEFAULT_MAX_STEPS = 8
export const AGENT_MAX_STEPS_LIMIT = 200
export const AGENT_MAX_STEPS_UNLIMITED = -1
export const AGENT_MAX_STEPS_OPTIONS = [12, 30, 60, 100, 200]

export function clampAgentMaxSteps(value, fallback = AGENT_DEFAULT_MAX_STEPS) {
  if (value === null || value === undefined || value === '') return fallback
  const num = Number(value)
  if (!Number.isFinite(num)) return fallback
  if (num < 0) return AGENT_MAX_STEPS_UNLIMITED
  if (num < AGENT_MIN_STEPS) return fallback
  return Math.min(AGENT_MAX_STEPS_LIMIT, Math.max(AGENT_MIN_STEPS, Math.round(num)))
}

export const AGENT_GOAL_PRESETS = [
  {
    id: 'apk_full_triage',
    icon: 'shield-check',
    labelKey: 'aiAgent.presets.apk_full_triage.label',
    descKey: 'aiAgent.presets.apk_full_triage.desc',
    goalKey: 'aiAgent.presets.apk_full_triage.goal',
    defaultMode: 'auto',
    maxSteps: 8,
  },
  {
    id: 'device_connect_capture',
    icon: 'smartphone',
    labelKey: 'aiAgent.presets.device_connect_capture.label',
    descKey: 'aiAgent.presets.device_connect_capture.desc',
    goalKey: 'aiAgent.presets.device_connect_capture.goal',
    defaultMode: 'step',
    maxSteps: 8,
  },
  {
    id: 'reverse_sign_pipeline',
    icon: 'cpu',
    labelKey: 'aiAgent.presets.reverse_sign_pipeline.label',
    descKey: 'aiAgent.presets.reverse_sign_pipeline.desc',
    goalKey: 'aiAgent.presets.reverse_sign_pipeline.goal',
    defaultMode: 'auto',
    maxSteps: 12,
  },
]

let loadSessionGen = 0

function appApi() {
  return window?.go?.wailsgui?.App
}

function resolveCaseId(explicitCaseId = '') {
  const clean = String(explicitCaseId || '').trim()
  if (clean) return clean
  return String(get(activeRECase)?.id || '').trim()
}

export function normalizeAgentStep(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  return {
    index: Number.isFinite(Number(raw.index)) ? Number(raw.index) : fallbackIndex,
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    status: typeof raw.status === 'string' ? raw.status : 'completed',
    thinking: typeof raw.thinking === 'string' ? raw.thinking : '',
    plan: typeof raw.plan === 'string' ? raw.plan : '',
    tool: typeof raw.tool === 'string' ? raw.tool : '',
    tool_args: raw.tool_args && typeof raw.tool_args === 'object' ? raw.tool_args : null,
    output: typeof raw.output === 'string' ? raw.output : '',
    error: typeof raw.error === 'string' ? raw.error : '',
    duration_ms: Number.isFinite(Number(raw.duration_ms)) ? Number(raw.duration_ms) : 0,
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens)) ? Number(raw.completion_tokens) : 0,
    cached: Boolean(raw.cached),
  }
}

export function normalizeAgentSession(raw) {
  if (!raw || typeof raw !== 'object') return null
  const steps = Array.isArray(raw.steps)
    ? raw.steps.map((s, i) => normalizeAgentStep(s, i + 1)).filter(Boolean)
    : []
  const hasMeaningfulData = Boolean(
    raw.goal ||
    steps.length > 0 ||
    raw.final_summary ||
    raw.pending_approval ||
    raw.last_error ||
    (raw.status && raw.status !== 'idle')
  )
  if (!hasMeaningfulData) return null

  return {
    case_id: typeof raw.case_id === 'string' ? raw.case_id : '',
    case_name: typeof raw.case_name === 'string' ? raw.case_name : '',
    goal: typeof raw.goal === 'string' ? raw.goal : '',
    mode: raw.mode === 'step' ? 'step' : 'auto',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'idle',
    profile_id: typeof raw.profile_id === 'string' ? raw.profile_id : '',
    model: typeof raw.model === 'string' ? raw.model : '',
    target_apk: typeof raw.target_apk === 'string' ? raw.target_apk : '',
    package_name: typeof raw.package_name === 'string' ? raw.package_name : '',
    target_so: typeof raw.target_so === 'string' ? raw.target_so : '',
    device_serial: typeof raw.device_serial === 'string' ? raw.device_serial : '',
    skill_ids: Array.isArray(raw.skill_ids)
      ? raw.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    max_steps: clampAgentMaxSteps(raw.max_steps),
    compaction_count: Number.isFinite(Number(raw.compaction_count)) ? Math.max(0, Math.round(Number(raw.compaction_count))) : 0,
    retry_count: Number.isFinite(Number(raw.retry_count)) ? Math.max(0, Math.round(Number(raw.retry_count))) : 0,
    working_memory: raw.working_memory && typeof raw.working_memory === 'object' ? raw.working_memory : null,
    steering_history: Array.isArray(raw.steering_history) ? raw.steering_history : [],
    steps,
    final_summary: typeof raw.final_summary === 'string' ? raw.final_summary : '',
    pending_approval: raw.pending_approval && typeof raw.pending_approval === 'object' ? raw.pending_approval : null,
    total_prompt_tokens: Number.isFinite(Number(raw.total_prompt_tokens)) ? Number(raw.total_prompt_tokens) : 0,
    total_completion_tokens: Number.isFinite(Number(raw.total_completion_tokens)) ? Number(raw.total_completion_tokens) : 0,
    last_error: typeof raw.last_error === 'string' ? raw.last_error : '',
    created_at: typeof raw.created_at === 'string' ? raw.created_at : '',
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
  }
}

function syncStatusFromSession(sess) {
  if (!sess) {
    aiAgentRunning.set(false)
    aiAgentPhase.set('')
    aiAgentStepIndex.set(0)
    aiAgentLiveMessage.set('')
    return
  }
  const st = sess.status || 'idle'
  const running = st === 'running'
  aiAgentRunning.set(running)
  aiAgentPhase.set(st === 'idle' ? '' : st)
  aiAgentStepIndex.set(Array.isArray(sess.steps) ? sess.steps.length : 0)
  if (!running && st !== 'paused') {
    aiAgentLiveMessage.set('')
  }
}

/**
 * Load the cached AI Agent session for a case.
 * Uses a generation counter so out-of-order async responses never overwrite newer case selections.
 */
export async function loadAIAgentSession(caseId = '') {
  const gen = ++loadSessionGen
  const targetId = resolveCaseId(caseId)
  const prevId = get(aiAgentActiveCaseId)
  aiAgentActiveCaseId.set(targetId)

  if (prevId !== targetId) {
    aiAgentSession.set(null)
    syncStatusFromSession(null)
  }

  const api = appApi()
  if (!api?.GetAIAgentSession) {
    return get(aiAgentSession)
  }

  try {
    const raw = await api.GetAIAgentSession(targetId)
    if (gen !== loadSessionGen) {
      return get(aiAgentSession)
    }
    const normalized = normalizeAgentSession(raw)
    aiAgentSession.set(normalized)
    aiAgentLiveMessage.set('')
    syncStatusFromSession(normalized)
    return normalized
  } catch (err) {
    if (gen === loadSessionGen) {
      console.error('[aiAgentState] loadAIAgentSession failed:', err)
    }
    return get(aiAgentSession)
  }
}

/**
 * List all cached AI Agent sessions across cases.
 */
export async function listAIAgentSessions() {
  const api = appApi()
  if (!api?.ListAIAgentSessions) return []
  try {
    const list = await api.ListAIAgentSessions()
    if (!Array.isArray(list)) return []
    return list.map(normalizeAgentSession).filter(Boolean)
  } catch (err) {
    console.error('[aiAgentState] listAIAgentSessions failed:', err)
    return []
  }
}

/**
 * Open the Autonomous AI Agent slide-over drawer.
 *
 * @param {object} [opts]
 * @param {string} [opts.caseId]
 * @param {string} [opts.goal]
 * @param {boolean} [opts.focusGoalInput]
 * @param {'copilot'|'single'|'swarm'} [opts.mode]
 */
export function openAIAgentDrawer({ caseId = '', goal = '', focusGoalInput = false, mode = '' } = {}) {
  if (mode === 'copilot' || mode === 'swarm' || mode === 'single') {
    aiDrawerMode.set(mode)
  }
  const cleanGoal = typeof goal === 'string' ? goal.trim() : ''
  if (cleanGoal) {
    aiAgentPrefillGoal.set(cleanGoal)
  }
  if (focusGoalInput) {
    aiAgentFocusRequest.set(Date.now())
  }
  aiAgentDrawerOpen.set(true)
  loadAIAgentSession(caseId)
}

/**
 * Open the AI Agent drawer directly in Concurrent Multi-Agent RE Swarm mode.
 *
 * @param {object} [opts]
 * @param {string} [opts.caseId]
 * @param {string} [opts.goal]
 * @param {boolean} [opts.focusGoalInput]
 */
export function openAISwarmDrawer({ caseId = '', goal = '', focusGoalInput = false } = {}) {
  const cleanGoal = typeof goal === 'string' ? goal.trim() : ''
  if (cleanGoal) {
    aiSwarmPrefillGoal.set(cleanGoal)
  }
  openAIAgentDrawer({ caseId, goal: cleanGoal, focusGoalInput, mode: 'swarm' })
}

/**
 * Open the AI Agent drawer directly in Context-Aware Module Copilot mode.
 *
 * @param {object} [opts]
 * @param {string} [opts.caseId]
 * @param {string} [opts.module]
 * @param {string} [opts.selectedFlowId]
 */
export function openAICopilot({ caseId = undefined, module = '', selectedFlowId = undefined } = {}) {
  if (module) {
    setCopilotContextModule(module)
  }
  if (selectedFlowId !== undefined) {
    setCopilotSelectedFlowId(selectedFlowId)
  }
  aiDrawerMode.set('copilot')
  aiAgentDrawerOpen.set(true)
  void loadAICopilotSession(caseId)
}

/**
 * Prompt the user for their goal right after importing an APK into a case,
 * at most once per case ID during this application launch and only when AI is configured.
 */
export function promptGoalAfterAPKImport(caseObj) {
  if (!get(isAIConfigured)) return false
  const id = String(caseObj?.id || '').trim()
  if (!id || aiAgentAutoPromptedCases.has(id)) return false

  aiAgentAutoPromptedCases.add(id)
  aiAgentImportedCaseHint.set({
    id,
    name: String(caseObj?.name || caseObj?.package_name || id).trim(),
    ts: Date.now(),
  })
  openAIAgentDrawer({ caseId: id, focusGoalInput: true })
  return true
}

export function closeAIAgentDrawer() {
  aiAgentDrawerOpen.set(false)
}

/**
 * Apply a live `ai:agent` Wails event into reactive stores.
 */
export function applyAgentEvent(ev) {
  if (!ev || typeof ev !== 'object') return

  const evCaseId = String(ev.case_id || '').trim()
  const activeId = String(get(aiAgentActiveCaseId) || get(activeRECase)?.id || '').trim()
  const currentSess = get(aiAgentSession)
  const sessCaseId = String(currentSess?.case_id || '').trim()

  // Ignore events belonging to another case when we are viewing a specific case.
  if (evCaseId && activeId && evCaseId !== activeId && sessCaseId && sessCaseId !== evCaseId) {
    return
  }

  const phase = typeof ev.phase === 'string' ? ev.phase : ''
  if (phase) {
    aiAgentPhase.set(phase)
  }
  const evStepIdx = Number(ev.step_index)
  if (Number.isFinite(evStepIdx) && evStepIdx > 0) {
    aiAgentStepIndex.set(evStepIdx)
  }
  if (typeof ev.message === 'string') {
    aiAgentLiveMessage.set(ev.message)
  }

  if (ev.session && typeof ev.session === 'object') {
    const normalized = normalizeAgentSession(ev.session)
    if (normalized) {
      aiAgentSession.set(normalized)
    }
  } else if (ev.step && typeof ev.step === 'object') {
    const normStep = normalizeAgentStep(ev.step, Number(ev.step_index) || 1)
    if (normStep) {
      aiAgentSession.update((prev) => {
        const base = prev || {
          case_id: evCaseId || activeId,
          case_name: get(activeRECase)?.name || '',
          goal: '',
          mode: 'auto',
          status: 'running',
          profile_id: get(activeAIProfile)?.id || '',
          model: get(activeAIProfile)?.model || '',
          target_apk: get(activeRECase)?.target_apk || '',
          package_name: get(activeRECase)?.package_name || '',
          target_so: get(activeRECase)?.target_so || '',
          device_serial: '',
          max_steps: 8,
          steps: [],
          final_summary: '',
          pending_approval: null,
          total_prompt_tokens: 0,
          total_completion_tokens: 0,
          last_error: '',
          created_at: ev.timestamp || '',
          updated_at: ev.timestamp || '',
        }
        const nextSteps = Array.isArray(base.steps) ? [...base.steps] : []
        const existingIdx = nextSteps.findIndex((s) => s.index === normStep.index)
        if (existingIdx >= 0) {
          nextSteps[existingIdx] = normStep
        } else {
          nextSteps.push(normStep)
        }
        const sumPrompt = nextSteps.reduce((acc, s) => acc + (Number(s?.prompt_tokens) || 0), 0)
        const sumCompletion = nextSteps.reduce((acc, s) => acc + (Number(s?.completion_tokens) || 0), 0)
        return {
          ...base,
          steps: nextSteps,
          total_prompt_tokens: Math.max(Number(base.total_prompt_tokens) || 0, sumPrompt),
          total_completion_tokens: Math.max(Number(base.total_completion_tokens) || 0, sumCompletion),
          updated_at: ev.timestamp || base.updated_at,
        }
      })
    }
  }

  const terminalPhases = new Set(['awaiting_approval', 'completed', 'paused', 'error'])
  const activePhases = new Set([
    'started',
    'thinking',
    'tool_start',
    'tool_done',
    'step_saved',
    'compacted',
    'retrying',
    'steering_injected',
  ])
  const sessStatus = ev.session?.status

  if (terminalPhases.has(phase) || (sessStatus && sessStatus !== 'running')) {
    aiAgentRunning.set(false)
    if (phase === 'completed' || phase === 'awaiting_approval') {
      aiAgentLiveMessage.set('')
    } else if (phase === 'paused' && !ev.message) {
      aiAgentLiveMessage.set('')
    }
  } else if (activePhases.has(phase) || sessStatus === 'running') {
    aiAgentRunning.set(true)
  }
}

/**
 * Start or resume an autonomous AI Agent run for a case.
 */
export async function runAIAgent(req = {}) {
  const api = appApi()
  if (!api?.StartAIAgent) {
    throw new Error(translate('aiAgent.toast.backendUnavailable'))
  }

  const activeCase = get(activeRECase) || {}
  const activeProf = get(activeAIProfile) || {}
  const targetCaseId = resolveCaseId(req.case_id || req.caseId)
  aiAgentActiveCaseId.set(targetCaseId)

  const payload = {
    case_id: targetCaseId,
    case_name: String(req.case_name ?? activeCase.name ?? '').trim(),
    goal: String(req.goal ?? '').trim(),
    follow_up: String(req.follow_up ?? '').trim(),
    mode: req.mode === 'step' ? 'step' : 'auto',
    profile_id: String(req.profile_id ?? activeProf.id ?? '').trim(),
    locale: String(req.locale ?? get(locale) ?? 'en').trim(),
    max_steps: clampAgentMaxSteps(req.max_steps),
    target_apk: String(req.target_apk ?? activeCase.target_apk ?? '').trim(),
    package_name: String(req.package_name ?? activeCase.package_name ?? '').trim(),
    target_so: String(req.target_so ?? activeCase.target_so ?? '').trim(),
    device_serial: String(req.device_serial ?? '').trim(),
    skill_ids: Array.isArray(req.skill_ids)
      ? [...new Set(req.skill_ids.map((id) => String(id || '').trim()).filter(Boolean))]
      : [],
    resume: Boolean(req.resume),
  }

  const existingSteps = req.resume ? (get(aiAgentSession)?.steps?.length || 0) : 0
  aiAgentRunning.set(true)
  aiAgentPhase.set('thinking')
  aiAgentStepIndex.set(existingSteps + 1)
  aiAgentLiveMessage.set('')

  try {
    const raw = await api.StartAIAgent(payload)
    const normalized = normalizeAgentSession(raw)
    if (normalized) {
      aiAgentSession.set(normalized)
      syncStatusFromSession(normalized)
    } else {
      aiAgentRunning.set(false)
      aiAgentPhase.set('')
    }
    return normalized
  } catch (err) {
    aiAgentRunning.set(false)
    aiAgentPhase.set('error')
    aiAgentLiveMessage.set(err?.message || String(err))
    throw err
  }
}

/**
 * Switch the execution mode ("auto" | "step") for a case's AI Agent session.
 */
export async function setAIAgentMode(caseId = '', mode = 'auto') {
  const api = appApi()
  if (!api?.SetAIAgentMode) {
    throw new Error(translate('aiAgent.toast.backendUnavailable'))
  }
  const targetCaseId = resolveCaseId(caseId || get(aiAgentSession)?.case_id)
  const normalizedMode = mode === 'step' ? 'step' : 'auto'
  const raw = await api.SetAIAgentMode(targetCaseId, normalizedMode)
  const normalized = normalizeAgentSession(raw)
  if (normalized) {
    aiAgentSession.set(normalized)
  }
  return normalized
}

/**
 * Approve or skip the pending tool step in Step-by-Step mode.
 * When `opts.switchToAuto` is true (with `approve === true`), switches the session
 * to Auto-Run before approving so remaining steps execute hands-free.
 */
export async function approveAgentStep(caseId = '', approve = true, opts = {}) {
  const api = appApi()
  if (!api?.ApproveAIAgentStep) {
    throw new Error(translate('aiAgent.toast.backendUnavailable'))
  }

  const targetCaseId = resolveCaseId(caseId || get(aiAgentSession)?.case_id)
  const currentSteps = get(aiAgentSession)?.steps?.length || 0
  aiAgentRunning.set(true)
  aiAgentPhase.set(approve ? 'tool_start' : 'thinking')
  aiAgentStepIndex.set(currentSteps + 1)
  aiAgentLiveMessage.set('')

  try {
    if (approve && opts?.switchToAuto && api?.SetAIAgentMode) {
      await api.SetAIAgentMode(targetCaseId, 'auto')
    }
    const raw = await api.ApproveAIAgentStep(targetCaseId, Boolean(approve))
    const normalized = normalizeAgentSession(raw)
    if (normalized) {
      aiAgentSession.set(normalized)
      syncStatusFromSession(normalized)
    } else {
      aiAgentRunning.set(false)
      aiAgentPhase.set('')
    }
    return normalized
  } catch (err) {
    aiAgentRunning.set(false)
    aiAgentPhase.set('error')
    aiAgentLiveMessage.set(err?.message || String(err))
    throw err
  }
}

/**
 * Inject a live mid-flight steering guidance message into the active (or paused) AI Agent run.
 */
export async function steerAIAgent(caseId = '', message = '') {
  const cleanMsg = String(message || '').trim()
  if (!cleanMsg) {
    throw new Error(translate('aiAgent.steering.emptyHint'))
  }
  const api = appApi()
  if (!api?.SteerAIAgent) {
    throw new Error(translate('aiAgent.toast.backendUnavailable'))
  }
  const targetCaseId = resolveCaseId(caseId || get(aiAgentSession)?.case_id)
  return Boolean(await api.SteerAIAgent(targetCaseId, cleanMsg))
}

/**
 * Cancel an actively running AI Agent session for a case.
 */
export async function cancelAIAgent(caseId = '') {
  const api = appApi()
  if (!api?.CancelAIAgent) {
    return false
  }
  const targetCaseId = resolveCaseId(caseId || get(aiAgentSession)?.case_id)
  try {
    const cancelled = Boolean(await api.CancelAIAgent(targetCaseId))
    if (cancelled) {
      aiAgentRunning.set(false)
      aiAgentPhase.set('paused')
      aiAgentLiveMessage.set('')
    }
    return cancelled
  } catch (err) {
    console.error('[aiAgentState] cancelAIAgent failed:', err)
    return false
  }
}

/**
 * Clear the persisted AI Agent session cache for a case.
 */
export async function clearAIAgentCache(caseId = '') {
  const api = appApi()
  if (!api?.ClearAIAgentSession) {
    throw new Error(translate('aiAgent.toast.backendUnavailable'))
  }
  const targetCaseId = resolveCaseId(caseId || get(aiAgentSession)?.case_id)
  await api.ClearAIAgentSession(targetCaseId)
  aiAgentSession.set(null)
  aiAgentRunning.set(false)
  aiAgentPhase.set('')
  aiAgentStepIndex.set(0)
  aiAgentLiveMessage.set('')
}
