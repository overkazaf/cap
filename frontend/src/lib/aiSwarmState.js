import { writable, get } from 'svelte/store'
import './locales/aiSwarm.js'
import { activeRECase } from './notebookState.js'
import { locale, translate } from './i18n.js'

export const SWARM_ROLES = [
  {
    id: 'static-analyst',
    phase: 1,
    phaseLabel: '01',
    phaseKey: 'static',
    icon: 'file-code',
    tone: 'info',
    accentVar: '--status-info',
    titleKey: 'aiSwarm.roles.staticAnalyst.title',
    shortKey: 'aiSwarm.roles.staticAnalyst.short',
    descKey: 'aiSwarm.roles.staticAnalyst.desc',
  },
  {
    id: 'dynamic-debugger',
    phase: 2,
    phaseLabel: '02',
    phaseKey: 'dynamic',
    icon: 'smartphone',
    tone: 'warning',
    accentVar: '--status-warning',
    titleKey: 'aiSwarm.roles.dynamicDebugger.title',
    shortKey: 'aiSwarm.roles.dynamicDebugger.short',
    descKey: 'aiSwarm.roles.dynamicDebugger.desc',
  },
  {
    id: 'algo-restorer',
    phase: 3,
    phaseLabel: '03',
    phaseKey: 'algo',
    icon: 'cpu',
    tone: 'purple',
    accentVar: '--status-purple',
    titleKey: 'aiSwarm.roles.algoRestorer.title',
    shortKey: 'aiSwarm.roles.algoRestorer.short',
    descKey: 'aiSwarm.roles.algoRestorer.desc',
  },
  {
    id: 'service-deployer',
    phase: 4,
    phaseLabel: '04',
    phaseKey: 'deploy',
    icon: 'globe',
    tone: 'success',
    accentVar: '--status-success',
    titleKey: 'aiSwarm.roles.serviceDeployer.title',
    shortKey: 'aiSwarm.roles.serviceDeployer.short',
    descKey: 'aiSwarm.roles.serviceDeployer.desc',
  },
]

export const SWARM_ROLE_IDS = SWARM_ROLES.map((r) => r.id)
export const SWARM_STEP_OPTIONS = [12, 30, 60, 100, 200]
export const SWARM_STEPS_UNLIMITED = -1
export const SWARM_CONCURRENCY_OPTIONS = [2, 3, 4]
export const SWARM_EXEC_MODES = ['staged', 'concurrent']

const ROLE_META_MAP = new Map(SWARM_ROLES.map((r) => [r.id, r]))
const ACTIVE_SESSION_STATUSES = new Set(['running', 'synthesizing'])
const ACTIVE_EVENT_PHASES = new Set([
  'started',
  'agent_started',
  'agent_thinking',
  'agent_tool_start',
  'agent_tool_done',
  'blackboard_added',
  'agent_done',
  'synthesizing',
])
const TERMINAL_EVENT_PHASES = new Set(['completed', 'paused', 'cancelled', 'error'])

export function getSwarmRoleMeta(roleId) {
  const clean = String(roleId || '').trim()
  return (
    ROLE_META_MAP.get(clean) || {
      id: clean || 'static-analyst',
      phase: 1,
      phaseLabel: '01',
      phaseKey: 'static',
      icon: 'sparkles',
      tone: 'accent',
      accentVar: '--accent',
      titleKey: 'aiSwarm.roles.staticAnalyst.title',
      shortKey: 'aiSwarm.roles.staticAnalyst.short',
      descKey: 'aiSwarm.roles.staticAnalyst.desc',
    }
  )
}

export function clampSwarmSteps(value, fallback = 30) {
  if (value === null || value === undefined || value === '') return fallback
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  if (n < 0) return SWARM_STEPS_UNLIMITED
  if (n < 1) return fallback
  return Math.min(200, Math.max(1, Math.round(n)))
}

export function clampSwarmConcurrency(value, fallback = 4) {
  const n = Number(value)
  if (!Number.isFinite(n) || n < 1) return fallback
  return Math.min(6, Math.max(1, Math.round(n)))
}

// ==================== Reactive Stores ====================

export const aiSwarmSession = writable(null)
export const aiSwarmRunning = writable(false)
export const aiSwarmLiveMessage = writable('')
export const aiSwarmLiveEvent = writable(null)
export const aiSwarmActiveRoleFilter = writable('all')
export const aiSwarmPhase = writable('')
export const aiSwarmActiveCaseId = writable('')
export const aiSwarmSessionsList = writable([])
export const aiSwarmLaneActivity = writable({})

/**
 * Format a swarm live event (or raw backend status string) into a localized human-readable message.
 * Prevents hardcoded English strings like "Running tool jadx_search_source" from leaking into zh-CN UI.
 */
export function formatSwarmLiveMessage(ev, tr = translate) {
  if (!ev) return ''
  const phase = typeof ev === 'string' ? '' : String(ev.phase || '').trim().toLowerCase()
  const rawMsg = typeof ev === 'string' ? ev.trim() : String(ev.message || '').trim()
  const toolFromEvent = typeof ev === 'object' ? String(ev.tool || ev.step?.tool || '').trim() : ''
  const stepIdx = typeof ev === 'object' && Number.isFinite(Number(ev.step_index ?? ev.stepIndex))
    ? Number(ev.step_index ?? ev.stepIndex)
    : 0
  const role = typeof ev === 'object' ? String(ev.role || '').trim() : ''
  const entryTitle = typeof ev === 'object' ? String(ev.entryTitle || ev.entry?.title || '').trim() : ''
  const laneCount = typeof ev === 'object' && Number.isFinite(Number(ev.laneCount))
    ? Number(ev.laneCount)
    : Array.isArray(ev?.session?.lanes)
      ? ev.session.lanes.length
      : 0

  if (phase === 'agent_tool_start') {
    const toolMatch = rawMsg.match(/^Running tool\s+(.+)$/i)
    const toolName = toolFromEvent || (toolMatch ? toolMatch[1].trim() : '')
    if (toolName) return tr('aiSwarm.live.callingTool', { tool: toolName })
  }

  if (phase === 'agent_tool_done') {
    const toolMatch = rawMsg.match(/^Tool\s+(\S+)\s+finished/i)
    const toolName = toolFromEvent || (toolMatch ? toolMatch[1].trim() : '')
    if (toolName) return tr('aiSwarm.live.toolFinished', { tool: toolName })
  }

  if (phase === 'agent_thinking') {
    if (stepIdx > 0) return tr('aiSwarm.live.stepThinking', { step: stepIdx })
    return tr('aiSwarm.live.thinking')
  }

  if (phase === 'agent_started' && role) {
    const meta = getSwarmRoleMeta(role)
    return tr('aiSwarm.live.laneStarted', { role: tr(meta.titleKey) })
  }

  if (phase === 'blackboard_added' && entryTitle) {
    return tr('aiSwarm.live.blackboardAdded', { title: entryTitle })
  }

  if (phase === 'synthesizing') {
    return tr('aiSwarm.live.synthesizing')
  }

  if (phase === 'started') {
    if (laneCount > 0) return tr('aiSwarm.live.started', { count: laneCount })
    return tr('aiSwarm.dock.liveFallback')
  }

  if (phase === 'cancelled') {
    return tr('aiSwarm.live.cancelled')
  }

  // Pattern fallback for raw English messages from backend regardless of phase
  if (rawMsg) {
    const runMatch = rawMsg.match(/^Running tool\s+(.+)$/i)
    if (runMatch) return tr('aiSwarm.live.callingTool', { tool: runMatch[1].trim() })

    const doneMatch = rawMsg.match(/^Tool\s+(\S+)\s+finished/i)
    if (doneMatch) return tr('aiSwarm.live.toolFinished', { tool: doneMatch[1].trim() })

    const thinkMatch = rawMsg.match(/^Step\s+(\d+):\s*thinking/i)
    if (thinkMatch) return tr('aiSwarm.live.stepThinking', { step: thinkMatch[1] })

    if (/^Synthesizing\b/i.test(rawMsg)) return tr('aiSwarm.live.synthesizing')
    if (/^Swarm started\b/i.test(rawMsg)) return tr('aiSwarm.dock.liveFallback')
    if (/^Swarm cancelled/i.test(rawMsg)) return tr('aiSwarm.live.cancelled')
    return rawMsg
  }

  return ''
}

function appApi() {
  return window?.go?.wailsgui?.App
}

function resolveCaseId(explicitCaseId = '') {
  const clean = String(explicitCaseId || '').trim()
  if (clean) return clean
  return String(get(activeRECase)?.id || '').trim()
}

// ==================== Normalizers ====================

export function normalizeSwarmStep(raw, fallbackIndex = 1) {
  if (!raw || typeof raw !== 'object') return null
  return {
    index: Number.isFinite(Number(raw.index)) ? Number(raw.index) : fallbackIndex,
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'completed',
    thinking: typeof raw.thinking === 'string' ? raw.thinking : '',
    plan: typeof raw.plan === 'string' ? raw.plan : '',
    tool: typeof raw.tool === 'string' ? raw.tool : '',
    tool_args:
      raw.tool_args && typeof raw.tool_args === 'object'
        ? raw.tool_args
        : raw.args && typeof raw.args === 'object'
          ? raw.args
          : null,
    output: typeof raw.output === 'string' ? raw.output : '',
    error: typeof raw.error === 'string' ? raw.error : '',
    duration_ms: Number.isFinite(Number(raw.duration_ms)) ? Number(raw.duration_ms) : 0,
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens))
      ? Number(raw.completion_tokens)
      : 0,
    cached: Boolean(raw.cached),
  }
}

export function normalizeBlackboardEntry(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const role = String(raw.role || '').trim()
  const title = String(raw.title || '').trim()
  const value = String(raw.value || '').trim()
  if (!title && !value) return null
  const meta = getSwarmRoleMeta(role)
  return {
    id: String(raw.id || '').trim() || `bb-${role || 'agent'}-${fallbackIndex}-${title.slice(0, 20)}`,
    role: role || meta.id,
    model: typeof raw.model === 'string' ? raw.model : '',
    phase: Number.isFinite(Number(raw.phase)) && Number(raw.phase) > 0 ? Number(raw.phase) : meta.phase,
    kind: String(raw.kind || 'finding').trim().toLowerCase() || 'finding',
    title: title || value.slice(0, 48),
    value: value || title,
    evidence: typeof raw.evidence === 'string' ? raw.evidence : '',
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

export function normalizeSwarmLane(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const role = String(raw.role || '').trim()
  if (!role) return null
  const meta = getSwarmRoleMeta(role)
  const steps = Array.isArray(raw.steps)
    ? raw.steps.map((s, idx) => normalizeSwarmStep(s, idx + 1)).filter(Boolean)
    : []
  const promptTokens = Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0
  const completionTokens = Number.isFinite(Number(raw.completion_tokens))
    ? Number(raw.completion_tokens)
    : 0
  const totalTokens = Number.isFinite(Number(raw.total_tokens))
    ? Number(raw.total_tokens)
    : promptTokens + completionTokens

  return {
    role,
    phase:
      Number.isFinite(Number(raw.phase)) && Number(raw.phase) > 0
        ? Number(raw.phase)
        : meta.phase || fallbackIndex + 1,
    title_en: typeof raw.title_en === 'string' ? raw.title_en : '',
    title_zh: typeof raw.title_zh === 'string' ? raw.title_zh : '',
    profile_id: typeof raw.profile_id === 'string' ? raw.profile_id : '',
    profile_name: typeof raw.profile_name === 'string' ? raw.profile_name : '',
    provider: typeof raw.provider === 'string' ? raw.provider : '',
    model: typeof raw.model === 'string' ? raw.model : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'pending',
    steps,
    conclusion: typeof raw.conclusion === 'string' ? raw.conclusion : '',
    key_findings: Array.isArray(raw.key_findings)
      ? raw.key_findings.map((f) => String(f || '').trim()).filter(Boolean)
      : [],
    verdict: typeof raw.verdict === 'string' ? raw.verdict : '',
    confidence: Number.isFinite(Number(raw.confidence)) ? Number(raw.confidence) : 0,
    prompt_tokens: promptTokens,
    completion_tokens: completionTokens,
    total_tokens: totalTokens,
    elapsed_ms: Number.isFinite(Number(raw.elapsed_ms)) ? Number(raw.elapsed_ms) : 0,
    error: typeof raw.error === 'string' ? raw.error : '',
    started_at: typeof raw.started_at === 'string' ? raw.started_at : '',
    completed_at: typeof raw.completed_at === 'string' ? raw.completed_at : '',
  }
}

export function normalizeSwarmSynthesis(raw) {
  if (!raw || typeof raw !== 'object') return null
  const phaseProgress = {}
  if (raw.phase_progress && typeof raw.phase_progress === 'object') {
    for (const [k, v] of Object.entries(raw.phase_progress)) {
      const cleanKey = String(k || '').trim().toLowerCase()
      if (cleanKey && v !== undefined && v !== null) {
        phaseProgress[cleanKey] = String(v).trim()
      }
    }
  }
  const toStrList = (arr) =>
    Array.isArray(arr) ? arr.map((s) => String(s || '').trim()).filter(Boolean) : []

  const executiveSummary = typeof raw.executive_summary === 'string' ? raw.executive_summary : ''
  const verifiedEndpoints = toStrList(raw.verified_endpoints)
  const recoveredAlgo = typeof raw.recovered_algo === 'string' ? raw.recovered_algo : ''
  const deploymentPaths = toStrList(raw.deployment_paths)
  const remainingGaps = toStrList(raw.remaining_gaps)
  const recommendedNext = toStrList(raw.recommended_next)

  const hasContent = Boolean(
    executiveSummary ||
      verifiedEndpoints.length > 0 ||
      recoveredAlgo ||
      deploymentPaths.length > 0 ||
      remainingGaps.length > 0 ||
      recommendedNext.length > 0 ||
      Object.keys(phaseProgress).length > 0 ||
      raw.overall_verdict,
  )
  if (!hasContent) return null

  return {
    executive_summary: executiveSummary,
    phase_progress: phaseProgress,
    verified_endpoints: verifiedEndpoints,
    recovered_algo: recoveredAlgo,
    deployment_ready: Boolean(raw.deployment_ready),
    deployment_paths: deploymentPaths,
    remaining_gaps: remainingGaps,
    recommended_next: recommendedNext,
    overall_verdict: typeof raw.overall_verdict === 'string' ? raw.overall_verdict : '',
    synthesis_model: typeof raw.synthesis_model === 'string' ? raw.synthesis_model : '',
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens))
      ? Number(raw.completion_tokens)
      : 0,
    generated_at: typeof raw.generated_at === 'string' ? raw.generated_at : '',
  }
}

export function normalizeSwarmSession(raw) {
  if (!raw || typeof raw !== 'object') return null
  const lanes = Array.isArray(raw.lanes)
    ? raw.lanes.map((lane, idx) => normalizeSwarmLane(lane, idx)).filter(Boolean)
    : []
  const blackboard = Array.isArray(raw.blackboard)
    ? raw.blackboard.map((entry, idx) => normalizeBlackboardEntry(entry, idx)).filter(Boolean)
    : []
  const synthesis = raw.synthesis ? normalizeSwarmSynthesis(raw.synthesis) : null

  const hasData = Boolean(
    raw.id ||
      raw.goal ||
      lanes.length > 0 ||
      blackboard.length > 0 ||
      synthesis ||
      raw.last_error ||
      (raw.status && raw.status !== 'idle'),
  )
  if (!hasData) return null

  const lanePromptSum = lanes.reduce((acc, l) => acc + (Number(l.prompt_tokens) || 0), 0)
  const laneCompletionSum = lanes.reduce((acc, l) => acc + (Number(l.completion_tokens) || 0), 0)
  const synthIn = Number(synthesis?.prompt_tokens) || 0
  const synthOut = Number(synthesis?.completion_tokens) || 0
  const promptTokens = Math.max(
    Number.isFinite(Number(raw.total_prompt_tokens)) ? Number(raw.total_prompt_tokens) : 0,
    lanePromptSum + synthIn,
  )
  const completionTokens = Math.max(
    Number.isFinite(Number(raw.total_completion_tokens)) ? Number(raw.total_completion_tokens) : 0,
    laneCompletionSum + synthOut,
  )
  const totalTokens = Math.max(
    Number.isFinite(Number(raw.total_tokens)) ? Number(raw.total_tokens) : 0,
    promptTokens + completionTokens,
  )

  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    case_id: typeof raw.case_id === 'string' ? raw.case_id : '',
    case_name: typeof raw.case_name === 'string' ? raw.case_name : '',
    goal: typeof raw.goal === 'string' ? raw.goal : '',
    execution_mode: raw.execution_mode === 'concurrent' ? 'concurrent' : 'staged',
    max_concurrency: clampSwarmConcurrency(raw.max_concurrency, 4),
    max_steps_per_agent: clampSwarmSteps(raw.max_steps_per_agent, 30),
    target_apk: typeof raw.target_apk === 'string' ? raw.target_apk : '',
    package_name: typeof raw.package_name === 'string' ? raw.package_name : '',
    target_so: typeof raw.target_so === 'string' ? raw.target_so : '',
    device_serial: typeof raw.device_serial === 'string' ? raw.device_serial : '',
    skill_ids: Array.isArray(raw.skill_ids)
      ? raw.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    synthesis_profile_id:
      typeof raw.synthesis_profile_id === 'string' ? raw.synthesis_profile_id : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'idle',
    lanes,
    blackboard,
    synthesis,
    total_prompt_tokens: promptTokens,
    total_completion_tokens: completionTokens,
    total_tokens: totalTokens,
    elapsed_ms: Number.isFinite(Number(raw.elapsed_ms)) ? Number(raw.elapsed_ms) : 0,
    last_error: typeof raw.last_error === 'string' ? raw.last_error : '',
    created_at: typeof raw.created_at === 'string' ? raw.created_at : '',
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
  }
}

function syncSessionState(session) {
  if (!session) {
    aiSwarmRunning.set(false)
    aiSwarmPhase.set('')
    aiSwarmLiveMessage.set('')
    aiSwarmLiveEvent.set(null)
    aiSwarmLaneActivity.set({})
    return
  }
  const active = ACTIVE_SESSION_STATUSES.has(session.status)
  aiSwarmRunning.set(active)
  aiSwarmPhase.set(session.status === 'idle' ? '' : session.status)
  if (!active) {
    aiSwarmLiveMessage.set('')
    aiSwarmLiveEvent.set(null)
    aiSwarmLaneActivity.set({})
  }
}

// ==================== Generation-Guarded Wails Helpers ====================

let loadSessionGen = 0
let listSessionsGen = 0

export async function loadAISwarmSession(caseId = '') {
  const gen = ++loadSessionGen
  const targetId = resolveCaseId(caseId)
  const prevId = get(aiSwarmActiveCaseId)
  aiSwarmActiveCaseId.set(targetId)

  if (prevId !== targetId) {
    aiSwarmSession.set(null)
    aiSwarmActiveRoleFilter.set('all')
    syncSessionState(null)
  }

  const api = appApi()
  if (!api?.GetAISwarmSession) {
    return get(aiSwarmSession)
  }

  try {
    const raw = await api.GetAISwarmSession(targetId)
    if (gen !== loadSessionGen) return get(aiSwarmSession)
    const normalized = normalizeSwarmSession(raw)
    aiSwarmSession.set(normalized)
    syncSessionState(normalized)
    return normalized
  } catch (err) {
    if (gen === loadSessionGen) {
      console.error('[aiSwarmState] loadAISwarmSession failed:', err)
    }
    return get(aiSwarmSession)
  }
}

export async function listAISwarmSessions() {
  const gen = ++listSessionsGen
  const api = appApi()
  if (!api?.ListAISwarmSessions) return get(aiSwarmSessionsList)
  try {
    const raw = await api.ListAISwarmSessions()
    if (gen !== listSessionsGen) return get(aiSwarmSessionsList)
    const list = Array.isArray(raw) ? raw.map(normalizeSwarmSession).filter(Boolean) : []
    aiSwarmSessionsList.set(list)
    return list
  } catch (err) {
    if (gen === listSessionsGen) {
      console.error('[aiSwarmState] listAISwarmSessions failed:', err)
    }
    return get(aiSwarmSessionsList)
  }
}

export async function startAISwarm(req = {}) {
  const api = appApi()
  if (!api?.StartAISwarm) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }

  const gen = ++loadSessionGen
  const activeCase = get(activeRECase)
  const caseId = resolveCaseId(req.case_id)
  aiSwarmActiveCaseId.set(caseId)

  const roles =
    Array.isArray(req.roles) && req.roles.length > 0
      ? req.roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
      : [...SWARM_ROLE_IDS]

  const roleModels = {}
  if (req.role_models && typeof req.role_models === 'object') {
    for (const [role, profileId] of Object.entries(req.role_models)) {
      const cleanRole = String(role || '').trim()
      const cleanProfile = String(profileId || '').trim()
      if (cleanRole && cleanProfile) {
        roleModels[cleanRole] = cleanProfile
      }
    }
  }

  const payload = {
    case_id: caseId,
    case_name: String(req.case_name ?? activeCase?.name ?? '').trim(),
    goal: String(req.goal || '').trim(),
    follow_up: String(req.follow_up || '').trim(),
    execution_mode: req.execution_mode === 'concurrent' ? 'concurrent' : 'staged',
    max_concurrency: clampSwarmConcurrency(req.max_concurrency, 4),
    max_steps_per_agent: clampSwarmSteps(req.max_steps_per_agent, 30),
    roles,
    role_models: roleModels,
    synthesis_profile_id: String(req.synthesis_profile_id || '').trim(),
    skill_ids: Array.isArray(req.skill_ids)
      ? req.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    target_apk: String(req.target_apk ?? activeCase?.target_apk ?? '').trim(),
    package_name: String(req.package_name ?? activeCase?.package_name ?? '').trim(),
    target_so: String(req.target_so ?? activeCase?.target_so ?? '').trim(),
    device_serial: String(req.device_serial || '').trim(),
    locale: String(req.locale || get(locale) || 'en').trim(),
    resume: Boolean(req.resume),
  }

  aiSwarmRunning.set(true)
  aiSwarmPhase.set('started')
  aiSwarmLiveEvent.set({ phase: 'started', laneCount: roles.length })
  aiSwarmLiveMessage.set(translate('aiSwarm.live.started', { count: roles.length }))
  aiSwarmLaneActivity.set({})

  try {
    const raw = await api.StartAISwarm(payload)
    if (gen !== loadSessionGen) return get(aiSwarmSession)
    const normalized = normalizeSwarmSession(raw)
    if (normalized) {
      aiSwarmSession.set(normalized)
      syncSessionState(normalized)
    } else {
      aiSwarmRunning.set(false)
    }
    return normalized
  } catch (err) {
    if (gen === loadSessionGen) {
      aiSwarmRunning.set(false)
      aiSwarmPhase.set('error')
    }
    throw err
  }
}

export async function cancelAISwarm(caseId = '') {
  const api = appApi()
  if (!api?.CancelAISwarm) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  return Boolean(await api.CancelAISwarm(targetId))
}

export async function clearAISwarmSession(caseId = '') {
  const api = appApi()
  if (!api?.ClearAISwarmSession) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }
  ++loadSessionGen
  const targetId = resolveCaseId(caseId)
  await api.ClearAISwarmSession(targetId)
  aiSwarmSession.set(null)
  aiSwarmActiveRoleFilter.set('all')
  syncSessionState(null)
}

function mergeBlackboardEntry(list, entry) {
  const arr = Array.isArray(list) ? [...list] : []
  const idx = arr.findIndex(
    (item) =>
      (entry.id && item.id === entry.id) ||
      (item.role === entry.role &&
        item.kind === entry.kind &&
        item.title === entry.title &&
        item.value === entry.value),
  )
  if (idx >= 0) {
    arr[idx] = entry
  } else {
    arr.push(entry)
  }
  return arr
}

/**
 * Apply a live `ai:agent-swarm` Wails event into reactive stores.
 * Event payload: { session_id, case_id, phase, role, model, step_index, message, step, entry, session, timestamp }
 */
export function applySwarmEvent(ev) {
  if (!ev || typeof ev !== 'object') return

  const evCaseId = String(ev.case_id || '').trim()
  const activeId = String(get(aiSwarmActiveCaseId) || get(activeRECase)?.id || '').trim()
  const currentSession = get(aiSwarmSession)
  const sessionCaseId = String(currentSession?.case_id || '').trim()

  if (evCaseId && activeId && evCaseId !== activeId && sessionCaseId && sessionCaseId !== evCaseId) {
    return
  }

  const phase = typeof ev.phase === 'string' ? ev.phase : ''
  const role = String(ev.role || '').trim()

  if (phase) {
    aiSwarmPhase.set(phase)
  }
  const liveEventPayload = {
    phase,
    role,
    tool: String(ev.step?.tool || '').trim(),
    stepIndex: Number.isFinite(Number(ev.step_index)) ? Number(ev.step_index) : 0,
    entryTitle: String(ev.entry?.title || '').trim(),
    laneCount: Array.isArray(ev.session?.lanes) ? ev.session.lanes.length : 0,
    message: typeof ev.message === 'string' ? ev.message : '',
  }
  const localizedMsg = formatSwarmLiveMessage(liveEventPayload, translate)
  if (localizedMsg) {
    aiSwarmLiveEvent.set(liveEventPayload)
    aiSwarmLiveMessage.set(localizedMsg)
  }

  if (role) {
    aiSwarmLaneActivity.update((prev) => {
      const next = { ...(prev || {}) }
      if (phase === 'agent_done' || TERMINAL_EVENT_PHASES.has(phase)) {
        delete next[role]
      } else {
        next[role] = {
          phase,
          tool: String(ev.step?.tool || '').trim(),
          model: String(ev.model || prev?.[role]?.model || '').trim(),
          message: typeof ev.message === 'string' ? ev.message : '',
          stepIndex: Number.isFinite(Number(ev.step_index))
            ? Number(ev.step_index)
            : prev?.[role]?.stepIndex || 0,
          updatedAt: Date.now(),
        }
      }
      return next
    })
  }

  if (ev.session && typeof ev.session === 'object') {
    const normalized = normalizeSwarmSession(ev.session)
    if (normalized) {
      if (ev.entry && typeof ev.entry === 'object') {
        const normEntry = normalizeBlackboardEntry(ev.entry, normalized.blackboard.length)
        if (normEntry) {
          normalized.blackboard = mergeBlackboardEntry(normalized.blackboard, normEntry)
        }
      }
      aiSwarmSession.set(normalized)
    }
  } else {
    if (ev.entry && typeof ev.entry === 'object') {
      const normEntry = normalizeBlackboardEntry(ev.entry, currentSession?.blackboard?.length || 0)
      if (normEntry) {
        aiSwarmSession.update((prev) => {
          if (!prev) return prev
          return {
            ...prev,
            blackboard: mergeBlackboardEntry(prev.blackboard, normEntry),
            updated_at: ev.timestamp || prev.updated_at,
          }
        })
      }
    }

    if (ev.step && typeof ev.step === 'object' && role) {
      const normStep = normalizeSwarmStep(ev.step, Number(ev.step_index) || 1)
      if (normStep) {
        aiSwarmSession.update((prev) => {
          if (!prev) return prev
          let found = false
          const nextLanes = (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) => {
            if (lane.role !== role) return lane
            found = true
            const nextSteps = Array.isArray(lane.steps) ? [...lane.steps] : []
            const idx = nextSteps.findIndex((s) => s.index === normStep.index)
            if (idx >= 0) {
              nextSteps[idx] = normStep
            } else {
              nextSteps.push(normStep)
            }
            const sumIn = nextSteps.reduce((acc, s) => acc + (Number(s?.prompt_tokens) || 0), 0)
            const sumOut = nextSteps.reduce((acc, s) => acc + (Number(s?.completion_tokens) || 0), 0)
            const promptTokens = Math.max(Number(lane.prompt_tokens) || 0, sumIn)
            const completionTokens = Math.max(Number(lane.completion_tokens) || 0, sumOut)
            return {
              ...lane,
              model: lane.model || String(ev.model || ''),
              status: lane.status === 'pending' ? 'running' : lane.status,
              steps: nextSteps,
              prompt_tokens: promptTokens,
              completion_tokens: completionTokens,
              total_tokens: Math.max(Number(lane.total_tokens) || 0, promptTokens + completionTokens),
            }
          })

          if (!found) {
            const meta = getSwarmRoleMeta(role)
            nextLanes.push(
              normalizeSwarmLane({
                role,
                phase: meta.phase,
                model: String(ev.model || ''),
                status: 'running',
                steps: [normStep],
                prompt_tokens: normStep.prompt_tokens,
                completion_tokens: normStep.completion_tokens,
                total_tokens: normStep.prompt_tokens + normStep.completion_tokens,
              }),
            )
          }

          const totalPrompt = nextLanes.reduce((acc, l) => acc + (Number(l.prompt_tokens) || 0), 0)
          const totalCompletion = nextLanes.reduce(
            (acc, l) => acc + (Number(l.completion_tokens) || 0),
            0,
          )

          return {
            ...prev,
            lanes: nextLanes,
            total_prompt_tokens: Math.max(Number(prev.total_prompt_tokens) || 0, totalPrompt),
            total_completion_tokens: Math.max(
              Number(prev.total_completion_tokens) || 0,
              totalCompletion,
            ),
            total_tokens: Math.max(
              Number(prev.total_tokens) || 0,
              totalPrompt + totalCompletion,
            ),
            updated_at: ev.timestamp || prev.updated_at,
          }
        })
      }
    } else if (role && (phase === 'agent_started' || phase === 'agent_thinking')) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const nextLanes = (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) => {
          if (lane.role !== role) return lane
          return {
            ...lane,
            model: lane.model || String(ev.model || ''),
            status: lane.status === 'pending' ? 'running' : lane.status,
          }
        })
        return { ...prev, lanes: nextLanes, updated_at: ev.timestamp || prev.updated_at }
      })
    }
  }

  const sessionStatus = ev.session?.status
  if (
    TERMINAL_EVENT_PHASES.has(phase) ||
    (sessionStatus && !ACTIVE_SESSION_STATUSES.has(sessionStatus))
  ) {
    aiSwarmRunning.set(false)
    aiSwarmLaneActivity.set({})
    if (phase === 'completed') {
      aiSwarmLiveMessage.set('')
      aiSwarmLiveEvent.set(null)
    }
  } else if (ACTIVE_EVENT_PHASES.has(phase) || ACTIVE_SESSION_STATUSES.has(sessionStatus)) {
    aiSwarmRunning.set(true)
  }
}
