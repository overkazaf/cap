import { writable, get } from 'svelte/store'
import './locales/copilot.js'
import { locale, translate } from './i18n.js'
import { navigate } from './navigation.js'
import { toast } from './toast.js'
import { activeRECase } from './notebookState.js'
import { activeAIProfile } from './aiState.js'
import { state as captureState } from './captureState.js'
import {
  openSwarmExpandedPane,
  steerAISwarm,
  archiveAndVerifyAISwarm,
} from './aiSwarmState.js'

export const EVENT_AI_COPILOT = 'ai:copilot'

export const COPILOT_ACTION_KINDS = [
  'filter_flows',
  'select_flow',
  'navigate_module',
  'run_capture_doctor',
  'check_frida',
  'steer_swarm',
  'resume_swarm',
  'open_swarm_pane',
  'run_archive_4d',
]

// Strict safety allowlist: ONLY non-destructive view actions may ever auto-apply.
export const AUTO_APPLY_SAFE_ACTION_KINDS = new Set([
  'filter_flows',
  'select_flow',
])

const KNOWN_MODULES = new Set([
  'flows',
  'capture',
  'rules',
  'recon',
  'plugins',
  're-static',
  'frida',
  'trace',
  're-emulate',
  're-crypto',
  're-defense',
  'gateway',
  'terminal',
  'pipeline',
  'settings',
])

const MODULE_ALIASES = {
  'capture-hub': 'flows',
  'reverse-hub': 're-static',
  'publish-hub': 'gateway',
  relab: 're-static',
  notebook: 'pipeline',
  overview: 'pipeline',
}

const MODULE_ICONS = {
  flows: 'activity',
  capture: 'radio',
  rules: 'sliders',
  recon: 'radar',
  plugins: 'puzzle',
  're-static': 'file-code',
  frida: 'zap',
  trace: 'git-branch',
  're-emulate': 'cpu',
  're-crypto': 'key',
  're-defense': 'shield',
  gateway: 'globe',
  terminal: 'terminal',
  pipeline: 'layers',
  settings: 'settings',
}

const ACTION_ICONS = {
  filter_flows: 'filter',
  select_flow: 'search',
  navigate_module: 'arrow-right',
  run_capture_doctor: 'smartphone',
  check_frida: 'zap',
  steer_swarm: 'send',
  resume_swarm: 'play',
  open_swarm_pane: 'maximize',
  run_archive_4d: 'shield-check',
}

export const COPILOT_QUICK_PROMPTS = {
  flows: [
    { id: 'audioChain', icon: 'filter', labelKey: 'copilot.prompts.flows.audioChain' },
    { id: 'signedApis', icon: 'key', labelKey: 'copilot.prompts.flows.signedApis' },
    { id: 'captureDiagnose', icon: 'smartphone', labelKey: 'copilot.prompts.flows.captureDiagnose' },
  ],
  reverse: [
    { id: 'staticBlocker', icon: 'file-code', labelKey: 'copilot.prompts.reverse.staticBlocker' },
    { id: 'dynamicFrida', icon: 'zap', labelKey: 'copilot.prompts.reverse.dynamicFrida' },
    { id: 'nextMove', icon: 'target', labelKey: 'copilot.prompts.reverse.nextMove' },
  ],
  publish: [
    { id: 'gatewayReady', icon: 'globe', labelKey: 'copilot.prompts.publish.gatewayReady' },
    { id: 'contractVerify', icon: 'shield-check', labelKey: 'copilot.prompts.publish.contractVerify' },
  ],
  overview: [
    { id: 'progressSummary', icon: 'layers', labelKey: 'copilot.prompts.overview.progressSummary' },
    { id: 'stageStall', icon: 'radar', labelKey: 'copilot.prompts.overview.stageStall' },
  ],
}

export function normalizeCopilotModule(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  if (!clean) return 'pipeline'
  if (KNOWN_MODULES.has(clean)) return clean
  if (MODULE_ALIASES[clean]) return MODULE_ALIASES[clean]
  return 'pipeline'
}

export function getModulePromptGroup(moduleId) {
  const mod = normalizeCopilotModule(moduleId)
  if (mod === 'flows' || mod === 'capture' || mod === 'rules' || mod === 'recon' || mod === 'plugins') {
    return 'flows'
  }
  if (
    mod === 're-static' ||
    mod === 'frida' ||
    mod === 'trace' ||
    mod === 're-emulate' ||
    mod === 're-crypto' ||
    mod === 're-defense'
  ) {
    return 'reverse'
  }
  if (mod === 'gateway' || mod === 'terminal') {
    return 'publish'
  }
  return 'overview'
}

export function getQuickPromptsForModule(moduleId) {
  const group = getModulePromptGroup(moduleId)
  return COPILOT_QUICK_PROMPTS[group] || COPILOT_QUICK_PROMPTS.overview
}

export function getModuleIcon(moduleId) {
  const mod = normalizeCopilotModule(moduleId)
  return MODULE_ICONS[mod] || 'sparkles'
}

export function getActionIcon(kind) {
  return ACTION_ICONS[String(kind || '').trim()] || 'arrow-right'
}

export function newEmptyCopilotSession(caseId = '') {
  return {
    case_id: String(caseId || '').trim(),
    updated_at: '',
    messages: [],
    total_prompt_tokens: 0,
    total_completion_tokens: 0,
  }
}

// Primary Copilot Session & Live Status Stores
export const copilotSession = writable(newEmptyCopilotSession())
export const copilotRunning = writable(false)
export const copilotLiveStatus = writable('')
export const copilotLiveToolSteps = writable([])
export const copilotContextModule = writable('flows')
export const copilotSelectedFlowId = writable('')

// Live Cross-Module Action Bus Stores (consumed by Flows.svelte, Capture.svelte, AIAgentDrawer.svelte)
export const copilotFlowFilter = writable(null)
export const copilotFlowSelectRequest = writable(null)
export const copilotCaptureDoctorTrigger = writable(null)

// Tracks applied action keys so auto-apply runs strictly once and UI displays applied state cleanly
export const copilotAppliedActionIds = writable({})

let loadSessionGen = 0
let flowSelectSeq = 0
let captureDoctorSeq = 0
let optimisticMsgSeq = 0

function appApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

function resolveCaseId(explicitCaseId) {
  if (explicitCaseId !== undefined && explicitCaseId !== null) {
    return String(explicitCaseId).trim()
  }
  return String(get(activeRECase)?.id || '').trim()
}

function toNonNegInt(val, fallback = 0) {
  const n = Number(val)
  if (!Number.isFinite(n) || n < 0) return fallback
  return Math.floor(n)
}

function normalizeStringArray(raw) {
  if (!Array.isArray(raw)) return []
  const seen = new Set()
  const out = []
  for (const item of raw) {
    const clean = String(item || '').trim()
    if (!clean || seen.has(clean)) continue
    seen.add(clean)
    out.push(clean)
  }
  return out
}

export function normalizeCopilotToolStep(raw) {
  if (!raw || typeof raw !== 'object') return null
  const tool = String(raw.tool || '').trim()
  if (!tool) return null
  const statusRaw = String(raw.status || 'done').trim().toLowerCase()
  const status = statusRaw === 'running' || statusRaw === 'error' ? statusRaw : 'done'
  return {
    tool,
    args: raw.args && typeof raw.args === 'object' ? { ...raw.args } : null,
    status,
    summary: typeof raw.summary === 'string' ? raw.summary : '',
    output: typeof raw.output === 'string' ? raw.output : '',
    duration_ms: toNonNegInt(raw.duration_ms, 0),
  }
}

export function normalizeCopilotUIAction(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const kind = String(raw.kind || '').trim()
  if (!kind) return null
  const id = String(raw.id || '').trim() || `act_${kind}_${fallbackIndex}`
  const params = raw.params && typeof raw.params === 'object' ? { ...raw.params } : {}
  const safeAutoApply = Boolean(raw.auto_apply) && AUTO_APPLY_SAFE_ACTION_KINDS.has(kind)
  return {
    id,
    kind,
    label: typeof raw.label === 'string' && raw.label.trim()
      ? raw.label.trim()
      : translate(`copilot.actions.kinds.${kind}`),
    description: typeof raw.description === 'string' ? raw.description.trim() : '',
    auto_apply: safeAutoApply,
    params,
  }
}

export function normalizeCopilotMessage(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const role = raw.role === 'user' ? 'user' : 'assistant'
  const id = String(raw.id || '').trim() || `msg_${role}_${fallbackIndex}_${Date.now()}`
  const toolSteps = Array.isArray(raw.tool_steps)
    ? raw.tool_steps.map((s) => normalizeCopilotToolStep(s)).filter(Boolean)
    : []
  const actions = Array.isArray(raw.actions)
    ? raw.actions.map((a, idx) => normalizeCopilotUIAction(a, idx)).filter(Boolean)
    : []
  const nextSuggestions = normalizeStringArray(raw.next_suggestions)
  return {
    id,
    role,
    module: typeof raw.module === 'string' ? raw.module.trim() : '',
    content: typeof raw.content === 'string' ? raw.content : '',
    thinking: typeof raw.thinking === 'string' ? raw.thinking : '',
    tool_steps: toolSteps,
    actions,
    next_suggestions: nextSuggestions,
    model: typeof raw.model === 'string' ? raw.model.trim() : '',
    fallback: Boolean(raw.fallback),
    prompt_tokens: toNonNegInt(raw.prompt_tokens, 0),
    completion_tokens: toNonNegInt(raw.completion_tokens, 0),
    latency_ms: toNonNegInt(raw.latency_ms, 0),
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

export function normalizeCopilotSession(raw, fallbackCaseId = '') {
  if (!raw || typeof raw !== 'object') {
    return newEmptyCopilotSession(fallbackCaseId)
  }
  const messages = Array.isArray(raw.messages)
    ? raw.messages.map((m, idx) => normalizeCopilotMessage(m, idx)).filter(Boolean)
    : []
  return {
    case_id: typeof raw.case_id === 'string' && raw.case_id.trim()
      ? raw.case_id.trim()
      : String(fallbackCaseId || '').trim(),
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
    messages,
    total_prompt_tokens: toNonNegInt(raw.total_prompt_tokens, 0),
    total_completion_tokens: toNonNegInt(raw.total_completion_tokens, 0),
  }
}

export function isSafeAutoApplyAction(action) {
  if (!action || typeof action !== 'object') return false
  return Boolean(action.auto_apply) && AUTO_APPLY_SAFE_ACTION_KINDS.has(String(action.kind || '').trim())
}

export function buildActionKey(messageId, action, idx = 0) {
  const mId = String(messageId || '').trim() || 'msg'
  const aId = String(action?.id || '').trim() || `${action?.kind || 'act'}_${idx}`
  return `${mId}::${aId}`
}

function markActionApplied(actionKey) {
  if (!actionKey) return
  copilotAppliedActionIds.update((prev) => {
    if (prev[actionKey]) return prev
    return { ...prev, [actionKey]: true }
  })
}

export function setCopilotContextModule(mod) {
  copilotContextModule.set(normalizeCopilotModule(mod))
}

export function setCopilotSelectedFlowId(flowId) {
  copilotSelectedFlowId.set(String(flowId || '').trim())
}

export function clearCopilotFlowFilter() {
  copilotFlowFilter.set(null)
}

function upsertLiveToolStep(prevList, step) {
  if (!step) return prevList
  const list = Array.isArray(prevList) ? [...prevList] : []
  // Match the latest running step with the same tool name when transitioning running -> done/error
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].tool === step.tool && list[i].status === 'running') {
      list[i] = { ...list[i], ...step }
      return list
    }
  }
  list.push(step)
  return list
}

function mergeAssistantReplyIntoSession(prevSession, reply, fallbackCaseId = '') {
  const base = prevSession && typeof prevSession === 'object'
    ? prevSession
    : newEmptyCopilotSession(fallbackCaseId)
  const msgs = Array.isArray(base.messages) ? [...base.messages] : []
  const existingIdx = msgs.findIndex((m) => m.id === reply.id)
  let addedTokens = false
  if (existingIdx >= 0) {
    msgs[existingIdx] = reply
  } else {
    msgs.push(reply)
    addedTokens = true
  }
  return {
    ...base,
    case_id: base.case_id || String(fallbackCaseId || '').trim(),
    updated_at: reply.timestamp || base.updated_at || new Date().toISOString(),
    messages: msgs,
    total_prompt_tokens: addedTokens
      ? toNonNegInt(base.total_prompt_tokens, 0) + toNonNegInt(reply.prompt_tokens, 0)
      : toNonNegInt(base.total_prompt_tokens, 0),
    total_completion_tokens: addedTokens
      ? toNonNegInt(base.total_completion_tokens, 0) + toNonNegInt(reply.completion_tokens, 0)
      : toNonNegInt(base.total_completion_tokens, 0),
  }
}

/**
 * Safely executes any CopilotUIAction emitted by Copilot.
 * Supports all 9 action kinds:
 *   filter_flows, select_flow, navigate_module, run_capture_doctor,
 *   check_frida, steer_swarm, resume_swarm, open_swarm_pane, run_archive_4d.
 */
export async function executeCopilotUIAction(rawAction, callbacks = {}) {
  const action = normalizeCopilotUIAction(rawAction)
  if (!action) {
    return { ok: false, kind: '', error: 'Invalid copilot action' }
  }

  const kind = action.kind
  const params = action.params || {}
  const silentToast = Boolean(callbacks.silentToast)
  const actionKey = callbacks.actionKey || ''

  try {
    switch (kind) {
      case 'filter_flows': {
        const flowIds = normalizeStringArray(params.flow_ids)
        const query = String(params.query || '').trim()
        const host = String(params.host || '').trim()
        const method = String(params.method || '').trim().toUpperCase()
        const reason = String(params.reason || action.description || action.label || '').trim()

        copilotFlowFilter.set({
          query,
          host,
          method,
          flow_ids: flowIds,
          reason,
          appliedAt: Date.now(),
        })

        if (!callbacks.skipNavigate) {
          navigate('flows')
          copilotContextModule.set('flows')
        }

        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          if (flowIds.length > 0) {
            toast.success(translate('copilot.toast.filterAppliedCount', { count: flowIds.length }))
          } else {
            toast.success(
              translate('copilot.toast.filterApplied', {
                reason: reason || query || host || method || 'Flows',
              })
            )
          }
        }
        return { ok: true, kind, flow_ids: flowIds }
      }

      case 'select_flow': {
        const flowId = String(params.flow_id || '').trim()
        if (!flowId) {
          return { ok: false, kind, error: 'Missing flow_id' }
        }
        flowSelectSeq += 1
        copilotFlowSelectRequest.set({ flow_id: flowId, seq: flowSelectSeq })
        copilotSelectedFlowId.set(flowId)
        if (!callbacks.skipNavigate) {
          navigate('flows')
          copilotContextModule.set('flows')
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.info(translate('copilot.toast.flowSelected', { id: flowId }))
        }
        return { ok: true, kind, flow_id: flowId }
      }

      case 'navigate_module': {
        const target = String(params.target || '').trim()
        if (!target) {
          return { ok: false, kind, error: 'Missing target module' }
        }
        navigate(target)
        const normalizedMod = normalizeCopilotModule(target)
        copilotContextModule.set(normalizedMod)
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.info(
            translate('copilot.toast.navigated', {
              module: translate(`copilot.modules.${normalizedMod}`),
            })
          )
        }
        return { ok: true, kind, target: normalizedMod }
      }

      case 'run_capture_doctor': {
        const deviceSerial = String(params.device_serial || captureState.selectedDevice || '').trim()
        const autoFix = params.auto_fix === undefined ? true : Boolean(params.auto_fix)
        captureDoctorSeq += 1
        copilotCaptureDoctorTrigger.set({
          device_serial: deviceSerial,
          auto_fix: autoFix,
          seq: captureDoctorSeq,
        })
        if (!callbacks.skipNavigate) {
          navigate('capture')
          copilotContextModule.set('capture')
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.info(translate('copilot.toast.captureDoctorTriggered'))
        }
        return { ok: true, kind, device_serial: deviceSerial, auto_fix: autoFix }
      }

      case 'check_frida': {
        const packageName = String(params.package_name || '').trim()
        const mode = String(params.mode || '').trim()
        if (typeof callbacks.onCheckFrida === 'function') {
          await callbacks.onCheckFrida({ package_name: packageName, mode })
        }
        if (!callbacks.skipNavigate) {
          navigate('frida')
          copilotContextModule.set('frida')
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.info(translate('copilot.toast.fridaOpened'))
        }
        return { ok: true, kind, package_name: packageName, mode }
      }

      case 'steer_swarm': {
        const role = String(params.role || '').trim()
        const message = String(params.message || '').trim()
        if (!message) {
          throw new Error(translate('aiSwarm.steering.emptyHint'))
        }
        const explicitActionCase = String(params.case_id || '').trim()
        const caseId = explicitActionCase ? explicitActionCase : resolveCaseId(callbacks.caseId)
        const ok = await steerAISwarm(caseId, role, message)
        if (ok === false) {
          throw new Error(translate('aiSwarm.toast.steeringUnavailable'))
        }
        if (typeof callbacks.onSwitchToSwarm === 'function') {
          await callbacks.onSwitchToSwarm({
            reason: 'steer_swarm',
            role,
            message,
            case_id: caseId,
          })
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.success(translate('copilot.toast.swarmSteered'))
        }
        return { ok: true, kind, role, message }
      }

      case 'resume_swarm': {
        const targetRoles = normalizeStringArray(params.target_roles)
        const followUp = String(params.follow_up || '').trim()
        const explicitActionCase = String(params.case_id || '').trim()
        const caseId = explicitActionCase ? explicitActionCase : resolveCaseId(callbacks.caseId)
        const resumePayload = {
          target_roles: targetRoles,
          follow_up: followUp,
          case_id: caseId,
        }
        if (typeof callbacks.onResumeSwarm === 'function') {
          await callbacks.onResumeSwarm(resumePayload)
        } else if (typeof callbacks.onSwitchToSwarm === 'function') {
          await callbacks.onSwitchToSwarm({
            reason: 'resume_swarm',
            ...resumePayload,
          })
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          toast.success(translate('copilot.toast.swarmResumed'))
        }
        return { ok: true, kind, ...resumePayload }
      }

      case 'open_swarm_pane': {
        const paneType = String(params.pane_type || params.type || '').trim()
        const role = String(params.role || '').trim()
        if (paneType) {
          openSwarmExpandedPane({ type: paneType, role })
        }
        if (typeof callbacks.onSwitchToSwarm === 'function') {
          await callbacks.onSwitchToSwarm({
            reason: 'open_swarm_pane',
            pane_type: paneType,
            role,
          })
        }
        if (actionKey) markActionApplied(actionKey)
        if (!silentToast) {
          const paneLabel = paneType
            ? translate(`copilot.panes.${paneType}`)
            : translate('copilot.panes.lane')
          toast.info(translate('copilot.toast.swarmPaneOpened', { pane: paneLabel }))
        }
        return { ok: true, kind, pane_type: paneType, role }
      }

      case 'run_archive_4d': {
        const runLLMCritic = params.run_llm_critic === undefined ? true : Boolean(params.run_llm_critic)
        const explicitActionCase = String(params.case_id || '').trim()
        const caseId = explicitActionCase ? explicitActionCase : resolveCaseId(callbacks.caseId)
        openSwarmExpandedPane({ type: 'audit' })
        if (typeof callbacks.onSwitchToSwarm === 'function') {
          await callbacks.onSwitchToSwarm({
            reason: 'run_archive_4d',
            case_id: caseId,
            run_llm_critic: runLLMCritic,
          })
        }
        if (!silentToast) {
          toast.info(translate('copilot.toast.archive4DStarted'))
        }
        if (typeof appApi()?.ArchiveAndVerifyAISwarm === 'function') {
          await archiveAndVerifyAISwarm(caseId, runLLMCritic)
          if (!silentToast) {
            toast.success(translate('copilot.toast.archive4DDone'))
          }
        }
        if (actionKey) markActionApplied(actionKey)
        return { ok: true, kind, case_id: caseId, run_llm_critic: runLLMCritic }
      }

      default:
        return { ok: false, kind, error: `Unknown action kind: ${kind}` }
    }
  } catch (err) {
    const errMsg = err?.message || String(err)
    if (!silentToast) {
      toast.error(translate('copilot.toast.actionFailed', { error: errMsg }))
    }
    return { ok: false, kind, error: errMsg }
  }
}

/**
 * Automatically executes safe read-only view actions (filter_flows, select_flow)
 * when a fresh assistant reply arrives, strictly once per action ID.
 * Never auto-applies heavier or destructive actions (resume_swarm, run_capture_doctor, etc.).
 */
export async function autoApplySafeMessageActions(msg, callbacks = {}) {
  if (!msg || !Array.isArray(msg.actions) || msg.actions.length === 0) {
    return []
  }

  const appliedMap = get(copilotAppliedActionIds)
  const executed = []

  for (let i = 0; i < msg.actions.length; i++) {
    const action = msg.actions[i]
    if (!isSafeAutoApplyAction(action)) continue

    const key = buildActionKey(msg.id, action, i)
    if (appliedMap[key]) continue

    // Mark immediately before awaiting so concurrent event + RPC return never double-executes
    markActionApplied(key)
    const result = await executeCopilotUIAction(action, {
      ...callbacks,
      actionKey: key,
      autoApplied: true,
    })
    executed.push({ action, key, result })
  }

  return executed
}

/**
 * Loads the persisted Copilot conversation for a case (generation-guarded).
 */
export async function loadAICopilotSession(caseId) {
  const gen = ++loadSessionGen
  const targetId = resolveCaseId(caseId)
  const api = appApi()
  if (!api?.GetAICopilotSession) {
    if (gen === loadSessionGen) {
      const current = get(copilotSession)
      if (current.case_id !== targetId) {
        copilotSession.set(newEmptyCopilotSession(targetId))
      }
    }
    return get(copilotSession)
  }

  try {
    const raw = await api.GetAICopilotSession(targetId)
    if (gen !== loadSessionGen) return get(copilotSession)
    const normalized = normalizeCopilotSession(raw, targetId)
    copilotSession.set(normalized)
    return normalized
  } catch (_) {
    if (gen === loadSessionGen) {
      copilotSession.set(newEmptyCopilotSession(targetId))
    }
    return get(copilotSession)
  }
}

/**
 * Sends a user message to the Copilot backend, optimistically updates the feed,
 * and auto-applies safe read-only view actions from the assistant reply.
 */
export async function sendAICopilotMessage(req = {}, callbacks = {}) {
  const cleanMessage = String(req?.message || '').trim()
  if (!cleanMessage) {
    return null
  }

  const api = appApi()
  if (!api?.SendAICopilotMessage) {
    throw new Error(translate('copilot.toast.backendUnavailable'))
  }

  const targetCaseId = resolveCaseId(req.case_id)
  const mod = normalizeCopilotModule(req.module || get(copilotContextModule))
  const selectedFlowId = String(
    req.selected_flow_id !== undefined ? req.selected_flow_id : get(copilotSelectedFlowId)
  ).trim()
  const deviceSerial = String(
    req.device_serial !== undefined ? req.device_serial : captureState.selectedDevice
  ).trim()
  const profileId = String(
    req.profile_id !== undefined ? req.profile_id : get(activeAIProfile)?.id || ''
  ).trim()
  const activeLoc = String(req.locale || get(locale) || 'en').trim()

  const payload = {
    case_id: targetCaseId,
    module: mod,
    message: cleanMessage,
    selected_flow_id: selectedFlowId,
    device_serial: deviceSerial,
    profile_id: profileId,
    locale: activeLoc,
  }

  // Optimistically append user message so conversation feels responsive immediately
  const optimisticId = `optimistic_user_${++optimisticMsgSeq}_${Date.now()}`
  const optimisticUserMsg = {
    id: optimisticId,
    role: 'user',
    module: mod,
    content: cleanMessage,
    thinking: '',
    tool_steps: [],
    actions: [],
    next_suggestions: [],
    model: '',
    fallback: false,
    prompt_tokens: 0,
    completion_tokens: 0,
    latency_ms: 0,
    timestamp: new Date().toISOString(),
  }

  copilotSession.update((prev) => {
    const base = prev && prev.case_id === targetCaseId
      ? prev
      : newEmptyCopilotSession(targetCaseId)
    return {
      ...base,
      case_id: targetCaseId || base.case_id,
      messages: [...(base.messages || []), optimisticUserMsg],
    }
  })

  copilotRunning.set(true)
  copilotLiveToolSteps.set([])
  copilotLiveStatus.set(translate('copilot.live.thinking'))

  try {
    const rawReply = await api.SendAICopilotMessage(payload)
    const reply = normalizeCopilotMessage(rawReply)
    if (reply) {
      copilotSession.update((prev) => mergeAssistantReplyIntoSession(prev, reply, targetCaseId))
    }
    copilotRunning.set(false)
    copilotLiveStatus.set('')
    copilotLiveToolSteps.set([])

    if (reply) {
      await autoApplySafeMessageActions(reply, {
        ...callbacks,
        caseId: targetCaseId,
      })
    }
    return reply
  } catch (err) {
    copilotRunning.set(false)
    copilotLiveStatus.set('')
    copilotLiveToolSteps.set([])
    throw err
  }
}

/**
 * Cancels an in-flight Copilot turn for the active case.
 */
export async function cancelAICopilot(caseId) {
  const api = appApi()
  if (!api?.CancelAICopilot) {
    copilotRunning.set(false)
    copilotLiveStatus.set('')
    copilotLiveToolSteps.set([])
    return false
  }
  const targetId = resolveCaseId(caseId)
  try {
    const cancelled = Boolean(await api.CancelAICopilot(targetId))
    copilotRunning.set(false)
    copilotLiveStatus.set('')
    copilotLiveToolSteps.set([])
    return cancelled
  } catch (_) {
    copilotRunning.set(false)
    copilotLiveStatus.set('')
    copilotLiveToolSteps.set([])
    return false
  }
}

/**
 * Clears persisted Copilot conversation history for the active case.
 */
export async function clearAICopilotSession(caseId) {
  const api = appApi()
  if (!api?.ClearAICopilotSession) {
    throw new Error(translate('copilot.toast.backendUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  await api.ClearAICopilotSession(targetId)
  copilotSession.set(newEmptyCopilotSession(targetId))
  copilotRunning.set(false)
  copilotLiveStatus.set('')
  copilotLiveToolSteps.set([])
  copilotAppliedActionIds.set({})
}

/**
 * Applies a live Wails `ai:copilot` event to Copilot reactive stores.
 * Ignores events belonging to a different case when scoped to a case.
 */
export function applyCopilotEvent(ev, callbacks = {}) {
  if (!ev || typeof ev !== 'object') return

  const evCaseId = String(ev.case_id || '').trim()
  const activeCaseId = resolveCaseId(callbacks.caseId)
  if (evCaseId && activeCaseId && evCaseId !== activeCaseId) {
    return
  }

  const phase = String(ev.phase || '').trim().toLowerCase()
  const message = typeof ev.message === 'string' ? ev.message.trim() : ''
  const toolStep = ev.tool_step ? normalizeCopilotToolStep(ev.tool_step) : null

  switch (phase) {
    case 'thinking': {
      copilotRunning.set(true)
      copilotLiveStatus.set(message || translate('copilot.live.thinking'))
      break
    }

    case 'tool_call': {
      copilotRunning.set(true)
      if (toolStep) {
        const runningStep = { ...toolStep, status: 'running' }
        copilotLiveToolSteps.update((list) => upsertLiveToolStep(list, runningStep))
        copilotLiveStatus.set(
          message || translate('copilot.live.toolCall', { tool: runningStep.tool })
        )
      } else if (message) {
        copilotLiveStatus.set(message)
      }
      break
    }

    case 'tool_done': {
      if (toolStep) {
        copilotLiveToolSteps.update((list) => upsertLiveToolStep(list, toolStep))
        copilotLiveStatus.set(
          message || translate('copilot.live.toolDone', { tool: toolStep.tool })
        )
      } else if (message) {
        copilotLiveStatus.set(message)
      }
      break
    }

    case 'done': {
      let normalizedReply = ev.reply ? normalizeCopilotMessage(ev.reply) : null
      if (ev.session && typeof ev.session === 'object') {
        const normalizedSession = normalizeCopilotSession(ev.session, evCaseId || activeCaseId)
        copilotSession.set(normalizedSession)
        if (!normalizedReply && normalizedSession.messages.length > 0) {
          const last = normalizedSession.messages[normalizedSession.messages.length - 1]
          if (last.role === 'assistant') normalizedReply = last
        }
      } else if (normalizedReply) {
        copilotSession.update((prev) =>
          mergeAssistantReplyIntoSession(prev, normalizedReply, evCaseId || activeCaseId)
        )
      }

      copilotRunning.set(false)
      copilotLiveStatus.set('')
      copilotLiveToolSteps.set([])

      if (normalizedReply) {
        void autoApplySafeMessageActions(normalizedReply, {
          ...callbacks,
          caseId: evCaseId || activeCaseId,
        })
      }
      break
    }

    case 'error': {
      copilotRunning.set(false)
      copilotLiveToolSteps.set([])
      copilotLiveStatus.set(message || '')
      break
    }

    case 'cancelled': {
      copilotRunning.set(false)
      copilotLiveToolSteps.set([])
      copilotLiveStatus.set('')
      break
    }

    default:
      if (message) {
        copilotLiveStatus.set(message)
      }
      break
  }
}
