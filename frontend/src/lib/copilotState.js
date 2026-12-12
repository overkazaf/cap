import { writable, get } from 'svelte/store'
import './locales/copilot.js'
import { locale, translate } from './i18n.js'
import { navigate } from './navigation.js'
import { toast } from './toast.js'
import { activeRECase } from './notebookState.js'
import {
  aiConfig,
  activeAIProfile,
  setAIConfigSnapshot,
  normalizeCopilotMaxSteps,
  AI_COPILOT_DEFAULT_MAX_STEPS,
} from './aiState.js'
import { state as captureState } from './captureState.js'
import { openFridaStudio } from './fridaState.js'
import { activeTargetPlatform } from './platformWorkflow.js'
import {
  aiDrawerFullscreen,
  openSwarmExpandedPane,
  closeSwarmExpandedPane,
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

const STORAGE_MAX_STEPS_KEY = 'cap.copilot.maxSteps'
const STORAGE_SHOW_THINKING_KEY = 'cap.copilot.showThinking'
const MAX_LIVE_THINKING_CHARS = 24000

function safeStorageGet(key) {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage.getItem(key)
    }
  } catch (_) {}
  return null
}

function safeStorageSet(key, val) {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(key, String(val))
    }
  } catch (_) {}
}

function readInitialMaxSteps() {
  const fromCfg = get(aiConfig)?.copilot_max_steps
  if (fromCfg !== undefined && fromCfg !== null && fromCfg !== 0) {
    return normalizeCopilotMaxSteps(fromCfg)
  }
  const saved = safeStorageGet(STORAGE_MAX_STEPS_KEY)
  if (saved !== null && saved !== '') {
    return normalizeCopilotMaxSteps(saved)
  }
  return AI_COPILOT_DEFAULT_MAX_STEPS
}

function readInitialShowThinking() {
  const saved = safeStorageGet(STORAGE_SHOW_THINKING_KEY)
  if (saved === 'false') return false
  if (saved === 'true') return true
  const fromCfg = get(aiConfig)?.copilot_show_thinking
  return typeof fromCfg === 'boolean' ? fromCfg : true
}

// Primary Copilot Session & Live Status Stores
export const copilotSession = writable(newEmptyCopilotSession())
export const copilotRunning = writable(false)
export const copilotLiveStatus = writable('')
export const copilotLiveToolSteps = writable([])
export const copilotContextModule = writable('flows')
export const copilotSelectedFlowId = writable('')

// Configurable Loop Budget & Live Reasoning Stream Stores
export const copilotMaxSteps = writable(readInitialMaxSteps())
export const copilotShowThinking = writable(readInitialShowThinking())
export const copilotLiveRound = writable(0)
export const copilotLiveMaxSteps = writable(readInitialMaxSteps())
export const copilotLiveThinking = writable('')
export const copilotLiveTimeline = writable([])
export const copilotLiveStartedAt = writable(0)
export const copilotLiveActiveTool = writable('')

// Keep Copilot loop & thinking preferences synced whenever backend aiConfig refreshes.
let hasSyncedAIConfig = false
aiConfig.subscribe(($cfg) => {
  if (!$cfg || typeof $cfg !== 'object') return
  if (!hasSyncedAIConfig) {
    hasSyncedAIConfig = true
    // Only overwrite localStorage defaults once backend snapshot has profiles or non-default settings;
    // on initial mount refreshAIConfig() updates aiConfig cleanly.
  }
  if ($cfg.copilot_max_steps !== undefined && $cfg.copilot_max_steps !== 0) {
    const norm = normalizeCopilotMaxSteps($cfg.copilot_max_steps)
    copilotMaxSteps.set(norm)
    safeStorageSet(STORAGE_MAX_STEPS_KEY, norm)
  }
  if (typeof $cfg.copilot_show_thinking === 'boolean') {
    copilotShowThinking.set($cfg.copilot_show_thinking)
    safeStorageSet(STORAGE_SHOW_THINKING_KEY, $cfg.copilot_show_thinking ? 'true' : 'false')
  }
})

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
let timelineEntrySeq = 0
let lastThinkingRound = 0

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

export function formatToolArgsSummary(args) {
  if (!args || typeof args !== 'object') return ''
  const entries = Object.entries(args).filter(([, v]) => v !== undefined && v !== null && v !== '')
  if (entries.length === 0) return ''
  entries.sort(([a], [b]) => a.localeCompare(b))
  const parts = []
  for (const [k, v] of entries.slice(0, 3)) {
    let str
    if (typeof v === 'string') {
      const clean = v.trim()
      str = `"${clean.length > 34 ? clean.slice(0, 34) + '…' : clean}"`
    } else {
      try {
        const s = JSON.stringify(v)
        str = s.length > 34 ? s.slice(0, 34) + '…' : s
      } catch (_) {
        str = String(v)
      }
    }
    parts.push(`${k}=${str}`)
  }
  const suffix = entries.length > 3 ? ` (+${entries.length - 3})` : ''
  return parts.join(' · ') + suffix
}

export function normalizeCopilotReasoningStep(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const round = toNonNegInt(raw.round, fallbackIndex + 1)
  const thought = typeof raw.thought === 'string' ? raw.thought.trim() : ''
  const thinking = typeof raw.thinking === 'string' ? raw.thinking.trim() : ''
  const tool = typeof raw.tool === 'string' ? raw.tool.trim() : ''
  const argsSummary = typeof raw.args_summary === 'string' ? raw.args_summary.trim() : ''
  const resultSummary = typeof raw.result_summary === 'string' ? raw.result_summary.trim() : ''
  const status = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : 'done'
  const durationMs = toNonNegInt(raw.duration_ms, 0)
  if (!thought && !thinking && !tool) return null
  return {
    round,
    thought,
    thinking,
    tool,
    args_summary: argsSummary,
    result_summary: resultSummary,
    status: status || 'done',
    duration_ms: durationMs,
  }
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
  const reasoningSteps = Array.isArray(raw.reasoning_steps)
    ? raw.reasoning_steps.map((rs, idx) => normalizeCopilotReasoningStep(rs, idx)).filter(Boolean)
    : []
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
    reasoning_steps: reasoningSteps,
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

export async function setCopilotMaxSteps(value) {
  const norm = normalizeCopilotMaxSteps(value)
  copilotMaxSteps.set(norm)
  safeStorageSet(STORAGE_MAX_STEPS_KEY, norm)
  const api = appApi()
  if (api?.UpdateAISettings) {
    try {
      const updated = await api.UpdateAISettings({ copilot_max_steps: norm })
      if (updated && typeof updated === 'object') {
        setAIConfigSnapshot(updated)
      }
    } catch (_) {}
  }
  return norm
}

export async function setCopilotShowThinking(enabled) {
  const flag = Boolean(enabled)
  copilotShowThinking.set(flag)
  safeStorageSet(STORAGE_SHOW_THINKING_KEY, flag ? 'true' : 'false')
  const api = appApi()
  if (api?.UpdateAISettings) {
    try {
      const updated = await api.UpdateAISettings({ copilot_show_thinking: flag })
      if (updated && typeof updated === 'object') {
        setAIConfigSnapshot(updated)
      }
    } catch (_) {}
  }
  return flag
}

function resetLiveCopilotBuffers(keepStatus = false) {
  copilotRunning.set(false)
  if (!keepStatus) {
    copilotLiveStatus.set('')
  }
  copilotLiveToolSteps.set([])
  copilotLiveRound.set(0)
  copilotLiveThinking.set('')
  copilotLiveTimeline.set([])
  copilotLiveStartedAt.set(0)
  copilotLiveActiveTool.set('')
  lastThinkingRound = 0
}

function appendLiveThinkingText(delta, round = 0) {
  if (!delta) return
  copilotLiveThinking.update((prev) => {
    let next = prev || ''
    if (round > 0 && lastThinkingRound > 0 && round !== lastThinkingRound && next.trim()) {
      next += `\n\n── R${round} ──\n`
    }
    if (round > 0) {
      lastThinkingRound = round
    }
    next += delta
    if (next.length > MAX_LIVE_THINKING_CHARS) {
      next = '…' + next.slice(next.length - MAX_LIVE_THINKING_CHARS)
    }
    return next
  })
}

function upsertTimelineThought(list, round, thought) {
  const items = Array.isArray(list) ? [...list] : []
  if (!thought) return items
  // Attach to an existing step entry for this round that doesn't have a thought yet, or update if same round without tool.
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (it.kind === 'step' && it.round === round && !it.tool) {
      items[i] = { ...it, thought }
      return items
    }
  }
  items.push({
    id: `tl_${++timelineEntrySeq}`,
    kind: 'step',
    round: round || 1,
    thought,
    tool: '',
    argsSummary: '',
    status: 'thinking',
    summary: '',
    output: '',
    durationMs: 0,
  })
  return items
}

function upsertTimelineToolCall(list, round, step) {
  const items = Array.isArray(list) ? [...list] : []
  if (!step) return items
  const argsSummary = formatToolArgsSummary(step.args)
  // Attach tool to the latest thought entry for this round if it has no tool yet.
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (it.kind === 'step' && (!round || it.round === round) && !it.tool) {
      items[i] = {
        ...it,
        round: round || it.round || 1,
        tool: step.tool,
        argsSummary,
        status: 'running',
      }
      return items
    }
  }
  items.push({
    id: `tl_${++timelineEntrySeq}`,
    kind: 'step',
    round: round || 1,
    thought: '',
    tool: step.tool,
    argsSummary,
    status: 'running',
    summary: '',
    output: '',
    durationMs: 0,
  })
  return items
}

function upsertTimelineToolDone(list, round, step) {
  const items = Array.isArray(list) ? [...list] : []
  if (!step) return items
  const argsSummary = formatToolArgsSummary(step.args)
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (it.kind === 'step' && it.tool === step.tool && it.status === 'running') {
      items[i] = {
        ...it,
        round: round || it.round || 1,
        argsSummary: argsSummary || it.argsSummary,
        status: step.status || 'done',
        summary: step.summary || '',
        output: step.output || '',
        durationMs: toNonNegInt(step.duration_ms, 0),
      }
      return items
    }
  }
  // Handle immediate tool_done (e.g. loop_guard or unknown tool) attached to current round thought if present.
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (it.kind === 'step' && round > 0 && it.round === round && !it.tool) {
      items[i] = {
        ...it,
        tool: step.tool,
        argsSummary,
        status: step.status || 'done',
        summary: step.summary || '',
        output: step.output || '',
        durationMs: toNonNegInt(step.duration_ms, 0),
      }
      return items
    }
  }
  items.push({
    id: `tl_${++timelineEntrySeq}`,
    kind: 'step',
    round: round || 1,
    thought: '',
    tool: step.tool,
    argsSummary,
    status: step.status || 'done',
    summary: step.summary || '',
    output: step.output || '',
    durationMs: toNonNegInt(step.duration_ms, 0),
  })
  return items
}

function upsertTimelineNudge(list, round, note, ackMessage = '', acknowledged = false) {
  const items = Array.isArray(list) ? [...list] : []
  const cleanNote = String(note || '').trim()
  if (!cleanNote) return items
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (it.kind === 'nudge' && it.note === cleanNote && !it.acknowledged) {
      items[i] = {
        ...it,
        round: round || it.round,
        ackMessage: ackMessage || it.ackMessage,
        acknowledged: acknowledged || it.acknowledged,
      }
      return items
    }
  }
  items.push({
    id: `tl_nudge_${++timelineEntrySeq}`,
    kind: 'nudge',
    round: round || get(copilotLiveRound) || 1,
    note: cleanNote,
    ackMessage,
    acknowledged,
  })
  return items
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

  const collapseFullscreenOverlays = () => {
    aiDrawerFullscreen.set(false)
    closeSwarmExpandedPane()
  }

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
          collapseFullscreenOverlays()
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
          collapseFullscreenOverlays()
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
        collapseFullscreenOverlays()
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
          collapseFullscreenOverlays()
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
        let handledNav = false
        if (typeof callbacks.onCheckFrida === 'function') {
          await callbacks.onCheckFrida({ package_name: packageName, mode })
          handledNav = true
        }
        if (!callbacks.skipNavigate) {
          collapseFullscreenOverlays()
          if (!handledNav) {
            openFridaStudio({ target: packageName, mode })
          } else {
            navigate('frida')
          }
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
  const targetPlatform = String(
    req.target_platform !== undefined ? req.target_platform : get(activeTargetPlatform) || ''
  ).trim()
  const maxSteps =
    req.max_steps !== undefined && req.max_steps !== 0
      ? normalizeCopilotMaxSteps(req.max_steps)
      : get(copilotMaxSteps)

  const payload = {
    case_id: targetCaseId,
    module: mod,
    message: cleanMessage,
    target_platform: targetPlatform,
    selected_flow_id: selectedFlowId,
    device_serial: deviceSerial,
    profile_id: profileId,
    locale: activeLoc,
    max_steps: maxSteps,
  }

  // Optimistically append user message so conversation feels responsive immediately
  const optimisticId = `optimistic_user_${++optimisticMsgSeq}_${Date.now()}`
  const optimisticUserMsg = {
    id: optimisticId,
    role: 'user',
    module: mod,
    content: cleanMessage,
    thinking: '',
    reasoning_steps: [],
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
  copilotLiveRound.set(1)
  copilotLiveMaxSteps.set(maxSteps)
  copilotLiveThinking.set('')
  copilotLiveTimeline.set([])
  copilotLiveStartedAt.set(Date.now())
  copilotLiveActiveTool.set('')
  lastThinkingRound = 0
  copilotLiveStatus.set(translate('copilot.live.thinking'))

  try {
    const rawReply = await api.SendAICopilotMessage(payload)
    const reply = normalizeCopilotMessage(rawReply)
    if (reply) {
      copilotSession.update((prev) => mergeAssistantReplyIntoSession(prev, reply, targetCaseId))
    }
    resetLiveCopilotBuffers(false)

    if (reply) {
      await autoApplySafeMessageActions(reply, {
        ...callbacks,
        caseId: targetCaseId,
      })
    }
    return reply
  } catch (err) {
    resetLiveCopilotBuffers(false)
    throw err
  }
}

/**
 * Sends a live mid-run steering note ("nudge") to an active Cipher turn
 * without cancelling or interrupting ongoing analysis.
 */
export async function nudgeAICopilot(caseId, rawNote) {
  const cleanNote = String(rawNote || '').trim()
  if (!cleanNote) return false
  const api = appApi()
  if (!api?.NudgeAICopilot) {
    return false
  }
  const targetId = resolveCaseId(caseId)
  try {
    const accepted = Boolean(await api.NudgeAICopilot(targetId, cleanNote))
    if (accepted) {
      const displayNote = cleanNote.replace(/^\[wrap_up\]\s*/i, '').trim() || cleanNote
      copilotLiveTimeline.update((list) =>
        upsertTimelineNudge(list, get(copilotLiveRound) || 1, displayNote, '', false)
      )
    }
    return accepted
  } catch (_) {
    return false
  }
}

/**
 * Cancels an in-flight Copilot turn for the active case.
 */
export async function cancelAICopilot(caseId) {
  const api = appApi()
  if (!api?.CancelAICopilot) {
    resetLiveCopilotBuffers(false)
    return false
  }
  const targetId = resolveCaseId(caseId)
  try {
    const cancelled = Boolean(await api.CancelAICopilot(targetId))
    resetLiveCopilotBuffers(false)
    return cancelled
  } catch (_) {
    resetLiveCopilotBuffers(false)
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
  resetLiveCopilotBuffers(false)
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
  const thought = typeof ev.thought === 'string' ? ev.thought.trim() : ''
  const thinkingDelta = typeof ev.thinking_delta === 'string' ? ev.thinking_delta : ''
  const round = toNonNegInt(ev.round, 0)
  const hasMaxSteps = ev.max_steps !== undefined && ev.max_steps !== null && Number(ev.max_steps) !== 0
  const maxSteps = hasMaxSteps ? normalizeCopilotMaxSteps(ev.max_steps) : null
  const toolStep = ev.tool_step ? normalizeCopilotToolStep(ev.tool_step) : null

  if (round > 0) {
    copilotLiveRound.set(round)
  }
  if (maxSteps !== null) {
    copilotLiveMaxSteps.set(maxSteps)
  }

  const ensureStarted = () => {
    if (!get(copilotLiveStartedAt)) {
      copilotLiveStartedAt.set(Date.now())
    }
  }

  switch (phase) {
    case 'thinking': {
      copilotRunning.set(true)
      ensureStarted()
      copilotLiveActiveTool.set('')
      copilotLiveStatus.set(message || translate('copilot.live.thinking'))
      break
    }

    case 'thinking_delta': {
      copilotRunning.set(true)
      ensureStarted()
      if (thinkingDelta) {
        appendLiveThinkingText(thinkingDelta, round)
      }
      break
    }

    case 'thought': {
      copilotRunning.set(true)
      ensureStarted()
      if (thinkingDelta) {
        appendLiveThinkingText(thinkingDelta, round)
      }
      if (thought) {
        copilotLiveTimeline.update((list) => upsertTimelineThought(list, round || get(copilotLiveRound) || 1, thought))
        copilotLiveStatus.set(thought)
      }
      break
    }

    case 'nudge': {
      copilotRunning.set(true)
      ensureStarted()
      const displayNote = thought.replace(/^\[wrap_up\]\s*/i, '').trim() || thought
      if (displayNote) {
        copilotLiveTimeline.update((list) =>
          upsertTimelineNudge(list, round || get(copilotLiveRound) || 1, displayNote, message, true)
        )
      }
      if (message) {
        copilotLiveStatus.set(message)
      }
      break
    }

    case 'tool_call': {
      copilotRunning.set(true)
      ensureStarted()
      if (toolStep) {
        const runningStep = { ...toolStep, status: 'running' }
        copilotLiveActiveTool.set(runningStep.tool)
        copilotLiveToolSteps.update((list) => upsertLiveToolStep(list, runningStep))
        copilotLiveTimeline.update((list) =>
          upsertTimelineToolCall(list, round || get(copilotLiveRound) || 1, runningStep)
        )
        copilotLiveStatus.set(
          message || translate('copilot.live.toolCall', { tool: runningStep.tool })
        )
      } else if (message) {
        copilotLiveStatus.set(message)
      }
      break
    }

    case 'tool_done': {
      copilotLiveActiveTool.set('')
      if (toolStep) {
        copilotLiveToolSteps.update((list) => upsertLiveToolStep(list, toolStep))
        copilotLiveTimeline.update((list) =>
          upsertTimelineToolDone(list, round || get(copilotLiveRound) || 1, toolStep)
        )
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

      resetLiveCopilotBuffers(false)

      if (normalizedReply) {
        void autoApplySafeMessageActions(normalizedReply, {
          ...callbacks,
          caseId: evCaseId || activeCaseId,
        })
      }
      break
    }

    case 'error': {
      resetLiveCopilotBuffers(true)
      copilotLiveStatus.set(message || '')
      break
    }

    case 'cancelled': {
      resetLiveCopilotBuffers(false)
      break
    }

    default:
      if (message) {
        copilotLiveStatus.set(message)
      }
      break
  }
}
