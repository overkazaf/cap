import { writable, get } from 'svelte/store'
import './locales/aiSwarm.js'
import { activeRECase } from './notebookState.js'
import { locale, translate } from './i18n.js'
import { normalizeCuratedContext, normalizeHandoffHistoryItem } from './stageHandoffState.js'
import {
  normalizeIntelItem,
  normalizeIntelPolicy,
  registerOneShotSwarmBridge,
  shouldPreserveRunningSwarmSession,
} from './intelState.js'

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
export const SWARM_MILESTONES = [
  'static_mapped',
  'dynamic_captured',
  'algo_reproduced',
  'parity_verified',
  'service_deployed',
]
export const SWARM_STEP_OPTIONS = [12, 30, 60, 100, 200]
export const SWARM_STEPS_UNLIMITED = -1
export const SWARM_ROUNDS_UNLIMITED = -1
export const SWARM_CONCURRENCY_OPTIONS = [2, 3, 4]
export const SWARM_EXEC_MODES = ['oneshot', 'adaptive', 'staged', 'concurrent']
export const SWARM_GATE_STATUSES = ['ready', 'waiting', 'satisfied', 'blocked']
export const SWARM_REPORTER_INTERVALS = [30, 45, 60, 120]
export const SWARM_BLACKBOARD_KINDS = [
  'symbol',
  'endpoint',
  'crypto',
  'crypto_key',
  'hook',
  'hook_finding',
  'parity',
  'gateway',
  'deploy',
  'finding',
]
export const SWARM_4D_PAPER_URL =
  'https://overkazaf.github.io/blogs/posts/llm-deobfuscation-quarkslab-four-dimensional-framework/'
export const SWARM_AUDIT_DIMENSIONS = [
  'reasoning_depth',
  'pattern_recognition',
  'noise_filtering',
  'context_integration',
]
export const SWARM_FIXATION_SIGNAL_CODES = [
  'confidence_inflation',
  'contradiction_blindness',
  'echo_chamber',
  'premature_lockin',
  'artifact_claim_drift',
]
export const SWARM_HYPOTHESIS_STATUSES = [
  'proposed',
  'testing',
  'verified',
  'falsified',
  'superseded',
]
export const SWARM_ARCHIVE_CATEGORIES = [
  'static',
  'dynamic',
  'algorithm',
  'deployment',
  'verification',
  'report',
]

const ROLE_META_MAP = new Map(SWARM_ROLES.map((r) => [r.id, r]))
const MILESTONE_KEY_SET = new Set(SWARM_MILESTONES)
const EXEC_MODE_SET = new Set(SWARM_EXEC_MODES)
const GATE_STATUS_SET = new Set(SWARM_GATE_STATUSES)
const AUDIT_DIM_SET = new Set(SWARM_AUDIT_DIMENSIONS)
const HYPOTHESIS_STATUS_SET = new Set(SWARM_HYPOTHESIS_STATUSES)
const ARCHIVE_CATEGORY_SET = new Set(SWARM_ARCHIVE_CATEGORIES)
const LANE_PRECONDITION_STATUSES = new Set(['waiting_deps', 'blocked_deps'])
const ACTIVE_SESSION_STATUSES = new Set(['started', 'running', 'synthesizing'])
const ACTIVE_EVENT_PHASES = new Set([
  'started',
  'schedule_decision',
  'agent_started',
  'agent_thinking',
  'agent_tool_start',
  'agent_tool_done',
  'agent_done',
  'synthesizing',
  'round_started',
  'compacted',
  'retrying',
  'milestone_updated',
  'steering_injected',
  'fixation_alert',
  'intel_scout',
  'intel_found',
])
const TERMINAL_EVENT_PHASES = new Set(['completed', 'paused', 'cancelled', 'error'])

export function normalizeExecutionMode(raw, fallback = 'adaptive') {
  const clean = String(raw || '').trim().toLowerCase()
  if (EXEC_MODE_SET.has(clean)) return clean
  return EXEC_MODE_SET.has(fallback) ? fallback : 'adaptive'
}

export function normalizeGateStatus(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  return GATE_STATUS_SET.has(clean) ? clean : ''
}

export function isLaneWaitingDeps(lane) {
  return Boolean(lane && lane.status === 'waiting_deps')
}

export function isLaneBlockedDeps(lane) {
  return Boolean(lane && lane.status === 'blocked_deps')
}

export function isLaneDepHeld(lane) {
  return Boolean(lane && LANE_PRECONDITION_STATUSES.has(lane.status))
}

export function newIdleSwarmSession(caseId = '', caseName = '') {
  return {
    id: '',
    case_id: String(caseId || '').trim(),
    case_name: String(caseName || '').trim(),
    goal: '',
    role_tasks: {},
    execution_mode: 'adaptive',
    max_concurrency: 4,
    max_steps_per_agent: SWARM_STEPS_UNLIMITED,
    infinite_mode: true,
    current_round: 1,
    max_rounds: SWARM_ROUNDS_UNLIMITED,
    compaction_count: 0,
    working_memory: normalizeWorkingMemory(null, { allowNull: false }),
    milestones: normalizeMilestones(null),
    steering_history: [],
    handoff_history: [],
    intel_policy: null,
    intel_leads: [],
    conversation: [],
    pending_questions: [],
    reporter_enabled: true,
    reporter_interval_sec: 45,
    reporter_profile_id: '',
    progress_reports: [],
    target_apk: '',
    package_name: '',
    target_so: '',
    device_serial: '',
    skill_ids: [],
    synthesis_profile_id: '',
    status: 'idle',
    lanes: [],
    blackboard: [],
    hypotheses: [],
    last_audit: null,
    archive_path: '',
    synthesis: null,
    total_prompt_tokens: 0,
    total_completion_tokens: 0,
    total_tokens: 0,
    elapsed_ms: 0,
    last_error: '',
    created_at: '',
    updated_at: '',
  }
}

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

export function getDefaultRerunRolesForPhase(phase, availableRoleIds = SWARM_ROLE_IDS) {
  const p = Number.isFinite(Number(phase)) ? Math.round(Number(phase)) : 1
  let defaults
  let fallback
  if (p <= 1) {
    defaults = ['dynamic-debugger', 'algo-restorer', 'service-deployer']
    fallback = ['static-analyst']
  } else if (p === 2) {
    defaults = ['algo-restorer', 'service-deployer']
    fallback = ['dynamic-debugger']
  } else if (p === 3) {
    defaults = ['algo-restorer', 'service-deployer']
    fallback = ['algo-restorer']
  } else {
    defaults = ['service-deployer']
    fallback = ['service-deployer']
  }

  const validAvailable = Array.isArray(availableRoleIds)
    ? availableRoleIds.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
    : []
  if (validAvailable.length === 0) {
    return [...defaults]
  }
  const availSet = new Set(validAvailable)
  const matched = defaults.filter((r) => availSet.has(r))
  if (matched.length > 0) return matched
  const fallbackMatched = fallback.filter((r) => availSet.has(r))
  return fallbackMatched.length > 0 ? fallbackMatched : [...defaults]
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

export function clampReporterInterval(value, fallback = 45) {
  if (value === null || value === undefined || value === '') return fallback
  const n = Number(value)
  if (!Number.isFinite(n) || n < 1) return fallback
  return Math.min(600, Math.max(10, Math.round(n)))
}

// ==================== Reactive Stores ====================

const DRAWER_FULLSCREEN_STORAGE_KEY = 'cap.ui.aiDrawerFullscreen'

function readStoredBool(key, fallback = false) {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return fallback
    const raw = window.localStorage.getItem(key)
    if (raw === 'true') return true
    if (raw === 'false') return false
    return fallback
  } catch (_) {
    return fallback
  }
}

function createPersistentBoolStore(key, fallback = false) {
  const store = writable(readStoredBool(key, fallback))
  return {
    subscribe: store.subscribe,
    set(val) {
      const next = Boolean(val)
      store.set(next)
      try {
        if (typeof window !== 'undefined' && window.localStorage) {
          window.localStorage.setItem(key, next ? 'true' : 'false')
        }
      } catch (_) {}
    },
    update(fn) {
      store.update((cur) => {
        const next = Boolean(fn(cur))
        try {
          if (typeof window !== 'undefined' && window.localStorage) {
            window.localStorage.setItem(key, next ? 'true' : 'false')
          }
        } catch (_) {}
        return next
      })
    },
  }
}

export const aiDrawerFullscreen = createPersistentBoolStore(DRAWER_FULLSCREEN_STORAGE_KEY, false)
export const aiSwarmExpandedPane = writable(null)
export const aiSwarmSession = writable(null)
export const aiSwarmRunning = writable(false)
export const aiSwarmLiveMessage = writable('')
export const aiSwarmLiveEvent = writable(null)
export const aiSwarmActiveRoleFilter = writable('all')
export const aiSwarmPhase = writable('')
export const aiSwarmActiveCaseId = writable('')
export const aiSwarmSessionsList = writable([])
export const aiSwarmLaneActivity = writable({})
export const aiSwarmArchive = writable(null)
export const aiSwarmDigest = writable(null)
export const aiSwarmDistilling = writable(false)
export const aiSwarmPrefillGoal = writable('')

const VALID_EXPANDED_PANE_TYPES = new Set([
  'lane',
  'briefing',
  'blackboard',
  'synthesis',
  'audit',
  'graph',
  'memory',
])

export function openSwarmExpandedPane(pane) {
  if (!pane || typeof pane !== 'object') {
    aiSwarmExpandedPane.set(null)
    return
  }
  const type = String(pane.type || '').trim()
  if (!VALID_EXPANDED_PANE_TYPES.has(type)) {
    aiSwarmExpandedPane.set(null)
    return
  }
  if (type === 'lane') {
    const role = String(pane.role || '').trim()
    if (!role || !ROLE_META_MAP.has(role)) return
    aiSwarmExpandedPane.set({ type: 'lane', role })
    return
  }
  aiSwarmExpandedPane.set({ type })
}

export function closeSwarmExpandedPane() {
  aiSwarmExpandedPane.set(null)
}

export function isSwarmPaneExpanded(current, target) {
  if (!current || !target || current.type !== target.type) return false
  if (current.type === 'lane') {
    return current.role === target.role
  }
  return true
}

export function toggleSwarmExpandedPane(pane) {
  if (isSwarmPaneExpanded(get(aiSwarmExpandedPane), pane)) {
    closeSwarmExpandedPane()
  } else {
    openSwarmExpandedPane(pane)
  }
}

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
  const roundNum =
    typeof ev === 'object' &&
    Number.isFinite(Number(ev.round ?? ev.current_round ?? ev.session?.current_round)) &&
    Number(ev.round ?? ev.current_round ?? ev.session?.current_round) > 0
      ? Math.round(Number(ev.round ?? ev.current_round ?? ev.session?.current_round))
      : 0
  const compactionCount =
    typeof ev === 'object' &&
    Number.isFinite(Number(ev.compactionCount ?? ev.compaction_count ?? ev.count)) &&
    Number(ev.compactionCount ?? ev.compaction_count ?? ev.count) > 0
      ? Math.round(Number(ev.compactionCount ?? ev.compaction_count ?? ev.count))
      : 0
  const retryAttempt =
    typeof ev === 'object' &&
    Number.isFinite(Number(ev.retryAttempt ?? ev.retry_attempt ?? ev.attempt ?? ev.retry_count ?? ev.count)) &&
    Number(ev.retryAttempt ?? ev.retry_attempt ?? ev.attempt ?? ev.retry_count ?? ev.count) > 0
      ? Math.round(Number(ev.retryAttempt ?? ev.retry_attempt ?? ev.attempt ?? ev.retry_count ?? ev.count))
      : 0
  const milestoneKey =
    typeof ev === 'object' ? String(ev.milestone ?? ev.milestone_key ?? '').trim().toLowerCase() : ''
  const milestoneStatusRaw =
    typeof ev === 'object' ? String(ev.milestoneStatus ?? ev.milestone_status ?? ev.status ?? '').trim() : ''
  const steeringRole =
    typeof ev === 'object' ? String(ev.steering?.role ?? ev.role ?? '').trim() : ''

  if (phase === 'schedule_decision') {
    const cleanedDetail = rawMsg.replace(/^(?:Scheduler\s*:\s*|调度决策\s*[：:]\s*)/i, '').trim()
    if (cleanedDetail) {
      return tr('aiSwarm.live.scheduleDecision', { detail: cleanedDetail })
    }
    return tr('aiSwarm.live.scheduleDecisionFallback')
  }

  if (phase === 'round_started') {
    const roundMatch = rawMsg.match(/Round\s+#?(\d+)/i)
    const r = roundNum || (roundMatch ? Number(roundMatch[1]) : 1)
    return tr('aiSwarm.live.roundStarted', { round: Math.max(1, r) })
  }

  if (phase === 'compacted') {
    const countMatch = rawMsg.match(/(?:#|x|×|第\s*)(\d+)/i)
    const c = compactionCount || (countMatch ? Number(countMatch[1]) : 1)
    return tr('aiSwarm.live.compacted', { count: Math.max(1, c) })
  }

  if (phase === 'retrying') {
    const attemptMatch = rawMsg.match(/(?:retry|attempt|#|第\s*)\s*#?(\d+)/i)
    const a = retryAttempt || (attemptMatch ? Number(attemptMatch[1]) : 1)
    return tr('aiSwarm.live.retrying', { attempt: Math.max(1, a) })
  }

  if (phase === 'milestone_updated') {
    if (milestoneKey && MILESTONE_KEY_SET.has(milestoneKey)) {
      const normStatus = normalizeMilestoneStatus(milestoneStatusRaw)
      return tr('aiSwarm.live.milestoneUpdated', {
        stage: tr(`aiSwarm.milestones.${milestoneKey}`),
        status: tr(`aiSwarm.milestoneStatus.${normStatus}`),
      })
    }
    return tr('aiSwarm.live.milestonesSynced')
  }

  if (phase === 'steering_injected') {
    if (steeringRole && ROLE_META_MAP.has(steeringRole)) {
      const meta = getSwarmRoleMeta(steeringRole)
      return tr('aiSwarm.live.steeringInjectedRole', { role: tr(meta.shortKey) })
    }
    return tr('aiSwarm.live.steeringInjected')
  }

  if (phase === 'fixation_alert') {
    const rawDetail = rawMsg || (typeof ev === 'object' ? String(ev.fixation_signal?.detail || '').trim() : '')
    const cleanedDetail = rawDetail
      .replace(
        /^(?:(?:Anti-)?Fixation\s+alert(?:\s*\([^)]*\))?\s*:\s*|Narrative\s+fixation(?:\s+alert)?(?:\s*\([^)]*\))?\s*:\s*|反叙事固着预警(?:[（(][^）)]*[）)])?\s*[：:]\s*)/i,
        '',
      )
      .trim()
    if (role && ROLE_META_MAP.has(role)) {
      const meta = getSwarmRoleMeta(role)
      const roleLabel = tr(meta.shortKey)
      if (cleanedDetail) {
        return tr('aiSwarm.live.fixationAlertRoleDetail', { role: roleLabel, detail: cleanedDetail })
      }
      return tr('aiSwarm.live.fixationAlertRole', { role: roleLabel })
    }
    if (cleanedDetail) {
      return tr('aiSwarm.live.fixationAlertDetail', { detail: cleanedDetail })
    }
    return tr('aiSwarm.live.fixationAlertFallback')
  }

  if (phase === 'progress_report') {
    const reportObj =
      typeof ev === 'object' && ev.report && typeof ev.report === 'object' ? ev.report : null
    const seqVal = Number(reportObj?.seq ?? ev.seq)
    const seq = Number.isFinite(seqVal) && seqVal > 0 ? Math.round(seqVal) : 1
    const pctVal = Number(reportObj?.progress_pct ?? ev.progress_pct)
    const pct = Number.isFinite(pctVal) ? Math.min(100, Math.max(0, Math.round(pctVal))) : 0
    const headline = String(reportObj?.headline || ev.headline || rawMsg || '').trim()
    if (headline) {
      return tr('aiSwarm.live.progressReport', { seq, pct, headline })
    }
    return tr('aiSwarm.live.progressReportBrief', { seq, pct })
  }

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

  if (phase === 'blackboard_updated') {
    if (entryTitle) {
      return tr('aiSwarm.live.blackboardUpdated', { title: entryTitle })
    }
    return tr('aiSwarm.live.blackboardUpdatedFallback')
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

    const roundFallback = rawMsg.match(/^Round\s+#?(\d+)\b/i)
    if (roundFallback) return tr('aiSwarm.live.roundStarted', { round: Number(roundFallback[1]) || 1 })

    const compactFallback = rawMsg.match(/^Context\s+(?:auto-)?compacted(?:\s*\(?#?(\d+)\)?)?/i)
    if (compactFallback) {
      return tr('aiSwarm.live.compacted', { count: Number(compactFallback[1]) || 1 })
    }

    const retryFallback = rawMsg.match(/^(?:Transient provider retry|Retrying|Provider retry)\s*#?(\d+)?/i)
    if (retryFallback) {
      return tr('aiSwarm.live.retrying', { attempt: Number(retryFallback[1]) || 1 })
    }

    const schedFallback = rawMsg.match(/^(?:Scheduler\s*:\s*|调度决策\s*[：:]\s*)(.+)$/i)
    if (schedFallback) {
      return tr('aiSwarm.live.scheduleDecision', { detail: schedFallback[1].trim() })
    }

    const bbUpdatedFallback = rawMsg.match(
      /^(?:Blackboard evidence (?:validated\s*&\s*)?updated\s*:\s*|黑板证据已校验更新\s*[：:]\s*)(.+)$/i,
    )
    if (bbUpdatedFallback) {
      return tr('aiSwarm.live.blackboardUpdated', { title: bbUpdatedFallback[1].trim() })
    }

    const fixationFallback = rawMsg.match(
      /^(?:(?:Anti-)?Fixation\s+alert|Narrative\s+fixation(?:\s+alert)?|反叙事固着预警)\s*[：:]\s*(.+)$/i,
    )
    if (fixationFallback) {
      const detail = fixationFallback[1].trim()
      if (role && ROLE_META_MAP.has(role)) {
        const meta = getSwarmRoleMeta(role)
        return tr('aiSwarm.live.fixationAlertRoleDetail', { role: tr(meta.shortKey), detail })
      }
      return tr('aiSwarm.live.fixationAlertDetail', { detail })
    }

    if (/^Live steering injected\b/i.test(rawMsg)) return tr('aiSwarm.live.steeringInjected')
    if (/^Milestones?\s+updated\b/i.test(rawMsg)) return tr('aiSwarm.live.milestonesSynced')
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

function toCleanStringList(arr) {
  if (!Array.isArray(arr)) return []
  return arr.map((s) => String(s || '').trim()).filter(Boolean)
}

function mergeUniqueStrings(base, extra, cap = 40) {
  const out = []
  const seen = new Set()
  for (const item of [...toCleanStringList(base), ...toCleanStringList(extra)]) {
    const key = item.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(item)
    if (out.length >= cap) break
  }
  return out
}

export function normalizeMilestoneStatus(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  if (clean === 'verified' || clean === 'done' || clean === 'completed' || clean === 'passed') {
    return 'verified'
  }
  if (clean === 'running' || clean === 'active' || clean === 'in_progress') {
    return 'running'
  }
  if (clean === 'gap' || clean === 'failed' || clean === 'blocked' || clean === 'missing') {
    return 'gap'
  }
  return 'pending'
}

export function normalizeMilestones(raw) {
  const result = {}
  const src = raw && typeof raw === 'object' ? raw : {}
  for (const key of SWARM_MILESTONES) {
    result[key] = normalizeMilestoneStatus(src[key])
  }
  return result
}

export function normalizeWorkingMemory(raw, { allowNull = false } = {}) {
  if (!raw || typeof raw !== 'object') {
    if (allowNull) return null
    return {
      summary: '',
      confirmed_facts: [],
      rejected_hypotheses: [],
      artifact_paths: [],
      open_questions: [],
      compacted_up_to_step: 0,
      compaction_count: 0,
    }
  }
  return {
    summary: typeof raw.summary === 'string' ? raw.summary : '',
    confirmed_facts: toCleanStringList(raw.confirmed_facts),
    rejected_hypotheses: toCleanStringList(raw.rejected_hypotheses),
    artifact_paths: toCleanStringList(raw.artifact_paths),
    open_questions: toCleanStringList(raw.open_questions),
    compacted_up_to_step:
      Number.isFinite(Number(raw.compacted_up_to_step)) && Number(raw.compacted_up_to_step) >= 0
        ? Math.round(Number(raw.compacted_up_to_step))
        : 0,
    compaction_count:
      Number.isFinite(Number(raw.compaction_count)) && Number(raw.compaction_count) >= 0
        ? Math.round(Number(raw.compaction_count))
        : 0,
  }
}

function mergeWorkingMemory(prev, incoming) {
  const base = normalizeWorkingMemory(prev, { allowNull: false })
  if (!incoming || typeof incoming !== 'object') return base
  const inc = normalizeWorkingMemory(incoming, { allowNull: false })
  return {
    summary: inc.summary || base.summary,
    confirmed_facts: mergeUniqueStrings(base.confirmed_facts, inc.confirmed_facts, 40),
    rejected_hypotheses: mergeUniqueStrings(base.rejected_hypotheses, inc.rejected_hypotheses, 20),
    artifact_paths: mergeUniqueStrings(base.artifact_paths, inc.artifact_paths, 40),
    open_questions: mergeUniqueStrings(base.open_questions, inc.open_questions, 20),
    compacted_up_to_step: Math.max(base.compacted_up_to_step, inc.compacted_up_to_step),
    compaction_count: Math.max(base.compaction_count, inc.compaction_count),
  }
}

export function normalizeSteeringEntry(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const message = String(raw.message || '').trim()
  if (!message) return null
  const role = String(raw.role || '').trim()
  const roundVal = Number(raw.round)
  return {
    id:
      String(raw.id || '').trim() ||
      `steer-${role || 'all'}-${fallbackIndex}-${message.slice(0, 16)}`,
    role,
    message,
    round: Number.isFinite(roundVal) && roundVal >= 1 ? Math.round(roundVal) : 1,
    applied: Boolean(raw.applied),
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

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

export function normalizeBlackboardRevision(raw, fallbackRev = 0) {
  if (!raw || typeof raw !== 'object') return null
  const revNum = Number(raw.revision)
  const scoreNum = Number(raw.validation_score)
  return {
    revision: Number.isFinite(revNum) && revNum >= 0 ? Math.round(revNum) : Math.max(0, fallbackRev),
    title: typeof raw.title === 'string' ? raw.title : '',
    kind: String(raw.kind || 'finding').trim().toLowerCase() || 'finding',
    value: typeof raw.value === 'string' ? raw.value : '',
    evidence: typeof raw.evidence === 'string' ? raw.evidence : '',
    reason: typeof raw.reason === 'string' ? raw.reason : '',
    validation_summary: typeof raw.validation_summary === 'string' ? raw.validation_summary : '',
    validation_score: Number.isFinite(scoreNum)
      ? Math.min(100, Math.max(0, Math.round(scoreNum)))
      : 0,
    updated_by: typeof raw.updated_by === 'string' ? raw.updated_by.trim() : '',
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

export function normalizeBlackboardEntry(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const role = String(raw.role || '').trim()
  const title = String(raw.title || '').trim()
  const value = String(raw.value || '').trim()
  if (!title && !value) return null
  const meta = getSwarmRoleMeta(role)
  const revNum = Number(raw.revision)
  const revision = Number.isFinite(revNum) && revNum > 0 ? Math.round(revNum) : 0
  const history = Array.isArray(raw.history)
    ? raw.history.map((h, idx) => normalizeBlackboardRevision(h, idx)).filter(Boolean)
    : []
  return {
    id: String(raw.id || '').trim() || `bb-${role || 'agent'}-${fallbackIndex}-${title.slice(0, 20)}`,
    role: role || meta.id,
    model: typeof raw.model === 'string' ? raw.model : '',
    phase: Number.isFinite(Number(raw.phase)) && Number(raw.phase) > 0 ? Number(raw.phase) : meta.phase,
    kind: String(raw.kind || 'finding').trim().toLowerCase() || 'finding',
    title: title || value.slice(0, 48),
    value: value || title,
    evidence: typeof raw.evidence === 'string' ? raw.evidence : '',
    detail: typeof raw.detail === 'string' ? raw.detail : '',
    source: typeof raw.source === 'string' ? raw.source.trim() : '',
    artifact_path: typeof raw.artifact_path === 'string' ? raw.artifact_path.trim() : '',
    verified: Boolean(raw.verified),
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    revision,
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
    updated_by: typeof raw.updated_by === 'string' ? raw.updated_by.trim() : '',
    update_reason: typeof raw.update_reason === 'string' ? raw.update_reason : '',
    validation_summary: typeof raw.validation_summary === 'string' ? raw.validation_summary : '',
    previous_value: typeof raw.previous_value === 'string' ? raw.previous_value : '',
    history,
  }
}

export function normalizeBlackboardValidation(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const scoreVal = Number(src.score)
  const score = Number.isFinite(scoreVal) ? Math.min(100, Math.max(0, Math.round(scoreVal))) : 0
  const approved = Boolean(src.approved)
  const verdictRaw = String(src.verdict || '').trim().toLowerCase()
  const verdict =
    verdictRaw === 'approved' || verdictRaw === 'rejected'
      ? verdictRaw
      : approved
        ? 'approved'
        : 'rejected'
  return {
    approved,
    score,
    verdict,
    summary: typeof src.summary === 'string' ? src.summary.trim() : '',
    issues: toCleanStringList(src.issues),
    impacted_roles: Array.isArray(src.impacted_roles)
      ? src.impacted_roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
      : [],
    validator_model: typeof src.validator_model === 'string' ? src.validator_model.trim() : '',
    fallback: Boolean(src.fallback),
    prompt_tokens:
      Number.isFinite(Number(src.prompt_tokens)) && Number(src.prompt_tokens) >= 0
        ? Math.round(Number(src.prompt_tokens))
        : 0,
    completion_tokens:
      Number.isFinite(Number(src.completion_tokens)) && Number(src.completion_tokens) >= 0
        ? Math.round(Number(src.completion_tokens))
        : 0,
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
  const workingMemory = normalizeWorkingMemory(raw.working_memory, { allowNull: true })
  const compactionCount = Math.max(
    Number.isFinite(Number(raw.compaction_count)) && Number(raw.compaction_count) >= 0
      ? Math.round(Number(raw.compaction_count))
      : 0,
    workingMemory?.compaction_count || 0,
  )
  const retryCount =
    Number.isFinite(Number(raw.retry_count)) && Number(raw.retry_count) >= 0
      ? Math.round(Number(raw.retry_count))
      : 0
  const currentRound =
    Number.isFinite(Number(raw.current_round)) && Number(raw.current_round) >= 1
      ? Math.round(Number(raw.current_round))
      : 1
  const dependsOn = mergeUniqueStrings([], raw.depends_on, 12)
  const gateStatus = normalizeGateStatus(raw.gate_status)
  const gateReason = typeof raw.gate_reason === 'string' ? raw.gate_reason.trim() : ''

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
    assigned_task: typeof raw.assigned_task === 'string' ? raw.assigned_task.trim() : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'pending',
    depends_on: dependsOn,
    gate_status: gateStatus,
    gate_reason: gateReason,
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
    compaction_count: compactionCount,
    retry_count: retryCount,
    current_round: currentRound,
    working_memory: workingMemory,
    injected_context: normalizeCuratedContext(raw.injected_context),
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

export function normalizeProgressReport(raw, fallbackSeq = 1) {
  if (!raw || typeof raw !== 'object') return null
  const seqVal = Number(raw.seq)
  const seq = Number.isFinite(seqVal) && seqVal > 0 ? Math.round(seqVal) : Math.max(1, Number(fallbackSeq) || 1)
  const headline = typeof raw.headline === 'string' ? raw.headline.trim() : ''
  const overallSummary = typeof raw.overall_summary === 'string' ? raw.overall_summary.trim() : ''
  const laneDigests = {}
  if (raw.lane_digests && typeof raw.lane_digests === 'object') {
    for (const [k, v] of Object.entries(raw.lane_digests)) {
      const cleanKey = String(k || '').trim()
      const cleanVal = String(v ?? '').trim()
      if (cleanKey && cleanVal) {
        laneDigests[cleanKey] = cleanVal
      }
    }
  }
  const newBreakthroughs = toCleanStringList(raw.new_breakthroughs)
  const blockers = toCleanStringList(raw.blockers)
  const recommendedAction =
    typeof raw.recommended_action === 'string' ? raw.recommended_action.trim() : ''

  const hasContent = Boolean(
    raw.id ||
      headline ||
      overallSummary ||
      Object.keys(laneDigests).length > 0 ||
      newBreakthroughs.length > 0 ||
      blockers.length > 0 ||
      recommendedAction,
  )
  if (!hasContent) return null

  const roundVal = Number(raw.round)
  const pctVal = Number(raw.progress_pct)
  const triggerRaw = String(raw.trigger || 'timer').trim().toLowerCase()
  const trigger =
    triggerRaw === 'manual' || triggerRaw === 'round_end' ? triggerRaw : 'timer'
  const timestamp = typeof raw.timestamp === 'string' ? raw.timestamp : ''

  return {
    id: String(raw.id || '').trim() || `report-${seq}-${timestamp || '0'}`,
    seq,
    timestamp,
    round: Number.isFinite(roundVal) && roundVal >= 1 ? Math.round(roundVal) : 1,
    elapsed_ms:
      Number.isFinite(Number(raw.elapsed_ms)) && Number(raw.elapsed_ms) >= 0
        ? Number(raw.elapsed_ms)
        : 0,
    progress_pct: Number.isFinite(pctVal) ? Math.min(100, Math.max(0, Math.round(pctVal))) : 0,
    headline,
    overall_summary: overallSummary,
    lane_digests: laneDigests,
    new_breakthroughs: newBreakthroughs,
    blockers,
    recommended_action: recommendedAction,
    model: typeof raw.model === 'string' ? raw.model.trim() : '',
    fallback: Boolean(raw.fallback),
    prompt_tokens:
      Number.isFinite(Number(raw.prompt_tokens)) && Number(raw.prompt_tokens) >= 0
        ? Number(raw.prompt_tokens)
        : 0,
    completion_tokens:
      Number.isFinite(Number(raw.completion_tokens)) && Number(raw.completion_tokens) >= 0
        ? Number(raw.completion_tokens)
        : 0,
    trigger,
  }
}

export function normalizeChatMessage(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const content = String(raw.content || '').trim()
  const updatedAPK = String(raw.updated_apk || '').trim()
  const updatedDevice = String(raw.updated_device || '').trim()
  if (!content && !updatedAPK && !updatedDevice) return null
  const senderRaw = String(raw.sender || 'user').trim().toLowerCase()
  const sender = senderRaw === 'agent' || senderRaw === 'system' ? senderRaw : 'user'
  const roundVal = Number(raw.round)
  return {
    id:
      String(raw.id || '').trim() ||
      `chat-${sender}-${fallbackIndex}-${content.slice(0, 16)}`,
    sender,
    role: String(raw.role || '').trim(),
    target_roles: Array.isArray(raw.target_roles)
      ? raw.target_roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
      : [],
    content,
    updated_apk: updatedAPK,
    updated_device: updatedDevice,
    round: Number.isFinite(roundVal) && roundVal >= 1 ? Math.round(roundVal) : 1,
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

export function normalizePendingQuestion(raw) {
  if (!raw || typeof raw !== 'object') return null
  const role = String(raw.role || '').trim()
  const question = String(raw.question || '').trim()
  if (!role || !question) return null
  const kindRaw = String(raw.kind || 'blocker').trim().toLowerCase()
  const kind = kindRaw === 'ask_user' || kindRaw === 'error' ? kindRaw : 'blocker'
  return {
    role,
    title: typeof raw.title === 'string' ? raw.title.trim() : '',
    question,
    kind,
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
  }
}

function clampScore100(value, fallback = 0) {
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  return Math.min(100, Math.max(0, Math.round(n)))
}

function clampNonNegInt(value, fallback = 0) {
  const n = Number(value)
  if (!Number.isFinite(n) || n < 0) return fallback
  return Math.round(n)
}

function inferArchiveCategory(rawCategory, relPath = '') {
  const clean = String(rawCategory || '').trim().toLowerCase()
  if (ARCHIVE_CATEGORY_SET.has(clean)) return clean
  if (clean === 'algo' || clean === 'workspace') return 'algorithm'
  if (clean === 'deploy' || clean === 'bundle') return 'deployment'
  if (clean === 'reports' || clean === 'writeup' || clean === 'writeups') return 'report'
  const rel = String(relPath || '').trim().toLowerCase()
  if (rel.startsWith('01-static/')) return 'static'
  if (rel.startsWith('02-dynamic/')) return 'dynamic'
  if (rel.startsWith('03-algorithm/')) return 'algorithm'
  if (rel.startsWith('04-deployment/')) return 'deployment'
  if (rel.startsWith('verification/')) return 'verification'
  return 'report'
}

export function normalizeSwarmHypothesis(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const claim = String(raw.claim || '').trim()
  if (!claim) return null
  const role = String(raw.role || '').trim()
  const roleMeta = ROLE_META_MAP.get(role)
  const rawPhase = Number(raw.phase)
  const phase =
    Number.isFinite(rawPhase) && rawPhase > 0
      ? Math.round(rawPhase)
      : roleMeta?.phase || 0

  const rawStatus = String(raw.status || 'proposed').trim().toLowerCase()
  let status = 'proposed'
  if (HYPOTHESIS_STATUS_SET.has(rawStatus)) {
    status = rawStatus
  } else if (rawStatus === 'confirmed' || rawStatus === 'proven') {
    status = 'verified'
  } else if (rawStatus === 'rejected' || rawStatus === 'refuted' || rawStatus === 'disproved') {
    status = 'falsified'
  }

  let confidence = 0
  const rawConf = Number(raw.confidence)
  if (Number.isFinite(rawConf) && rawConf > 0) {
    const scaled = rawConf > 1 && rawConf <= 100 ? rawConf / 100 : rawConf
    confidence = Math.round(Math.min(1, Math.max(0, scaled)) * 10000) / 10000
  }

  return {
    id:
      String(raw.id || '').trim() ||
      `hyp-${phase || 0}-${role || 'swarm'}-${fallbackIndex}-${claim.slice(0, 16)}`,
    phase,
    role,
    claim,
    status,
    confidence,
    supporting_evidence: toCleanStringList(raw.supporting_evidence),
    counter_evidence: toCleanStringList(raw.counter_evidence),
    falsification_test:
      typeof raw.falsification_test === 'string' ? raw.falsification_test.trim() : '',
    backtrack_from_id:
      typeof raw.backtrack_from_id === 'string' ? raw.backtrack_from_id.trim() : '',
    created_at: typeof raw.created_at === 'string' ? raw.created_at : '',
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
  }
}

function normalizeFourDimScore(raw) {
  if (!raw || typeof raw !== 'object') return null
  const dimension = String(raw.dimension || '').trim().toLowerCase()
  if (!AUDIT_DIM_SET.has(dimension)) return null
  const score = clampScore100(raw.score, 0)
  const rawStatus = String(raw.status || '').trim().toLowerCase()
  const status =
    rawStatus === 'pass' || rawStatus === 'warn' || rawStatus === 'fail'
      ? rawStatus
      : score >= 75
        ? 'pass'
        : score >= 50
          ? 'warn'
          : 'fail'
  return {
    dimension,
    score,
    status,
    evidence: toCleanStringList(raw.evidence),
    deficits: toCleanStringList(raw.deficits),
  }
}

function normalizeFixationSignal(raw) {
  if (!raw || typeof raw !== 'object') return null
  const code = String(raw.code || '').trim().toLowerCase()
  const detail = String(raw.detail || '').trim()
  if (!code && !detail) return null
  const sevRaw = String(raw.severity || 'medium').trim().toLowerCase()
  const severity = sevRaw === 'high' || sevRaw === 'low' ? sevRaw : 'medium'
  const role = String(raw.role || '').trim()
  const roleMeta = ROLE_META_MAP.get(role)
  const rawPhase = Number(raw.phase)
  const phase =
    Number.isFinite(rawPhase) && rawPhase > 0
      ? Math.round(rawPhase)
      : roleMeta?.phase || 0
  return {
    code: code || 'fixation_signal',
    severity,
    phase,
    role,
    detail,
    remedy: typeof raw.remedy === 'string' ? raw.remedy.trim() : '',
  }
}

function normalizeArtifactCheck(raw) {
  if (!raw || typeof raw !== 'object') return null
  const path = String(raw.path || '').trim()
  if (!path) return null
  const passed = Boolean(raw.passed)
  const syntaxOK = raw.syntax_ok === undefined ? passed : Boolean(raw.syntax_ok)
  return {
    path,
    category: String(raw.category || 'workspace').trim().toLowerCase() || 'workspace',
    passed,
    syntax_ok: syntaxOK,
    placeholders: toCleanStringList(raw.placeholders),
    issues: toCleanStringList(raw.issues),
    sha256: typeof raw.sha256 === 'string' ? raw.sha256.trim() : '',
    size_bytes: clampNonNegInt(raw.size_bytes, 0),
  }
}

export function normalizeFourDimAudit(raw) {
  if (!raw || typeof raw !== 'object') return null
  const dimensions = Array.isArray(raw.dimensions)
    ? raw.dimensions.map(normalizeFourDimScore).filter(Boolean)
    : []
  const obfuscationProfile = toCleanStringList(raw.obfuscation_profile)
  const fixationSignals = Array.isArray(raw.fixation_signals)
    ? raw.fixation_signals.map(normalizeFixationSignal).filter(Boolean)
    : []
  const hypotheses = Array.isArray(raw.hypotheses)
    ? raw.hypotheses.map((h, idx) => normalizeSwarmHypothesis(h, idx)).filter(Boolean)
    : []
  const artifactChecks = Array.isArray(raw.artifact_checks)
    ? raw.artifact_checks.map(normalizeArtifactCheck).filter(Boolean)
    : []
  const falsificationActions = toCleanStringList(raw.falsification_actions)
  const falsificationPrompt =
    typeof raw.falsification_prompt === 'string' ? raw.falsification_prompt.trim() : ''

  const hasContent = Boolean(
    raw.case_id ||
      raw.audited_at ||
      raw.overall_verdict ||
      dimensions.length > 0 ||
      fixationSignals.length > 0 ||
      hypotheses.length > 0 ||
      artifactChecks.length > 0 ||
      falsificationActions.length > 0 ||
      falsificationPrompt ||
      Number(raw.overall_score) > 0 ||
      Number(raw.fixation_risk_score) > 0,
  )
  if (!hasContent) return null

  const verdictRaw = String(raw.overall_verdict || '').trim().toLowerCase()
  const overallVerdict =
    verdictRaw === 'verified' ||
    verdictRaw === 'needs_falsification' ||
    verdictRaw === 'fixation_risk' ||
    verdictRaw === 'incomplete'
      ? verdictRaw
      : 'incomplete'

  const overallScore = clampScore100(raw.overall_score, 0)
  const fixationRiskScore = clampScore100(raw.fixation_risk_score, 0)
  const riskRaw = String(raw.fixation_risk_level || '').trim().toLowerCase()
  const fixationRiskLevel =
    riskRaw === 'low' || riskRaw === 'moderate' || riskRaw === 'high'
      ? riskRaw
      : fixationRiskScore >= 60
        ? 'high'
        : fixationRiskScore >= 30
          ? 'moderate'
          : 'low'

  return {
    case_id: typeof raw.case_id === 'string' ? raw.case_id.trim() : '',
    audited_at: typeof raw.audited_at === 'string' ? raw.audited_at : '',
    overall_verdict: overallVerdict,
    overall_score: overallScore,
    fixation_risk_score: fixationRiskScore,
    fixation_risk_level: fixationRiskLevel,
    dimensions,
    obfuscation_profile: obfuscationProfile,
    fixation_signals: fixationSignals,
    hypotheses,
    artifact_checks: artifactChecks,
    falsification_actions: falsificationActions,
    falsification_prompt: falsificationPrompt,
    auditor_model: typeof raw.auditor_model === 'string' ? raw.auditor_model.trim() : '',
    fallback: Boolean(raw.fallback),
    prompt_tokens: clampNonNegInt(raw.prompt_tokens, 0),
    completion_tokens: clampNonNegInt(raw.completion_tokens, 0),
    reference_url:
      typeof raw.reference_url === 'string' && raw.reference_url.trim()
        ? raw.reference_url.trim()
        : SWARM_4D_PAPER_URL,
  }
}

function normalizeArchivedArtifact(raw) {
  if (!raw || typeof raw !== 'object') return null
  const relPath = String(raw.rel_path || '').trim()
  if (!relPath) return null
  return {
    rel_path: relPath,
    category: inferArchiveCategory(raw.category, relPath),
    size_bytes: clampNonNegInt(raw.size_bytes, 0),
    sha256: typeof raw.sha256 === 'string' ? raw.sha256.trim() : '',
    verified: Boolean(raw.verified),
    source_path: typeof raw.source_path === 'string' ? raw.source_path.trim() : '',
    archived_at: typeof raw.archived_at === 'string' ? raw.archived_at : '',
  }
}

export function normalizeCaseArchiveManifest(raw) {
  if (!raw || typeof raw !== 'object') return null
  const artifacts = Array.isArray(raw.artifacts)
    ? raw.artifacts.map(normalizeArchivedArtifact).filter(Boolean)
    : []

  const hasContent = Boolean(
    raw.case_id ||
      raw.archive_dir ||
      raw.archived_at ||
      artifacts.length > 0 ||
      Number(raw.total_files) > 0,
  )
  if (!hasContent) return null

  const artifactBytesSum = artifacts.reduce((acc, item) => acc + (Number(item.size_bytes) || 0), 0)
  const totalFiles = Math.max(clampNonNegInt(raw.total_files, 0), artifacts.length)
  const totalBytes = Math.max(clampNonNegInt(raw.total_bytes, 0), artifactBytesSum)
  const riskRaw = String(raw.fixation_risk_level || '').trim().toLowerCase()
  const fixationRiskLevel =
    riskRaw === 'low' || riskRaw === 'moderate' || riskRaw === 'high' ? riskRaw : ''

  return {
    schema_version:
      typeof raw.schema_version === 'string' && raw.schema_version.trim()
        ? raw.schema_version.trim()
        : 'cap.archive.v1',
    case_id: typeof raw.case_id === 'string' ? raw.case_id.trim() : '',
    case_name: typeof raw.case_name === 'string' ? raw.case_name.trim() : '',
    target_apk: typeof raw.target_apk === 'string' ? raw.target_apk.trim() : '',
    package_name: typeof raw.package_name === 'string' ? raw.package_name.trim() : '',
    archive_dir: typeof raw.archive_dir === 'string' ? raw.archive_dir.trim() : '',
    archived_at: typeof raw.archived_at === 'string' ? raw.archived_at : '',
    overall_verdict: typeof raw.overall_verdict === 'string' ? raw.overall_verdict.trim().toLowerCase() : '',
    overall_score: clampScore100(raw.overall_score, 0),
    fixation_risk_level: fixationRiskLevel,
    total_files: totalFiles,
    total_bytes: totalBytes,
    artifacts,
  }
}

export function normalizeArchiveCaseResult(raw) {
  if (!raw || typeof raw !== 'object') return null
  const manifest = raw.manifest ? normalizeCaseArchiveManifest(raw.manifest) : null
  const audit = raw.audit ? normalizeFourDimAudit(raw.audit) : null
  const session = raw.session ? normalizeSwarmSession(raw.session) : null
  if (!manifest && !audit && !session) return null
  return {
    manifest,
    audit,
    session,
  }
}

function mergeHypothesesList(base, incoming) {
  const arr = Array.isArray(base) ? [...base] : []
  if (!Array.isArray(incoming) || incoming.length === 0) return arr
  for (const item of incoming) {
    if (!item) continue
    const idx = arr.findIndex(
      (existing) =>
        (item.id && existing.id === item.id) ||
        (existing.role === item.role && existing.claim === item.claim),
    )
    if (idx >= 0) {
      arr[idx] = item
    } else {
      arr.push(item)
    }
  }
  return arr
}

export function normalizeRoleTasksMap(raw) {
  const out = {}
  if (!raw || typeof raw !== 'object') return out
  for (const [k, v] of Object.entries(raw)) {
    const cleanRole = String(k || '').trim()
    const cleanTask = String(v ?? '').trim()
    if (cleanRole && ROLE_META_MAP.has(cleanRole) && cleanTask) {
      out[cleanRole] = cleanTask
    }
  }
  return out
}

export function normalizeSwarmDigest(raw) {
  if (!raw || typeof raw !== 'object') return null
  const validCategories = new Set(['verified', 'breakthrough', 'blocker', 'next_action'])
  const rawList = Array.isArray(raw.conclusions) ? raw.conclusions : []
  const conclusions = rawList
    .filter((item) => item && typeof item === 'object' && String(item.point || '').trim())
    .slice(0, 5)
    .map((item, idx) => {
      const catRaw = String(item.category || '').trim().toLowerCase()
      const rankNum = Number(item.rank)
      return {
        rank: Number.isFinite(rankNum) && rankNum > 0 ? Math.min(5, Math.round(rankNum)) : idx + 1,
        category: validCategories.has(catRaw) ? catRaw : 'breakthrough',
        point: String(item.point || '').trim(),
        evidence_ref: typeof item.evidence_ref === 'string' ? item.evidence_ref.trim() : '',
      }
    })
  const verdict = typeof raw.verdict === 'string' ? raw.verdict.trim() : ''
  const topNextAction = typeof raw.top_next_action === 'string' ? raw.top_next_action.trim() : ''
  if (!raw.id && !verdict && conclusions.length === 0 && !topNextAction) {
    return null
  }
  const roundNum = Number(raw.round)
  return {
    id: String(raw.id || '').trim() || `digest-${raw.generated_at || Date.now()}`,
    case_id: typeof raw.case_id === 'string' ? raw.case_id.trim() : '',
    generated_at: typeof raw.generated_at === 'string' ? raw.generated_at : '',
    round: Number.isFinite(roundNum) && roundNum >= 1 ? Math.round(roundNum) : 1,
    progress_pct: clampScore100(raw.progress_pct, 0),
    verdict,
    conclusions,
    top_next_action: topNextAction,
    source_report_count: clampNonNegInt(raw.source_report_count, 0),
    source_blackboard_count: clampNonNegInt(raw.source_blackboard_count, 0),
    model: typeof raw.model === 'string' ? raw.model.trim() : '',
    fallback: Boolean(raw.fallback),
    latency_ms: clampNonNegInt(raw.latency_ms, 0),
  }
}

function mergeIntelLeadsList(base, incoming) {
  const out = []
  const seen = new Set()
  const push = (raw, idx) => {
    const norm = normalizeIntelItem(raw, idx)
    if (!norm) return
    const key = (norm.url || norm.id).toLowerCase()
    if (seen.has(key)) return
    seen.add(key)
    out.push(norm)
  }
  if (Array.isArray(base)) {
    for (let i = 0; i < base.length; i += 1) push(base[i], i)
  }
  if (Array.isArray(incoming)) {
    for (let i = 0; i < incoming.length; i += 1) push(incoming[i], out.length + i)
  }
  return out
}

export function normalizeSwarmSession(raw) {
  if (!raw || typeof raw !== 'object') return null
  const roleTasks = normalizeRoleTasksMap(raw.role_tasks)
  const lanes = Array.isArray(raw.lanes)
    ? raw.lanes.map((lane, idx) => normalizeSwarmLane(lane, idx)).filter(Boolean)
    : []
  const blackboard = Array.isArray(raw.blackboard)
    ? raw.blackboard.map((entry, idx) => normalizeBlackboardEntry(entry, idx)).filter(Boolean)
    : []
  const hypotheses = Array.isArray(raw.hypotheses)
    ? raw.hypotheses.map((h, idx) => normalizeSwarmHypothesis(h, idx)).filter(Boolean)
    : []
  const lastAudit = raw.last_audit ? normalizeFourDimAudit(raw.last_audit) : null
  const archivePath = typeof raw.archive_path === 'string' ? raw.archive_path.trim() : ''
  const synthesis = raw.synthesis ? normalizeSwarmSynthesis(raw.synthesis) : null
  const workingMemory = normalizeWorkingMemory(raw.working_memory, { allowNull: false })
  const milestones = normalizeMilestones(raw.milestones)
  const steeringHistory = Array.isArray(raw.steering_history)
    ? raw.steering_history.map((s, idx) => normalizeSteeringEntry(s, idx)).filter(Boolean)
    : []
  const conversation = Array.isArray(raw.conversation)
    ? raw.conversation.map((m, idx) => normalizeChatMessage(m, idx)).filter(Boolean)
    : []
  const pendingQuestions = Array.isArray(raw.pending_questions)
    ? raw.pending_questions.map((q) => normalizePendingQuestion(q)).filter(Boolean)
    : []
  const progressReports = Array.isArray(raw.progress_reports)
    ? raw.progress_reports
        .map((r, idx) => normalizeProgressReport(r, idx + 1))
        .filter(Boolean)
        .reduce((acc, item) => mergeProgressReport(acc, item), [])
    : []
  const handoffHistory = Array.isArray(raw.handoff_history)
    ? raw.handoff_history.map((h, idx) => normalizeHandoffHistoryItem(h, idx)).filter(Boolean)
    : []
  const intelPolicy =
    raw.intel_policy && typeof raw.intel_policy === 'object'
      ? normalizeIntelPolicy(raw.intel_policy)
      : null
  const intelLeads = Array.isArray(raw.intel_leads)
    ? mergeIntelLeadsList([], raw.intel_leads)
    : []

  const hasData = Boolean(
    raw.id ||
      raw.goal ||
      lanes.length > 0 ||
      blackboard.length > 0 ||
      hypotheses.length > 0 ||
      lastAudit ||
      archivePath ||
      synthesis ||
      steeringHistory.length > 0 ||
      handoffHistory.length > 0 ||
      intelLeads.length > 0 ||
      conversation.length > 0 ||
      pendingQuestions.length > 0 ||
      progressReports.length > 0 ||
      workingMemory.summary ||
      workingMemory.confirmed_facts.length > 0 ||
      raw.last_error ||
      (raw.status && raw.status !== 'idle'),
  )
  if (!hasData) return null

  const lanePromptSum = lanes.reduce((acc, l) => acc + (Number(l.prompt_tokens) || 0), 0)
  const laneCompletionSum = lanes.reduce((acc, l) => acc + (Number(l.completion_tokens) || 0), 0)
  const laneCompactionSum = lanes.reduce((acc, l) => acc + (Number(l.compaction_count) || 0), 0)
  const synthIn = Number(synthesis?.prompt_tokens) || 0
  const synthOut = Number(synthesis?.completion_tokens) || 0
  const reportPromptSum = progressReports.reduce((acc, r) => acc + (Number(r.prompt_tokens) || 0), 0)
  const reportCompletionSum = progressReports.reduce(
    (acc, r) => acc + (Number(r.completion_tokens) || 0),
    0,
  )
  const promptTokens = Math.max(
    Number.isFinite(Number(raw.total_prompt_tokens)) ? Number(raw.total_prompt_tokens) : 0,
    lanePromptSum + synthIn + reportPromptSum,
  )
  const completionTokens = Math.max(
    Number.isFinite(Number(raw.total_completion_tokens)) ? Number(raw.total_completion_tokens) : 0,
    laneCompletionSum + synthOut + reportCompletionSum,
  )
  const totalTokens = Math.max(
    Number.isFinite(Number(raw.total_tokens)) ? Number(raw.total_tokens) : 0,
    promptTokens + completionTokens,
  )

  const infiniteMode = Boolean(raw.infinite_mode)
  const currentRound =
    Number.isFinite(Number(raw.current_round)) && Number(raw.current_round) >= 1
      ? Math.round(Number(raw.current_round))
      : 1
  let maxRounds = infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1
  if (raw.max_rounds !== undefined && raw.max_rounds !== null && raw.max_rounds !== '') {
    const parsedMaxRounds = Number(raw.max_rounds)
    if (Number.isFinite(parsedMaxRounds)) {
      maxRounds = parsedMaxRounds < 0 ? SWARM_ROUNDS_UNLIMITED : Math.max(1, Math.round(parsedMaxRounds))
    }
  }
  const compactionCount = Math.max(
    Number.isFinite(Number(raw.compaction_count)) && Number(raw.compaction_count) >= 0
      ? Math.round(Number(raw.compaction_count))
      : 0,
    workingMemory.compaction_count || 0,
    laneCompactionSum,
  )

  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    case_id: typeof raw.case_id === 'string' ? raw.case_id : '',
    case_name: typeof raw.case_name === 'string' ? raw.case_name : '',
    goal: typeof raw.goal === 'string' ? raw.goal : '',
    role_tasks: roleTasks,
    execution_mode: normalizeExecutionMode(raw.execution_mode, 'adaptive'),
    max_concurrency: clampSwarmConcurrency(raw.max_concurrency, 4),
    max_steps_per_agent: clampSwarmSteps(
      raw.max_steps_per_agent,
      infiniteMode ? SWARM_STEPS_UNLIMITED : 30,
    ),
    infinite_mode: infiniteMode,
    current_round: currentRound,
    max_rounds: maxRounds,
    compaction_count: compactionCount,
    working_memory: workingMemory,
    milestones,
    steering_history: steeringHistory,
    handoff_history: handoffHistory,
    intel_policy: intelPolicy,
    intel_leads: intelLeads,
    conversation,
    pending_questions: pendingQuestions,
    reporter_enabled: raw.reporter_enabled === undefined ? true : Boolean(raw.reporter_enabled),
    reporter_interval_sec: clampReporterInterval(raw.reporter_interval_sec, 45),
    reporter_profile_id:
      typeof raw.reporter_profile_id === 'string' ? raw.reporter_profile_id.trim() : '',
    progress_reports: progressReports,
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
    hypotheses,
    last_audit: lastAudit,
    archive_path: archivePath,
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
let loadArchiveGen = 0
let loadDigestGen = 0

export async function loadAISwarmSession(caseId = '') {
  const targetId = resolveCaseId(caseId)
  const prevId = get(aiSwarmActiveCaseId)
  const currentSess = get(aiSwarmSession)

  // Guard against clobbering loadSessionGen or wiping live state when an active
  // Swarm / One-Shot run is already in flight (e.g. drawer mounts right after
  // startOneShotReverse or goal-only run auto-creates a case_id).
  if (
    shouldPreserveRunningSwarmSession({
      running: get(aiSwarmRunning),
      prevCaseId: prevId,
      targetCaseId: targetId,
      sessionCaseId: currentSess?.case_id || '',
    })
  ) {
    if (targetId && prevId !== targetId) {
      aiSwarmActiveCaseId.set(targetId)
    }
    return currentSess
  }

  const gen = ++loadSessionGen
  aiSwarmActiveCaseId.set(targetId)

  if (prevId !== targetId) {
    aiSwarmSession.set(null)
    aiSwarmArchive.set(null)
    aiSwarmDigest.set(null)
    aiSwarmActiveRoleFilter.set('all')
    aiSwarmExpandedPane.set(null)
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
  const unbindStaleTarget = Boolean(req.unbind_stale_target)
  const createFreshCase = Boolean(req.create_fresh_case)
  const freshCaseName = String(req.fresh_case_name || '').trim()
  const skipActiveCaseFallback = Boolean(req.resume || unbindStaleTarget || createFreshCase)
  const caseId = createFreshCase
    ? String(req.case_id || '').trim()
    : resolveCaseId(req.case_id)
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

  const infiniteMode = req.infinite_mode === undefined ? true : Boolean(req.infinite_mode)
  let maxRounds = infiniteMode ? SWARM_ROUNDS_UNLIMITED : 1
  if (req.max_rounds !== undefined && req.max_rounds !== null && req.max_rounds !== '') {
    const parsed = Number(req.max_rounds)
    if (Number.isFinite(parsed)) {
      maxRounds = parsed < 0 ? SWARM_ROUNDS_UNLIMITED : Math.max(1, Math.round(parsed))
    }
  }

  const targetRoles = Array.isArray(req.target_roles)
    ? req.target_roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
    : []

  const explicitTargetAPK = String(req.target_apk || '').trim()
  const resolvedTargetAPK = explicitTargetAPK
    ? explicitTargetAPK
    : skipActiveCaseFallback
      ? ''
      : String(activeCase?.target_apk || '').trim()

  const roleTasks = normalizeRoleTasksMap(req.role_tasks)
  const packageId = String(req.package_id || '').trim()
  const targetPath = String(req.target_path || '').trim()
  const targetPlatform = String(req.target_platform || '').trim()

  const payload = {
    case_id: caseId,
    case_name: createFreshCase
      ? String(req.case_name ?? freshCaseName).trim()
      : String(req.case_name ?? activeCase?.name ?? '').trim(),
    goal: String(req.goal || '').trim(),
    follow_up: String(req.follow_up || '').trim(),
    target_roles: targetRoles,
    execution_mode: normalizeExecutionMode(req.execution_mode, 'adaptive'),
    max_concurrency: clampSwarmConcurrency(req.max_concurrency, 4),
    max_steps_per_agent: clampSwarmSteps(
      req.max_steps_per_agent,
      infiniteMode ? SWARM_STEPS_UNLIMITED : 30,
    ),
    infinite_mode: infiniteMode,
    max_rounds: maxRounds,
    roles,
    role_models: roleModels,
    role_tasks: roleTasks,
    synthesis_profile_id: String(req.synthesis_profile_id || '').trim(),
    reporter_enabled: req.reporter_enabled === undefined ? true : Boolean(req.reporter_enabled),
    reporter_interval_sec: clampReporterInterval(req.reporter_interval_sec, 45),
    reporter_profile_id: String(req.reporter_profile_id || '').trim(),
    skill_ids: Array.isArray(req.skill_ids)
      ? req.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    target_apk: resolvedTargetAPK,
    package_name: String(
      req.package_name ?? (skipActiveCaseFallback ? '' : activeCase?.package_name ?? ''),
    ).trim(),
    target_so: String(
      req.target_so ?? (skipActiveCaseFallback ? '' : activeCase?.target_so ?? ''),
    ).trim(),
    device_serial: String(req.device_serial || '').trim(),
    locale: String(req.locale || get(locale) || 'en').trim(),
    resume: Boolean(req.resume),
  }
  if (packageId) payload.package_id = packageId
  if (targetPath) payload.target_path = targetPath
  if (targetPlatform) payload.target_platform = targetPlatform
  if (unbindStaleTarget) payload.unbind_stale_target = true
  if (createFreshCase) payload.create_fresh_case = true
  if (freshCaseName) payload.fresh_case_name = freshCaseName
  if (req.intel_policy && typeof req.intel_policy === 'object') {
    payload.intel_policy = normalizeIntelPolicy(req.intel_policy)
  }
  if (req.curated_context && typeof req.curated_context === 'object') {
    payload.curated_context = req.curated_context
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

export function buildHydratedSwarmRequest(overrides = {}) {
  const sess = get(aiSwarmSession)
  const activeCase = get(activeRECase)
  const laneRoleModels = {}
  if (Array.isArray(sess?.lanes)) {
    for (const lane of sess.lanes) {
      if (lane?.role && lane?.profile_id) {
        laneRoleModels[lane.role] = lane.profile_id
      }
    }
  }
  const hasExplicitRoleModels =
    overrides.role_models &&
    typeof overrides.role_models === 'object' &&
    Object.keys(overrides.role_models).length > 0
  const hasExplicitRoleTasks =
    overrides.role_tasks &&
    typeof overrides.role_tasks === 'object' &&
    Object.keys(overrides.role_tasks).length > 0

  const resolvedCaseId = resolveCaseId(overrides.case_id || sess?.case_id || activeCase?.id || '')
  const resolvedRoleModels = hasExplicitRoleModels ? overrides.role_models : laneRoleModels
  const resolvedRoleTasks = hasExplicitRoleTasks ? overrides.role_tasks : sess?.role_tasks || {}
  const resolvedSkillIds =
    Array.isArray(overrides.skill_ids) && overrides.skill_ids.length > 0
      ? overrides.skill_ids
      : Array.isArray(sess?.skill_ids)
        ? sess.skill_ids
        : []
  const resolvedIntelPolicy =
    overrides.intel_policy && typeof overrides.intel_policy === 'object'
      ? overrides.intel_policy
      : sess?.intel_policy || null

  const base = {
    case_id: resolvedCaseId,
    case_name: String(overrides.case_name ?? sess?.case_name ?? activeCase?.name ?? '').trim(),
    goal: String(overrides.goal ?? sess?.goal ?? '').trim(),
    execution_mode: overrides.execution_mode || sess?.execution_mode || 'adaptive',
    max_concurrency: overrides.max_concurrency ?? sess?.max_concurrency ?? 4,
    max_steps_per_agent: overrides.max_steps_per_agent ?? sess?.max_steps_per_agent ?? SWARM_STEPS_UNLIMITED,
    infinite_mode:
      overrides.infinite_mode !== undefined
        ? Boolean(overrides.infinite_mode)
        : sess
          ? Boolean(sess.infinite_mode)
          : true,
    max_rounds: overrides.max_rounds ?? sess?.max_rounds ?? SWARM_ROUNDS_UNLIMITED,
    role_models: resolvedRoleModels,
    role_tasks: resolvedRoleTasks,
    synthesis_profile_id: String(overrides.synthesis_profile_id ?? sess?.synthesis_profile_id ?? '').trim(),
    reporter_enabled:
      overrides.reporter_enabled !== undefined
        ? Boolean(overrides.reporter_enabled)
        : sess
          ? Boolean(sess.reporter_enabled)
          : true,
    reporter_interval_sec: overrides.reporter_interval_sec ?? sess?.reporter_interval_sec ?? 45,
    reporter_profile_id: String(overrides.reporter_profile_id ?? sess?.reporter_profile_id ?? '').trim(),
    skill_ids: resolvedSkillIds,
    target_apk: String(overrides.target_apk ?? sess?.target_apk ?? activeCase?.target_apk ?? '').trim(),
    package_name: String(overrides.package_name ?? sess?.package_name ?? activeCase?.package_name ?? '').trim(),
    target_so: String(overrides.target_so ?? sess?.target_so ?? activeCase?.target_so ?? '').trim(),
    device_serial: String(overrides.device_serial ?? sess?.device_serial ?? '').trim(),
    intel_policy: resolvedIntelPolicy,
  }

  return {
    ...base,
    ...overrides,
    case_id: resolvedCaseId,
    role_models: resolvedRoleModels,
    role_tasks: resolvedRoleTasks,
    skill_ids: resolvedSkillIds,
    intel_policy: resolvedIntelPolicy,
  }
}

/**
 * Launches StartAISwarm without freezing UI controls if the backend is slow or
 * synchronous. Resolves immediately once StartAISwarm ACKs (Wave 2 async RPC),
 * once the first live backend swarm event arrives, or after a brief startup
 * grace period — while surfacing startup validation errors synchronously and
 * forwarding deferred background errors to `onAsyncError`.
 */
export function launchAISwarmAsync(req = {}, { ackWaitMs = 450, onAsyncError = null } = {}) {
  const runPromise = startAISwarm(req)
  let settled = false
  let timer = null
  let unsubEvent = null
  let sawInitialEvent = false

  const cleanup = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
    if (typeof unsubEvent === 'function') {
      try {
        unsubEvent()
      } catch (_) {}
      unsubEvent = null
    }
  }

  return new Promise((resolve, reject) => {
    unsubEvent = aiSwarmLiveEvent.subscribe((ev) => {
      if (!sawInitialEvent) {
        sawInitialEvent = true
        return
      }
      if (!settled && ev) {
        settled = true
        cleanup()
        resolve({ ack: 'event', session: get(aiSwarmSession), promise: runPromise })
      }
    })

    timer = setTimeout(() => {
      if (!settled) {
        settled = true
        cleanup()
        resolve({ ack: 'in_flight', session: get(aiSwarmSession), promise: runPromise })
      }
    }, Math.max(50, Number(ackWaitMs) || 450))

    runPromise.then(
      (session) => {
        if (!settled) {
          settled = true
          cleanup()
          resolve({ ack: 'rpc', session, promise: runPromise })
        }
      },
      (err) => {
        if (!settled) {
          settled = true
          cleanup()
          reject(err)
        } else if (typeof onAsyncError === 'function') {
          onAsyncError(err)
        }
      },
    )
  })
}

export async function cancelAISwarm(caseId = '') {
  const api = appApi()
  if (!api?.CancelAISwarm) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  return Boolean(await api.CancelAISwarm(targetId))
}

export async function cancelAISwarmRole(caseId = '', role = '') {
  const api = appApi()
  if (!api?.CancelAISwarmRole) {
    throw new Error(translate('aiSwarm.toast.roleCancelUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  const cleanRole = String(role || '').trim()
  if (!cleanRole) return false
  return Boolean(await api.CancelAISwarmRole(targetId, cleanRole))
}

export async function planAISwarmTasks(req = {}) {
  const api = appApi()
  if (!api?.PlanAISwarmTasks) {
    throw new Error(translate('aiSwarm.toast.planUnavailable'))
  }
  const activeCase = get(activeRECase)
  const caseId = resolveCaseId(req.case_id)
  const roles =
    Array.isArray(req.roles) && req.roles.length > 0
      ? req.roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
      : [...SWARM_ROLE_IDS]

  const payload = {
    case_id: caseId,
    goal: String(req.goal || '').trim(),
    target_platform: String(req.target_platform || '').trim(),
    roles,
    target_apk: String(req.target_apk ?? activeCase?.target_apk ?? '').trim(),
    package_name: String(req.package_name ?? activeCase?.package_name ?? '').trim(),
    device_serial: String(req.device_serial || '').trim(),
    locale: String(req.locale || get(locale) || 'en').trim(),
  }

  const raw = await api.PlanAISwarmTasks(payload)
  if (!raw || typeof raw !== 'object') return null
  return {
    goal: typeof raw.goal === 'string' ? raw.goal.trim() : payload.goal,
    summary: typeof raw.summary === 'string' ? raw.summary.trim() : '',
    recommended_mode: normalizeExecutionMode(raw.recommended_mode, 'adaptive'),
    role_tasks: normalizeRoleTasksMap(raw.role_tasks),
    role_rationales: normalizeRoleTasksMap(raw.role_rationales),
    model: typeof raw.model === 'string' ? raw.model.trim() : '',
    fallback: Boolean(raw.fallback),
    latency_ms: clampNonNegInt(raw.latency_ms, 0),
  }
}

export async function loadAISwarmDigest(caseId = '') {
  const gen = ++loadDigestGen
  const targetId = resolveCaseId(caseId)
  const api = appApi()
  if (!api?.GetAISwarmDigest) {
    if (gen === loadDigestGen) {
      aiSwarmDigest.set(null)
    }
    return null
  }
  try {
    const raw = await api.GetAISwarmDigest(targetId)
    if (gen !== loadDigestGen) return get(aiSwarmDigest)
    const normalized = normalizeSwarmDigest(raw)
    aiSwarmDigest.set(normalized)
    return normalized
  } catch (_) {
    if (gen === loadDigestGen) {
      aiSwarmDigest.set(null)
    }
    return null
  }
}

export async function distillAISwarmBriefing(caseId = '', explicitLocale = '') {
  const api = appApi()
  if (!api?.DistillAISwarmBriefing) {
    throw new Error(translate('aiSwarm.toast.digestUnavailable'))
  }
  const gen = ++loadDigestGen
  const targetId = resolveCaseId(caseId)
  const effLocale = String(explicitLocale || get(locale) || 'en').trim()
  aiSwarmDistilling.set(true)
  try {
    const raw = await api.DistillAISwarmBriefing(targetId, effLocale)
    const normalized = normalizeSwarmDigest(raw)
    if (gen === loadDigestGen) {
      aiSwarmDigest.set(normalized)
    }
    return normalized
  } finally {
    aiSwarmDistilling.set(false)
  }
}

export async function steerAISwarm(caseId = '', role = '', message = '') {
  const cleanMessage = String(message || '').trim()
  if (!cleanMessage) {
    throw new Error(translate('aiSwarm.steering.emptyHint'))
  }
  const api = appApi()
  if (!api?.SteerAISwarm) {
    throw new Error(translate('aiSwarm.toast.steeringUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  const cleanRole = String(role || '').trim()
  const res = await api.SteerAISwarm(targetId, cleanRole, cleanMessage)
  if (res && typeof res === 'object') {
    if (Array.isArray(res.lanes) || res.status) {
      const normalized = normalizeSwarmSession(res)
      if (normalized) aiSwarmSession.set(normalized)
    } else if (res.message) {
      const entry = normalizeSteeringEntry(res)
      if (entry) {
        aiSwarmSession.update((prev) => {
          if (!prev) return prev
          return {
            ...prev,
            steering_history: mergeSteeringEntry(prev.steering_history, entry),
          }
        })
      }
    }
  }
  return res ?? true
}

export async function triggerAISwarmReport(caseId = '') {
  const api = appApi()
  if (!api?.TriggerAISwarmReport) {
    throw new Error(translate('aiSwarm.toast.reporterUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  const raw = await api.TriggerAISwarmReport(targetId)
  if (!raw || typeof raw !== 'object') return null

  const curSession = get(aiSwarmSession)
  const fallbackSeq = (curSession?.progress_reports?.length || 0) + 1
  const normalized = normalizeProgressReport(raw, fallbackSeq)
  if (normalized) {
    aiSwarmSession.update((prev) => {
      if (!prev) return prev
      return {
        ...prev,
        progress_reports: mergeProgressReport(prev.progress_reports, normalized),
        updated_at: normalized.timestamp || prev.updated_at,
      }
    })
  }
  return normalized
}

export async function updateAISwarmBlackboard(req = {}) {
  const api = appApi()
  if (!api?.UpdateAISwarmBlackboard) {
    throw new Error(translate('aiSwarm.toast.blackboardUpdateUnavailable'))
  }

  const caseId = resolveCaseId(req.case_id)
  const rerunRoles = Array.isArray(req.rerun_roles)
    ? req.rerun_roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
    : []

  const payload = {
    case_id: caseId,
    entry_id: String(req.entry_id || '').trim(),
    kind: String(req.kind || '').trim().toLowerCase(),
    title: String(req.title || '').trim(),
    value: String(req.value || '').trim(),
    evidence: String(req.evidence || '').trim(),
    reason: String(req.reason || '').trim(),
    auto_rerun: Boolean(req.auto_rerun),
    rerun_roles: rerunRoles,
    locale: String(req.locale || get(locale) || 'en').trim(),
  }
  const cleanProfileId = String(req.profile_id || '').trim()
  if (cleanProfileId) {
    payload.profile_id = cleanProfileId
  }

  const raw = await api.UpdateAISwarmBlackboard(payload)
  const validation = normalizeBlackboardValidation(raw?.validation)
  const entry = raw?.entry ? normalizeBlackboardEntry(raw.entry) : null
  const session = raw?.session ? normalizeSwarmSession(raw.session) : null
  const resultRerunRoles = Array.isArray(raw?.rerun_roles)
    ? raw.rerun_roles.map((r) => String(r || '').trim()).filter((r) => ROLE_META_MAP.has(r))
    : []
  const rerunPrompt = typeof raw?.rerun_prompt === 'string' ? raw.rerun_prompt.trim() : ''
  const updated = Boolean(raw?.updated)
  const cancelled = Boolean(raw?.cancelled)

  if (session) {
    if (entry) {
      session.blackboard = mergeBlackboardEntry(session.blackboard, entry)
    }
    aiSwarmSession.set(session)
    syncSessionState(session)
    if (cancelled) {
      aiSwarmRunning.set(false)
      aiSwarmLaneActivity.set({})
    }
  } else if (updated && entry) {
    aiSwarmSession.update((prev) => {
      if (!prev) return prev
      return {
        ...prev,
        blackboard: mergeBlackboardEntry(prev.blackboard, entry),
        updated_at: entry.updated_at || prev.updated_at,
      }
    })
    if (cancelled) {
      aiSwarmRunning.set(false)
      aiSwarmLaneActivity.set({})
    }
  }

  return {
    updated,
    cancelled,
    entry,
    validation,
    session,
    rerun_roles: resultRerunRoles,
    rerun_prompt: rerunPrompt,
  }
}

export async function pickAPKFile() {
  const api = appApi()
  if (!api?.PickAPKFile) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }
  const selected = await api.PickAPKFile()
  return String(selected || '').trim()
}

export async function listConnectedDevices() {
  const api = appApi()
  if (!api?.ListDevices) {
    return []
  }
  const raw = await api.ListDevices()
  if (!Array.isArray(raw)) return []
  return raw
    .map((d) => ({
      serial: String(d?.serial || d?.Serial || '').trim(),
      state: String(d?.state || d?.State || 'device').trim(),
    }))
    .filter((d) => Boolean(d.serial))
}

export async function archiveAndVerifyAISwarm(caseId = '', runLLMCritic = true) {
  const api = appApi()
  if (!api?.ArchiveAndVerifyAISwarm) {
    throw new Error(translate('aiSwarm.toast.archiveUnavailable'))
  }
  const gen = ++loadArchiveGen
  const targetId = resolveCaseId(caseId)
  const raw = await api.ArchiveAndVerifyAISwarm(targetId, Boolean(runLLMCritic))
  const normalized = normalizeArchiveCaseResult(raw)
  if (gen !== loadArchiveGen) return normalized
  aiSwarmArchive.set(normalized)
  if (normalized?.session) {
    aiSwarmSession.set(normalized.session)
    syncSessionState(normalized.session)
  } else if (normalized?.audit || normalized?.manifest?.archive_dir) {
    aiSwarmSession.update((prev) => {
      if (!prev) return prev
      if (targetId && prev.case_id && prev.case_id !== targetId) return prev
      return {
        ...prev,
        last_audit: normalized.audit || prev.last_audit,
        archive_path: normalized.manifest?.archive_dir || prev.archive_path,
        hypotheses:
          normalized.audit?.hypotheses?.length > 0
            ? mergeHypothesesList(prev.hypotheses, normalized.audit.hypotheses)
            : prev.hypotheses,
      }
    })
  }
  return normalized
}

export async function loadAISwarmArchive(caseId = '') {
  const gen = ++loadArchiveGen
  const targetId = resolveCaseId(caseId)
  const api = appApi()
  if (!api?.GetAISwarmArchive) {
    return get(aiSwarmArchive)
  }
  try {
    const raw = await api.GetAISwarmArchive(targetId)
    if (gen !== loadArchiveGen) return get(aiSwarmArchive)
    const normalized = normalizeArchiveCaseResult(raw)
    aiSwarmArchive.set(normalized)
    return normalized
  } catch (err) {
    if (gen === loadArchiveGen) {
      aiSwarmArchive.set(null)
    }
    return null
  }
}

export async function clearAISwarmSession(caseId = '') {
  const api = appApi()
  if (!api?.ClearAISwarmSession) {
    throw new Error(translate('aiSwarm.toast.backendUnavailable'))
  }
  ++loadSessionGen
  ++loadArchiveGen
  ++loadDigestGen
  const targetId = resolveCaseId(caseId)
  await api.ClearAISwarmSession(targetId)
  aiSwarmSession.set(null)
  aiSwarmArchive.set(null)
  aiSwarmDigest.set(null)
  aiSwarmActiveRoleFilter.set('all')
  aiSwarmExpandedPane.set(null)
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

function mergeSteeringEntry(list, entry) {
  const arr = Array.isArray(list) ? [...list] : []
  const idx = arr.findIndex(
    (item) =>
      (entry.id && item.id === entry.id) ||
      (item.role === entry.role &&
        item.message === entry.message &&
        item.round === entry.round),
  )
  if (idx >= 0) {
    arr[idx] = {
      ...arr[idx],
      ...entry,
      applied: Boolean(arr[idx].applied || entry.applied),
    }
  } else {
    arr.push(entry)
  }
  return arr
}

function mergeProgressReport(list, report) {
  const arr = Array.isArray(list) ? [...list] : []
  if (!report) return arr
  const idx = arr.findIndex(
    (item) =>
      (report.id && item.id && item.id === report.id) ||
      (Number(report.seq) > 0 && Number(item.seq) === Number(report.seq)),
  )
  if (idx >= 0) {
    arr[idx] = {
      ...arr[idx],
      ...report,
    }
  } else {
    arr.push(report)
  }
  arr.sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0))
  return arr
}

/**
 * Apply a live `ai:agent-swarm` Wails event into reactive stores.
 * Event payload: { session_id, case_id, phase, role, model, step_index, message, step, entry, session,
 *   round, compaction_count, retry_attempt, attempt, working_memory, milestones, milestone, milestone_status, steering, timestamp }
 */
export function applySwarmEvent(ev) {
  if (!ev || typeof ev !== 'object') return

  const evCaseId = String(ev.case_id || ev.session?.case_id || '').trim()
  const activeId = String(get(aiSwarmActiveCaseId) || get(activeRECase)?.id || '').trim()
  const currentSession = get(aiSwarmSession)
  const sessionCaseId = String(currentSession?.case_id || '').trim()

  if (evCaseId && activeId && evCaseId !== activeId && sessionCaseId && sessionCaseId !== evCaseId) {
    return
  }

  // Goal-only One-Shot runs start with aiSwarmActiveCaseId === '' and auto-create a
  // case on the backend; sync aiSwarmActiveCaseId cleanly without wiping live state.
  if (evCaseId && !String(get(aiSwarmActiveCaseId) || '').trim()) {
    aiSwarmActiveCaseId.set(evCaseId)
  }

  const phase = typeof ev.phase === 'string' ? ev.phase : ''
  const role = String(ev.role || '').trim()

  const evRound =
    Number.isFinite(Number(ev.round ?? ev.current_round ?? ev.session?.current_round)) &&
    Number(ev.round ?? ev.current_round ?? ev.session?.current_round) > 0
      ? Math.round(Number(ev.round ?? ev.current_round ?? ev.session?.current_round))
      : 0
  const evCompactionCount =
    Number.isFinite(Number(ev.compaction_count ?? ev.compactionCount ?? ev.count)) &&
    Number(ev.compaction_count ?? ev.compactionCount ?? ev.count) > 0
      ? Math.round(Number(ev.compaction_count ?? ev.compactionCount ?? ev.count))
      : phase === 'compacted'
        ? (Number(currentSession?.compaction_count) || 0) + 1
        : 0
  const evRetryAttempt =
    Number.isFinite(Number(ev.retry_attempt ?? ev.retryAttempt ?? ev.attempt ?? ev.retry_count ?? ev.count)) &&
    Number(ev.retry_attempt ?? ev.retryAttempt ?? ev.attempt ?? ev.retry_count ?? ev.count) > 0
      ? Math.round(Number(ev.retry_attempt ?? ev.retryAttempt ?? ev.attempt ?? ev.retry_count ?? ev.count))
      : 0
  const evMilestoneKey = String(ev.milestone ?? ev.milestone_key ?? '').trim().toLowerCase()
  const evMilestoneStatus = String(ev.milestone_status ?? ev.milestoneStatus ?? ev.status ?? '').trim()
  const evReport = ev.report && typeof ev.report === 'object' ? ev.report : null
  const evDigest = ev.digest && typeof ev.digest === 'object' ? normalizeSwarmDigest(ev.digest) : null

  if (evDigest) {
    aiSwarmDigest.set(evDigest)
  }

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
    round: evRound || (phase === 'round_started' ? (Number(currentSession?.current_round) || 1) + 1 : 0),
    compactionCount: evCompactionCount,
    retryAttempt: evRetryAttempt || (phase === 'retrying' ? 1 : 0),
    milestone: evMilestoneKey,
    milestoneStatus: evMilestoneStatus,
    steering: ev.steering && typeof ev.steering === 'object' ? ev.steering : null,
    report: evReport,
    fixation_signal:
      ev.fixation_signal && typeof ev.fixation_signal === 'object'
        ? normalizeFixationSignal(ev.fixation_signal)
        : null,
    message: typeof ev.message === 'string' ? ev.message : '',
  }
  const localizedMsg = formatSwarmLiveMessage(liveEventPayload, translate)
  if (localizedMsg) {
    aiSwarmLiveEvent.set(liveEventPayload)
    aiSwarmLiveMessage.set(localizedMsg)
  }

  if (
    role &&
    phase !== 'steering_injected' &&
    phase !== 'progress_report' &&
    phase !== 'schedule_decision' &&
    phase !== 'blackboard_updated'
  ) {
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
          retryAttempt:
            phase === 'retrying'
              ? evRetryAttempt || (prev?.[role]?.retryAttempt || 0) + 1
              : 0,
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
      if (ev.milestones && typeof ev.milestones === 'object') {
        normalized.milestones = normalizeMilestones({
          ...normalized.milestones,
          ...ev.milestones,
        })
      } else if (evMilestoneKey && MILESTONE_KEY_SET.has(evMilestoneKey) && evMilestoneStatus) {
        normalized.milestones = normalizeMilestones({
          ...normalized.milestones,
          [evMilestoneKey]: evMilestoneStatus,
        })
      }
      if (ev.working_memory && typeof ev.working_memory === 'object') {
        normalized.working_memory = mergeWorkingMemory(normalized.working_memory, ev.working_memory)
      }
      if (ev.steering && typeof ev.steering === 'object') {
        const normSteering = normalizeSteeringEntry(ev.steering, normalized.steering_history.length)
        if (normSteering) {
          normalized.steering_history = mergeSteeringEntry(normalized.steering_history, normSteering)
        }
      }
      if (
        normalized.id &&
        currentSession?.id &&
        normalized.id === currentSession.id
      ) {
        if (
          Array.isArray(currentSession.progress_reports) &&
          currentSession.progress_reports.length > 0
        ) {
          let mergedReports = [...currentSession.progress_reports]
          for (const incomingRep of normalized.progress_reports) {
            mergedReports = mergeProgressReport(mergedReports, incomingRep)
          }
          normalized.progress_reports = mergedReports
        }
        if (
          Array.isArray(currentSession.hypotheses) &&
          currentSession.hypotheses.length > 0
        ) {
          normalized.hypotheses =
            normalized.hypotheses.length > 0
              ? mergeHypothesesList(currentSession.hypotheses, normalized.hypotheses)
              : [...currentSession.hypotheses]
        }
        if (!normalized.last_audit && currentSession.last_audit) {
          normalized.last_audit = currentSession.last_audit
        }
        if (!normalized.archive_path && currentSession.archive_path) {
          normalized.archive_path = currentSession.archive_path
        }
        if (
          (!Array.isArray(normalized.handoff_history) || normalized.handoff_history.length === 0) &&
          Array.isArray(currentSession.handoff_history) &&
          currentSession.handoff_history.length > 0
        ) {
          normalized.handoff_history = [...currentSession.handoff_history]
        }
        if (!normalized.intel_policy && currentSession.intel_policy) {
          normalized.intel_policy = currentSession.intel_policy
        }
        if (
          Array.isArray(currentSession.intel_leads) &&
          currentSession.intel_leads.length > 0
        ) {
          normalized.intel_leads = mergeIntelLeadsList(
            currentSession.intel_leads,
            normalized.intel_leads,
          )
        }
      }
      if (Array.isArray(ev.intel_leads) && ev.intel_leads.length > 0) {
        normalized.intel_leads = mergeIntelLeadsList(normalized.intel_leads, ev.intel_leads)
      }
      if (ev.intel_item && typeof ev.intel_item === 'object') {
        normalized.intel_leads = mergeIntelLeadsList(normalized.intel_leads, [ev.intel_item])
      }
      if (Array.isArray(ev.hypotheses) && ev.hypotheses.length > 0) {
        const normHyps = ev.hypotheses
          .map((h, idx) => normalizeSwarmHypothesis(h, normalized.hypotheses.length + idx))
          .filter(Boolean)
        if (normHyps.length > 0) {
          normalized.hypotheses = mergeHypothesesList(normalized.hypotheses, normHyps)
        }
      }
      if (evReport) {
        const normReport = normalizeProgressReport(evReport, normalized.progress_reports.length + 1)
        if (normReport) {
          normalized.progress_reports = mergeProgressReport(normalized.progress_reports, normReport)
        }
      }
      aiSwarmSession.set(normalized)
      if (normalized.last_audit) {
        aiSwarmArchive.update((prev) => {
          if (!prev) return prev
          const prevCaseId = String(prev.manifest?.case_id || prev.audit?.case_id || '').trim()
          if (prevCaseId && normalized.case_id && prevCaseId !== normalized.case_id) {
            return prev
          }
          return {
            ...prev,
            audit: normalized.last_audit,
            session: normalized,
          }
        })
      }
      // Prune stale live activity for lanes that are waiting on preconditions, blocked, or finished
      if (Array.isArray(normalized.lanes) && normalized.lanes.length > 0) {
        aiSwarmLaneActivity.update((prev) => {
          if (!prev || Object.keys(prev).length === 0) return prev
          let changed = false
          const next = { ...prev }
          for (const lane of normalized.lanes) {
            if (lane.status !== 'running' && lane.role in next) {
              delete next[lane.role]
              changed = true
            }
          }
          return changed ? next : prev
        })
      }
    }
  } else {
    if (evReport && (phase === 'progress_report' || evReport.headline || evReport.overall_summary || evReport.id)) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const normReport = normalizeProgressReport(evReport, (prev.progress_reports?.length || 0) + 1)
        if (!normReport) return prev
        const nextReports = mergeProgressReport(prev.progress_reports, normReport)
        return {
          ...prev,
          progress_reports: nextReports,
          updated_at: normReport.timestamp || ev.timestamp || prev.updated_at,
        }
      })
    }

    if (Array.isArray(ev.intel_leads) && ev.intel_leads.length > 0) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        return {
          ...prev,
          intel_leads: mergeIntelLeadsList(prev.intel_leads, ev.intel_leads),
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    } else if (ev.intel_item && typeof ev.intel_item === 'object') {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        return {
          ...prev,
          intel_leads: mergeIntelLeadsList(prev.intel_leads, [ev.intel_item]),
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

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

    if (Array.isArray(ev.hypotheses) && ev.hypotheses.length > 0) {
      const normHyps = ev.hypotheses
        .map((h, idx) => normalizeSwarmHypothesis(h, (currentSession?.hypotheses?.length || 0) + idx))
        .filter(Boolean)
      if (normHyps.length > 0) {
        aiSwarmSession.update((prev) => {
          if (!prev) return prev
          return {
            ...prev,
            hypotheses: mergeHypothesesList(prev.hypotheses, normHyps),
            updated_at: ev.timestamp || prev.updated_at,
          }
        })
      }
    }

    if (phase === 'schedule_decision' && role) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const nextGateStatus = normalizeGateStatus(ev.gate_status)
        const nextGateReason = typeof ev.gate_reason === 'string' ? ev.gate_reason.trim() : ''
        const nextStatus = typeof ev.status === 'string' ? ev.status.trim() : ''
        const nextDeps = Array.isArray(ev.depends_on) ? mergeUniqueStrings([], ev.depends_on, 12) : null
        const nextLanes = (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) => {
          if (lane.role !== role) return lane
          return {
            ...lane,
            status: nextStatus || lane.status,
            gate_status: nextGateStatus || lane.gate_status,
            gate_reason: nextGateReason || lane.gate_reason,
            depends_on: nextDeps || lane.depends_on,
          }
        })
        return {
          ...prev,
          lanes: nextLanes,
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

    if (phase === 'round_started') {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const nextRound = evRound > 0 ? evRound : (Number(prev.current_round) || 1) + 1
        const nextLanes = role
          ? (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) =>
              lane.role === role ? { ...lane, current_round: nextRound } : lane,
            )
          : prev.lanes
        return {
          ...prev,
          current_round: Math.max(Number(prev.current_round) || 1, nextRound),
          lanes: nextLanes,
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

    if (phase === 'compacted') {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const nextCount = Math.max(
          (Number(prev.compaction_count) || 0) + 1,
          Number.isFinite(Number(ev.compaction_count)) ? Math.round(Number(ev.compaction_count)) : 0,
        )
        const nextWM = ev.working_memory
          ? mergeWorkingMemory(prev.working_memory, {
              ...ev.working_memory,
              compaction_count: Math.max(
                Number(ev.working_memory.compaction_count) || 0,
                nextCount,
              ),
            })
          : {
              ...normalizeWorkingMemory(prev.working_memory, { allowNull: false }),
              compaction_count: Math.max(
                Number(prev.working_memory?.compaction_count) || 0,
                nextCount,
              ),
            }
        const nextLanes = role
          ? (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) => {
              if (lane.role !== role) return lane
              const laneNextCount = (Number(lane.compaction_count) || 0) + 1
              return {
                ...lane,
                compaction_count: laneNextCount,
                working_memory: ev.working_memory
                  ? mergeWorkingMemory(lane.working_memory, ev.working_memory)
                  : lane.working_memory,
              }
            })
          : prev.lanes
        return {
          ...prev,
          compaction_count: nextCount,
          working_memory: nextWM,
          lanes: nextLanes,
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

    if (phase === 'retrying' && role) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const nextLanes = (Array.isArray(prev.lanes) ? prev.lanes : []).map((lane) => {
          if (lane.role !== role) return lane
          const nextRetries = Math.max(
            (Number(lane.retry_count) || 0) + 1,
            evRetryAttempt,
          )
          const promoteRunning =
            lane.status === 'pending' || LANE_PRECONDITION_STATUSES.has(lane.status)
          return {
            ...lane,
            retry_count: nextRetries,
            status: promoteRunning ? 'running' : lane.status,
            gate_status:
              promoteRunning && (lane.gate_status === 'waiting' || lane.gate_status === 'blocked')
                ? 'satisfied'
                : lane.gate_status,
          }
        })
        return {
          ...prev,
          lanes: nextLanes,
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

    if (
      phase === 'milestone_updated' ||
      (ev.milestones && typeof ev.milestones === 'object') ||
      (evMilestoneKey && MILESTONE_KEY_SET.has(evMilestoneKey) && evMilestoneStatus)
    ) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const merged = { ...(prev.milestones || {}) }
        if (ev.milestones && typeof ev.milestones === 'object') {
          Object.assign(merged, ev.milestones)
        }
        if (evMilestoneKey && MILESTONE_KEY_SET.has(evMilestoneKey) && evMilestoneStatus) {
          merged[evMilestoneKey] = evMilestoneStatus
        }
        return {
          ...prev,
          milestones: normalizeMilestones(merged),
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }

    if (phase === 'steering_injected' || (ev.steering && typeof ev.steering === 'object')) {
      aiSwarmSession.update((prev) => {
        if (!prev) return prev
        const rawSteering =
          ev.steering && typeof ev.steering === 'object'
            ? ev.steering
            : {
                id: ev.steering_id || ev.id || '',
                role: role || '',
                message: String(ev.steering_message || ev.message || '').trim(),
                round: evRound || prev.current_round || 1,
                applied: Boolean(ev.applied),
                timestamp: ev.timestamp || new Date().toISOString(),
              }
        const normSteering = normalizeSteeringEntry(rawSteering, prev.steering_history?.length || 0)
        if (!normSteering) return prev
        return {
          ...prev,
          steering_history: mergeSteeringEntry(prev.steering_history, normSteering),
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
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
            const promoteRunning =
              lane.status === 'pending' || LANE_PRECONDITION_STATUSES.has(lane.status)
            return {
              ...lane,
              model: lane.model || String(ev.model || ''),
              status: promoteRunning ? 'running' : lane.status,
              gate_status:
                promoteRunning && (lane.gate_status === 'waiting' || lane.gate_status === 'blocked')
                  ? 'satisfied'
                  : lane.gate_status,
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
          const promoteRunning =
            lane.status === 'pending' || LANE_PRECONDITION_STATUSES.has(lane.status)
          return {
            ...lane,
            model: lane.model || String(ev.model || ''),
            status: promoteRunning ? 'running' : lane.status,
            gate_status:
              promoteRunning && (lane.gate_status === 'waiting' || lane.gate_status === 'blocked')
                ? 'satisfied'
                : lane.gate_status,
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

registerOneShotSwarmBridge({
  getActiveCase: () => get(activeRECase),
  getLocale: () => get(locale),
  translate,
  onStart({ caseId, laneCount }) {
    const gen = ++loadSessionGen
    aiSwarmActiveCaseId.set(resolveCaseId(caseId))
    aiSwarmRunning.set(true)
    aiSwarmPhase.set('started')
    aiSwarmLiveEvent.set({ phase: 'started', laneCount: laneCount || 3 })
    aiSwarmLiveMessage.set(translate('aiSwarm.live.started', { count: laneCount || 3 }))
    aiSwarmLaneActivity.set({})
    return gen
  },
  onComplete(gen, raw) {
    if (gen !== loadSessionGen) return get(aiSwarmSession)
    const normalized = normalizeSwarmSession(raw)
    if (normalized) {
      if (normalized.case_id) {
        aiSwarmActiveCaseId.set(normalized.case_id)
      }
      aiSwarmSession.set(normalized)
      syncSessionState(normalized)
    } else {
      aiSwarmRunning.set(false)
    }
    return normalized
  },
  onError(gen) {
    if (gen === loadSessionGen) {
      aiSwarmRunning.set(false)
      aiSwarmPhase.set('error')
    }
  },
})
