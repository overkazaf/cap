import { writable, get } from 'svelte/store'
import './locales/breakthrough.js'
import { locale, translate } from './i18n.js'
import { navigate } from './navigation.js'
import { toast } from './toast.js'
import { copyToClipboard } from './format.js'
import {
  activeRECase,
  refreshRECases,
  openCase3DBlackboard,
} from './notebookState.js'
import {
  activeTargetPlatform,
  normalizeTargetPlatform,
} from './platformWorkflow.js'
import {
  copilotFlowFilter,
  setCopilotContextModule,
} from './copilotState.js'
import { openFridaStudio } from './fridaState.js'
import {
  reLabHandoff,
  openRELab,
} from './reLabState.js'
import { openRecon } from './reconState.js'
import { openGatewayPublishFlow } from './gatewayState.js'
import { loadAISwarmSession } from './aiSwarmState.js'
import { openAISwarmDrawer } from './aiAgentState.js'

// ============================================================================
// Quick Scenario Presets
// ============================================================================

export const BREAKTHROUGH_SCENARIOS = Object.freeze([
  Object.freeze({
    id: 'audio_video',
    icon: 'play',
    labelKey: 'breakthrough.scenarios.audio_video.label',
    promptKey: 'breakthrough.scenarios.audio_video.prompt',
  }),
  Object.freeze({
    id: 'auth_login',
    icon: 'lock',
    labelKey: 'breakthrough.scenarios.auth_login.label',
    promptKey: 'breakthrough.scenarios.auth_login.prompt',
  }),
  Object.freeze({
    id: 'order_pay',
    icon: 'key',
    labelKey: 'breakthrough.scenarios.order_pay.label',
    promptKey: 'breakthrough.scenarios.order_pay.prompt',
  }),
  Object.freeze({
    id: 'feed_search',
    icon: 'search',
    labelKey: 'breakthrough.scenarios.feed_search.label',
    promptKey: 'breakthrough.scenarios.feed_search.prompt',
  }),
  Object.freeze({
    id: 'captcha_fp',
    icon: 'shield',
    labelKey: 'breakthrough.scenarios.captcha_fp.label',
    promptKey: 'breakthrough.scenarios.captcha_fp.prompt',
  }),
])

// ============================================================================
// Reactive Workbench Stores
// ============================================================================

export const breakthroughOpen = writable(false)
export const breakthroughTab = writable('discover') // 'discover' | 'dossier'
export const breakthroughGoal = writable('')
export const breakthroughDiscovering = writable(false)
export const breakthroughAnalyzing = writable(false)
export const breakthroughAnalyzingFlowId = writable('')
export const breakthroughPinning = writable(false)
export const breakthroughDiscovery = writable(null)
export const breakthroughDossier = writable(null)
export const breakthroughError = writable('')
export const breakthroughLastPin = writable(null)

// Clean cross-module handoff stores (consumed by DeepTrace.svelte / Swarm consumers)
export const deepTraceHandoff = writable(null)
export const breakthroughSwarmHandoff = writable(null)

let discoverGen = 0
let analyzeGen = 0
let loadDossierGen = 0

function appApi() {
  return window?.go?.wailsgui?.App
}

function normalizeStringList(arr) {
  if (!Array.isArray(arr)) return []
  const seen = new Set()
  const out = []
  for (const item of arr) {
    const s = String(item ?? '').trim()
    if (!s || seen.has(s)) continue
    seen.add(s)
    out.push(s)
  }
  return out
}

function clampConfidence(val) {
  const n = Number(val)
  if (!Number.isFinite(n)) return 0
  return Math.max(0, Math.min(100, Math.round(n)))
}

function normalizeCandidate(raw) {
  if (!raw || typeof raw !== 'object') return null
  const flowId = String(raw.flow_id || raw.flowId || raw.id || '').trim()
  if (!flowId) return null
  const roleRaw = String(raw.role || 'primary').trim().toLowerCase()
  const role = ['primary', 'prerequisite', 'followup', 'telemetry'].includes(roleRaw)
    ? roleRaw
    : 'primary'

  return {
    flow_id: flowId,
    role,
    confidence: clampConfidence(raw.confidence),
    reason: String(raw.reason || '').trim(),
    matched_signals: normalizeStringList(raw.matched_signals),
    method: String(raw.method || 'GET').trim().toUpperCase(),
    host: String(raw.host || '').trim(),
    path: String(raw.path || '').trim(),
    url: String(raw.url || '').trim(),
    status: Number(raw.status) || 0,
    duration_ms: Number(raw.duration_ms) || 0,
    sign_params: normalizeStringList(raw.sign_params),
    content_type: String(raw.content_type || '').trim(),
  }
}

export function normalizeDiscoveryResult(raw) {
  if (!raw || typeof raw !== 'object') return null
  const candidates = Array.isArray(raw.candidates)
    ? raw.candidates.map(normalizeCandidate).filter(Boolean)
    : []
  return {
    goal: String(raw.goal || '').trim(),
    target_platform: normalizeTargetPlatform(raw.target_platform || get(activeTargetPlatform)),
    summary: String(raw.summary || '').trim(),
    chain_narrative: String(raw.chain_narrative || '').trim(),
    candidates,
    total_scanned: Number(raw.total_scanned) || 0,
    model: String(raw.model || '').trim(),
    fallback: Boolean(raw.fallback),
    latency_ms: Number(raw.latency_ms) || 0,
  }
}

function normalizeParam(raw) {
  if (!raw || typeof raw !== 'object') return null
  const name = String(raw.name || '').trim()
  if (!name) return null
  const locRaw = String(raw.location || 'query').trim().toLowerCase()
  const location = ['query', 'header', 'cookie', 'body'].includes(locRaw) ? locRaw : 'query'
  const catRaw = String(raw.category || 'dynamic_business').trim().toLowerCase()
  const category = ['signature', 'dynamic_business', 'auth_session', 'device_env'].includes(catRaw)
    ? catRaw
    : 'dynamic_business'

  return {
    name,
    location,
    category,
    sample_preview: String(raw.sample_preview || '').trim(),
    suspected_algo: String(raw.suspected_algo || '').trim(),
    description: String(raw.description || '').trim(),
    confidence: clampConfidence(raw.confidence),
    gateway_dynamic: Boolean(raw.gateway_dynamic),
  }
}

function normalizePrereqHint(raw) {
  if (!raw || typeof raw !== 'object') return null
  const flowId = String(raw.flow_id || raw.flowId || '').trim()
  const endpoint = String(raw.endpoint || '').trim()
  const field = String(raw.field || '').trim()
  const feedsInto = String(raw.feeds_into || '').trim()
  const note = String(raw.note || '').trim()
  if (!flowId && !endpoint && !field) return null
  return {
    flow_id: flowId,
    endpoint,
    field,
    feeds_into: feedsInto,
    note,
  }
}

function normalizeResponseField(raw) {
  if (!raw || typeof raw !== 'object') return null
  const path = String(raw.path || '').trim()
  if (!path) return null
  return {
    path,
    meaning: String(raw.meaning || '').trim(),
    sample: String(raw.sample || '').trim(),
  }
}

export function normalizeDossier(raw) {
  if (!raw || typeof raw !== 'object') return null
  const flowId = String(raw.flow_id || raw.flowId || '').trim()
  if (!flowId && !raw.url && !raw.path) return null

  const resp = raw.response_analysis && typeof raw.response_analysis === 'object'
    ? raw.response_analysis
    : {}
  const staticBp = raw.static_blueprint && typeof raw.static_blueprint === 'object'
    ? raw.static_blueprint
    : {}
  const dynamicBp = raw.dynamic_blueprint && typeof raw.dynamic_blueprint === 'object'
    ? raw.dynamic_blueprint
    : {}

  const recModRaw = String(staticBp.recommended_module || '').trim().toLowerCase()
  const recommendedModule = ['trace', 're-static', 'recon'].includes(recModRaw)
    ? recModRaw
    : 'trace'

  const recModeRaw = String(dynamicBp.recommended_mode || '').trim().toLowerCase()
  const recommendedMode = ['launch_attach', 'attach', 'rules_js_hook'].includes(recModeRaw)
    ? recModeRaw
    : 'launch_attach'

  return {
    id: String(raw.id || '').trim(),
    case_id: String(raw.case_id || '').trim(),
    flow_id: flowId,
    goal: String(raw.goal || '').trim(),
    target_platform: normalizeTargetPlatform(raw.target_platform || get(activeTargetPlatform)),
    method: String(raw.method || 'GET').trim().toUpperCase(),
    host: String(raw.host || '').trim(),
    path: String(raw.path || '').trim(),
    url: String(raw.url || '').trim(),
    status: Number(raw.status) || 0,
    business_summary: String(raw.business_summary || '').trim(),
    prerequisite_hints: Array.isArray(raw.prerequisite_hints)
      ? raw.prerequisite_hints.map(normalizePrereqHint).filter(Boolean)
      : [],
    params: Array.isArray(raw.params)
      ? raw.params.map(normalizeParam).filter(Boolean)
      : [],
    response_analysis: {
      summary: String(resp.summary || '').trim(),
      content_type: String(resp.content_type || '').trim(),
      status_code: Number(resp.status_code ?? raw.status) || 0,
      key_fields: Array.isArray(resp.key_fields)
        ? resp.key_fields.map(normalizeResponseField).filter(Boolean)
        : [],
      success_oracle: String(resp.success_oracle || '').trim(),
    },
    static_blueprint: {
      strategy: String(staticBp.strategy || '').trim(),
      search_keywords: normalizeStringList(staticBp.search_keywords),
      target_hints: normalizeStringList(staticBp.target_hints),
      native_hints: normalizeStringList(staticBp.native_hints),
      recommended_module: recommendedModule,
    },
    dynamic_blueprint: {
      strategy: String(dynamicBp.strategy || '').trim(),
      recommended_mode: recommendedMode,
      hook_targets: normalizeStringList(dynamicBp.hook_targets),
      frida_script_draft: String(dynamicBp.frida_script_draft || ''),
      web_hook_snippet: String(dynamicBp.web_hook_snippet || ''),
      expected_log_signals: normalizeStringList(dynamicBp.expected_log_signals),
    },
    swarm_goal_prompt: String(raw.swarm_goal_prompt || '').trim(),
    created_at: String(raw.created_at || '').trim(),
    model: String(raw.model || '').trim(),
    fallback: Boolean(raw.fallback),
    latency_ms: Number(raw.latency_ms) || 0,
    saved_path: String(raw.saved_path || '').trim(),
  }
}

function resolveCaseId(explicitCaseId = '') {
  return String(explicitCaseId || get(activeRECase)?.id || '').trim()
}

function resolveLocaleCode(explicitLocale = '') {
  return String(explicitLocale || get(locale) || 'en').trim()
}

function extractSignParamNames(dossier) {
  if (!dossier || !Array.isArray(dossier.params)) return []
  return normalizeStringList(
    dossier.params
      .filter((p) => p && p.category === 'signature')
      .map((p) => p.name)
  )
}

function buildFallbackSwarmGoal(dossier) {
  if (!dossier) return ''
  const sigs = extractSignParamNames(dossier)
  const endpoint = `${dossier.method || 'GET'} ${dossier.host || ''}${dossier.path || ''}`.trim()
  const parts = []
  if (dossier.goal) parts.push(dossier.goal)
  if (endpoint) parts.push(`Target endpoint: ${endpoint}`)
  if (sigs.length > 0) parts.push(`Signature params: ${sigs.join(', ')}`)
  if (dossier.response_analysis?.success_oracle) {
    parts.push(`Success Oracle: ${dossier.response_analysis.success_oracle}`)
  }
  return parts.join('\n')
}

// ============================================================================
// Wails RPC Wrappers (100% parity with internal/wailsgui/breakthrough_gui.go)
// ============================================================================

export async function discoverBreakthroughFlows({
  case_id = '',
  goal = '',
  target_platform = '',
  domain_filter = '',
  scoped_only = false,
  max_candidates = 8,
  locale: explicitLocale = '',
  syncToFlows = false,
} = {}) {
  const cleanGoal = String(goal || get(breakthroughGoal) || '').trim()
  if (!cleanGoal) {
    const msg = translate('breakthrough.toast.goalRequired')
    breakthroughError.set(msg)
    toast.warning(msg)
    return null
  }

  const api = appApi()
  if (!api?.DiscoverBreakthroughFlows) {
    const msg = translate('breakthrough.toast.backendUnavailable')
    breakthroughError.set(msg)
    toast.error(msg)
    return null
  }

  const gen = ++discoverGen
  breakthroughGoal.set(cleanGoal)
  breakthroughError.set('')
  breakthroughDiscovering.set(true)

  const clampedMax = Math.max(1, Math.min(15, Number(max_candidates) || 8))
  const req = {
    case_id: resolveCaseId(case_id),
    goal: cleanGoal,
    target_platform: normalizeTargetPlatform(target_platform || get(activeTargetPlatform)),
    domain_filter: String(domain_filter || '').trim(),
    scoped_only: Boolean(scoped_only),
    max_candidates: clampedMax,
    locale: resolveLocaleCode(explicitLocale),
  }

  try {
    const raw = await api.DiscoverBreakthroughFlows(req)
    if (gen !== discoverGen) return null

    const normalized = normalizeDiscoveryResult(raw)
    breakthroughDiscovery.set(normalized)

    const count = normalized?.candidates?.length || 0
    if (count > 0) {
      toast.success(translate('breakthrough.toast.discoverDone', { count }))
      if (syncToFlows) {
        applyDiscoveryToFlowsFilter(normalized, { navigateToFlows: false, closeDrawer: false, silent: true })
      }
    } else {
      toast.info(translate('breakthrough.toast.discoverEmpty'))
    }
    return normalized
  } catch (err) {
    if (gen === discoverGen) {
      const errMsg = String(err?.message || err || 'unknown error')
      breakthroughError.set(errMsg)
      toast.error(translate('breakthrough.toast.discoverFailed', { error: errMsg }))
    }
    return null
  } finally {
    if (gen === discoverGen) {
      breakthroughDiscovering.set(false)
    }
  }
}

export async function analyzeBreakthroughFlow({
  case_id = '',
  flow_id = '',
  goal = '',
  target_platform = '',
  locale: explicitLocale = '',
} = {}) {
  const cleanFlowId = String(flow_id || '').trim()
  if (!cleanFlowId) {
    const msg = translate('breakthrough.toast.flowIdRequired')
    breakthroughError.set(msg)
    toast.warning(msg)
    return null
  }

  const api = appApi()
  if (!api?.AnalyzeBreakthroughFlow) {
    const msg = translate('breakthrough.toast.backendUnavailable')
    breakthroughError.set(msg)
    toast.error(msg)
    return null
  }

  const gen = ++analyzeGen
  breakthroughError.set('')
  breakthroughAnalyzing.set(true)
  breakthroughAnalyzingFlowId.set(cleanFlowId)
  breakthroughTab.set('dossier')

  const req = {
    case_id: resolveCaseId(case_id),
    flow_id: cleanFlowId,
    goal: String(goal || get(breakthroughGoal) || '').trim(),
    target_platform: normalizeTargetPlatform(target_platform || get(activeTargetPlatform)),
    locale: resolveLocaleCode(explicitLocale),
  }

  try {
    const raw = await api.AnalyzeBreakthroughFlow(req)
    if (gen !== analyzeGen) return null

    const normalized = normalizeDossier(raw)
    if (normalized) {
      breakthroughDossier.set(normalized)
      breakthroughTab.set('dossier')
      toast.success(
        translate('breakthrough.toast.analyzeDone', {
          method: normalized.method || 'GET',
          path: normalized.path || normalized.host || cleanFlowId,
        })
      )
    }
    return normalized
  } catch (err) {
    if (gen === analyzeGen) {
      const errMsg = String(err?.message || err || 'unknown error')
      breakthroughError.set(errMsg)
      toast.error(translate('breakthrough.toast.analyzeFailed', { error: errMsg }))
    }
    return null
  } finally {
    if (gen === analyzeGen) {
      breakthroughAnalyzing.set(false)
      breakthroughAnalyzingFlowId.set('')
    }
  }
}

export async function loadActiveBreakthroughDossier(caseId = '') {
  const api = appApi()
  if (!api?.GetActiveBreakthroughDossier) {
    return get(breakthroughDossier)
  }

  const gen = ++loadDossierGen
  const targetCaseId = resolveCaseId(caseId)

  try {
    const raw = await api.GetActiveBreakthroughDossier(targetCaseId)
    if (gen !== loadDossierGen) return get(breakthroughDossier)
    const normalized = normalizeDossier(raw)
    breakthroughDossier.set(normalized)
    return normalized
  } catch (err) {
    if (gen === loadDossierGen) {
      console.error('[breakthroughState] loadActiveBreakthroughDossier failed:', err)
    }
    return get(breakthroughDossier)
  }
}

export async function pinBreakthroughToBlackboard(caseId = '', flowId = '') {
  const api = appApi()
  if (!api?.PinBreakthroughToBlackboard) {
    const msg = translate('breakthrough.toast.backendUnavailable')
    breakthroughError.set(msg)
    toast.error(msg)
    return null
  }

  const currentDossier = get(breakthroughDossier)
  const targetCaseId = resolveCaseId(caseId || currentDossier?.case_id || '')
  const targetFlowId = String(flowId || currentDossier?.flow_id || '').trim()
  if (!targetFlowId) {
    const msg = translate('breakthrough.toast.flowIdRequired')
    toast.warning(msg)
    return null
  }

  breakthroughPinning.set(true)
  breakthroughError.set('')

  try {
    const res = await api.PinBreakthroughToBlackboard(targetCaseId, targetFlowId)
    const resolvedCaseId = String(res?.case_id || targetCaseId).trim()
    breakthroughLastPin.set({
      ts: Date.now(),
      case_id: resolvedCaseId,
      flow_id: String(res?.flow_id || targetFlowId).trim(),
      note_id: String(res?.note_id || '').trim(),
      artifact_id: String(res?.artifact_id || '').trim(),
      blackboard_entry: res?.blackboard_entry || null,
      recommended_rerun_roles: normalizeStringList(res?.recommended_rerun_roles),
    })

    // Sync active Case Notebook and AI Swarm Blackboard stores immediately
    await Promise.allSettled([
      refreshRECases(),
      loadAISwarmSession(resolvedCaseId),
    ])

    toast.success(translate('breakthrough.toast.pinnedDone'))
    return res
  } catch (err) {
    const errMsg = String(err?.message || err || 'unknown error')
    breakthroughError.set(errMsg)
    toast.error(translate('breakthrough.toast.pinFailed', { error: errMsg }))
    return null
  } finally {
    breakthroughPinning.set(false)
  }
}

// ============================================================================
// High-Level Drawer Entry Helpers
// ============================================================================

export function openBreakthroughDiscover(
  initialGoal = '',
  { autoRun = false, caseId = '', scopedOnly = false } = {}
) {
  const cleanGoal = String(initialGoal || '').trim()
  breakthroughError.set('')
  if (cleanGoal) {
    breakthroughGoal.set(cleanGoal)
  }
  breakthroughTab.set('discover')
  breakthroughOpen.set(true)

  // Hydrate previously persisted dossier for this case silently in background
  if (!get(breakthroughDossier)) {
    void loadActiveBreakthroughDossier(caseId)
  }

  if (autoRun && (cleanGoal || get(breakthroughGoal))) {
    void discoverBreakthroughFlows({
      case_id: caseId,
      goal: cleanGoal || get(breakthroughGoal),
      scoped_only: scopedOnly,
    })
  }
}

export function openBreakthroughForFlow(
  flowId,
  { goal = '', autoAnalyze = true, caseId = '', targetPlatform = '' } = {}
) {
  const cleanFlowId = String(flowId || '').trim()
  breakthroughError.set('')
  if (goal) {
    breakthroughGoal.set(String(goal).trim())
  }
  breakthroughTab.set('dossier')
  breakthroughOpen.set(true)

  if (autoAnalyze && cleanFlowId) {
    void analyzeBreakthroughFlow({
      case_id: caseId,
      flow_id: cleanFlowId,
      goal: goal || get(breakthroughGoal),
      target_platform: targetPlatform || get(activeTargetPlatform),
    })
  }
}

export function closeBreakthroughDrawer() {
  breakthroughOpen.set(false)
}

// ============================================================================
// Zero-Copy-Paste Downstream Advance Helpers
// ============================================================================

export function applyDiscoveryToFlowsFilter(
  discovery,
  { navigateToFlows = true, closeDrawer = true, silent = false } = {}
) {
  const src = discovery || get(breakthroughDiscovery)
  const candidates = Array.isArray(src?.candidates) ? src.candidates : []
  const flowIds = normalizeStringList(candidates.map((c) => c?.flow_id))
  if (flowIds.length === 0) return false

  copilotFlowFilter.set({
    query: '',
    host: '',
    method: '',
    flow_ids: flowIds,
    reason: String(src?.goal || src?.summary || translate('breakthrough.header.title')).trim(),
    appliedAt: Date.now(),
  })

  if (navigateToFlows) {
    setCopilotContextModule('flows')
    navigate('flows')
  }
  if (closeDrawer) {
    closeBreakthroughDrawer()
  }
  if (!silent) {
    toast.success(translate('breakthrough.toast.filterApplied', { count: flowIds.length }))
  }
  return true
}

export function advanceToDeepTrace(dossier) {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  const activeCase = get(activeRECase) || {}
  const searchKeywords = normalizeStringList(d.static_blueprint?.search_keywords)
  const signParams = extractSignParamNames(d)
  const targetHints = normalizeStringList(d.static_blueprint?.target_hints)
  const nativeHints = normalizeStringList(d.static_blueprint?.native_hints)

  deepTraceHandoff.set({
    ts: Date.now(),
    flowId: String(d.flow_id || '').trim(),
    method: String(d.method || '').trim().toUpperCase(),
    goal: String(d.goal || '').trim(),
    searchKeywords,
    signParams,
    host: String(d.host || '').trim(),
    path: String(d.path || '').trim(),
    targetHints,
    nativeHints,
    packageName: String(activeCase.package_name || '').trim(),
    apkPath: String(activeCase.target_apk || '').trim(),
  })

  navigate('trace')
  closeBreakthroughDrawer()
  toast.success(translate('breakthrough.toast.deepTraceReady'))
  return true
}

export function advanceToStaticWorkspace(dossier) {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  const plat = normalizeTargetPlatform(d.target_platform || get(activeTargetPlatform))
  const searchKeywords = normalizeStringList(d.static_blueprint?.search_keywords)
  const nativeHints = normalizeStringList(d.static_blueprint?.native_hints)
  const targetHints = normalizeStringList(d.static_blueprint?.target_hints)
  const primarySeed = searchKeywords[0] || d.path || d.host || ''

  if (plat === 'web' || plat === 'miniapp') {
    const target = d.url || d.host || ''
    openRecon({
      target,
      tab: d.url ? 'site' : 'domain',
      autoRun: false,
    })
    closeBreakthroughDrawer()
    toast.success(translate('breakthrough.toast.staticReady', { target: 'Recon' }))
    return true
  }

  const activeCase = get(activeRECase) || {}
  const subTab =
    plat === 'ios' || (nativeHints.length > 0 && !activeCase.target_apk)
      ? 'native'
      : 'jadx'
  const nativeMode = plat === 'ios' ? 'ios' : ''
  const jadxSearchQuery = primarySeed || targetHints[0] || ''
  const jadxLeftTab = jadxSearchQuery ? 'search' : ''
  const nativeSearch = primarySeed || nativeHints[0] || ''
  const iosSearch = plat === 'ios' ? (primarySeed || targetHints[0] || nativeHints[0] || '') : ''

  openRELab({
    subTab,
    nativeMode,
    apkPath: String(activeCase.target_apk || '').trim(),
    binaryPath: String(activeCase.target_so || '').trim(),
    packageName: String(activeCase.package_name || '').trim(),
    jadxSearchQuery,
    jadxLeftTab,
    nativeSearch,
    iosSearch,
  })

  reLabHandoff.update((prev) =>
    prev
      ? {
          ...prev,
          ts: Date.now(),
          flowId: String(d.flow_id || '').trim(),
          host: String(d.host || '').trim(),
          path: String(d.path || '').trim(),
          searchKeywords,
          targetHints,
          nativeHints,
        }
      : null
  )

  closeBreakthroughDrawer()
  toast.success(translate('breakthrough.toast.staticReady', { target: 'RELab' }))
  return true
}

export async function advanceToDynamicDebug(dossier) {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  const plat = normalizeTargetPlatform(d.target_platform || get(activeTargetPlatform))
  if (plat === 'web' || plat === 'miniapp') {
    const snippet = String(
      d.dynamic_blueprint?.web_hook_snippet || d.dynamic_blueprint?.frida_script_draft || ''
    ).trim()
    if (snippet) {
      await copyToClipboard(snippet, translate('breakthrough.toast.webHookCopied'))
    }
    navigate('rules')
    closeBreakthroughDrawer()
    return true
  }

  const activeCase = get(activeRECase) || {}
  const scriptCode = String(
    d.dynamic_blueprint?.frida_script_draft || d.dynamic_blueprint?.web_hook_snippet || ''
  ).trim()
  const shortPath = String(d.path || d.host || 'target').slice(0, 48)
  const mode = d.dynamic_blueprint?.recommended_mode === 'attach' ? 'attach' : 'launch_attach'

  openFridaStudio({
    target: String(activeCase.package_name || '').trim(),
    mode,
    scriptName: `Breakthrough Hook · ${shortPath}`,
    scriptCategory: 'trace',
    scriptDescription: String(d.dynamic_blueprint?.strategy || d.business_summary || '').trim(),
    scriptCode,
    leftTab: 'scripts',
  })

  closeBreakthroughDrawer()
  toast.success(translate('breakthrough.toast.fridaReady'))
  return true
}

export function advanceToSwarmAutomation(dossier) {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  const goalPrompt = String(d.swarm_goal_prompt || '').trim() || buildFallbackSwarmGoal(d)
  const caseId = resolveCaseId(d.case_id)

  breakthroughSwarmHandoff.set({
    ts: Date.now(),
    goal: goalPrompt,
    flowId: d.flow_id || '',
    host: d.host || '',
    path: d.path || '',
  })

  // openAISwarmDrawer sets aiSwarmPrefillGoal (string) and switches drawer to Swarm mode
  openAISwarmDrawer({
    caseId,
    goal: goalPrompt,
    focusGoalInput: true,
  })

  closeBreakthroughDrawer()
  toast.success(translate('breakthrough.toast.swarmReady'))
  return true
}

export function advanceToGatewayRestore(dossier) {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  openGatewayPublishFlow({
    id: d.flow_id,
    case_id: resolveCaseId(d.case_id),
    method: d.method,
    url: d.url,
    host: d.host,
    path: d.path,
    status: d.status,
    sign_params: extractSignParamNames(d),
  })

  closeBreakthroughDrawer()
  toast.success(translate('breakthrough.toast.gatewayReady'))
  return true
}

export async function advanceTo3DBlackboard(dossier, caseId = '') {
  const d = dossier || get(breakthroughDossier)
  if (!d) return false

  const targetCaseId = resolveCaseId(caseId || d.case_id)
  const res = await pinBreakthroughToBlackboard(targetCaseId, d.flow_id)
  if (!res) return false

  openCase3DBlackboard(res.case_id || targetCaseId)
  closeBreakthroughDrawer()
  return true
}
