import { get } from 'svelte/store'
import { navigate } from './navigation.js'
import { openRELab, openRELabCrypto } from './reLabState.js'
import { openFridaStudio } from './fridaState.js'
import { openGatewayPublishFlow } from './gatewayState.js'
import { openRecon } from './reconState.js'
import {
  activeRECase,
  openCase3DBlackboard,
  openNoteDrawer,
  quickPinArtifact,
} from './notebookState.js'
import {
  deepTraceHandoff,
  openBreakthroughDiscover,
  openBreakthroughForFlow,
} from './breakthroughState.js'
import { openAICopilot, openAISwarmDrawer } from './aiAgentState.js'
import { aiDrawerFullscreen, aiSwarmExpandedPane } from './aiSwarmState.js'
import { toast } from './toast.js'

/**
 * Canonical RE handoff targets with verified Icon.svelte names and ui.handoff.* i18n keys.
 */
export const HANDOFF_TARGET_META = Object.freeze({
  frida: Object.freeze({
    id: 'frida',
    icon: 'zap',
    labelKey: 'ui.handoff.frida',
    page: 'frida',
  }),
  cryptolab: Object.freeze({
    id: 'cryptolab',
    icon: 'key',
    labelKey: 'ui.handoff.cryptolab',
    page: 're-crypto',
  }),
  deeptrace: Object.freeze({
    id: 'deeptrace',
    icon: 'git-branch',
    labelKey: 'ui.handoff.deeptrace',
    page: 'trace',
  }),
  staticre: Object.freeze({
    id: 'staticre',
    icon: 'file-code',
    labelKey: 'ui.handoff.staticre',
    page: 're-static',
  }),
  emulate: Object.freeze({
    id: 'emulate',
    icon: 'cpu',
    labelKey: 'ui.handoff.emulate',
    page: 're-emulate',
  }),
  defense: Object.freeze({
    id: 'defense',
    icon: 'shield',
    labelKey: 'ui.handoff.defense',
    page: 're-defense',
  }),
  gateway: Object.freeze({
    id: 'gateway',
    icon: 'globe',
    labelKey: 'ui.handoff.gateway',
    page: 'gateway',
  }),
  recon: Object.freeze({
    id: 'recon',
    icon: 'radar',
    labelKey: 'ui.handoff.recon',
    page: 'recon',
  }),
  blackboard3d: Object.freeze({
    id: 'blackboard3d',
    icon: 'layers',
    labelKey: 'ui.handoff.blackboard3d',
    page: 'notebook',
  }),
  note: Object.freeze({
    id: 'note',
    icon: 'bookmark',
    labelKey: 'ui.handoff.note',
    page: 'notebook',
  }),
  copilot: Object.freeze({
    id: 'copilot',
    icon: 'sparkles',
    labelKey: 'ui.handoff.copilot',
    page: '',
  }),
  breakthrough: Object.freeze({
    id: 'breakthrough',
    icon: 'target',
    labelKey: 'ui.handoff.breakthrough',
    page: '',
  }),
  swarm: Object.freeze({
    id: 'swarm',
    icon: 'activity',
    labelKey: 'ui.handoff.swarm',
    page: '',
  }),
})

const TARGET_ALIASES = Object.freeze({
  frida: 'frida',
  'frida-studio': 'frida',
  cryptolab: 'cryptolab',
  crypto: 'cryptolab',
  're-crypto': 'cryptolab',
  deeptrace: 'deeptrace',
  'deep-trace': 'deeptrace',
  trace: 'deeptrace',
  staticre: 'staticre',
  'static-re': 'staticre',
  static: 'staticre',
  're-static': 'staticre',
  relab: 'staticre',
  jadx: 'staticre',
  native: 'staticre',
  emulate: 'emulate',
  're-emulate': 'emulate',
  exectrace: 'emulate',
  defense: 'defense',
  're-defense': 'defense',
  deobf: 'defense',
  tls: 'defense',
  gateway: 'gateway',
  publish: 'gateway',
  recon: 'recon',
  'site-recon': 'recon',
  blackboard3d: 'blackboard3d',
  '3d': 'blackboard3d',
  blackboard: 'blackboard3d',
  '3d-blackboard': 'blackboard3d',
  note: 'note',
  notebook: 'note',
  artifact: 'note',
  pin: 'note',
  copilot: 'copilot',
  cipher: 'copilot',
  ai: 'copilot',
  breakthrough: 'breakthrough',
  bt: 'breakthrough',
  swarm: 'swarm',
  'ai-swarm': 'swarm',
})

function normalizeStringList(arr) {
  if (!Array.isArray(arr)) return []
  const seen = new Set()
  const out = []
  for (const item of arr) {
    const clean = String(item ?? '').trim()
    if (!clean || seen.has(clean)) continue
    seen.add(clean)
    out.push(clean)
  }
  return out
}

export function normalizeHandoffTarget(rawTarget) {
  const key = String(rawTarget || '').trim().toLowerCase()
  return TARGET_ALIASES[key] || ''
}

export function getHandoffTargetMeta(rawTarget) {
  const canonical = normalizeHandoffTarget(rawTarget)
  return canonical ? HANDOFF_TARGET_META[canonical] : null
}

/**
 * Collapse fullscreen AI overlays when jumping out to another workbench module,
 * unless options.keepDrawerOpen is explicitly true.
 */
export function collapseAIOverlays(options = {}) {
  if (options?.keepDrawerOpen === true) return false
  aiDrawerFullscreen.set(false)
  aiSwarmExpandedPane.set(null)
  return true
}

function maybeNotify(options) {
  if (options?.toastMessage && !options?.silent) {
    toast.success(String(options.toastMessage))
  }
}

export function handoffToFrida(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { target: payload } : (payload || {})
  const activeCase = get(activeRECase) || {}
  const target = String(
    src.target || src.packageName || src.package_name || activeCase.package_name || ''
  ).trim()

  openFridaStudio({
    serial: String(src.serial || src.deviceSerial || src.device_serial || '').trim(),
    target,
    mode: String(src.mode || '').trim(),
    scriptName: String(src.scriptName || src.name || '').trim(),
    scriptCategory: String(src.scriptCategory || src.category || 'trace').trim(),
    scriptDescription: String(src.scriptDescription || src.description || '').trim(),
    scriptCode: String(src.scriptCode || src.code || '').trim(),
    leftTab: String(src.leftTab || '').trim(),
    generatedHook: src.generatedHook || null,
  })
  maybeNotify(options)
  return { ok: true, target: 'frida' }
}

export function handoffToCryptoLab(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { input: payload } : (payload || {})
  const mode = String(src.mode || src.cryptoMode || 'pipeline').trim()
  const input = src.input ?? src.content ?? src.text ?? ''
  const inputEncoding = String(src.inputEncoding || src.encoding || 'utf8').trim() || 'utf8'
  const protoInput = src.protoInput ?? (mode === 'protobuf' ? input : '')

  openRELabCrypto({
    input: String(input),
    inputEncoding,
    mode,
    protoInput: String(protoInput),
  })
  maybeNotify(options)
  return { ok: true, target: 'cryptolab' }
}

export function handoffToDeepTrace(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const base =
    typeof payload === 'string'
      ? { flowId: payload }
      : payload?.flow && typeof payload.flow === 'object'
        ? { ...payload.flow, ...payload }
        : (payload || {})
  const activeCase = get(activeRECase) || {}

  const flowId = String(base.flowId || base.flow_id || base.id || '').trim()
  const host = String(base.host || '').trim()
  const path = String(base.path || '').trim()
  const signParams = normalizeStringList(base.signParams || base.sign_params)
  const rawKeywords = normalizeStringList(base.searchKeywords || base.search_keywords)
  const searchKeywords = rawKeywords.length > 0 ? rawKeywords : normalizeStringList([path, host])

  deepTraceHandoff.set({
    ts: Date.now(),
    flowId,
    method: String(base.method || '').trim().toUpperCase(),
    goal: String(base.goal || '').trim(),
    host,
    path,
    signParams,
    searchKeywords,
    targetHints: normalizeStringList(base.targetHints || base.target_hints),
    nativeHints: normalizeStringList(base.nativeHints || base.native_hints),
    packageName: String(base.packageName || base.package_name || activeCase.package_name || '').trim(),
    apkPath: String(base.apkPath || base.apk_path || activeCase.target_apk || '').trim(),
  })

  navigate('trace')
  maybeNotify(options)
  return { ok: true, target: 'deeptrace', flowId }
}

export function handoffToStaticRE(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { binaryPath: payload } : (payload || {})
  const binaryPath = String(src.binaryPath || src.soPath || src.target_so || '').trim()
  const apkPath = String(src.apkPath || src.target_apk || '').trim()
  const packageName = String(src.packageName || src.package_name || '').trim()

  openRELab({
    subTab: String(src.subTab || '').trim(),
    deobfView: String(src.deobfView || '').trim(),
    cryptoMode: String(src.cryptoMode || '').trim(),
    nativeMode: String(src.nativeMode || '').trim(),
    binaryPath,
    apkPath,
    packageName,
    engine: String(src.engine || '').trim(),
    generatedHarness: src.generatedHarness || null,
    scanPath: String(src.scanPath || '').trim(),
    iosSearch: String(src.iosSearch || '').trim(),
    nativeSearch: String(src.nativeSearch || '').trim(),
    jadxSearchQuery: String(src.jadxSearchQuery || '').trim(),
    jadxLeftTab: String(src.jadxLeftTab || '').trim(),
    cryptoInput: src.cryptoInput !== undefined ? String(src.cryptoInput) : '',
    cryptoInputEncoding: String(src.cryptoInputEncoding || '').trim(),
    protoInput: src.protoInput !== undefined ? String(src.protoInput) : '',
    traceId: String(src.traceId || '').trim(),
  })
  maybeNotify(options)
  return { ok: true, target: 'staticre' }
}

export function handoffToGateway(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const activeCase = get(activeRECase) || {}

  if (typeof payload === 'string' && payload.trim()) {
    openGatewayPublishFlow({
      id: payload.trim(),
      caseId: String(activeCase.id || '').trim(),
    })
    maybeNotify(options)
    return { ok: true, target: 'gateway' }
  }

  const src = payload && typeof payload === 'object' ? payload : {}
  const hasFlowData = Boolean(
    src.flow || src.id || src.flowId || src.flowID || src.flow_id || src.url || src.host || src.path
  )

  if (hasFlowData) {
    openGatewayPublishFlow({
      ...src,
      caseId: String(src.caseId || src.case_id || activeCase.id || '').trim(),
    })
  } else {
    navigate('gateway')
  }
  maybeNotify(options)
  return { ok: true, target: 'gateway' }
}

export function handoffToRecon(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { target: payload } : (payload || {})
  const target = String(src.target || src.url || src.host || src.domain || '').trim()

  openRecon({
    target,
    tab: String(src.tab || '').trim(),
    autoRun: Boolean(src.autoRun),
  })
  maybeNotify(options)
  return { ok: true, target: 'recon' }
}

export function handoffTo3DBlackboard(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const caseId =
    typeof payload === 'string'
      ? payload.trim()
      : String(payload?.caseId || payload?.case_id || '').trim()

  openCase3DBlackboard(caseId)
  maybeNotify(options)
  return { ok: true, target: 'blackboard3d' }
}

export function handoffToNote(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { content: payload } : (payload || {})

  if (src.quickPin === true) {
    void quickPinArtifact(src)
  } else {
    openNoteDrawer(src)
  }
  maybeNotify(options)
  return { ok: true, target: 'note' }
}

export function handoffToCopilot(payload = {}, options = {}) {
  // Leaving an expanded swarm pane avoids obscuring the copilot drawer
  if (options?.keepDrawerOpen !== true) {
    aiSwarmExpandedPane.set(null)
  }
  const src = typeof payload === 'string' ? { module: payload } : (payload || {})
  openAICopilot({
    caseId: src.caseId ?? src.case_id ?? undefined,
    module: String(src.module || '').trim(),
    selectedFlowId: src.selectedFlowId ?? src.flowId ?? src.flow_id ?? undefined,
  })
  maybeNotify(options)
  return { ok: true, target: 'copilot' }
}

export function handoffToBreakthrough(payload = {}, options = {}) {
  collapseAIOverlays(options)
  const src = typeof payload === 'string' ? { flowId: payload } : (payload || {})
  const flowId = String(src.flowId || src.flow_id || src.id || '').trim()
  const caseId = String(src.caseId || src.case_id || '').trim()
  const goal = String(src.goal || '').trim()

  if (flowId && src.mode !== 'discover') {
    openBreakthroughForFlow(flowId, {
      goal,
      autoAnalyze: src.autoAnalyze !== false,
      caseId,
      targetPlatform: String(src.targetPlatform || src.target_platform || '').trim(),
    })
  } else {
    openBreakthroughDiscover(goal, {
      autoRun: Boolean(src.autoRun),
      caseId,
      scopedOnly: Boolean(src.scopedOnly),
    })
  }
  maybeNotify(options)
  return { ok: true, target: 'breakthrough' }
}

export function handoffToSwarm(payload = {}, options = {}) {
  const src = typeof payload === 'string' ? { goal: payload } : (payload || {})
  openAISwarmDrawer({
    caseId: String(src.caseId || src.case_id || '').trim(),
    goal: String(src.goal || '').trim(),
    focusGoalInput: src.focusGoalInput !== false,
  })
  maybeNotify(options)
  return { ok: true, target: 'swarm' }
}

/**
 * Unified cross-module RE handoff dispatcher.
 */
export function dispatchREHandoff(target, payload = {}, options = {}) {
  const raw = String(target || '').trim().toLowerCase()
  const canonical = normalizeHandoffTarget(raw)
  if (!canonical) {
    return { ok: false, target: String(target || ''), error: `Unknown RE handoff target: ${target}` }
  }

  switch (canonical) {
    case 'frida':
      return handoffToFrida(payload, options)
    case 'cryptolab':
      return handoffToCryptoLab(payload, options)
    case 'deeptrace':
      return handoffToDeepTrace(payload, options)
    case 'staticre': {
      const src = typeof payload === 'string' ? { binaryPath: payload } : (payload || {})
      const inferredSubTab =
        src.subTab || (raw === 'jadx' ? 'jadx' : raw === 'native' ? 'native' : '')
      return handoffToStaticRE(inferredSubTab ? { ...src, subTab: inferredSubTab } : src, options)
    }
    case 'emulate': {
      const src = typeof payload === 'string' ? { binaryPath: payload } : (payload || {})
      return handoffToStaticRE(
        { ...src, subTab: src.subTab || (raw === 'exectrace' ? 'exectrace' : 'emulate') },
        options
      )
    }
    case 'defense': {
      const src = typeof payload === 'string' ? { scanPath: payload } : (payload || {})
      return handoffToStaticRE(
        {
          ...src,
          subTab: 'deobf',
          deobfView: src.deobfView || (raw === 'tls' ? 'tls' : ''),
        },
        options
      )
    }
    case 'gateway':
      return handoffToGateway(payload, options)
    case 'recon':
      return handoffToRecon(payload, options)
    case 'blackboard3d':
      return handoffTo3DBlackboard(payload, options)
    case 'note':
      return handoffToNote(payload, options)
    case 'copilot':
      return handoffToCopilot(payload, options)
    case 'breakthrough':
      return handoffToBreakthrough(payload, options)
    case 'swarm':
      return handoffToSwarm(payload, options)
    default:
      return { ok: false, target: canonical, error: `Unhandled RE handoff target: ${canonical}` }
  }
}
