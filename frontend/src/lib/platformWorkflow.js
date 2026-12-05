import { writable, derived, get } from 'svelte/store'
import './locales/platform.js'
import { translate } from './i18n.js'

export const DEFAULT_TARGET_PLATFORM = 'android'
export const PLATFORM_STORAGE_PREFIX = 'cap:platform:'
export const PLATFORM_DEFAULT_STORAGE_KEY = 'cap:platform:default'

export const TARGET_PLATFORM_IDS = Object.freeze([
  'android',
  'web',
  'ios',
  'miniapp',
  'desktop',
])

export const PLATFORM_STAGE_IDS = Object.freeze([
  'capture',
  'static',
  'dynamic',
  'restore',
  'gateway',
])

const PLATFORM_ALIASES = Object.freeze({
  android: 'android',
  apk: 'android',
  mobile_android: 'android',
  web: 'web',
  h5: 'web',
  'web/h5': 'web',
  browser: 'web',
  js: 'web',
  ios: 'ios',
  ipa: 'ios',
  iphone: 'ios',
  ipad: 'ios',
  apple: 'ios',
  miniapp: 'miniapp',
  miniprogram: 'miniapp',
  'mini-app': 'miniapp',
  'mini-program': 'miniapp',
  wxapkg: 'miniapp',
  wxapp: 'miniapp',
  wechat: 'miniapp',
  mp: 'miniapp',
  desktop: 'desktop',
  protocol: 'desktop',
  'desktop/protocol': 'desktop',
  electron: 'desktop',
  pc: 'desktop',
  api: 'desktop',
})

function buildStage({
  platformId,
  order,
  stageId,
  icon,
  tools,
  navTarget,
  secondaryTargets = [],
}) {
  const orderLabel = String(order).padStart(2, '0')
  return Object.freeze({
    order,
    orderLabel,
    stageId,
    icon,
    canonicalTitleKey: `platform.stages.${stageId}`,
    titleKey: `platform.terminals.${platformId}.stages.${stageId}.title`,
    summaryKey: `platform.terminals.${platformId}.stages.${stageId}.summary`,
    tools: Object.freeze([...tools]),
    navTarget,
    secondaryTargets: Object.freeze([...secondaryTargets]),
    copilotPromptKey: `platform.terminals.${platformId}.stages.${stageId}.copilotPrompt`,
  })
}

function buildPlatform({
  id,
  icon,
  intakeType,
  defaultTLSProfile,
  recommendedSignerEngine,
  requiresADB = false,
  stages,
}) {
  return Object.freeze({
    id,
    icon,
    labelKey: `platform.terminals.${id}.label`,
    shortLabelKey: `platform.terminals.${id}.shortLabel`,
    taglineKey: `platform.terminals.${id}.tagline`,
    hintKey: `platform.terminals.${id}.hint`,
    intakeType,
    intakeLabelKey: `platform.intakeTypes.${intakeType}`,
    defaultTLSProfile,
    recommendedSignerEngine,
    signerEngineLabelKey: `platform.signerEngines.${recommendedSignerEngine}`,
    requiresADB,
    stages: Object.freeze(stages.map((st, idx) => buildStage({ platformId: id, order: idx + 1, ...st }))),
  })
}

export const TARGET_PLATFORMS = Object.freeze([
  buildPlatform({
    id: 'android',
    icon: 'smartphone',
    intakeType: 'apk',
    defaultTLSProfile: 'okhttp_android',
    recommendedSignerEngine: 'unidbg_http',
    requiresADB: true,
    stages: [
      {
        stageId: 'capture',
        icon: 'radio',
        tools: ['MITM Proxy', 'AVD / ADB', 'Flows'],
        navTarget: 'capture',
        secondaryTargets: ['flows'],
      },
      {
        stageId: 'static',
        icon: 'file-code',
        tools: ['JADX', 'r2 ELF', 'APK Intake'],
        navTarget: 're-static',
        secondaryTargets: [],
      },
      {
        stageId: 'dynamic',
        icon: 'zap',
        tools: ['Frida Attach', 'DeepTrace', 'Defense'],
        navTarget: 'frida',
        secondaryTargets: ['trace', 're-defense'],
      },
      {
        stageId: 'restore',
        icon: 'cpu',
        tools: ['Unidbg / Qiling', 'CryptoLab', 'Parity'],
        navTarget: 're-emulate',
        secondaryTargets: ['re-crypto'],
      },
      {
        stageId: 'gateway',
        icon: 'globe',
        tools: ['Restored Signer', 'okhttp_android', 'Open API'],
        navTarget: 'gateway',
        secondaryTargets: [],
      },
    ],
  }),

  buildPlatform({
    id: 'web',
    icon: 'globe',
    intakeType: 'web_url',
    defaultTLSProfile: 'chrome_131',
    recommendedSignerEngine: 'script',
    requiresADB: false,
    stages: [
      {
        stageId: 'capture',
        icon: 'radar',
        tools: ['Browser Proxy', 'Flows', 'Web Recon'],
        navTarget: 'recon',
        secondaryTargets: ['flows'],
      },
      {
        stageId: 'static',
        icon: 'file-code',
        tools: ['JS Bundle', 'SourceMap / AST', 'WASM'],
        navTarget: 'recon',
        secondaryTargets: ['re-static'],
      },
      {
        stageId: 'dynamic',
        icon: 'sliders',
        tools: ['Rules JS Hook', 'Plugins', 'DevTools'],
        navTarget: 'rules',
        secondaryTargets: ['plugins'],
      },
      {
        stageId: 'restore',
        icon: 'terminal',
        tools: ['Node.js / QuickJS', 'WASM', 'CryptoLab'],
        navTarget: 'terminal',
        secondaryTargets: ['re-crypto'],
      },
      {
        stageId: 'gateway',
        icon: 'globe',
        tools: ['Node Signer', 'chrome_131', 'Open API'],
        navTarget: 'gateway',
        secondaryTargets: [],
      },
    ],
  }),

  buildPlatform({
    id: 'ios',
    icon: 'command',
    intakeType: 'ipa',
    defaultTLSProfile: 'ios_cfnetwork',
    recommendedSignerEngine: 'script',
    requiresADB: false,
    stages: [
      {
        stageId: 'capture',
        icon: 'radio',
        tools: ['iOS Proxy', 'CA Profile', 'Flows'],
        navTarget: 'capture',
        secondaryTargets: ['flows'],
      },
      {
        stageId: 'static',
        icon: 'file-code',
        tools: ['Mach-O / IPA', 'ObjC / Swift', 'RELab Static'],
        navTarget: 're-static',
        secondaryTargets: [],
      },
      {
        stageId: 'dynamic',
        icon: 'zap',
        tools: ['Frida ObjC', 'SSL Unpin', 'Defense'],
        navTarget: 'frida',
        secondaryTargets: ['re-defense'],
      },
      {
        stageId: 'restore',
        icon: 'key',
        tools: ['CryptoLab', 'Local Script', 'Emulation'],
        navTarget: 're-crypto',
        secondaryTargets: ['re-emulate'],
      },
      {
        stageId: 'gateway',
        icon: 'globe',
        tools: ['Restored Signer', 'ios_cfnetwork', 'Open API'],
        navTarget: 'gateway',
        secondaryTargets: [],
      },
    ],
  }),

  buildPlatform({
    id: 'miniapp',
    icon: 'puzzle',
    intakeType: 'wxapkg',
    defaultTLSProfile: 'chrome_131',
    recommendedSignerEngine: 'script',
    requiresADB: false,
    stages: [
      {
        stageId: 'capture',
        icon: 'activity',
        tools: ['PC / Mobile Proxy', 'Flows', 'HTTPS MITM'],
        navTarget: 'flows',
        secondaryTargets: ['capture'],
      },
      {
        stageId: 'static',
        icon: 'file-code',
        tools: ['wxapkg Unpack', 'JS Bundle', 'Web Recon'],
        navTarget: 'recon',
        secondaryTargets: ['re-static'],
      },
      {
        stageId: 'dynamic',
        icon: 'sliders',
        tools: ['Rules JS Inject', 'Frida Hook', 'Runtime Trace'],
        navTarget: 'rules',
        secondaryTargets: ['frida'],
      },
      {
        stageId: 'restore',
        icon: 'terminal',
        tools: ['Node.js wx.* Stub', 'Sign Restore', 'CryptoLab'],
        navTarget: 'terminal',
        secondaryTargets: ['re-crypto'],
      },
      {
        stageId: 'gateway',
        icon: 'globe',
        tools: ['Node Signer', 'Account Pool', 'Session Pool'],
        navTarget: 'gateway',
        secondaryTargets: [],
      },
    ],
  }),

  buildPlatform({
    id: 'desktop',
    icon: 'terminal',
    intakeType: 'binary_or_api',
    defaultTLSProfile: 'chrome_131',
    recommendedSignerEngine: 'http',
    requiresADB: false,
    stages: [
      {
        stageId: 'capture',
        icon: 'activity',
        tools: ['System Proxy', 'Transparent MITM', 'Flows'],
        navTarget: 'flows',
        secondaryTargets: ['capture'],
      },
      {
        stageId: 'static',
        icon: 'file-code',
        tools: ['r2 ELF / PE / Mach-O', 'Electron asar', 'Symbols'],
        navTarget: 're-static',
        secondaryTargets: [],
      },
      {
        stageId: 'dynamic',
        icon: 'zap',
        tools: ['Local Frida', 'Rules Rewrite', 'IPC Hook'],
        navTarget: 'frida',
        secondaryTargets: ['rules'],
      },
      {
        stageId: 'restore',
        icon: 'key',
        tools: ['Python / Node / HTTP', 'CryptoLab', 'Terminal'],
        navTarget: 're-crypto',
        secondaryTargets: ['terminal'],
      },
      {
        stageId: 'gateway',
        icon: 'globe',
        tools: ['Gateway Route', 'Telemetry', 'Open API'],
        navTarget: 'gateway',
        secondaryTargets: [],
      },
    ],
  }),
])

export const TARGET_PLATFORM_MAP = Object.freeze(
  TARGET_PLATFORMS.reduce((acc, item) => {
    acc[item.id] = item
    return acc
  }, Object.create(null))
)

/**
 * Check whether a raw value is one of the 5 canonical target platform IDs.
 */
export function isValidTargetPlatform(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  return Boolean(clean && Object.prototype.hasOwnProperty.call(TARGET_PLATFORM_MAP, clean))
}

/**
 * Normalize a platform ID or alias into one of the 5 canonical IDs.
 */
export function normalizeTargetPlatform(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  if (!clean) return DEFAULT_TARGET_PLATFORM
  if (Object.prototype.hasOwnProperty.call(TARGET_PLATFORM_MAP, clean)) {
    return clean
  }
  if (Object.prototype.hasOwnProperty.call(PLATFORM_ALIASES, clean)) {
    return PLATFORM_ALIASES[clean]
  }
  return DEFAULT_TARGET_PLATFORM
}

/**
 * Resolve the localStorage key for a given workspace ID (or global fallback).
 */
export function getPlatformStorageKey(workspaceId = '') {
  const cleanWs = String(workspaceId || '').trim()
  return cleanWs ? `${PLATFORM_STORAGE_PREFIX}${cleanWs}` : PLATFORM_DEFAULT_STORAGE_KEY
}

function readStorageRaw(key) {
  try {
    if (typeof localStorage === 'undefined') return ''
    return String(localStorage.getItem(key) || '').trim()
  } catch (_) {
    return ''
  }
}

function writeStorageRaw(key, value) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, value)
    }
  } catch (_) {}
}

/**
 * Read the persisted platform ID for a workspace, falling back to `cap:platform:default`,
 * and finally `DEFAULT_TARGET_PLATFORM` ('android').
 */
export function getPersistedPlatform(workspaceId = '') {
  const cleanWs = String(workspaceId || '').trim()
  if (cleanWs) {
    const wsSaved = readStorageRaw(getPlatformStorageKey(cleanWs))
    if (wsSaved && isValidTargetPlatform(wsSaved)) {
      return wsSaved.toLowerCase()
    }
  }
  const fallbackSaved = readStorageRaw(PLATFORM_DEFAULT_STORAGE_KEY)
  if (fallbackSaved && isValidTargetPlatform(fallbackSaved)) {
    return fallbackSaved.toLowerCase()
  }
  return DEFAULT_TARGET_PLATFORM
}

/**
 * Reactive store holding the active target terminal ID ('android' | 'web' | 'ios' | 'miniapp' | 'desktop').
 */
export const activeTargetPlatform = writable(getPersistedPlatform(''))

/**
 * Derived reactive store resolving the active platform's full 5-stage workflow definition.
 */
export const activePlatformWorkflow = derived(activeTargetPlatform, ($id) =>
  getPlatformWorkflow($id)
)

/**
 * Optional handoff store populated when a user summons Cipher from a platform workflow stage,
 * allowing Copilot / AI Swarm views to consume the pre-seeded platform-aware prompt cleanly.
 */
export const pendingPlatformCopilotPrompt = writable(null)

/**
 * Update the active target terminal and persist to both workspace-scoped storage
 * (`cap:platform:<workspaceId>`) and global fallback (`cap:platform:default`).
 */
export function setActiveTargetPlatform(platformId, workspaceId = '') {
  const normalized = normalizeTargetPlatform(platformId)
  const cleanWs = String(workspaceId || '').trim()
  if (cleanWs) {
    writeStorageRaw(getPlatformStorageKey(cleanWs), normalized)
  }
  writeStorageRaw(PLATFORM_DEFAULT_STORAGE_KEY, normalized)
  activeTargetPlatform.set(normalized)
  return normalized
}

/**
 * Synchronize `activeTargetPlatform` to the persisted preference for the given workspace,
 * falling back to `cap:platform:default` if the workspace has no saved override yet.
 */
export function syncPlatformForWorkspace(workspaceId = '') {
  const resolved = getPersistedPlatform(workspaceId)
  activeTargetPlatform.set(resolved)
  return resolved
}

/**
 * Return the full workflow metadata and 5-stage adapted pipeline for a target platform.
 */
export function getPlatformWorkflow(platformId = DEFAULT_TARGET_PLATFORM) {
  const normalized = normalizeTargetPlatform(platformId)
  return TARGET_PLATFORM_MAP[normalized] || TARGET_PLATFORM_MAP[DEFAULT_TARGET_PLATFORM]
}

/**
 * Return a single stage definition from a platform workflow by stageId.
 */
export function getPlatformStage(platformId, stageId) {
  const wf = getPlatformWorkflow(platformId)
  const cleanStage = String(stageId || '').trim().toLowerCase()
  return wf.stages.find((s) => s.stageId === cleanStage) || null
}

/**
 * Build a localized stage-specific prompt to seed Cipher when the user clicks "Ask Cipher".
 */
export function buildStageCopilotPrompt(platformId, stageId, activeLocale = undefined) {
  const wf = getPlatformWorkflow(platformId)
  const stage = getPlatformStage(wf.id, stageId) || wf.stages[0]
  return translate(stage.copilotPromptKey, undefined, activeLocale)
}

/**
 * Build a structured platform context block so Cipher & AI Swarm always adapt their
 * guidance, tools, and assumptions to the active target terminal (Android, Web/H5,
 * iOS, MiniApp, or Desktop/Protocol).
 *
 * @param {string} [platformId] - Target platform ID (defaults to current store value)
 * @param {string | { stageId?: string, locale?: string }} [options]
 * @returns {string}
 */
export function buildPlatformCopilotHint(platformId = undefined, options = undefined) {
  const resolvedId = platformId !== undefined && platformId !== null && String(platformId).trim() !== ''
    ? platformId
    : get(activeTargetPlatform)
  const wf = getPlatformWorkflow(resolvedId)

  let stageId = ''
  let activeLocale = undefined
  if (typeof options === 'string') {
    stageId = options
  } else if (options && typeof options === 'object') {
    stageId = String(options.stageId || '').trim()
    activeLocale = options.locale
  }

  const platformName = translate(wf.labelKey, undefined, activeLocale)
  const intakeLabel = translate(wf.intakeLabelKey, undefined, activeLocale)
  const signerLabel = translate(wf.signerEngineLabelKey, undefined, activeLocale)
  const hintText = translate(wf.hintKey, undefined, activeLocale)

  const lines = [
    translate('platform.copilotHint.header', { platform: platformName, id: wf.id }, activeLocale),
    translate(
      'platform.copilotHint.profileLine',
      {
        intake: `${intakeLabel} (${wf.intakeType})`,
        tls: wf.defaultTLSProfile,
        signer: `${signerLabel} (${wf.recommendedSignerEngine})`,
      },
      activeLocale
    ),
    translate('platform.copilotHint.guidanceLabel', { hint: hintText }, activeLocale),
    translate('platform.copilotHint.pipelineLabel', undefined, activeLocale),
  ]

  for (const stage of wf.stages) {
    lines.push(
      '  - ' +
        translate(
          'platform.copilotHint.stageLine',
          {
            order: stage.orderLabel,
            title: translate(stage.titleKey, undefined, activeLocale),
            module: stage.navTarget,
            tools: stage.tools.join(', '),
          },
          activeLocale
        )
    )
  }

  if (stageId) {
    const focus = getPlatformStage(wf.id, stageId)
    if (focus) {
      lines.push(
        translate(
          'platform.copilotHint.focusStage',
          {
            order: focus.orderLabel,
            title: translate(focus.titleKey, undefined, activeLocale),
            prompt: translate(focus.copilotPromptKey, undefined, activeLocale),
          },
          activeLocale
        )
      )
    }
  }

  return lines.join('\n')
}
