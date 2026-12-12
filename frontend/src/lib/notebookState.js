import { writable, get } from 'svelte/store'
import './locales/notebook.js'
import { translate } from './i18n.js'
import { navigate } from './navigation.js'
import { openRELab, reLabState } from './reLabState.js'
import { openRecon } from './reconState.js'
import { openFridaStudio } from './fridaState.js'
import { toast } from './toast.js'

export const ARTIFACT_KINDS = ['address', 'symbol', 'api', 'key', 'secret', 'hook', 'ioc']

export const NOTE_CATEGORIES = ['observation', 'hypothesis', 'finding', 'snippet', 'todo']

export const RE_MODULES = [
  'pkgvault',
  're-defense',
  're-static',
  'trace',
  'frida',
  're-emulate',
  're-crypto',
  'recon',
  'flows',
  'rules',
  'plugins',
  'gateway',
  'capture',
  'terminal',
  'general',
]

// Verified Icon.svelte names & i18n label keys for every RE module
export const RE_MODULE_META = Object.freeze({
  pkgvault: { id: 'pkgvault', icon: 'box', labelKey: 'notebook.modules.pkgvault' },
  're-defense': { id: 're-defense', icon: 'shield', labelKey: 'notebook.modules.re-defense' },
  're-static': { id: 're-static', icon: 'file-code', labelKey: 'notebook.modules.re-static' },
  trace: { id: 'trace', icon: 'git-branch', labelKey: 'notebook.modules.trace' },
  frida: { id: 'frida', icon: 'zap', labelKey: 'notebook.modules.frida' },
  're-emulate': { id: 're-emulate', icon: 'cpu', labelKey: 'notebook.modules.re-emulate' },
  're-crypto': { id: 're-crypto', icon: 'key', labelKey: 'notebook.modules.re-crypto' },
  recon: { id: 'recon', icon: 'radar', labelKey: 'notebook.modules.recon' },
  flows: { id: 'flows', icon: 'activity', labelKey: 'notebook.modules.flows' },
  rules: { id: 'rules', icon: 'sliders', labelKey: 'notebook.modules.rules' },
  plugins: { id: 'plugins', icon: 'puzzle', labelKey: 'notebook.modules.plugins' },
  gateway: { id: 'gateway', icon: 'globe', labelKey: 'notebook.modules.gateway' },
  capture: { id: 'capture', icon: 'radio', labelKey: 'notebook.modules.capture' },
  terminal: { id: 'terminal', icon: 'terminal', labelKey: 'notebook.modules.terminal' },
  general: { id: 'general', icon: 'bookmark', labelKey: 'notebook.modules.general' },
})

export function getREModuleMeta(moduleId) {
  const clean = String(moduleId || '').trim().toLowerCase()
  return RE_MODULE_META[clean] || RE_MODULE_META.general
}

export const reCases = writable([])
export const activeRECase = writable(null)
export const notebookTab = writable('guide') // 'guide' | 'blackboard3d' | 'artifacts' | 'notes'
export const notebookPreferredTab = writable('')
export const noteDrawerOpen = writable(false)
export const noteDrawerTab = writable('note') // 'note' | 'artifact'
export const noteDrawerPrefill = writable(null)

/**
 * Open the Case Notebook directly on the 3D Evidence Blackboard tab.
 * Optionally switches to a specific case ID first.
 */
export function openCase3DBlackboard(caseId = '') {
  const cleanId = String(caseId || '').trim()
  if (cleanId && cleanId !== String(get(activeRECase)?.id || '').trim()) {
    void selectRECase(cleanId)
  }
  notebookPreferredTab.set('blackboard3d')
  notebookTab.set('blackboard3d')
  navigate('notebook')
}

let refreshGen = 0
let drawerSeq = 0

function appApi() {
  return window?.go?.wailsgui?.App
}

/**
 * Safely refresh the RE cases summary list and active RE case detail from backend.
 * Uses a generation counter so out-of-order async responses never overwrite newer state.
 */
export async function refreshRECases() {
  const gen = ++refreshGen
  const api = appApi()
  if (!api?.ListRECases && !api?.GetActiveRECase) {
    return { cases: get(reCases), activeCase: get(activeRECase) }
  }

  try {
    const [casesRes, activeRes] = await Promise.all([
      api.ListRECases ? api.ListRECases() : Promise.resolve([]),
      api.GetActiveRECase ? api.GetActiveRECase() : Promise.resolve(null),
    ])

    if (gen !== refreshGen) {
      return { cases: get(reCases), activeCase: get(activeRECase) }
    }

    const list = Array.isArray(casesRes) ? casesRes : []
    const active = activeRes && typeof activeRes === 'object' ? activeRes : null
    reCases.set(list)
    activeRECase.set(active)
    return { cases: list, activeCase: active }
  } catch (err) {
    if (gen === refreshGen) {
      console.error('[notebookState] refreshRECases failed:', err)
    }
    return { cases: get(reCases), activeCase: get(activeRECase) }
  }
}

/**
 * Set the active RE case on backend and refresh local stores.
 */
export async function selectRECase(id) {
  const caseId = String(id || '').trim()
  if (!caseId) return null
  const api = appApi()
  if (api?.SetActiveRECase) {
    await api.SetActiveRECase(caseId)
  }
  const { activeCase } = await refreshRECases()
  return activeCase
}

/**
 * Open the global Quick-Note / Pin-Artifact slide-over drawer with optional prefill data.
 *
 * @param {object} [prefill]
 * @param {'note'|'artifact'} [prefill.tab]
 * @param {string} [prefill.module]
 * @param {string} [prefill.title]
 * @param {string} [prefill.content]
 * @param {string} [prefill.category]
 * @param {string[]|string} [prefill.tags]
 * @param {string} [prefill.kind]
 * @param {string} [prefill.label]
 * @param {string} [prefill.value]
 * @param {string} [prefill.note]
 * @param {boolean} [prefill.pinned]
 */
export function openNoteDrawer(prefill = {}) {
  const src = prefill && typeof prefill === 'object' ? prefill : {}
  const targetTab = src.tab === 'artifact' ? 'artifact' : 'note'

  noteDrawerTab.set(targetTab)
  noteDrawerPrefill.set({
    seq: ++drawerSeq,
    ts: Date.now(),
    tab: targetTab,
    module: typeof src.module === 'string' ? src.module : '',
    title: typeof src.title === 'string' ? src.title : '',
    content: typeof src.content === 'string' ? src.content : '',
    category: typeof src.category === 'string' ? src.category : '',
    tags: Array.isArray(src.tags) ? src.tags : (typeof src.tags === 'string' ? src.tags : ''),
    kind: typeof src.kind === 'string' ? src.kind : '',
    label: typeof src.label === 'string' ? src.label : '',
    value: typeof src.value === 'string' ? src.value : '',
    note: typeof src.note === 'string' ? src.note : '',
    pinned: typeof src.pinned === 'boolean' ? src.pinned : undefined,
  })
  noteDrawerOpen.set(true)

  // Keep case list and active case fresh whenever the drawer opens
  refreshRECases()
}

export function closeNoteDrawer() {
  noteDrawerOpen.set(false)
}

/**
 * One-click pin an artifact from any workspace into the active RE case
 * (or let backend auto-create a Quick Scratchpad case when none exists).
 */
export async function quickPinArtifact({
  kind = 'ioc',
  label = '',
  value = '',
  module = '',
  note = '',
  pinned = true,
  caseId = '',
  silent = false,
} = {}) {
  const api = appApi()
  if (!api?.UpsertREArtifact) {
    throw new Error(translate('notebook.errors.backendUnavailable'))
  }

  const normalizedKind = ARTIFACT_KINDS.includes(kind) ? kind : 'ioc'
  const cleanValue = String(value || '').trim()
  const cleanLabel = String(label || '').trim() || cleanValue.slice(0, 48)
  if (!cleanLabel && !cleanValue) {
    throw new Error(translate('notebook.errors.artifactRequired'))
  }

  const targetCaseId = String(caseId || get(activeRECase)?.id || '').trim()
  const req = {
    id: '',
    kind: normalizedKind,
    label: cleanLabel,
    value: cleanValue || cleanLabel,
    module: String(module || '').trim(),
    note: String(note || '').trim(),
    pinned: Boolean(pinned),
  }

  const saved = await api.UpsertREArtifact(targetCaseId, req)
  await refreshRECases()

  if (!silent) {
    toast.success(
      translate('notebook.toast.artifactPinned', {
        label: saved?.label || cleanLabel,
      }),
    )
  }
  return saved
}

/**
 * Smart cross-workspace handoff for the 6-step APK Guided Workflow.
 * Pre-populates target APK, target SO, package name, or target domain
 * in the destination workspace before navigating.
 */
export function launchGuideStep(step, caseObj = null, options = {}) {
  const c = caseObj || get(activeRECase) || {}
  const apkPath = String(c.target_apk || '').trim()
  const binaryPath = String(c.target_so || '').trim()
  const packageName = String(c.package_name || '').trim()
  const targetDomain = String(c.target_domain || '').trim()

  const targetPage = String(options.targetPage || step?.target_page || '').trim()
  const targetSubTab = String(options.targetSubTab || step?.target_sub_tab || '').trim()
  const deobfView = String(options.deobfView || '').trim()

  if (targetPage === 're-defense') {
    if (packageName) {
      reLabState.stealthOpts = { ...(reLabState.stealthOpts || {}), target_package: packageName }
      reLabState.genTargetPkg = packageName
    }
    if (binaryPath) {
      reLabState.stealthOpts = { ...(reLabState.stealthOpts || {}), target_so: binaryPath }
      reLabState.genSoPath = binaryPath
    }
    if (apkPath) {
      reLabState.tlsApkPath = apkPath
      reLabState.genApkPath = apkPath
    }
    openRELab({
      subTab: 'deobf',
      deobfView: deobfView || 'audit',
      apkPath,
      binaryPath,
      packageName,
      scanPath: apkPath || binaryPath,
    })
    return
  }

  if (targetPage === 're-static') {
    const resolvedSubTab =
      targetSubTab === 'jadx'
        ? 'jadx'
        : targetSubTab === 'native'
          ? 'native'
          : (binaryPath ? 'native' : 'jadx')
    openRELab({
      subTab: resolvedSubTab,
      apkPath,
      binaryPath,
      packageName,
    })
    return
  }

  if (targetPage === 're-emulate') {
    if (packageName) {
      reLabState.autoStubPkg = packageName
    }
    openRELab({
      subTab: targetSubTab === 'exectrace' ? 'exectrace' : 'emulate',
      apkPath,
      binaryPath,
      packageName,
    })
    return
  }

  if (targetPage === 're-crypto') {
    openRELab({
      subTab: 'cryptolab',
      apkPath,
      binaryPath,
      packageName,
    })
    return
  }

  if (targetPage === 'frida') {
    openFridaStudio({
      target: packageName,
    })
    return
  }

  if (targetPage === 'recon') {
    openRecon({
      target: targetDomain,
      tab: options.reconTab || 'domain',
    })
    return
  }

  if (targetPage === 'trace') {
    navigate('trace')
    return
  }

  if (targetPage === 'gateway') {
    navigate('gateway')
    return
  }

  if (targetPage) {
    navigate(targetPage)
  }
}
