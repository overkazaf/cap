import { writable } from 'svelte/store'

export const RE_SECTION_IDS = ['re-static', 're-emulate', 're-defense', 're-crypto']

export const DEFAULT_STAGE_SUBTABS = {
  'stage-intake': 'capture',
  'stage-traffic': 'flows',
  'stage-reverse': 'trace',
  'stage-emulate': 're-emulate',
}

export const stageSubTabs = writable({ ...DEFAULT_STAGE_SUBTABS })
export const pipelineHubTab = writable('overview') // 'overview' | 'notebook' | 'parity'

export function isRESection(pageId) {
  return RE_SECTION_IDS.includes(pageId)
}

export function setStageSubTab(stageId, subTab) {
  const cleanStage = String(stageId || '').trim()
  const cleanTab = String(subTab || '').trim()
  if (!cleanStage || !cleanTab) return
  if (!(cleanStage in DEFAULT_STAGE_SUBTABS)) return
  stageSubTabs.update((prev) => ({
    ...(prev || DEFAULT_STAGE_SUBTABS),
    [cleanStage]: cleanTab,
  }))
}

export const PAGES = [
  // Group 1 — Pipeline Command Center
  {
    id: 'pipeline',
    label: 'Pipeline Hub',
    title: 'Pipeline Command Center',
    subtitle: 'Case-driven 5-stage RE & service-reconstruction control center',
    labelKey: 'common.nav.pages.pipeline.label',
    titleKey: 'common.nav.pages.pipeline.title',
    subtitleKey: 'common.nav.pages.pipeline.subtitle',
    icon: 'layers',
    group: 'pipeline',
    shortcut: '1',
  },

  // Group 2 — 5-Stage Pipeline Workspaces
  {
    id: 'stage-intake',
    label: '01 · Intake & Recon',
    title: 'Stage 01 · Intake & Recon',
    subtitle: 'MITM Capture Control, Android device setup & Site Reconnaissance',
    labelKey: 'common.nav.pages.stage-intake.label',
    titleKey: 'common.nav.pages.stage-intake.title',
    subtitleKey: 'common.nav.pages.stage-intake.subtitle',
    icon: 'radar',
    group: 'stages',
    shortcut: '2',
  },
  {
    id: 'stage-traffic',
    label: '02 · Traffic & Protocol',
    title: 'Stage 02 · Traffic & Protocol',
    subtitle: 'Flows Inspector, Intercept Rules & Scriptable Analyzer Plugins',
    labelKey: 'common.nav.pages.stage-traffic.label',
    titleKey: 'common.nav.pages.stage-traffic.title',
    subtitleKey: 'common.nav.pages.stage-traffic.subtitle',
    icon: 'activity',
    group: 'stages',
    shortcut: '3',
  },
  {
    id: 'stage-reverse',
    label: '03 · Static & Dynamic RE',
    title: 'Stage 03 · Static & Dynamic RE',
    subtitle: 'DeepTrace, Static RE (r2/JADX/iOS), Frida Studio & Deobf/TLS',
    labelKey: 'common.nav.pages.stage-reverse.label',
    titleKey: 'common.nav.pages.stage-reverse.title',
    subtitleKey: 'common.nav.pages.stage-reverse.subtitle',
    icon: 'git-branch',
    group: 'stages',
    shortcut: '4',
  },
  {
    id: 'stage-emulate',
    label: '04 · Emulate & Crypto',
    title: 'Stage 04 · Emulate & Crypto',
    subtitle: 'Unidbg/Qiling/angr Emulation, ExecTrace, CryptoLab & White-Box DFA',
    labelKey: 'common.nav.pages.stage-emulate.label',
    titleKey: 'common.nav.pages.stage-emulate.title',
    subtitleKey: 'common.nav.pages.stage-emulate.subtitle',
    icon: 'cpu',
    group: 'stages',
    shortcut: '5',
  },
  {
    id: 'stage-gateway',
    label: '05 · Service Reconstruction',
    title: 'Stage 05 · Service Reconstruction',
    subtitle: 'Open API HTTP Gateway, Proxy/Device/Account Pools & Managed Signers',
    labelKey: 'common.nav.pages.stage-gateway.label',
    titleKey: 'common.nav.pages.stage-gateway.title',
    subtitleKey: 'common.nav.pages.stage-gateway.subtitle',
    icon: 'globe',
    group: 'stages',
    shortcut: '6',
  },

  // Group 3 — System Tools
  {
    id: 'terminal',
    label: 'Terminal',
    title: 'Workbench Shell',
    subtitle: 'Execute CLI, ADB & reverse-engineering commands',
    labelKey: 'common.nav.pages.terminal.label',
    titleKey: 'common.nav.pages.terminal.title',
    subtitleKey: 'common.nav.pages.terminal.subtitle',
    icon: 'terminal',
    group: 'tools',
    shortcut: '0',
  },
  {
    id: 'settings',
    label: 'Settings',
    title: 'Preferences',
    subtitle: 'Appearance, proxy defaults, RE toolchain & gateway configuration',
    labelKey: 'common.nav.pages.settings.label',
    titleKey: 'common.nav.pages.settings.title',
    subtitleKey: 'common.nav.pages.settings.subtitle',
    icon: 'settings',
    group: 'tools',
    shortcut: ',',
  },
]

export const PAGE_GROUPS = [
  { id: 'pipeline', label: 'Pipeline', labelKey: 'common.nav.groups.pipeline' },
  { id: 'stages', label: 'RE Stages', labelKey: 'common.nav.groups.stages' },
  { id: 'tools', label: 'System', labelKey: 'common.nav.groups.tools' },
]

// All 15 individual sub-tools for 1-keystroke Command Palette (⌘K) access
export const SUB_TOOLS = [
  { id: 'notebook', stageId: 'pipeline', hubTab: 'notebook', icon: 'bookmark', labelKey: 'common.nav.pages.notebook.label', titleKey: 'common.nav.pages.notebook.title', subtitleKey: 'common.nav.pages.notebook.subtitle', stageNum: 'HUB' },
  { id: 'capture', stageId: 'stage-intake', subTab: 'capture', icon: 'radio', labelKey: 'common.nav.pages.capture.label', titleKey: 'common.nav.pages.capture.title', subtitleKey: 'common.nav.pages.capture.subtitle', stageNum: '01' },
  { id: 'recon', stageId: 'stage-intake', subTab: 'recon', icon: 'radar', labelKey: 'common.nav.pages.recon.label', titleKey: 'common.nav.pages.recon.title', subtitleKey: 'common.nav.pages.recon.subtitle', stageNum: '01' },
  { id: 'flows', stageId: 'stage-traffic', subTab: 'flows', icon: 'activity', labelKey: 'common.nav.pages.flows.label', titleKey: 'common.nav.pages.flows.title', subtitleKey: 'common.nav.pages.flows.subtitle', stageNum: '02' },
  { id: 'rules', stageId: 'stage-traffic', subTab: 'rules', icon: 'sliders', labelKey: 'common.nav.pages.rules.label', titleKey: 'common.nav.pages.rules.title', subtitleKey: 'common.nav.pages.rules.subtitle', stageNum: '02' },
  { id: 'plugins', stageId: 'stage-traffic', subTab: 'plugins', icon: 'puzzle', labelKey: 'common.nav.pages.plugins.label', titleKey: 'common.nav.pages.plugins.title', subtitleKey: 'common.nav.pages.plugins.subtitle', stageNum: '02' },
  { id: 'trace', stageId: 'stage-reverse', subTab: 'trace', icon: 'git-branch', labelKey: 'common.nav.pages.trace.label', titleKey: 'common.nav.pages.trace.title', subtitleKey: 'common.nav.pages.trace.subtitle', stageNum: '03' },
  { id: 're-static', stageId: 'stage-reverse', subTab: 're-static', icon: 'file-code', labelKey: 'common.nav.pages.re-static.label', titleKey: 'common.nav.pages.re-static.title', subtitleKey: 'common.nav.pages.re-static.subtitle', stageNum: '03' },
  { id: 'frida', stageId: 'stage-reverse', subTab: 'frida', icon: 'zap', labelKey: 'common.nav.pages.frida.label', titleKey: 'common.nav.pages.frida.title', subtitleKey: 'common.nav.pages.frida.subtitle', stageNum: '03' },
  { id: 're-defense', stageId: 'stage-reverse', subTab: 're-defense', icon: 'shield', labelKey: 'common.nav.pages.re-defense.label', titleKey: 'common.nav.pages.re-defense.title', subtitleKey: 'common.nav.pages.re-defense.subtitle', stageNum: '03' },
  { id: 're-emulate', stageId: 'stage-emulate', subTab: 're-emulate', icon: 'cpu', labelKey: 'common.nav.pages.re-emulate.label', titleKey: 'common.nav.pages.re-emulate.title', subtitleKey: 'common.nav.pages.re-emulate.subtitle', stageNum: '04' },
  { id: 're-crypto', stageId: 'stage-emulate', subTab: 're-crypto', icon: 'key', labelKey: 'common.nav.pages.re-crypto.label', titleKey: 'common.nav.pages.re-crypto.title', subtitleKey: 'common.nav.pages.re-crypto.subtitle', stageNum: '04' },
  { id: 'gateway', stageId: 'stage-gateway', subTab: 'gateway', icon: 'globe', labelKey: 'common.nav.pages.gateway.label', titleKey: 'common.nav.pages.gateway.title', subtitleKey: 'common.nav.pages.gateway.subtitle', stageNum: '05' },
  { id: 'terminal', stageId: 'terminal', icon: 'terminal', labelKey: 'common.nav.pages.terminal.label', titleKey: 'common.nav.pages.terminal.title', subtitleKey: 'common.nav.pages.terminal.subtitle', stageNum: 'SYS' },
  { id: 'settings', stageId: 'settings', icon: 'settings', labelKey: 'common.nav.pages.settings.label', titleKey: 'common.nav.pages.settings.title', subtitleKey: 'common.nav.pages.settings.subtitle', stageNum: 'SYS' },
]

// Backward-compatible mapping from legacy page IDs and backend stage IDs to
// canonical 6-stage top-level pages + sub-tabs.
const LEGACY_ROUTES = {
  notebook: { page: 'pipeline', hubTab: 'notebook' },
  capture: { page: 'stage-intake', subTab: 'capture' },
  recon: { page: 'stage-intake', subTab: 'recon' },
  flows: { page: 'stage-traffic', subTab: 'flows' },
  rules: { page: 'stage-traffic', subTab: 'rules' },
  plugins: { page: 'stage-traffic', subTab: 'plugins' },
  trace: { page: 'stage-reverse', subTab: 'trace' },
  relab: { page: 'stage-reverse', subTab: 're-static' },
  're-static': { page: 'stage-reverse', subTab: 're-static' },
  frida: { page: 'stage-reverse', subTab: 'frida' },
  're-defense': { page: 'stage-reverse', subTab: 're-defense' },
  're-emulate': { page: 'stage-emulate', subTab: 're-emulate' },
  're-crypto': { page: 'stage-emulate', subTab: 're-crypto' },
  gateway: { page: 'stage-gateway' },
  'stage-1-intake': { page: 'stage-intake' },
  'stage-2-traffic': { page: 'stage-traffic' },
  'stage-3-reverse': { page: 'stage-reverse' },
  'stage-4-emulate': { page: 'stage-emulate' },
  'stage-5-gateway': { page: 'stage-gateway' },
}

export const currentPage = writable('pipeline')

export function navigate(pageId, opts = null) {
  const raw = String(pageId || '').trim()
  if (!raw) return

  const legacy = LEGACY_ROUTES[raw]
  if (legacy) {
    if (legacy.hubTab) {
      pipelineHubTab.set(legacy.hubTab)
    }
    if (legacy.subTab) {
      setStageSubTab(legacy.page, legacy.subTab)
    }
    if (opts?.subTab) {
      setStageSubTab(legacy.page, opts.subTab)
    }
    if (opts?.hubTab && legacy.page === 'pipeline') {
      pipelineHubTab.set(opts.hubTab)
    }
    currentPage.set(legacy.page)
    return
  }

  if (PAGES.some((p) => p.id === raw)) {
    if (opts?.subTab) {
      setStageSubTab(raw, opts.subTab)
    }
    if (opts?.hubTab && raw === 'pipeline') {
      pipelineHubTab.set(opts.hubTab)
    }
    currentPage.set(raw)
  }
}

export function getPageMeta(pageId) {
  const raw = String(pageId || '').trim()
  const resolved = LEGACY_ROUTES[raw]?.page || raw
  return PAGES.find((p) => p.id === resolved) || PAGES[0]
}
