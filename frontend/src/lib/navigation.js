import { writable } from 'svelte/store'

export const RE_SECTION_IDS = ['re-static', 're-emulate', 're-defense', 're-crypto']

export const DEFAULT_STAGE_SUBTABS = {
  'capture-hub': 'flows',
  'reverse-hub': 're-static',
  'publish-hub': 'gateway',
}

export const stageSubTabs = writable({ ...DEFAULT_STAGE_SUBTABS })
export const pipelineHubTab = writable('overview') // 'overview' | 'workspaces' | 'harness' | 'notebook' | 'parity' | 'marketplace'

export function isRESection(pageId) {
  return RE_SECTION_IDS.includes(pageId)
}

// Backward-compatible mapping from legacy page IDs and backend stage IDs to
// canonical 4-workspace hubs + sub-tabs.
const LEGACY_ROUTES = {
  notebook: { page: 'pipeline', hubTab: 'notebook' },
  general: { page: 'pipeline', hubTab: 'notebook' },
  pkgvault: { page: 'pipeline', hubTab: 'packages' },
  packages: { page: 'pipeline', hubTab: 'packages' },
  marketplace: { page: 'pipeline', hubTab: 'marketplace' },
  'stage-intake': { page: 'capture-hub', subTab: 'capture' },
  'stage-1-intake': { page: 'capture-hub', subTab: 'capture' },
  capture: { page: 'capture-hub', subTab: 'capture' },
  recon: { page: 'capture-hub', subTab: 'recon' },
  'stage-traffic': { page: 'capture-hub', subTab: 'flows' },
  'stage-2-traffic': { page: 'capture-hub', subTab: 'flows' },
  flows: { page: 'capture-hub', subTab: 'flows' },
  rules: { page: 'capture-hub', subTab: 'rules' },
  plugins: { page: 'capture-hub', subTab: 'plugins' },
  'stage-reverse': { page: 'reverse-hub', subTab: 're-static' },
  'stage-3-reverse': { page: 'reverse-hub', subTab: 're-static' },
  're-static': { page: 'reverse-hub', subTab: 're-static' },
  relab: { page: 'reverse-hub', subTab: 're-static' },
  frida: { page: 'reverse-hub', subTab: 'frida' },
  trace: { page: 'reverse-hub', subTab: 'trace' },
  're-defense': { page: 'reverse-hub', subTab: 're-defense' },
  'stage-emulate': { page: 'reverse-hub', subTab: 're-emulate' },
  'stage-4-emulate': { page: 'reverse-hub', subTab: 're-emulate' },
  're-emulate': { page: 'reverse-hub', subTab: 're-emulate' },
  're-crypto': { page: 'reverse-hub', subTab: 're-crypto' },
  'pro-deobf': { page: 'reverse-hub', subTab: 'pro-deobf' },
  'stage-gateway': { page: 'publish-hub', subTab: 'gateway' },
  'stage-5-gateway': { page: 'publish-hub', subTab: 'gateway' },
  gateway: { page: 'publish-hub', subTab: 'gateway' },
  terminal: { page: 'publish-hub', subTab: 'terminal' },
  'pro-cluster': { page: 'publish-hub', subTab: 'pro-cluster' },
}

export function setStageSubTab(stageId, subTab) {
  const rawStage = String(stageId || '').trim()
  const cleanStage = LEGACY_ROUTES[rawStage]?.page || rawStage
  const cleanTab = String(subTab || '').trim()
  if (!cleanStage || !cleanTab) return
  if (!(cleanStage in DEFAULT_STAGE_SUBTABS)) return
  stageSubTabs.update((prev) => ({
    ...(prev || DEFAULT_STAGE_SUBTABS),
    [cleanStage]: cleanTab,
  }))
}

export const PAGES = [
  // 4 Primary Workspaces (⌘1–⌘4)
  {
    id: 'pipeline',
    label: 'Overview',
    title: 'Overview',
    subtitle: 'Case Hub, 1-Click APK Intake, AI Harness, Case Notebook & Parity',
    labelKey: 'common.nav.pages.pipeline.label',
    titleKey: 'common.nav.pages.pipeline.title',
    subtitleKey: 'common.nav.pages.pipeline.subtitle',
    icon: 'layers',
    group: 'primary',
    shortcut: '1',
  },
  {
    id: 'capture-hub',
    label: 'Capture',
    title: 'Capture',
    subtitle: 'Flows Inspector, MITM Capture & Devices, Intercept Rules, Recon & Plugins',
    labelKey: 'common.nav.pages.capture-hub.label',
    titleKey: 'common.nav.pages.capture-hub.title',
    subtitleKey: 'common.nav.pages.capture-hub.subtitle',
    icon: 'activity',
    group: 'primary',
    shortcut: '2',
  },
  {
    id: 'reverse-hub',
    label: 'Reverse',
    title: 'Reverse',
    subtitle: 'Static RE (r2/JADX/iOS), Frida Studio, DeepTrace, Emulation, CryptoLab & Defense',
    labelKey: 'common.nav.pages.reverse-hub.label',
    titleKey: 'common.nav.pages.reverse-hub.title',
    subtitleKey: 'common.nav.pages.reverse-hub.subtitle',
    icon: 'git-branch',
    group: 'primary',
    shortcut: '3',
  },
  {
    id: 'publish-hub',
    label: 'Publish',
    title: 'Publish',
    subtitle: 'Open API HTTP Gateway, Signer Pools & Workbench Terminal',
    labelKey: 'common.nav.pages.publish-hub.label',
    titleKey: 'common.nav.pages.publish-hub.title',
    subtitleKey: 'common.nav.pages.publish-hub.subtitle',
    icon: 'globe',
    group: 'primary',
    shortcut: '4',
  },

  // Footer Utility Workspace (⌘,)
  {
    id: 'settings',
    label: 'Settings',
    title: 'Settings',
    subtitle: 'Appearance, proxy defaults, RE toolchain & gateway configuration',
    labelKey: 'common.nav.pages.settings.label',
    titleKey: 'common.nav.pages.settings.title',
    subtitleKey: 'common.nav.pages.settings.subtitle',
    icon: 'settings',
    group: 'footer',
    shortcut: ',',
  },
]

export const PRIMARY_PAGES = PAGES.filter((p) => p.group === 'primary')

export const PAGE_GROUPS = [
  { id: 'primary', label: 'Workspaces', labelKey: 'common.nav.groups.pipeline' },
  { id: 'footer', label: 'System', labelKey: 'common.nav.groups.tools' },
]

// All individual sub-tools for 1-keystroke Command Palette (⌘K) access
export const SUB_TOOLS = [
  { id: 'notebook', stageId: 'pipeline', hubTab: 'notebook', icon: 'bookmark', labelKey: 'common.nav.pages.notebook.label', titleKey: 'common.nav.pages.notebook.title', subtitleKey: 'common.nav.pages.notebook.subtitle', stageNum: '01' },
  { id: 'marketplace', stageId: 'pipeline', hubTab: 'marketplace', icon: 'box', labelKey: 'common.nav.pages.marketplace.label', titleKey: 'common.nav.pages.marketplace.title', subtitleKey: 'common.nav.pages.marketplace.subtitle', stageNum: '01' },
  { id: 'flows', stageId: 'capture-hub', subTab: 'flows', icon: 'activity', labelKey: 'common.nav.pages.flows.label', titleKey: 'common.nav.pages.flows.title', subtitleKey: 'common.nav.pages.flows.subtitle', stageNum: '02' },
  { id: 'capture', stageId: 'capture-hub', subTab: 'capture', icon: 'radio', labelKey: 'common.nav.pages.capture.label', titleKey: 'common.nav.pages.capture.title', subtitleKey: 'common.nav.pages.capture.subtitle', stageNum: '02' },
  { id: 'rules', stageId: 'capture-hub', subTab: 'rules', icon: 'sliders', labelKey: 'common.nav.pages.rules.label', titleKey: 'common.nav.pages.rules.title', subtitleKey: 'common.nav.pages.rules.subtitle', stageNum: '02' },
  { id: 'recon', stageId: 'capture-hub', subTab: 'recon', icon: 'radar', labelKey: 'common.nav.pages.recon.label', titleKey: 'common.nav.pages.recon.title', subtitleKey: 'common.nav.pages.recon.subtitle', stageNum: '02' },
  { id: 'plugins', stageId: 'capture-hub', subTab: 'plugins', icon: 'puzzle', labelKey: 'common.nav.pages.plugins.label', titleKey: 'common.nav.pages.plugins.title', subtitleKey: 'common.nav.pages.plugins.subtitle', stageNum: '02' },
  { id: 're-static', stageId: 'reverse-hub', subTab: 're-static', icon: 'file-code', labelKey: 'common.nav.pages.re-static.label', titleKey: 'common.nav.pages.re-static.title', subtitleKey: 'common.nav.pages.re-static.subtitle', stageNum: '03' },
  { id: 'frida', stageId: 'reverse-hub', subTab: 'frida', icon: 'zap', labelKey: 'common.nav.pages.frida.label', titleKey: 'common.nav.pages.frida.title', subtitleKey: 'common.nav.pages.frida.subtitle', stageNum: '03' },
  { id: 'trace', stageId: 'reverse-hub', subTab: 'trace', icon: 'git-branch', labelKey: 'common.nav.pages.trace.label', titleKey: 'common.nav.pages.trace.title', subtitleKey: 'common.nav.pages.trace.subtitle', stageNum: '03' },
  { id: 're-emulate', stageId: 'reverse-hub', subTab: 're-emulate', icon: 'cpu', labelKey: 'common.nav.pages.re-emulate.label', titleKey: 'common.nav.pages.re-emulate.title', subtitleKey: 'common.nav.pages.re-emulate.subtitle', stageNum: '03' },
  { id: 're-crypto', stageId: 'reverse-hub', subTab: 're-crypto', icon: 'key', labelKey: 'common.nav.pages.re-crypto.label', titleKey: 'common.nav.pages.re-crypto.title', subtitleKey: 'common.nav.pages.re-crypto.subtitle', stageNum: '03' },
  { id: 're-defense', stageId: 'reverse-hub', subTab: 're-defense', icon: 'shield', labelKey: 'common.nav.pages.re-defense.label', titleKey: 'common.nav.pages.re-defense.title', subtitleKey: 'common.nav.pages.re-defense.subtitle', stageNum: '03' },
  { id: 'pro-deobf', stageId: 'reverse-hub', subTab: 'pro-deobf', icon: 'cpu', labelKey: 'common.nav.pages.pro-deobf.label', titleKey: 'common.nav.pages.pro-deobf.title', subtitleKey: 'common.nav.pages.pro-deobf.subtitle', stageNum: 'PRO' },
  { id: 'gateway', stageId: 'publish-hub', subTab: 'gateway', icon: 'globe', labelKey: 'common.nav.pages.gateway.label', titleKey: 'common.nav.pages.gateway.title', subtitleKey: 'common.nav.pages.gateway.subtitle', stageNum: '04' },
  { id: 'terminal', stageId: 'publish-hub', subTab: 'terminal', icon: 'terminal', shortcut: '0', labelKey: 'common.nav.pages.terminal.label', titleKey: 'common.nav.pages.terminal.title', subtitleKey: 'common.nav.pages.terminal.subtitle', stageNum: '04' },
  { id: 'pro-cluster', stageId: 'publish-hub', subTab: 'pro-cluster', icon: 'globe', labelKey: 'common.nav.pages.pro-cluster.label', titleKey: 'common.nav.pages.pro-cluster.title', subtitleKey: 'common.nav.pages.pro-cluster.subtitle', stageNum: 'PRO' },
  { id: 'settings', stageId: 'settings', icon: 'settings', shortcut: ',', labelKey: 'common.nav.pages.settings.label', titleKey: 'common.nav.pages.settings.title', subtitleKey: 'common.nav.pages.settings.subtitle', stageNum: 'SYS' },
]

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
