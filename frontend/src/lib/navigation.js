import { writable, derived, get } from 'svelte/store'

export const RE_SECTION_IDS = ['re-static', 're-emulate', 're-defense', 're-crypto']

// Structured 4 Stages x Clean Pillars (Progressive Disclosure Spine)
// Stage 01 (Start): 3 pillars | Stage 02 (Capture): 3 pillars | Stage 03 (Analyze): 3 pillars | Stage 04 (Publish): 2 pillars
export const STAGES = Object.freeze([
  Object.freeze({
    id: 'pipeline',
    stageNum: '01',
    labelKey: 'ia.stages.start.label',
    fullLabelKey: 'ia.stages.start.full',
    descKey: 'ia.stages.start.desc',
    icon: 'layers',
    shortcut: '1',
    pillars: Object.freeze([
      Object.freeze({
        id: 'overview',
        labelKey: 'ia.pillars.launch.label',
        descKey: 'ia.pillars.launch.desc',
        icon: 'zap',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
      Object.freeze({
        id: 'packages',
        labelKey: 'ia.pillars.packages.label',
        descKey: 'ia.pillars.packages.desc',
        icon: 'box',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
      Object.freeze({
        id: 'cases',
        labelKey: 'ia.pillars.cases.label',
        descKey: 'ia.pillars.cases.desc',
        icon: 'folder',
        deepViews: Object.freeze(['workspaces', 'notebook', 'workflows', 'harness']),
        defaultDeepView: 'workspaces',
      }),
    ]),
  }),
  Object.freeze({
    id: 'capture-hub',
    stageNum: '02',
    labelKey: 'ia.stages.capture.label',
    fullLabelKey: 'ia.stages.capture.full',
    descKey: 'ia.stages.capture.desc',
    icon: 'activity',
    shortcut: '2',
    pillars: Object.freeze([
      Object.freeze({
        id: 'capture',
        labelKey: 'ia.pillars.connect.label',
        descKey: 'ia.pillars.connect.desc',
        icon: 'radio',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
      Object.freeze({
        id: 'flows',
        labelKey: 'ia.pillars.traffic.label',
        descKey: 'ia.pillars.traffic.desc',
        icon: 'activity',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
      Object.freeze({
        id: 'intercept',
        labelKey: 'ia.pillars.intercept.label',
        descKey: 'ia.pillars.intercept.desc',
        icon: 'sliders',
        deepViews: Object.freeze(['rules', 'recon', 'plugins']),
        defaultDeepView: 'rules',
      }),
    ]),
  }),
  Object.freeze({
    id: 'reverse-hub',
    stageNum: '03',
    labelKey: 'ia.stages.analyze.label',
    fullLabelKey: 'ia.stages.analyze.full',
    descKey: 'ia.stages.analyze.desc',
    icon: 'git-branch',
    shortcut: '3',
    pillars: Object.freeze([
      Object.freeze({
        id: 're-static',
        labelKey: 'ia.pillars.static.label',
        descKey: 'ia.pillars.static.desc',
        icon: 'file-code',
        deepViews: Object.freeze(['static-binary', 'static-jadx', 'trace', 're-defense']),
        defaultDeepView: 'static-binary',
      }),
      Object.freeze({
        id: 'frida',
        labelKey: 'ia.pillars.dynamic.label',
        descKey: 'ia.pillars.dynamic.desc',
        icon: 'zap',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
      Object.freeze({
        id: 're-restore',
        labelKey: 'ia.pillars.restore.label',
        descKey: 'ia.pillars.restore.desc',
        icon: 'cpu',
        deepViews: Object.freeze(['re-emulate', 're-crypto']),
        defaultDeepView: 're-emulate',
      }),
    ]),
  }),
  Object.freeze({
    id: 'publish-hub',
    stageNum: '04',
    labelKey: 'ia.stages.publish.label',
    fullLabelKey: 'ia.stages.publish.full',
    descKey: 'ia.stages.publish.desc',
    icon: 'globe',
    shortcut: '4',
    pillars: Object.freeze([
      Object.freeze({
        id: 'gateway',
        labelKey: 'ia.pillars.gateway.label',
        descKey: 'ia.pillars.gateway.desc',
        icon: 'globe',
        deepViews: Object.freeze(['routes', 'signers', 'parity', 'operations']),
        defaultDeepView: 'routes',
      }),
      Object.freeze({
        id: 'terminal',
        labelKey: 'ia.pillars.terminal.label',
        descKey: 'ia.pillars.terminal.desc',
        icon: 'terminal',
        deepViews: Object.freeze([]),
        defaultDeepView: '',
      }),
    ]),
  }),
])

export const DEEP_VIEW_META = Object.freeze({
  workspaces: Object.freeze({
    id: 'workspaces',
    stageId: 'pipeline',
    pillarId: 'cases',
    icon: 'folder',
    labelKey: 'ia.deep.workspaces.label',
    descKey: 'ia.deep.workspaces.desc',
  }),
  notebook: Object.freeze({
    id: 'notebook',
    stageId: 'pipeline',
    pillarId: 'cases',
    icon: 'bookmark',
    labelKey: 'ia.deep.notebook.label',
    descKey: 'ia.deep.notebook.desc',
  }),
  workflows: Object.freeze({
    id: 'workflows',
    stageId: 'pipeline',
    pillarId: 'cases',
    icon: 'repeat',
    labelKey: 'ia.deep.workflows.label',
    descKey: 'ia.deep.workflows.desc',
  }),
  harness: Object.freeze({
    id: 'harness',
    stageId: 'pipeline',
    pillarId: 'cases',
    icon: 'columns',
    labelKey: 'ia.deep.harness.label',
    descKey: 'ia.deep.harness.desc',
  }),
  rules: Object.freeze({
    id: 'rules',
    stageId: 'capture-hub',
    pillarId: 'intercept',
    icon: 'sliders',
    labelKey: 'ia.deep.rules.label',
    descKey: 'ia.deep.rules.desc',
  }),
  recon: Object.freeze({
    id: 'recon',
    stageId: 'capture-hub',
    pillarId: 'intercept',
    icon: 'radar',
    labelKey: 'ia.deep.recon.label',
    descKey: 'ia.deep.recon.desc',
  }),
  plugins: Object.freeze({
    id: 'plugins',
    stageId: 'capture-hub',
    pillarId: 'intercept',
    icon: 'puzzle',
    labelKey: 'ia.deep.plugins.label',
    descKey: 'ia.deep.plugins.desc',
  }),
  'static-binary': Object.freeze({
    id: 'static-binary',
    stageId: 'reverse-hub',
    pillarId: 're-static',
    icon: 'cpu',
    labelKey: 'ia.deep.staticBinary.label',
    descKey: 'ia.deep.staticBinary.desc',
  }),
  'static-jadx': Object.freeze({
    id: 'static-jadx',
    stageId: 'reverse-hub',
    pillarId: 're-static',
    icon: 'file-code',
    labelKey: 'ia.deep.staticJadx.label',
    descKey: 'ia.deep.staticJadx.desc',
  }),
  trace: Object.freeze({
    id: 'trace',
    stageId: 'reverse-hub',
    pillarId: 're-static',
    icon: 'git-branch',
    labelKey: 'ia.deep.trace.label',
    descKey: 'ia.deep.trace.desc',
  }),
  're-defense': Object.freeze({
    id: 're-defense',
    stageId: 'reverse-hub',
    pillarId: 're-static',
    icon: 'shield',
    labelKey: 'ia.deep.reDefense.label',
    descKey: 'ia.deep.reDefense.desc',
  }),
  're-emulate': Object.freeze({
    id: 're-emulate',
    stageId: 'reverse-hub',
    pillarId: 're-restore',
    icon: 'cpu',
    labelKey: 'ia.deep.reEmulate.label',
    descKey: 'ia.deep.reEmulate.desc',
  }),
  're-crypto': Object.freeze({
    id: 're-crypto',
    stageId: 'reverse-hub',
    pillarId: 're-restore',
    icon: 'key',
    labelKey: 'ia.deep.reCrypto.label',
    descKey: 'ia.deep.reCrypto.desc',
  }),
  routes: Object.freeze({
    id: 'routes',
    stageId: 'publish-hub',
    pillarId: 'gateway',
    icon: 'globe',
    labelKey: 'ia.deep.routes.label',
    descKey: 'ia.deep.routes.desc',
  }),
  signers: Object.freeze({
    id: 'signers',
    stageId: 'publish-hub',
    pillarId: 'gateway',
    icon: 'key',
    labelKey: 'ia.deep.signers.label',
    descKey: 'ia.deep.signers.desc',
  }),
  parity: Object.freeze({
    id: 'parity',
    stageId: 'publish-hub',
    pillarId: 'gateway',
    group: 'signers',
    icon: 'shield-check',
    labelKey: 'ia.deep.parity.label',
    descKey: 'ia.deep.parity.desc',
  }),
  operations: Object.freeze({
    id: 'operations',
    stageId: 'publish-hub',
    pillarId: 'gateway',
    icon: 'sliders',
    labelKey: 'ia.deep.operations.label',
    descKey: 'ia.deep.operations.desc',
  }),
})

export const DEFAULT_STAGE_SUBTABS = {
  'capture-hub': 'flows',
  'reverse-hub': 're-static',
  'publish-hub': 'gateway',
}

export const DEFAULT_PILLAR_DEEP_VIEWS = Object.freeze({
  'pipeline:cases': 'workspaces',
  'capture-hub:intercept': 'rules',
  'reverse-hub:re-static': 'static-binary',
  'reverse-hub:re-restore': 're-emulate',
  'publish-hub:gateway': 'routes',
})

export const stageSubTabs = writable({ ...DEFAULT_STAGE_SUBTABS })
export const pipelineHubTab = writable('overview') // canonical: 'overview' | 'packages' | 'cases'
export const activeDeepView = writable('')
export const pillarDeepViews = writable({ ...DEFAULT_PILLAR_DEEP_VIEWS })

export function isRESection(pageId) {
  return RE_SECTION_IDS.includes(pageId)
}

// 100% backward-compatible mapping from legacy page IDs, backend stage IDs, and
// specialist deep views to the canonical 4-stage x 3-pillar IA + Level-2 deepView.
export const LEGACY_ROUTES = Object.freeze({
  // Stage 01 — Start (pipeline)
  overview: Object.freeze({ page: 'pipeline', hubTab: 'overview', deepView: '' }),
  launch: Object.freeze({ page: 'pipeline', hubTab: 'overview', deepView: '' }),
  pkgvault: Object.freeze({ page: 'pipeline', hubTab: 'packages', deepView: '' }),
  packages: Object.freeze({ page: 'pipeline', hubTab: 'packages', deepView: '' }),
  cases: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workspaces' }),
  workspaces: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workspaces' }),
  notebook: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }),
  notes: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }),
  general: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }),
  workflow: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }),
  workflows: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }),
  'workflow-studio': Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }),
  'workflow-builder': Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }),
  harness: Object.freeze({ page: 'pipeline', hubTab: 'cases', deepView: 'harness' }),

  // Quiet secondary Explore & Pro routes (kept out of primary stage tab bars)
  marketplace: Object.freeze({ page: 'marketplace', deepView: '' }),
  'pro-deobf': Object.freeze({ page: 'pro-deobf', deepView: '' }),
  'pro-cluster': Object.freeze({ page: 'pro-cluster', deepView: '' }),

  // Stage 02 — Capture (capture-hub)
  'stage-intake': Object.freeze({ page: 'capture-hub', subTab: 'capture', deepView: '' }),
  'stage-1-intake': Object.freeze({ page: 'capture-hub', subTab: 'capture', deepView: '' }),
  capture: Object.freeze({ page: 'capture-hub', subTab: 'capture', deepView: '' }),
  connect: Object.freeze({ page: 'capture-hub', subTab: 'capture', deepView: '' }),
  'stage-traffic': Object.freeze({ page: 'capture-hub', subTab: 'flows', deepView: '' }),
  'stage-2-traffic': Object.freeze({ page: 'capture-hub', subTab: 'flows', deepView: '' }),
  flows: Object.freeze({ page: 'capture-hub', subTab: 'flows', deepView: '' }),
  traffic: Object.freeze({ page: 'capture-hub', subTab: 'flows', deepView: '' }),
  intercept: Object.freeze({ page: 'capture-hub', subTab: 'intercept', deepView: 'rules' }),
  rules: Object.freeze({ page: 'capture-hub', subTab: 'intercept', deepView: 'rules' }),
  recon: Object.freeze({ page: 'capture-hub', subTab: 'intercept', deepView: 'recon' }),
  plugins: Object.freeze({ page: 'capture-hub', subTab: 'intercept', deepView: 'plugins' }),

  // Stage 03 — Analyze (reverse-hub)
  'stage-reverse': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  'stage-3-reverse': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  're-static': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  relab: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  static: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  'static-binary': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }),
  'static-jadx': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-jadx' }),
  jadx: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'static-jadx' }),
  trace: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'trace' }),
  deeptrace: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 'trace' }),
  're-defense': Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }),
  deobf: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }),
  tls: Object.freeze({ page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }),
  frida: Object.freeze({ page: 'reverse-hub', subTab: 'frida', deepView: '' }),
  dynamic: Object.freeze({ page: 'reverse-hub', subTab: 'frida', deepView: '' }),
  're-restore': Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  restore: Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  'stage-emulate': Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  'stage-4-emulate': Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  're-emulate': Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  emulate: Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  unidbg: Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }),
  're-crypto': Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }),
  crypto: Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }),
  cryptolab: Object.freeze({ page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }),

  // Stage 04 — Publish (publish-hub)
  'stage-gateway': Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'routes' }),
  'stage-5-gateway': Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'routes' }),
  gateway: Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'routes' }),
  signers: Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'signers' }),
  parity: Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'parity' }),
  operations: Object.freeze({ page: 'publish-hub', subTab: 'gateway', deepView: 'operations' }),
  terminal: Object.freeze({ page: 'publish-hub', subTab: 'terminal', deepView: '' }),
})

export function getStageForPage(pageId) {
  const raw = String(pageId || '').trim().toLowerCase()
  if (!raw) return null
  const resolved = LEGACY_ROUTES[raw]?.page || raw
  return STAGES.find((s) => s.id === resolved) || null
}

export function getPillarMeta(stageId, pillarId) {
  const stage = getStageForPage(stageId)
  if (!stage) return null
  const cleanPillar = String(pillarId || '').trim().toLowerCase()
  return stage.pillars.find((p) => p.id === cleanPillar) || null
}

export function getDeepViewMeta(viewId) {
  const clean = String(viewId || '').trim().toLowerCase()
  return DEEP_VIEW_META[clean] || null
}

function rememberPillarDeepView(stageId, pillarId, viewId) {
  if (!stageId || !pillarId || !viewId) return
  const key = `${stageId}:${pillarId}`
  pillarDeepViews.update((prev) => ({
    ...(prev || DEFAULT_PILLAR_DEEP_VIEWS),
    [key]: viewId,
  }))
}

function getRememberedDeepView(stageId, pillarId) {
  const pillar = getPillarMeta(stageId, pillarId)
  if (!pillar || pillar.deepViews.length === 0) return ''
  const key = `${stageId}:${pillarId}`
  const saved = get(pillarDeepViews)?.[key]
  if (saved && pillar.deepViews.includes(saved)) return saved
  return pillar.defaultDeepView || pillar.deepViews[0] || ''
}

function normalizeStageSubTab(stageId, subTab) {
  const cleanStage = String(stageId || '').trim().toLowerCase()
  const cleanTab = String(subTab || '').trim().toLowerCase()
  if (!cleanStage || !cleanTab) return { subTab: '', deepView: null }

  const directPillar = getPillarMeta(cleanStage, cleanTab)
  if (directPillar) {
    return { subTab: directPillar.id, deepView: null }
  }

  const legacy = LEGACY_ROUTES[cleanTab]
  if (legacy && legacy.page === cleanStage && legacy.subTab) {
    return { subTab: legacy.subTab, deepView: legacy.deepView || '' }
  }

  const deepMeta = DEEP_VIEW_META[cleanTab]
  if (deepMeta && deepMeta.stageId === cleanStage) {
    return { subTab: deepMeta.pillarId, deepView: deepMeta.id }
  }

  return { subTab: cleanTab, deepView: null }
}

function normalizePipelineHubTab(hubTab) {
  const clean = String(hubTab || '').trim().toLowerCase()
  if (!clean) return { hubTab: '', deepView: null }
  if (clean === 'overview' || clean === 'launch') {
    return { hubTab: 'overview', deepView: '' }
  }
  if (clean === 'packages' || clean === 'pkgvault') {
    return { hubTab: 'packages', deepView: '' }
  }
  if (clean === 'cases') {
    return { hubTab: 'cases', deepView: null }
  }
  if (clean === 'workspaces' || clean === 'notebook' || clean === 'workflows' || clean === 'harness') {
    return { hubTab: 'cases', deepView: clean }
  }
  if (clean === 'workflow' || clean === 'workflow-studio' || clean === 'workflow-builder') {
    return { hubTab: 'cases', deepView: 'workflows' }
  }
  if (clean === 'notes' || clean === 'general') {
    return { hubTab: 'cases', deepView: 'notebook' }
  }
  // Preserve explicit legacy hubTab ('parity' / 'marketplace') for transitional Wave 1 callers
  return { hubTab: clean, deepView: null }
}

export function setDeepView(viewId, opts = null) {
  const clean = String(viewId || '').trim().toLowerCase()
  if (!clean) {
    activeDeepView.set('')
    return ''
  }

  const meta = DEEP_VIEW_META[clean]
  if (meta) {
    rememberPillarDeepView(meta.stageId, meta.pillarId, meta.id)
    if (opts?.syncPillar) {
      if (meta.stageId === 'pipeline') {
        pipelineHubTab.set(meta.pillarId)
      } else if (meta.stageId in DEFAULT_STAGE_SUBTABS) {
        stageSubTabs.update((prev) => ({
          ...(prev || DEFAULT_STAGE_SUBTABS),
          [meta.stageId]: meta.pillarId,
        }))
      }
    }
    activeDeepView.set(meta.id)
    return meta.id
  }

  activeDeepView.set(clean)
  return clean
}

export function setStageSubTab(stageId, subTab) {
  const rawStage = String(stageId || '').trim().toLowerCase()
  const cleanStage = LEGACY_ROUTES[rawStage]?.page || rawStage
  const rawTab = String(subTab || '').trim()
  if (!cleanStage || !rawTab) return
  if (!(cleanStage in DEFAULT_STAGE_SUBTABS)) return

  const norm = normalizeStageSubTab(cleanStage, rawTab)
  if (!norm.subTab) return

  stageSubTabs.update((prev) => ({
    ...(prev || DEFAULT_STAGE_SUBTABS),
    [cleanStage]: norm.subTab,
  }))

  if (norm.deepView !== null) {
    if (norm.deepView) {
      rememberPillarDeepView(cleanStage, norm.subTab, norm.deepView)
    }
    activeDeepView.set(norm.deepView)
  } else {
    activeDeepView.set(getRememberedDeepView(cleanStage, norm.subTab))
  }
}

export const PAGES = [
  // 4 Primary Workspaces (Cmd/Ctrl 1-4)
  {
    id: 'pipeline',
    label: 'Start',
    title: '01 Start',
    subtitle: 'Mission launch, package vault & case workspaces',
    labelKey: 'ia.stages.start.label',
    titleKey: 'ia.stages.start.full',
    subtitleKey: 'ia.stages.start.desc',
    icon: 'layers',
    group: 'primary',
    shortcut: '1',
  },
  {
    id: 'capture-hub',
    label: 'Capture',
    title: '02 Capture',
    subtitle: 'Device & proxy setup, live traffic inspector & interception',
    labelKey: 'ia.stages.capture.label',
    titleKey: 'ia.stages.capture.full',
    subtitleKey: 'ia.stages.capture.desc',
    icon: 'activity',
    group: 'primary',
    shortcut: '2',
  },
  {
    id: 'reverse-hub',
    label: 'Analyze',
    title: '03 Analyze',
    subtitle: 'Static analysis, dynamic Frida studio & algorithm restoration',
    labelKey: 'ia.stages.analyze.label',
    titleKey: 'ia.stages.analyze.full',
    subtitleKey: 'ia.stages.analyze.desc',
    icon: 'git-branch',
    group: 'primary',
    shortcut: '3',
  },
  {
    id: 'publish-hub',
    label: 'Publish',
    title: '04 Publish',
    subtitle: 'API gateway, signers & parity verification, workbench shell',
    labelKey: 'ia.stages.publish.label',
    titleKey: 'ia.stages.publish.full',
    subtitleKey: 'ia.stages.publish.desc',
    icon: 'globe',
    group: 'primary',
    shortcut: '4',
  },

  // Quiet Secondary Utility / Preview Pages (accessible from Topbar Utility Menu & Cmd+K)
  {
    id: 'marketplace',
    label: 'Marketplace',
    title: 'Marketplace',
    subtitle: 'Anonymized RE case deliverables & community showcase',
    labelKey: 'ia.deep.marketplace.label',
    titleKey: 'ia.deep.marketplace.label',
    subtitleKey: 'ia.deep.marketplace.desc',
    icon: 'box',
    group: 'utility',
  },
  {
    id: 'pro-deobf',
    label: 'VMP & Deobf Pro',
    title: 'VMP & Deobf Pro',
    subtitle: 'Enterprise LLVM/VMP lifting & automated deobfuscation preview',
    labelKey: 'ia.deep.proDeobf.label',
    titleKey: 'ia.deep.proDeobf.label',
    subtitleKey: 'ia.deep.proDeobf.desc',
    icon: 'cpu',
    group: 'utility',
  },
  {
    id: 'pro-cluster',
    label: 'Cluster & Team Pro',
    title: 'Cluster & Team Pro',
    subtitle: 'Multi-node signer cluster, device farm & RBAC preview',
    labelKey: 'ia.deep.proCluster.label',
    titleKey: 'ia.deep.proCluster.label',
    subtitleKey: 'ia.deep.proCluster.desc',
    icon: 'globe',
    group: 'utility',
  },

  // Footer Utility Workspace (Cmd/Ctrl ,)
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
export const UTILITY_PAGES = PAGES.filter((p) => p.group === 'utility')

export const PAGE_GROUPS = [
  { id: 'primary', label: 'Workspaces', labelKey: 'common.nav.groups.pipeline' },
  { id: 'footer', label: 'System', labelKey: 'common.nav.groups.tools' },
]

// All specialist destinations for 1-keystroke Command Palette (Cmd/Ctrl K) access
export const SUB_TOOLS = [
  // Stage 01 — Start
  {
    id: 'packages',
    stageId: 'pipeline',
    hubTab: 'packages',
    deepView: '',
    icon: 'box',
    labelKey: 'ia.pillars.packages.label',
    titleKey: 'ia.pillars.packages.label',
    subtitleKey: 'ia.pillars.packages.desc',
    breadcrumbKeys: ['ia.stages.start.full'],
    keywords: 'packages pkgvault vault apk ipa exe dmg download manager 安装包 仓库 下载',
    stageNum: '01',
  },
  {
    id: 'workspaces',
    stageId: 'pipeline',
    hubTab: 'cases',
    deepView: 'workspaces',
    icon: 'folder',
    labelKey: 'ia.deep.workspaces.label',
    titleKey: 'ia.deep.workspaces.label',
    subtitleKey: 'ia.deep.workspaces.desc',
    breadcrumbKeys: ['ia.stages.start.full', 'ia.pillars.cases.label'],
    keywords: 'workspaces cases folder project directory files 工作区 项目 目录 案例',
    stageNum: '01',
  },
  {
    id: 'notebook',
    stageId: 'pipeline',
    hubTab: 'cases',
    deepView: 'notebook',
    icon: 'bookmark',
    labelKey: 'ia.deep.notebook.label',
    titleKey: 'ia.deep.notebook.label',
    subtitleKey: 'ia.deep.notebook.desc',
    breadcrumbKeys: ['ia.stages.start.full', 'ia.pillars.cases.label'],
    keywords: 'notebook notes cases evidence 3d blackboard 笔记 案例 证据 黑板',
    stageNum: '01',
  },
  {
    id: 'workflows',
    stageId: 'pipeline',
    hubTab: 'cases',
    deepView: 'workflows',
    icon: 'repeat',
    labelKey: 'ia.deep.workflows.label',
    titleKey: 'ia.deep.workflows.label',
    subtitleKey: 'ia.deep.workflows.desc',
    breadcrumbKeys: ['ia.stages.start.full', 'ia.pillars.cases.label'],
    keywords: 'workflow workflows studio live builder loop graph dag iterative preset custom 工作流 工作室 实时 编排 画布 自循环',
    stageNum: '01',
  },
  {
    id: 'harness',
    stageId: 'pipeline',
    hubTab: 'cases',
    deepView: 'harness',
    icon: 'columns',
    labelKey: 'ia.deep.harness.label',
    titleKey: 'ia.deep.harness.label',
    subtitleKey: 'ia.deep.harness.desc',
    breadcrumbKeys: ['ia.stages.start.full', 'ia.pillars.cases.label'],
    keywords: 'harness ai multi model consensus writeup report 多模型 共识 报告 论文',
    stageNum: '01',
  },

  // Stage 02 — Capture
  {
    id: 'capture',
    stageId: 'capture-hub',
    subTab: 'capture',
    deepView: '',
    icon: 'radio',
    labelKey: 'ia.pillars.connect.label',
    titleKey: 'ia.pillars.connect.label',
    subtitleKey: 'ia.pillars.connect.desc',
    breadcrumbKeys: ['ia.stages.capture.full'],
    keywords: 'connect capture mitm proxy device android ios desktop ca cert 接入 抓包 代理 设备 证书',
    stageNum: '02',
  },
  {
    id: 'flows',
    stageId: 'capture-hub',
    subTab: 'flows',
    deepView: '',
    icon: 'activity',
    labelKey: 'ia.pillars.traffic.label',
    titleKey: 'ia.pillars.traffic.label',
    subtitleKey: 'ia.pillars.traffic.desc',
    breadcrumbKeys: ['ia.stages.capture.full'],
    keywords: 'flows traffic http https inspector packet replay 流量 请求流 抓包 重放',
    stageNum: '02',
  },
  {
    id: 'rules',
    stageId: 'capture-hub',
    subTab: 'intercept',
    deepView: 'rules',
    icon: 'sliders',
    labelKey: 'ia.deep.rules.label',
    titleKey: 'ia.deep.rules.label',
    subtitleKey: 'ia.deep.rules.desc',
    breadcrumbKeys: ['ia.stages.capture.full', 'ia.pillars.intercept.label'],
    keywords: 'rules intercept breakpoints mocks rewrite map local 规则 拦截 断点 改写',
    stageNum: '02',
  },
  {
    id: 'recon',
    stageId: 'capture-hub',
    subTab: 'intercept',
    deepView: 'recon',
    icon: 'radar',
    labelKey: 'ia.deep.recon.label',
    titleKey: 'ia.deep.recon.label',
    subtitleKey: 'ia.deep.recon.desc',
    breadcrumbKeys: ['ia.stages.capture.full', 'ia.pillars.intercept.label'],
    keywords: 'recon site domain tls subdomains nmap ports attack surface 侦察 站点 域名 子域名 端口',
    stageNum: '02',
  },
  {
    id: 'plugins',
    stageId: 'capture-hub',
    subTab: 'intercept',
    deepView: 'plugins',
    icon: 'puzzle',
    labelKey: 'ia.deep.plugins.label',
    titleKey: 'ia.deep.plugins.label',
    subtitleKey: 'ia.deep.plugins.desc',
    breadcrumbKeys: ['ia.stages.capture.full', 'ia.pillars.intercept.label'],
    keywords: 'plugins scripts analyzers traffic hooks 插件 脚本 分析器',
    stageNum: '02',
  },

  // Stage 03 — Analyze
  {
    id: 're-static',
    stageId: 'reverse-hub',
    subTab: 're-static',
    deepView: 'static-binary',
    icon: 'cpu',
    labelKey: 'ia.deep.staticBinary.label',
    titleKey: 'ia.deep.staticBinary.label',
    subtitleKey: 'ia.deep.staticBinary.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.static.label'],
    keywords: 'static binary triage r2 radare2 elf pe macho ios asar symbols 静态 二进制 初筛 符号',
    stageNum: '03',
  },
  {
    id: 'static-jadx',
    stageId: 'reverse-hub',
    subTab: 're-static',
    deepView: 'static-jadx',
    icon: 'file-code',
    labelKey: 'ia.deep.staticJadx.label',
    titleKey: 'ia.deep.staticJadx.label',
    subtitleKey: 'ia.deep.staticJadx.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.static.label'],
    keywords: 'jadx decompile java apk dex jni crosslink 反编译 源码 静态',
    stageNum: '03',
  },
  {
    id: 'trace',
    stageId: 'reverse-hub',
    subTab: 're-static',
    deepView: 'trace',
    icon: 'git-branch',
    labelKey: 'ia.deep.trace.label',
    titleKey: 'ia.deep.trace.label',
    subtitleKey: 'ia.deep.trace.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.static.label'],
    keywords: 'trace deeptrace call chain callgraph provenance flow to code 调用链 追踪 溯源',
    stageNum: '03',
  },
  {
    id: 're-defense',
    stageId: 'reverse-hub',
    subTab: 're-static',
    deepView: 're-defense',
    icon: 'shield',
    labelKey: 'ia.deep.reDefense.label',
    titleKey: 'ia.deep.reDefense.label',
    subtitleKey: 'ia.deep.reDefense.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.static.label'],
    keywords: 'defense deobf packer ollvm vmp stealth anti-debug tls flutter cronet mtls 加固 脱壳 反调试 证书',
    stageNum: '03',
  },
  {
    id: 'frida',
    stageId: 'reverse-hub',
    subTab: 'frida',
    deepView: '',
    icon: 'zap',
    labelKey: 'ia.pillars.dynamic.label',
    titleKey: 'ia.pillars.dynamic.label',
    subtitleKey: 'ia.pillars.dynamic.desc',
    breadcrumbKeys: ['ia.stages.analyze.full'],
    keywords: 'frida dynamic hook attach spawn rpc eval stalker codeshare 动态 调试 注入',
    stageNum: '03',
  },
  {
    id: 're-emulate',
    stageId: 'reverse-hub',
    subTab: 're-restore',
    deepView: 're-emulate',
    icon: 'cpu',
    labelKey: 'ia.deep.reEmulate.label',
    titleKey: 'ia.deep.reEmulate.label',
    subtitleKey: 'ia.deep.reEmulate.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.restore.label'],
    keywords: 'emulate restore unidbg qiling angr exectrace taint stub 仿真 模拟执行 污点 补环境',
    stageNum: '03',
  },
  {
    id: 're-crypto',
    stageId: 'reverse-hub',
    subTab: 're-restore',
    deepView: 're-crypto',
    icon: 'key',
    labelKey: 'ia.deep.reCrypto.label',
    titleKey: 'ia.deep.reCrypto.label',
    subtitleKey: 'ia.deep.reCrypto.desc',
    breadcrumbKeys: ['ia.stages.analyze.full', 'ia.pillars.restore.label'],
    keywords: 'crypto cryptolab cipher aes sm4 hmac protobuf wire whitebox dfa 密码 加密 解密 算法',
    stageNum: '03',
  },

  // Stage 04 — Publish
  {
    id: 'gateway',
    stageId: 'publish-hub',
    subTab: 'gateway',
    deepView: 'routes',
    icon: 'globe',
    labelKey: 'ia.pillars.gateway.label',
    titleKey: 'ia.pillars.gateway.label',
    subtitleKey: 'ia.pillars.gateway.desc',
    breadcrumbKeys: ['ia.stages.publish.full'],
    keywords: 'gateway api routes signers proxy pool device pool publish openapi 网关 接口 路由 签名器',
    stageNum: '04',
  },
  {
    id: 'parity',
    stageId: 'publish-hub',
    subTab: 'gateway',
    deepView: 'parity',
    icon: 'shield-check',
    labelKey: 'ia.deep.parity.label',
    titleKey: 'ia.deep.parity.label',
    subtitleKey: 'ia.deep.parity.desc',
    breadcrumbKeys: ['ia.stages.publish.full', 'ia.pillars.gateway.label'],
    keywords: 'parity verifier verify signature sign compare signer promote 校验 一致性 签名 比对',
    stageNum: '04',
  },
  {
    id: 'terminal',
    stageId: 'publish-hub',
    subTab: 'terminal',
    deepView: '',
    icon: 'terminal',
    shortcut: '0',
    labelKey: 'ia.pillars.terminal.label',
    titleKey: 'ia.pillars.terminal.label',
    subtitleKey: 'ia.pillars.terminal.desc',
    breadcrumbKeys: ['ia.stages.publish.full'],
    keywords: 'terminal shell cli adb bash zsh 终端 命令行',
    stageNum: '04',
  },

  // Explore & Pro Previews + System
  {
    id: 'marketplace',
    stageId: 'marketplace',
    deepView: '',
    icon: 'box',
    group: 'explore',
    labelKey: 'ia.deep.marketplace.label',
    titleKey: 'ia.deep.marketplace.label',
    subtitleKey: 'ia.deep.marketplace.desc',
    breadcrumbKeys: ['ia.stages.explore.full'],
    keywords: 'marketplace showcase community cases deliverables 案例市场 社区',
    stageNum: 'EXT',
  },
  {
    id: 'pro-deobf',
    stageId: 'pro-deobf',
    deepView: '',
    icon: 'cpu',
    group: 'explore',
    labelKey: 'ia.deep.proDeobf.label',
    titleKey: 'ia.deep.proDeobf.label',
    subtitleKey: 'ia.deep.proDeobf.desc',
    breadcrumbKeys: ['ia.stages.explore.full'],
    keywords: 'pro deobf vmp llvm enterprise preview 反混淆 专业版',
    stageNum: 'PRO',
  },
  {
    id: 'pro-cluster',
    stageId: 'pro-cluster',
    deepView: '',
    icon: 'globe',
    group: 'explore',
    labelKey: 'ia.deep.proCluster.label',
    titleKey: 'ia.deep.proCluster.label',
    subtitleKey: 'ia.deep.proCluster.desc',
    breadcrumbKeys: ['ia.stages.explore.full'],
    keywords: 'pro cluster team rbac device farm enterprise preview 集群 团队 专业版',
    stageNum: 'PRO',
  },
  {
    id: 'settings',
    stageId: 'settings',
    deepView: '',
    icon: 'settings',
    shortcut: ',',
    labelKey: 'common.nav.pages.settings.label',
    titleKey: 'common.nav.pages.settings.title',
    subtitleKey: 'common.nav.pages.settings.subtitle',
    keywords: 'settings preferences theme proxy toolchain ai api key 设置 偏好 配置',
    stageNum: 'SYS',
  },
]

export const currentPage = writable('pipeline')
export const activePage = currentPage

export const activeStage = derived(currentPage, ($page) => getStageForPage($page))

export const activeSubTab = derived(
  [currentPage, stageSubTabs, pipelineHubTab],
  ([$page, $subs, $hub]) => {
    if ($page === 'pipeline') return $hub || 'overview'
    if ($page in DEFAULT_STAGE_SUBTABS) {
      return $subs?.[$page] || DEFAULT_STAGE_SUBTABS[$page]
    }
    return ''
  }
)

/**
 * Pure route resolver: maps any canonical page ID, legacy route ID, or deep view ID
 * plus optional overrides into `{ valid, page, subTab, hubTab, deepView }`.
 */
export function resolveRoute(pageId, opts = null) {
  const raw = String(pageId || '').trim().toLowerCase()
  if (!raw) {
    return { valid: false, page: '', subTab: '', hubTab: '', deepView: null }
  }

  let page = ''
  let subTab = ''
  let hubTab = ''
  let deepView = null

  const legacy = LEGACY_ROUTES[raw]
  if (legacy) {
    page = legacy.page
    subTab = legacy.subTab || ''
    hubTab = legacy.hubTab || ''
    deepView = legacy.deepView !== undefined ? legacy.deepView : null
  } else if (PAGES.some((p) => p.id === raw)) {
    page = raw
  } else {
    return { valid: false, page: '', subTab: '', hubTab: '', deepView: null }
  }

  if (opts && typeof opts === 'object') {
    if (opts.subTab && page in DEFAULT_STAGE_SUBTABS) {
      const norm = normalizeStageSubTab(page, opts.subTab)
      if (norm.subTab) subTab = norm.subTab
      if (norm.deepView !== null) deepView = norm.deepView
    }
    if (opts.hubTab && page === 'pipeline') {
      const norm = normalizePipelineHubTab(opts.hubTab)
      if (norm.hubTab) hubTab = norm.hubTab
      if (norm.deepView !== null) deepView = norm.deepView
    }
    if (opts.deepView !== undefined && opts.deepView !== null) {
      deepView = String(opts.deepView).trim().toLowerCase()
    }
  }

  return { valid: true, page, subTab, hubTab, deepView }
}

export function navigate(pageId, opts = null) {
  const resolved = resolveRoute(pageId, opts)
  if (!resolved.valid) return

  const { page, subTab, hubTab, deepView } = resolved

  if (page === 'pipeline') {
    if (hubTab) {
      pipelineHubTab.set(hubTab)
    }
    const effectiveHubTab = hubTab || get(pipelineHubTab) || 'overview'
    if (deepView !== null) {
      if (deepView) rememberPillarDeepView('pipeline', effectiveHubTab, deepView)
      activeDeepView.set(deepView)
    } else {
      activeDeepView.set(getRememberedDeepView('pipeline', effectiveHubTab))
    }
    currentPage.set('pipeline')
    return
  }

  if (page in DEFAULT_STAGE_SUBTABS) {
    if (subTab) {
      stageSubTabs.update((prev) => ({
        ...(prev || DEFAULT_STAGE_SUBTABS),
        [page]: subTab,
      }))
    }
    const effectiveSubTab = subTab || get(stageSubTabs)?.[page] || DEFAULT_STAGE_SUBTABS[page]
    if (deepView !== null) {
      if (deepView) rememberPillarDeepView(page, effectiveSubTab, deepView)
      activeDeepView.set(deepView)
    } else {
      activeDeepView.set(getRememberedDeepView(page, effectiveSubTab))
    }
    currentPage.set(page)
    return
  }

  // Secondary utility / footer pages ('settings', 'marketplace', 'pro-deobf', 'pro-cluster')
  activeDeepView.set(deepView || '')
  currentPage.set(page)
}

export function getPageMeta(pageId) {
  const raw = String(pageId || '').trim().toLowerCase()
  const resolved = LEGACY_ROUTES[raw]?.page || raw
  return PAGES.find((p) => p.id === resolved) || PAGES[0]
}
