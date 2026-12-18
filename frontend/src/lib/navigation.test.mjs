import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { iaRefactor } from './locales/iaRefactor.js'
import {
  RE_SECTION_IDS,
  STAGES,
  DEEP_VIEW_META,
  DEFAULT_STAGE_SUBTABS,
  LEGACY_ROUTES,
  PAGES,
  PRIMARY_PAGES,
  UTILITY_PAGES,
  SUB_TOOLS,
  currentPage,
  activePage,
  activeStage,
  activeSubTab,
  activeDeepView,
  stageSubTabs,
  pipelineHubTab,
  isRESection,
  getStageForPage,
  getPillarMeta,
  getDeepViewMeta,
  getPageMeta,
  setStageSubTab,
  setDeepView,
  resolveRoute,
  navigate,
} from './navigation.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')

const GRAPHICAL_EMOJI_OR_DINGBAT_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

function loadVerifiedIcons() {
  const src = readFileSync(ICON_SVELTE_PATH, 'utf8')
  const icons = new Set()
  const re = /^\s*'([a-z0-9-]+)'\s*:/gm
  let m
  while ((m = re.exec(src)) !== null) {
    icons.add(m[1])
  }
  return icons
}

function flattenKeys(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj || {})) {
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      flattenKeys(v, key, out)
    } else {
      out[key] = String(v ?? '')
    }
  }
  return out
}

function extractPlaceholders(str) {
  const set = new Set()
  const re = /\{([a-zA-Z0-9_.-]+)\}/g
  let m
  while ((m = re.exec(String(str || ''))) !== null) {
    set.add(m[1])
  }
  return [...set].sort()
}

function resetNav() {
  stageSubTabs.set({ ...DEFAULT_STAGE_SUBTABS })
  pipelineHubTab.set('overview')
  activeDeepView.set('')
  currentPage.set('pipeline')
}

test('STAGES enforces exact 4 Stages x Clean Pillars IA (3, 3, 3, 2) with verified icons', () => {
  const icons = loadVerifiedIcons()

  assert.equal(STAGES.length, 4)
  assert.deepEqual(
    STAGES.map((s) => ({ id: s.id, stageNum: s.stageNum, count: s.pillars.length })),
    [
      { id: 'pipeline', stageNum: '01', count: 3 },
      { id: 'capture-hub', stageNum: '02', count: 3 },
      { id: 'reverse-hub', stageNum: '03', count: 3 },
      { id: 'publish-hub', stageNum: '04', count: 2 },
    ]
  )

  assert.deepEqual(
    STAGES[0].pillars.map((p) => p.id),
    ['overview', 'packages', 'cases']
  )
  assert.deepEqual(STAGES[0].pillars[2].deepViews, ['workspaces', 'notebook', 'workflows', 'harness'])

  assert.deepEqual(
    STAGES[1].pillars.map((p) => p.id),
    ['capture', 'flows', 'intercept']
  )
  assert.deepEqual(STAGES[1].pillars[2].deepViews, ['rules', 'recon', 'plugins'])

  assert.deepEqual(
    STAGES[2].pillars.map((p) => p.id),
    ['re-static', 'frida', 're-restore']
  )
  assert.deepEqual(STAGES[2].pillars[0].deepViews, ['static-binary', 'static-jadx', 'trace', 're-defense'])
  assert.deepEqual(STAGES[2].pillars[2].deepViews, ['re-emulate', 're-crypto'])

  assert.deepEqual(
    STAGES[3].pillars.map((p) => p.id),
    ['gateway', 'terminal']
  )
  assert.ok(STAGES[3].pillars[0].deepViews.includes('parity'))

  // Primary pages = exact 4 stages, quiet utility pages kept separate
  assert.equal(PRIMARY_PAGES.length, 4)
  assert.deepEqual(
    PRIMARY_PAGES.map((p) => p.id),
    ['pipeline', 'capture-hub', 'reverse-hub', 'publish-hub']
  )
  assert.deepEqual(
    UTILITY_PAGES.map((p) => p.id).sort(),
    ['marketplace', 'pro-cluster', 'pro-deobf']
  )

  // Verify all icons across STAGES, PAGES, SUB_TOOLS, DEEP_VIEW_META
  for (const stage of STAGES) {
    assert.ok(icons.has(stage.icon), `stage ${stage.id} uses unknown icon "${stage.icon}"`)
    for (const pillar of stage.pillars) {
      assert.ok(icons.has(pillar.icon), `pillar ${stage.id}/${pillar.id} uses unknown icon "${pillar.icon}"`)
    }
  }
  for (const page of PAGES) {
    assert.ok(icons.has(page.icon), `page ${page.id} uses unknown icon "${page.icon}"`)
  }
  for (const tool of SUB_TOOLS) {
    assert.ok(icons.has(tool.icon), `SUB_TOOLS.${tool.id} uses unknown icon "${tool.icon}"`)
  }
  for (const [id, meta] of Object.entries(DEEP_VIEW_META)) {
    assert.ok(icons.has(meta.icon), `DEEP_VIEW_META.${id} uses unknown icon "${meta.icon}"`)
  }
})

test('every legacy route ID resolves cleanly to canonical stage, pillar, and deepView without throwing', () => {
  resetNav()

  const expectedMatrix = [
    // Stage 01 — Start
    ['workspaces', { page: 'pipeline', hubTab: 'cases', deepView: 'workspaces' }],
    ['notebook', { page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }],
    ['notes', { page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }],
    ['general', { page: 'pipeline', hubTab: 'cases', deepView: 'notebook' }],
    ['workflow', { page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }],
    ['workflows', { page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }],
    ['workflow-studio', { page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }],
    ['workflow-builder', { page: 'pipeline', hubTab: 'cases', deepView: 'workflows' }],
    ['harness', { page: 'pipeline', hubTab: 'cases', deepView: 'harness' }],
    ['pkgvault', { page: 'pipeline', hubTab: 'packages', deepView: '' }],
    ['packages', { page: 'pipeline', hubTab: 'packages', deepView: '' }],
    ['overview', { page: 'pipeline', hubTab: 'overview', deepView: '' }],
    ['launch', { page: 'pipeline', hubTab: 'overview', deepView: '' }],

    // Stage 02 — Capture
    ['capture', { page: 'capture-hub', subTab: 'capture', deepView: '' }],
    ['stage-1-intake', { page: 'capture-hub', subTab: 'capture', deepView: '' }],
    ['flows', { page: 'capture-hub', subTab: 'flows', deepView: '' }],
    ['stage-2-traffic', { page: 'capture-hub', subTab: 'flows', deepView: '' }],
    ['intercept', { page: 'capture-hub', subTab: 'intercept', deepView: 'rules' }],
    ['rules', { page: 'capture-hub', subTab: 'intercept', deepView: 'rules' }],
    ['recon', { page: 'capture-hub', subTab: 'intercept', deepView: 'recon' }],
    ['plugins', { page: 'capture-hub', subTab: 'intercept', deepView: 'plugins' }],

    // Stage 03 — Analyze
    ['re-static', { page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }],
    ['stage-3-reverse', { page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }],
    ['static-binary', { page: 'reverse-hub', subTab: 're-static', deepView: 'static-binary' }],
    ['static-jadx', { page: 'reverse-hub', subTab: 're-static', deepView: 'static-jadx' }],
    ['jadx', { page: 'reverse-hub', subTab: 're-static', deepView: 'static-jadx' }],
    ['trace', { page: 'reverse-hub', subTab: 're-static', deepView: 'trace' }],
    ['deeptrace', { page: 'reverse-hub', subTab: 're-static', deepView: 'trace' }],
    ['re-defense', { page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }],
    ['deobf', { page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }],
    ['tls', { page: 'reverse-hub', subTab: 're-static', deepView: 're-defense' }],
    ['frida', { page: 'reverse-hub', subTab: 'frida', deepView: '' }],
    ['re-restore', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }],
    ['re-emulate', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }],
    ['emulate', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }],
    ['unidbg', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }],
    ['stage-4-emulate', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-emulate' }],
    ['re-crypto', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }],
    ['crypto', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }],
    ['cryptolab', { page: 'reverse-hub', subTab: 're-restore', deepView: 're-crypto' }],

    // Stage 04 — Publish (including Parity Verifier!)
    ['gateway', { page: 'publish-hub', subTab: 'gateway', deepView: 'routes' }],
    ['stage-5-gateway', { page: 'publish-hub', subTab: 'gateway', deepView: 'routes' }],
    ['parity', { page: 'publish-hub', subTab: 'gateway', deepView: 'parity' }],
    ['signers', { page: 'publish-hub', subTab: 'gateway', deepView: 'signers' }],
    ['terminal', { page: 'publish-hub', subTab: 'terminal', deepView: '' }],

    // Quiet secondary Explore & Pro routes + Settings
    ['marketplace', { page: 'marketplace', deepView: '' }],
    ['pro-deobf', { page: 'pro-deobf', deepView: '' }],
    ['pro-cluster', { page: 'pro-cluster', deepView: '' }],
    ['settings', { page: 'settings', deepView: '' }],
  ]

  for (const [routeId, exp] of expectedMatrix) {
    assert.doesNotThrow(() => navigate(routeId), `navigate("${routeId}") threw unexpectedly`)
    assert.equal(get(currentPage), exp.page, `route "${routeId}" page mismatch`)
    assert.equal(get(activePage), exp.page, `route "${routeId}" activePage alias mismatch`)
    assert.equal(get(activeDeepView), exp.deepView, `route "${routeId}" deepView mismatch`)

    if (exp.hubTab) {
      assert.equal(get(pipelineHubTab), exp.hubTab, `route "${routeId}" pipelineHubTab mismatch`)
      assert.equal(get(activeSubTab), exp.hubTab, `route "${routeId}" activeSubTab mismatch`)
    }
    if (exp.subTab) {
      assert.equal(get(stageSubTabs)[exp.page], exp.subTab, `route "${routeId}" stageSubTabs mismatch`)
      assert.equal(get(activeSubTab), exp.subTab, `route "${routeId}" activeSubTab mismatch`)
    }

    const stage = getStageForPage(routeId)
    if (['pipeline', 'capture-hub', 'reverse-hub', 'publish-hub'].includes(exp.page)) {
      assert.equal(stage?.id, exp.page, `getStageForPage("${routeId}") mismatch`)
      assert.equal(get(activeStage)?.id, exp.page, `activeStage mismatch for "${routeId}"`)
    } else {
      assert.equal(stage, null, `utility route "${routeId}" should not map to a primary stage`)
    }
  }

  // Every key in LEGACY_ROUTES must resolve to a valid page
  for (const key of Object.keys(LEGACY_ROUTES)) {
    const res = resolveRoute(key)
    assert.equal(res.valid, true, `LEGACY_ROUTES["${key}"] failed resolveRoute`)
    assert.ok(
      PAGES.some((p) => p.id === res.page),
      `LEGACY_ROUTES["${key}"] resolved to unknown page "${res.page}"`
    )
  }

  // Invalid / blank inputs must never throw and must preserve current state
  const prevPage = get(currentPage)
  assert.doesNotThrow(() => navigate(''))
  assert.doesNotThrow(() => navigate(null))
  assert.doesNotThrow(() => navigate(undefined))
  assert.doesNotThrow(() => navigate('totally-unknown-route-xyz'))
  assert.equal(get(currentPage), prevPage)
})

test('setStageSubTab, setDeepView, and per-pillar deep-view memory work seamlessly for legacy & new callers', () => {
  resetNav()

  // Legacy two-step caller pattern (e.g. pipelineState.js / OnboardingTour)
  setStageSubTab('capture-hub', 'recon')
  assert.equal(get(stageSubTabs)['capture-hub'], 'intercept')
  assert.equal(get(activeDeepView), 'recon')
  navigate('capture-hub')
  assert.equal(get(currentPage), 'capture-hub')
  assert.equal(get(activeDeepView), 'recon', 'remembered deep view must survive hub navigation')

  // Switching to another stage and back remembers the pillar's last deep view
  navigate('re-crypto')
  assert.equal(get(currentPage), 'reverse-hub')
  assert.equal(get(stageSubTabs)['reverse-hub'], 're-restore')
  assert.equal(get(activeDeepView), 're-crypto')

  navigate('capture-hub')
  assert.equal(get(stageSubTabs)['capture-hub'], 'intercept')
  assert.equal(get(activeDeepView), 'recon')

  // Direct setDeepView updates store & remembers per pillar
  setDeepView('plugins')
  assert.equal(get(activeDeepView), 'plugins')
  navigate('flows')
  assert.equal(get(activeDeepView), '')
  setStageSubTab('capture-hub', 'intercept')
  assert.equal(get(activeDeepView), 'plugins')

  // setDeepView with syncPillar jumps pillar cleanly
  setDeepView('trace', { syncPillar: true })
  assert.equal(get(stageSubTabs)['reverse-hub'], 're-static')
  assert.equal(get(activeDeepView), 'trace')

  // Wave 1 transitional PipelineHub parity compatibility
  pipelineHubTab.set('parity')
  navigate('pipeline')
  assert.equal(get(currentPage), 'pipeline')
  assert.equal(get(pipelineHubTab), 'parity')

  // Helper exports work cleanly
  assert.equal(isRESection('re-static'), true)
  assert.equal(isRESection('flows'), false)
  assert.equal(RE_SECTION_IDS.length, 4)
  assert.equal(getPillarMeta('reverse-hub', 're-restore')?.id, 're-restore')
  assert.equal(getDeepViewMeta('parity')?.group, 'signers')
  assert.equal(getPageMeta('trace').id, 'reverse-hub')
  assert.equal(getPageMeta('marketplace').id, 'marketplace')
})

test('SUB_TOOLS preserves 1-keystroke Cmd+K access to all specialist destinations', () => {
  const ids = new Set(SUB_TOOLS.map((t) => t.id))
  const required = [
    'trace',
    're-crypto',
    're-emulate',
    're-defense',
    're-static',
    'static-jadx',
    'frida',
    'rules',
    'recon',
    'plugins',
    'capture',
    'flows',
    'packages',
    'workspaces',
    'notebook',
    'workflows',
    'parity',
    'harness',
    'gateway',
    'terminal',
    'settings',
    'marketplace',
    'pro-deobf',
    'pro-cluster',
  ]
  for (const id of required) {
    assert.ok(ids.has(id), `SUB_TOOLS missing specialist Command Palette target "${id}"`)
    const res = resolveRoute(id)
    assert.equal(res.valid, true, `SUB_TOOLS target "${id}" must resolve cleanly`)
  }
})

test('iaRefactor.js has 100% EN <-> zh-CN key parity, identical placeholders, 0 emojis, and registers in i18n under ia.*', () => {
  const enFlat = flattenKeys(iaRefactor.en)
  const zhFlat = flattenKeys(iaRefactor['zh-CN'])

  const enKeys = Object.keys(enFlat).sort()
  const zhKeys = Object.keys(zhFlat).sort()
  assert.ok(enKeys.length >= 70, `expected rich IA locale catalog, found ${enKeys.length} keys`)
  assert.deepEqual(enKeys, zhKeys, 'EN and zh-CN keys in iaRefactor.js must match 100%')

  for (const key of enKeys) {
    const enVal = enFlat[key]
    const zhVal = zhFlat[key]
    assert.ok(enVal.trim().length > 0, `empty EN value for ia.${key}`)
    assert.ok(zhVal.trim().length > 0, `empty zh-CN value for ia.${key}`)
    assert.deepEqual(
      extractPlaceholders(enVal),
      extractPlaceholders(zhVal),
      `placeholder mismatch for ia.${key}`
    )
    assert.equal(GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(enVal), false, `emoji in EN ia.${key}`)
    assert.equal(GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(zhVal), false, `emoji in zh-CN ia.${key}`)

    // Confirm auto-registered in i18n.js under 'ia'
    assert.equal(translate(`ia.${key}`, undefined, 'en'), enVal)
    assert.equal(translate(`ia.${key}`, undefined, 'zh-CN'), zhVal)
  }

  // Confirm all ia.* keys referenced by STAGES, DEEP_VIEW_META, PAGES, SUB_TOOLS exist
  const iaKeyRefs = []
  for (const s of STAGES) {
    iaKeyRefs.push(s.labelKey, s.fullLabelKey, s.descKey)
    for (const p of s.pillars) {
      iaKeyRefs.push(p.labelKey, p.descKey)
    }
  }
  for (const m of Object.values(DEEP_VIEW_META)) {
    iaKeyRefs.push(m.labelKey, m.descKey)
  }
  for (const p of PAGES) {
    for (const k of [p.labelKey, p.titleKey, p.subtitleKey]) {
      if (k && k.startsWith('ia.')) iaKeyRefs.push(k)
    }
  }
  for (const tool of SUB_TOOLS) {
    for (const k of [tool.labelKey, tool.titleKey, tool.subtitleKey, ...(tool.breadcrumbKeys || [])]) {
      if (k && k.startsWith('ia.')) iaKeyRefs.push(k)
    }
  }

  for (const fullKey of iaKeyRefs) {
    const subKey = fullKey.replace(/^ia\./, '')
    assert.ok(enFlat[subKey], `missing EN key for ${fullKey}`)
    assert.ok(zhFlat[subKey], `missing zh-CN key for ${fullKey}`)
  }
})

test('DrilldownHeader and Wave 1 IA components pass static hygiene and compile with 0 Svelte warnings', async () => {
  const verifiedIcons = loadVerifiedIcons()
  const enFlat = flattenKeys(iaRefactor.en)
  const zhFlat = flattenKeys(iaRefactor['zh-CN'])

  const wave1Files = [
    resolve(__dirname, './navigation.js'),
    resolve(__dirname, './locales/iaRefactor.js'),
    resolve(__dirname, '../components/ui/DrilldownHeader.svelte'),
    resolve(__dirname, '../components/StageShell.svelte'),
    resolve(__dirname, '../components/CommandPalette.svelte'),
    resolve(__dirname, '../App.svelte'),
  ]

  for (const filePath of wave1Files) {
    const src = readFileSync(filePath, 'utf8')
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(src),
      false,
      `graphical emoji/dingbat found in ${filePath}`
    )
    assert.equal(src.includes('{@html'), false, `{@html} forbidden in ${filePath}`)
    assert.equal(/backdrop-filter/i.test(src), false, `backdrop-filter forbidden in ${filePath}`)

    // Verify all $t('ia....') keys exist in EN & zh-CN
    const iaKeyRe = /\$t\(\s*['"]ia\.([a-zA-Z0-9_.-]+)['"]/g
    let m
    while ((m = iaKeyRe.exec(src)) !== null) {
      assert.ok(enFlat[m[1]], `${filePath} references missing EN key ia.${m[1]}`)
      assert.ok(zhFlat[m[1]], `${filePath} references missing zh-CN key ia.${m[1]}`)
    }
  }

  // Compile Svelte files with Svelte 4 compiler -> 0 errors & 0 warnings
  const svelteCompiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)
  const svelteFiles = [
    resolve(__dirname, '../components/ui/DrilldownHeader.svelte'),
    resolve(__dirname, '../components/StageShell.svelte'),
    resolve(__dirname, '../components/CommandPalette.svelte'),
    resolve(__dirname, '../App.svelte'),
  ]

  for (const filePath of svelteFiles) {
    const src = readFileSync(filePath, 'utf8')

    // Verify static <Icon name="..."> names exist in Icon.svelte
    const iconTagRe = /<Icon\b[^>]*\bname\s*=\s*["']([a-z0-9-]+)["']/g
    let m
    while ((m = iconTagRe.exec(src)) !== null) {
      assert.ok(verifiedIcons.has(m[1]), `${filePath} references unknown icon "${m[1]}"`)
    }

    const compiled = svelteCompiler.compile(src, {
      filename: filePath,
      dev: false,
      generate: 'dom',
    })
    assert.deepEqual(
      compiled.warnings,
      [],
      `${filePath} produced Svelte compiler warnings: ${compiled.warnings.map((w) => w.message).join('; ')}`
    )
  }
})
