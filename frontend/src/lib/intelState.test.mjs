import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  INTEL_SOURCES,
  INTEL_SOURCE_IDS,
  DEFAULT_ONESHOT_INTEL_POLICY,
  ONESHOT_DEFAULT_STATIC_ROLES,
  getIntelSourceMeta,
  isSafeExternalUrl,
  formatIntelRelevancePct,
  createDefaultIntelPolicy,
  normalizeIntelItem,
  normalizeIntelPolicy,
  isIntelEnabledForRole,
  toggleRoleIntelOverride,
  toggleIntelSource,
  buildSuggestedIntelQuery,
  searchExternalIntel,
  fetchExternalIntelDoc,
  startOneShotReverse,
  registerOneShotSwarmBridge,
} from './intelState.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const FRONTEND_SRC = path.resolve(__dirname, '..')

function loadVerifiedIconNames() {
  const iconSrc = fs.readFileSync(path.join(FRONTEND_SRC, 'components/Icon.svelte'), 'utf8')
  const names = new Set()
  for (const m of iconSrc.matchAll(/'([a-z0-9-]+)'\s*:\s*'/g)) {
    names.add(m[1])
  }
  return names
}

function extractLocaleKeyStructure(localeFile) {
  const src = fs.readFileSync(path.join(FRONTEND_SRC, 'lib/locales', localeFile), 'utf8')
  const enStart = src.indexOf('  en: {')
  const zhStart = src.indexOf("  'zh-CN': {")
  assert.ok(enStart > 0 && zhStart > enStart, `${localeFile} must define both en and zh-CN`)
  const enBlock = src.slice(enStart, zhStart)
  const zhBlock = src.slice(zhStart)
  const extractKeys = (block) =>
    [...block.matchAll(/^\s+(?:'([a-zA-Z0-9_-]+)'|([a-zA-Z0-9_]+))\s*:/gm)]
      .map((m) => m[1] || m[2])
      .slice(1)
  return {
    enKeys: extractKeys(enBlock),
    zhKeys: extractKeys(zhBlock),
    src,
  }
}

test('INTEL_SOURCES and DEFAULT_ONESHOT_INTEL_POLICY match exact Go<->JS contract & verified Icon.svelte names', () => {
  assert.deepEqual(INTEL_SOURCE_IDS, ['github', 'arxiv', 'codeshare', 'community'])
  assert.deepEqual(
    INTEL_SOURCES.map((s) => s.id),
    ['github', 'arxiv', 'codeshare', 'community'],
  )
  assert.deepEqual(ONESHOT_DEFAULT_STATIC_ROLES, [
    'static-analyst',
    'algo-restorer',
    'service-deployer',
  ])

  assert.equal(DEFAULT_ONESHOT_INTEL_POLICY.enabled, true)
  assert.deepEqual(DEFAULT_ONESHOT_INTEL_POLICY.sources, ['github', 'arxiv', 'codeshare'])
  assert.equal(DEFAULT_ONESHOT_INTEL_POLICY.auto_scout_first, true)
  assert.deepEqual(DEFAULT_ONESHOT_INTEL_POLICY.role_overrides, {})
  assert.deepEqual(DEFAULT_ONESHOT_INTEL_POLICY.role_sources, {})
  assert.equal(DEFAULT_ONESHOT_INTEL_POLICY.max_per_source, 4)

  const iconNames = loadVerifiedIconNames()
  for (const src of INTEL_SOURCES) {
    assert.ok(iconNames.has(src.icon), `Source ${src.id} icon "${src.icon}" missing from Icon.svelte`)
    assert.ok(src.tone && src.labelKey, `Source ${src.id} must define tone and labelKey`)
  }
  assert.equal(getIntelSourceMeta('github').id, 'github')
  assert.equal(getIntelSourceMeta('unknown-src').id, 'community')
})

test('normalizeIntelItem normalizes DTO fields, infers source from URL, and rejects invalid inputs', () => {
  assert.equal(normalizeIntelItem(null), null)
  assert.equal(normalizeIntelItem('bad'), null)
  assert.equal(normalizeIntelItem([]), null)
  assert.equal(normalizeIntelItem({}), null)

  const item = normalizeIntelItem({
    id: 'gh-123',
    source: 'GitHub',
    title: '  x-sign-unidbg-re  ',
    url: 'https://github.com/example/x-sign-unidbg-re',
    summary: ' Pure static Unidbg reconstruction of X-Sign ',
    snippet: 'HMAC-SHA256 salt derivation',
    author: 'sec-researcher',
    stars: 428.7,
    language: 'Java',
    published_at: '2026-05-01',
    tags: ['Unidbg', 'unidbg', 'Android', '  '],
    relevance: 0.93456,
  })

  assert.deepEqual(item, {
    id: 'gh-123',
    source: 'github',
    title: 'x-sign-unidbg-re',
    url: 'https://github.com/example/x-sign-unidbg-re',
    summary: 'Pure static Unidbg reconstruction of X-Sign',
    snippet: 'HMAC-SHA256 salt derivation',
    author: 'sec-researcher',
    stars: 429,
    language: 'Java',
    published_at: '2026-05-01',
    tags: ['Unidbg', 'Android'],
    relevance: 0.935,
  })

  const inferredArxiv = normalizeIntelItem({
    title: 'LLM Deobfuscation Study',
    url: 'https://arxiv.org/abs/2501.12345',
  })
  assert.equal(inferredArxiv.source, 'arxiv')
  assert.ok(inferredArxiv.id.startsWith('intel-arxiv-'))

  const inferredCodeShare = normalizeIntelItem({
    url: 'https://codeshare.frida.re/@pcipolloni/universal-android-ssl-pinning-bypass-with-frida/',
  })
  assert.equal(inferredCodeShare.source, 'codeshare')
  assert.equal(isSafeExternalUrl(inferredCodeShare.url), true)
  assert.equal(isSafeExternalUrl('javascript:alert(1)'), false)
  assert.equal(formatIntelRelevancePct(0.87), 87)
  assert.equal(formatIntelRelevancePct(91), 91)
})

test('normalizeIntelPolicy, isIntelEnabledForRole, toggleRoleIntelOverride, and toggleIntelSource work immutably', () => {
  const def = normalizeIntelPolicy(null)
  assert.deepEqual(def, createDefaultIntelPolicy())

  // Custom policy sanitization
  const custom = normalizeIntelPolicy({
    enabled: true,
    sources: ['community', 'github', 'invalid-source', 'github'],
    auto_scout_first: false,
    role_overrides: {
      'dynamic-debugger': false,
      'unknown-role': true,
      'algo-restorer': 'not-a-bool',
    },
    role_sources: {
      'static-analyst': ['arxiv', 'github', 'bogus'],
      'bad-role': ['github'],
    },
    max_per_source: 99,
  })
  assert.deepEqual(custom.sources, ['github', 'community'])
  assert.equal(custom.auto_scout_first, false)
  assert.deepEqual(custom.role_overrides, { 'dynamic-debugger': false })
  assert.deepEqual(custom.role_sources, { 'static-analyst': ['github', 'arxiv'] })
  assert.equal(custom.max_per_source, 12)

  // Global enabled=true -> per-role toggle blocks single role without mutating input
  assert.equal(isIntelEnabledForRole(def, 'static-analyst'), true)
  assert.equal(isIntelEnabledForRole(def, 'dynamic-debugger'), true)

  const disabledDyn = toggleRoleIntelOverride(def, 'dynamic-debugger')
  assert.equal(isIntelEnabledForRole(def, 'dynamic-debugger'), true, 'input policy must not mutate')
  assert.equal(isIntelEnabledForRole(disabledDyn, 'dynamic-debugger'), false)
  assert.equal(isIntelEnabledForRole(disabledDyn, 'static-analyst'), true)
  assert.equal(disabledDyn.role_overrides['dynamic-debugger'], false)

  const reEnabledDyn = toggleRoleIntelOverride(disabledDyn, 'dynamic-debugger')
  assert.equal(isIntelEnabledForRole(reEnabledDyn, 'dynamic-debugger'), true)
  assert.equal(Object.prototype.hasOwnProperty.call(reEnabledDyn.role_overrides, 'dynamic-debugger'), false)

  // Global enabled=false -> per-role toggle injects lookup for that single stage
  const globalOff = { ...def, enabled: false, role_overrides: {} }
  assert.equal(isIntelEnabledForRole(globalOff, 'algo-restorer'), false)
  const algoOnly = toggleRoleIntelOverride(globalOff, 'algo-restorer')
  assert.equal(isIntelEnabledForRole(algoOnly, 'algo-restorer'), true)
  assert.equal(isIntelEnabledForRole(algoOnly, 'static-analyst'), false)

  // Source toggling preserves canonical order without mutating input
  const withCommunity = toggleIntelSource(def, 'community')
  assert.deepEqual(def.sources, ['github', 'arxiv', 'codeshare'])
  assert.deepEqual(withCommunity.sources, ['github', 'arxiv', 'codeshare', 'community'])
  const withoutArxiv = toggleIntelSource(withCommunity, 'arxiv')
  assert.deepEqual(withoutArxiv.sources, ['github', 'codeshare', 'community'])
})

test('buildSuggestedIntelQuery strips local filesystem paths cleanly and produces high-signal RE queries', () => {
  const q1 = buildSuggestedIntelQuery({
    goal: 'Analyze /Users/alice/secret-client/app-release.apk and C:\\Users\\bob\\work\\dump.bin to restore X-Sign HMAC-SHA256 in ~/Downloads/libsign.so',
    packageName: 'com.demo.payments',
    targetSO: '/Users/alice/secret-client/lib/arm64-v8a/libsign.so',
    role: 'algo-restorer',
    evidenceItems: [
      {
        category: 'symbols',
        title: 'Java_com_demo_NetSign_calcSign',
        value: '/tmp/ws/libsign.so+0x1a420',
        verified: true,
        recommended: true,
      },
      {
        category: 'crypto',
        title: 'HMAC-SHA256 signing',
        value: 'HMAC-SHA256 key=deadbeefcafebabe0123456789abcdef',
        verified: true,
      },
    ],
  })

  // Must NEVER leak any local filesystem paths or user folder names
  assert.equal(q1.includes('/Users/'), false, `Leaked macOS path: ${q1}`)
  assert.equal(q1.includes('alice'), false, `Leaked username: ${q1}`)
  assert.equal(q1.includes('C:\\'), false, `Leaked Windows path: ${q1}`)
  assert.equal(q1.includes('~/Downloads'), false, `Leaked tilde path: ${q1}`)
  assert.equal(q1.includes('/tmp/'), false, `Leaked /tmp path: ${q1}`)

  // Must contain high-signal technical RE tokens
  assert.ok(q1.includes('com.demo.payments'), `Expected package ID in query: ${q1}`)
  assert.ok(q1.includes('libsign.so'), `Expected safe .so basename in query: ${q1}`)
  assert.ok(q1.includes('Java_com_demo_NetSign_calcSign') || q1.includes('HMAC-SHA256'), `Expected symbol/crypto token in query: ${q1}`)
  assert.ok(q1.length <= 125, `Query should stay concise: ${q1.length}`)

  // Empty inputs produce clean fallback query
  const fallbackQ = buildSuggestedIntelQuery({})
  assert.ok(fallbackQ.includes('reverse engineering'))
})

test('searchExternalIntel, fetchExternalIntelDoc, and startOneShotReverse wrap Wails RPCs & update swarm bridge cleanly', async () => {
  let capturedSearch = null
  let capturedDocUrl = ''
  let capturedOneShot = null

  const mockApi = {
    async SearchExternalIntel(req) {
      capturedSearch = req
      return {
        query: req.query,
        sources: req.sources,
        items: [
          {
            id: 'gh-1',
            source: 'github',
            title: 'frida-xsign-helper',
            url: 'https://github.com/test/frida-xsign-helper',
            summary: 'Helper scripts for X-Sign',
            stars: 120,
            relevance: 0.91,
          },
        ],
        source_counts: { github: 1 },
        warnings: [],
        cached: false,
        duration_ms: 210,
      }
    },
    async FetchExternalIntelDoc(url) {
      capturedDocUrl = url
      return {
        url,
        title: 'README.md',
        content: '# frida-xsign-helper\nDetailed notes...',
        content_type: 'text/markdown',
        truncated: false,
        bytes_read: 42,
      }
    },
    async StartOneShotReverse(req) {
      capturedOneShot = req
      return {
        id: 'sess-oneshot-1',
        case_id: req.case_id,
        execution_mode: 'oneshot',
        status: 'completed',
        intel_policy: req.intel_policy,
        intel_leads: req.selected_intel,
      }
    },
  }

  const searchRes = await searchExternalIntel(
    {
      query: 'X-Sign Unidbg',
      sources: ['github', 'arxiv'],
      max_per_src: 5,
      target_hint: '/Users/alice/app.apk com.demo.app',
    },
    mockApi,
  )
  assert.equal(capturedSearch.query, 'X-Sign Unidbg')
  assert.deepEqual(capturedSearch.sources, ['github', 'arxiv'])
  assert.equal(capturedSearch.target_hint.includes('/Users/'), false)
  assert.equal(searchRes.items.length, 1)
  assert.equal(searchRes.items[0].source, 'github')

  const docRes = await fetchExternalIntelDoc('https://github.com/test/frida-xsign-helper', mockApi)
  assert.equal(capturedDocUrl, 'https://github.com/test/frida-xsign-helper')
  assert.ok(docRes.content.includes('frida-xsign-helper'))

  // Test startOneShotReverse bridge lifecycle
  const lifecycle = []
  const mockBridge = {
    getActiveCase: () => ({ id: 'case-42', name: 'Demo Case' }),
    getLocale: () => 'zh-CN',
    translate: (k) => k,
    onStart(info) {
      lifecycle.push({ step: 'start', ...info })
      return 7
    },
    onComplete(gen, raw) {
      lifecycle.push({ step: 'complete', gen, id: raw?.id })
      return raw
    },
    onError(gen, err) {
      lifecycle.push({ step: 'error', gen, msg: err?.message })
    },
  }

  registerOneShotSwarmBridge(mockBridge)
  try {
    const sess = await startOneShotReverse(
      {
        goal: 'Restore X-Sign purely statically',
        include_dynamic: false,
        intel_policy: { enabled: true, sources: ['github', 'arxiv'], auto_scout_first: true },
        selected_intel: searchRes.items,
      },
      { apiOverride: mockApi },
    )
    assert.equal(sess.id, 'sess-oneshot-1')
    assert.equal(capturedOneShot.case_id, 'case-42')
    assert.equal(capturedOneShot.include_dynamic, false)
    assert.equal(capturedOneShot.selected_intel.length, 1)
    assert.equal(capturedOneShot.locale, 'zh-CN')
    assert.deepEqual(lifecycle, [
      { step: 'start', caseId: 'case-42', laneCount: 3 },
      { step: 'complete', gen: 7, id: 'sess-oneshot-1' },
    ])
  } finally {
    registerOneShotSwarmBridge(null)
  }
})

test('One-Shot & External Intel components and locales satisfy 0 emojis, 0 backdrop-filter, 0 {@html}, verified icons, and 100% EN/zh-CN parity', () => {
  const strictEmojiRe = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u
  const graphicalEmojiRe = /[\u{1F300}-\u{1FAFF}]/u
  const iconNames = loadVerifiedIconNames()

  const componentFiles = [
    'components/OneShotLaunchCard.svelte',
    'components/AISwarmMasterConsole.svelte',
    'components/StageEvidenceHandoffDrawer.svelte',
  ]
  for (const rel of componentFiles) {
    const src = fs.readFileSync(path.join(FRONTEND_SRC, rel), 'utf8')
    assert.equal(/backdrop-filter/i.test(src), false, `${rel} must have ZERO backdrop-filter`)
    assert.equal(/\{@html\b/.test(src), false, `${rel} must have ZERO {@html}`)
    assert.equal(strictEmojiRe.test(src), false, `${rel} must have ZERO graphical emojis`)

    for (const m of src.matchAll(/<Icon\s+[^>]*name="([a-z0-9-]+)"/g)) {
      assert.ok(iconNames.has(m[1]), `${rel} uses unverified Icon.svelte name "${m[1]}"`)
    }
    for (const m of src.matchAll(/<(?:Button|EmptyState)\s+[^>]*\bicon="([a-z0-9-]+)"/g)) {
      assert.ok(iconNames.has(m[1]), `${rel} uses unverified Button/EmptyState icon "${m[1]}"`)
    }
  }

  const stateSrc = fs.readFileSync(path.join(FRONTEND_SRC, 'lib/intelState.js'), 'utf8')
  assert.equal(strictEmojiRe.test(stateSrc), false, 'intelState.js must have ZERO graphical emojis')

  const localeFiles = [
    ['oneShotIntel.js', true],
    ['swarmMaster.js', true],
    ['stageHandoff.js', true],
    ['pipeline.js', false],
    ['aiSwarm.js', true],
  ]
  for (const [localeFile, strictDingbats] of localeFiles) {
    const { enKeys, zhKeys, src } = extractLocaleKeyStructure(localeFile)
    assert.equal(graphicalEmojiRe.test(src), false, `${localeFile} must have ZERO graphical emojis`)
    if (strictDingbats) {
      assert.equal(strictEmojiRe.test(src), false, `${localeFile} must have ZERO symbol emojis or dingbats`)
    }
    assert.deepEqual(
      enKeys,
      zhKeys,
      `${localeFile} must maintain 100% EN <-> zh-CN key parity`,
    )
  }
})
