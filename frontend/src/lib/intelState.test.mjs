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
  MAX_ONESHOT_IMAGES,
  MAX_ONESHOT_IMAGE_BYTES,
  ALLOWED_IMAGE_MIMES,
  getIntelSourceMeta,
  isSafeExternalUrl,
  formatIntelRelevancePct,
  shouldPreserveRunningSwarmSession,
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
  stripDataUriPrefix,
  formatBytesCompact,
  validateImageAttachment,
  normalizeContextImages,
  readLocalImageBase64,
  buildOneShotRequest,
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
    relevance: 93,
  })
  assert.equal(Number.isInteger(item.relevance), true)

  // Exact Go int 0..100 relevance parity (including 0.935 -> 94, 1 -> 1 NOT 100, 88 -> 88)
  for (const [rawRel, expected] of [
    [0, 0],
    [-10, 0],
    [NaN, 0],
    [0.004, 1],
    [0.935, 94],
    [0.87, 87],
    [1, 1],
    [88, 88],
    [100, 100],
    [150, 100],
  ]) {
    assert.equal(formatIntelRelevancePct(rawRel), expected)
    const norm = normalizeIntelItem({
      title: `rel-${String(rawRel)}`,
      url: 'https://github.com/example/repo',
      relevance: rawRel,
    })
    assert.equal(norm.relevance, expected)
    assert.equal(Number.isInteger(norm.relevance), true)
  }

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
    assert.equal(capturedOneShot.selected_intel[0].relevance, 91)
    assert.equal(Number.isInteger(capturedOneShot.selected_intel[0].relevance), true)
    assert.equal(capturedOneShot.locale, 'zh-CN')
    assert.deepEqual(lifecycle, [
      { step: 'start', caseId: 'case-42', laneCount: 3 },
      { step: 'complete', gen: 7, id: 'sess-oneshot-1' },
    ])
  } finally {
    registerOneShotSwarmBridge(null)
  }
})

test('P0 launch race guard: in-flight startOneShotReverse survives concurrent mount loadAISwarmSession and goal-only auto-created case_id events on both completion and error', async () => {
  // 1. Unit assertions on shared guard helper
  assert.equal(
    shouldPreserveRunningSwarmSession({
      running: true,
      prevCaseId: '__init__',
      targetCaseId: 'case-1',
      sessionCaseId: '',
    }),
    true,
  )
  assert.equal(
    shouldPreserveRunningSwarmSession({
      running: true,
      prevCaseId: '',
      targetCaseId: 'auto-case-99',
      sessionCaseId: 'auto-case-99',
    }),
    true,
  )
  assert.equal(
    shouldPreserveRunningSwarmSession({
      running: true,
      prevCaseId: 'case-A',
      targetCaseId: 'case-B',
      sessionCaseId: 'case-A',
    }),
    false,
  )
  assert.equal(
    shouldPreserveRunningSwarmSession({
      running: false,
      prevCaseId: '__init__',
      targetCaseId: 'case-1',
      sessionCaseId: '',
    }),
    false,
  )

  // 2. Simulate exact OneShotLaunchCard -> AISwarmPanel mount -> auto-created case_id race
  let loadSessionGen = 0
  let activeCaseId = ''
  let running = false
  let phase = ''
  let session = null
  let getSessionRpcCalls = 0

  const bridge = {
    getActiveCase: () => null,
    getLocale: () => 'en',
    translate: (k) => k,
    onStart({ caseId }) {
      const gen = ++loadSessionGen
      activeCaseId = String(caseId || '').trim()
      running = true
      phase = 'started'
      return gen
    },
    onComplete(gen, raw) {
      if (gen !== loadSessionGen) return session
      if (raw?.case_id) activeCaseId = raw.case_id
      session = raw
      running = raw?.status === 'running' || raw?.status === 'synthesizing'
      phase = raw?.status || ''
      return session
    },
    onError(gen) {
      if (gen === loadSessionGen) {
        running = false
        phase = 'error'
      }
    },
  }

  function simulatedLoadAISwarmSession(targetCaseId = '') {
    if (
      shouldPreserveRunningSwarmSession({
        running,
        prevCaseId: activeCaseId,
        targetCaseId,
        sessionCaseId: session?.case_id || '',
      })
    ) {
      if (targetCaseId && activeCaseId !== targetCaseId) {
        activeCaseId = targetCaseId
      }
      return session
    }
    ++loadSessionGen
    getSessionRpcCalls += 1
    activeCaseId = targetCaseId
    session = null
    running = false
    return null
  }

  function simulatedApplySwarmEvent(ev) {
    const evCaseId = String(ev.case_id || ev.session?.case_id || '').trim()
    if (evCaseId && !activeCaseId) {
      activeCaseId = evCaseId
    }
    if (ev.session) {
      session = ev.session
    }
  }

  // Case A: Goal-only launch -> mount loadAISwarmSession('') -> auto case_id event -> loadAISwarmSession('auto-case-1') -> resolves
  let resolveOneShot
  const successPromise = startOneShotReverse(
    { goal: 'Pure static X-Sign restore', case_id: '' },
    {
      bridge,
      apiOverride: {
        StartOneShotReverse: () =>
          new Promise((resolve) => {
            resolveOneShot = resolve
          }),
      },
    },
  )

  assert.equal(running, true)
  const genAtStart = loadSessionGen

  // Next microtask: AISwarmPanel mounts and tries to load ''
  simulatedLoadAISwarmSession('')
  assert.equal(loadSessionGen, genAtStart, 'loadSessionGen must NOT be clobbered on mount')
  assert.equal(getSessionRpcCalls, 0)
  assert.equal(running, true)

  // Backend auto-creates case_id and streams live event
  simulatedApplySwarmEvent({
    case_id: 'auto-case-1',
    phase: 'agent_started',
    session: { id: 'sess-1', case_id: 'auto-case-1', status: 'running', lanes: [{ role: 'static-analyst', status: 'running' }] },
  })
  assert.equal(activeCaseId, 'auto-case-1')
  assert.equal(session?.id, 'sess-1')

  // Reactive currentCaseId changes '' -> 'auto-case-1' and tries to reload
  simulatedLoadAISwarmSession('auto-case-1')
  assert.equal(loadSessionGen, genAtStart, 'loadSessionGen must NOT be clobbered on auto-case sync')
  assert.equal(session?.id, 'sess-1', 'live session must NOT be wiped mid-run')
  assert.equal(running, true)

  // Final RPC resolves cleanly
  resolveOneShot({
    id: 'sess-1',
    case_id: 'auto-case-1',
    status: 'completed',
    execution_mode: 'oneshot',
  })
  const finalSess = await successPromise
  assert.equal(finalSess.id, 'sess-1')
  assert.equal(session?.status, 'completed')
  assert.equal(running, false)

  // Case B: Early RPC error while panel mounts concurrently -> onError MUST still clear running=false
  let rejectOneShot
  const failPromise = startOneShotReverse(
    { goal: 'Will fail early', case_id: '' },
    {
      bridge,
      apiOverride: {
        StartOneShotReverse: () =>
          new Promise((_, reject) => {
            rejectOneShot = reject
          }),
      },
    },
  )
  assert.equal(running, true)
  const failGen = loadSessionGen
  simulatedLoadAISwarmSession('')
  assert.equal(loadSessionGen, failGen)
  rejectOneShot(new Error('provider offline'))
  await assert.rejects(failPromise, /provider offline/)
  assert.equal(running, false, 'onError must clear running even after concurrent mount load')
  assert.equal(phase, 'error')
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

test('One-Shot multimodal image helpers validate MIME, size, count, strip data URI prefixes, and format bytes', () => {
  assert.equal(MAX_ONESHOT_IMAGES, 6)
  assert.equal(MAX_ONESHOT_IMAGE_BYTES, 4 * 1024 * 1024)
  assert.deepEqual(ALLOWED_IMAGE_MIMES, ['image/png', 'image/jpeg', 'image/webp', 'image/gif'])

  // stripDataUriPrefix
  assert.equal(stripDataUriPrefix(''), '')
  assert.equal(stripDataUriPrefix(null), '')
  assert.equal(stripDataUriPrefix('data:image/png;base64, iVBORw0KGgo= \n'), 'iVBORw0KGgo=')
  assert.equal(stripDataUriPrefix('data:image/jpeg;charset=utf-8;base64,/9j/4AAQ'), '/9j/4AAQ')
  assert.equal(stripDataUriPrefix('  YWJjZA==  '), 'YWJjZA==')

  // formatBytesCompact
  assert.equal(formatBytesCompact(0), '0 B')
  assert.equal(formatBytesCompact(-12), '0 B')
  assert.equal(formatBytesCompact(NaN), '0 B')
  assert.equal(formatBytesCompact(512), '512 B')
  assert.equal(formatBytesCompact(1536), '1.5 KB')
  assert.equal(formatBytesCompact(2.5 * 1024 * 1024), '2.5 MB')
  assert.equal(formatBytesCompact(1.25 * 1024 * 1024 * 1024), '1.25 GB')

  // Valid PNG with data URI prefix & note
  const validPng = validateImageAttachment(
    {
      id: 'img-1',
      name: 'flash-news.png',
      mime_type: 'image/png',
      data_base64: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
      width: 1280,
      height: 720,
      size_bytes: 2048,
      note: ' 7x24 flash news API ',
    },
    0,
  )
  assert.equal(validPng.ok, true)
  assert.equal(validPng.item.id, 'img-1')
  assert.equal(validPng.item.name, 'flash-news.png')
  assert.equal(validPng.item.mime_type, 'image/png')
  assert.equal(validPng.item.data_base64.startsWith('data:'), false)
  assert.equal(validPng.item.width, 1280)
  assert.equal(validPng.item.height, 720)
  assert.equal(validPng.item.size_bytes, 2048)
  assert.equal(validPng.item.note, '7x24 flash news API')

  // image/jpg normalized to image/jpeg, MIME inferred from data URI
  const jpgFromUri = validateImageAttachment(
    {
      data_base64: 'data:image/jpg;base64,/9j/4AAQSkZJRg==',
      path: '/Users/dev/shots/screen.jpg',
    },
    1,
  )
  assert.equal(jpgFromUri.ok, true)
  assert.equal(jpgFromUri.item.mime_type, 'image/jpeg')
  assert.equal(jpgFromUri.item.name, 'screen.jpg')
  assert.equal(jpgFromUri.item.data_base64, '/9j/4AAQSkZJRg==')

  // Reject unsupported MIME
  const badMime = validateImageAttachment(
    {
      name: 'vector.svg',
      mime_type: 'image/svg+xml',
      data_base64: 'PHN2Zz48L3N2Zz4=',
    },
    0,
  )
  assert.equal(badMime.ok, false)
  assert.equal(badMime.code, 'unsupported_mime')

  // Reject oversized image
  const tooBig = validateImageAttachment(
    {
      name: 'huge.png',
      mime_type: 'image/png',
      data_base64: 'iVBORw0KGgo=',
      size_bytes: MAX_ONESHOT_IMAGE_BYTES + 1,
    },
    0,
  )
  assert.equal(tooBig.ok, false)
  assert.equal(tooBig.code, 'too_large')

  // Reject when existingCount >= MAX_ONESHOT_IMAGES
  const overLimit = validateImageAttachment(
    {
      name: 'extra.png',
      mime_type: 'image/png',
      data_base64: 'iVBORw0KGgo=',
    },
    MAX_ONESHOT_IMAGES,
  )
  assert.equal(overLimit.ok, false)
  assert.equal(overLimit.code, 'max_count')

  // normalizeContextImages caps at MAX_ONESHOT_IMAGES and drops invalid entries
  const mixed = Array.from({ length: 8 }, (_, idx) => ({
    id: `shot-${idx}`,
    name: `shot-${idx}.webp`,
    mime_type: 'image/webp',
    data_base64: 'UklGRh4AAABXRUJQVlA4',
  }))
  mixed.splice(1, 0, { mime_type: 'application/pdf', data_base64: 'JVBERi0=' })
  const normalized = normalizeContextImages(mixed)
  assert.equal(normalized.length, MAX_ONESHOT_IMAGES)
  assert.equal(normalized[0].mime_type, 'image/webp')
})

test('buildOneShotRequest and readLocalImageBase64 forward context_images cleanly via StartOneShotReverse', async () => {
  const sampleB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='
  const req = buildOneShotRequest(
    {
      goal: 'Restore desktop client flash news API',
      target_platform: 'windows',
      target_path: 'C:\\downloads\\client-setup.exe',
      context_images: [
        {
          id: 'ctx-1',
          name: 'ui-home.png',
          mime_type: 'image/png',
          data_base64: `data:image/png;base64,${sampleB64}`,
          width: 1440,
          height: 900,
          size_bytes: 51200,
          note: '7x24 news feed',
        },
      ],
    },
    { locale: 'zh-CN' },
  )

  assert.equal(req.target_platform, 'desktop')
  assert.equal(req.target_path, 'C:\\downloads\\client-setup.exe')
  assert.equal(req.locale, 'zh-CN')
  assert.equal(req.context_images.length, 1)
  assert.equal(req.context_images[0].data_base64, sampleB64)
  assert.equal(req.context_images[0].note, '7x24 news feed')

  let capturedPayload = null
  const mockApi = {
    async ReadLocalImageBase64(p) {
      return {
        name: 'native-shot.png',
        mime_type: 'image/png',
        data_base64: `data:image/png;base64,${sampleB64}`,
        size_bytes: 1234,
        path: p,
      }
    },
    async StartOneShotReverse(payload) {
      capturedPayload = payload
      return { id: 'sess-img-1', status: 'running' }
    },
  }

  const localImg = await readLocalImageBase64('/tmp/native-shot.png', 0, mockApi)
  assert.equal(localImg.name, 'native-shot.png')
  assert.equal(localImg.path, '/tmp/native-shot.png')
  assert.equal(localImg.data_base64, sampleB64)

  await startOneShotReverse(
    {
      goal: 'Analyze attached screenshot',
      context_images: [localImg],
    },
    { apiOverride: mockApi },
  )
  assert.equal(capturedPayload.context_images.length, 1)
  assert.equal(capturedPayload.context_images[0].name, 'native-shot.png')
  assert.equal(capturedPayload.context_images[0].data_base64, sampleB64)
})
