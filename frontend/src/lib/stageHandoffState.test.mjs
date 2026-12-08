import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  STAGE_ROLE_ORDER,
  STAGE_ROLE_META,
  EVIDENCE_CATEGORIES,
  ARTIFACT_CATEGORIES,
  normalizeConfidencePct,
  normalizeCuratedContext,
  normalizeHandoffHistoryItem,
  normalizeStageDossier,
  buildLocalStageDossier,
  fetchStageDossier,
  previewStageArtifact,
  createInitialSelection,
  applySelectionPreset,
  toggleGroupSelection,
  toggleItemSelection,
  getGroupSelectionState,
  filterDossierGroups,
  buildCuratedContextPayload,
  estimateCuratedContextBytes,
  formatContextPacketKB,
} from './stageHandoffState.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const FRONTEND_SRC = path.resolve(__dirname, '..')

function makeSampleDossier() {
  return normalizeStageDossier({
    case_id: 'case-xsign',
    session_id: 'sess-001',
    role: 'static-analyst',
    phase: 1,
    status: 'completed',
    verdict: 'confirmed',
    confidence: 96,
    model: 'claude-3-7-sonnet',
    conclusion:
      'Located JNI_OnLoad at 0x1a420 and native sign routine Java_com_demo_NetSign_calcSign in libnative.so using HMAC-SHA256 with runtime salt.',
    gate_status: 'satisfied',
    gate_reason: 'Verified symbol offset and native crypto path landed.',
    step_count: 5,
    total_tokens: 18420,
    duration_ms: 14200,
    credibility: {
      level: 'high',
      score: 92,
      verdict: 'confirmed',
      confidence: 96,
      tool_total: 5,
      tool_succeeded: 5,
      tool_failed: 0,
      verified_evidence: 3,
      total_evidence: 4,
      verified_artifacts: 2,
      total_artifacts: 3,
      audit_4d_score: 88,
      audit_fixation_risk: 'low',
      reasons: [
        'All 5/5 static tools succeeded with concrete symbol outputs.',
        '3/4 evidence items independently cross-checked.',
      ],
    },
    process_steps: [
      {
        index: 1,
        tool: 'jadx_search_source',
        status: 'completed',
        plan: 'Locate X-Sign header builder in Java layer',
        thinking: 'Search for X-Sign string references across decompiled classes.',
        tool_args_json: '{"query":"X-Sign"}',
        output_preview: 'com/demo/NetSign.java:42: calcSign(String body, long ts)',
        error: '',
        duration_ms: 820,
        cached: false,
      },
    ],
    evidence_groups: [
      {
        category: 'symbols',
        items: [
          {
            id: 'ev-sym-1',
            category: 'symbols',
            kind: 'symbol',
            title: 'Java_com_demo_NetSign_calcSign',
            value: 'libnative.so+0x1a420',
            evidence: 'Verified via r2 aflj and JNI RegisterNatives table',
            source_type: 'blackboard',
            verified: true,
            confidence: 97,
            revision: 1,
            recommended: true,
            artifact_path: '/tmp/ws/libnative.so',
          },
          {
            id: 'ev-sym-2',
            category: 'symbols',
            kind: 'symbol',
            title: 'Candidate helper sub_1b800',
            value: 'libnative.so+0x1b800',
            evidence: 'Referenced once from init_array',
            source_type: 'blackboard',
            verified: false,
            confidence: 45,
            revision: 0,
            recommended: false,
            artifact_path: '',
          },
        ],
      },
      {
        category: 'crypto',
        items: [
          {
            id: 'ev-cry-1',
            category: 'crypto',
            kind: 'crypto',
            title: 'HMAC-SHA256 signing routine',
            value: 'HMAC-SHA256(key=runtime_salt, msg=canonical_query)',
            evidence: 'Observed SHA-256 IV constants at 0x1c100',
            source_type: 'blackboard',
            verified: true,
            confidence: 94,
            revision: 0,
            recommended: true,
            artifact_path: '',
          },
        ],
      },
      {
        category: 'endpoints',
        items: [
          {
            id: 'ev-ep-1',
            category: 'endpoints',
            kind: 'endpoint',
            title: 'Order signature endpoint',
            value: 'POST https://api.example.com/v2/order/sign',
            evidence: 'Retrofit @POST annotation in OrderApi.java',
            source_type: 'blackboard',
            verified: true,
            confidence: 91,
            revision: 0,
            recommended: true,
            artifact_path: '',
          },
        ],
      },
    ],
    artifact_groups: [
      {
        category: 'binaries',
        items: [
          {
            id: 'art-bin-1',
            category: 'binaries',
            name: 'libnative.so',
            path: '/Users/dev/work/app/lib/arm64-v8a/libnative.so',
            kind: 'so',
            size_bytes: 524288,
            sha256_prefix: 'a1b2c3d4e5f6',
            exists_on_disk: true,
            verified: true,
            recommended: true,
            source: 'workspace',
          },
          {
            id: 'art-bin-missing',
            category: 'binaries',
            name: 'libdeleted.so',
            path: '/Users/dev/work/app/lib/arm64-v8a/libdeleted.so',
            kind: 'so',
            size_bytes: 0,
            sha256_prefix: '',
            exists_on_disk: false,
            verified: false,
            recommended: true,
            source: 'workspace',
          },
        ],
      },
      {
        category: 'scripts',
        items: [
          {
            id: 'art-scr-1',
            category: 'scripts',
            name: 'hook_calcSign.js',
            path: '/Users/dev/work/scripts/hook_calcSign.js',
            kind: 'script',
            size_bytes: 2048,
            sha256_prefix: '998877665544',
            exists_on_disk: true,
            verified: true,
            recommended: true,
            source: 'workspace',
          },
        ],
      },
    ],
    recommended_downstream: ['dynamic-debugger'],
    selectable_downstream: ['static-analyst', 'dynamic-debugger', 'algo-restorer', 'service-deployer'],
  })
}

test('canonical category metadata constants expose exact categories and verified Icon.svelte names', () => {
  assert.deepEqual(
    EVIDENCE_CATEGORIES.map((c) => c.id),
    ['symbols', 'endpoints', 'crypto', 'hooks', 'parity', 'findings'],
  )
  assert.deepEqual(
    ARTIFACT_CATEGORIES.map((c) => c.id),
    ['binaries', 'scripts', 'logs', 'deploy'],
  )

  const iconSvelteSrc = fs.readFileSync(path.join(FRONTEND_SRC, 'components/Icon.svelte'), 'utf8')
  const iconNames = new Set()
  for (const m of iconSvelteSrc.matchAll(/'([a-z0-9-]+)'\s*:\s*'/g)) {
    iconNames.add(m[1])
  }
  assert.ok(iconNames.size > 40, 'Icon.svelte should contain icon definitions')

  for (const cat of [...EVIDENCE_CATEGORIES, ...ARTIFACT_CATEGORIES]) {
    assert.ok(iconNames.has(cat.icon), `Category ${cat.id} icon "${cat.icon}" missing from Icon.svelte`)
  }
  for (const roleId of STAGE_ROLE_ORDER) {
    const meta = STAGE_ROLE_META[roleId]
    assert.ok(iconNames.has(meta.icon), `Role ${roleId} icon "${meta.icon}" missing from Icon.svelte`)
  }

  // Also check every literal <Icon name="..." /> in StageEvidenceHandoffDrawer.svelte
  const drawerSrc = fs.readFileSync(
    path.join(FRONTEND_SRC, 'components/StageEvidenceHandoffDrawer.svelte'),
    'utf8',
  )
  for (const m of drawerSrc.matchAll(/<Icon\s+name="([a-z0-9-]+)"/g)) {
    assert.ok(iconNames.has(m[1]), `Drawer icon "${m[1]}" missing from Icon.svelte`)
  }
})

test('buildLocalStageDossier synthesizes structured evidence, artifacts, steps, credibility, and handoff history', () => {
  const session = {
    id: 'sess-local',
    case_id: 'case-1',
    target_apk: '/tmp/cases/target.apk',
    target_so: '/tmp/cases/libsign.so',
    lanes: [
      {
        role: 'static-analyst',
        phase: 1,
        status: 'completed',
        verdict: 'confirmed',
        confidence: 0.92,
        model: 'gpt-4.1',
        conclusion: 'Found native signature builder in libsign.so.',
        key_findings: ['JNI_OnLoad registers signPayload at 0x11200'],
        total_tokens: 9500,
        elapsed_ms: 8400,
        steps: [
          {
            index: 1,
            tool: 'r2_analyze',
            status: 'completed',
            plan: 'Inspect exports',
            tool_args: { binary: '/tmp/cases/libsign.so' },
            output: '0x11200 signPayload',
            duration_ms: 510,
          },
          {
            index: 2,
            tool: 'jadx_search',
            status: 'error',
            error: 'timeout',
            duration_ms: 1200,
          },
        ],
        working_memory: {
          confirmed_facts: ['Uses AES-128-CBC with static IV'],
          artifact_paths: ['/tmp/cases/scripts/trace_sign.js'],
        },
      },
    ],
    blackboard: [
      {
        id: 'bb-1',
        role: 'static-analyst',
        phase: 1,
        kind: 'symbol',
        title: 'signPayload',
        value: '0x11200',
        evidence: 'Confirmed by r2',
        verified: true,
        artifact_path: '/tmp/cases/reports/symbols.json',
      },
      {
        id: 'bb-2',
        role: 'dynamic-debugger',
        phase: 2,
        kind: 'hook',
        title: 'Frida hook output',
        value: 'captured plain body',
        verified: true,
      },
    ],
    last_audit: {
      overall_score: 84,
      fixation_risk_level: 'low',
      artifact_checks: [
        {
          path: '/tmp/cases/libsign.so',
          category: 'binaries',
          passed: true,
          size_bytes: 128000,
          sha256: 'abcdef1234567890abcdef',
        },
      ],
    },
    handoff_history: [
      {
        id: 'hf-1',
        source_role: 'static-analyst',
        target_roles: ['dynamic-debugger'],
        evidence_count: 3,
        artifact_count: 2,
        strict_grounding: true,
        operator_note: 'Focus on signPayload',
        timestamp: '2026-12-07T20:00:00Z',
      },
    ],
  }

  const reCase = {
    id: 'case-1',
    artifacts: [
      {
        id: 'ca-1',
        module: 're-static',
        kind: 'key',
        label: 'AES IV',
        value: '00112233445566778899aabbccddeeff',
        note: 'Hardcoded in .rodata',
      },
    ],
  }

  const dossier = buildLocalStageDossier(session, reCase, 'static-analyst')
  assert.equal(dossier.role, 'static-analyst')
  assert.equal(dossier.phase, 1)
  assert.equal(dossier.status, 'completed')
  assert.equal(dossier.verdict, 'confirmed')
  assert.equal(dossier.process_steps.length, 2)
  assert.ok(dossier.process_steps[0].tool_args_json.includes('libsign.so'))

  // Dynamic blackboard item from phase 2 should NOT bleed into static-analyst dossier
  const allEv = dossier.evidence_groups.flatMap((g) => g.items)
  assert.ok(allEv.some((e) => e.category === 'symbols' && e.title === 'signPayload'))
  assert.ok(allEv.some((e) => e.category === 'crypto' && e.title === 'AES IV'))
  assert.ok(allEv.some((e) => e.category === 'findings'))
  assert.ok(!allEv.some((e) => e.title === 'Frida hook output'))

  // Artifacts should be grouped into binaries, scripts, logs
  const artCategories = dossier.artifact_groups.map((g) => g.category)
  assert.ok(artCategories.includes('binaries'))
  assert.ok(artCategories.includes('scripts'))
  assert.ok(artCategories.includes('logs'))

  // Credibility & downstream recommendations
  assert.equal(dossier.credibility.tool_total, 2)
  assert.equal(dossier.credibility.tool_succeeded, 1)
  assert.equal(dossier.credibility.tool_failed, 1)
  assert.equal(dossier.credibility.audit_4d_score, 84)
  assert.ok(dossier.credibility.score >= 50 && dossier.credibility.score <= 100)
  assert.deepEqual(dossier.recommended_downstream, ['dynamic-debugger'])
  assert.equal(dossier.handoff_history.length, 1)
})

test('fetchStageDossier calls GetAISwarmStageDossier RPC when available and falls back gracefully on failure/absence', async () => {
  const sample = makeSampleDossier()
  let rpcCalledWith = null

  const mockApi = {
    async GetAISwarmStageDossier(caseId, role) {
      rpcCalledWith = [caseId, role]
      return sample
    },
  }

  const fromRpc = await fetchStageDossier('case-xsign', 'static-analyst', null, null, mockApi)
  assert.deepEqual(rpcCalledWith, ['case-xsign', 'static-analyst'])
  assert.equal(fromRpc.session_id, 'sess-001')
  assert.equal(fromRpc.credibility.score, 92)

  // Failing RPC cleanly falls back to local synthesis
  const failingApi = {
    async GetAISwarmStageDossier() {
      throw new Error('rpc down')
    },
  }
  const fallbackSession = {
    id: 'sess-fallback',
    case_id: 'case-fb',
    lanes: [
      {
        role: 'dynamic-debugger',
        phase: 2,
        status: 'completed',
        verdict: 'conditional',
        conclusion: 'Hook attached and captured X-Sign.',
        steps: [{ index: 1, tool: 'frida_run', status: 'completed' }],
      },
    ],
  }
  const fromFallback = await fetchStageDossier(
    'case-fb',
    'dynamic-debugger',
    fallbackSession,
    null,
    failingApi,
  )
  assert.equal(fromFallback.role, 'dynamic-debugger')
  assert.equal(fromFallback.session_id, 'sess-fallback')
  assert.deepEqual(fromFallback.recommended_downstream, ['algo-restorer'])
})

test('createInitialSelection pre-selects recommended evidence & existing artifacts, conclusion, strictGrounding, and recommended downstream', () => {
  const dossier = makeSampleDossier()
  const sel = createInitialSelection(dossier)

  // Recommended evidence only (ev-sym-2 has recommended: false)
  assert.deepEqual([...sel.evidenceIds].sort(), ['ev-cry-1', 'ev-ep-1', 'ev-sym-1'])
  // Existing recommended artifacts only (art-bin-missing has exists_on_disk: false)
  assert.deepEqual([...sel.artifactIds].sort(), ['art-bin-1', 'art-scr-1'])
  assert.equal(sel.includeConclusion, true)
  assert.equal(sel.strictGrounding, true)
  assert.deepEqual(sel.targetRoles, ['dynamic-debugger'])
})

test('applySelectionPreset handles verified, all, and none presets cleanly', () => {
  const dossier = makeSampleDossier()
  const customCurrent = {
    evidenceIds: new Set(),
    artifactIds: new Set(),
    includeConclusion: false,
    strictGrounding: false,
    targetRoles: ['dynamic-debugger', 'algo-restorer'],
  }

  const verifiedSel = applySelectionPreset(dossier, 'verified', customCurrent)
  assert.deepEqual([...verifiedSel.evidenceIds].sort(), ['ev-cry-1', 'ev-ep-1', 'ev-sym-1'])
  assert.deepEqual([...verifiedSel.artifactIds].sort(), ['art-bin-1', 'art-scr-1'])
  assert.equal(verifiedSel.includeConclusion, true)
  assert.equal(verifiedSel.strictGrounding, false)
  assert.deepEqual(verifiedSel.targetRoles, ['dynamic-debugger', 'algo-restorer'])

  const allSel = applySelectionPreset(dossier, 'all', customCurrent)
  assert.deepEqual([...allSel.evidenceIds].sort(), ['ev-cry-1', 'ev-ep-1', 'ev-sym-1', 'ev-sym-2'])
  assert.deepEqual([...allSel.artifactIds].sort(), ['art-bin-1', 'art-bin-missing', 'art-scr-1'])
  assert.equal(allSel.includeConclusion, true)

  const noneSel = applySelectionPreset(dossier, 'none', customCurrent)
  assert.equal(noneSel.evidenceIds.size, 0)
  assert.equal(noneSel.artifactIds.size, 0)
  assert.equal(noneSel.includeConclusion, false)
  assert.deepEqual(noneSel.targetRoles, ['dynamic-debugger', 'algo-restorer'])
})

test('toggleGroupSelection & getGroupSelectionState toggle full groups without mutating input Set', () => {
  const groupItems = [{ id: 'ev-1' }, { id: 'ev-2' }, { id: 'ev-3' }]
  const initial = new Set(['ev-1', 'other-group'])

  const st1 = getGroupSelectionState(initial, groupItems)
  assert.equal(st1.selectedCount, 1)
  assert.equal(st1.totalCount, 3)
  assert.equal(st1.allSelected, false)
  assert.equal(st1.partialSelected, true)

  // Partial -> selects all items in group while preserving other groups
  const afterSelectAll = toggleGroupSelection(initial, groupItems)
  assert.equal(initial.size, 2, 'input Set must not be mutated')
  assert.deepEqual([...afterSelectAll].sort(), ['ev-1', 'ev-2', 'ev-3', 'other-group'])

  const st2 = getGroupSelectionState(afterSelectAll, groupItems)
  assert.equal(st2.allSelected, true)
  assert.equal(st2.partialSelected, false)

  // All checked -> unchecks all items in group while preserving other groups
  const afterUnselectAll = toggleGroupSelection(afterSelectAll, groupItems)
  assert.deepEqual([...afterUnselectAll], ['other-group'])

  // Single item toggle
  const afterSingle = toggleItemSelection(afterUnselectAll, 'ev-2')
  assert.deepEqual([...afterSingle].sort(), ['ev-2', 'other-group'])
})

test('filterDossierGroups filters evidence and artifacts case-insensitively and omits empty groups', () => {
  const dossier = makeSampleDossier()
  const filteredCrypto = filterDossierGroups(dossier, 'hmac-sha256')
  assert.deepEqual(
    filteredCrypto.evidenceGroups.map((g) => g.category),
    ['crypto'],
  )
  assert.equal(filteredCrypto.artifactGroups.length, 0)

  const filteredScript = filterDossierGroups(dossier, 'hook_calcSign')
  assert.equal(filteredScript.evidenceGroups.length, 0)
  assert.deepEqual(
    filteredScript.artifactGroups.map((g) => g.category),
    ['scripts'],
  )
})

test('normalizeConfidencePct preserves exact Go 0..100 integers (including 1 -> 1%) and scales strict (0,1) floats', () => {
  assert.equal(normalizeConfidencePct(0), 0)
  assert.equal(normalizeConfidencePct(-5), 0)
  assert.equal(normalizeConfidencePct(NaN), 0)
  assert.equal(normalizeConfidencePct(1), 1)
  assert.equal(normalizeConfidencePct(94), 94)
  assert.equal(normalizeConfidencePct(100), 100)
  assert.equal(normalizeConfidencePct(150), 100)
  assert.equal(normalizeConfidencePct(0.96), 96)
  assert.equal(normalizeConfidencePct(0.45), 45)
  assert.equal(normalizeConfidencePct(0.01), 1)
  assert.equal(normalizeConfidencePct(0.004), 1)
})

test('buildCuratedContextPayload & estimateCuratedContextBytes match exact Go<->JS integer confidence DTO contract', () => {
  const dossier = makeSampleDossier()
  const selection = createInitialSelection(dossier)
  const operatorNote = '优先在真机上 Hook Java_com_demo_NetSign_calcSign 验证明文参数'

  const payload = buildCuratedContextPayload(dossier, selection, operatorNote)
  assert.equal(payload.source_role, 'static-analyst')
  assert.equal(payload.source_phase, 1)
  assert.equal(payload.source_verdict, 'confirmed')
  assert.equal(payload.source_confidence, 96)
  assert.equal(Number.isInteger(payload.source_confidence), true)
  assert.equal(payload.include_conclusion, true)
  assert.ok(payload.conclusion_excerpt.includes('JNI_OnLoad'))
  assert.equal(payload.evidence.length, 3)
  for (const ev of payload.evidence) {
    assert.equal(Number.isInteger(ev.confidence), true)
    assert.ok(ev.confidence >= 0 && ev.confidence <= 100)
  }
  assert.equal(payload.artifacts.length, 2)
  assert.equal(payload.operator_note, operatorNote)
  assert.equal(payload.strict_grounding, true)
  assert.deepEqual(payload.target_roles, ['dynamic-debugger'])

  // Edge case: Go sends integer 1 (1%) and 94 (94%) + fractional lane float 0.92
  const edgeDossier = normalizeStageDossier({
    role: 'static-analyst',
    confidence: 1,
    evidence_groups: [
      {
        category: 'symbols',
        items: [
          { id: 'e-one', title: 'Low-conf hint', value: '0x10', confidence: 1, recommended: true },
          { id: 'e-94', title: 'High-conf sym', value: '0x20', confidence: 94, recommended: true },
          { id: 'e-frac', title: 'Fractional sym', value: '0x30', confidence: 0.92, recommended: true },
        ],
      },
    ],
  })
  const edgePayload = buildCuratedContextPayload(edgeDossier, createInitialSelection(edgeDossier))
  assert.equal(edgePayload.source_confidence, 1)
  assert.equal(Number.isInteger(edgePayload.source_confidence), true)
  assert.deepEqual(
    edgePayload.evidence.map((e) => [e.id, e.confidence]),
    [
      ['e-one', 1],
      ['e-94', 94],
      ['e-frac', 92],
    ],
  )
  for (const ev of edgePayload.evidence) {
    assert.equal(Number.isInteger(ev.confidence), true)
  }

  // Exact byte meter increases monotonically with content and handles empty selections
  const emptySel = applySelectionPreset(dossier, 'none', selection)
  assert.equal(estimateCuratedContextBytes(dossier, emptySel, ''), 0)
  assert.equal(formatContextPacketKB(0), '0.0')

  const baseBytes = estimateCuratedContextBytes(dossier, selection, '')
  const withNoteBytes = estimateCuratedContextBytes(dossier, selection, operatorNote)
  assert.ok(baseBytes > 200)
  assert.ok(withNoteBytes > baseBytes)
  assert.ok(Number(formatContextPacketKB(withNoteBytes)) >= 0.2)

  // Selected external intel items are serialized into `selected_intel` and increase byte meter cleanly
  const sampleIntel = [
    {
      id: 'gh-xsign',
      source: 'github',
      title: 'xsign-unidbg-re',
      url: 'https://github.com/example/xsign-unidbg-re',
      summary: 'Pure static Unidbg reconstruction of HMAC-SHA256 signer',
      stars: 240,
      relevance: 0.94,
    },
    {
      id: 'arxiv-deobf',
      source: 'arxiv',
      title: 'Systematic LLM Binary Deobfuscation',
      url: 'https://arxiv.org/abs/2501.00001',
      summary: '4D verification methodology',
      relevance: 0.88,
    },
  ]
  const payloadWithIntel = buildCuratedContextPayload(dossier, selection, operatorNote, sampleIntel)
  assert.equal(payloadWithIntel.selected_intel.length, 2)
  assert.equal(payloadWithIntel.selected_intel[0].source, 'github')
  assert.equal(payloadWithIntel.selected_intel[0].relevance, 94)
  assert.equal(Number.isInteger(payloadWithIntel.selected_intel[0].relevance), true)
  assert.equal(payloadWithIntel.selected_intel[1].source, 'arxiv')
  assert.equal(payloadWithIntel.selected_intel[1].relevance, 88)
  assert.equal(Number.isInteger(payloadWithIntel.selected_intel[1].relevance), true)

  const withIntelBytes = estimateCuratedContextBytes(dossier, selection, operatorNote, sampleIntel)
  assert.ok(withIntelBytes > withNoteBytes)

  // Pure intel-only handoff (even with empty evidence/artifacts) still has non-zero bytes
  const intelOnlySel = { ...emptySel, selectedIntel: sampleIntel }
  assert.ok(estimateCuratedContextBytes(dossier, intelOnlySel, '') > 100)

  // normalizeCuratedContext & normalizeHandoffHistoryItem preserve selected_intel & intel_count
  const normCtx = normalizeCuratedContext(payloadWithIntel)
  assert.equal(normCtx.selected_intel.length, 2)
  const normHist = normalizeHandoffHistoryItem({
    id: 'hf-intel',
    source_role: 'static-analyst',
    target_roles: ['algo-restorer'],
    evidence_count: 3,
    artifact_count: 2,
    intel_count: 2,
    timestamp: '2026-12-08T01:45:00Z',
  })
  assert.equal(normHist.intel_count, 2)
})

test('previewStageArtifact calls PreviewStageArtifact RPC cleanly and falls back gracefully', async () => {
  let calledWith = null
  const mockApi = {
    async PreviewStageArtifact(cid, rawPath) {
      calledWith = [cid, rawPath]
      return {
        path: rawPath,
        name: 'hook_calcSign.js',
        content: 'Java.perform(() => { /* redacted */ })',
        truncated: false,
        is_binary: false,
        size_bytes: 38,
        sha256_prefix: 'a1b2c3d4e5f6',
      }
    },
  }
  const res = await previewStageArtifact('case-xsign', '/tmp/ws/scripts/hook_calcSign.js', mockApi)
  assert.deepEqual(calledWith, ['case-xsign', '/tmp/ws/scripts/hook_calcSign.js'])
  assert.equal(res.is_binary, false)
  assert.equal(res.unavailable, false)
  assert.ok(res.content.includes('Java.perform'))

  const missingRpcRes = await previewStageArtifact('case-xsign', '/tmp/ws/libnative.so', {})
  assert.equal(missingRpcRes.unavailable, true)
  assert.equal(missingRpcRes.name, 'libnative.so')
})

test('StageEvidenceHandoffDrawer & stageHandoff locale satisfy zero-emoji, zero-backdrop-filter, zero-@html, and EN/zh-CN parity', () => {
  const drawerSrc = fs.readFileSync(
    path.join(FRONTEND_SRC, 'components/StageEvidenceHandoffDrawer.svelte'),
    'utf8',
  )
  const localeSrc = fs.readFileSync(path.join(FRONTEND_SRC, 'lib/locales/stageHandoff.js'), 'utf8')
  const stateSrc = fs.readFileSync(path.join(FRONTEND_SRC, 'lib/stageHandoffState.js'), 'utf8')

  assert.equal(/backdrop-filter/i.test(drawerSrc), false, 'Drawer must have ZERO backdrop-filter')
  assert.equal(/\{@html\b/.test(drawerSrc), false, 'Drawer must have ZERO {@html}')

  // Guard against graphical emoji ranges
  const emojiRe = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u
  assert.equal(emojiRe.test(drawerSrc), false, 'Drawer must contain ZERO graphical emojis')
  assert.equal(emojiRe.test(localeSrc), false, 'stageHandoff locale must contain ZERO graphical emojis')
  assert.equal(emojiRe.test(stateSrc), false, 'stageHandoffState must contain ZERO graphical emojis')
  assert.ok(localeSrc.includes('case_artifact:'), 'stageHandoff locale must include case_artifact sourceType')
  assert.ok(localeSrc.includes('case_note:'), 'stageHandoff locale must include case_note sourceType')

  // Verify exact EN vs zh-CN key parity in stageHandoff.js, swarmMaster.js, and aiSwarm.js
  for (const localeFile of ['stageHandoff.js', 'swarmMaster.js', 'aiSwarm.js']) {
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
    assert.deepEqual(
      extractKeys(enBlock),
      extractKeys(zhBlock),
      `${localeFile} EN and zh-CN keys must match 100%`,
    )
  }
})
