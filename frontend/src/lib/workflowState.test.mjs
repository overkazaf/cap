import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { workflowLocale } from './locales/workflow.js'
import {
  WORKFLOW_RUN_EVENT,
  WORKFLOW_NODE_WIDTH,
  WORKFLOW_NODE_HEIGHT,
  WORKFLOW_GRID_SNAP,
  WORKFLOW_MIN_ITERATIONS,
  WORKFLOW_MAX_ITERATIONS,
  MAX_WORKFLOW_ITERATIONS,
  WORKFLOW_ITERATION_PRESETS,
  WORKFLOW_LOG_LEVELS,
  WORKFLOW_NODE_KINDS,
  WORKFLOW_SWARM_ROLES,
  PROMPT_TEMPLATE_VARIABLES,
  PROMPT_EXEC_MODES,
  PROMPT_OUTPUT_FORMATS,
  WRITEUP_FORMATS,
  PROMPT_STARTER_PRESETS,
  BUILTIN_WORKFLOW_PRESETS,
  workflows,
  activeWorkflowId,
  workflowRuns,
  activeWorkflowRun,
  workflowStudioMode,
  workflowStudioOpen,
  openWorkflowStudio,
  getNodeKindMeta,
  normalizeWorkflowNodeLog,
  normalizeWorkflowNodeState,
  normalizeNodeRunState,
  formatNodeLogsText,
  detectPlatformFromIntent,
  computeEdgePath,
  autoLayoutWorkflow,
  validateWorkflowDraft,
  createBlankWorkflow,
  createNodeTemplate,
  createEdgeTemplate,
  upsertWorkflowRun,
  summarizeRunProgress,
  recommendWorkflowsFallback,
  serializeWorkflowForExport,
  parseImportedWorkflowJson,
  initWorkflowListeners,
  listWorkflows,
  getWorkflow,
  saveWorkflow,
  cloneWorkflow,
  deleteWorkflow,
  recommendWorkflowsForIntent,
  startWorkflowRun,
  getWorkflowRun,
  listWorkflowRuns,
  cancelWorkflowRun,
  steerWorkflowNode,
  rerunWorkflowFromNode,
  hasStartWorkflowRunRpc,
  cloneBuiltinPresets,
} from './workflowState.js'
import { currentPage, pipelineHubTab, activeDeepView } from './navigation.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')
const CANVAS_PATH = resolve(__dirname, '../components/WorkflowCanvas.svelte')
const STUDIO_PATH = resolve(__dirname, '../components/WorkflowStudio.svelte')
const STATE_PATH = resolve(__dirname, './workflowState.js')
const LOCALE_PATH = resolve(__dirname, './locales/workflow.js')

const STRICT_EMOJI_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

function loadVerifiedIcons() {
  const src = readFileSync(ICON_SVELTE_PATH, 'utf8')
  const icons = new Set()
  for (const m of src.matchAll(/^\s*'([a-z0-9-]+)'\s*:/gm)) {
    icons.add(m[1])
  }
  return icons
}

function flattenKeys(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj || {})) {
    const next = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      flattenKeys(v, next, out)
    } else {
      out[next] = String(v ?? '')
    }
  }
  return out
}

function extractPlaceholders(str) {
  return Array.from(String(str || '').matchAll(/\{([a-zA-Z0-9_.-]+)\}/g))
    .map((m) => m[1])
    .sort()
}

function hasNodeOverlap(nodes) {
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i]
      const b = nodes[j]
      const overlapX = a.x < b.x + WORKFLOW_NODE_WIDTH && a.x + WORKFLOW_NODE_WIDTH > b.x
      const overlapY = a.y < b.y + WORKFLOW_NODE_HEIGHT && a.y + WORKFLOW_NODE_HEIGHT > b.y
      if (overlapX && overlapY) return true
    }
  }
  return false
}

test('WORKFLOW_NODE_KINDS defines exact 12 canonical RE node types with verified Icon.svelte names', () => {
  const verifiedIcons = loadVerifiedIcons()
  assert.equal(WORKFLOW_NODE_KINDS.length, 12)

  const expectedKinds = [
    'intent_gate',
    'acquire_pkg',
    'intel_search',
    'static_re',
    'dynamic_hook',
    'emulate',
    'restore_algo',
    'verify_parity',
    'publish_gateway',
    'custom_agent',
    'prompt_node',
    're_writeup',
  ]
  assert.deepEqual(
    WORKFLOW_NODE_KINDS.map((n) => n.kind),
    expectedKinds,
  )

  for (const item of WORKFLOW_NODE_KINDS) {
    assert.ok(verifiedIcons.has(item.icon), `Unknown icon "${item.icon}" for kind "${item.kind}"`)
    assert.ok(item.role.length > 0)
    assert.ok(item.tone.length > 0)
    assert.notEqual(translate(item.labelKey, undefined, 'en'), item.labelKey)
    assert.notEqual(translate(item.labelKey, undefined, 'zh-CN'), item.labelKey)
  }

  assert.equal(getNodeKindMeta('static_re').icon, 'file-code')
  assert.equal(getNodeKindMeta('prompt_node').icon, 'sparkles')
  assert.equal(getNodeKindMeta('prompt_node').role, 'coordinator')
  assert.equal(getNodeKindMeta('prompt_node').tone, 'accent')
  assert.equal(getNodeKindMeta('re_writeup').icon, 'file-text')
  assert.equal(getNodeKindMeta('re_writeup').role, 'coordinator')
  assert.equal(getNodeKindMeta('re_writeup').tone, 'info')
  assert.equal(getNodeKindMeta('nonexistent').kind, 'custom_agent')
})

test('BUILTIN_WORKFLOW_PRESETS matches exact 7 backend presets with valid self-loops and non-overlapping layout', () => {
  assert.equal(BUILTIN_WORKFLOW_PRESETS.length, 7)
  assert.deepEqual(
    BUILTIN_WORKFLOW_PRESETS.map((p) => p.id),
    [
      'wf-android-oneshot-sign',
      'wf-android-hardened-hybrid',
      'wf-desktop-pe-asar',
      'wf-ios-macho-protocol',
      'wf-miniapp-wxapkg',
      'wf-traffic-protocol-direct',
      'wf-full-re-writeup',
    ],
  )

  for (const preset of BUILTIN_WORKFLOW_PRESETS) {
    assert.equal(preset.builtin, true)
    assert.equal(preset.loop_policy.enabled, true)
    assert.ok(
      preset.edges.some((e) => e.kind === 'loop_back'),
      `Preset ${preset.id} must define a loop_back feedback edge`,
    )
    const validation = validateWorkflowDraft(preset)
    assert.equal(
      validation.valid,
      true,
      `Preset ${preset.id} failed validation: ${validation.errors.map((e) => e.message).join('; ')}`,
    )
    assert.equal(
      hasNodeOverlap(preset.nodes),
      false,
      `Preset ${preset.id} nodes must not overlap`,
    )
  }

  const writeupPreset = BUILTIN_WORKFLOW_PRESETS.find((p) => p.id === 'wf-full-re-writeup')
  assert.ok(writeupPreset.nodes.some((n) => n.kind === 'prompt_node'))
  assert.ok(writeupPreset.nodes.some((n) => n.kind === 're_writeup'))
})

test('computeEdgePath builds smooth cubic Bezier curves for forward and arched bottom loop_back edges', () => {
  const src = { id: 'n1', x: 48, y: 64 }
  const dst = { id: 'n2', x: 352, y: 64 }

  const fwd = computeEdgePath(src, dst, 'forward')
  assert.equal(fwd.isLoopBack, false)
  assert.ok(fwd.d.startsWith('M ') && fwd.d.includes(' C '))
  assert.equal(fwd.sx, 48 + WORKFLOW_NODE_WIDTH)
  assert.equal(fwd.sy, 64 + WORKFLOW_NODE_HEIGHT * 0.5)
  assert.equal(fwd.tx, 352)
  assert.equal(fwd.ty, 64 + WORKFLOW_NODE_HEIGHT * 0.5)
  assert.ok(fwd.mx > fwd.sx && fwd.mx < fwd.tx)
  assert.equal(fwd.my, fwd.sy)

  // Loop-back from downstream right node back to upstream left node arches cleanly underneath
  const loop = computeEdgePath(dst, src, 'loop_back')
  assert.equal(loop.isLoopBack, true)
  assert.ok(loop.d.startsWith('M ') && loop.d.includes(' C '))
  assert.equal(loop.sy, 64 + WORKFLOW_NODE_HEIGHT)
  assert.equal(loop.ty, 64 + WORKFLOW_NODE_HEIGHT)
  assert.ok(loop.my > loop.sy + 40, 'loop_back midpoint must arch clearly underneath nodes')
  assert.ok(Number.isFinite(loop.mx) && Number.isFinite(loop.my))

  // Self-loop on same node also yields finite non-degenerate bottom loop
  const selfLoop = computeEdgePath(src, src, 'loop_back')
  assert.equal(selfLoop.isLoopBack, true)
  assert.ok(selfLoop.sx > selfLoop.tx)
  assert.ok(selfLoop.my > selfLoop.sy + 40)

  // Reverse horizontal forward edge wraps gracefully without NaN
  const reverseFwd = computeEdgePath(dst, src, 'forward')
  assert.ok(Number.isFinite(reverseFwd.mx) && Number.isFinite(reverseFwd.my))
  assert.ok(reverseFwd.my < reverseFwd.sy)
})

test('autoLayoutWorkflow layers forward DAG cleanly while ignoring loop_back cycles and snapping to 16px grid', () => {
  const branching = {
    id: 'wf-branch',
    name: 'Branching Graph',
    loop_policy: { enabled: true, max_iterations: 3, target_score: 0.85, exit_condition: 'parity_pass' },
    nodes: [
      { id: 'a', kind: 'intent_gate', label: 'A', role: 'preflight', x: 0, y: 0 },
      { id: 'b1', kind: 'intel_search', label: 'B1', role: 'intel-scout', x: 0, y: 0 },
      { id: 'b2', kind: 'static_re', label: 'B2', role: 'static-analyst', x: 0, y: 0 },
      { id: 'c', kind: 'restore_algo', label: 'C', role: 'algo-restorer', x: 0, y: 0 },
      { id: 'd', kind: 'verify_parity', label: 'D', role: 'parity-verifier', x: 0, y: 0 },
    ],
    edges: [
      { id: 'e1', source: 'a', target: 'b1', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'a', target: 'b2', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'b1', target: 'c', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'b2', target: 'c', kind: 'forward', condition: 'always' },
      { id: 'e5', source: 'c', target: 'd', kind: 'forward', condition: 'always' },
      { id: 'e_loop', source: 'd', target: 'b2', kind: 'loop_back', condition: 'on_verify_fail' },
    ],
  }

  const laidOut = autoLayoutWorkflow(branching)
  assert.equal(hasNodeOverlap(laidOut.nodes), false)

  const byId = new Map(laidOut.nodes.map((n) => [n.id, n]))
  assert.ok(byId.get('a').x < byId.get('b1').x)
  assert.equal(byId.get('b1').x, byId.get('b2').x)
  assert.notEqual(byId.get('b1').y, byId.get('b2').y)
  assert.ok(byId.get('b1').x < byId.get('c').x)
  assert.ok(byId.get('c').x < byId.get('d').x)

  for (const n of laidOut.nodes) {
    assert.equal(n.x % WORKFLOW_GRID_SNAP, 0)
    assert.equal(n.y % WORKFLOW_GRID_SNAP, 0)
  }

  // Malformed forward cycle still layouts all nodes without dropping or overlapping
  const cyclic = {
    id: 'wf-cycle',
    name: 'Cycle',
    nodes: [
      { id: 'x', kind: 'static_re', label: 'X', role: 'static-analyst', x: 0, y: 0 },
      { id: 'y', kind: 'restore_algo', label: 'Y', role: 'algo-restorer', x: 0, y: 0 },
    ],
    edges: [
      { id: 'c1', source: 'x', target: 'y', kind: 'forward' },
      { id: 'c2', source: 'y', target: 'x', kind: 'forward' },
    ],
  }
  const cyclicOut = autoLayoutWorkflow(cyclic)
  assert.equal(cyclicOut.nodes.length, 2)
  assert.equal(hasNodeOverlap(cyclicOut.nodes), false)
})

test('validateWorkflowDraft enforces node bounds, unique safe IDs, edge endpoints, and max_iterations 1..50', () => {
  assert.equal(WORKFLOW_MIN_ITERATIONS, 1)
  assert.equal(WORKFLOW_MAX_ITERATIONS, 50)
  assert.equal(MAX_WORKFLOW_ITERATIONS, 50)
  assert.deepEqual(WORKFLOW_ITERATION_PRESETS, [3, 5, 10, 25, 50])

  const blank = createBlankWorkflow('My Iterative Workflow')
  assert.equal(validateWorkflowDraft(blank).valid, true)

  // Missing name + 0 nodes + out-of-range iterations (51 > 50)
  const bad1 = validateWorkflowDraft({
    id: '../escape',
    name: '   ',
    nodes: [],
    edges: [],
    loop_policy: { enabled: true, max_iterations: 51, target_score: 1.5 },
  })
  assert.equal(bad1.valid, false)
  const codes1 = new Set(bad1.errors.map((e) => e.code))
  assert.ok(codes1.has('name_required'))
  assert.ok(codes1.has('invalid_workflow_id'))
  assert.ok(codes1.has('nodes_empty'))
  assert.ok(codes1.has('invalid_max_iterations'))
  assert.ok(codes1.has('invalid_target_score'))

  // Boundary checks: 50 valid, 51 invalid
  const okMax50 = validateWorkflowDraft({
    name: 'Deep Loop 50',
    nodes: [{ id: 'static_1', kind: 'static_re', label: 'Static' }],
    edges: [],
    loop_policy: { enabled: true, max_iterations: 50, target_score: 0.9 },
  })
  assert.equal(okMax50.valid, true)

  const badMax51 = validateWorkflowDraft({
    name: 'Too Deep 51',
    nodes: [{ id: 'static_1', kind: 'static_re', label: 'Static' }],
    edges: [],
    loop_policy: { enabled: true, max_iterations: 51, target_score: 0.9 },
  })
  assert.equal(badMax51.valid, false)
  assert.ok(badMax51.errors.some((e) => e.code === 'invalid_max_iterations'))

  // Too many nodes (> 20)
  const tooManyNodes = Array.from({ length: 21 }, (_, idx) => ({
    id: `n_${idx + 1}`,
    kind: 'static_re',
    label: `Node ${idx + 1}`,
    role: 'static-analyst',
  }))
  const badCount = validateWorkflowDraft({
    name: 'Too Big',
    nodes: tooManyNodes,
    edges: [],
    loop_policy: { enabled: true, max_iterations: 3, target_score: 0.8 },
  })
  assert.equal(badCount.valid, false)
  assert.ok(badCount.errors.some((e) => e.code === 'nodes_too_many'))

  // Duplicate node ID, invalid edge endpoint, forward self-edge
  const badGraph = validateWorkflowDraft({
    name: 'Broken Graph',
    nodes: [
      { id: 'dup', kind: 'static_re', label: 'A' },
      { id: 'dup', kind: 'restore_algo', label: 'B' },
    ],
    edges: [
      { id: 'e1', source: 'dup', target: 'dup', kind: 'forward' },
      { id: 'e2', source: 'dup', target: 'ghost', kind: 'forward' },
    ],
    loop_policy: { enabled: true, max_iterations: 0, target_score: 0.8 },
  })
  assert.equal(badGraph.valid, false)
  const codesGraph = new Set(badGraph.errors.map((e) => e.code))
  assert.ok(codesGraph.has('duplicate_node_id'))
  assert.ok(codesGraph.has('forward_self_edge'))
  assert.ok(codesGraph.has('invalid_edge_endpoint'))
  assert.ok(codesGraph.has('invalid_max_iterations'))

  // loop_back self-edge IS permitted
  const okSelfLoop = validateWorkflowDraft({
    name: 'Self Loop Allowed',
    nodes: [{ id: 'verify_1', kind: 'verify_parity', label: 'Verify' }],
    edges: [{ id: 'e_self', source: 'verify_1', target: 'verify_1', kind: 'loop_back' }],
    loop_policy: { enabled: true, max_iterations: 2, target_score: 0.9 },
  })
  assert.equal(okSelfLoop.valid, true)
})

test('createNodeTemplate and createEdgeTemplate generate unique IDs and non-overlapping coordinates', () => {
  const existing = [
    { id: 'static_re_1', kind: 'static_re', x: 48, y: 64 },
    { id: 'static_re_2', kind: 'static_re', x: 352, y: 64 },
  ]
  const nextNode = createNodeTemplate('static_re', existing)
  assert.equal(nextNode.id, 'static_re_3')
  assert.equal(nextNode.kind, 'static_re')
  assert.equal(nextNode.role, 'static-analyst')
  assert.equal(hasNodeOverlap([...existing, nextNode]), false)

  const edge = createEdgeTemplate('static_re_2', 'static_re_1', 'loop_back', [{ id: 'edge_1' }])
  assert.equal(edge.id, 'edge_2')
  assert.equal(edge.kind, 'loop_back')
  assert.equal(edge.condition, 'on_verify_fail')
})

test('upsertWorkflowRun sorts active runs first and summarizeRunProgress computes exact metrics', () => {
  const preset = BUILTIN_WORKFLOW_PRESETS[0]
  const runDone = {
    id: 'run-done',
    workflow_id: preset.id,
    status: 'completed',
    goal_achieved: true,
    current_iteration: 2,
    max_iterations: 3,
    updated_at: '2026-12-18T02:00:00Z',
    node_states: {
      intent_gate: { node_id: 'intent_gate', status: 'passed', duration_ms: 420 },
      intel_search: { node_id: 'intel_search', status: 'passed', duration_ms: 1200 },
      static_re: { node_id: 'static_re', status: 'passed', duration_ms: 4500 },
      restore_algo: { node_id: 'restore_algo', status: 'passed', duration_ms: 3100 },
      verify_parity: { node_id: 'verify_parity', status: 'passed', duration_ms: 900 },
      publish_gateway: { node_id: 'publish_gateway', status: 'passed', duration_ms: 500 },
    },
    iterations: [
      {
        iteration: 1,
        trigger_node_id: 'verify_parity',
        loop_back_to_id: 'static_re',
        failure_summary: 'X-Sign mismatch',
        next_directive: 'Check timestamp salt order',
      },
    ],
  }

  const runLooping = {
    id: 'run-looping',
    workflow_id: preset.id,
    status: 'looping',
    goal_achieved: false,
    current_iteration: 2,
    max_iterations: 3,
    updated_at: '2026-12-18T01:59:00Z',
    node_states: {
      intent_gate: { node_id: 'intent_gate', status: 'passed' },
      intel_search: { node_id: 'intel_search', status: 'passed' },
      static_re: { node_id: 'static_re', status: 'looping', iteration: 2 },
      restore_algo: { node_id: 'restore_algo', status: 'pending' },
      verify_parity: { node_id: 'verify_parity', status: 'failed' },
      publish_gateway: { node_id: 'publish_gateway', status: 'pending' },
    },
    iterations: [{ iteration: 1, trigger_node_id: 'verify_parity', loop_back_to_id: 'static_re' }],
  }

  let list = upsertWorkflowRun([], runDone)
  list = upsertWorkflowRun(list, runLooping)
  assert.equal(list.length, 2)
  assert.equal(list[0].id, 'run-looping', 'Active looping run must sort ahead of completed run')

  const loopSummary = summarizeRunProgress(list[0], preset)
  assert.equal(loopSummary.status, 'looping')
  assert.equal(loopSummary.isActive, true)
  assert.equal(loopSummary.passedCount, 2)
  assert.equal(loopSummary.loopingCount, 1)
  assert.equal(loopSummary.failedCount, 1)
  assert.equal(loopSummary.pendingCount, 2)
  assert.equal(loopSummary.totalNodes, 6)
  assert.equal(loopSummary.goalStatus, 'iterating')
  assert.equal(loopSummary.loopCount, 1)

  const doneSummary = summarizeRunProgress(list[1], preset)
  assert.equal(doneSummary.goalAchieved, true)
  assert.equal(doneSummary.goalStatus, 'achieved')
  assert.equal(doneSummary.passedCount, 6)
  assert.equal(doneSummary.progressPct, 100)

  const idleSummary = summarizeRunProgress(null, preset)
  assert.equal(idleSummary.status, 'idle')
  assert.equal(idleSummary.totalNodes, 6)
  assert.equal(idleSummary.isActive, false)
})

test('recommendWorkflowsFallback ranks all 7 domain presets accurately', () => {
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析加固 VMP OLLVM 保护的 APK 签名',
      has_hardening: true,
    })[0].workflow_id,
    'wf-android-hardened-hybrid',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'desktop',
      goal: 'Reverse Electron ASAR and Windows PE login API',
    })[0].workflow_id,
    'wf-desktop-pe-asar',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'ios',
      goal: 'Analyze IPA Mach-O signing selector',
    })[0].workflow_id,
    'wf-ios-macho-protocol',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'miniapp',
      goal: '解包 wxapkg 小程序并还原签名',
    })[0].workflow_id,
    'wf-miniapp-wxapkg',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      intent_kind: 'capture_live',
      platform: 'web',
      goal: '直接通过抓包 HAR 流量还原签名',
    })[0].workflow_id,
    'wf-traffic-protocol-direct',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析当前 APK 登录签名算法',
    })[0].workflow_id,
    'wf-android-oneshot-sign',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '逆向分析签名并输出完整 writeup 技术报告与总结报告',
    })[0].workflow_id,
    'wf-full-re-writeup',
  )
})

test('JSON export/import round-trips workflows, strips builtin flag, and rejects invalid JSON', () => {
  const exported = serializeWorkflowForExport(BUILTIN_WORKFLOW_PRESETS[0])
  const imported = parseImportedWorkflowJson(exported, BUILTIN_WORKFLOW_PRESETS)
  assert.equal(imported.builtin, false)
  assert.notEqual(imported.id, BUILTIN_WORKFLOW_PRESETS[0].id)
  assert.equal(imported.nodes.length, BUILTIN_WORKFLOW_PRESETS[0].nodes.length)
  assert.equal(validateWorkflowDraft(imported).valid, true)

  assert.throws(() => parseImportedWorkflowJson('{bad json'), /Invalid JSON/)
  assert.throws(
    () => parseImportedWorkflowJson(JSON.stringify({ name: '', nodes: [] })),
    /name is required/i,
  )
})

test('initWorkflowListeners is ref-counted and syncs workflow:run-event updates into stores', () => {
  workflowRuns.set([])
  activeWorkflowRun.set(null)

  let registeredCount = 0
  let unsubscribedCount = 0
  let handler = null

  const mockRuntime = {
    EventsOn(eventName, cb) {
      assert.equal(eventName, WORKFLOW_RUN_EVENT)
      registeredCount += 1
      handler = cb
      return () => {
        unsubscribedCount += 1
        handler = null
      }
    },
  }

  const receivedA = []
  const receivedB = []
  const offA = initWorkflowListeners((ev) => receivedA.push(ev), mockRuntime)
  const offB = initWorkflowListeners((ev) => receivedB.push(ev), mockRuntime)
  assert.equal(registeredCount, 1, 'Second subscriber must share single EventsOn listener')

  handler({
    type: 'iteration_loop',
    node_id: 'verify_parity',
    message: 'Parity mismatch, looping back to static_re',
    timestamp: '2026-12-18T02:10:00Z',
    run: {
      id: 'run-live-1',
      workflow_id: 'wf-android-oneshot-sign',
      workflow_name: 'Android One-Shot Sign Recovery',
      status: 'looping',
      current_node_id: 'static_re',
      current_iteration: 2,
      max_iterations: 3,
      node_states: {
        verify_parity: { node_id: 'verify_parity', status: 'failed', reflection: 'Salt order off' },
        static_re: { node_id: 'static_re', status: 'looping', iteration: 2 },
      },
      iterations: [
        {
          iteration: 1,
          trigger_node_id: 'verify_parity',
          loop_back_to_id: 'static_re',
          failure_summary: 'Digest mismatch',
          next_directive: 'Check HMAC key derivation',
        },
      ],
    },
  })

  assert.equal(receivedA.length, 1)
  assert.equal(receivedB.length, 1)
  assert.equal(get(activeWorkflowRun)?.id, 'run-live-1')
  assert.equal(get(activeWorkflowRun)?.status, 'looping')
  assert.equal(get(workflowRuns).length, 1)

  offA()
  assert.equal(unsubscribedCount, 0, 'Must not unsubscribe while another subscriber remains')
  offA() // idempotent
  assert.equal(unsubscribedCount, 0)
  offB()
  assert.equal(unsubscribedCount, 1, 'Must tear down EventsOn when final subscriber unsubscribes')
})

test('all 12 frozen backend RPC wrappers forward exact payloads and update stores cleanly', async () => {
  workflows.set(cloneBuiltinPresets())
  workflowRuns.set([])
  activeWorkflowRun.set(null)

  const calls = []
  const customWf = createBlankWorkflow('Custom RPC Workflow')
  const sampleRun = {
    id: 'run-rpc-1',
    workflow_id: customWf.id,
    workflow_name: customWf.name,
    status: 'running',
    current_iteration: 1,
    max_iterations: 3,
    node_states: { intent_gate_1: { node_id: 'intent_gate_1', status: 'running' } },
    iterations: [],
  }

  const mockApi = {
    async ListWorkflows() {
      calls.push('ListWorkflows')
      return [...cloneBuiltinPresets(), customWf]
    },
    async GetWorkflow(id) {
      calls.push(`GetWorkflow:${id}`)
      return customWf
    },
    async SaveWorkflow(def) {
      calls.push(`SaveWorkflow:${def.name}`)
      return { ...def, version: 2 }
    },
    async CloneWorkflow(id, newName) {
      calls.push(`CloneWorkflow:${id}:${newName}`)
      return { ...customWf, id: 'wf-cloned-1', name: newName, builtin: false }
    },
    async DeleteWorkflow(id) {
      calls.push(`DeleteWorkflow:${id}`)
      return true
    },
    async RecommendWorkflowsForIntent(req) {
      calls.push(`RecommendWorkflowsForIntent:${req.platform}`)
      return [
        {
          workflow_id: 'wf-android-hardened-hybrid',
          workflow_name: 'Android Hardened Hybrid',
          score: 95,
          loop_capable: true,
          node_count: 6,
          platforms: ['android'],
          builtin: true,
        },
      ]
    },
    async StartWorkflowRun(req) {
      calls.push(`StartWorkflowRun:${req.workflow_id}:${req.goal}`)
      return sampleRun
    },
    async GetWorkflowRun(runID) {
      calls.push(`GetWorkflowRun:${runID}`)
      return { ...sampleRun, status: 'completed', goal_achieved: true }
    },
    async ListWorkflowRuns(limit) {
      calls.push(`ListWorkflowRuns:${limit}`)
      return [sampleRun]
    },
    async CancelWorkflowRun(runID) {
      calls.push(`CancelWorkflowRun:${runID}`)
      return true
    },
    async SteerWorkflowNode(runID, nodeID, directive) {
      calls.push(`SteerWorkflowNode:${runID}:${nodeID}:${directive}`)
      return true
    },
    async RerunWorkflowFromNode(runID, nodeID, directive) {
      calls.push(`RerunWorkflowFromNode:${runID}:${nodeID}:${directive}`)
      return { ...sampleRun, id: 'run-rpc-2', status: 'running' }
    },
  }

  const listed = await listWorkflows(mockApi)
  assert.equal(listed.length, 8)
  const fetched = await getWorkflow(customWf.id, mockApi)
  assert.equal(fetched.id, customWf.id)
  const saved = await saveWorkflow(customWf, mockApi)
  assert.equal(saved.version, 2)
  const cloned = await cloneWorkflow(customWf.id, 'Cloned Flow', mockApi)
  assert.equal(cloned.id, 'wf-cloned-1')
  const recs = await recommendWorkflowsForIntent(
    { intent_kind: 'analyze_existing', platform: 'android', goal: 'VMP', has_hardening: true },
    mockApi,
  )
  assert.equal(recs[0].workflow_id, 'wf-android-hardened-hybrid')

  const started = await startWorkflowRun(
    { workflow_id: customWf.id, goal: 'Recover X-Sign', platform: 'android' },
    mockApi,
  )
  assert.equal(started.id, 'run-rpc-1')
  assert.equal(get(activeWorkflowRun)?.id, 'run-rpc-1')

  const runs = await listWorkflowRuns(20, mockApi)
  assert.equal(runs.length, 1)

  await steerWorkflowNode('run-rpc-1', 'static_re_1', 'Focus on libsign.so', mockApi)
  const rerun = await rerunWorkflowFromNode('run-rpc-1', 'static_re_1', 'Retry with new salt', mockApi)
  assert.equal(rerun.id, 'run-rpc-2')

  await cancelWorkflowRun('run-rpc-2', mockApi)
  assert.equal(get(activeWorkflowRun)?.status, 'cancelled')

  const refreshed = await getWorkflowRun('run-rpc-1', mockApi)
  assert.equal(refreshed.goal_achieved, true)

  await deleteWorkflow('wf-cloned-1', mockApi)
  assert.equal(
    get(workflows).some((w) => w.id === 'wf-cloned-1'),
    false,
  )

  // Reject deleting builtin preset
  await assert.rejects(() => deleteWorkflow('wf-android-oneshot-sign', mockApi), /Built-in preset/)

  // Helper openWorkflowStudio updates open/mode/workflowId stores
  openWorkflowStudio({ mode: 'builder', workflowId: 'wf-desktop-pe-asar' })
  assert.equal(get(workflowStudioOpen), true)
  assert.equal(get(workflowStudioMode), 'builder')
  assert.equal(get(activeWorkflowId), 'wf-desktop-pe-asar')

  assert.equal(calls.length, 12)
})

test('locales/workflow.js has 100% EN <-> zh-CN key & placeholder parity, dynamic wf.* registration, and 0 emojis', () => {
  const enFlat = flattenKeys(workflowLocale.en)
  const zhFlat = flattenKeys(workflowLocale['zh-CN'])

  const enKeys = Object.keys(enFlat).sort()
  const zhKeys = Object.keys(zhFlat).sort()
  assert.deepEqual(enKeys, zhKeys, 'EN and zh-CN keys in locales/workflow.js must match 100%')
  assert.ok(enKeys.length >= 100, 'workflow locale should contain complete bilingual UI strings')

  for (const key of enKeys) {
    assert.deepEqual(
      extractPlaceholders(enFlat[key]),
      extractPlaceholders(zhFlat[key]),
      `Placeholder mismatch for key "${key}"`,
    )
  }

  const localeSrc = readFileSync(LOCALE_PATH, 'utf8')
  assert.equal(STRICT_EMOJI_RE.test(localeSrc), false, 'locales/workflow.js must contain 0 emojis')

  assert.equal(translate('wf.tabs.live', undefined, 'en'), 'Live Execution')
  assert.equal(translate('wf.tabs.live', undefined, 'zh-CN'), '实时执行')
  assert.equal(translate('wf.canvas.iterBadge', { current: 2, max: 3 }, 'en'), 'Iter 2/3')
  assert.equal(translate('wf.canvas.iterBadge', { current: 2, max: 3 }, 'zh-CN'), '第 2/3 轮')
})

test('WorkflowCanvas.svelte & WorkflowStudio.svelte compile with 0 Svelte warnings (dev+prod) and pass strict hygiene audits', async () => {
  const verifiedIcons = loadVerifiedIcons()
  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  // Hygiene audit on workflowState.js as well
  const stateSrc = readFileSync(STATE_PATH, 'utf8')
  assert.equal(STRICT_EMOJI_RE.test(stateSrc), false, 'workflowState.js must contain 0 emojis')

  const components = [
    { name: 'WorkflowCanvas.svelte', path: CANVAS_PATH },
    { name: 'WorkflowStudio.svelte', path: STUDIO_PATH },
  ]

  const enFlat = flattenKeys(workflowLocale.en)
  const zhFlat = flattenKeys(workflowLocale['zh-CN'])

  for (const comp of components) {
    const src = readFileSync(comp.path, 'utf8')
    assert.equal(STRICT_EMOJI_RE.test(src), false, `${comp.name} must contain 0 graphical emojis`)
    assert.equal(src.includes('{@html'), false, `${comp.name} must contain 0 {@html} injections`)
    assert.equal(/backdrop-filter/i.test(src), false, `${comp.name} must contain 0 backdrop-filter rules`)

    for (const m of src.matchAll(/<Icon\s+[^>]*name="([a-z0-9-]+)"/g)) {
      assert.ok(
        verifiedIcons.has(m[1]),
        `${comp.name} references unknown Icon.svelte name "${m[1]}"`,
      )
    }

    // Verify every static $t('wf....') key exists in both EN and zh-CN catalogs
    for (const m of src.matchAll(/\$t\(\s*'wf\.([a-zA-Z0-9_.-]+)'/g)) {
      const subKey = m[1]
      assert.ok(
        Object.prototype.hasOwnProperty.call(enFlat, subKey),
        `${comp.name} references missing EN locale key "wf.${subKey}"`,
      )
      assert.ok(
        Object.prototype.hasOwnProperty.call(zhFlat, subKey),
        `${comp.name} references missing zh-CN locale key "wf.${subKey}"`,
      )
    }

    for (const dev of [false, true]) {
      const compiled = compiler.compile(src, {
        filename: comp.name,
        dev,
      })
      assert.equal(
        compiled.warnings.length,
        0,
        `${comp.name} (dev=${dev}) produced Svelte warnings: ${compiled.warnings.map((w) => `${w.code}: ${w.message}`).join('; ')}`,
      )
    }
  }

  // Confirm shared UI primitives are genuinely reused in WorkflowStudio
  const studioSrc = readFileSync(STUDIO_PATH, 'utf8')
  assert.ok(studioSrc.includes('<SegmentedTabs'), 'WorkflowStudio must reuse SegmentedTabs')
  assert.ok(studioSrc.includes('<MetricStrip'), 'WorkflowStudio must reuse MetricStrip')
  assert.ok(studioSrc.includes('<ToggleSwitch'), 'WorkflowStudio must reuse ToggleSwitch')
  assert.ok(studioSrc.includes('<WorkflowCanvas'), 'WorkflowStudio must mount WorkflowCanvas')
})

test('Phase 2 unified wiring: openWorkflowStudio routes to Stage 01 Cases -> Workflows and all 7 audited components pass form/dropdown polish & 0 warnings', async () => {
  // 1. hasStartWorkflowRunRpc & openWorkflowStudio -> navigate('workflows')
  assert.equal(hasStartWorkflowRunRpc({ StartWorkflowRun: async () => ({}) }), true)
  assert.equal(hasStartWorkflowRunRpc({}), false)

  openWorkflowStudio({ mode: 'live', workflowId: 'wf-android-hardened-hybrid' })
  assert.equal(get(currentPage), 'pipeline')
  assert.equal(get(pipelineHubTab), 'cases')
  assert.equal(get(activeDeepView), 'workflows')
  assert.equal(get(workflowStudioMode), 'live')
  assert.equal(get(activeWorkflowId), 'wf-android-hardened-hybrid')

  // 2. End-to-end wiring checks across PipelineHub, CommandPalette, OneShotLaunchCard, LaunchPreflightModal, AISwarmPanel
  const pipelineHubSrc = readFileSync(resolve(__dirname, '../pages/PipelineHub.svelte'), 'utf8')
  assert.ok(pipelineHubSrc.includes('<WorkflowStudio'), 'PipelineHub must mount WorkflowStudio')
  assert.ok(pipelineHubSrc.includes("'workflows'"), 'PipelineHub Cases drilldown must include workflows tab')
  assert.ok(pipelineHubSrc.includes('$workflowStudioOpen'), 'PipelineHub must react cleanly to openWorkflowStudio')

  const paletteSrc = readFileSync(resolve(__dirname, '../components/CommandPalette.svelte'), 'utf8')
  assert.ok(paletteSrc.includes("navigate('workflows')"), 'CommandPalette must jump to workflows via navigate')

  const oneShotSrc = readFileSync(resolve(__dirname, '../components/OneShotLaunchCard.svelte'), 'utf8')
  assert.ok(oneShotSrc.includes('recommendWorkflowsForIntent('), 'OneShotLaunchCard must wire debounced recommendWorkflowsForIntent')
  assert.ok(oneShotSrc.includes('startWorkflowRun('), 'OneShotLaunchCard must wire startWorkflowRun')
  assert.ok(oneShotSrc.includes('hasStartWorkflowRunRpc('), 'OneShotLaunchCard must guard fallback with hasStartWorkflowRunRpc')
  assert.ok(oneShotSrc.includes('<Select'), 'OneShotLaunchCard must use shared <Select> component')
  assert.equal(/<select\b/.test(oneShotSrc), false, 'OneShotLaunchCard must have zero raw native <select> elements')

  const preflightSrc = readFileSync(resolve(__dirname, '../components/LaunchPreflightModal.svelte'), 'utf8')
  assert.ok(preflightSrc.includes('<Select'), 'LaunchPreflightModal must render workflow selector via <Select>')
  assert.ok(preflightSrc.includes('workflow_id:'), 'LaunchPreflightModal must attach chosen workflow_id on resolve')

  const swarmSrc = readFileSync(resolve(__dirname, '../components/AISwarmPanel.svelte'), 'utf8')
  assert.ok(swarmSrc.includes('openWorkflowStudio('), 'AISwarmPanel must wire Workflow Graph button to openWorkflowStudio')
  assert.ok(swarmSrc.includes('closeAIAgentDrawer()'), 'AISwarmPanel must close drawer when opening WorkflowStudio')

  const pkgDlSrc = readFileSync(resolve(__dirname, '../components/PackageDownloadManager.svelte'), 'utf8')
  assert.ok(pkgDlSrc.includes('<Select'), 'PackageDownloadManager must upgrade selects to <Select>')
  assert.equal(/<select\b/.test(pkgDlSrc), false, 'PackageDownloadManager must have zero raw native <select> elements')

  // 3. Verify zero unstyled native <select> across all 7 audited components (every <select> must carry cap-select)
  const auditedPaths = [
    '../components/OneShotLaunchCard.svelte',
    '../components/LaunchPreflightModal.svelte',
    '../components/PackageDownloadManager.svelte',
    '../components/AISwarmPanel.svelte',
    '../components/WorkflowStudio.svelte',
    '../pages/Settings.svelte',
    '../pages/Terminal.svelte',
  ]
  const verifiedIcons = loadVerifiedIcons()
  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  for (const rel of auditedPaths) {
    const filePath = resolve(__dirname, rel)
    const src = readFileSync(filePath, 'utf8')
    assert.equal(STRICT_EMOJI_RE.test(src), false, `${rel} must have 0 graphical emojis`)
    assert.equal(src.includes('{@html'), false, `${rel} must have 0 {@html}`)
    assert.equal(/backdrop-filter/i.test(src), false, `${rel} must have 0 backdrop-filter`)

    for (const m of src.matchAll(/<select\b([^>]*)>/g)) {
      assert.ok(
        /\bcap-select\b/.test(m[1]),
        `${rel} has native <select> without cap-select class: <select${m[1]}>`,
      )
    }
    for (const m of src.matchAll(/<Icon\s+[^>]*name="([a-z0-9-]+)"/g)) {
      assert.ok(verifiedIcons.has(m[1]), `${rel} uses unknown Icon.svelte name "${m[1]}"`)
    }

    const compiled = compiler.compile(src, { filename: rel, dev: false })
    assert.equal(
      compiled.warnings.length,
      0,
      `${rel} emitted Svelte warnings: ${compiled.warnings.map((w) => `${w.code}: ${w.message}`).join('; ')}`,
    )
  }
})

test('Phase 3 audit regressions: coordinator role, cancelWorkflowRun/steerWorkflowNode DTOs, Select portal, and form polish', async () => {
  // 1. P1 #1: coordinator role present in WORKFLOW_SWARM_ROLES & bilingual wf.roles catalog
  assert.ok(WORKFLOW_SWARM_ROLES.includes('coordinator'), 'WORKFLOW_SWARM_ROLES must include coordinator')
  for (const roleId of WORKFLOW_SWARM_ROLES) {
    assert.ok(workflowLocale.en.roles[roleId], `missing EN wf.roles.${roleId}`)
    assert.ok(workflowLocale['zh-CN'].roles[roleId], `missing zh-CN wf.roles.${roleId}`)
  }
  assert.equal(translate('wf.roles.coordinator', undefined, 'en'), 'Coordinator')
  assert.ok(translate('wf.roles.coordinator', undefined, 'zh-CN').length > 0)

  // 2. P1 #2: cancelWorkflowRun honors boolean false return without mutating store
  const runningRun = {
    id: 'run-cancel-false',
    workflow_id: 'wf-android-oneshot-sign',
    workflow_name: 'Android One-Shot Sign',
    goal: 'Test cancel false',
    platform: 'android',
    status: 'running',
    current_iteration: 1,
    max_iterations: 3,
    node_states: {},
    iterations: [],
  }
  workflowRuns.set([runningRun])
  activeWorkflowRun.set(runningRun)

  const notCancelled = await cancelWorkflowRun('run-cancel-false', {
    CancelWorkflowRun: async () => false,
  })
  assert.equal(notCancelled, false)
  assert.equal(get(activeWorkflowRun).status, 'running', 'store must stay running when backend returns false')
  assert.equal(get(workflowRuns)[0].status, 'running')

  const didCancel = await cancelWorkflowRun('run-cancel-false', {
    CancelWorkflowRun: async () => true,
  })
  assert.equal(didCancel, true)
  assert.equal(get(activeWorkflowRun).status, 'cancelled')
  assert.equal(get(workflowRuns)[0].status, 'cancelled')

  // 3. P1 #2: steerWorkflowNode normalizes and upserts returned WorkflowRun DTO (incl. persisted runs)
  const steeredDto = {
    id: 'run-steer-persisted',
    workflow_id: 'wf-traffic-protocol-direct',
    workflow_name: 'Traffic Direct',
    goal: 'Steer persisted run',
    platform: 'web',
    status: 'completed',
    current_iteration: 1,
    max_iterations: 3,
    node_states: {
      restore_algo: {
        node_id: 'restore_algo',
        status: 'passed',
        reflection: 'Operator steer: verify hmac salt v2',
      },
    },
    iterations: [],
  }
  workflowRuns.set([])
  activeWorkflowRun.set(null)

  const steeredRun = await steerWorkflowNode('run-steer-persisted', 'restore_algo', 'verify hmac salt v2', {
    SteerWorkflowNode: async () => steeredDto,
  })
  assert.equal(steeredRun?.id, 'run-steer-persisted')
  assert.equal(
    steeredRun?.node_states?.restore_algo?.reflection,
    'Operator steer: verify hmac salt v2',
  )
  assert.equal(get(activeWorkflowRun)?.id, 'run-steer-persisted')
  assert.equal(get(workflowRuns).length, 1)
  assert.equal(
    get(workflowRuns)[0].node_states.restore_algo.reflection,
    'Operator steer: verify hmac salt v2',
  )

  // 4. Static & compiler assertions for P0 #1 (Select portal), P0 #2 (WorkflowStudio target_apk),
  //    P1 #3 (PluginWorkbench cap-select), P2 #1/#2/#3.
  const selectSrc = readFileSync(resolve(__dirname, '../components/ui/Select.svelte'), 'utf8')
  assert.ok(selectSrc.includes('use:portal'), 'Select.svelte must portal menu to document.body')
  assert.ok(selectSrc.includes('position: fixed;'), 'Select.svelte menu must use position: fixed')
  assert.ok(selectSrc.includes('z-index: 260;'), 'Select.svelte menu must stack above modals (240)')
  assert.equal(/backdrop-filter/i.test(selectSrc), false)

  const preflightSrc = readFileSync(resolve(__dirname, '../components/LaunchPreflightModal.svelte'), 'utf8')
  assert.ok(preflightSrc.includes('e.defaultPrevented'), 'LaunchPreflightModal Escape handler must check e.defaultPrevented')

  const studioSrc = readFileSync(STUDIO_PATH, 'utf8')
  assert.ok(studioSrc.includes('activeCase?.target_apk'), 'WorkflowStudio must read activeCase.target_apk')
  assert.ok(
    studioSrc.includes('platforms?.find((p) => WORKFLOW_PLATFORMS.includes(p))'),
    'WorkflowStudio must pick first matching WORKFLOW_PLATFORMS entry',
  )

  const oneShotSrc = readFileSync(resolve(__dirname, '../components/OneShotLaunchCard.svelte'), 'utf8')
  assert.ok(oneShotSrc.includes('switchedTargetPkg'), 'OneShotLaunchCard must clear stale flow_id when switching target package')

  const pluginBenchSrc = readFileSync(resolve(__dirname, '../components/PluginWorkbench.svelte'), 'utf8')
  for (const m of pluginBenchSrc.matchAll(/<select\b([^>]*)>/g)) {
    assert.ok(/\bcap-select\b/.test(m[1]), `PluginWorkbench.svelte <select> missing cap-select: <select${m[1]}>`)
  }
  assert.equal(/\.plugin-select\s*\{[^}]*\bbackground:/s.test(pluginBenchSrc), false, '.plugin-select must not use background shorthand')
  assert.equal(/\.mini-select\s*\{[^}]*\bbackground:/s.test(pluginBenchSrc), false, '.mini-select must not use background shorthand')

  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)
  for (const rel of [
    '../components/ui/Select.svelte',
    '../components/LaunchPreflightModal.svelte',
    '../components/WorkflowStudio.svelte',
    '../components/OneShotLaunchCard.svelte',
    '../components/PluginWorkbench.svelte',
  ]) {
    const src = readFileSync(resolve(__dirname, rel), 'utf8')
    for (const dev of [false, true]) {
      const compiled = compiler.compile(src, { filename: rel, dev })
      assert.equal(
        compiled.warnings.length,
        0,
        `${rel} (dev=${dev}) emitted Svelte warnings: ${compiled.warnings.map((w) => `${w.code}: ${w.message}`).join('; ')}`,
      )
    }
  }
})

test('prompt_node & re_writeup node templates, starter presets, variables, and WorkflowStudio inspector controls', () => {
  assert.deepEqual(PROMPT_TEMPLATE_VARIABLES, [
    '{{goal}}',
    '{{target_path}}',
    '{{platform}}',
    '{{prev_summary}}',
    '{{artifacts}}',
    '{{iteration}}',
    '{{feedback}}',
  ])
  assert.deepEqual(PROMPT_EXEC_MODES, ['direct_llm', 'agent_tools'])
  assert.deepEqual(PROMPT_OUTPUT_FORMATS, ['markdown', 'json', 'code'])
  assert.deepEqual(WRITEUP_FORMATS, ['markdown', 'html_arxiv', 'both'])
  assert.equal(PROMPT_STARTER_PRESETS.length, 5)
  assert.deepEqual(
    PROMPT_STARTER_PRESETS.map((p) => p.id),
    ['blank', 'protocol_spec', 'sign_formula', 'frida_hook', 'custom_pass_gate'],
  )

  for (const preset of PROMPT_STARTER_PRESETS) {
    assert.notEqual(translate(preset.labelKey, undefined, 'en'), preset.labelKey)
    assert.notEqual(translate(preset.labelKey, undefined, 'zh-CN'), preset.labelKey)
    assert.notEqual(translate(preset.descKey, undefined, 'en'), preset.descKey)
    assert.notEqual(translate(preset.descKey, undefined, 'zh-CN'), preset.descKey)
  }

  const promptNode = createNodeTemplate('prompt_node', [])
  assert.equal(promptNode.kind, 'prompt_node')
  assert.equal(promptNode.role, 'coordinator')
  assert.equal(promptNode.config.exec_mode, 'direct_llm')
  assert.equal(promptNode.config.output_format, 'markdown')
  assert.ok(promptNode.prompt.includes('{{goal}}'))

  const writeupNode = createNodeTemplate('re_writeup', [promptNode])
  assert.equal(writeupNode.kind, 're_writeup')
  assert.equal(writeupNode.role, 'coordinator')
  assert.equal(writeupNode.config.format, 'both')
  assert.equal(writeupNode.config.include_evidence, true)
  assert.equal(writeupNode.config.save_to_notes, true)

  const studioSrc = readFileSync(STUDIO_PATH, 'utf8')
  assert.ok(studioSrc.includes('<Select'), 'WorkflowStudio must use shared <Select> for prompt/writeup selectors')
  assert.ok(studioSrc.includes('revealPathInSystem('), 'WorkflowStudio must wire 1-click Open via revealPathInSystem')
  assert.ok(studioSrc.includes('PROMPT_TEMPLATE_VARIABLES'), 'WorkflowStudio must render clickable {{variable}} chips')
  assert.ok(studioSrc.includes('PROMPT_STARTER_PRESETS'), 'WorkflowStudio must expose prompt starter presets')
  assert.ok(studioSrc.includes('promptExecModeTabs'), 'WorkflowStudio must render Execution Mode SegmentedTabs')
  assert.ok(studioSrc.includes('selectedWriteupConfig'), 'WorkflowStudio must render RE Writeup config panel')
})

test('node execution logs normalization, formatNodeLogsText filtering, and incremental node_log stream events', () => {
  assert.deepEqual(WORKFLOW_LOG_LEVELS, ['info', 'tool', 'thought', 'warn', 'error', 'ok'])
  assert.equal(normalizeNodeRunState, normalizeWorkflowNodeState)

  const sampleLogs = [
    {
      timestamp: '16:37:01',
      iteration: 1,
      level: 'info',
      source: 'runner',
      message: 'Starting static analysis stage',
    },
    {
      timestamp: '16:37:03',
      iteration: 1,
      level: 'tool',
      source: 'static_analyze_so',
      message: 'Exported 14 JNI symbols in libsign.so',
    },
    {
      timestamp: '16:37:05',
      iteration: 1,
      level: 'thought',
      source: 'static-analyst',
      message: 'Candidate HMAC-SHA256 salt found at 0x4120',
    },
    {
      timestamp: '16:37:08',
      iteration: 2,
      level: 'warning',
      source: 'verify_parity',
      message: 'Timestamp skew exceeded 2s',
    },
    {
      timestamp: '16:37:10',
      iteration: 2,
      level: 'error',
      source: 'verify_parity',
      message: 'Signature mismatch on X-Sign header',
    },
    {
      timestamp: '16:37:12',
      iteration: 2,
      level: 'success',
      source: 'verify_parity',
      message: 'Parity 100% matched across 5 requests',
    },
    null,
    { level: 'info', message: '' },
  ]

  const normState = normalizeNodeRunState({
    node_id: 'static_re',
    status: 'passed',
    iteration: 2,
    logs: sampleLogs,
  })
  assert.equal(normState.logs.length, 6)
  assert.equal(normState.logs[1].level, 'tool')
  assert.equal(normState.logs[1].source, 'static_analyze_so')
  assert.equal(normState.logs[3].level, 'warn')
  assert.equal(normState.logs[4].level, 'error')
  assert.equal(normState.logs[5].level, 'ok')
  assert.equal(normalizeWorkflowNodeLog({ level: 'unknown', message: 'hi' })?.level, 'info')

  const allText = formatNodeLogsText(normState.logs, 'all')
  assert.equal(allText.split('\n').length, 6)
  assert.ok(allText.includes('[16:37:03] [Iter 1] [TOOL] static_analyze_so: Exported 14 JNI symbols in libsign.so'))
  assert.ok(allText.includes('[16:37:10] [Iter 2] [ERROR] verify_parity: Signature mismatch on X-Sign header'))

  const toolText = formatNodeLogsText(normState.logs, 'tool')
  assert.equal(toolText.split('\n').length, 1)
  assert.equal(
    toolText,
    '[16:37:03] [Iter 1] [TOOL] static_analyze_so: Exported 14 JNI symbols in libsign.so',
  )

  const errText = formatNodeLogsText(normState.logs, 'error')
  assert.equal(errText.split('\n').length, 1)
  assert.equal(
    errText,
    '[16:37:10] [Iter 2] [ERROR] verify_parity: Signature mismatch on X-Sign header',
  )

  assert.equal(formatNodeLogsText([], 'all'), '')

  // Verify live canvas & inspector wiring for clickable node logs and 1-50 iteration presets
  const canvasSrc = readFileSync(CANVAS_PATH, 'utf8')
  assert.ok(canvasSrc.includes('card.logCount > 0'), 'WorkflowCanvas must render log-count badge when logs exist')
  assert.ok(canvasSrc.includes('name="terminal"'), 'WorkflowCanvas log badge must use verified terminal icon')

  const studioSrc = readFileSync(STUDIO_PATH, 'utf8')
  assert.ok(studioSrc.includes('<CodePayloadViewer'), 'WorkflowStudio must mount CodePayloadViewer for node logs')
  assert.ok(studioSrc.includes('tone="terminal"'), 'WorkflowStudio node log viewer must use terminal tone')
  assert.ok(studioSrc.includes('nodeLogFilterTabs'), 'WorkflowStudio must render All/Tools/Errors SegmentedTabs filter')
  assert.ok(studioSrc.includes('WORKFLOW_ITERATION_PRESETS'), 'WorkflowStudio must render clickable iteration quick-cap pills')
  assert.ok(studioSrc.includes('WORKFLOW_MAX_ITERATIONS'), 'WorkflowStudio must bind max iterations cap to 50')
  assert.equal(translate('wf.inspector.maxIterations', undefined, 'en'), 'Max Iterations (1-50)')
  assert.equal(translate('wf.inspector.maxIterations', undefined, 'zh-CN'), '最大迭代轮次 (1-50)')
})

test('detectPlatformFromIntent and platform-first workflow routing cover all 6 platforms, file extensions, and target_path forwarding', async () => {
  // 1. All 6 platforms via EN/ZH intent cues (overriding stale fallbackPlatform)
  assert.equal(detectPlatformFromIntent('分析 Windows exe 客户端登录签名', '', 'android'), 'windows')
  assert.equal(detectPlatformFromIntent('Reverse PE dll binary', '', 'android'), 'windows')
  assert.equal(detectPlatformFromIntent('分析 macOS dmg 客户端协议', '', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('Inspect MyClient.app binary on Darwin', '', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('Unpack Electron app.asar desktop app', '', 'android'), 'desktop')
  assert.equal(detectPlatformFromIntent('分析 iOS ipa 的 Mach-O 签名算法', '', 'android'), 'ios')
  assert.equal(detectPlatformFromIntent('分析微信小程序 wxapkg 解包还原', '', 'android'), 'miniapp')
  assert.equal(detectPlatformFromIntent('分析安卓 APK libsign.so 签名算法', '', 'ios'), 'android')
  assert.equal(detectPlatformFromIntent('分析网页版 H5 登录接口', '', 'android'), 'web')
  assert.equal(detectPlatformFromIntent('没有安装包，仅通过抓包 HAR 流量还原签名', '', 'android'), 'web')

  // Avoid false positives (e.g. "hmac" must not match macOS, English "so" must not match Android)
  assert.equal(detectPlatformFromIntent('Verify HMAC signature so we confirm parity', '', 'web'), 'web')
  assert.equal(detectPlatformFromIntent('Analyze WeChat Android APK login API', '', 'ios'), 'android')

  // Audit P1 #2 & P2 #1 regressions: macOS vs iOS precedence, dylib alignment, and URL stripping before \bweb\b
  assert.equal(detectPlatformFromIntent('分析苹果电脑客户端签名', '', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('分析 macOS Mach-O / Swift 签名', '', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('分析 libsign.dylib 签名算法', '', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('Reverse dylib signature routine', '', 'android'), 'macos')
  assert.equal(
    detectPlatformFromIntent('Download https://web.example.com/releases/latest and inspect signature', '', 'android'),
    'android',
  )
  assert.equal(
    detectPlatformFromIntent('Download https://web.example.com/releases/app.apk and analyze', '', 'ios'),
    'android',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析苹果电脑客户端签名',
    })[0].workflow_id,
    'wf-desktop-pe-asar',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析 macOS Mach-O / Swift 签名',
    })[0].workflow_id,
    'wf-desktop-pe-asar',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: 'Reverse libsign.dylib signature algorithm',
    })[0].workflow_id,
    'wf-desktop-pe-asar',
  )

  // 2. File extension detection via targetPath when goal is platform-agnostic
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/ClientSetup.exe', 'android'), 'windows')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/Client.msi', 'android'), 'windows')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/Client.dmg', 'android'), 'macos')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/app.asar', 'android'), 'desktop')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/Demo.ipa', 'android'), 'ios')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/mini.wxapkg', 'android'), 'miniapp')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/capture.har', 'android'), 'web')
  assert.equal(detectPlatformFromIntent('分析登录签名算法', '/vault/demo.apk', 'ios'), 'android')

  // 3. Platform-first routing strictly prioritizes matching platform and penalizes mismatched platforms
  const winRecs = recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
    platform: 'android', // stale platform overridden by goal cue
    goal: '分析 Windows exe 客户端登录签名',
  })
  assert.equal(winRecs[0].workflow_id, 'wf-desktop-pe-asar')
  const androidInWin = winRecs.find((r) => r.workflow_id === 'wf-android-oneshot-sign')
  assert.ok(winRecs[0].score > androidInWin.score + 40, 'mismatched platform workflow must be heavily penalized')

  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析 macOS dmg 客户端签名',
    })[0].workflow_id,
    'wf-desktop-pe-asar',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析 iOS ipa 签名算法',
    })[0].workflow_id,
    'wf-ios-macho-protocol',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析微信小程序 wxapkg',
    })[0].workflow_id,
    'wf-miniapp-wxapkg',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      goal: '分析网页版 H5 登录签名',
    })[0].workflow_id,
    'wf-traffic-protocol-direct',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'ios',
      target_path: '/vault/demo.apk',
      goal: '分析登录签名',
    })[0].workflow_id,
    'wf-android-oneshot-sign',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      target_path: '/vault/Target.ipa',
      goal: '分析登录签名',
    })[0].workflow_id,
    'wf-ios-macho-protocol',
  )
  assert.equal(
    recommendWorkflowsFallback(BUILTIN_WORKFLOW_PRESETS, {
      platform: 'android',
      target_path: '/vault/mini.wxapkg',
      goal: '分析登录签名',
    })[0].workflow_id,
    'wf-miniapp-wxapkg',
  )

  // 4. recommendWorkflowsForIntent forwards target_path in RPC payload
  let capturedReq = null
  await recommendWorkflowsForIntent(
    {
      intent_kind: 'analyze_existing',
      platform: 'windows',
      target_path: '/vault/ClientSetup.exe',
      goal: 'Analyze Windows exe login',
    },
    {
      async RecommendWorkflowsForIntent(req) {
        capturedReq = req
        return [{ workflow_id: 'wf-desktop-pe-asar', workflow_name: 'Desktop PE / Electron ASAR Protocol', score: 95 }]
      },
    },
  )
  assert.equal(capturedReq?.target_path, '/vault/ClientSetup.exe')
  assert.equal(capturedReq?.platform, 'windows')

  // 5. OneShotLaunchCard & LaunchPreflightModal platform-aware wiring checks
  const oneShotSrc = readFileSync(resolve(__dirname, '../components/OneShotLaunchCard.svelte'), 'utf8')
  assert.ok(oneShotSrc.includes('detectPlatformFromIntent('), 'OneShotLaunchCard must detect platform from intent')
  assert.ok(oneShotSrc.includes('target_path: targetPath'), 'OneShotLaunchCard must forward target_path to recommendWorkflowsForIntent')
  assert.ok(oneShotSrc.includes('workflowUserSelectedPlatform'), 'OneShotLaunchCard must scope manual workflow override to same detected platform')
  assert.ok(oneShotSrc.includes('is-platform'), 'OneShotLaunchCard must display Detected Platform pill alongside workflow selector')
})

test('initWorkflowListeners streams node logs and startWorkflowRun honors max_iterations cap up to 50', async () => {
  workflowRuns.set([])
  activeWorkflowRun.set(null)

  let capturedStartPayload = null
  const mockApi = {
    async StartWorkflowRun(req) {
      capturedStartPayload = req
      return {
        id: 'run-max50',
        workflow_id: req.workflow_id,
        workflow_name: 'Deep Loop Run',
        goal: req.goal,
        platform: req.platform,
        status: 'running',
        current_iteration: 1,
        max_iterations: req.max_iterations,
        node_states: {
          static_re: {
            node_id: 'static_re',
            status: 'running',
            iteration: 1,
            logs: [
              {
                timestamp: '16:40:00',
                iteration: 1,
                level: 'info',
                source: 'runner',
                message: 'Initialized static stage',
              },
            ],
          },
        },
        iterations: [],
      }
    },
  }

  const started = await startWorkflowRun(
    {
      workflow_id: 'wf-android-oneshot-sign',
      goal: 'Deep iterative sign restore',
      platform: 'android',
      max_iterations: 50,
    },
    mockApi,
  )
  assert.equal(capturedStartPayload.max_iterations, 50)
  assert.equal(started.max_iterations, 50)
  assert.equal(started.node_states.static_re.logs.length, 1)

  // Values above 50 clamp cleanly to 50
  await startWorkflowRun(
    {
      workflow_id: 'wf-android-oneshot-sign',
      goal: 'Over-cap test',
      platform: 'android',
      max_iterations: 99,
    },
    mockApi,
  )
  assert.equal(capturedStartPayload.max_iterations, 50)

  // Incremental node_log events append cleanly into activeWorkflowRun & workflowRuns
  let handler = null
  const mockRuntime = {
    EventsOn(_eventName, cb) {
      handler = cb
      return () => {
        handler = null
      }
    },
  }
  const off = initWorkflowListeners(null, mockRuntime)
  try {
    handler({
      type: 'node_log',
      run_id: 'run-max50',
      node_id: 'static_re',
      log: {
        timestamp: '16:40:05',
        iteration: 1,
        level: 'tool',
        source: 'jadx_search',
        message: 'Found X-Sign generator in SignUtil.java',
      },
    })
    const activeLogs = get(activeWorkflowRun)?.node_states?.static_re?.logs || []
    assert.equal(activeLogs.length, 2)
    assert.equal(activeLogs[1].level, 'tool')
    assert.equal(activeLogs[1].source, 'jadx_search')
    assert.ok(
      formatNodeLogsText(activeLogs, 'tool').includes(
        '[16:40:05] [Iter 1] [TOOL] jadx_search: Found X-Sign generator in SignUtil.java',
      ),
    )
  } finally {
    off()
  }
})
