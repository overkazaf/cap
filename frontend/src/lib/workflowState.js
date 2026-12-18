import { writable, derived, get } from 'svelte/store'
import './locales/workflow.js'
import { translate } from './i18n.js'
import { navigate } from './navigation.js'

export const WORKFLOW_RUN_EVENT = 'workflow:run-event'

export const WORKFLOW_NODE_WIDTH = 216
export const WORKFLOW_NODE_HEIGHT = 96
export const WORKFLOW_GRID_SNAP = 16
export const WORKFLOW_MIN_NODES = 1
export const WORKFLOW_MAX_NODES = 20
export const WORKFLOW_MIN_ITERATIONS = 1
export const WORKFLOW_MAX_ITERATIONS = 50
export const MAX_WORKFLOW_ITERATIONS = WORKFLOW_MAX_ITERATIONS
export const WORKFLOW_ITERATION_PRESETS = Object.freeze([3, 5, 10, 25, 50])
export const WORKFLOW_LOG_LEVELS = Object.freeze([
  'info',
  'tool',
  'thought',
  'warn',
  'error',
  'ok',
])

// Every icon name below is strictly verified against frontend/src/components/Icon.svelte
export const WORKFLOW_NODE_KINDS = Object.freeze([
  Object.freeze({
    kind: 'intent_gate',
    icon: 'shield-check',
    role: 'preflight',
    tone: 'info',
    labelKey: 'wf.nodeKinds.intent_gate',
    descKey: 'wf.nodeKindDesc.intent_gate',
    defaultTimeoutSec: 60,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 'acquire_pkg',
    icon: 'download',
    role: 'package-scout',
    tone: 'accent',
    labelKey: 'wf.nodeKinds.acquire_pkg',
    descKey: 'wf.nodeKindDesc.acquire_pkg',
    defaultTimeoutSec: 180,
    defaultAllowIntel: true,
  }),
  Object.freeze({
    kind: 'intel_search',
    icon: 'search',
    role: 'intel-scout',
    tone: 'purple',
    labelKey: 'wf.nodeKinds.intel_search',
    descKey: 'wf.nodeKindDesc.intel_search',
    defaultTimeoutSec: 120,
    defaultAllowIntel: true,
  }),
  Object.freeze({
    kind: 'static_re',
    icon: 'file-code',
    role: 'static-analyst',
    tone: 'info',
    labelKey: 'wf.nodeKinds.static_re',
    descKey: 'wf.nodeKindDesc.static_re',
    defaultTimeoutSec: 240,
    defaultAllowIntel: true,
  }),
  Object.freeze({
    kind: 'dynamic_hook',
    icon: 'zap',
    role: 'dynamic-debugger',
    tone: 'warning',
    labelKey: 'wf.nodeKinds.dynamic_hook',
    descKey: 'wf.nodeKindDesc.dynamic_hook',
    defaultTimeoutSec: 240,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 'emulate',
    icon: 'cpu',
    role: 'emulator',
    tone: 'purple',
    labelKey: 'wf.nodeKinds.emulate',
    descKey: 'wf.nodeKindDesc.emulate',
    defaultTimeoutSec: 300,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 'restore_algo',
    icon: 'key',
    role: 'algo-restorer',
    tone: 'accent',
    labelKey: 'wf.nodeKinds.restore_algo',
    descKey: 'wf.nodeKindDesc.restore_algo',
    defaultTimeoutSec: 240,
    defaultAllowIntel: true,
  }),
  Object.freeze({
    kind: 'verify_parity',
    icon: 'check-circle',
    role: 'parity-verifier',
    tone: 'success',
    labelKey: 'wf.nodeKinds.verify_parity',
    descKey: 'wf.nodeKindDesc.verify_parity',
    defaultTimeoutSec: 180,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 'publish_gateway',
    icon: 'globe',
    role: 'service-deployer',
    tone: 'success',
    labelKey: 'wf.nodeKinds.publish_gateway',
    descKey: 'wf.nodeKindDesc.publish_gateway',
    defaultTimeoutSec: 120,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 'custom_agent',
    icon: 'sparkles',
    role: 'custom-agent',
    tone: 'neutral',
    labelKey: 'wf.nodeKinds.custom_agent',
    descKey: 'wf.nodeKindDesc.custom_agent',
    defaultTimeoutSec: 180,
    defaultAllowIntel: true,
  }),
  Object.freeze({
    kind: 'prompt_node',
    icon: 'sparkles',
    role: 'coordinator',
    tone: 'accent',
    labelKey: 'wf.nodeKinds.prompt_node',
    descKey: 'wf.nodeKindDesc.prompt_node',
    defaultTimeoutSec: 120,
    defaultAllowIntel: false,
  }),
  Object.freeze({
    kind: 're_writeup',
    icon: 'file-text',
    role: 'coordinator',
    tone: 'info',
    labelKey: 'wf.nodeKinds.re_writeup',
    descKey: 'wf.nodeKindDesc.re_writeup',
    defaultTimeoutSec: 300,
    defaultAllowIntel: false,
  }),
])

const NODE_KIND_MAP = new Map(WORKFLOW_NODE_KINDS.map((item) => [item.kind, item]))

export const PROMPT_TEMPLATE_VARIABLES = Object.freeze([
  '{{goal}}',
  '{{target_path}}',
  '{{platform}}',
  '{{prev_summary}}',
  '{{artifacts}}',
  '{{iteration}}',
  '{{feedback}}',
])
export const PROMPT_EXEC_MODES = Object.freeze(['direct_llm', 'agent_tools'])
export const PROMPT_OUTPUT_FORMATS = Object.freeze(['markdown', 'json', 'code'])
export const WRITEUP_FORMATS = Object.freeze(['markdown', 'html_arxiv', 'both'])

export const PROMPT_STARTER_PRESETS = Object.freeze([
  Object.freeze({
    id: 'blank',
    labelKey: 'wf.promptStarters.blank',
    descKey: 'wf.promptStarters.blankDesc',
    exec_mode: 'direct_llm',
    output_format: 'markdown',
    require_keyword: '',
    system_prompt: '',
    user_prompt: '',
  }),
  Object.freeze({
    id: 'protocol_spec',
    labelKey: 'wf.promptStarters.protocol_spec',
    descKey: 'wf.promptStarters.protocol_specDesc',
    exec_mode: 'direct_llm',
    output_format: 'markdown',
    require_keyword: '',
    system_prompt:
      'You are a senior mobile & network protocol reverse engineer. Summarize only observed evidence into a clean protocol specification (endpoints, headers, parameter taxonomy, signing flow, and gaps).',
    user_prompt:
      'Mission Goal: {{goal}}\nTarget: {{target_path}} ({{platform}})\nIteration: {{iteration}}\n\nUpstream Stage Summaries:\n{{prev_summary}}\n\nArtifacts:\n{{artifacts}}\n\nFeedback:\n{{feedback}}\n\nWrite a concise Markdown Protocol Spec Summary.',
  }),
  Object.freeze({
    id: 'sign_formula',
    labelKey: 'wf.promptStarters.sign_formula',
    descKey: 'wf.promptStarters.sign_formulaDesc',
    exec_mode: 'direct_llm',
    output_format: 'json',
    require_keyword: '',
    system_prompt:
      'Extract the canonical request signing formula strictly as valid JSON with keys: algorithm, canonicalization_order, secret_or_salt_source, input_fields, encoding, test_vectors, confidence, and open_questions.',
    user_prompt:
      'Target: {{target_path}} ({{platform}})\nGoal: {{goal}}\n\nUpstream Findings:\n{{prev_summary}}\n\nArtifacts:\n{{artifacts}}\n\nFeedback:\n{{feedback}}\n\nOutput the extracted signing formula as strict JSON.',
  }),
  Object.freeze({
    id: 'frida_hook',
    labelKey: 'wf.promptStarters.frida_hook',
    descKey: 'wf.promptStarters.frida_hookDesc',
    exec_mode: 'direct_llm',
    output_format: 'code',
    require_keyword: '',
    system_prompt:
      'Generate a minimal, crash-safe Frida JavaScript instrumentation script using Java.perform, null checks, bounded memory reads, and structured send() logging.',
    user_prompt:
      'Generate a targeted Frida hook script for {{goal}} (target: {{target_path}}, platform: {{platform}}).\n\nStatic/Upstream Symbols & Findings:\n{{prev_summary}}\n\nArtifacts:\n{{artifacts}}\n\nPrior Feedback:\n{{feedback}}',
  }),
  Object.freeze({
    id: 'custom_pass_gate',
    labelKey: 'wf.promptStarters.custom_pass_gate',
    descKey: 'wf.promptStarters.custom_pass_gateDesc',
    exec_mode: 'direct_llm',
    output_format: 'markdown',
    require_keyword: 'VERIFIED',
    system_prompt:
      'You are a strict reverse-engineering QA reviewer. Audit upstream evidence against the mission goal. Output the token VERIFIED ONLY if concrete evidence confirms the signing/protocol mechanism; otherwise list exact missing evidence without outputting that token.',
    user_prompt:
      'Audit iteration {{iteration}} for mission: {{goal}} ({{platform}}, {{target_path}}).\n\nUpstream Summaries:\n{{prev_summary}}\n\nArtifacts:\n{{artifacts}}\n\nPrior Loop Feedback:\n{{feedback}}',
  }),
])

export const WORKFLOW_EDGE_KINDS = Object.freeze(['forward', 'loop_back'])
export const WORKFLOW_EDGE_CONDITIONS = Object.freeze([
  'always',
  'on_verify_fail',
  'on_low_confidence',
  'on_missing_evidence',
])
export const WORKFLOW_EXIT_CONDITIONS = Object.freeze([
  'parity_pass',
  'confidence_threshold',
  'artifact_present',
  'manual_gate',
])
export const WORKFLOW_PLATFORMS = Object.freeze([
  'android',
  'ios',
  'desktop',
  'miniapp',
  'web',
])
export const WORKFLOW_SWARM_ROLES = Object.freeze([
  'coordinator',
  'preflight',
  'package-scout',
  'intel-scout',
  'static-analyst',
  'dynamic-debugger',
  'emulator',
  'algo-restorer',
  'parity-verifier',
  'service-deployer',
  'custom-agent',
])

const VALID_NODE_KINDS = new Set(WORKFLOW_NODE_KINDS.map((item) => item.kind))
const VALID_EDGE_KINDS = new Set(WORKFLOW_EDGE_KINDS)
const VALID_EDGE_CONDITIONS = new Set(WORKFLOW_EDGE_CONDITIONS)
const VALID_EXIT_CONDITIONS = new Set(WORKFLOW_EXIT_CONDITIONS)
const VALID_NODE_STATUSES = new Set(['pending', 'running', 'looping', 'passed', 'failed', 'skipped'])
const VALID_RUN_STATUSES = new Set(['running', 'looping', 'paused', 'completed', 'failed', 'cancelled'])
const ACTIVE_RUN_STATUSES = new Set(['running', 'looping', 'paused'])
const VALID_LOG_LEVELS = new Set(WORKFLOW_LOG_LEVELS)
const SAFE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/

export function getNodeKindMeta(kind) {
  const clean = String(kind || '').trim().toLowerCase()
  return NODE_KIND_MAP.get(clean) || NODE_KIND_MAP.get('custom_agent')
}

export function snapToGrid(value, grid = WORKFLOW_GRID_SNAP) {
  const num = Number(value)
  const step = Number(grid) > 0 ? Number(grid) : WORKFLOW_GRID_SNAP
  if (!Number.isFinite(num)) return 0
  return Math.round(num / step) * step
}

function clampNumber(raw, min, max, fallback) {
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, n))
}

function dedupeStringList(arr, cap = 32) {
  if (!Array.isArray(arr)) return []
  const seen = new Set()
  const out = []
  for (const item of arr) {
    const clean = String(item ?? '').trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
    if (out.length >= cap) break
  }
  return out
}

function sanitizeSafeId(raw, fallbackPrefix = 'item') {
  const base = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 56)
  if (base && SAFE_ID_RE.test(base)) return base
  return `${fallbackPrefix}-${Date.now().toString(36)}`
}

// ==================== Pure Graph Geometry & Auto-Layout ====================

/**
 * Compute SVG cubic Bezier curve path + midpoint (mx, my) for forward or loop_back edges.
 * - Forward edges connect right-center of srcNode -> left-center of dstNode.
 * - Loop-back edges arch cleanly underneath nodes from bottom-center -> bottom-center.
 */
export function computeEdgePath(srcNode, dstNode, kind = 'forward', opts = {}) {
  const w = Number(opts.nodeWidth) > 0 ? Number(opts.nodeWidth) : WORKFLOW_NODE_WIDTH
  const h = Number(opts.nodeHeight) > 0 ? Number(opts.nodeHeight) : WORKFLOW_NODE_HEIGHT
  const loopDepth = Number.isFinite(Number(opts.loopDepth)) ? Math.max(0, Number(opts.loopDepth)) : 0

  const sxBase = Number(srcNode?.x) || 0
  const syBase = Number(srcNode?.y) || 0
  const txBase = Number(dstNode?.x) || 0
  const tyBase = Number(dstNode?.y) || 0
  const srcW = Number(srcNode?.width) > 0 ? Number(srcNode.width) : w
  const srcH = Number(srcNode?.height) > 0 ? Number(srcNode.height) : h
  const dstW = Number(dstNode?.width) > 0 ? Number(dstNode.width) : w
  const dstH = Number(dstNode?.height) > 0 ? Number(dstNode.height) : h

  const isLoopBack = String(kind || 'forward').trim().toLowerCase() === 'loop_back'

  if (isLoopBack) {
    const isSelf = srcNode?.id && dstNode?.id && srcNode.id === dstNode.id
    const sx = isSelf ? sxBase + srcW * 0.72 : sxBase + srcW * 0.5
    const sy = syBase + srcH
    const tx = isSelf ? txBase + dstW * 0.28 : txBase + dstW * 0.5
    const ty = tyBase + dstH

    const span = Math.abs(sx - tx)
    const drop = Math.min(220, Math.max(78, 72 + span * 0.14)) + loopDepth * 30
    const baseY = Math.max(sy, ty) + drop

    const c1x = isSelf ? sx + 36 : sx
    const c1y = baseY
    const c2x = isSelf ? tx - 36 : tx
    const c2y = baseY

    const mx = 0.125 * sx + 0.375 * c1x + 0.375 * c2x + 0.125 * tx
    const my = 0.125 * sy + 0.375 * c1y + 0.375 * c2y + 0.125 * ty

    return {
      d: `M ${sx} ${sy} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${tx} ${ty}`,
      sx,
      sy,
      tx,
      ty,
      c1x,
      c1y,
      c2x,
      c2y,
      mx,
      my,
      isLoopBack: true,
    }
  }

  // Forward edge: right port -> left port
  const sx = sxBase + srcW
  const sy = syBase + srcH * 0.5
  const tx = txBase
  const ty = tyBase + dstH * 0.5

  const horizGap = tx - sx
  let c1x
  let c1y
  let c2x
  let c2y

  if (horizGap >= -20) {
    const dx = Math.max(52, Math.min(180, Math.abs(horizGap) * 0.5))
    c1x = sx + dx
    c1y = sy
    c2x = tx - dx
    c2y = ty
  } else {
    // Graceful wrap when target node sits left of source node
    const bendY = Math.min(sy, ty) - Math.max(72, Math.min(140, Math.abs(horizGap) * 0.2))
    c1x = sx + 72
    c1y = bendY
    c2x = tx - 72
    c2y = bendY
  }

  const mx = 0.125 * sx + 0.375 * c1x + 0.375 * c2x + 0.125 * tx
  const my = 0.125 * sy + 0.375 * c1y + 0.375 * c2y + 0.125 * ty

  return {
    d: `M ${sx} ${sy} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${tx} ${ty}`,
    sx,
    sy,
    tx,
    ty,
    c1x,
    c1y,
    c2x,
    c2y,
    mx,
    my,
    isLoopBack: false,
  }
}

/**
 * Pure deterministic layered auto-layout for a workflow graph.
 * Computes layers strictly along forward edges (ignoring loop_back feedback edges)
 * and places nodes on a clean 16px-snapped non-overlapping horizontal grid.
 */
export function autoLayoutWorkflow(def, opts = {}) {
  if (!def || typeof def !== 'object') return def
  const nodes = Array.isArray(def.nodes) ? def.nodes : []
  const edges = Array.isArray(def.edges) ? def.edges : []
  if (nodes.length === 0) return { ...def, nodes: [], edges: [...edges] }

  const startX = snapToGrid(opts.startX ?? 48)
  const startY = snapToGrid(opts.startY ?? 64)
  const colGap = snapToGrid(opts.colGap ?? WORKFLOW_NODE_WIDTH + 80) // 296 -> 288 or 304
  const rowGap = snapToGrid(opts.rowGap ?? WORKFLOW_NODE_HEIGHT + 48) // 144

  const nodeIds = nodes.map((n) => n.id)
  const nodeSet = new Set(nodeIds)
  const outgoing = new Map(nodeIds.map((id) => [id, []]))
  const inDegree = new Map(nodeIds.map((id) => [id, 0]))

  for (const edge of edges) {
    if (!edge || edge.kind === 'loop_back') continue
    if (!nodeSet.has(edge.source) || !nodeSet.has(edge.target)) continue
    if (edge.source === edge.target) continue
    outgoing.get(edge.source).push(edge.target)
    inDegree.set(edge.target, (inDegree.get(edge.target) || 0) + 1)
  }

  // Kahn's topological layering with longest-path layer promotion
  const layerOf = new Map()
  const queue = []
  for (const id of nodeIds) {
    if ((inDegree.get(id) || 0) === 0) {
      layerOf.set(id, 0)
      queue.push(id)
    }
  }

  const visited = new Set()
  let qIdx = 0
  while (qIdx < queue.length) {
    const curr = queue[qIdx++]
    if (visited.has(curr)) continue
    visited.add(curr)
    const currLayer = layerOf.get(curr) || 0
    for (const next of outgoing.get(curr) || []) {
      const candidate = currLayer + 1
      if ((layerOf.get(next) ?? -1) < candidate) {
        layerOf.set(next, candidate)
      }
      const nextDeg = (inDegree.get(next) || 1) - 1
      inDegree.set(next, nextDeg)
      if (nextDeg <= 0 && !visited.has(next)) {
        queue.push(next)
      }
    }
  }

  // Fallback for any nodes trapped in a forward cycle so layout never drops a node
  let maxLayer = 0
  for (const lv of layerOf.values()) {
    if (lv > maxLayer) maxLayer = lv
  }
  for (const id of nodeIds) {
    if (!layerOf.has(id)) {
      maxLayer += 1
      layerOf.set(id, maxLayer)
    }
  }

  // Group nodes by layer preserving original declaration order
  const layers = new Map()
  for (const node of nodes) {
    const lv = layerOf.get(node.id) ?? 0
    if (!layers.has(lv)) layers.set(lv, [])
    layers.get(lv).push(node)
  }

  let tallestLayerCount = 1
  for (const list of layers.values()) {
    if (list.length > tallestLayerCount) tallestLayerCount = list.length
  }
  const totalHeight = (tallestLayerCount - 1) * rowGap

  const positioned = new Map()
  const sortedLayerKeys = Array.from(layers.keys()).sort((a, b) => a - b)
  sortedLayerKeys.forEach((layerKey, colIdx) => {
    const bucket = layers.get(layerKey) || []
    const bucketHeight = (bucket.length - 1) * rowGap
    const yOffset = Math.round((totalHeight - bucketHeight) / 2)
    bucket.forEach((node, rowIdx) => {
      positioned.set(node.id, {
        x: snapToGrid(startX + colIdx * colGap),
        y: snapToGrid(startY + yOffset + rowIdx * rowGap),
      })
    })
  })

  return {
    ...def,
    nodes: nodes.map((node) => {
      const pos = positioned.get(node.id)
      return pos ? { ...node, x: pos.x, y: pos.y } : { ...node }
    }),
    edges: edges.map((e) => ({ ...e })),
  }
}

// ==================== Normalization Helpers ====================

export function normalizeWorkflowNode(raw) {
  if (!raw || typeof raw !== 'object') return null
  const id = String(raw.id ?? raw.ID ?? '').trim()
  if (!id) return null
  const rawKind = String(raw.kind ?? raw.Kind ?? 'custom_agent').trim().toLowerCase()
  const kind = VALID_NODE_KINDS.has(rawKind) ? rawKind : 'custom_agent'
  const meta = getNodeKindMeta(kind)
  const label = String(raw.label ?? raw.Label ?? '').trim() || translate(meta.labelKey)
  const role = String(raw.role ?? raw.Role ?? meta.role).trim() || meta.role
  const prompt = String(raw.prompt ?? raw.Prompt ?? '')
  const modelOverride = String(raw.model_override ?? raw.modelOverride ?? raw.ModelOverride ?? '').trim()
  const allowIntel =
    raw.allow_intel !== undefined
      ? Boolean(raw.allow_intel)
      : raw.allowIntel !== undefined
        ? Boolean(raw.allowIntel)
        : raw.AllowIntel !== undefined
          ? Boolean(raw.AllowIntel)
          : meta.defaultAllowIntel
  const x = Number.isFinite(Number(raw.x ?? raw.X)) ? Number(raw.x ?? raw.X) : 0
  const y = Number.isFinite(Number(raw.y ?? raw.Y)) ? Number(raw.y ?? raw.Y) : 0
  const timeoutSec = clampNumber(
    raw.timeout_sec ?? raw.timeoutSec ?? raw.TimeoutSec,
    10,
    3600,
    meta.defaultTimeoutSec,
  )
  const config =
    raw.config && typeof raw.config === 'object' && !Array.isArray(raw.config)
      ? { ...raw.config }
      : raw.Config && typeof raw.Config === 'object' && !Array.isArray(raw.Config)
        ? { ...raw.Config }
        : {}

  return {
    id,
    kind,
    label,
    role,
    prompt,
    model_override: modelOverride,
    allow_intel: allowIntel,
    x,
    y,
    timeout_sec: Math.round(timeoutSec),
    config,
  }
}

export function normalizeWorkflowEdge(raw, fallbackIdx = 0) {
  if (!raw || typeof raw !== 'object') return null
  const source = String(raw.source ?? raw.Source ?? '').trim()
  const target = String(raw.target ?? raw.Target ?? '').trim()
  if (!source || !target) return null
  const rawKind = String(raw.kind ?? raw.Kind ?? 'forward').trim().toLowerCase()
  const kind = VALID_EDGE_KINDS.has(rawKind) ? rawKind : 'forward'
  const defaultCond = kind === 'loop_back' ? 'on_verify_fail' : 'always'
  const rawCond = String(raw.condition ?? raw.Condition ?? defaultCond).trim().toLowerCase()
  const condition = VALID_EDGE_CONDITIONS.has(rawCond) ? rawCond : defaultCond
  const id =
    String(raw.id ?? raw.ID ?? '').trim() || `edge_${source}_${target}_${kind}_${fallbackIdx + 1}`
  const label = String(raw.label ?? raw.Label ?? '').trim()

  return {
    id,
    source,
    target,
    kind,
    condition,
    label,
  }
}

export function normalizeWorkflowLoopPolicy(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const enabled =
    src.enabled !== undefined
      ? Boolean(src.enabled)
      : src.Enabled !== undefined
        ? Boolean(src.Enabled)
        : true
  const maxIterations = Math.round(
    clampNumber(
      src.max_iterations ?? src.maxIterations ?? src.MaxIterations,
      WORKFLOW_MIN_ITERATIONS,
      WORKFLOW_MAX_ITERATIONS,
      3,
    ),
  )
  const rawScore = Number(src.target_score ?? src.targetScore ?? src.TargetScore)
  const targetScore = Number.isFinite(rawScore)
    ? Math.round(clampNumber(rawScore > 1 ? rawScore / 100 : rawScore, 0.1, 1.0, 0.85) * 100) / 100
    : 0.85
  const rawExit = String(src.exit_condition ?? src.exitCondition ?? src.ExitCondition ?? 'parity_pass')
    .trim()
    .toLowerCase()
  const exitCondition = VALID_EXIT_CONDITIONS.has(rawExit) ? rawExit : 'parity_pass'
  const feedbackPrompt = String(
    src.feedback_prompt ?? src.feedbackPrompt ?? src.FeedbackPrompt ?? '',
  )

  return {
    enabled,
    max_iterations: maxIterations,
    target_score: targetScore,
    exit_condition: exitCondition,
    feedback_prompt: feedbackPrompt,
  }
}

export function normalizeWorkflowDef(raw) {
  if (!raw || typeof raw !== 'object') return null
  const id = String(raw.id ?? raw.ID ?? '').trim()
  const name = String(raw.name ?? raw.Name ?? '').trim()
  const description = String(raw.description ?? raw.Description ?? '').trim()
  const category = String(raw.category ?? raw.Category ?? 'reverse').trim() || 'reverse'
  const platforms = dedupeStringList(raw.platforms ?? raw.Platforms ?? [], 10).map((p) =>
    p.toLowerCase(),
  )
  const intentKinds = dedupeStringList(raw.intent_kinds ?? raw.intentKinds ?? raw.IntentKinds ?? [], 10)
  const builtin = Boolean(raw.builtin ?? raw.Builtin ?? false)
  const version = Math.max(1, Math.round(Number(raw.version ?? raw.Version ?? 1) || 1))
  const loopPolicy = normalizeWorkflowLoopPolicy(
    raw.loop_policy ?? raw.loopPolicy ?? raw.LoopPolicy,
  )
  const nodes = Array.isArray(raw.nodes ?? raw.Nodes)
    ? (raw.nodes ?? raw.Nodes).map((n) => normalizeWorkflowNode(n)).filter(Boolean)
    : []
  const edges = Array.isArray(raw.edges ?? raw.Edges)
    ? (raw.edges ?? raw.Edges).map((e, idx) => normalizeWorkflowEdge(e, idx)).filter(Boolean)
    : []
  const createdAt = String(raw.created_at ?? raw.createdAt ?? raw.CreatedAt ?? '').trim()
  const updatedAt = String(raw.updated_at ?? raw.updatedAt ?? raw.UpdatedAt ?? '').trim()

  return {
    id,
    name,
    description,
    category,
    platforms,
    intent_kinds: intentKinds,
    builtin,
    version,
    loop_policy: loopPolicy,
    nodes,
    edges,
    created_at: createdAt,
    updated_at: updatedAt,
  }
}

export function normalizeWorkflowNodeLog(raw) {
  if (!raw || typeof raw !== 'object') return null
  const rawLevel = String(raw.level ?? raw.Level ?? 'info').trim().toLowerCase()
  let level = rawLevel
  if (level === 'warning') level = 'warn'
  else if (level === 'success' || level === 'passed') level = 'ok'
  else if (level === 'err' || level === 'fatal') level = 'error'
  if (!VALID_LOG_LEVELS.has(level)) level = 'info'

  const timestamp = String(raw.timestamp ?? raw.Timestamp ?? '').trim()
  const iteration = Math.max(0, Math.round(Number(raw.iteration ?? raw.Iteration ?? 0) || 0))
  const source = String(raw.source ?? raw.Source ?? '').trim()
  const message = String(raw.message ?? raw.Message ?? '')
  if (!message && !source) return null

  return {
    timestamp,
    iteration,
    level,
    source,
    message,
  }
}

function formatLogTimestamp(rawTs) {
  const ts = String(rawTs || '').trim()
  if (!ts) return ''
  if (/^\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(ts)) {
    return ts.slice(0, 8)
  }
  const parsed = new Date(ts)
  if (!Number.isNaN(parsed.getTime())) {
    const hh = String(parsed.getHours()).padStart(2, '0')
    const mm = String(parsed.getMinutes()).padStart(2, '0')
    const ss = String(parsed.getSeconds()).padStart(2, '0')
    return `${hh}:${mm}:${ss}`
  }
  return ts
}

/**
 * Pure formatter turning normalized node execution logs into readable terminal lines:
 * e.g. `[16:37:01] [Iter 1] [TOOL] static_analyze_so: Analyzed libsign.so`
 * Supports filterLevel: `'all' | 'tool' | 'error'` (or any canonical log level).
 */
export function formatNodeLogsText(logs, filterLevel = 'all') {
  if (!Array.isArray(logs) || logs.length === 0) return ''
  const cleanFilter = String(filterLevel || 'all').trim().toLowerCase()
  const lines = []
  for (const raw of logs) {
    const entry = normalizeWorkflowNodeLog(raw)
    if (!entry) continue
    if (cleanFilter && cleanFilter !== 'all') {
      if (cleanFilter === 'tool' || cleanFilter === 'tools') {
        if (entry.level !== 'tool') continue
      } else if (cleanFilter === 'error' || cleanFilter === 'errors') {
        if (entry.level !== 'error') continue
      } else if (entry.level !== cleanFilter) {
        continue
      }
    }
    const parts = []
    const timeText = formatLogTimestamp(entry.timestamp)
    if (timeText) parts.push(`[${timeText}]`)
    if (entry.iteration > 0) parts.push(`[Iter ${entry.iteration}]`)
    parts.push(`[${entry.level.toUpperCase()}]`)
    const body =
      entry.source && entry.message
        ? `${entry.source}: ${entry.message}`
        : entry.message || entry.source
    lines.push(`${parts.join(' ')} ${body}`)
  }
  return lines.join('\n')
}

export function normalizeWorkflowNodeState(raw, fallbackNodeId = '') {
  if (!raw || typeof raw !== 'object') return null
  const nodeId = String(raw.node_id ?? raw.nodeId ?? raw.NodeID ?? fallbackNodeId ?? '').trim()
  if (!nodeId) return null
  const rawStatus = String(raw.status ?? raw.Status ?? 'pending').trim().toLowerCase()
  const status = VALID_NODE_STATUSES.has(rawStatus) ? rawStatus : 'pending'
  const iteration = Math.max(0, Math.round(Number(raw.iteration ?? raw.Iteration ?? 0) || 0))
  const durationMs = Math.max(
    0,
    Math.round(Number(raw.duration_ms ?? raw.durationMs ?? raw.DurationMS ?? 0) || 0),
  )
  const evidenceCount = Math.max(
    0,
    Math.round(Number(raw.evidence_count ?? raw.evidenceCount ?? raw.EvidenceCount ?? 0) || 0),
  )
  const artifacts = dedupeStringList(raw.artifacts ?? raw.Artifacts ?? [], 64)
  const rawLogs = raw.logs ?? raw.Logs ?? []
  const logs = Array.isArray(rawLogs)
    ? rawLogs.map((entry) => normalizeWorkflowNodeLog(entry)).filter(Boolean)
    : []

  return {
    node_id: nodeId,
    status,
    iteration,
    started_at: String(raw.started_at ?? raw.startedAt ?? raw.StartedAt ?? '').trim(),
    ended_at: String(raw.ended_at ?? raw.endedAt ?? raw.EndedAt ?? '').trim(),
    duration_ms: durationMs,
    summary: String(raw.summary ?? raw.Summary ?? ''),
    error: String(raw.error ?? raw.Error ?? ''),
    evidence_count: evidenceCount,
    artifacts,
    reflection: String(raw.reflection ?? raw.Reflection ?? ''),
    swarm_lane_id: String(raw.swarm_lane_id ?? raw.swarmLaneId ?? raw.SwarmLaneID ?? '').trim(),
    logs,
  }
}

export const normalizeNodeRunState = normalizeWorkflowNodeState

export function normalizeWorkflowIterationLog(raw, fallbackIdx = 0) {
  if (!raw || typeof raw !== 'object') return null
  const iteration = Math.max(
    1,
    Math.round(Number(raw.iteration ?? raw.Iteration ?? fallbackIdx + 1) || fallbackIdx + 1),
  )
  return {
    iteration,
    trigger_node_id: String(
      raw.trigger_node_id ?? raw.triggerNodeId ?? raw.TriggerNodeID ?? '',
    ).trim(),
    loop_back_to_id: String(
      raw.loop_back_to_id ?? raw.loopBackToId ?? raw.LoopBackToID ?? '',
    ).trim(),
    reason: String(raw.reason ?? raw.Reason ?? '').trim(),
    failure_summary: String(raw.failure_summary ?? raw.failureSummary ?? raw.FailureSummary ?? ''),
    next_directive: String(raw.next_directive ?? raw.nextDirective ?? raw.NextDirective ?? ''),
    timestamp: String(raw.timestamp ?? raw.Timestamp ?? '').trim(),
  }
}

export function normalizeWorkflowRun(raw) {
  if (!raw || typeof raw !== 'object') return null
  const id = String(raw.id ?? raw.ID ?? '').trim()
  if (!id) return null
  const rawStatus = String(raw.status ?? raw.Status ?? 'running').trim().toLowerCase()
  const status = VALID_RUN_STATUSES.has(rawStatus) ? rawStatus : 'running'

  const rawNodeStates = raw.node_states ?? raw.nodeStates ?? raw.NodeStates ?? {}
  const nodeStates = {}
  if (rawNodeStates && typeof rawNodeStates === 'object' && !Array.isArray(rawNodeStates)) {
    for (const [k, v] of Object.entries(rawNodeStates)) {
      const norm = normalizeWorkflowNodeState(v, k)
      if (norm) nodeStates[norm.node_id] = norm
    }
  }

  const rawIterations = raw.iterations ?? raw.Iterations ?? []
  const iterations = Array.isArray(rawIterations)
    ? rawIterations.map((it, idx) => normalizeWorkflowIterationLog(it, idx)).filter(Boolean)
    : []

  const maxIterations = Math.round(
    clampNumber(
      raw.max_iterations ?? raw.maxIterations ?? raw.MaxIterations,
      WORKFLOW_MIN_ITERATIONS,
      WORKFLOW_MAX_ITERATIONS,
      3,
    ),
  )
  const currentIteration = Math.max(
    1,
    Math.round(Number(raw.current_iteration ?? raw.currentIteration ?? raw.CurrentIteration ?? 1) || 1),
  )

  return {
    id,
    workflow_id: String(raw.workflow_id ?? raw.workflowId ?? raw.WorkflowID ?? '').trim(),
    workflow_name: String(raw.workflow_name ?? raw.workflowName ?? raw.WorkflowName ?? '').trim(),
    session_id: String(raw.session_id ?? raw.sessionId ?? raw.SessionID ?? '').trim(),
    goal: String(raw.goal ?? raw.Goal ?? ''),
    platform: String(raw.platform ?? raw.Platform ?? '').trim().toLowerCase(),
    case_id: String(raw.case_id ?? raw.caseId ?? raw.CaseID ?? '').trim(),
    package_id: String(raw.package_id ?? raw.packageId ?? raw.PackageID ?? '').trim(),
    target_path: String(raw.target_path ?? raw.targetPath ?? raw.TargetPath ?? '').trim(),
    target_apk: String(raw.target_apk ?? raw.targetApk ?? raw.TargetAPK ?? '').trim(),
    status,
    current_node_id: String(
      raw.current_node_id ?? raw.currentNodeId ?? raw.CurrentNodeID ?? '',
    ).trim(),
    current_iteration: currentIteration,
    max_iterations: maxIterations,
    goal_achieved: Boolean(raw.goal_achieved ?? raw.goalAchieved ?? raw.GoalAchieved ?? false),
    node_states: nodeStates,
    iterations,
    started_at: String(raw.started_at ?? raw.startedAt ?? raw.StartedAt ?? '').trim(),
    updated_at: String(raw.updated_at ?? raw.updatedAt ?? raw.UpdatedAt ?? '').trim(),
    completed_at: String(raw.completed_at ?? raw.completedAt ?? raw.CompletedAt ?? '').trim(),
  }
}

export function normalizeWorkflowRecommendation(raw) {
  if (!raw || typeof raw !== 'object') return null
  const workflowId = String(raw.workflow_id ?? raw.workflowId ?? raw.WorkflowID ?? '').trim()
  if (!workflowId) return null
  return {
    workflow_id: workflowId,
    workflow_name: String(raw.workflow_name ?? raw.workflowName ?? raw.WorkflowName ?? workflowId).trim(),
    description: String(raw.description ?? raw.Description ?? '').trim(),
    reason: String(raw.reason ?? raw.Reason ?? '').trim(),
    score: Math.round(Number(raw.score ?? raw.Score ?? 0) || 0),
    loop_capable: Boolean(raw.loop_capable ?? raw.loopCapable ?? raw.LoopCapable ?? false),
    node_count: Math.max(0, Math.round(Number(raw.node_count ?? raw.nodeCount ?? raw.NodeCount ?? 0) || 0)),
    platforms: dedupeStringList(raw.platforms ?? raw.Platforms ?? [], 10).map((p) => p.toLowerCase()),
    builtin: Boolean(raw.builtin ?? raw.Builtin ?? false),
  }
}

// ==================== 7 Built-in Client Fallback Presets ====================

function buildPreset(raw) {
  return autoLayoutWorkflow(normalizeWorkflowDef({ ...raw, builtin: true, version: 1 }))
}

export const BUILTIN_WORKFLOW_PRESETS = Object.freeze([
  buildPreset({
    id: 'wf-android-oneshot-sign',
    name: 'Android One-Shot Sign Recovery',
    description:
      'Pure-static Android APK/SO signature recovery with external intel scouting and automated parity self-loop.',
    category: 'android-static',
    platforms: ['android'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.9,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity check failed. Re-inspect JADX/ELF cross-references, salt/nonce derivation, and header ordering before regenerating signer.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Verify target APK binding, package identity, and signing objective.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'intel_search',
        kind: 'intel_search',
        label: 'External Intel',
        role: 'intel-scout',
        prompt: 'Search GitHub, arXiv, and public RE writeups for matching SDK or signing patterns.',
        allow_intel: true,
        timeout_sec: 120,
      },
      {
        id: 'static_re',
        kind: 'static_re',
        label: 'Static Analysis (JADX/ELF)',
        role: 'static-analyst',
        prompt: 'Trace signature entrypoints across DEX and native .so symbols.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'restore_algo',
        kind: 'restore_algo',
        label: 'Algorithm Restore',
        role: 'algo-restorer',
        prompt: 'Reconstruct deterministic signing implementation with test vectors.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Compare reproduced signature against captured ground-truth traffic.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Register verified signer module into API Gateway replay pipeline.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'intel_search', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'intel_search', target: 'static_re', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'static_re', target: 'restore_algo', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'restore_algo', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e5', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'static_re',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Refine Static Trace',
      },
    ],
  }),
  buildPreset({
    id: 'wf-android-hardened-hybrid',
    name: 'Android Hardened Hybrid (Frida + Emulate)',
    description:
      'For packed, VMP, or OLLVM-obfuscated Android apps combining defense triage, Frida hooks, and Unidbg/Qiling emulation.',
    category: 'android-hybrid',
    platforms: ['android'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze'],
    loop_policy: {
      enabled: true,
      max_iterations: 4,
      target_score: 0.9,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity mismatch on hardened routine. Expand Frida trace hooks around JNI arguments, registers, and anti-tamper branches.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Validate APK target, connected device, and hardening profile.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'static_triage',
        kind: 'static_re',
        label: 'Static Triage & Defense',
        role: 'static-analyst',
        prompt: 'Identify packer, VMP/OLLVM indicators, JNI_OnLoad, and anti-frida checks.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'dynamic_hook',
        kind: 'dynamic_hook',
        label: 'Frida Dynamic Hook',
        role: 'dynamic-debugger',
        prompt: 'Hook target Java/JNI signing calls and capture live plaintext buffers and keys.',
        allow_intel: false,
        timeout_sec: 240,
      },
      {
        id: 'emulate',
        kind: 'emulate',
        label: 'Emulate (Unidbg/Qiling)',
        role: 'emulator',
        prompt: 'Emulate native signing library in isolated harness to reproduce output.',
        allow_intel: false,
        timeout_sec: 300,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Verify emulated/restored signature matches live device capture.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Publish verified signer harness to Gateway.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'static_triage', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'static_triage', target: 'dynamic_hook', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'dynamic_hook', target: 'emulate', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'emulate', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e5', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'dynamic_hook',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Re-hook & Trace',
      },
    ],
  }),
  buildPreset({
    id: 'wf-desktop-pe-asar',
    name: 'Desktop PE / Electron ASAR Protocol',
    description:
      'Inspect Windows PE or macOS Electron ASAR bundles to recover API endpoints, signing logic, and replay parity.',
    category: 'desktop',
    platforms: ['desktop'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity check failed. Re-examine unpacked ASAR JS modules or PE imports for missing token/header transforms.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Confirm desktop executable or ASAR target binding and platform.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'acquire_pkg',
        kind: 'acquire_pkg',
        label: 'Acquire/Inspect PE & ASAR',
        role: 'package-scout',
        prompt: 'Extract Electron ASAR archive, PE sections, and embedded native addons.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'static_re',
        kind: 'static_re',
        label: 'Endpoint & Crypto Recovery',
        role: 'static-analyst',
        prompt: 'Locate HTTP clients, auth headers, and crypto wrappers across JS/PE.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'restore_algo',
        kind: 'restore_algo',
        label: 'Algorithm Restore',
        role: 'algo-restorer',
        prompt: 'Implement standalone request signer and payload decoder.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Replay generated request against live captured session.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Deploy verified desktop client route to Gateway.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'acquire_pkg', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'acquire_pkg', target: 'static_re', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'static_re', target: 'restore_algo', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'restore_algo', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e5', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'static_re',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Re-trace Endpoints',
      },
    ],
  }),
  buildPreset({
    id: 'wf-ios-macho-protocol',
    name: 'iOS Mach-O & Protocol Recovery',
    description:
      'Analyze IPA Mach-O binaries, Info.plist, and ObjC/Swift selectors to reconstruct iOS protocol signatures.',
    category: 'ios',
    platforms: ['ios'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity check failed. Re-inspect ObjC/Swift selector cross-references and CommonCrypto calls in Mach-O.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Verify IPA/Mach-O target and iOS protocol goal.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'static_re',
        kind: 'static_re',
        label: 'iOS Mach-O / Plist / ObjC-Swift',
        role: 'static-analyst',
        prompt: 'Inspect Mach-O symbols, Info.plist URL schemes, and ObjC/Swift signing classes.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'restore_algo',
        kind: 'restore_algo',
        label: 'Protocol & Sign Restore',
        role: 'algo-restorer',
        prompt: 'Reconstruct signing and request serialization logic.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Validate reconstructed iOS signature against live capture.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Publish verified iOS signer route to Gateway.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'static_re', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'static_re', target: 'restore_algo', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'restore_algo', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'static_re',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Refine Mach-O Analysis',
      },
    ],
  }),
  buildPreset({
    id: 'wf-miniapp-wxapkg',
    name: 'MiniApp WXAPKG Decrypt & Sign',
    description:
      'Decrypt and unpack WXAPKG mini-program packages, recover JS endpoints and signing logic, and verify live parity.',
    category: 'miniapp',
    platforms: ['miniapp'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity check failed. Re-check obfuscated JS bundle chunks, request interceptors, and wx.request hooks.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Confirm WXAPKG package path, AppID, and target API endpoint.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'acquire_pkg',
        kind: 'acquire_pkg',
        label: 'WXAPKG Decrypt & Unpack',
        role: 'package-scout',
        prompt: 'Decrypt and unpack WXAPKG archive into readable JS and page configs.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'static_re',
        kind: 'static_re',
        label: 'JS Endpoint & Sign Recovery',
        role: 'static-analyst',
        prompt: 'Extract API endpoints, token derivation, and JS signing routines.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Verify reproduced mini-program request signature against live capture.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Publish verified mini-program API route to Gateway.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'acquire_pkg', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'acquire_pkg', target: 'static_re', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'static_re', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'static_re',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Refine JS Recovery',
      },
    ],
  }),
  buildPreset({
    id: 'wf-traffic-protocol-direct',
    name: 'Direct Traffic & Protocol Sign Restore',
    description:
      'Binary-free workflow starting directly from captured traffic, HAR logs, or screenshots with CryptoLab parity self-loop.',
    category: 'traffic',
    platforms: ['web', 'android', 'ios'],
    intent_kinds: ['capture_live', 'research_only'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Live parity failed. Re-test candidate hash/HMAC/AES parameter order, encoding, and timestamp windows in CryptoLab.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'preflight',
        prompt: 'Review captured flow, screenshots, and target header/body signature.',
        allow_intel: false,
        timeout_sec: 60,
      },
      {
        id: 'intel_search',
        kind: 'intel_search',
        label: 'External Intel',
        role: 'intel-scout',
        prompt: 'Look up known public protocol conventions and SDK signature schemes.',
        allow_intel: true,
        timeout_sec: 120,
      },
      {
        id: 'restore_algo',
        kind: 'restore_algo',
        label: 'CryptoLab & Sign Restore',
        role: 'algo-restorer',
        prompt: 'Hypothesize and synthesize signing algorithm from traffic evidence.',
        allow_intel: true,
        timeout_sec: 240,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Live Parity Verify',
        role: 'parity-verifier',
        prompt: 'Verify candidate signer output across multiple captured requests.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'publish_gateway',
        kind: 'publish_gateway',
        label: 'Gateway Publish',
        role: 'service-deployer',
        prompt: 'Deploy verified protocol signer into Gateway.',
        allow_intel: false,
        timeout_sec: 120,
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'intel_search', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'intel_search', target: 'restore_algo', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'restore_algo', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'verify_parity', target: 'publish_gateway', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'restore_algo',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Refine Crypto Hypothesis',
      },
    ],
  }),
  buildPreset({
    id: 'wf-full-re-writeup',
    name: 'Full RE + Automated RE Writeup',
    description:
      'End-to-end reverse engineering pipeline with static analysis, algorithm restoration, self-looping parity verification, custom prompt summary, and automated Markdown/arXiv HTML RE writeup.',
    category: 'writeup',
    platforms: ['android', 'ios', 'desktop', 'miniapp', 'web'],
    intent_kinds: ['analyze_existing', 'acquire_and_analyze', 'research_only'],
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Parity verification failed. Re-inspect decompiled code, key/salt derivation, and parameter canonicalization before regenerating the technical summary and RE writeup.',
    },
    nodes: [
      {
        id: 'intent_gate',
        kind: 'intent_gate',
        label: 'Intent Gate',
        role: 'coordinator',
        prompt: 'Validate target binary/case binding, platform alignment, and writeup scope.',
        allow_intel: false,
        timeout_sec: 30,
      },
      {
        id: 'static_re',
        kind: 'static_re',
        label: 'Static Analysis',
        role: 'static-analyst',
        prompt: 'Inspect DEX/ELF/Mach-O/PE/JS entrypoints, cryptographic primitives, and signing surfaces.',
        allow_intel: true,
        timeout_sec: 300,
      },
      {
        id: 'restore_algo',
        kind: 'restore_algo',
        label: 'Algorithm Restore',
        role: 'algo-restorer',
        prompt: 'Reconstruct a clean-room runnable signer/decoder with verifiable test vectors.',
        allow_intel: false,
        timeout_sec: 300,
      },
      {
        id: 'verify_parity',
        kind: 'verify_parity',
        label: 'Parity Verify',
        role: 'parity-verifier',
        prompt: 'Verify reconstructed signature output byte-for-byte against captured traffic samples.',
        allow_intel: false,
        timeout_sec: 180,
      },
      {
        id: 'prompt_summary',
        kind: 'prompt_node',
        label: 'Custom Prompt Summary',
        role: 'coordinator',
        prompt:
          'Summarize the reverse-engineering results for {{goal}} (target: {{target_path}}, platform: {{platform}}, iteration: {{iteration}}).\n\nUpstream stage summaries:\n{{prev_summary}}\n\nCollected artifacts:\n{{artifacts}}\n\nSelf-loop feedback:\n{{feedback}}\n\nProvide a concise protocol spec, key signing formula, verification status, and remaining gaps.',
        allow_intel: false,
        timeout_sec: 120,
        config: {
          exec_mode: 'direct_llm',
          output_format: 'markdown',
          system_prompt:
            'You are a senior reverse-engineering analyst. Distill upstream evidence into a crisp, verifiable technical specification without fabricating unobserved details.',
          require_keyword: '',
          starter_preset: 'protocol_spec',
        },
      },
      {
        id: 're_writeup',
        kind: 're_writeup',
        label: 'RE Writeup',
        role: 'coordinator',
        prompt:
          'Produce a complete, evidence-grounded RE technical report covering target fingerprint, static analysis, algorithm restoration, parity verification results, and five-layer hardening recommendations.',
        allow_intel: false,
        timeout_sec: 300,
        config: {
          format: 'both',
          include_evidence: true,
          save_to_notes: true,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'intent_gate', target: 'static_re', kind: 'forward', condition: 'always' },
      { id: 'e2', source: 'static_re', target: 'restore_algo', kind: 'forward', condition: 'always' },
      { id: 'e3', source: 'restore_algo', target: 'verify_parity', kind: 'forward', condition: 'always' },
      { id: 'e4', source: 'verify_parity', target: 'prompt_summary', kind: 'forward', condition: 'always', label: 'On Pass' },
      { id: 'e5', source: 'prompt_summary', target: 're_writeup', kind: 'forward', condition: 'always' },
      {
        id: 'e_loop',
        source: 'verify_parity',
        target: 'static_re',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Loop Back (max 3)',
      },
    ],
  }),
])

function cloneWorkflowDef(def) {
  if (!def || typeof def !== 'object') return null
  return {
    ...def,
    platforms: Array.isArray(def.platforms) ? [...def.platforms] : [],
    intent_kinds: Array.isArray(def.intent_kinds) ? [...def.intent_kinds] : [],
    loop_policy: def.loop_policy ? { ...def.loop_policy } : normalizeWorkflowLoopPolicy({}),
    nodes: Array.isArray(def.nodes)
      ? def.nodes.map((n) => ({ ...n, config: n.config ? { ...n.config } : {} }))
      : [],
    edges: Array.isArray(def.edges) ? def.edges.map((e) => ({ ...e })) : [],
  }
}

export function cloneBuiltinPresets() {
  return BUILTIN_WORKFLOW_PRESETS.map((p) => cloneWorkflowDef(p))
}

// ==================== Draft Validation & Creation Helpers ====================

/**
 * Client-side validator mirroring backend ValidateWorkflow:
 * - Non-empty name
 * - Optional safe workflow ID (no path traversal)
 * - 1..20 nodes, unique valid IDs, valid node kinds, non-empty labels
 * - Valid edge endpoints, unique edge IDs, no forward self-edge
 * - loop_policy.max_iterations in 1..50
 */
export function validateWorkflowDraft(def) {
  const errors = []
  if (!def || typeof def !== 'object') {
    return {
      valid: false,
      errors: [{ code: 'invalid_workflow', message: 'Workflow definition is required.' }],
    }
  }

  const name = String(def.name ?? '').trim()
  if (!name) {
    errors.push({ code: 'name_required', field: 'name', message: 'Workflow name is required.' })
  }

  const rawId = String(def.id ?? '').trim()
  if (rawId && !SAFE_ID_RE.test(rawId)) {
    errors.push({
      code: 'invalid_workflow_id',
      field: 'id',
      message: 'Workflow ID must contain only letters, digits, hyphens, or underscores.',
    })
  }

  const nodes = Array.isArray(def.nodes) ? def.nodes : []
  if (nodes.length < WORKFLOW_MIN_NODES) {
    errors.push({
      code: 'nodes_empty',
      field: 'nodes',
      message: 'Workflow must contain at least 1 node.',
    })
  } else if (nodes.length > WORKFLOW_MAX_NODES) {
    errors.push({
      code: 'nodes_too_many',
      field: 'nodes',
      message: `Workflow cannot exceed ${WORKFLOW_MAX_NODES} nodes.`,
    })
  }

  const seenNodeIds = new Set()
  for (const node of nodes) {
    const id = String(node?.id ?? '').trim()
    if (!id || !SAFE_ID_RE.test(id)) {
      errors.push({
        code: 'invalid_node_id',
        nodeId: id,
        message: `Node ID "${id || '(empty)'}" is invalid.`,
      })
    } else if (seenNodeIds.has(id)) {
      errors.push({
        code: 'duplicate_node_id',
        nodeId: id,
        message: `Duplicate node ID "${id}".`,
      })
    } else {
      seenNodeIds.add(id)
    }

    const kind = String(node?.kind ?? '').trim().toLowerCase()
    if (!VALID_NODE_KINDS.has(kind)) {
      errors.push({
        code: 'invalid_node_kind',
        nodeId: id,
        message: `Node "${id || '(unnamed)'}" has unsupported kind "${kind}".`,
      })
    }

    if (!String(node?.label ?? '').trim()) {
      errors.push({
        code: 'node_label_required',
        nodeId: id,
        message: `Node "${id || '(unnamed)'}" requires a non-empty label.`,
      })
    }
  }

  const edges = Array.isArray(def.edges) ? def.edges : []
  const seenEdgeIds = new Set()
  for (const edge of edges) {
    const eid = String(edge?.id ?? '').trim()
    if (!eid || !SAFE_ID_RE.test(eid)) {
      errors.push({
        code: 'invalid_edge_id',
        edgeId: eid,
        message: `Edge ID "${eid || '(empty)'}" is invalid.`,
      })
    } else if (seenEdgeIds.has(eid)) {
      errors.push({
        code: 'duplicate_edge_id',
        edgeId: eid,
        message: `Duplicate edge ID "${eid}".`,
      })
    } else {
      seenEdgeIds.add(eid)
    }

    const kind = String(edge?.kind ?? 'forward').trim().toLowerCase()
    if (!VALID_EDGE_KINDS.has(kind)) {
      errors.push({
        code: 'invalid_edge_kind',
        edgeId: eid,
        message: `Edge "${eid}" has invalid kind "${kind}".`,
      })
    }

    const src = String(edge?.source ?? '').trim()
    const dst = String(edge?.target ?? '').trim()
    if (!seenNodeIds.has(src) || !seenNodeIds.has(dst)) {
      errors.push({
        code: 'invalid_edge_endpoint',
        edgeId: eid,
        message: `Edge "${eid}" references missing node endpoint (${src || '?'} -> ${dst || '?'}).`,
      })
    } else if (kind === 'forward' && src === dst) {
      errors.push({
        code: 'forward_self_edge',
        edgeId: eid,
        message: `Forward edge "${eid}" cannot connect node "${src}" to itself.`,
      })
    }
  }

  const lp = def.loop_policy || {}
  const maxIter = Number(lp.max_iterations)
  if (
    !Number.isInteger(maxIter) ||
    maxIter < WORKFLOW_MIN_ITERATIONS ||
    maxIter > WORKFLOW_MAX_ITERATIONS
  ) {
    errors.push({
      code: 'invalid_max_iterations',
      field: 'loop_policy.max_iterations',
      message: `Max iterations must be an integer between ${WORKFLOW_MIN_ITERATIONS} and ${WORKFLOW_MAX_ITERATIONS}.`,
    })
  }

  const targetScore = Number(lp.target_score ?? 0.85)
  if (!Number.isFinite(targetScore) || targetScore <= 0 || targetScore > 1) {
    errors.push({
      code: 'invalid_target_score',
      field: 'loop_policy.target_score',
      message: 'Target confidence must be between 0.1 and 1.0.',
    })
  }

  return {
    valid: errors.length === 0,
    errors,
  }
}

export function createNodeTemplate(kind = 'static_re', existingNodes = []) {
  const meta = getNodeKindMeta(kind)
  const list = Array.isArray(existingNodes) ? existingNodes : []
  const existingIds = new Set(list.map((n) => String(n?.id || '').trim()))

  let idx = 1
  let id = `${meta.kind}_${idx}`
  while (existingIds.has(id)) {
    idx += 1
    id = `${meta.kind}_${idx}`
  }

  let x = 48
  let y = 64
  if (list.length > 0) {
    let rightmost = list[0]
    for (const node of list) {
      if ((Number(node?.x) || 0) >= (Number(rightmost?.x) || 0)) {
        rightmost = node
      }
    }
    x = snapToGrid((Number(rightmost?.x) || 0) + WORKFLOW_NODE_WIDTH + 80)
    y = snapToGrid(Number(rightmost?.y) || 64)
    // Avoid exact overlap if user inserts multiple nodes quickly
    let guard = 0
    while (
      guard < 24 &&
      list.some(
        (n) =>
          Math.abs((Number(n?.x) || 0) - x) < WORKFLOW_NODE_WIDTH * 0.6 &&
          Math.abs((Number(n?.y) || 0) - y) < WORKFLOW_NODE_HEIGHT * 0.6,
      )
    ) {
      y = snapToGrid(y + WORKFLOW_NODE_HEIGHT + 32)
      guard += 1
    }
  }

  let defaultPrompt = translate(meta.descKey)
  let defaultConfig = {}
  if (meta.kind === 'prompt_node') {
    defaultPrompt =
      'Analyze {{goal}} for {{target_path}} ({{platform}}, iteration {{iteration}}).\n\nUpstream summary:\n{{prev_summary}}\n\nArtifacts:\n{{artifacts}}\n\nFeedback:\n{{feedback}}'
    defaultConfig = {
      exec_mode: 'direct_llm',
      output_format: 'markdown',
      system_prompt: '',
      require_keyword: '',
      starter_preset: 'blank',
    }
  } else if (meta.kind === 're_writeup') {
    defaultPrompt =
      'Generate a complete, evidence-grounded RE technical report covering architecture, static/dynamic findings, algorithm restoration, and hardening recommendations.'
    defaultConfig = {
      format: 'both',
      include_evidence: true,
      save_to_notes: true,
    }
  }

  return {
    id,
    kind: meta.kind,
    label: translate(meta.labelKey),
    role: meta.role,
    prompt: defaultPrompt,
    model_override: '',
    allow_intel: meta.defaultAllowIntel,
    x,
    y,
    timeout_sec: meta.defaultTimeoutSec,
    config: defaultConfig,
  }
}

export function createEdgeTemplate(source, target, kind = 'forward', existingEdges = []) {
  const list = Array.isArray(existingEdges) ? existingEdges : []
  const edgeKind = VALID_EDGE_KINDS.has(kind) ? kind : 'forward'
  const existingIds = new Set(list.map((e) => String(e?.id || '').trim()))
  let idx = list.length + 1
  let id = `edge_${idx}`
  while (existingIds.has(id)) {
    idx += 1
    id = `edge_${idx}`
  }
  return {
    id,
    source: String(source || '').trim(),
    target: String(target || '').trim(),
    kind: edgeKind,
    condition: edgeKind === 'loop_back' ? 'on_verify_fail' : 'always',
    label: edgeKind === 'loop_back' ? 'Refine' : '',
  }
}

export function createBlankWorkflow(name = '') {
  const cleanName = String(name || '').trim() || translate('wf.dialogs.newWorkflowDefaultName')
  const id = `wf-custom-${Date.now().toString(36)}`
  const now = new Date().toISOString()

  const draft = {
    id,
    name: cleanName,
    description: 'Custom iterative reverse-engineering workflow.',
    category: 'custom',
    platforms: ['android'],
    intent_kinds: ['analyze_existing'],
    builtin: false,
    version: 1,
    loop_policy: {
      enabled: true,
      max_iterations: 3,
      target_score: 0.85,
      exit_condition: 'parity_pass',
      feedback_prompt:
        'Verification failed. Inspect failure evidence and refine analysis in the next iteration.',
    },
    nodes: [
      {
        id: 'intent_gate_1',
        kind: 'intent_gate',
        label: translate('wf.nodeKinds.intent_gate'),
        role: 'preflight',
        prompt: translate('wf.nodeKindDesc.intent_gate'),
        model_override: '',
        allow_intel: false,
        x: 0,
        y: 0,
        timeout_sec: 60,
        config: {},
      },
      {
        id: 'static_re_1',
        kind: 'static_re',
        label: translate('wf.nodeKinds.static_re'),
        role: 'static-analyst',
        prompt: translate('wf.nodeKindDesc.static_re'),
        model_override: '',
        allow_intel: true,
        x: 0,
        y: 0,
        timeout_sec: 240,
        config: {},
      },
      {
        id: 'restore_algo_1',
        kind: 'restore_algo',
        label: translate('wf.nodeKinds.restore_algo'),
        role: 'algo-restorer',
        prompt: translate('wf.nodeKindDesc.restore_algo'),
        model_override: '',
        allow_intel: true,
        x: 0,
        y: 0,
        timeout_sec: 240,
        config: {},
      },
      {
        id: 'verify_parity_1',
        kind: 'verify_parity',
        label: translate('wf.nodeKinds.verify_parity'),
        role: 'parity-verifier',
        prompt: translate('wf.nodeKindDesc.verify_parity'),
        model_override: '',
        allow_intel: false,
        x: 0,
        y: 0,
        timeout_sec: 180,
        config: {},
      },
    ],
    edges: [
      { id: 'edge_1', source: 'intent_gate_1', target: 'static_re_1', kind: 'forward', condition: 'always', label: '' },
      { id: 'edge_2', source: 'static_re_1', target: 'restore_algo_1', kind: 'forward', condition: 'always', label: '' },
      { id: 'edge_3', source: 'restore_algo_1', target: 'verify_parity_1', kind: 'forward', condition: 'always', label: '' },
      {
        id: 'edge_loop_1',
        source: 'verify_parity_1',
        target: 'static_re_1',
        kind: 'loop_back',
        condition: 'on_verify_fail',
        label: 'Refine',
      },
    ],
    created_at: now,
    updated_at: now,
  }

  return autoLayoutWorkflow(draft)
}

// ==================== Run Progress & List Helpers ====================

function parseIsoTime(ts) {
  if (!ts) return 0
  const ms = Date.parse(ts)
  return Number.isFinite(ms) ? ms : 0
}

function compareRuns(a, b) {
  const aActive = ACTIVE_RUN_STATUSES.has(a?.status) ? 1 : 0
  const bActive = ACTIVE_RUN_STATUSES.has(b?.status) ? 1 : 0
  if (aActive !== bActive) return bActive - aActive
  const aTime = Math.max(parseIsoTime(a?.updated_at), parseIsoTime(a?.started_at))
  const bTime = Math.max(parseIsoTime(b?.updated_at), parseIsoTime(b?.started_at))
  if (aTime !== bTime) return bTime - aTime
  return String(b?.id || '').localeCompare(String(a?.id || ''))
}

/**
 * Immutably upsert a WorkflowRun into a run list, prioritizing active runs then newest.
 */
export function upsertWorkflowRun(list, run) {
  const norm = normalizeWorkflowRun(run)
  const safeList = Array.isArray(list) ? list : []
  if (!norm) return [...safeList]

  const filtered = safeList.filter((item) => item && item.id !== norm.id)
  return [norm, ...filtered].sort(compareRuns)
}

/**
 * Summarize run metrics for MetricStrip and live progress indicators.
 */
export function summarizeRunProgress(run, def = null) {
  const nodes = Array.isArray(def?.nodes) ? def.nodes : []
  const nodeStates = run?.node_states && typeof run.node_states === 'object' ? run.node_states : {}
  const stateIds = Object.keys(nodeStates)
  const totalNodes = nodes.length > 0 ? nodes.length : stateIds.length

  let passedCount = 0
  let failedCount = 0
  let runningCount = 0
  let loopingCount = 0
  let skippedCount = 0

  const inspectIds = nodes.length > 0 ? nodes.map((n) => n.id) : stateIds
  for (const id of inspectIds) {
    const st = nodeStates[id]?.status || 'pending'
    if (st === 'passed') passedCount += 1
    else if (st === 'failed') failedCount += 1
    else if (st === 'running') runningCount += 1
    else if (st === 'looping') loopingCount += 1
    else if (st === 'skipped') skippedCount += 1
  }

  const pendingCount = Math.max(
    0,
    totalNodes - passedCount - failedCount - runningCount - loopingCount - skippedCount,
  )
  const progressPct = totalNodes > 0 ? Math.round(((passedCount + skippedCount) / totalNodes) * 100) : 0

  if (!run) {
    return {
      status: 'idle',
      statusTone: 'neutral',
      currentIteration: 0,
      maxIterations: def?.loop_policy?.max_iterations ?? 3,
      passedCount: 0,
      failedCount: 0,
      runningCount: 0,
      loopingCount: 0,
      skippedCount: 0,
      pendingCount: totalNodes,
      totalNodes,
      progressPct: 0,
      goalAchieved: false,
      goalStatus: 'pending',
      goalTone: 'neutral',
      loopCount: 0,
      isActive: false,
    }
  }

  const status = run.status || 'running'
  const statusTone =
    status === 'completed'
      ? run.goal_achieved
        ? 'success'
        : 'info'
      : status === 'looping'
        ? 'warning'
        : status === 'running'
          ? 'accent'
          : status === 'failed'
            ? 'danger'
            : status === 'cancelled'
              ? 'warning'
              : 'neutral'

  let goalStatus = 'pending'
  let goalTone = 'neutral'
  if (run.goal_achieved) {
    goalStatus = 'achieved'
    goalTone = 'success'
  } else if (status === 'looping') {
    goalStatus = 'iterating'
    goalTone = 'warning'
  } else if (status === 'failed' || status === 'cancelled') {
    goalStatus = 'failed'
    goalTone = 'danger'
  }

  return {
    status,
    statusTone,
    currentIteration: run.current_iteration || 1,
    maxIterations: run.max_iterations || def?.loop_policy?.max_iterations || 3,
    passedCount,
    failedCount,
    runningCount,
    loopingCount,
    skippedCount,
    pendingCount,
    totalNodes,
    progressPct,
    goalAchieved: Boolean(run.goal_achieved),
    goalStatus,
    goalTone,
    loopCount: Array.isArray(run.iterations) ? run.iterations.length : 0,
    isActive: ACTIVE_RUN_STATUSES.has(status),
  }
}

// ==================== Platform-Aware Intent Detection & Router Fallback ====================

const NEGATED_BINARY_PHRASES = Object.freeze([
  '没有安装包',
  '无安装包',
  '不提供安装包',
  '没有apk',
  '无apk',
  '不分析apk',
  '不拆包',
  'without apk',
  'no apk',
  'without binary',
  'no binary',
  'without package',
  'no package',
  'binary-free',
  'binary free',
])

function stripNegatedBinaryPhrases(lowText) {
  let out = String(lowText || '')
  for (const phrase of NEGATED_BINARY_PHRASES) {
    if (out.includes(phrase)) {
      out = out.split(phrase).join(' ')
    }
  }
  return out
}

export function normalizeDetectedPlatform(raw = '') {
  const clean = String(raw || '').trim().toLowerCase()
  if (!clean) return ''
  switch (clean) {
    case 'android':
    case 'apk':
    case 'xapk':
    case 'apks':
    case 'aab':
      return 'android'
    case 'ios':
    case 'ipa':
    case 'iphone':
    case 'ipad':
    case 'mach-o':
    case 'macho':
      return 'ios'
    case 'windows':
    case 'win':
    case 'win32':
    case 'win64':
    case 'pe':
    case 'exe':
    case 'msi':
    case 'dll':
      return 'windows'
    case 'macos':
    case 'mac':
    case 'osx':
    case 'darwin':
    case 'dmg':
    case 'pkg':
      return 'macos'
    case 'desktop':
    case 'electron':
    case 'asar':
    case 'pc':
    case 'linux':
    case 'tauri':
    case 'cef':
      return 'desktop'
    case 'miniapp':
    case 'mini-app':
    case 'miniprogram':
    case 'wxapkg':
    case 'wechat-miniapp':
      return 'miniapp'
    case 'web':
    case 'h5':
    case 'har':
    case 'browser':
    case 'http':
    case 'https':
    case 'traffic':
      return 'web'
    default:
      return ''
  }
}

function inferDetectedPlatformFromPath(rawPath = '') {
  const clean = String(rawPath || '').trim().toLowerCase()
  if (!clean) return ''
  if (/\.wxapkg(?:$|[?#])/.test(clean)) return 'miniapp'
  if (/\.(?:ipa|app\.zip)(?:$|[?#])/.test(clean)) return 'ios'
  if (/\.(?:exe|msi|dll|pdb|sys)(?:$|[?#])/.test(clean)) return 'windows'
  if (/\.(?:dmg|pkg|dylib)(?:$|[?#])/.test(clean) || /\.app(?:\/|$|[?#])/.test(clean)) return 'macos'
  if (/\.(?:asar|appimage|deb|rpm)(?:$|[?#])/.test(clean)) return 'desktop'
  if (/\.(?:apk|xapk|apks|aab|dex|smali)(?:$|[?#])/.test(clean)) return 'android'
  if (/\.(?:har|pcap|pcapng|saz)(?:$|[?#])/.test(clean)) return 'web'
  return ''
}

function isDesktopPlatformFamily(plat) {
  return plat === 'windows' || plat === 'macos' || plat === 'desktop'
}

/**
 * Pure platform detector combining explicit EN/ZH intent cues, file extensions,
 * bound target path, and fallback platform into a canonical platform tag:
 * `'android' | 'ios' | 'windows' | 'macos' | 'desktop' | 'miniapp' | 'web' | ''`
 */
export function detectPlatformFromIntent(goal = '', targetPath = '', fallbackPlatform = '') {
  const rawGoal = String(goal || '').trim()
  const urlRe = /https?:\/\/[^\s<>'"`)\]},;，。！？、）】》」』]+/gi
  const rawUrls = rawGoal ? rawGoal.match(urlRe) || [] : []
  const rawNoUrls = rawGoal ? rawGoal.replace(urlRe, ' ') : ''
  const lowGoalNoUrls = rawNoUrls.toLowerCase()
  const goalNoNeg = stripNegatedBinaryPhrases(lowGoalNoUrls)

  // 1. Explicit goal cues take highest priority so switching intent immediately re-routes
  if (rawGoal) {
    // MiniApp cues (checked before generic WeChat / Android mentions)
    if (
      /\.wxapkg(?:$|[/?#"'`)\]},;\s])/i.test(lowGoalNoUrls) ||
      /\b(?:wxapkg|miniapp|mini-app|miniprogram|wechat\s+mini)\b/i.test(lowGoalNoUrls) ||
      /(?:小程序|微信小游戏|app-service\.js)/i.test(rawNoUrls)
    ) {
      return 'miniapp'
    }

    // Windows PE / executable cues
    if (
      /\.(?:exe|msi|dll|pdb)(?:$|[/?#"'`)\]},;\s])/i.test(goalNoNeg) ||
      /\b(?:windows|win32|win64|exe|msi|dll|pe32|pe64|pe|x64dbg|windbg|winapi)\b/i.test(goalNoNeg) ||
      /(?:windows端|windows版|windows客户端|win端|win版|win客户端|pe文件)/i.test(rawNoUrls)
    ) {
      return 'windows'
    }

    // macOS cues (avoid matching "hmac", "macro", "machine")
    if (
      /\.(?:dmg|pkg|dylib)(?:$|[/?#"'`)\]},;\s])/i.test(goalNoNeg) ||
      /(?:^|[\s"'`(/\\])[a-z0-9_-]+\.app(?:$|[\s/?#"'`)\]},;])/i.test(goalNoNeg) ||
      /\b(?:macos|mac\s*os|osx|os\s*x|darwin|macbook|dmg|dylib|cocoa|appkit|codesign|otool)\b/i.test(goalNoNeg) ||
      /\bmac\s+(?:client|app|binary|desktop)\b/i.test(goalNoNeg) ||
      /(?:mac端|mac版|mac客户端|mac应用|mac电脑|苹果电脑|macos端|macos版)/i.test(rawNoUrls)
    ) {
      return 'macos'
    }

    // Generic Desktop / Electron / ASAR cues
    if (
      /\.(?:asar|appimage|deb|rpm)(?:$|[/?#"'`)\]},;\s])/i.test(goalNoNeg) ||
      /\b(?:electron|asar|desktop|tauri|cef|pc\s*client)\b/i.test(goalNoNeg) ||
      /(?:桌面端|桌面版|桌面应用|桌面客户端|电脑端|电脑版|pc端|pc客户端|pc版)/i.test(rawNoUrls)
    ) {
      return 'desktop'
    }

    // iOS cues
    if (
      /\.ipa(?:$|[/?#"'`)\]},;\s])/i.test(goalNoNeg) ||
      /\b(?:ios|ipa|iphone|ipad|mach-o|macho|objc|objective-c|swift|jailbreak)\b/i.test(goalNoNeg) ||
      /(?:苹果端|苹果版|苹果手机|info\.plist|ios端|ios版|ios客户端)/i.test(rawNoUrls)
    ) {
      return 'ios'
    }

    // Android cues (avoid matching English word "so")
    if (
      /\.(?:apk|xapk|apks|aab|dex|smali)(?:$|[/?#"'`)\]},;\s])/i.test(goalNoNeg) ||
      /\blib[a-z0-9_.-]+\.so\b/i.test(goalNoNeg) ||
      /\b(?:android|apk|xapk|apks|aab|dex|jadx|smali|jni|adb|unidbg)\b/i.test(goalNoNeg) ||
      /(?:安卓|android端|android版|apk包|so文件|so层|so混淆)/i.test(goalNoNeg)
    ) {
      return 'android'
    }

    // Web / H5 / Binary-free traffic cues (tested against URL-stripped text so hostnames like web.example.com do not match)
    if (
      /\.(?:har|pcap|pcapng|saz)(?:$|[/?#"'`)\]},;\s])/i.test(lowGoalNoUrls) ||
      /\b(?:web|h5|browser|webapp|har|pcap|charles|mitm|burp|curl|webpack|website|binary-free)\b/i.test(lowGoalNoUrls) ||
      /(?:网页版|网页端|网页应用|浏览器|h5页面|h5端|前端js|纯流量|只有流量|只有截图|抓包|流量|无安装包|没有安装包)/i.test(rawNoUrls)
    ) {
      return 'web'
    }

    // Check embedded download URLs for package file extensions (aligned with Go router)
    for (const rawUrl of rawUrls) {
      const cleaned = rawUrl.replace(/[.,;:!?)\]}>"']+$/, '')
      let urlPath = cleaned
      try {
        urlPath = new URL(cleaned).pathname || ''
      } catch (_) {}
      const urlPlat = inferDetectedPlatformFromPath(urlPath)
      if (urlPlat) return urlPlat
    }
  }

  // 2. Bound target file extension
  const pathPlatform = inferDetectedPlatformFromPath(targetPath)
  if (pathPlatform) return pathPlatform

  // 3. Fallback platform
  return normalizeDetectedPlatform(fallbackPlatform)
}

export function recommendWorkflowsFallback(defs, req = {}) {
  const list = Array.isArray(defs) && defs.length > 0 ? defs : BUILTIN_WORKFLOW_PRESETS
  const intentKind = String(req.intent_kind ?? req.intentKind ?? '').trim().toLowerCase()
  const targetPath = String(req.target_path ?? req.targetPath ?? '').trim()
  const rawGoal = String(req.goal ?? '').trim()
  const goal = rawGoal.toLowerCase()
  const hasHardening = Boolean(req.has_hardening ?? req.hasHardening ?? false)

  const detectedPlatform = detectPlatformFromIntent(rawGoal, targetPath, req.platform)

  const writeupCue =
    /(writeup|write-up|arxiv|报告|文档|论文|总结报告|技术报告|分析报告|逆向报告)/i.test(goal)
  const hardenedCue =
    hasHardening ||
    /(加固|脱壳|vmp|ollvm|frida|unidbg|qiling|hook|壳|反调试|so混淆|packed|hardened)/i.test(goal)
  const desktopCue = isDesktopPlatformFamily(detectedPlatform)
  const iosCue = detectedPlatform === 'ios'
  const miniappCue = detectedPlatform === 'miniapp'
  const androidCue = detectedPlatform === 'android'
  const trafficCue =
    detectedPlatform === 'web' ||
    intentKind === 'capture_live' ||
    (!desktopCue &&
      !iosCue &&
      !miniappCue &&
      !androidCue &&
      /(流量|截图|抓包|har|pcap|curl|http)/i.test(goal))

  const scored = list.map((def) => {
    let score = 15
    const reasons = []
    const defPlatforms = Array.isArray(def.platforms)
      ? def.platforms.map((p) => String(p || '').trim().toLowerCase()).filter(Boolean)
      : []

    const loopCapable =
      Boolean(def.loop_policy?.enabled) &&
      Array.isArray(def.edges) &&
      def.edges.some((e) => e.kind === 'loop_back')
    if (loopCapable) {
      score += 5
    }

    // 1. Strict platform-first alignment (penalize mismatched platforms just like Go router.go)
    if (detectedPlatform) {
      const exactMatch = defPlatforms.includes(detectedPlatform)
      const desktopFamilyMatch =
        !exactMatch &&
        isDesktopPlatformFamily(detectedPlatform) &&
        defPlatforms.some(isDesktopPlatformFamily)
      const isSpecialized = defPlatforms.length > 0 && defPlatforms.length <= 2

      if (exactMatch) {
        score += isSpecialized ? 35 : 25
        reasons.push(`Matches ${detectedPlatform}`)
      } else if (desktopFamilyMatch) {
        score += isSpecialized ? 35 : 22
        reasons.push(`Matches desktop family (${detectedPlatform})`)
      } else if (!(trafficCue && def.category === 'traffic')) {
        score -= 25
      }
    }

    // 2. Intent alignment
    if (intentKind && Array.isArray(def.intent_kinds) && def.intent_kinds.includes(intentKind)) {
      score += 15
      reasons.push(`Supports ${intentKind}`)
    }

    // 3. Domain-specific boosts
    if (
      writeupCue &&
      (def.id === 'wf-full-re-writeup' ||
        def.category === 'writeup' ||
        (Array.isArray(def.nodes) && def.nodes.some((n) => n.kind === 're_writeup')))
    ) {
      score += 55
      reasons.push('Automated RE writeup / report generation cues')
    } else if (!writeupCue && desktopCue && (def.id === 'wf-desktop-pe-asar' || def.category === 'desktop')) {
      score += 45
      reasons.push('Desktop PE / macOS / Electron ASAR cues')
    } else if (!writeupCue && iosCue && (def.id === 'wf-ios-macho-protocol' || def.category === 'ios')) {
      score += 45
      reasons.push('iOS IPA / Mach-O protocol cues')
    } else if (!writeupCue && miniappCue && (def.id === 'wf-miniapp-wxapkg' || def.category === 'miniapp')) {
      score += 45
      reasons.push('MiniApp WXAPKG cues')
    } else if (!writeupCue && trafficCue && (def.id === 'wf-traffic-protocol-direct' || def.category === 'traffic')) {
      score += 45
      reasons.push('Direct Web / traffic protocol cues')
    } else if (
      !writeupCue &&
      hardenedCue &&
      !desktopCue &&
      !iosCue &&
      !miniappCue &&
      !trafficCue &&
      def.id === 'wf-android-hardened-hybrid'
    ) {
      score += 45
      reasons.push('Hardening / dynamic-emulation cues')
    } else if (
      !writeupCue &&
      !desktopCue &&
      !iosCue &&
      !miniappCue &&
      !trafficCue &&
      !hardenedCue &&
      def.id === 'wf-android-oneshot-sign'
    ) {
      score += 30
      reasons.push('Default Android one-shot workflow')
    }

    const rawScore = score
    const clampedScore = Math.max(0, Math.min(100, Math.round(rawScore)))

    return {
      rawScore,
      rec: {
        workflow_id: def.id,
        workflow_name: def.name,
        description: def.description,
        reason: reasons.join('; ') || 'General workflow match',
        score: clampedScore,
        loop_capable: loopCapable,
        node_count: Array.isArray(def.nodes) ? def.nodes.length : 0,
        platforms: [...defPlatforms],
        builtin: Boolean(def.builtin),
      },
    }
  })

  return scored
    .sort(
      (a, b) =>
        b.rawScore - a.rawScore ||
        Number(b.rec.builtin) - Number(a.rec.builtin) ||
        a.rec.workflow_id.localeCompare(b.rec.workflow_id),
    )
    .map((entry) => entry.rec)
}

// ==================== JSON Export / Import Helpers ====================

export function serializeWorkflowForExport(def) {
  const norm = normalizeWorkflowDef(def)
  if (!norm) return '{}'
  return JSON.stringify(norm, null, 2)
}

export function parseImportedWorkflowJson(rawText, existingDefs = []) {
  let parsed
  try {
    parsed = JSON.parse(String(rawText || ''))
  } catch (err) {
    throw new Error(`Invalid JSON: ${err?.message || String(err)}`)
  }
  const norm = normalizeWorkflowDef(parsed)
  if (!norm) {
    throw new Error('JSON does not contain a valid workflow object.')
  }

  const existingIds = new Set((Array.isArray(existingDefs) ? existingDefs : []).map((d) => d?.id))
  const builtinIds = new Set(BUILTIN_WORKFLOW_PRESETS.map((p) => p.id))
  let nextId = norm.id && SAFE_ID_RE.test(norm.id) ? norm.id : sanitizeSafeId(norm.name, 'wf-import')
  if (builtinIds.has(nextId) || existingIds.has(nextId)) {
    nextId = `${nextId.slice(0, 44)}-${Date.now().toString(36)}`
  }

  let candidate = {
    ...norm,
    id: nextId,
    builtin: false,
    updated_at: new Date().toISOString(),
  }

  // Auto-layout if imported nodes have all zero coordinates
  const allZero =
    candidate.nodes.length > 1 &&
    candidate.nodes.every((n) => (Number(n.x) || 0) === 0 && (Number(n.y) || 0) === 0)
  if (allZero) {
    candidate = autoLayoutWorkflow(candidate)
  }

  const validation = validateWorkflowDraft(candidate)
  if (!validation.valid) {
    throw new Error(validation.errors[0]?.message || 'Imported workflow failed validation.')
  }
  return candidate
}

// ==================== Reactive Svelte Stores ====================

export const workflows = writable(cloneBuiltinPresets())
export const activeWorkflowId = writable(BUILTIN_WORKFLOW_PRESETS[0].id)
export const workflowRuns = writable([])
export const activeWorkflowRun = writable(null)
export const workflowStudioMode = writable('live') // 'live' | 'builder'
export const workflowStudioOpen = writable(false)
export const workflowLoading = writable(false)
export const workflowRecommendations = writable([])

export const activeWorkflow = derived([workflows, activeWorkflowId], ([$workflows, $id]) => {
  const list = Array.isArray($workflows) ? $workflows : []
  return list.find((w) => w.id === $id) || list[0] || null
})

export const builtinWorkflows = derived(workflows, ($workflows) =>
  (Array.isArray($workflows) ? $workflows : []).filter((w) => Boolean(w?.builtin)),
)

export const customWorkflows = derived(workflows, ($workflows) =>
  (Array.isArray($workflows) ? $workflows : []).filter((w) => !w?.builtin),
)

export function openWorkflowStudio({ mode = '', workflowId = '', runId = '' } = {}) {
  if (mode === 'live' || mode === 'builder') {
    workflowStudioMode.set(mode)
  }
  const cleanWfId = String(workflowId || '').trim()
  if (cleanWfId) {
    activeWorkflowId.set(cleanWfId)
  }
  const cleanRunId = String(runId || '').trim()
  if (cleanRunId) {
    const existing = get(workflowRuns).find((r) => r.id === cleanRunId)
    if (existing) {
      activeWorkflowRun.set(existing)
    } else {
      void getWorkflowRun(cleanRunId)
    }
  }
  workflowStudioOpen.set(true)
  navigate('workflows')
}

export function hasStartWorkflowRunRpc(apiOverride = null) {
  const api = appApi(apiOverride)
  return typeof api?.StartWorkflowRun === 'function'
}

// ==================== Ref-Counted Wails Event Listener ====================

function appApi(apiOverride = null) {
  if (apiOverride && typeof apiOverride === 'object') return apiOverride
  if (typeof globalThis?.window === 'undefined') return null
  return globalThis.window?.go?.wailsgui?.App || null
}

function runtimeApi(runtimeOverride = null) {
  if (runtimeOverride && typeof runtimeOverride === 'object') return runtimeOverride
  if (typeof globalThis?.window === 'undefined') return null
  return globalThis.window?.runtime || null
}

const runtimeListenerMap = new WeakMap()

/**
 * Ref-counted Wails 'workflow:run-event' subscriber.
 * Shares a single EventsOn subscription per Wails runtime instance and tears it down
 * only when the final subscriber unsubscribes.
 */
export function initWorkflowListeners(onEvent = null, runtimeOverride = null) {
  const rt = runtimeApi(runtimeOverride)
  if (!rt || typeof rt.EventsOn !== 'function') {
    return () => {}
  }

  let entry = runtimeListenerMap.get(rt)
  if (!entry) {
    const subscribers = new Set()
    const off = rt.EventsOn(WORKFLOW_RUN_EVENT, (rawEv) => {
      if (!rawEv || typeof rawEv !== 'object') return
      const type = String(rawEv.type ?? rawEv.Type ?? '').trim()
      const run = normalizeWorkflowRun(rawEv.run ?? rawEv.Run)
      const nodeId = String(rawEv.node_id ?? rawEv.nodeId ?? rawEv.NodeID ?? '').trim()
      const message = String(rawEv.message ?? rawEv.Message ?? '')
      const timestamp = String(rawEv.timestamp ?? rawEv.Timestamp ?? '').trim()
      const rawLogEntry = rawEv.log ?? rawEv.Log ?? null

      if (run) {
        workflowRuns.update((list) => upsertWorkflowRun(list, run))
        const currentActive = get(activeWorkflowRun)
        if (!currentActive || currentActive.id === run.id || type === 'run_started') {
          activeWorkflowRun.set(run)
        }
      } else if (type === 'node_log' && nodeId) {
        const logEntry = normalizeWorkflowNodeLog(
          rawLogEntry || {
            timestamp,
            level: rawEv.level ?? rawEv.Level ?? 'info',
            source: rawEv.source ?? rawEv.Source ?? '',
            iteration: rawEv.iteration ?? rawEv.Iteration ?? 0,
            message,
          },
        )
        const targetRunId = String(rawEv.run_id ?? rawEv.runId ?? rawEv.RunID ?? '').trim()
        if (logEntry) {
          const appendLogToRun = (existing) => {
            if (!existing || (targetRunId && existing.id !== targetRunId)) return existing
            const prevState = existing.node_states?.[nodeId] || {
              node_id: nodeId,
              status: 'running',
              iteration: logEntry.iteration || existing.current_iteration || 1,
              started_at: '',
              ended_at: '',
              duration_ms: 0,
              summary: '',
              error: '',
              evidence_count: 0,
              artifacts: [],
              reflection: '',
              swarm_lane_id: '',
              logs: [],
            }
            const nextLogs = [...(Array.isArray(prevState.logs) ? prevState.logs : []), logEntry]
            return {
              ...existing,
              node_states: {
                ...(existing.node_states || {}),
                [nodeId]: { ...prevState, logs: nextLogs },
              },
            }
          }
          workflowRuns.update((list) => list.map(appendLogToRun))
          activeWorkflowRun.update(appendLogToRun)
        }
      }

      const payload = { type, run, node_id: nodeId, message, timestamp }
      for (const cb of [...subscribers]) {
        if (typeof cb === 'function') {
          cb(payload)
        }
      }
    })
    entry = {
      subscribers,
      off: typeof off === 'function' ? off : () => {},
    }
    runtimeListenerMap.set(rt, entry)
  }

  const token = typeof onEvent === 'function' ? onEvent : () => {}
  entry.subscribers.add(token)

  let active = true
  return () => {
    if (!active) return
    active = false
    entry.subscribers.delete(token)
    if (entry.subscribers.size === 0) {
      runtimeListenerMap.delete(rt)
      entry.off()
    }
  }
}

// ==================== Frozen Backend RPC Wrappers (12 RPCs) ====================

function upsertWorkflowDefInStore(def) {
  const norm = normalizeWorkflowDef(def)
  if (!norm) return null
  workflows.update((list) => {
    const safe = Array.isArray(list) ? list : []
    const idx = safe.findIndex((item) => item.id === norm.id)
    if (idx >= 0) {
      const next = [...safe]
      next[idx] = norm
      return next
    }
    return [...safe, norm]
  })
  return norm
}

export async function listWorkflows(apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.ListWorkflows !== 'function') {
    const current = get(workflows)
    if (!Array.isArray(current) || current.length === 0) {
      const fallback = cloneBuiltinPresets()
      workflows.set(fallback)
      return fallback
    }
    return current
  }

  workflowLoading.set(true)
  try {
    const raw = await api.ListWorkflows()
    const normalized = Array.isArray(raw)
      ? raw.map((item) => normalizeWorkflowDef(item)).filter(Boolean)
      : []
    const finalList = normalized.length > 0 ? normalized : cloneBuiltinPresets()
    workflows.set(finalList)
    const curId = get(activeWorkflowId)
    if (!curId || !finalList.some((w) => w.id === curId)) {
      activeWorkflowId.set(finalList[0].id)
    }
    return finalList
  } finally {
    workflowLoading.set(false)
  }
}

export async function getWorkflow(id, apiOverride = null) {
  const cleanId = String(id || '').trim()
  if (!cleanId) return null
  const api = appApi(apiOverride)
  if (typeof api?.GetWorkflow === 'function') {
    const raw = await api.GetWorkflow(cleanId)
    const norm = normalizeWorkflowDef(raw)
    if (norm) {
      upsertWorkflowDefInStore(norm)
      return norm
    }
    return null
  }
  return get(workflows).find((w) => w.id === cleanId) || null
}

export async function saveWorkflow(def, apiOverride = null) {
  const norm = normalizeWorkflowDef(def)
  const validation = validateWorkflowDraft(norm)
  if (!validation.valid) {
    throw new Error(validation.errors[0]?.message || 'Workflow validation failed.')
  }

  const api = appApi(apiOverride)
  if (typeof api?.SaveWorkflow === 'function') {
    const savedRaw = await api.SaveWorkflow(norm)
    const saved = normalizeWorkflowDef(savedRaw) || norm
    upsertWorkflowDefInStore(saved)
    activeWorkflowId.set(saved.id)
    return saved
  }

  // Client fallback when Wails RPC is absent
  const now = new Date().toISOString()
  const isBuiltinOverride = Boolean(norm.builtin)
  const nextId =
    !norm.id || isBuiltinOverride
      ? sanitizeSafeId(`${norm.name || 'custom'}-${Date.now().toString(36)}`, 'wf-custom')
      : norm.id
  const saved = {
    ...norm,
    id: nextId,
    builtin: false,
    version: (norm.version || 1) + 1,
    created_at: norm.created_at || now,
    updated_at: now,
  }
  upsertWorkflowDefInStore(saved)
  activeWorkflowId.set(saved.id)
  return saved
}

export async function cloneWorkflow(id, newName = '', apiOverride = null) {
  const cleanId = String(id || '').trim()
  if (!cleanId) throw new Error('Workflow ID is required to clone.')
  const cleanName = String(newName || '').trim()

  const api = appApi(apiOverride)
  if (typeof api?.CloneWorkflow === 'function') {
    const clonedRaw = await api.CloneWorkflow(cleanId, cleanName)
    const cloned = normalizeWorkflowDef(clonedRaw)
    if (cloned) {
      upsertWorkflowDefInStore(cloned)
      activeWorkflowId.set(cloned.id)
    }
    return cloned
  }

  const source = get(workflows).find((w) => w.id === cleanId)
  if (!source) throw new Error(`Workflow "${cleanId}" not found.`)
  const now = new Date().toISOString()
  const copy = {
    ...cloneWorkflowDef(source),
    id: `wf-custom-${Date.now().toString(36)}`,
    name: cleanName || `${source.name}${translate('wf.dialogs.cloneSuffix')}`,
    builtin: false,
    version: 1,
    created_at: now,
    updated_at: now,
  }
  upsertWorkflowDefInStore(copy)
  activeWorkflowId.set(copy.id)
  return copy
}

export async function deleteWorkflow(id, apiOverride = null) {
  const cleanId = String(id || '').trim()
  if (!cleanId) return false
  const target = get(workflows).find((w) => w.id === cleanId)
  if (target?.builtin) {
    throw new Error('Built-in preset workflows cannot be deleted.')
  }

  const api = appApi(apiOverride)
  if (typeof api?.DeleteWorkflow === 'function') {
    await api.DeleteWorkflow(cleanId)
  }

  workflows.update((list) => list.filter((w) => w.id !== cleanId))
  if (get(activeWorkflowId) === cleanId) {
    const remaining = get(workflows)
    activeWorkflowId.set(remaining[0]?.id || '')
  }
  return true
}

export async function recommendWorkflowsForIntent(req = {}, apiOverride = null) {
  const payload = {
    intent_kind: String(req.intent_kind ?? req.intentKind ?? '').trim(),
    platform: String(req.platform ?? '').trim().toLowerCase(),
    target_path: String(req.target_path ?? req.targetPath ?? '').trim(),
    goal: String(req.goal ?? '').trim(),
    has_hardening: Boolean(req.has_hardening ?? req.hasHardening ?? false),
  }

  const api = appApi(apiOverride)
  if (typeof api?.RecommendWorkflowsForIntent === 'function') {
    const raw = await api.RecommendWorkflowsForIntent(payload)
    const normalized = Array.isArray(raw)
      ? raw.map((item) => normalizeWorkflowRecommendation(item)).filter(Boolean)
      : []
    workflowRecommendations.set(normalized)
    return normalized
  }

  const fallback = recommendWorkflowsFallback(get(workflows), payload)
  workflowRecommendations.set(fallback)
  return fallback
}

export async function startWorkflowRun(req = {}, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.StartWorkflowRun !== 'function') {
    throw new Error('StartWorkflowRun backend RPC is unavailable.')
  }

  const payload = {
    workflow_id: String(req.workflow_id ?? req.workflowId ?? get(activeWorkflowId) ?? '').trim(),
    goal: String(req.goal ?? '').trim(),
    platform: String(req.platform ?? '').trim().toLowerCase(),
    case_id: String(req.case_id ?? req.caseId ?? '').trim(),
    package_id: String(req.package_id ?? req.packageId ?? '').trim(),
    target_path: String(req.target_path ?? req.targetPath ?? '').trim(),
    target_apk: String(req.target_apk ?? req.targetApk ?? '').trim(),
    device_serial: String(req.device_serial ?? req.deviceSerial ?? '').trim(),
    max_iterations:
      Number(req.max_iterations ?? req.maxIterations) > 0
        ? Math.round(
            clampNumber(
              req.max_iterations ?? req.maxIterations,
              WORKFLOW_MIN_ITERATIONS,
              WORKFLOW_MAX_ITERATIONS,
              3,
            ),
          )
        : 0,
    unbind_stale_target: Boolean(req.unbind_stale_target ?? req.unbindStaleTarget ?? false),
    create_fresh_case: Boolean(req.create_fresh_case ?? req.createFreshCase ?? false),
    fresh_case_name: String(req.fresh_case_name ?? req.freshCaseName ?? '').trim(),
  }
  if (req.allow_intel !== undefined || req.allowIntel !== undefined) {
    payload.allow_intel = Boolean(req.allow_intel ?? req.allowIntel)
  }
  if (Array.isArray(req.context_images) && req.context_images.length > 0) {
    payload.context_images = req.context_images
  }

  const raw = await api.StartWorkflowRun(payload)
  const run = normalizeWorkflowRun(raw)
  if (run) {
    workflowRuns.update((list) => upsertWorkflowRun(list, run))
    activeWorkflowRun.set(run)
  }
  return run
}

export async function getWorkflowRun(runID, apiOverride = null) {
  const cleanId = String(runID || '').trim()
  if (!cleanId) return null
  const api = appApi(apiOverride)
  if (typeof api?.GetWorkflowRun === 'function') {
    const raw = await api.GetWorkflowRun(cleanId)
    const run = normalizeWorkflowRun(raw)
    if (run) {
      workflowRuns.update((list) => upsertWorkflowRun(list, run))
      if (!get(activeWorkflowRun) || get(activeWorkflowRun)?.id === run.id) {
        activeWorkflowRun.set(run)
      }
    }
    return run
  }
  return get(workflowRuns).find((r) => r.id === cleanId) || null
}

export async function listWorkflowRuns(limit = 30, apiOverride = null) {
  const safeLimit = Math.round(clampNumber(limit, 1, 200, 30))
  const api = appApi(apiOverride)
  if (typeof api?.ListWorkflowRuns !== 'function') {
    return get(workflowRuns)
  }
  const raw = await api.ListWorkflowRuns(safeLimit)
  const normalized = Array.isArray(raw)
    ? raw.map((item) => normalizeWorkflowRun(item)).filter(Boolean).sort(compareRuns)
    : []
  workflowRuns.set(normalized)
  const current = get(activeWorkflowRun)
  if (current) {
    const refreshed = normalized.find((r) => r.id === current.id)
    if (refreshed) activeWorkflowRun.set(refreshed)
  } else if (normalized.length > 0) {
    activeWorkflowRun.set(normalized[0])
  }
  return normalized
}

export async function cancelWorkflowRun(runID, apiOverride = null) {
  const cleanId = String(runID || '').trim()
  if (!cleanId) return false
  const api = appApi(apiOverride)
  if (typeof api?.CancelWorkflowRun !== 'function') {
    throw new Error('CancelWorkflowRun backend RPC is unavailable.')
  }
  const res = await api.CancelWorkflowRun(cleanId)
  const cancelled = res === undefined ? true : Boolean(res)
  if (cancelled) {
    workflowRuns.update((list) =>
      list.map((r) => (r.id === cleanId && ACTIVE_RUN_STATUSES.has(r.status) ? { ...r, status: 'cancelled' } : r)),
    )
    activeWorkflowRun.update((r) =>
      r && r.id === cleanId && ACTIVE_RUN_STATUSES.has(r.status) ? { ...r, status: 'cancelled' } : r,
    )
  }
  return cancelled
}

export async function steerWorkflowNode(runID, nodeID, directive, apiOverride = null) {
  const cleanRunId = String(runID || '').trim()
  const cleanNodeId = String(nodeID || '').trim()
  const cleanDirective = String(directive || '').trim()
  if (!cleanRunId || !cleanNodeId || !cleanDirective) {
    throw new Error('Run ID, Node ID, and steering directive are required.')
  }
  const api = appApi(apiOverride)
  if (typeof api?.SteerWorkflowNode !== 'function') {
    throw new Error('SteerWorkflowNode backend RPC is unavailable.')
  }
  const raw = await api.SteerWorkflowNode(cleanRunId, cleanNodeId, cleanDirective)
  const run = normalizeWorkflowRun(raw)
  if (run) {
    workflowRuns.update((list) => upsertWorkflowRun(list, run))
    activeWorkflowRun.update((cur) => (!cur || cur.id === run.id ? run : cur))
  }
  return run || true
}

export async function rerunWorkflowFromNode(runID, nodeID, directive = '', apiOverride = null) {
  const cleanRunId = String(runID || '').trim()
  const cleanNodeId = String(nodeID || '').trim()
  const cleanDirective = String(directive || '').trim()
  if (!cleanRunId || !cleanNodeId) {
    throw new Error('Run ID and Node ID are required to re-run.')
  }
  const api = appApi(apiOverride)
  if (typeof api?.RerunWorkflowFromNode !== 'function') {
    throw new Error('RerunWorkflowFromNode backend RPC is unavailable.')
  }
  const raw = await api.RerunWorkflowFromNode(cleanRunId, cleanNodeId, cleanDirective)
  const run = normalizeWorkflowRun(raw)
  if (run) {
    workflowRuns.update((list) => upsertWorkflowRun(list, run))
    activeWorkflowRun.set(run)
  }
  return run
}
