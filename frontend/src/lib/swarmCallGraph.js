/**
 * Commercial Interactive RE Call-Chain & Service-Restoration Graph Engine
 *
 * Pure deterministic module (zero Svelte/DOM dependencies at load time) exporting:
 *   - buildSwarmCallGraph(session)
 *   - exportCallGraphHTML(session, graph, locale = 'zh-CN')
 */

const PHASE_DEFS = [
  {
    phase: 1,
    col: 0,
    role: 'static-analyst',
    key: 'static',
    tag: '01 STATIC',
    titleEn: 'Target & Static Analysis',
    titleZh: '目标与静态分析',
    milestoneKey: 'static_mapped',
    tone: 'info',
  },
  {
    phase: 2,
    col: 1,
    role: 'dynamic-debugger',
    key: 'dynamic',
    tag: '02 DYNAMIC',
    titleEn: 'Dynamic Capture & Contract',
    titleZh: '动态抓包与协议契约',
    milestoneKey: 'dynamic_captured',
    tone: 'warning',
  },
  {
    phase: 3,
    col: 2,
    role: 'algo-restorer',
    key: 'algo',
    tag: '03 ALGO & PARITY',
    titleEn: 'Algorithm & Verification Gate',
    titleZh: '算法还原与校验门禁',
    milestoneKey: 'parity_verified',
    tone: 'purple',
  },
  {
    phase: 4,
    col: 3,
    role: 'service-deployer',
    key: 'deploy',
    tag: '04 DEPLOY',
    titleEn: 'Service & Production Bundle',
    titleZh: '服务重构与生产交付',
    milestoneKey: 'service_deployed',
    tone: 'success',
  },
]

const MILESTONE_KEYS = [
  'static_mapped',
  'dynamic_captured',
  'algo_reproduced',
  'parity_verified',
  'service_deployed',
]

const LAYOUT = {
  PAD_X: 32,
  PAD_Y: 24,
  COL_W: 286,
  COL_GAP: 104,
  COL_HEADER_H: 60,
  COL_PAD_BOTTOM: 26,
  NODE_W: 248,
  NODE_H: 98,
  NODE_GAP_Y: 44,
}

const STATIC_INSPECT_TOOLS = new Set(['apk_intake', 'apk_inspect'])
const STATIC_SYMBOL_TOOLS = new Set(['jadx_search_source', 'deobf_scan'])
const STATIC_NATIVE_TOOLS = new Set(['static_analyze_so', 'disasm_function'])
const DYNAMIC_TRAFFIC_TOOLS = new Set([
  'flows_inspect',
  'flow_detail',
  'device_install_launch',
  'device_status',
  'device_connect',
])
const DYNAMIC_HOOK_TOOLS = new Set(['frida_run_hook', 'frida_status'])
const ALGO_TOOLS = new Set(['workspace_file', 'workspace_run', 'emulate_run', 'crypto_analyze'])
const PARITY_TOOLS = new Set(['verify_parity'])
const PROBE_TOOLS = new Set(['http_probe'])
const GATEWAY_TOOLS = new Set(['promote_gateway'])
const DEPLOY_TOOLS = new Set(['export_deployment'])

const MAX_DETAIL_CHARS = 4096

// ==================== Pure Helpers ====================

function cleanStr(val) {
  return typeof val === 'string' ? val.trim() : val == null ? '' : String(val).trim()
}

function boundDetailText(val, max = MAX_DETAIL_CHARS) {
  if (val == null) return ''
  const s = typeof val === 'string' ? val.trim() : String(val).trim()
  if (!s) return ''
  if (s.length <= max) return s
  return `${s.slice(0, Math.max(1, max - 2))}\n…`
}

function baseName(filePath) {
  const s = cleanStr(filePath).replace(/\\/g, '/')
  if (!s) return ''
  const parts = s.split('/').filter(Boolean)
  return parts[parts.length - 1] || s
}

function truncateText(text, max = 44) {
  const s = cleanStr(text).replace(/\s+/g, ' ')
  if (s.length <= max) return s
  return `${s.slice(0, Math.max(1, max - 1))}…`
}

function parseJsonSafe(raw) {
  const s = cleanStr(raw)
  if (!s || (s[0] !== '{' && s[0] !== '[')) return null
  try {
    return JSON.parse(s)
  } catch (_) {
    return null
  }
}

function formatToolArgs(rawArgs, max = MAX_DETAIL_CHARS) {
  if (rawArgs == null) return ''
  if (typeof rawArgs === 'string') {
    const trimmed = rawArgs.trim()
    if (!trimmed) return ''
    const parsed = parseJsonSafe(trimmed)
    if (parsed && typeof parsed === 'object') {
      if (!Array.isArray(parsed) && Object.keys(parsed).length === 0) return ''
      return boundDetailText(JSON.stringify(parsed, null, 2), max)
    }
    return boundDetailText(trimmed, max)
  }
  if (typeof rawArgs === 'object') {
    if (!Array.isArray(rawArgs) && Object.keys(rawArgs).length === 0) return ''
    try {
      return boundDetailText(JSON.stringify(rawArgs, null, 2), max)
    } catch (_) {
      return boundDetailText(String(rawArgs), max)
    }
  }
  return boundDetailText(String(rawArgs), max)
}

function inferArtifactCategory(filePath) {
  const lower = cleanStr(filePath).toLowerCase()
  if (!lower) return 'artifact'
  if (/\.(apk|xapk|apks|ipa)$/.test(lower)) return 'apk'
  if (/\.(so|elf|dylib|a|o)$/.test(lower)) return 'native'
  if (/(openapi|swagger)/.test(lower)) return 'openapi'
  if (/(dockerfile|docker-compose|compose\.ya?ml)/.test(lower)) return 'docker'
  if (/\.(py|js|mjs|ts|go|java|kt|c|cpp|h|sh|frida)$/.test(lower) || /scripts\//.test(lower)) return 'script'
  if (/\.(json|ya?ml|toml|env|ini|xml)$/.test(lower)) return 'config'
  return 'artifact'
}

function normalizeArtifactRecord(raw, idx = 0, fallbackCategory = '', fallbackDetail = '') {
  if (!raw) return null
  if (typeof raw === 'string') {
    const path = cleanStr(raw)
    if (!path) return null
    const label = baseName(path) || path
    const category = cleanStr(fallbackCategory).toLowerCase() || inferArtifactCategory(path)
    return {
      id: `art-${idx}-${label.slice(0, 20).replace(/[^a-zA-Z0-9._-]+/g, '_')}`,
      path,
      label,
      category,
      detail: boundDetailText(fallbackDetail, 1024),
    }
  }
  if (typeof raw === 'object') {
    const path = cleanStr(raw.path || raw.file || raw.uri || raw.target || raw.location)
    const label = cleanStr(raw.label || raw.name || raw.title) || baseName(path)
    if (!path && !label) return null
    const finalPath = path || label
    const category =
      cleanStr(raw.category || raw.type || raw.kind || fallbackCategory).toLowerCase() ||
      inferArtifactCategory(finalPath)
    const detail = boundDetailText(
      raw.detail || raw.description || raw.source || raw.summary || fallbackDetail,
      1024,
    )
    return {
      id:
        cleanStr(raw.id) ||
        `art-${idx}-${(label || baseName(finalPath)).slice(0, 20).replace(/[^a-zA-Z0-9._-]+/g, '_')}`,
      path: finalPath,
      label: label || baseName(finalPath) || finalPath,
      category,
      detail,
    }
  }
  return null
}

function dedupeArtifactRecords(items, limit = 120) {
  const out = []
  const byKey = new Map()
  for (let i = 0; i < (items || []).length; i += 1) {
    const rec = normalizeArtifactRecord(items[i], i)
    if (!rec) continue
    const k = rec.path.toLowerCase()
    const existing = byKey.get(k)
    if (existing) {
      if (!existing.detail && rec.detail) existing.detail = rec.detail
      if (existing.category === 'artifact' && rec.category !== 'artifact') existing.category = rec.category
      if ((!existing.label || existing.label === existing.path) && rec.label) existing.label = rec.label
      continue
    }
    if (out.length >= limit) break
    byKey.set(k, rec)
    out.push(rec)
  }
  return out
}

function dedupeStrings(items, limit = 120) {
  const out = []
  const seen = new Set()
  for (const item of items || []) {
    const clean = cleanStr(item)
    if (!clean) continue
    const k = clean.toLowerCase()
    if (seen.has(k)) continue
    seen.add(k)
    out.push(clean)
    if (out.length >= limit) break
  }
  return out
}

function normMilestone(raw) {
  const s = cleanStr(raw).toLowerCase()
  if (s === 'verified' || s === 'done' || s === 'completed' || s === 'passed') return 'verified'
  if (s === 'running' || s === 'active' || s === 'in_progress') return 'running'
  if (s === 'gap' || s === 'failed' || s === 'blocked' || s === 'missing') return 'gap'
  return 'pending'
}

export function formatDurationMs(ms) {
  const n = Number(ms)
  if (!Number.isFinite(n) || n <= 0) return '—'
  if (n < 1000) return `${Math.round(n)}ms`
  if (n < 60000) return `${(n / 1000).toFixed(1)}s`
  const mins = Math.floor(n / 60000)
  const secs = Math.round((n % 60000) / 1000)
  return `${mins}m ${secs}s`
}

export function formatCompactTokens(count) {
  const n = Number(count) || 0
  if (n < 1000) return String(Math.round(n))
  if (n < 1000000) return `${(n / 1000).toFixed(1)}k`
  return `${(n / 1000000).toFixed(2)}M`
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029')
}

function normalizeStep(step, laneRole, fallbackIdx = 1) {
  if (!step || typeof step !== 'object') return null
  const tool = cleanStr(step.tool) || 'step'
  const rawOutput = typeof step.output === 'string' ? step.output : step.output != null ? String(step.output) : ''
  const output = boundDetailText(rawOutput, MAX_DETAIL_CHARS)
  const error = boundDetailText(step.error, MAX_DETAIL_CHARS)
  const parsed = parseJsonSafe(rawOutput)
  const rawArgs =
    step.tool_args !== undefined && step.tool_args !== null
      ? step.tool_args
      : step.args !== undefined && step.args !== null
        ? step.args
        : null
  const argsObj =
    rawArgs && typeof rawArgs === 'object'
      ? rawArgs
      : typeof rawArgs === 'string'
        ? parseJsonSafe(rawArgs)
        : null
  const argsFormatted = formatToolArgs(rawArgs, MAX_DETAIL_CHARS)
  const ok = !error && cleanStr(step.status).toLowerCase() !== 'error'
  const stepIndex = Number.isFinite(Number(step.index)) && Number(step.index) > 0 ? Math.round(Number(step.index)) : fallbackIdx
  const id =
    cleanStr(step.id) ||
    `${laneRole || 'lane'}-step-${stepIndex}-${tool.replace(/[^a-zA-Z0-9._-]+/g, '_')}`
  return {
    id,
    stepIndex,
    index: stepIndex,
    role: laneRole,
    tool,
    argsObj,
    args: argsFormatted,
    plan: boundDetailText(step.plan, MAX_DETAIL_CHARS),
    thinking: boundDetailText(step.thinking, MAX_DETAIL_CHARS),
    output,
    outputPreview: output.length > 680 ? `${output.slice(0, 680)}…` : output,
    error,
    ok,
    parsed,
    durationMs: Number.isFinite(Number(step.duration_ms)) ? Math.max(0, Number(step.duration_ms)) : 0,
    timestamp: cleanStr(step.timestamp),
    status: cleanStr(step.status) || (ok ? 'completed' : 'error'),
  }
}

function toToolCallRecord(step, idx = 0) {
  if (!step || typeof step !== 'object') return null
  const stepIndex =
    Number.isFinite(Number(step.stepIndex)) && Number(step.stepIndex) > 0
      ? Math.round(Number(step.stepIndex))
      : Number.isFinite(Number(step.index)) && Number(step.index) > 0
        ? Math.round(Number(step.index))
        : idx + 1
  const tool = cleanStr(step.tool) || 'step'
  const error = boundDetailText(step.error, MAX_DETAIL_CHARS)
  const status = cleanStr(step.status) || (!error ? 'completed' : 'error')
  const ok = step.ok !== undefined ? Boolean(step.ok) : !error && status.toLowerCase() !== 'error'
  const output = boundDetailText(step.output, MAX_DETAIL_CHARS)
  const args =
    typeof step.args === 'string'
      ? boundDetailText(step.args, MAX_DETAIL_CHARS)
      : formatToolArgs(step.argsObj || step.args || step.tool_args, MAX_DETAIL_CHARS)
  return {
    id: cleanStr(step.id) || `${cleanStr(step.role) || 'lane'}-step-${stepIndex}-${idx}`,
    stepIndex,
    index: stepIndex,
    tool,
    status,
    ok,
    durationMs: Number.isFinite(Number(step.durationMs))
      ? Math.max(0, Number(step.durationMs))
      : Number.isFinite(Number(step.duration_ms))
        ? Math.max(0, Number(step.duration_ms))
        : 0,
    plan: boundDetailText(step.plan, MAX_DETAIL_CHARS),
    thinking: boundDetailText(step.thinking, MAX_DETAIL_CHARS),
    args,
    output,
    outputPreview: output.length > 680 ? `${output.slice(0, 680)}…` : output,
    error,
    role: cleanStr(step.role),
    timestamp: cleanStr(step.timestamp),
  }
}

function toEvidenceItem(entry, fallbackIdx = 0) {
  if (!entry || typeof entry !== 'object') return null
  const title = cleanStr(entry.title)
  const rawValue = typeof entry.value === 'string' ? entry.value.trim() : cleanStr(entry.value)
  if (!title && !rawValue) return null
  const value = boundDetailText(rawValue || title, MAX_DETAIL_CHARS)
  const revNum = Number(entry.revision)
  const revision = Number.isFinite(revNum) && revNum > 0 ? Math.round(revNum) : 0
  return {
    id: cleanStr(entry.id) || `ev-${fallbackIdx}-${(title || rawValue).slice(0, 16)}`,
    kind: cleanStr(entry.kind).toLowerCase() || 'finding',
    phase: Number(entry.phase) || 0,
    role: cleanStr(entry.role),
    title: title || truncateText(rawValue, 48),
    value,
    evidence: boundDetailText(entry.evidence, MAX_DETAIL_CHARS),
    model: cleanStr(entry.model),
    timestamp: cleanStr(entry.timestamp),
    revision,
    update_reason: boundDetailText(entry.update_reason, 1024),
    previous_value: boundDetailText(entry.previous_value, MAX_DETAIL_CHARS),
    updated_at: cleanStr(entry.updated_at),
    updated_by: cleanStr(entry.updated_by),
    validation_summary: boundDetailText(entry.validation_summary, 1024),
  }
}

function laneIsActive(lane) {
  const s = cleanStr(lane?.status).toLowerCase()
  return s === 'running' || s === 'synthesizing'
}

function laneIsBlocked(lane) {
  const s = cleanStr(lane?.status).toLowerCase()
  const g = cleanStr(lane?.gate_status).toLowerCase()
  return s === 'blocked_deps' || s === 'error' || g === 'blocked'
}

function laneIsCompleted(lane) {
  return cleanStr(lane?.status).toLowerCase() === 'completed'
}

function laneHasEvidence(lane) {
  if (!lane) return false
  return Boolean(
    (Array.isArray(lane.steps) && lane.steps.length > 0) ||
      cleanStr(lane.conclusion) ||
      (Array.isArray(lane.key_findings) && lane.key_findings.length > 0),
  )
}

function sumStepDuration(steps) {
  return (steps || []).reduce((acc, s) => acc + (Number(s?.durationMs) || 0), 0)
}

function isParityStepPassed(step) {
  if (!step || !step.ok) return false
  if (step.parsed && typeof step.parsed === 'object') {
    if (step.parsed.matched === true) return true
    if (step.parsed.match === true) return true
    if (step.parsed.verified === true) return true
  }
  const lower = cleanStr(step.output).toLowerCase()
  return lower.includes('"matched":true') || lower.includes('"matched": true') || lower.includes('parity passed')
}

function extractHttpProbeMeta(steps) {
  let best = null
  for (const step of steps || []) {
    const p = step.parsed && typeof step.parsed === 'object' ? step.parsed : null
    const statusCode = Number(p?.status_code ?? p?.status ?? p?.http_status) || 0
    const expectPassed = p?.expect_passed === true
    const hasAssertions =
      p?.has_assertions === true || (Array.isArray(p?.assertions) && p.assertions.length > 0)
    const passed = Boolean(step.ok && expectPassed && (hasAssertions || (statusCode >= 200 && statusCode < 300)))
    const url = cleanStr(p?.url || step.argsObj?.url || '')
    const method = cleanStr(p?.method || step.argsObj?.method || '').toUpperCase()
    const item = {
      step,
      statusCode,
      expectPassed,
      hasAssertions,
      passed,
      url,
      method,
      latencyMs: Number(p?.latency_ms ?? step.durationMs) || 0,
    }
    if (!best || (item.passed && !best.passed) || (item.statusCode === 200 && best.statusCode !== 200)) {
      best = item
    }
  }
  return best
}

function extractArtifactRecordsFromSteps(steps) {
  const records = []
  for (const step of steps || []) {
    const tool = step.tool.toLowerCase()
    const stepOrigin = [
      step.stepIndex > 0 ? `Step #${step.stepIndex}` : '',
      step.tool || '',
      step.plan ? truncateText(step.plan, 96) : '',
    ]
      .filter(Boolean)
      .join(' · ')

    if (tool === 'workspace_file' || tool === 'workspace_run' || tool === 'emulate_run') {
      const candidate = cleanStr(
        step.argsObj?.path ||
          step.argsObj?.file ||
          step.argsObj?.script ||
          step.parsed?.path ||
          step.parsed?.file,
      )
      if (candidate) {
        records.push(
          normalizeArtifactRecord(candidate, records.length, '', stepOrigin),
        )
      }
    }
    if (tool === 'export_deployment' && step.parsed && typeof step.parsed === 'object') {
      const bundleDir = cleanStr(step.parsed.bundle_dir || step.parsed.output_dir || step.parsed.dir)
      if (bundleDir) {
        records.push(
          normalizeArtifactRecord(
            { path: bundleDir, category: 'docker', detail: stepOrigin || 'Deployment bundle directory' },
            records.length,
          ),
        )
      }
      const list = step.parsed.files || step.parsed.paths || step.parsed.artifacts
      if (Array.isArray(list)) {
        for (const f of list) {
          const rec = normalizeArtifactRecord(f, records.length, '', stepOrigin)
          if (rec) records.push(rec)
        }
      }
    }
  }
  return dedupeArtifactRecords(records, 120)
}

function extractEndpointsFromTextOrSteps(bbEndpoints, synthesisEndpoints, dynamicSteps, gatewaySteps) {
  const found = [...(synthesisEndpoints || [])]
  for (const e of bbEndpoints || []) {
    if (e.value) found.push(e.value)
    else if (e.title) found.push(e.title)
  }
  for (const s of [...(dynamicSteps || []), ...(gatewaySteps || [])]) {
    const p = s.parsed
    if (p && typeof p === 'object') {
      if (cleanStr(p.endpoint || p.route || p.url)) {
        const m = cleanStr(p.method).toUpperCase()
        const ep = cleanStr(p.endpoint || p.route || p.url)
        found.push(m && !ep.toUpperCase().startsWith(m) ? `${m} ${ep}` : ep)
      }
      if (Array.isArray(p.endpoints)) {
        for (const item of p.endpoints) {
          if (typeof item === 'string') found.push(item)
          else if (item && typeof item === 'object') {
            const m = cleanStr(item.method).toUpperCase()
            const u = cleanStr(item.path || item.url || item.endpoint)
            if (u) found.push(m ? `${m} ${u}` : u)
          }
        }
      }
      if (Array.isArray(p.flows)) {
        for (const fl of p.flows.slice(0, 12)) {
          const m = cleanStr(fl?.method).toUpperCase()
          const u = cleanStr(fl?.path || fl?.url)
          if (u) found.push(m ? `${m} ${u}` : u)
        }
      }
    }
    if (cleanStr(s.argsObj?.route || s.argsObj?.path || s.argsObj?.url)) {
      const m = cleanStr(s.argsObj?.method).toUpperCase()
      const u = cleanStr(s.argsObj?.route || s.argsObj?.path || s.argsObj?.url)
      found.push(m && !u.toUpperCase().startsWith(m) ? `${m} ${u}` : u)
    }
  }
  return dedupeStrings(found, 80)
}

function shortenEndpoint(ep) {
  const s = cleanStr(ep)
  if (!s) return ''
  // Convert "POST https://api.example.com/v2/order/sign?foo=1" -> "POST /v2/order/sign"
  const match = s.match(/^(GET|POST|PUT|PATCH|DELETE|WS|WSS)?\s*(https?:\/\/[^/\s]+)?(\/[^\s?]*)/i)
  if (match) {
    const method = cleanStr(match[1]).toUpperCase()
    const path = cleanStr(match[3])
    return method ? `${method} ${path}` : path
  }
  return truncateText(s, 30)
}

function inferColumnStatus(phaseDef, nodesInCol, lane, milestones) {
  const msStatus = normMilestone(milestones?.[phaseDef.milestoneKey])
  if (msStatus === 'verified') return 'verified'
  if (nodesInCol.some((n) => n.status === 'blocked') || laneIsBlocked(lane)) return 'blocked'
  if (nodesInCol.some((n) => n.status === 'active') || laneIsActive(lane) || msStatus === 'running') {
    return 'active'
  }
  if (nodesInCol.length > 0 && nodesInCol.every((n) => n.status === 'verified')) return 'verified'
  if (msStatus === 'gap') return 'blocked'
  return 'pending'
}

function inferEdgeStatus(srcNode, dstNode, forceVerified = false) {
  if (!srcNode || !dstNode) return 'pending'
  if (srcNode.status === 'blocked' || dstNode.status === 'blocked') return 'blocked'
  if (forceVerified && srcNode.status === 'verified') return 'verified'
  if (srcNode.status === 'verified' && dstNode.status === 'verified') return 'verified'
  if (srcNode.status === 'active' || dstNode.status === 'active') return 'active'
  if (srcNode.status === 'verified' && dstNode.status === 'pending') return 'pending'
  return 'pending'
}

function computeEdgeGeometry(src, dst) {
  // Cross-column left-to-right smooth cubic Bezier from exact node anchor ports
  if (src.col < dst.col) {
    const x1 = src.x + src.w
    const y1 = src.y + src.h / 2
    const x2 = dst.x
    const y2 = dst.y + dst.h / 2
    const dx = Math.max(44, Math.round((x2 - x1) * 0.48))
    const cx1 = x1 + dx
    const cy1 = y1
    const cx2 = x2 - dx
    const cy2 = y2
    const pathD = `M ${x1} ${y1} C ${cx1} ${cy1}, ${cx2} ${cy2}, ${x2} ${y2}`
    return {
      pathD,
      x1,
      y1,
      x2,
      y2,
      cx1,
      cy1,
      cx2,
      cy2,
      orientation: 'horizontal',
    }
  }

  // Same-column downward cubic Bezier from bottom-center port to top-center port
  if (src.col === dst.col && dst.y >= src.y) {
    const x1 = src.x + src.w / 2
    const y1 = src.y + src.h
    const x2 = dst.x + dst.w / 2
    const y2 = dst.y
    const dy = Math.max(12, Math.round((y2 - y1) * 0.5))
    const cx1 = x1
    const cy1 = y1 + dy
    const cx2 = x2
    const cy2 = y2 - dy
    const pathD = `M ${x1} ${y1} C ${cx1} ${cy1}, ${cx2} ${cy2}, ${x2} ${y2}`
    return {
      pathD,
      x1,
      y1,
      x2,
      y2,
      cx1,
      cy1,
      cx2,
      cy2,
      orientation: 'vertical',
    }
  }

  // Fallback reverse / arc
  const x1 = src.x
  const y1 = src.y + src.h / 2
  const x2 = dst.x + dst.w
  const y2 = dst.y + dst.h / 2
  const dx = Math.max(44, Math.round(Math.abs(x1 - x2) * 0.48))
  const cx1 = x1 - dx
  const cy1 = y1
  const cx2 = x2 + dx
  const cy2 = y2
  return {
    pathD: `M ${x1} ${y1} C ${cx1} ${cy1}, ${cx2} ${cy2}, ${x2} ${y2}`,
    x1,
    y1,
    x2,
    y2,
    cx1,
    cy1,
    cx2,
    cy2,
    orientation: 'reverse',
  }
}

function evalCubicBezier(geom, t = 0.5) {
  const mt = 1 - t
  const x =
    mt * mt * mt * geom.x1 +
    3 * mt * mt * t * geom.cx1 +
    3 * mt * t * t * geom.cx2 +
    t * t * t * geom.x2
  const y =
    mt * mt * mt * geom.y1 +
    3 * mt * mt * t * geom.cy1 +
    3 * mt * t * t * geom.cy2 +
    t * t * t * geom.y2
  return { x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 }
}

function isEmptySession(session) {
  if (!session || typeof session !== 'object') return true
  const status = cleanStr(session.status).toLowerCase()
  const lanes = Array.isArray(session.lanes) ? session.lanes : []
  const blackboard = Array.isArray(session.blackboard) ? session.blackboard : []
  const reports = Array.isArray(session.progress_reports) ? session.progress_reports : []
  const hasActiveOrFinishedLane = lanes.some((l) => {
    const s = cleanStr(l?.status).toLowerCase()
    return (s && s !== 'idle') || laneHasEvidence(l)
  })
  const hasTarget = Boolean(
    cleanStr(session.target_apk) ||
      cleanStr(session.package_name) ||
      cleanStr(session.target_so) ||
      cleanStr(session.goal),
  )
  const hasSynthesis = Boolean(session.synthesis && typeof session.synthesis === 'object')
  const hasMilestones =
    session.milestones &&
    typeof session.milestones === 'object' &&
    MILESTONE_KEYS.some((k) => normMilestone(session.milestones[k]) !== 'pending')

  if (
    !hasActiveOrFinishedLane &&
    !hasTarget &&
    !hasSynthesis &&
    !hasMilestones &&
    blackboard.length === 0 &&
    reports.length === 0 &&
    (!status || status === 'idle')
  ) {
    return true
  }
  return false
}

// ==================== Main Graph Builder ====================

/**
 * Transform any SwarmSession (live, blocked, completed, or idle) into a
 * deterministic 4-Tier Commercial RE Call-Chain Architecture Graph.
 *
 * @param {object|null} session
 * @returns {object}
 */
export function buildSwarmCallGraph(session) {
  const defaultColumns = PHASE_DEFS.map((p) => {
    const x = LAYOUT.PAD_X + p.col * (LAYOUT.COL_W + LAYOUT.COL_GAP)
    return {
      ...p,
      x,
      y: LAYOUT.PAD_Y,
      w: LAYOUT.COL_W,
      h: 420,
      status: 'pending',
      nodeCount: 0,
    }
  })

  const defaultWidth =
    LAYOUT.PAD_X * 2 + PHASE_DEFS.length * LAYOUT.COL_W + (PHASE_DEFS.length - 1) * LAYOUT.COL_GAP

  if (isEmptySession(session)) {
    return {
      empty: true,
      width: defaultWidth,
      height: 468,
      columns: defaultColumns,
      nodes: [],
      edges: [],
      walkthrough: [],
      kpis: {
        verdict: '',
        deploymentReady: false,
        verifiedMilestones: '0/5',
        verifiedMilestoneCount: 0,
        totalMilestoneCount: 5,
        totalTokens: 0,
        promptTokens: 0,
        completionTokens: 0,
        elapsedMs: 0,
        blackboardCount: 0,
        rounds: 1,
        endpointCount: 0,
        artifactCount: 0,
        blockedCount: 0,
        activeCount: 0,
        sessionStatus: 'idle',
      },
      meta: {
        sessionId: '',
        caseName: '',
        goal: '',
        targetApk: '',
        targetApkName: '',
        packageName: '',
        targetSo: '',
        deviceSerial: '',
        updatedAt: '',
      },
    }
  }

  const lanes = Array.isArray(session.lanes) ? session.lanes.filter(Boolean) : []
  const laneByRole = new Map(lanes.map((l) => [cleanStr(l.role), l]))

  const staticLane = laneByRole.get('static-analyst') || null
  const dynamicLane = laneByRole.get('dynamic-debugger') || null
  const algoLane = laneByRole.get('algo-restorer') || null
  const deployLane = laneByRole.get('service-deployer') || null

  const staticSteps = (staticLane?.steps || [])
    .map((s, idx) => normalizeStep(s, 'static-analyst', idx + 1))
    .filter(Boolean)
  const dynamicSteps = (dynamicLane?.steps || [])
    .map((s, idx) => normalizeStep(s, 'dynamic-debugger', idx + 1))
    .filter(Boolean)
  const algoSteps = (algoLane?.steps || [])
    .map((s, idx) => normalizeStep(s, 'algo-restorer', idx + 1))
    .filter(Boolean)
  const deploySteps = (deployLane?.steps || [])
    .map((s, idx) => normalizeStep(s, 'service-deployer', idx + 1))
    .filter(Boolean)
  const allSteps = [...staticSteps, ...dynamicSteps, ...algoSteps, ...deploySteps]

  const rawBlackboard = Array.isArray(session.blackboard) ? session.blackboard : []
  const blackboard = rawBlackboard.map((entry, idx) => toEvidenceItem(entry, idx)).filter(Boolean)
  const synthesis = session.synthesis && typeof session.synthesis === 'object' ? session.synthesis : null
  const progressReports = Array.isArray(session.progress_reports) ? session.progress_reports.filter(Boolean) : []
  const latestReport = progressReports.length > 0 ? progressReports[progressReports.length - 1] : null
  const workingMemory =
    session.working_memory && typeof session.working_memory === 'object' ? session.working_memory : null

  const milestones = {}
  for (const mk of MILESTONE_KEYS) {
    milestones[mk] = normMilestone(session.milestones?.[mk])
  }

  // Extract core target metadata (falling back to apk_inspect output if top-level is blank)
  const apkInspectSteps = staticSteps.filter((s) => STATIC_INSPECT_TOOLS.has(s.tool.toLowerCase()))
  const apkInspectJson = apkInspectSteps.find((s) => s.parsed && typeof s.parsed === 'object')?.parsed || null

  const targetApk = cleanStr(session.target_apk || apkInspectJson?.apk || apkInspectJson?.path)
  const targetApkName = baseName(targetApk)
  const packageName = cleanStr(session.package_name || apkInspectJson?.package_name || apkInspectJson?.package)
  const targetSo = cleanStr(
    session.target_so ||
      (Array.isArray(apkInspectJson?.native_libs) ? apkInspectJson.native_libs[0] : '') ||
      '',
  )
  const deviceSerial = cleanStr(session.device_serial)
  const caseName = cleanStr(session.case_name)
  const goal = cleanStr(session.goal)

  // Bucket ALL blackboard entries without dropping or artificially slicing any matched entry
  const bbStaticCrypto = blackboard.filter(
    (b) => b.kind === 'crypto' && (b.phase === 1 || b.role === 'static-analyst'),
  )
  const bbStaticCryptoSet = new Set(bbStaticCrypto)
  const bbStaticSymbols = blackboard.filter(
    (b) =>
      !bbStaticCryptoSet.has(b) &&
      (b.kind === 'symbol' ||
        ((b.phase === 1 || b.role === 'static-analyst') &&
          b.kind !== 'endpoint' &&
          b.kind !== 'hook' &&
          b.kind !== 'parity' &&
          b.kind !== 'gateway' &&
          b.kind !== 'deploy')),
  )
  const bbEndpoints = blackboard.filter((b) => b.kind === 'endpoint')
  const bbHooks = blackboard.filter(
    (b) =>
      b.kind === 'hook' ||
      ((b.phase === 2 || b.role === 'dynamic-debugger') &&
        b.kind !== 'endpoint' &&
        b.kind !== 'symbol' &&
        b.kind !== 'parity' &&
        b.kind !== 'gateway' &&
        b.kind !== 'deploy'),
  )
  const bbParity = blackboard.filter((b) => b.kind === 'parity')
  const bbAlgoCrypto = blackboard.filter(
    (b) =>
      (b.kind === 'crypto' && b.phase !== 1 && b.role !== 'static-analyst') ||
      ((b.phase === 3 || b.role === 'algo-restorer') &&
        b.kind !== 'parity' &&
        b.kind !== 'symbol' &&
        b.kind !== 'endpoint' &&
        b.kind !== 'hook' &&
        b.kind !== 'gateway' &&
        b.kind !== 'deploy'),
  )
  const bbGateway = blackboard.filter((b) => b.kind === 'gateway')
  const bbDeploy = blackboard.filter(
    (b) =>
      b.kind === 'deploy' ||
      ((b.phase === 4 || b.role === 'service-deployer') &&
        b.kind !== 'gateway' &&
        b.kind !== 'symbol' &&
        b.kind !== 'endpoint' &&
        b.kind !== 'hook' &&
        b.kind !== 'parity'),
  )

  // Bucket tool steps (retaining leftover lane steps on the primary phase node so nothing is dropped)
  const staticNativeSteps = staticSteps.filter((s) => STATIC_NATIVE_TOOLS.has(s.tool.toLowerCase()))
  const staticSymbolSteps = staticSteps.filter(
    (s) => !STATIC_INSPECT_TOOLS.has(s.tool.toLowerCase()) && !STATIC_NATIVE_TOOLS.has(s.tool.toLowerCase()),
  )
  const dynamicHookSteps = dynamicSteps.filter((s) => DYNAMIC_HOOK_TOOLS.has(s.tool.toLowerCase()))
  const dynamicTrafficSteps = dynamicSteps.filter((s) => !DYNAMIC_HOOK_TOOLS.has(s.tool.toLowerCase()))
  const paritySteps = allSteps.filter((s) => PARITY_TOOLS.has(s.tool.toLowerCase()))
  const probeSteps = allSteps.filter((s) => PROBE_TOOLS.has(s.tool.toLowerCase()))
  const algoBuildSteps = algoSteps.filter(
    (s) => !PARITY_TOOLS.has(s.tool.toLowerCase()) && !PROBE_TOOLS.has(s.tool.toLowerCase()),
  )
  const gatewaySteps = [
    ...allSteps.filter((s) => GATEWAY_TOOLS.has(s.tool.toLowerCase())),
    ...deploySteps.filter(
      (s) =>
        !GATEWAY_TOOLS.has(s.tool.toLowerCase()) &&
        !DEPLOY_TOOLS.has(s.tool.toLowerCase()) &&
        !PARITY_TOOLS.has(s.tool.toLowerCase()) &&
        !PROBE_TOOLS.has(s.tool.toLowerCase()),
    ),
  ]
  const deployExportSteps = allSteps.filter((s) => DEPLOY_TOOLS.has(s.tool.toLowerCase()))

  // Extract aggregated endpoints & structured artifacts (supporting both string and object records)
  const synthesisEndpoints = Array.isArray(synthesis?.verified_endpoints)
    ? dedupeStrings(synthesis.verified_endpoints, 80)
    : []
  const allEndpoints = extractEndpointsFromTextOrSteps(
    bbEndpoints,
    synthesisEndpoints,
    dynamicTrafficSteps,
    gatewaySteps,
  )

  const stepArtifacts = extractArtifactRecordsFromSteps(allSteps)
  const synthesisArtifacts = Array.isArray(synthesis?.deployment_paths)
    ? dedupeArtifactRecords(
        synthesis.deployment_paths.map((item, i) =>
          normalizeArtifactRecord(item, i, '', 'Synthesis deployment bundle'),
        ),
        120,
      )
    : []
  const wmArtifacts = Array.isArray(workingMemory?.artifact_paths)
    ? dedupeArtifactRecords(
        workingMemory.artifact_paths.map((item, i) =>
          normalizeArtifactRecord(item, i, '', 'Working memory artifact'),
        ),
        120,
      )
    : []
  const allArtifacts = dedupeArtifactRecords([...synthesisArtifacts, ...stepArtifacts, ...wmArtifacts], 160)
  const algoArtifacts = dedupeArtifactRecords(
    [
      ...extractArtifactRecordsFromSteps(algoBuildSteps),
      ...allArtifacts.filter((a) => /\.(py|js|mjs|ts|go|java|kt|c|cpp|sh)$/i.test(a.path)),
    ],
    80,
  )
  const deployArtifacts = dedupeArtifactRecords(
    [
      ...synthesisArtifacts,
      ...extractArtifactRecordsFromSteps(deployExportSteps),
      ...bbDeploy
        .filter((b) => /[/.]/.test(b.value))
        .map((b, i) => normalizeArtifactRecord({ path: b.value, label: baseName(b.value), detail: b.evidence || b.title }, i)),
      ...wmArtifacts.filter((a) => /(openapi|docker|compose|deploy|gateway|scripts\/)/i.test(a.path)),
    ],
    120,
  )

  // Parity & Live HTTP Probe telemetry
  const parityPassed =
    milestones.parity_verified === 'verified' ||
    paritySteps.some(isParityStepPassed) ||
    bbParity.length > 0
  const probeMeta = extractHttpProbeMeta(probeSteps)
  const probePassed = Boolean(probeMeta?.passed)
  const hasSeparateProbeNode = probeSteps.length > 0

  // Helper to construct a clean node record with normalized untruncated (4 KiB bounded) details
  const rawNodes = []
  const addNode = (spec) => {
    const normalizedEvidence = (spec.evidence || [])
      .map((ev, idx) => toEvidenceItem(ev, idx))
      .filter(Boolean)
    const normalizedTools = (spec.toolCalls || [])
      .map((tc, idx) => toToolCallRecord(tc, idx))
      .filter(Boolean)
    const normalizedArtifacts = dedupeArtifactRecords(spec.artifacts || [], 120)
    const normalizedEndpoints = dedupeStrings(spec.endpoints || [], 80)

    rawNodes.push({
      id: spec.id,
      col: spec.col,
      phase: spec.col + 1,
      role: spec.role,
      category: spec.category,
      title: cleanStr(spec.title) || spec.id,
      subtitle: cleanStr(spec.subtitle),
      metricTag: cleanStr(spec.metricTag),
      status: spec.status || 'pending',
      summary: boundDetailText(spec.summary, MAX_DETAIL_CHARS),
      blockerReason: boundDetailText(spec.blockerReason, MAX_DETAIL_CHARS),
      formula: boundDetailText(spec.formula, MAX_DETAIL_CHARS),
      evidence: normalizedEvidence,
      toolCalls: normalizedTools,
      artifacts: normalizedArtifacts,
      endpoints: normalizedEndpoints,
      metrics: {
        model: cleanStr(spec.model),
        confidence: Number.isFinite(Number(spec.confidence)) ? Math.round(Number(spec.confidence)) : 0,
        durationMs: Number.isFinite(Number(spec.durationMs)) ? Math.max(0, Number(spec.durationMs)) : 0,
        tokens: Number.isFinite(Number(spec.tokens)) ? Math.max(0, Number(spec.tokens)) : 0,
        evidenceCount: normalizedEvidence.length,
        toolCount: normalizedTools.length,
        artifactCount: normalizedArtifacts.length,
        endpointCount: normalizedEndpoints.length,
        httpStatus: Number(spec.httpStatus) || 0,
        parityMatched: Boolean(spec.parityMatched),
      },
    })
  }

  // ==================== COL 0 · Phase 1: Target & Static Analysis ====================
  const targetEvidence = []
  if (targetApk) {
    targetEvidence.push({
      id: 'ev-target-apk',
      kind: 'finding',
      role: 'static-analyst',
      phase: 1,
      title: 'Target APK',
      value: targetApk,
      evidence: packageName ? `Package: ${packageName}` : '',
    })
  }
  if (packageName) {
    targetEvidence.push({
      id: 'ev-pkg-name',
      kind: 'symbol',
      role: 'static-analyst',
      phase: 1,
      title: 'Package Identifier',
      value: packageName,
      evidence: targetSo ? `Native SO: ${targetSo}` : '',
    })
  }
  if (targetSo) {
    targetEvidence.push({
      id: 'ev-target-so',
      kind: 'symbol',
      role: 'static-analyst',
      phase: 1,
      title: 'Target Native Library',
      value: targetSo,
      evidence: 'ELF / JNI reverse engineering target',
    })
  }
  if (deviceSerial) {
    targetEvidence.push({
      id: 'ev-device',
      kind: 'finding',
      role: 'dynamic-debugger',
      phase: 2,
      title: 'ADB Device',
      value: deviceSerial,
      evidence: 'Connected Android runtime target',
    })
  }

  const targetStatus =
    targetApk || packageName || targetSo || apkInspectSteps.some((s) => s.ok) || milestones.static_mapped === 'verified'
      ? 'verified'
      : laneIsActive(staticLane)
        ? 'active'
        : 'pending'

  addNode({
    id: 'target-apk',
    col: 0,
    role: 'static-analyst',
    category: 'apk_target',
    title: targetApkName || packageName || caseName || 'Target APK Package',
    subtitle: [packageName, targetSo].filter(Boolean).join(' · ') || truncateText(goal, 34) || 'APK / ELF Intake',
    metricTag: targetSo ? baseName(targetSo) : packageName ? 'APK' : '',
    status: targetStatus,
    summary:
      goal ||
      staticLane?.conclusion ||
      (targetApk ? `Analyzing ${targetApkName} (${packageName || 'Android APK'}).` : 'Target binary intake and triage.'),
    evidence: targetEvidence,
    toolCalls: apkInspectSteps,
    artifacts: targetApk ? [{ path: targetApk, category: 'apk', detail: packageName ? `Package: ${packageName}` : 'Target Android binary' }] : [],
    model: staticLane?.model,
    confidence: targetStatus === 'verified' ? Math.max(90, Math.round((staticLane?.confidence || 0) * 100)) : 0,
    durationMs: sumStepDuration(apkInspectSteps) || Math.round((staticLane?.elapsed_ms || 0) * 0.25),
    tokens: staticLane?.total_tokens || 0,
  })

  // Static Symbols Node
  const topSymbol = bbStaticSymbols[0]
  const staticSymbolsVerified =
    milestones.static_mapped === 'verified' ||
    bbStaticSymbols.length > 0 ||
    staticSymbolSteps.some((s) => s.ok) ||
    laneIsCompleted(staticLane)
  const staticSymbolsStatus = laneIsBlocked(staticLane)
    ? 'blocked'
    : staticSymbolsVerified
      ? 'verified'
      : laneIsActive(staticLane)
        ? 'active'
        : 'pending'

  const staticSymbolEvidence = [
    ...bbStaticSymbols,
    ...(staticLane?.key_findings || []).map((f, i) => ({
      id: `kf-static-${i}`,
      kind: 'symbol',
      role: 'static-analyst',
      phase: 1,
      title: `Finding #${i + 1}`,
      value: f,
      evidence: 'Static Analyst conclusion',
    })),
  ]

  addNode({
    id: 'static-symbols',
    col: 0,
    role: 'static-analyst',
    category: 'static_symbol',
    title: topSymbol?.title || (staticSymbolSteps.length > 0 ? 'JADX Class & JNI Map' : 'Static Symbol Map'),
    subtitle:
      topSymbol?.value ||
      (staticSymbolSteps.length > 0
        ? `${staticSymbolSteps.length} JADX/Deobf scans · ${bbStaticSymbols.length} symbols`
        : staticLane?.conclusion || 'JADX decompilation & entrypoint discovery'),
    metricTag: bbStaticSymbols.length > 0 ? `${bbStaticSymbols.length} sym` : staticSymbolSteps.length > 0 ? `${staticSymbolSteps.length} scan` : '',
    status: staticSymbolsStatus,
    summary:
      staticLane?.conclusion ||
      latestReport?.lane_digests?.['static-analyst'] ||
      synthesis?.phase_progress?.static ||
      'Maps APK/DEX entrypoints, request builders, and JNI bridges via JADX and deobfuscation scanning.',
    blockerReason: laneIsBlocked(staticLane) ? staticLane?.gate_reason || staticLane?.error : '',
    evidence: staticSymbolEvidence,
    toolCalls: staticSymbolSteps,
    model: staticLane?.model,
    confidence: Math.round((staticLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(staticSymbolSteps) || staticLane?.elapsed_ms || 0,
    tokens: staticLane?.total_tokens || 0,
  })

  // Optional Col 0 Native/Crypto Node when native SO disassembly or Phase-1 crypto evidence exists
  const hasStaticCryptoNode = Boolean(
    bbStaticCrypto.length > 0 || staticNativeSteps.length > 0 || (targetSo && staticSymbolsVerified),
  )
  if (hasStaticCryptoNode) {
    const topNative = bbStaticCrypto[0]
    const nativeVerified =
      bbStaticCrypto.length > 0 || staticNativeSteps.some((s) => s.ok) || milestones.static_mapped === 'verified'
    addNode({
      id: 'static-crypto',
      col: 0,
      role: 'static-analyst',
      category: 'static_crypto',
      title: topNative?.title || (targetSo ? `${baseName(targetSo)} Crypto` : 'Native Crypto Routine'),
      subtitle:
        topNative?.value ||
        (staticNativeSteps.length > 0
          ? `${staticNativeSteps.length} ELF/disasm calls · ${targetSo || 'JNI routine'}`
          : `${targetSo} symbol & crypto offset`),
      metricTag: targetSo ? 'ELF/SO' : 'Crypto',
      status: laneIsBlocked(staticLane)
        ? 'blocked'
        : nativeVerified
          ? 'verified'
          : laneIsActive(staticLane)
            ? 'active'
            : 'pending',
      summary:
        topNative?.evidence ||
        topNative?.value ||
        `Localized native cryptographic/signing routine inside ${targetSo || 'target ELF binary'}.`,
      evidence: bbStaticCrypto.length > 0 ? bbStaticCrypto : targetSo ? [{ id: 'ev-so-native', kind: 'crypto', role: 'static-analyst', phase: 1, title: 'Native Target', value: targetSo, evidence: 'ELF analysis & disassembly' }] : [],
      toolCalls: staticNativeSteps,
      artifacts: targetSo ? [{ path: targetSo, category: 'native', detail: 'Target native ELF shared object' }] : [],
      model: staticLane?.model,
      confidence: Math.round((staticLane?.confidence || 0) * 100),
      durationMs: sumStepDuration(staticNativeSteps),
      tokens: staticLane?.total_tokens || 0,
    })
  }

  // ==================== COL 1 · Phase 2: Dynamic Capture & Protocol Contract ====================
  const primaryEndpoint = allEndpoints[0] || ''
  const dynamicTrafficVerified =
    milestones.dynamic_captured === 'verified' ||
    bbEndpoints.length > 0 ||
    dynamicTrafficSteps.some((s) => s.ok) ||
    synthesisEndpoints.length > 0
  const dynamicTrafficStatus = laneIsBlocked(dynamicLane)
    ? 'blocked'
    : dynamicTrafficVerified
      ? 'verified'
      : laneIsActive(dynamicLane)
        ? 'active'
        : 'pending'

  addNode({
    id: 'dynamic-traffic',
    col: 1,
    role: 'dynamic-debugger',
    category: 'dynamic_traffic',
    title: primaryEndpoint ? shortenEndpoint(primaryEndpoint) : 'Live Traffic & API Contract',
    subtitle:
      allEndpoints.length > 1
        ? `${allEndpoints.length} endpoints captured · ${shortenEndpoint(allEndpoints[1])}`
        : bbEndpoints[0]?.evidence ||
          dynamicLane?.conclusion ||
          'MITM flow inspection & HTTP header contract',
    metricTag: allEndpoints.length > 0 ? `${allEndpoints.length} API` : dynamicTrafficSteps.length > 0 ? `${dynamicTrafficSteps.length} flow` : '',
    status: dynamicTrafficStatus,
    summary:
      dynamicLane?.conclusion ||
      latestReport?.lane_digests?.['dynamic-debugger'] ||
      synthesis?.phase_progress?.dynamic ||
      'Captures live app requests, isolates target API routes, and records signed headers and payload contracts.',
    blockerReason: laneIsBlocked(dynamicLane) ? dynamicLane?.gate_reason || dynamicLane?.error : '',
    evidence: bbEndpoints,
    toolCalls: dynamicTrafficSteps,
    endpoints: allEndpoints,
    model: dynamicLane?.model,
    confidence: Math.round((dynamicLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(dynamicTrafficSteps) || Math.round((dynamicLane?.elapsed_ms || 0) * 0.5),
    tokens: dynamicLane?.total_tokens || 0,
  })

  // Dynamic Runtime Hook / Ground-Truth Vector Node
  const topHook = bbHooks[0]
  const dynamicHookVerified =
    bbHooks.length > 0 ||
    dynamicHookSteps.some((s) => s.ok) ||
    (milestones.dynamic_captured === 'verified' && laneIsCompleted(dynamicLane))
  const dynamicHookStatus = laneIsBlocked(dynamicLane)
    ? 'blocked'
    : dynamicHookVerified
      ? 'verified'
      : laneIsActive(dynamicLane)
        ? 'active'
        : 'pending'

  const dynamicHookEvidence = [
    ...bbHooks,
    ...(dynamicLane?.key_findings || []).map((f, i) => ({
      id: `kf-dyn-${i}`,
      kind: 'hook',
      role: 'dynamic-debugger',
      phase: 2,
      title: `Runtime Vector #${i + 1}`,
      value: f,
      evidence: 'Dynamic Debugger finding',
    })),
  ]

  addNode({
    id: 'dynamic-hooks',
    col: 1,
    role: 'dynamic-debugger',
    category: 'dynamic_hook',
    title: topHook?.title || (dynamicHookSteps.length > 0 ? 'Frida Runtime Hook' : 'Runtime Hook & Samples'),
    subtitle:
      laneIsBlocked(dynamicLane)
        ? truncateText(dynamicLane?.gate_reason || dynamicLane?.error || 'Awaiting device / APK unblock', 36)
        : topHook?.value ||
          (dynamicHookSteps.length > 0
            ? `${dynamicHookSteps.length} hook runs · ground-truth I/O vectors`
            : 'TLS unpinning & live signing parameter capture'),
    metricTag: dynamicHookSteps.length > 0 ? `${dynamicHookSteps.length} hook` : bbHooks.length > 0 ? `${bbHooks.length} vec` : '',
    status: dynamicHookStatus,
    summary:
      (laneIsBlocked(dynamicLane) ? dynamicLane?.gate_reason || dynamicLane?.error : '') ||
      topHook?.evidence ||
      dynamicLane?.conclusion ||
      'Injects Frida runtime hooks to dump plaintext inputs, secret keys, and ground-truth output signatures.',
    blockerReason: laneIsBlocked(dynamicLane) ? dynamicLane?.gate_reason || dynamicLane?.error : '',
    evidence: dynamicHookEvidence,
    toolCalls: dynamicHookSteps,
    model: dynamicLane?.model,
    confidence: Math.round((dynamicLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(dynamicHookSteps) || Math.round((dynamicLane?.elapsed_ms || 0) * 0.5),
    tokens: dynamicLane?.total_tokens || 0,
  })

  // ==================== COL 2 · Phase 3: Algorithm Restoration & Verification Gate ====================
  const primaryScript = algoArtifacts[0] ? algoArtifacts[0].label || baseName(algoArtifacts[0].path) : ''
  const topAlgoEvidence = bbAlgoCrypto[0]
  const algoVerified =
    milestones.algo_reproduced === 'verified' ||
    algoBuildSteps.some((s) => s.ok) ||
    bbAlgoCrypto.length > 0 ||
    Boolean(cleanStr(synthesis?.recovered_algo))
  const algoStatus = laneIsBlocked(algoLane)
    ? 'blocked'
    : algoVerified
      ? 'verified'
      : laneIsActive(algoLane)
        ? 'active'
        : 'pending'

  const algoEvidence = [
    ...bbAlgoCrypto,
    ...(algoLane?.key_findings || []).map((f, i) => ({
      id: `kf-algo-${i}`,
      kind: 'crypto',
      role: 'algo-restorer',
      phase: 3,
      title: `Algorithm Detail #${i + 1}`,
      value: f,
      evidence: 'Algo Restorer finding',
    })),
  ]

  addNode({
    id: 'algo-engine',
    col: 2,
    role: 'algo-restorer',
    category: 'algo_engine',
    title: primaryScript || topAlgoEvidence?.title || 'Algorithm Restoration Engine',
    subtitle:
      laneIsBlocked(algoLane)
        ? truncateText(algoLane?.gate_reason || algoLane?.error || 'Waiting for upstream vectors', 36)
        : truncateText(topAlgoEvidence?.value || synthesis?.recovered_algo || algoLane?.conclusion, 36) ||
          'Clean-room Python / Emulation signer reconstruction',
    metricTag: primaryScript ? 'Script' : algoBuildSteps.length > 0 ? `${algoBuildSteps.length} run` : '',
    status: algoStatus,
    summary:
      algoLane?.conclusion ||
      latestReport?.lane_digests?.['algo-restorer'] ||
      synthesis?.phase_progress?.algo ||
      'Reconstructs exact signing and encryption algorithms into a deterministic standalone implementation.',
    blockerReason: laneIsBlocked(algoLane) ? algoLane?.gate_reason || algoLane?.error : '',
    formula: cleanStr(synthesis?.recovered_algo) || topAlgoEvidence?.value || '',
    evidence: algoEvidence,
    toolCalls: algoBuildSteps,
    artifacts: algoArtifacts,
    model: algoLane?.model,
    confidence: Math.round((algoLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(algoBuildSteps) || Math.round((algoLane?.elapsed_ms || 0) * 0.6),
    tokens: algoLane?.total_tokens || 0,
  })

  // Verification Gate Node (Byte-for-Byte Parity, plus HTTP probe if combined)
  const parityGap = milestones.parity_verified === 'gap'
  const parityFailedOnly =
    !parityPassed && paritySteps.length > 0 && paritySteps.every((s) => !isParityStepPassed(s))
  const combinedGatePassed = hasSeparateProbeNode ? parityPassed : parityPassed || probePassed
  const gateStatus =
    laneIsBlocked(algoLane) || parityGap || parityFailedOnly
      ? 'blocked'
      : combinedGatePassed
        ? 'verified'
        : laneIsActive(algoLane)
          ? 'active'
          : 'pending'

  const parityBadge = parityPassed
    ? '100% Match'
    : !hasSeparateProbeNode && probeMeta?.statusCode
      ? `HTTP ${probeMeta.statusCode}`
      : paritySteps.length > 0
        ? 'Diff'
        : ''

  addNode({
    id: 'verify-parity',
    col: 2,
    role: 'algo-restorer',
    category: 'verification_gate',
    title: parityPassed ? 'Byte-for-Byte Parity Gate' : 'Verification & Parity Gate',
    subtitle: parityPassed
      ? bbParity[0]?.value || 'matched=true · 0 diff bytes against ground truth'
      : parityFailedOnly
        ? 'Signature mismatch — refinement required'
        : laneIsBlocked(algoLane)
          ? truncateText(algoLane?.gate_reason || 'Blocked on upstream parity vectors', 36)
          : 'verify_parity byte-level output check',
    metricTag: parityBadge,
    status: gateStatus,
    summary:
      bbParity[0]?.evidence ||
      bbParity[0]?.value ||
      (parityPassed
        ? 'Verified byte-for-byte output equivalence between reconstructed algorithm and captured runtime samples.'
        : 'Verification gate requiring exact byte-level parity match or asserted live HTTP 200 probe before promotion.'),
    blockerReason:
      parityGap || parityFailedOnly
        ? 'Byte-for-byte parity assertion not yet satisfied.'
        : laneIsBlocked(algoLane)
          ? algoLane?.gate_reason || algoLane?.error
          : '',
    evidence: bbParity,
    toolCalls: hasSeparateProbeNode ? paritySteps : [...paritySteps, ...probeSteps],
    parityMatched: parityPassed,
    httpStatus: !hasSeparateProbeNode ? probeMeta?.statusCode || 0 : 0,
    model: algoLane?.model,
    confidence: parityPassed ? Math.max(95, Math.round((algoLane?.confidence || 0) * 100)) : Math.round((algoLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(hasSeparateProbeNode ? paritySteps : [...paritySteps, ...probeSteps]),
    tokens: algoLane?.total_tokens || 0,
  })

  // Dedicated Live HTTP Probe Node when http_probe ran
  if (hasSeparateProbeNode) {
    const httpCode = probeMeta?.statusCode || 0
    const probeStatus = probePassed
      ? 'verified'
      : probeSteps.some((s) => !s.ok || (s.parsed && s.parsed.expect_passed === false))
        ? 'blocked'
        : laneIsActive(algoLane) || laneIsActive(deployLane)
          ? 'active'
          : 'pending'

    addNode({
      id: 'live-probe',
      col: 2,
      role: probeMeta?.step?.role || 'algo-restorer',
      category: 'verification_gate',
      title: httpCode ? `Live HTTP ${httpCode} Probe` : 'Live Endpoint Probe',
      subtitle: probePassed
        ? `${probeMeta?.method || 'HTTP'} ${shortenEndpoint(probeMeta?.url) || 'endpoint'} · assertions passed`
        : httpCode
          ? `HTTP ${httpCode} · assertions not yet satisfied`
          : 'End-to-end live API validation',
      metricTag: httpCode ? `HTTP ${httpCode}` : 'Probe',
      status: probeStatus,
      summary: probePassed
        ? `Live server accepted reconstructed signature with HTTP ${httpCode} and all response assertions passed.`
        : `Executed ${probeSteps.length} live HTTP probe(s) against target endpoint.`,
      blockerReason:
        probeStatus === 'blocked'
          ? `Live probe returned HTTP ${httpCode || 'error'} without passing assertions.`
          : '',
      evidence: probeMeta?.url
        ? [
            {
              id: 'ev-http-probe',
              kind: 'parity',
              role: probeMeta.step.role,
              phase: 3,
              title: `HTTP ${httpCode || 'Probe'}`,
              value: `${probeMeta.method || 'GET'} ${probeMeta.url}`,
              evidence: probePassed ? 'expect_passed=true (live verification passed)' : 'Awaiting assertion pass',
            },
          ]
        : [],
      toolCalls: probeSteps,
      endpoints: probeMeta?.url ? [`${probeMeta.method || 'GET'} ${probeMeta.url}`.trim()] : [],
      httpStatus: httpCode,
      parityMatched: probePassed,
      model: (laneByRole.get(probeMeta?.step?.role) || algoLane)?.model,
      confidence: probePassed ? 98 : 40,
      durationMs: sumStepDuration(probeSteps),
      tokens: algoLane?.total_tokens || 0,
    })
  }

  // ==================== COL 3 · Phase 4: Service Reconstruction & Production Delivery ====================
  const gatewayVerified =
    gatewaySteps.some((s) => s.ok) ||
    bbGateway.length > 0 ||
    synthesisEndpoints.length > 0 ||
    milestones.service_deployed === 'verified'
  const gatewayStatus = laneIsBlocked(deployLane)
    ? 'blocked'
    : gatewayVerified
      ? 'verified'
      : laneIsActive(deployLane)
        ? 'active'
        : 'pending'

  const gatewayTitle =
    bbGateway[0]?.title ||
    (synthesisEndpoints[0] ? `Gateway · ${shortenEndpoint(synthesisEndpoints[0])}` : 'Local OpenAPI Gateway')

  addNode({
    id: 'gateway-route',
    col: 3,
    role: 'service-deployer',
    category: 'gateway_route',
    title: gatewayTitle,
    subtitle:
      laneIsBlocked(deployLane)
        ? truncateText(deployLane?.gate_reason || deployLane?.error || 'Held until parity passes', 36)
        : bbGateway[0]?.value ||
          (synthesisEndpoints.length > 0
            ? `${synthesisEndpoints.length} verified route(s) · managed signer wired`
            : 'Promotes verified signer into OpenAPI HTTP gateway'),
    metricTag: synthesisEndpoints.length > 0 ? `${synthesisEndpoints.length} API` : gatewayVerified ? 'OpenAPI' : '',
    status: gatewayStatus,
    summary:
      bbGateway[0]?.evidence ||
      deployLane?.conclusion ||
      latestReport?.lane_digests?.['service-deployer'] ||
      synthesis?.phase_progress?.deploy ||
      'Exposes the reconstructed signing algorithm behind a production-ready local OpenAPI gateway.',
    blockerReason: laneIsBlocked(deployLane) ? deployLane?.gate_reason || deployLane?.error : '',
    evidence: bbGateway,
    toolCalls: gatewaySteps,
    endpoints: synthesisEndpoints.length > 0 ? synthesisEndpoints : allEndpoints,
    model: deployLane?.model,
    confidence: Math.round((deployLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(gatewaySteps) || Math.round((deployLane?.elapsed_ms || 0) * 0.5),
    tokens: deployLane?.total_tokens || 0,
  })

  // Production Deployment Bundle Node
  const deployReady = Boolean(
    synthesis?.deployment_ready ||
      milestones.service_deployed === 'verified' ||
      deployExportSteps.some((s) => s.ok) ||
      (deployArtifacts.length > 0 && laneIsCompleted(deployLane)),
  )
  const deployBundleStatus = laneIsBlocked(deployLane)
    ? 'blocked'
    : deployReady
      ? 'verified'
      : laneIsActive(deployLane)
        ? 'active'
        : 'pending'

  const bundleHighlights = []
  if (deployArtifacts.some((a) => /openapi/i.test(a.path))) bundleHighlights.push('OpenAPI')
  if (deployArtifacts.some((a) => /dockerfile/i.test(a.path))) bundleHighlights.push('Dockerfile')
  if (deployArtifacts.some((a) => /compose/i.test(a.path))) bundleHighlights.push('Compose')
  if (deployArtifacts.some((a) => /(scripts\/|\.py$|\.js$)/i.test(a.path))) bundleHighlights.push('scripts/')

  const deployEvidence = [
    ...bbDeploy,
    ...(deployLane?.key_findings || []).map((f, i) => ({
      id: `kf-deploy-${i}`,
      kind: 'deploy',
      role: 'service-deployer',
      phase: 4,
      title: `Delivery Artifact #${i + 1}`,
      value: f,
      evidence: 'Service Deployer output',
    })),
  ]

  addNode({
    id: 'deploy-bundle',
    col: 3,
    role: 'service-deployer',
    category: 'deploy_bundle',
    title: 'Production Delivery Bundle',
    subtitle:
      bundleHighlights.length > 0
        ? bundleHighlights.join(' · ')
        : deployArtifacts.length > 0
          ? `${deployArtifacts.length} artifacts packaged`
          : 'OpenAPI · Dockerfile · docker-compose · scripts/',
    metricTag: deployReady ? 'Ready' : deployArtifacts.length > 0 ? `${deployArtifacts.length} files` : '',
    status: deployBundleStatus,
    summary:
      synthesis?.executive_summary ||
      deployLane?.conclusion ||
      'Exports self-contained OpenAPI specification, Dockerfile, docker-compose.yml, and verified runtime scripts.',
    blockerReason: laneIsBlocked(deployLane) ? deployLane?.gate_reason || deployLane?.error : '',
    evidence: deployEvidence,
    toolCalls: deployExportSteps,
    artifacts: deployArtifacts.length > 0 ? deployArtifacts : allArtifacts,
    endpoints: synthesisEndpoints,
    model: deployLane?.model,
    confidence: deployReady ? Math.max(95, Math.round((deployLane?.confidence || 0) * 100)) : Math.round((deployLane?.confidence || 0) * 100),
    durationMs: sumStepDuration(deployExportSteps) || Math.round((deployLane?.elapsed_ms || 0) * 0.5),
    tokens: deployLane?.total_tokens || 0,
  })

  // ==================== Deterministic Zero-Overlap Coordinate Layout ====================
  const nodesByCol = [[], [], [], []]
  for (const n of rawNodes) {
    nodesByCol[n.col].push(n)
  }

  const maxStackH = Math.max(
    ...nodesByCol.map((list) =>
      list.length > 0 ? list.length * LAYOUT.NODE_H + (list.length - 1) * LAYOUT.NODE_GAP_Y : 0,
    ),
  )
  const colBodyH = Math.max(296, maxStackH + 40)
  const colH = LAYOUT.COL_HEADER_H + colBodyH + LAYOUT.COL_PAD_BOTTOM
  const totalWidth =
    LAYOUT.PAD_X * 2 + PHASE_DEFS.length * LAYOUT.COL_W + (PHASE_DEFS.length - 1) * LAYOUT.COL_GAP
  const totalHeight = LAYOUT.PAD_Y * 2 + colH

  const columns = []
  const nodes = []
  const nodeById = new Map()

  for (const phaseDef of PHASE_DEFS) {
    const colNodes = nodesByCol[phaseDef.col]
    const colX = LAYOUT.PAD_X + phaseDef.col * (LAYOUT.COL_W + LAYOUT.COL_GAP)
    const stackH =
      colNodes.length > 0
        ? colNodes.length * LAYOUT.NODE_H + (colNodes.length - 1) * LAYOUT.NODE_GAP_Y
        : 0
    const startY = LAYOUT.PAD_Y + LAYOUT.COL_HEADER_H + Math.round((colBodyH - stackH) / 2)

    colNodes.forEach((node, rowIdx) => {
      const x = colX + Math.round((LAYOUT.COL_W - LAYOUT.NODE_W) / 2)
      const y = startY + rowIdx * (LAYOUT.NODE_H + LAYOUT.NODE_GAP_Y)
      const placed = {
        ...node,
        row: rowIdx,
        x,
        y,
        w: LAYOUT.NODE_W,
        h: LAYOUT.NODE_H,
        cx: x + LAYOUT.NODE_W / 2,
        cy: y + LAYOUT.NODE_H / 2,
      }
      nodes.push(placed)
      nodeById.set(placed.id, placed)
    })

    const lane = laneByRole.get(phaseDef.role) || null
    columns.push({
      ...phaseDef,
      x: colX,
      y: LAYOUT.PAD_Y,
      w: LAYOUT.COL_W,
      h: colH,
      nodeCount: colNodes.length,
      milestoneStatus: milestones[phaseDef.milestoneKey],
      status: inferColumnStatus(phaseDef, colNodes, lane, milestones),
      model: cleanStr(lane?.model),
    })
  }

  // ==================== Directed Causal Edges & Smooth Cubic Bézier Routing ====================
  const rawEdges = []
  const addEdge = ({ id, from, to, labelKey, labelParams, labelEn, labelZh, kind, latencyMs, detail, forceVerified }) => {
    const src = nodeById.get(from)
    const dst = nodeById.get(to)
    if (!src || !dst || from === to) return
    rawEdges.push({
      id,
      from,
      to,
      label: labelZh || labelEn,
      labelEn: labelEn || labelZh,
      labelZh: labelZh || labelEn,
      labelKey: labelKey || 'callGraph.edgeLabels.handoff',
      labelParams: labelParams || undefined,
      kind: kind || 'handoff',
      status: inferEdgeStatus(src, dst, forceVerified),
      latencyMs: Number.isFinite(Number(latencyMs)) ? Math.max(0, Number(latencyMs)) : 0,
      detail: cleanStr(detail),
      phase: dst.phase,
    })
  }

  // Col 0 causal flow
  addEdge({
    id: 'e-target-symbols',
    from: 'target-apk',
    to: 'static-symbols',
    labelKey: 'callGraph.edgeLabels.staticDecompile',
    labelEn: 'JADX / ELF Disasm',
    labelZh: 'JADX 反编译',
    kind: 'static',
    latencyMs: sumStepDuration(staticSymbolSteps) || nodeById.get('static-symbols')?.metrics.durationMs,
    detail: `Decompiled ${targetApkName || packageName || 'APK'} and recovered static symbol & JNI entrypoints.`,
  })

  if (nodeById.has('static-crypto')) {
    addEdge({
      id: 'e-symbols-crypto',
      from: 'static-symbols',
      to: 'static-crypto',
      labelKey: 'callGraph.edgeLabels.staticCrypto',
      labelEn: 'Locate Crypto Routine',
      labelZh: '定位签名加密',
      kind: 'static',
      latencyMs: sumStepDuration(staticNativeSteps),
      detail: `Traced Java/JNI calls into ${targetSo || 'native crypto routine'}.`,
    })
  }

  // Col 0 -> Col 1 handoff
  addEdge({
    id: 'e-static-traffic',
    from: 'static-symbols',
    to: 'dynamic-traffic',
    labelKey: 'callGraph.edgeLabels.captureTraffic',
    labelEn: 'Capture Live Contract',
    labelZh: '抓取协议流量',
    kind: 'dynamic',
    latencyMs: sumStepDuration(dynamicTrafficSteps),
    detail:
      allEndpoints.length > 0
        ? `Mapped static endpoints to live captured traffic (${allEndpoints.length} APIs).`
        : 'Uses static URL/header clues to isolate live target HTTP flows.',
  })

  addEdge({
    id: 'e-static-hooks',
    from: nodeById.has('static-crypto') ? 'static-crypto' : 'static-symbols',
    to: 'dynamic-hooks',
    labelKey: 'callGraph.edgeLabels.hookSamples',
    labelEn: 'Capture Sign Samples',
    labelZh: '抓取签名样本',
    kind: 'dynamic',
    latencyMs: sumStepDuration(dynamicHookSteps),
    detail: 'Attaches Frida runtime hooks on identified signing symbols to capture ground-truth input/output vectors.',
  })

  // Col 1 -> Col 2 handoff
  addEdge({
    id: 'e-traffic-algo',
    from: 'dynamic-traffic',
    to: 'algo-engine',
    labelKey: 'callGraph.edgeLabels.reconstructAlgo',
    labelEn: 'Algorithm Restoration',
    labelZh: 'Python 还原',
    kind: 'algo',
    latencyMs: sumStepDuration(algoBuildSteps),
    detail: 'Feeds live HTTP headers, body parameters, and contract schema into clean-room algorithm reconstruction.',
  })

  addEdge({
    id: 'e-hooks-parity',
    from: 'dynamic-hooks',
    to: 'verify-parity',
    labelKey: 'callGraph.edgeLabels.groundTruthVectors',
    labelEn: 'Ground-Truth Vectors',
    labelZh: '真值向量对照',
    kind: 'parity',
    latencyMs: sumStepDuration(paritySteps),
    detail: 'Supplies live runtime Frida hook vectors as ground truth for byte-for-byte parity verification.',
  })

  // Col 2 verification progression
  addEdge({
    id: 'e-algo-parity',
    from: 'algo-engine',
    to: 'verify-parity',
    labelKey: parityPassed ? 'callGraph.edgeLabels.verifyParity' : 'callGraph.edgeLabels.verifyPending',
    labelEn: parityPassed ? 'Byte Parity 100%' : 'Parity Verification',
    labelZh: parityPassed ? '字节级 Parity 100%' : '一致性校验',
    kind: 'parity',
    latencyMs: sumStepDuration(paritySteps),
    detail: parityPassed
      ? 'Reconstructed algorithm matched ground-truth signatures byte-for-byte (100% parity).'
      : 'Validates reconstructed script output against captured runtime signatures.',
    forceVerified: parityPassed,
  })

  if (nodeById.has('live-probe')) {
    const httpCode = probeMeta?.statusCode || 200
    addEdge({
      id: 'e-parity-probe',
      from: 'verify-parity',
      to: 'live-probe',
      labelKey: probePassed ? 'callGraph.edgeLabels.httpProbePass' : 'callGraph.edgeLabels.httpProbeCheck',
      labelParams: probePassed ? { code: httpCode } : undefined,
      labelEn: probePassed ? `HTTP ${httpCode} Live Pass` : 'Live Endpoint Probe',
      labelZh: probePassed ? `HTTP ${httpCode} 实测` : '线上接口探测',
      kind: 'probe',
      latencyMs: probeMeta?.latencyMs || sumStepDuration(probeSteps),
      detail: probePassed
        ? `Sent live signed request to upstream endpoint and confirmed HTTP ${httpCode} assertion pass.`
        : 'Tests reconstructed signature against live remote endpoint.',
      forceVerified: probePassed,
    })
  }

  // Col 2 -> Col 3 service promotion & delivery
  addEdge({
    id: 'e-verify-gateway',
    from: 'verify-parity',
    to: 'gateway-route',
    labelKey: 'callGraph.edgeLabels.promoteGateway',
    labelEn: 'Publish OpenAPI Gateway',
    labelZh: '发布 OpenAPI 网关',
    kind: 'deploy',
    latencyMs: sumStepDuration(gatewaySteps),
    detail: 'Promotes verified signer into CAP local OpenAPI HTTP Gateway with managed signing middleware.',
  })

  if (nodeById.has('live-probe')) {
    const httpCode = probeMeta?.statusCode || 200
    addEdge({
      id: 'e-probe-bundle',
      from: 'live-probe',
      to: 'deploy-bundle',
      labelKey: probePassed ? 'callGraph.edgeLabels.verifiedBundle' : 'callGraph.edgeLabels.exportBundle',
      labelParams: probePassed ? { code: httpCode } : undefined,
      labelEn: probePassed ? `HTTP ${httpCode} Verified` : 'Package Docker & Spec',
      labelZh: probePassed ? `HTTP ${httpCode} 实测交付` : '打包 Docker 交付物',
      kind: 'deploy',
      latencyMs: sumStepDuration(deployExportSteps),
      detail: 'Live endpoint validation unlocks production Docker & OpenAPI bundle delivery.',
    })
  }

  addEdge({
    id: 'e-gateway-bundle',
    from: 'gateway-route',
    to: 'deploy-bundle',
    labelKey: 'callGraph.edgeLabels.exportBundle',
    labelEn: 'Package Docker & Spec',
    labelZh: '打包 Docker 交付物',
    kind: 'deploy',
    latencyMs: sumStepDuration(deployExportSteps),
    detail: 'Exports OpenAPI spec, Dockerfile, docker-compose.yml, and verified runtime scripts for deployment.',
  })

  // Compute Bezier paths & non-overlapping midpoint label coordinates
  const gutterLabels = new Map()
  const edges = rawEdges.map((edge) => {
    const src = nodeById.get(edge.from)
    const dst = nodeById.get(edge.to)
    const geom = computeEdgeGeometry(src, dst)
    let mid = evalCubicBezier(geom, 0.5)

    // De-conflict labels within the same gutter
    const bucketKey = geom.orientation === 'horizontal' ? `h-${src.col}-${dst.col}` : `v-${src.col}`
    const existing = gutterLabels.get(bucketKey) || []
    for (const prev of existing) {
      if (Math.abs(prev.x - mid.x) < 76 && Math.abs(prev.y - mid.y) < 24) {
        mid = { x: mid.x, y: mid.y + (mid.y >= prev.y ? 22 : -22) }
      }
    }
    existing.push(mid)
    gutterLabels.set(bucketKey, existing)

    return {
      ...edge,
      pathD: geom.pathD,
      labelX: mid.x,
      labelY: mid.y,
      orientation: geom.orientation,
    }
  })

  // Ordered causal walkthrough sequence from Target APK -> Delivery Bundle
  const walkthrough = [...nodes]
    .sort((a, b) => a.col - b.col || a.row - b.row)
    .map((n) => n.id)

  // Executive KPI telemetry
  const verifiedMilestoneCount = MILESTONE_KEYS.filter((k) => milestones[k] === 'verified').length
  const promptTokens =
    Number(session.total_prompt_tokens) ||
    lanes.reduce((acc, l) => acc + (Number(l.prompt_tokens) || 0), 0)
  const completionTokens =
    Number(session.total_completion_tokens) ||
    lanes.reduce((acc, l) => acc + (Number(l.completion_tokens) || 0), 0)
  const totalTokens =
    Number(session.total_tokens) ||
    promptTokens + completionTokens ||
    lanes.reduce((acc, l) => acc + (Number(l.total_tokens) || 0), 0)
  const elapsedMs =
    Number(session.elapsed_ms) ||
    lanes.reduce((max, l) => Math.max(max, Number(l.elapsed_ms) || 0), 0)

  const inferredVerdict =
    cleanStr(synthesis?.overall_verdict).toLowerCase() ||
    (verifiedMilestoneCount === 5
      ? 'confirmed'
      : verifiedMilestoneCount >= 2
        ? 'conditional'
        : 'unproven')

  const kpis = {
    verdict: inferredVerdict,
    deploymentReady: deployReady,
    verifiedMilestones: `${verifiedMilestoneCount}/${MILESTONE_KEYS.length}`,
    verifiedMilestoneCount,
    totalMilestoneCount: MILESTONE_KEYS.length,
    totalTokens,
    promptTokens,
    completionTokens,
    elapsedMs,
    blackboardCount: blackboard.length,
    rounds: Math.max(1, Number(session.current_round) || 1),
    endpointCount: allEndpoints.length,
    artifactCount: allArtifacts.length,
    blockedCount: nodes.filter((n) => n.status === 'blocked').length,
    activeCount: nodes.filter((n) => n.status === 'active').length,
    sessionStatus: cleanStr(session.status) || 'idle',
  }

  return {
    empty: false,
    width: totalWidth,
    height: totalHeight,
    columns,
    nodes,
    edges,
    walkthrough,
    kpis,
    meta: {
      sessionId: cleanStr(session.id),
      caseName,
      goal,
      targetApk,
      targetApkName,
      packageName,
      targetSo,
      deviceSerial,
      updatedAt: cleanStr(session.updated_at || synthesis?.generated_at || ''),
      executiveSummary: cleanStr(synthesis?.executive_summary),
      recoveredAlgo: cleanStr(synthesis?.recovered_algo),
      synthesisModel: cleanStr(synthesis?.synthesis_model),
      remainingGaps: Array.isArray(synthesis?.remaining_gaps) ? dedupeStrings(synthesis.remaining_gaps, 24) : [],
      recommendedNext: Array.isArray(synthesis?.recommended_next) ? dedupeStrings(synthesis.recommended_next, 24) : [],
      verifiedEndpoints: allEndpoints,
      deploymentPaths: allArtifacts.map((a) => a.path),
      artifacts: allArtifacts,
      blackboard,
      lanes: lanes.map((l) => ({
        role: cleanStr(l.role),
        phase: Number(l.phase) || 0,
        status: cleanStr(l.status) || 'pending',
        model: cleanStr(l.model),
        stepsCount: Array.isArray(l.steps) ? l.steps.length : 0,
        tokens: Number(l.total_tokens) || (Number(l.prompt_tokens) || 0) + (Number(l.completion_tokens) || 0),
        elapsedMs: Number(l.elapsed_ms) || 0,
        verdict: cleanStr(l.verdict),
        confidence: Math.round((Number(l.confidence) || 0) * 100),
        conclusion: cleanStr(l.conclusion),
        gateReason: cleanStr(l.gate_reason || l.error),
      })),
    },
  }
}

// ==================== Standalone Single-File Commercial HTML Brief Exporter ====================

function getExportCopy(locale) {
  const isZh = String(locale || 'zh-CN').toLowerCase().startsWith('zh')
  if (isZh) {
    return {
      lang: 'zh-CN',
      docTitle: 'CAP 逆向调用链路与服务还原总结报告',
      brandTag: 'CAP 逆向工程工作台 · 执行级调用链路简报',
      themeToggle: '切换浅色 / 深色主题',
      kpiMilestones: '逆向里程碑',
      kpiEndpoints: '已验证接口',
      kpiArtifacts: '交付产物',
      kpiElapsed: '总分析耗时',
      kpiTokens: '总 Token 消耗',
      kpiRounds: '协同轮次',
      deployReady: '部署就绪',
      deployPending: '推进中',
      phaseAll: '全部阶段',
      phase1: '01 静态分析',
      phase2: '02 动态取证',
      phase3: '03 算法与校验',
      phase4: '04 服务交付',
      replayBtn: '播放调用链路',
      pauseBtn: '暂停回放',
      prevBtn: '上一步',
      nextBtn: '下一步',
      closeBtn: '关闭',
      fitBtn: '自适应',
      panHint: '拖拽平移 · 滚轮缩放 · 单击检视 · 双击节点自动加宽展开详情',
      inspectorNode: '节点证据检视',
      inspectorEdge: '因果连线检视',
      inspectorEmpty: '点击图谱中的任意节点或连线，查看该环节的可展开结构化证据、工具调用参数与输出、产物路径及上下游链路。',
      widenBtn: '加宽',
      narrowBtn: '收窄',
      expandAll: '全部展开',
      collapseAll: '全部收起',
      searchPlaceholder: '搜索证据、符号、工具输出...',
      filterAll: '全部',
      filterTool: '工具',
      noMatches: '当前搜索或筛选条件下无匹配项。',
      resetFilter: '重置筛选',
      loadMorePrefix: '展开更多（剩余 ',
      loadMoreSuffix: ' 条）',
      summarySec: '执行摘要与还原结论',
      algoSec: '已还原算法与协议契约',
      endpointsSec: '已验证接口与交付产物清单',
      blackboardSec: '共享证据黑板台账',
      lanesSec: '4 阶段专家通道执行汇总',
      copyBtn: '复制',
      copiedBtn: '已复制',
      colRole: '专家角色',
      colModel: '执行模型',
      colStatus: '状态',
      colSteps: '步骤',
      colTokens: 'Token',
      colElapsed: '耗时',
      colConclusion: '阶段结论',
      colKind: '类型',
      colTitle: '证据标题',
      colValue: '证据值',
      colDetail: '佐证说明',
      statusMap: { verified: '已验证', active: '推进中', blocked: '受阻', pending: '待推进' },
      catMap: {
        apk_target: '目标应用',
        static_symbol: '静态符号',
        static_crypto: 'Native / 加密',
        dynamic_traffic: '实测流量',
        dynamic_hook: '动态 Hook',
        algo_engine: '算法还原脚本',
        verification_gate: '校验门禁',
        gateway_route: 'OpenAPI 网关',
        deploy_bundle: '生产交付包',
      },
      kindMap: {
        symbol: '符号',
        endpoint: '接口',
        crypto: '加密',
        hook: 'Hook',
        parity: '校验',
        gateway: '网关',
        deploy: '交付',
        finding: '发现',
        tool: '工具',
      },
      artCatMap: {
        apk: 'APK',
        native: 'Native SO',
        script: '脚本',
        openapi: 'OpenAPI',
        docker: 'Docker',
        config: '配置',
        artifact: '产物',
      },
      stepPrefix: '步骤',
      evidenceTitle: '证据明细',
      toolsTitle: '工具调用记录',
      artifactsTitle: '产物与脚本路径',
      endpointsTitle: '已验证接口',
      connectedEdgesTitle: '上下游关联链路',
      incomingTitle: '上游输入',
      outgoingTitle: '下游输出',
      formulaTitle: '还原算法 / 契约',
      blockerTitle: '阻塞 / 缺口说明',
      provenanceLabel: '佐证来源',
      revisionPrefix: '已校正 v',
      revisionReason: '修订理由',
      previousValue: '修订前旧值',
      planLabel: '执行计划',
      thinkingLabel: '推理过程',
      argsLabel: '调用参数 (JSON)',
      outputLabel: '返回输出',
      errorLabel: '错误详情',
      artifactPath: '完整路径',
      artifactDetail: '来源与说明',
      upstreamLabel: '上游节点',
      downstreamLabel: '下游节点',
      sourceEvidenceTitle: '上游节点证据',
      targetEvidenceTitle: '下游节点证据',
      toolOk: '成功',
      toolErr: '失败',
      noRows: '暂无记录',
      generatedAt: '生成时间',
    }
  }
  return {
    lang: 'en',
    docTitle: 'CAP Reverse Engineering Call-Chain & Service Restoration Brief',
    brandTag: 'CAP Workbench · Executive RE Call-Chain Brief',
    themeToggle: 'Toggle Light / Dark Theme',
    kpiMilestones: 'RE Milestones',
    kpiEndpoints: 'Verified APIs',
    kpiArtifacts: 'Delivery Artifacts',
    kpiElapsed: 'Total Duration',
    kpiTokens: 'Total Tokens',
    kpiRounds: 'Swarm Rounds',
    deployReady: 'Deployment Ready',
    deployPending: 'In Progress',
    phaseAll: 'All Phases',
    phase1: '01 Static',
    phase2: '02 Dynamic',
    phase3: '03 Algo & Parity',
    phase4: '04 Deploy',
    replayBtn: 'Replay Call Chain',
    pauseBtn: 'Pause Replay',
    prevBtn: 'Prev',
    nextBtn: 'Next',
    closeBtn: 'Close',
    fitBtn: 'Fit View',
    panHint: 'Drag to pan · Scroll to zoom · Click to inspect · Double-click node for wide expanded view',
    inspectorNode: 'Node Evidence Inspector',
    inspectorEdge: 'Causal Link Inspector',
    inspectorEmpty: 'Click any node or edge on the architecture canvas to inspect expandable evidence, tool call args/outputs, artifacts, and connected links.',
    widenBtn: 'Widen',
    narrowBtn: 'Narrow',
    expandAll: 'Expand All',
    collapseAll: 'Collapse All',
    searchPlaceholder: 'Search evidence, symbols, tool outputs...',
    filterAll: 'All',
    filterTool: 'Tools',
    noMatches: 'No items match the current search or filter.',
    resetFilter: 'Reset filter',
    loadMorePrefix: 'Show more (',
    loadMoreSuffix: ' remaining)',
    summarySec: 'Executive Synthesis & Verdict',
    algoSec: 'Recovered Algorithm & Contract',
    endpointsSec: 'Verified Endpoints & Delivery Artifacts',
    blackboardSec: 'Shared Evidence Blackboard Ledger',
    lanesSec: '4-Specialist Execution Summary',
    copyBtn: 'Copy',
    copiedBtn: 'Copied',
    colRole: 'Specialist',
    colModel: 'Model',
    colStatus: 'Status',
    colSteps: 'Steps',
    colTokens: 'Tokens',
    colElapsed: 'Duration',
    colConclusion: 'Conclusion',
    colKind: 'Kind',
    colTitle: 'Title',
    colValue: 'Value',
    colDetail: 'Evidence',
    statusMap: { verified: 'Verified', active: 'Active', blocked: 'Blocked', pending: 'Pending' },
    catMap: {
      apk_target: 'Target APK',
      static_symbol: 'Static Symbol',
      static_crypto: 'Native / Crypto',
      dynamic_traffic: 'Live Traffic',
      dynamic_hook: 'Runtime Hook',
      algo_engine: 'Algo Script',
      verification_gate: 'Verification Gate',
      gateway_route: 'OpenAPI Gateway',
      deploy_bundle: 'Delivery Bundle',
    },
    kindMap: {
      symbol: 'Symbol',
      endpoint: 'API',
      crypto: 'Crypto',
      hook: 'Hook',
      parity: 'Parity',
      gateway: 'Gateway',
      deploy: 'Deploy',
      finding: 'Finding',
      tool: 'Tool',
    },
    artCatMap: {
      apk: 'APK',
      native: 'Native SO',
      script: 'Script',
      openapi: 'OpenAPI',
      docker: 'Docker',
      config: 'Config',
      artifact: 'Artifact',
    },
    stepPrefix: 'Step',
    evidenceTitle: 'Evidence Details',
    toolsTitle: 'Tool Call Records',
    artifactsTitle: 'Artifacts & Script Paths',
    endpointsTitle: 'Verified Endpoints',
    connectedEdgesTitle: 'Connected Call Chain',
    incomingTitle: 'Incoming',
    outgoingTitle: 'Outgoing',
    formulaTitle: 'Recovered Algorithm',
    blockerTitle: 'Blocker / Gap Detail',
    provenanceLabel: 'Evidence Provenance',
    revisionPrefix: 'Revised v',
    revisionReason: 'Revision Reason',
    previousValue: 'Previous Value',
    planLabel: 'Plan',
    thinkingLabel: 'Reasoning / Thinking',
    argsLabel: 'Arguments (JSON)',
    outputLabel: 'Output',
    errorLabel: 'Error',
    artifactPath: 'Full Path',
    artifactDetail: 'Source / Detail',
    upstreamLabel: 'Upstream Source',
    downstreamLabel: 'Downstream Target',
    sourceEvidenceTitle: 'Source Node Evidence',
    targetEvidenceTitle: 'Target Node Evidence',
    toolOk: 'OK',
    toolErr: 'Error',
    noRows: 'No entries recorded',
    generatedAt: 'Generated',
  }
}

/**
 * Generate a single-file, zero-external-CDN, XSS-safe, self-contained Commercial
 * Interactive HTML Executive Brief with pan/zoom SVG, clickable node/edge inspector
 * with expandable <details> accordions, search/kind filtering, expand/collapse all,
 * inspector widen mode, Replay Call Chain animation, phase filters, KPI cards,
 * evidence tables, and theme toggle.
 *
 * @param {object|null} session
 * @param {object|null} graph
 * @param {string} locale
 * @returns {string}
 */
function sanitizeGraphForExport(g, maskText, maskPath) {
  if (!g || typeof g !== 'object') return g
  const mt = typeof maskText === 'function' ? (v) => (v == null ? '' : String(maskText(String(v)))) : (v) => String(v ?? '')
  const mp = typeof maskPath === 'function' ? (v) => (v == null ? '' : String(maskPath(String(v)))) : mt

  const maskEvidenceItem = (ev) => {
    if (!ev || typeof ev !== 'object') return ev
    return {
      ...ev,
      title: mt(ev.title),
      value: mt(ev.value),
      evidence: mt(ev.evidence),
      update_reason: ev.update_reason ? mt(ev.update_reason) : ev.update_reason,
      previous_value: ev.previous_value ? mt(ev.previous_value) : ev.previous_value,
      artifact_path: ev.artifact_path ? mp(ev.artifact_path) : ev.artifact_path,
    }
  }

  const maskToolCall = (tc) => {
    if (!tc || typeof tc !== 'object') return tc
    return {
      ...tc,
      plan: tc.plan ? mt(tc.plan) : tc.plan,
      thinking: tc.thinking ? mt(tc.thinking) : tc.thinking,
      args: tc.args ? mt(tc.args) : tc.args,
      output: tc.output ? mt(tc.output) : tc.output,
      error: tc.error ? mt(tc.error) : tc.error,
    }
  }

  const maskArtifact = (art) => {
    if (typeof art === 'string') return mp(art)
    if (!art || typeof art !== 'object') return art
    return {
      ...art,
      path: art.path ? mp(art.path) : art.path,
      label: art.label ? mt(art.label) : art.label,
      detail: art.detail ? mt(art.detail) : art.detail,
    }
  }

  const maskedNodes = Array.isArray(g.nodes)
    ? g.nodes.map((n) => ({
        ...n,
        title: mt(n.title),
        subtitle: mt(n.subtitle),
        metricTag: mt(n.metricTag),
        summary: mt(n.summary),
        blockerReason: mt(n.blockerReason),
        formula: mt(n.formula),
        endpoints: Array.isArray(n.endpoints) ? n.endpoints.map(mt) : [],
        evidence: Array.isArray(n.evidence) ? n.evidence.map(maskEvidenceItem) : [],
        toolCalls: Array.isArray(n.toolCalls) ? n.toolCalls.map(maskToolCall) : [],
        artifacts: Array.isArray(n.artifacts) ? n.artifacts.map(maskArtifact) : [],
      }))
    : []

  const maskedEdges = Array.isArray(g.edges)
    ? g.edges.map((e) => ({
        ...e,
        label: e.label ? mt(e.label) : e.label,
        detail: e.detail ? mt(e.detail) : e.detail,
      }))
    : []

  const meta = g.meta && typeof g.meta === 'object' ? g.meta : {}
  const maskedMeta = {
    ...meta,
    caseName: meta.caseName ? mt(meta.caseName) : meta.caseName,
    packageName: meta.packageName ? mt(meta.packageName) : meta.packageName,
    targetApkName: meta.targetApkName ? mp(meta.targetApkName) : meta.targetApkName,
    targetSo: meta.targetSo ? mp(meta.targetSo) : meta.targetSo,
    goal: meta.goal ? mt(meta.goal) : meta.goal,
    executiveSummary: meta.executiveSummary ? mt(meta.executiveSummary) : meta.executiveSummary,
    recoveredAlgo: meta.recoveredAlgo ? mt(meta.recoveredAlgo) : meta.recoveredAlgo,
    verifiedEndpoints: Array.isArray(meta.verifiedEndpoints) ? meta.verifiedEndpoints.map(mt) : [],
    deploymentPaths: Array.isArray(meta.deploymentPaths) ? meta.deploymentPaths.map(maskArtifact) : [],
    blackboard: Array.isArray(meta.blackboard) ? meta.blackboard.map(maskEvidenceItem) : [],
    lanes: Array.isArray(meta.lanes)
      ? meta.lanes.map((l) => ({
          ...l,
          conclusion: l.conclusion ? mt(l.conclusion) : l.conclusion,
          gateReason: l.gateReason ? mt(l.gateReason) : l.gateReason,
        }))
      : [],
  }

  return {
    ...g,
    nodes: maskedNodes,
    edges: maskedEdges,
    meta: maskedMeta,
  }
}

export function exportCallGraphHTML(session, graph = null, locale = 'zh-CN', maskOptions = null) {
  const rawGraph =
    graph && typeof graph === 'object' && Array.isArray(graph.nodes) ? graph : buildSwarmCallGraph(session)
  const g =
    maskOptions && (typeof maskOptions.maskText === 'function' || typeof maskOptions.maskPath === 'function')
      ? sanitizeGraphForExport(rawGraph, maskOptions.maskText, maskOptions.maskPath)
      : rawGraph
  const isZh = String(locale || 'zh-CN').toLowerCase().startsWith('zh')
  const copy = getExportCopy(locale)
  const generatedIso = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'

  const titleTarget =
    g.meta?.targetApkName || g.meta?.packageName || g.meta?.caseName || (isZh ? '逆向分析会话' : 'RE Session')
  const pageTitle = `${copy.docTitle} — ${titleTarget}`

  // Pre-build static HTML evidence tables with strict XSS escaping
  const endpointsRows = (g.meta?.verifiedEndpoints || [])
    .map(
      (ep) =>
        `<div class="copy-item"><code class="mono">${escapeHtml(ep)}</code><button type="button" class="mini-copy" data-copy="${escapeHtml(ep)}">${escapeHtml(copy.copyBtn)}</button></div>`,
    )
    .join('')

  const artifactRows = (g.meta?.deploymentPaths || [])
    .map((item) => {
      const p = typeof item === 'string' ? item : cleanStr(item?.path || item?.label)
      if (!p) return ''
      return `<div class="copy-item artifact"><code class="mono">${escapeHtml(p)}</code><button type="button" class="mini-copy" data-copy="${escapeHtml(p)}">${escapeHtml(copy.copyBtn)}</button></div>`
    })
    .filter(Boolean)
    .join('')

  const blackboardRows = (g.meta?.blackboard || [])
    .map((b) => {
      const val = String(b.value || '')
      const isLongVal = val.length > 96 || val.includes('\n')
      const valCell = isLongVal
        ? `<details class="tbl-details"><summary class="mono">${escapeHtml(truncateText(val, 84))}</summary><pre class="ins-pre mono" style="margin-top:6px;">${escapeHtml(val)}</pre></details>`
        : `<code class="mono">${escapeHtml(val)}</code>`
      const revPill =
        Number(b.revision) > 0
          ? ` <span class="rev-pill">${escapeHtml(copy.revisionPrefix + b.revision)}</span>`
          : ''
      return `<tr>
        <td><span class="tag">${escapeHtml(b.kind)}</span></td>
        <td class="strong">${escapeHtml(b.title)}${revPill}</td>
        <td>${valCell}</td>
        <td class="muted">${escapeHtml(b.evidence || '—')}</td>
      </tr>`
    })
    .join('')

  const laneRows = (g.meta?.lanes || [])
    .map(
      (l) => `<tr>
        <td class="strong mono">${escapeHtml(l.role)}</td>
        <td class="mono muted">${escapeHtml(l.model || '—')}</td>
        <td><span class="pill st-${escapeHtml(l.status === 'completed' ? 'verified' : l.status === 'running' ? 'active' : l.status === 'blocked_deps' || l.status === 'error' ? 'blocked' : 'pending')}">${escapeHtml(l.status)}</span></td>
        <td class="mono num">${escapeHtml(l.stepsCount)}</td>
        <td class="mono num">${escapeHtml(formatCompactTokens(l.tokens))}</td>
        <td class="mono num">${escapeHtml(formatDurationMs(l.elapsedMs))}</td>
        <td class="muted">${escapeHtml(l.conclusion || l.gateReason || '—')}</td>
      </tr>`,
    )
    .join('')

  // Embedded serialized payload strictly escaped against </script> and XSS
  const embeddedPayload = safeJsonForScript({
    locale: copy.lang,
    isZh,
    copy,
    graph: {
      empty: g.empty,
      width: g.width,
      height: g.height,
      columns: g.columns,
      nodes: g.nodes,
      edges: g.edges,
      walkthrough: g.walkthrough,
      kpis: g.kpis,
    },
  })

  return `<!DOCTYPE html>
<html lang="${escapeHtml(copy.lang)}" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(pageTitle)}</title>
  <style>
    :root {
      --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", system-ui, sans-serif;
      --font-mono: "JetBrains Mono", "SF Mono", "Fira Code", ui-monospace, Menlo, Monaco, Consolas, monospace;
      --bg-app: #0b0c10;
      --bg-surface: #13151c;
      --bg-elevated: #191c25;
      --bg-subtle: rgba(255, 255, 255, 0.04);
      --border-subtle: rgba(255, 255, 255, 0.07);
      --border-default: rgba(255, 255, 255, 0.12);
      --border-strong: rgba(255, 255, 255, 0.22);
      --text-primary: #eceef4;
      --text-secondary: #a8b0c0;
      --text-muted: #767f92;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --accent-border: rgba(56, 189, 248, 0.36);
      --success: #34d399;
      --success-soft: rgba(52, 211, 153, 0.14);
      --info: #60a5fa;
      --info-soft: rgba(96, 165, 250, 0.14);
      --warning: #fbbf24;
      --warning-soft: rgba(251, 191, 36, 0.14);
      --purple: #c084fc;
      --purple-soft: rgba(192, 132, 252, 0.14);
      --danger: #f87171;
      --danger-soft: rgba(248, 113, 113, 0.14);
      --shadow: 0 12px 32px rgba(0, 0, 0, 0.42);
      --shadow-lg: 0 20px 54px rgba(0, 0, 0, 0.65);
    }
    html[data-theme="light"] {
      --bg-app: #f6f7f9;
      --bg-surface: #ffffff;
      --bg-elevated: #ffffff;
      --bg-subtle: rgba(15, 23, 42, 0.04);
      --border-subtle: rgba(15, 23, 42, 0.07);
      --border-default: rgba(15, 23, 42, 0.12);
      --border-strong: rgba(15, 23, 42, 0.22);
      --text-primary: #0f172a;
      --text-secondary: #334155;
      --text-muted: #64748b;
      --accent: #0284c7;
      --accent-soft: rgba(2, 132, 199, 0.11);
      --accent-border: rgba(2, 132, 199, 0.34);
      --success: #059669;
      --success-soft: rgba(5, 150, 105, 0.11);
      --info: #2563eb;
      --info-soft: rgba(37, 99, 235, 0.10);
      --warning: #d97706;
      --warning-soft: rgba(217, 119, 6, 0.11);
      --purple: #7c3aed;
      --purple-soft: rgba(124, 58, 237, 0.11);
      --danger: #dc2626;
      --danger-soft: rgba(220, 38, 38, 0.10);
      --shadow: 0 10px 28px rgba(15, 23, 42, 0.10);
      --shadow-lg: 0 18px 46px rgba(15, 23, 42, 0.18);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--font-sans);
      background: var(--bg-app);
      color: var(--text-primary);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .mono { font-family: var(--font-mono); }
    .num { font-variant-numeric: tabular-nums; }
    .shell { max-width: 1580px; margin: 0 auto; padding: 20px 24px 48px; display: flex; flex-direction: column; gap: 18px; }
    .topbar {
      display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
      padding: 16px 20px; border-radius: 14px; background: var(--bg-surface); border: 1px solid var(--border-default);
    }
    .brand-tag { font-size: 11px; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: var(--accent); margin-bottom: 4px; }
    h1 { font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }
    .meta-chips { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
    .chip {
      display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
      font-size: 11.5px; background: var(--bg-subtle); border: 1px solid var(--border-subtle); color: var(--text-secondary);
    }
    .chip.ready { background: var(--success-soft); border-color: var(--success); color: var(--success); font-weight: 600; }
    .btn {
      display: inline-flex; align-items: center; gap: 6px; height: 30px; padding: 0 11px;
      border-radius: 8px; border: 1px solid var(--border-default); background: var(--bg-elevated);
      color: var(--text-primary); font-size: 12px; font-weight: 500; cursor: pointer;
    }
    .btn:hover { border-color: var(--border-strong); }
    .btn.sm { height: 26px; padding: 0 9px; font-size: 11px; border-radius: 6px; }
    .btn.primary { background: var(--accent); border-color: var(--accent); color: #0b0c10; font-weight: 600; }
    html[data-theme="light"] .btn.primary { color: #ffffff; }
    .btn.active { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent); }
    .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; }
    @media (max-width: 1020px) { .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
    .kpi-card {
      padding: 12px 14px; border-radius: 12px; background: var(--bg-surface); border: 1px solid var(--border-subtle);
      display: flex; flex-direction: column; gap: 4px;
    }
    .kpi-label { font-size: 11px; color: var(--text-muted); font-weight: 500; }
    .kpi-val { font-size: 18px; font-weight: 700; letter-spacing: -0.02em; }
    .kpi-val.ok { color: var(--success); }
    .graph-card {
      border-radius: 14px; background: var(--bg-surface); border: 1px solid var(--border-default);
      overflow: hidden; display: flex; flex-direction: column;
    }
    .graph-toolbar {
      display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
      padding: 10px 14px; border-bottom: 1px solid var(--border-subtle); background: var(--bg-elevated);
    }
    .pill-group { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
    .filter-pill {
      height: 28px; padding: 0 10px; border-radius: 999px; border: 1px solid transparent;
      background: transparent; color: var(--text-secondary); font-size: 12px; font-weight: 500; cursor: pointer;
    }
    .filter-pill:hover { background: var(--bg-subtle); color: var(--text-primary); }
    .filter-pill.active { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent); }
    .canvas-split { display: flex; position: relative; min-height: 580px; height: 66vh; max-height: 820px; overflow: hidden; }
    .viewport {
      flex: 1; min-width: 0; position: relative; overflow: hidden; cursor: grab;
      touch-action: none; user-select: none; -webkit-user-select: none;
      background: radial-gradient(circle at 50% 0%, var(--accent-soft), transparent 55%), var(--bg-app);
    }
    .viewport.panning { cursor: grabbing; }
    .viewport svg { width: 100%; height: 100%; display: block; }
    .viewport svg text { pointer-events: none; user-select: none; -webkit-user-select: none; }
    .cg-swimlane { pointer-events: none; }
    .cg-node, .cg-edge { cursor: pointer; outline: none; }
    .cg-node { pointer-events: all; }
    .cg-node > *:not(.cg-node-surface) { pointer-events: none; }
    .cg-node-surface { pointer-events: all; }
    .cg-node-aura { pointer-events: none; }
    .flow-pulse { pointer-events: none; stroke-dasharray: 7 10; animation: flowDash 1.4s linear infinite; }
    @keyframes flowDash { from { stroke-dashoffset: 34; } to { stroke-dashoffset: 0; } }
    .pan-hint {
      position: absolute; left: 14px; bottom: 12px; padding: 4px 10px; border-radius: 999px;
      background: var(--bg-surface); border: 1px solid var(--border-subtle); color: var(--text-muted); font-size: 11px;
      pointer-events: none;
    }
    .walkthrough-bar {
      position: absolute; left: 50%; bottom: 14px; transform: translateX(-50%);
      display: none; align-items: center; gap: 8px; padding: 7px 12px; border-radius: 999px;
      background: var(--bg-elevated); border: 1px solid var(--accent-border); box-shadow: var(--shadow); z-index: 5;
    }
    .walkthrough-bar.open { display: flex; }
    .wt-label { font-size: 12px; font-weight: 600; max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .inspector {
      width: 380px; max-width: 46vw; flex-shrink: 0; position: relative; z-index: 6;
      border-left: 1px solid var(--border-default);
      background: var(--bg-surface); overflow-y: auto; padding: 14px 16px; display: flex; flex-direction: column; gap: 12px;
      transition: width 180ms ease, box-shadow 180ms ease;
    }
    .inspector > *, .ins-sec > *, .sec-body > *, .item-body > * { flex-shrink: 0; }
    .inspector.wide {
      position: absolute; top: 0; right: 0; bottom: 0; width: min(760px, 70%); max-width: 100%;
      z-index: 10; box-shadow: var(--shadow-lg); border-left-color: var(--border-strong);
    }
    .ins-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--border-subtle); padding-bottom: 10px; }
    .ins-head-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; flex-wrap: wrap; justify-content: flex-end; }
    .ins-kicker { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--accent); }
    .ins-title { font-size: 15px; font-weight: 700; margin-top: 2px; word-break: break-word; }
    .ins-sub { font-size: 11.5px; color: var(--text-muted); margin-top: 2px; word-break: break-word; }
    .ins-toolbar {
      display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
      padding: 6px 8px; border-radius: 8px; background: var(--bg-subtle); border: 1px solid var(--border-subtle);
    }
    .ins-counts { font-size: 11px; color: var(--text-muted); }
    .ins-filter-box { display: flex; flex-direction: column; gap: 6px; }
    .ins-search {
      width: 100%; height: 30px; padding: 0 10px; border-radius: 7px; border: 1px solid var(--border-default);
      background: var(--bg-app); color: var(--text-primary); font-size: 12px; outline: none;
    }
    .ins-search:focus { border-color: var(--accent); }
    .chip-bar { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }
    .kind-chip {
      height: 22px; padding: 0 8px; border-radius: 999px; border: 1px solid var(--border-subtle);
      background: var(--bg-subtle); color: var(--text-secondary); font-size: 11px; cursor: pointer;
    }
    .kind-chip.active { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent); font-weight: 600; }
    .ins-sec { display: flex; flex-direction: column; gap: 6px; }
    .ins-sec-title { font-size: 11.5px; font-weight: 600; color: var(--text-secondary); }
    .ins-text { font-size: 12.5px; color: var(--text-secondary); white-space: pre-wrap; word-break: break-word; }
    .ins-pre {
      padding: 10px; border-radius: 8px; background: var(--bg-app); border: 1px solid var(--border-subtle);
      font-size: 11.5px; color: var(--text-primary); white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow: auto;
    }
    .ins-pre.err { border-color: var(--danger); background: var(--danger-soft); color: var(--danger); }
    details.sec-details {
      border: 1px solid var(--border-subtle); border-radius: 10px; background: var(--bg-elevated); overflow: hidden;
    }
    details.sec-details > summary {
      list-style: none; cursor: pointer; padding: 8px 11px; display: flex; align-items: center; justify-content: space-between;
      gap: 8px; font-size: 12px; font-weight: 600; color: var(--text-primary); user-select: none;
      background: var(--bg-subtle);
    }
    details.sec-details > summary::-webkit-details-marker { display: none; }
    details.sec-details > summary::before { content: '▸'; color: var(--text-muted); margin-right: 4px; display: inline-block; transition: transform 140ms ease; }
    details.sec-details[open] > summary::before { transform: rotate(90deg); color: var(--accent); }
    .sec-body { padding: 8px; display: flex; flex-direction: column; gap: 6px; }
    details.item-details {
      border: 1px solid var(--border-subtle); border-radius: 8px; background: var(--bg-surface); overflow: hidden;
    }
    details.item-details[open] { border-color: var(--border-default); }
    details.item-details > summary {
      list-style: none; cursor: pointer; padding: 7px 9px; display: flex; align-items: center; gap: 6px;
      font-size: 12px; user-select: none; min-width: 0;
    }
    details.item-details > summary::-webkit-details-marker { display: none; }
    details.item-details > summary::before { content: '▸'; font-size: 10px; color: var(--text-muted); flex-shrink: 0; transition: transform 140ms ease; }
    details.item-details[open] > summary::before { transform: rotate(90deg); color: var(--accent); }
    .item-summary-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
    .item-summary-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .item-title { font-size: 12px; font-weight: 600; color: var(--text-primary); word-break: break-word; }
    .item-preview { font-size: 11px; color: var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    details.item-details[open] .item-preview { display: none; }
    .item-body {
      padding: 8px 10px 10px; border-top: 1px solid var(--border-subtle); background: var(--bg-subtle);
      display: flex; flex-direction: column; gap: 8px;
    }
    .sub-block { display: flex; flex-direction: column; gap: 4px; }
    .sub-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 11px; font-weight: 600; color: var(--text-muted); }
    .meta-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 10.5px; color: var(--text-muted); }
    .rev-box {
      padding: 8px 10px; border-radius: 7px; background: var(--warning-soft); border: 1px solid var(--warning);
      display: flex; flex-direction: column; gap: 4px; font-size: 11.5px;
    }
    .rev-pill {
      display: inline-flex; padding: 1px 6px; border-radius: 999px; background: var(--warning-soft);
      color: var(--warning); font-size: 10px; font-weight: 600;
    }
    .edge-link-btn {
      width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 7px 9px; border-radius: 7px; border: 1px solid var(--border-subtle); background: var(--bg-surface);
      color: var(--text-primary); font-size: 11.5px; cursor: pointer; text-align: left;
    }
    .edge-link-btn:hover { border-color: var(--accent-border); background: var(--accent-soft); }
    .load-more-btn {
      width: 100%; height: 28px; border-radius: 7px; border: 1px dashed var(--border-default);
      background: var(--bg-subtle); color: var(--accent); font-size: 11.5px; font-weight: 600; cursor: pointer;
    }
    .load-more-btn:hover { border-color: var(--accent); background: var(--accent-soft); }
    .ev-item { padding: 8px 10px; border-radius: 8px; background: var(--bg-subtle); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: 3px; }
    .ev-item-title { font-size: 12px; font-weight: 600; color: var(--text-primary); }
    .ev-item-note { font-size: 11px; color: var(--text-muted); }
    .section-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
    @media (max-width: 960px) {
      .section-grid { grid-template-columns: 1fr; }
      .canvas-split { flex-direction: column; height: auto; }
      .inspector, .inspector.wide { position: static; width: 100%; max-width: 100%; border-left: none; border-top: 1px solid var(--border-default); }
    }
    .panel { padding: 16px 18px; border-radius: 14px; background: var(--bg-surface); border: 1px solid var(--border-default); display: flex; flex-direction: column; gap: 12px; }
    .panel h2 { font-size: 14px; font-weight: 700; }
    .copy-list { display: flex; flex-direction: column; gap: 6px; }
    .copy-item {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 6px 10px; border-radius: 8px; background: var(--bg-subtle); font-size: 12px;
    }
    .copy-item.artifact { background: var(--success-soft); color: var(--success); }
    .copy-item code { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .mini-copy {
      flex-shrink: 0; padding: 2px 7px; border-radius: 6px; border: 1px solid var(--border-default);
      background: var(--bg-surface); color: var(--text-secondary); font-size: 10.5px; cursor: pointer;
    }
    .mini-copy:hover { color: var(--text-primary); border-color: var(--border-strong); }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border-subtle); vertical-align: top; }
    th { font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; }
    td.strong { font-weight: 600; color: var(--text-primary); }
    td.muted { color: var(--text-secondary); }
    .tbl-details summary { cursor: pointer; color: var(--accent); font-size: 11.5px; }
    .tag { display: inline-block; padding: 1px 6px; border-radius: 6px; background: var(--accent-soft); color: var(--accent); font-size: 10.5px; font-weight: 600; }
    .pill { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 10.5px; font-weight: 600; }
    .st-verified { background: var(--success-soft); color: var(--success); }
    .st-active { background: var(--accent-soft); color: var(--accent); }
    .st-blocked { background: var(--warning-soft); color: var(--warning); }
    .st-pending { background: var(--bg-subtle); color: var(--text-muted); }
    .st-err { background: var(--danger-soft); color: var(--danger); }
    .footer-note { font-size: 11.5px; color: var(--text-muted); text-align: right; }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div>
        <div class="brand-tag">${escapeHtml(copy.brandTag)}</div>
        <h1>${escapeHtml(pageTitle)}</h1>
        <div class="meta-chips">
          ${g.meta?.packageName ? `<span class="chip mono">${escapeHtml(g.meta.packageName)}</span>` : ''}
          ${g.meta?.targetSo ? `<span class="chip mono">${escapeHtml(g.meta.targetSo)}</span>` : ''}
          ${g.meta?.targetApkName ? `<span class="chip mono">${escapeHtml(g.meta.targetApkName)}</span>` : ''}
          <span class="chip ${g.kpis.deploymentReady ? 'ready' : ''}">${escapeHtml(g.kpis.deploymentReady ? copy.deployReady : copy.deployPending)}</span>
          <span class="chip">${escapeHtml(copy.generatedAt)}: ${escapeHtml(generatedIso)}</span>
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button type="button" id="themeToggle" class="btn">${escapeHtml(copy.themeToggle)}</button>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiMilestones)}</span><span class="kpi-val num ${g.kpis.verifiedMilestoneCount === 5 ? 'ok' : ''}">${escapeHtml(g.kpis.verifiedMilestones)}</span></div>
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiEndpoints)}</span><span class="kpi-val num">${escapeHtml(g.kpis.endpointCount)}</span></div>
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiArtifacts)}</span><span class="kpi-val num">${escapeHtml(g.kpis.artifactCount)}</span></div>
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiElapsed)}</span><span class="kpi-val num">${escapeHtml(formatDurationMs(g.kpis.elapsedMs))}</span></div>
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiTokens)}</span><span class="kpi-val num">${escapeHtml(formatCompactTokens(g.kpis.totalTokens))}</span></div>
      <div class="kpi-card"><span class="kpi-label">${escapeHtml(copy.kpiRounds)}</span><span class="kpi-val num">${escapeHtml(g.kpis.rounds)}</span></div>
    </section>

    <section class="graph-card">
      <div class="graph-toolbar">
        <div class="pill-group" id="phaseFilters">
          <button type="button" class="filter-pill active" data-phase="0">${escapeHtml(copy.phaseAll)}</button>
          <button type="button" class="filter-pill" data-phase="1">${escapeHtml(copy.phase1)}</button>
          <button type="button" class="filter-pill" data-phase="2">${escapeHtml(copy.phase2)}</button>
          <button type="button" class="filter-pill" data-phase="3">${escapeHtml(copy.phase3)}</button>
          <button type="button" class="filter-pill" data-phase="4">${escapeHtml(copy.phase4)}</button>
        </div>
        <div class="pill-group">
          <button type="button" id="replayBtn" class="btn primary">${escapeHtml(copy.replayBtn)}</button>
          <button type="button" id="zoomOutBtn" class="btn">−</button>
          <button type="button" id="zoomResetBtn" class="btn mono num">100%</button>
          <button type="button" id="zoomInBtn" class="btn">+</button>
          <button type="button" id="fitBtn" class="btn">${escapeHtml(copy.fitBtn)}</button>
        </div>
      </div>

      <div class="canvas-split">
        <div class="viewport" id="viewport">
          <svg id="graphSvg" xmlns="http://www.w3.org/2000/svg"></svg>
          <div class="pan-hint">${escapeHtml(copy.panHint)}</div>
          <div class="walkthrough-bar" id="wtBar">
            <span class="wt-label" id="wtLabel"></span>
            <button type="button" class="btn" id="wtPrev">${escapeHtml(copy.prevBtn)}</button>
            <button type="button" class="btn" id="wtToggle">${escapeHtml(copy.pauseBtn)}</button>
            <button type="button" class="btn" id="wtNext">${escapeHtml(copy.nextBtn)}</button>
            <button type="button" class="btn" id="wtClose">${escapeHtml(copy.closeBtn)}</button>
          </div>
        </div>
        <aside class="inspector" id="inspector">
          <div class="ins-kicker">${escapeHtml(copy.inspectorNode)}</div>
          <p class="ins-text">${escapeHtml(copy.inspectorEmpty)}</p>
        </aside>
      </div>
    </section>

    <section class="section-grid">
      <div class="panel">
        <h2>${escapeHtml(copy.summarySec)}</h2>
        <p class="ins-text">${escapeHtml(g.meta?.executiveSummary || g.meta?.goal || copy.noRows)}</p>
        ${g.meta?.recoveredAlgo ? `<div class="ins-sec"><div class="ins-sec-title">${escapeHtml(copy.algoSec)}</div><pre class="ins-pre mono">${escapeHtml(g.meta.recoveredAlgo)}</pre></div>` : ''}
      </div>
      <div class="panel">
        <h2>${escapeHtml(copy.endpointsSec)}</h2>
        <div class="copy-list">${endpointsRows || `<p class="ins-text">${escapeHtml(copy.noRows)}</p>`}</div>
        ${artifactRows ? `<div class="copy-list">${artifactRows}</div>` : ''}
      </div>
    </section>

    <section class="panel">
      <h2>${escapeHtml(copy.lanesSec)}</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>${escapeHtml(copy.colRole)}</th><th>${escapeHtml(copy.colModel)}</th><th>${escapeHtml(copy.colStatus)}</th><th>${escapeHtml(copy.colSteps)}</th><th>${escapeHtml(copy.colTokens)}</th><th>${escapeHtml(copy.colElapsed)}</th><th>${escapeHtml(copy.colConclusion)}</th></tr></thead>
          <tbody>${laneRows || `<tr><td colspan="7" class="muted">${escapeHtml(copy.noRows)}</td></tr>`}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>${escapeHtml(copy.blackboardSec)} (${escapeHtml((g.meta?.blackboard || []).length)})</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>${escapeHtml(copy.colKind)}</th><th>${escapeHtml(copy.colTitle)}</th><th>${escapeHtml(copy.colValue)}</th><th>${escapeHtml(copy.colDetail)}</th></tr></thead>
          <tbody>${blackboardRows || `<tr><td colspan="4" class="muted">${escapeHtml(copy.noRows)}</td></tr>`}</tbody>
        </table>
      </div>
    </section>

    <div class="footer-note">CAP Reverse Engineering Workbench · Standalone Interactive Call-Chain Executive Brief</div>
  </div>

  <script id="cap-graph-data" type="application/json">${embeddedPayload}</script>
  <script>
    (function () {
      var dataEl = document.getElementById('cap-graph-data');
      var payload = JSON.parse(dataEl.textContent || '{}');
      var graph = payload.graph || { nodes: [], edges: [], columns: [], walkthrough: [], width: 1520, height: 540 };
      var copy = payload.copy || {};
      var isZh = Boolean(payload.isZh);
      var SVG_NS = 'http://www.w3.org/2000/svg';
      var PAGE_SIZE = 25;

      var svg = document.getElementById('graphSvg');
      var viewport = document.getElementById('viewport');
      var inspector = document.getElementById('inspector');
      var wtBar = document.getElementById('wtBar');
      var wtLabel = document.getElementById('wtLabel');
      var wtToggle = document.getElementById('wtToggle');
      var zoomResetBtn = document.getElementById('zoomResetBtn');

      var state = {
        zoom: 1, panX: 20, panY: 20, phaseFilter: 0,
        selectedNodeId: graph.nodes[0] ? graph.nodes[0].id : '',
        selectedEdgeId: '', hoveredNodeId: '',
        inspectorWide: false,
        allExpanded: false,
        searchQuery: '',
        kindFilter: 'all',
        evidenceLimit: PAGE_SIZE,
        toolLimit: PAGE_SIZE,
        wtActive: false, wtPlaying: false, wtIndex: 0, wtTimer: null,
        panning: false, panMoved: false, panPointerId: null, panCaptured: false, panResetTimer: null,
        startX: 0, startY: 0, origX: 0, origY: 0
      };

      var nodeMap = {};
      graph.nodes.forEach(function (n) { nodeMap[n.id] = n; });
      var edgeMap = {};
      graph.edges.forEach(function (e) { edgeMap[e.id] = e; });

      function el(tag, attrs, parent) {
        var node = document.createElementNS(SVG_NS, tag);
        if (attrs) {
          Object.keys(attrs).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
        }
        if (parent) parent.appendChild(node);
        return node;
      }

      function dom(tag, cls, text, parent) {
        var d = document.createElement(tag);
        if (cls) d.className = cls;
        if (text !== undefined && text !== null) d.textContent = String(text);
        if (parent) parent.appendChild(d);
        return d;
      }

      function trunc(s, max) {
        var str = String(s || '');
        return str.length <= max ? str : str.slice(0, max - 1) + '…';
      }

      function fmtDur(ms) {
        var n = Number(ms);
        if (!isFinite(n) || n <= 0) return '';
        if (n < 1000) return Math.round(n) + 'ms';
        return (n / 1000).toFixed(1) + 's';
      }

      function makeCopyBtn(text, parent) {
        var btn = dom('button', 'mini-copy', copy.copyBtn || 'Copy', parent);
        btn.type = 'button';
        btn.addEventListener('click', function (ev) {
          ev.preventDefault();
          ev.stopPropagation();
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(String(text || '')).then(function () {
              btn.textContent = copy.copiedBtn || 'Copied';
              setTimeout(function () { btn.textContent = copy.copyBtn || 'Copy'; }, 1200);
            });
          }
        });
        return btn;
      }

      function toneColor(tone) {
        if (tone === 'info') return 'var(--info)';
        if (tone === 'warning') return 'var(--warning)';
        if (tone === 'purple') return 'var(--purple)';
        if (tone === 'success') return 'var(--success)';
        return 'var(--accent)';
      }

      function statusColor(status) {
        if (status === 'verified') return 'var(--success)';
        if (status === 'active') return 'var(--accent)';
        if (status === 'blocked') return 'var(--warning)';
        return 'var(--text-muted)';
      }

      function computeConnected(targetId) {
        if (!targetId) return null;
        var ns = {}; var es = {};
        ns[targetId] = true;
        var q1 = [targetId];
        while (q1.length) {
          var cur = q1.shift();
          graph.edges.forEach(function (e) {
            if (e.from === cur) {
              es[e.id] = true;
              if (!ns[e.to]) { ns[e.to] = true; q1.push(e.to); }
            }
          });
        }
        var q2 = [targetId]; var seenUp = {}; seenUp[targetId] = true;
        while (q2.length) {
          var cur2 = q2.shift();
          graph.edges.forEach(function (e) {
            if (e.to === cur2) {
              es[e.id] = true;
              ns[e.from] = true;
              if (!seenUp[e.from]) { seenUp[e.from] = true; q2.push(e.from); }
            }
          });
        }
        return { nodes: ns, edges: es };
      }

      function selectNodeById(nodeId, widenAndExpand) {
        var changed = state.selectedNodeId !== nodeId || Boolean(state.selectedEdgeId);
        state.selectedEdgeId = '';
        state.selectedNodeId = nodeId;
        if (changed || widenAndExpand) {
          state.searchQuery = '';
          state.kindFilter = 'all';
          state.evidenceLimit = PAGE_SIZE;
          state.toolLimit = PAGE_SIZE;
          state.allExpanded = Boolean(widenAndExpand);
        }
        if (widenAndExpand) {
          state.inspectorWide = true;
        }
        renderGraph();
        if (changed || widenAndExpand) {
          renderInspector();
        }
      }

      function renderEvidenceItem(ev, parent, openByDefault) {
        var det = dom('details', 'item-details', null, parent);
        if (openByDefault) det.open = true;
        var sum = dom('summary', null, null, det);
        var main = dom('div', 'item-summary-main', null, sum);
        var top = dom('div', 'item-summary-top', null, main);
        dom('span', 'tag mono', (copy.kindMap || {})[ev.kind] || ev.kind || 'finding', top);
        dom('span', 'item-title', ev.title || '', top);
        if (Number(ev.revision) > 0) {
          dom('span', 'rev-pill', (copy.revisionPrefix || 'v') + ev.revision, top);
        }
        dom('div', 'item-preview mono', trunc(String(ev.value || '').split('\\n').join(' '), 90), main);
        makeCopyBtn(ev.value || '', sum);

        var body = dom('div', 'item-body', null, det);
        var valBlock = dom('div', 'sub-block', null, body);
        var valHead = dom('div', 'sub-head', null, valBlock);
        dom('span', null, copy.colValue || 'Value', valHead);
        makeCopyBtn(ev.value || '', valHead);
        dom('pre', 'ins-pre mono', ev.value || '', valBlock);

        if (ev.evidence) {
          var provBlock = dom('div', 'sub-block', null, body);
          dom('div', 'sub-head', copy.provenanceLabel || 'Provenance', provBlock);
          dom('div', 'ins-text', ev.evidence, provBlock);
        }

        var metaParts = [];
        if (ev.phase) metaParts.push('P0' + ev.phase);
        if (ev.role) metaParts.push(ev.role);
        if (ev.model) metaParts.push(ev.model);
        if (ev.timestamp) metaParts.push(ev.timestamp);
        if (metaParts.length) {
          dom('div', 'meta-row mono', metaParts.join(' · '), body);
        }

        if (Number(ev.revision) > 0 || ev.previous_value || ev.update_reason) {
          var revBox = dom('div', 'rev-box', null, body);
          if (ev.update_reason) {
            dom('div', 'ev-item-title', (copy.revisionReason || 'Reason') + ': ' + ev.update_reason, revBox);
          }
          if (ev.previous_value) {
            dom('div', 'sub-head', copy.previousValue || 'Previous Value', revBox);
            dom('pre', 'ins-pre mono', ev.previous_value, revBox);
          }
        }
      }

      function renderToolItem(tc, parent, openByDefault) {
        var det = dom('details', 'item-details', null, parent);
        if (openByDefault) det.open = true;
        var sum = dom('summary', null, null, det);
        var main = dom('div', 'item-summary-main', null, sum);
        var top = dom('div', 'item-summary-top', null, main);
        dom('span', 'tag mono', '#' + (tc.stepIndex || tc.index || 1), top);
        dom('span', 'item-title mono', tc.tool || 'step', top);
        dom('span', 'pill ' + (tc.ok ? 'st-verified' : 'st-err'), tc.ok ? (copy.toolOk || 'OK') : (copy.toolErr || 'ERR'), top);
        var dur = fmtDur(tc.durationMs);
        if (dur) dom('span', 'meta-row mono num', dur, top);
        if (tc.plan) {
          dom('div', 'item-preview', trunc(tc.plan, 90), main);
        }

        var body = dom('div', 'item-body', null, det);
        if (tc.plan) {
          var pBlk = dom('div', 'sub-block', null, body);
          dom('div', 'sub-head', copy.planLabel || 'Plan', pBlk);
          dom('div', 'ins-text', tc.plan, pBlk);
        }
        if (tc.thinking) {
          var thDet = dom('details', 'item-details', null, body);
          if (state.allExpanded) thDet.open = true;
          dom('summary', null, copy.thinkingLabel || 'Thinking', thDet);
          var thBody = dom('div', 'item-body', null, thDet);
          dom('pre', 'ins-pre mono', tc.thinking, thBody);
        }
        if (tc.args) {
          var aBlk = dom('div', 'sub-block', null, body);
          var aHead = dom('div', 'sub-head', null, aBlk);
          dom('span', null, copy.argsLabel || 'Args', aHead);
          makeCopyBtn(tc.args, aHead);
          dom('pre', 'ins-pre mono', tc.args, aBlk);
        }
        if (tc.output) {
          var oBlk = dom('div', 'sub-block', null, body);
          var oHead = dom('div', 'sub-head', null, oBlk);
          dom('span', null, copy.outputLabel || 'Output', oHead);
          makeCopyBtn(tc.output, oHead);
          dom('pre', 'ins-pre mono', tc.output, oBlk);
        }
        if (tc.error) {
          var eBlk = dom('div', 'sub-block', null, body);
          var eHead = dom('div', 'sub-head', null, eBlk);
          dom('span', null, copy.errorLabel || 'Error', eHead);
          makeCopyBtn(tc.error, eHead);
          dom('pre', 'ins-pre mono err', tc.error, eBlk);
        }
      }

      function renderArtifactItem(art, parent, openByDefault) {
        var rec = typeof art === 'string'
          ? { path: art, label: art.split('/').pop() || art, category: 'artifact', detail: '' }
          : art;
        var det = dom('details', 'item-details', null, parent);
        if (openByDefault) det.open = true;
        var sum = dom('summary', null, null, det);
        var main = dom('div', 'item-summary-main', null, sum);
        var top = dom('div', 'item-summary-top', null, main);
        dom('span', 'tag mono', (copy.artCatMap || {})[rec.category] || rec.category || 'artifact', top);
        dom('span', 'item-title mono', rec.label || rec.path || '', top);
        dom('div', 'item-preview mono', rec.path || '', main);
        makeCopyBtn(rec.path || '', sum);

        var body = dom('div', 'item-body', null, det);
        var pBlk = dom('div', 'sub-block', null, body);
        var pHead = dom('div', 'sub-head', null, pBlk);
        dom('span', null, copy.artifactPath || 'Path', pHead);
        makeCopyBtn(rec.path || '', pHead);
        dom('pre', 'ins-pre mono', rec.path || '', pBlk);
        if (rec.detail) {
          var dBlk = dom('div', 'sub-block', null, body);
          dom('div', 'sub-head', copy.artifactDetail || 'Detail', dBlk);
          dom('div', 'ins-text', rec.detail, dBlk);
        }
      }

      function appendHeaderControls(parent, hasExpandables) {
        var actions = dom('div', 'ins-head-actions', null, parent);
        if (hasExpandables) {
          var expBtn = dom('button', 'btn sm', state.allExpanded ? copy.collapseAll : copy.expandAll, actions);
          expBtn.type = 'button';
          expBtn.addEventListener('click', function () {
            state.allExpanded = !state.allExpanded;
            inspector.querySelectorAll('details').forEach(function (d) {
              d.open = state.allExpanded;
            });
            expBtn.textContent = state.allExpanded ? copy.collapseAll : copy.expandAll;
          });
        }
        var wideBtn = dom('button', 'btn sm' + (state.inspectorWide ? ' active' : ''), state.inspectorWide ? copy.narrowBtn : copy.widenBtn, actions);
        wideBtn.type = 'button';
        wideBtn.addEventListener('click', function () {
          state.inspectorWide = !state.inspectorWide;
          inspector.classList.toggle('wide', state.inspectorWide);
          wideBtn.classList.toggle('active', state.inspectorWide);
          wideBtn.textContent = state.inspectorWide ? copy.narrowBtn : copy.widenBtn;
        });
      }

      function renderInspector() {
        inspector.classList.toggle('wide', state.inspectorWide);
        while (inspector.firstChild) inspector.removeChild(inspector.firstChild);

        if (state.selectedEdgeId && edgeMap[state.selectedEdgeId]) {
          var edge = edgeMap[state.selectedEdgeId];
          var src = nodeMap[edge.from];
          var dst = nodeMap[edge.to];
          var head = dom('div', 'ins-head', null, inspector);
          var left = dom('div', null, null, head);
          dom('div', 'ins-kicker', copy.inspectorEdge, left);
          dom('div', 'ins-title', isZh ? edge.labelZh : edge.labelEn, left);
          dom('span', 'pill st-' + edge.status, (copy.statusMap || {})[edge.status] || edge.status, left);
          appendHeaderControls(head, true);

          var jumpSec = dom('div', 'ins-sec', null, inspector);
          if (src) {
            var bSrc = dom('button', 'edge-link-btn', null, jumpSec);
            bSrc.type = 'button';
            dom('span', 'ins-text', (copy.upstreamLabel || 'Source') + ': ' + src.title, bSrc);
            dom('span', 'tag mono', '→', bSrc);
            bSrc.addEventListener('click', function () { selectNodeById(src.id, false); });
          }
          if (dst) {
            var bDst = dom('button', 'edge-link-btn', null, jumpSec);
            bDst.type = 'button';
            dom('span', 'ins-text', (copy.downstreamLabel || 'Target') + ': ' + dst.title, bDst);
            dom('span', 'tag mono', '→', bDst);
            bDst.addEventListener('click', function () { selectNodeById(dst.id, false); });
          }
          if (edge.detail) {
            var dSec = dom('details', 'sec-details', null, inspector);
            dSec.open = true;
            dom('summary', null, copy.summarySec || 'Detail', dSec);
            var dBody = dom('div', 'sec-body', null, dSec);
            dom('p', 'ins-text', edge.detail, dBody);
          }
          if (src && src.evidence && src.evidence.length) {
            var srcSec = dom('details', 'sec-details', null, inspector);
            srcSec.open = true;
            dom('summary', null, (copy.sourceEvidenceTitle || 'Source Evidence') + ' (' + src.evidence.length + ')', srcSec);
            var srcBody = dom('div', 'sec-body', null, srcSec);
            src.evidence.slice(0, 10).forEach(function (ev, i) { renderEvidenceItem(ev, srcBody, state.allExpanded || i === 0); });
          }
          if (dst && dst.evidence && dst.evidence.length) {
            var dstSec = dom('details', 'sec-details', null, inspector);
            dstSec.open = state.allExpanded;
            dom('summary', null, (copy.targetEvidenceTitle || 'Target Evidence') + ' (' + dst.evidence.length + ')', dstSec);
            var dstBody = dom('div', 'sec-body', null, dstSec);
            dst.evidence.slice(0, 10).forEach(function (ev) { renderEvidenceItem(ev, dstBody, state.allExpanded); });
          }
          return;
        }

        var node = nodeMap[state.selectedNodeId];
        if (!node) {
          dom('div', 'ins-kicker', copy.inspectorNode, inspector);
          dom('p', 'ins-text', copy.inspectorEmpty, inspector);
          return;
        }

        var evList = Array.isArray(node.evidence) ? node.evidence : [];
        var tcList = Array.isArray(node.toolCalls) ? node.toolCalls : [];
        var artList = Array.isArray(node.artifacts) ? node.artifacts : [];
        var epList = Array.isArray(node.endpoints) ? node.endpoints : [];
        var inEdges = graph.edges.filter(function (e) { return e.to === node.id; });
        var outEdges = graph.edges.filter(function (e) { return e.from === node.id; });

        var head2 = dom('div', 'ins-head', null, inspector);
        var l2 = dom('div', null, null, head2);
        dom('div', 'ins-kicker', ((copy.catMap || {})[node.category] || node.category) + ' · P0' + node.phase, l2);
        dom('div', 'ins-title', node.title, l2);
        if (node.subtitle) dom('div', 'ins-sub mono', node.subtitle, l2);
        dom('span', 'pill st-' + node.status, (copy.statusMap || {})[node.status] || node.status, l2);
        appendHeaderControls(head2, evList.length + tcList.length + artList.length + inEdges.length + outEdges.length > 0);

        if (node.blockerReason) {
          var sb = dom('div', 'rev-box', null, inspector);
          dom('div', 'ev-item-title', copy.blockerTitle, sb);
          dom('div', 'ins-text', node.blockerReason, sb);
        }
        if (node.summary) {
          var s1 = dom('div', 'ins-sec', null, inspector);
          dom('p', 'ins-text', node.summary, s1);
        }
        if (node.formula) {
          var sf = dom('div', 'ins-sec', null, inspector);
          var sfHead = dom('div', 'sub-head', null, sf);
          dom('span', null, copy.formulaTitle, sfHead);
          makeCopyBtn(node.formula, sfHead);
          dom('pre', 'ins-pre mono', node.formula, sf);
        }

        var totalFilterable = evList.length + tcList.length;
        if (totalFilterable >= 4) {
          var fBox = dom('div', 'ins-filter-box', null, inspector);
          var searchInput = dom('input', 'ins-search', null, fBox);
          searchInput.type = 'search';
          searchInput.placeholder = copy.searchPlaceholder || 'Search...';
          searchInput.value = state.searchQuery;
          searchInput.addEventListener('input', function () {
            state.searchQuery = searchInput.value;
            state.evidenceLimit = PAGE_SIZE;
            state.toolLimit = PAGE_SIZE;
            renderNodeAccordions(node, accContainer);
          });

          var chipBar = dom('div', 'chip-bar', null, fBox);
          var distinctKinds = [];
          evList.forEach(function (ev) {
            var k = ev.kind || 'finding';
            if (distinctKinds.indexOf(k) === -1) distinctKinds.push(k);
          });
          var chips = [{ id: 'all', label: (copy.filterAll || 'All') + ' (' + totalFilterable + ')' }];
          distinctKinds.forEach(function (k) {
            var cnt = evList.filter(function (e) { return (e.kind || 'finding') === k; }).length;
            chips.push({ id: k, label: ((copy.kindMap || {})[k] || k) + ' (' + cnt + ')' });
          });
          if (tcList.length > 0) {
            chips.push({ id: 'tool', label: (copy.filterTool || 'Tools') + ' (' + tcList.length + ')' });
          }
          chips.forEach(function (ch) {
            var cBtn = dom('button', 'kind-chip' + (state.kindFilter === ch.id ? ' active' : ''), ch.label, chipBar);
            cBtn.type = 'button';
            cBtn.addEventListener('click', function () {
              state.kindFilter = ch.id;
              state.evidenceLimit = PAGE_SIZE;
              state.toolLimit = PAGE_SIZE;
              chipBar.querySelectorAll('.kind-chip').forEach(function (b) { b.classList.remove('active'); });
              cBtn.classList.add('active');
              renderNodeAccordions(node, accContainer);
            });
          });
        }

        var accContainer = dom('div', 'ins-sec', null, inspector);
        renderNodeAccordions(node, accContainer);
      }

      function renderNodeAccordions(node, container) {
        while (container.firstChild) container.removeChild(container.firstChild);
        var q = String(state.searchQuery || '').trim().toLowerCase();
        var kf = state.kindFilter || 'all';
        var evList = Array.isArray(node.evidence) ? node.evidence : [];
        var tcList = Array.isArray(node.toolCalls) ? node.toolCalls : [];
        var artList = Array.isArray(node.artifacts) ? node.artifacts : [];
        var epList = Array.isArray(node.endpoints) ? node.endpoints : [];
        var inEdges = graph.edges.filter(function (e) { return e.to === node.id; });
        var outEdges = graph.edges.filter(function (e) { return e.from === node.id; });

        var matchedEv = kf === 'tool' ? [] : evList.filter(function (ev) {
          if (kf !== 'all' && (ev.kind || 'finding') !== kf) return false;
          if (!q) return true;
          var hay = [ev.title, ev.value, ev.evidence, ev.kind, ev.role, ev.update_reason, ev.previous_value].join(' ').toLowerCase();
          return hay.indexOf(q) !== -1;
        });

        var matchedTc = (kf !== 'all' && kf !== 'tool') ? [] : tcList.filter(function (tc) {
          if (!q) return true;
          var hay = [tc.tool, tc.plan, tc.thinking, tc.args, tc.output, tc.error, tc.role, tc.status].join(' ').toLowerCase();
          return hay.indexOf(q) !== -1;
        });

        var matchedArt = artList.filter(function (art) {
          if (!q) return true;
          var hay = typeof art === 'string' ? art.toLowerCase() : [art.path, art.label, art.category, art.detail].join(' ').toLowerCase();
          return hay.indexOf(q) !== -1;
        });

        if (epList.length > 0 && !q) {
          var epDet = dom('details', 'sec-details', null, container);
          epDet.open = state.allExpanded || epList.length <= 4;
          dom('summary', null, (copy.endpointsTitle || 'Endpoints') + ' (' + epList.length + ')', epDet);
          var epBody = dom('div', 'sec-body', null, epDet);
          epList.forEach(function (ep) {
            var row = dom('div', 'copy-item', null, epBody);
            dom('code', 'mono', ep, row);
            makeCopyBtn(ep, row);
          });
        }

        if (kf !== 'tool' && (evList.length > 0 || matchedEv.length > 0)) {
          var evDet = dom('details', 'sec-details', null, container);
          evDet.open = true;
          var evCountText = (q || kf !== 'all') ? (matchedEv.length + ' / ' + evList.length) : String(evList.length);
          dom('summary', null, (copy.evidenceTitle || 'Evidence') + ' (' + evCountText + ')', evDet);
          var evBody = dom('div', 'sec-body', null, evDet);
          if (matchedEv.length === 0) {
            dom('p', 'ins-text', copy.noMatches || 'No matches', evBody);
          } else {
            matchedEv.slice(0, state.evidenceLimit).forEach(function (ev, idx) {
              renderEvidenceItem(ev, evBody, state.allExpanded || idx === 0);
            });
            if (matchedEv.length > state.evidenceLimit) {
              var rem = matchedEv.length - state.evidenceLimit;
              var moreBtn = dom('button', 'load-more-btn', (copy.loadMorePrefix || 'Show more (') + rem + (copy.loadMoreSuffix || ')'), evBody);
              moreBtn.type = 'button';
              moreBtn.addEventListener('click', function () {
                state.evidenceLimit += PAGE_SIZE;
                renderNodeAccordions(node, container);
              });
            }
          }
        }

        if ((kf === 'all' || kf === 'tool') && tcList.length > 0) {
          var tcDet = dom('details', 'sec-details', null, container);
          tcDet.open = state.allExpanded || kf === 'tool' || evList.length === 0 || tcList.length <= 6;
          var tcCountText = q ? (matchedTc.length + ' / ' + tcList.length) : String(tcList.length);
          dom('summary', null, (copy.toolsTitle || 'Tool Calls') + ' (' + tcCountText + ')', tcDet);
          var tcBody = dom('div', 'sec-body', null, tcDet);
          if (matchedTc.length === 0) {
            dom('p', 'ins-text', copy.noMatches || 'No matches', tcBody);
          } else {
            matchedTc.slice(0, state.toolLimit).forEach(function (tc, idx) {
              renderToolItem(tc, tcBody, state.allExpanded || (evList.length === 0 && idx === 0));
            });
            if (matchedTc.length > state.toolLimit) {
              var remT = matchedTc.length - state.toolLimit;
              var moreT = dom('button', 'load-more-btn', (copy.loadMorePrefix || 'Show more (') + remT + (copy.loadMoreSuffix || ')'), tcBody);
              moreT.type = 'button';
              moreT.addEventListener('click', function () {
                state.toolLimit += PAGE_SIZE;
                renderNodeAccordions(node, container);
              });
            }
          }
        }

        if (matchedArt.length > 0) {
          var artDet = dom('details', 'sec-details', null, container);
          artDet.open = state.allExpanded || matchedArt.length <= 5;
          dom('summary', null, (copy.artifactsTitle || 'Artifacts') + ' (' + matchedArt.length + ')', artDet);
          var artBody = dom('div', 'sec-body', null, artDet);
          matchedArt.forEach(function (art) {
            renderArtifactItem(art, artBody, state.allExpanded);
          });
        }

        if (inEdges.length + outEdges.length > 0) {
          var edgeDet = dom('details', 'sec-details', null, container);
          edgeDet.open = state.allExpanded;
          dom('summary', null, (copy.connectedEdgesTitle || 'Connected Edges') + ' (' + inEdges.length + ' / ' + outEdges.length + ')', edgeDet);
          var edgeBody = dom('div', 'sec-body', null, edgeDet);
          if (inEdges.length > 0) {
            dom('div', 'sub-head', copy.incomingTitle || 'Incoming', edgeBody);
            inEdges.forEach(function (e) {
              var sNode = nodeMap[e.from];
              var btn = dom('button', 'edge-link-btn', null, edgeBody);
              btn.type = 'button';
              dom('span', null, (sNode ? sNode.title : e.from) + ' · ' + (isZh ? e.labelZh : e.labelEn), btn);
              dom('span', 'pill st-' + e.status, (copy.statusMap || {})[e.status] || e.status, btn);
              btn.addEventListener('click', function () { if (sNode) selectNodeById(sNode.id, false); });
            });
          }
          if (outEdges.length > 0) {
            dom('div', 'sub-head', copy.outgoingTitle || 'Outgoing', edgeBody);
            outEdges.forEach(function (e) {
              var dNode = nodeMap[e.to];
              var btn = dom('button', 'edge-link-btn', null, edgeBody);
              btn.type = 'button';
              dom('span', null, (isZh ? e.labelZh : e.labelEn) + ' → ' + (dNode ? dNode.title : e.to), btn);
              dom('span', 'pill st-' + e.status, (copy.statusMap || {})[e.status] || e.status, btn);
              btn.addEventListener('click', function () { if (dNode) selectNodeById(dNode.id, false); });
            });
          }
        }
      }

      var graphDom = null;

      function buildGraphDom() {
        while (svg.firstChild) svg.removeChild(svg.firstChild);
        var defs = el('defs', null, svg);
        var pat = el('pattern', { id: 'dotGrid', width: 22, height: 22, patternUnits: 'userSpaceOnUse' }, defs);
        el('circle', { cx: 1.5, cy: 1.5, r: 1, fill: 'var(--border-default)' }, pat);

        [['arr-verified', 'var(--success)'], ['arr-active', 'var(--accent)'], ['arr-blocked', 'var(--warning)'], ['arr-pending', 'var(--text-muted)'], ['arr-hl', 'var(--accent)']].forEach(function (pair) {
          var mk = el('marker', { id: pair[0], viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6.5, markerHeight: 6.5, orient: 'auto-start-reverse' }, defs);
          el('path', { d: 'M 0 1.5 L 10 5 L 0 8.5 z', fill: pair[1] }, mk);
        });

        el('rect', { class: 'cg-bg-hit', width: '100%', height: '100%', fill: 'url(#dotGrid)' }, svg);
        var rootG = el('g', { id: 'vpGroup', transform: 'translate(' + state.panX + ',' + state.panY + ') scale(' + state.zoom + ')' }, svg);

        var colRefs = {};
        graph.columns.forEach(function (col) {
          var cg = el('g', { class: 'cg-swimlane', opacity: '1' }, rootG);
          el('rect', { x: col.x, y: col.y, width: col.w, height: col.h, rx: 14, fill: 'var(--bg-surface)', 'fill-opacity': '0.68', stroke: 'var(--border-subtle)', 'stroke-width': 1 }, cg);
          el('rect', { x: col.x, y: col.y, width: col.w, height: 52, rx: 14, fill: 'var(--bg-subtle)' }, cg);
          el('circle', { cx: col.x + 18, cy: col.y + 20, r: 4.5, fill: statusColor(col.status) }, cg);
          var tTag = el('text', { x: col.x + 30, y: col.y + 24, fill: toneColor(col.tone), 'font-size': 10.5, 'font-weight': 700, 'font-family': 'var(--font-mono)' }, cg);
          tTag.textContent = col.tag;
          var tTitle = el('text', { x: col.x + 16, y: col.y + 42, fill: 'var(--text-primary)', 'font-size': 12.5, 'font-weight': 600 }, cg);
          tTitle.textContent = isZh ? col.titleZh : col.titleEn;
          colRefs[col.phase] = cg;
        });

        var edgeRefs = {};
        graph.edges.forEach(function (edge) {
          var eg = el('g', { class: 'cg-edge', 'data-edge-id': edge.id, role: 'button', tabindex: '0', opacity: '1' }, rootG);
          el('path', { d: edge.pathD, fill: 'none', stroke: 'transparent', 'stroke-width': 16, 'pointer-events': 'stroke' }, eg);
          var mainPath = el('path', {
            d: edge.pathD, fill: 'none', stroke: statusColor(edge.status),
            'stroke-width': 1.5,
            'stroke-dasharray': edge.status === 'blocked' ? '6 5' : 'none',
            'marker-end': 'url(#arr-' + edge.status + ')',
            'pointer-events': 'stroke'
          }, eg);
          if (edge.status === 'verified' || edge.status === 'active') {
            el('path', { d: edge.pathD, fill: 'none', stroke: edge.status === 'verified' ? 'var(--success)' : 'var(--accent)', 'stroke-width': 2, class: 'flow-pulse', opacity: '0.85' }, eg);
          }
          var pillRect = null;
          var pillText = null;
          var lbl = isZh ? edge.labelZh : edge.labelEn;
          if (lbl) {
            var pw = Math.min(136, Math.max(54, lbl.length * (isZh ? 10 : 6.4) + 16));
            pillRect = el('rect', { x: edge.labelX - pw / 2, y: edge.labelY - 10, width: pw, height: 20, rx: 10, fill: 'var(--bg-elevated)', stroke: 'var(--border-default)', 'pointer-events': 'all' }, eg);
            pillText = el('text', { x: edge.labelX, y: edge.labelY + 3.5, 'text-anchor': 'middle', fill: 'var(--text-secondary)', 'font-size': 10, 'font-family': 'var(--font-mono)' }, eg);
            pillText.textContent = trunc(lbl, 18);
          }
          function activateEdge(ignorePan) {
            if (!ignorePan && state.panMoved) return;
            state.selectedEdgeId = edge.id;
            state.selectedNodeId = '';
            state.allExpanded = false;
            updateGraphVisuals();
            renderInspector();
          }
          eg.addEventListener('click', function (ev) {
            ev.stopPropagation();
            activateEdge(false);
          });
          eg.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter' || ev.key === ' ') {
              ev.preventDefault();
              activateEdge(true);
            }
          });
          edgeRefs[edge.id] = { group: eg, mainPath: mainPath, pillRect: pillRect, pillText: pillText };
        });

        var nodeRefs = {};
        graph.nodes.forEach(function (node) {
          var ng = el('g', { class: 'cg-node', 'data-node-id': node.id, role: 'button', tabindex: '0', opacity: '1' }, rootG);
          var auraRect = el('rect', {
            class: 'cg-node-aura', x: node.x - 4, y: node.y - 4, width: node.w + 8, height: node.h + 8, rx: 15,
            fill: 'none', stroke: 'var(--accent)', 'stroke-width': 2, opacity: '0', 'pointer-events': 'none'
          }, ng);
          var cardRect = el('rect', {
            class: 'cg-node-surface', x: node.x, y: node.y, width: node.w, height: node.h, rx: 12,
            fill: 'var(--bg-elevated)', stroke: statusColor(node.status), 'stroke-width': 1.15, 'pointer-events': 'all'
          }, ng);
          el('rect', { x: node.x + 1, y: node.y + 10, width: 4, height: node.h - 20, rx: 2, fill: statusColor(node.status) }, ng);
          var catText = (copy.catMap || {})[node.category] || node.category;
          var ct = el('text', { x: node.x + 14, y: node.y + 22, fill: statusColor(node.status), 'font-size': 10, 'font-weight': 700, 'font-family': 'var(--font-mono)' }, ng);
          ct.textContent = catText.toUpperCase();
          el('circle', { cx: node.x + node.w - 16, cy: node.y + 18, r: 5, fill: statusColor(node.status) }, ng);
          var tt = el('text', { x: node.x + 14, y: node.y + 44, fill: 'var(--text-primary)', 'font-size': 13, 'font-weight': 700 }, ng);
          tt.textContent = trunc(node.title, 23);
          var st = el('text', { x: node.x + 14, y: node.y + 64, fill: 'var(--text-secondary)', 'font-size': 11, 'font-family': 'var(--font-mono)' }, ng);
          st.textContent = trunc(node.subtitle, 28);
          var ft = el('text', { x: node.x + 14, y: node.y + 84, fill: 'var(--text-muted)', 'font-size': 10, 'font-family': 'var(--font-mono)' }, ng);
          ft.textContent = ((copy.statusMap || {})[node.status] || node.status) + (node.metricTag ? ' · ' + node.metricTag : '');

          ng.addEventListener('mouseenter', function () {
            state.hoveredNodeId = node.id;
            updateGraphVisuals();
          });
          ng.addEventListener('mouseleave', function () {
            if (state.hoveredNodeId === node.id) {
              state.hoveredNodeId = '';
              updateGraphVisuals();
            }
          });
          ng.addEventListener('click', function (ev) {
            ev.stopPropagation();
            if (state.panMoved) return;
            selectNodeById(node.id, false);
          });
          ng.addEventListener('dblclick', function (ev) {
            ev.stopPropagation();
            selectNodeById(node.id, true);
          });
          ng.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter' || ev.key === ' ') {
              ev.preventDefault();
              selectNodeById(node.id, false);
            }
          });
          nodeRefs[node.id] = { group: ng, auraRect: auraRect, cardRect: cardRect };
        });

        graphDom = { rootG: rootG, colRefs: colRefs, edgeRefs: edgeRefs, nodeRefs: nodeRefs };
      }

      function updateGraphVisuals() {
        if (!graphDom) buildGraphDom();
        graphDom.rootG.setAttribute('transform', 'translate(' + state.panX + ',' + state.panY + ') scale(' + state.zoom + ')');

        var focusId = state.hoveredNodeId || state.selectedNodeId;
        var hl = computeConnected(focusId);

        graph.columns.forEach(function (col) {
          var cg = graphDom.colRefs[col.phase];
          if (!cg) return;
          var dimCol = state.phaseFilter > 0 && col.phase !== state.phaseFilter;
          cg.setAttribute('opacity', dimCol ? '0.28' : '1');
        });

        graph.edges.forEach(function (edge) {
          var ref = graphDom.edgeRefs[edge.id];
          if (!ref) return;
          var src = nodeMap[edge.from];
          var dst = nodeMap[edge.to];
          var phaseDim = state.phaseFilter > 0 && src && dst && src.phase !== state.phaseFilter && dst.phase !== state.phaseFilter;
          var isSel = state.selectedEdgeId === edge.id;
          var isHl = isSel || (hl && hl.edges[edge.id]);
          var dim = phaseDim || (hl && !isHl && !state.selectedEdgeId);
          var stroke = isSel || isHl ? (edge.status === 'verified' ? 'var(--success)' : 'var(--accent)') : statusColor(edge.status);
          ref.group.setAttribute('opacity', dim ? '0.18' : '1');
          ref.mainPath.setAttribute('stroke', stroke);
          ref.mainPath.setAttribute('stroke-width', String(isSel || isHl ? 2.2 : 1.5));
          ref.mainPath.setAttribute('marker-end', 'url(#arr-' + (isSel ? 'hl' : edge.status) + ')');
          if (ref.pillRect) ref.pillRect.setAttribute('stroke', isSel || isHl ? stroke : 'var(--border-default)');
          if (ref.pillText) ref.pillText.setAttribute('fill', isSel || isHl ? stroke : 'var(--text-secondary)');
        });

        graph.nodes.forEach(function (node) {
          var ref = graphDom.nodeRefs[node.id];
          if (!ref) return;
          var isSel = state.selectedNodeId === node.id;
          var phaseDim = state.phaseFilter > 0 && node.phase !== state.phaseFilter;
          var isHl = hl && hl.nodes[node.id];
          var dim = phaseDim || (hl && !isHl && !state.selectedEdgeId);
          ref.group.setAttribute('opacity', dim ? '0.24' : '1');
          ref.auraRect.setAttribute('opacity', isSel ? '0.45' : '0');
          ref.cardRect.setAttribute('stroke', isSel ? 'var(--accent)' : statusColor(node.status));
          ref.cardRect.setAttribute('stroke-width', String(isSel ? 2 : 1.15));
        });

        zoomResetBtn.textContent = Math.round(state.zoom * 100) + '%';
      }

      function renderGraph() {
        updateGraphVisuals();
      }

      function fitView() {
        var r = viewport.getBoundingClientRect();
        if (!r.width || !r.height) return;
        var z = Math.max(0.55, Math.min(1.15, Math.min((r.width - 36) / graph.width, (r.height - 36) / graph.height)));
        state.zoom = Math.round(z * 100) / 100;
        state.panX = Math.round((r.width - graph.width * state.zoom) / 2);
        state.panY = Math.round((r.height - graph.height * state.zoom) / 2);
        renderGraph();
      }

      function stepZoom(delta) {
        state.zoom = Math.max(0.55, Math.min(1.85, Math.round((state.zoom + delta) * 100) / 100));
        renderGraph();
      }

      function focusWalkthrough(idx) {
        if (!graph.walkthrough.length) return;
        state.wtIndex = ((idx % graph.walkthrough.length) + graph.walkthrough.length) % graph.walkthrough.length;
        var id = graph.walkthrough[state.wtIndex];
        var n = nodeMap[id];
        wtLabel.textContent = copy.stepPrefix + ' ' + (state.wtIndex + 1) + '/' + graph.walkthrough.length + ' · ' + (n ? n.title : id);
        selectNodeById(id, false);
      }

      function stopWalkthroughTimer() {
        if (state.wtTimer) { clearInterval(state.wtTimer); state.wtTimer = null; }
      }

      function startWalkthrough() {
        if (!graph.walkthrough.length) return;
        state.wtActive = true;
        state.wtPlaying = true;
        wtBar.classList.add('open');
        wtToggle.textContent = copy.pauseBtn;
        focusWalkthrough(0);
        stopWalkthroughTimer();
        state.wtTimer = setInterval(function () {
          if (state.wtIndex >= graph.walkthrough.length - 1) {
            stopWalkthroughTimer();
            state.wtPlaying = false;
            wtToggle.textContent = copy.replayBtn;
            return;
          }
          focusWalkthrough(state.wtIndex + 1);
        }, 2200);
      }

      document.getElementById('themeToggle').addEventListener('click', function () {
        var cur = document.documentElement.getAttribute('data-theme');
        document.documentElement.setAttribute('data-theme', cur === 'light' ? 'dark' : 'light');
      });
      document.getElementById('phaseFilters').addEventListener('click', function (ev) {
        var btn = ev.target.closest('[data-phase]');
        if (!btn) return;
        state.phaseFilter = Number(btn.getAttribute('data-phase')) || 0;
        document.querySelectorAll('#phaseFilters .filter-pill').forEach(function (p) {
          p.classList.toggle('active', p === btn);
        });
        renderGraph();
      });
      document.getElementById('replayBtn').addEventListener('click', startWalkthrough);
      document.getElementById('wtPrev').addEventListener('click', function () { stopWalkthroughTimer(); state.wtPlaying = false; focusWalkthrough(state.wtIndex - 1); });
      document.getElementById('wtNext').addEventListener('click', function () { stopWalkthroughTimer(); state.wtPlaying = false; focusWalkthrough(state.wtIndex + 1); });
      document.getElementById('wtToggle').addEventListener('click', function () {
        if (state.wtPlaying) { stopWalkthroughTimer(); state.wtPlaying = false; wtToggle.textContent = copy.replayBtn; }
        else { startWalkthrough(); }
      });
      document.getElementById('wtClose').addEventListener('click', function () {
        stopWalkthroughTimer(); state.wtActive = false; state.wtPlaying = false; wtBar.classList.remove('open');
      });
      document.getElementById('zoomOutBtn').addEventListener('click', function () { stepZoom(-0.15); });
      document.getElementById('zoomInBtn').addEventListener('click', function () { stepZoom(0.15); });
      zoomResetBtn.addEventListener('click', function () { state.zoom = 1; renderGraph(); });
      document.getElementById('fitBtn').addEventListener('click', fitView);

      viewport.addEventListener('wheel', function (ev) {
        ev.preventDefault();
        var factor = ev.deltaY < 0 ? 1.1 : 0.91;
        state.zoom = Math.max(0.55, Math.min(1.85, Math.round(state.zoom * factor * 100) / 100));
        renderGraph();
      }, { passive: false });
      function clearPanResetTimer() {
        if (state.panResetTimer) {
          clearTimeout(state.panResetTimer);
          state.panResetTimer = null;
        }
      }

      function finishPan(ev) {
        if (state.panPointerId === null) return;
        if (ev && ev.pointerId !== undefined && ev.pointerId !== state.panPointerId) return;
        var pid = state.panPointerId;
        var wasCaptured = state.panCaptured;
        var didMove = state.panMoved;
        state.panPointerId = null;
        state.panCaptured = false;
        state.panning = false;
        viewport.classList.remove('panning');
        if (wasCaptured && viewport.releasePointerCapture) {
          try {
            if (!viewport.hasPointerCapture || viewport.hasPointerCapture(pid)) {
              viewport.releasePointerCapture(pid);
            }
          } catch (_) {}
        }
        if (didMove) {
          clearPanResetTimer();
          state.panResetTimer = setTimeout(function () {
            state.panMoved = false;
            state.panResetTimer = null;
          }, 0);
        } else {
          state.panMoved = false;
        }
      }

      viewport.addEventListener('pointerdown', function (ev) {
        if (ev.button !== 0 || ev.isPrimary === false) return;
        if (ev.target && ev.target.closest && ev.target.closest('button, input, textarea, select, a, .walkthrough-bar, .inspector')) return;
        clearPanResetTimer();
        state.panPointerId = ev.pointerId;
        state.panCaptured = false;
        state.panning = false;
        state.panMoved = false;
        state.startX = ev.clientX;
        state.startY = ev.clientY;
        state.origX = state.panX;
        state.origY = state.panY;
      });
      window.addEventListener('pointermove', function (ev) {
        if (state.panPointerId === null || ev.pointerId !== state.panPointerId) return;
        if (ev.pointerType === 'mouse' && (ev.buttons & 1) === 0) {
          finishPan(ev);
          return;
        }
        var dx = ev.clientX - state.startX;
        var dy = ev.clientY - state.startY;
        if (!state.panning) {
          if (Math.abs(dx) <= 5 && Math.abs(dy) <= 5) return;
          state.panning = true;
          state.panMoved = true;
          viewport.classList.add('panning');
          if (!state.panCaptured && viewport.setPointerCapture) {
            try {
              viewport.setPointerCapture(ev.pointerId);
              state.panCaptured = true;
            } catch (_) {}
          }
        }
        state.panX = state.origX + dx;
        state.panY = state.origY + dy;
        if (graphDom && graphDom.rootG) {
          graphDom.rootG.setAttribute('transform', 'translate(' + state.panX + ',' + state.panY + ') scale(' + state.zoom + ')');
        }
      });
      window.addEventListener('pointerup', finishPan);
      window.addEventListener('pointercancel', finishPan);
      viewport.addEventListener('lostpointercapture', finishPan);

      document.querySelectorAll('.mini-copy').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var txt = btn.getAttribute('data-copy') || '';
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(txt).then(function () {
              btn.textContent = copy.copiedBtn;
              setTimeout(function () { btn.textContent = copy.copyBtn; }, 1200);
            });
          }
        });
      });

      fitView();
      renderInspector();
    })();
  </script>
</body>
</html>`
}
