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
const DYNAMIC_TRAFFIC_TOOLS = new Set(['flows_inspect', 'flow_detail', 'device_install_launch'])
const DYNAMIC_HOOK_TOOLS = new Set(['frida_run_hook'])
const ALGO_TOOLS = new Set(['workspace_file', 'workspace_run', 'emulate_run', 'crypto_analyze'])
const PARITY_TOOLS = new Set(['verify_parity'])
const PROBE_TOOLS = new Set(['http_probe'])
const GATEWAY_TOOLS = new Set(['promote_gateway'])
const DEPLOY_TOOLS = new Set(['export_deployment'])

// ==================== Pure Helpers ====================

function cleanStr(val) {
  return typeof val === 'string' ? val.trim() : val == null ? '' : String(val).trim()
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

function dedupeStrings(items, limit = 30) {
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

function normalizeStep(step, laneRole) {
  if (!step || typeof step !== 'object') return null
  const tool = cleanStr(step.tool)
  const output = typeof step.output === 'string' ? step.output : ''
  const error = cleanStr(step.error)
  const parsed = parseJsonSafe(output)
  const args =
    step.tool_args && typeof step.tool_args === 'object'
      ? step.tool_args
      : step.args && typeof step.args === 'object'
        ? step.args
        : null
  const ok = !error && cleanStr(step.status).toLowerCase() !== 'error'
  return {
    index: Number.isFinite(Number(step.index)) ? Number(step.index) : 0,
    role: laneRole,
    tool,
    args,
    plan: cleanStr(step.plan),
    thinking: cleanStr(step.thinking),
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

function toEvidenceItem(entry) {
  if (!entry || typeof entry !== 'object') return null
  const title = cleanStr(entry.title)
  const value = cleanStr(entry.value)
  if (!title && !value) return null
  return {
    id: cleanStr(entry.id) || `ev-${title.slice(0, 16)}`,
    kind: cleanStr(entry.kind).toLowerCase() || 'finding',
    role: cleanStr(entry.role),
    phase: Number(entry.phase) || 0,
    title: title || truncateText(value, 36),
    value: value || title,
    evidence: cleanStr(entry.evidence),
    model: cleanStr(entry.model),
    timestamp: cleanStr(entry.timestamp),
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
    const url = cleanStr(p?.url || step.args?.url || '')
    const method = cleanStr(p?.method || step.args?.method || '').toUpperCase()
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

function extractScriptArtifactsFromSteps(steps) {
  const paths = []
  for (const step of steps || []) {
    const tool = step.tool.toLowerCase()
    if (tool === 'workspace_file' || tool === 'workspace_run' || tool === 'emulate_run') {
      const candidate = cleanStr(
        step.args?.path ||
          step.args?.file ||
          step.args?.script ||
          step.parsed?.path ||
          step.parsed?.file,
      )
      if (candidate) paths.push(candidate)
    }
    if (tool === 'export_deployment' && step.parsed && typeof step.parsed === 'object') {
      if (cleanStr(step.parsed.bundle_dir || step.parsed.output_dir || step.parsed.dir)) {
        paths.push(cleanStr(step.parsed.bundle_dir || step.parsed.output_dir || step.parsed.dir))
      }
      const list = step.parsed.files || step.parsed.paths || step.parsed.artifacts
      if (Array.isArray(list)) {
        for (const f of list) paths.push(cleanStr(f))
      }
    }
  }
  return dedupeStrings(paths, 24)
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
        for (const fl of p.flows.slice(0, 6)) {
          const m = cleanStr(fl?.method).toUpperCase()
          const u = cleanStr(fl?.path || fl?.url)
          if (u) found.push(m ? `${m} ${u}` : u)
        }
      }
    }
    if (cleanStr(s.args?.route || s.args?.path || s.args?.url)) {
      const m = cleanStr(s.args?.method).toUpperCase()
      const u = cleanStr(s.args?.route || s.args?.path || s.args?.url)
      found.push(m && !u.toUpperCase().startsWith(m) ? `${m} ${u}` : u)
    }
  }
  return dedupeStrings(found, 20)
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

  const staticSteps = (staticLane?.steps || []).map((s) => normalizeStep(s, 'static-analyst')).filter(Boolean)
  const dynamicSteps = (dynamicLane?.steps || []).map((s) => normalizeStep(s, 'dynamic-debugger')).filter(Boolean)
  const algoSteps = (algoLane?.steps || []).map((s) => normalizeStep(s, 'algo-restorer')).filter(Boolean)
  const deploySteps = (deployLane?.steps || []).map((s) => normalizeStep(s, 'service-deployer')).filter(Boolean)
  const allSteps = [...staticSteps, ...dynamicSteps, ...algoSteps, ...deploySteps]

  const rawBlackboard = Array.isArray(session.blackboard) ? session.blackboard : []
  const blackboard = rawBlackboard.map(toEvidenceItem).filter(Boolean)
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

  // Bucket blackboard entries
  const bbStaticSymbols = blackboard.filter(
    (b) => b.kind === 'symbol' || (b.phase === 1 && b.kind === 'finding'),
  )
  const bbStaticCrypto = blackboard.filter((b) => b.kind === 'crypto' && (b.phase === 1 || b.role === 'static-analyst'))
  const bbEndpoints = blackboard.filter((b) => b.kind === 'endpoint')
  const bbHooks = blackboard.filter((b) => b.kind === 'hook' || (b.phase === 2 && b.kind === 'finding'))
  const bbAlgoCrypto = blackboard.filter(
    (b) => (b.kind === 'crypto' && b.phase !== 1 && b.role !== 'static-analyst') || (b.phase === 3 && b.kind === 'finding'),
  )
  const bbParity = blackboard.filter((b) => b.kind === 'parity')
  const bbGateway = blackboard.filter((b) => b.kind === 'gateway')
  const bbDeploy = blackboard.filter((b) => b.kind === 'deploy' || (b.phase === 4 && b.kind === 'finding'))

  // Bucket tool steps
  const staticSymbolSteps = staticSteps.filter((s) => STATIC_SYMBOL_TOOLS.has(s.tool.toLowerCase()))
  const staticNativeSteps = staticSteps.filter((s) => STATIC_NATIVE_TOOLS.has(s.tool.toLowerCase()))
  const dynamicTrafficSteps = dynamicSteps.filter((s) => DYNAMIC_TRAFFIC_TOOLS.has(s.tool.toLowerCase()))
  const dynamicHookSteps = dynamicSteps.filter((s) => DYNAMIC_HOOK_TOOLS.has(s.tool.toLowerCase()))
  const algoBuildSteps = algoSteps.filter((s) => ALGO_TOOLS.has(s.tool.toLowerCase()))
  const paritySteps = allSteps.filter((s) => PARITY_TOOLS.has(s.tool.toLowerCase()))
  const probeSteps = allSteps.filter((s) => PROBE_TOOLS.has(s.tool.toLowerCase()))
  const gatewaySteps = allSteps.filter((s) => GATEWAY_TOOLS.has(s.tool.toLowerCase()))
  const deployExportSteps = allSteps.filter((s) => DEPLOY_TOOLS.has(s.tool.toLowerCase()))

  // Extract aggregated endpoints & artifacts
  const synthesisEndpoints = Array.isArray(synthesis?.verified_endpoints)
    ? dedupeStrings(synthesis.verified_endpoints, 24)
    : []
  const allEndpoints = extractEndpointsFromTextOrSteps(
    bbEndpoints,
    synthesisEndpoints,
    dynamicTrafficSteps,
    gatewaySteps,
  )

  const stepArtifacts = extractScriptArtifactsFromSteps(allSteps)
  const synthesisArtifacts = Array.isArray(synthesis?.deployment_paths)
    ? dedupeStrings(synthesis.deployment_paths, 24)
    : []
  const wmArtifacts = Array.isArray(workingMemory?.artifact_paths)
    ? dedupeStrings(workingMemory.artifact_paths, 24)
    : []
  const allArtifacts = dedupeStrings([...synthesisArtifacts, ...stepArtifacts, ...wmArtifacts], 32)
  const algoArtifacts = dedupeStrings(
    [
      ...extractScriptArtifactsFromSteps(algoBuildSteps),
      ...allArtifacts.filter((p) => /\.(py|js|ts|go|java|c|cpp)$/i.test(p)),
    ],
    16,
  )
  const deployArtifacts = dedupeStrings(
    [
      ...synthesisArtifacts,
      ...extractScriptArtifactsFromSteps(deployExportSteps),
      ...bbDeploy.map((b) => b.value).filter((v) => /[/.]/.test(v)),
      ...wmArtifacts.filter((p) => /(openapi|docker|compose|deploy|gateway|scripts\/)/i.test(p)),
    ],
    24,
  )

  // Parity & Live HTTP Probe telemetry
  const parityPassed =
    milestones.parity_verified === 'verified' ||
    paritySteps.some(isParityStepPassed) ||
    bbParity.length > 0
  const probeMeta = extractHttpProbeMeta(probeSteps)
  const probePassed = Boolean(probeMeta?.passed)
  const hasSeparateProbeNode = probeSteps.length > 0

  // Helper to construct a clean node record
  const rawNodes = []
  const addNode = (spec) => {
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
      summary: cleanStr(spec.summary),
      blockerReason: cleanStr(spec.blockerReason),
      formula: cleanStr(spec.formula),
      evidence: (spec.evidence || []).filter(Boolean),
      toolCalls: (spec.toolCalls || []).filter(Boolean),
      artifacts: dedupeStrings(spec.artifacts || [], 24),
      endpoints: dedupeStrings(spec.endpoints || [], 20),
      metrics: {
        model: cleanStr(spec.model),
        confidence: Number.isFinite(Number(spec.confidence)) ? Math.round(Number(spec.confidence)) : 0,
        durationMs: Number.isFinite(Number(spec.durationMs)) ? Math.max(0, Number(spec.durationMs)) : 0,
        tokens: Number.isFinite(Number(spec.tokens)) ? Math.max(0, Number(spec.tokens)) : 0,
        evidenceCount: (spec.evidence || []).length,
        toolCount: (spec.toolCalls || []).length,
        artifactCount: dedupeStrings(spec.artifacts || [], 24).length,
        endpointCount: dedupeStrings(spec.endpoints || [], 20).length,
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
    artifacts: targetApk ? [targetApk] : [],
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
    ...(staticLane?.key_findings || []).slice(0, 4).map((f, i) => ({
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
    toolCalls: staticSymbolSteps.length > 0 ? staticSymbolSteps : staticSteps.filter((s) => !STATIC_INSPECT_TOOLS.has(s.tool.toLowerCase()) && !STATIC_NATIVE_TOOLS.has(s.tool.toLowerCase())),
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
    ...(dynamicLane?.key_findings || []).slice(0, 4).map((f, i) => ({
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
  const primaryScript = algoArtifacts[0] ? baseName(algoArtifacts[0]) : ''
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
    ...(algoLane?.key_findings || []).slice(0, 4).map((f, i) => ({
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
  if (deployArtifacts.some((p) => /openapi/i.test(p))) bundleHighlights.push('OpenAPI')
  if (deployArtifacts.some((p) => /dockerfile/i.test(p))) bundleHighlights.push('Dockerfile')
  if (deployArtifacts.some((p) => /compose/i.test(p))) bundleHighlights.push('Compose')
  if (deployArtifacts.some((p) => /(scripts\/|\.py$|\.js$)/i.test(p))) bundleHighlights.push('scripts/')

  const deployEvidence = [
    ...bbDeploy,
    ...(deployLane?.key_findings || []).slice(0, 4).map((f, i) => ({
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
      remainingGaps: Array.isArray(synthesis?.remaining_gaps) ? dedupeStrings(synthesis.remaining_gaps, 12) : [],
      recommendedNext: Array.isArray(synthesis?.recommended_next) ? dedupeStrings(synthesis.recommended_next, 12) : [],
      verifiedEndpoints: allEndpoints,
      deploymentPaths: allArtifacts,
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
      panHint: '拖拽画布平移 · 滚轮缩放 · 点击任意节点或连线打开右侧证据检视面板',
      inspectorNode: '节点证据检视',
      inspectorEdge: '因果连线检视',
      inspectorEmpty: '点击图谱中的任意节点或连线，查看该环节的结构化证据、工具调用输出与产物路径。',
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
      stepPrefix: '步骤',
      evidenceTitle: '结构化证据',
      toolsTitle: '工具调用与输出',
      artifactsTitle: '产物与脚本路径',
      endpointsTitle: '已验证接口',
      formulaTitle: '还原算法 / 契约',
      blockerTitle: '阻塞 / 缺口说明',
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
    panHint: 'Drag to pan · Scroll to zoom · Click any node or edge to inspect evidence',
    inspectorNode: 'Node Evidence Inspector',
    inspectorEdge: 'Causal Link Inspector',
    inspectorEmpty: 'Click any node or edge on the architecture canvas to inspect structured evidence, tool invocations, and artifact paths.',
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
    stepPrefix: 'Step',
    evidenceTitle: 'Structured Evidence',
    toolsTitle: 'Tool Calls & Outputs',
    artifactsTitle: 'Artifacts & Script Paths',
    endpointsTitle: 'Verified Endpoints',
    formulaTitle: 'Recovered Algorithm',
    blockerTitle: 'Blocker / Gap Detail',
    noRows: 'No entries recorded',
    generatedAt: 'Generated',
  }
}

/**
 * Generate a single-file, zero-external-CDN, XSS-safe, self-contained Commercial
 * Interactive HTML Executive Brief with pan/zoom SVG, clickable node/edge inspector,
 * Replay Call Chain animation, phase filters, KPI cards, evidence tables, and theme toggle.
 *
 * @param {object|null} session
 * @param {object|null} graph
 * @param {string} locale
 * @returns {string}
 */
export function exportCallGraphHTML(session, graph = null, locale = 'zh-CN') {
  const g = graph && typeof graph === 'object' && Array.isArray(graph.nodes) ? graph : buildSwarmCallGraph(session)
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
    .map(
      (p) =>
        `<div class="copy-item artifact"><code class="mono">${escapeHtml(p)}</code><button type="button" class="mini-copy" data-copy="${escapeHtml(p)}">${escapeHtml(copy.copyBtn)}</button></div>`,
    )
    .join('')

  const blackboardRows = (g.meta?.blackboard || [])
    .slice(0, 40)
    .map(
      (b) => `<tr>
        <td><span class="tag">${escapeHtml(b.kind)}</span></td>
        <td class="strong">${escapeHtml(b.title)}</td>
        <td><code class="mono">${escapeHtml(b.value)}</code></td>
        <td class="muted">${escapeHtml(b.evidence || '—')}</td>
      </tr>`,
    )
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
      --border-strong: rgba(255, 255, 255, 0.20);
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
      --shadow: 0 12px 32px rgba(0, 0, 0, 0.42);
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
      --shadow: 0 10px 28px rgba(15, 23, 42, 0.10);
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
      display: inline-flex; align-items: center; gap: 6px; height: 32px; padding: 0 12px;
      border-radius: 8px; border: 1px solid var(--border-default); background: var(--bg-elevated);
      color: var(--text-primary); font-size: 12px; font-weight: 500; cursor: pointer;
    }
    .btn:hover { border-color: var(--border-strong); }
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
    .canvas-split { display: flex; position: relative; min-height: 560px; height: 62vh; max-height: 760px; }
    .viewport {
      flex: 1; position: relative; overflow: hidden; cursor: grab; user-select: none;
      background: radial-gradient(circle at 50% 0%, var(--accent-soft), transparent 55%), var(--bg-app);
    }
    .viewport.panning { cursor: grabbing; }
    .viewport svg { width: 100%; height: 100%; display: block; }
    .flow-pulse { stroke-dasharray: 7 10; animation: flowDash 1.4s linear infinite; }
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
      width: 370px; max-width: 44vw; border-left: 1px solid var(--border-default);
      background: var(--bg-surface); overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px;
    }
    .ins-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--border-subtle); padding-bottom: 10px; }
    .ins-kicker { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--accent); }
    .ins-title { font-size: 15px; font-weight: 700; margin-top: 2px; word-break: break-word; }
    .ins-sec { display: flex; flex-direction: column; gap: 6px; }
    .ins-sec-title { font-size: 11.5px; font-weight: 600; color: var(--text-secondary); }
    .ins-text { font-size: 12.5px; color: var(--text-secondary); white-space: pre-wrap; word-break: break-word; }
    .ins-pre {
      padding: 10px; border-radius: 8px; background: var(--bg-app); border: 1px solid var(--border-subtle);
      font-size: 11.5px; color: var(--text-primary); white-space: pre-wrap; word-break: break-word; max-height: 180px; overflow: auto;
    }
    .ev-item { padding: 8px 10px; border-radius: 8px; background: var(--bg-subtle); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: 3px; }
    .ev-item-title { font-size: 12px; font-weight: 600; color: var(--text-primary); }
    .ev-item-val { font-size: 11.5px; color: var(--accent); word-break: break-all; }
    .ev-item-note { font-size: 11px; color: var(--text-muted); }
    .section-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
    @media (max-width: 960px) { .section-grid { grid-template-columns: 1fr; } .canvas-split { flex-direction: column; height: auto; } .inspector { width: 100%; max-width: 100%; border-left: none; border-top: 1px solid var(--border-default); } }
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
      flex-shrink: 0; padding: 3px 8px; border-radius: 6px; border: 1px solid var(--border-default);
      background: var(--bg-surface); color: var(--text-secondary); font-size: 11px; cursor: pointer;
    }
    .mini-copy:hover { color: var(--text-primary); border-color: var(--border-strong); }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border-subtle); vertical-align: top; }
    th { font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; }
    td.strong { font-weight: 600; color: var(--text-primary); }
    td.muted { color: var(--text-secondary); }
    .tag { display: inline-block; padding: 2px 7px; border-radius: 6px; background: var(--accent-soft); color: var(--accent); font-size: 11px; font-weight: 600; }
    .pill { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
    .st-verified { background: var(--success-soft); color: var(--success); }
    .st-active { background: var(--accent-soft); color: var(--accent); }
    .st-blocked { background: var(--warning-soft); color: var(--warning); }
    .st-pending { background: var(--bg-subtle); color: var(--text-muted); }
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
        wtActive: false, wtPlaying: false, wtIndex: 0, wtTimer: null,
        panning: false, panMoved: false, startX: 0, startY: 0, origX: 0, origY: 0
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

      function renderInspector() {
        while (inspector.firstChild) inspector.removeChild(inspector.firstChild);
        if (state.selectedEdgeId && edgeMap[state.selectedEdgeId]) {
          var edge = edgeMap[state.selectedEdgeId];
          var src = nodeMap[edge.from];
          var dst = nodeMap[edge.to];
          var head = dom('div', 'ins-head', null, inspector);
          var left = dom('div', null, null, head);
          dom('div', 'ins-kicker', copy.inspectorEdge, left);
          dom('div', 'ins-title', isZh ? edge.labelZh : edge.labelEn, left);
          dom('span', 'pill st-' + edge.status, (copy.statusMap || {})[edge.status] || edge.status, head);
          var sec = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-text', (src ? src.title : edge.from) + ' → ' + (dst ? dst.title : edge.to), sec);
          if (edge.detail) dom('p', 'ins-text', edge.detail, sec);
          return;
        }
        var node = nodeMap[state.selectedNodeId];
        if (!node) {
          dom('div', 'ins-kicker', copy.inspectorNode, inspector);
          dom('p', 'ins-text', copy.inspectorEmpty, inspector);
          return;
        }
        var head2 = dom('div', 'ins-head', null, inspector);
        var l2 = dom('div', null, null, head2);
        dom('div', 'ins-kicker', ((copy.catMap || {})[node.category] || node.category) + ' · P0' + node.phase, l2);
        dom('div', 'ins-title', node.title, l2);
        dom('span', 'pill st-' + node.status, (copy.statusMap || {})[node.status] || node.status, head2);

        if (node.summary) {
          var s1 = dom('div', 'ins-sec', null, inspector);
          dom('p', 'ins-text', node.summary, s1);
        }
        if (node.blockerReason) {
          var sb = dom('div', 'ev-item', null, inspector);
          dom('div', 'ev-item-title', copy.blockerTitle, sb);
          dom('div', 'ev-item-note', node.blockerReason, sb);
        }
        if (node.formula) {
          var sf = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-sec-title', copy.formulaTitle, sf);
          dom('pre', 'ins-pre mono', node.formula, sf);
        }
        if (node.endpoints && node.endpoints.length) {
          var se = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-sec-title', copy.endpointsTitle + ' (' + node.endpoints.length + ')', se);
          node.endpoints.forEach(function (ep) {
            var row = dom('div', 'copy-item', null, se);
            dom('code', 'mono', ep, row);
          });
        }
        if (node.artifacts && node.artifacts.length) {
          var sa = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-sec-title', copy.artifactsTitle + ' (' + node.artifacts.length + ')', sa);
          node.artifacts.forEach(function (art) {
            var row = dom('div', 'copy-item artifact', null, sa);
            dom('code', 'mono', art, row);
          });
        }
        if (node.evidence && node.evidence.length) {
          var sv = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-sec-title', copy.evidenceTitle + ' (' + node.evidence.length + ')', sv);
          node.evidence.slice(0, 8).forEach(function (ev) {
            var item = dom('div', 'ev-item', null, sv);
            dom('div', 'ev-item-title', ev.title, item);
            dom('div', 'ev-item-val mono', ev.value, item);
            if (ev.evidence) dom('div', 'ev-item-note', ev.evidence, item);
          });
        }
        if (node.toolCalls && node.toolCalls.length) {
          var st = dom('div', 'ins-sec', null, inspector);
          dom('div', 'ins-sec-title', copy.toolsTitle + ' (' + node.toolCalls.length + ')', st);
          node.toolCalls.slice(0, 6).forEach(function (tc) {
            var item = dom('div', 'ev-item', null, st);
            dom('div', 'ev-item-title mono', tc.tool + ' (' + (tc.ok ? 'OK' : 'ERR') + ')', item);
            if (tc.outputPreview) dom('pre', 'ins-pre mono', tc.outputPreview, item);
          });
        }
      }

      function renderGraph() {
        while (svg.firstChild) svg.removeChild(svg.firstChild);
        var defs = el('defs', null, svg);
        var pat = el('pattern', { id: 'dotGrid', width: 22, height: 22, patternUnits: 'userSpaceOnUse' }, defs);
        el('circle', { cx: 1.5, cy: 1.5, r: 1, fill: 'var(--border-default)' }, pat);

        [['arr-verified', 'var(--success)'], ['arr-active', 'var(--accent)'], ['arr-blocked', 'var(--warning)'], ['arr-pending', 'var(--text-muted)'], ['arr-hl', 'var(--accent)']].forEach(function (pair) {
          var mk = el('marker', { id: pair[0], viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 6.5, markerHeight: 6.5, orient: 'auto-start-reverse' }, defs);
          el('path', { d: 'M 0 1.5 L 10 5 L 0 8.5 z', fill: pair[1] }, mk);
        });

        el('rect', { width: '100%', height: '100%', fill: 'url(#dotGrid)' }, svg);
        var rootG = el('g', { id: 'vpGroup', transform: 'translate(' + state.panX + ',' + state.panY + ') scale(' + state.zoom + ')' }, svg);

        var focusId = state.hoveredNodeId || state.selectedNodeId;
        var hl = computeConnected(focusId);

        graph.columns.forEach(function (col) {
          var dimCol = state.phaseFilter > 0 && col.phase !== state.phaseFilter;
          var cg = el('g', { opacity: dimCol ? '0.28' : '1' }, rootG);
          el('rect', { x: col.x, y: col.y, width: col.w, height: col.h, rx: 14, fill: 'var(--bg-surface)', 'fill-opacity': '0.68', stroke: 'var(--border-subtle)', 'stroke-width': 1 }, cg);
          el('rect', { x: col.x, y: col.y, width: col.w, height: 52, rx: 14, fill: 'var(--bg-subtle)' }, cg);
          el('circle', { cx: col.x + 18, cy: col.y + 20, r: 4.5, fill: statusColor(col.status) }, cg);
          var tTag = el('text', { x: col.x + 30, y: col.y + 24, fill: toneColor(col.tone), 'font-size': 10.5, 'font-weight': 700, 'font-family': 'var(--font-mono)' }, cg);
          tTag.textContent = col.tag;
          var tTitle = el('text', { x: col.x + 16, y: col.y + 42, fill: 'var(--text-primary)', 'font-size': 12.5, 'font-weight': 600 }, cg);
          tTitle.textContent = isZh ? col.titleZh : col.titleEn;
        });

        graph.edges.forEach(function (edge) {
          var src = nodeMap[edge.from];
          var dst = nodeMap[edge.to];
          var phaseDim = state.phaseFilter > 0 && src && dst && src.phase !== state.phaseFilter && dst.phase !== state.phaseFilter;
          var isSel = state.selectedEdgeId === edge.id;
          var isHl = isSel || (hl && hl.edges[edge.id]);
          var dim = phaseDim || (hl && !isHl && !state.selectedEdgeId);
          var eg = el('g', { opacity: dim ? '0.18' : '1', style: 'cursor:pointer;' }, rootG);
          var stroke = isSel || isHl ? (edge.status === 'verified' ? 'var(--success)' : 'var(--accent)') : statusColor(edge.status);
          el('path', { d: edge.pathD, fill: 'none', stroke: 'transparent', 'stroke-width': 14 }, eg);
          el('path', {
            d: edge.pathD, fill: 'none', stroke: stroke,
            'stroke-width': isSel || isHl ? 2.2 : 1.5,
            'stroke-dasharray': edge.status === 'blocked' ? '6 5' : 'none',
            'marker-end': 'url(#arr-' + (isSel ? 'hl' : edge.status) + ')'
          }, eg);
          if (edge.status === 'verified' || edge.status === 'active') {
            el('path', { d: edge.pathD, fill: 'none', stroke: edge.status === 'verified' ? 'var(--success)' : 'var(--accent)', 'stroke-width': 2, class: 'flow-pulse', opacity: '0.85' }, eg);
          }
          var lbl = isZh ? edge.labelZh : edge.labelEn;
          if (lbl) {
            var pw = Math.min(136, Math.max(54, lbl.length * (isZh ? 10 : 6.4) + 16));
            el('rect', { x: edge.labelX - pw / 2, y: edge.labelY - 10, width: pw, height: 20, rx: 10, fill: 'var(--bg-elevated)', stroke: isSel || isHl ? stroke : 'var(--border-default)' }, eg);
            var lt = el('text', { x: edge.labelX, y: edge.labelY + 3.5, 'text-anchor': 'middle', fill: isSel || isHl ? stroke : 'var(--text-secondary)', 'font-size': 10, 'font-family': 'var(--font-mono)' }, eg);
            lt.textContent = trunc(lbl, 18);
          }
          eg.addEventListener('click', function (ev) {
            ev.stopPropagation();
            if (state.panMoved) return;
            state.selectedEdgeId = edge.id;
            state.selectedNodeId = '';
            renderGraph();
            renderInspector();
          });
        });

        graph.nodes.forEach(function (node) {
          var isSel = state.selectedNodeId === node.id;
          var phaseDim = state.phaseFilter > 0 && node.phase !== state.phaseFilter;
          var isHl = hl && hl.nodes[node.id];
          var dim = phaseDim || (hl && !isHl && !state.selectedEdgeId);
          var ng = el('g', { opacity: dim ? '0.24' : '1', style: 'cursor:pointer;' }, rootG);
          if (isSel) {
            el('rect', { x: node.x - 4, y: node.y - 4, width: node.w + 8, height: node.h + 8, rx: 15, fill: 'none', stroke: 'var(--accent)', 'stroke-width': 2, opacity: '0.45' }, ng);
          }
          el('rect', {
            x: node.x, y: node.y, width: node.w, height: node.h, rx: 12,
            fill: 'var(--bg-elevated)', stroke: isSel ? 'var(--accent)' : statusColor(node.status), 'stroke-width': isSel ? 2 : 1.15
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
          ng.addEventListener('mouseenter', function () { state.hoveredNodeId = node.id; renderGraph(); });
          ng.addEventListener('mouseleave', function () { if (state.hoveredNodeId === node.id) { state.hoveredNodeId = ''; renderGraph(); } });
          ng.addEventListener('click', function (ev) {
            ev.stopPropagation();
            if (state.panMoved) return;
            state.selectedEdgeId = '';
            state.selectedNodeId = node.id;
            renderGraph();
            renderInspector();
          });
        });

        zoomResetBtn.textContent = Math.round(state.zoom * 100) + '%';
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
        state.selectedEdgeId = '';
        state.selectedNodeId = id;
        var n = nodeMap[id];
        wtLabel.textContent = copy.stepPrefix + ' ' + (state.wtIndex + 1) + '/' + graph.walkthrough.length + ' · ' + (n ? n.title : id);
        renderGraph();
        renderInspector();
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
      viewport.addEventListener('pointerdown', function (ev) {
        if (ev.button !== 0) return;
        state.panning = true; state.panMoved = false;
        state.startX = ev.clientX; state.startY = ev.clientY;
        state.origX = state.panX; state.origY = state.panY;
        viewport.classList.add('panning');
      });
      window.addEventListener('pointermove', function (ev) {
        if (!state.panning) return;
        var dx = ev.clientX - state.startX; var dy = ev.clientY - state.startY;
        if (Math.abs(dx) > 4 || Math.abs(dy) > 4) state.panMoved = true;
        state.panX = state.origX + dx; state.panY = state.origY + dy;
        var gEl = document.getElementById('vpGroup');
        if (gEl) gEl.setAttribute('transform', 'translate(' + state.panX + ',' + state.panY + ') scale(' + state.zoom + ')');
      });
      window.addEventListener('pointerup', function () {
        state.panning = false; viewport.classList.remove('panning');
      });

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
