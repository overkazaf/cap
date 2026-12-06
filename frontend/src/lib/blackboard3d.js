/**
 * Pure 3D Spatial Layout, Perspective Projection & Downstream Impact Engine
 * for the Interactive 3D Evidence Blackboard (zero external dependencies, zero CDN).
 */

export const BLACKBOARD_STAGES = [
  {
    id: 'traffic',
    index: 0,
    code: '01',
    role: 'static-analyst',
    module: 'flows',
    icon: 'activity',
    tone: 'accent',
    accentVar: '--accent',
    bgVar: '--accent-soft',
    borderVar: '--accent-border',
    labelKey: 'blackboard3d.stages.traffic.label',
    shortKey: 'blackboard3d.stages.traffic.short',
    descKey: 'blackboard3d.stages.traffic.desc',
    x: -560,
  },
  {
    id: 'static',
    index: 1,
    code: '02',
    role: 'static-analyst',
    module: 're-static',
    icon: 'file-code',
    tone: 'info',
    accentVar: '--status-info',
    bgVar: '--status-info-bg',
    borderVar: '--status-info-border',
    labelKey: 'blackboard3d.stages.static.label',
    shortKey: 'blackboard3d.stages.static.short',
    descKey: 'blackboard3d.stages.static.desc',
    x: -280,
  },
  {
    id: 'dynamic',
    index: 2,
    code: '03',
    role: 'dynamic-debugger',
    module: 'frida',
    icon: 'smartphone',
    tone: 'warning',
    accentVar: '--status-warning',
    bgVar: '--status-warning-bg',
    borderVar: '--status-warning-border',
    labelKey: 'blackboard3d.stages.dynamic.label',
    shortKey: 'blackboard3d.stages.dynamic.short',
    descKey: 'blackboard3d.stages.dynamic.desc',
    x: 0,
  },
  {
    id: 'emulate',
    index: 3,
    code: '04',
    role: 'algo-restorer',
    module: 're-emulate',
    icon: 'cpu',
    tone: 'purple',
    accentVar: '--status-purple',
    bgVar: '--status-purple-bg',
    borderVar: '--status-purple-border',
    labelKey: 'blackboard3d.stages.emulate.label',
    shortKey: 'blackboard3d.stages.emulate.short',
    descKey: 'blackboard3d.stages.emulate.desc',
    x: 280,
  },
  {
    id: 'synthesis',
    index: 4,
    code: '05',
    role: 'service-deployer',
    module: 'gateway',
    icon: 'globe',
    tone: 'success',
    accentVar: '--status-success',
    bgVar: '--status-success-bg',
    borderVar: '--status-success-border',
    labelKey: 'blackboard3d.stages.synthesis.label',
    shortKey: 'blackboard3d.stages.synthesis.short',
    descKey: 'blackboard3d.stages.synthesis.desc',
    x: 560,
  },
]

export const BLACKBOARD_STAGE_IDS = BLACKBOARD_STAGES.map((s) => s.id)
const STAGE_MAP = new Map(BLACKBOARD_STAGES.map((s) => [s.id, s]))

export const BLACKBOARD_QUICK_KINDS = [
  'hook_finding',
  'crypto_key',
  'signature_algo',
  'endpoint',
  'symbol',
  'note',
]

export const BLACKBOARD_EDIT_KINDS = [
  'finding',
  'hook_finding',
  'hook',
  'symbol',
  'endpoint',
  'crypto',
  'crypto_key',
  'signature_algo',
  'parity',
  'gateway',
  'deploy',
  'script_artifact',
  'note',
]

export const CANONICAL_SWARM_ROLES = [
  {
    id: 'static-analyst',
    phase: 1,
    tone: 'info',
    accentVar: '--status-info',
    icon: 'file-code',
    labelKey: 'blackboard3d.roles.staticAnalyst',
  },
  {
    id: 'dynamic-debugger',
    phase: 2,
    tone: 'warning',
    accentVar: '--status-warning',
    icon: 'smartphone',
    labelKey: 'blackboard3d.roles.dynamicDebugger',
  },
  {
    id: 'algo-restorer',
    phase: 3,
    tone: 'purple',
    accentVar: '--status-purple',
    icon: 'cpu',
    labelKey: 'blackboard3d.roles.algoRestorer',
  },
  {
    id: 'service-deployer',
    phase: 4,
    tone: 'success',
    accentVar: '--status-success',
    icon: 'globe',
    labelKey: 'blackboard3d.roles.serviceDeployer',
  },
]

const CANONICAL_ROLE_ORDER = CANONICAL_SWARM_ROLES.map((r) => r.id)

const ROLE_ALIAS_MAP = {
  'static-analyst': 'static-analyst',
  static_analyst: 'static-analyst',
  static: 'static-analyst',
  'dynamic-debugger': 'dynamic-debugger',
  dynamic_debugger: 'dynamic-debugger',
  dynamic: 'dynamic-debugger',
  'algo-restorer': 'algo-restorer',
  algo_restorer: 'algo-restorer',
  emulator_re: 'algo-restorer',
  'emulator-re': 'algo-restorer',
  emulate: 'algo-restorer',
  algo: 'algo-restorer',
  'service-deployer': 'service-deployer',
  service_deployer: 'service-deployer',
  protocol_synthesizer: 'service-deployer',
  'protocol-synthesizer': 'service-deployer',
  synthesis: 'service-deployer',
  deploy: 'service-deployer',
}

export const CAMERA_LIMITS = {
  minRotX: -55,
  maxRotX: 45,
  minRotY: -70,
  maxRotY: 70,
  minZoom: 0.45,
  maxZoom: 2.2,
  defaultFov: 1050,
}

export function clampNumber(value, min, max, fallback = min) {
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  if (n < min) return min
  if (n > max) return max
  return n
}

export function normalizeStageId(phase) {
  if (typeof phase === 'number' && Number.isFinite(phase)) {
    const idx = Math.round(phase)
    if (idx === 0) return 'traffic'
    if (idx === 1) return 'static'
    if (idx === 2) return 'dynamic'
    if (idx === 3) return 'emulate'
    if (idx >= 4) return 'synthesis'
  }
  const clean = String(phase || '').trim().toLowerCase()
  if (STAGE_MAP.has(clean)) return clean
  if (clean === 'capture' || clean === 'flows' || clean === 'flow' || clean === 'recon' || clean === 'network') {
    return 'traffic'
  }
  if (clean === 're-static' || clean === 're-defense' || clean === 'decompile' || clean === 'static-analyst' || clean === 'static_analyst') {
    return 'static'
  }
  if (clean === 'frida' || clean === 'trace' || clean === 'hook' || clean === 'runtime' || clean === 'dynamic-debugger' || clean === 'dynamic_debugger') {
    return 'dynamic'
  }
  if (clean === 're-emulate' || clean === 're-crypto' || clean === 'algo' || clean === 'crypto' || clean === 'algo-restorer' || clean === 'emulator_re') {
    return 'emulate'
  }
  if (clean === 'gateway' || clean === 'deploy' || clean === 'deliver' || clean === 'terminal' || clean === 'service-deployer' || clean === 'protocol_synthesizer') {
    return 'synthesis'
  }
  return 'static'
}

export function getStageMeta(stageIdOrIndex) {
  if (typeof stageIdOrIndex === 'number' && Number.isFinite(stageIdOrIndex)) {
    const idx = clampNumber(Math.round(stageIdOrIndex), 0, BLACKBOARD_STAGES.length - 1, 0)
    return BLACKBOARD_STAGES[idx]
  }
  return STAGE_MAP.get(normalizeStageId(stageIdOrIndex)) || BLACKBOARD_STAGES[1]
}

export function normalizeSwarmRoleId(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  return ROLE_ALIAS_MAP[clean] || ''
}

export function orderCanonicalRoles(roles) {
  const seen = new Set()
  for (const r of Array.isArray(roles) ? roles : []) {
    const norm = normalizeSwarmRoleId(r)
    if (norm) seen.add(norm)
  }
  return CANONICAL_ROLE_ORDER.filter((id) => seen.has(id))
}

/**
 * Returns the canonical downstream Swarm role IDs affected by a change in `phase`.
 */
export function getDownstreamRolesForPhase(phase) {
  const stage = normalizeStageId(phase)
  switch (stage) {
    case 'traffic':
      return ['static-analyst', 'dynamic-debugger', 'algo-restorer', 'service-deployer']
    case 'static':
      return ['dynamic-debugger', 'algo-restorer', 'service-deployer']
    case 'dynamic':
      return ['algo-restorer', 'service-deployer']
    case 'emulate':
      return ['service-deployer']
    case 'synthesis':
      return ['service-deployer']
    default:
      return ['static-analyst', 'dynamic-debugger', 'algo-restorer', 'service-deployer']
  }
}

export function getDownstreamStageIds(phase) {
  const meta = getStageMeta(phase)
  return BLACKBOARD_STAGES.filter((s) => s.index > meta.index).map((s) => s.id)
}

export const CAMERA_PRESETS = {
  isometric: {
    rotX: -16,
    rotY: 20,
    panX: 0,
    panY: 10,
    zoom: 0.92,
    fov: CAMERA_LIMITS.defaultFov,
  },
  flat: {
    rotX: 0,
    rotY: 0,
    panX: 0,
    panY: 8,
    zoom: 0.88,
    fov: CAMERA_LIMITS.defaultFov,
  },
  side: {
    rotX: -8,
    rotY: -28,
    panX: 0,
    panY: 12,
    zoom: 0.96,
    fov: CAMERA_LIMITS.defaultFov,
  },
  focusStage(stageIndexOrId) {
    const stage =
      typeof stageIndexOrId === 'string'
        ? getStageMeta(stageIndexOrId)
        : getStageMeta(Number.isFinite(Number(stageIndexOrId)) ? Number(stageIndexOrId) : 0)
    const gentleYaw = clampNumber((2 - stage.index) * 7, -18, 18, 0)
    return {
      rotX: -10,
      rotY: gentleYaw,
      panX: -stage.x * 0.86,
      panY: 8,
      zoom: 1.18,
      fov: CAMERA_LIMITS.defaultFov,
    }
  },
}

export const MAX_BLACKBOARD_EDGES = 60

const SEMANTIC_TOKEN_RE = /(?:Java_[A-Za-z0-9_]+|sub_[0-9a-fA-F]+|lib[A-Za-z0-9_-]+\.so|0x[0-9a-fA-F]{4,}|\/api\/[A-Za-z0-9/_-]+|[A-Za-z_][A-Za-z0-9_]{5,})/g
const SEMANTIC_TOKEN_STOP = new Set([
  'string', 'object', 'return', 'function', 'const', 'value', 'result', 'error', 'debug',
  'script', 'output', 'header', 'params', 'request', 'response', 'module', 'evidence',
  'blackboard', 'finding', 'verified', 'update', 'default', 'android', 'system', 'method',
])

/**
 * Precomputes camera trig & viewport constants ONCE per frame and returns a fast
 * projector function `(pt, out?) => { sx, sy, scale, depth }` mathematically
 * identical to `projectPoint3D(pt, camera, viewport)`.
 */
export function createCameraProjector(camera = CAMERA_PRESETS.isometric, viewport = { width: 1120, height: 640 }) {
  const rotXDeg = clampNumber(camera?.rotX ?? 0, -85, 85, 0)
  const rotYDeg = clampNumber(camera?.rotY ?? 0, -85, 85, 0)
  const panX = Number.isFinite(Number(camera?.panX)) ? Number(camera.panX) : 0
  const panY = Number.isFinite(Number(camera?.panY)) ? Number(camera.panY) : 0
  const zoom = clampNumber(camera?.zoom ?? 1, 0.2, 4, 1)
  const fov = clampNumber(camera?.fov ?? CAMERA_LIMITS.defaultFov, 360, 4000, CAMERA_LIMITS.defaultFov)

  const width = Number.isFinite(Number(viewport?.width)) && Number(viewport.width) > 0 ? Number(viewport.width) : 1120
  const height = Number.isFinite(Number(viewport?.height)) && Number(viewport.height) > 0 ? Number(viewport.height) : 640
  const halfW = width * 0.5
  const halfH = height * 0.5

  const radY = (rotYDeg * Math.PI) / 180
  const radX = (rotXDeg * Math.PI) / 180
  const cosY = Math.cos(radY)
  const sinY = Math.sin(radY)
  const cosX = Math.cos(radX)
  const sinX = Math.sin(radX)

  return function project(pt, out) {
    const x = Number.isFinite(Number(pt?.x)) ? Number(pt.x) : 0
    const y = Number.isFinite(Number(pt?.y)) ? Number(pt.y) : 0
    const z = Number.isFinite(Number(pt?.z)) ? Number(pt.z) : 0

    // Rotate around Y (yaw)
    const x1 = x * cosY + z * sinY
    const z1 = -x * sinY + z * cosY
    const y1 = y

    // Rotate around X (pitch)
    const y2 = y1 * cosX - z1 * sinX
    const z2 = y1 * sinX + z1 * cosX
    const x2 = x1

    // Perspective projection (camera at +fov looking toward origin)
    const denom = Math.max(180, fov - z2)
    const persp = fov / denom
    const scale = persp * zoom

    const sx = halfW + (x2 + panX) * scale
    const sy = halfH + (y2 + panY) * scale

    const resSx = Number.isFinite(sx) ? sx : halfW
    const resSy = Number.isFinite(sy) ? sy : halfH
    const resScale = Number.isFinite(scale) ? scale : 1
    const resDepth = Number.isFinite(z2) ? z2 : 0

    if (out) {
      out.sx = resSx
      out.sy = resSy
      out.scale = resScale
      out.depth = resDepth
      return out
    }

    return {
      sx: resSx,
      sy: resSy,
      scale: resScale,
      depth: resDepth,
    }
  }
}

/**
 * Pure 3D camera transform + perspective projection.
 * Projects world point `(x, y, z)` into screen space `{ sx, sy, scale, depth }`.
 * Higher `depth` means closer to the viewer (higher CSS z-index).
 */
export function projectPoint3D(pt, camera = CAMERA_PRESETS.isometric, viewport = { width: 1120, height: 640 }) {
  const x = Number.isFinite(Number(pt?.x)) ? Number(pt.x) : 0
  const y = Number.isFinite(Number(pt?.y)) ? Number(pt.y) : 0
  const z = Number.isFinite(Number(pt?.z)) ? Number(pt.z) : 0

  const rotXDeg = clampNumber(camera?.rotX ?? 0, -85, 85, 0)
  const rotYDeg = clampNumber(camera?.rotY ?? 0, -85, 85, 0)
  const panX = Number.isFinite(Number(camera?.panX)) ? Number(camera.panX) : 0
  const panY = Number.isFinite(Number(camera?.panY)) ? Number(camera.panY) : 0
  const zoom = clampNumber(camera?.zoom ?? 1, 0.2, 4, 1)
  const fov = clampNumber(camera?.fov ?? CAMERA_LIMITS.defaultFov, 360, 4000, CAMERA_LIMITS.defaultFov)

  const width = Number.isFinite(Number(viewport?.width)) && Number(viewport.width) > 0 ? Number(viewport.width) : 1120
  const height = Number.isFinite(Number(viewport?.height)) && Number(viewport.height) > 0 ? Number(viewport.height) : 640

  const radY = (rotYDeg * Math.PI) / 180
  const radX = (rotXDeg * Math.PI) / 180
  const cosY = Math.cos(radY)
  const sinY = Math.sin(radY)
  const cosX = Math.cos(radX)
  const sinX = Math.sin(radX)

  // Rotate around Y (yaw)
  const x1 = x * cosY + z * sinY
  const z1 = -x * sinY + z * cosY
  const y1 = y

  // Rotate around X (pitch)
  const y2 = y1 * cosX - z1 * sinX
  const z2 = y1 * sinX + z1 * cosX
  const x2 = x1

  // Perspective projection (camera at +fov looking toward origin)
  const denom = Math.max(180, fov - z2)
  const persp = fov / denom
  const scale = persp * zoom

  const sx = width * 0.5 + (x2 + panX) * scale
  const sy = height * 0.5 + (y2 + panY) * scale

  return {
    sx: Number.isFinite(sx) ? sx : width * 0.5,
    sy: Number.isFinite(sy) ? sy : height * 0.5,
    scale: Number.isFinite(scale) ? scale : 1,
    depth: Number.isFinite(z2) ? z2 : 0,
  }
}

function cleanText(raw) {
  return typeof raw === 'string' ? raw.trim() : raw === null || raw === undefined ? '' : String(raw).trim()
}

function classifyBlackboardStage(entry) {
  const explicitPhase = cleanText(entry?.phase).toLowerCase()
  if (STAGE_MAP.has(explicitPhase)) return explicitPhase

  const kind = cleanText(entry?.kind).toLowerCase()
  const source = cleanText(entry?.source).toLowerCase()
  const role = cleanText(entry?.role).toLowerCase()
  const numPhase = Number(entry?.phase)

  if (source.includes('frida') || kind === 'hook' || kind === 'hook_finding' || kind === 'script_artifact') {
    return 'dynamic'
  }
  if (kind === 'gateway' || kind === 'deploy') {
    return 'synthesis'
  }
  if (kind === 'crypto' || kind === 'crypto_key' || kind === 'signature_algo' || kind === 'parity') {
    return 'emulate'
  }
  if (kind === 'endpoint' && numPhase !== 4 && role !== 'service-deployer') {
    return 'traffic'
  }
  if (kind === 'symbol') {
    return 'static'
  }

  if (role === 'dynamic-debugger' || role === 'dynamic_debugger' || numPhase === 2) return 'dynamic'
  if (role === 'algo-restorer' || role === 'algo_restorer' || role === 'emulator_re' || numPhase === 3) return 'emulate'
  if (role === 'service-deployer' || role === 'service_deployer' || role === 'protocol_synthesizer' || numPhase === 4) {
    return 'synthesis'
  }
  if (role === 'static-analyst' || role === 'static_analyst' || numPhase === 1) return 'static'

  const hay = `${cleanText(entry?.title).slice(0, 200)} ${cleanText(entry?.value).slice(0, 600)}`.toLowerCase()
  if (/\b(mitm|http|https|capture|flow|request|response|har|抓包|流量)\b/.test(hay)) return 'traffic'
  if (/\b(frida|hook|attach|spawn|interceptor|logcat|动态)\b/.test(hay)) return 'dynamic'
  if (/\b(aes|hmac|sha256|md5|rsa|unidbg|unicorn|emulat|sign|cipher|加密|签名|仿真)\b/.test(hay)) return 'emulate'
  if (/\b(openapi|gateway|docker|deploy|route|网关|交付)\b/.test(hay)) return 'synthesis'
  return 'static'
}

function classifyArtifactStage(art) {
  const mod = cleanText(art?.module).toLowerCase()
  if (mod === 'flows' || mod === 'capture' || mod === 'recon' || mod === 'rules') return 'traffic'
  if (mod === 're-static' || mod === 're-defense') return 'static'
  if (mod === 'frida' || mod === 'trace') return 'dynamic'
  if (mod === 're-emulate' || mod === 're-crypto') return 'emulate'
  if (mod === 'gateway' || mod === 'terminal') return 'synthesis'

  const kind = cleanText(art?.kind).toLowerCase()
  if (kind === 'api' || kind === 'ioc') return 'traffic'
  if (kind === 'address' || kind === 'symbol') return 'static'
  if (kind === 'hook') return 'dynamic'
  if (kind === 'key' || kind === 'secret') return 'emulate'

  const hay = `${cleanText(art?.label).slice(0, 200)} ${cleanText(art?.value).slice(0, 400)} ${cleanText(art?.note).slice(0, 240)}`.toLowerCase()
  if (hay.includes('frida') || hay.includes('.js') || hay.includes('hook')) return 'dynamic'
  if (hay.includes('gateway') || hay.includes('openapi')) return 'synthesis'
  if (hay.includes('aes') || hay.includes('hmac') || hay.includes('sign')) return 'emulate'
  if (hay.includes('http://') || hay.includes('https://') || hay.includes('/api/')) return 'traffic'
  return 'static'
}

function classifyNoteStage(note) {
  const mod = cleanText(note?.module).toLowerCase()
  if (mod === 'flows' || mod === 'capture' || mod === 'recon') return 'traffic'
  if (mod === 're-static' || mod === 're-defense') return 'static'
  if (mod === 'frida' || mod === 'trace') return 'dynamic'
  if (mod === 're-emulate' || mod === 're-crypto') return 'emulate'
  if (mod === 'gateway' || mod === 'terminal') return 'synthesis'

  const tags = Array.isArray(note?.tags) ? note.tags.map((t) => cleanText(t).toLowerCase()).filter(Boolean) : []
  const hay = `${tags.join(' ')} ${cleanText(note?.title)} ${cleanText(note?.content).slice(0, 400)}`.toLowerCase()

  if (tags.some((t) => ['frida', 'hook', 'dynamic', 'trace', 'log', 'runtime'].includes(t))) return 'dynamic'
  if (tags.some((t) => ['traffic', 'flow', 'flows', 'mitm', 'capture', 'http', 'recon'].includes(t))) return 'traffic'
  if (tags.some((t) => ['static', 'jadx', 'r2', 'elf', 'so', 'dex', 'deobf', 'defense'].includes(t))) return 'static'
  if (tags.some((t) => ['emulate', 'unicorn', 'unidbg', 'crypto', 'aes', 'hmac', 'sign', 'parity'].includes(t))) return 'emulate'
  if (tags.some((t) => ['gateway', 'deploy', 'openapi', 'synthesis', 'deliver', 'report'].includes(t))) return 'synthesis'

  if (/\b(frida|interceptor\.attach|java\.perform|hook|logcat)\b/.test(hay) || hay.includes('动态调试')) return 'dynamic'
  if (/\b(aes|hmac|sha256|unicorn|unidbg|emulat|cryptolab|parity)\b/.test(hay) || hay.includes('算法还原')) return 'emulate'
  if (/\b(gateway|openapi|deploy|docker|交付)\b/.test(hay) || hay.includes('网关')) return 'synthesis'
  if (/\b(mitm|charles|burp|抓包|流量|endpoint)\b/.test(hay)) return 'traffic'
  if (/\b(jadx|ghidra|radare|r2|lib.*\.so|jni|offset|0x[0-9a-f]{4,})\b/.test(hay) || hay.includes('静态')) return 'static'

  return cleanText(note?.category).toLowerCase() === 'snippet' ? 'dynamic' : 'synthesis'
}

function isFridaEvidenceItem({ sourceType, kind, module, source, tags, title, value }) {
  const k = cleanText(kind).toLowerCase()
  const m = cleanText(module).toLowerCase()
  const s = cleanText(source).toLowerCase()
  if (s.includes('frida') || m === 'frida' || k === 'hook' || k === 'hook_finding' || k === 'script_artifact') {
    return true
  }
  if (Array.isArray(tags) && tags.some((t) => cleanText(t).toLowerCase().includes('frida'))) {
    return true
  }
  if (sourceType !== 'blackboard') {
    const hay = `${cleanText(title)} ${cleanText(value).slice(0, 240)}`.toLowerCase()
    if (hay.includes('frida') || hay.includes('interceptor.attach') || hay.includes('java.perform')) {
      return true
    }
  }
  return false
}

function extractSemanticTokens(card) {
  // Cap scanned text to <= 1,200 chars so large saved Frida scripts & 500-line logs never stall mount
  const raw = `${card.title.slice(0, 240)} ${card.value.slice(0, 640)} ${card.evidence.slice(0, 320)}`
  const out = new Set()
  SEMANTIC_TOKEN_RE.lastIndex = 0
  let m
  while ((m = SEMANTIC_TOKEN_RE.exec(raw)) !== null) {
    const low = m[0].toLowerCase()
    if (low.length < 5 || SEMANTIC_TOKEN_STOP.has(low)) continue
    out.add(low)
    if (out.size >= 14) break
  }
  return out
}

function buildRevisedSet(revisedIds) {
  const set = new Set()
  if (!revisedIds) return set
  const iterable = revisedIds instanceof Set ? Array.from(revisedIds) : Array.isArray(revisedIds) ? revisedIds : []
  for (const item of iterable) {
    const clean = cleanText(item)
    if (clean) set.add(clean)
  }
  return set
}

function normalizeRevisionsList(rawEntry) {
  const list = Array.isArray(rawEntry?.history)
    ? rawEntry.history
    : Array.isArray(rawEntry?.revisions)
      ? rawEntry.revisions
      : []
  return list
    .filter((item) => item && typeof item === 'object')
    .map((item, idx) => ({
      revision: Number.isFinite(Number(item.revision)) ? Math.round(Number(item.revision)) : idx,
      title: cleanText(item.title),
      kind: cleanText(item.kind || 'finding').toLowerCase(),
      value: cleanText(item.value),
      evidence: cleanText(item.evidence),
      reason: cleanText(item.reason),
      validation_summary: cleanText(item.validation_summary),
      validation_score: Number.isFinite(Number(item.validation_score)) ? Math.round(Number(item.validation_score)) : 0,
      updated_by: cleanText(item.updated_by),
      timestamp: cleanText(item.timestamp),
    }))
}

/**
 * Unifies Swarm Blackboard entries, Case Artifacts, and Case Notes into a
 * deterministic 3D spatial graph with non-overlapping coordinates and
 * downstream impact propagation.
 */
export function buildBlackboard3DGraph({
  blackboard = [],
  artifacts = [],
  notes = [],
  revisedIds = [],
} = {}) {
  const revisedSet = buildRevisedSet(revisedIds)
  const unified = []
  const seenIds = new Set()

  // 1. Swarm Blackboard entries
  const bbList = Array.isArray(blackboard) ? blackboard : []
  for (let i = 0; i < bbList.length; i++) {
    const entry = bbList[i]
    if (!entry || typeof entry !== 'object') continue
    const title = cleanText(entry.title)
    const value = cleanText(entry.value)
    if (!title && !value) continue

    const rawId = cleanText(entry.id) || `bb-${i}`
    let id = rawId.startsWith('bb:') ? rawId : `bb:${rawId}`
    if (seenIds.has(id)) id = `${id}#${i}`
    seenIds.add(id)

    const stageId = classifyBlackboardStage(entry)
    const stageMeta = getStageMeta(stageId)
    const revisions = normalizeRevisionsList(entry)
    const revisionNum = Number.isFinite(Number(entry.revision)) && Number(entry.revision) > 0
      ? Math.round(Number(entry.revision))
      : revisions.length > 0
        ? Math.max(...revisions.map((r) => r.revision)) + 1
        : 0
    const explicitlyRevised = revisedSet.has(id) || revisedSet.has(rawId)
    const source = cleanText(entry.source) || (revisionNum > 0 ? 'operator_revised' : 'swarm_agent')
    const kind = cleanText(entry.kind || 'finding').toLowerCase() || 'finding'
    const role = normalizeSwarmRoleId(entry.role) || stageMeta.role

    unified.push({
      id,
      rawId,
      sourceType: 'blackboard',
      stageId,
      stageIndex: stageMeta.index,
      title: title || value.slice(0, 64),
      value: value || title,
      evidence: cleanText(entry.evidence || entry.detail),
      kind,
      role,
      module: stageMeta.module,
      source,
      model: cleanText(entry.model),
      tags: [],
      verified: Boolean(entry.verified || revisionNum > 0 || source.startsWith('operator')),
      revision: revisionNum,
      revisions,
      updateReason: cleanText(entry.update_reason),
      updatedBy: cleanText(entry.updated_by),
      updatedAt: cleanText(entry.updated_at || entry.timestamp),
      artifactPath: cleanText(entry.artifact_path),
      isFridaEvidence: isFridaEvidenceItem({
        sourceType: 'blackboard',
        kind,
        module: stageMeta.module,
        source,
        title,
        value,
      }),
      isRevised: explicitlyRevised || revisionNum > 0,
      justRevised: explicitlyRevised,
      impacted: false,
      raw: entry,
    })
  }

  // 2. Case Pinned / Structured Artifacts
  const artList = Array.isArray(artifacts) ? artifacts : []
  for (let i = 0; i < artList.length; i++) {
    const art = artList[i]
    if (!art || typeof art !== 'object') continue
    const label = cleanText(art.label)
    const value = cleanText(art.value)
    if (!label && !value) continue

    const rawId = cleanText(art.id) || `art-${i}`
    let id = rawId.startsWith('art:') ? rawId : `art:${rawId}`
    if (seenIds.has(id)) id = `${id}#${i}`
    seenIds.add(id)

    const stageId = classifyArtifactStage(art)
    const stageMeta = getStageMeta(stageId)
    const kind = cleanText(art.kind || 'ioc').toLowerCase() || 'ioc'
    const mod = cleanText(art.module) || stageMeta.module
    const explicitlyRevised = revisedSet.has(id) || revisedSet.has(rawId)

    unified.push({
      id,
      rawId,
      sourceType: 'artifact',
      stageId,
      stageIndex: stageMeta.index,
      title: label || value.slice(0, 64),
      value: value || label,
      evidence: cleanText(art.note),
      kind,
      role: stageMeta.role,
      module: mod,
      source: 'case_artifact',
      model: '',
      tags: art.pinned ? ['pinned'] : [],
      verified: Boolean(art.pinned),
      revision: explicitlyRevised ? 1 : 0,
      revisions: [],
      updateReason: '',
      updatedBy: '',
      updatedAt: cleanText(art.updated_at || art.created_at),
      artifactPath: '',
      isFridaEvidence: isFridaEvidenceItem({
        sourceType: 'artifact',
        kind,
        module: mod,
        source: 'case_artifact',
        title: label,
        value,
      }),
      isRevised: explicitlyRevised,
      justRevised: explicitlyRevised,
      impacted: false,
      raw: art,
    })
  }

  // 3. Case Markdown Notes
  const noteList = Array.isArray(notes) ? notes : []
  for (let i = 0; i < noteList.length; i++) {
    const note = noteList[i]
    if (!note || typeof note !== 'object') continue
    const title = cleanText(note.title)
    const content = cleanText(note.content)
    if (!title && !content) continue

    const rawId = cleanText(note.id) || `note-${i}`
    let id = rawId.startsWith('note:') ? rawId : `note:${rawId}`
    if (seenIds.has(id)) id = `${id}#${i}`
    seenIds.add(id)

    const stageId = classifyNoteStage(note)
    const stageMeta = getStageMeta(stageId)
    const kind = cleanText(note.category || 'finding').toLowerCase() || 'finding'
    const mod = cleanText(note.module) || stageMeta.module
    const tags = Array.isArray(note.tags) ? note.tags.map(cleanText).filter(Boolean) : []
    const explicitlyRevised = revisedSet.has(id) || revisedSet.has(rawId)

    unified.push({
      id,
      rawId,
      sourceType: 'note',
      stageId,
      stageIndex: stageMeta.index,
      title: title || content.slice(0, 64),
      value: content || title,
      evidence: tags.length > 0 ? tags.map((t) => `#${t}`).join(' ') : '',
      kind,
      role: stageMeta.role,
      module: mod,
      source: 'case_note',
      model: '',
      tags,
      verified: Boolean(note.pinned),
      revision: explicitlyRevised ? 1 : 0,
      revisions: [],
      updateReason: '',
      updatedBy: '',
      updatedAt: cleanText(note.updated_at || note.created_at),
      artifactPath: '',
      isFridaEvidence: isFridaEvidenceItem({
        sourceType: 'note',
        kind,
        module: mod,
        source: 'case_note',
        tags,
        title,
        value: content,
      }),
      isRevised: explicitlyRevised,
      justRevised: explicitlyRevised,
      impacted: false,
      raw: note,
    })
  }

  // Group into the 5 stage planes and sort deterministically
  const sourceRank = { blackboard: 0, artifact: 1, note: 2 }
  const stageBuckets = new Map(BLACKBOARD_STAGES.map((s) => [s.id, []]))
  for (const card of unified) {
    stageBuckets.get(card.stageId).push(card)
  }

  const CARD_WIDTH = 224
  const CARD_HEIGHT = 96
  const STAGE_ROW_GAP = 122

  const positionedCards = []
  const stageCounts = {}

  for (const stage of BLACKBOARD_STAGES) {
    const bucket = stageBuckets.get(stage.id)
    bucket.sort((a, b) => {
      if (a.justRevised !== b.justRevised) return a.justRevised ? -1 : 1
      if (sourceRank[a.sourceType] !== sourceRank[b.sourceType]) {
        return sourceRank[a.sourceType] - sourceRank[b.sourceType]
      }
      if (a.revision !== b.revision) return b.revision - a.revision
      if (a.verified !== b.verified) return a.verified ? -1 : 1
      return a.id.localeCompare(b.id)
    })

    stageCounts[stage.id] = bucket.length
    const count = bucket.length
    const useTwoDepthCols = count > 4

    for (let idx = 0; idx < count; idx++) {
      const card = bucket[idx]
      let x = stage.x
      let y = 0
      let z = 0

      if (!useTwoDepthCols) {
        // Single vertical column centered on Y, with clean depth layering by sourceType + alternating parallax
        const centerOffset = (count - 1) * 0.5
        y = (idx - centerOffset) * STAGE_ROW_GAP
        const sourceDepthBias = card.sourceType === 'blackboard' ? 28 : card.sourceType === 'artifact' ? 0 : -28
        const altParallax = idx % 2 === 0 ? 12 : -12
        z = sourceDepthBias + altParallax
      } else {
        // Dual terraced depth rack: front/back sub-columns guarantee zero overlap even with 10+ cards
        const col = idx % 2
        const row = Math.floor(idx / 2)
        const totalRows = Math.ceil(count / 2)
        const centerRow = (totalRows - 1) * 0.5
        x = stage.x + (col === 0 ? -42 : 42)
        y = (row - centerRow) * (STAGE_ROW_GAP + 6) + (col === 1 ? 26 : -14)
        z = (col === 0 ? 52 : -52) + (card.sourceType === 'blackboard' ? 14 : card.sourceType === 'note' ? -14 : 0)
      }

      positionedCards.push({
        ...card,
        x: Math.round(x * 10) / 10,
        y: Math.round(y * 10) / 10,
        z: Math.round(z * 10) / 10,
        width: CARD_WIDTH,
        height: CARD_HEIGHT,
        tokens: extractSemanticTokens(card),
      })
    }
  }

  // Downstream impact propagation from revised cards
  const revisedCards = positionedCards.filter((c) => c.justRevised || (revisedSet.size === 0 && c.revision > 0))
  const activeRevisedCards = revisedSet.size > 0
    ? positionedCards.filter((c) => c.justRevised)
    : positionedCards.filter((c) => c.revision > 0)

  const impactedStageSet = new Set()
  const recommendedRoleSet = new Set()

  for (const rc of activeRevisedCards) {
    for (const downStage of getDownstreamStageIds(rc.stageId)) {
      impactedStageSet.add(downStage)
    }
    for (const role of getDownstreamRolesForPhase(rc.stageId)) {
      recommendedRoleSet.add(role)
    }
  }

  for (const card of positionedCards) {
    if (impactedStageSet.has(card.stageId) && !card.justRevised) {
      card.impacted = true
    }
  }

  // Build causal 3D edges across populated stages
  const byStage = new Map(BLACKBOARD_STAGES.map((s) => [s.id, []]))
  for (const card of positionedCards) {
    byStage.get(card.stageId).push(card)
  }

  const populatedStages = BLACKBOARD_STAGES.filter((s) => byStage.get(s.id).length > 0)
  const edges = []
  const edgeKeys = new Set()

  function addEdge(fromCard, toCard, kind = 'causal') {
    if (edges.length >= MAX_BLACKBOARD_EDGES) return false
    const key = `${fromCard.id}->${toCard.id}`
    if (edgeKeys.has(key)) return false
    edgeKeys.add(key)
    const revisedSource = Boolean(fromCard.justRevised || (revisedSet.size === 0 && fromCard.revision > 0))
    const impacted = Boolean(revisedSource || fromCard.impacted || impactedStageSet.has(toCard.stageId))
    edges.push({
      id: `edge:${key}`,
      fromId: fromCard.id,
      toId: toCard.id,
      fromStage: fromCard.stageId,
      toStage: toCard.stageId,
      from: { x: fromCard.x + CARD_WIDTH * 0.42, y: fromCard.y, z: fromCard.z },
      to: { x: toCard.x - CARD_WIDTH * 0.42, y: toCard.y, z: toCard.z },
      kind,
      revisedSource,
      impacted: Boolean(activeRevisedCards.length > 0 && impacted),
    })
    return true
  }

  for (let sIdx = 0; sIdx < populatedStages.length - 1; sIdx++) {
    if (edges.length >= MAX_BLACKBOARD_EDGES) break
    const srcCards = byStage.get(populatedStages[sIdx].id)
    const dstCards = byStage.get(populatedStages[sIdx + 1].id)

    // First, add high-signal semantic token matches between adjacent stages
    let semanticAdded = 0
    for (let i = 0; i < srcCards.length && semanticAdded < 6; i++) {
      const sc = srcCards[i]
      if (sc.tokens.size === 0) continue
      for (let j = 0; j < dstCards.length && semanticAdded < 6; j++) {
        const dc = dstCards[j]
        if (dc.tokens.size === 0) continue
        let overlap = false
        for (const tok of sc.tokens) {
          if (dc.tokens.has(tok)) {
            overlap = true
            break
          }
        }
        if (overlap && addEdge(sc, dc, 'semantic')) {
          semanticAdded++
        }
      }
    }

    // Ensure revised cards in src connect clearly to primary downstream cards (capped per stage)
    let revisedAdded = 0
    for (let i = 0; i < srcCards.length && revisedAdded < 6; i++) {
      const sc = srcCards[i]
      if (sc.justRevised || sc.revision > 0) {
        const limit = Math.min(2, dstCards.length)
        for (let k = 0; k < limit && revisedAdded < 6; k++) {
          if (addEdge(sc, dstCards[k], 'causal')) {
            revisedAdded++
          }
        }
      }
    }

    // Backbone causal connections so every adjacent populated stage forms a clear pipeline
    const backboneCount = Math.min(Math.max(srcCards.length, dstCards.length), 3)
    for (let i = 0; i < backboneCount; i++) {
      const sc = srcCards[i % srcCards.length]
      const dc = dstCards[i % dstCards.length]
      addEdge(sc, dc, 'causal')
    }
  }

  // Strip internal token Sets from exported card objects to keep graph serializable
  const cleanCards = new Array(positionedCards.length)
  let statBlackboard = 0
  let statArtifacts = 0
  let statNotes = 0
  let statImpacted = 0
  for (let i = 0; i < positionedCards.length; i++) {
    const { tokens, ...rest } = positionedCards[i]
    cleanCards[i] = rest
    if (rest.sourceType === 'blackboard') statBlackboard++
    else if (rest.sourceType === 'artifact') statArtifacts++
    else if (rest.sourceType === 'note') statNotes++
    if (rest.impacted) statImpacted++
  }

  const stats = {
    total: cleanCards.length,
    blackboard: statBlackboard,
    artifacts: statArtifacts,
    notes: statNotes,
    revised: revisedCards.length,
    impacted: statImpacted,
  }

  return {
    stages: BLACKBOARD_STAGES,
    cards: cleanCards,
    edges,
    stageCounts,
    impactedStageIds: Array.from(impactedStageSet),
    recommendedRerunRoles: orderCanonicalRoles(Array.from(recommendedRoleSet)),
    stats,
  }
}

/**
 * Generates 3D world-space geometry for the dark chalkboard perspective grid floor,
 * 5 vertical illuminated stage rails, and floating stage header anchors.
 */
export function buildStageGridGeometry() {
  const floorY = 250
  const minX = -700
  const maxX = 700
  const minZ = -220
  const maxZ = 220

  const gridLines = []
  // Lines parallel to Z across X
  for (let x = minX; x <= maxX; x += 140) {
    gridLines.push({
      id: `gx-${x}`,
      a: { x, y: floorY, z: minZ },
      b: { x, y: floorY, z: maxZ },
      major: x % 280 === 0,
    })
  }
  // Lines parallel to X across Z
  for (let z = minZ; z <= maxZ; z += 110) {
    gridLines.push({
      id: `gz-${z}`,
      a: { x: minX, y: floorY, z },
      b: { x: maxX, y: floorY, z },
      major: z === 0,
    })
  }

  const stageRails = BLACKBOARD_STAGES.map((stage) => ({
    stageId: stage.id,
    index: stage.index,
    code: stage.code,
    accentVar: stage.accentVar,
    headerAnchor: { x: stage.x, y: -232, z: 0 },
    top: { x: stage.x, y: -206, z: 0 },
    bottom: { x: stage.x, y: floorY, z: 0 },
    planeCorners: [
      { x: stage.x - 118, y: -200, z: -90 },
      { x: stage.x + 118, y: -200, z: -90 },
      { x: stage.x + 118, y: floorY, z: -90 },
      { x: stage.x - 118, y: floorY, z: -90 },
    ],
  }))

  return {
    gridLines,
    stageRails,
  }
}

/**
 * Front-to-back hit-testing over projected screen-space rects.
 * Scans `rects` in reverse draw order and returns the topmost matching rect, or `null`.
 */
export function hitTestProjectedRects(rects, px, py) {
  if (!Array.isArray(rects) || rects.length === 0) return null
  if (!Number.isFinite(px) || !Number.isFinite(py)) return null
  for (let i = rects.length - 1; i >= 0; i--) {
    const r = rects[i]
    if (!r || !(r.w > 0) || !(r.h > 0)) continue
    if (px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h) {
      return r
    }
  }
  return null
}

function fnv1aSlice(hash, str, start, end) {
  let h = hash
  for (let i = start; i < end; i++) {
    h = Math.imul(h ^ str.charCodeAt(i), 0x01000193)
  }
  return h
}

function textContentSignature(raw) {
  if (raw === null || raw === undefined) return '0'
  const str = typeof raw === 'string' ? raw : String(raw)
  const len = str.length
  if (len === 0) return '0'
  let h = 0x811c9dc5
  if (len <= 512) {
    h = fnv1aSlice(h, str, 0, len)
  } else {
    h = fnv1aSlice(h, str, 0, 256)
    const mid = (len - 128) >> 1
    h = fnv1aSlice(h, str, mid, mid + 128)
    h = fnv1aSlice(h, str, len - 128, len)
  }
  return `${len}:${(h >>> 0).toString(36)}`
}

/**
 * Fast O(N) structural signature for Blackboard 3D inputs.
 * Produces an identical string for structurally unchanged cloned arrays so
 * high-frequency Swarm token stream ticks do not rebuild the 3D scene graph,
 * while bounded FNV-1a hashing catches mid-string and same-length edits.
 */
export function computeBlackboardInputSignature({
  blackboard = [],
  artifacts = [],
  notes = [],
  revisedIds = [],
} = {}) {
  const bbList = Array.isArray(blackboard) ? blackboard : []
  const artList = Array.isArray(artifacts) ? artifacts : []
  const noteList = Array.isArray(notes) ? notes : []
  const revList = revisedIds instanceof Set
    ? Array.from(revisedIds)
    : Array.isArray(revisedIds)
      ? revisedIds.slice()
      : []
  if (revList.length > 1) revList.sort()

  const parts = [`v2|${bbList.length}|${artList.length}|${noteList.length}|${revList.length}`]

  for (let i = 0; i < bbList.length; i++) {
    const e = bbList[i]
    if (!e || typeof e !== 'object') {
      parts.push('b:null')
      continue
    }
    const histLen = Array.isArray(e.history)
      ? e.history.length
      : Array.isArray(e.revisions)
        ? e.revisions.length
        : 0
    parts.push(
      `b:${e.id ?? ''};${e.revision ?? 0};${histLen};${e.updated_at ?? e.updatedAt ?? e.timestamp ?? ''};` +
        `${e.phase ?? ''};${e.role ?? ''};${e.kind ?? ''};${e.source ?? ''};${e.verified ? 1 : 0};` +
        `${textContentSignature(e.title)};${textContentSignature(e.value)};${textContentSignature(e.evidence ?? e.detail)};` +
        `${textContentSignature(e.update_reason)};${textContentSignature(e.artifact_path)}`,
    )
  }

  for (let i = 0; i < artList.length; i++) {
    const a = artList[i]
    if (!a || typeof a !== 'object') {
      parts.push('a:null')
      continue
    }
    parts.push(
      `a:${a.id ?? ''};${a.updated_at ?? a.updatedAt ?? a.created_at ?? ''};${a.module ?? ''};${a.kind ?? ''};` +
        `${a.pinned ? 1 : 0};${textContentSignature(a.label)};${textContentSignature(a.value)};${textContentSignature(a.note)}`,
    )
  }

  for (let i = 0; i < noteList.length; i++) {
    const n = noteList[i]
    if (!n || typeof n !== 'object') {
      parts.push('n:null')
      continue
    }
    const tagsSig = Array.isArray(n.tags) ? n.tags.join(',') : ''
    parts.push(
      `n:${n.id ?? ''};${n.updated_at ?? n.updatedAt ?? n.created_at ?? ''};${n.module ?? ''};${n.category ?? ''};` +
        `${n.pinned ? 1 : 0};${tagsSig};${textContentSignature(n.title)};${textContentSignature(n.content)}`,
    )
  }

  for (let i = 0; i < revList.length; i++) {
    parts.push(`r:${revList[i] ?? ''}`)
  }

  return parts.join('\x1e')
}
