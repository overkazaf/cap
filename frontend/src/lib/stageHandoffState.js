/**
 * Pure state, normalization, local fallback synthesis, structured selection,
 * context packet byte estimation, and curated handoff payload builder for the
 * Structured Stage Dossier & Curated Downstream Context Handoff Drawer.
 *
 * Intentionally free of Svelte / DOM-only imports so all logic runs directly
 * under `node --test` and in headless environments.
 */
import { normalizeIntelItem } from './intelState.js'

export const STAGE_ROLE_ORDER = [
  'static-analyst',
  'dynamic-debugger',
  'algo-restorer',
  'service-deployer',
]

export const STAGE_ROLE_META = {
  'static-analyst': {
    id: 'static-analyst',
    phase: 1,
    phaseLabel: '01',
    icon: 'file-code',
    tone: 'info',
    titleKey: 'aiSwarm.roles.staticAnalyst.title',
    shortKey: 'aiSwarm.roles.staticAnalyst.short',
  },
  'dynamic-debugger': {
    id: 'dynamic-debugger',
    phase: 2,
    phaseLabel: '02',
    icon: 'smartphone',
    tone: 'warning',
    titleKey: 'aiSwarm.roles.dynamicDebugger.title',
    shortKey: 'aiSwarm.roles.dynamicDebugger.short',
  },
  'algo-restorer': {
    id: 'algo-restorer',
    phase: 3,
    phaseLabel: '03',
    icon: 'cpu',
    tone: 'purple',
    titleKey: 'aiSwarm.roles.algoRestorer.title',
    shortKey: 'aiSwarm.roles.algoRestorer.short',
  },
  'service-deployer': {
    id: 'service-deployer',
    phase: 4,
    phaseLabel: '04',
    icon: 'globe',
    tone: 'success',
    titleKey: 'aiSwarm.roles.serviceDeployer.title',
    shortKey: 'aiSwarm.roles.serviceDeployer.short',
  },
}

const VALID_ROLE_SET = new Set(STAGE_ROLE_ORDER)

// Every icon name below is verified against frontend/src/components/Icon.svelte
export const EVIDENCE_CATEGORIES = [
  {
    id: 'symbols',
    icon: 'code',
    tone: 'info',
    labelKey: 'stageHandoff.evidenceCategories.symbols',
  },
  {
    id: 'endpoints',
    icon: 'globe',
    tone: 'accent',
    labelKey: 'stageHandoff.evidenceCategories.endpoints',
  },
  {
    id: 'crypto',
    icon: 'key',
    tone: 'purple',
    labelKey: 'stageHandoff.evidenceCategories.crypto',
  },
  {
    id: 'hooks',
    icon: 'zap',
    tone: 'warning',
    labelKey: 'stageHandoff.evidenceCategories.hooks',
  },
  {
    id: 'parity',
    icon: 'shield-check',
    tone: 'success',
    labelKey: 'stageHandoff.evidenceCategories.parity',
  },
  {
    id: 'findings',
    icon: 'bookmark',
    tone: 'neutral',
    labelKey: 'stageHandoff.evidenceCategories.findings',
  },
]

export const ARTIFACT_CATEGORIES = [
  {
    id: 'binaries',
    icon: 'box',
    tone: 'info',
    labelKey: 'stageHandoff.artifactCategories.binaries',
  },
  {
    id: 'scripts',
    icon: 'file-code',
    tone: 'warning',
    labelKey: 'stageHandoff.artifactCategories.scripts',
  },
  {
    id: 'logs',
    icon: 'file-text',
    tone: 'neutral',
    labelKey: 'stageHandoff.artifactCategories.logs',
  },
  {
    id: 'deploy',
    icon: 'layers',
    tone: 'success',
    labelKey: 'stageHandoff.artifactCategories.deploy',
  },
]

const EVIDENCE_CAT_MAP = new Map(EVIDENCE_CATEGORIES.map((c) => [c.id, c]))
const ARTIFACT_CAT_MAP = new Map(ARTIFACT_CATEGORIES.map((c) => [c.id, c]))

const CONCLUSION_EXCERPT_LIMIT = 1800
const OUTPUT_PREVIEW_LIMIT = 2400

export function getStageRoleMeta(roleId) {
  const clean = String(roleId || '').trim()
  return STAGE_ROLE_META[clean] || STAGE_ROLE_META['static-analyst']
}

export function getEvidenceCategoryMeta(categoryId) {
  const clean = String(categoryId || '').trim().toLowerCase()
  return EVIDENCE_CAT_MAP.get(clean) || EVIDENCE_CAT_MAP.get('findings')
}

export function getArtifactCategoryMeta(categoryId) {
  const clean = String(categoryId || '').trim().toLowerCase()
  return ARTIFACT_CAT_MAP.get(clean) || ARTIFACT_CAT_MAP.get('logs')
}

/**
 * Normalize confidence strictly to an integer percentage in 0..100 matching Go `int`.
 * - Strict fractional floats (0 < n < 1, e.g. 0.96 from SwarmLane.confidence) -> Math.round(n * 100)
 * - Integer / >= 1 values (1..100, including 1 meaning 1%, NOT 100%) -> exact clamped integer 0..100
 */
export function normalizeConfidencePct(raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) return 0
  if (n > 0 && n < 1) {
    return Math.min(100, Math.max(1, Math.round(n * 100)))
  }
  return Math.min(100, Math.max(0, Math.round(n)))
}

function clampInt(raw, min = 0, max = Number.MAX_SAFE_INTEGER) {
  const n = Number(raw)
  if (!Number.isFinite(n)) return min
  return Math.min(max, Math.max(min, Math.round(n)))
}

function baseFileName(rawPath) {
  const clean = String(rawPath || '').trim()
  if (!clean) return ''
  const normalized = clean.replace(/\\/g, '/').replace(/\/+$/, '')
  const parts = normalized.split('/').filter(Boolean)
  return parts[parts.length - 1] || clean
}

function normalizeEvidenceCategory(rawCategory, rawKind = '') {
  const cat = String(rawCategory || '').trim().toLowerCase()
  if (EVIDENCE_CAT_MAP.has(cat)) return cat
  const kind = String(rawKind || cat).trim().toLowerCase()
  if (kind === 'symbol' || kind === 'symbols' || kind === 'address' || kind === 'jni' || kind === 'offset') {
    return 'symbols'
  }
  if (kind === 'endpoint' || kind === 'endpoints' || kind === 'api' || kind === 'gateway' || kind === 'url') {
    return 'endpoints'
  }
  if (kind === 'crypto' || kind === 'key' || kind === 'secret' || kind === 'cipher' || kind === 'sign' || kind === 'algorithm') {
    return 'crypto'
  }
  if (kind === 'hook' || kind === 'hooks' || kind === 'frida' || kind === 'trace') {
    return 'hooks'
  }
  if (kind === 'parity' || kind === 'verification' || kind === 'verify') {
    return 'parity'
  }
  return 'findings'
}

function normalizeArtifactCategory(rawCategory, rawPath = '', rawKind = '') {
  const cat = String(rawCategory || '').trim().toLowerCase()
  if (ARTIFACT_CAT_MAP.has(cat)) return cat

  const lowerPath = String(rawPath || '').trim().toLowerCase()
  const lowerKind = String(rawKind || cat).trim().toLowerCase()
  const fileName = baseFileName(lowerPath)

  if (
    lowerKind === 'deploy' ||
    lowerKind === 'deployment' ||
    lowerKind === 'bundle' ||
    lowerPath.includes('/deploy/') ||
    lowerPath.includes('04-deployment/') ||
    fileName === 'dockerfile' ||
    fileName.startsWith('docker-compose') ||
    fileName.includes('openapi') ||
    /\.(?:yaml|yml)$/.test(fileName)
  ) {
    return 'deploy'
  }
  if (
    lowerKind === 'binary' ||
    lowerKind === 'binaries' ||
    /\.(?:apk|so|dex|ipa|dylib|elf|bin|jar|oat|vdex|aar)$/.test(fileName)
  ) {
    return 'binaries'
  }
  if (
    lowerKind === 'script' ||
    lowerKind === 'scripts' ||
    lowerKind === 'hook' ||
    lowerKind === 'code' ||
    lowerPath.includes('/scripts/') ||
    /\.(?:js|mjs|ts|py|java|kt|c|cc|cpp|h|hpp|go|sh|rb|rs)$/.test(fileName)
  ) {
    return 'scripts'
  }
  return 'logs'
}

function defaultRecommendedDownstream(roleId) {
  const idx = STAGE_ROLE_ORDER.indexOf(roleId)
  if (idx >= 0 && idx < STAGE_ROLE_ORDER.length - 1) {
    return [STAGE_ROLE_ORDER[idx + 1]]
  }
  if (idx === STAGE_ROLE_ORDER.length - 1) {
    return [STAGE_ROLE_ORDER[idx]]
  }
  return ['dynamic-debugger']
}

function normalizeRoleList(list, fallback = []) {
  if (!Array.isArray(list)) return [...fallback]
  const seen = new Set()
  const out = []
  for (const raw of list) {
    const clean = String(raw || '').trim()
    if (!VALID_ROLE_SET.has(clean) || seen.has(clean)) continue
    seen.add(clean)
    out.push(clean)
  }
  return out.length > 0 ? out : [...fallback]
}

export function normalizeCuratedEvidence(raw, fallbackIndex = 0, fallbackCategory = '') {
  if (!raw || typeof raw !== 'object') return null
  const title = String(raw.title || raw.label || '').trim()
  const value = String(raw.value || '').trim()
  if (!title && !value) return null
  const kind = String(raw.kind || 'finding').trim().toLowerCase() || 'finding'
  const category = normalizeEvidenceCategory(raw.category || fallbackCategory, kind)
  const verified = Boolean(raw.verified)
  const confidence = normalizeConfidencePct(raw.confidence)
  const revision = clampInt(raw.revision, 0, 9999)
  const recommended =
    raw.recommended !== undefined
      ? Boolean(raw.recommended)
      : Boolean(verified || revision > 0 || confidence >= 75)

  return {
    id:
      String(raw.id || '').trim() ||
      `ev-${category}-${fallbackIndex}-${(title || value).slice(0, 18).replace(/\s+/g, '_')}`,
    category,
    kind,
    title: title || value.slice(0, 48),
    value: value || title,
    evidence: typeof raw.evidence === 'string' ? raw.evidence.trim() : '',
    source_type: String(raw.source_type || raw.source || 'blackboard').trim() || 'blackboard',
    verified,
    confidence,
    revision,
    recommended,
    artifact_path: typeof raw.artifact_path === 'string' ? raw.artifact_path.trim() : '',
  }
}

export function normalizeCuratedArtifact(raw, fallbackIndex = 0, fallbackCategory = '') {
  if (!raw || typeof raw !== 'object') return null
  const filePath = String(raw.path || raw.source_path || raw.rel_path || '').trim()
  const name = String(raw.name || baseFileName(filePath)).trim()
  if (!filePath && !name) return null
  const kind = String(raw.kind || '').trim().toLowerCase()
  const category = normalizeArtifactCategory(raw.category || fallbackCategory, filePath || name, kind)
  const existsOnDisk = raw.exists_on_disk === undefined ? true : Boolean(raw.exists_on_disk)
  const verified = Boolean(raw.verified)
  const recommended =
    raw.recommended !== undefined
      ? Boolean(raw.recommended)
      : Boolean(existsOnDisk && (verified || category === 'binaries' || category === 'scripts' || category === 'deploy'))
  const rawSha = String(raw.sha256_prefix || raw.sha256 || '').trim()

  return {
    id:
      String(raw.id || '').trim() ||
      `art-${category}-${fallbackIndex}-${(name || filePath).slice(0, 20).replace(/\s+/g, '_')}`,
    category,
    name: name || filePath,
    path: filePath || name,
    kind: kind || category,
    size_bytes: clampInt(raw.size_bytes, 0),
    sha256_prefix: rawSha.length > 16 ? rawSha.slice(0, 12) : rawSha,
    exists_on_disk: existsOnDisk,
    verified,
    recommended,
    source: String(raw.source || 'workspace').trim() || 'workspace',
  }
}

export function normalizeProcessStep(raw, fallbackIndex = 1) {
  if (!raw || typeof raw !== 'object') return null
  let toolArgsJson = ''
  if (typeof raw.tool_args_json === 'string' && raw.tool_args_json.trim()) {
    toolArgsJson = raw.tool_args_json.trim()
  } else if (raw.tool_args && typeof raw.tool_args === 'object') {
    try {
      toolArgsJson = JSON.stringify(raw.tool_args, null, 2)
    } catch (_) {
      toolArgsJson = ''
    }
  } else if (raw.args && typeof raw.args === 'object') {
    try {
      toolArgsJson = JSON.stringify(raw.args, null, 2)
    } catch (_) {
      toolArgsJson = ''
    }
  }
  const rawOutput =
    typeof raw.output_preview === 'string'
      ? raw.output_preview
      : typeof raw.output === 'string'
        ? raw.output
        : ''
  const outputPreview =
    rawOutput.length > OUTPUT_PREVIEW_LIMIT
      ? `${rawOutput.slice(0, OUTPUT_PREVIEW_LIMIT)}\n...`
      : rawOutput

  return {
    index: clampInt(raw.index, fallbackIndex, 999999) || fallbackIndex,
    tool: typeof raw.tool === 'string' ? raw.tool.trim() : '',
    status: String(raw.status || 'completed').trim().toLowerCase() || 'completed',
    plan: typeof raw.plan === 'string' ? raw.plan.trim() : '',
    thinking: typeof raw.thinking === 'string' ? raw.thinking.trim() : '',
    tool_args_json: toolArgsJson,
    output_preview: outputPreview,
    error: typeof raw.error === 'string' ? raw.error.trim() : '',
    duration_ms: clampInt(raw.duration_ms, 0),
    cached: Boolean(raw.cached),
  }
}

function normalizeSelectedIntelList(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0) return []
  const seen = new Set()
  const out = []
  for (let i = 0; i < rawList.length; i += 1) {
    const norm = normalizeIntelItem(rawList[i], i)
    if (!norm) continue
    const dedupeKey = (norm.url || norm.id).toLowerCase()
    if (seen.has(dedupeKey)) continue
    seen.add(dedupeKey)
    out.push(norm)
  }
  return out
}

export function normalizeCuratedContext(raw) {
  if (!raw || typeof raw !== 'object') return null
  const evidence = Array.isArray(raw.evidence)
    ? raw.evidence.map((item, idx) => normalizeCuratedEvidence(item, idx)).filter(Boolean)
    : []
  const artifacts = Array.isArray(raw.artifacts)
    ? raw.artifacts.map((item, idx) => normalizeCuratedArtifact(item, idx)).filter(Boolean)
    : []
  const selectedIntel = normalizeSelectedIntelList(raw.selected_intel)
  const conclusionExcerpt = typeof raw.conclusion_excerpt === 'string' ? raw.conclusion_excerpt.trim() : ''
  const operatorNote = typeof raw.operator_note === 'string' ? raw.operator_note.trim() : ''
  const sourceRole = String(raw.source_role || '').trim()
  const hasContent = Boolean(
    sourceRole ||
      evidence.length > 0 ||
      artifacts.length > 0 ||
      selectedIntel.length > 0 ||
      conclusionExcerpt ||
      operatorNote,
  )
  if (!hasContent) return null

  const meta = getStageRoleMeta(sourceRole)
  return {
    source_role: sourceRole || meta.id,
    source_phase: clampInt(raw.source_phase, 0, 10) || meta.phase,
    source_verdict: String(raw.source_verdict || '').trim().toLowerCase(),
    source_confidence: normalizeConfidencePct(raw.source_confidence),
    include_conclusion: Boolean(raw.include_conclusion && conclusionExcerpt),
    conclusion_excerpt: conclusionExcerpt,
    evidence,
    artifacts,
    selected_intel: selectedIntel,
    operator_note: operatorNote,
    strict_grounding: raw.strict_grounding !== false,
    target_roles: normalizeRoleList(raw.target_roles, []),
    timestamp: String(raw.timestamp || raw.created_at || raw.applied_at || '').trim(),
  }
}

export function normalizeHandoffHistoryItem(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object') return null
  const nestedCtx = raw.curated_context || raw.context || null
  const sourceRole = String(raw.source_role || nestedCtx?.source_role || '').trim()
  const targetRoles = normalizeRoleList(
    raw.target_roles || nestedCtx?.target_roles || (raw.target_role ? [raw.target_role] : []),
    [],
  )
  const evidenceList = Array.isArray(raw.evidence)
    ? raw.evidence
    : Array.isArray(nestedCtx?.evidence)
      ? nestedCtx.evidence
      : []
  const artifactList = Array.isArray(raw.artifacts)
    ? raw.artifacts
    : Array.isArray(nestedCtx?.artifacts)
      ? nestedCtx.artifacts
      : []
  const intelList = Array.isArray(raw.selected_intel)
    ? raw.selected_intel
    : Array.isArray(nestedCtx?.selected_intel)
      ? nestedCtx.selected_intel
      : []
  const evidenceCount =
    raw.evidence_count !== undefined
      ? clampInt(raw.evidence_count, 0)
      : evidenceList.length
  const artifactCount =
    raw.artifact_count !== undefined
      ? clampInt(raw.artifact_count, 0)
      : artifactList.length
  const intelCount =
    raw.intel_count !== undefined
      ? clampInt(raw.intel_count, 0)
      : intelList.length
  const operatorNote = String(raw.operator_note || nestedCtx?.operator_note || '').trim()
  const timestamp = String(raw.timestamp || raw.created_at || raw.dispatched_at || '').trim()
  const strictGrounding =
    raw.strict_grounding !== undefined
      ? Boolean(raw.strict_grounding)
      : nestedCtx?.strict_grounding !== undefined
        ? Boolean(nestedCtx.strict_grounding)
        : true
  const includeConclusion =
    raw.include_conclusion !== undefined
      ? Boolean(raw.include_conclusion)
      : Boolean(nestedCtx?.include_conclusion)

  if (
    !sourceRole &&
    targetRoles.length === 0 &&
    evidenceCount === 0 &&
    artifactCount === 0 &&
    intelCount === 0 &&
    !operatorNote
  ) {
    return null
  }

  return {
    id: String(raw.id || '').trim() || `handoff-${fallbackIndex}-${timestamp || sourceRole}`,
    source_role: sourceRole || 'static-analyst',
    source_phase: clampInt(raw.source_phase || nestedCtx?.source_phase, 0, 10) || getStageRoleMeta(sourceRole).phase,
    target_roles: targetRoles,
    evidence_count: evidenceCount,
    artifact_count: artifactCount,
    intel_count: intelCount,
    include_conclusion: includeConclusion,
    strict_grounding: strictGrounding,
    operator_note: operatorNote,
    timestamp,
  }
}

function normalizeCredibility(raw, fallbackStats = null) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const score = clampInt(src.score ?? fallbackStats?.score ?? 0, 0, 100)
  const rawLevel = String(src.level || '').trim().toLowerCase()
  const level =
    rawLevel === 'high' || rawLevel === 'medium' || rawLevel === 'low'
      ? rawLevel
      : score >= 75
        ? 'high'
        : score >= 45
          ? 'medium'
          : 'low'

  return {
    level,
    score,
    verdict: String(src.verdict ?? fallbackStats?.verdict ?? '').trim().toLowerCase(),
    confidence: normalizeConfidencePct(src.confidence ?? fallbackStats?.confidence ?? 0),
    tool_total: clampInt(src.tool_total ?? fallbackStats?.tool_total ?? 0, 0),
    tool_succeeded: clampInt(src.tool_succeeded ?? fallbackStats?.tool_succeeded ?? 0, 0),
    tool_failed: clampInt(src.tool_failed ?? fallbackStats?.tool_failed ?? 0, 0),
    verified_evidence: clampInt(src.verified_evidence ?? fallbackStats?.verified_evidence ?? 0, 0),
    total_evidence: clampInt(src.total_evidence ?? fallbackStats?.total_evidence ?? 0, 0),
    verified_artifacts: clampInt(src.verified_artifacts ?? fallbackStats?.verified_artifacts ?? 0, 0),
    total_artifacts: clampInt(src.total_artifacts ?? fallbackStats?.total_artifacts ?? 0, 0),
    audit_4d_score: clampInt(src.audit_4d_score ?? fallbackStats?.audit_4d_score ?? 0, 0, 100),
    audit_fixation_risk: String(src.audit_fixation_risk ?? fallbackStats?.audit_fixation_risk ?? '')
      .trim()
      .toLowerCase(),
    reasons: Array.isArray(src.reasons)
      ? src.reasons.map((r) => String(r || '').trim()).filter(Boolean)
      : Array.isArray(fallbackStats?.reasons)
        ? fallbackStats.reasons
        : [],
  }
}

function groupEvidenceCanonical(rawGroupsOrItems) {
  const buckets = new Map(EVIDENCE_CATEGORIES.map((c) => [c.id, []]))
  const seen = new Set()

  const pushItem = (rawItem, idx, groupCat = '') => {
    const norm = normalizeCuratedEvidence(rawItem, idx, groupCat)
    if (!norm) return
    const key = `${norm.id}`
    if (seen.has(key)) return
    seen.add(key)
    const bucket = buckets.get(norm.category) || buckets.get('findings')
    bucket.push(norm)
  }

  if (Array.isArray(rawGroupsOrItems)) {
    let seq = 0
    for (const entry of rawGroupsOrItems) {
      if (entry && typeof entry === 'object' && Array.isArray(entry.items)) {
        const gCat = normalizeEvidenceCategory(entry.category)
        for (const item of entry.items) {
          pushItem(item, seq++, gCat)
        }
      } else {
        pushItem(entry, seq++, '')
      }
    }
  }

  return EVIDENCE_CATEGORIES.map((cat) => ({
    category: cat.id,
    items: buckets.get(cat.id) || [],
  })).filter((g) => g.items.length > 0)
}

function groupArtifactsCanonical(rawGroupsOrItems) {
  const buckets = new Map(ARTIFACT_CATEGORIES.map((c) => [c.id, []]))
  const seen = new Set()

  const pushItem = (rawItem, idx, groupCat = '') => {
    const norm = normalizeCuratedArtifact(rawItem, idx, groupCat)
    if (!norm) return
    const key = norm.id
    if (seen.has(key)) return
    seen.add(key)
    const bucket = buckets.get(norm.category) || buckets.get('logs')
    bucket.push(norm)
  }

  if (Array.isArray(rawGroupsOrItems)) {
    let seq = 0
    for (const entry of rawGroupsOrItems) {
      if (entry && typeof entry === 'object' && Array.isArray(entry.items)) {
        const gCat = normalizeArtifactCategory(entry.category)
        for (const item of entry.items) {
          pushItem(item, seq++, gCat)
        }
      } else {
        pushItem(entry, seq++, '')
      }
    }
  }

  return ARTIFACT_CATEGORIES.map((cat) => ({
    category: cat.id,
    items: buckets.get(cat.id) || [],
  })).filter((g) => g.items.length > 0)
}

export function normalizeStageDossier(raw, fallbackRole = 'static-analyst') {
  const src = raw && typeof raw === 'object' ? raw : {}
  const role = VALID_ROLE_SET.has(String(src.role || '').trim())
    ? String(src.role).trim()
    : VALID_ROLE_SET.has(String(fallbackRole || '').trim())
      ? String(fallbackRole).trim()
      : 'static-analyst'
  const meta = getStageRoleMeta(role)

  const processSteps = Array.isArray(src.process_steps)
    ? src.process_steps.map((s, idx) => normalizeProcessStep(s, idx + 1)).filter(Boolean)
    : []
  const evidenceGroups = groupEvidenceCanonical(src.evidence_groups)
  const artifactGroups = groupArtifactsCanonical(src.artifact_groups)

  const allEvidence = evidenceGroups.flatMap((g) => g.items)
  const allArtifacts = artifactGroups.flatMap((g) => g.items)
  const toolSteps = processSteps.filter((s) => Boolean(s.tool))
  const toolFailed = toolSteps.filter((s) => Boolean(s.error) || s.status === 'error' || s.status === 'failed').length
  const toolSucceeded = Math.max(0, toolSteps.length - toolFailed)

  const credibility = normalizeCredibility(src.credibility, {
    verdict: src.verdict,
    confidence: src.confidence,
    tool_total: toolSteps.length,
    tool_succeeded: toolSucceeded,
    tool_failed: toolFailed,
    verified_evidence: allEvidence.filter((e) => e.verified).length,
    total_evidence: allEvidence.length,
    verified_artifacts: allArtifacts.filter((a) => a.exists_on_disk && a.verified).length,
    total_artifacts: allArtifacts.length,
  })

  const recommendedDownstream = normalizeRoleList(
    src.recommended_downstream,
    defaultRecommendedDownstream(role),
  )
  const selectableDownstream = normalizeRoleList(src.selectable_downstream, STAGE_ROLE_ORDER)
  const handoffHistory = Array.isArray(src.handoff_history)
    ? src.handoff_history.map((h, idx) => normalizeHandoffHistoryItem(h, idx)).filter(Boolean)
    : []

  return {
    case_id: String(src.case_id || '').trim(),
    session_id: String(src.session_id || '').trim(),
    role,
    phase: clampInt(src.phase, 0, 10) || meta.phase,
    status: String(src.status || 'idle').trim().toLowerCase() || 'idle',
    verdict: String(src.verdict || '').trim().toLowerCase(),
    confidence: normalizeConfidencePct(src.confidence),
    model: String(src.model || '').trim(),
    conclusion: typeof src.conclusion === 'string' ? src.conclusion.trim() : '',
    gate_status: String(src.gate_status || '').trim().toLowerCase(),
    gate_reason: typeof src.gate_reason === 'string' ? src.gate_reason.trim() : '',
    step_count: Math.max(clampInt(src.step_count, 0), processSteps.length),
    total_tokens: clampInt(src.total_tokens, 0),
    duration_ms: clampInt(src.duration_ms ?? src.elapsed_ms, 0),
    credibility,
    process_steps: processSteps,
    evidence_groups: evidenceGroups,
    artifact_groups: artifactGroups,
    recommended_downstream: recommendedDownstream,
    selectable_downstream: selectableDownstream,
    injected_context: normalizeCuratedContext(src.injected_context),
    handoff_history: handoffHistory,
    generated_at: String(src.generated_at || '').trim() || new Date().toISOString(),
  }
}

function caseModuleMatchesPhase(mod, phase) {
  const clean = String(mod || '').trim().toLowerCase()
  if (!clean) return phase === 1
  if (phase === 1) return clean === 're-static' || clean === 're-defense' || clean === 'recon' || clean === 'general'
  if (phase === 2) return clean === 'frida' || clean === 'trace' || clean === 'flows' || clean === 'capture'
  if (phase === 3) return clean === 're-emulate' || clean === 're-crypto'
  if (phase === 4) return clean === 'gateway'
  return false
}

/**
 * Synthesize a complete SwarmStageDossier purely from local frontend session + case
 * state so the Stage Dossier Drawer works instantaneously even in preview/offline mode
 * or before the backend RPC persists a session.
 */
export function buildLocalStageDossier(fallbackSession = null, fallbackCase = null, role = 'static-analyst') {
  const cleanRole = VALID_ROLE_SET.has(String(role || '').trim())
    ? String(role).trim()
    : 'static-analyst'
  const meta = getStageRoleMeta(cleanRole)
  const sess = fallbackSession && typeof fallbackSession === 'object' ? fallbackSession : null
  const reCase = fallbackCase && typeof fallbackCase === 'object' ? fallbackCase : null

  const lanes = Array.isArray(sess?.lanes) ? sess.lanes : []
  const lane = lanes.find((l) => l && l.role === cleanRole) || null
  const phase = clampInt(lane?.phase, 0, 10) || meta.phase
  const verdict = String(lane?.verdict || '').trim().toLowerCase()
  const confidence = normalizeConfidencePct(lane?.confidence)
  const conclusion = typeof lane?.conclusion === 'string' ? lane.conclusion.trim() : ''

  // 1. Process steps
  const processSteps = Array.isArray(lane?.steps)
    ? lane.steps.map((s, idx) => normalizeProcessStep(s, idx + 1)).filter(Boolean)
    : []

  // 2. Structured Evidence items
  const evidenceItems = []
  const seenEvKeys = new Set()
  const addEvidence = (item) => {
    const norm = normalizeCuratedEvidence(item, evidenceItems.length)
    if (!norm) return
    const dedupe = `${norm.category}|${norm.title.toLowerCase()}|${norm.value.toLowerCase()}`
    if (seenEvKeys.has(dedupe)) return
    seenEvKeys.add(dedupe)
    evidenceItems.push(norm)
  }

  // 2a. Blackboard entries for this role / phase
  const blackboard = Array.isArray(sess?.blackboard) ? sess.blackboard : []
  for (let i = 0; i < blackboard.length; i += 1) {
    const entry = blackboard[i]
    if (!entry || typeof entry !== 'object') continue
    const entryPhase = clampInt(entry.phase, 0, 10) || getStageRoleMeta(entry.role).phase
    if (entry.role !== cleanRole && entryPhase !== phase) continue
    const cat = normalizeEvidenceCategory(entry.category, entry.kind)
    const verified = Boolean(entry.verified || Number(entry.revision) > 0)
    const entryConf = normalizeConfidencePct(entry.confidence) || (verified ? 90 : verdict === 'confirmed' ? 78 : 60)
    addEvidence({
      id: entry.id || `bb-${cleanRole}-${i}`,
      category: cat,
      kind: entry.kind || 'finding',
      title: entry.title,
      value: entry.value,
      evidence: entry.evidence || entry.detail || '',
      source_type: 'blackboard',
      verified,
      confidence: entryConf,
      revision: clampInt(entry.revision, 0),
      recommended: Boolean(verified || (verdict === 'confirmed' && cat !== 'findings')),
      artifact_path: entry.artifact_path || '',
    })
  }

  // 2b. Verified hypotheses for this role / phase
  const hypotheses = Array.isArray(sess?.hypotheses) ? sess.hypotheses : []
  for (let i = 0; i < hypotheses.length; i += 1) {
    const hyp = hypotheses[i]
    if (!hyp || typeof hyp !== 'object') continue
    const hypPhase = clampInt(hyp.phase, 0, 10) || (hyp.role ? getStageRoleMeta(hyp.role).phase : 0)
    if (hyp.role !== cleanRole && hypPhase !== phase) continue
    if (hyp.status === 'falsified' || hyp.status === 'superseded') continue
    const isVerified = hyp.status === 'verified'
    addEvidence({
      id: hyp.id || `hyp-${cleanRole}-${i}`,
      category: 'findings',
      kind: 'hypothesis',
      title: hyp.claim.slice(0, 72),
      value: hyp.claim,
      evidence: Array.isArray(hyp.supporting_evidence) ? hyp.supporting_evidence.join('; ') : '',
      source_type: 'hypothesis',
      verified: isVerified,
      confidence: normalizeConfidencePct(hyp.confidence) || (isVerified ? 88 : 55),
      revision: 0,
      recommended: isVerified,
      artifact_path: '',
    })
  }

  // 2c. Lane key findings
  const keyFindings = Array.isArray(lane?.key_findings) ? lane.key_findings : []
  for (let i = 0; i < keyFindings.length; i += 1) {
    const text = String(keyFindings[i] || '').trim()
    if (!text) continue
    const verified = verdict === 'confirmed'
    addEvidence({
      id: `finding-${cleanRole}-${i}`,
      category: 'findings',
      kind: 'finding',
      title: text.length > 72 ? `${text.slice(0, 69)}...` : text,
      value: text,
      evidence: '',
      source_type: 'lane_finding',
      verified,
      confidence: confidence || (verified ? 85 : 60),
      revision: 0,
      recommended: verified,
      artifact_path: '',
    })
  }

  // 2d. Lane working memory confirmed facts
  const confirmedFacts = Array.isArray(lane?.working_memory?.confirmed_facts)
    ? lane.working_memory.confirmed_facts
    : []
  for (let i = 0; i < confirmedFacts.length; i += 1) {
    const fact = String(confirmedFacts[i] || '').trim()
    if (!fact) continue
    addEvidence({
      id: `wm-fact-${cleanRole}-${i}`,
      category: 'findings',
      kind: 'finding',
      title: fact.length > 72 ? `${fact.slice(0, 69)}...` : fact,
      value: fact,
      evidence: '',
      source_type: 'working_memory',
      verified: true,
      confidence: 85,
      revision: 0,
      recommended: true,
      artifact_path: '',
    })
  }

  // 2e. Pinned Case Notebook artifacts matching this phase
  const caseArtifacts = Array.isArray(reCase?.artifacts) ? reCase.artifacts : []
  for (let i = 0; i < caseArtifacts.length; i += 1) {
    const ca = caseArtifacts[i]
    if (!ca || typeof ca !== 'object') continue
    if (!caseModuleMatchesPhase(ca.module, phase)) continue
    const cat = normalizeEvidenceCategory('', ca.kind)
    addEvidence({
      id: ca.id ? `case-${ca.id}` : `case-art-${cleanRole}-${i}`,
      category: cat,
      kind: ca.kind || 'finding',
      title: ca.label || ca.title || ca.value,
      value: ca.value || ca.label,
      evidence: ca.note || '',
      source_type: 'case_artifact',
      verified: true,
      confidence: 90,
      revision: 0,
      recommended: true,
      artifact_path: '',
    })
  }

  // 3. Structured File Artifacts
  const artifactItems = []
  const seenArtPaths = new Set()
  const addArtifact = (item) => {
    const norm = normalizeCuratedArtifact(item, artifactItems.length)
    if (!norm) return
    const key = norm.path.toLowerCase()
    if (seenArtPaths.has(key)) return
    seenArtPaths.add(key)
    artifactItems.push(norm)
  }

  const auditChecks = Array.isArray(sess?.last_audit?.artifact_checks)
    ? sess.last_audit.artifact_checks
    : []
  const auditCheckByPath = new Map(
    auditChecks
      .filter((c) => c && c.path)
      .map((c) => [String(c.path).trim().toLowerCase(), c]),
  )

  // 3a. Artifact paths referenced by this role's blackboard items
  for (const ev of evidenceItems) {
    if (!ev.artifact_path) continue
    const chk = auditCheckByPath.get(ev.artifact_path.toLowerCase())
    addArtifact({
      path: ev.artifact_path,
      size_bytes: chk?.size_bytes || 0,
      sha256_prefix: chk?.sha256 ? String(chk.sha256).slice(0, 12) : '',
      exists_on_disk: chk ? Boolean(chk.passed || chk.size_bytes > 0) : true,
      verified: Boolean(chk?.passed || ev.verified),
      recommended: Boolean(ev.verified || chk?.passed),
      source: 'blackboard',
    })
  }

  // 3b. Lane working memory artifact paths
  const wmPaths = Array.isArray(lane?.working_memory?.artifact_paths)
    ? lane.working_memory.artifact_paths
    : []
  for (const p of wmPaths) {
    const cleanP = String(p || '').trim()
    if (!cleanP) continue
    const chk = auditCheckByPath.get(cleanP.toLowerCase())
    addArtifact({
      path: cleanP,
      size_bytes: chk?.size_bytes || 0,
      sha256_prefix: chk?.sha256 ? String(chk.sha256).slice(0, 12) : '',
      exists_on_disk: true,
      verified: Boolean(chk?.passed),
      recommended: true,
      source: 'working_memory',
    })
  }

  // 3c. Target APK / SO for static stage
  if (cleanRole === 'static-analyst') {
    const targetAPK = String(sess?.target_apk || reCase?.target_apk || '').trim()
    const targetSO = String(sess?.target_so || reCase?.target_so || '').trim()
    if (targetAPK) {
      addArtifact({
        path: targetAPK,
        category: 'binaries',
        kind: 'apk',
        exists_on_disk: true,
        verified: true,
        recommended: true,
        source: 'case_target',
      })
    }
    if (targetSO) {
      addArtifact({
        path: targetSO,
        category: 'binaries',
        kind: 'so',
        exists_on_disk: true,
        verified: true,
        recommended: true,
        source: 'case_target',
      })
    }
  }

  // 3d. Synthesis deployment paths for service-deployer
  if (cleanRole === 'service-deployer' && Array.isArray(sess?.synthesis?.deployment_paths)) {
    for (const dp of sess.synthesis.deployment_paths) {
      const cleanDp = String(dp || '').trim()
      if (!cleanDp) continue
      const chk = auditCheckByPath.get(cleanDp.toLowerCase())
      addArtifact({
        path: cleanDp,
        category: 'deploy',
        size_bytes: chk?.size_bytes || 0,
        sha256_prefix: chk?.sha256 ? String(chk.sha256).slice(0, 12) : '',
        exists_on_disk: true,
        verified: Boolean(chk?.passed || sess?.synthesis?.deployment_ready),
        recommended: true,
        source: 'synthesis',
      })
    }
  }

  // 3e. Matching audit artifact checks
  for (const chk of auditChecks) {
    if (!chk || !chk.path) continue
    const cat = normalizeArtifactCategory(chk.category, chk.path)
    const phaseMatch =
      (cleanRole === 'static-analyst' && cat === 'binaries') ||
      (cleanRole === 'dynamic-debugger' && (cat === 'scripts' || cat === 'logs')) ||
      (cleanRole === 'algo-restorer' && cat === 'scripts') ||
      (cleanRole === 'service-deployer' && cat === 'deploy')
    if (!phaseMatch) continue
    addArtifact({
      path: chk.path,
      category: cat,
      size_bytes: chk.size_bytes || 0,
      sha256_prefix: chk.sha256 ? String(chk.sha256).slice(0, 12) : '',
      exists_on_disk: Boolean(chk.passed || chk.size_bytes > 0),
      verified: Boolean(chk.passed),
      recommended: Boolean(chk.passed),
      source: 'audit',
    })
  }

  // 4. Credibility computation
  const toolSteps = processSteps.filter((s) => Boolean(s.tool))
  const toolFailed = toolSteps.filter((s) => Boolean(s.error) || s.status === 'error' || s.status === 'failed').length
  const toolSucceeded = Math.max(0, toolSteps.length - toolFailed)
  const verifiedEvidence = evidenceItems.filter((e) => e.verified).length
  const verifiedArtifacts = artifactItems.filter((a) => a.exists_on_disk && a.verified).length
  const audit4dScore = clampInt(sess?.last_audit?.overall_score, 0, 100)
  const auditFixationRisk = String(sess?.last_audit?.fixation_risk_level || '').trim().toLowerCase()

  let score = 0
  const reasons = []

  if (verdict === 'confirmed') {
    score += 36
    reasons.push('Stage verdict is confirmed.')
  } else if (verdict === 'conditional') {
    score += 22
    reasons.push('Stage verdict is conditional and benefits from downstream runtime verification.')
  } else if (verdict === 'unproven') {
    score += 8
    reasons.push('Stage verdict is unproven; verify key hypotheses before trusting conclusions.')
  } else if (lane?.status === 'completed') {
    score += 18
  }

  if (confidence > 0) {
    score += Math.round((confidence / 100) * 22)
  }

  if (toolSteps.length > 0) {
    const ratio = toolSucceeded / toolSteps.length
    score += Math.round(ratio * 18)
    if (toolFailed === 0) {
      reasons.push(`All ${toolSucceeded}/${toolSteps.length} tool executions succeeded without errors.`)
    } else {
      reasons.push(`${toolSucceeded}/${toolSteps.length} tool calls succeeded (${toolFailed} failed).`)
    }
  } else {
    reasons.push('No tool executions recorded yet for this stage.')
  }

  if (evidenceItems.length > 0) {
    const evRatio = verifiedEvidence / evidenceItems.length
    score += Math.round(evRatio * 14) + Math.min(4, verifiedEvidence)
    reasons.push(`${verifiedEvidence}/${evidenceItems.length} structured evidence items verified.`)
  }

  if (artifactItems.length > 0) {
    const artRatio = verifiedArtifacts / artifactItems.length
    score += Math.round(artRatio * 6)
    reasons.push(`${verifiedArtifacts}/${artifactItems.length} stage artifacts verified on disk.`)
  }

  if (audit4dScore > 0) {
    score = Math.round(score * 0.78 + audit4dScore * 0.22)
    reasons.push(`4D metacognitive audit score: ${audit4dScore}/100.`)
  }
  if (auditFixationRisk === 'high') {
    score = Math.max(0, score - 18)
    reasons.push('High narrative fixation risk detected by 4D audit.')
  } else if (auditFixationRisk === 'moderate') {
    score = Math.max(0, score - 8)
    reasons.push('Moderate fixation risk flagged; cross-check assumptions downstream.')
  }

  score = clampInt(score, 0, 100)
  const level = score >= 75 ? 'high' : score >= 45 ? 'medium' : 'low'

  return normalizeStageDossier(
    {
      case_id: String(sess?.case_id || reCase?.id || '').trim(),
      session_id: String(sess?.id || '').trim(),
      role: cleanRole,
      phase,
      status: lane?.status || (processSteps.length > 0 ? 'completed' : 'idle'),
      verdict,
      confidence,
      model: lane?.model || '',
      conclusion,
      gate_status: lane?.gate_status || '',
      gate_reason: lane?.gate_reason || '',
      step_count: processSteps.length,
      total_tokens: clampInt(lane?.total_tokens, 0),
      duration_ms: clampInt(lane?.elapsed_ms, 0),
      credibility: {
        level,
        score,
        verdict,
        confidence,
        tool_total: toolSteps.length,
        tool_succeeded: toolSucceeded,
        tool_failed: toolFailed,
        verified_evidence: verifiedEvidence,
        total_evidence: evidenceItems.length,
        verified_artifacts: verifiedArtifacts,
        total_artifacts: artifactItems.length,
        audit_4d_score: audit4dScore,
        audit_fixation_risk: auditFixationRisk,
        reasons,
      },
      process_steps: processSteps,
      evidence_groups: groupEvidenceCanonical(evidenceItems),
      artifact_groups: groupArtifactsCanonical(artifactItems),
      recommended_downstream: defaultRecommendedDownstream(cleanRole),
      selectable_downstream: [...STAGE_ROLE_ORDER],
      injected_context: lane?.injected_context || null,
      handoff_history: Array.isArray(sess?.handoff_history) ? sess.handoff_history : [],
      generated_at: new Date().toISOString(),
    },
    cleanRole,
  )
}

/**
 * Fetch the structured Stage Dossier from Wails backend RPC `GetAISwarmStageDossier`
 * when available, falling back seamlessly to `buildLocalStageDossier` whenever the
 * RPC is absent, fails, or returns empty data.
 */
export async function fetchStageDossier(
  caseId,
  role,
  fallbackSession = null,
  fallbackCase = null,
  apiOverride = null,
) {
  const cleanCaseId = String(caseId || fallbackSession?.case_id || fallbackCase?.id || '').trim()
  const cleanRole = VALID_ROLE_SET.has(String(role || '').trim())
    ? String(role).trim()
    : 'static-analyst'
  const api = apiOverride ?? globalThis?.window?.go?.wailsgui?.App ?? null

  if (api && typeof api.GetAISwarmStageDossier === 'function') {
    try {
      const raw = await api.GetAISwarmStageDossier(cleanCaseId, cleanRole)
      if (raw && typeof raw === 'object') {
        const normalized = normalizeStageDossier(raw, cleanRole)
        // If backend returned an empty shell before persistence while local state already has data, enrich cleanly
        const backendHasContent = Boolean(
          normalized.process_steps.length > 0 ||
            normalized.evidence_groups.length > 0 ||
            normalized.artifact_groups.length > 0 ||
            normalized.conclusion ||
            normalized.session_id,
        )
        if (backendHasContent || !fallbackSession) {
          return {
            ...normalized,
            _source: 'backend',
            _backendError: '',
          }
        }
      }
      const localEmptyFallback = buildLocalStageDossier(fallbackSession, fallbackCase, cleanRole)
      return {
        ...localEmptyFallback,
        _source: 'local_snapshot',
        _backendError: '',
      }
    } catch (err) {
      // Fall through cleanly to local fallback synthesis while preserving the backend error for UI visibility
      const localErrFallback = buildLocalStageDossier(fallbackSession, fallbackCase, cleanRole)
      return {
        ...localErrFallback,
        _source: 'local_error_fallback',
        _backendError: String(err?.message || err || 'Backend RPC error'),
      }
    }
  }

  const localSnapshot = buildLocalStageDossier(fallbackSession, fallbackCase, cleanRole)
  return {
    ...localSnapshot,
    _source: 'local_snapshot',
    _backendError: '',
  }
}

function allEvidenceItems(dossier) {
  if (!dossier || !Array.isArray(dossier.evidence_groups)) return []
  return dossier.evidence_groups.flatMap((g) => (Array.isArray(g?.items) ? g.items : []))
}

function allArtifactItems(dossier) {
  if (!dossier || !Array.isArray(dossier.artifact_groups)) return []
  return dossier.artifact_groups.flatMap((g) => (Array.isArray(g?.items) ? g.items : []))
}

/**
 * Smartly pre-select recommended (verified / high-confidence) evidence & existing
 * artifacts, conclusion excerpt if present, strict grounding, and recommended downstream roles.
 */
export function createInitialSelection(dossier) {
  const evItems = allEvidenceItems(dossier)
  const artItems = allArtifactItems(dossier)

  const evidenceIds = new Set()
  for (const item of evItems) {
    if (!item?.id) continue
    if (item.recommended === true) {
      evidenceIds.add(item.id)
    }
  }

  const artifactIds = new Set()
  for (const art of artItems) {
    if (!art?.id) continue
    if (art.recommended === true && art.exists_on_disk !== false) {
      artifactIds.add(art.id)
    }
  }

  const targetRoles = normalizeRoleList(
    dossier?.recommended_downstream,
    defaultRecommendedDownstream(dossier?.role || 'static-analyst'),
  )

  return {
    evidenceIds,
    artifactIds,
    selectedIntel: [],
    includeConclusion: Boolean(String(dossier?.conclusion || '').trim()),
    strictGrounding: true,
    targetRoles,
  }
}

/**
 * Apply a one-click selection preset:
 *  - 'verified': only verified evidence & verified on-disk artifacts (+ conclusion if available)
 *  - 'all': every evidence & artifact item in this stage (+ conclusion if available)
 *  - 'none': clear all evidence, artifacts, external intel, and conclusion
 *  - 'recommended': restore smart initial selection
 */
export function applySelectionPreset(dossier, preset = 'verified', currentSelection = null) {
  const baseTargetRoles = Array.isArray(currentSelection?.targetRoles)
    ? normalizeRoleList(currentSelection.targetRoles, [])
    : normalizeRoleList(
        dossier?.recommended_downstream,
        defaultRecommendedDownstream(dossier?.role || 'static-analyst'),
      )
  const strictGrounding =
    currentSelection?.strictGrounding !== undefined
      ? Boolean(currentSelection.strictGrounding)
      : true
  const preservedIntel = normalizeSelectedIntelList(currentSelection?.selectedIntel)
  const hasConclusion = Boolean(String(dossier?.conclusion || '').trim())
  const evItems = allEvidenceItems(dossier)
  const artItems = allArtifactItems(dossier)

  const cleanPreset = String(preset || 'verified').trim().toLowerCase()
  if (cleanPreset === 'none') {
    return {
      evidenceIds: new Set(),
      artifactIds: new Set(),
      selectedIntel: [],
      includeConclusion: false,
      strictGrounding,
      targetRoles: baseTargetRoles,
    }
  }

  if (cleanPreset === 'all') {
    return {
      evidenceIds: new Set(evItems.map((i) => i.id).filter(Boolean)),
      artifactIds: new Set(artItems.map((a) => a.id).filter(Boolean)),
      selectedIntel: preservedIntel,
      includeConclusion: hasConclusion,
      strictGrounding,
      targetRoles: baseTargetRoles,
    }
  }

  if (cleanPreset === 'recommended') {
    const init = createInitialSelection(dossier)
    return {
      ...init,
      selectedIntel: preservedIntel,
      strictGrounding,
      targetRoles: baseTargetRoles,
    }
  }

  // Default: 'verified'
  return {
    evidenceIds: new Set(evItems.filter((i) => i?.id && i.verified === true).map((i) => i.id)),
    artifactIds: new Set(
      artItems
        .filter((a) => a?.id && a.verified === true && a.exists_on_disk !== false)
        .map((a) => a.id),
    ),
    selectedIntel: preservedIntel,
    includeConclusion: hasConclusion,
    strictGrounding,
    targetRoles: baseTargetRoles,
  }
}

/**
 * Pure group-level checkbox toggle:
 * checks all items in `groupItems` if any are unchecked; otherwise unchecks all of them.
 * Always returns a new Set without mutating the caller's Set.
 */
export function toggleGroupSelection(selectedSet, groupItems) {
  const next = new Set(selectedSet instanceof Set ? selectedSet : Array.isArray(selectedSet) ? selectedSet : [])
  const ids = (Array.isArray(groupItems) ? groupItems : [])
    .map((item) => (typeof item === 'string' ? item : item?.id))
    .map((id) => String(id || '').trim())
    .filter(Boolean)

  if (ids.length === 0) return next

  const allChecked = ids.every((id) => next.has(id))
  if (allChecked) {
    for (const id of ids) next.delete(id)
  } else {
    for (const id of ids) next.add(id)
  }
  return next
}

/**
 * Pure item-level toggle helper returning a new Set.
 */
export function toggleItemSelection(selectedSet, itemId) {
  const next = new Set(selectedSet instanceof Set ? selectedSet : Array.isArray(selectedSet) ? selectedSet : [])
  const cleanId = String(itemId || '').trim()
  if (!cleanId) return next
  if (next.has(cleanId)) {
    next.delete(cleanId)
  } else {
    next.add(cleanId)
  }
  return next
}

/**
 * Compute checked / indeterminate summary for a group header checkbox.
 */
export function getGroupSelectionState(selectedSet, groupItems) {
  const set = selectedSet instanceof Set ? selectedSet : new Set(Array.isArray(selectedSet) ? selectedSet : [])
  const ids = (Array.isArray(groupItems) ? groupItems : [])
    .map((item) => (typeof item === 'string' ? item : item?.id))
    .filter(Boolean)
  const totalCount = ids.length
  const selectedCount = ids.reduce((acc, id) => acc + (set.has(id) ? 1 : 0), 0)
  return {
    selectedCount,
    totalCount,
    allSelected: totalCount > 0 && selectedCount === totalCount,
    partialSelected: selectedCount > 0 && selectedCount < totalCount,
  }
}

/**
 * Filter evidence & artifact groups by an instant search query (case-insensitive).
 */
export function filterDossierGroups(dossier, query = '') {
  const evGroups = Array.isArray(dossier?.evidence_groups) ? dossier.evidence_groups : []
  const artGroups = Array.isArray(dossier?.artifact_groups) ? dossier.artifact_groups : []
  const q = String(query || '').trim().toLowerCase()
  if (!q) {
    return {
      evidenceGroups: evGroups,
      artifactGroups: artGroups,
    }
  }

  const evidenceGroups = evGroups
    .map((g) => ({
      category: g.category,
      items: (g.items || []).filter((item) => {
        const hay = `${item.title || ''} ${item.value || ''} ${item.evidence || ''} ${item.kind || ''} ${item.category || ''} ${item.artifact_path || ''}`.toLowerCase()
        return hay.includes(q)
      }),
    }))
    .filter((g) => g.items.length > 0)

  const artifactGroups = artGroups
    .map((g) => ({
      category: g.category,
      items: (g.items || []).filter((art) => {
        const hay = `${art.name || ''} ${art.path || ''} ${art.kind || ''} ${art.category || ''} ${art.sha256_prefix || ''} ${art.source || ''}`.toLowerCase()
        return hay.includes(q)
      }),
    }))
    .filter((g) => g.items.length > 0)

  return {
    evidenceGroups,
    artifactGroups,
  }
}

/**
 * Construct the exact `SwarmCuratedContext` DTO matching backend `StartAISwarm`.
 */
export function buildCuratedContextPayload(
  dossier,
  selection,
  operatorNote = '',
  selectedIntelItems = null,
) {
  const role = VALID_ROLE_SET.has(String(dossier?.role || '').trim())
    ? String(dossier.role).trim()
    : 'static-analyst'
  const meta = getStageRoleMeta(role)
  const evSet =
    selection?.evidenceIds instanceof Set
      ? selection.evidenceIds
      : new Set(Array.isArray(selection?.evidenceIds) ? selection.evidenceIds : [])
  const artSet =
    selection?.artifactIds instanceof Set
      ? selection.artifactIds
      : new Set(Array.isArray(selection?.artifactIds) ? selection.artifactIds : [])

  const selectedEvidence = allEvidenceItems(dossier)
    .filter((item) => item?.id && evSet.has(item.id))
    .map((item) => ({
      id: item.id,
      category: item.category,
      kind: item.kind,
      title: item.title,
      value: item.value,
      evidence: item.evidence || '',
      source_type: item.source_type || 'blackboard',
      verified: Boolean(item.verified),
      confidence: normalizeConfidencePct(item.confidence),
      revision: clampInt(item.revision, 0),
      recommended: Boolean(item.recommended),
      artifact_path: item.artifact_path || '',
    }))

  const selectedArtifacts = allArtifactItems(dossier)
    .filter((art) => art?.id && artSet.has(art.id))
    .map((art) => ({
      id: art.id,
      category: art.category,
      name: art.name,
      path: art.path,
      kind: art.kind,
      size_bytes: clampInt(art.size_bytes, 0),
      sha256_prefix: art.sha256_prefix || '',
      exists_on_disk: Boolean(art.exists_on_disk),
      verified: Boolean(art.verified),
      recommended: Boolean(art.recommended),
      source: art.source || 'workspace',
    }))

  const selectedIntel = normalizeSelectedIntelList(
    Array.isArray(selectedIntelItems) ? selectedIntelItems : selection?.selectedIntel,
  )

  const rawConclusion = String(dossier?.conclusion || '').trim()
  const includeConclusion = Boolean(selection?.includeConclusion && rawConclusion)
  const conclusionExcerpt = includeConclusion
    ? rawConclusion.length > CONCLUSION_EXCERPT_LIMIT
      ? `${rawConclusion.slice(0, CONCLUSION_EXCERPT_LIMIT)}...`
      : rawConclusion
    : ''

  const targetRoles = Array.isArray(selection?.targetRoles)
    ? selection.targetRoles
        .map((r) => String(r || '').trim())
        .filter((r, idx, arr) => VALID_ROLE_SET.has(r) && arr.indexOf(r) === idx)
    : []

  return {
    source_role: role,
    source_phase: clampInt(dossier?.phase, 0, 10) || meta.phase,
    source_verdict: String(dossier?.verdict || '').trim().toLowerCase(),
    source_confidence: normalizeConfidencePct(dossier?.confidence),
    include_conclusion: includeConclusion,
    conclusion_excerpt: conclusionExcerpt,
    evidence: selectedEvidence,
    artifacts: selectedArtifacts,
    selected_intel: selectedIntel,
    operator_note: String(operatorNote || '').trim(),
    strict_grounding: selection?.strictGrounding !== false,
    target_roles: targetRoles,
  }
}

/**
 * Fast UTF-8 byte estimator for the live Context Packet Meter.
 * Returns the exact serialized JSON byte size of the curated context payload.
 */
export function estimateCuratedContextBytes(
  dossier,
  selection,
  operatorNote = '',
  selectedIntelItems = null,
) {
  if (!dossier) return 0
  const payload = buildCuratedContextPayload(dossier, selection, operatorNote, selectedIntelItems)
  const hasAnyContent = Boolean(
    payload.evidence.length > 0 ||
      payload.artifacts.length > 0 ||
      payload.selected_intel.length > 0 ||
      payload.include_conclusion ||
      payload.operator_note,
  )
  if (!hasAnyContent) return 0
  const serialized = JSON.stringify(payload)
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(serialized).length
  }
  return serialized.length
}

/**
 * Format estimated packet bytes into a compact KB string (e.g. '0.0', '1.4', '12.8').
 */
export function formatContextPacketKB(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0.0'
  return Math.max(0.1, n / 1024).toFixed(1)
}

/**
 * Safely preview an allowlisted on-disk stage artifact via Wails RPC `PreviewStageArtifact`.
 * Falls back cleanly with `{ unavailable: true }` when RPC is absent or errors.
 */
export async function previewStageArtifact(caseId, artifactPath, apiOverride = null) {
  const cleanCaseId = String(caseId || '').trim()
  const cleanPath = String(artifactPath || '').trim()
  const fallback = {
    path: cleanPath,
    name: baseFileName(cleanPath),
    content: '',
    truncated: false,
    is_binary: false,
    size_bytes: 0,
    sha256_prefix: '',
    error: '',
    unavailable: false,
  }
  if (!cleanPath) {
    return { ...fallback, unavailable: true }
  }
  const api = apiOverride ?? globalThis?.window?.go?.wailsgui?.App ?? null
  if (!api || typeof api.PreviewStageArtifact !== 'function') {
    return { ...fallback, unavailable: true }
  }
  try {
    const raw = await api.PreviewStageArtifact(cleanCaseId, cleanPath)
    if (!raw || typeof raw !== 'object') {
      return { ...fallback, unavailable: true }
    }
    return {
      path: String(raw.path || cleanPath).trim(),
      name: String(raw.name || baseFileName(cleanPath)).trim(),
      content: typeof raw.content === 'string' ? raw.content : '',
      truncated: Boolean(raw.truncated),
      is_binary: Boolean(raw.is_binary),
      size_bytes: clampInt(raw.size_bytes, 0),
      sha256_prefix: typeof raw.sha256_prefix === 'string' ? raw.sha256_prefix.trim() : '',
      error: typeof raw.error === 'string' ? raw.error.trim() : '',
      unavailable: false,
    }
  } catch (err) {
    return {
      ...fallback,
      error: String(err?.message || err || '').trim(),
      unavailable: false,
    }
  }
}
