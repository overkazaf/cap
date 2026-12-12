import { writable, derived, get } from 'svelte/store'
import './locales/reHarness.js'
import { activeRECase } from './notebookState.js'
import { locale, translate } from './i18n.js'
import { parseMarkdownBlocks, parseInlineTokens } from './markdown.js'

export { parseMarkdownBlocks, parseInlineTokens }

export const SKILL_CATEGORIES = [
  'strategy',
  'static',
  'dynamic',
  'emulation',
  'protocol',
  'writeup',
]

export const SKILL_ROLES = ['agent', 'writeup', 'both']

export const WRITEUP_FORMATS = ['markdown', 'html_arxiv']

export const HARNESS_MAX_STEPS_UNLIMITED = -1
export const HARNESS_STEPS_OPTIONS = [8, 15, 30, 50, HARNESS_MAX_STEPS_UNLIMITED]

export const SELECTED_SKILLS_STORAGE_KEY = 'cap.ai.selectedSkills.v1'

function appApi() {
  return window?.go?.wailsgui?.App
}

function resolveCaseId(explicitCaseId = '') {
  const clean = String(explicitCaseId || '').trim()
  if (clean) return clean
  return String(get(activeRECase)?.id || '').trim()
}

function loadSelectedSkillIds() {
  try {
    if (typeof localStorage === 'undefined') return []
    const raw = localStorage.getItem(SELECTED_SKILLS_STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return [...new Set(parsed.map((id) => String(id || '').trim()).filter(Boolean))]
  } catch (_) {
    return []
  }
}

function persistSelectedSkillIds(ids) {
  try {
    if (typeof localStorage === 'undefined') return
    localStorage.setItem(SELECTED_SKILLS_STORAGE_KEY, JSON.stringify(ids))
  } catch (_) {}
}

// ==================== Reactive Stores ====================

export const reSkills = writable([])
export const reSkillsLoading = writable(false)
export const localSkillCandidates = writable([])

export const selectedAgentSkillIds = writable(loadSelectedSkillIds())
selectedAgentSkillIds.subscribe((ids) => {
  const clean = Array.isArray(ids)
    ? [...new Set(ids.map((id) => String(id || '').trim()).filter(Boolean))]
    : []
  persistSelectedSkillIds(clean)
})

export const reHarnessRun = writable(null)
export const reHarnessRunning = writable(false)
export const reHarnessLiveMessage = writable('')
export const reHarnessActiveWriteupId = writable('')
export const reHarnessPhase = writable('')
export const reHarnessActiveCaseId = writable('')
export const reHarnessRunsList = writable([])

export const agentSkills = derived(reSkills, ($skills) =>
  (Array.isArray($skills) ? $skills : []).filter(
    (s) => s && s.enabled && (s.role === 'agent' || s.role === 'both'),
  ),
)

export const writeupSkills = derived(reSkills, ($skills) =>
  (Array.isArray($skills) ? $skills : []).filter(
    (s) => s && s.enabled && (s.role === 'writeup' || s.role === 'both'),
  ),
)

// ==================== Normalizers ====================

export function normalizeRESkill(raw) {
  if (!raw || typeof raw !== 'object') return null
  const id = String(raw.id || '').trim()
  if (!id) return null
  const category = SKILL_CATEGORIES.includes(raw.category) ? raw.category : 'strategy'
  const role = SKILL_ROLES.includes(raw.role) ? raw.role : 'agent'
  const outputFormat = WRITEUP_FORMATS.includes(raw.output_format)
    ? raw.output_format
    : role === 'writeup'
      ? 'markdown'
      : ''

  return {
    id,
    name: String(raw.name || id).trim(),
    category,
    role,
    output_format: outputFormat,
    description: typeof raw.description === 'string' ? raw.description : '',
    tags: Array.isArray(raw.tags)
      ? raw.tags.map((tag) => String(tag || '').trim()).filter(Boolean)
      : [],
    prompt_body: typeof raw.prompt_body === 'string' ? raw.prompt_body : '',
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : true,
    builtin: Boolean(raw.builtin),
    customized: Boolean(raw.customized),
    source_path: typeof raw.source_path === 'string' ? raw.source_path : '',
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
  }
}

export function normalizeLocalCandidate(raw) {
  if (!raw || typeof raw !== 'object') return null
  const path = String(raw.path || '').trim()
  if (!path) return null
  return {
    id: String(raw.id || '').trim(),
    name: String(raw.name || raw.id || path).trim(),
    description: typeof raw.description === 'string' ? raw.description : '',
    source_dir: typeof raw.source_dir === 'string' ? raw.source_dir : '',
    path,
    already_imported: Boolean(raw.already_imported),
  }
}

export function normalizeAgentStep(raw, fallbackIndex = 1) {
  if (!raw || typeof raw !== 'object') return null
  return {
    index: Number.isFinite(Number(raw.index)) ? Number(raw.index) : fallbackIndex,
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'completed',
    thinking: typeof raw.thinking === 'string' ? raw.thinking : '',
    plan: typeof raw.plan === 'string' ? raw.plan : '',
    tool: typeof raw.tool === 'string' ? raw.tool : '',
    tool_args: raw.tool_args && typeof raw.tool_args === 'object' ? raw.tool_args : null,
    output: typeof raw.output === 'string' ? raw.output : '',
    error: typeof raw.error === 'string' ? raw.error : '',
    duration_ms: Number.isFinite(Number(raw.duration_ms)) ? Number(raw.duration_ms) : 0,
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens)) ? Number(raw.completion_tokens) : 0,
    cached: Boolean(raw.cached),
  }
}

export function normalizeHarnessTrial(raw) {
  if (!raw || typeof raw !== 'object') return null
  const steps = Array.isArray(raw.steps)
    ? raw.steps.map((s, idx) => normalizeAgentStep(s, idx + 1)).filter(Boolean)
    : []
  const promptTokens = Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0
  const completionTokens = Number.isFinite(Number(raw.completion_tokens)) ? Number(raw.completion_tokens) : 0
  const totalTokens = Number.isFinite(Number(raw.total_tokens))
    ? Number(raw.total_tokens)
    : promptTokens + completionTokens

  return {
    profile_id: String(raw.profile_id || '').trim(),
    profile_name: typeof raw.profile_name === 'string' ? raw.profile_name : '',
    provider: typeof raw.provider === 'string' ? raw.provider : '',
    model: typeof raw.model === 'string' ? raw.model : '',
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'pending',
    steps,
    conclusion: typeof raw.conclusion === 'string' ? raw.conclusion : '',
    key_findings: Array.isArray(raw.key_findings)
      ? raw.key_findings.map((f) => String(f || '').trim()).filter(Boolean)
      : [],
    verdict: typeof raw.verdict === 'string' ? raw.verdict : '',
    confidence: Number.isFinite(Number(raw.confidence)) ? Number(raw.confidence) : 0,
    prompt_tokens: promptTokens,
    completion_tokens: completionTokens,
    total_tokens: totalTokens,
    elapsed_ms: Number.isFinite(Number(raw.elapsed_ms)) ? Number(raw.elapsed_ms) : 0,
    error: typeof raw.error === 'string' ? raw.error : '',
    started_at: typeof raw.started_at === 'string' ? raw.started_at : '',
    completed_at: typeof raw.completed_at === 'string' ? raw.completed_at : '',
  }
}

export function normalizeHarnessConsensus(raw) {
  if (!raw || typeof raw !== 'object') return null
  const modelComparison = {}
  if (raw.model_comparison && typeof raw.model_comparison === 'object') {
    for (const [k, v] of Object.entries(raw.model_comparison)) {
      const cleanKey = String(k || '').trim()
      if (cleanKey && v !== undefined && v !== null) {
        modelComparison[cleanKey] = String(v)
      }
    }
  }
  return {
    executive_summary: typeof raw.executive_summary === 'string' ? raw.executive_summary : '',
    agreed_findings: Array.isArray(raw.agreed_findings)
      ? raw.agreed_findings.map((s) => String(s || '').trim()).filter(Boolean)
      : [],
    divergences: Array.isArray(raw.divergences)
      ? raw.divergences.map((s) => String(s || '').trim()).filter(Boolean)
      : [],
    recommended_next: Array.isArray(raw.recommended_next)
      ? raw.recommended_next.map((s) => String(s || '').trim()).filter(Boolean)
      : [],
    model_comparison: modelComparison,
    overall_verdict: typeof raw.overall_verdict === 'string' ? raw.overall_verdict : '',
    synthesis_model: typeof raw.synthesis_model === 'string' ? raw.synthesis_model : '',
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens)) ? Number(raw.completion_tokens) : 0,
    generated_at: typeof raw.generated_at === 'string' ? raw.generated_at : '',
  }
}

export function normalizeWriteupQuality(raw) {
  if (!raw || typeof raw !== 'object') return null
  const toCount = (val) => {
    const n = Number(val)
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0
  }
  const missing = Array.isArray(raw.missing)
    ? raw.missing.map((item) => String(item || '').trim()).filter(Boolean)
    : []
  return {
    sections: toCount(raw.sections),
    tables: toCount(raw.tables),
    figures: toCount(raw.figures),
    code_blocks: toCount(raw.code_blocks),
    char_count: toCount(raw.char_count),
    has_house_css: Boolean(raw.has_house_css),
    passed: Boolean(raw.passed),
    missing,
  }
}

export function normalizeGeneratedWriteup(raw) {
  if (!raw || typeof raw !== 'object') return null
  const id = String(raw.id || '').trim()
  const content = typeof raw.content === 'string' ? raw.content : ''
  if (!id && !content) return null
  return {
    id: id || `writeup-${Date.now()}`,
    skill_id: typeof raw.skill_id === 'string' ? raw.skill_id : '',
    skill_name: typeof raw.skill_name === 'string' ? raw.skill_name : '',
    format: raw.format === 'html_arxiv' ? 'html_arxiv' : 'markdown',
    title: typeof raw.title === 'string' ? raw.title : '',
    content,
    saved_path: typeof raw.saved_path === 'string' ? raw.saved_path : '',
    model: typeof raw.model === 'string' ? raw.model : '',
    prompt_tokens: Number.isFinite(Number(raw.prompt_tokens)) ? Number(raw.prompt_tokens) : 0,
    completion_tokens: Number.isFinite(Number(raw.completion_tokens)) ? Number(raw.completion_tokens) : 0,
    created_at: typeof raw.created_at === 'string' ? raw.created_at : '',
    quality: raw.quality ? normalizeWriteupQuality(raw.quality) : null,
  }
}

// ==================== Writeup Quality Fallback (Zero Raw HTML) ====================

/**
 * Client-side structural quality fallback for older cached writeups lacking `writeup.quality`.
 */
export function computeFallbackWriteupQuality(writeup) {
  if (!writeup || typeof writeup !== 'object') return null
  const content = String(writeup.content || '')
  const format = writeup.format === 'html_arxiv' ? 'html_arxiv' : 'markdown'
  const charCount = content.length
  const missing = []

  if (format === 'html_arxiv') {
    const sections = (content.match(/<h2\b/gi) || []).length
    const tables = (content.match(/<table\b/gi) || []).length
    const figures = Math.max(
      (content.match(/<figure\b/gi) || []).length,
      (content.match(/<svg\b/gi) || []).length,
    )
    const codeBlocks = (content.match(/<pre\b/gi) || []).length
    const hasHouseCss =
      /<style\b/i.test(content) && (/font-family/i.test(content) || /border-collapse/i.test(content))

    if (sections < 4) missing.push('sections')
    if (tables < 1) missing.push('tables')
    if (figures < 1) missing.push('figures')
    if (codeBlocks < 1) missing.push('code_blocks')
    if (!hasHouseCss) missing.push('house_css')
    if (charCount < 3000) missing.push('length')

    return {
      sections,
      tables,
      figures,
      code_blocks: codeBlocks,
      char_count: charCount,
      has_house_css: hasHouseCss,
      passed: missing.length === 0,
      missing,
      estimated: true,
    }
  }

  const blocks = parseMarkdownBlocks(content)
  let sections = 0
  let tables = 0
  let figures = 0
  let codeBlocks = 0

  for (const b of blocks) {
    if (b.type === 'heading' && b.level === 2) sections++
    else if (b.type === 'table') tables++
    else if (b.type === 'mermaid') {
      figures++
      codeBlocks++
    } else if (b.type === 'code') {
      codeBlocks++
    }
  }
  const imgCount = (content.match(/!\[[^\]]*\]\([^)]+\)/g) || []).length
  figures += imgCount

  if (sections < 4) missing.push('sections')
  if (tables < 1) missing.push('tables')
  if (codeBlocks < 1) missing.push('code_blocks')
  if (charCount < 2000) missing.push('length')

  return {
    sections,
    tables,
    figures,
    code_blocks: codeBlocks,
    char_count: charCount,
    has_house_css: false,
    passed: missing.length === 0,
    missing,
    estimated: true,
  }
}

export function normalizeHarnessRun(raw) {
  if (!raw || typeof raw !== 'object') return null
  const trials = Array.isArray(raw.trials)
    ? raw.trials.map(normalizeHarnessTrial).filter(Boolean)
    : []
  const writeups = Array.isArray(raw.writeups)
    ? raw.writeups.map(normalizeGeneratedWriteup).filter(Boolean)
    : []
  const consensus = raw.consensus ? normalizeHarnessConsensus(raw.consensus) : null

  const hasData = Boolean(
    raw.id ||
    raw.goal ||
    trials.length > 0 ||
    consensus ||
    writeups.length > 0 ||
    raw.last_error ||
    (raw.status && raw.status !== 'idle'),
  )
  if (!hasData) return null

  const promptTokens = Number.isFinite(Number(raw.total_prompt_tokens))
    ? Number(raw.total_prompt_tokens)
    : 0
  const completionTokens = Number.isFinite(Number(raw.total_completion_tokens))
    ? Number(raw.total_completion_tokens)
    : 0
  const totalTokens = Number.isFinite(Number(raw.total_tokens))
    ? Number(raw.total_tokens)
    : promptTokens + completionTokens

  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    case_id: typeof raw.case_id === 'string' ? raw.case_id : '',
    case_name: typeof raw.case_name === 'string' ? raw.case_name : '',
    goal: typeof raw.goal === 'string' ? raw.goal : '',
    target_apk: typeof raw.target_apk === 'string' ? raw.target_apk : '',
    package_name: typeof raw.package_name === 'string' ? raw.package_name : '',
    target_so: typeof raw.target_so === 'string' ? raw.target_so : '',
    device_serial: typeof raw.device_serial === 'string' ? raw.device_serial : '',
    profile_ids: Array.isArray(raw.profile_ids)
      ? raw.profile_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    skill_ids: Array.isArray(raw.skill_ids)
      ? raw.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    writeup_skill_id: typeof raw.writeup_skill_id === 'string' ? raw.writeup_skill_id : '',
    synthesis_profile_id: typeof raw.synthesis_profile_id === 'string' ? raw.synthesis_profile_id : '',
    max_steps_per_model: Number.isFinite(Number(raw.max_steps_per_model))
      ? Number(raw.max_steps_per_model)
      : 15,
    parallel: Boolean(raw.parallel),
    status: typeof raw.status === 'string' && raw.status ? raw.status : 'idle',
    trials,
    consensus,
    writeups,
    total_prompt_tokens: promptTokens,
    total_completion_tokens: completionTokens,
    total_tokens: totalTokens,
    elapsed_ms: Number.isFinite(Number(raw.elapsed_ms)) ? Number(raw.elapsed_ms) : 0,
    last_error: typeof raw.last_error === 'string' ? raw.last_error : '',
    created_at: typeof raw.created_at === 'string' ? raw.created_at : '',
    updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : '',
  }
}

const ACTIVE_RUN_STATUSES = new Set(['running', 'synthesizing', 'writing'])

function syncActiveWriteup(run) {
  const list = Array.isArray(run?.writeups) ? run.writeups : []
  if (list.length === 0) {
    reHarnessActiveWriteupId.set('')
    return
  }
  const currentId = get(reHarnessActiveWriteupId)
  if (!currentId || !list.some((w) => w.id === currentId)) {
    reHarnessActiveWriteupId.set(list[list.length - 1].id)
  }
}

function syncRunStatus(run) {
  if (!run) {
    reHarnessRunning.set(false)
    reHarnessPhase.set('')
    reHarnessLiveMessage.set('')
    reHarnessActiveWriteupId.set('')
    return
  }
  const active = ACTIVE_RUN_STATUSES.has(run.status)
  reHarnessRunning.set(active)
  reHarnessPhase.set(run.status === 'idle' ? '' : run.status)
  if (!active) {
    reHarnessLiveMessage.set('')
  }
  syncActiveWriteup(run)
}

// ==================== RE Skills Helpers ====================

let skillsRefreshGen = 0

export async function refreshRESkills() {
  const gen = ++skillsRefreshGen
  const api = appApi()
  if (!api?.ListRESkills) {
    return get(reSkills)
  }

  reSkillsLoading.set(true)
  try {
    const raw = await api.ListRESkills()
    if (gen !== skillsRefreshGen) return get(reSkills)
    const list = Array.isArray(raw) ? raw.map(normalizeRESkill).filter(Boolean) : []
    reSkills.set(list)

    // Prune any persisted selected skill IDs that no longer exist
    const validIds = new Set(list.map((s) => s.id))
    selectedAgentSkillIds.update((prev) => {
      const next = (Array.isArray(prev) ? prev : []).filter((id) => validIds.has(id))
      return next.length === (prev?.length || 0) ? prev : next
    })
    return list
  } catch (err) {
    if (gen === skillsRefreshGen) {
      console.error('[reHarnessState] refreshRESkills failed:', err)
    }
    return get(reSkills)
  } finally {
    if (gen === skillsRefreshGen) {
      reSkillsLoading.set(false)
    }
  }
}

export async function saveRESkill(skill) {
  const api = appApi()
  if (!api?.UpsertRESkill) {
    throw new Error(translate('reHarness.skills.toast.backendUnavailable'))
  }
  const saved = await api.UpsertRESkill(skill)
  await refreshRESkills()
  return normalizeRESkill(saved) || saved
}

export async function deleteRESkill(id) {
  const api = appApi()
  if (!api?.DeleteRESkill) {
    throw new Error(translate('reHarness.skills.toast.backendUnavailable'))
  }
  const cleanId = String(id || '').trim()
  await api.DeleteRESkill(cleanId)
  await refreshRESkills()
}

export async function discoverLocalSkills() {
  const api = appApi()
  if (!api?.DiscoverLocalRESkills) {
    throw new Error(translate('reHarness.skills.toast.backendUnavailable'))
  }
  const raw = await api.DiscoverLocalRESkills()
  const list = Array.isArray(raw) ? raw.map(normalizeLocalCandidate).filter(Boolean) : []
  localSkillCandidates.set(list)
  return list
}

export async function importLocalSkill(path, category = '', role = '') {
  const api = appApi()
  if (!api?.ImportLocalRESkill) {
    throw new Error(translate('reHarness.skills.toast.backendUnavailable'))
  }
  const cleanPath = String(path || '').trim()
  const imported = await api.ImportLocalRESkill(
    cleanPath,
    String(category || '').trim(),
    String(role || '').trim(),
  )
  const norm = normalizeRESkill(imported)
  await refreshRESkills()
  localSkillCandidates.update((list) =>
    (Array.isArray(list) ? list : []).map((c) =>
      c.path === cleanPath || (norm && c.id && c.id === norm.id)
        ? { ...c, already_imported: true }
        : c,
    ),
  )
  return norm || imported
}

export function toggleSelectedAgentSkill(id) {
  const cleanId = String(id || '').trim()
  if (!cleanId) return
  selectedAgentSkillIds.update((prev) => {
    const arr = Array.isArray(prev) ? prev : []
    return arr.includes(cleanId) ? arr.filter((x) => x !== cleanId) : [...arr, cleanId]
  })
}

export function setSelectedAgentSkillIds(ids) {
  const clean = Array.isArray(ids)
    ? [...new Set(ids.map((id) => String(id || '').trim()).filter(Boolean))]
    : []
  selectedAgentSkillIds.set(clean)
}

// ==================== Multi-Model RE Harness Helpers ====================

let loadRunGen = 0

export async function loadREHarnessRun(caseId = '') {
  const gen = ++loadRunGen
  const targetId = resolveCaseId(caseId)
  const prevId = get(reHarnessActiveCaseId)
  reHarnessActiveCaseId.set(targetId)

  if (prevId !== targetId) {
    reHarnessRun.set(null)
    syncRunStatus(null)
  }

  const api = appApi()
  if (!api?.GetREHarnessRun) {
    return get(reHarnessRun)
  }

  try {
    const raw = await api.GetREHarnessRun(targetId)
    if (gen !== loadRunGen) return get(reHarnessRun)
    const normalized = normalizeHarnessRun(raw)
    reHarnessRun.set(normalized)
    syncRunStatus(normalized)
    return normalized
  } catch (err) {
    if (gen === loadRunGen) {
      console.error('[reHarnessState] loadREHarnessRun failed:', err)
    }
    return get(reHarnessRun)
  }
}

export async function listREHarnessRuns() {
  const api = appApi()
  if (!api?.ListREHarnessRuns) return []
  try {
    const raw = await api.ListREHarnessRuns()
    const list = Array.isArray(raw) ? raw.map(normalizeHarnessRun).filter(Boolean) : []
    reHarnessRunsList.set(list)
    return list
  } catch (err) {
    console.error('[reHarnessState] listREHarnessRuns failed:', err)
    return []
  }
}

/**
 * Inspect a historical harness run in the panel without mutating the active RE case.
 */
export function selectHistoricalHarnessRun(runItem) {
  const normalized = normalizeHarnessRun(runItem)
  if (!normalized) return null
  ++loadRunGen
  reHarnessActiveCaseId.set(String(normalized.case_id || '').trim())
  reHarnessRun.set(normalized)
  syncRunStatus(normalized)
  return normalized
}

const COMMON_HTML_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '-',
  mdash: '--',
  hellip: '...',
  rarr: '->',
  larr: '<-',
  harr: '<->',
  times: 'x',
  middot: '.',
  bull: '-',
  copy: '(c)',
}

function decodeHtmlEntitiesFallback(text) {
  return String(text || '').replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (match, ent) => {
    if (ent.startsWith('#x') || ent.startsWith('#X')) {
      const cp = Number.parseInt(ent.slice(2), 16)
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match
    }
    if (ent.startsWith('#')) {
      const cp = Number.parseInt(ent.slice(1), 10)
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match
    }
    const key = ent.toLowerCase()
    return Object.prototype.hasOwnProperty.call(COMMON_HTML_ENTITIES, key)
      ? COMMON_HTML_ENTITIES[key]
      : match
  })
}

function serializeHtmlNodeToMarkdown(node) {
  if (!node) return ''
  if (node.nodeType === 3) {
    return String(node.nodeValue || '')
  }
  if (node.nodeType !== 1) return ''
  const tag = String(node.tagName || '').toLowerCase()
  if (tag === 'style' || tag === 'script' || tag === 'noscript' || tag === 'head' || tag === 'svg') {
    return ''
  }
  if (tag === 'br') return '\n'
  if (tag === 'hr') return '\n\n---\n\n'
  if (tag === 'pre') {
    const code = String(node.textContent || '').replace(/\r\n/g, '\n').trimEnd()
    return code ? `\n\n\`\`\`\n${code}\n\`\`\`\n\n` : ''
  }
  if (tag === 'code') {
    const inline = String(node.textContent || '').trim()
    return inline ? `\`${inline}\`` : ''
  }
  if (tag === 'tr') {
    const cells = Array.from(node.children || [])
      .filter((ch) => {
        const ct = String(ch.tagName || '').toLowerCase()
        return ct === 'th' || ct === 'td'
      })
      .map((ch) => String(ch.textContent || '').replace(/\s+/g, ' ').trim())
    return cells.length > 0 ? `\n| ${cells.join(' | ')} |` : ''
  }
  const inner = Array.from(node.childNodes || [])
    .map(serializeHtmlNodeToMarkdown)
    .join('')
  if (/^h[1-6]$/.test(tag)) {
    const level = Number(tag[1]) || 2
    const clean = inner.replace(/\s+/g, ' ').trim()
    return clean ? `\n\n${'#'.repeat(level)} ${clean}\n\n` : ''
  }
  if (tag === 'li') {
    const clean = inner.replace(/\s+/g, ' ').trim()
    return clean ? `\n- ${clean}` : ''
  }
  if (tag === 'p' || tag === 'div' || tag === 'section' || tag === 'article' || tag === 'blockquote' || tag === 'table' || tag === 'ul' || tag === 'ol' || tag === 'figcaption') {
    const clean = inner.trim()
    return clean ? `\n\n${clean}\n\n` : ''
  }
  return inner
}

/**
 * Convert an arXiv HTML writeup cleanly into readable Markdown/plain text with
 * zero residual tags or undecoded entities (inert DOMParser + pure fallback).
 */
export function htmlToMarkdownText(rawHtml) {
  const src = String(rawHtml || '')
  if (!src.trim()) return ''

  try {
    if (typeof DOMParser !== 'undefined') {
      const parser = new DOMParser()
      const doc = parser.parseFromString(src, 'text/html')
      if (doc?.body) {
        const md = serializeHtmlNodeToMarkdown(doc.body)
          .replace(/\r\n/g, '\n')
          .replace(/[ \t]+\n/g, '\n')
          .replace(/\n{3,}/g, '\n\n')
          .trim()
        if (md) return md
      }
    }
  } catch (_) {}

  // Pure fallback when DOMParser is unavailable
  let text = src
    .replace(/\r\n/g, '\n')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<head\b[^>]*>[\s\S]*?<\/head>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|section|article|blockquote|pre|table|ul|ol|h[1-6])>/gi, '\n\n')
    .replace(/<\/(?:tr|li)>/gi, '\n')
    .replace(/<\/(?:td|th)>/gi, ' | ')
    .replace(/<[^>]+>/g, '')

  text = decodeHtmlEntitiesFallback(text)
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
  return text
}

export async function startREHarness(req = {}) {
  const api = appApi()
  if (!api?.StartREHarness) {
    throw new Error(translate('reHarness.harness.toast.backendUnavailable'))
  }

  const activeCase = get(activeRECase)
  const caseId = resolveCaseId(req.case_id)
  reHarnessActiveCaseId.set(caseId)

  const payload = {
    case_id: caseId,
    case_name: String(req.case_name ?? activeCase?.name ?? '').trim(),
    goal: String(req.goal || '').trim(),
    target_apk: String(req.target_apk ?? activeCase?.target_apk ?? '').trim(),
    package_name: String(req.package_name ?? activeCase?.package_name ?? '').trim(),
    target_so: String(req.target_so ?? activeCase?.target_so ?? '').trim(),
    device_serial: String(req.device_serial || '').trim(),
    profile_ids: Array.isArray(req.profile_ids)
      ? req.profile_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    skill_ids: Array.isArray(req.skill_ids)
      ? req.skill_ids.map((id) => String(id || '').trim()).filter(Boolean)
      : [],
    writeup_skill_id: String(req.writeup_skill_id || '').trim(),
    synthesis_profile_id: String(req.synthesis_profile_id || '').trim(),
    max_steps_per_model: Number.isFinite(Number(req.max_steps_per_model))
      ? Number(req.max_steps_per_model)
      : 15,
    parallel: Boolean(req.parallel),
    auto_writeup: Boolean(req.auto_writeup),
    locale: String(req.locale || get(locale) || 'en').trim(),
  }

  reHarnessRunning.set(true)
  reHarnessPhase.set('started')
  reHarnessLiveMessage.set(translate('reHarness.harness.live.workingFallback'))

  try {
    const raw = await api.StartREHarness(payload)
    const normalized = normalizeHarnessRun(raw)
    if (normalized) {
      reHarnessRun.set(normalized)
      syncRunStatus(normalized)
    } else {
      reHarnessRunning.set(false)
    }
    return normalized
  } catch (err) {
    reHarnessRunning.set(false)
    reHarnessPhase.set('error')
    throw err
  }
}

export async function cancelREHarness(caseId = '') {
  const api = appApi()
  if (!api?.CancelREHarness) {
    throw new Error(translate('reHarness.harness.toast.backendUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  return Boolean(await api.CancelREHarness(targetId))
}

export async function clearREHarnessRun(caseId = '') {
  const api = appApi()
  if (!api?.ClearREHarnessRun) {
    throw new Error(translate('reHarness.harness.toast.backendUnavailable'))
  }
  const targetId = resolveCaseId(caseId)
  await api.ClearREHarnessRun(targetId)
  reHarnessRun.set(null)
  syncRunStatus(null)
}

export async function generateREWriteup(req = {}) {
  const api = appApi()
  if (!api?.GenerateREWriteup) {
    throw new Error(translate('reHarness.harness.toast.backendUnavailable'))
  }

  const activeCase = get(activeRECase)
  const caseId = resolveCaseId(req.case_id)
  const payload = {
    case_id: caseId,
    case_name: String(req.case_name ?? activeCase?.name ?? '').trim(),
    skill_id: String(req.skill_id || '').trim(),
    profile_id: String(req.profile_id || '').trim(),
    author: String(req.author || '0xAF').trim() || '0xAF',
    locale: String(req.locale || get(locale) || 'en').trim(),
    additional_notes: String(req.additional_notes || '').trim(),
    save_to_disk: typeof req.save_to_disk === 'boolean' ? req.save_to_disk : true,
    redact_secrets: typeof req.redact_secrets === 'boolean' ? req.redact_secrets : true,
  }

  const raw = await api.GenerateREWriteup(payload)
  const writeup = normalizeGeneratedWriteup(raw)

  if (writeup) {
    reHarnessRun.update((prev) => {
      const base = prev || {
        id: '',
        case_id: caseId,
        case_name: payload.case_name,
        goal: '',
        target_apk: activeCase?.target_apk || '',
        package_name: activeCase?.package_name || '',
        target_so: activeCase?.target_so || '',
        device_serial: '',
        profile_ids: [],
        skill_ids: [],
        writeup_skill_id: payload.skill_id,
        synthesis_profile_id: '',
        max_steps_per_model: 15,
        parallel: false,
        status: 'completed',
        trials: [],
        consensus: null,
        writeups: [],
        total_prompt_tokens: 0,
        total_completion_tokens: 0,
        total_tokens: 0,
        elapsed_ms: 0,
        last_error: '',
        created_at: writeup.created_at,
        updated_at: writeup.created_at,
      }
      const existing = Array.isArray(base.writeups) ? base.writeups : []
      const filtered = existing.filter((w) => w.id !== writeup.id)
      return {
        ...base,
        writeups: [...filtered, writeup].slice(-10),
        updated_at: writeup.created_at || base.updated_at,
      }
    })
    reHarnessActiveWriteupId.set(writeup.id)
  }

  return writeup
}

export async function deleteREWriteup(caseId = '', writeupId = '') {
  const api = appApi()
  if (!api?.DeleteREWriteup) {
    throw new Error(translate('reHarness.harness.toast.backendUnavailable'))
  }
  const targetCaseId = resolveCaseId(caseId)
  const cleanWriteupId = String(writeupId || '').trim()
  if (!cleanWriteupId) {
    throw new Error('writeupId is required')
  }

  const prevRun = get(reHarnessRun)
  const prevWriteups = Array.isArray(prevRun?.writeups) ? prevRun.writeups : []
  const deletedIdx = prevWriteups.findIndex((w) => w.id === cleanWriteupId)
  const wasActive = get(reHarnessActiveWriteupId) === cleanWriteupId

  const raw = await api.DeleteREWriteup(targetCaseId, cleanWriteupId)
  const normalized = normalizeHarnessRun(raw)
  reHarnessRun.set(normalized)

  if (!normalized || normalized.writeups.length === 0) {
    syncRunStatus(normalized)
    reHarnessActiveWriteupId.set('')
    return normalized
  }

  if (wasActive) {
    const remaining = normalized.writeups
    let nextSelected = remaining[remaining.length - 1]
    if (deletedIdx >= 0) {
      if (deletedIdx - 1 >= 0 && remaining[deletedIdx - 1]) {
        nextSelected = remaining[deletedIdx - 1]
      } else if (remaining[deletedIdx]) {
        nextSelected = remaining[deletedIdx]
      }
    }
    reHarnessActiveWriteupId.set(nextSelected ? nextSelected.id : '')
  }

  syncRunStatus(normalized)
  return normalized
}

/**
 * Apply a live `ai:harness` Wails event into reactive stores.
 * Event payload: { run_id, case_id, phase, profile_id, model, step_index, message, step, run, timestamp }
 */
export function applyHarnessEvent(ev) {
  if (!ev || typeof ev !== 'object') return

  const evCaseId = String(ev.case_id || '').trim()
  const activeId = String(get(reHarnessActiveCaseId) || get(activeRECase)?.id || '').trim()
  const currentRun = get(reHarnessRun)
  const runCaseId = String(currentRun?.case_id || '').trim()

  if (evCaseId && activeId && evCaseId !== activeId && runCaseId && runCaseId !== evCaseId) {
    return
  }

  const phase = typeof ev.phase === 'string' ? ev.phase : ''
  if (phase) {
    reHarnessPhase.set(phase)
  }
  if (typeof ev.message === 'string') {
    reHarnessLiveMessage.set(ev.message)
  }

  if (ev.run && typeof ev.run === 'object') {
    const prevWriteupCount = Array.isArray(currentRun?.writeups) ? currentRun.writeups.length : 0
    const normalized = normalizeHarnessRun(ev.run)
    if (normalized) {
      reHarnessRun.set(normalized)
      if (normalized.writeups.length > prevWriteupCount && normalized.writeups.length > 0) {
        reHarnessActiveWriteupId.set(normalized.writeups[normalized.writeups.length - 1].id)
      } else {
        syncActiveWriteup(normalized)
      }
    }
  } else if (ev.step && typeof ev.step === 'object' && ev.profile_id) {
    const normStep = normalizeAgentStep(ev.step, Number(ev.step_index) || 1)
    if (normStep) {
      const targetProfileId = String(ev.profile_id).trim()
      reHarnessRun.update((prev) => {
        if (!prev) return prev
        const nextTrials = (Array.isArray(prev.trials) ? prev.trials : []).map((trial) => {
          if (trial.profile_id !== targetProfileId) return trial
          const nextSteps = Array.isArray(trial.steps) ? [...trial.steps] : []
          const idx = nextSteps.findIndex((s) => s.index === normStep.index)
          if (idx >= 0) {
            nextSteps[idx] = normStep
          } else {
            nextSteps.push(normStep)
          }
          const sumIn = nextSteps.reduce((acc, s) => acc + (Number(s?.prompt_tokens) || 0), 0)
          const sumOut = nextSteps.reduce((acc, s) => acc + (Number(s?.completion_tokens) || 0), 0)
          const promptTokens = Math.max(Number(trial.prompt_tokens) || 0, sumIn)
          const completionTokens = Math.max(Number(trial.completion_tokens) || 0, sumOut)
          return {
            ...trial,
            status: trial.status === 'pending' ? 'running' : trial.status,
            steps: nextSteps,
            prompt_tokens: promptTokens,
            completion_tokens: completionTokens,
            total_tokens: Math.max(Number(trial.total_tokens) || 0, promptTokens + completionTokens),
          }
        })
        return {
          ...prev,
          trials: nextTrials,
          updated_at: ev.timestamp || prev.updated_at,
        }
      })
    }
  }

  const terminalPhases = new Set(['completed', 'cancelled', 'error'])
  const activePhases = new Set([
    'started',
    'trial_started',
    'trial_step',
    'trial_done',
    'synthesizing',
    'writing',
  ])
  const runStatus = ev.run?.status

  if (terminalPhases.has(phase) || (runStatus && !ACTIVE_RUN_STATUSES.has(runStatus))) {
    reHarnessRunning.set(false)
    if (phase === 'completed') {
      reHarnessLiveMessage.set('')
    }
  } else if (activePhases.has(phase) || ACTIVE_RUN_STATUSES.has(runStatus)) {
    reHarnessRunning.set(true)
  }
}
