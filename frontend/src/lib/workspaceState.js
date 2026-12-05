import { writable, get } from 'svelte/store'
import './locales/workspace.js'
import { translate } from './i18n.js'
import { refreshRECases } from './notebookState.js'
import { refreshPipelineSnapshot } from './pipelineState.js'
import { registerPrivacyKnownDirs } from './privacyState.js'

export const WORKSPACE_MILESTONE_KEYS = [
  'static_mapped',
  'dynamic_captured',
  'algo_reproduced',
  'parity_verified',
  'service_deployed',
]

export const WORKSPACE_FILE_CATEGORIES = [
  'all',
  'scripts',
  'evidence',
  'archive',
  'deploy',
  'reports',
  'root',
]

const VALID_SWARM_STATUSES = new Set(['idle', 'running', 'paused', 'completed', 'error'])
const KNOWN_FILE_CATEGORIES = new Set(['scripts', 'evidence', 'archive', 'deploy', 'reports', 'root'])

export const WS_SCOPE_FLOWS_STORAGE_KEY = 'cap.ui.wsScopeFlows'
export const WS_SCOPE_GATEWAY_STORAGE_KEY = 'cap.ui.wsScopeGateway'
export const WS_TERM_CWD_STORAGE_KEY = 'cap.ui.wsTermCwd'

function readPersistedBool(key, defaultValue) {
  try {
    if (typeof localStorage === 'undefined') return defaultValue
    const raw = localStorage.getItem(key)
    if (raw === null || raw === undefined) return defaultValue
    const clean = String(raw).trim().toLowerCase()
    if (clean === '1' || clean === 'true') return true
    if (clean === '0' || clean === 'false') return false
    return defaultValue
  } catch (_) {
    return defaultValue
  }
}

function writePersistedBool(key, value) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, value ? '1' : '0')
    }
  } catch (_) {}
}

function createPersistedBoolStore(key, defaultValue) {
  const inner = writable(readPersistedBool(key, defaultValue))
  return {
    subscribe: inner.subscribe,
    set(value) {
      const next = Boolean(value)
      writePersistedBool(key, next)
      inner.set(next)
    },
    update(updater) {
      inner.update((prev) => {
        const next = Boolean(updater(prev))
        writePersistedBool(key, next)
        return next
      })
    },
  }
}

export const workspacesList = writable([])
export const activeWorkspace = writable(null)

function syncPrivacyWorkspaceDirs(list, active) {
  const dirs = []
  if (Array.isArray(list)) {
    for (const ws of list) {
      if (ws?.workspace_dir) dirs.push(ws.workspace_dir)
    }
  }
  if (active?.workspace_dir) dirs.push(active.workspace_dir)
  registerPrivacyKnownDirs(dirs)
}

workspacesList.subscribe((list) => {
  syncPrivacyWorkspaceDirs(list, get(activeWorkspace))
})
activeWorkspace.subscribe((active) => {
  syncPrivacyWorkspaceDirs(get(workspacesList), active)
})
export const workspacesLoading = writable(false)
export const workspaceFiles = writable({
  workspace_dir: '',
  entries: [],
  stats: {
    total_files: 0,
    total_bytes: 0,
    script_count: 0,
    archive_count: 0,
    deploy_count: 0,
    report_count: 0,
    exists: false,
  },
})
export const workspaceFilesLoading = writable(false)

export const workspaceScopeFlows = createPersistedBoolStore(WS_SCOPE_FLOWS_STORAGE_KEY, true)
export const workspaceScopeGateway = createPersistedBoolStore(WS_SCOPE_GATEWAY_STORAGE_KEY, false)
export const workspaceTerminalUseCwd = createPersistedBoolStore(WS_TERM_CWD_STORAGE_KEY, true)
export const workspaceCreateModalOpen = writable(false)

let listGen = 0
let filesGen = 0
const syncCallbacks = new Set()

function appApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

function toNonNegInt(val, fallback = 0) {
  const n = Number(val)
  if (!Number.isFinite(n) || n < 0) return fallback
  return Math.floor(n)
}

function clampPct(val, fallback = 0) {
  const n = Number(val)
  if (!Number.isFinite(n)) return fallback
  return Math.max(0, Math.min(100, Math.round(n)))
}

function normalizeStringList(raw) {
  if (!raw) return []
  const arr = Array.isArray(raw) ? raw : String(raw).split(/[,;\n\r]+/)
  const seen = new Set()
  const out = []
  for (const item of arr) {
    const clean = String(item || '').trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
  }
  return out
}

export function parseScopedDomains(input) {
  if (!input) return []
  const rawItems = Array.isArray(input) ? input : String(input).split(/[,;\n\r\s]+/)
  const seen = new Set()
  const domains = []
  for (const raw of rawItems) {
    let clean = String(raw || '').trim()
    if (!clean) continue
    clean = clean.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase()
    if (!clean || seen.has(clean)) continue
    seen.add(clean)
    domains.push(clean)
  }
  return domains
}

export function apkBasename(path) {
  const clean = String(path || '').trim()
  if (!clean) return ''
  const parts = clean.split(/[\\/]/).filter(Boolean)
  return parts.length > 0 ? parts[parts.length - 1] : clean
}

export function shortenWorkspacePath(rawPath, maxLen = 44) {
  const clean = String(rawPath || '').trim()
  if (!clean) return ''
  let display = clean
    .replace(/^\/Users\/[^/]+(?=\/|$)/, '~')
    .replace(/^\/home\/[^/]+(?=\/|$)/, '~')
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/, '~')

  if (display.length <= maxLen) return display
  const sep = display.includes('\\') && !display.includes('/') ? '\\' : '/'
  const parts = display.split(sep).filter(Boolean)
  if (parts.length <= 2) {
    return `${display.slice(0, Math.max(8, maxLen - 1))}…`
  }
  const head = parts[0] === '~' ? '~' : `${display.startsWith('/') ? '/' : ''}${parts[0]}`
  const tail = parts.slice(-2).join(sep)
  const candidate = `${head}${sep}…${sep}${tail}`
  if (candidate.length <= maxLen) return candidate
  const lastOnly = `${head}${sep}…${sep}${parts[parts.length - 1]}`
  if (lastOnly.length <= maxLen) return lastOnly
  return `…${display.slice(-(maxLen - 1))}`
}

export function normalizeWorkspaceSummary(raw) {
  if (!raw || typeof raw !== 'object') return null

  const rawMilestones = raw.milestones && typeof raw.milestones === 'object' ? raw.milestones : {}
  const milestones = {
    static_mapped: Boolean(rawMilestones.static_mapped),
    dynamic_captured: Boolean(rawMilestones.dynamic_captured),
    algo_reproduced: Boolean(rawMilestones.algo_reproduced),
    parity_verified: Boolean(rawMilestones.parity_verified),
    service_deployed: Boolean(rawMilestones.service_deployed),
  }

  const totalMilestones = Math.max(
    1,
    toNonNegInt(raw.total_milestones, WORKSPACE_MILESTONE_KEYS.length) || WORKSPACE_MILESTONE_KEYS.length,
  )
  const computedVerified = WORKSPACE_MILESTONE_KEYS.reduce(
    (acc, key) => acc + (milestones[key] ? 1 : 0),
    0,
  )
  const hasExplicitVerified =
    raw.verified_milestones !== undefined &&
    raw.verified_milestones !== null &&
    Number.isFinite(Number(raw.verified_milestones))
  const verifiedMilestones = hasExplicitVerified
    ? Math.min(totalMilestones, toNonNegInt(raw.verified_milestones, computedVerified))
    : computedVerified

  const hasExplicitPct =
    raw.progress_pct !== undefined &&
    raw.progress_pct !== null &&
    Number.isFinite(Number(raw.progress_pct))
  const progressPct = hasExplicitPct
    ? clampPct(raw.progress_pct, 0)
    : clampPct(Math.round((verifiedMilestones / totalMilestones) * 100), 0)

  const rawSwarmStatus = String(raw.swarm_status || 'idle').trim().toLowerCase()
  const swarmStatus = VALID_SWARM_STATUSES.has(rawSwarmStatus) ? rawSwarmStatus : 'idle'

  const scriptCount = toNonNegInt(raw.script_count, 0)
  const archiveCount = toNonNegInt(raw.archive_count, 0)
  const deployCount = toNonNegInt(raw.deploy_count, 0)
  const reportCount = toNonNegInt(raw.report_count, 0)
  const summedFiles = scriptCount + archiveCount + deployCount + reportCount
  const totalFiles =
    raw.total_files !== undefined && raw.total_files !== null && Number.isFinite(Number(raw.total_files))
      ? toNonNegInt(raw.total_files, summedFiles)
      : summedFiles

  return {
    id: String(raw.id || '').trim(),
    name: String(raw.name || '').trim() || String(raw.id || '').trim() || 'Workspace',
    description: String(raw.description || '').trim(),
    status: String(raw.status || 'active').trim().toLowerCase() || 'active',
    target_apk: String(raw.target_apk || '').trim(),
    package_name: String(raw.package_name || '').trim(),
    target_so: String(raw.target_so || '').trim(),
    workspace_dir: String(raw.workspace_dir || '').trim(),
    is_custom_dir: Boolean(raw.is_custom_dir),
    dir_exists: raw.dir_exists !== undefined ? Boolean(raw.dir_exists) : Boolean(raw.workspace_dir),
    scoped_domains: parseScopedDomains(raw.scoped_domains),
    gateway_route_ids: normalizeStringList(raw.gateway_route_ids),
    active: Boolean(raw.active),
    progress_pct: progressPct,
    verified_milestones: verifiedMilestones,
    total_milestones: totalMilestones,
    milestones,
    swarm_status: swarmStatus,
    pending_blockers: toNonNegInt(raw.pending_blockers, 0),
    audit_score: clampPct(raw.audit_score, 0),
    audit_verdict: String(raw.audit_verdict || '').trim().toLowerCase(),
    fixation_risk_level: String(raw.fixation_risk_level || '').trim().toLowerCase(),
    total_tokens: toNonNegInt(raw.total_tokens, 0),
    script_count: scriptCount,
    archive_count: archiveCount,
    deploy_count: deployCount,
    report_count: reportCount,
    total_files: totalFiles,
    total_bytes: toNonNegInt(raw.total_bytes, 0),
    note_count: toNonNegInt(raw.note_count, 0),
    evidence_count: toNonNegInt(raw.evidence_count, 0),
    created_at: String(raw.created_at || '').trim(),
    updated_at: String(raw.updated_at || '').trim(),
  }
}

function inferCategoryFromPath(relPath) {
  const clean = String(relPath || '').replace(/\\/g, '/').replace(/^\/+/, '')
  const seg = clean.split('/')[0]?.toLowerCase() || ''
  return KNOWN_FILE_CATEGORIES.has(seg) ? seg : 'root'
}

function inferExtFromName(name) {
  const clean = String(name || '').trim()
  const dot = clean.lastIndexOf('.')
  if (dot <= 0 || dot === clean.length - 1) return ''
  return clean.slice(dot).toLowerCase()
}

export function normalizeWorkspaceFileEntry(raw) {
  if (!raw || typeof raw !== 'object') return null
  const relPath = String(raw.rel_path || raw.path || raw.name || '').replace(/\\/g, '/').replace(/^\/+/, '').trim()
  if (!relPath) return null
  const parts = relPath.split('/').filter(Boolean)
  const name = String(raw.name || parts[parts.length - 1] || relPath).trim()
  const rawCat = String(raw.category || '').trim().toLowerCase()
  const category = KNOWN_FILE_CATEGORIES.has(rawCat) ? rawCat : inferCategoryFromPath(relPath)
  const rawExt = String(raw.ext || '').trim().toLowerCase()
  const ext = rawExt ? (rawExt.startsWith('.') ? rawExt : `.${rawExt}`) : inferExtFromName(name)

  return {
    rel_path: relPath,
    name,
    category,
    is_dir: Boolean(raw.is_dir),
    size_bytes: toNonNegInt(raw.size_bytes, 0),
    mod_time: String(raw.mod_time || '').trim(),
    ext,
  }
}

export function normalizeWorkspaceFileStats(raw, entries = []) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const fileEntries = Array.isArray(entries) ? entries.filter((e) => e && !e.is_dir) : []
  const countByCat = (cat) => fileEntries.filter((e) => e.category === cat).length
  const totalBytesFromEntries = fileEntries.reduce((acc, e) => acc + (Number(e.size_bytes) || 0), 0)

  return {
    total_files:
      src.total_files !== undefined && src.total_files !== null && Number.isFinite(Number(src.total_files))
        ? toNonNegInt(src.total_files, fileEntries.length)
        : fileEntries.length,
    total_bytes:
      src.total_bytes !== undefined && src.total_bytes !== null && Number.isFinite(Number(src.total_bytes))
        ? toNonNegInt(src.total_bytes, totalBytesFromEntries)
        : totalBytesFromEntries,
    script_count:
      src.script_count !== undefined && src.script_count !== null && Number.isFinite(Number(src.script_count))
        ? toNonNegInt(src.script_count, countByCat('scripts'))
        : countByCat('scripts'),
    archive_count:
      src.archive_count !== undefined && src.archive_count !== null && Number.isFinite(Number(src.archive_count))
        ? toNonNegInt(src.archive_count, countByCat('archive'))
        : countByCat('archive'),
    deploy_count:
      src.deploy_count !== undefined && src.deploy_count !== null && Number.isFinite(Number(src.deploy_count))
        ? toNonNegInt(src.deploy_count, countByCat('deploy'))
        : countByCat('deploy'),
    report_count:
      src.report_count !== undefined && src.report_count !== null && Number.isFinite(Number(src.report_count))
        ? toNonNegInt(src.report_count, countByCat('reports'))
        : countByCat('reports'),
    exists: src.exists !== undefined ? Boolean(src.exists) : fileEntries.length > 0,
  }
}

export function normalizeWorkspaceFileList(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const entries = (Array.isArray(src.entries) ? src.entries : [])
    .map(normalizeWorkspaceFileEntry)
    .filter(Boolean)
  return {
    workspace_dir: String(src.workspace_dir || '').trim(),
    entries,
    stats: normalizeWorkspaceFileStats(src.stats, entries),
  }
}

export function normalizeWorkspaceFileContent(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const relPath = String(src.rel_path || '').replace(/\\/g, '/').replace(/^\/+/, '').trim()
  const rawCat = String(src.category || '').trim().toLowerCase()
  return {
    rel_path: relPath,
    category: KNOWN_FILE_CATEGORIES.has(rawCat) ? rawCat : inferCategoryFromPath(relPath),
    size_bytes: toNonNegInt(src.size_bytes, 0),
    is_binary: Boolean(src.is_binary),
    truncated: Boolean(src.truncated),
    content: typeof src.content === 'string' ? src.content : '',
    mod_time: String(src.mod_time || '').trim(),
  }
}

export function registerWorkspaceSyncCallback(fn) {
  if (typeof fn !== 'function') return () => {}
  syncCallbacks.add(fn)
  return () => {
    syncCallbacks.delete(fn)
  }
}

async function syncDependentStores(workspace) {
  const caseId = typeof workspace === 'string' ? workspace : workspace?.id || ''
  const jobs = [
    Promise.resolve()
      .then(() => refreshRECases?.())
      .catch(() => null),
    Promise.resolve()
      .then(() => refreshPipelineSnapshot?.(caseId))
      .catch(() => null),
  ]
  for (const cb of syncCallbacks) {
    jobs.push(
      Promise.resolve()
        .then(() => cb(workspace))
        .catch(() => null),
    )
  }
  await Promise.all(jobs)
}

function upsertSummaryInList(summary) {
  if (!summary || !summary.id) return
  workspacesList.update((prev) => {
    const list = Array.isArray(prev) ? prev : []
    const idx = list.findIndex((item) => item.id === summary.id)
    const next = list.map((item) =>
      summary.active && item.id !== summary.id ? { ...item, active: false } : item,
    )
    if (idx >= 0) {
      next[idx] = summary
      return next
    }
    return [summary, ...next]
  })
  if (summary.active) {
    activeWorkspace.set(summary)
  } else {
    const current = get(activeWorkspace)
    if (current && current.id === summary.id) {
      activeWorkspace.set(summary)
    }
  }
}

export async function refreshWorkspaces() {
  const gen = ++listGen
  const api = appApi()
  if (!api?.ListWorkspaces) {
    return { workspaces: get(workspacesList), active: get(activeWorkspace) }
  }

  workspacesLoading.set(true)
  try {
    const rawList = await api.ListWorkspaces()
    if (gen !== listGen) {
      return { workspaces: get(workspacesList), active: get(activeWorkspace) }
    }
    const list = (Array.isArray(rawList) ? rawList : [])
      .map(normalizeWorkspaceSummary)
      .filter(Boolean)

    const prevActiveId = get(activeWorkspace)?.id || ''
    const resolvedActive =
      list.find((w) => w.active) ||
      (prevActiveId ? list.find((w) => w.id === prevActiveId) : null) ||
      list[0] ||
      null

    workspacesList.set(list)
    activeWorkspace.set(resolvedActive)
    return { workspaces: list, active: resolvedActive }
  } finally {
    if (gen === listGen) {
      workspacesLoading.set(false)
    }
  }
}

export async function getWorkspaceSummary(caseId = '') {
  const api = appApi()
  const targetId = String(caseId || get(activeWorkspace)?.id || '').trim()
  if (!targetId || !api?.GetWorkspaceSummary) {
    return null
  }
  const raw = await api.GetWorkspaceSummary(targetId)
  const summary = normalizeWorkspaceSummary(raw)
  if (summary) {
    upsertSummaryInList(summary)
  }
  return summary
}

export async function createWorkspace(req = {}) {
  const api = appApi()
  if (!api?.CreateWorkspace) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }
  const src = req && typeof req === 'object' ? req : {}
  const name = String(src.name || '').trim()
  if (!name) {
    throw new Error(translate('workspace.hub.modal.nameRequired'))
  }

  const payload = {
    name,
    description: String(src.description || '').trim(),
    target_apk: String(src.target_apk || '').trim(),
    package_name: String(src.package_name || '').trim(),
    target_so: String(src.target_so || '').trim(),
    workspace_dir: String(src.workspace_dir || '').trim(),
    scoped_domains: parseScopedDomains(src.scoped_domains),
  }

  const raw = await api.CreateWorkspace(payload)
  const created = normalizeWorkspaceSummary(raw)
  if (created) {
    const activeSummary = { ...created, active: true }
    upsertSummaryInList(activeSummary)
  }
  await refreshWorkspaces().catch(() => null)
  await syncDependentStores(created || '')
  if (created?.id) {
    await refreshWorkspaceFiles(created.id).catch(() => null)
  }
  return created
}

export async function switchWorkspace(caseId, opts = {}) {
  const api = appApi()
  const cleanId = String(caseId || '').trim()
  if (!cleanId) return null
  if (!api?.SwitchWorkspace) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }

  const raw = await api.SwitchWorkspace(cleanId)
  const switched = normalizeWorkspaceSummary(raw)
  if (switched) {
    const activeSummary = { ...switched, active: true }
    upsertSummaryInList(activeSummary)
  }

  await refreshWorkspaces().catch(() => null)
  const finalActive = get(activeWorkspace) || switched
  await syncDependentStores(finalActive || cleanId)
  await refreshWorkspaceFiles(finalActive?.id || cleanId).catch(() => null)

  if (typeof opts?.onSynced === 'function') {
    await Promise.resolve(opts.onSynced(finalActive)).catch(() => null)
  }
  return finalActive
}

export async function updateWorkspaceConfig(req = {}) {
  const api = appApi()
  if (!api?.UpdateWorkspaceConfig) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }
  const src = req && typeof req === 'object' ? req : {}
  const caseId = String(src.case_id || src.id || '').trim()
  if (!caseId) {
    throw new Error('case_id is required')
  }

  const payload = {
    case_id: caseId,
    name: String(src.name || '').trim(),
    description: String(src.description || '').trim(),
    workspace_dir: String(src.workspace_dir || '').trim(),
    scoped_domains: parseScopedDomains(src.scoped_domains),
    migrate_files: Boolean(src.migrate_files),
  }

  const raw = await api.UpdateWorkspaceConfig(payload)
  const updated = normalizeWorkspaceSummary(raw)
  if (updated) {
    upsertSummaryInList(updated)
  }
  await refreshWorkspaces().catch(() => null)

  const currentActive = get(activeWorkspace)
  if (currentActive && currentActive.id === caseId) {
    await syncDependentStores(updated || currentActive)
    await refreshWorkspaceFiles(caseId).catch(() => null)
  }
  return updated
}

export async function deleteWorkspace(caseId, deleteFiles = false) {
  const api = appApi()
  const cleanId = String(caseId || '').trim()
  if (!cleanId) return { workspaces: get(workspacesList), active: get(activeWorkspace) }
  if (!api?.DeleteWorkspace) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }

  await api.DeleteWorkspace(cleanId, Boolean(deleteFiles))
  const result = await refreshWorkspaces()
  await syncDependentStores(result.active || '')
  if (result.active?.id) {
    await refreshWorkspaceFiles(result.active.id).catch(() => null)
  } else {
    workspaceFiles.set(normalizeWorkspaceFileList(null))
  }
  return result
}

export async function pickWorkspaceDirectory() {
  const api = appApi()
  if (!api?.PickWorkspaceDirectory) return ''
  const selected = await api.PickWorkspaceDirectory()
  return typeof selected === 'string' ? selected.trim() : ''
}

export async function pickAPKFile() {
  const api = appApi()
  if (!api?.PickAPKFile) return ''
  const selected = await api.PickAPKFile()
  return typeof selected === 'string' ? selected.trim() : ''
}

export async function refreshWorkspaceFiles(caseId = '') {
  const gen = ++filesGen
  const api = appApi()
  const targetId = String(caseId || get(activeWorkspace)?.id || '').trim()
  if (!targetId) {
    const empty = normalizeWorkspaceFileList(null)
    workspaceFiles.set(empty)
    return empty
  }
  if (!api?.ListWorkspaceFiles) {
    return get(workspaceFiles)
  }

  workspaceFilesLoading.set(true)
  try {
    const raw = await api.ListWorkspaceFiles(targetId)
    if (gen !== filesGen) {
      return get(workspaceFiles)
    }
    const normalized = normalizeWorkspaceFileList(raw)
    workspaceFiles.set(normalized)
    return normalized
  } finally {
    if (gen === filesGen) {
      workspaceFilesLoading.set(false)
    }
  }
}

export async function readWorkspaceFile(caseId = '', relPath = '') {
  const api = appApi()
  const targetId = String(caseId || get(activeWorkspace)?.id || '').trim()
  const cleanRelPath = String(relPath || '').trim()
  if (!targetId || !cleanRelPath) {
    return normalizeWorkspaceFileContent(null)
  }
  if (!api?.ReadWorkspaceFile) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }
  const raw = await api.ReadWorkspaceFile(targetId, cleanRelPath)
  return normalizeWorkspaceFileContent(raw)
}

export async function openWorkspaceInFinder(caseId = '', relPath = '') {
  const api = appApi()
  const targetId = String(caseId || get(activeWorkspace)?.id || '').trim()
  if (!targetId) return false
  if (!api?.OpenWorkspaceInFinder) {
    throw new Error(translate('workspace.toast.backendUnavailable'))
  }
  await api.OpenWorkspaceInFinder(targetId, String(relPath || '').trim())
  return true
}
