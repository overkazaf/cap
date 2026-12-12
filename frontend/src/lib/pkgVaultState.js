/**
 * Multi-Platform App Package / Target Artifact Vault state, pure helpers & Wails RPC wrappers.
 *
 * Zero external runtime dependencies so unit tests execute cleanly under `node --test`
 * while stores conform strictly to the Svelte 4 writable store contract (`subscribe`, `set`, `update`).
 */

export const PKG_PLATFORMS = ['all', 'android', 'ios', 'miniapp', 'web', 'desktop']

export const PKG_CATEGORIES = [
  'all',
  'fintech',
  'ecommerce',
  'social',
  'media',
  'tool',
  'game',
  'security',
  'demo',
  'other',
]

export const PKG_EDITABLE_PLATFORMS = PKG_PLATFORMS.filter((p) => p !== 'all')
export const PKG_EDITABLE_CATEGORIES = PKG_CATEGORIES.filter((c) => c !== 'all')
export const PKG_DOWNLOAD_PROGRESS_EVENT = 'pkg:download-progress'

const VALID_PLATFORMS = new Set(PKG_EDITABLE_PLATFORMS)
const VALID_CATEGORIES = new Set(PKG_EDITABLE_CATEGORIES)
const VALID_SOURCES = new Set(['import', 'download', 'adb_pull', 'dir_scan'])
const ANDROID_INSTALL_FORMATS = new Set(['apk', 'apks', 'xapk'])

const PLATFORM_BADGE_META = {
  all: {
    id: 'all',
    icon: 'layers',
    tone: 'neutral',
    labelKey: 'pkgVault.platforms.all',
  },
  android: {
    id: 'android',
    icon: 'smartphone',
    tone: 'success',
    labelKey: 'pkgVault.platforms.android',
  },
  ios: {
    id: 'ios',
    icon: 'cpu',
    tone: 'purple',
    labelKey: 'pkgVault.platforms.ios',
  },
  miniapp: {
    id: 'miniapp',
    icon: 'puzzle',
    tone: 'accent',
    labelKey: 'pkgVault.platforms.miniapp',
  },
  web: {
    id: 'web',
    icon: 'globe',
    tone: 'info',
    labelKey: 'pkgVault.platforms.web',
  },
  desktop: {
    id: 'desktop',
    icon: 'terminal',
    tone: 'warning',
    labelKey: 'pkgVault.platforms.desktop',
  },
}

// ==================== Svelte-Compatible Writable Store ====================

function safeNotEqual(a, b) {
  return a != a ? b == b : a !== b || (a && typeof a === 'object') || typeof a === 'function'
}

function createWritable(initialValue) {
  let value = initialValue
  const subscribers = new Set()

  function set(next) {
    if (!safeNotEqual(value, next)) return
    value = next
    for (const run of subscribers) {
      run(value)
    }
  }

  function update(fn) {
    set(fn(value))
  }

  function subscribe(run) {
    subscribers.add(run)
    run(value)
    return () => {
      subscribers.delete(run)
    }
  }

  return {
    subscribe,
    set,
    update,
    get() {
      return value
    },
  }
}

export function createEmptyVaultCounts() {
  const platforms = {}
  for (const p of PKG_EDITABLE_PLATFORMS) platforms[p] = 0
  const categories = {}
  for (const c of PKG_EDITABLE_CATEGORIES) categories[c] = 0
  return {
    total: 0,
    platforms,
    categories,
  }
}

export const pkgVaultItems = createWritable([])
export const pkgVaultLoading = createWritable(false)
export const pkgVaultCounts = createWritable(createEmptyVaultCounts())
export const pkgVaultDir = createWritable('')
export const pkgDownloadProgress = createWritable(null)

let listGen = 0

function appApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

function runtimeApi() {
  if (typeof window === 'undefined') return null
  return window?.runtime || null
}

function dedupeStrings(raw) {
  if (!Array.isArray(raw)) return []
  const seen = new Set()
  const out = []
  for (const item of raw) {
    const clean = String(item ?? '').trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
  }
  return out
}

function cleanScalarString(raw) {
  if (raw === null || raw === undefined) return ''
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw === 0) return ''
    return String(raw)
  }
  return String(raw).trim()
}

function nonNegativeInt(raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.floor(n)
}

function inferFormatFromFileName(fileName) {
  const clean = String(fileName || '').trim()
  const dot = clean.lastIndexOf('.')
  if (dot <= 0 || dot === clean.length - 1) return ''
  return clean.slice(dot + 1).toLowerCase()
}

function inferPlatformFromFormat(fmt) {
  switch (String(fmt || '').trim().toLowerCase()) {
    case 'apk':
    case 'xapk':
    case 'apks':
      return 'android'
    case 'ipa':
      return 'ios'
    case 'wxapkg':
      return 'miniapp'
    case 'har':
    case 'js':
    case 'mjs':
    case 'wasm':
      return 'web'
    default:
      return 'desktop'
  }
}

function basenameOfPath(filePath) {
  const clean = String(filePath || '').trim()
  if (!clean) return ''
  const parts = clean.split(/[\\/]/)
  return parts[parts.length - 1] || clean
}

// ==================== Pure Helpers ====================

/**
 * Parse a comma/semicolon/newline separated tag string (or array) into clean deduplicated tags.
 */
export function parseTagsInput(raw) {
  if (raw === null || raw === undefined) return []
  const parts = Array.isArray(raw) ? raw : String(raw).split(/[,，;\r\n；]+/)
  return dedupeStrings(parts)
}

/**
 * Normalize a raw backend PackageItem JSON payload into a predictable UI object.
 */
export function normalizePackageItem(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null

  const id = String(raw.id ?? '').trim()
  const filePath = String(raw.file_path ?? '').trim()
  const fileName = String(raw.file_name ?? '').trim() || basenameOfPath(filePath)
  const rawFormat = String(raw.format ?? '').trim().replace(/^\./, '').toLowerCase()
  const format = rawFormat || inferFormatFromFileName(fileName)

  const rawPlatform = String(raw.platform ?? '').trim().toLowerCase()
  const platform = VALID_PLATFORMS.has(rawPlatform)
    ? rawPlatform
    : inferPlatformFromFormat(format)

  const rawCategory = String(raw.category ?? '').trim().toLowerCase()
  const category = VALID_CATEGORIES.has(rawCategory) ? rawCategory : 'other'

  const rawSource = String(raw.source ?? '').trim().toLowerCase()
  const source = VALID_SOURCES.has(rawSource) ? rawSource : 'import'

  const packageName = String(raw.package_name ?? '').trim()
  const appLabel = String(raw.app_label ?? '').trim()
  const name =
    String(raw.name ?? '').trim() ||
    appLabel ||
    fileName ||
    packageName ||
    id

  const tags = parseTagsInput(raw.tags)
  const abis = dedupeStrings(raw.abis)
  const nativeLibs = dedupeStrings(raw.native_libs)
  const packerHints = dedupeStrings(raw.packer_hints)

  const extraMeta = {}
  if (raw.extra_meta && typeof raw.extra_meta === 'object' && !Array.isArray(raw.extra_meta)) {
    for (const [k, v] of Object.entries(raw.extra_meta)) {
      const cleanKey = String(k || '').trim()
      if (!cleanKey || v === undefined || v === null) continue
      extraMeta[cleanKey] = typeof v === 'object' ? JSON.stringify(v) : String(v)
    }
  }

  return {
    id,
    name,
    file_name: fileName,
    file_path: filePath,
    managed: Boolean(raw.managed),
    platform,
    format,
    category,
    tags,
    notes: String(raw.notes ?? ''),
    starred: Boolean(raw.starred),
    source,
    source_ref: String(raw.source_ref ?? '').trim(),
    case_id: String(raw.case_id ?? '').trim(),
    sha256: String(raw.sha256 ?? '').trim().toLowerCase(),
    size_bytes: nonNegativeInt(raw.size_bytes),
    package_name: packageName,
    app_label: appLabel,
    version_name: String(raw.version_name ?? '').trim(),
    version_code: cleanScalarString(raw.version_code),
    min_sdk: cleanScalarString(raw.min_sdk),
    target_sdk: cleanScalarString(raw.target_sdk),
    abis,
    native_libs: nativeLibs,
    primary_so: String(raw.primary_so ?? '').trim(),
    dex_count: nonNegativeInt(raw.dex_count),
    packer_hints: packerHints,
    tls_pin_count: nonNegativeInt(raw.tls_pin_count),
    fairplay_encrypted: Boolean(raw.fairplay_encrypted),
    entry_count: nonNegativeInt(raw.entry_count),
    extra_meta: extraMeta,
    created_at: String(raw.created_at ?? '').trim(),
    updated_at: String(raw.updated_at ?? '').trim(),
  }
}

function comparePackages(a, b) {
  const starDiff = (b?.starred ? 1 : 0) - (a?.starred ? 1 : 0)
  if (starDiff !== 0) return starDiff
  const timeA = String(a?.updated_at || a?.created_at || '')
  const timeB = String(b?.updated_at || b?.created_at || '')
  if (timeA !== timeB) return timeB.localeCompare(timeA)
  return String(a?.name || '').localeCompare(String(b?.name || ''))
}

/**
 * Filter and sort normalized package items locally for zero-latency search & tab switching.
 */
export function filterPackagesLocal(
  items,
  { platform = 'all', category = 'all', search = '', starredOnly = false, tag = '' } = {},
) {
  if (!Array.isArray(items) || items.length === 0) return []

  const normPlatform = String(platform || 'all').trim().toLowerCase()
  const normCategory = String(category || 'all').trim().toLowerCase()
  const normTag = String(tag || '').trim().toLowerCase()
  const tokens = String(search || '')
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)

  const filtered = items.filter((item) => {
    if (!item || typeof item !== 'object') return false
    if (normPlatform && normPlatform !== 'all' && String(item.platform || '').toLowerCase() !== normPlatform) {
      return false
    }
    if (normCategory && normCategory !== 'all' && String(item.category || '').toLowerCase() !== normCategory) {
      return false
    }
    if (starredOnly && !item.starred) {
      return false
    }
    if (normTag) {
      const tags = Array.isArray(item.tags) ? item.tags : []
      if (!tags.some((tg) => String(tg || '').toLowerCase() === normTag)) {
        return false
      }
    }
    if (tokens.length > 0) {
      const haystack = [
        item.id,
        item.name,
        item.file_name,
        item.package_name,
        item.app_label,
        item.version_name,
        item.version_code,
        item.platform,
        item.format,
        item.category,
        item.primary_so,
        item.sha256,
        item.notes,
        item.source,
        item.source_ref,
        ...(Array.isArray(item.tags) ? item.tags : []),
        ...(Array.isArray(item.abis) ? item.abis : []),
        ...(Array.isArray(item.native_libs) ? item.native_libs : []),
        ...(Array.isArray(item.packer_hints) ? item.packer_hints : []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()

      for (const tok of tokens) {
        if (!haystack.includes(tok)) return false
      }
    }
    return true
  })

  return filtered.sort(comparePackages)
}

/**
 * Compact human-readable byte size formatter (`0 B`, `1.5 KB`, `14.2 MB`, `1.25 GB`).
 */
export function formatBytesCompact(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return `${Math.round(n)} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

/**
 * Resolve verified Icon.svelte name, Badge.svelte tone, and i18n label key for a platform.
 */
export function getPlatformBadgeMeta(platform) {
  const key = String(platform || 'all').trim().toLowerCase()
  const meta = PLATFORM_BADGE_META[key] || PLATFORM_BADGE_META.all
  return { ...meta }
}

/**
 * Resolve the i18n label key for a package category.
 */
export function getCategoryLabelKey(category) {
  const key = String(category || 'other').trim().toLowerCase()
  if (key === 'all') return 'pkgVault.categories.all'
  if (VALID_CATEGORIES.has(key)) return `pkgVault.categories.${key}`
  return 'pkgVault.categories.other'
}

/**
 * Compute aggregate counts by platform and category from a package list.
 */
export function computeVaultCounts(items) {
  const counts = createEmptyVaultCounts()
  if (!Array.isArray(items)) return counts
  counts.total = items.length
  for (const item of items) {
    if (!item || typeof item !== 'object') continue
    const p = VALID_PLATFORMS.has(item.platform) ? item.platform : 'desktop'
    const c = VALID_CATEGORIES.has(item.category) ? item.category : 'other'
    counts.platforms[p] = (counts.platforms[p] || 0) + 1
    counts.categories[c] = (counts.categories[c] || 0) + 1
  }
  return counts
}

/**
 * Whether a package can be installed directly onto an Android device via ADB.
 */
export function canInstallOnAndroid(item) {
  if (!item || typeof item !== 'object') return false
  if (String(item.platform || '').toLowerCase() !== 'android') return false
  const fmt = String(item.format || inferFormatFromFileName(item.file_name || item.file_path)).toLowerCase()
  return ANDROID_INSTALL_FORMATS.has(fmt)
}

/**
 * Normalize a `pkg:download-progress` event payload.
 */
export function normalizeDownloadProgress(raw) {
  if (!raw || typeof raw !== 'object') return null
  const downloaded = nonNegativeInt(raw.downloaded_bytes)
  const total = nonNegativeInt(raw.total_bytes)
  let status = String(raw.status ?? 'downloading').trim().toLowerCase()
  if (status === 'done') {
    status = 'completed'
  }
  let percent = Number(raw.percent)
  if (!Number.isFinite(percent)) {
    if (total > 0) {
      percent = Math.round((downloaded / total) * 100)
    } else if (status === 'completed') {
      percent = 100
    } else {
      percent = 0
    }
  }
  percent = Math.max(0, Math.min(100, Math.round(percent)))

  return {
    id: String(raw.id ?? '').trim(),
    url: String(raw.url ?? '').trim(),
    filename: String(raw.filename ?? '').trim(),
    downloaded_bytes: downloaded,
    total_bytes: total,
    percent,
    status,
    error: String(raw.error ?? '').trim(),
  }
}

function normalizeServerCounts(res, items) {
  const fallback = computeVaultCounts(items)
  if (!res || typeof res !== 'object') return fallback
  const platforms = { ...fallback.platforms }
  if (res.platform_counts && typeof res.platform_counts === 'object') {
    for (const [k, v] of Object.entries(res.platform_counts)) {
      const clean = String(k || '').toLowerCase()
      if (VALID_PLATFORMS.has(clean)) {
        platforms[clean] = nonNegativeInt(v)
      }
    }
  }
  const categories = { ...fallback.categories }
  if (res.category_counts && typeof res.category_counts === 'object') {
    for (const [k, v] of Object.entries(res.category_counts)) {
      const clean = String(k || '').toLowerCase()
      if (VALID_CATEGORIES.has(clean)) {
        categories[clean] = nonNegativeInt(v)
      }
    }
  }
  const total = Number.isFinite(Number(res.total)) ? nonNegativeInt(res.total) : items.length
  return { total, platforms, categories }
}

function upsertItemInStore(item) {
  if (!item || !item.id) return
  let nextList = []
  pkgVaultItems.update((prev) => {
    const arr = Array.isArray(prev) ? prev : []
    const idx = arr.findIndex((x) => x.id === item.id)
    if (idx >= 0) {
      nextList = [...arr]
      nextList[idx] = item
    } else {
      nextList = [item, ...arr]
    }
    nextList.sort(comparePackages)
    return nextList
  })
  pkgVaultCounts.set(computeVaultCounts(nextList))
}

function removeItemFromStore(id) {
  const targetId = String(id || '').trim()
  if (!targetId) return
  let nextList = []
  pkgVaultItems.update((prev) => {
    const arr = Array.isArray(prev) ? prev : []
    nextList = arr.filter((x) => x.id !== targetId)
    return nextList
  })
  pkgVaultCounts.set(computeVaultCounts(nextList))
}

function requireRpc(name) {
  const api = appApi()
  if (!api || typeof api[name] !== 'function') {
    throw new Error(`Package Vault RPC "${name}" is unavailable`)
  }
  return api[name].bind(api)
}

// ==================== Async Wails RPC Wrappers ====================

/**
 * Refresh package list, aggregate counts, and vault directory from backend `ListPackages`.
 */
export async function refreshPackages(filter = {}) {
  const api = appApi()
  if (!api?.ListPackages) {
    return {
      packages: pkgVaultItems.get(),
      total: pkgVaultCounts.get().total,
      counts: pkgVaultCounts.get(),
      vault_dir: pkgVaultDir.get(),
    }
  }

  const gen = ++listGen
  pkgVaultLoading.set(true)
  try {
    const req = {
      platform: filter?.platform && filter.platform !== 'all' ? String(filter.platform) : '',
      category: filter?.category && filter.category !== 'all' ? String(filter.category) : '',
      tag: String(filter?.tag || '').trim(),
      search: String(filter?.search || '').trim(),
      starred_only: Boolean(filter?.starred_only ?? filter?.starredOnly ?? false),
    }
    const res = await api.ListPackages(req)
    if (gen !== listGen) {
      return {
        packages: pkgVaultItems.get(),
        total: pkgVaultCounts.get().total,
        counts: pkgVaultCounts.get(),
        vault_dir: pkgVaultDir.get(),
      }
    }

    const items = Array.isArray(res?.packages)
      ? res.packages.map(normalizePackageItem).filter(Boolean).sort(comparePackages)
      : []
    const counts = normalizeServerCounts(res, items)
    const dir = String(res?.vault_dir || '').trim()

    pkgVaultItems.set(items)
    pkgVaultCounts.set(counts)
    if (dir) pkgVaultDir.set(dir)

    return {
      packages: items,
      total: counts.total,
      counts,
      vault_dir: dir || pkgVaultDir.get(),
    }
  } finally {
    if (gen === listGen) {
      pkgVaultLoading.set(false)
    }
  }
}

export async function getPackageDetail(id) {
  const rpc = requireRpc('GetPackage')
  const raw = await rpc(String(id || '').trim())
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function importPackageFile(req = {}) {
  const rpc = requireRpc('ImportPackage')
  const payload = {
    file_path: String(req.file_path ?? req.filePath ?? '').trim(),
    name: String(req.name ?? '').trim(),
    platform: req.platform && req.platform !== 'all' ? String(req.platform).trim() : '',
    category: req.category && req.category !== 'all' ? String(req.category).trim() : 'other',
    tags: parseTagsInput(req.tags),
    notes: String(req.notes ?? '').trim(),
    copy_into_vault: Boolean(req.copy_into_vault ?? req.copyIntoVault ?? true),
    source: String(req.source ?? 'import').trim() || 'import',
    source_ref: String(req.source_ref ?? req.sourceRef ?? '').trim(),
  }
  const raw = await rpc(payload)
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function pickAndImportPackage(category = 'other', copyIntoVault = true) {
  const rpc = requireRpc('PickAndImportPackage')
  const cat = category && category !== 'all' ? String(category).trim() : 'other'
  const raw = await rpc(cat, Boolean(copyIntoVault))
  if (!raw) return null
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function downloadPackageURL(req = {}) {
  const rpc = requireRpc('DownloadPackage')
  const payload = {
    url: String(req.url ?? '').trim(),
    name: String(req.name ?? '').trim(),
    platform: req.platform && req.platform !== 'all' ? String(req.platform).trim() : '',
    category: req.category && req.category !== 'all' ? String(req.category).trim() : 'other',
    tags: parseTagsInput(req.tags),
    notes: String(req.notes ?? '').trim(),
    expected_sha256: String(req.expected_sha256 ?? req.expectedSha256 ?? '').trim().toLowerCase(),
  }
  pkgDownloadProgress.set({
    id: '',
    url: payload.url,
    filename: payload.name || '',
    downloaded_bytes: 0,
    total_bytes: 0,
    percent: 0,
    status: 'starting',
    error: '',
  })
  try {
    const raw = await rpc(payload)
    const item = normalizePackageItem(raw)
    if (item) {
      upsertItemInStore(item)
      pkgDownloadProgress.set({
        id: item.id,
        url: payload.url,
        filename: item.file_name || item.name,
        downloaded_bytes: item.size_bytes,
        total_bytes: item.size_bytes,
        percent: 100,
        status: 'completed',
        error: '',
      })
    }
    return item
  } catch (err) {
    pkgDownloadProgress.set({
      id: '',
      url: payload.url,
      filename: payload.name || '',
      downloaded_bytes: 0,
      total_bytes: 0,
      percent: 0,
      status: 'error',
      error: String(err?.message || err || 'Download failed'),
    })
    throw err
  }
}

export async function scanPackageDir(req = {}) {
  const rpc = requireRpc('ScanPackageDirectory')
  const payload = {
    dir_path: String(req.dir_path ?? req.dirPath ?? '').trim(),
    category: req.category && req.category !== 'all' ? String(req.category).trim() : 'other',
    tags: parseTagsInput(req.tags),
    copy_into_vault: Boolean(req.copy_into_vault ?? req.copyIntoVault ?? false),
    recursive: req.recursive !== undefined ? Boolean(req.recursive) : true,
  }
  const res = await rpc(payload)
  if (!res) return null
  const packages = Array.isArray(res.packages)
    ? res.packages.map(normalizePackageItem).filter(Boolean)
    : []
  for (const item of packages) upsertItemInStore(item)
  await refreshPackages().catch(() => {})
  return {
    dir_path: String(res.dir_path || payload.dir_path || ''),
    scanned: nonNegativeInt(res.scanned),
    imported: nonNegativeInt(res.imported),
    skipped: nonNegativeInt(res.skipped),
    packages,
    errors: Array.isArray(res.errors) ? res.errors.map((e) => String(e)) : [],
  }
}

export async function pickAndScanPackageDir(category = 'other', copyIntoVault = false) {
  const rpc = requireRpc('PickAndScanPackageDirectory')
  const cat = category && category !== 'all' ? String(category).trim() : 'other'
  const res = await rpc(cat, Boolean(copyIntoVault))
  if (!res) return null
  const packages = Array.isArray(res.packages)
    ? res.packages.map(normalizePackageItem).filter(Boolean)
    : []
  for (const item of packages) upsertItemInStore(item)
  await refreshPackages().catch(() => {})
  return {
    dir_path: String(res.dir_path || ''),
    scanned: nonNegativeInt(res.scanned),
    imported: nonNegativeInt(res.imported),
    skipped: nonNegativeInt(res.skipped),
    packages,
    errors: Array.isArray(res.errors) ? res.errors.map((e) => String(e)) : [],
  }
}

export async function listDeviceApps(serial = '', thirdPartyOnly = true) {
  const rpc = requireRpc('ListDevicePackages')
  const raw = await rpc(String(serial || '').trim(), Boolean(thirdPartyOnly))
  if (!Array.isArray(raw)) return []
  return raw
    .map((entry) => ({
      package_name: String(entry?.package_name ?? '').trim(),
      apk_path: String(entry?.apk_path ?? '').trim(),
      is_system: Boolean(entry?.is_system),
      split_count: nonNegativeInt(entry?.split_count),
      serial: String(entry?.serial ?? serial ?? '').trim(),
    }))
    .filter((entry) => Boolean(entry.package_name))
}

export async function pullDeviceAPK(req = {}) {
  const rpc = requireRpc('PullDeviceAPK')
  const payload = {
    serial: String(req.serial ?? '').trim(),
    package_name: String(req.package_name ?? req.packageName ?? '').trim(),
    category: req.category && req.category !== 'all' ? String(req.category).trim() : 'other',
    tags: parseTagsInput(req.tags),
    notes: String(req.notes ?? '').trim(),
  }
  const raw = await rpc(payload)
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function installVaultPkg(id, serial = '') {
  const rpc = requireRpc('InstallVaultPackage')
  const res = await rpc(String(id || '').trim(), String(serial || '').trim())
  return {
    id: String(res?.id ?? id ?? '').trim(),
    package_name: String(res?.package_name ?? '').trim(),
    serial: String(res?.serial ?? serial ?? '').trim(),
    ok: Boolean(res?.ok),
    output: String(res?.output ?? '').trim(),
    duration_ms: nonNegativeInt(res?.duration_ms),
  }
}

export async function updatePkgMeta(req = {}) {
  const rpc = requireRpc('UpdatePackageMeta')
  const payload = {
    id: String(req.id ?? '').trim(),
  }
  if (req.name !== undefined) {
    payload.name = String(req.name).trim()
  }
  if (req.platform !== undefined) {
    const plat = String(req.platform).trim().toLowerCase()
    if (plat && plat !== 'all') {
      payload.platform = plat
    }
  }
  if (req.category !== undefined) {
    const cat = String(req.category).trim().toLowerCase()
    payload.category = cat && cat !== 'all' ? cat : 'other'
  }
  if (req.tags !== undefined) {
    payload.tags = parseTagsInput(req.tags)
  }
  if (req.notes !== undefined) {
    payload.notes = String(req.notes)
  }
  if (req.starred !== undefined) {
    payload.starred = Boolean(req.starred)
  }
  if (req.case_id !== undefined || req.caseId !== undefined) {
    payload.case_id = String(req.case_id ?? req.caseId ?? '').trim()
  }
  const raw = await rpc(payload)
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function reinspectPkg(id) {
  const rpc = requireRpc('ReinspectPackage')
  const raw = await rpc(String(id || '').trim())
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export async function deletePkg(id, deleteManagedFile = false) {
  const rpc = requireRpc('DeletePackage')
  const targetId = String(id || '').trim()
  await rpc(targetId, Boolean(deleteManagedFile))
  removeItemFromStore(targetId)
}

export async function openPkgFolder(id) {
  const rpc = requireRpc('OpenPackageFolder')
  await rpc(String(id || '').trim())
}

export async function bindPkgToCase(id, caseID = '') {
  const rpc = requireRpc('BindPackageToCase')
  const raw = await rpc(String(id || '').trim(), String(caseID || '').trim())
  const item = normalizePackageItem(raw)
  if (item) upsertItemInStore(item)
  return item
}

export function hasWxapkgRpc() {
  const api = appApi()
  return Boolean(
    api &&
      (typeof api.ListWxapkgFiles === 'function' ||
        typeof api.UnpackWxapkg === 'function' ||
        typeof api.ReadWxapkgEntry === 'function'),
  )
}

export async function listWxapkgFiles(pkgIDOrPath) {
  const rpc = requireRpc('ListWxapkgFiles')
  const raw = await rpc(String(pkgIDOrPath || '').trim())
  if (!Array.isArray(raw)) return []
  return raw
    .map((entry) => ({
      path: String(entry?.path ?? entry?.name ?? '').trim(),
      size: nonNegativeInt(entry?.size ?? entry?.size_bytes),
      offset: nonNegativeInt(entry?.offset),
    }))
    .filter((entry) => Boolean(entry.path))
}

export async function readWxapkgEntry(pkgIDOrPath, entryPath) {
  const rpc = requireRpc('ReadWxapkgEntry')
  const raw = await rpc(String(pkgIDOrPath || '').trim(), String(entryPath || '').trim())
  return typeof raw === 'string' ? raw : String(raw ?? '')
}

export async function unpackWxapkg(pkgIDOrPath, wxid = '') {
  const rpc = requireRpc('UnpackWxapkg')
  const raw = await rpc(String(pkgIDOrPath || '').trim(), String(wxid || '').trim())
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    out_dir: String(src.out_dir ?? '').trim(),
    file_count: nonNegativeInt(src.file_count),
    decrypted: Boolean(src.decrypted),
    sample_files: Array.isArray(src.sample_files)
      ? src.sample_files.map((f) => String(f || '').trim()).filter(Boolean)
      : [],
  }
}

export async function importHarToFlows(filePath) {
  const rpc = requireRpc('ImportHARFile')
  const count = await rpc(String(filePath || '').trim())
  return nonNegativeInt(count)
}

export async function listConnectedAndroidDevices() {
  const api = appApi()
  if (!api?.ListDevices) return []
  try {
    const raw = await api.ListDevices()
    if (!Array.isArray(raw)) return []
    return raw
      .map((d) => ({
        serial: String(d?.serial || d?.Serial || '').trim(),
        state: String(d?.state || d?.State || 'device').trim(),
      }))
      .filter((d) => Boolean(d.serial))
  } catch (_) {
    return []
  }
}

/**
 * Subscribe to Wails `pkg:download-progress` events and update `pkgDownloadProgress`.
 * Returns a safe unsubscribe callback.
 */
export function subscribePkgDownloadProgress(onEvent = null) {
  const rt = runtimeApi()
  if (!rt?.EventsOn) {
    return () => {}
  }
  const off = rt.EventsOn(PKG_DOWNLOAD_PROGRESS_EVENT, (ev) => {
    const normalized = normalizeDownloadProgress(ev)
    if (!normalized) return
    pkgDownloadProgress.set(normalized)
    if (typeof onEvent === 'function') {
      onEvent(normalized)
    }
  })
  return typeof off === 'function' ? off : () => {}
}
