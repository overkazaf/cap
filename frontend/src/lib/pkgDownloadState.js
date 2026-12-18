import { writable, derived, get } from 'svelte/store'
import { registerMessages } from './i18n.js'
import { pkgDownload } from './locales/pkgDownload.js'
import { maskPathsInText } from './privacyState.js'

// Dynamically register pkgDownload i18n catalog without modifying i18n.js
registerMessages('pkgDownload', pkgDownload)

export const PKG_DOWNLOAD_PROGRESS_EVENT = 'pkgvault:download-progress'

export const DOWNLOAD_PLATFORMS = Object.freeze([
  'auto',
  'windows',
  'macos',
  'ios',
  'android',
  'miniapp',
])

export const DOWNLOAD_STATUSES = Object.freeze([
  'queued',
  'downloading',
  'completed',
  'failed',
  'cancelled',
])

const VALID_PLATFORMS = new Set([
  'auto',
  'windows',
  'macos',
  'ios',
  'android',
  'miniapp',
  'desktop',
  'web',
])

const TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled'])

// Every icon name below is verified against frontend/src/components/Icon.svelte
export const DOWNLOAD_PLATFORM_META = Object.freeze({
  auto: Object.freeze({
    id: 'auto',
    icon: 'globe',
    tone: 'neutral',
    labelKey: 'pkgDownload.platforms.auto',
  }),
  windows: Object.freeze({
    id: 'windows',
    icon: 'terminal',
    tone: 'info',
    labelKey: 'pkgDownload.platforms.windows',
  }),
  macos: Object.freeze({
    id: 'macos',
    icon: 'command',
    tone: 'purple',
    labelKey: 'pkgDownload.platforms.macos',
  }),
  ios: Object.freeze({
    id: 'ios',
    icon: 'cpu',
    tone: 'purple',
    labelKey: 'pkgDownload.platforms.ios',
  }),
  android: Object.freeze({
    id: 'android',
    icon: 'smartphone',
    tone: 'success',
    labelKey: 'pkgDownload.platforms.android',
  }),
  miniapp: Object.freeze({
    id: 'miniapp',
    icon: 'puzzle',
    tone: 'accent',
    labelKey: 'pkgDownload.platforms.miniapp',
  }),
  desktop: Object.freeze({
    id: 'desktop',
    icon: 'terminal',
    tone: 'warning',
    labelKey: 'pkgDownload.platforms.desktop',
  }),
  web: Object.freeze({
    id: 'web',
    icon: 'globe',
    tone: 'info',
    labelKey: 'pkgDownload.platforms.web',
  }),
})

export const DOWNLOAD_STATUS_META = Object.freeze({
  queued: Object.freeze({
    id: 'queued',
    icon: 'clock',
    tone: 'info',
    labelKey: 'pkgDownload.status.queued',
  }),
  downloading: Object.freeze({
    id: 'downloading',
    icon: 'download',
    tone: 'accent',
    labelKey: 'pkgDownload.status.downloading',
  }),
  completed: Object.freeze({
    id: 'completed',
    icon: 'check-circle',
    tone: 'success',
    labelKey: 'pkgDownload.status.completed',
  }),
  failed: Object.freeze({
    id: 'failed',
    icon: 'alert-circle',
    tone: 'danger',
    labelKey: 'pkgDownload.status.failed',
  }),
  cancelled: Object.freeze({
    id: 'cancelled',
    icon: 'ban',
    tone: 'warning',
    labelKey: 'pkgDownload.status.cancelled',
  }),
})

export const DISCOVERY_SOURCE_KINDS = Object.freeze([
  'adb_device',
  'github_release',
  'fdroid',
  'landing_page',
  'direct_url',
])

export const DISCOVERY_TRUST_TIERS = Object.freeze([
  'device',
  'official_repo',
  'verified_page',
  'unverified',
])

// Every icon name below is verified against frontend/src/components/Icon.svelte
export const SOURCE_KIND_META = Object.freeze({
  adb_device: Object.freeze({
    kind: 'adb_device',
    icon: 'smartphone',
    tone: 'success',
    labelKey: 'pkgDownload.discovery.sourceKinds.adb_device',
  }),
  github_release: Object.freeze({
    kind: 'github_release',
    icon: 'git-branch',
    tone: 'accent',
    labelKey: 'pkgDownload.discovery.sourceKinds.github_release',
  }),
  fdroid: Object.freeze({
    kind: 'fdroid',
    icon: 'box',
    tone: 'info',
    labelKey: 'pkgDownload.discovery.sourceKinds.fdroid',
  }),
  landing_page: Object.freeze({
    kind: 'landing_page',
    icon: 'globe',
    tone: 'purple',
    labelKey: 'pkgDownload.discovery.sourceKinds.landing_page',
  }),
  direct_url: Object.freeze({
    kind: 'direct_url',
    icon: 'link',
    tone: 'neutral',
    labelKey: 'pkgDownload.discovery.sourceKinds.direct_url',
  }),
})

export const TRUST_TIER_META = Object.freeze({
  device: Object.freeze({
    tier: 'device',
    icon: 'smartphone',
    tone: 'success',
    labelKey: 'pkgDownload.discovery.trustTiers.device',
  }),
  official_repo: Object.freeze({
    tier: 'official_repo',
    icon: 'shield-check',
    tone: 'success',
    labelKey: 'pkgDownload.discovery.trustTiers.official_repo',
  }),
  verified_page: Object.freeze({
    tier: 'verified_page',
    icon: 'shield',
    tone: 'info',
    labelKey: 'pkgDownload.discovery.trustTiers.verified_page',
  }),
  unverified: Object.freeze({
    tier: 'unverified',
    icon: 'alert-triangle',
    tone: 'warning',
    labelKey: 'pkgDownload.discovery.trustTiers.unverified',
  }),
})

const DIRECT_PKG_EXT_RE =
  /\.(?:apk|xapk|apks|aab|ipa|exe|msi|msix|dmg|pkg|asar|wxapkg|appimage|deb|rpm|dll|so|dylib|cab)$/i

// ==================== Svelte Stores ====================

export const downloadTasks = writable([])
export const downloadLoading = writable(false)

export const downloadStats = derived(downloadTasks, ($tasks) => {
  const list = Array.isArray($tasks) ? $tasks : []
  let downloading = 0
  let queued = 0
  let completed = 0
  let failed = 0
  let cancelled = 0

  for (const task of list) {
    switch (task?.status) {
      case 'downloading':
        downloading += 1
        break
      case 'queued':
        queued += 1
        break
      case 'completed':
        completed += 1
        break
      case 'failed':
        failed += 1
        break
      case 'cancelled':
        cancelled += 1
        break
      default:
        break
    }
  }

  return {
    active: downloading,
    downloading,
    queued,
    completed,
    failed,
    cancelled,
    finished: completed + failed + cancelled,
    total: list.length,
  }
})

export const activeDownloadCount = derived(
  downloadStats,
  ($stats) => ($stats?.downloading || 0) + ($stats?.queued || 0),
)

// ==================== Internal Helpers ====================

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

function nonNegativeInt(raw) {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) return 0
  return Math.floor(n)
}

function clampPercent(raw, bytesDone, totalBytes, status) {
  const n = Number(raw)
  if (Number.isFinite(n) && n >= 0) {
    if (status === 'completed' && n === 0) return 100
    return Math.min(100, Math.max(0, Math.round(n * 10) / 10))
  }
  if (totalBytes > 0) {
    const pct = (bytesDone / totalBytes) * 100
    return Math.min(100, Math.max(0, Math.round(pct * 10) / 10))
  }
  return status === 'completed' ? 100 : 0
}

function normalizeStatus(raw) {
  const clean = String(raw ?? '').trim().toLowerCase()
  if (clean === 'done' || clean === 'success' || clean === 'finished') return 'completed'
  if (clean === 'canceled') return 'cancelled'
  if (clean === 'error') return 'failed'
  if (clean === 'pending') return 'queued'
  if (clean === 'running' || clean === 'active') return 'downloading'
  if (DOWNLOAD_STATUSES.includes(clean)) return clean
  return 'queued'
}

function extractFilenameFromUrlOrPath(raw) {
  const clean = String(raw || '').trim()
  if (!clean) return ''
  let pathPart = clean
  if (/^https?:\/\//i.test(clean)) {
    try {
      const parsed = new URL(clean)
      pathPart = parsed.pathname || ''
    } catch (_) {
      pathPart = clean.split(/[?#]/)[0]
    }
  } else {
    pathPart = clean.split(/[?#]/)[0]
  }
  const segments = pathPart.replace(/\\/g, '/').split('/').filter(Boolean)
  const last = segments[segments.length - 1] || ''
  try {
    return decodeURIComponent(last)
  } catch (_) {
    return last
  }
}

function normalizePlatform(rawPlatform, hintStr = '') {
  const clean = String(rawPlatform ?? '').trim().toLowerCase()
  if (clean === 'win' || clean === 'win32' || clean === 'win64') return 'windows'
  if (clean === 'mac' || clean === 'darwin' || clean === 'osx') return 'macos'
  if (clean && clean !== 'auto' && VALID_PLATFORMS.has(clean)) {
    return clean
  }
  const inferred = inferPlatformFromURL(hintStr)
  return inferred !== 'auto' ? inferred : (clean === 'auto' ? 'auto' : 'auto')
}

function statusSortRank(status) {
  switch (status) {
    case 'downloading':
      return 0
    case 'queued':
      return 1
    default:
      return 2
  }
}

function parseTimestampMs(ts) {
  const clean = String(ts || '').trim()
  if (!clean) return 0
  const ms = Date.parse(clean)
  return Number.isFinite(ms) ? ms : 0
}

function sortTasks(list) {
  return list
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      const rankDiff = statusSortRank(a.item.status) - statusSortRank(b.item.status)
      if (rankDiff !== 0) return rankDiff
      const tsA = parseTimestampMs(a.item.created_at) || parseTimestampMs(a.item.updated_at)
      const tsB = parseTimestampMs(b.item.created_at) || parseTimestampMs(b.item.updated_at)
      if (tsA !== tsB) return tsB - tsA
      return a.idx - b.idx
    })
    .map((entry) => entry.item)
}

// ==================== Pure Helpers ====================

export function isValidDownloadURL(rawUrl) {
  const clean = String(rawUrl || '').trim()
  if (!clean) return false
  try {
    const u = new URL(clean)
    return (u.protocol === 'http:' || u.protocol === 'https:') && Boolean(u.hostname)
  } catch (_) {
    return false
  }
}

/**
 * Pure helper distinguishing direct binary/installer package URLs
 * (.apk/.xapk/.exe/.msi/.dmg/.ipa/.asar/.wxapkg/etc.) from HTML landing-page URLs.
 */
export function isDirectPackageURL(rawUrl) {
  const clean = String(rawUrl || '').trim()
  if (!isValidDownloadURL(clean)) return false

  let pathname = ''
  let search = ''
  try {
    const u = new URL(clean)
    pathname = u.pathname || ''
    search = u.search || ''
  } catch (_) {
    return false
  }

  let decodedPath = pathname
  try {
    decodedPath = decodeURIComponent(pathname)
  } catch (_) {}

  const candidates = [decodedPath]
  if (search) {
    try {
      const sp = new URLSearchParams(search)
      for (const key of ['file', 'filename', 'name', 'download', 'artifact', 'pkg']) {
        const val = sp.get(key)
        if (val) candidates.push(val)
      }
    } catch (_) {}
  }

  for (const rawCandidate of candidates) {
    const part = String(rawCandidate || '').trim().split(/[?#]/)[0]
    if (!part) continue
    if (DIRECT_PKG_EXT_RE.test(part) || /\.app\.zip$/i.test(part)) {
      return true
    }
  }
  return false
}

function defaultTrustTierForSourceKind(kind) {
  switch (kind) {
    case 'adb_device':
      return 'device'
    case 'github_release':
    case 'fdroid':
      return 'official_repo'
    case 'landing_page':
      return 'verified_page'
    default:
      return 'unverified'
  }
}

/**
 * Resolve verified Icon.svelte names, badge tones, and i18n labelKeys for a
 * package discovery candidate's source_kind and trust_tier.
 */
export function sourceKindBadgeMeta(kind, trustTier = '') {
  const rawKind = String(kind || 'direct_url').trim().toLowerCase()
  const kindMeta = SOURCE_KIND_META[rawKind] || SOURCE_KIND_META.direct_url

  const rawTrust = String(trustTier || '').trim().toLowerCase()
  const resolvedTier = TRUST_TIER_META[rawTrust]
    ? rawTrust
    : defaultTrustTierForSourceKind(kindMeta.kind)
  const trustMeta = TRUST_TIER_META[resolvedTier] || TRUST_TIER_META.unverified

  return {
    kind: kindMeta.kind,
    icon: kindMeta.icon,
    tone: kindMeta.tone,
    labelKey: kindMeta.labelKey,
    trustTier: trustMeta.tier,
    trustIcon: trustMeta.icon,
    trustTone: trustMeta.tone,
    trustLabelKey: trustMeta.labelKey,
  }
}

function extractHostFromUrl(rawUrl) {
  const clean = String(rawUrl || '').trim()
  if (!clean) return ''
  try {
    const u = new URL(clean)
    return String(u.hostname || '').trim().toLowerCase()
  } catch (_) {
    return ''
  }
}

/**
 * Normalize a single PackageSourceCandidate DTO returned by `DiscoverPackageSources`.
 */
export function normalizeDiscoveryCandidate(raw, idx = 0) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null

  const rawKind = String(raw.source_kind ?? '').trim().toLowerCase()
  const sourceKind = SOURCE_KIND_META[rawKind] ? rawKind : 'direct_url'

  const downloadUrl = String(raw.download_url ?? '').trim()
  const sourcePageUrl = String(raw.source_page_url ?? '').trim()
  const packageName = String(raw.package_name ?? '').trim()
  const deviceSerial = String(raw.device_serial ?? '').trim()

  if (!downloadUrl && !(sourceKind === 'adb_device' && packageName)) {
    return null
  }

  const fileName =
    String(raw.file_name ?? '').trim() ||
    (downloadUrl ? extractFilenameFromUrlOrPath(downloadUrl) : '')
  const name =
    String(raw.name ?? '').trim() ||
    fileName ||
    packageName ||
    downloadUrl
  const id =
    String(raw.id ?? '').trim() ||
    `${sourceKind}:${downloadUrl || `${deviceSerial}:${packageName}` || idx}`

  const platform = normalizePlatform(
    raw.platform,
    fileName || downloadUrl || (sourceKind === 'adb_device' ? 'android' : ''),
  )
  const host =
    String(raw.host ?? '').trim().toLowerCase() ||
    extractHostFromUrl(downloadUrl) ||
    extractHostFromUrl(sourcePageUrl)

  const rawTrust = String(raw.trust_tier ?? '').trim().toLowerCase()
  const trustTier = TRUST_TIER_META[rawTrust]
    ? rawTrust
    : defaultTrustTierForSourceKind(sourceKind)

  const scoreNum = Number(raw.score)

  return {
    id,
    name,
    file_name: fileName,
    package_name: packageName,
    platform: platform === 'auto' && sourceKind === 'adb_device' ? 'android' : platform,
    arch: String(raw.arch ?? '').trim(),
    version: String(raw.version ?? '').trim(),
    size_bytes: nonNegativeInt(raw.size_bytes),
    download_url: downloadUrl,
    source_page_url: sourcePageUrl,
    source_kind: sourceKind,
    source_label: String(raw.source_label ?? '').trim(),
    host,
    trust_tier: trustTier,
    sha256: String(raw.sha256 ?? '').trim().toLowerCase(),
    device_serial: deviceSerial,
    description: String(raw.description ?? '').trim(),
    score: Number.isFinite(scoreNum) ? scoreNum : 0,
  }
}

/**
 * Normalize a SourceDiscoveryResult DTO returned by `DiscoverPackageSources`.
 */
export function normalizeSourceDiscoveryResult(raw, fallbackReq = {}) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  const candidates = Array.isArray(src.candidates)
    ? src.candidates
        .map((c, idx) => normalizeDiscoveryCandidate(c, idx))
        .filter(Boolean)
    : []
  const sourcesChecked = Array.isArray(src.sources_checked)
    ? src.sources_checked.map((s) => String(s || '').trim()).filter(Boolean)
    : []
  const warnings = Array.isArray(src.warnings)
    ? src.warnings.map((w) => String(w || '').trim()).filter(Boolean)
    : []

  return {
    query: String(src.query ?? fallbackReq?.query ?? '').trim(),
    platform: String(src.platform ?? fallbackReq?.platform ?? '').trim().toLowerCase(),
    candidates,
    sources_checked: sourcesChecked,
    warnings,
    duration_ms: nonNegativeInt(src.duration_ms),
  }
}

export function isValidSha256Hex(rawSha) {
  const clean = String(rawSha || '').trim()
  if (!clean) return true
  return /^[0-9a-fA-F]{64}$/.test(clean)
}

/**
 * Compact human-readable byte size formatter (`0 B`, `1.5 KB`, `14.2 MB`, `1.25 GB`).
 */
export function formatDownloadBytes(bytes) {
  const n = Number(bytes)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return `${Math.round(n)} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

/**
 * Format download throughput in bytes/second cleanly (`0 B/s`, `512 B/s`, `840.5 KB/s`, `12.4 MB/s`).
 */
export function formatSpeed(bps) {
  const n = Number(bps)
  if (!Number.isFinite(n) || n <= 0) return '0 B/s'
  if (n < 1024) return `${Math.round(n)} B/s`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB/s`
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB/s`
}

/**
 * Format remaining download ETA seconds (`—`, `18s`, `2m 15s`, `1h 5m`).
 */
export function formatETA(sec) {
  const n = Number(sec)
  if (!Number.isFinite(n) || n <= 0) return '—'
  const total = Math.ceil(n)
  if (total < 60) return `${total}s`
  const hours = Math.floor(total / 3600)
  const mins = Math.floor((total % 3600) / 60)
  const secs = total % 60
  if (hours > 0) {
    return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`
  }
  return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`
}

/**
 * Infer target platform (`windows`, `macos`, `ios`, `android`, `miniapp`, or `auto`)
 * from a package download URL or filename.
 */
export function inferPlatformFromURL(url) {
  const clean = String(url || '').trim()
  if (!clean) return 'auto'

  let pathname = clean
  let search = ''
  if (/^https?:\/\//i.test(clean)) {
    try {
      const u = new URL(clean)
      pathname = u.pathname || ''
      search = u.search || ''
    } catch (_) {
      const [p, q] = clean.split('?')
      pathname = p || ''
      search = q ? `?${q}` : ''
    }
  } else {
    const [p, q] = clean.split('?')
    pathname = p || ''
    search = q ? `?${q}` : ''
  }

  let decodedPath = pathname
  try {
    decodedPath = decodeURIComponent(pathname)
  } catch (_) {}

  const candidates = [decodedPath]
  if (search) {
    try {
      const sp = new URLSearchParams(search)
      for (const key of ['file', 'filename', 'name', 'download', 'artifact']) {
        const val = sp.get(key)
        if (val) candidates.push(val)
      }
    } catch (_) {}
  }

  for (const rawCandidate of candidates) {
    const lower = String(rawCandidate || '').trim().toLowerCase()
    if (!lower) continue
    if (/\.(?:exe|msi|msix|dll|sys|cab)$/.test(lower)) return 'windows'
    if (/\.(?:dmg|pkg|app|asar|dylib|macho)$/.test(lower) || /\.app\.zip$/.test(lower)) return 'macos'
    if (/\.ipa$/.test(lower)) return 'ios'
    if (/\.(?:apk|xapk|apks|aab)$/.test(lower)) return 'android'
    if (/\.wxapkg$/.test(lower)) return 'miniapp'
  }

  const combined = `${decodedPath} ${search}`.toLowerCase()
  if (/(?:^|[-_/.])(?:win32|win64|windows|x64-win|win-x64)(?:$|[-_/.])/.test(combined)) {
    return 'windows'
  }
  if (/(?:^|[-_/.])(?:macos|darwin|osx|mac-arm64|mac-x64|universal-mac)(?:$|[-_/.])/.test(combined)) {
    return 'macos'
  }
  if (/(?:^|[-_/.])(?:ios|iphone|ipad)(?:$|[-_/.])/.test(combined)) {
    return 'ios'
  }
  if (/(?:^|[-_/.])(?:android|arm64-v8a|armeabi)(?:$|[-_/.])/.test(combined)) {
    return 'android'
  }
  if (/(?:^|[-_/.])(?:wxapkg|miniapp|miniprogram)(?:$|[-_/.])/.test(combined)) {
    return 'miniapp'
  }

  return 'auto'
}

export function getDownloadPlatformMeta(platform) {
  const key = String(platform || 'auto').trim().toLowerCase()
  const meta = DOWNLOAD_PLATFORM_META[key] || DOWNLOAD_PLATFORM_META.auto
  return { ...meta }
}

export function getDownloadStatusMeta(status) {
  const key = normalizeStatus(status)
  const meta = DOWNLOAD_STATUS_META[key] || DOWNLOAD_STATUS_META.queued
  return { ...meta }
}

/**
 * Normalize a backend DownloadTask DTO into a predictable frontend shape.
 */
export function normalizeDownloadTask(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const id = String(raw.id ?? '').trim()
  if (!id) return null

  const url = String(raw.url ?? '').trim()
  const finalUrl = String(raw.final_url ?? '').trim()
  const filePath = String(raw.file_path ?? '').trim()
  const filename =
    String(raw.filename ?? '').trim() ||
    extractFilenameFromUrlOrPath(filePath) ||
    extractFilenameFromUrlOrPath(finalUrl || url)

  const status = normalizeStatus(raw.status)
  const bytesDone = nonNegativeInt(raw.bytes_done ?? raw.downloaded_bytes)
  const totalBytes = nonNegativeInt(raw.total_bytes)
  const percent = clampPercent(raw.percent, bytesDone, totalBytes, status)
  const platform = normalizePlatform(raw.platform, filename || filePath || finalUrl || url)

  return {
    id,
    url,
    final_url: finalUrl,
    filename,
    platform,
    category: String(raw.category ?? 'other').trim().toLowerCase() || 'other',
    status,
    bytes_done: bytesDone,
    total_bytes: totalBytes,
    percent,
    speed_bps: nonNegativeInt(raw.speed_bps),
    eta_sec: nonNegativeInt(raw.eta_sec),
    resumable: Boolean(raw.resumable),
    sha256: String(raw.sha256 ?? '').trim().toLowerCase(),
    expected_sha256: String(raw.expected_sha256 ?? '').trim().toLowerCase(),
    file_path: filePath,
    package_id: String(raw.package_id ?? '').trim(),
    error: String(raw.error ?? '').trim(),
    created_at: String(raw.created_at ?? '').trim(),
    updated_at: String(raw.updated_at ?? '').trim(),
    completed_at: String(raw.completed_at ?? '').trim(),
  }
}

/**
 * Pure immutable upsert of a DownloadTask into a task list, maintaining
 * active-first then newest-first deterministic ordering.
 */
export function upsertDownloadTask(list, task) {
  const base = Array.isArray(list) ? list.filter((item) => item && typeof item === 'object' && item.id) : []
  const normalized = normalizeDownloadTask(task)
  if (!normalized) return [...base]

  const idx = base.findIndex((item) => item.id === normalized.id)
  let next
  if (idx >= 0) {
    const prev = base[idx]
    const merged = {
      ...prev,
      ...normalized,
      url: normalized.url || prev.url,
      filename: normalized.filename || prev.filename,
      created_at: normalized.created_at || prev.created_at,
    }
    next = [...base]
    next[idx] = merged
  } else {
    next = [normalized, ...base]
  }
  return sortTasks(next)
}

/**
 * Resolve the Static RE Lab handoff payload for a completed download task:
 *   .exe / .dll -> 'pe'
 *   .app / .asar / .dmg / .pkg -> 'macos'
 *   .ipa -> 'ios'
 *   .apk / .xapk / .apks / .so / .elf -> 'elf'
 */
export function resolveStaticRETarget(task) {
  const filePath = String(task?.file_path ?? '').trim()
  const hint = `${filePath} ${task?.filename ?? ''} ${task?.url ?? ''}`.trim().toLowerCase()
  const plat = String(task?.platform ?? '').trim().toLowerCase()

  if (/\.(?:exe|dll|sys|ocx|msi|msix)(?:$|\s|[?#])/.test(hint) || plat === 'windows') {
    return {
      subTab: 'native',
      nativeMode: 'pe',
      binaryPath: filePath,
    }
  }
  if (/\.(?:app|asar|dmg|pkg|dylib)(?:$|\s|[?#])/.test(hint) || plat === 'macos') {
    return {
      subTab: 'native',
      nativeMode: 'macos',
      binaryPath: filePath,
    }
  }
  if (/\.ipa(?:$|\s|[?#])/.test(hint) || plat === 'ios') {
    return {
      subTab: 'native',
      nativeMode: 'ios',
      binaryPath: filePath,
    }
  }
  const isApk = /\.(?:apk|xapk|apks|aab)(?:$|\s|[?#])/.test(hint) || plat === 'android'
  return {
    subTab: 'native',
    nativeMode: 'elf',
    binaryPath: filePath,
    apkPath: isApk ? filePath : '',
  }
}

/**
 * Privacy-aware URL formatter for download rows (masks userinfo, query tokens,
 * custom extraTerms, or host in strict privacy mode).
 */
export function maskUrlForDisplay(rawUrl, cfg, { forceTextRedact = false } = {}) {
  const str = String(rawUrl || '').trim()
  if (!str || !cfg?.enabled) return str
  const style = String(cfg.style || 'redact').trim().toLowerCase()
  if (style === 'blur' && !forceTextRedact) {
    return str
  }

  try {
    const u = new URL(str)
    const file = extractFilenameFromUrlOrPath(u.pathname)
    if (style === 'strict') {
      return file ? `${u.protocol}//••••/${file}` : `${u.protocol}//••••`
    }
    u.username = ''
    u.password = ''
    if (u.search) {
      const maskedParams = new URLSearchParams()
      for (const [k] of u.searchParams.entries()) {
        maskedParams.append(k, '••••')
      }
      u.search = maskedParams.toString()
    }
    return maskPathsInText(u.toString(), cfg)
  } catch (_) {
    return maskPathsInText(str, cfg)
  }
}

// ==================== Wails Event Listener & RPC Wrappers ====================

const runtimeListenerMap = new WeakMap()

export function hasDownloadManagerRpc(apiOverride = null) {
  const api = appApi(apiOverride)
  return Boolean(
    api &&
      (typeof api.EnqueuePackageDownload === 'function' ||
        typeof api.ListPackageDownloads === 'function'),
  )
}

export function hasSourceDiscoveryRpc(apiOverride = null) {
  const api = appApi(apiOverride)
  return Boolean(api && typeof api.DiscoverPackageSources === 'function')
}

/**
 * Safe structured Package Source Discovery RPC wrapper (`DiscoverPackageSources`).
 * Only returns candidate metadata for explicit user confirmation — never downloads automatically.
 */
export async function discoverPackageSources(req = {}, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.DiscoverPackageSources !== 'function') {
    throw new Error('DiscoverPackageSources backend RPC is unavailable.')
  }

  const rawPlat = String(req.platform ?? '').trim().toLowerCase()
  const platform = rawPlat && rawPlat !== 'auto' && VALID_PLATFORMS.has(rawPlat) ? rawPlat : ''
  const targets = Array.isArray(req.targets)
    ? req.targets.map((item) => String(item || '').trim()).filter(Boolean)
    : []

  const payload = {
    query: String(req.query ?? '').trim(),
    targets,
    platform,
    page_url: String(req.page_url ?? req.pageUrl ?? '').trim(),
    device_serial: String(req.device_serial ?? req.deviceSerial ?? '').trim(),
    include_github: req.include_github !== undefined ? Boolean(req.include_github) : true,
    include_fdroid: req.include_fdroid !== undefined ? Boolean(req.include_fdroid) : true,
    include_device: req.include_device !== undefined ? Boolean(req.include_device) : true,
  }

  const raw = await api.DiscoverPackageSources(payload)
  return normalizeSourceDiscoveryResult(raw, payload)
}

/**
 * Subscribe to live Wails `'pkgvault:download-progress'` events.
 * Uses a single ref-counted event bridge per runtime so multiple mounted components
 * update `downloadTasks` once and every subscriber receives the exact `(task, prevTask)` transition.
 * Returns a clean unsubscribe callback.
 */
export function initDownloadListeners(onTaskUpdate = null, runtimeOverride = null) {
  const rt = runtimeApi(runtimeOverride)
  if (!rt || typeof rt.EventsOn !== 'function') {
    return () => {}
  }

  let entry = runtimeListenerMap.get(rt)
  if (!entry) {
    const subscribers = new Set()
    const off = rt.EventsOn(PKG_DOWNLOAD_PROGRESS_EVENT, (ev) => {
      const normalized = normalizeDownloadTask(ev)
      if (!normalized) return
      const currentList = get(downloadTasks)
      const prevTask = currentList.find((t) => t.id === normalized.id) || null
      downloadTasks.update((list) => upsertDownloadTask(list, normalized))
      for (const cb of [...subscribers]) {
        if (typeof cb === 'function') {
          cb(normalized, prevTask)
        }
      }
    })
    entry = {
      subscribers,
      off: typeof off === 'function' ? off : () => {},
    }
    runtimeListenerMap.set(rt, entry)
  }

  const token = typeof onTaskUpdate === 'function' ? onTaskUpdate : () => {}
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

export async function refreshPackageDownloads(apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.ListPackageDownloads !== 'function') {
    return get(downloadTasks)
  }
  downloadLoading.set(true)
  try {
    const raw = await api.ListPackageDownloads()
    const normalized = Array.isArray(raw)
      ? sortTasks(raw.map((item) => normalizeDownloadTask(item)).filter(Boolean))
      : []
    downloadTasks.set(normalized)
    return normalized
  } finally {
    downloadLoading.set(false)
  }
}

export async function enqueueDownload(req = {}, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.EnqueuePackageDownload !== 'function') {
    throw new Error('EnqueuePackageDownload backend RPC is unavailable.')
  }

  const url = String(req.url ?? '').trim()
  if (!isValidDownloadURL(url)) {
    throw new Error('A valid http:// or https:// download URL is required.')
  }

  const expectedSha = String(req.expected_sha256 ?? req.expectedSha256 ?? '').trim().toLowerCase()
  if (!isValidSha256Hex(expectedSha)) {
    throw new Error('Expected SHA-256 must be a 64-character hexadecimal string.')
  }

  const rawPlat = String(req.platform ?? 'auto').trim().toLowerCase()
  const platform = rawPlat && rawPlat !== 'auto' && VALID_PLATFORMS.has(rawPlat) ? rawPlat : ''
  const category = String(req.category ?? 'other').trim().toLowerCase() || 'other'
  const filename = String(req.filename ?? '').trim()
  const autoImport = req.auto_import !== undefined
    ? Boolean(req.auto_import)
    : req.autoImport !== undefined
      ? Boolean(req.autoImport)
      : true

  const payload = {
    url,
    filename,
    platform,
    category,
    expected_sha256: expectedSha,
    auto_import: autoImport,
  }

  const raw = await api.EnqueuePackageDownload(payload)
  const task = normalizeDownloadTask(raw)
  if (task) {
    downloadTasks.update((list) => upsertDownloadTask(list, task))
  }
  return task
}

export async function cancelDownload(id, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.CancelPackageDownload !== 'function') {
    throw new Error('CancelPackageDownload backend RPC is unavailable.')
  }
  const cleanId = String(id ?? '').trim()
  if (!cleanId) return false
  const ok = Boolean(await api.CancelPackageDownload(cleanId))
  if (ok) {
    downloadTasks.update((list) =>
      list.map((t) =>
        t.id === cleanId && (t.status === 'queued' || t.status === 'downloading')
          ? { ...t, status: 'cancelled', speed_bps: 0, eta_sec: 0 }
          : t,
      ),
    )
  }
  return ok
}

export async function retryDownload(id, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.RetryPackageDownload !== 'function') {
    throw new Error('RetryPackageDownload backend RPC is unavailable.')
  }
  const cleanId = String(id ?? '').trim()
  if (!cleanId) return null
  const raw = await api.RetryPackageDownload(cleanId)
  const task = normalizeDownloadTask(raw)
  if (task) {
    downloadTasks.update((list) => upsertDownloadTask(list, task))
  }
  return task
}

export async function removeDownload(id, deleteFile = false, apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.RemovePackageDownload !== 'function') {
    throw new Error('RemovePackageDownload backend RPC is unavailable.')
  }
  const cleanId = String(id ?? '').trim()
  if (!cleanId) return false
  const ok = Boolean(await api.RemovePackageDownload(cleanId, Boolean(deleteFile)))
  if (ok) {
    downloadTasks.update((list) => list.filter((t) => t.id !== cleanId))
  }
  return ok
}

export async function clearCompletedDownloads(apiOverride = null) {
  const api = appApi(apiOverride)
  if (typeof api?.ClearCompletedPackageDownloads !== 'function') {
    throw new Error('ClearCompletedPackageDownloads backend RPC is unavailable.')
  }
  const removed = nonNegativeInt(await api.ClearCompletedPackageDownloads())
  downloadTasks.update((list) => list.filter((t) => !TERMINAL_STATUSES.has(t.status)))
  return removed
}
