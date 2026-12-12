/**
 * Pure state, normalization, policy helpers, path-safe query construction, and Wails RPC
 * wrappers for One-Shot Pure-Static Reverse Mode & External Intel Lookup
 * (GitHub / arXiv / Frida CodeShare / Community).
 *
 * Intentionally free of Svelte / DOM-only imports so all logic runs directly
 * under `node --test` and in headless environments.
 */

// Every icon name below is verified against frontend/src/components/Icon.svelte
export const INTEL_SOURCES = [
  {
    id: 'github',
    icon: 'git-branch',
    tone: 'info',
    labelKey: 'oneShotIntel.sources.github',
  },
  {
    id: 'arxiv',
    icon: 'file-text',
    tone: 'purple',
    labelKey: 'oneShotIntel.sources.arxiv',
  },
  {
    id: 'codeshare',
    icon: 'code',
    tone: 'warning',
    labelKey: 'oneShotIntel.sources.codeshare',
  },
  {
    id: 'community',
    icon: 'globe',
    tone: 'success',
    labelKey: 'oneShotIntel.sources.community',
  },
]

export const INTEL_SOURCE_IDS = INTEL_SOURCES.map((s) => s.id)
const INTEL_SOURCE_SET = new Set(INTEL_SOURCE_IDS)
const INTEL_SOURCE_META_MAP = new Map(INTEL_SOURCES.map((s) => [s.id, s]))

export const ONESHOT_DEFAULT_STATIC_ROLES = [
  'static-analyst',
  'algo-restorer',
  'service-deployer',
]

const VALID_SWARM_ROLES = new Set([
  'static-analyst',
  'dynamic-debugger',
  'algo-restorer',
  'service-deployer',
])

export const DEFAULT_ONESHOT_INTEL_POLICY = Object.freeze({
  enabled: true,
  sources: Object.freeze(['github', 'arxiv', 'codeshare']),
  auto_scout_first: true,
  role_overrides: Object.freeze({}),
  role_sources: Object.freeze({}),
  max_per_source: 4,
})

// Optional runtime bridge registered by aiSwarmState.js so startOneShotReverse
// updates reactive Swarm stores without coupling this module to svelte/store.
let swarmBridge = null

export function registerOneShotSwarmBridge(bridge) {
  swarmBridge = bridge && typeof bridge === 'object' ? bridge : null
}

function appApi(apiOverride = null) {
  if (apiOverride && typeof apiOverride === 'object') return apiOverride
  return globalThis?.window?.go?.wailsgui?.App || null
}

function clampInt(raw, min = 0, max = Number.MAX_SAFE_INTEGER, fallback = min) {
  const n = Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.round(n)))
}

function dedupeStrings(arr, cap = 32) {
  if (!Array.isArray(arr)) return []
  const seen = new Set()
  const out = []
  for (const raw of arr) {
    const clean = String(raw || '').trim()
    if (!clean) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
    if (out.length >= cap) break
  }
  return out
}

export function getIntelSourceMeta(sourceId) {
  const clean = String(sourceId || '').trim().toLowerCase()
  return INTEL_SOURCE_META_MAP.get(clean) || INTEL_SOURCE_META_MAP.get('community')
}

export function isSafeExternalUrl(rawUrl) {
  const clean = String(rawUrl || '').trim()
  if (!clean) return false
  return /^https?:\/\/[^\s"'<>]+$/i.test(clean)
}

function inferIntelSource(rawSource, rawUrl = '') {
  const clean = String(rawSource || '').trim().toLowerCase()
  if (INTEL_SOURCE_SET.has(clean)) return clean
  if (clean === 'frida' || clean === 'frida-codeshare' || clean === 'code_share') {
    return 'codeshare'
  }
  if (clean === 'paper' || clean === 'papers' || clean === 'academic') {
    return 'arxiv'
  }
  if (clean === 'repo' || clean === 'gh') {
    return 'github'
  }
  const urlLower = String(rawUrl || '').trim().toLowerCase()
  if (urlLower.includes('github.com') || urlLower.includes('raw.githubusercontent.com')) {
    return 'github'
  }
  if (urlLower.includes('arxiv.org')) {
    return 'arxiv'
  }
  if (urlLower.includes('codeshare.frida.re')) {
    return 'codeshare'
  }
  return 'community'
}

export function formatIntelRelevancePct(rawRelevance) {
  const n = Number(rawRelevance)
  if (!Number.isFinite(n) || n <= 0) return 0
  if (n > 0 && n < 1) {
    return Math.min(100, Math.max(1, Math.round(n * 100)))
  }
  return Math.min(100, Math.max(0, Math.round(n)))
}

/**
 * Pure guard shared by aiSwarmState.js & AISwarmPanel.svelte to prevent an initial
 * panel mount or goal-only auto-created case_id transition from clobbering an active
 * running Swarm / One-Shot session or invalidating its loadSessionGen counter.
 */
export function shouldPreserveRunningSwarmSession({
  running = false,
  prevCaseId = '',
  targetCaseId = '',
  sessionCaseId = '',
} = {}) {
  if (!running) return false
  const prev = String(prevCaseId || '').trim()
  const target = String(targetCaseId || '').trim()
  const sess = String(sessionCaseId || '').trim()
  return Boolean(
    !prev ||
      prev === '__init__' ||
      prev === target ||
      !sess ||
      sess === target,
  )
}

export function createDefaultIntelPolicy() {
  return {
    enabled: true,
    sources: [...DEFAULT_ONESHOT_INTEL_POLICY.sources],
    auto_scout_first: true,
    role_overrides: {},
    role_sources: {},
    max_per_source: DEFAULT_ONESHOT_INTEL_POLICY.max_per_source,
  }
}

/**
 * Normalize an external IntelItem matching the Go<->JS DTO:
 * { id, source, title, url, summary, snippet, author, stars, language, published_at, tags, relevance }
 */
export function normalizeIntelItem(raw, fallbackIndex = 0) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const url = String(raw.url || '').trim()
  const title = String(raw.title || '').trim() || url
  if (!title && !url) return null

  const source = inferIntelSource(raw.source, url)
  const slug = (title || url)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 24)
  const id =
    String(raw.id || '').trim() ||
    `intel-${source}-${fallbackIndex}-${slug || 'item'}`

  const relevance = formatIntelRelevancePct(raw.relevance)

  return {
    id,
    source,
    title,
    url,
    summary: typeof raw.summary === 'string' ? raw.summary.trim() : '',
    snippet: typeof raw.snippet === 'string' ? raw.snippet.trim() : '',
    author: typeof raw.author === 'string' ? raw.author.trim() : '',
    stars: clampInt(raw.stars, 0, 10000000, 0),
    language: typeof raw.language === 'string' ? raw.language.trim() : '',
    published_at: typeof raw.published_at === 'string' ? raw.published_at.trim() : '',
    tags: dedupeStrings(raw.tags, 16),
    relevance,
  }
}

/**
 * Normalize an IntelPolicy matching the Go<->JS DTO:
 * { enabled, sources, auto_scout_first, role_overrides, role_sources, max_per_source }
 */
export function normalizeIntelPolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return createDefaultIntelPolicy()
  }

  const enabled = raw.enabled === undefined ? true : Boolean(raw.enabled)
  const autoScoutFirst =
    raw.auto_scout_first === undefined ? true : Boolean(raw.auto_scout_first)

  let sources
  if (Array.isArray(raw.sources)) {
    const validSet = new Set(
      raw.sources
        .map((s) => String(s || '').trim().toLowerCase())
        .filter((s) => INTEL_SOURCE_SET.has(s)),
    )
    sources = INTEL_SOURCE_IDS.filter((id) => validSet.has(id))
  } else {
    sources = [...DEFAULT_ONESHOT_INTEL_POLICY.sources]
  }

  const roleOverrides = {}
  if (raw.role_overrides && typeof raw.role_overrides === 'object' && !Array.isArray(raw.role_overrides)) {
    for (const [k, v] of Object.entries(raw.role_overrides)) {
      const cleanRole = String(k || '').trim()
      if (VALID_SWARM_ROLES.has(cleanRole) && typeof v === 'boolean') {
        roleOverrides[cleanRole] = v
      }
    }
  }

  const roleSources = {}
  if (raw.role_sources && typeof raw.role_sources === 'object' && !Array.isArray(raw.role_sources)) {
    for (const [k, list] of Object.entries(raw.role_sources)) {
      const cleanRole = String(k || '').trim()
      if (!VALID_SWARM_ROLES.has(cleanRole) || !Array.isArray(list)) continue
      const set = new Set(
        list
          .map((s) => String(s || '').trim().toLowerCase())
          .filter((s) => INTEL_SOURCE_SET.has(s)),
      )
      const ordered = INTEL_SOURCE_IDS.filter((id) => set.has(id))
      if (ordered.length > 0) {
        roleSources[cleanRole] = ordered
      }
    }
  }

  const maxPerSource = clampInt(
    raw.max_per_source,
    1,
    12,
    DEFAULT_ONESHOT_INTEL_POLICY.max_per_source,
  )

  return {
    enabled,
    sources,
    auto_scout_first: autoScoutFirst,
    role_overrides: roleOverrides,
    role_sources: roleSources,
    max_per_source: maxPerSource,
  }
}

/**
 * Determine whether external intel lookup is enabled for a specific Swarm specialist role.
 * Explicit per-role boolean overrides take precedence over the global `enabled` toggle.
 */
export function isIntelEnabledForRole(policy, roleId) {
  const norm = normalizeIntelPolicy(policy)
  const cleanRole = String(roleId || '').trim()
  if (cleanRole && Object.prototype.hasOwnProperty.call(norm.role_overrides, cleanRole)) {
    return Boolean(norm.role_overrides[cleanRole])
  }
  return Boolean(norm.enabled)
}

/**
 * Pure immutably-updating toggle for a single role's external intel lookup override.
 */
export function toggleRoleIntelOverride(policy, roleId) {
  const norm = normalizeIntelPolicy(policy)
  const cleanRole = String(roleId || '').trim()
  if (!VALID_SWARM_ROLES.has(cleanRole)) return norm

  const current = isIntelEnabledForRole(norm, cleanRole)
  const next = !current
  const nextOverrides = { ...norm.role_overrides }
  if (next === norm.enabled) {
    delete nextOverrides[cleanRole]
  } else {
    nextOverrides[cleanRole] = next
  }

  return {
    ...norm,
    role_overrides: nextOverrides,
  }
}

/**
 * Pure immutably-updating toggle for a single external intel source (github/arxiv/codeshare/community).
 */
export function toggleIntelSource(policy, sourceId) {
  const norm = normalizeIntelPolicy(policy)
  const clean = String(sourceId || '').trim().toLowerCase()
  if (!INTEL_SOURCE_SET.has(clean)) return norm

  const exists = norm.sources.includes(clean)
  let nextSources
  if (exists) {
    nextSources = norm.sources.filter((s) => s !== clean)
  } else {
    const nextSet = new Set([...norm.sources, clean])
    nextSources = INTEL_SOURCE_IDS.filter((id) => nextSet.has(id))
  }

  return {
    ...norm,
    sources: nextSources,
  }
}

// ==================== Path-Stripping High-Signal Query Builder ====================

const LOCAL_PATH_PATTERNS = [
  // Windows drive paths: C:\Users\... or D:/work/...
  /[A-Za-z]:(?:\\|\/)[^\s"'`<>|()[\]{},;]+/g,
  // Windows UNC paths: \\server\share\...
  /\\\\[^\s\\"'`<>|()[\]{},;]+\\[^\s"'`<>|()[\]{},;]+/g,
  // Home tilde paths: ~/Downloads/...
  /(^|[\s"'`(=:,\[])~\/[^\s"'`<>|()[\]{},;]+/g,
  // POSIX absolute OS paths: /Users/..., /home/..., /tmp/..., /var/..., /opt/..., /Volumes/..., /private/..., /data/...
  /(^|[\s"'`(=:,\[])\/(?:Users|home|Volumes|private|var|tmp|opt|etc|usr|Library|Applications|mnt|srv|root|data)\/[^\s"'`<>|()[\]{},;]+/g,
  // Generic multi-segment POSIX paths with at least 2 slashes (e.g. /foo/bar/app.apk)
  /(^|[\s"'`(=:,\[])\/[A-Za-z0-9._-]+\/[A-Za-z0-9._/-]+/g,
]

function stripLocalPaths(text) {
  let out = String(text || '')
  if (!out) return ''
  for (const re of LOCAL_PATH_PATTERNS) {
    out = out.replace(re, ' ')
  }
  return out.replace(/\s+/g, ' ').trim()
}

function extractSafeBinaryName(rawPath) {
  const clean = String(rawPath || '').trim()
  if (!clean) return ''
  const parts = clean.replace(/\\/g, '/').split('/').filter(Boolean)
  const base = parts[parts.length - 1] || ''
  if (/^[A-Za-z0-9._-]+\.(?:so|dylib|dll|dex|wasm)$/i.test(base)) {
    return base
  }
  return ''
}

function extractSafePackageId(rawPkg) {
  const clean = stripLocalPaths(String(rawPkg || '').trim())
  if (/^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+){1,6}$/.test(clean)) {
    return clean
  }
  return ''
}

const HIGH_SIGNAL_TOKEN_RE =
  /\b(?:X-[A-Za-z0-9_-]{2,24}|Java_[A-Za-z0-9_]{4,48}|JNI_OnLoad|RegisterNatives|HMAC[-_]?SHA\d+|SHA[-_]?\d+|AES(?:[-_]?\d+)?(?:[-_](?:CBC|ECB|GCM|CTR))?|RSA[-_]?\d*|SM[234]|ChaCha20|RC4|MD5|Protobuf|OLLVM|VMP|DexGuard|Bangcle|Jiagu|SecNeo|Unidbg|Qiling|Frida|OkHttp|Cronet|Flutter|gRPC|SSL|TLS|Pinning|lib[A-Za-z0-9._-]+\.so)\b/gi

const GENERIC_FILLER = new Set([
  'the',
  'and',
  'for',
  'with',
  'from',
  'this',
  'that',
  'into',
  'app',
  'apk',
  'target',
  'analyze',
  'restore',
  'reverse',
  'script',
  'test',
  'verify',
  'verification',
  'file',
  'path',
  'local',
  'case',
  'stage',
  'module',
  'agent',
])

function isHexBlob(token) {
  return /^(?:0x)?[0-9a-fA-F]{16,}$/.test(token)
}

function extractEvidenceKeywords(evidenceItems) {
  if (!Array.isArray(evidenceItems) || evidenceItems.length === 0) return []
  // Prioritize verified/recommended crypto, symbol, and hook evidence
  const ranked = [...evidenceItems].sort((a, b) => {
    const score = (x) =>
      (x?.verified ? 4 : 0) +
      (x?.recommended ? 2 : 0) +
      (x?.category === 'crypto' || x?.category === 'symbols' ? 2 : 0)
    return score(b) - score(a)
  })

  const tokens = []
  const seen = new Set()
  const addTok = (tok) => {
    const clean = String(tok || '').trim()
    if (!clean || clean.length < 3 || clean.length > 48 || isHexBlob(clean)) return
    const key = clean.toLowerCase()
    if (seen.has(key) || GENERIC_FILLER.has(key)) return
    seen.add(key)
    tokens.push(clean)
  }

  for (const item of ranked.slice(0, 12)) {
    const combined = stripLocalPaths(`${item?.title || ''} ${item?.value || ''}`)
    for (const m of combined.matchAll(HIGH_SIGNAL_TOKEN_RE)) {
      addTok(m[0])
      if (tokens.length >= 4) return tokens
    }
    // Also check clean symbol-like titles without spaces
    const cleanTitle = stripLocalPaths(item?.title || '')
    if (/^[A-Za-z_][A-Za-z0-9_.-]{3,36}$/.test(cleanTitle)) {
      addTok(cleanTitle)
      if (tokens.length >= 4) return tokens
    }
  }
  return tokens
}

function extractGoalKeywords(rawGoal) {
  const cleaned = stripLocalPaths(rawGoal)
  if (!cleaned) return []

  const tokens = []
  const seen = new Set()
  const addTok = (tok) => {
    const t = String(tok || '').trim()
    if (!t || t.length < 2 || t.length > 48 || isHexBlob(t)) return
    const key = t.toLowerCase()
    if (seen.has(key) || GENERIC_FILLER.has(key)) return
    seen.add(key)
    tokens.push(t)
  }

  // 1. High-signal technical tokens first
  for (const m of cleaned.matchAll(HIGH_SIGNAL_TOKEN_RE)) {
    addTok(m[0])
  }

  // 2. Remaining meaningful ASCII identifiers/words and short CJK technical phrases
  const words = cleaned
    .replace(/https?:\/\/\S+/gi, ' ')
    .replace(/[()[\]{}<>"'`.,;:!?，。；：！？、|/\\]+/g, ' ')
    .split(/\s+/)
    .filter(Boolean)

  for (const w of words) {
    if (/^[A-Za-z][A-Za-z0-9_.-]{2,32}$/.test(w)) {
      addTok(w)
    } else if (/[\u4e00-\u9fff]{2,8}/.test(w) && w.length <= 12) {
      addTok(w)
    }
    if (tokens.length >= 7) break
  }

  return tokens
}

const INTEL_PLATFORM_ALIASES = {
  android: 'android',
  apk: 'android',
  ios: 'ios',
  ipa: 'ios',
  apple: 'ios',
  web: 'web',
  h5: 'web',
  har: 'web',
  js: 'web',
  miniapp: 'miniapp',
  miniprogram: 'miniapp',
  wxapkg: 'miniapp',
  wechat: 'miniapp',
  desktop: 'desktop',
  protocol: 'desktop',
  electron: 'desktop',
  pc: 'desktop',
}

function resolveIntelPlatform(explicitPlatform = '') {
  const raw = String(explicitPlatform || '').trim().toLowerCase()
  if (raw && Object.prototype.hasOwnProperty.call(INTEL_PLATFORM_ALIASES, raw)) {
    return INTEL_PLATFORM_ALIASES[raw]
  }
  if (swarmBridge?.getActivePlatform) {
    try {
      const fromBridge = String(swarmBridge.getActivePlatform() || '').trim().toLowerCase()
      if (fromBridge && Object.prototype.hasOwnProperty.call(INTEL_PLATFORM_ALIASES, fromBridge)) {
        return INTEL_PLATFORM_ALIASES[fromBridge]
      }
    } catch (_) {}
  }
  try {
    if (typeof globalThis?.localStorage?.getItem === 'function') {
      const saved = String(globalThis.localStorage.getItem('cap:platform:default') || '').trim().toLowerCase()
      if (saved && Object.prototype.hasOwnProperty.call(INTEL_PLATFORM_ALIASES, saved)) {
        return INTEL_PLATFORM_ALIASES[saved]
      }
    }
  } catch (_) {}
  return 'android'
}

function defaultFallbackIntelQuery(platform) {
  switch (resolveIntelPlatform(platform)) {
    case 'ios':
      return 'ios reverse engineering mach-o objc frida'
    case 'web':
      return 'web reverse engineering javascript ast wasm'
    case 'miniapp':
      return 'miniapp reverse engineering wxapkg wxs js'
    case 'desktop':
      return 'desktop reverse engineering elf pe mach-o frida'
    default:
      return 'android reverse engineering frida unidbg'
  }
}

function roleContextHint(role, platform = '') {
  const cleanRole = String(role || '').trim()
  const normPlatform = resolveIntelPlatform(platform)
  const byPlatform = {
    android: {
      'static-analyst': 'android reverse',
      'dynamic-debugger': 'frida hook',
      'algo-restorer': 'unidbg',
      'service-deployer': 'signer api',
    },
    ios: {
      'static-analyst': 'ios mach-o reverse',
      'dynamic-debugger': 'frida objc hook',
      'algo-restorer': 'ios crypto reverse',
      'service-deployer': 'ios signer api',
    },
    web: {
      'static-analyst': 'javascript ast deobfuscation',
      'dynamic-debugger': 'js hook devtools',
      'algo-restorer': 'js vmp wasm reverse',
      'service-deployer': 'node signer api',
    },
    miniapp: {
      'static-analyst': 'wxapkg miniapp unpack',
      'dynamic-debugger': 'miniapp js hook',
      'algo-restorer': 'miniapp sign reverse',
      'service-deployer': 'miniapp signer api',
    },
    desktop: {
      'static-analyst': 'binary reverse radare2',
      'dynamic-debugger': 'frida native hook',
      'algo-restorer': 'binary crypto reverse',
      'service-deployer': 'protocol signer api',
    },
  }
  return byPlatform[normPlatform]?.[cleanRole] || ''
}

/**
 * Build a clean, path-stripped, high-signal reverse engineering search query for
 * external intel lookup (GitHub / arXiv / CodeShare / Community).
 */
export function buildSuggestedIntelQuery({
  goal = '',
  packageName = '',
  targetSO = '',
  role = '',
  evidenceItems = [],
  platform = '',
} = {}) {
  const resolvedPlatform = resolveIntelPlatform(platform)
  const parts = []
  const seen = new Set()

  const pushUnique = (rawToken) => {
    const clean = stripLocalPaths(rawToken)
    if (!clean) return
    const key = clean.toLowerCase()
    if (seen.has(key)) return
    // Prevent duplicating substring tokens already captured
    for (const existing of seen) {
      if (existing.includes(key) && key.length < existing.length) return
    }
    seen.add(key)
    parts.push(clean)
  }

  const safePkg = extractSafePackageId(packageName)
  if (safePkg) pushUnique(safePkg)

  const safeSO = extractSafeBinaryName(targetSO)
  if (safeSO) pushUnique(safeSO)

  for (const tok of extractEvidenceKeywords(evidenceItems)) {
    pushUnique(tok)
  }

  for (const tok of extractGoalKeywords(goal)) {
    pushUnique(tok)
  }

  const hint = roleContextHint(role, resolvedPlatform)
  if (hint) {
    const joinedLower = parts.join(' ').toLowerCase()
    const hintWord = hint.split(' ')[0]
    if (!joinedLower.includes(hintWord) && parts.length < 7) {
      pushUnique(hint)
    }
  }

  const fallbackQuery = defaultFallbackIntelQuery(resolvedPlatform)
  if (parts.length === 0) {
    return fallbackQuery
  }

  // Cap query cleanly around ~120 chars for high precision across GitHub/arXiv/CodeShare
  let query = ''
  for (const token of parts) {
    const candidate = query ? `${query} ${token}` : token
    if (candidate.length > 120 && query.length > 0) break
    query = candidate
  }
  return query || fallbackQuery
}

// ==================== Search & Document Result Normalizers ====================

export function normalizeIntelSearchResult(raw, fallbackQuery = '', fallbackSources = []) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const items = Array.isArray(src.items)
    ? src.items.map((item, idx) => normalizeIntelItem(item, idx)).filter(Boolean)
    : []

  const sources = Array.isArray(src.sources)
    ? src.sources
        .map((s) => String(s || '').trim().toLowerCase())
        .filter((s) => INTEL_SOURCE_SET.has(s))
    : Array.isArray(fallbackSources)
      ? fallbackSources.filter((s) => INTEL_SOURCE_SET.has(s))
      : []

  const sourceCounts = {}
  if (src.source_counts && typeof src.source_counts === 'object') {
    for (const [k, v] of Object.entries(src.source_counts)) {
      const cleanK = String(k || '').trim().toLowerCase()
      if (INTEL_SOURCE_SET.has(cleanK)) {
        sourceCounts[cleanK] = clampInt(v, 0)
      }
    }
  } else {
    for (const item of items) {
      sourceCounts[item.source] = (sourceCounts[item.source] || 0) + 1
    }
  }

  return {
    query: typeof src.query === 'string' && src.query.trim() ? src.query.trim() : String(fallbackQuery || '').trim(),
    sources,
    items,
    source_counts: sourceCounts,
    warnings: dedupeStrings(src.warnings, 12),
    cached: Boolean(src.cached),
    duration_ms: clampInt(src.duration_ms, 0),
    searched_at: typeof src.searched_at === 'string' ? src.searched_at : '',
  }
}

export function normalizeIntelDocResult(raw, fallbackUrl = '') {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    url: typeof src.url === 'string' && src.url.trim() ? src.url.trim() : String(fallbackUrl || '').trim(),
    title: typeof src.title === 'string' ? src.title.trim() : '',
    content: typeof src.content === 'string' ? src.content : '',
    content_type: typeof src.content_type === 'string' ? src.content_type.trim() : '',
    truncated: Boolean(src.truncated),
    bytes_read: clampInt(src.bytes_read, 0),
    fetched_at: typeof src.fetched_at === 'string' ? src.fetched_at : '',
  }
}

// ==================== Async Wails RPC Wrappers ====================

/**
 * Search external public reverse-engineering intel sources via Wails RPC `SearchExternalIntel`.
 */
export async function searchExternalIntel(req = {}, apiOverride = null) {
  const api = appApi(apiOverride)
  if (!api?.SearchExternalIntel) {
    throw new Error('SearchExternalIntel backend RPC is unavailable.')
  }

  const query = String(req.query || '').trim()
  if (!query) {
    throw new Error('Search query is required.')
  }

  const rawSources = Array.isArray(req.sources) ? req.sources : DEFAULT_ONESHOT_INTEL_POLICY.sources
  const sources = INTEL_SOURCE_IDS.filter((id) =>
    rawSources.some((s) => String(s || '').trim().toLowerCase() === id),
  )
  const effectiveSources = sources.length > 0 ? sources : [...DEFAULT_ONESHOT_INTEL_POLICY.sources]

  const payload = {
    query,
    sources: effectiveSources,
    max_per_src: clampInt(req.max_per_src, 1, 12, DEFAULT_ONESHOT_INTEL_POLICY.max_per_source),
    target_hint: stripLocalPaths(String(req.target_hint || '').trim()),
  }

  const raw = await api.SearchExternalIntel(payload)
  return normalizeIntelSearchResult(raw, query, effectiveSources)
}

/**
 * Fetch full README / arXiv abstract / script preview for a single external intel URL.
 */
export async function fetchExternalIntelDoc(url, apiOverride = null) {
  const api = appApi(apiOverride)
  if (!api?.FetchExternalIntelDoc) {
    throw new Error('FetchExternalIntelDoc backend RPC is unavailable.')
  }
  const cleanUrl = String(url || '').trim()
  if (!cleanUrl) {
    throw new Error('External intel URL is required.')
  }
  const raw = await api.FetchExternalIntelDoc(cleanUrl)
  return normalizeIntelDocResult(raw, cleanUrl)
}

/**
 * Launch One-Shot Pure-Static (+ optional Dynamic) Reverse Mode via Wails RPC `StartOneShotReverse`.
 * Coordinates with aiSwarmState's registered bridge so aiSwarmSession / aiSwarmRunning stay in sync.
 */
export async function startOneShotReverse(req = {}, opts = {}) {
  const api = appApi(opts?.apiOverride || null)
  const bridge = opts?.bridge || swarmBridge
  if (!api?.StartOneShotReverse) {
    throw new Error(
      bridge?.translate
        ? bridge.translate('oneShotIntel.card.backendUnavailable')
        : 'StartOneShotReverse backend RPC is unavailable.',
    )
  }

  const activeCase = bridge?.getActiveCase ? bridge.getActiveCase() : null
  const caseId = String(req.case_id ?? activeCase?.id ?? '').trim()
  const caseName = String(req.case_name ?? activeCase?.name ?? '').trim()
  const includeDynamic = Boolean(req.include_dynamic)
  const laneCount = includeDynamic ? 4 : 3

  const roleModels = {}
  if (req.role_models && typeof req.role_models === 'object') {
    for (const [role, profileId] of Object.entries(req.role_models)) {
      const cleanRole = String(role || '').trim()
      const cleanProfile = String(profileId || '').trim()
      if (VALID_SWARM_ROLES.has(cleanRole) && cleanProfile) {
        roleModels[cleanRole] = cleanProfile
      }
    }
  }

  const selectedIntel = Array.isArray(req.selected_intel)
    ? req.selected_intel.map((item, idx) => normalizeIntelItem(item, idx)).filter(Boolean)
    : []

  const targetPlatform = resolveIntelPlatform(req.target_platform ?? req.platform ?? '')
  const packageId = String(req.package_id ?? '').trim()
  const targetPath = String(req.target_path ?? '').trim()

  const payload = {
    case_id: caseId,
    case_name: caseName,
    goal: String(req.goal || '').trim(),
    target_platform: targetPlatform,
    target_apk: String(req.target_apk ?? '').trim(),
    package_name: String(req.package_name ?? '').trim(),
    target_so: String(req.target_so ?? '').trim(),
    flow_id: String(req.flow_id ?? '').trim(),
    device_serial: String(req.device_serial ?? '').trim(),
    include_dynamic: includeDynamic,
    intel_policy: normalizeIntelPolicy(req.intel_policy),
    selected_intel: selectedIntel,
    role_models: roleModels,
    skill_ids: dedupeStrings(req.skill_ids, 40),
    locale: String(req.locale || (bridge?.getLocale ? bridge.getLocale() : 'en') || 'en').trim(),
  }
  if (packageId) payload.package_id = packageId
  if (targetPath) payload.target_path = targetPath

  const gen = bridge?.onStart ? bridge.onStart({ caseId, laneCount }) : 0

  try {
    const raw = await api.StartOneShotReverse(payload)
    if (bridge?.onComplete) {
      return bridge.onComplete(gen, raw)
    }
    return raw || null
  } catch (err) {
    if (bridge?.onError) {
      bridge.onError(gen, err)
    }
    throw err
  }
}
