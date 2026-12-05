import { writable, derived, get } from 'svelte/store'

export const PRIVACY_STYLES = ['redact', 'blur', 'strict']

export const PRIVACY_STORAGE_KEYS = {
  enabled: 'cap:privacy_mask_paths',
  style: 'cap:privacy_mask_style',
  extraTerms: 'cap:privacy_extra_terms',
}

const WORKSPACE_STD_SUBDIRS = new Set(['scripts', 'evidence', 'archive', 'deploy', 'reports'])
const MASK_DOTS = '••••'

function appApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

function parseBool(raw, fallback = false) {
  if (typeof raw === 'boolean') return raw
  if (raw === null || raw === undefined) return fallback
  const clean = String(raw).trim().toLowerCase()
  if (clean === '1' || clean === 'true' || clean === 'yes' || clean === 'on') return true
  if (clean === '0' || clean === 'false' || clean === 'no' || clean === 'off' || clean === '') return false
  return fallback
}

export function normalizePrivacyStyle(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  return PRIVACY_STYLES.includes(clean) ? clean : 'redact'
}

function readLocalStorage(key, fallback = '') {
  try {
    if (typeof localStorage === 'undefined') return fallback
    const val = localStorage.getItem(key)
    return val === null || val === undefined ? fallback : val
  } catch (_) {
    return fallback
  }
}

function writeLocalStorage(key, value) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, String(value))
    }
  } catch (_) {}
}

export function applyPrivacyDataset(enabled, style) {
  try {
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.dataset.privacyMask = enabled ? normalizePrivacyStyle(style) : 'off'
    }
  } catch (_) {}
}

const initialEnabled = parseBool(readLocalStorage(PRIVACY_STORAGE_KEYS.enabled, 'false'), false)
const initialStyle = normalizePrivacyStyle(readLocalStorage(PRIVACY_STORAGE_KEYS.style, 'redact'))
const initialExtraTerms = String(readLocalStorage(PRIVACY_STORAGE_KEYS.extraTerms, '') || '')

// Sync DOM dataset synchronously before first paint so blur/mask styling has zero flash
applyPrivacyDataset(initialEnabled, initialStyle)

export const privacyMaskEnabled = writable(initialEnabled)
export const privacyMaskStyle = writable(initialStyle)
export const privacyExtraTerms = writable(initialExtraTerms)
export const privacyKnownDirs = writable([])

export const privacyConfig = derived(
  [privacyMaskEnabled, privacyMaskStyle, privacyExtraTerms, privacyKnownDirs],
  ([$enabled, $style, $extraTerms, $knownDirs]) => ({
    enabled: Boolean($enabled),
    style: normalizePrivacyStyle($style),
    extraTerms: String($extraTerms || ''),
    knownDirs: Array.isArray($knownDirs) ? $knownDirs : [],
  }),
)

function persistBackendSetting(key, value) {
  try {
    const api = appApi()
    const res = api?.SetSetting?.(key, String(value))
    if (res && typeof res.catch === 'function') {
      res.catch(() => {})
    }
  } catch (_) {}
}

export function setPrivacyMaskEnabled(enabled, opts = {}) {
  const next = Boolean(enabled)
  privacyMaskEnabled.set(next)
  writeLocalStorage(PRIVACY_STORAGE_KEYS.enabled, next ? 'true' : 'false')
  applyPrivacyDataset(next, get(privacyMaskStyle))
  if (!opts.skipBackend) {
    persistBackendSetting('privacy_mask_paths', next ? 'true' : 'false')
  }
  return next
}

export function togglePrivacyMask() {
  return setPrivacyMaskEnabled(!get(privacyMaskEnabled))
}

export function setPrivacyMaskStyle(style, opts = {}) {
  const next = normalizePrivacyStyle(style)
  privacyMaskStyle.set(next)
  writeLocalStorage(PRIVACY_STORAGE_KEYS.style, next)
  applyPrivacyDataset(get(privacyMaskEnabled), next)
  if (!opts.skipBackend) {
    persistBackendSetting('privacy_mask_style', next)
  }
  return next
}

export function setPrivacyExtraTerms(terms, opts = {}) {
  const next = String(terms ?? '')
  privacyExtraTerms.set(next)
  writeLocalStorage(PRIVACY_STORAGE_KEYS.extraTerms, next)
  if (!opts.skipBackend) {
    persistBackendSetting('privacy_extra_terms', next)
  }
  return next
}

function normalizeKnownDir(raw) {
  const clean = String(raw || '').trim()
  if (!clean || clean.length < 2) return ''
  // Preserve root slash/drive if somehow passed, otherwise strip trailing slashes
  return clean.replace(/[\\/]+$/, '')
}

export function registerPrivacyKnownDirs(dirs) {
  const list = Array.isArray(dirs) ? dirs : []
  const seen = new Set()
  const normalized = []
  for (const raw of list) {
    const clean = normalizeKnownDir(raw)
    if (!clean || clean.length < 3) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    normalized.push(clean)
  }
  // Longest first so nested workspace paths match before parent paths
  normalized.sort((a, b) => b.length - a.length)
  privacyKnownDirs.set(normalized)
  return normalized
}

export async function syncPrivacyFromSettings(settingsOrApi) {
  let settings = null
  try {
    if (settingsOrApi && typeof settingsOrApi.GetSettings === 'function') {
      settings = await settingsOrApi.GetSettings().catch(() => null)
    } else if (settingsOrApi && typeof settingsOrApi.GetSetting === 'function') {
      const [enabled, style, extraTerms] = await Promise.all([
        settingsOrApi.GetSetting('privacy_mask_paths').catch(() => undefined),
        settingsOrApi.GetSetting('privacy_mask_style').catch(() => undefined),
        settingsOrApi.GetSetting('privacy_extra_terms').catch(() => undefined),
      ])
      settings = {}
      if (enabled !== undefined) settings.privacy_mask_paths = enabled
      if (style !== undefined) settings.privacy_mask_style = style
      if (extraTerms !== undefined) settings.privacy_extra_terms = extraTerms
    } else if (settingsOrApi && typeof settingsOrApi === 'object') {
      settings = settingsOrApi
    } else {
      const api = appApi()
      if (api?.GetSettings) {
        settings = await api.GetSettings().catch(() => null)
      }
    }
  } catch (_) {
    settings = null
  }

  if (settings && typeof settings === 'object') {
    if (Object.prototype.hasOwnProperty.call(settings, 'privacy_mask_paths') && settings.privacy_mask_paths !== undefined) {
      setPrivacyMaskEnabled(parseBool(settings.privacy_mask_paths, false), { skipBackend: true })
    }
    if (Object.prototype.hasOwnProperty.call(settings, 'privacy_mask_style') && settings.privacy_mask_style !== undefined) {
      setPrivacyMaskStyle(settings.privacy_mask_style, { skipBackend: true })
    }
    if (Object.prototype.hasOwnProperty.call(settings, 'privacy_extra_terms') && settings.privacy_extra_terms !== undefined) {
      setPrivacyExtraTerms(settings.privacy_extra_terms, { skipBackend: true })
    }
  } else {
    applyPrivacyDataset(get(privacyMaskEnabled), get(privacyMaskStyle))
  }

  return get(privacyConfig)
}

export function parsePrivacyExtraTerms(raw) {
  if (!raw) return []
  const items = Array.isArray(raw) ? raw : String(raw).split(/[,，;\n\r；]+/)
  const seen = new Set()
  const out = []
  for (const item of items) {
    const clean = String(item || '').trim()
    if (clean.length < 2) continue
    const key = clean.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(clean)
  }
  out.sort((a, b) => b.length - a.length)
  return out
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function applyExtraTerms(text, extraTermsRaw) {
  const terms = parsePrivacyExtraTerms(extraTermsRaw)
  if (terms.length === 0 || !text) return text
  const pattern = terms.map(escapeRegExp).join('|')
  if (!pattern) return text
  const re = new RegExp(pattern, 'gi')
  return text.replace(re, MASK_DOTS)
}

function extractSafeExtension(filename) {
  const clean = String(filename || '').trim()
  const idx = clean.lastIndexOf('.')
  if (idx <= 0 || idx === clean.length - 1) return ''
  const ext = clean.slice(idx)
  return /^\.[A-Za-z0-9]{1,10}$/.test(ext) ? ext : ''
}

function looksLikeFileBasename(segment) {
  const clean = String(segment || '').trim()
  if (!clean || clean === '.' || clean === '..') return false
  const idx = clean.lastIndexOf('.')
  if (idx <= 0 || idx === clean.length - 1) return false
  const ext = clean.slice(idx + 1)
  return /^[A-Za-z0-9]{1,10}$/.test(ext)
}

function matchWorkspaceSubdirPath(rawPath, knownDirs) {
  if (!Array.isArray(knownDirs) || knownDirs.length === 0) return null
  const normPath = rawPath.replace(/\\/g, '/')
  const normPathLower = normPath.toLowerCase()

  for (const rawDir of knownDirs) {
    const normDir = String(rawDir || '').replace(/\\/g, '/').replace(/\/+$/, '')
    if (!normDir || normDir.length < 3) continue
    const isWin = /^[A-Za-z]:\//.test(normDir) || normDir.startsWith('//')
    const matched = isWin
      ? normPathLower.startsWith(`${normDir.toLowerCase()}/`)
      : normPath.startsWith(`${normDir}/`)
    if (!matched) continue

    const rel = normPath.slice(normDir.length + 1).replace(/^\/+/, '')
    if (!rel) continue
    const parts = rel.split('/').filter(Boolean)
    if (parts.length < 2) continue
    const topDir = parts[0].toLowerCase()
    if (!WORKSPACE_STD_SUBDIRS.has(topDir)) continue
    const fileName = parts[parts.length - 1]
    if (parts.length === 2) {
      return `[workspace]/${parts[0]}/${fileName}`
    }
    return `[workspace]/${parts[0]}/${MASK_DOTS}/${fileName}`
  }
  return null
}

function classifyPath(rawPath) {
  const trimmed = String(rawPath || '').trim()
  const isTrailingSep = /[\\/]$/.test(trimmed)
  const stripped = trimmed.replace(/[\\/]+$/, '')

  // Windows UNC path: \\server\share\...
  if (/^\\\\[^\\]+/.test(stripped)) {
    const parts = stripped.slice(2).split('\\').filter(Boolean)
    return { kind: 'unc', sep: '\\', drive: '', parts, isTrailingSep }
  }

  // Windows drive path: C:\... or D:/...
  const winDrive = stripped.match(/^([A-Za-z]:)([\\/])(.*)$/)
  if (winDrive) {
    const drive = winDrive[1]
    const sep = winDrive[2]
    const rest = winDrive[3]
    const parts = rest.split(/[\\/]/).filter(Boolean)
    return { kind: 'windows', sep, drive, parts, isTrailingSep }
  }

  // Tilde home path: ~/...
  if (stripped === '~' || stripped.startsWith('~/')) {
    const rest = stripped === '~' ? '' : stripped.slice(2)
    const parts = rest.split('/').filter(Boolean)
    return { kind: 'home', sep: '/', drive: '', parts, isTrailingSep }
  }

  // macOS / Linux user home path: /Users/<user>/... or /home/<user>/...
  const unixHome = stripped.match(/^\/(?:Users|home)\/[^/]+(?:\/(.*))?$/)
  if (unixHome) {
    const rest = unixHome[1] || ''
    const parts = rest.split('/').filter(Boolean)
    return { kind: 'home', sep: '/', drive: '', parts, isTrailingSep }
  }

  // Other POSIX absolute path: /var/..., /opt/..., /tmp/..., /a/b/...
  if (stripped.startsWith('/')) {
    const parts = stripped.slice(1).split('/').filter(Boolean)
    return { kind: 'posix', sep: '/', drive: '', parts, isTrailingSep }
  }

  // Relative path with separators or bare segment
  const sep = stripped.includes('\\') && !stripped.includes('/') ? '\\' : '/'
  const parts = stripped.split(/[\\/]/).filter(Boolean)
  return { kind: 'relative', sep, drive: '', parts, isTrailingSep }
}

/**
 * Mask a local directory or file path according to privacyConfig.
 *
 * @param {string} rawPath
 * @param {{ enabled?: boolean, style?: string, extraTerms?: string, knownDirs?: string[] }} cfg
 * @param {{ isDir?: boolean, forceTextRedact?: boolean }} opts
 */
export function maskLocalPath(rawPath, cfg, opts = {}) {
  if (rawPath === null || rawPath === undefined) return ''
  const str = String(rawPath)
  if (!str.trim() || !cfg?.enabled) return str

  const style = normalizePrivacyStyle(cfg.style)
  const forceTextRedact = Boolean(opts.forceTextRedact)
  if (style === 'blur' && !forceTextRedact) {
    return str
  }

  const effectiveStyle = style === 'strict' ? 'strict' : 'redact'
  const info = classifyPath(str)
  const isDir = Boolean(opts.isDir) || info.isTrailingSep

  if (isDir) {
    if (effectiveStyle === 'strict') {
      return '[LOCAL DIR]'
    }
    const depthDots = info.parts.length >= 2 ? `${MASK_DOTS}${info.sep}${MASK_DOTS}` : MASK_DOTS
    if (info.kind === 'home') {
      return info.parts.length >= 2 ? `~/${MASK_DOTS}/${MASK_DOTS}` : `~/${MASK_DOTS}`
    }
    if (info.kind === 'windows') {
      return `${info.drive}${info.sep}${depthDots}`
    }
    if (info.kind === 'unc') {
      return `\\\\${MASK_DOTS}\\${MASK_DOTS}`
    }
    if (info.kind === 'posix') {
      return `/${depthDots}`
    }
    return info.parts.length >= 2 ? `${MASK_DOTS}${info.sep}${MASK_DOTS}` : MASK_DOTS
  }

  // File path masking
  const fileName = info.parts.length > 0 ? info.parts[info.parts.length - 1] : str.trim()

  if (effectiveStyle === 'strict') {
    const ext = extractSafeExtension(fileName)
    return `[LOCAL]/${MASK_DOTS}${ext}`
  }

  // Check if file lives inside a known workspace's standard subdir (scripts/evidence/archive/deploy/reports)
  const wsRelative = matchWorkspaceSubdirPath(str.trim(), cfg.knownDirs)
  if (wsRelative) {
    return applyExtraTerms(wsRelative, cfg.extraTerms)
  }

  const safeFile = applyExtraTerms(fileName, cfg.extraTerms)
  if (info.kind === 'home') {
    return `~/${MASK_DOTS}/${safeFile}`
  }
  if (info.kind === 'windows') {
    return `${info.drive}${info.sep}${MASK_DOTS}${info.sep}${safeFile}`
  }
  if (info.kind === 'unc') {
    return `\\\\${MASK_DOTS}\\${safeFile}`
  }
  if (info.kind === 'posix') {
    return `/${MASK_DOTS}/${safeFile}`
  }
  if (info.parts.length > 1) {
    return `${MASK_DOTS}${info.sep}${safeFile}`
  }
  return safeFile
}

/**
 * Always returns text-redacted path for HTML title/tooltip attributes
 * so hovering NEVER reveals the real folder name even in blur mode.
 */
export function maskTooltipPath(rawPath, cfg, opts = {}) {
  return maskLocalPath(rawPath, cfg, { ...opts, forceTextRedact: true })
}

function splitTrailingPunctuation(token) {
  const m = token.match(/^(.*?)([.,;:!?]+)$/)
  if (!m) return { core: token, trail: '' }
  return { core: m[1], trail: m[2] }
}

function maskEmbeddedPathToken(rawToken, cfg, forceDir = false) {
  const { core, trail } = splitTrailingPunctuation(rawToken)
  if (!core) return rawToken
  const hasTrailingSep = /[\\/]$/.test(core)
  const stripped = core.replace(/[\\/]+$/, '')
  const parts = stripped.split(/[\\/]/).filter(Boolean)
  const lastSeg = parts.length > 0 ? parts[parts.length - 1] : ''
  const isDir = forceDir || hasTrailingSep || !looksLikeFileBasename(lastSeg)
  return maskLocalPath(core, cfg, { isDir, forceTextRedact: true }) + trail
}

const WIN_DRIVE_PATH_RE = /(^|[^\w])([A-Za-z]:(?:\\|\/)[^\s"'`<>|()[\]{};]+)/g
const WIN_UNC_PATH_RE = /(^|[\s"'`(=:,\[])(\\\\[^\s\\"'`<>|()[\]{};]+\\[^\s"'`<>|()[\]{};]+)/g
const TILDE_PATH_RE = /(^|[\s"'`(=:,\[])(~\/[^\s"'`<>|()[\]{},;]+)/g
const POSIX_OS_ROOT_PATH_RE =
  /(^|[\s"'`(=:,\[])(\/(?:Users|home|Volumes|private|var|tmp|opt|etc|usr|Library|Applications|mnt|srv|root)\/[^\s"'`<>|()[\]{},;]+)/g

/**
 * Mask embedded local filesystem paths and custom extraTerms in free-form text
 * (Terminal output, Copilot replies, tool logs, Toasts, Writeups) without
 * corrupting HTTP/HTTPS URLs, API endpoint paths, or JSON keys.
 */
export function maskPathsInText(text, cfg) {
  if (text === null || text === undefined) return ''
  let out = String(text)
  if (!out || !cfg?.enabled) return out

  const effectiveCfg = {
    enabled: true,
    style: normalizePrivacyStyle(cfg.style) === 'strict' ? 'strict' : 'redact',
    extraTerms: cfg.extraTerms || '',
    knownDirs: Array.isArray(cfg.knownDirs) ? cfg.knownDirs : [],
  }

  // 1. Known workspace roots (longest-first) + optional subpath
  if (effectiveCfg.knownDirs.length > 0) {
    const sortedDirs = [...effectiveCfg.knownDirs]
      .map(normalizeKnownDir)
      .filter((d) => d.length >= 3)
      .sort((a, b) => b.length - a.length)

    for (const dir of sortedDirs) {
      const escaped = escapeRegExp(dir)
      const isWin = /^[A-Za-z]:[\\/]/.test(dir) || dir.startsWith('\\\\')
      const re = new RegExp(`(${escaped})((?:[\\\\/][^\\s"'\`<>|()[\\]{},;]+)?)`, isWin ? 'gi' : 'g')
      out = out.replace(re, (match, base, sub, offset, fullStr) => {
        const nextChar = fullStr[offset + match.length] || ''
        // Avoid matching prefix of a sibling folder name like /ws matching /ws-2 when sub is empty
        if (!sub && nextChar && /[\w.-]/.test(nextChar)) {
          return match
        }
        if (!sub) {
          return maskLocalPath(base, effectiveCfg, { isDir: true, forceTextRedact: true })
        }
        return maskEmbeddedPathToken(`${base}${sub}`, effectiveCfg, false)
      })
    }
  }

  // 2. Windows drive paths (C:\... or D:/...)
  out = out.replace(WIN_DRIVE_PATH_RE, (full, prefix, token) => {
    return `${prefix}${maskEmbeddedPathToken(token, effectiveCfg, false)}`
  })

  // 3. Windows UNC paths (\\server\share\...)
  out = out.replace(WIN_UNC_PATH_RE, (full, prefix, token) => {
    return `${prefix}${maskEmbeddedPathToken(token, effectiveCfg, false)}`
  })

  // 4. Home tilde paths (~/...)
  out = out.replace(TILDE_PATH_RE, (full, prefix, token) => {
    return `${prefix}${maskEmbeddedPathToken(token, effectiveCfg, false)}`
  })

  // 5. Known POSIX OS roots (/Users/..., /home/..., /Volumes/..., /private/..., /var/..., /tmp/..., /opt/..., etc.)
  out = out.replace(POSIX_OS_ROOT_PATH_RE, (full, prefix, token) => {
    return `${prefix}${maskEmbeddedPathToken(token, effectiveCfg, false)}`
  })

  // 6. Custom extra sensitive keywords/folder names
  out = applyExtraTerms(out, effectiveCfg.extraTerms)

  return out
}
