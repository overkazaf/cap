import { get } from 'svelte/store'
import { translate } from './i18n.js'
import { toast } from './toast.js'
import { privacyConfig, maskPathsInText, maskLocalPath } from './privacyState.js'

const DEFAULT_APK_EXTS = Object.freeze(['apk', 'xapk', 'apks'])

function getAppApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

function getWailsRuntime() {
  if (typeof window === 'undefined') return null
  return window?.runtime || null
}

/**
 * Normalize extension filters from string ("*.apk;*.so") or array ([".pem", "CRT"])
 * into a deduplicated lowercase array of bare extensions without dots/wildcards,
 * matching Go's OpenFileDialog(title, exts any).
 */
export function normalizeDialogExts(exts) {
  if (!exts) return []
  const rawTokens = Array.isArray(exts) ? exts : [String(exts)]
  const seen = new Set()
  const out = []

  for (const token of rawTokens) {
    const parts = String(token ?? '').split(/[;,\s]+/)
    for (const part of parts) {
      let clean = part.trim().toLowerCase()
      while (clean.startsWith('*') || clean.startsWith('.')) {
        clean = clean.slice(1)
      }
      if (!clean || clean === '*' || /[*/\\:?"<>|]/.test(clean)) continue
      if (seen.has(clean)) continue
      seen.add(clean)
      out.push(clean)
    }
  }
  return out
}

async function writeClipboardRaw(text) {
  const value = String(text ?? '')
  if (typeof navigator !== 'undefined' && navigator?.clipboard?.writeText) {
    await navigator.clipboard.writeText(value)
    return true
  }
  if (typeof document !== 'undefined' && document?.body && typeof document.createElement === 'function') {
    const ta = document.createElement('textarea')
    ta.value = value
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    ta.style.pointerEvents = 'none'
    document.body.appendChild(ta)
    try {
      ta.select()
      const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : false
      return Boolean(ok)
    } finally {
      if (ta.parentNode) ta.parentNode.removeChild(ta)
    }
  }
  throw new Error('Clipboard API unavailable')
}

/**
 * Copy text to clipboard with optional privacy path masking and toast feedback.
 */
export async function copyTextWithFeedback(text, { maskPrivacy = false, label = '', silent = false } = {}) {
  const raw = text === null || text === undefined ? '' : String(text)
  const cfg = get(privacyConfig)
  const finalText = maskPrivacy && cfg?.enabled ? maskPathsInText(raw, cfg) : raw

  try {
    await writeClipboardRaw(finalText)
    if (!silent) {
      toast.success(label || translate('ui.copied'))
    }
    return true
  } catch (err) {
    if (!silent) {
      const errMsg = maskPathsInText(err?.message || String(err), cfg)
      toast.error(translate('ui.copyFailed', { error: errMsg }))
    }
    return false
  }
}

/**
 * Save a text artifact using native Wails SaveTextWithDialog first, falling back
 * to browser Blob download only when the native Wails RPC is absent.
 * Returns { saved, cancelled, path, method, error? } and emits NO toast on user cancel.
 */
export async function saveTextArtifact({
  filename = 'export.txt',
  content = '',
  mime = 'text/plain;charset=utf-8',
  maskPrivacy = false,
  toastLabel = '',
  silent = false,
} = {}) {
  const cleanName = String(filename || '').trim() || 'export.txt'
  const rawContent = content === null || content === undefined ? '' : String(content)
  const cfg = get(privacyConfig)
  const finalText = maskPrivacy && cfg?.enabled ? maskPathsInText(rawContent, cfg) : rawContent

  const api = getAppApi()
  if (typeof api?.SaveTextWithDialog === 'function') {
    try {
      const savedPath = await api.SaveTextWithDialog(cleanName, finalText)
      const trimmedPath = String(savedPath || '').trim()
      if (!trimmedPath) {
        return { saved: false, cancelled: true, path: '', method: 'native' }
      }
      if (!silent) {
        const displayPath = maskLocalPath(trimmedPath, cfg, { forceTextRedact: true })
        toast.success(toastLabel || translate('ui.savedTo', { path: displayPath }))
      }
      return { saved: true, cancelled: false, path: trimmedPath, method: 'native' }
    } catch (err) {
      const errMsg = maskPathsInText(err?.message || String(err), cfg)
      if (!silent) {
        toast.error(translate('ui.saveFailed', { error: errMsg }))
      }
      return { saved: false, cancelled: false, path: '', method: 'native', error: errMsg }
    }
  }

  // Browser dev fallback only when Wails native RPC is absent
  if (
    typeof document !== 'undefined' &&
    typeof Blob !== 'undefined' &&
    typeof URL !== 'undefined' &&
    typeof URL.createObjectURL === 'function'
  ) {
    let objectUrl = ''
    try {
      const blob = new Blob([finalText], { type: mime || 'text/plain;charset=utf-8' })
      objectUrl = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = objectUrl
      anchor.download = cleanName
      anchor.style.display = 'none'
      document.body.appendChild(anchor)
      anchor.click()
      if (anchor.parentNode) anchor.parentNode.removeChild(anchor)
      if (!silent) {
        toast.success(toastLabel || translate('ui.saved', { name: cleanName }))
      }
      return { saved: true, cancelled: false, path: cleanName, method: 'blob' }
    } catch (err) {
      const errMsg = maskPathsInText(err?.message || String(err), cfg)
      if (!silent) {
        toast.error(translate('ui.saveFailed', { error: errMsg }))
      }
      return { saved: false, cancelled: false, path: '', method: 'blob', error: errMsg }
    } finally {
      if (objectUrl && typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(objectUrl)
      }
    }
  }

  const unavailableMsg = 'Save dialog unavailable'
  if (!silent) {
    toast.error(translate('ui.saveFailed', { error: unavailableMsg }))
  }
  return { saved: false, cancelled: false, path: '', method: 'none', error: unavailableMsg }
}

/**
 * Reveal a local file or directory in the OS file manager via Wails OpenFileInSystem.
 * On failure or unavailability, displays a clean error toast and falls back to copying
 * the privacy-aware path to the clipboard.
 */
export async function revealPathInSystem(path, fallbackDir = '', { silent = false } = {}) {
  const target = String(path || '').trim() || String(fallbackDir || '').trim()
  if (!target) {
    return { ok: false, path: '', copied: false, method: 'none', error: 'empty path' }
  }

  const cfg = get(privacyConfig)
  const api = getAppApi()

  if (typeof api?.OpenFileInSystem === 'function') {
    try {
      await api.OpenFileInSystem(target)
      return { ok: true, path: target, copied: false, method: 'native' }
    } catch (err) {
      const errMsg = maskPathsInText(err?.message || String(err), cfg)
      const fallbackCopyValue = cfg?.enabled ? maskLocalPath(target, cfg, { forceTextRedact: true }) : target
      let copied = false
      try {
        copied = await writeClipboardRaw(fallbackCopyValue)
      } catch (_) {
        copied = false
      }
      if (!silent) {
        toast.error(
          copied
            ? translate('ui.openFallbackCopied')
            : translate('ui.openFailed', { error: errMsg })
        )
      }
      return { ok: false, path: target, copied, method: 'native', error: errMsg }
    }
  }

  const fallbackCopyValue = cfg?.enabled ? maskLocalPath(target, cfg, { forceTextRedact: true }) : target
  let copied = false
  try {
    copied = await writeClipboardRaw(fallbackCopyValue)
  } catch (_) {
    copied = false
  }
  if (!silent) {
    if (copied) {
      toast.warning(translate('ui.openFallbackCopied'))
    } else {
      toast.error(translate('ui.openFailed', { error: 'OpenFileInSystem unavailable' }))
    }
  }
  return { ok: false, path: target, copied, method: 'clipboard', error: 'OpenFileInSystem unavailable' }
}

/**
 * Open a native OS file/directory/APK picker dialog.
 * Normalizes mode ('file' | 'dir' | 'apk') and passes a clean bare extension array
 * to Go's OpenFileDialog(title, exts any). Returns empty string when cancelled.
 */
export async function pickNativePath({ mode = 'file', title = '', exts = [], silent = false } = {}) {
  const rawMode = String(mode || 'file').trim().toLowerCase()
  const normMode =
    rawMode === 'dir' || rawMode === 'directory' || rawMode === 'folder'
      ? 'dir'
      : rawMode === 'apk'
        ? 'apk'
        : 'file'
  const cleanTitle = String(title || '').trim()
  const normExts = normalizeDialogExts(exts)

  const api = getAppApi()
  if (!api) return ''

  try {
    if (normMode === 'dir') {
      if (typeof api.OpenDirectoryDialog !== 'function') return ''
      const selected = await api.OpenDirectoryDialog(cleanTitle || translate('ui.pickDir'))
      return String(selected || '').trim()
    }

    if (normMode === 'apk') {
      if (typeof api.PickAPKFile === 'function' && normExts.length === 0) {
        const selected = await api.PickAPKFile()
        return String(selected || '').trim()
      }
      if (typeof api.OpenFileDialog === 'function') {
        const apkExts = normExts.length > 0 ? normExts : [...DEFAULT_APK_EXTS]
        const selected = await api.OpenFileDialog(cleanTitle || translate('ui.pickApk'), apkExts)
        return String(selected || '').trim()
      }
      return ''
    }

    if (typeof api.OpenFileDialog !== 'function') return ''
    const selected = await api.OpenFileDialog(cleanTitle || translate('ui.pickFile'), normExts)
    return String(selected || '').trim()
  } catch (err) {
    if (!silent) {
      const errMsg = maskPathsInText(err?.message || String(err), get(privacyConfig))
      toast.error(translate('ui.pickFailed', { error: errMsg }))
    }
    return ''
  }
}

/**
 * Open an external HTTP/HTTPS/mailto URL via Wails BrowserOpenURL with clipboard fallback.
 * Avoids raw external anchor navigation inside Wails WKWebView.
 */
export async function openExternalURL(url, { silent = false } = {}) {
  const clean = String(url || '').trim()
  if (!clean || !/^(https?:\/\/|mailto:)/i.test(clean)) {
    return { ok: false, method: 'rejected', url: clean }
  }

  const rt = getWailsRuntime()
  if (typeof rt?.BrowserOpenURL === 'function') {
    try {
      rt.BrowserOpenURL(clean)
      return { ok: true, method: 'wails', url: clean }
    } catch (_) {
      // Fall through to clipboard fallback
    }
  }

  const copied = await copyTextWithFeedback(clean, {
    maskPrivacy: false,
    label: translate('ui.urlCopied'),
    silent,
  })
  return { ok: copied, method: 'clipboard', url: clean }
}
