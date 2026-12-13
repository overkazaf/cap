import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { pkgDownload } from './locales/pkgDownload.js'
import {
  PKG_DOWNLOAD_PROGRESS_EVENT,
  DOWNLOAD_PLATFORMS,
  DOWNLOAD_STATUSES,
  DOWNLOAD_PLATFORM_META,
  DOWNLOAD_STATUS_META,
  downloadTasks,
  downloadLoading,
  activeDownloadCount,
  downloadStats,
  hasDownloadManagerRpc,
  initDownloadListeners,
  refreshPackageDownloads,
  enqueueDownload,
  cancelDownload,
  retryDownload,
  removeDownload,
  clearCompletedDownloads,
  normalizeDownloadTask,
  upsertDownloadTask,
  formatSpeed,
  formatETA,
  formatDownloadBytes,
  inferPlatformFromURL,
  isValidDownloadURL,
  isValidSha256Hex,
  resolveStaticRETarget,
  maskUrlForDisplay,
} from './pkgDownloadState.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const DOWNLOAD_MGR_PATH = resolve(__dirname, '../components/PackageDownloadManager.svelte')
const ONESHOT_CARD_PATH = resolve(__dirname, '../components/OneShotLaunchCard.svelte')
const PKG_DL_LOCALE_PATH = resolve(__dirname, './locales/pkgDownload.js')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')

const STRICT_EMOJI_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

function loadVerifiedIcons() {
  const src = readFileSync(ICON_SVELTE_PATH, 'utf8')
  const icons = new Set()
  for (const m of src.matchAll(/^\s*'([a-z0-9-]+)'\s*:/gm)) {
    icons.add(m[1])
  }
  return icons
}

function flattenKeys(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj || {})) {
    const next = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      flattenKeys(v, next, out)
    } else {
      out[next] = String(v ?? '')
    }
  }
  return out
}

test('constants, platform/status metadata, and verified Icon.svelte names match Wave 2 contract', () => {
  assert.equal(PKG_DOWNLOAD_PROGRESS_EVENT, 'pkgvault:download-progress')
  assert.deepEqual(DOWNLOAD_PLATFORMS, ['auto', 'windows', 'macos', 'ios', 'android', 'miniapp'])
  assert.deepEqual(DOWNLOAD_STATUSES, ['queued', 'downloading', 'completed', 'failed', 'cancelled'])

  const verifiedIcons = loadVerifiedIcons()
  for (const meta of Object.values(DOWNLOAD_PLATFORM_META)) {
    assert.ok(verifiedIcons.has(meta.icon), `Platform icon "${meta.icon}" missing in Icon.svelte`)
    assert.ok(meta.tone && meta.labelKey)
  }
  for (const meta of Object.values(DOWNLOAD_STATUS_META)) {
    assert.ok(verifiedIcons.has(meta.icon), `Status icon "${meta.icon}" missing in Icon.svelte`)
    assert.ok(meta.tone && meta.labelKey)
  }
})

test('inferPlatformFromURL detects Windows, macOS, iOS, Android, MiniApp, query hints, and auto fallback', () => {
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/AppSetup-2.1.exe'), 'windows')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/AppSetup.msi?token=abc'), 'windows')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/native.dll'), 'windows')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/Client-arm64.dmg'), 'macos')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/Client.pkg'), 'macos')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/app.asar'), 'macos')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/App.app.zip'), 'macos')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/MobileApp.ipa'), 'ios')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/app-release.apk'), 'android')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/bundle.xapk'), 'android')
  assert.equal(inferPlatformFromURL('https://cdn.example.com/releases/pkg.wxapkg'), 'miniapp')
  assert.equal(inferPlatformFromURL('https://dl.example.com/get?file=target-win.exe'), 'windows')
  assert.equal(inferPlatformFromURL('https://dl.example.com/releases/tool-darwin-arm64.tar.gz'), 'macos')
  assert.equal(inferPlatformFromURL('https://dl.example.com/releases/tool-win64.zip'), 'windows')
  assert.equal(inferPlatformFromURL('https://dl.example.com/releases/unknown-archive.tar.gz'), 'auto')
  assert.equal(inferPlatformFromURL(''), 'auto')
})

test('formatSpeed, formatETA, formatDownloadBytes, URL and SHA-256 validators handle all edge cases', () => {
  assert.equal(formatSpeed(0), '0 B/s')
  assert.equal(formatSpeed(-100), '0 B/s')
  assert.equal(formatSpeed(NaN), '0 B/s')
  assert.equal(formatSpeed(512), '512 B/s')
  assert.equal(formatSpeed(1536), '1.5 KB/s')
  assert.equal(formatSpeed(5.25 * 1024 * 1024), '5.3 MB/s')
  assert.equal(formatSpeed(1.5 * 1024 * 1024 * 1024), '1.50 GB/s')

  assert.equal(formatETA(0), '—')
  assert.equal(formatETA(-3), '—')
  assert.equal(formatETA(NaN), '—')
  assert.equal(formatETA(9), '9s')
  assert.equal(formatETA(60), '1m')
  assert.equal(formatETA(135), '2m 15s')
  assert.equal(formatETA(3600), '1h')
  assert.equal(formatETA(3665), '1h 1m')

  assert.equal(formatDownloadBytes(0), '0 B')
  assert.equal(formatDownloadBytes(2048), '2.0 KB')
  assert.equal(formatDownloadBytes(10 * 1024 * 1024), '10.0 MB')

  assert.equal(isValidDownloadURL('https://example.com/app.apk'), true)
  assert.equal(isValidDownloadURL('http://cdn.example.com/app.exe'), true)
  assert.equal(isValidDownloadURL('file:///etc/passwd'), false)
  assert.equal(isValidDownloadURL('javascript:alert(1)'), false)
  assert.equal(isValidDownloadURL('not-a-url'), false)

  assert.equal(isValidSha256Hex(''), true)
  assert.equal(isValidSha256Hex('a'.repeat(64)), true)
  assert.equal(isValidSha256Hex('ABCDEF0123456789'.repeat(4)), true)
  assert.equal(isValidSha256Hex('short'), false)
  assert.equal(isValidSha256Hex('g'.repeat(64)), false)
})

test('upsertDownloadTask updates immutably and prioritizes downloading -> queued -> newest terminal', () => {
  const initial = [
    normalizeDownloadTask({
      id: 'dl-old',
      url: 'https://example.com/old.apk',
      filename: 'old.apk',
      status: 'completed',
      bytes_done: 1000,
      total_bytes: 1000,
      created_at: '2026-12-13T10:00:00Z',
    }),
  ]

  const withQueued = upsertDownloadTask(initial, {
    id: 'dl-q',
    url: 'https://example.com/setup.exe',
    status: 'queued',
    created_at: '2026-12-13T10:05:00Z',
  })
  assert.equal(initial.length, 1, 'input array must not be mutated')
  assert.deepEqual(
    withQueued.map((t) => t.id),
    ['dl-q', 'dl-old'],
  )
  assert.equal(withQueued[0].platform, 'windows')

  const withActive = upsertDownloadTask(withQueued, {
    id: 'dl-active',
    url: 'https://example.com/app.dmg',
    status: 'downloading',
    bytes_done: 500,
    total_bytes: 1000,
    speed_bps: 204800,
    eta_sec: 12,
    created_at: '2026-12-13T10:02:00Z',
  })
  assert.deepEqual(
    withActive.map((t) => t.id),
    ['dl-active', 'dl-q', 'dl-old'],
  )
  assert.equal(withActive[0].percent, 50)
  assert.equal(withActive[0].platform, 'macos')

  // Updating existing task transitions it cleanly
  const afterFinish = upsertDownloadTask(withActive, {
    id: 'dl-active',
    status: 'completed',
    bytes_done: 1000,
    total_bytes: 1000,
    percent: 100,
    file_path: '/tmp/vault/app.dmg',
    package_id: 'pkg-macos-1',
  })
  assert.deepEqual(
    afterFinish.map((t) => t.id),
    ['dl-q', 'dl-active', 'dl-old'],
  )
  assert.equal(afterFinish[1].url, 'https://example.com/app.dmg', 'preserves existing url on partial update')
  assert.equal(afterFinish[1].package_id, 'pkg-macos-1')
})

test('resolveStaticRETarget routes PE, macOS/ASAR, iOS IPA, and Android APK cleanly', () => {
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/client.exe', filename: 'client.exe', platform: 'windows' }),
    { subTab: 'native', nativeMode: 'pe', binaryPath: '/dl/client.exe' },
  )
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/core.dll', filename: 'core.dll', platform: 'desktop' }),
    { subTab: 'native', nativeMode: 'pe', binaryPath: '/dl/core.dll' },
  )
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/app.asar', filename: 'app.asar', platform: 'macos' }),
    { subTab: 'native', nativeMode: 'macos', binaryPath: '/dl/app.asar' },
  )
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/Desktop.app', filename: 'Desktop.app', platform: 'macos' }),
    { subTab: 'native', nativeMode: 'macos', binaryPath: '/dl/Desktop.app' },
  )
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/Mobile.ipa', filename: 'Mobile.ipa', platform: 'ios' }),
    { subTab: 'native', nativeMode: 'ios', binaryPath: '/dl/Mobile.ipa' },
  )
  assert.deepEqual(
    resolveStaticRETarget({ file_path: '/dl/app.apk', filename: 'app.apk', platform: 'android' }),
    { subTab: 'native', nativeMode: 'elf', binaryPath: '/dl/app.apk', apkPath: '/dl/app.apk' },
  )
})

test('maskUrlForDisplay honors disabled, redact, blur, and strict privacy modes', () => {
  const secretUrl = 'https://alice:pw@cdn.secretcorp.com/builds/app.exe?token=xyz123'
  assert.equal(maskUrlForDisplay(secretUrl, { enabled: false }), secretUrl)

  const redacted = maskUrlForDisplay(secretUrl, {
    enabled: true,
    style: 'redact',
    extraTerms: 'secretcorp',
  })
  assert.equal(redacted.includes('alice'), false)
  assert.equal(redacted.includes('xyz123'), false)
  assert.equal(redacted.includes('secretcorp'), false)

  assert.equal(maskUrlForDisplay(secretUrl, { enabled: true, style: 'blur' }), secretUrl)

  const strict = maskUrlForDisplay(secretUrl, { enabled: true, style: 'strict' })
  assert.equal(strict, 'https://••••/app.exe')
})

test('Wails RPC wrappers & pkgvault:download-progress listener maintain reactive stores cleanly', async () => {
  downloadTasks.set([])
  let listenerCallback = null
  let unsubscribed = false

  const mockRuntime = {
    EventsOn(eventName, cb) {
      assert.equal(eventName, 'pkgvault:download-progress')
      listenerCallback = cb
      return () => {
        unsubscribed = true
      }
    },
  }

  let capturedEnqueue = null
  const mockApi = {
    async ListPackageDownloads() {
      return [
        {
          id: 'dl-1',
          url: 'https://example.com/a.apk',
          filename: 'a.apk',
          platform: 'android',
          status: 'completed',
          bytes_done: 1024,
          total_bytes: 1024,
          percent: 100,
          file_path: '/vault/a.apk',
          package_id: 'pkg-1',
          created_at: '2026-12-13T10:00:00Z',
        },
      ]
    },
    async EnqueuePackageDownload(req) {
      capturedEnqueue = req
      return {
        id: 'dl-2',
        url: req.url,
        filename: req.filename || 'setup.exe',
        platform: req.platform || 'windows',
        status: 'queued',
        bytes_done: 0,
        total_bytes: 0,
        percent: 0,
        created_at: '2026-12-13T10:05:00Z',
      }
    },
    async CancelPackageDownload(id) {
      return id === 'dl-2'
    },
    async RetryPackageDownload(id) {
      return {
        id,
        url: 'https://example.com/setup.exe',
        filename: 'setup.exe',
        platform: 'windows',
        status: 'queued',
        resumable: true,
        bytes_done: 512,
        total_bytes: 2048,
        percent: 25,
      }
    },
    async RemovePackageDownload(id) {
      return id === 'dl-1'
    },
    async ClearCompletedPackageDownloads() {
      return 1
    },
  }

  assert.equal(hasDownloadManagerRpc(mockApi), true)
  assert.equal(hasDownloadManagerRpc({}), false)

  const seenTransitions = []
  const secondaryTransitions = []
  const off = initDownloadListeners((task, prev) => {
    seenTransitions.push({ id: task.id, from: prev?.status || '', to: task.status })
  }, mockRuntime)
  const offSecondary = initDownloadListeners((task, prev) => {
    secondaryTransitions.push({ id: task.id, from: prev?.status || '', to: task.status })
  }, mockRuntime)

  await refreshPackageDownloads(mockApi)
  assert.equal(get(downloadLoading), false)
  assert.equal(get(downloadTasks).length, 1)
  assert.equal(get(downloadStats).completed, 1)
  assert.equal(get(activeDownloadCount), 0)

  await enqueueDownload(
    {
      url: 'https://example.com/setup.exe',
      platform: 'auto',
      expected_sha256: 'a'.repeat(64),
      auto_import: true,
    },
    mockApi,
  )
  assert.equal(capturedEnqueue.platform, '')
  assert.equal(capturedEnqueue.auto_import, true)
  assert.equal(get(activeDownloadCount), 1)
  assert.equal(get(downloadStats).queued, 1)

  // Live progress event: downloading -> completed
  listenerCallback({
    id: 'dl-2',
    status: 'downloading',
    bytes_done: 1024,
    total_bytes: 2048,
    percent: 50,
    speed_bps: 1048576,
    eta_sec: 1,
  })
  assert.equal(get(downloadStats).active, 1)
  assert.equal(get(downloadStats).queued, 0)
  assert.equal(get(activeDownloadCount), 1)

  // Cancel -> Retry -> Complete
  assert.equal(await cancelDownload('dl-2', mockApi), true)
  assert.equal(get(downloadTasks).find((t) => t.id === 'dl-2')?.status, 'cancelled')
  assert.equal(get(activeDownloadCount), 0)

  await retryDownload('dl-2', mockApi)
  assert.equal(get(downloadTasks).find((t) => t.id === 'dl-2')?.status, 'queued')
  assert.equal(get(activeDownloadCount), 1)

  listenerCallback({
    id: 'dl-2',
    status: 'completed',
    bytes_done: 2048,
    total_bytes: 2048,
    percent: 100,
    file_path: '/vault/setup.exe',
    package_id: 'pkg-win-2',
  })
  assert.equal(get(downloadStats).completed, 2)
  assert.equal(get(activeDownloadCount), 0)
  assert.deepEqual(seenTransitions[seenTransitions.length - 1], {
    id: 'dl-2',
    from: 'queued',
    to: 'completed',
  })
  assert.deepEqual(secondaryTransitions[secondaryTransitions.length - 1], {
    id: 'dl-2',
    from: 'queued',
    to: 'completed',
  })

  // Remove one & clear remaining completed
  assert.equal(await removeDownload('dl-1', false, mockApi), true)
  assert.equal(get(downloadTasks).length, 1)
  assert.equal(await clearCompletedDownloads(mockApi), 1)
  assert.equal(get(downloadTasks).length, 0)

  off()
  assert.equal(unsubscribed, false, 'shared Wails listener stays active until last subscriber leaves')
  offSecondary()
  assert.equal(unsubscribed, true)
})

test('pkgDownload locale registers dynamically in i18n with 100% EN <-> zh-CN parity and 0 emojis', () => {
  const localeSrc = readFileSync(PKG_DL_LOCALE_PATH, 'utf8')
  assert.equal(STRICT_EMOJI_RE.test(localeSrc), false, 'pkgDownload.js must have ZERO emojis or dingbats')

  const enFlat = flattenKeys(pkgDownload.en)
  const zhFlat = flattenKeys(pkgDownload['zh-CN'])
  assert.deepEqual(Object.keys(enFlat), Object.keys(zhFlat), 'pkgDownload EN and zh-CN keys must match 100%')

  // Verify dynamic registration works without modifying i18n.js
  assert.equal(translate('pkgDownload.title', undefined, 'en'), pkgDownload.en.title)
  assert.equal(translate('pkgDownload.title', undefined, 'zh-CN'), pkgDownload['zh-CN'].title)
  assert.equal(
    translate('pkgDownload.metrics.clearedToast', { count: 3 }, 'en'),
    'Cleared 3 finished download(s).',
  )
})

test('PackageDownloadManager.svelte and OneShotLaunchCard.svelte satisfy hygiene, icons, and 0 Svelte compiler warnings', async () => {
  const verifiedIcons = loadVerifiedIcons()
  const { compile } = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  for (const [label, filePath] of [
    ['PackageDownloadManager.svelte', DOWNLOAD_MGR_PATH],
    ['OneShotLaunchCard.svelte', ONESHOT_CARD_PATH],
  ]) {
    const src = readFileSync(filePath, 'utf8')
    assert.equal(/backdrop-filter/i.test(src), false, `${label} must have ZERO backdrop-filter`)
    assert.equal(/\{@html\b/.test(src), false, `${label} must have ZERO {@html}`)
    assert.equal(STRICT_EMOJI_RE.test(src), false, `${label} must have ZERO graphical emojis`)

    for (const m of src.matchAll(/<Icon\s+[^>]*name="([a-z0-9-]+)"/g)) {
      assert.ok(verifiedIcons.has(m[1]), `${label} uses unverified Icon.svelte name "${m[1]}"`)
    }
    for (const m of src.matchAll(/<(?:Button|CollapsibleDrawer)\s+[^>]*\bicon="([a-z0-9-]+)"/g)) {
      assert.ok(verifiedIcons.has(m[1]), `${label} uses unverified Button/Drawer icon "${m[1]}"`)
    }

    for (const dev of [false, true]) {
      const compiled = compile(src, {
        filename: label,
        dev,
        generate: 'dom',
      })
      assert.deepEqual(
        compiled.warnings.map((w) => `${w.code}: ${w.message}`),
        [],
        `${label} (dev=${dev}) must compile with 0 Svelte warnings`,
      )
    }
  }
})
