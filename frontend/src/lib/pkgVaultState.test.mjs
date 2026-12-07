import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  PKG_PLATFORMS,
  PKG_CATEGORIES,
  PKG_DOWNLOAD_PROGRESS_EVENT,
  pkgVaultItems,
  pkgVaultLoading,
  pkgVaultCounts,
  pkgVaultDir,
  pkgDownloadProgress,
  normalizePackageItem,
  filterPackagesLocal,
  formatBytesCompact,
  getPlatformBadgeMeta,
  getCategoryLabelKey,
  parseTagsInput,
  computeVaultCounts,
  canInstallOnAndroid,
  normalizeDownloadProgress,
  refreshPackages,
  getPackageDetail,
  importPackageFile,
  pickAndImportPackage,
  downloadPackageURL,
  scanPackageDir,
  pickAndScanPackageDir,
  listDeviceApps,
  pullDeviceAPK,
  installVaultPkg,
  updatePkgMeta,
  reinspectPkg,
  deletePkg,
  openPkgFolder,
  bindPkgToCase,
  subscribePkgDownloadProgress,
} from './pkgVaultState.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const PANEL_SVELTE_PATH = resolve(__dirname, '../components/PackageVaultPanel.svelte')
const PKG_LOCALE_PATH = resolve(__dirname, './locales/pkgVault.js')
const PIPELINE_LOCALE_PATH = resolve(__dirname, './locales/pipeline.js')

function loadVerifiedIcons() {
  const src = readFileSync(ICON_SVELTE_PATH, 'utf8')
  const icons = new Set()
  const re = /^\s*'([a-z0-9-]+)'\s*:/gm
  let m
  while ((m = re.exec(src)) !== null) {
    icons.add(m[1])
  }
  return icons
}

function extractLocaleCatalog(filePath) {
  const src = readFileSync(filePath, 'utf8')
  const start = src.indexOf('registerMessages(')
  assert.ok(start >= 0, `registerMessages call not found in ${filePath}`)
  const comma = src.indexOf(',', start)
  const objSource = src.slice(comma + 1).replace(/\)\s*;?\s*$/, '')
  return new Function(`return (${objSource})`)()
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

const GRAPHICAL_EMOJI_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{FE0F}])/u
const DINGBAT_OR_EMOJI_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

// ==================== Constants ====================

test('PKG_PLATFORMS and PKG_CATEGORIES match shared contract', () => {
  assert.deepEqual(PKG_PLATFORMS, ['all', 'android', 'ios', 'miniapp', 'web', 'desktop'])
  assert.deepEqual(PKG_CATEGORIES, [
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
  ])
})

// ==================== normalizePackageItem ====================

test('normalizePackageItem rejects null, primitives, and arrays', () => {
  assert.equal(normalizePackageItem(null), null)
  assert.equal(normalizePackageItem(undefined), null)
  assert.equal(normalizePackageItem('apk'), null)
  assert.equal(normalizePackageItem([]), null)
})

test('normalizePackageItem normalizes full Android APK payload cleanly', () => {
  const item = normalizePackageItem({
    id: 'pkg-001',
    name: 'PayGuard Mobile',
    file_name: 'payguard-4.2.apk',
    file_path: '/Users/dev/.cap/packages/android/pkg-001_payguard-4.2.apk',
    managed: true,
    platform: 'ANDROID',
    format: '.APK',
    category: 'FINTECH',
    tags: ['sign-v4', 'OLLVM', 'sign-v4', ' '],
    notes: 'Uses native libsign.so',
    starred: 1,
    source: 'adb_pull',
    source_ref: 'device:9C051FFAZ0SBAK',
    case_id: 'case-123',
    sha256: 'ABCDEF0123456789',
    size_bytes: 15_728_640,
    package_name: 'com.fintech.payguard',
    app_label: 'PayGuard',
    version_name: '4.2.0',
    version_code: 40200,
    min_sdk: 24,
    target_sdk: 34,
    abis: ['arm64-v8a', 'armeabi-v7a', 'arm64-v8a'],
    native_libs: ['libsign.so', 'libssl.so', 'libsign.so'],
    primary_so: 'lib/arm64-v8a/libsign.so',
    dex_count: 5,
    packer_hints: ['Bangcle', 'Bangcle'],
    tls_pin_count: 3,
    fairplay_encrypted: false,
    entry_count: 420,
    extra_meta: { min_certs: 2, empty: null },
    created_at: '2026-12-08T01:00:00Z',
    updated_at: '2026-12-08T02:00:00Z',
  })

  assert.equal(item.id, 'pkg-001')
  assert.equal(item.platform, 'android')
  assert.equal(item.format, 'apk')
  assert.equal(item.category, 'fintech')
  assert.deepEqual(item.tags, ['sign-v4', 'OLLVM'])
  assert.equal(item.starred, true)
  assert.equal(item.managed, true)
  assert.equal(item.source, 'adb_pull')
  assert.equal(item.sha256, 'abcdef0123456789')
  assert.equal(item.version_code, '40200')
  assert.equal(item.min_sdk, '24')
  assert.equal(item.target_sdk, '34')
  assert.deepEqual(item.abis, ['arm64-v8a', 'armeabi-v7a'])
  assert.deepEqual(item.native_libs, ['libsign.so', 'libssl.so'])
  assert.deepEqual(item.packer_hints, ['Bangcle'])
  assert.equal(item.dex_count, 5)
  assert.equal(item.tls_pin_count, 3)
  assert.deepEqual(item.extra_meta, { min_certs: '2' })
})

test('normalizePackageItem infers defaults, format, and platform for sparse objects', () => {
  const ipa = normalizePackageItem({
    id: 'ios-1',
    file_path: '/tmp/TargetApp.ipa',
    category: 'unknown-cat',
    source: 'weird',
    size_bytes: -50,
    dex_count: -2,
    fairplay_encrypted: true,
  })
  assert.equal(ipa.file_name, 'TargetApp.ipa')
  assert.equal(ipa.name, 'TargetApp.ipa')
  assert.equal(ipa.format, 'ipa')
  assert.equal(ipa.platform, 'ios')
  assert.equal(ipa.category, 'other')
  assert.equal(ipa.source, 'import')
  assert.equal(ipa.size_bytes, 0)
  assert.equal(ipa.dex_count, 0)
  assert.equal(ipa.fairplay_encrypted, true)

  const har = normalizePackageItem({ id: 'web-1', file_name: 'capture.har' })
  assert.equal(har.platform, 'web')
  assert.equal(har.format, 'har')

  const mini = normalizePackageItem({ id: 'mini-1', file_name: 'wx123.wxapkg' })
  assert.equal(mini.platform, 'miniapp')
  assert.equal(mini.format, 'wxapkg')
})

// ==================== filterPackagesLocal ====================

test('filterPackagesLocal filters by platform, category, starred, tag, and multi-token search with stable sort', () => {
  const items = [
    normalizePackageItem({
      id: 'a',
      name: 'Alpha Bank',
      platform: 'android',
      format: 'apk',
      category: 'fintech',
      package_name: 'com.alpha.bank',
      primary_so: 'libalpha.so',
      tags: ['ollvm', 'sign-v2'],
      starred: false,
      updated_at: '2026-12-08T03:00:00Z',
    }),
    normalizePackageItem({
      id: 'b',
      name: 'Beta Stream',
      platform: 'ios',
      format: 'ipa',
      category: 'media',
      package_name: 'com.beta.stream',
      tags: ['fairplay'],
      starred: true,
      updated_at: '2026-12-08T01:00:00Z',
    }),
    normalizePackageItem({
      id: 'c',
      name: 'Alpha Wallet',
      platform: 'android',
      format: 'xapk',
      category: 'fintech',
      package_name: 'com.alpha.wallet',
      primary_so: 'libwallet.so',
      tags: ['ollvm', 'prod'],
      starred: true,
      updated_at: '2026-12-08T02:00:00Z',
    }),
  ]

  // Default order: starred desc, then updated_at desc
  const allSorted = filterPackagesLocal(items)
  assert.deepEqual(
    allSorted.map((x) => x.id),
    ['c', 'b', 'a'],
  )

  // Platform filter
  assert.deepEqual(
    filterPackagesLocal(items, { platform: 'ios' }).map((x) => x.id),
    ['b'],
  )

  // Category + Starred
  assert.deepEqual(
    filterPackagesLocal(items, { category: 'fintech', starredOnly: true }).map((x) => x.id),
    ['c'],
  )

  // Multi-token search across name + primary_so + tags
  assert.deepEqual(
    filterPackagesLocal(items, { search: 'alpha libwallet ollvm' }).map((x) => x.id),
    ['c'],
  )

  // Exact tag filter
  assert.deepEqual(
    filterPackagesLocal(items, { tag: 'SIGN-V2' }).map((x) => x.id),
    ['a'],
  )

  // Non-array guard
  assert.deepEqual(filterPackagesLocal(null, { search: 'foo' }), [])
})

// ==================== formatBytesCompact ====================

test('formatBytesCompact formats edge cases and B/KB/MB/GB cleanly', () => {
  assert.equal(formatBytesCompact(0), '0 B')
  assert.equal(formatBytesCompact(-100), '0 B')
  assert.equal(formatBytesCompact(null), '0 B')
  assert.equal(formatBytesCompact(NaN), '0 B')
  assert.equal(formatBytesCompact(512), '512 B')
  assert.equal(formatBytesCompact(1536), '1.5 KB')
  assert.equal(formatBytesCompact(14.2 * 1024 * 1024), '14.2 MB')
  assert.equal(formatBytesCompact(1.25 * 1024 * 1024 * 1024), '1.25 GB')
})

// ==================== getPlatformBadgeMeta & getCategoryLabelKey ====================

test('getPlatformBadgeMeta returns verified Icon.svelte icons, valid tones, and labelKeys', () => {
  const verifiedIcons = loadVerifiedIcons()
  const validTones = new Set(['neutral', 'accent', 'success', 'info', 'warning', 'danger', 'purple'])

  for (const plat of PKG_PLATFORMS) {
    const meta = getPlatformBadgeMeta(plat)
    assert.equal(meta.id, plat)
    assert.ok(verifiedIcons.has(meta.icon), `Platform "${plat}" icon "${meta.icon}" missing from Icon.svelte`)
    assert.ok(validTones.has(meta.tone), `Platform "${plat}" has invalid Badge tone "${meta.tone}"`)
    assert.equal(meta.labelKey, `pkgVault.platforms.${plat}`)
  }

  // Fallback
  const fallback = getPlatformBadgeMeta('unknown-os')
  assert.equal(fallback.id, 'all')
  assert.ok(verifiedIcons.has(fallback.icon))
})

test('getCategoryLabelKey resolves all valid categories and falls back to other', () => {
  for (const cat of PKG_CATEGORIES) {
    assert.equal(getCategoryLabelKey(cat), `pkgVault.categories.${cat}`)
  }
  assert.equal(getCategoryLabelKey('FINTECH'), 'pkgVault.categories.fintech')
  assert.equal(getCategoryLabelKey('nonexistent'), 'pkgVault.categories.other')
  assert.equal(getCategoryLabelKey(''), 'pkgVault.categories.other')
})

// ==================== parseTagsInput ====================

test('parseTagsInput splits multi-delimiter inputs, trims, and deduplicates case-insensitively', () => {
  assert.deepEqual(
    parseTagsInput('sign-v4, ollvm，prod; SIGN-V4；beta\n  release '),
    ['sign-v4', 'ollvm', 'prod', 'beta', 'release'],
  )
  assert.deepEqual(parseTagsInput(['TagA', ' taga ', 'TagB', '']), ['TagA', 'TagB'])
  assert.deepEqual(parseTagsInput(''), [])
  assert.deepEqual(parseTagsInput(null), [])
})

// ==================== computeVaultCounts & canInstallOnAndroid ====================

test('computeVaultCounts and canInstallOnAndroid handle multi-platform sets accurately', () => {
  const items = [
    normalizePackageItem({ id: '1', platform: 'android', format: 'apk', category: 'fintech' }),
    normalizePackageItem({ id: '2', platform: 'android', format: 'apks', category: 'demo' }),
    normalizePackageItem({ id: '3', platform: 'ios', format: 'ipa', category: 'media' }),
    normalizePackageItem({ id: '4', platform: 'web', format: 'har', category: 'fintech' }),
  ]
  const counts = computeVaultCounts(items)
  assert.equal(counts.total, 4)
  assert.equal(counts.platforms.android, 2)
  assert.equal(counts.platforms.ios, 1)
  assert.equal(counts.platforms.web, 1)
  assert.equal(counts.platforms.miniapp, 0)
  assert.equal(counts.categories.fintech, 2)
  assert.equal(counts.categories.demo, 1)

  assert.equal(canInstallOnAndroid(items[0]), true)
  assert.equal(canInstallOnAndroid(items[1]), true)
  assert.equal(canInstallOnAndroid(items[2]), false)
  assert.equal(canInstallOnAndroid({ platform: 'android', format: 'so' }), false)
  assert.equal(canInstallOnAndroid({ platform: 'android', format: 'xapk' }), true)
})

test('normalizeDownloadProgress clamps percentage, computes fallback ratio, and maps done -> completed', () => {
  const p = normalizeDownloadProgress({
    id: 'dl-1',
    url: 'https://example.com/a.apk',
    filename: 'a.apk',
    downloaded_bytes: 512,
    total_bytes: 1024,
    status: 'DOWNLOADING',
  })
  assert.equal(p.percent, 50)
  assert.equal(p.status, 'downloading')

  const clamped = normalizeDownloadProgress({ percent: 180, status: 'completed' })
  assert.equal(clamped.percent, 100)

  const doneEvt = normalizeDownloadProgress({
    id: 'dl-2',
    url: 'https://example.com/b.apk',
    filename: 'b.apk',
    downloaded_bytes: 2048,
    total_bytes: 2048,
    percent: 100,
    status: 'done',
  })
  assert.equal(doneEvt.status, 'completed')
  assert.equal(doneEvt.percent, 100)

  const doneNoTotal = normalizeDownloadProgress({ status: 'DONE' })
  assert.equal(doneNoTotal.status, 'completed')
  assert.equal(doneNoTotal.percent, 100)
})

// ==================== RPC Wrappers & Store Updates ====================

test('Wails RPC wrappers update stores, handle progress events, and support full CRUD lifecycle', async () => {
  const prevWindow = globalThis.window
  const eventHandlers = new Map()
  const calls = []

  const samplePkg = {
    id: 'pkg-100',
    name: 'Demo App',
    file_name: 'demo.apk',
    file_path: '/Users/tester/.cap/packages/android/pkg-100_demo.apk',
    managed: true,
    platform: 'android',
    format: 'apk',
    category: 'demo',
    tags: ['demo'],
    starred: false,
    source: 'import',
    sha256: 'deadbeef',
    size_bytes: 2048,
    package_name: 'com.example.demo',
    updated_at: '2026-12-08T05:00:00Z',
  }

  globalThis.window = {
    runtime: {
      EventsOn(name, cb) {
        eventHandlers.set(name, cb)
        return () => eventHandlers.delete(name)
      },
    },
    go: {
      wailsgui: {
        App: {
          async ListPackages(filter) {
            calls.push(['ListPackages', filter])
            return {
              packages: [samplePkg],
              total: 1,
              platform_counts: { android: 1 },
              category_counts: { demo: 1 },
              vault_dir: '/Users/tester/.cap/packages',
            }
          },
          async GetPackage(id) {
            calls.push(['GetPackage', id])
            return { ...samplePkg, id }
          },
          async ImportPackage(req) {
            calls.push(['ImportPackage', req])
            return { ...samplePkg, id: 'pkg-101', name: req.name || 'Imported' }
          },
          async PickAndImportPackage(category, copyIntoVault) {
            calls.push(['PickAndImportPackage', category, copyIntoVault])
            return category === 'cancel' ? null : { ...samplePkg, id: 'pkg-102', category }
          },
          async DownloadPackage(req) {
            calls.push(['DownloadPackage', req])
            return { ...samplePkg, id: 'pkg-103', source: 'download', source_ref: req.url }
          },
          async ScanPackageDirectory(req) {
            calls.push(['ScanPackageDirectory', req])
            return { dir_path: req.dir_path, scanned: 2, imported: 1, skipped: 1, packages: [samplePkg], errors: [] }
          },
          async PickAndScanPackageDirectory(cat, copy) {
            calls.push(['PickAndScanPackageDirectory', cat, copy])
            return { dir_path: '/tmp/apks', scanned: 1, imported: 1, skipped: 0, packages: [samplePkg], errors: [] }
          },
          async ListDevicePackages(serial, thirdPartyOnly) {
            calls.push(['ListDevicePackages', serial, thirdPartyOnly])
            return [{ package_name: 'com.example.demo', apk_path: '/data/app/base.apk', is_system: false, split_count: 2, serial }]
          },
          async PullDeviceAPK(req) {
            calls.push(['PullDeviceAPK', req])
            return { ...samplePkg, id: 'pkg-104', source: 'adb_pull', package_name: req.package_name }
          },
          async InstallVaultPackage(id, serial) {
            calls.push(['InstallVaultPackage', id, serial])
            return { id, package_name: 'com.example.demo', serial, ok: true, output: 'Success', duration_ms: 420 }
          },
          async UpdatePackageMeta(req) {
            calls.push(['UpdatePackageMeta', req])
            return { ...samplePkg, ...req }
          },
          async ReinspectPackage(id) {
            calls.push(['ReinspectPackage', id])
            return { ...samplePkg, id, dex_count: 3 }
          },
          async DeletePackage(id, deleteManaged) {
            calls.push(['DeletePackage', id, deleteManaged])
          },
          async OpenPackageFolder(id) {
            calls.push(['OpenPackageFolder', id])
          },
          async BindPackageToCase(id, caseID) {
            calls.push(['BindPackageToCase', id, caseID])
            return { ...samplePkg, id, case_id: caseID || 'case-auto' }
          },
        },
      },
    },
  }

  try {
    const listed = await refreshPackages()
    assert.equal(listed.total, 1)
    assert.equal(pkgVaultDir.get(), '/Users/tester/.cap/packages')
    assert.equal(pkgVaultItems.get().length, 1)
    assert.equal(pkgVaultLoading.get(), false)
    assert.equal(pkgVaultCounts.get().platforms.android, 1)

    const detail = await getPackageDetail('pkg-100')
    assert.equal(detail.id, 'pkg-100')

    const imported = await importPackageFile({ file_path: '/tmp/a.apk', name: 'Manual', tags: 'a, b' })
    assert.equal(imported.id, 'pkg-101')

    assert.equal(await pickAndImportPackage('cancel', true), null)
    const picked = await pickAndImportPackage('fintech', true)
    assert.equal(picked.id, 'pkg-102')

    const seenEvents = []
    const off = subscribePkgDownloadProgress((ev) => seenEvents.push(ev))
    eventHandlers.get(PKG_DOWNLOAD_PROGRESS_EVENT)?.({
      id: 'dl-1',
      url: 'https://example.com/a.apk',
      filename: 'a.apk',
      downloaded_bytes: 1024,
      total_bytes: 2048,
      percent: 50,
      status: 'downloading',
    })
    assert.equal(seenEvents.length, 1)
    assert.equal(pkgDownloadProgress.get().percent, 50)

    const downloaded = await downloadPackageURL({ url: 'https://example.com/a.apk', category: 'tool' })
    assert.equal(downloaded.id, 'pkg-103')
    assert.equal(pkgDownloadProgress.get().status, 'completed')
    off()
    assert.equal(eventHandlers.has(PKG_DOWNLOAD_PROGRESS_EVENT), false)

    const scanRes = await scanPackageDir({ dir_path: '/tmp/apks', category: 'demo' })
    assert.equal(scanRes.imported, 1)
    const pickScanRes = await pickAndScanPackageDir('demo', false)
    assert.equal(pickScanRes.scanned, 1)

    const devApps = await listDeviceApps('SER123', true)
    assert.equal(devApps.length, 1)
    assert.equal(devApps[0].split_count, 2)

    const pulled = await pullDeviceAPK({ serial: 'SER123', package_name: 'com.example.demo' })
    assert.equal(pulled.id, 'pkg-104')

    const inst = await installVaultPkg('pkg-104', 'SER123')
    assert.equal(inst.ok, true)
    assert.equal(inst.duration_ms, 420)

    const updated = await updatePkgMeta({ id: 'pkg-104', name: 'Renamed', starred: true, tags: 'x, y' })
    assert.equal(updated.starred, true)
    assert.deepEqual(updated.tags, ['x', 'y'])
    const partialUpdateCall = calls.findLast((c) => c[0] === 'UpdatePackageMeta')
    assert.deepEqual(Object.keys(partialUpdateCall[1]).sort(), ['id', 'name', 'starred', 'tags'])
    assert.equal('category' in partialUpdateCall[1], false)
    assert.equal('notes' in partialUpdateCall[1], false)
    assert.equal('platform' in partialUpdateCall[1], false)
    assert.equal('case_id' in partialUpdateCall[1], false)

    await updatePkgMeta({ id: 'pkg-104', starred: false })
    const starOnlyCall = calls.findLast((c) => c[0] === 'UpdatePackageMeta')
    assert.deepEqual(starOnlyCall[1], { id: 'pkg-104', starred: false })

    const reinspected = await reinspectPkg('pkg-104')
    assert.equal(reinspected.dex_count, 3)

    const bound = await bindPkgToCase('pkg-104', 'case-99')
    assert.equal(bound.case_id, 'case-99')

    await openPkgFolder('pkg-104')
    await deletePkg('pkg-104', true)
    assert.ok(!pkgVaultItems.get().some((x) => x.id === 'pkg-104'))
    assert.ok(calls.some((c) => c[0] === 'DeletePackage' && c[1] === 'pkg-104' && c[2] === true))
  } finally {
    globalThis.window = prevWindow
  }
})

// ==================== i18n Parity, Verified Icons & UI Rules Guards ====================

test('locales/pkgVault.js and locales/pipeline.js have 100% en <-> zh-CN key parity and zero graphical emojis', () => {
  for (const [label, filePath, strictDingbats] of [
    ['pkgVault.js', PKG_LOCALE_PATH, true],
    ['pipeline.js', PIPELINE_LOCALE_PATH, false],
  ]) {
    const raw = readFileSync(filePath, 'utf8')
    assert.equal(GRAPHICAL_EMOJI_RE.test(raw), false, `${label} must not contain graphical emojis`)
    if (strictDingbats) {
      assert.equal(DINGBAT_OR_EMOJI_RE.test(raw), false, `${label} must not contain symbol emojis or dingbats`)
    }

    const dict = extractLocaleCatalog(filePath)
    const enFlat = flattenKeys(dict.en)
    const zhFlat = flattenKeys(dict['zh-CN'])
    const enKeys = Object.keys(enFlat).sort()
    const zhKeys = Object.keys(zhFlat).sort()

    assert.ok(enKeys.length > 0, `${label} en catalog should not be empty`)
    assert.deepEqual(enKeys, zhKeys, `${label} en and zh-CN keys must match 100%`)

    for (const k of enKeys) {
      assert.ok(enFlat[k].trim().length > 0, `${label} en.${k} must be non-empty`)
      assert.ok(zhFlat[k].trim().length > 0, `${label} zh-CN.${k} must be non-empty`)
    }
  }
})

test('PackageVaultPanel.svelte complies with zero backdrop-filter, zero @html, zero emojis, and verified Icon.svelte names', () => {
  const src = readFileSync(PANEL_SVELTE_PATH, 'utf8')
  assert.equal(/backdrop-filter/i.test(src), false, 'PackageVaultPanel.svelte must not use backdrop-filter')
  assert.equal(/\{@html\b/.test(src), false, 'PackageVaultPanel.svelte must not use {@html}')
  assert.equal(GRAPHICAL_EMOJI_RE.test(src), false, 'PackageVaultPanel.svelte must not contain graphical emojis')
  assert.equal(DINGBAT_OR_EMOJI_RE.test(src), false, 'PackageVaultPanel.svelte must not contain dingbat symbols')

  const verifiedIcons = loadVerifiedIcons()
  const iconAttrRe = /<Icon\s+[^>]*name="([a-z0-9-]+)"/g
  const btnIconRe = /<(?:Button|EmptyState)\s+[^>]*\bicon="([a-z0-9-]+)"/g
  let m
  while ((m = iconAttrRe.exec(src)) !== null) {
    assert.ok(verifiedIcons.has(m[1]), `<Icon name="${m[1]}"> is not defined in Icon.svelte`)
  }
  while ((m = btnIconRe.exec(src)) !== null) {
    assert.ok(verifiedIcons.has(m[1]), `icon="${m[1]}" is not defined in Icon.svelte`)
  }
})
