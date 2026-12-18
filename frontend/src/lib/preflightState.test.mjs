import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { preflight } from './locales/preflight.js'
import { buildOneShotRequest } from './intelState.js'
import { activeRECase } from './notebookState.js'
import { startAISwarm } from './aiSwarmState.js'
import { currentPage, stageSubTabs, activeDeepView } from './navigation.js'
import { openRELab } from './reLabState.js'
import { openParityCheck, openPromoteModal, parityPrefill, promotePrefill } from './pipelineState.js'
import {
  PREFLIGHT_STATUS_READY,
  PREFLIGHT_STATUS_NEEDS_CLARIFICATION,
  hasPreflightRpc,
  normalizePreflightResult,
  hasBlockingPreflight,
  extractQuickTargetsFallback,
  evaluatePreflightFallback,
  runLaunchPreflight,
  buildPreflightResolutionPatch,
  resolveInitialPreflightWorkflowId,
  deriveTargetChipHealth,
  inferPlatformFromFilePath,
} from './preflightState.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')

const MODAL_PATH = resolve(__dirname, '../components/LaunchPreflightModal.svelte')
const ONESHOT_CARD_PATH = resolve(__dirname, '../components/OneShotLaunchCard.svelte')
const SWARM_PANEL_PATH = resolve(__dirname, '../components/AISwarmPanel.svelte')
const MASTER_CONSOLE_PATH = resolve(__dirname, '../components/AISwarmMasterConsole.svelte')
const AGENT_DRAWER_PATH = resolve(__dirname, '../components/AIAgentDrawer.svelte')
const PIPELINE_HUB_PATH = resolve(__dirname, '../pages/PipelineHub.svelte')
const RELAB_PATH = resolve(__dirname, '../pages/RELab.svelte')
const PARITY_PANE_PATH = resolve(__dirname, '../components/gateway/ParityVerifierPane.svelte')
const PREFLIGHT_LOCALE_PATH = resolve(__dirname, './locales/preflight.js')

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

test('exact real-world bug: missing UnCrackable-Level2.apk + NetEase CloudMusic download goal blocks before wasting tokens', () => {
  const res = evaluatePreflightFallback({
    goal: '下载网易云音乐最新的apk包并分析它的音频下载接口',
    target_apk: '/tmp/cap-weekend-demo/UnCrackable-Level2.apk',
    target_path: '/tmp/cap-weekend-demo/UnCrackable-Level2.apk',
    case_id: 'case-uncrackable',
    case_name: 'owasp.mstg.uncrackable2',
    case_package_name: 'owasp.mstg.uncrackable2',
    target_platform: 'android',
    bound_exists_on_disk: false,
  })

  assert.equal(res.status, PREFLIGHT_STATUS_NEEDS_CLARIFICATION)
  assert.equal(res.blocking, true)
  assert.equal(hasBlockingPreflight(res), true)
  assert.equal(res.intent.kind, 'acquire_and_analyze')
  assert.equal(res.intent.wants_download, true)
  assert.equal(res.intent.wants_new_case, true)
  assert.equal(res.intent.requested_platform, 'android')
  assert.ok(res.intent.extracted_targets.includes('网易云音乐'))
  assert.equal(res.suggested_case_name, 'netease-cloudmusic')
  assert.equal(res.bound_target.exists_on_disk, false)

  const codes = res.issues.map((i) => i.code)
  assert.ok(codes.includes('target_missing_on_disk'))
  assert.ok(codes.includes('target_mismatch'))
  assert.ok(codes.includes('acquire_new_package'))

  // Continue bound must NOT be suggested when file is missing on disk
  assert.equal(
    res.suggested_actions.some((a) => a.id === 'continue_bound'),
    false,
  )

  const chipHealth = deriveTargetChipHealth(res)
  assert.equal(chipHealth?.status, 'missing')
  assert.equal(chipHealth?.tone, 'danger')
  assert.equal(chipHealth?.icon, 'x-circle')
})

test('existing bound APK still blocks on mismatched brand goal and allows Vault fuzzy match promotion', () => {
  const vaultItems = [
    {
      id: 'pkg-netease-live',
      name: '网易云音乐',
      file_name: 'NetEaseCloudMusic_9.1.apk',
      file_path: '/vault/NetEaseCloudMusic_9.1.apk',
      package_name: 'com.netease.cloudmusic',
      platform: 'android',
      version: '9.1.0',
      file_size: 145000000,
      exists_on_disk: true,
    },
    {
      id: 'pkg-netease-dead',
      name: '网易云音乐 Old',
      file_name: 'NetEaseOld.apk',
      file_path: '/vault/NetEaseOld.apk',
      package_name: 'com.netease.cloudmusic',
      platform: 'android',
      exists_on_disk: false,
    },
  ]

  const res = evaluatePreflightFallback(
    {
      goal: '下载网易云音乐最新的apk包并分析它的音频下载接口',
      target_apk: '/tmp/UnCrackable-Level2.apk',
      target_path: '/tmp/UnCrackable-Level2.apk',
      case_id: 'case-uncrackable',
      case_name: 'owasp.mstg.uncrackable2',
      target_platform: 'android',
      bound_exists_on_disk: true,
    },
    vaultItems,
  )

  assert.equal(res.status, PREFLIGHT_STATUS_NEEDS_CLARIFICATION)
  assert.equal(res.blocking, true)
  assert.equal(res.vault_matches.length, 1)
  assert.equal(res.vault_matches[0].id, 'pkg-netease-live')
  const vaultAction = res.suggested_actions.find((a) => a.id === 'select_vault_match')
  assert.ok(vaultAction)
  assert.equal(vaultAction.recommended, true)
  assert.equal(vaultAction.package_id, 'pkg-netease-live')

  const chipHealth = deriveTargetChipHealth(res)
  assert.equal(chipHealth?.status, 'mismatch')
  assert.equal(chipHealth?.tone, 'warning')
})

test('no-false-positive guarantee on generic goals and matching bound targets', () => {
  const genericZh = evaluatePreflightFallback({
    goal: '分析当前包的签名算法并还原 X-Sign',
    target_apk: '/vault/CapSignLabDemo.apk',
    target_path: '/vault/CapSignLabDemo.apk',
    case_name: 'CapSignLabDemo',
    case_package_name: 'com.cap.signlab',
    target_platform: 'android',
    bound_exists_on_disk: true,
  })
  assert.equal(genericZh.status, PREFLIGHT_STATUS_READY)
  assert.equal(genericZh.blocking, false)
  assert.equal(hasBlockingPreflight(genericZh), false)
  assert.equal(deriveTargetChipHealth(genericZh), null)

  const genericEn = evaluatePreflightFallback({
    goal: 'Analyze X-Sign signature algorithm in the login API',
    target_apk: '/vault/CapSignLabDemo.apk',
    target_path: '/vault/CapSignLabDemo.apk',
    case_name: 'CapSignLabDemo',
    target_platform: 'android',
    bound_exists_on_disk: true,
  })
  assert.equal(genericEn.status, PREFLIGHT_STATUS_READY)
  assert.equal(genericEn.blocking, false)

  const matchingNamed = evaluatePreflightFallback({
    goal: '分析 CapSignLabDemo 的签名算法',
    target_apk: '/vault/CapSignLabDemo.apk',
    target_path: '/vault/CapSignLabDemo.apk',
    case_name: 'CapSignLabDemo',
    target_platform: 'android',
    bound_exists_on_disk: true,
  })
  assert.equal(matchingNamed.status, PREFLIGHT_STATUS_READY)
  assert.equal(matchingNamed.blocking, false)
})

test('extractQuickTargetsFallback extracts direct download URLs and detects platform mismatches', () => {
  const extracted = extractQuickTargetsFallback(
    '下载 https://cdn.example.com/releases/netease-9.2.apk 并分析音频下载接口',
  )
  assert.deepEqual(extracted.download_urls, ['https://cdn.example.com/releases/netease-9.2.apk'])
  assert.equal(extracted.wants_download, true)
  assert.equal(extracted.requested_platform, 'android')
  assert.ok(extracted.extracted_targets.includes('netease-9.2.apk'))

  const platMismatch = evaluatePreflightFallback({
    goal: '分析 windows exe 客户端登录签名接口',
    target_apk: '/vault/UnCrackable-Level2.apk',
    target_path: '/vault/UnCrackable-Level2.apk',
    case_name: 'UnCrackable',
    target_platform: 'android',
    bound_exists_on_disk: true,
  })
  assert.equal(platMismatch.status, PREFLIGHT_STATUS_NEEDS_CLARIFICATION)
  assert.ok(platMismatch.issues.some((i) => i.code === 'platform_mismatch'))
  assert.equal(deriveTargetChipHealth(platMismatch)?.status, 'platform_mismatch')
})

test('runLaunchPreflight calls Wails PreflightSwarmLaunch RPC when present and falls back cleanly when absent or failing', async () => {
  let receivedPayload = null
  const mockApi = {
    PreflightSwarmLaunch: async (payload) => {
      receivedPayload = payload
      return {
        status: 'needs_clarification',
        blocking: true,
        summary: 'RPC detected missing APK',
        intent: {
          kind: 'acquire_and_analyze',
          wants_download: true,
          wants_new_case: true,
          requested_platform: 'android',
          extracted_targets: ['网易云音乐'],
          download_urls: [],
        },
        bound_target: {
          case_id: 'c1',
          case_name: 'owasp.mstg.uncrackable2',
          file_path: '/tmp/UnCrackable-Level2.apk',
          file_name: 'UnCrackable-Level2.apk',
          platform: 'android',
          exists_on_disk: false,
        },
        issues: [{ code: 'target_missing_on_disk', severity: 'error', title: 'Missing', detail: 'Not found' }],
        vault_matches: [],
        suggested_actions: [{ id: 'download_package', recommended: true }],
        suggested_case_name: 'netease-cloudmusic',
      }
    },
  }

  assert.equal(hasPreflightRpc(mockApi), true)
  assert.equal(hasPreflightRpc({}), false)

  const rpcRes = await runLaunchPreflight(
    {
      goal: '下载网易云音乐apk',
      target_apk: '/tmp/UnCrackable-Level2.apk',
      case_id: 'c1',
      context_image_count: 2,
    },
    { apiOverride: mockApi },
  )
  assert.equal(rpcRes.source, 'rpc')
  assert.equal(rpcRes.status, PREFLIGHT_STATUS_NEEDS_CLARIFICATION)
  assert.equal(receivedPayload.context_image_count, 2)
  assert.equal(receivedPayload.goal, '下载网易云音乐apk')

  // Fallback when RPC throws
  const failingApi = {
    PreflightSwarmLaunch: async () => {
      throw new Error('RPC unavailable')
    },
  }
  const fallbackRes = await runLaunchPreflight(
    {
      goal: '下载网易云音乐最新的apk包',
      target_apk: '/tmp/UnCrackable-Level2.apk',
      case_name: 'owasp.mstg.uncrackable2',
      bound_exists_on_disk: false,
    },
    { apiOverride: failingApi },
  )
  assert.equal(fallbackRes.source, 'fallback')
  assert.equal(fallbackRes.status, PREFLIGHT_STATUS_NEEDS_CLARIFICATION)
})

test('buildPreflightResolutionPatch produces exact patches for vault, download, local file, ADB pull, unbind research, and guarded continue_bound', () => {
  const baseRes = normalizePreflightResult({
    status: 'needs_clarification',
    blocking: true,
    intent: {
      kind: 'acquire_and_analyze',
      wants_download: true,
      wants_new_case: true,
      requested_platform: 'android',
      extracted_targets: ['网易云音乐'],
      download_urls: ['https://cdn.example.com/cloudmusic.apk'],
    },
    bound_target: {
      case_id: 'c-old',
      case_name: 'owasp.mstg.uncrackable2',
      file_path: '/tmp/UnCrackable-Level2.apk',
      file_name: 'UnCrackable-Level2.apk',
      platform: 'android',
      exists_on_disk: false,
    },
    vault_matches: [
      {
        id: 'pkg-1',
        name: '网易云音乐',
        file_name: 'cloudmusic.apk',
        file_path: '/vault/cloudmusic.apk',
        package_name: 'com.netease.cloudmusic',
        platform: 'android',
        exists_on_disk: true,
      },
    ],
    suggested_case_name: 'netease-cloudmusic',
  })

  // 1. Vault match selection
  const vaultPatch = buildPreflightResolutionPatch('select_vault_match', baseRes, {
    packageId: 'pkg-1',
    createFreshCase: true,
    freshCaseName: 'netease-cloudmusic',
  })
  assert.equal(vaultPatch.should_launch, true)
  assert.equal(vaultPatch.package_id, 'pkg-1')
  assert.equal(vaultPatch.target_apk, '/vault/cloudmusic.apk')
  assert.equal(vaultPatch.target_path, '/vault/cloudmusic.apk')
  assert.equal(vaultPatch.unbind_stale_target, true)
  assert.equal(vaultPatch.create_fresh_case, true)
  assert.equal(vaultPatch.fresh_case_name, 'netease-cloudmusic')

  // 2. Download package
  const dlPatch = buildPreflightResolutionPatch('download_package', baseRes)
  assert.equal(dlPatch.should_launch, false)
  assert.equal(dlPatch.open_download_manager, true)
  assert.equal(dlPatch.download_url, 'https://cdn.example.com/cloudmusic.apk')
  assert.equal(dlPatch.download_platform, 'android')
  assert.equal(dlPatch.create_fresh_case, true)
  assert.equal(dlPatch.fresh_case_name, 'netease-cloudmusic')

  // 3. Pick local desktop .exe file
  const localDesktopPatch = buildPreflightResolutionPatch('pick_local_file', baseRes, {
    filePath: '/Users/demo/Downloads/ClientSetup.exe',
    createFreshCase: true,
    freshCaseName: 'desktop-client',
  })
  assert.equal(inferPlatformFromFilePath('/Users/demo/Downloads/ClientSetup.exe'), 'desktop')
  assert.equal(localDesktopPatch.should_launch, true)
  assert.equal(localDesktopPatch.target_path, '/Users/demo/Downloads/ClientSetup.exe')
  assert.equal(localDesktopPatch.target_apk, '')
  assert.equal(localDesktopPatch.target_platform, 'desktop')
  assert.equal(localDesktopPatch.unbind_stale_target, true)
  assert.equal(localDesktopPatch.create_fresh_case, true)

  // 4. Pull device
  const pullPatch = buildPreflightResolutionPatch('pull_device', baseRes)
  assert.equal(pullPatch.should_launch, false)
  assert.equal(pullPatch.navigate_to, 'packages')

  // 5. Unbind & pure research
  const researchPatch = buildPreflightResolutionPatch('fresh_case_research', baseRes)
  assert.equal(researchPatch.should_launch, true)
  assert.equal(researchPatch.unbind_stale_target, true)
  assert.equal(researchPatch.create_fresh_case, true)
  assert.equal(researchPatch.fresh_case_name, 'netease-cloudmusic')
  assert.equal(researchPatch.target_apk, '')
  assert.equal(researchPatch.target_path, '')

  // 6. Continue bound blocked when missing on disk, allowed when on disk
  const blockedContinue = buildPreflightResolutionPatch('continue_bound', baseRes)
  assert.equal(blockedContinue.should_launch, false)
  assert.equal(blockedContinue.blocked_missing_disk, true)

  const onDiskRes = normalizePreflightResult({
    ...baseRes,
    bound_target: { ...baseRes.bound_target, exists_on_disk: true },
  })
  const allowedContinue = buildPreflightResolutionPatch('continue_bound', onDiskRes)
  assert.equal(allowedContinue.should_launch, true)
  assert.equal(allowedContinue.target_apk, '/tmp/UnCrackable-Level2.apk')
  assert.equal(allowedContinue.unbind_stale_target, false)
})

test('buildOneShotRequest & startAISwarm honor unbind_stale_target / create_fresh_case / fresh_case_name without leaking stale case APK', async () => {
  const oneShotPayload = buildOneShotRequest(
    {
      goal: '调研网易云音乐音频下载接口',
      unbind_stale_target: true,
      create_fresh_case: true,
      fresh_case_name: 'netease-cloudmusic',
      target_apk: '',
      target_path: '',
    },
    {
      activeCase: {
        id: 'old-case-id',
        name: 'owasp.mstg.uncrackable2',
        target_apk: '/tmp/UnCrackable-Level2.apk',
      },
    },
  )
  assert.equal(oneShotPayload.case_id, '')
  assert.equal(oneShotPayload.case_name, 'netease-cloudmusic')
  assert.equal(oneShotPayload.unbind_stale_target, true)
  assert.equal(oneShotPayload.create_fresh_case, true)
  assert.equal(oneShotPayload.fresh_case_name, 'netease-cloudmusic')
  assert.equal(oneShotPayload.target_apk, '')

  // Verify startAISwarm does NOT fall back to activeRECase.target_apk when unbind_stale_target is true
  activeRECase.set({
    id: 'old-case-id',
    name: 'owasp.mstg.uncrackable2',
    target_apk: '/tmp/UnCrackable-Level2.apk',
    package_name: 'owasp.mstg.uncrackable2',
    target_so: 'libfoo.so',
  })

  let capturedSwarmPayload = null
  const prevWindow = globalThis.window
  globalThis.window = {
    go: {
      wailsgui: {
        App: {
          StartAISwarm: async (payload) => {
            capturedSwarmPayload = payload
            return { id: 'sess-1', case_id: 'new-case-id', status: 'running', lanes: [] }
          },
        },
      },
    },
  }
  try {
    await startAISwarm({
      goal: '调研网易云音乐音频下载接口',
      unbind_stale_target: true,
      create_fresh_case: true,
      fresh_case_name: 'netease-cloudmusic',
      target_platform: 'android',
      target_apk: '',
    })
  } finally {
    globalThis.window = prevWindow
    activeRECase.set(null)
  }

  assert.ok(capturedSwarmPayload)
  assert.equal(capturedSwarmPayload.case_id, '')
  assert.equal(capturedSwarmPayload.case_name, 'netease-cloudmusic')
  assert.equal(capturedSwarmPayload.target_apk, '')
  assert.equal(capturedSwarmPayload.package_name, '')
  assert.equal(capturedSwarmPayload.target_so, '')
  assert.equal(capturedSwarmPayload.unbind_stale_target, true)
  assert.equal(capturedSwarmPayload.create_fresh_case, true)
  assert.equal(capturedSwarmPayload.fresh_case_name, 'netease-cloudmusic')
  assert.equal(capturedSwarmPayload.target_platform, 'android')
})

test('normalizePreflightResult normalizes device_matches and buildPreflightResolutionPatch supports pull_device_match & download_completed_pkg', () => {
  const norm = normalizePreflightResult({
    status: 'needs_clarification',
    blocking: true,
    intent: {
      kind: 'acquire_and_analyze',
      wants_download: true,
      wants_new_case: true,
      requested_platform: 'android',
      extracted_targets: ['网易云音乐'],
      download_urls: [],
    },
    bound_target: {
      case_id: 'c-old',
      case_name: 'owasp.mstg.uncrackable2',
      file_path: '/tmp/UnCrackable-Level2.apk',
      platform: 'android',
      exists_on_disk: false,
    },
    device_matches: [
      {
        device_serial: 'R58N123ABC',
        device_model: 'Pixel 8',
        package_name: 'com.netease.cloudmusic',
        app_name: '网易云音乐',
        score: 98,
      },
      {
        // Missing package_name should be filtered out
        device_serial: 'empty',
        device_model: 'Unknown',
        package_name: '',
      },
    ],
    suggested_actions: [
      {
        id: 'pull_device_match',
        label_key: 'preflight.actions.pullDeviceMatch',
        recommended: true,
        package_name: 'com.netease.cloudmusic',
        device_serial: 'R58N123ABC',
        platform: 'android',
      },
    ],
    suggested_case_name: 'netease-cloudmusic',
  })

  assert.equal(norm.device_matches.length, 1)
  assert.deepEqual(norm.device_matches[0], {
    device_serial: 'R58N123ABC',
    device_model: 'Pixel 8',
    package_name: 'com.netease.cloudmusic',
    app_name: '网易云音乐',
    score: 98,
  })
  assert.equal(norm.suggested_actions[0].id, 'pull_device_match')
  assert.equal(norm.suggested_actions[0].label_key, 'preflight.actions.pullDeviceMatch')
  assert.equal(norm.suggested_actions[0].package_name, 'com.netease.cloudmusic')
  assert.equal(norm.suggested_actions[0].device_serial, 'R58N123ABC')

  // pull_device_match resolution patch
  const pullPatch = buildPreflightResolutionPatch('pull_device_match', norm, {
    pulledPackage: {
      id: 'pkg-adb-1',
      name: '网易云音乐',
      file_name: 'com.netease.cloudmusic.apk',
      file_path: '/vault/com.netease.cloudmusic.apk',
      package_name: 'com.netease.cloudmusic',
      platform: 'android',
    },
    deviceSerial: 'R58N123ABC',
    createFreshCase: true,
    freshCaseName: 'netease-cloudmusic',
  })
  assert.equal(pullPatch.should_launch, true)
  assert.equal(pullPatch.package_id, 'pkg-adb-1')
  assert.equal(pullPatch.target_path, '/vault/com.netease.cloudmusic.apk')
  assert.equal(pullPatch.target_apk, '/vault/com.netease.cloudmusic.apk')
  assert.equal(pullPatch.target_platform, 'android')
  assert.equal(pullPatch.device_serial, 'R58N123ABC')
  assert.equal(pullPatch.unbind_stale_target, false)
  assert.equal(pullPatch.create_fresh_case, true)
  assert.equal(pullPatch.fresh_case_name, 'netease-cloudmusic')

  // download_completed_pkg resolution patch (Android APK)
  const dlApkPatch = buildPreflightResolutionPatch('download_completed_pkg', norm, {
    downloadTask: {
      id: 'dl-9',
      filename: 'cloudmusic-9.2.apk',
      file_path: '/vault/cloudmusic-9.2.apk',
      package_id: 'pkg-dl-9',
      platform: 'android',
      status: 'completed',
    },
    createFreshCase: true,
    freshCaseName: 'netease-cloudmusic',
  })
  assert.equal(dlApkPatch.should_launch, true)
  assert.equal(dlApkPatch.package_id, 'pkg-dl-9')
  assert.equal(dlApkPatch.target_path, '/vault/cloudmusic-9.2.apk')
  assert.equal(dlApkPatch.target_apk, '/vault/cloudmusic-9.2.apk')
  assert.equal(dlApkPatch.target_platform, 'android')
  assert.equal(dlApkPatch.unbind_stale_target, false)
  assert.equal(dlApkPatch.create_fresh_case, true)
  assert.equal(dlApkPatch.fresh_case_name, 'netease-cloudmusic')

  // download_completed_pkg resolution patch (Desktop Windows .exe)
  const dlExePatch = buildPreflightResolutionPatch('download_completed_pkg', norm, {
    downloadTask: {
      id: 'dl-10',
      filename: 'DesktopSetup.exe',
      file_path: '/vault/DesktopSetup.exe',
      package_id: 'pkg-dl-10',
      platform: 'windows',
      status: 'completed',
    },
    createFreshCase: false,
  })
  assert.equal(dlExePatch.should_launch, true)
  assert.equal(dlExePatch.package_id, 'pkg-dl-10')
  assert.equal(dlExePatch.target_path, '/vault/DesktopSetup.exe')
  assert.equal(dlExePatch.target_apk, '')
  assert.equal(dlExePatch.target_platform, 'desktop')
  assert.equal(dlExePatch.unbind_stale_target, false)
  assert.equal(dlExePatch.create_fresh_case, false)
  assert.equal(dlExePatch.fresh_case_name, '')
})

test('preflight locale has 100% EN <-> zh-CN key parity, zero emojis, and dynamic i18n registration', () => {
  const enFlat = flattenKeys(preflight.en)
  const zhFlat = flattenKeys(preflight['zh-CN'])

  const enKeys = Object.keys(enFlat).sort()
  const zhKeys = Object.keys(zhFlat).sort()
  assert.deepEqual(enKeys, zhKeys, 'EN and zh-CN keys in locales/preflight.js must match 100%')
  assert.ok(enKeys.length >= 40, 'preflight locale should define complete bilingual strings')

  const extractPlaceholders = (str) =>
    [...String(str).matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort()
  for (const key of enKeys) {
    assert.deepEqual(
      extractPlaceholders(enFlat[key]),
      extractPlaceholders(zhFlat[key]),
      `preflight locale placeholder mismatch for key "${key}"`,
    )
  }

  const localeSrc = readFileSync(PREFLIGHT_LOCALE_PATH, 'utf8')
  assert.equal(STRICT_EMOJI_RE.test(localeSrc), false, 'locales/preflight.js must contain 0 emojis')

  assert.equal(translate('preflight.modal.title', undefined, 'en'), 'Pre-Flight Target Check')
  assert.equal(translate('preflight.modal.title', undefined, 'zh-CN'), '启动前目标对齐检查')
  assert.equal(translate('preflight.actions.pullDeviceMatch', undefined, 'en'), 'Pull & Launch')
  assert.equal(translate('preflight.actions.pullDeviceMatch', undefined, 'zh-CN'), '拉取并启动')
})

test('LaunchPreflightModal & edited Swarm/OneShot components pass zero-emoji, zero-backdrop-filter, zero-@html, verified icons, header declutter, and 0-warning Svelte compile checks', async () => {
  const verifiedIcons = loadVerifiedIcons()
  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  const filesToAudit = [
    { name: 'LaunchPreflightModal.svelte', path: MODAL_PATH },
    { name: 'OneShotLaunchCard.svelte', path: ONESHOT_CARD_PATH },
    { name: 'AISwarmPanel.svelte', path: SWARM_PANEL_PATH },
    { name: 'AISwarmMasterConsole.svelte', path: MASTER_CONSOLE_PATH },
    { name: 'AIAgentDrawer.svelte', path: AGENT_DRAWER_PATH },
  ]

  for (const file of filesToAudit) {
    const src = readFileSync(file.path, 'utf8')
    assert.equal(STRICT_EMOJI_RE.test(src), false, `${file.name} must contain 0 graphical emojis`)
    assert.equal(src.includes('{@html'), false, `${file.name} must contain 0 {@html} injections`)
    assert.equal(/backdrop-filter/i.test(src), false, `${file.name} must contain 0 backdrop-filter rules`)

    for (const m of src.matchAll(/<Icon\s+[^>]*name="([a-z0-9-]+)"/g)) {
      assert.ok(verifiedIcons.has(m[1]), `${file.name} references unknown Icon.svelte name "${m[1]}"`)
    }

    const compiled = compiler.compile(src, {
      filename: file.name,
      dev: false,
    })
    assert.equal(
      compiled.warnings.length,
      0,
      `${file.name} produced Svelte warnings: ${compiled.warnings.map((w) => `${w.code}: ${w.message}`).join('; ')}`,
    )
  }

  // Declutter regressions in AISwarmPanel.svelte: no duplicate masterDeckOpen button & milestone strip hidden behind !masterConsoleVisible
  const swarmSrc = readFileSync(SWARM_PANEL_PATH, 'utf8')
  assert.equal(swarmSrc.includes('masterDeckOpen'), false, 'Duplicate masterDeckOpen toggle must be removed')
  assert.ok(swarmSrc.includes('{#if !masterConsoleVisible}'), 'Ribbon milestones must hide when Master Console is visible')
  assert.ok(swarmSrc.includes('<SegmentedTabs'), 'War-room layout switcher must use SegmentedTabs')
  assert.ok(swarmSrc.includes('<LaunchPreflightModal'), 'AISwarmPanel must mount LaunchPreflightModal')

  const oneShotSrc = readFileSync(ONESHOT_CARD_PATH, 'utf8')
  assert.ok(oneShotSrc.includes('<LaunchPreflightModal'), 'OneShotLaunchCard must mount LaunchPreflightModal')
  assert.ok(oneShotSrc.includes("'pull_device_match'") && oneShotSrc.includes("'download_completed_pkg'"), 'OneShotLaunchCard must wire pull_device_match and download_completed_pkg auto-resume')
  assert.ok(swarmSrc.includes("'pull_device_match'") && swarmSrc.includes("'download_completed_pkg'"), 'AISwarmPanel must wire pull_device_match and download_completed_pkg auto-resume')

  const modalSrc = readFileSync(MODAL_PATH, 'utf8')
  assert.ok(modalSrc.includes('pullDeviceAPK('), 'LaunchPreflightModal must pull ADB matches via pkgVaultState.pullDeviceAPK')
  assert.ok(modalSrc.includes('discoverPackageSources('), 'LaunchPreflightModal must integrate DiscoverPackageSources')
  assert.ok(modalSrc.includes("'download_completed_pkg'"), 'LaunchPreflightModal must auto-resume on download completion')
  assert.ok(modalSrc.includes('preflight.discovery.partialNotesToggle'), 'LaunchPreflightModal must collapse secondary warnings when candidates exist')
  assert.ok(modalSrc.includes('preflight.discovery.actionableHint'), 'LaunchPreflightModal must render actionable hint when 0 candidates found')
})

test('runLaunchPreflight forwards unbind_stale_target to RPC & fallback ignores stale case metadata when unbound', async () => {
  let capturedPayload = null
  const mockApi = {
    PreflightSwarmLaunch: async (payload) => {
      capturedPayload = payload
      return {
        status: 'ready',
        blocking: false,
        summary: 'Ready',
        intent: { kind: 'research_only', wants_download: false, wants_new_case: false, requested_platform: '', extracted_targets: [], download_urls: [] },
        bound_target: { case_id: '', case_name: '', case_package_name: '', package_id: '', file_path: '', file_name: '', platform: '', exists_on_disk: false, file_size: 0 },
        issues: [],
        vault_matches: [],
        suggested_actions: [],
        suggested_case_name: '',
      }
    },
  }

  const rpcRes = await runLaunchPreflight(
    {
      goal: '调研常见音频加密方案',
      target_apk: '',
      target_path: '',
      package_id: '',
      case_id: '',
      unbind_stale_target: true,
    },
    { apiOverride: mockApi },
  )
  assert.equal(rpcRes.status, PREFLIGHT_STATUS_READY)
  assert.equal(capturedPayload.unbind_stale_target, true)

  const fbRes = evaluatePreflightFallback({
    goal: '分析网易云音乐音频下载接口',
    case_id: 'old-case',
    case_name: 'owasp.mstg.uncrackable2',
    case_package_name: 'owasp.mstg.uncrackable2',
    target_apk: '',
    target_path: '',
    package_id: '',
    target_platform: 'android',
    unbind_stale_target: true,
  })
  assert.equal(fbRes.bound_target.case_id, '')
  assert.equal(fbRes.bound_target.case_name, '')
  assert.equal(fbRes.bound_target.case_package_name, '')
  assert.equal(
    fbRes.issues.some((it) => it.code === 'target_missing_on_disk' || it.code === 'target_mismatch' || it.code === 'platform_mismatch'),
    false,
    'fallback must not raise stale target or platform errors when unbind_stale_target is true',
  )
})

test('Audit P0/P1/P2 integration regressions: unbind wiring, flow_id isolation, PipelineHub composite key, RELab JADX jump, and direct Parity navigation', async () => {
  // 1. P0/P1/P2 component wiring checks
  const oneShotSrc = readFileSync(ONESHOT_CARD_PATH, 'utf8')
  assert.ok(
    oneShotSrc.includes("unbind_stale_target: bindingChoice === 'none'"),
    'OneShotLaunchCard must forward unbind_stale_target: bindingChoice === \'none\'',
  )
  assert.ok(
    /const flowId\s*=\s*\(?useFreshCase\s*\|\|\s*unbindStale\s*\|\|\s*switchedTargetPkg\)?\s*\?\s*''\s*:/.test(oneShotSrc),
    'OneShotLaunchCard must clear stale breakthrough flow_id on fresh case, unbind, or switched target package',
  )

  const swarmSrc = readFileSync(SWARM_PANEL_PATH, 'utf8')
  assert.ok(
    swarmSrc.includes('unbind_stale_target: unbindTargetForNextRun'),
    'AISwarmPanel must forward unbind_stale_target: unbindTargetForNextRun',
  )
  assert.ok(
    swarmSrc.includes("case_id: unbindTargetForNextRun ? '' : currentCaseId"),
    'AISwarmPanel must clear case_id when unbindTargetForNextRun is true',
  )
  assert.ok(
    swarmSrc.includes('!$aiSwarmRunning && !unbindTargetForNextRun'),
    'AISwarmPanel passive probeSig must be guarded by !unbindTargetForNextRun',
  )

  // 2. P1 #2: PipelineHub composite pillarDeepViews key & workspaces default
  const pipelineHubSrc = readFileSync(PIPELINE_HUB_PATH, 'utf8')
  assert.equal(
    pipelineHubSrc.includes('$pillarDeepViews?.cases'),
    false,
    'PipelineHub must not read legacy $pillarDeepViews?.cases',
  )
  assert.ok(
    pipelineHubSrc.includes("$pillarDeepViews?.['pipeline:cases']"),
    'PipelineHub must read composite $pillarDeepViews?.[\'pipeline:cases\']',
  )
  assert.ok(
    pipelineHubSrc.includes("lastCasesDeepView || 'workspaces'"),
    'PipelineHub Cases deep view fallback must be workspaces',
  )

  // 3. P1 #3: openRELab JADX jump routes directly to static-jadx & RELab defers handoff clear
  openRELab({ subTab: 'jadx', apkPath: '/tmp/netease.apk', jadxSearchQuery: 'audioDownload' })
  assert.equal(get(currentPage), 'reverse-hub')
  assert.equal(get(stageSubTabs)['reverse-hub'], 're-static')
  assert.equal(get(activeDeepView), 'static-jadx')

  const relabSrc = readFileSync(RELAB_PATH, 'utf8')
  assert.ok(
    relabSrc.includes("navigate(nextTab === 'jadx' ? 'static-jadx' : targetPage)"),
    'RELab goSubTab must route jadx directly to static-jadx',
  )
  assert.ok(
    relabSrc.includes('queueMicrotask(() => {'),
    'RELab applyHandoff must defer reLabHandoff clear via queueMicrotask',
  )

  // 4. P2 #2: openParityCheck & openPromoteModal jump directly to Stage 04 Gateway parity (no PipelineHub bounce)
  openParityCheck({ id: 'flow-legacy-999', expected_field: 'X-Sign', expected_value: 'abc123' })
  assert.equal(get(currentPage), 'publish-hub')
  assert.equal(get(stageSubTabs)['publish-hub'], 'gateway')
  assert.equal(get(activeDeepView), 'parity')
  assert.equal(get(parityPrefill)?.flow_id, 'flow-legacy-999')

  openPromoteModal({ signer_name: 'DemoSigner', bind_flow_id: 'flow-legacy-999' })
  assert.equal(get(currentPage), 'publish-hub')
  assert.equal(get(stageSubTabs)['publish-hub'], 'gateway')
  assert.equal(get(activeDeepView), 'parity')
  assert.equal(get(promotePrefill)?.signer_name, 'DemoSigner')

  // 5. Edited Svelte pages compile with 0 warnings
  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)
  for (const [name, filePath] of [
    ['PipelineHub.svelte', PIPELINE_HUB_PATH],
    ['RELab.svelte', RELAB_PATH],
    ['ParityVerifierPane.svelte', PARITY_PANE_PATH],
  ]) {
    const src = readFileSync(filePath, 'utf8')
    const compiled = compiler.compile(src, { filename: name, dev: false })
    assert.equal(
      compiled.warnings.length,
      0,
      `${name} produced Svelte warnings: ${compiled.warnings.map((w) => `${w.code}: ${w.message}`).join('; ')}`,
    )
  }
})

test('normalizePreflightResult and evaluatePreflightFallback expose detected_platform and platform-matched recommended_workflow_id across all 6 platforms', () => {
  // 1. RPC payload normalization preserves windows/macos detected_platform & recommended workflow fields
  const rpcNorm = normalizePreflightResult({
    status: 'needs_clarification',
    blocking: true,
    intent: {
      kind: 'analyze_existing',
      wants_download: false,
      wants_new_case: true,
      requested_platform: 'desktop',
      detected_platform: 'windows',
      recommended_workflow_id: 'wf-desktop-pe-asar',
      recommended_workflow_name: 'Desktop PE / Electron ASAR Protocol',
      extracted_targets: ['ClientSetup.exe'],
      download_urls: [],
    },
  })
  assert.equal(rpcNorm.intent.detected_platform, 'windows')
  assert.equal(rpcNorm.intent.recommended_workflow_id, 'wf-desktop-pe-asar')
  assert.equal(rpcNorm.intent.recommended_workflow_name, 'Desktop PE / Electron ASAR Protocol')

  // 2. Fallback evaluator detects all 6 platforms + file extensions and routes to matching workflow
  const cases = [
    {
      label: 'windows goal',
      req: { goal: '分析 Windows exe 客户端登录签名', target_platform: 'android' },
      platform: 'windows',
      workflowId: 'wf-desktop-pe-asar',
    },
    {
      label: 'macos goal',
      req: { goal: '分析 macOS dmg 安装包签名协议', target_platform: 'android' },
      platform: 'macos',
      workflowId: 'wf-desktop-pe-asar',
    },
    {
      label: 'ios goal',
      req: { goal: '分析 iOS ipa Mach-O 登录签名', target_platform: 'android' },
      platform: 'ios',
      workflowId: 'wf-ios-macho-protocol',
    },
    {
      label: 'miniapp goal',
      req: { goal: '分析微信小程序 wxapkg 解包还原', target_platform: 'android' },
      platform: 'miniapp',
      workflowId: 'wf-miniapp-wxapkg',
    },
    {
      label: 'web goal',
      req: { goal: '没有安装包，直接通过抓包 HAR 流量分析网页版 H5 登录签名', target_platform: 'android' },
      platform: 'web',
      workflowId: 'wf-traffic-protocol-direct',
    },
    {
      label: 'android goal',
      req: { goal: '分析安卓 APK 登录签名算法', target_platform: 'ios' },
      platform: 'android',
      workflowId: 'wf-android-oneshot-sign',
    },
    {
      label: 'bound .ipa extension',
      req: { goal: '分析登录签名', target_path: '/vault/Target.ipa', bound_exists_on_disk: true },
      platform: 'ios',
      workflowId: 'wf-ios-macho-protocol',
    },
    {
      label: 'bound .wxapkg extension',
      req: { goal: '分析登录签名', target_path: '/vault/mini.wxapkg', bound_exists_on_disk: true },
      platform: 'miniapp',
      workflowId: 'wf-miniapp-wxapkg',
    },
    {
      label: 'bound .exe extension',
      req: { goal: '分析登录签名', target_path: '/vault/App.exe', bound_exists_on_disk: true },
      platform: 'windows',
      workflowId: 'wf-desktop-pe-asar',
    },
  ]

  for (const tc of cases) {
    const res = evaluatePreflightFallback(tc.req)
    assert.equal(res.intent.detected_platform, tc.platform, `detected_platform mismatch for ${tc.label}`)
    assert.equal(
      res.intent.recommended_workflow_id,
      tc.workflowId,
      `recommended_workflow_id mismatch for ${tc.label}`,
    )
    assert.ok(res.intent.recommended_workflow_name.length > 0, `recommended_workflow_name required for ${tc.label}`)
  }

  // 3. Bilingual platform labels and LaunchPreflightModal wiring
  assert.equal(translate('preflight.platforms.windows', undefined, 'en'), 'Windows')
  assert.equal(translate('preflight.platforms.macos', undefined, 'zh-CN'), 'macOS')
  assert.equal(
    translate('preflight.detected.detectedPlatformBadge', { platform: 'Windows' }, 'en'),
    'Platform: Windows',
  )
  assert.equal(
    translate('preflight.detected.detectedPlatformBadge', { platform: 'Windows' }, 'zh-CN'),
    '识别平台：Windows',
  )

  const modalSrc = readFileSync(MODAL_PATH, 'utf8')
  assert.ok(modalSrc.includes('detected_platform'), 'LaunchPreflightModal must read intent.detected_platform')
  assert.ok(
    modalSrc.includes('recommended_workflow_id'),
    'LaunchPreflightModal must pre-select result.intent.recommended_workflow_id',
  )
  assert.ok(
    modalSrc.includes('preflight.detected.detectedPlatformBadge'),
    'LaunchPreflightModal must display detected platform badge in intent summary',
  )
})

test('normalizePreflightResult falls back cleanly when detected_platform is omitted and unbind_stale_target clears stale platform bias', () => {
  const legacyNorm = normalizePreflightResult({
    status: 'needs_clarification',
    blocking: true,
    intent: {
      kind: 'acquire_and_analyze',
      wants_download: true,
      requested_platform: 'ios',
      extracted_targets: ['DemoApp'],
    },
  })
  assert.equal(legacyNorm.intent.detected_platform, 'ios')
  assert.equal(legacyNorm.intent.recommended_workflow_id, '')
  assert.equal(legacyNorm.intent.recommended_workflow_name, '')

  const unboundMiniApp = evaluatePreflightFallback({
    goal: '分析微信小程序 wxapkg 的登录签名',
    target_apk: '',
    target_path: '',
    target_platform: 'android',
    unbind_stale_target: true,
  })
  assert.equal(unboundMiniApp.intent.detected_platform, 'miniapp')
  assert.equal(unboundMiniApp.intent.recommended_workflow_id, 'wf-miniapp-wxapkg')
})

test('resolveInitialPreflightWorkflowId preserves same-platform manual workflow override while yielding on platform change or non-manual selection', () => {
  const wfList = [
    { id: 'wf-android-oneshot-sign', name: 'Android One-Shot Sign' },
    { id: 'wf-custom-android-deep', name: 'Custom Android Deep' },
    { id: 'wf-ios-macho-protocol', name: 'iOS Mach-O Protocol' },
  ]

  // 1. Same-platform manual override must be preserved even when backend intent recommends a built-in preset
  assert.equal(
    resolveInitialPreflightWorkflowId({
      workflowsList: wfList,
      selectedWorkflowId: 'wf-custom-android-deep',
      workflowUserSelected: true,
      manualOverridePlatform: 'android',
      detectedPlatform: 'android',
      intentRecommendedId: 'wf-android-oneshot-sign',
      topForDetectedPlatform: 'wf-android-oneshot-sign',
    }),
    'wf-custom-android-deep',
  )

  // 2. Manual override with empty detectedPlatform or empty manualOverridePlatform stays preserved
  assert.equal(
    resolveInitialPreflightWorkflowId({
      workflowsList: wfList,
      selectedWorkflowId: 'wf-custom-android-deep',
      workflowUserSelected: true,
      manualOverridePlatform: '',
      detectedPlatform: 'android',
      intentRecommendedId: 'wf-android-oneshot-sign',
    }),
    'wf-custom-android-deep',
  )

  // 3. Cross-platform mismatch must yield to intentRecommendedId (or topForDetectedPlatform)
  assert.equal(
    resolveInitialPreflightWorkflowId({
      workflowsList: wfList,
      selectedWorkflowId: 'wf-custom-android-deep',
      workflowUserSelected: true,
      manualOverridePlatform: 'android',
      detectedPlatform: 'ios',
      intentRecommendedId: 'wf-ios-macho-protocol',
      topForDetectedPlatform: 'wf-ios-macho-protocol',
    }),
    'wf-ios-macho-protocol',
  )

  // 4. Non-manual selection prefers intentRecommendedId over selectedWorkflowId
  assert.equal(
    resolveInitialPreflightWorkflowId({
      workflowsList: wfList,
      selectedWorkflowId: 'wf-custom-android-deep',
      workflowUserSelected: false,
      manualOverridePlatform: 'android',
      detectedPlatform: 'android',
      intentRecommendedId: 'wf-android-oneshot-sign',
    }),
    'wf-android-oneshot-sign',
  )

  // 5. Stale/deleted manual workflow ID falls back cleanly to intentRecommendedId
  assert.equal(
    resolveInitialPreflightWorkflowId({
      workflowsList: wfList,
      selectedWorkflowId: 'wf-deleted-id',
      workflowUserSelected: true,
      manualOverridePlatform: 'android',
      detectedPlatform: 'android',
      intentRecommendedId: 'wf-android-oneshot-sign',
    }),
    'wf-android-oneshot-sign',
  )

  // 6. Verify OneShotLaunchCard & LaunchPreflightModal prop wiring
  const oneShotSrc = readFileSync(ONESHOT_CARD_PATH, 'utf8')
  assert.ok(
    oneShotSrc.includes('manualOverridePlatform={workflowUserSelected ? workflowUserSelectedPlatform : \'\'}'),
    'OneShotLaunchCard must pass manualOverridePlatform into LaunchPreflightModal',
  )
  assert.ok(
    oneShotSrc.includes('workflowUserSelected={workflowUserSelected}'),
    'OneShotLaunchCard must pass workflowUserSelected into LaunchPreflightModal',
  )

  const modalSrc = readFileSync(MODAL_PATH, 'utf8')
  assert.ok(
    modalSrc.includes('export let workflowUserSelected = false'),
    'LaunchPreflightModal must accept workflowUserSelected prop',
  )
  assert.ok(
    modalSrc.includes('export let manualOverridePlatform = \'\''),
    'LaunchPreflightModal must accept manualOverridePlatform prop',
  )
  assert.ok(
    modalSrc.includes('resolveInitialPreflightWorkflowId('),
    'LaunchPreflightModal must initialize chosenWorkflowId via resolveInitialPreflightWorkflowId',
  )
})
