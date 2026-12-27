import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { uiPrimitives } from './locales/uiPrimitives.js'
import { toasts, clearToasts } from './toast.js'
import {
  setPrivacyMaskEnabled,
  setPrivacyMaskStyle,
  setPrivacyExtraTerms,
  registerPrivacyKnownDirs,
} from './privacyState.js'
import {
  normalizeDialogExts,
  saveTextArtifact,
  revealPathInSystem,
  pickNativePath,
  copyTextWithFeedback,
  openExternalURL,
} from './exportUtils.js'
import {
  HANDOFF_TARGET_META,
  normalizeHandoffTarget,
  getHandoffTargetMeta,
  dispatchREHandoff,
  handoffToFrida,
  handoffToCryptoLab,
  handoffToDeepTrace,
  handoffToStaticRE,
  handoffToGateway,
  handoffToRecon,
  handoffTo3DBlackboard,
  handoffToNote,
  handoffToCopilot,
  handoffToBreakthrough,
  handoffToSwarm,
} from './reHandoff.js'
import {
  normalizeDeviceInfo,
  isDeviceOnline,
  pickPreferredDevice,
  workbenchDevices,
  workbenchDevicesLoading,
  workbenchDevicesError,
  onlineDevices,
  primaryOnlineDevice,
  refreshDevicesShared,
  setWorkbenchDevices,
  resetWorkbenchDeviceCache,
} from './workbenchContext.js'
import { currentPage, stageSubTabs, pipelineHubTab, activeDeepView } from './navigation.js'
import { fridaState, fridaHandoff } from './fridaState.js'
import { reLabState, reLabHandoff } from './reLabState.js'
import { gatewayState, gatewayHandoff } from './gatewayState.js'
import { reconState, reconHandoff } from './reconState.js'
import {
  notebookTab,
  notebookPreferredTab,
  noteDrawerOpen,
  noteDrawerTab,
  noteDrawerPrefill,
} from './notebookState.js'
import {
  deepTraceHandoff,
  breakthroughOpen,
  breakthroughTab,
  breakthroughGoal,
} from './breakthroughState.js'
import { aiAgentDrawerOpen, aiDrawerMode } from './aiAgentState.js'
import { aiDrawerFullscreen, aiSwarmExpandedPane } from './aiSwarmState.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const UI_COMPONENTS_DIR = resolve(__dirname, '../components/ui')
const TOKENS_CSS_PATH = resolve(__dirname, './tokens.css')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')

const EXPECTED_UI_COMPONENTS = [
  'PathPickerInput.svelte',
  'REHandoffBar.svelte',
  'CodePayloadViewer.svelte',
  'SegmentedTabs.svelte',
  'CollapsibleDrawer.svelte',
  'SearchInput.svelte',
  'Select.svelte',
  'MetricStrip.svelte',
  'ToggleSwitch.svelte',
  'DrilldownHeader.svelte',
]

const GRAPHICAL_EMOJI_OR_DINGBAT_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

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

function withGlobals(stubs, fn) {
  const saved = new Map()
  for (const [key, val] of Object.entries(stubs)) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key))
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      value: val,
    })
  }
  const restore = () => {
    for (const [key, desc] of saved.entries()) {
      if (desc) {
        Object.defineProperty(globalThis, key, desc)
      } else {
        delete globalThis[key]
      }
    }
  }
  try {
    const res = fn()
    if (res && typeof res.finally === 'function') {
      return res.finally(restore)
    }
    restore()
    return res
  } catch (err) {
    restore()
    throw err
  }
}

function resetPrivacy() {
  setPrivacyMaskEnabled(false, { skipBackend: true })
  setPrivacyMaskStyle('redact', { skipBackend: true })
  setPrivacyExtraTerms('', { skipBackend: true })
  registerPrivacyKnownDirs([])
}

// ==================== Locale & Tokens Checks ====================

test('uiPrimitives locale has 100% en <-> zh-CN key parity, zero emojis, and is registered in i18n', () => {
  const enFlat = flattenKeys(uiPrimitives.en)
  const zhFlat = flattenKeys(uiPrimitives['zh-CN'])

  const enKeys = Object.keys(enFlat).sort()
  const zhKeys = Object.keys(zhFlat).sort()
  assert.deepEqual(enKeys, zhKeys, 'en and zh-CN keys must match exactly')
  assert.ok(enKeys.length >= 40, `expected rich uiPrimitives catalog, got ${enKeys.length} keys`)

  for (const k of enKeys) {
    assert.ok(enFlat[k].trim().length > 0, `empty EN value for ui.${k}`)
    assert.ok(zhFlat[k].trim().length > 0, `empty zh-CN value for ui.${k}`)
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(enFlat[k]),
      false,
      `emoji/dingbat found in EN ui.${k}: ${enFlat[k]}`
    )
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(zhFlat[k]),
      false,
      `emoji/dingbat found in zh-CN ui.${k}: ${zhFlat[k]}`
    )
  }

  assert.equal(translate('ui.browse', undefined, 'en'), 'Browse')
  assert.equal(translate('ui.browse', undefined, 'zh-CN'), '浏览')
  assert.equal(translate('ui.handoff.frida', undefined, 'en'), 'Frida Studio')
  assert.equal(translate('ui.handoff.cryptolab', undefined, 'zh-CN'), '加解密实验室')
})

test('tokens.css defines slim 38px topbar height, theme color-scheme, and shared form/dropdown primitives', () => {
  const css = readFileSync(TOKENS_CSS_PATH, 'utf8')
  assert.match(css, /--topbar-height:\s*38px;/)
  assert.match(css, /color-scheme:\s*dark;/)
  assert.match(css, /\[data-theme="light"\][\s\S]*?color-scheme:\s*light;/)
  assert.match(css, /:where\(select\)\s*\{/)
  assert.match(css, /appearance:\s*none;/)
  assert.match(css, /-webkit-appearance:\s*none;/)
  assert.match(css, /\.cap-select\s*\{/)
  assert.match(css, /\.cap-select-sm\s*\{/)
  assert.match(css, /\.cap-input\s*\{/)
  assert.match(css, /\.cap-input-sm\s*\{/)
  assert.match(css, /\.cap-mono-input\s*\{/)
  assert.match(css, /\.cap-textarea\s*\{/)
  assert.match(css, /\.cap-textarea:focus\s*\{/)
  assert.match(css, /\.cap-popover\s*\{/)
  assert.match(css, /\.cap-menu\s*\{/)
  assert.match(css, /\.cap-menu-item\s*\{/)
  assert.match(css, /\.cap-card\s*\{/)
  assert.equal(/backdrop-filter/i.test(css), false, 'tokens.css must not use backdrop-filter')
})

// ==================== exportUtils ====================

test('normalizeDialogExts normalizes strings and arrays into clean bare extensions', () => {
  assert.deepEqual(normalizeDialogExts('*.apk; .SO, *.dex *.APK'), ['apk', 'so', 'dex'])
  assert.deepEqual(normalizeDialogExts(['.pem', 'CRT', '*.*', '*.key']), ['pem', 'crt', 'key'])
  assert.deepEqual(normalizeDialogExts(null), [])
  assert.deepEqual(normalizeDialogExts(''), [])
})

test('saveTextArtifact uses Wails SaveTextWithDialog first, masks privacy, and stays silent on cancel', async () => {
  resetPrivacy()
  clearToasts()

  // 1. User cancel returns cancelled:true with ZERO toast
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              SaveTextWithDialog: async () => '',
            },
          },
        },
      },
    },
    async () => {
      const res = await saveTextArtifact({ filename: 'trace.txt', content: 'hello' })
      assert.deepEqual(res, { saved: false, cancelled: true, path: '', method: 'native' })
      assert.equal(get(toasts).length, 0, 'cancel must not trigger toast')
    }
  )

  // 2. Native save with privacy masking enabled
  setPrivacyMaskEnabled(true, { skipBackend: true })
  setPrivacyMaskStyle('redact', { skipBackend: true })
  let writtenFilename = ''
  let writtenContent = ''
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              SaveTextWithDialog: async (fname, text) => {
                writtenFilename = fname
                writtenContent = text
                return '/Users/secretuser/work/report.txt'
              },
            },
          },
        },
      },
    },
    async () => {
      const res = await saveTextArtifact({
        filename: 'report.txt',
        content: 'Loaded /Users/secretuser/client-a/app.apk ok',
        maskPrivacy: true,
      })
      assert.equal(res.saved, true)
      assert.equal(res.cancelled, false)
      assert.equal(res.method, 'native')
      assert.equal(writtenFilename, 'report.txt')
      assert.equal(writtenContent.includes('secretuser'), false)
      assert.equal(writtenContent.includes('app.apk'), true)
      const list = get(toasts)
      assert.equal(list.length, 1)
      assert.equal(list[0].variant, 'success')
      assert.equal(list[0].message.includes('secretuser'), false)
    }
  )

  // 3. Browser Blob fallback only when Wails RPC is absent
  clearToasts()
  resetPrivacy()
  let clickedAnchor = null
  let revokedUrl = ''
  await withGlobals(
    {
      window: {},
      document: {
        body: {
          appendChild(node) {
            node.parentNode = this
          },
          removeChild(node) {
            node.parentNode = null
          },
        },
        createElement(tag) {
          return {
            tag,
            style: {},
            click() {
              clickedAnchor = this
            },
          }
        },
      },
      URL: {
        createObjectURL() {
          return 'blob:cap-test-url'
        },
        revokeObjectURL(url) {
          revokedUrl = url
        },
      },
    },
    async () => {
      const res = await saveTextArtifact({ filename: 'fallback.json', content: '{"ok":true}' })
      assert.equal(res.saved, true)
      assert.equal(res.method, 'blob')
      assert.equal(clickedAnchor?.download, 'fallback.json')
      assert.equal(revokedUrl, 'blob:cap-test-url')
    }
  )
})

test('revealPathInSystem calls OpenFileInSystem and falls back to privacy-masked clipboard copy on error', async () => {
  resetPrivacy()
  clearToasts()

  let openedPath = ''
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              OpenFileInSystem: async (p) => {
                openedPath = p
              },
            },
          },
        },
      },
    },
    async () => {
      const res = await revealPathInSystem('', '/tmp/demo/out.apk')
      assert.equal(res.ok, true)
      assert.equal(openedPath, '/tmp/demo/out.apk')
    }
  )

  // Error fallback copies privacy-masked path
  setPrivacyMaskEnabled(true, { skipBackend: true })
  setPrivacyMaskStyle('redact', { skipBackend: true })
  let copiedText = ''
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              OpenFileInSystem: async () => {
                throw new Error('open failed for /Users/alice/private/demo.apk')
              },
            },
          },
        },
      },
      navigator: {
        clipboard: {
          writeText: async (text) => {
            copiedText = text
          },
        },
      },
    },
    async () => {
      const res = await revealPathInSystem('/Users/alice/private/demo.apk')
      assert.equal(res.ok, false)
      assert.equal(res.copied, true)
      assert.equal(copiedText.includes('alice'), false)
      assert.equal(copiedText.includes('demo.apk'), true)
      assert.equal(res.error.includes('alice'), false)
    }
  )
  resetPrivacy()
})

test('pickNativePath handles dir, apk, and file modes with clean extension arrays', async () => {
  const calls = []
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              OpenDirectoryDialog: async (title) => {
                calls.push(['dir', title])
                return '/tmp/workspace'
              },
              PickAPKFile: async () => {
                calls.push(['apk'])
                return '/tmp/sample.apk'
              },
              OpenFileDialog: async (title, exts) => {
                calls.push(['file', title, exts])
                return '/tmp/cert.pem'
              },
            },
          },
        },
      },
    },
    async () => {
      assert.equal(await pickNativePath({ mode: 'dir', title: 'Workspace' }), '/tmp/workspace')
      assert.equal(await pickNativePath({ mode: 'apk' }), '/tmp/sample.apk')
      assert.equal(
        await pickNativePath({ mode: 'file', title: 'Cert', exts: ['*.pem', '.CRT'] }),
        '/tmp/cert.pem'
      )
    }
  )

  assert.deepEqual(calls, [
    ['dir', 'Workspace'],
    ['apk'],
    ['file', 'Cert', ['pem', 'crt']],
  ])

  // APK mode falls back to OpenFileDialog(['apk','xapk','apks']) when PickAPKFile is absent
  let fallbackExts = null
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              OpenFileDialog: async (_title, exts) => {
                fallbackExts = exts
                return '/tmp/bundle.xapk'
              },
            },
          },
        },
      },
    },
    async () => {
      assert.equal(await pickNativePath({ mode: 'apk', title: 'Pick APK' }), '/tmp/bundle.xapk')
      assert.deepEqual(fallbackExts, ['apk', 'xapk', 'apks'])
    }
  )
})

test('copyTextWithFeedback and openExternalURL enforce privacy masking and safe schemes', async () => {
  clearToasts()
  setPrivacyMaskEnabled(true, { skipBackend: true })
  setPrivacyMaskStyle('redact', { skipBackend: true })

  let clipboardValue = ''
  let openedUrl = ''
  await withGlobals(
    {
      window: {
        runtime: {
          BrowserOpenURL: (u) => {
            openedUrl = u
          },
        },
      },
      navigator: {
        clipboard: {
          writeText: async (text) => {
            clipboardValue = text
          },
        },
      },
    },
    async () => {
      const ok = await copyTextWithFeedback('/Users/bob/secret/libsign.so', { maskPrivacy: true })
      assert.equal(ok, true)
      assert.equal(clipboardValue.includes('bob'), false)
      assert.equal(clipboardValue.includes('libsign.so'), true)

      const urlOk = await openExternalURL('https://example.com/docs')
      assert.deepEqual(urlOk, { ok: true, method: 'wails', url: 'https://example.com/docs' })
      assert.equal(openedUrl, 'https://example.com/docs')

      const badUrl = await openExternalURL('javascript:alert(1)')
      assert.equal(badUrl.ok, false)
      assert.equal(badUrl.method, 'rejected')
    }
  )

  // Clipboard fallback when BrowserOpenURL is absent
  await withGlobals(
    {
      window: {},
      navigator: {
        clipboard: {
          writeText: async (text) => {
            clipboardValue = text
          },
        },
      },
    },
    async () => {
      const res = await openExternalURL('https://docs.example.org/cap')
      assert.equal(res.ok, true)
      assert.equal(res.method, 'clipboard')
      assert.equal(clipboardValue, 'https://docs.example.org/cap')
    }
  )
  resetPrivacy()
})

// ==================== reHandoff ====================

test('HANDOFF_TARGET_META icons exist in Icon.svelte and labels exist in uiPrimitives', () => {
  const icons = loadVerifiedIcons()
  const enFlat = flattenKeys(uiPrimitives.en)
  const zhFlat = flattenKeys(uiPrimitives['zh-CN'])

  for (const [id, meta] of Object.entries(HANDOFF_TARGET_META)) {
    assert.equal(meta.id, id)
    assert.ok(icons.has(meta.icon), `HANDOFF_TARGET_META.${id} icon "${meta.icon}" missing from Icon.svelte`)
    const subKey = meta.labelKey.replace(/^ui\./, '')
    assert.ok(enFlat[subKey], `missing EN key for ${meta.labelKey}`)
    assert.ok(zhFlat[subKey], `missing zh-CN key for ${meta.labelKey}`)
  }

  assert.equal(normalizeHandoffTarget('crypto'), 'cryptolab')
  assert.equal(normalizeHandoffTarget('trace'), 'deeptrace')
  assert.equal(normalizeHandoffTarget('3d'), 'blackboard3d')
  assert.equal(getHandoffTargetMeta('cipher')?.id, 'copilot')
})

test('reHandoff wrappers update exact stores and auto-collapse fullscreen AI overlays', async () => {
  await withGlobals({ window: {} }, async () => {
    // 1. Frida + overlay auto-collapse
    aiDrawerFullscreen.set(true)
    aiSwarmExpandedPane.set({ type: 'synthesis' })
    const fridaRes = handoffToFrida({
      serial: 'emulator-5554',
      target: 'com.demo.app',
      scriptName: 'Hook Sign',
      scriptCode: 'Java.perform(() => {})',
    })
    assert.equal(fridaRes.ok, true)
    assert.equal(get(aiDrawerFullscreen), false, 'fullscreen AI drawer should collapse on navigation')
    assert.equal(get(aiSwarmExpandedPane), null, 'expanded swarm pane should collapse on navigation')
    assert.equal(fridaState.selectedDevice, 'emulator-5554')
    assert.equal(fridaState.target, 'com.demo.app')
    assert.equal(get(fridaHandoff)?.scriptName, 'Hook Sign')
    assert.equal(get(currentPage), 'reverse-hub')
    assert.equal(get(stageSubTabs)['reverse-hub'], 'frida')

    // 2. keepDrawerOpen: true preserves fullscreen AI overlays
    aiDrawerFullscreen.set(true)
    aiSwarmExpandedPane.set({ type: 'graph' })
    handoffToCryptoLab({ input: 'deadbeef', inputEncoding: 'hex', mode: 'pipeline' }, { keepDrawerOpen: true })
    assert.equal(get(aiDrawerFullscreen), true)
    assert.deepEqual(get(aiSwarmExpandedPane), { type: 'graph' })
    assert.equal(reLabState.cryptoInput, 'deadbeef')
    assert.equal(reLabState.cryptoInputEncoding, 'hex')
    assert.equal(get(stageSubTabs)['reverse-hub'], 're-restore')
    assert.equal(get(activeDeepView), 're-crypto')

    // 3. DeepTrace
    handoffToDeepTrace({
      flowId: 'flow-42',
      method: 'post',
      host: 'api.demo.test',
      path: '/v1/sign',
      sign_params: ['x-sign'],
    })
    const dt = get(deepTraceHandoff)
    assert.equal(dt?.flowId, 'flow-42')
    assert.equal(dt?.method, 'POST')
    assert.deepEqual(dt?.signParams, ['x-sign'])
    assert.deepEqual(dt?.searchKeywords, ['/v1/sign', 'api.demo.test'])
    assert.equal(get(stageSubTabs)['reverse-hub'], 're-static')
    assert.equal(get(activeDeepView), 'trace')

    // 4. Static RE
    handoffToStaticRE({ subTab: 'jadx', apkPath: '/tmp/target.apk', jadxSearchQuery: 'signRequest' })
    assert.equal(reLabState.jadxApkPath, '/tmp/target.apk')
    assert.equal(reLabState.jadxSearchQuery, 'signRequest')
    assert.equal(get(reLabHandoff)?.subTab, 'jadx')
    assert.equal(get(stageSubTabs)['reverse-hub'], 're-static')

    // 5. Gateway
    handoffToGateway({ id: 'flow-99', method: 'POST', host: 'api.demo.test', path: '/v2/order' })
    assert.equal(get(gatewayHandoff)?.flowId, 'flow-99')
    assert.equal(gatewayState.pendingPublishFlow?.slug, 'v2-order')
    assert.equal(get(currentPage), 'publish-hub')
    assert.equal(get(stageSubTabs)['publish-hub'], 'gateway')

    // 6. Recon
    handoffToRecon({ target: 'https://api.demo.test', tab: 'site' })
    assert.equal(reconState.target, 'https://api.demo.test')
    assert.equal(get(reconHandoff)?.tab, 'site')
    assert.equal(get(currentPage), 'capture-hub')
    assert.equal(get(stageSubTabs)['capture-hub'], 'intercept')
    assert.equal(get(activeDeepView), 'recon')

    // 7. 3D Blackboard
    handoffTo3DBlackboard({ caseId: '' })
    assert.equal(get(notebookTab), 'blackboard3d')
    assert.equal(get(notebookPreferredTab), 'blackboard3d')
    assert.equal(get(currentPage), 'pipeline')
    assert.equal(get(pipelineHubTab), 'cases')
    assert.equal(get(activeDeepView), 'notebook')

    // 8. Note Drawer
    handoffToNote({ tab: 'artifact', label: 'Sign Key', value: '0x1234', module: 're-crypto' })
    assert.equal(get(noteDrawerOpen), true)
    assert.equal(get(noteDrawerTab), 'artifact')
    assert.equal(get(noteDrawerPrefill)?.label, 'Sign Key')

    // 9. Copilot
    handoffToCopilot({ module: 'flows', selectedFlowId: 'flow-42' })
    assert.equal(get(aiDrawerMode), 'copilot')
    assert.equal(get(aiAgentDrawerOpen), true)

    // 10. Breakthrough
    handoffToBreakthrough({ flowId: 'flow-77', goal: 'Find signature', autoAnalyze: false })
    assert.equal(get(breakthroughOpen), true)
    assert.equal(get(breakthroughTab), 'dossier')
    assert.equal(get(breakthroughGoal), 'Find signature')

    // 11. Swarm + dispatchREHandoff unknown guard
    const swarmRes = handoffToSwarm({ goal: 'Analyze libsign.so' })
    assert.equal(swarmRes.ok, true)
    assert.equal(get(aiDrawerMode), 'swarm')

    const bad = dispatchREHandoff('nonexistent-target', {})
    assert.equal(bad.ok, false)

    const emuRes = dispatchREHandoff('emulate', { binaryPath: '/tmp/libsign.so' })
    assert.equal(emuRes.ok, true)
    assert.equal(get(stageSubTabs)['reverse-hub'], 're-restore')
    assert.equal(get(activeDeepView), 're-emulate')

    // Flush any background promise microtasks from store refresh helpers
    await new Promise((r) => setTimeout(r, 10))
  })
})

// ==================== workbenchContext ====================

test('workbenchContext normalizes devices, picks online-first, and deduplicates/caches RPC calls', async () => {
  resetWorkbenchDeviceCache()

  assert.equal(normalizeDeviceInfo(null), null)
  assert.equal(normalizeDeviceInfo({ serial: '  ', state: 'device' }), null)
  assert.deepEqual(normalizeDeviceInfo({ Serial: 'emu-1', State: 'device' }), {
    Serial: 'emu-1',
    State: 'device',
    serial: 'emu-1',
    state: 'device',
  })
  assert.equal(isDeviceOnline({ serial: 'a', state: 'device' }), true)
  assert.equal(isDeviceOnline({ serial: 'a', state: 'offline' }), false)

  const sample = [
    { serial: 'off-1', state: 'offline' },
    { serial: 'on-1', state: 'device' },
    { serial: 'on-2', state: 'device' },
  ]
  assert.equal(pickPreferredDevice(sample)?.serial, 'on-1')
  assert.equal(pickPreferredDevice(sample, 'on-2')?.serial, 'on-2')
  assert.equal(pickPreferredDevice(sample, 'off-1')?.serial, 'on-1')

  let rpcCalls = 0
  await withGlobals(
    {
      window: {
        go: {
          wailsgui: {
            App: {
              ListDevices: async () => {
                rpcCalls += 1
                await new Promise((r) => setTimeout(r, 15))
                return [
                  { serial: 'adb-offline', state: 'unauthorized' },
                  { serial: 'adb-online-1', state: 'device' },
                  { serial: 'adb-online-2', state: 'device' },
                ]
              },
            },
          },
        },
      },
    },
    async () => {
      // 3 concurrent calls must coalesce into 1 RPC
      const [r1, r2, r3] = await Promise.all([
        refreshDevicesShared({ ttlMs: 4000 }),
        refreshDevicesShared({ ttlMs: 4000 }),
        refreshDevicesShared({ ttlMs: 4000 }),
      ])
      assert.equal(rpcCalls, 1)
      assert.equal(r1.length, 3)
      assert.equal(r2.length, 3)
      assert.equal(r3.length, 3)
      assert.equal(get(workbenchDevicesLoading), false)
      assert.equal(get(workbenchDevicesError), '')
      assert.equal(get(onlineDevices).length, 2)
      assert.equal(get(primaryOnlineDevice)?.serial, 'adb-online-1')

      // Within TTL: must return cached list without calling ListDevices again
      await refreshDevicesShared({ ttlMs: 4000 })
      assert.equal(rpcCalls, 1)

      // Force refresh bypasses TTL
      await refreshDevicesShared({ force: true, ttlMs: 4000 })
      assert.equal(rpcCalls, 2)
    }
  )

  setWorkbenchDevices([{ serial: 'usb-9', state: 'device' }])
  assert.equal(get(workbenchDevices).length, 1)
  assert.equal(get(primaryOnlineDevice)?.serial, 'usb-9')
})

// ==================== Static Hygiene & Svelte 4 Compiler Checks ====================

test('all 10 ui primitives exist, pass static hygiene/icon/i18n audits, and compile with 0 Svelte warnings', async () => {
  const actualFiles = readdirSync(UI_COMPONENTS_DIR).filter((f) => f.endsWith('.svelte')).sort()
  assert.deepEqual(actualFiles, [...EXPECTED_UI_COMPONENTS].sort())

  const verifiedIcons = loadVerifiedIcons()
  const enFlat = flattenKeys(uiPrimitives.en)
  const zhFlat = flattenKeys(uiPrimitives['zh-CN'])

  const filesToAudit = [
    resolve(__dirname, './exportUtils.js'),
    resolve(__dirname, './reHandoff.js'),
    resolve(__dirname, './workbenchContext.js'),
    resolve(__dirname, './locales/uiPrimitives.js'),
    ...EXPECTED_UI_COMPONENTS.map((name) => resolve(UI_COMPONENTS_DIR, name)),
  ]

  for (const filePath of filesToAudit) {
    const src = readFileSync(filePath, 'utf8')
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(src),
      false,
      `graphical emoji/dingbat found in ${filePath}`
    )
    assert.equal(src.includes('{@html'), false, `{@html} forbidden in ${filePath}`)
    assert.equal(/backdrop-filter/i.test(src), false, `backdrop-filter forbidden in ${filePath}`)
    assert.equal(/target\s*=\s*["']_blank["']/i.test(src), false, `target=_blank forbidden in ${filePath}`)
  }

  // Load Svelte 4 compiler to guarantee 0 compile errors & 0 warnings on every UI primitive
  const svelteCompiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  for (const name of EXPECTED_UI_COMPONENTS) {
    const filePath = resolve(UI_COMPONENTS_DIR, name)
    const src = readFileSync(filePath, 'utf8')

    // Verify all static <Icon name="..."> names exist in Icon.svelte
    const iconTagRe = /<Icon\b[^>]*\bname\s*=\s*["']([a-z0-9-]+)["']/g
    let m
    while ((m = iconTagRe.exec(src)) !== null) {
      assert.ok(verifiedIcons.has(m[1]), `${name} references unknown icon "${m[1]}"`)
    }

    // Verify all static icon="..." props on <Button ...> exist in Icon.svelte
    const btnIconRe = /\b(?:icon|iconRight)\s*=\s*["']([a-z0-9-]+)["']/g
    while ((m = btnIconRe.exec(src)) !== null) {
      assert.ok(verifiedIcons.has(m[1]), `${name} references unknown button icon "${m[1]}"`)
    }

    // Verify all $t('ui....') keys exist in both EN and zh-CN
    const i18nKeyRe = /\$t\(\s*['"]ui\.([a-zA-Z0-9_.-]+)['"]/g
    while ((m = i18nKeyRe.exec(src)) !== null) {
      assert.ok(enFlat[m[1]], `${name} references missing EN key ui.${m[1]}`)
      assert.ok(zhFlat[m[1]], `${name} references missing zh-CN key ui.${m[1]}`)
    }

    const compiled = svelteCompiler.compile(src, {
      filename: filePath,
      dev: false,
      generate: 'dom',
    })
    assert.deepEqual(
      compiled.warnings,
      [],
      `${name} produced Svelte compiler warnings: ${compiled.warnings.map((w) => w.message).join('; ')}`
    )
  }

  // Regression guard for Issue #1: SegmentedTabs supports `wrap` and Capture.svelte wraps desktop command tabs.
  const segTabsSrc = readFileSync(resolve(UI_COMPONENTS_DIR, 'SegmentedTabs.svelte'), 'utf8')
  assert.match(segTabsSrc, /export\s+let\s+wrap\s*=\s*false/, 'SegmentedTabs.svelte must expose wrap prop')
  assert.match(segTabsSrc, /\.seg-tabs\.wrap\s*\{[\s\S]*flex-wrap:\s*wrap/, 'SegmentedTabs.svelte must wrap tabs when wrap is enabled')
  const captureSrc = readFileSync(resolve(FRONTEND_ROOT, 'src/pages/Capture.svelte'), 'utf8')
  assert.match(
    captureSrc,
    /<SegmentedTabs[\s\S]*?wrap[\s\S]*?items=\{desktopCommandItems\}/,
    'Capture.svelte desktop command SegmentedTabs must enable wrap so WinINET and all commands stay visible'
  )
})
