import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { get } from 'svelte/store'

import { translate } from './i18n.js'
import { currentPage, activeSubTab, navigate } from './navigation.js'
import {
  QUICK_SHELL_HEIGHT_STORAGE_KEY,
  QUICK_SHELL_DEFAULT_HEIGHT,
  QUICK_SHELL_MIN_HEIGHT,
  QUICK_SHELL_MAX_HEIGHT,
  quickShellOpen,
  quickShellHeight,
  quickShellFocusSeq,
  activeTerminalTab,
  anyTerminalTabRunning,
  terminalState,
  clampQuickShellHeight,
  setQuickShellHeight,
  toggleQuickShell,
  openQuickShell,
  closeQuickShell,
  openFullTerminal,
  resetTerminalStateForTests,
} from './terminalState.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = resolve(__dirname, '../..')
const ICON_SVELTE_PATH = resolve(__dirname, '../components/Icon.svelte')
const TOOLS_LOCALE_PATH = resolve(__dirname, './locales/tools.js')
const SVELTE_COMPILER_PATH = resolve(FRONTEND_ROOT, 'node_modules/svelte/src/compiler/index.js')

const GRAPHICAL_EMOJI_OR_DINGBAT_RE = /(?:\p{Emoji_Presentation}|[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}])/u

function createMemoryStorage() {
  const map = new Map()
  return {
    getItem(k) {
      return map.has(k) ? map.get(k) : null
    },
    setItem(k, v) {
      map.set(String(k), String(v))
    },
    removeItem(k) {
      map.delete(k)
    },
    clear() {
      map.clear()
    },
  }
}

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
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      flattenKeys(v, key, out)
    } else {
      out[key] = String(v ?? '')
    }
  }
  return out
}

function extractPlaceholders(str) {
  const set = new Set()
  const re = /\{([a-zA-Z0-9_.-]+)\}/g
  let m
  while ((m = re.exec(String(str || ''))) !== null) {
    set.add(m[1])
  }
  return [...set].sort()
}

function parseToolsLocaleCatalog() {
  const raw = readFileSync(TOOLS_LOCALE_PATH, 'utf8')
  const body = raw.replace(/^\s*import\s+[^\n]+\n/, '')
  let captured = null
  const captureFn = new Function('registerMessages', body)
  captureFn((ns, dict) => {
    captured = { ns, dict }
  })
  return captured
}

test('clampQuickShellHeight and quickShellHeight persist safely in localStorage', () => {
  const prevStorage = globalThis.localStorage
  const mem = createMemoryStorage()
  globalThis.localStorage = mem
  try {
    resetTerminalStateForTests({ clearStorage: true })

    assert.equal(get(quickShellOpen), false)
    assert.equal(get(quickShellHeight), QUICK_SHELL_DEFAULT_HEIGHT)

    // Edge cases clamp cleanly
    assert.equal(clampQuickShellHeight(null), QUICK_SHELL_DEFAULT_HEIGHT)
    assert.equal(clampQuickShellHeight(''), QUICK_SHELL_DEFAULT_HEIGHT)
    assert.equal(clampQuickShellHeight(Number.NaN), QUICK_SHELL_DEFAULT_HEIGHT)
    assert.equal(clampQuickShellHeight(40), QUICK_SHELL_MIN_HEIGHT)
    assert.equal(clampQuickShellHeight(9999), QUICK_SHELL_MAX_HEIGHT)
    assert.equal(clampQuickShellHeight(500, 420), 420)

    // Store set() clamps and persists
    quickShellHeight.set(412)
    assert.equal(get(quickShellHeight), 412)
    assert.equal(mem.getItem(QUICK_SHELL_HEIGHT_STORAGE_KEY), '412')

    // Store update() clamps and persists
    quickShellHeight.update((h) => h + 2000)
    assert.equal(get(quickShellHeight), QUICK_SHELL_MAX_HEIGHT)
    assert.equal(mem.getItem(QUICK_SHELL_HEIGHT_STORAGE_KEY), String(QUICK_SHELL_MAX_HEIGHT))

    // Non-persisting drag update updates store without clobbering saved height
    setQuickShellHeight(240, { persist: false })
    assert.equal(get(quickShellHeight), 240)
    assert.equal(mem.getItem(QUICK_SHELL_HEIGHT_STORAGE_KEY), String(QUICK_SHELL_MAX_HEIGHT))

    // Persisting final drag height writes to storage and survives cold re-hydration
    setQuickShellHeight(344, { persist: true })
    assert.equal(mem.getItem(QUICK_SHELL_HEIGHT_STORAGE_KEY), '344')

    resetTerminalStateForTests({ clearStorage: false, hydrateFromStorage: true })
    assert.equal(get(quickShellHeight), 344)
    assert.equal(get(quickShellOpen), false)
  } finally {
    resetTerminalStateForTests({ clearStorage: true })
    globalThis.localStorage = prevStorage
  }
})

test('toggleQuickShell, openQuickShell(opts), closeQuickShell, and openFullTerminal(opts) manage state & navigation cleanly', async () => {
  const prevStorage = globalThis.localStorage
  const prevWindow = globalThis.window
  const mem = createMemoryStorage()
  globalThis.localStorage = mem

  const calls = []
  globalThis.window = {
    go: {
      wailsgui: {
        App: {
          async ExecTerminalCommand(tabId, cmd, cwd) {
            calls.push({ tabId, cmd, cwd })
            return {
              output: '\x1b[32mhello-quick-shell\x1b[0m\n',
              exit_code: 0,
              cwd: '/tmp/quick-shell-dir',
            }
          },
        },
      },
    },
  }

  try {
    resetTerminalStateForTests({ clearStorage: true })
    navigate('flows')
    assert.equal(get(currentPage), 'capture-hub')
    assert.equal(get(quickShellOpen), false)

    // toggleQuickShell opens drawer, creates default tab, bumps focus seq
    const seqBefore = get(quickShellFocusSeq)
    const opened = toggleQuickShell()
    assert.equal(opened, true)
    assert.equal(get(quickShellOpen), true)
    assert.equal(get(quickShellFocusSeq), seqBefore + 1)
    assert.ok(get(activeTerminalTab)?.id)

    // toggleQuickShell again closes drawer
    const closed = toggleQuickShell()
    assert.equal(closed, false)
    assert.equal(get(quickShellOpen), false)

    // openQuickShell with cmd + cwd prefills tab input and cwd without running
    const resPrefill = openQuickShell({ cmd: 'adb devices -l', cwd: '/workspace/demo' })
    assert.equal(resPrefill.open, true)
    assert.equal(get(quickShellOpen), true)
    assert.equal(get(activeTerminalTab)?.input, 'adb devices -l')
    assert.equal(get(activeTerminalTab)?.cwd, '/workspace/demo')

    // openQuickShell with run: true & newTab executes via ExecTerminalCommand
    const resRun = openQuickShell({ newTab: true, cmd: 'echo hi', run: true })
    assert.equal(resRun.open, true)
    assert.equal(get(terminalState).tabs.length, 2)
    // Wait a tick for mocked async ExecTerminalCommand completion
    await new Promise((r) => setTimeout(r, 15))
    assert.equal(calls.length, 1)
    assert.equal(calls[0].cmd, 'echo hi')
    assert.equal(get(activeTerminalTab)?.cwd, '/tmp/quick-shell-dir')
    assert.equal(get(activeTerminalTab)?.blocks[0]?.output, 'hello-quick-shell')
    assert.equal(get(anyTerminalTabRunning), false)

    // openFullTerminal closes Quick Shell drawer and navigates to full Terminal page
    assert.equal(get(quickShellOpen), true)
    const fullRes = openFullTerminal({ cmd: 'pwd' })
    assert.ok(fullRes.tabId)
    assert.equal(get(quickShellOpen), false)
    assert.equal(get(currentPage), 'publish-hub')
    assert.equal(get(activeSubTab), 'terminal')
    assert.equal(get(activeTerminalTab)?.input, 'pwd')

    // closeQuickShell stays idempotent
    assert.equal(closeQuickShell(), false)
    assert.equal(get(quickShellOpen), false)
  } finally {
    resetTerminalStateForTests({ clearStorage: true })
    globalThis.localStorage = prevStorage
    globalThis.window = prevWindow
  }
})

test('locales/tools.js has 100% EN <-> zh-CN key and placeholder parity and zero graphical emojis', () => {
  const captured = parseToolsLocaleCatalog()
  assert.ok(captured && captured.ns === 'tools', 'tools.js must register under namespace "tools"')

  const enFlat = flattenKeys(captured.dict.en)
  const zhFlat = flattenKeys(captured.dict['zh-CN'])
  const enKeys = Object.keys(enFlat).sort()
  const zhKeys = Object.keys(zhFlat).sort()

  assert.deepEqual(enKeys, zhKeys, 'EN and zh-CN keys in tools.js must match 100%')

  for (const key of enKeys) {
    assert.ok(enFlat[key].trim().length > 0, `en.${key} is empty`)
    assert.ok(zhFlat[key].trim().length > 0, `zh-CN.${key} is empty`)
    assert.deepEqual(
      extractPlaceholders(enFlat[key]),
      extractPlaceholders(zhFlat[key]),
      `placeholder mismatch on tools.${key}`,
    )
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(enFlat[key]),
      false,
      `graphical emoji found in tools.en.${key}: ${enFlat[key]}`,
    )
    assert.equal(
      GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(zhFlat[key]),
      false,
      `graphical emoji found in tools.zh-CN.${key}: ${zhFlat[key]}`,
    )
  }

  // Spot check runtime i18n registration
  assert.equal(translate('tools.terminal.quickShell.title', {}, 'en'), 'Quick Shell')
  assert.equal(translate('tools.terminal.quickShell.title', {}, 'zh-CN'), '快捷终端')
  assert.equal(translate('tools.settings.shortcuts.items.quickShell', {}, 'en'), 'Toggle Quick Shell Drawer')
  assert.equal(translate('tools.settings.shortcuts.items.openFullTerminal', {}, 'zh-CN'), '直接打开完整终端页面')
})

test('QuickTerminalDrawer, Terminal, CommandPalette, Settings, and App pass hygiene, icons, and 0-warning Svelte 4 dev+prod compilation', async () => {
  const icons = loadVerifiedIcons()
  const compiler = await import(pathToFileURL(SVELTE_COMPILER_PATH).href)

  const files = [
    resolve(__dirname, '../components/QuickTerminalDrawer.svelte'),
    resolve(__dirname, '../pages/Terminal.svelte'),
    resolve(__dirname, '../components/CommandPalette.svelte'),
    resolve(__dirname, '../pages/Settings.svelte'),
    resolve(__dirname, '../App.svelte'),
  ]

  for (const filePath of files) {
    const src = readFileSync(filePath, 'utf8')
    const rel = filePath.slice(FRONTEND_ROOT.length + 1)

    assert.equal(src.includes('{@html'), false, `${rel} must not use {@html}`)
    assert.equal(src.includes('backdrop-filter'), false, `${rel} must not use backdrop-filter`)
    assert.equal(GRAPHICAL_EMOJI_OR_DINGBAT_RE.test(src), false, `${rel} must not contain graphical emojis`)

    // Verify all static <Icon name="..."> usages exist in Icon.svelte
    const iconRe = /<Icon\b[^>]*\bname="([a-z0-9-]+)"/g
    let m
    while ((m = iconRe.exec(src)) !== null) {
      assert.ok(icons.has(m[1]), `${rel} references unknown Icon.svelte name "${m[1]}"`)
    }

    // Direct Svelte 4 compiler check in both prod and dev modes -> 0 warnings!
    for (const dev of [false, true]) {
      const compiled = compiler.compile(src, { filename: rel, dev })
      const warnings = compiled.warnings || []
      assert.equal(
        warnings.length,
        0,
        `${rel} (dev=${dev}) emitted Svelte warnings:\n${warnings.map((w) => `${w.code}: ${w.message}`).join('\n')}`,
      )
    }
  }
})
