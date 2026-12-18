import { writable, derived, get } from 'svelte/store'
import './locales/tools.js'
import { translate } from './i18n.js'
import { navigate } from './navigation.js'
import { activeWorkspace, workspaceTerminalUseCwd } from './workspaceState.js'

export const TERMINAL_STORAGE_KEY = 'cap.ui.terminal.v1'
export const QUICK_SHELL_HEIGHT_STORAGE_KEY = 'cap.ui.quickShellHeight.v1'
export const QUICK_SHELL_DEFAULT_HEIGHT = 300
export const QUICK_SHELL_MIN_HEIGHT = 180
export const QUICK_SHELL_MAX_HEIGHT = 680
export const TERMINAL_MAX_TABS = 12
export const TERMINAL_MAX_BLOCKS_PER_TAB = 60
export const TERMINAL_MAX_BLOCK_OUTPUT_BYTES = 32 * 1024
export const TERMINAL_MAX_HISTORY_PER_TAB = 100
export const TERMINAL_MAX_INPUT_CHARS = 4096

const PERSIST_DEBOUNCE_MS = 180
const TRUNCATION_SUFFIX = '\n… [output truncated]'
const STALE_RUNNING_ERROR_OUTPUT = 'error: command interrupted before completion (session reloaded)'

// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g
// eslint-disable-next-line no-control-regex
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g
// eslint-disable-next-line no-control-regex
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g

export function stripAnsiCodes(raw) {
  if (raw === null || raw === undefined) return ''
  const str = String(raw)
  if (!str) return ''
  return str
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_ESC_RE, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
}

const textEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null

function utf8ByteLength(str) {
  if (!str) return 0
  if (textEncoder) return textEncoder.encode(str).length
  let bytes = 0
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code < 0x80) bytes += 1
    else if (code < 0x800) bytes += 2
    else if (code >= 0xd800 && code <= 0xdbff) {
      bytes += 4
      i++
    } else bytes += 3
  }
  return bytes
}

export function truncateTerminalOutput(raw, maxBytes = TERMINAL_MAX_BLOCK_OUTPUT_BYTES) {
  const text = String(raw ?? '')
  if (!text || maxBytes <= 0) return ''
  if (utf8ByteLength(text) <= maxBytes) return text

  const suffix = TRUNCATION_SUFFIX
  const suffixBytes = utf8ByteLength(suffix)
  const budget = Math.max(0, maxBytes - suffixBytes)
  if (budget === 0) return suffix.slice(0, maxBytes)

  let lo = 0
  let hi = Math.min(text.length, budget)
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    let end = mid
    if (end > 0 && end < text.length) {
      const lastCode = text.charCodeAt(end - 1)
      if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
        end -= 1
      }
    }
    if (utf8ByteLength(text.slice(0, end)) <= budget) {
      lo = mid
    } else {
      hi = mid - 1
    }
  }

  let cut = lo
  if (cut > 0 && cut < text.length) {
    const lastCode = text.charCodeAt(cut - 1)
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      cut -= 1
    }
  }
  return text.slice(0, cut) + suffix
}

export function looksLikeError(output) {
  if (!output) return false
  const lower = String(output).toLowerCase()
  return (
    lower.startsWith('error:') ||
    lower.includes('command not found') ||
    lower.includes('exit status ') ||
    lower.includes('permission denied') ||
    lower.includes('no such file or directory')
  )
}

function getStorage() {
  try {
    if (typeof localStorage !== 'undefined' && localStorage) {
      return localStorage
    }
    if (typeof globalThis !== 'undefined' && globalThis.localStorage) {
      return globalThis.localStorage
    }
  } catch (_) {}
  return null
}

function getAppApi() {
  try {
    if (typeof window !== 'undefined' && window?.go?.wailsgui?.App) {
      return window.go.wailsgui.App
    }
    if (typeof globalThis !== 'undefined' && globalThis.window?.go?.wailsgui?.App) {
      return globalThis.window.go.wailsgui.App
    }
  } catch (_) {}
  return null
}

function nowMs() {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now()
  }
  return Date.now()
}

function createEmptyState() {
  return {
    tabs: [],
    activeTabId: null,
    tabCounter: 0,
    blockCounter: 0,
    showPresets: true,
    wordWrap: true,
  }
}

function createTabObject(num) {
  return {
    id: `term-${num}`,
    label: `sh-${num}`,
    input: '',
    cwd: '',
    running: false,
    cancelling: false,
    blocks: [],
    history: [],
    histIdx: -1,
    draftInput: '',
  }
}

function extractTrailingInt(str, prefix) {
  if (typeof str !== 'string' || !str.startsWith(prefix)) return 0
  const n = Number.parseInt(str.slice(prefix.length), 10)
  return Number.isFinite(n) && n > 0 ? n : 0
}

function clampString(val, maxChars = TERMINAL_MAX_INPUT_CHARS) {
  const s = typeof val === 'string' ? val : ''
  return s.length > maxChars ? s.slice(0, maxChars) : s
}

function boundTabsList(tabs, activeTabId, maxTabs = TERMINAL_MAX_TABS) {
  if (tabs.length <= maxTabs) return tabs
  const tail = tabs.slice(-maxTabs)
  if (!activeTabId || tail.some((t) => t.id === activeTabId)) {
    return tail
  }
  const active = tabs.find((t) => t.id === activeTabId)
  if (!active) return tail
  return [active, ...tail.slice(1)]
}

function normalizePersistedBlock(raw, fallbackId, maxOutputBytes) {
  if (!raw || typeof raw !== 'object') return null
  const cmd = clampString(typeof raw.cmd === 'string' ? raw.cmd : String(raw.cmd ?? ''), TERMINAL_MAX_INPUT_CHARS)
  const rawId = Number(raw.id)
  const id = Number.isFinite(rawId) && rawId > 0 ? Math.floor(rawId) : fallbackId
  const rawTs = Number(raw.timestamp)
  const timestamp = Number.isFinite(rawTs) && rawTs > 0 ? rawTs : Date.now()
  const rawDur = raw.durationMs === null || raw.durationMs === undefined ? null : Number(raw.durationMs)
  let durationMs = rawDur !== null && Number.isFinite(rawDur) && rawDur >= 0 ? Math.round(rawDur) : null
  let output = truncateTerminalOutput(stripAnsiCodes(typeof raw.output === 'string' ? raw.output : ''), maxOutputBytes)
  const rawExit = raw.exitCode === null || raw.exitCode === undefined ? null : Number(raw.exitCode)
  const exitCode = rawExit !== null && Number.isFinite(rawExit) ? Math.trunc(rawExit) : null
  const timedOut = Boolean(raw.timedOut)
  const cancelled = Boolean(raw.cancelled)

  let status = raw.status
  if (status === 'running') {
    // Cold reload: any prior in-flight command cannot still be running
    status = 'error'
    durationMs = null
    if (!output) {
      output = STALE_RUNNING_ERROR_OUTPUT
    }
  } else if (status !== 'ok' && status !== 'error' && status !== 'cancelled') {
    status = cancelled ? 'cancelled' : looksLikeError(output) ? 'error' : 'ok'
  }

  return {
    id,
    cmd,
    timestamp,
    durationMs,
    status,
    exitCode,
    timedOut,
    cancelled,
    output,
  }
}

function normalizePersistedState(parsed) {
  if (!parsed || typeof parsed !== 'object') {
    return createEmptyState()
  }

  const rawTabs = Array.isArray(parsed.tabs) ? parsed.tabs : []
  const seenTabIds = new Set()
  const seenBlockIds = new Set()
  let nextBlockId = 1
  let maxTabNum = Number.isFinite(Number(parsed.tabCounter)) ? Math.max(0, Math.floor(Number(parsed.tabCounter))) : 0
  let maxBlockId = Number.isFinite(Number(parsed.blockCounter))
    ? Math.max(0, Math.floor(Number(parsed.blockCounter)))
    : 0

  const normalizedTabs = []
  for (let i = 0; i < rawTabs.length; i++) {
    const rawTab = rawTabs[i]
    if (!rawTab || typeof rawTab !== 'object') continue

    let id = typeof rawTab.id === 'string' && rawTab.id.trim() ? rawTab.id.trim() : `term-${i + 1}`
    if (seenTabIds.has(id)) {
      maxTabNum = Math.max(maxTabNum + 1, i + 1)
      id = `term-${maxTabNum}`
    }
    seenTabIds.add(id)

    const label =
      typeof rawTab.label === 'string' && rawTab.label.trim() ? rawTab.label.trim().slice(0, 40) : `sh-${i + 1}`

    maxTabNum = Math.max(
      maxTabNum,
      extractTrailingInt(id, 'term-'),
      extractTrailingInt(label, 'sh-'),
    )

    const rawHistory = Array.isArray(rawTab.history) ? rawTab.history : []
    const history = rawHistory
      .filter((item) => typeof item === 'string' && item.trim().length > 0)
      .map((item) => clampString(item, TERMINAL_MAX_INPUT_CHARS))
      .slice(-TERMINAL_MAX_HISTORY_PER_TAB)

    const rawHistIdx = Number(rawTab.histIdx)
    const histIdx =
      Number.isInteger(rawHistIdx) && rawHistIdx >= 0 && rawHistIdx < history.length ? rawHistIdx : -1

    const rawBlocks = Array.isArray(rawTab.blocks) ? rawTab.blocks.slice(-TERMINAL_MAX_BLOCKS_PER_TAB) : []
    const blocks = []
    for (const rawBlock of rawBlocks) {
      const blk = normalizePersistedBlock(rawBlock, nextBlockId, TERMINAL_MAX_BLOCK_OUTPUT_BYTES)
      if (!blk) continue
      if (seenBlockIds.has(blk.id)) {
        blk.id = Math.max(maxBlockId + 1, nextBlockId)
      }
      seenBlockIds.add(blk.id)
      maxBlockId = Math.max(maxBlockId, blk.id)
      nextBlockId = Math.max(nextBlockId, blk.id + 1)
      blocks.push(blk)
    }

    normalizedTabs.push({
      id,
      label,
      input: clampString(rawTab.input, TERMINAL_MAX_INPUT_CHARS),
      cwd: clampString(rawTab.cwd, 1024),
      running: false, // Cold load: never restore a stuck running spinner
      cancelling: false,
      blocks,
      history,
      histIdx,
      draftInput: clampString(rawTab.draftInput, TERMINAL_MAX_INPUT_CHARS),
    })
  }

  const rawActiveId = typeof parsed.activeTabId === 'string' ? parsed.activeTabId : null
  const boundedTabs = boundTabsList(normalizedTabs, rawActiveId, TERMINAL_MAX_TABS)
  const activeTabId = boundedTabs.some((t) => t.id === rawActiveId)
    ? rawActiveId
    : boundedTabs[0]?.id ?? null

  return {
    tabs: boundedTabs,
    activeTabId,
    tabCounter: Math.max(maxTabNum, boundedTabs.length),
    blockCounter: maxBlockId,
    showPresets: typeof parsed.showPresets === 'boolean' ? parsed.showPresets : true,
    wordWrap: typeof parsed.wordWrap === 'boolean' ? parsed.wordWrap : true,
  }
}

function loadPersistedState() {
  const storage = getStorage()
  if (!storage) return createEmptyState()
  try {
    const raw = storage.getItem(TERMINAL_STORAGE_KEY)
    if (!raw) return createEmptyState()
    const parsed = JSON.parse(raw)
    return normalizePersistedState(parsed)
  } catch (_) {
    return createEmptyState()
  }
}

function buildPersistedSnapshot(state, limits) {
  const maxTabs = limits?.maxTabs ?? TERMINAL_MAX_TABS
  const maxBlocks = limits?.maxBlocks ?? TERMINAL_MAX_BLOCKS_PER_TAB
  const maxOutputBytes = limits?.maxOutputBytes ?? TERMINAL_MAX_BLOCK_OUTPUT_BYTES
  const maxHistory = limits?.maxHistory ?? TERMINAL_MAX_HISTORY_PER_TAB

  const selectedTabs = boundTabsList(state.tabs || [], state.activeTabId, maxTabs)
  const tabs = selectedTabs.map((tab) => {
    const blocks =
      maxBlocks > 0
        ? (tab.blocks || []).slice(-maxBlocks).map((b) => ({
            id: b.id,
            cmd: clampString(b.cmd, TERMINAL_MAX_INPUT_CHARS),
            timestamp: b.timestamp,
            durationMs: b.durationMs ?? null,
            status: b.status,
            exitCode: b.exitCode ?? null,
            timedOut: Boolean(b.timedOut),
            cancelled: Boolean(b.cancelled),
            output: maxOutputBytes > 0 ? truncateTerminalOutput(b.output || '', maxOutputBytes) : '',
          }))
        : []

    const history = (tab.history || [])
      .slice(-maxHistory)
      .map((item) => clampString(item, TERMINAL_MAX_INPUT_CHARS))

    const histIdx =
      Number.isInteger(tab.histIdx) && tab.histIdx >= 0 && tab.histIdx < history.length ? tab.histIdx : -1

    return {
      id: tab.id,
      label: tab.label,
      input: clampString(tab.input, TERMINAL_MAX_INPUT_CHARS),
      cwd: clampString(tab.cwd, 1024),
      running: Boolean(tab.running),
      blocks,
      history,
      histIdx,
      draftInput: clampString(tab.draftInput, TERMINAL_MAX_INPUT_CHARS),
    }
  })

  const activeTabId = tabs.some((t) => t.id === state.activeTabId)
    ? state.activeTabId
    : tabs[0]?.id ?? null

  return {
    version: 1,
    tabs,
    activeTabId,
    tabCounter: state.tabCounter || tabs.length,
    blockCounter: state.blockCounter || 0,
    showPresets: Boolean(state.showPresets),
    wordWrap: Boolean(state.wordWrap),
  }
}

function writeSnapshotToStorage(state) {
  const storage = getStorage()
  if (!storage) return false

  const tiers = [
    {
      maxTabs: TERMINAL_MAX_TABS,
      maxBlocks: TERMINAL_MAX_BLOCKS_PER_TAB,
      maxOutputBytes: TERMINAL_MAX_BLOCK_OUTPUT_BYTES,
      maxHistory: TERMINAL_MAX_HISTORY_PER_TAB,
    },
    {
      maxTabs: Math.min(TERMINAL_MAX_TABS, 6),
      maxBlocks: 20,
      maxOutputBytes: 4 * 1024,
      maxHistory: 50,
    },
    {
      maxTabs: Math.min(TERMINAL_MAX_TABS, 6),
      maxBlocks: 0,
      maxOutputBytes: 0,
      maxHistory: 25,
    },
  ]

  for (const limits of tiers) {
    try {
      const payload = buildPersistedSnapshot(state, limits)
      storage.setItem(TERMINAL_STORAGE_KEY, JSON.stringify(payload))
      return true
    } catch (_) {
      // Try progressively smaller payload on quota errors
    }
  }
  return false
}

const _state = writable(loadPersistedState())
let persistTimer = null
let stateEpoch = 0

function cancelPendingPersist() {
  if (persistTimer !== null) {
    clearTimeout(persistTimer)
    persistTimer = null
  }
}

export function flushTerminalPersistence({ onlyIfPending = false } = {}) {
  if (onlyIfPending && persistTimer === null) {
    return false
  }
  cancelPendingPersist()
  return writeSnapshotToStorage(get(_state))
}

function schedulePersist({ immediate = false } = {}) {
  cancelPendingPersist()
  if (immediate) {
    writeSnapshotToStorage(get(_state))
    return
  }
  persistTimer = setTimeout(() => {
    persistTimer = null
    writeSnapshotToStorage(get(_state))
  }, PERSIST_DEBOUNCE_MS)
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('beforeunload', () => {
    flushTerminalPersistence({ onlyIfPending: true })
  })
  window.addEventListener('pagehide', () => {
    flushTerminalPersistence({ onlyIfPending: true })
  })
}

export const terminalState = {
  subscribe: _state.subscribe,
  set(value) {
    _state.set(value)
    schedulePersist({ immediate: false })
  },
  update(updater) {
    _state.update(updater)
    schedulePersist({ immediate: false })
  },
}

export const activeTerminalTab = derived(_state, ($s) => {
  if (!$s.tabs.length) return null
  return $s.tabs.find((t) => t.id === $s.activeTabId) || $s.tabs[0] || null
})

export const anyTerminalTabRunning = derived(_state, ($s) =>
  $s.tabs.some((t) => Boolean(t.running)),
)

export function clampQuickShellHeight(raw, maxHeight = null) {
  if (raw === null || raw === undefined || raw === '') {
    return QUICK_SHELL_DEFAULT_HEIGHT
  }
  const parsed = Number(raw)
  if (!Number.isFinite(parsed)) {
    return QUICK_SHELL_DEFAULT_HEIGHT
  }
  const effectiveMax =
    typeof maxHeight === 'number' && Number.isFinite(maxHeight) && maxHeight >= QUICK_SHELL_MIN_HEIGHT
      ? Math.min(QUICK_SHELL_MAX_HEIGHT, Math.round(maxHeight))
      : QUICK_SHELL_MAX_HEIGHT
  return Math.max(QUICK_SHELL_MIN_HEIGHT, Math.min(effectiveMax, Math.round(parsed)))
}

function loadQuickShellHeight() {
  const storage = getStorage()
  if (!storage) return QUICK_SHELL_DEFAULT_HEIGHT
  try {
    const raw = storage.getItem(QUICK_SHELL_HEIGHT_STORAGE_KEY)
    if (raw === null || raw === undefined || raw === '') return QUICK_SHELL_DEFAULT_HEIGHT
    return clampQuickShellHeight(raw)
  } catch (_) {
    return QUICK_SHELL_DEFAULT_HEIGHT
  }
}

function persistQuickShellHeight(height) {
  const storage = getStorage()
  if (!storage) return false
  try {
    storage.setItem(QUICK_SHELL_HEIGHT_STORAGE_KEY, String(clampQuickShellHeight(height)))
    return true
  } catch (_) {
    return false
  }
}

export const quickShellOpen = writable(false)
export const quickShellFocusSeq = writable(0)

const _quickShellHeight = writable(loadQuickShellHeight())

export const quickShellHeight = {
  subscribe: _quickShellHeight.subscribe,
  set(value) {
    const next = clampQuickShellHeight(value)
    _quickShellHeight.set(next)
    persistQuickShellHeight(next)
    return next
  },
  update(updater) {
    let next = QUICK_SHELL_DEFAULT_HEIGHT
    _quickShellHeight.update((curr) => {
      next = clampQuickShellHeight(typeof updater === 'function' ? updater(curr) : curr)
      return next
    })
    persistQuickShellHeight(next)
    return next
  },
}

export function setQuickShellHeight(value, { persist = true, maxHeight = null } = {}) {
  const next = clampQuickShellHeight(value, maxHeight)
  _quickShellHeight.set(next)
  if (persist) {
    persistQuickShellHeight(next)
  }
  return next
}

export function ensureDefaultTerminalTab() {
  let changed = false
  let resolvedTab = null
  _state.update((state) => {
    if (state.tabs.length === 0) {
      const nextCounter = (state.tabCounter || 0) + 1
      const tab = createTabObject(nextCounter)
      changed = true
      resolvedTab = tab
      return {
        ...state,
        tabs: [tab],
        activeTabId: tab.id,
        tabCounter: nextCounter,
      }
    }
    const existing = state.tabs.find((t) => t.id === state.activeTabId)
    if (existing) {
      resolvedTab = existing
      return state
    }
    changed = true
    resolvedTab = state.tabs[0]
    return {
      ...state,
      activeTabId: state.tabs[0].id,
    }
  })
  if (changed) {
    schedulePersist({ immediate: true })
  }
  return resolvedTab
}

export function addTerminalTab() {
  let created = null
  _state.update((state) => {
    const nextCounter = (state.tabCounter || 0) + 1
    const tab = createTabObject(nextCounter)
    created = tab
    return {
      ...state,
      tabs: [...state.tabs, tab],
      activeTabId: tab.id,
      tabCounter: nextCounter,
    }
  })
  schedulePersist({ immediate: true })
  return created
}

export function closeTerminalTab(id) {
  let changed = false
  let runningTabIdToKill = null
  _state.update((state) => {
    const targetId = id || state.activeTabId
    if (!targetId || state.tabs.length === 0) return state

    if (state.tabs.length <= 1) {
      const onlyTab = state.tabs[0]
      if (!onlyTab) return state
      if (onlyTab.running) {
        runningTabIdToKill = onlyTab.id
      }
      if (onlyTab.blocks.length === 0 && !onlyTab.running) return state
      changed = true
      return {
        ...state,
        tabs: [{ ...onlyTab, blocks: [], running: false, cancelling: false }],
      }
    }

    const idx = state.tabs.findIndex((t) => t.id === targetId)
    if (idx === -1) return state

    if (state.tabs[idx]?.running) {
      runningTabIdToKill = targetId
    }

    changed = true
    const nextTabs = state.tabs.filter((t) => t.id !== targetId)
    let nextActiveId = state.activeTabId
    if (state.activeTabId === targetId) {
      const nextIdx = Math.max(0, Math.min(idx, nextTabs.length - 1))
      nextActiveId = nextTabs[nextIdx]?.id || null
    }
    return {
      ...state,
      tabs: nextTabs,
      activeTabId: nextActiveId,
    }
  })
  if (runningTabIdToKill) {
    const app = getAppApi()
    if (typeof app?.KillTerminalCommand === 'function') {
      try {
        Promise.resolve(app.KillTerminalCommand(runningTabIdToKill)).catch(() => {})
      } catch (_) {}
    }
  }
  if (changed) {
    schedulePersist({ immediate: true })
  }
}

export async function killTerminalCommand(targetTabId = null) {
  let tabId = null
  let wasRunning = false
  _state.update((state) => {
    const resolved = targetTabId || state.activeTabId
    const idx = state.tabs.findIndex((t) => t.id === resolved)
    if (idx === -1) return state
    const tab = state.tabs[idx]
    if (!tab.running) return state
    tabId = tab.id
    wasRunning = true
    const nextTabs = state.tabs.slice()
    nextTabs[idx] = { ...tab, cancelling: true }
    return { ...state, tabs: nextTabs }
  })

  if (!wasRunning || !tabId) return false

  const app = getAppApi()
  if (typeof app?.KillTerminalCommand !== 'function') {
    // Legacy backend cannot kill OS process; unblock tab UI cleanly so it does not stay wedged
    _state.update((state) => {
      const idx = state.tabs.findIndex((t) => t.id === tabId)
      if (idx === -1) return state
      const tab = state.tabs[idx]
      const nextTabs = state.tabs.slice()
      nextTabs[idx] = { ...tab, cancelling: false }
      return { ...state, tabs: nextTabs }
    })
    return false
  }

  try {
    const killed = await app.KillTerminalCommand(tabId)
    return Boolean(killed)
  } catch (_) {
    _state.update((state) => {
      const idx = state.tabs.findIndex((t) => t.id === tabId)
      if (idx === -1) return state
      const tab = state.tabs[idx]
      const nextTabs = state.tabs.slice()
      nextTabs[idx] = { ...tab, cancelling: false }
      return { ...state, tabs: nextTabs }
    })
    return false
  }
}

export function selectTerminalTab(id) {
  let changed = false
  _state.update((state) => {
    if (!id || state.activeTabId === id) return state
    if (!state.tabs.some((t) => t.id === id)) return state
    changed = true
    return {
      ...state,
      activeTabId: id,
    }
  })
  if (changed) {
    schedulePersist({ immediate: true })
  }
}

export function updateTerminalTabInput(tabIdOrValue, maybeValue) {
  const hasExplicitTabId = arguments.length >= 2
  const value = clampString(
    String(hasExplicitTabId ? (maybeValue ?? '') : (tabIdOrValue ?? '')),
    TERMINAL_MAX_INPUT_CHARS,
  )

  let changed = false
  _state.update((state) => {
    const targetId = hasExplicitTabId ? tabIdOrValue : state.activeTabId
    const idx = state.tabs.findIndex((t) => t.id === targetId)
    if (idx === -1) return state
    const tab = state.tabs[idx]
    if (tab.input === value) return state
    changed = true
    const nextTabs = state.tabs.slice()
    nextTabs[idx] = { ...tab, input: value }
    return {
      ...state,
      tabs: nextTabs,
    }
  })
  if (changed) {
    schedulePersist({ immediate: false })
  }
}

export function clearActiveTerminalSession(targetTabId = null) {
  let changed = false
  _state.update((state) => {
    const tabId = targetTabId || state.activeTabId
    const idx = state.tabs.findIndex((t) => t.id === tabId)
    if (idx === -1) return state
    const tab = state.tabs[idx]
    if (tab.blocks.length === 0) return state
    changed = true
    const nextTabs = state.tabs.slice()
    nextTabs[idx] = { ...tab, blocks: [] }
    return {
      ...state,
      tabs: nextTabs,
    }
  })
  if (changed) {
    schedulePersist({ immediate: true })
  }
}

export function toggleTerminalPresets(forceValue) {
  _state.update((state) => ({
    ...state,
    showPresets: typeof forceValue === 'boolean' ? forceValue : !state.showPresets,
  }))
  schedulePersist({ immediate: true })
}

export function toggleTerminalWordWrap(forceValue) {
  _state.update((state) => ({
    ...state,
    wordWrap: typeof forceValue === 'boolean' ? forceValue : !state.wordWrap,
  }))
  schedulePersist({ immediate: true })
}

export function stepTerminalHistory(direction, targetTabId = null) {
  const isUp = direction === 'up' || direction === -1
  const isDown = direction === 'down' || direction === 1
  if (!isUp && !isDown) return null

  let changed = false
  let nextInput = null
  _state.update((state) => {
    const tabId = targetTabId || state.activeTabId
    const idx = state.tabs.findIndex((t) => t.id === tabId)
    if (idx === -1) return state
    const tab = state.tabs[idx]
    if (tab.history.length === 0) return state

    let histIdx = tab.histIdx
    let draftInput = tab.draftInput
    let input = tab.input

    if (isUp) {
      if (histIdx === -1) {
        draftInput = tab.input
        histIdx = tab.history.length - 1
      } else {
        histIdx = Math.max(0, histIdx - 1)
      }
      input = tab.history[histIdx]
    } else {
      if (histIdx === -1) return state
      histIdx += 1
      if (histIdx >= tab.history.length) {
        histIdx = -1
        input = draftInput || ''
      } else {
        input = tab.history[histIdx]
      }
    }

    changed = true
    nextInput = input
    const nextTabs = state.tabs.slice()
    nextTabs[idx] = {
      ...tab,
      histIdx,
      draftInput,
      input,
    }
    return {
      ...state,
      tabs: nextTabs,
    }
  })

  if (changed) {
    schedulePersist({ immediate: true })
  }
  return nextInput
}

export async function executeTerminalCommand(rawCmd, targetTabId = null) {
  const cmd = String(rawCmd ?? '').trim()
  if (!cmd) return null

  const runEpoch = stateEpoch
  let resolvedTabId = null
  let tabCwd = ''
  let blockId = null
  let handledClear = false
  let skipped = false

  _state.update((state) => {
    const tabId = targetTabId || state.activeTabId
    const idx = state.tabs.findIndex((t) => t.id === tabId)
    if (idx === -1) {
      skipped = true
      return state
    }
    const tab = state.tabs[idx]
    if (tab.running) {
      skipped = true
      return state
    }

    resolvedTabId = tab.id
    tabCwd = typeof tab.cwd === 'string' ? tab.cwd : ''
    const nextHistory =
      tab.history[tab.history.length - 1] !== cmd
        ? [...tab.history, clampString(cmd, TERMINAL_MAX_INPUT_CHARS)].slice(-TERMINAL_MAX_HISTORY_PER_TAB)
        : tab.history

    if (cmd === 'clear' || cmd === 'cls') {
      handledClear = true
      const nextTabs = state.tabs.slice()
      nextTabs[idx] = {
        ...tab,
        history: nextHistory,
        histIdx: -1,
        draftInput: '',
        input: '',
        blocks: [],
      }
      return {
        ...state,
        tabs: nextTabs,
      }
    }

    const nextBlockCounter = (state.blockCounter || 0) + 1
    blockId = nextBlockCounter
    const block = {
      id: blockId,
      cmd: clampString(cmd, TERMINAL_MAX_INPUT_CHARS),
      timestamp: Date.now(),
      durationMs: null,
      status: 'running',
      exitCode: null,
      timedOut: false,
      cancelled: false,
      output: '',
    }

    const nextTabs = state.tabs.slice()
    nextTabs[idx] = {
      ...tab,
      history: nextHistory,
      histIdx: -1,
      draftInput: '',
      input: '',
      running: true,
      cancelling: false,
      blocks: [...tab.blocks, block].slice(-TERMINAL_MAX_BLOCKS_PER_TAB),
    }

    return {
      ...state,
      blockCounter: nextBlockCounter,
      tabs: nextTabs,
    }
  })

  if (skipped || !resolvedTabId) {
    return null
  }

  schedulePersist({ immediate: true })

  if (handledClear) {
    return { tabId: resolvedTabId, cleared: true }
  }

  const app = getAppApi()
  const t0 = nowMs()
  let output = ''
  let status = 'ok'
  let exitCode = null
  let timedOut = false
  let cancelled = false
  let nextCwd = tabCwd
  let durationMs = 0

  try {
    const useWsCwd = get(workspaceTerminalUseCwd)
    const activeWs = get(activeWorkspace)
    const activeWsId = activeWs?.id || ''
    const activeWsDir = activeWs?.workspace_dir || ''
    const effectiveCwd = tabCwd || (useWsCwd && activeWsDir ? activeWsDir : '')

    if (typeof app?.ExecTerminalCommand === 'function') {
      const res = await app.ExecTerminalCommand(resolvedTabId, cmd, effectiveCwd)
      durationMs = Math.max(0, Math.round(nowMs() - t0))
      if (res && typeof res === 'object') {
        const combined =
          typeof res.output === 'string' && res.output.length > 0
            ? res.output
            : [res.stdout || '', res.stderr || ''].filter(Boolean).join('\n')
        const cleanOut = stripAnsiCodes(combined).replace(/\n+$/, '')
        exitCode = typeof res.exit_code === 'number' && Number.isFinite(res.exit_code) ? Math.trunc(res.exit_code) : null
        timedOut = Boolean(res.timed_out)
        cancelled = Boolean(res.cancelled)
        if (typeof res.cwd === 'string' && res.cwd.trim()) {
          nextCwd = clampString(res.cwd.trim(), 1024)
        }
        if (cancelled) {
          status = 'cancelled'
        } else if (timedOut) {
          status = 'error'
        } else if (exitCode !== null) {
          status = exitCode === 0 ? 'ok' : 'error'
        } else {
          status = looksLikeError(cleanOut) ? 'error' : 'ok'
        }
        output = truncateTerminalOutput(cleanOut, TERMINAL_MAX_BLOCK_OUTPUT_BYTES)
      } else {
        const cleanOut = stripAnsiCodes(String(res ?? '')).replace(/\n+$/, '')
        status = looksLikeError(cleanOut) ? 'error' : 'ok'
        output = truncateTerminalOutput(cleanOut, TERMINAL_MAX_BLOCK_OUTPUT_BYTES)
      }
    } else {
      let res
      if (useWsCwd && activeWsId && typeof app?.ExecCommandInWorkspace === 'function') {
        res = await app.ExecCommandInWorkspace(cmd, activeWsId)
      } else if (typeof app?.ExecCommand === 'function') {
        res = await app.ExecCommand(cmd)
      } else {
        throw new Error(translate('tools.terminal.backendUnavailable'))
      }
      const cleanOut = stripAnsiCodes(String(res ?? '')).replace(/\n+$/, '')
      durationMs = Math.max(0, Math.round(nowMs() - t0))
      status = looksLikeError(cleanOut) ? 'error' : 'ok'
      output = truncateTerminalOutput(cleanOut, TERMINAL_MAX_BLOCK_OUTPUT_BYTES)
    }
  } catch (e) {
    durationMs = Math.max(0, Math.round(nowMs() - t0))
    status = 'error'
    output = truncateTerminalOutput(stripAnsiCodes(`error: ${e?.message || e}`), TERMINAL_MAX_BLOCK_OUTPUT_BYTES)
  }

  // Ignore completions from a reset test epoch
  if (runEpoch !== stateEpoch) {
    return null
  }

  let updatedBlock = null
  _state.update((state) => {
    const idx = state.tabs.findIndex((t) => t.id === resolvedTabId)
    if (idx === -1) return state
    const tab = state.tabs[idx]
    const nextBlocks = tab.blocks.map((blk) => {
      if (blk.id !== blockId) return blk
      updatedBlock = {
        ...blk,
        output,
        durationMs,
        status,
        exitCode,
        timedOut,
        cancelled,
      }
      return updatedBlock
    })
    const nextTabs = state.tabs.slice()
    nextTabs[idx] = {
      ...tab,
      cwd: nextCwd,
      running: false,
      cancelling: false,
      blocks: nextBlocks,
    }
    return {
      ...state,
      tabs: nextTabs,
    }
  })

  schedulePersist({ immediate: true })
  return {
    tabId: resolvedTabId,
    blockId,
    status,
    exitCode,
    timedOut,
    cancelled,
    cwd: nextCwd,
    durationMs,
    output,
    block: updatedBlock,
  }
}

function prepareTerminalTarget(opts = {}) {
  const options = opts && typeof opts === 'object' ? opts : {}
  let tab = null

  if (options.newTab) {
    tab = addTerminalTab()
  } else if (typeof options.tabId === 'string' && options.tabId.trim()) {
    ensureDefaultTerminalTab()
    selectTerminalTab(options.tabId.trim())
    tab = get(activeTerminalTab)
  } else {
    tab = ensureDefaultTerminalTab()
  }

  if (tab && typeof options.cwd === 'string' && options.cwd.trim()) {
    const nextCwd = clampString(options.cwd.trim(), 1024)
    let cwdChanged = false
    _state.update((state) => {
      const idx = state.tabs.findIndex((t) => t.id === tab.id)
      if (idx === -1) return state
      if (state.tabs[idx].cwd === nextCwd) return state
      cwdChanged = true
      const nextTabs = state.tabs.slice()
      nextTabs[idx] = { ...state.tabs[idx], cwd: nextCwd }
      return { ...state, tabs: nextTabs }
    })
    if (cwdChanged) {
      schedulePersist({ immediate: true })
    }
  }

  const cmdText =
    typeof options.cmd === 'string'
      ? options.cmd
      : typeof options.command === 'string'
        ? options.command
        : ''

  if (tab && cmdText) {
    if (options.run === true) {
      void executeTerminalCommand(cmdText, tab.id)
    } else {
      updateTerminalTabInput(tab.id, cmdText)
    }
  }

  return get(activeTerminalTab) || tab
}

export function openQuickShell(opts = {}) {
  const tab = prepareTerminalTarget(opts)
  quickShellOpen.set(true)
  quickShellFocusSeq.update((n) => n + 1)
  return { open: true, tabId: tab?.id ?? null }
}

export function closeQuickShell() {
  quickShellOpen.set(false)
  return false
}

export function toggleQuickShell(opts = {}) {
  if (get(quickShellOpen)) {
    closeQuickShell()
    return false
  }
  openQuickShell(opts)
  return true
}

export function openFullTerminal(opts = {}) {
  closeQuickShell()
  const tab = prepareTerminalTarget(opts)
  navigate('terminal')
  return { tabId: tab?.id ?? null }
}

export function resetTerminalStateForTests({ clearStorage = true, hydrateFromStorage = false } = {}) {
  cancelPendingPersist()
  stateEpoch += 1
  quickShellOpen.set(false)
  quickShellFocusSeq.set(0)

  if (hydrateFromStorage) {
    const loaded = loadPersistedState()
    _state.set(loaded)
    _quickShellHeight.set(loadQuickShellHeight())
    return loaded
  }

  if (clearStorage) {
    const storage = getStorage()
    if (storage) {
      try {
        storage.removeItem(TERMINAL_STORAGE_KEY)
        storage.removeItem(QUICK_SHELL_HEIGHT_STORAGE_KEY)
      } catch (_) {}
    }
  }

  _quickShellHeight.set(QUICK_SHELL_DEFAULT_HEIGHT)
  const fresh = createEmptyState()
  _state.set(fresh)
  return fresh
}
