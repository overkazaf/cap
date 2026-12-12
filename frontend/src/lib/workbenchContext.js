import { writable, derived, get } from 'svelte/store'

function getAppApi() {
  if (typeof window === 'undefined') return null
  return window?.go?.wailsgui?.App || null
}

/**
 * Normalize raw device records from Wails ListDevices() ({ serial, state })
 * while preserving any additional device metadata fields.
 */
export function normalizeDeviceInfo(raw) {
  if (!raw || typeof raw !== 'object') return null
  const serial = String(raw.serial ?? raw.Serial ?? '').trim()
  if (!serial) return null
  const state = String(raw.state ?? raw.State ?? '').trim()
  return {
    ...raw,
    serial,
    state,
  }
}

export function isDeviceOnline(device) {
  if (!device || typeof device !== 'object') return false
  return String(device.state ?? device.State ?? '').trim().toLowerCase() === 'device'
}

function normalizeDeviceList(rawList) {
  if (!Array.isArray(rawList)) return []
  const bySerial = new Map()
  for (const item of rawList) {
    const norm = normalizeDeviceInfo(item)
    if (!norm) continue
    const existing = bySerial.get(norm.serial)
    if (!existing || (!isDeviceOnline(existing) && isDeviceOnline(norm))) {
      bySerial.set(norm.serial, norm)
    }
  }
  return Array.from(bySerial.values())
}

/**
 * Pick the best device serial for workbench selectors:
 * 1. Keep currentSerial if still online
 * 2. Otherwise pick the first online device
 * 3. Otherwise keep currentSerial if still present in the device list
 * 4. Otherwise fall back to the first device or null
 */
export function pickPreferredDevice(devices, currentSerial = '') {
  const list = Array.isArray(devices) ? devices : []
  if (list.length === 0) return null
  const wanted = String(currentSerial || '').trim()
  const online = list.filter(isDeviceOnline)

  if (wanted) {
    const matchOnline = online.find((d) => d.serial === wanted)
    if (matchOnline) return matchOnline
  }
  if (online.length > 0) return online[0]
  if (wanted) {
    const matchAny = list.find((d) => d.serial === wanted)
    if (matchAny) return matchAny
  }
  return list[0]
}

export const workbenchDevices = writable([])
export const workbenchDevicesLoading = writable(false)
export const workbenchDevicesError = writable('')
export const workbenchDevicesLastFetchedAt = writable(0)

export const onlineDevices = derived(workbenchDevices, ($devices) => {
  return Array.isArray($devices) ? $devices.filter(isDeviceOnline) : []
})

export const primaryOnlineDevice = derived(onlineDevices, ($online) => {
  return $online.length > 0 ? $online[0] : null
})

let lastFetchedAt = 0
let inFlightPromise = null
let fetchGeneration = 0

/**
 * Directly update the shared device cache (e.g., from Wails device:* events).
 */
export function setWorkbenchDevices(rawList, { touchTimestamp = true } = {}) {
  const normalized = normalizeDeviceList(rawList)
  workbenchDevices.set(normalized)
  workbenchDevicesError.set('')
  if (touchTimestamp) {
    lastFetchedAt = Date.now()
    workbenchDevicesLastFetchedAt.set(lastFetchedAt)
  }
  return normalized
}

/**
 * Reset shared cache and in-flight state (useful on disconnect resets or unit tests).
 */
export function resetWorkbenchDeviceCache() {
  fetchGeneration += 1
  lastFetchedAt = 0
  inFlightPromise = null
  workbenchDevices.set([])
  workbenchDevicesLoading.set(false)
  workbenchDevicesError.set('')
  workbenchDevicesLastFetchedAt.set(0)
}

/**
 * Shared debounced/TTL-cached ListDevices() fetcher.
 * Deduplicates concurrent callers and skips redundant RPC calls within ttlMs
 * unless force: true is specified.
 */
export async function refreshDevicesShared({ force = false, ttlMs = 4000 } = {}) {
  const effectiveTtl = Math.max(0, Number(ttlMs) || 0)
  const now = Date.now()

  if (!force && lastFetchedAt > 0 && now - lastFetchedAt < effectiveTtl) {
    return get(workbenchDevices)
  }

  if (!force && inFlightPromise) {
    return inFlightPromise
  }

  const api = getAppApi()
  if (typeof api?.ListDevices !== 'function') {
    workbenchDevicesLoading.set(false)
    return get(workbenchDevices)
  }

  const gen = ++fetchGeneration
  workbenchDevicesLoading.set(true)

  const run = (async () => {
    try {
      const raw = await api.ListDevices()
      if (gen !== fetchGeneration) {
        return get(workbenchDevices)
      }
      const normalized = normalizeDeviceList(raw)
      workbenchDevices.set(normalized)
      workbenchDevicesError.set('')
      lastFetchedAt = Date.now()
      workbenchDevicesLastFetchedAt.set(lastFetchedAt)
      return normalized
    } catch (err) {
      if (gen === fetchGeneration) {
        workbenchDevicesError.set(err?.message || String(err))
      }
      return get(workbenchDevices)
    } finally {
      if (gen === fetchGeneration) {
        workbenchDevicesLoading.set(false)
        inFlightPromise = null
      }
    }
  })()

  inFlightPromise = run
  return run
}
