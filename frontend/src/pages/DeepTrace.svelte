<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/tools.js'
  import '../lib/locales/traceGraph.js'
  import { t, translate } from '../lib/i18n.js'
  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import EmptyState from '../components/EmptyState.svelte'
  import FlowSearchPicker from '../components/FlowSearchPicker.svelte'
  import TraceGraph from '../components/TraceGraph.svelte'
  import { toast } from '../lib/toast.js'
  import { openFridaStudio } from '../lib/fridaState.js'
  import { openRELab, openRELabCrypto } from '../lib/reLabState.js'
  import { deepTraceHandoff } from '../lib/breakthroughState.js'
  import { activeRECase, openNoteDrawer, openCase3DBlackboard, refreshRECases } from '../lib/notebookState.js'
  import { loadAISwarmSession } from '../lib/aiSwarmState.js'
  import { copyToClipboard, formatBytes, formatDuration } from '../lib/format.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath } from '../lib/privacyState.js'

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  const PIPELINE_STAGES = [
    { stage: 'preflight', stage_index: 1, icon: 'shield-check' },
    { stage: 'apk_pull', stage_index: 2, icon: 'download' },
    { stage: 'apk_inspect', stage_index: 3, icon: 'box' },
    { stage: 'dex_search', stage_index: 4, icon: 'database' },
    { stage: 'jadx_decompile', stage_index: 5, icon: 'code' },
    { stage: 'java_search', stage_index: 6, icon: 'file-code' },
    { stage: 'native_analysis', stage_index: 7, icon: 'cpu' },
    { stage: 'graph_build', stage_index: 8, icon: 'git-branch' },
  ]

  function makeInitialStages() {
    return PIPELINE_STAGES.map((s) => ({
      stage: s.stage,
      stage_index: s.stage_index,
      status: 'pending',
      detail: '',
      duration_ms: 0,
    }))
  }

  let flows = []
  let totalFlowCount = 0
  let loadingFlows = false
  let selectedFlowId = ''
  let selectedFlowObj = null
  let flowSearchSeq = 0
  let selectedFlowDetailSeq = 0
  let lastHydratedFlowId = ''
  let lastHandledBreakthroughHandoffTs = 0
  let handoffLockedFlowId = ''
  let packageName = ''
  let apkPath = ''
  let showLocalApk = false
  let forceRefresh = false

  let adbDevices = []
  let selectedSerial = ''
  let deviceApps = []
  let loadingApps = false
  let showAppPicker = false
  let pickingApk = false
  let loadingMermaid = false
  let pinningBlackboard = false
  let breakthroughContext = null

  let toolsStatus = null
  let checkingTools = false

  let signHints = []

  // Live trace execution state (persisted in backend across tab switches)
  let runId = ''
  let tracing = false
  let cancelling = false
  let traceStatus = 'idle' // 'idle' | 'running' | 'done' | 'error' | 'cancelled'
  let percent = 0
  let currentStage = ''
  let stageIndex = 0
  let totalStages = PIPELINE_STAGES.length
  let currentDetail = ''
  let stages = makeInitialStages()
  let traceLogs = []
  let liveCounts = { dex_matches: 0, java_matches: 0, native_matches: 0, graph_edges: 0 }
  let result = null
  let traceError = ''
  let elapsedMs = 0
  let timerAnchorMs = 0
  let elapsedTimer = null
  let nowTick = Date.now()
  let stageStartedAt = {}

  let activeView = 'report'
  let filterQuery = ''
  let dexSubView = 'all' // 'all' | 'xrefs' | 'strings'
  let showPermissions = false
  let showActivities = false
  let showLiveConsole = true
  let expandedParams = new Set()

  // Graph interactive state
  let graphPerspective = 'flow'
  let selectedGraphNodeId = ''
  let selectedGraphNode = null

  let consoleEl
  let unsubs = []

  $: {
    const fid = String(selectedFlowId || '').trim()
    if (!fid) {
      selectedFlowObj = null
      lastHydratedFlowId = ''
    } else {
      const hit = flows.find((f) => f.id === fid)
      if (hit) {
        selectedFlowObj = hit
      } else if (!selectedFlowObj || selectedFlowObj.id !== fid) {
        hydrateSelectedFlow(fid)
      }
    }
  }

  $: selectedFlow =
    flows.find((f) => f.id === selectedFlowId) ||
    (selectedFlowObj && selectedFlowObj.id === selectedFlowId ? selectedFlowObj : null)
  $: canRun = !tracing && Boolean(selectedFlowId) && Boolean(packageName.trim() || apkPath.trim())

  $: if (selectedFlowId) {
    loadSignHints(selectedFlowId)
  } else {
    signHints = []
  }

  $: if (
    $deepTraceHandoff &&
    $deepTraceHandoff.ts &&
    $deepTraceHandoff.ts !== lastHandledBreakthroughHandoffTs
  ) {
    lastHandledBreakthroughHandoffTs = $deepTraceHandoff.ts
    void consumeDeepTraceHandoff($deepTraceHandoff)
  }

  function normalizeHintList(arr) {
    if (!Array.isArray(arr)) return []
    const seen = new Set()
    const out = []
    for (const item of arr) {
      const s = String(item ?? '').trim()
      if (!s || seen.has(s)) continue
      seen.add(s)
      out.push(s)
    }
    return out
  }

  function clearBreakthroughContext() {
    breakthroughContext = null
    handoffLockedFlowId = ''
  }

  function applyBreakthroughHint(term, preferredTab = '') {
    const clean = String(term || '').trim()
    if (!clean) return
    filterQuery = clean
    if (result) {
      if (preferredTab === 'native' && (result.native_trace?.length || 0) > 0) {
        activeView = 'native'
      } else if (preferredTab === 'java' && (result.java_trace?.length || 0) > 0) {
        activeView = 'java'
      } else if (activeView === 'report' || activeView === 'graph' || activeView === 'steps' || activeView === 'mermaid') {
        activeView = (result.java_trace?.length || 0) > 0 ? 'java' : 'dex'
      }
    }
    toast.info(translate('traceGraph.toast.keywordApplied', { term: clean }))
  }

  async function consumeDeepTraceHandoff(handoff) {
    const fid = String(handoff?.flowId || '').trim()
    const searchKeywords = normalizeHintList(handoff?.searchKeywords)
    const signParams = normalizeHintList(handoff?.signParams)
    const targetHints = normalizeHintList(handoff?.targetHints)
    const nativeHints = normalizeHintList(handoff?.nativeHints)
    const host = String(handoff?.host || '').trim()
    const path = String(handoff?.path || '').trim()
    const goal = String(handoff?.goal || '').trim()
    const method = String(handoff?.method || '').trim().toUpperCase()
    const hasHints = Boolean(
      searchKeywords.length ||
      signParams.length ||
      targetHints.length ||
      nativeHints.length ||
      host ||
      path ||
      goal
    )

    deepTraceHandoff.set(null)

    if (hasHints) {
      breakthroughContext = {
        flowId: fid,
        method,
        host,
        path,
        goal,
        searchKeywords,
        signParams,
        targetHints,
        nativeHints,
      }
    }

    if (!packageName.trim()) {
      const handoffPkg = String(handoff?.packageName || $activeRECase?.package_name || '').trim()
      if (handoffPkg) packageName = handoffPkg
    }
    if (!apkPath.trim()) {
      const handoffApk = String(handoff?.apkPath || $activeRECase?.target_apk || '').trim()
      if (handoffApk) {
        apkPath = handoffApk
        showLocalApk = true
      }
    }

    const primarySeed = signParams[0] || searchKeywords[0] || targetHints[0] || nativeHints[0] || ''
    if (primarySeed) {
      filterQuery = primarySeed
    }

    if (!fid) return
    handoffLockedFlowId = fid
    lastHydratedFlowId = ''
    selectedFlowId = fid
    const hit = flows.find((f) => f.id === fid)
    if (hit) {
      selectedFlowObj = hit
    } else {
      await hydrateSelectedFlow(fid)
    }
    const label = path || host || selectedFlowObj?.path || fid
    toast.info(translate('tools.deepTrace.toast.handoffSelected', { target: label }))
  }

  function formatElapsedClock(ms) {
    const safe = Math.max(0, Number(ms) || 0)
    const totalTenths = Math.floor(safe / 100)
    const tenths = totalTenths % 10
    const totalSeconds = Math.floor(totalTenths / 10)
    const secs = totalSeconds % 60
    const mins = Math.floor(totalSeconds / 60)
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}.${tenths}`
  }

  function clipText(str, max = 110) {
    const s = String(str ?? '')
    return s.length > max ? `${s.slice(0, max - 1)}…` : s
  }

  function startElapsedTimer(initialElapsed = 0) {
    stopElapsedTimer()
    elapsedMs = Math.max(0, Number(initialElapsed) || 0)
    nowTick = Date.now()
    timerAnchorMs = nowTick - elapsedMs
    elapsedTimer = setInterval(() => {
      if (tracing) {
        nowTick = Date.now()
        elapsedMs = Math.max(0, nowTick - timerAnchorMs)
      }
    }, 100)
  }

  function stopElapsedTimer(finalMs = null) {
    if (elapsedTimer) {
      clearInterval(elapsedTimer)
      elapsedTimer = null
    }
    if (typeof finalMs === 'number' && Number.isFinite(finalMs)) {
      elapsedMs = Math.max(0, finalMs)
    }
  }

  async function scrollConsoleToBottom() {
    await tick()
    if (!consoleEl) return
    const distFromBottom = consoleEl.scrollHeight - consoleEl.scrollTop - consoleEl.clientHeight
    if (distFromBottom < 80) {
      consoleEl.scrollTop = consoleEl.scrollHeight
    }
  }

  function appendLog(entry) {
    const next = [...traceLogs, entry]
    traceLogs = next.length > 500 ? next.slice(next.length - 500) : next
    scrollConsoleToBottom()
  }

  function normalizeStages(incoming) {
    const base = makeInitialStages()
    if (!Array.isArray(incoming) || !incoming.length) return base
    const byStage = new Map(incoming.map((s) => [s.stage, s]))
    return base.map((b) => {
      const hit = byStage.get(b.stage)
      if (!hit) return b
      return {
        stage: b.stage,
        stage_index: hit.stage_index || b.stage_index,
        status: hit.status || 'pending',
        detail: hit.detail || '',
        duration_ms: hit.duration_ms || 0,
      }
    })
  }

  function pickBestResultTab(res) {
    if (!res) return 'steps'
    if (res.report) return 'report'
    if (res.call_graph?.length > 0) return 'graph'
    if (res.java_trace?.length > 0) return 'java'
    if (res.dex_xrefs?.length > 0 || res.dex_strings?.length > 0) return 'dex'
    return 'steps'
  }

  function applyStageUpdate(stageName, status, detail, durationMs) {
    if (!stageName || stageName === 'done') return
    if (status === 'running' && !stageStartedAt[stageName]) {
      stageStartedAt = { ...stageStartedAt, [stageName]: Date.now() }
    }
    stages = stages.map((s) => {
      if (s.stage === stageName) {
        return {
          ...s,
          status: status || s.status,
          detail: detail !== undefined && detail !== '' ? detail : s.detail,
          duration_ms: durationMs || s.duration_ms,
        }
      }
      return s
    })
  }

  function stageDisplayDuration(st, tickNow) {
    if (st.status === 'running') {
      const started = stageStartedAt[st.stage]
      const liveMs = started ? Math.max(st.duration_ms || 0, tickNow - started) : st.duration_ms || 0
      return liveMs > 0 ? formatDuration(liveMs) : null
    }
    return st.duration_ms > 0 ? formatDuration(st.duration_ms) : null
  }

  async function hydrateSelectedFlow(flowId) {
    const fid = String(flowId || '').trim()
    if (!fid || fid === lastHydratedFlowId) return
    lastHydratedFlowId = fid
    const app = api()
    if (!app?.GetFlowDetail) return
    const seq = ++selectedFlowDetailSeq
    try {
      const detail = await app.GetFlowDetail(fid)
      if (seq === selectedFlowDetailSeq && detail && selectedFlowId === fid) {
        selectedFlowObj = {
          id: detail.id || fid,
          method: detail.method || '',
          url: detail.url || '',
          host: detail.host || '',
          path: detail.path || '',
          status: detail.status || 0,
          latency_ms: detail.latency_ms || 0,
          body_type: detail.body_type || '',
          time: detail.time || '',
        }
      }
    } catch (_) {}
  }

  async function loadFlows(notify = false, searchQuery = '', methodFilter = '') {
    const app = api()
    if (!app?.GetFlows) return
    const seq = ++flowSearchSeq
    const q = String(searchQuery || '').trim()
    const m = String(methodFilter || '').trim().toUpperCase()
    const limit = q || m ? 300 : 500
    loadingFlows = true
    try {
      const list = (await app.GetFlows('', m, q, limit)) || []
      if (seq !== flowSearchSeq) return
      flows = list
      if (!q && !m) {
        totalFlowCount = list.length
      } else if (list.length > totalFlowCount) {
        totalFlowCount = list.length
      }
      if (notify) toast.info(translate('tools.deepTrace.toast.loadedFlows', { count: list.length }))
    } catch (e) {
      if (seq === flowSearchSeq && notify) {
        toast.error(translate('tools.deepTrace.toast.loadFlowsFailed', { error: e?.message || e }))
      }
    } finally {
      if (seq === flowSearchSeq) {
        loadingFlows = false
      }
    }
  }

  async function handleFlowSearch(query, method) {
    await loadFlows(false, query, method)
  }

  async function loadToolsStatus(notify = false) {
    const app = api()
    if (!app?.GetTraceToolsStatus) return
    checkingTools = true
    try {
      toolsStatus = await app.GetTraceToolsStatus()
      if (notify) toast.info(translate('tools.deepTrace.toast.toolsRefreshed'))
    } catch (_) {
      toolsStatus = null
    } finally {
      checkingTools = false
    }
  }

  async function restoreTraceState() {
    const app = api()
    if (!app?.GetDeepTraceState) return
    try {
      const st = await app.GetDeepTraceState()
      if (!st || st.status === 'idle') return

      runId = st.run_id || ''
      if (st.flow_id && !handoffLockedFlowId) selectedFlowId = st.flow_id
      if (st.package) packageName = st.package
      if (st.apk_path) {
        apkPath = st.apk_path
        showLocalApk = true
      }
      forceRefresh = Boolean(st.force_refresh)
      traceStatus = st.status || 'idle'
      tracing = Boolean(st.running)
      cancelling = false
      percent = Number(st.percent) || 0
      currentStage = st.current_stage || ''
      stageIndex = Number(st.stage_index) || 0
      totalStages = Number(st.total_stages) || PIPELINE_STAGES.length
      currentDetail = st.detail || ''
      stages = normalizeStages(st.stages)
      traceLogs = Array.isArray(st.logs) ? st.logs : []
      liveCounts = {
        dex_matches: st.counts?.dex_matches || st.result?.dex_strings?.length || 0,
        java_matches: st.counts?.java_matches || st.result?.java_trace?.length || 0,
        native_matches: st.counts?.native_matches || st.result?.native_trace?.length || 0,
        graph_edges: st.counts?.graph_edges || st.result?.call_graph?.length || 0,
      }
      result = st.result || null
      traceError = st.error || ''
      elapsedMs = Number(st.elapsed_ms) || 0

      if (tracing) {
        showLiveConsole = true
        const runningStage = stages.find((s) => s.status === 'running')
        if (runningStage && !stageStartedAt[runningStage.stage]) {
          const priorMs = stages
            .filter((s) => s.stage_index < runningStage.stage_index)
            .reduce((sum, s) => sum + (Number(s.duration_ms) || 0), 0)
          const approxStageElapsed = Math.max(runningStage.duration_ms || 0, elapsedMs - priorMs)
          stageStartedAt = { ...stageStartedAt, [runningStage.stage]: Date.now() - approxStageElapsed }
        }
        startElapsedTimer(elapsedMs)
      } else {
        stopElapsedTimer(elapsedMs)
        if (result) {
          showLiveConsole = false
          activeView = pickBestResultTab(result)
          autoExpandTopParams(result)
        } else {
          showLiveConsole = true
        }
      }
      await scrollConsoleToBottom()
    } catch (_) {}
  }

  function autoExpandTopParams(res) {
    const prov = res?.report?.param_provenance || []
    const withHits = prov.filter((p) => (p.references?.length || 0) > 0).slice(0, 2)
    expandedParams = new Set(withHits.map((p) => `${p.location}:${p.name}`))
  }

  async function loadSignHints(flowId) {
    const app = api()
    if (!app?.AnalyzeSign) return
    try {
      const res = await app.AnalyzeSign(flowId)
      signHints = Array.isArray(res) ? res : []
    } catch (_) {
      signHints = []
    }
  }

  async function loadDeviceApps(explicitSerial = '') {
    const app = api()
    if (!app?.ListDevices || !app?.ListApps) return
    loadingApps = true
    try {
      const devices = (await app.ListDevices()) || []
      adbDevices = Array.isArray(devices) ? devices : []
      if (!adbDevices.length) {
        selectedSerial = ''
        toast.warning(translate('tools.deepTrace.toast.noDevice'))
        deviceApps = []
        showAppPicker = false
        return
      }
      const onlineDevices = adbDevices.filter((d) => d?.state === 'device')
      const desiredSerial = String(explicitSerial || selectedSerial || '').trim()
      let chosen = desiredSerial
        ? adbDevices.find((d) => d.serial === desiredSerial && (d.state === 'device' || onlineDevices.length === 0))
        : null
      if (!chosen) {
        chosen = adbDevices.find((d) => d?.state === 'device') || adbDevices[0]
      }
      selectedSerial = chosen?.serial || ''
      const apps = (await app.ListApps(selectedSerial)) || []
      deviceApps = Array.isArray(apps) ? apps : []
      showAppPicker = deviceApps.length > 0 || adbDevices.length > 1
      if (!deviceApps.length) {
        toast.info(translate('tools.deepTrace.toast.noApps'))
      }
    } catch (e) {
      toast.error(translate('tools.deepTrace.toast.appLookupFailed', { error: e?.message || e }))
    } finally {
      loadingApps = false
    }
  }

  async function pickLocalApkFile() {
    const app = api()
    if (typeof app?.OpenFileDialog !== 'function') {
      showLocalApk = true
      toast.info(translate('traceGraph.toast.fileDialogUnavailable'))
      return
    }
    if (pickingApk) return
    pickingApk = true
    try {
      const selected = await app.OpenFileDialog(translate('traceGraph.filePicker.title'), '*.apk;*.so;*.dex')
      const cleanPath = String(selected || '').trim()
      if (cleanPath) {
        apkPath = cleanPath
        showLocalApk = true
        toast.success(
          translate('traceGraph.toast.filePicked', {
            path: maskLocalPath(cleanPath, $privacyConfig, { isDir: false }),
          })
        )
      }
    } catch (e) {
      toast.error(translate('traceGraph.toast.filePickFailed', { error: e?.message || String(e) }))
    } finally {
      pickingApk = false
    }
  }

  function pickApp(pkg) {
    packageName = pkg
    showAppPicker = false
  }

  function handleProgressEvent(ev) {
    if (!ev) return
    if (runId && ev.run_id && ev.run_id !== runId) return
    if (!runId && ev.run_id) runId = ev.run_id

    if (ev.flow_id && !selectedFlowId) selectedFlowId = ev.flow_id
    if (ev.package && !packageName) packageName = ev.package

    tracing = true
    traceStatus = 'running'
    if (typeof ev.percent === 'number') percent = Math.max(0, Math.min(100, ev.percent))
    if (ev.stage) currentStage = ev.stage
    if (typeof ev.stage_index === 'number' && ev.stage_index > 0) stageIndex = ev.stage_index
    if (typeof ev.total_stages === 'number' && ev.total_stages > 0) totalStages = ev.total_stages
    if (ev.detail) currentDetail = ev.detail
    if (typeof ev.elapsed_ms === 'number') {
      elapsedMs = ev.elapsed_ms
      timerAnchorMs = Date.now() - elapsedMs
    }

    applyStageUpdate(ev.stage, ev.status, ev.detail, ev.duration_ms)

    liveCounts = {
      dex_matches: Math.max(liveCounts.dex_matches, Number(ev.dex_matches) || 0),
      java_matches: Math.max(liveCounts.java_matches, Number(ev.java_matches) || 0),
      native_matches: Math.max(liveCounts.native_matches, Number(ev.native_matches) || 0),
      graph_edges: Math.max(liveCounts.graph_edges, Number(ev.graph_edges) || 0),
    }

    if (ev.detail) {
      appendLog({
        timestamp_ms: Date.now(),
        elapsed_ms: typeof ev.elapsed_ms === 'number' ? ev.elapsed_ms : elapsedMs,
        stage: ev.stage || currentStage || 'trace',
        status: ev.status || 'running',
        percent: percent,
        detail: ev.detail,
      })
    }
  }

  function handleDoneEvent(ev) {
    if (!ev) return
    if (runId && ev.run_id && ev.run_id !== runId) return

    tracing = false
    cancelling = false
    traceStatus = 'done'
    percent = 100
    stopElapsedTimer(typeof ev.elapsed_ms === 'number' ? ev.elapsed_ms : elapsedMs)

    const res = ev.result || null
    result = res
    traceError = ''
    selectedGraphNode = null
    selectedGraphNodeId = ''

    const dex = ev.counts?.dex_matches ?? res?.dex_strings?.length ?? liveCounts.dex_matches
    const java = ev.counts?.java_matches ?? res?.java_trace?.length ?? liveCounts.java_matches
    const nat = ev.counts?.native_matches ?? res?.native_trace?.length ?? liveCounts.native_matches
    const edges = ev.counts?.graph_edges ?? res?.call_graph?.length ?? liveCounts.graph_edges
    liveCounts = { dex_matches: dex, java_matches: java, native_matches: nat, graph_edges: edges }

    stages = stages.map((s) => (s.status === 'running' ? { ...s, status: 'ok' } : s))

    appendLog({
      timestamp_ms: Date.now(),
      elapsed_ms: elapsedMs,
      stage: 'done',
      status: 'ok',
      percent: 100,
      detail: translate('tools.deepTrace.log.completed', { dex, java, nat, edges }),
    })

    showLiveConsole = false
    activeView = pickBestResultTab(res)
    autoExpandTopParams(res)
    toast.success(translate('tools.deepTrace.toast.traceComplete', { edges, dex }))
  }

  function handleErrorEvent(ev) {
    if (!ev) return
    if (runId && ev.run_id && ev.run_id !== runId) return

    tracing = false
    cancelling = false
    const isCancelled = Boolean(ev.cancelled)
    traceStatus = isCancelled ? 'cancelled' : 'error'
    traceError = ev.error || ''
    stopElapsedTimer(typeof ev.elapsed_ms === 'number' ? ev.elapsed_ms : elapsedMs)

    stages = stages.map((s) =>
      s.status === 'running' ? { ...s, status: isCancelled ? 'cancelled' : 'error' } : s
    )

    appendLog({
      timestamp_ms: Date.now(),
      elapsed_ms: elapsedMs,
      stage: currentStage || 'trace',
      status: isCancelled ? 'cancelled' : 'error',
      percent,
      detail: isCancelled
        ? translate('tools.deepTrace.cancelledBanner')
        : translate('tools.deepTrace.log.errorPrefix', { error: traceError }),
    })

    if (isCancelled) {
      toast.warning(translate('tools.deepTrace.toast.traceCancelled'))
    } else {
      toast.error(translate('tools.deepTrace.toast.traceFailed', { error: traceError }))
    }
  }

  function subscribeEvents() {
    const rt = runtimeApi()
    if (!rt?.EventsOn) return
    const on = (event, handler) => {
      const off = rt.EventsOn(event, handler)
      if (typeof off === 'function') unsubs.push(off)
    }
    on('trace:progress', handleProgressEvent)
    on('trace:done', handleDoneEvent)
    on('trace:error', handleErrorEvent)
  }

  async function runTrace() {
    const pkg = packageName.trim()
    const localApk = apkPath.trim()
    if (!selectedFlowId || (!pkg && !localApk)) {
      toast.warning(translate('tools.deepTrace.toast.missingInputs'))
      return
    }
    const app = api()
    if (!app?.StartDeepTrace && !app?.DeepTrace) {
      toast.error(translate('tools.deepTrace.toast.backendUnavailable'))
      return
    }

    runId = ''
    tracing = true
    cancelling = false
    traceStatus = 'running'
    percent = 2
    currentStage = 'preflight'
    stageIndex = 1
    totalStages = PIPELINE_STAGES.length
    currentDetail = translate('tools.deepTrace.log.starting')
    stages = makeInitialStages()
    stages[0].status = 'running'
    stageStartedAt = { preflight: Date.now() }
    traceLogs = []
    liveCounts = { dex_matches: 0, java_matches: 0, native_matches: 0, graph_edges: 0 }
    result = null
    traceError = ''
    filterQuery = ''
    selectedGraphNode = null
    selectedGraphNodeId = ''
    expandedParams = new Set()
    showPermissions = false
    showActivities = false
    showLiveConsole = true
    activeView = 'report'
    startElapsedTimer(0)

    appendLog({
      timestamp_ms: Date.now(),
      elapsed_ms: 0,
      stage: 'preflight',
      status: 'running',
      percent: 2,
      detail: translate('tools.deepTrace.log.flowLine', {
        flowId: selectedFlowId,
        detail: selectedFlow ? ` (${selectedFlow.method} ${selectedFlow.host}${selectedFlow.path})` : '',
      }),
    })

    if (app.StartDeepTrace) {
      try {
        const startedId = await app.StartDeepTrace(selectedFlowId, pkg, localApk, forceRefresh)
        if (startedId) runId = startedId
      } catch (e) {
        const errMsg = e?.message || String(e)
        tracing = false
        traceStatus = 'error'
        traceError = errMsg
        stopElapsedTimer(elapsedMs)
        stages = stages.map((s) => (s.status === 'running' ? { ...s, status: 'error' } : s))
        appendLog({
          timestamp_ms: Date.now(),
          elapsed_ms: elapsedMs,
          stage: 'preflight',
          status: 'error',
          percent,
          detail: translate('tools.deepTrace.log.errorPrefix', { error: errMsg }),
        })
        toast.error(translate('tools.deepTrace.toast.traceFailed', { error: errMsg }))
      }
      return
    }

    try {
      const res = await app.DeepTrace(selectedFlowId, pkg)
      handleDoneEvent({
        run_id: runId,
        elapsed_ms: Date.now() - timerAnchorMs,
        result: res,
        counts: {
          dex_matches: res?.dex_strings?.length || 0,
          java_matches: res?.java_trace?.length || 0,
          native_matches: res?.native_trace?.length || 0,
          graph_edges: res?.call_graph?.length || 0,
        },
      })
    } catch (e) {
      handleErrorEvent({
        run_id: runId,
        cancelled: false,
        elapsed_ms: Date.now() - timerAnchorMs,
        error: e?.message || String(e),
      })
    }
  }

  async function cancelTrace() {
    const app = api()
    if (!app?.CancelDeepTrace || !tracing || cancelling) return
    cancelling = true
    try {
      await app.CancelDeepTrace()
    } catch (e) {
      cancelling = false
      toast.error(translate('tools.deepTrace.toast.cancelFailed', { error: e?.message || e }))
    }
  }

  function clearConsoleLogs() {
    traceLogs = []
    toast.info(translate('tools.deepTrace.toast.logCleared'))
  }

  function copyConsoleLogs() {
    const text = traceLogs
      .map((l) => `[${formatElapsedClock(l.elapsed_ms)}] [${l.stage}] ${l.detail}`)
      .join('\n')
    copyToClipboard(text, translate('tools.deepTrace.toast.logCopied'))
  }

  function triggerBlobDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  async function saveTextFile(filename, content, mimeType) {
    const app = api()
    if (typeof app?.SaveTextWithDialog === 'function') {
      try {
        const saved = await app.SaveTextWithDialog(filename, content)
        return Boolean(saved)
      } catch (_) {
        // Fallback to browser Blob download
      }
    }
    triggerBlobDownload(filename, content, mimeType)
    return true
  }

  function safeFileStem() {
    const pkg = (result?.package || packageName || 'app').replace(/[^a-zA-Z0-9._-]+/g, '_')
    const fid = (result?.flow_id || selectedFlowId || 'flow').replace(/[^a-zA-Z0-9._-]+/g, '_')
    return `deeptrace-${pkg}-${fid}`
  }

  function copyMarkdownReport() {
    const md = result?.report?.markdown || result?.summary || ''
    copyToClipboard(md, translate('tools.deepTrace.toast.markdownCopied'))
  }

  async function downloadMarkdownReport() {
    const md = result?.report?.markdown || result?.summary || ''
    const saved = await saveTextFile(`${safeFileStem()}.md`, md, 'text/markdown;charset=utf-8')
    if (saved) toast.success(translate('tools.deepTrace.toast.markdownDownloaded'))
  }

  async function downloadJsonReport() {
    const json = JSON.stringify(result, null, 2)
    const saved = await saveTextFile(`${safeFileStem()}.json`, json, 'application/json;charset=utf-8')
    if (saved) toast.success(translate('tools.deepTrace.toast.jsonDownloaded'))
  }

  async function resolveMermaidText() {
    const cached = String(result?.mermaid || '').trim()
    if (cached) return cached

    const app = api()
    const fid = String(result?.flow_id || selectedFlowId || '').trim()
    const pkg = String(result?.package || packageName || '').trim()
    if (typeof app?.GetTraceMermaid !== 'function' || !fid) return ''

    loadingMermaid = true
    try {
      const fetched = String((await app.GetTraceMermaid(fid, pkg)) || '').trim()
      if (fetched && result) {
        result = { ...result, mermaid: fetched }
      }
      return fetched
    } catch (e) {
      toast.error(translate('traceGraph.toast.mermaidFetchFailed', { error: e?.message || String(e) }))
      return ''
    } finally {
      loadingMermaid = false
    }
  }

  async function fetchMermaidDiagram() {
    const text = await resolveMermaidText()
    if (!text) {
      toast.warning(translate('traceGraph.toast.mermaidEmpty'))
    }
  }

  async function copyMermaidDiagram() {
    const text = await resolveMermaidText()
    if (!text) {
      toast.warning(translate('traceGraph.toast.mermaidEmpty'))
      return
    }
    copyToClipboard(text, translate('tools.deepTrace.toast.mermaidCopied'))
  }

  async function exportMermaidDiagram() {
    const text = await resolveMermaidText()
    if (!text) {
      toast.warning(translate('traceGraph.toast.mermaidEmpty'))
      return
    }
    const saved = await saveTextFile(`${safeFileStem()}.mmd`, text, 'text/plain;charset=utf-8')
    if (saved) toast.success(translate('traceGraph.toast.mermaidSaved'))
  }

  async function hookTraceInFrida() {
    const app = api()
    if (!app?.GenerateFridaHookFromTrace) return
    try {
      const gen = await app.GenerateFridaHookFromTrace({
        target_package: result?.package || packageName.trim(),
        include_java: true,
        include_dex_xrefs: true,
        include_native: true,
        include_crypto: true,
        include_ssl_unpin: false,
        include_backtrace: true,
        max_hooks: 18,
      })
      openFridaStudio({
        target: gen.target_package || result?.package || packageName.trim(),
        scriptName: gen.script_name || 'DeepTrace Hook',
        scriptCategory: 'trace',
        scriptDescription: gen.summary || '',
        scriptCode: gen.code || '',
        leftTab: 'trace',
        generatedHook: gen,
      })
      toast.success(translate('tools.deepTrace.toast.fridaHookReady', { summary: gen.summary }))
    } catch (e) {
      toast.error(translate('tools.deepTrace.toast.fridaHookFailed', { error: e?.message || e }))
    }
  }

  async function hookModuleInFrida(mod) {
    const app = api()
    if (!app?.GenerateFridaHookFromTrace || !mod) return
    try {
      const gen = await app.GenerateFridaHookFromTrace({
        target_package: result?.package || packageName.trim(),
        include_java: mod.layer !== 'native',
        include_dex_xrefs: mod.layer !== 'native',
        include_native: mod.layer === 'native' || (mod.native_libs?.length || 0) > 0,
        include_crypto: mod.layer === 'crypto',
        include_ssl_unpin: false,
        include_backtrace: true,
        selected_classes: mod.package_prefix ? [mod.package_prefix] : [],
        selected_native_sos: mod.native_libs || [],
        max_hooks: 16,
      })
      openFridaStudio({
        target: gen.target_package || result?.package || packageName.trim(),
        scriptName: `Hook · ${mod.name}`,
        scriptCategory: mod.layer === 'native' ? 'native' : 'trace',
        scriptDescription: gen.summary || mod.role || '',
        scriptCode: gen.code || '',
        leftTab: 'trace',
        generatedHook: gen,
      })
      toast.success(translate('tools.deepTrace.toast.fridaHookReady', { summary: gen.summary }))
    } catch (e) {
      toast.error(translate('tools.deepTrace.toast.fridaHookFailed', { error: e?.message || e }))
    }
  }

  async function hookNativeRefInFrida(nr) {
    const app = api()
    if (!app?.GenerateFridaHookForTargets || !nr) return
    const soBase = String(nr.so_file || '').split('/').pop() || nr.so_file
    try {
      const gen = await app.GenerateFridaHookForTargets(
        result?.package || packageName.trim(),
        `Native · ${soBase}!${nr.function}`,
        [{ kind: 'native', so_file: soBase, symbol: nr.function, source: 'native_trace', reason: nr.address || '' }],
        true
      )
      openFridaStudio({
        target: gen.target_package || result?.package || packageName.trim(),
        scriptName: gen.script_name,
        scriptCategory: 'native',
        scriptDescription: gen.summary || '',
        scriptCode: gen.code || '',
        leftTab: 'trace',
        generatedHook: gen,
      })
      toast.success(translate('tools.deepTrace.toast.fridaHookReady', { summary: gen.summary }))
    } catch (e) {
      toast.error(translate('tools.deepTrace.toast.fridaHookFailed', { error: e?.message || e }))
    }
  }

  async function emulateTraceInRELab(nativeRef = null) {
    const app = api()
    const resolvedApk = String(result?.apk_path || apkPath || '').trim()
    const resolvedSo = String(nativeRef?.so_file || result?.native_trace?.[0]?.so_file || '').trim()
    const opts = {
      package_name: result?.package || packageName.trim(),
      apk_path: resolvedApk,
      binary_path: resolvedSo,
      so_file: resolvedSo,
      target_symbol: nativeRef?.function || '',
      target_addr: nativeRef?.address || '',
    }

    if (app?.GenerateREHarnessFromTrace) {
      try {
        const harness = await app.GenerateREHarnessFromTrace('unidbg', opts)
        openRELab({
          subTab: 'emulate',
          apkPath: resolvedApk,
          binaryPath: harness?.binary_path || resolvedSo,
          engine: harness?.engine || 'unidbg',
          generatedHarness: harness,
        })
        toast.success(translate('tools.deepTrace.toast.reLabReady', { name: harness?.name || 'Unidbg' }))
        return
      } catch (e) {
        toast.info(translate('tools.deepTrace.toast.reLabFallback', { error: e?.message || e }))
      }
    }

    openRELab({
      subTab: 'emulate',
      apkPath: resolvedApk,
      binaryPath: resolvedSo,
      engine: 'unidbg',
    })
  }

  function scanProtectionInRELab(targetPath = '') {
    const resolvedApk = String(result?.apk_path || apkPath || '').trim()
    const resolvedTarget = String(targetPath || resolvedApk || result?.native_trace?.[0]?.so_file || '').trim()
    openRELab({
      subTab: 'deobf',
      apkPath: resolvedApk,
      scanPath: resolvedTarget,
    })
  }

  function parseJavaSymbol(rawSymbol, fallbackClass = '', fallbackMethod = '') {
    let cls = String(fallbackClass || '').trim()
    let method = String(fallbackMethod || '').trim().replace(/\(\)$/, '')
    const raw = String(rawSymbol || '').trim().replace(/\(\)$/, '')
    if (!cls && raw) {
      if (raw.includes('->')) {
        const parts = raw.split('->')
        cls = parts[0].trim()
        if (!method && parts[1]) method = parts[1].trim().split('(')[0]
      } else if (raw.includes('#')) {
        const parts = raw.split('#')
        cls = parts[0].trim()
        if (!method && parts[1]) method = parts[1].trim().split('(')[0]
      } else if (raw.includes('.')) {
        const idx = raw.lastIndexOf('.')
        const tail = raw.slice(idx + 1)
        const head = raw.slice(0, idx)
        if (/^[a-z_$<]/.test(tail) && head.includes('.')) {
          cls = head
          if (!method) method = tail.split('(')[0]
        } else {
          cls = raw
        }
      } else {
        cls = raw
      }
    }
    return { className: cls, methodName: method }
  }

  function resolveSoBinaryPath(soHint = '') {
    const clean = String(soHint || '').trim()
    if (clean && (clean.startsWith('/') || /^[A-Za-z]:\\/.test(clean))) {
      return clean
    }
    const base = clean ? clean.split('/').pop() : ''
    const nativeList = Array.isArray(result?.native_trace) ? result.native_trace : []
    if (base) {
      const hit = nativeList.find((n) => {
        const p = String(n?.so_file || '').trim()
        return p === clean || p.endsWith(`/${base}`) || p === base
      })
      if (hit?.so_file && (hit.so_file.startsWith('/') || /^[A-Za-z]:\\/.test(hit.so_file))) {
        return hit.so_file
      }
    }
    const caseSo = String($activeRECase?.target_so || '').trim()
    if (caseSo && (!base || caseSo.endsWith(`/${base}`) || caseSo === base)) {
      return caseSo
    }
    return ''
  }

  function buildConciseFridaSnippet({ isNative = false, className = '', methodName = '', soFile = '', symbol = '', address = '', reason = '' } = {}) {
    const noteLine = reason ? `// Source: ${String(reason).replace(/\s+/g, ' ').slice(0, 120)}\n` : ''
    if (isNative) {
      const soBase = String(soFile || '').split('/').pop() || 'libtarget.so'
      const sym = String(symbol || '').trim()
      const addr = String(address || '').trim()
      const label = sym ? `${soBase}!${sym}` : addr ? `${soBase}!${addr}` : soBase
      const lookupCode = sym
        ? `const addr = Module.findExportByName(${JSON.stringify(soBase)}, ${JSON.stringify(sym)});`
        : addr
          ? `const mod = Process.findModuleByName(${JSON.stringify(soBase)});\n  const addr = mod ? mod.base.add(ptr(${JSON.stringify(addr)})) : null;`
          : `const mod = Process.findModuleByName(${JSON.stringify(soBase)});\n  const exportsList = mod ? mod.enumerateExports().filter(e => e.type === 'function').slice(0, 12) : [];\n  send({ cap_cat: 'native', hook: ${JSON.stringify(soBase)}, exports: exportsList.map(e => e.name) });\n  const addr = exportsList[0] ? exportsList[0].address : null;`
      return `'use strict';\n${noteLine}function attachTarget() {\n  ${lookupCode}\n  if (!addr || addr.isNull()) {\n    console.log('[cap] waiting for ${label}');\n    return false;\n  }\n  Interceptor.attach(addr, {\n    onEnter(args) {\n      this.a0 = args[0];\n      this.a1 = args[1];\n    },\n    onLeave(retval) {\n      send({ cap_cat: 'native', hook: ${JSON.stringify(label)}, a0: String(this.a0), a1: String(this.a1), retval: String(retval) });\n    }\n  });\n  send({ cap_cat: 'native', hook: ${JSON.stringify(label)}, status: 'attached' });\n  return true;\n}\n\nif (!attachTarget()) {\n  const dlopen = Module.findExportByName(null, 'android_dlopen_ext');\n  if (dlopen) {\n    Interceptor.attach(dlopen, {\n      onEnter(args) { this.path = args[0].isNull() ? '' : args[0].readUtf8String(); },\n      onLeave() { if (this.path && this.path.indexOf(${JSON.stringify(soBase)}) >= 0) attachTarget(); }\n    });\n  }\n}\n`
    }

    const cls = String(className || 'com.example.TargetClass').trim()
    const meth = String(methodName || '').trim()
    const hookLabel = meth ? `${cls}.${meth}` : cls
    if (meth && meth !== '<init>' && meth !== '<clinit>') {
      return `'use strict';\n${noteLine}Java.perform(function () {\n  const Cls = Java.use(${JSON.stringify(cls)});\n  Cls[${JSON.stringify(meth)}].overloads.forEach(function (ov) {\n    ov.implementation = function () {\n      const ret = ov.apply(this, arguments);\n      send({\n        cap_cat: 'trace',\n        hook: ${JSON.stringify(hookLabel)},\n        args: Array.from(arguments).map(function (a) { return String(a); }),\n        retval: String(ret)\n      });\n      return ret;\n    };\n  });\n  send({ cap_cat: 'trace', hook: ${JSON.stringify(hookLabel)}, status: 'attached' });\n});\n`
    }
    return `'use strict';\n${noteLine}Java.perform(function () {\n  const Cls = Java.use(${JSON.stringify(cls)});\n  const methods = Cls.class.getDeclaredMethods().map(function (m) { return m.getName(); });\n  send({ cap_cat: 'trace', hook: ${JSON.stringify(cls)}, declared_methods: methods.slice(0, 30) });\n});\n`
  }

  function hookItemInFrida({ isNative = false, className = '', methodName = '', soFile = '', symbol = '', address = '', title = '', reason = '' } = {}) {
    const pkg = String(result?.package || packageName || $activeRECase?.package_name || '').trim()
    const parsed = isNative ? { className, methodName } : parseJavaSymbol(symbol, className, methodName)
    const soBase = String(soFile || '').split('/').pop()
    const displayTarget = isNative
      ? (symbol ? `${soBase || 'native'}!${symbol}` : (soBase || symbol || 'native'))
      : (parsed.methodName ? `${parsed.className}.${parsed.methodName}` : (parsed.className || symbol || 'Java'))
    const snippet = buildConciseFridaSnippet({
      isNative,
      className: parsed.className,
      methodName: parsed.methodName,
      soFile: soBase || soFile,
      symbol: isNative ? symbol : parsed.methodName,
      address,
      reason,
    })
    openFridaStudio({
      serial: selectedSerial,
      target: pkg,
      scriptName: title || `Hook · ${displayTarget.slice(0, 48)}`,
      scriptCategory: isNative ? 'native' : 'trace',
      scriptDescription: reason || displayTarget,
      scriptCode: snippet,
      leftTab: 'scripts',
    })
    toast.success(translate('traceGraph.toast.fridaHookPrepared', { target: displayTarget }))
  }

  function openItemInStaticRE({ isNative = false, query = '', className = '', methodName = '', soFile = '' } = {}) {
    const resolvedApk = String(result?.apk_path || apkPath || $activeRECase?.target_apk || '').trim()
    const resolvedPkg = String(result?.package || packageName || $activeRECase?.package_name || '').trim()
    if (isNative) {
      const soBase = String(soFile || '').split('/').pop()
      const searchStr = String(query || soBase || '').trim()
      openRELab({
        subTab: 'native',
        apkPath: resolvedApk,
        binaryPath: resolveSoBinaryPath(soFile),
        packageName: resolvedPkg,
        nativeSearch: searchStr,
      })
      toast.success(translate('traceGraph.toast.staticREOpened', { target: searchStr || soBase || 'Native' }))
      return
    }
    const parsed = parseJavaSymbol(query, className, methodName)
    const shortClass = parsed.className ? parsed.className.split('.').pop() : ''
    const cleanMethod =
      parsed.methodName &&
      parsed.methodName !== '<init>' &&
      parsed.methodName !== '<clinit>' &&
      parsed.methodName.length >= 3
        ? parsed.methodName
        : ''
    const jadxSearchQuery = cleanMethod || shortClass || String(query || '').trim()
    openRELab({
      subTab: 'jadx',
      apkPath: resolvedApk,
      packageName: resolvedPkg,
      jadxSearchQuery,
      jadxLeftTab: 'search',
    })
    toast.success(translate('traceGraph.toast.staticREOpened', { target: jadxSearchQuery || 'JADX' }))
  }

  async function pinItemTo3DBlackboard({ title = '', value = '', detail = '', kind = 'symbol', phase = 'static', artifactPath = '' } = {}) {
    if (pinningBlackboard) return
    const cleanTitle = String(title || value || 'DeepTrace Finding').trim().slice(0, 120)
    const cleanValue = String(value || title || '').trim().slice(0, 500)
    const cleanDetail = String(detail || '').trim().slice(0, 1000)
    const resolvedArtifact = String(artifactPath || result?.apk_path || apkPath || '').trim()
    const app = api()
    const caseId = String($activeRECase?.id || '').trim()

    if (typeof app?.AddAISwarmBlackboardEntry === 'function') {
      pinningBlackboard = true
      try {
        const res = await app.AddAISwarmBlackboardEntry({
          case_id: caseId,
          phase,
          kind,
          title: cleanTitle,
          value: cleanValue,
          detail: cleanDetail,
          source: 'operator_deeptrace',
          artifact_path: resolvedArtifact,
        })
        const resolvedCaseId = String(res?.session?.case_id || caseId).trim()
        await Promise.allSettled([
          refreshRECases(),
          loadAISwarmSession(resolvedCaseId),
        ])
        toast.success(translate('traceGraph.toast.pinnedBlackboard', { title: cleanTitle }))
        openCase3DBlackboard(resolvedCaseId)
        return
      } catch (e) {
        toast.warning(translate('traceGraph.toast.pinBlackboardFallback', { error: e?.message || String(e) }))
      } finally {
        pinningBlackboard = false
      }
    }

    openNoteDrawer({
      tab: 'artifact',
      kind: kind === 'endpoint' ? 'api' : 'symbol',
      label: cleanTitle.slice(0, 80),
      value: cleanValue,
      module: 'trace',
      note: cleanDetail,
      pinned: true,
    })
  }

  function identifyValueInCryptoLab(sampleVal) {
    const clean = String(sampleVal ?? '').trim()
    if (!clean) return
    openRELabCrypto({ input: clean })
    toast.success(translate('traceGraph.toast.cryptoOpened'))
  }

  function hookGraphNodeInFrida(node) {
    if (!node) return
    if (node.isModule && node.module) {
      void hookModuleInFrida(node.module)
      return
    }
    const isNative =
      node.layer === 'native' ||
      node.kind === 'native_lib' ||
      node.kind === 'native_fn' ||
      String(node.label || '').endsWith('.so')
    const soFile = isNative
      ? (String(node.label || '').endsWith('.so') ? node.label : (node.file || node.sublabel || ''))
      : ''
    const sym = isNative
      ? (String(node.label || '').endsWith('.so') ? (node.sublabel || '') : node.label)
      : `${node.label}${node.sublabel ? `.${node.sublabel}` : ''}`
    hookItemInFrida({
      isNative,
      soFile,
      symbol: sym,
      title: `Graph · ${node.label}`,
      reason: (node.details || []).join('; ') || node.file || node.layer || '',
    })
  }

  function openGraphNodeInStaticRE(node) {
    if (!node) return
    const isNative =
      node.layer === 'native' ||
      node.kind === 'native_lib' ||
      node.kind === 'native_fn' ||
      String(node.label || '').endsWith('.so')
    openItemInStaticRE({
      isNative,
      soFile: isNative ? (String(node.label || '').endsWith('.so') ? node.label : (node.file || '')) : '',
      query: isNative
        ? (String(node.label || '').endsWith('.so') ? (node.sublabel || node.label) : node.label)
        : `${node.label}${node.sublabel ? `.${node.sublabel}` : ''}`,
    })
  }

  function pinGraphNodeToBlackboard(node) {
    if (!node) return
    const isEndpoint = node.layer === 'http' || node.kind === 'endpoint'
    const fullSym = `${node.label}${node.sublabel ? `.${node.sublabel}` : ''}`
    void pinItemTo3DBlackboard({
      title: `DeepTrace · ${node.label}`,
      value: fullSym,
      detail: [node.file, ...(node.details || []), ...(node.matched_terms || []).map((m) => `term:${m}`)].filter(Boolean).join('\n'),
      kind: isEndpoint ? 'endpoint' : 'symbol',
      phase: isEndpoint ? 'traffic' : 'static',
    })
  }

  function toggleParamExpand(key) {
    const next = new Set(expandedParams)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    expandedParams = next
  }

  function jumpToEvidence(tabId, query = '') {
    filterQuery = query || ''
    activeView = tabId
  }

  function focusModuleInGraph(mod) {
    if (!mod) return
    graphPerspective = 'modules'
    selectedGraphNodeId = mod.id
    selectedGraphNode = {
      id: mod.id,
      label: mod.name,
      sublabel: mod.package_prefix || '',
      layer: mod.layer,
      module_id: mod.id,
      kind: 'module',
      confidence: mod.confidence,
      evidence_count: mod.evidence_count,
      details: mod.role ? [mod.role] : [],
      matched_terms: mod.matched_terms || [],
      file: '',
      isModule: true,
      module: mod,
    }
    activeView = 'graph'
  }

  function handleSelectGraphNode(ev) {
    const node = ev?.detail?.node || null
    selectedGraphNode = node
    selectedGraphNodeId = node?.id || ''
  }

  function jumpToNeighborNode(nodeId) {
    const nodes = result?.report?.graph?.nodes || []
    const found = nodes.find((n) => n.id === nodeId)
    if (found) {
      selectedGraphNode = found
      selectedGraphNodeId = found.id
    }
  }

  function stepStatusVariant(status) {
    if (status === 'ok') return 'success'
    if (status === 'running') return 'accent'
    if (status === 'cancelled') return 'warning'
    if (status === 'skip' || status === 'pending') return 'neutral'
    return 'danger'
  }

  function stepStatusIcon(status) {
    if (status === 'ok') return 'check-circle'
    if (status === 'running') return 'refresh'
    if (status === 'cancelled') return 'ban'
    if (status === 'skip') return 'minus'
    if (status === 'pending') return 'clock'
    return 'x-circle'
  }

  function stepStatusLabel(status, tr) {
    const valid = ['pending', 'running', 'ok', 'skip', 'error', 'cancelled']
    const key = valid.includes(status) ? status : 'error'
    return tr(`tools.deepTrace.stepStatus.${key}`)
  }

  function stageLabel(stageName, tr) {
    const known = PIPELINE_STAGES.some((s) => s.stage === stageName)
    return known ? tr(`tools.deepTrace.stages.${stageName}`) : stageName
  }

  function confidenceVariant(level) {
    if (level === 'high') return 'success'
    if (level === 'medium') return 'warning'
    return 'danger'
  }

  function confidenceColorVar(level) {
    if (level === 'high') return 'var(--status-success)'
    if (level === 'medium') return 'var(--status-warning)'
    return 'var(--status-danger)'
  }

  function layerVariant(layer) {
    switch (layer) {
      case 'entry':
        return 'info'
      case 'business':
        return 'accent'
      case 'network':
        return 'accent'
      case 'crypto':
        return 'warning'
      case 'native':
        return 'danger'
      case 'sdk':
        return 'purple'
      case 'http':
        return 'success'
      default:
        return 'neutral'
    }
  }

  function layerLabel(layer, tr) {
    const known = ['entry', 'business', 'network', 'crypto', 'native', 'sdk', 'http']
    return known.includes(layer) ? tr(`tools.deepTrace.report.layers.${layer}`) : layer || '—'
  }

  function sourceLabel(src, tr) {
    const known = ['dex_bytecode', 'dex_string', 'java', 'native']
    return known.includes(src) ? tr(`tools.deepTrace.report.sources.${src}`) : src || '—'
  }

  function sourceVariant(src) {
    if (src === 'java') return 'accent'
    if (src === 'native') return 'danger'
    if (src === 'dex_bytecode') return 'purple'
    return 'success'
  }

  function roleVariant(role) {
    if (role === 'sign') return 'warning'
    if (role === 'auth') return 'danger'
    if (role === 'timestamp') return 'info'
    if (role === 'identifier') return 'purple'
    return 'neutral'
  }

  function roleLabel(role, tr) {
    const known = ['sign', 'auth', 'timestamp', 'identifier', 'pagination', 'param']
    return known.includes(role) ? tr(`tools.deepTrace.report.roles.${role}`) : role || '—'
  }

  function locationLabel(loc, tr) {
    const known = ['query', 'header', 'body', 'sign']
    return known.includes(loc) ? tr(`tools.deepTrace.report.locations.${loc}`) : loc || '—'
  }

  function obfuscationVariant(level) {
    if (level === 'heavy') return 'danger'
    if (level === 'moderate') return 'warning'
    return 'success'
  }

  function obfuscationLabel(level, tr) {
    const known = ['none', 'moderate', 'heavy']
    return known.includes(level) ? tr(`tools.deepTrace.report.obfuscationLevel.${level}`) : level || '—'
  }

  $: report = result?.report || null
  $: confidenceScore = Math.max(0, Math.min(100, Number(report?.confidence_score) || 0))
  $: gaugeCircumference = 2 * Math.PI * 24
  $: gaugeDashOffset = gaugeCircumference * (1 - confidenceScore / 100)

  $: q = filterQuery.trim().toLowerCase()
  $: filteredDexXRefs = (result?.dex_xrefs || []).filter(
    (x) =>
      !q ||
      (x.class_name || '').toLowerCase().includes(q) ||
      (x.method_name || '').toLowerCase().includes(q) ||
      (x.category || '').toLowerCase().includes(q) ||
      (x.dex_file || '').toLowerCase().includes(q) ||
      (x.matched_terms || []).some((m) => m.toLowerCase().includes(q)) ||
      (x.callers || []).some((c) => c.toLowerCase().includes(q)) ||
      (x.callees || []).some((c) => c.toLowerCase().includes(q)) ||
      (x.loads_library || []).some((l) => l.toLowerCase().includes(q))
  )
  $: filteredDex = (result?.dex_strings || []).filter(
    (d) =>
      !q ||
      (d.string || '').toLowerCase().includes(q) ||
      (d.dex_file || '').toLowerCase().includes(q) ||
      (d.context || []).some((c) => c.toLowerCase().includes(q))
  )
  $: filteredJava = (result?.java_trace || []).filter(
    (j) =>
      !q ||
      (j.file || '').toLowerCase().includes(q) ||
      (j.class || '').toLowerCase().includes(q) ||
      (j.method || '').toLowerCase().includes(q) ||
      (j.snippet || '').toLowerCase().includes(q) ||
      (j.annotation || '').toLowerCase().includes(q)
  )
  $: filteredNative = (result?.native_trace || []).filter(
    (n) =>
      !q ||
      (n.so_file || '').toLowerCase().includes(q) ||
      (n.function || '').toLowerCase().includes(q) ||
      (n.calls || []).some((c) => c.toLowerCase().includes(q)) ||
      (n.strings || []).some((s) => s.toLowerCase().includes(q))
  )

  function applyActiveCaseAPK() {
    const c = $activeRECase
    if (!c?.target_apk) return
    apkPath = c.target_apk
    showLocalApk = true
    if (c.package_name && !packageName.trim()) {
      packageName = c.package_name
    }
    toast.info(translate('tools.deepTrace.activeCaseApkApplied', { name: c.name || c.package_name || 'Case' }))
  }

  function pinTraceResultToNotes() {
    if (!result) return
    const pkg = result.package || packageName || 'target'
    const flowTitle = selectedFlow ? `${selectedFlow.method} ${selectedFlow.host}${selectedFlow.path}` : (result.flow_id || '')
    const highlights = (report?.highlights || []).slice(0, 6).map((h) => `- ${h}`)
    const nativeLibs = (result.native_trace || [])
      .slice(0, 6)
      .map((n) => {
        if (!n) return ''
        const so = String(n.so_file || n.so_name || n.library || '').trim()
        const fn = String(n.function || n.symbol || '').trim()
        const addr = String(n.address || '').trim()
        if (so && fn) return addr ? `${so}!${fn} (${addr})` : `${so}!${fn}`
        if (so) return addr ? `${so} (${addr})` : so
        return fn || addr
      })
      .filter(Boolean)
    const lines = [
      flowTitle ? `Flow: \`${flowTitle}\`` : '',
      `Package: \`${pkg}\` · Confidence: **${report?.confidence || 'low'}** (${confidenceScore}/100)`,
      report?.executive_summary ? `\n${report.executive_summary}` : '',
      highlights.length ? `\n### Highlights\n${highlights.join('\n')}` : '',
      nativeLibs.length ? `\nNative refs: ${nativeLibs.map((x) => `\`${x}\``).join(', ')}` : '',
    ].filter(Boolean)
    openNoteDrawer({
      tab: 'note',
      category: 'finding',
      module: 'trace',
      title: `DeepTrace: ${pkg}${selectedFlow?.path ? ` (${selectedFlow.path})` : ''}`.slice(0, 90),
      tags: ['deeptrace', ...(nativeLibs.length ? ['jni'] : [])],
      content: lines.join('\n'),
      pinned: true,
    })
  }

  // Inspector upstream/downstream links for selected graph node
  $: graphNodesById = new Map((report?.graph?.nodes || []).map((n) => [n.id, n]))
  $: selectedNodeCallers =
    selectedGraphNode && !selectedGraphNode.isModule && !selectedGraphNode.sequenceStep
      ? (report?.graph?.edges || [])
          .filter((e) => e.to === selectedGraphNode.id)
          .map((e) => ({ edge: e, node: graphNodesById.get(e.from) }))
          .filter((item) => item.node)
      : []
  $: selectedNodeCallees =
    selectedGraphNode && !selectedGraphNode.isModule && !selectedGraphNode.sequenceStep
      ? (report?.graph?.edges || [])
          .filter((e) => e.from === selectedGraphNode.id)
          .map((e) => ({ edge: e, node: graphNodesById.get(e.to) }))
          .filter((item) => item.node)
      : []

  $: totalDexEvidenceCount = (result?.dex_xrefs?.length || 0) + (result?.dex_strings?.length || 0)
  $: graphCount = report?.graph?.nodes?.length || result?.call_graph?.length || 0

  $: tabs = result
    ? [
        ...(report ? [{ id: 'report', label: $t('tools.deepTrace.tabs.report'), icon: 'sparkles', count: null }] : []),
        { id: 'graph', label: $t('tools.deepTrace.tabs.graph'), icon: 'git-branch', count: graphCount },
        { id: 'dex', label: $t('tools.deepTrace.tabs.dex'), icon: 'database', count: totalDexEvidenceCount },
        { id: 'java', label: $t('tools.deepTrace.tabs.java'), icon: 'file-code', count: result.java_trace?.length || 0 },
        { id: 'native', label: $t('tools.deepTrace.tabs.native'), icon: 'cpu', count: result.native_trace?.length || 0 },
        { id: 'steps', label: $t('tools.deepTrace.tabs.steps'), icon: 'list', count: result.steps?.length || 0 },
        { id: 'mermaid', label: $t('tools.deepTrace.tabs.mermaid'), icon: 'code', count: null },
      ]
    : []

  $: okStepsCount = (result?.steps || []).filter((s) => s.status === 'ok').length
  $: showProgressCard = tracing || traceStatus === 'error' || traceStatus === 'cancelled' || (traceStatus === 'done' && showLiveConsole)

  onMount(() => {
    subscribeEvents()
    loadFlows(false)
    loadToolsStatus(false)
    restoreTraceState()
  })

  onDestroy(() => {
    stopElapsedTimer()
    for (const off of unsubs) {
      try {
        off()
      } catch (_) {}
    }
    unsubs = []
  })
</script>

<div class="trace-page">
  <!-- Top Configuration & Toolchain Readiness Panel -->
  <section class="config-panel">
    <!-- Toolchain Status Strip -->
    <div class="tools-strip">
      <div class="tools-left">
        <span class="tools-label">{$t('tools.deepTrace.toolsStrip.label')}</span>
        {#if checkingTools && !toolsStatus}
          <span class="tools-probing">{$t('tools.deepTrace.toolsStrip.checking')}</span>
        {:else if toolsStatus}
          <span
            class="tool-pill"
            class:ready={toolsStatus.adb}
            title={toolsStatus.adb
              ? `${toolsStatus.adb_path || 'adb'}${toolsStatus.adb_version ? ` · ${toolsStatus.adb_version}` : ''}`
              : $t('tools.deepTrace.toolsStrip.adbMissing')}
          >
            <Icon name={toolsStatus.adb ? 'check-circle' : 'alert-circle'} size={12} />
            <span class="mono">adb</span>
            {#if toolsStatus.adb && toolsStatus.adb_version}
              <span class="tool-ver mono truncate">{toolsStatus.adb_version}</span>
            {/if}
          </span>
          <span
            class="tool-pill"
            class:ready={toolsStatus.jadx}
            title={toolsStatus.jadx
              ? `${toolsStatus.jadx_path || 'jadx'}${toolsStatus.jadx_version ? ` · ${toolsStatus.jadx_version}` : ''}`
              : $t('tools.deepTrace.toolsStrip.jadxMissing')}
          >
            <Icon name={toolsStatus.jadx ? 'check-circle' : 'info'} size={12} />
            <span class="mono">jadx</span>
            {#if toolsStatus.jadx && toolsStatus.jadx_version}
              <span class="tool-ver mono truncate">{toolsStatus.jadx_version}</span>
            {/if}
          </span>
          <span
            class="tool-pill"
            class:ready={toolsStatus.r2}
            title={toolsStatus.r2
              ? `${toolsStatus.r2_path || 'r2'}${toolsStatus.r2_version ? ` · ${toolsStatus.r2_version}` : ''}`
              : $t('tools.deepTrace.toolsStrip.r2Missing')}
          >
            <Icon name={toolsStatus.r2 ? 'check-circle' : 'info'} size={12} />
            <span class="mono">r2</span>
            {#if toolsStatus.r2 && toolsStatus.r2_version}
              <span class="tool-ver mono truncate">{toolsStatus.r2_version}</span>
            {/if}
          </span>
        {/if}
      </div>

      <div class="tools-right">
        <Badge variant="success" size="xs" dot>{$t('tools.deepTrace.toolsStrip.pureGoReady')}</Badge>
        <button
          type="button"
          class="inline-link"
          disabled={checkingTools}
          title={$t('tools.deepTrace.toolsStrip.refreshTitle')}
          on:click={() => loadToolsStatus(true)}
        >
          <Icon name="refresh" size={11} />
        </button>
      </div>
    </div>

    <!-- Flow / Package / Primary CTA Grid -->
    <div class="config-grid">
      <div class="field flow-field">
        <div class="field-head">
          <label class="field-label" for="trace-flow-select">{$t('tools.deepTrace.capturedFlow')}</label>
          <button
            type="button"
            class="inline-link"
            on:click={() => loadFlows(true)}
            disabled={loadingFlows}
            title={$t('tools.deepTrace.refreshFlowsTitle')}
          >
            <Icon name="refresh" size={11} />
            <span>{loadingFlows ? $t('tools.deepTrace.refreshing') : $t('tools.deepTrace.availableCount', { count: totalFlowCount || flows.length })}</span>
          </button>
        </div>
        <FlowSearchPicker
          id="trace-flow-select"
          {flows}
          bind:selectedFlowId
          {selectedFlow}
          totalCount={totalFlowCount || flows.length}
          disabled={tracing}
          loading={loadingFlows}
          placeholder={$t('tools.deepTrace.selectFlowPlaceholder')}
          onSearch={handleFlowSearch}
          on:select={(e) => {
            if (e.detail?.flow) selectedFlowObj = e.detail.flow
          }}
        />
      </div>

      <div class="field pkg-field">
        <div class="field-head">
          <label class="field-label" for="trace-pkg-input">{$t('tools.deepTrace.targetPackage')}</label>
          <button
            type="button"
            class="inline-link"
            on:click={() => loadDeviceApps()}
            disabled={loadingApps || tracing}
            title={$t('tools.deepTrace.pickFromDeviceTitle')}
          >
            <Icon name="smartphone" size={11} />
            <span>{loadingApps ? $t('tools.deepTrace.queryingAdb') : $t('tools.deepTrace.pickFromDevice')}</span>
          </button>
        </div>
        <div class="pkg-input-wrap">
          <input
            id="trace-pkg-input"
            type="text"
            bind:value={packageName}
            disabled={tracing}
            class="cap-input mono pkg-input"
            placeholder="com.example.app"
            on:keydown={(e) => {
              if (e.key === 'Enter' && canRun) runTrace()
            }}
          />
          {#if showAppPicker}
            <div class="app-dropdown">
              <div class="dropdown-head">
                <span class="truncate">{$t('tools.deepTrace.installedPackages', { count: deviceApps.length })}</span>
                {#if adbDevices.length > 1}
                  <select
                    class="cap-input mono dropdown-dev-select"
                    aria-label={$t('traceGraph.devicePicker.deviceLabel')}
                    bind:value={selectedSerial}
                    disabled={loadingApps}
                    on:change={() => loadDeviceApps(selectedSerial)}
                  >
                    {#each adbDevices as dev (dev.serial)}
                      <option value={dev.serial}>{dev.serial} ({dev.state})</option>
                    {/each}
                  </select>
                {:else if selectedSerial}
                  <span class="dropdown-serial mono truncate">{selectedSerial}</span>
                {/if}
                <button type="button" class="dropdown-close" title={$t('common.actions.close')} on:click={() => (showAppPicker = false)}>
                  <Icon name="x" size={12} />
                </button>
              </div>
              <div class="dropdown-list">
                {#if deviceApps.length === 0}
                  <div class="dropdown-empty">{$t('traceGraph.devicePicker.emptyForDevice')}</div>
                {:else}
                  {#each deviceApps as app (app.package)}
                    <button type="button" class="dropdown-item mono" on:click={() => pickApp(app.package)}>
                      <Icon name="box" size={12} />
                      <span class="truncate">{app.package}</span>
                    </button>
                  {/each}
                {/if}
              </div>
            </div>
          {/if}
        </div>
      </div>

      <div class="field action-field">
        {#if tracing}
          <Button
            variant="danger"
            size="md"
            icon="square"
            loading={cancelling}
            disabled={cancelling}
            on:click={cancelTrace}
          >
            {cancelling ? $t('tools.deepTrace.cancelling') : $t('tools.deepTrace.cancelTrace')}
          </Button>
        {:else}
          <Button
            variant="primary"
            size="md"
            icon="radar"
            disabled={!canRun}
            on:click={runTrace}
          >
            {$t('tools.deepTrace.runTrace')}
          </Button>
        {/if}
      </div>
    </div>

    <!-- Advanced Options Row (Local APK Path + Force Re-decompile) -->
    <div class="options-row">
      <button
        type="button"
        class="apk-toggle"
        class:active={showLocalApk || Boolean(apkPath.trim())}
        on:click={() => (showLocalApk = !showLocalApk)}
      >
        <Icon name={showLocalApk ? 'chevron-down' : 'chevron-right'} size={12} />
        <Icon name="folder" size={12} />
        <span>{$t('tools.deepTrace.localApkToggle')}</span>
        {#if apkPath.trim() && !showLocalApk}
          <span class="apk-badge mono truncate">{apkPath.trim()}</span>
        {/if}
      </button>

      {#if showLocalApk}
        <div class="apk-inline-input">
          <input
            type="text"
            class="cap-input mono apk-path-input"
            bind:value={apkPath}
            disabled={tracing}
            placeholder={$t('tools.deepTrace.localApkPlaceholder')}
            aria-label={$t('tools.deepTrace.localApkLabel')}
          />
          <Button
            variant="secondary"
            size="xs"
            icon="folder"
            loading={pickingApk}
            disabled={tracing || pickingApk}
            title={$t('traceGraph.filePicker.browseTitle')}
            on:click={pickLocalApkFile}
          >
            {$t('traceGraph.filePicker.browseBtn')}
          </Button>
          {#if apkPath && !tracing}
            <button type="button" class="icon-clear" title={$t('common.actions.clear')} on:click={() => (apkPath = '')}>
              <Icon name="x" size={12} />
            </button>
          {/if}
        </div>
      {:else if !tracing}
        <Button
          variant="ghost"
          size="xs"
          icon="folder"
          loading={pickingApk}
          disabled={pickingApk}
          title={$t('traceGraph.filePicker.browseTitle')}
          on:click={pickLocalApkFile}
        >
          {$t('traceGraph.filePicker.browseBtn')}
        </Button>
      {/if}

      {#if $activeRECase?.target_apk && !tracing}
        <Button
          variant="subtle"
          size="xs"
          icon="bookmark"
          title={$t('tools.deepTrace.useActiveCaseApkTitle', { name: $activeRECase.name || $activeRECase.package_name || '' })}
          on:click={applyActiveCaseAPK}
        >
          {$t('tools.deepTrace.useActiveCaseApkBtn')}
        </Button>
      {/if}

      <div class="options-spacer"></div>

      <label class="force-check" title={$t('tools.deepTrace.forceRefreshTooltip')}>
        <input type="checkbox" bind:checked={forceRefresh} disabled={tracing} />
        <span>{$t('tools.deepTrace.forceRefreshLabel')}</span>
      </label>

      {#if result && !tracing}
        <Button
          variant="ghost"
          size="xs"
          icon="terminal"
          active={showLiveConsole}
          on:click={() => (showLiveConsole = !showLiveConsole)}
        >
          {showLiveConsole ? $t('tools.deepTrace.liveConsole.hideConsole') : $t('tools.deepTrace.liveConsole.showConsole')}
        </Button>
      {/if}
    </div>

    {#if selectedFlow}
      <div class="flow-preview">
        <Badge variant="method" method={selectedFlow.method} size="xs" />
        {#if selectedFlow.status}
          <Badge variant="status" status={selectedFlow.status} size="xs" />
        {/if}
        <span class="preview-url mono truncate" title={clipText(selectedFlow.url || `${selectedFlow.host}${selectedFlow.path}`, 120)}>
          {selectedFlow.host}{selectedFlow.path}
        </span>
        {#if selectedFlow.latency_ms}
          <span class="preview-meta mono tabular-nums">{formatDuration(selectedFlow.latency_ms)}</span>
        {/if}
        {#if signHints.length > 0}
          <div class="sign-strip">
            <Icon name="key" size={12} />
            <span class="sign-label">{$t('tools.deepTrace.signParams')}</span>
            {#each signHints.slice(0, 3) as sh}
              <Badge variant="warning" size="xs" mono>{sh.param_name}</Badge>
            {/each}
          </div>
        {/if}
      </div>
    {/if}

    {#if breakthroughContext}
      <div class="bt-ctx-banner">
        <div class="bt-ctx-head">
          <span class="bt-ctx-title">
            <Icon name="sparkles" size={12} />
            <span>{$t('traceGraph.breakthrough.bannerTitle')}</span>
          </span>
          {#if breakthroughContext.host || breakthroughContext.path}
            <span class="bt-ctx-endpoint mono truncate">
              {breakthroughContext.method ? `${breakthroughContext.method} ` : ''}{breakthroughContext.host}{breakthroughContext.path}
            </span>
          {/if}
          {#if breakthroughContext.goal}
            <span class="bt-ctx-goal truncate" title={clipText(breakthroughContext.goal, 140)}>{breakthroughContext.goal}</span>
          {/if}
          <button type="button" class="bt-ctx-clear" on:click={clearBreakthroughContext}>
            <Icon name="x" size={11} />
            <span>{$t('traceGraph.breakthrough.dismiss')}</span>
          </button>
        </div>
        <div class="bt-ctx-groups">
          {#if breakthroughContext.signParams.length > 0}
            <div class="bt-ctx-group">
              <span class="bt-ctx-lbl">{$t('traceGraph.breakthrough.signParams')}</span>
              {#each breakthroughContext.signParams as sp}
                <button
                  type="button"
                  class="bt-chip warn mono"
                  title={$t('traceGraph.breakthrough.applyKeywordTitle', { term: sp })}
                  on:click={() => applyBreakthroughHint(sp)}
                >
                  {sp}
                </button>
              {/each}
            </div>
          {/if}
          {#if breakthroughContext.searchKeywords.length > 0}
            <div class="bt-ctx-group">
              <span class="bt-ctx-lbl">{$t('traceGraph.breakthrough.keywords')}</span>
              {#each breakthroughContext.searchKeywords as kw}
                <button
                  type="button"
                  class="bt-chip accent mono"
                  title={$t('traceGraph.breakthrough.applyKeywordTitle', { term: kw })}
                  on:click={() => applyBreakthroughHint(kw)}
                >
                  {kw}
                </button>
              {/each}
            </div>
          {/if}
          {#if breakthroughContext.targetHints.length > 0}
            <div class="bt-ctx-group">
              <span class="bt-ctx-lbl">{$t('traceGraph.breakthrough.targetHints')}</span>
              {#each breakthroughContext.targetHints as th}
                <button
                  type="button"
                  class="bt-chip info mono"
                  title={$t('traceGraph.breakthrough.openTargetHintTitle', { hint: th })}
                  on:click={() => (result ? applyBreakthroughHint(th, 'java') : openItemInStaticRE({ isNative: false, query: th }))}
                >
                  {th}
                </button>
              {/each}
            </div>
          {/if}
          {#if breakthroughContext.nativeHints.length > 0}
            <div class="bt-ctx-group">
              <span class="bt-ctx-lbl">{$t('traceGraph.breakthrough.nativeHints')}</span>
              {#each breakthroughContext.nativeHints as nh}
                <button
                  type="button"
                  class="bt-chip danger mono"
                  title={$t('traceGraph.breakthrough.openNativeHintTitle', { hint: nh })}
                  on:click={() =>
                    result
                      ? applyBreakthroughHint(nh, 'native')
                      : openItemInStaticRE({ isNative: true, soFile: nh.endsWith('.so') ? nh : '', query: nh })}
                >
                  {nh}
                </button>
              {/each}
            </div>
          {/if}
        </div>
      </div>
    {/if}
  </section>

  <!-- Real-Time Multi-Stage Progress & Streaming Console -->
  {#if showProgressCard}
    <section class="progress-panel" class:is-error={traceStatus === 'error'} class:is-cancelled={traceStatus === 'cancelled'}>
      <div class="progress-head">
        <div class="progress-title-row">
          {#if tracing}
            <span class="spin-wrap"><Icon name="refresh" size={15} /></span>
            <Badge variant="accent" size="xs" dot pulse>{$t('tools.deepTrace.statusBadge.running')}</Badge>
          {:else if traceStatus === 'done'}
            <Badge variant="success" size="xs" dot>{$t('tools.deepTrace.statusBadge.done')}</Badge>
          {:else if traceStatus === 'cancelled'}
            <Badge variant="warning" size="xs" dot>{$t('tools.deepTrace.statusBadge.cancelled')}</Badge>
          {:else}
            <Badge variant="danger" size="xs" dot>{$t('tools.deepTrace.statusBadge.error')}</Badge>
          {/if}

          <span class="stage-counter mono tabular-nums">
            {$t('tools.deepTrace.stageProgress', { current: Math.min(stageIndex || 1, totalStages), total: totalStages })}
          </span>
          {#if currentStage && currentStage !== 'done'}
            <span class="current-stage-name">{stageLabel(currentStage, $t)}</span>
          {/if}
          {#if currentDetail}
            <span class="current-detail truncate" title={clipText(currentDetail, 120)}>{currentDetail}</span>
          {/if}
        </div>

        <div class="progress-right">
          <span class="elapsed-pill mono tabular-nums" title={$t('tools.deepTrace.elapsedLabel')}>
            <Icon name="clock" size={12} />
            <span>{formatElapsedClock(elapsedMs)}</span>
          </span>
          <span class="pct-readout mono tabular-nums">{percent}%</span>
        </div>
      </div>

      <div class="progress-track" role="progressbar" aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
        <div
          class="progress-fill"
          class:animated={tracing}
          class:done={traceStatus === 'done'}
          class:cancelled={traceStatus === 'cancelled'}
          class:error={traceStatus === 'error'}
          style="width: {percent}%;"
        ></div>
      </div>

      <div class="stepper-grid">
        {#each stages as st (st.stage)}
          {@const durLabel = stageDisplayDuration(st, nowTick)}
          <div
            class="stepper-node s-{st.status}"
            title={clipText(`${stageLabel(st.stage, $t)} — ${stepStatusLabel(st.status, $t)}${st.detail ? `: ${st.detail}` : ''}`, 120)}
          >
            <div class="node-top">
              <span class="node-icon" class:spinning={st.status === 'running'}>
                <Icon name={stepStatusIcon(st.status)} size={13} />
              </span>
              <span class="node-label truncate">{stageLabel(st.stage, $t)}</span>
            </div>
            <div class="node-sub mono tabular-nums">
              {durLabel || stepStatusLabel(st.status, $t)}
            </div>
          </div>
        {/each}
      </div>

      {#if !result}
        <div class="live-hits-bar">
          <div class="live-hit">
            <span class="hit-k">{$t('tools.deepTrace.metrics.dexStrings')}</span>
            <span class="hit-v mono tabular-nums success">{liveCounts.dex_matches}</span>
          </div>
          <div class="live-hit">
            <span class="hit-k">{$t('tools.deepTrace.metrics.javaRefs')}</span>
            <span class="hit-v mono tabular-nums">{liveCounts.java_matches}</span>
          </div>
          <div class="live-hit">
            <span class="hit-k">{$t('tools.deepTrace.metrics.nativeSo')}</span>
            <span class="hit-v mono tabular-nums">{liveCounts.native_matches}</span>
          </div>
          <div class="live-hit">
            <span class="hit-k">{$t('tools.deepTrace.metrics.callEdges')}</span>
            <span class="hit-v mono tabular-nums accent">{liveCounts.graph_edges}</span>
          </div>

          {#if traceStatus === 'cancelled'}
            <span class="state-banner warn">{$t('tools.deepTrace.cancelledBanner')}</span>
          {:else if traceStatus === 'error' && traceError}
            <span class="state-banner err truncate" title={clipText(traceError, 120)}>
              {$t('tools.deepTrace.errorBanner', { error: traceError })}
            </span>
          {/if}
        </div>
      {/if}

      <div class="console-box">
        <div class="console-head">
          <div class="console-title">
            <Icon name="terminal" size={12} />
            <span>{$t('tools.deepTrace.liveConsole.title')}</span>
            <span class="console-count mono tabular-nums">({traceLogs.length})</span>
          </div>
          <div class="console-actions">
            <Button variant="ghost" size="xs" icon="copy" disabled={traceLogs.length === 0} on:click={copyConsoleLogs}>
              {$t('tools.deepTrace.copyLog')}
            </Button>
            <Button variant="ghost" size="xs" icon="trash" disabled={traceLogs.length === 0} on:click={clearConsoleLogs}>
              {$t('tools.deepTrace.liveConsole.clearLog')}
            </Button>
          </div>
        </div>
        <div class="log-stream mono" bind:this={consoleEl}>
          {#if traceLogs.length === 0}
            <div class="log-empty">{$t('tools.deepTrace.liveConsole.empty')}</div>
          {:else}
            {#each traceLogs as entry}
              <div class="log-line s-{entry.status}">
                <span class="log-time tabular-nums">[{formatElapsedClock(entry.elapsed_ms)}]</span>
                <span class="log-stage">[{stageLabel(entry.stage, $t)}]</span>
                <span class="log-msg">{entry.detail}</span>
              </div>
            {/each}
          {/if}
        </div>
      </div>
    </section>
  {/if}

  <!-- Trace Results -->
  {#if result}
    <!-- Metrics Summary Strip -->
    <section class="metrics-strip">
      <div class="metric-card">
        <span class="metric-label">{$t('tools.deepTrace.metrics.pipeline')}</span>
        <span class="metric-val mono tabular-nums">{okStepsCount}/{result.steps?.length || 0}</span>
      </div>
      <div class="metric-card">
        <span class="metric-label">{$t('tools.deepTrace.metrics.callEdges')}</span>
        <span class="metric-val mono tabular-nums accent">{report?.graph?.edges?.length ?? result.call_graph?.length ?? 0}</span>
      </div>
      <div class="metric-card">
        <span class="metric-label">{$t('tools.deepTrace.metrics.dexStrings')}</span>
        <span class="metric-val mono tabular-nums success">{totalDexEvidenceCount}</span>
      </div>
      <div class="metric-card">
        <span class="metric-label">{$t('tools.deepTrace.metrics.javaRefs')}</span>
        <span class="metric-val mono tabular-nums">{result.java_trace?.length || 0}</span>
      </div>
      <div class="metric-card">
        <span class="metric-label">{$t('tools.deepTrace.metrics.nativeSo')}</span>
        <span class="metric-val mono tabular-nums">{result.native_trace?.length || 0}</span>
      </div>
      {#if elapsedMs > 0}
        <div class="metric-card">
          <span class="metric-label">{$t('tools.deepTrace.elapsedLabel')}</span>
          <span class="metric-val mono tabular-nums">{formatElapsedClock(elapsedMs)}</span>
        </div>
      {/if}
      <div class="tools-used">
        <span class="metric-label">{$t('tools.deepTrace.metrics.engines')}</span>
        <div class="tool-pills">
          {#if result.tools_used?.length}
            {#each result.tools_used as tool}
              <Badge variant="info" size="xs" mono>{tool}</Badge>
            {/each}
          {:else}
            <Badge variant="neutral" size="xs" mono>{$t('tools.deepTrace.metrics.pureGo')}</Badge>
          {/if}
        </div>
      </div>
    </section>

    <!-- Tabs & Inline Filter Bar -->
    <div class="tabs-bar">
      <div class="tabs-list" role="tablist">
        {#each tabs as tab (tab.id)}
          <button
            type="button"
            role="tab"
            aria-selected={activeView === tab.id}
            class="tab-btn"
            class:active={activeView === tab.id}
            on:click={() => (activeView = tab.id)}
          >
            <Icon name={tab.icon} size={13} />
            <span>{tab.label}</span>
            {#if tab.count !== null}
              <span class="tab-count mono tabular-nums">{tab.count}</span>
            {/if}
          </button>
        {/each}
      </div>

      {#if activeView === 'dex' || activeView === 'java' || activeView === 'native'}
        <div class="filter-box">
          <Icon name="search" size={13} />
          <input
            type="text"
            class="filter-input"
            bind:value={filterQuery}
            placeholder={$t('tools.deepTrace.filterPlaceholder')}
          />
          {#if filterQuery}
            <button type="button" class="filter-clear" on:click={() => (filterQuery = '')} title={$t('tools.deepTrace.clearFilterTitle')}>
              <Icon name="x" size={12} />
            </button>
          {/if}
        </div>
      {/if}
    </div>

    <!-- Main Result Viewport -->
    <div class="trace-body" class:graph-body={activeView === 'graph'}>
      <!-- ==================== FLAGSHIP REPORT TAB ==================== -->
      {#if activeView === 'report' && report}
        <div class="report-layout">
          <!-- 1. Executive Intelligence Header Card -->
          <section class="exec-card cap-card">
            <div class="exec-top">
              <div class="gauge-wrap" title={$t('tools.deepTrace.report.confidenceLabel')}>
                <svg viewBox="0 0 60 60" class="gauge-svg">
                  <circle cx="30" cy="30" r="24" class="gauge-bg" />
                  <circle
                    cx="30"
                    cy="30"
                    r="24"
                    class="gauge-fg"
                    style="stroke: {confidenceColorVar(report.confidence)}; stroke-dasharray: {gaugeCircumference}; stroke-dashoffset: {gaugeDashOffset};"
                  />
                </svg>
                <div class="gauge-center">
                  <span class="gauge-num mono tabular-nums">{confidenceScore}</span>
                  <span class="gauge-den mono">/100</span>
                </div>
              </div>

              <div class="exec-main">
                <div class="exec-head-row">
                  <Badge variant={confidenceVariant(report.confidence)} size="sm" dot>
                    {$t(`tools.deepTrace.report.confidence.${report.confidence || 'low'}`)}
                  </Badge>
                  <span class="exec-pkg mono">{result.package || packageName}</span>
                  <div class="exec-exports">
                    <Button variant="primary" size="xs" icon="zap" on:click={hookTraceInFrida}>
                      {$t('tools.deepTrace.report.hookInFrida')}
                    </Button>
                    <Button variant="secondary" size="xs" icon="cpu" on:click={() => emulateTraceInRELab()}>
                      {$t('tools.deepTrace.report.emulateInRELab')}
                    </Button>
                    <Button variant="secondary" size="xs" icon="shield" on:click={() => scanProtectionInRELab()}>
                      {$t('tools.deepTrace.report.scanProtection')}
                    </Button>
                    <Button variant="subtle" size="xs" icon="bookmark" on:click={pinTraceResultToNotes}>
                      {$t('tools.deepTrace.report.pinToNotes')}
                    </Button>
                    <Button variant="secondary" size="xs" icon="copy" on:click={copyMarkdownReport}>
                      {$t('tools.deepTrace.report.copyMarkdown')}
                    </Button>
                    <Button variant="secondary" size="xs" icon="download" on:click={downloadMarkdownReport}>
                      {$t('tools.deepTrace.report.downloadMd')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="git-branch"
                      loading={loadingMermaid}
                      title={$t('traceGraph.mermaid.exportTitle')}
                      on:click={exportMermaidDiagram}
                    >
                      {$t('traceGraph.mermaid.exportBtn')}
                    </Button>
                    <Button variant="ghost" size="xs" icon="code" on:click={downloadJsonReport}>
                      {$t('tools.deepTrace.report.downloadJson')}
                    </Button>
                  </div>
                </div>

                {#if report.executive_summary}
                  <p class="exec-summary">{report.executive_summary}</p>
                {/if}

                {#if report.highlights?.length > 0}
                  <div class="chip-wrap">
                    {#each report.highlights as hl}
                      <span class="highlight-chip">
                        <Icon name="sparkles" size={11} />
                        <span>{hl}</span>
                      </span>
                    {/each}
                  </div>
                {/if}

                {#if report.confidence_reasons?.length > 0}
                  <div class="reasons-row">
                    {#each report.confidence_reasons as reason}
                      <span class="reason-pill">
                        <Icon name="check" size={10} />
                        <span>{reason}</span>
                      </span>
                    {/each}
                  </div>
                {/if}
              </div>
            </div>
          </section>

          <!-- 2. Request Origin Chain -->
          <section class="report-section">
            <div class="section-title-block">
              <h3>{$t('tools.deepTrace.report.originTitle')}</h3>
              <p>{$t('tools.deepTrace.report.originSubtitle')}</p>
            </div>

            {#if report.origin_chain?.length > 0}
              <div class="origin-timeline">
                {#each report.origin_chain as hop, i (hop.step + '-' + i)}
                  <div class="origin-hop">
                    <div class="hop-rail">
                      <span class="hop-num mono tabular-nums">{String(hop.step || i + 1).padStart(2, '0')}</span>
                      {#if i < report.origin_chain.length - 1}
                        <span class="hop-connector"></span>
                      {/if}
                    </div>
                    <div class="hop-card cap-card">
                      <div class="hop-head">
                        <Badge variant={layerVariant(hop.layer)} size="xs">{layerLabel(hop.layer, $t)}</Badge>
                        <span class="hop-title">{hop.title}</span>
                        {#if hop.module}
                          <span class="hop-module mono">{hop.module}</span>
                        {/if}
                        <span class="hop-spacer"></span>
                        <Badge variant={confidenceVariant(hop.confidence)} size="xs">
                          {$t(`tools.deepTrace.report.confidence.${hop.confidence || 'low'}`)}
                        </Badge>
                      </div>
                      {#if hop.symbol}
                        <div class="hop-symbol-row">
                          <button
                            type="button"
                            class="symbol-link mono"
                            on:click={() =>
                              jumpToEvidence(
                                hop.layer === 'native' ? 'native' : result.java_trace?.length ? 'java' : 'dex',
                                hop.symbol.split('.').pop()?.replace(/\(\)$/, '') || hop.symbol
                              )}
                          >
                            {hop.symbol}
                          </button>
                          {#if hop.file}
                            <span class="hop-file mono truncate" title={clipText(hop.file, 120)}>{hop.file}</span>
                          {/if}
                        </div>
                      {/if}
                      {#if hop.detail}
                        <div class="hop-detail">{hop.detail}</div>
                      {/if}
                      {#if hop.evidence}
                        <div class="hop-evidence mono">{hop.evidence}</div>
                      {/if}
                      <div class="hop-actions">
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="zap"
                          on:click={() =>
                            hookItemInFrida({
                              isNative: hop.layer === 'native',
                              soFile: hop.layer === 'native' ? (hop.file || hop.module || '') : '',
                              symbol: hop.symbol || hop.title || '',
                              title: `Origin · ${hop.title || hop.symbol || 'hop'}`,
                              reason: hop.detail || hop.evidence || '',
                            })}
                        >
                          {$t('traceGraph.handoffs.hookInFrida')}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          icon={hop.layer === 'native' ? 'cpu' : 'code'}
                          on:click={() =>
                            openItemInStaticRE({
                              isNative: hop.layer === 'native',
                              soFile: hop.layer === 'native' ? (hop.file || hop.module || '') : '',
                              query: hop.symbol || hop.module || hop.title || '',
                            })}
                        >
                          {$t('traceGraph.handoffs.openStaticRE')}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="layers"
                          disabled={pinningBlackboard}
                          on:click={() =>
                            pinItemTo3DBlackboard({
                              title: `Origin · ${hop.title || hop.symbol || 'hop'}`,
                              value: hop.symbol || hop.title || '',
                              detail: [hop.file, hop.detail, hop.evidence].filter(Boolean).join('\n'),
                              kind: hop.layer === 'http' ? 'endpoint' : 'symbol',
                              phase: hop.layer === 'http' ? 'traffic' : 'static',
                            })}
                        >
                          {$t('traceGraph.handoffs.pinBlackboard')}
                        </Button>
                      </div>
                    </div>
                  </div>
                {/each}
              </div>
            {:else}
              <EmptyState icon="git-branch" title={$t('tools.deepTrace.report.originEmpty')} compact />
            {/if}
          </section>

          <!-- 3. Involved Modules Matrix -->
          <section class="report-section">
            <div class="section-title-block">
              <h3>{$t('tools.deepTrace.report.modulesTitle')}</h3>
              <p>{$t('tools.deepTrace.report.modulesSubtitle')}</p>
            </div>

            {#if report.modules?.length > 0}
              <div class="modules-grid">
                {#each report.modules as mod (mod.id)}
                  <div class="module-card cap-card">
                    <div class="mod-head">
                      <Badge variant={layerVariant(mod.layer)} size="xs">{layerLabel(mod.layer, $t)}</Badge>
                      <span class="mod-name mono truncate" title={clipText(mod.name, 100)}>{mod.name}</span>
                      <Badge variant={confidenceVariant(mod.confidence)} size="xs" dot />
                    </div>
                    {#if mod.role}
                      <div class="mod-role">{mod.role}</div>
                    {/if}
                    <div class="mod-stats mono tabular-nums">
                      {#if mod.class_count > 0}
                        <span>{$t('tools.deepTrace.report.moduleClasses', { count: mod.class_count })}</span>
                      {/if}
                      {#if mod.method_count > 0}
                        <span>{$t('tools.deepTrace.report.moduleMethods', { count: mod.method_count })}</span>
                      {/if}
                      {#if mod.native_libs?.length > 0}
                        <span>{mod.native_libs.length} SO</span>
                      {/if}
                      <span class="mod-ev">{$t('tools.deepTrace.report.moduleEvidence', { count: mod.evidence_count })}</span>
                    </div>

                    {#if mod.key_symbols?.length > 0 || mod.native_libs?.length > 0}
                      <div class="chip-wrap">
                        {#each (mod.key_symbols || []).slice(0, 4) as sym}
                          <span class="mono-chip">{sym}</span>
                        {/each}
                        {#each (mod.native_libs || []).slice(0, 3) as lib}
                          <Badge variant="danger" size="xs" mono>{lib}</Badge>
                        {/each}
                      </div>
                    {/if}

                    <div class="mod-actions">
                      <Button variant="ghost" size="xs" icon="git-branch" on:click={() => focusModuleInGraph(mod)}>
                        {$t('tools.deepTrace.report.viewInGraph')}
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="filter"
                        on:click={() =>
                          jumpToEvidence(
                            mod.layer === 'native' ? 'native' : result.java_trace?.length ? 'java' : 'dex',
                            mod.package_prefix || mod.name
                          )}
                      >
                        {$t('tools.deepTrace.report.filterEvidence')}
                      </Button>
                      <Button variant="ghost" size="xs" icon="zap" on:click={() => hookModuleInFrida(mod)}>
                        {$t('tools.deepTrace.report.hookModule')}
                      </Button>
                    </div>
                  </div>
                {/each}
              </div>
            {:else}
              <EmptyState icon="layers" title={$t('tools.deepTrace.report.modulesEmpty')} compact />
            {/if}
          </section>

          <!-- 4. Parameter & Sign Provenance -->
          <section class="report-section">
            <div class="section-title-block">
              <h3>{$t('tools.deepTrace.report.paramsTitle')}</h3>
              <p>{$t('tools.deepTrace.report.paramsSubtitle')}</p>
            </div>

            {#if report.param_provenance?.length > 0}
              <div class="prov-table cap-card">
                <div class="prov-thead">
                  <span>{$t('tools.deepTrace.report.colParam')}</span>
                  <span>{$t('tools.deepTrace.report.colLocation')}</span>
                  <span>{$t('tools.deepTrace.report.colRole')}</span>
                  <span>{$t('tools.deepTrace.report.colSample')}</span>
                  <span class="align-right">{$t('tools.deepTrace.report.colHits')}</span>
                </div>
                {#each report.param_provenance as pp (pp.location + ':' + pp.name)}
                  {@const pKey = `${pp.location}:${pp.name}`}
                  {@const isOpen = expandedParams.has(pKey)}
                  <div class="prov-row-group">
                    <div class="prov-row">
                      <button type="button" class="prov-name prov-expand-btn mono" on:click={() => toggleParamExpand(pKey)}>
                        <Icon name={isOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                        <span class="truncate">{pp.name}</span>
                      </button>
                      <span><Badge variant="neutral" size="xs">{locationLabel(pp.location, $t)}</Badge></span>
                      <span><Badge variant={roleVariant(pp.role)} size="xs">{roleLabel(pp.role, $t)}</Badge></span>
                      <div class="prov-sample-cell">
                        <span class="prov-sample mono truncate" title={clipText(pp.sample_value, 100)}>{pp.sample_value || '—'}</span>
                        {#if pp.sample_value}
                          <button
                            type="button"
                            class="prov-crypto-btn"
                            title={$t('traceGraph.handoffs.identifyCryptoTitle', { val: clipText(pp.sample_value, 48) })}
                            on:click={() => identifyValueInCryptoLab(pp.sample_value)}
                          >
                            <Icon name="key" size={11} />
                            <span>{$t('traceGraph.handoffs.identifyCrypto')}</span>
                          </button>
                        {/if}
                      </div>
                      <button type="button" class="prov-hits-btn align-right" on:click={() => toggleParamExpand(pKey)}>
                        <Badge variant={pp.hit_count > 0 ? 'success' : 'neutral'} size="xs" mono>{pp.hit_count}</Badge>
                      </button>
                    </div>

                    {#if isOpen}
                      <div class="prov-refs">
                        {#if pp.references?.length > 0}
                          {#each pp.references as ref}
                            <div class="prov-ref-item">
                              <div class="prov-ref-head">
                                <Badge variant={sourceVariant(ref.source)} size="xs">{sourceLabel(ref.source, $t)}</Badge>
                                <span class="prov-ref-sym mono">{ref.symbol}</span>
                                {#if ref.file}
                                  <span class="prov-ref-file mono truncate">{ref.file}</span>
                                {/if}
                                <button
                                  type="button"
                                  class="mini-copy"
                                  title={$t('common.actions.copy')}
                                  on:click={() => copyToClipboard(ref.snippet || ref.symbol, translate('tools.deepTrace.toast.symbolCopied'))}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                              </div>
                              {#if ref.snippet}
                                <pre class="prov-ref-snip mono">{ref.snippet}</pre>
                              {/if}
                            </div>
                          {/each}
                        {:else}
                          <div class="prov-no-refs">{$t('tools.deepTrace.report.noRefsYet')}</div>
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/each}
              </div>
            {:else}
              <EmptyState icon="key" title={$t('tools.deepTrace.report.paramsEmpty')} compact />
            {/if}
          </section>

          <!-- 5. Request Anatomy & Security Posture Strip -->
          <section class="two-col-grid">
            {#if report.request_anatomy}
              {@const ra = report.request_anatomy}
              <div class="posture-card cap-card">
                <div class="card-head-title">
                  <Icon name="globe" size={14} />
                  <span>{$t('tools.deepTrace.report.anatomyTitle')}</span>
                </div>
                <div class="anatomy-url-bar">
                  <Badge variant="method" method={ra.method} size="xs" />
                  {#if ra.status}
                    <Badge variant="status" status={ra.status} size="xs" />
                  {/if}
                  <span class="mono truncate" title={clipText(`${ra.scheme}://${ra.host}${ra.path}`, 120)}>
                    {ra.scheme ? `${ra.scheme}://` : ''}{ra.host}{ra.path}
                  </span>
                </div>
                <div class="kv-grid-3">
                  <div class="kv-box">
                    <span class="kv-k">{$t('tools.deepTrace.report.reqSize')}</span>
                    <span class="kv-v mono tabular-nums">{formatBytes(ra.req_body_size)}</span>
                  </div>
                  <div class="kv-box">
                    <span class="kv-k">{$t('tools.deepTrace.report.respSize')}</span>
                    <span class="kv-v mono tabular-nums">{formatBytes(ra.resp_body_size)}</span>
                  </div>
                  <div class="kv-box">
                    <span class="kv-k">{$t('tools.deepTrace.report.contentType')}</span>
                    <span class="kv-v mono truncate" title={clipText(ra.content_type || '—', 80)}>{ra.content_type || '—'}</span>
                  </div>
                </div>

                {#if ra.query_params?.length > 0}
                  <div class="sub-block">
                    <div class="sub-k">{$t('tools.deepTrace.report.queryParamsLabel', { count: ra.query_params.length })}</div>
                    <div class="chip-wrap">
                      {#each ra.query_params as qp}
                        <Badge variant={qp.is_sign_param ? 'warning' : 'neutral'} size="xs" mono>
                          {qp.name}={clipText(qp.sample_value, 18)}
                        </Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if ra.key_headers?.length > 0}
                  <div class="sub-block">
                    <div class="sub-k">{$t('tools.deepTrace.report.keyHeadersLabel', { count: ra.key_headers.length })}</div>
                    <div class="chip-wrap">
                      {#each ra.key_headers as kh}
                        <Badge variant={kh.is_sign_param ? 'danger' : 'info'} size="xs" mono>
                          {kh.name}: {clipText(kh.sample_value, 22)}
                        </Badge>
                      {/each}
                    </div>
                  </div>
                {/if}
              </div>
            {/if}

            {#if report.security_posture}
              {@const sp = report.security_posture}
              <div class="posture-card cap-card">
                <div class="card-head-title">
                  <Icon name="shield" size={14} />
                  <span>{$t('tools.deepTrace.report.postureTitle')}</span>
                </div>
                <div class="chip-wrap">
                  <Badge variant="neutral" size="xs" mono>SDK {sp.min_sdk || '?'}–{sp.target_sdk || '?'}</Badge>
                  <Badge variant="accent" size="xs" mono>{sp.dex_count} DEX</Badge>
                  <Badge variant="purple" size="xs" mono>{sp.native_lib_count} SO</Badge>
                  <Badge variant="neutral" size="xs" mono>{sp.permissions_count} perms</Badge>
                  <Badge variant={obfuscationVariant(sp.obfuscation_hint)} size="xs">
                    {$t('tools.deepTrace.report.obfuscation')}: {obfuscationLabel(sp.obfuscation_hint, $t)}
                  </Badge>
                  <Badge variant={sp.has_ns_config ? 'warning' : 'neutral'} size="xs">
                    {sp.has_ns_config ? $t('tools.deepTrace.report.nsConfigPresent') : $t('tools.deepTrace.report.nsConfigAbsent')}
                  </Badge>
                </div>

                {#if sp.network_stack?.length > 0}
                  <div class="sub-block">
                    <div class="sub-k">{$t('tools.deepTrace.report.networkStack')}</div>
                    <div class="chip-wrap">
                      {#each sp.network_stack as ns}
                        <Badge variant="info" size="xs" mono>{ns}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if sp.crypto_indicators?.length > 0}
                  <div class="sub-block">
                    <div class="sub-k">{$t('tools.deepTrace.report.cryptoIndicators')}</div>
                    <div class="chip-wrap">
                      {#each sp.crypto_indicators as ci}
                        <Badge variant="warning" size="xs" mono>{ci}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if sp.notes?.length > 0}
                  <div class="sub-block">
                    <div class="sub-k">{$t('tools.deepTrace.report.securityNotes')}</div>
                    <ul class="notes-list">
                      {#each sp.notes as note}
                        <li>{note}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}
              </div>
            {/if}
          </section>
        </div>

      <!-- ==================== INTERACTIVE VISUAL GRAPH TAB ==================== -->
      {:else if activeView === 'graph'}
        <div class="graph-workspace">
          <div class="graph-canvas-wrap">
            <TraceGraph
              graph={report?.graph || null}
              modules={report?.modules || []}
              callGraph={result.call_graph || []}
              bind:selectedNodeId={selectedGraphNodeId}
              bind:perspective={graphPerspective}
              on:selectNode={handleSelectGraphNode}
            />
          </div>

          <aside class="node-inspector cap-card">
            <div class="insp-head">
              <div class="insp-title">
                <Icon name="radar" size={13} />
                <span>{$t('tools.deepTrace.graphInspector.title')}</span>
              </div>
              {#if selectedGraphNode}
                <button
                  type="button"
                  class="icon-clear"
                  title={$t('tools.deepTrace.graphInspector.closeTitle')}
                  on:click={() => {
                    selectedGraphNode = null
                    selectedGraphNodeId = ''
                  }}
                >
                  <Icon name="x" size={13} />
                </button>
              {/if}
            </div>

            {#if selectedGraphNode}
              <div class="insp-body">
                <div class="insp-badges">
                  <Badge variant={layerVariant(selectedGraphNode.layer)} size="xs">
                    {layerLabel(selectedGraphNode.layer, $t)}
                  </Badge>
                  {#if selectedGraphNode.kind}
                    <Badge variant="neutral" size="xs" mono>{selectedGraphNode.kind}</Badge>
                  {/if}
                  {#if selectedGraphNode.confidence}
                    <Badge variant={confidenceVariant(selectedGraphNode.confidence)} size="xs">
                      {$t(`tools.deepTrace.report.confidence.${selectedGraphNode.confidence}`)}
                    </Badge>
                  {/if}
                </div>

                <div class="insp-symbol-box">
                  <div class="insp-label mono">{selectedGraphNode.label}</div>
                  {#if selectedGraphNode.sublabel}
                    <div class="insp-sublabel mono">{selectedGraphNode.sublabel}</div>
                  {/if}
                </div>

                {#if selectedGraphNode.file}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.file')}</div>
                    <div class="mono-chip">{selectedGraphNode.file}</div>
                  </div>
                {/if}

                {#if selectedGraphNode.isModule && selectedGraphNode.module}
                  {@const m = selectedGraphNode.module}
                  {#if m.role}
                    <div class="insp-block">
                      <div class="sub-k">{$t('tools.deepTrace.graphInspector.role')}</div>
                      <div class="insp-text">{m.role}</div>
                    </div>
                  {/if}
                  {#if m.key_symbols?.length > 0}
                    <div class="insp-block">
                      <div class="sub-k">{$t('tools.deepTrace.graphInspector.keySymbols')}</div>
                      <div class="chip-wrap">
                        {#each m.key_symbols as sym}
                          <span class="mono-chip">{sym}</span>
                        {/each}
                      </div>
                    </div>
                  {/if}
                  {#if m.native_libs?.length > 0}
                    <div class="insp-block">
                      <div class="sub-k">{$t('tools.deepTrace.graphInspector.nativeLibs')}</div>
                      <div class="chip-wrap">
                        {#each m.native_libs as lib}
                          <Badge variant="danger" size="xs" mono>{lib}</Badge>
                        {/each}
                      </div>
                    </div>
                  {/if}
                {/if}

                {#if selectedGraphNode.sequenceStep}
                  {@const seq = selectedGraphNode.sequenceStep}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.sequenceAction')}</div>
                    <div class="insp-text">
                      <strong class="mono">{seq.from}</strong> → <strong class="mono">{seq.to}</strong>
                    </div>
                    {#if seq.detail}
                      <div class="insp-text">{seq.detail}</div>
                    {/if}
                    {#if seq.evidence}
                      <div class="mono-chip">{seq.evidence}</div>
                    {/if}
                  </div>
                {/if}

                {#if selectedGraphNode.matched_terms?.length > 0}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.matchedTerms')}</div>
                    <div class="chip-wrap">
                      {#each selectedGraphNode.matched_terms as mt}
                        <Badge variant="accent" size="xs" mono>{mt}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if selectedGraphNode.details?.length > 0}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.details')}</div>
                    <ul class="notes-list mono">
                      {#each selectedGraphNode.details as d}
                        <li>{d}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}

                {#if selectedNodeCallers.length > 0}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.callers', { count: selectedNodeCallers.length })}</div>
                    <div class="neighbor-list">
                      {#each selectedNodeCallers as item}
                        <button type="button" class="neighbor-btn mono" on:click={() => jumpToNeighborNode(item.node.id)}>
                          <Badge variant={layerVariant(item.node.layer)} size="xs">{layerLabel(item.node.layer, $t)}</Badge>
                          <span class="truncate">{item.node.label}</span>
                        </button>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if selectedNodeCallees.length > 0}
                  <div class="insp-block">
                    <div class="sub-k">{$t('tools.deepTrace.graphInspector.callees', { count: selectedNodeCallees.length })}</div>
                    <div class="neighbor-list">
                      {#each selectedNodeCallees as item}
                        <button type="button" class="neighbor-btn mono" on:click={() => jumpToNeighborNode(item.node.id)}>
                          <Badge variant={layerVariant(item.node.layer)} size="xs">{layerLabel(item.node.layer, $t)}</Badge>
                          <span class="truncate">{item.node.label}</span>
                        </button>
                      {/each}
                    </div>
                  </div>
                {/if}

                <div class="insp-actions">
                  <Button
                    variant="primary"
                    size="xs"
                    icon="zap"
                    on:click={() => hookGraphNodeInFrida(selectedGraphNode)}
                  >
                    {$t('traceGraph.handoffs.hookInFrida')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon={selectedGraphNode.layer === 'native' ? 'cpu' : 'code'}
                    on:click={() => openGraphNodeInStaticRE(selectedGraphNode)}
                  >
                    {$t('traceGraph.handoffs.openStaticRE')}
                  </Button>
                  <Button
                    variant="subtle"
                    size="xs"
                    icon="layers"
                    disabled={pinningBlackboard}
                    on:click={() => pinGraphNodeToBlackboard(selectedGraphNode)}
                  >
                    {$t('traceGraph.handoffs.pinBlackboard')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="copy"
                    on:click={() =>
                      copyToClipboard(
                        `${selectedGraphNode.label}${selectedGraphNode.sublabel ? `.${selectedGraphNode.sublabel}` : ''}`,
                        translate('tools.deepTrace.toast.symbolCopied')
                      )}
                  >
                    {$t('tools.deepTrace.graphInspector.copySymbol')}
                  </Button>
                  <Button variant="ghost" size="xs" icon="database" on:click={() => jumpToEvidence('dex', selectedGraphNode.label)}>
                    {$t('tools.deepTrace.graphInspector.jumpDex')}
                  </Button>
                  {#if result.java_trace?.length > 0}
                    <Button variant="ghost" size="xs" icon="file-code" on:click={() => jumpToEvidence('java', selectedGraphNode.label)}>
                      {$t('tools.deepTrace.graphInspector.jumpJava')}
                    </Button>
                  {/if}
                  {#if result.native_trace?.length > 0}
                    <Button variant="ghost" size="xs" icon="cpu" on:click={() => jumpToEvidence('native', selectedGraphNode.label)}>
                      {$t('tools.deepTrace.graphInspector.jumpNative')}
                    </Button>
                  {/if}
                </div>
              </div>
            {:else}
              <EmptyState
                icon="git-branch"
                title={$t('tools.deepTrace.graphInspector.hintTitle')}
                description={$t('tools.deepTrace.graphInspector.hintDesc')}
                compact
              />
            {/if}
          </aside>
        </div>

      <!-- ==================== UPGRADED DEX & XREFS TAB ==================== -->
      {:else if activeView === 'dex'}
        <div class="dex-subbar">
          <button type="button" class="f-pill" class:active={dexSubView === 'all'} on:click={() => (dexSubView = 'all')}>
            {$t('tools.deepTrace.dexTabs.all')} ({filteredDexXRefs.length + filteredDex.length})
          </button>
          <button type="button" class="f-pill" class:active={dexSubView === 'xrefs'} on:click={() => (dexSubView = 'xrefs')}>
            {$t('tools.deepTrace.dexTabs.xrefs', { count: filteredDexXRefs.length })}
          </button>
          <button type="button" class="f-pill" class:active={dexSubView === 'strings'} on:click={() => (dexSubView = 'strings')}>
            {$t('tools.deepTrace.dexTabs.strings', { count: filteredDex.length })}
          </button>
        </div>

        <div class="cards-stack">
          {#if (dexSubView === 'all' || dexSubView === 'xrefs') && filteredDexXRefs.length > 0}
            <h3 class="section-heading">{$t('tools.deepTrace.dexTabs.xrefsHeading')} ({filteredDexXRefs.length})</h3>
            {#each filteredDexXRefs as xr}
              <div class="evidence-card cap-card">
                <div class="ev-header">
                  <div class="ev-meta">
                    <Badge variant={layerVariant(xr.category)} size="xs">{layerLabel(xr.category, $t)}</Badge>
                    <Badge variant="neutral" size="xs" mono>{xr.dex_file}</Badge>
                    {#if xr.is_native}
                      <Badge variant="danger" size="xs" mono>JNI Native</Badge>
                    {/if}
                  </div>
                  <div class="ev-actions">
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="zap"
                      on:click={() =>
                        hookItemInFrida({
                          isNative: false,
                          className: xr.class_name,
                          methodName: xr.method_name,
                          title: `DEX · ${xr.class_name.split('.').pop()}.${xr.method_name}`,
                          reason: `${xr.dex_file || 'DEX'} · ${(xr.matched_terms || []).join(', ')}`,
                        })}
                    >
                      {$t('traceGraph.handoffs.hookInFrida')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon={xr.is_native && xr.loads_library?.length ? 'cpu' : 'code'}
                      on:click={() =>
                        openItemInStaticRE({
                          isNative: Boolean(xr.is_native && xr.loads_library?.length),
                          className: xr.class_name,
                          methodName: xr.method_name,
                          soFile: xr.loads_library?.[0] || '',
                          query: xr.method_name || xr.class_name,
                        })}
                    >
                      {$t('traceGraph.handoffs.openStaticRE')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="layers"
                      disabled={pinningBlackboard}
                      on:click={() =>
                        pinItemTo3DBlackboard({
                          title: `DEX XRef · ${xr.class_name.split('.').pop()}.${xr.method_name}`,
                          value: `${xr.class_name}.${xr.method_name}${xr.descriptor || ''}`,
                          detail: [
                            xr.dex_file ? `DEX: ${xr.dex_file}` : '',
                            xr.matched_terms?.length ? `Terms: ${xr.matched_terms.join(', ')}` : '',
                            xr.loads_library?.length ? `Loads: ${xr.loads_library.join(', ')}` : '',
                          ]
                            .filter(Boolean)
                            .join('\n'),
                          kind: 'symbol',
                          phase: 'static',
                        })}
                    >
                      {$t('traceGraph.handoffs.pinBlackboard')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="copy"
                      on:click={() => copyToClipboard(`${xr.class_name}.${xr.method_name}${xr.descriptor || ''}`, translate('tools.deepTrace.toast.symbolCopied'))}
                    >
                      {$t('common.actions.copy')}
                    </Button>
                  </div>
                </div>
                <div class="xref-sig mono">
                  <span class="xref-class">{xr.class_name}</span>.<span class="xref-method">{xr.method_name}</span><span class="xref-desc">{xr.descriptor || '()'}</span>
                </div>

                {#if xr.matched_terms?.length > 0}
                  <div class="xref-row">
                    <span class="ctx-label">{$t('tools.deepTrace.dexTabs.matched')}</span>
                    <div class="chip-wrap">
                      {#each xr.matched_terms as term}
                        <Badge variant="accent" size="xs" mono>{term}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if xr.loads_library?.length > 0}
                  <div class="xref-row">
                    <span class="ctx-label">{$t('tools.deepTrace.dexTabs.loadsLib')}</span>
                    <div class="chip-wrap">
                      {#each xr.loads_library as lib}
                        <Badge variant="warning" size="xs" mono>{lib}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if xr.callers?.length > 0}
                  <div class="xref-row">
                    <span class="ctx-label">{$t('tools.deepTrace.dexTabs.callers')}</span>
                    <div class="chip-wrap">
                      {#each xr.callers.slice(0, 6) as c}
                        <span class="mono-chip">{c}</span>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if xr.callees?.length > 0}
                  <div class="xref-row">
                    <span class="ctx-label">{$t('tools.deepTrace.dexTabs.callees')}</span>
                    <div class="chip-wrap">
                      {#each xr.callees.slice(0, 8) as c}
                        <span class="mono-chip">{c}</span>
                      {/each}
                    </div>
                  </div>
                {/if}
              </div>
            {/each}
          {/if}

          {#if (dexSubView === 'all' || dexSubView === 'strings') && filteredDex.length > 0}
            <h3 class="section-heading">{$t('tools.deepTrace.dexTabs.stringsHeading')} ({filteredDex.length})</h3>
            {#each filteredDex as dm}
              <div class="evidence-card cap-card">
                <div class="ev-header">
                  <div class="ev-meta">
                    <Badge variant="success" size="xs" mono>{dm.dex_file}</Badge>
                    <span class="ev-offset mono tabular-nums">
                      {$t('tools.deepTrace.offsetLabel', { hex: Number(dm.offset || 0).toString(16), dec: dm.offset })}
                    </span>
                  </div>
                  <Button
                    variant="ghost"
                    size="xs"
                    icon="copy"
                    on:click={() => copyToClipboard(dm.string, translate('tools.deepTrace.toast.dexCopied'))}
                  >
                    {$t('common.actions.copy')}
                  </Button>
                </div>
                <div class="dex-value mono">{dm.string}</div>
                {#if dm.context?.length > 0}
                  <div class="dex-ctx-block">
                    <span class="ctx-label">{$t('tools.deepTrace.nearbyStrings')}</span>
                    <div class="chip-wrap">
                      {#each dm.context.slice(0, 6) as ctx}
                        <span class="mono-chip">{ctx}</span>
                      {/each}
                    </div>
                  </div>
                {/if}
              </div>
            {/each}
          {/if}

          {#if (dexSubView === 'all' && filteredDexXRefs.length === 0 && filteredDex.length === 0) || (dexSubView === 'xrefs' && filteredDexXRefs.length === 0) || (dexSubView === 'strings' && filteredDex.length === 0)}
            <EmptyState
              icon="database"
              title={filterQuery ? $t('tools.deepTrace.empty.dexFilteredTitle') : $t('tools.deepTrace.empty.dexTitle')}
              description={$t('tools.deepTrace.empty.dexDesc')}
              compact
            />
          {/if}
        </div>

      <!-- ==================== JAVA SOURCE TAB ==================== -->
      {:else if activeView === 'java'}
        {#if filteredJava.length > 0}
          <div class="cards-stack">
            {#each filteredJava as jr}
              <div class="evidence-card cap-card">
                <div class="ev-header">
                  <div class="ev-meta">
                    <Icon name="file-code" size={14} />
                    <span class="ref-file mono">{jr.file}<span class="ref-line">:{jr.line}</span></span>
                    {#if jr.calls_native}
                      <Badge variant="warning" size="xs" mono>JNI</Badge>
                    {/if}
                    {#if jr.annotation}
                      <Badge variant="success" size="xs" mono>{jr.annotation}</Badge>
                    {/if}
                    {#if jr.matched_term}
                      <Badge variant="accent" size="xs" mono>{jr.matched_term}</Badge>
                    {/if}
                  </div>
                  <div class="ev-actions">
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="zap"
                      on:click={() =>
                        hookItemInFrida({
                          isNative: false,
                          className: jr.class,
                          methodName: jr.method,
                          title: `Java · ${(jr.class || '').split('.').pop()}${jr.method ? `.${jr.method}` : ''}`,
                          reason: `${jr.file || ''}${jr.line ? `:${jr.line}` : ''}`,
                        })}
                    >
                      {$t('traceGraph.handoffs.hookInFrida')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="code"
                      on:click={() =>
                        openItemInStaticRE({
                          isNative: false,
                          className: jr.class,
                          methodName: jr.method,
                          query: jr.method || jr.class || jr.file,
                        })}
                    >
                      {$t('traceGraph.handoffs.openStaticRE')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="layers"
                      disabled={pinningBlackboard}
                      on:click={() =>
                        pinItemTo3DBlackboard({
                          title: `Java · ${(jr.class || '').split('.').pop()}${jr.method ? `.${jr.method}` : ''}`,
                          value: `${jr.class || ''}${jr.method ? `.${jr.method}()` : ''}`,
                          detail: [
                            jr.file ? `${jr.file}:${jr.line || ''}` : '',
                            jr.annotation || '',
                            jr.snippet ? jr.snippet.slice(0, 400) : '',
                          ]
                            .filter(Boolean)
                            .join('\n'),
                          kind: 'symbol',
                          phase: 'static',
                        })}
                    >
                      {$t('traceGraph.handoffs.pinBlackboard')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="copy"
                      on:click={() =>
                        copyToClipboard(jr.snippet || `${jr.class}.${jr.method}`, translate('tools.deepTrace.toast.javaCopied'))}
                    >
                      {$t('common.actions.copy')}
                    </Button>
                  </div>
                </div>
                <div class="ref-symbol mono">{jr.class}{jr.method ? `.${jr.method}()` : ''}</div>
                {#if jr.snippet}
                  <pre class="code-viewer mono">{jr.snippet}</pre>
                {/if}
                {#if jr.native_methods?.length > 0}
                  <div class="native-methods-row">
                    <span class="ctx-label">{$t('tools.deepTrace.declaredNativeMethods')}</span>
                    <div class="chip-wrap">
                      {#each jr.native_methods as nm}
                        <Badge variant="warning" size="xs" mono>{nm}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}
              </div>
            {/each}
          </div>
        {:else}
          <EmptyState
            icon="file-code"
            title={filterQuery ? $t('tools.deepTrace.empty.javaFilteredTitle') : $t('tools.deepTrace.empty.javaTitle')}
            description={$t('tools.deepTrace.empty.javaDesc')}
            compact
          />
        {/if}

      <!-- ==================== NATIVE SO TAB ==================== -->
      {:else if activeView === 'native'}
        {#if filteredNative.length > 0}
          <div class="cards-stack">
            {#each filteredNative as nr}
              <div class="evidence-card cap-card">
                <div class="ev-header">
                  <div class="ev-meta">
                    <Badge variant="danger" size="xs" mono>{nr.so_file}</Badge>
                    <span class="nr-func mono">{nr.function}</span>
                    {#if nr.address}
                      <Badge variant="neutral" size="xs" mono>{nr.address}</Badge>
                    {/if}
                  </div>
                  <div class="ev-actions">
                    <Button variant="secondary" size="xs" icon="zap" on:click={() => hookNativeRefInFrida(nr)}>
                      {$t('tools.deepTrace.report.hookModule')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="code"
                      on:click={() =>
                        openItemInStaticRE({
                          isNative: true,
                          soFile: nr.so_file,
                          query: nr.function || nr.so_file,
                        })}
                    >
                      {$t('traceGraph.handoffs.openStaticRE')}
                    </Button>
                    <Button variant="secondary" size="xs" icon="cpu" on:click={() => emulateTraceInRELab(nr)}>
                      {$t('tools.deepTrace.report.emulateNative')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="layers"
                      disabled={pinningBlackboard}
                      on:click={() =>
                        pinItemTo3DBlackboard({
                          title: `Native · ${(nr.so_file || '').split('/').pop()}!${nr.function}`,
                          value: `${nr.so_file} :: ${nr.function}${nr.address ? ` (${nr.address})` : ''}`,
                          detail: [
                            nr.calls?.length ? `Calls: ${nr.calls.slice(0, 8).join(', ')}` : '',
                            nr.strings?.length ? `Strings: ${nr.strings.slice(0, 6).join(', ')}` : '',
                          ]
                            .filter(Boolean)
                            .join('\n'),
                          kind: 'symbol',
                          phase: 'static',
                          artifactPath: nr.so_file || '',
                        })}
                    >
                      {$t('traceGraph.handoffs.pinBlackboard')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="copy"
                      on:click={() =>
                        copyToClipboard(`${nr.so_file} :: ${nr.function} (${nr.address || ''})`, translate('tools.deepTrace.toast.symbolCopied'))}
                    >
                      {$t('common.actions.copy')}
                    </Button>
                  </div>
                </div>

                {#if nr.calls?.length > 0}
                  <div class="nr-group">
                    <span class="ctx-label">{$t('tools.deepTrace.calledSymbols', { count: nr.calls.length })}</span>
                    <div class="chip-wrap">
                      {#each nr.calls as c}
                        <Badge variant="accent" size="xs" mono>{c}</Badge>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if nr.imports?.length > 0}
                  <div class="nr-group">
                    <span class="ctx-label">{$t('tools.deepTrace.imports', { count: nr.imports.length })}</span>
                    <div class="chip-wrap">
                      {#each nr.imports.slice(0, 12) as imp}
                        <span class="mono-chip">{imp}</span>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if nr.strings?.length > 0}
                  <div class="nr-group">
                    <span class="ctx-label">{$t('tools.deepTrace.strings', { count: nr.strings.length })}</span>
                    <pre class="code-viewer mono">{nr.strings.slice(0, 15).join('\n')}</pre>
                  </div>
                {/if}
              </div>
            {/each}
          </div>
        {:else}
          <EmptyState
            icon="cpu"
            title={filterQuery ? $t('tools.deepTrace.empty.nativeFilteredTitle') : $t('tools.deepTrace.empty.nativeTitle')}
            description={$t('tools.deepTrace.empty.nativeDesc')}
            compact
          />
        {/if}

      <!-- ==================== PIPELINE & APK TAB ==================== -->
      {:else if activeView === 'steps'}
        <div class="steps-layout">
          {#if result.steps?.length}
            <div class="section-block">
              <h3 class="section-heading">{$t('tools.deepTrace.executionTimeline')}</h3>
              <div class="timeline">
                {#each result.steps as step, idx}
                  <div class="timeline-card status-{step.status}">
                    <div class="timeline-icon s-{step.status}">
                      <Icon name={stepStatusIcon(step.status)} size={15} />
                    </div>
                    <div class="timeline-main">
                      <div class="timeline-top">
                        <span class="step-idx mono tabular-nums">{String(idx + 1).padStart(2, '0')}</span>
                        <span class="step-name mono">{step.name}</span>
                        <Badge variant={stepStatusVariant(step.status)} size="xs">{stepStatusLabel(step.status, $t)}</Badge>
                        <span class="step-dur mono tabular-nums">{formatDuration(step.duration_ms)}</span>
                      </div>
                      <div class="step-detail">{step.detail}</div>
                    </div>
                  </div>
                {/each}
              </div>
            </div>
          {/if}

          {#if result.apk_info}
            <div class="section-block">
              <h3 class="section-heading">{$t('tools.deepTrace.apkInspection')}</h3>
              <div class="apk-card cap-card">
                <div class="apk-header">
                  <div class="apk-title-row">
                    <span class="apk-icon"><Icon name="box" size={16} /></span>
                    <div>
                      <div class="apk-pkg mono">{result.apk_info.package || result.package}</div>
                      {#if result.apk_path}
                        <div
                          class="apk-path mono truncate"
                          class:privacy-blur-target={$privacyConfig.enabled}
                          title={clipText(maskTooltipPath(result.apk_path, $privacyConfig, { isDir: false }), 120)}
                        >{maskLocalPath(result.apk_path, $privacyConfig, { isDir: false })}</div>
                      {/if}
                    </div>
                  </div>
                  <div class="apk-badges">
                    <Badge variant="neutral" size="xs" mono>SDK {result.apk_info.min_sdk || '?'}–{result.apk_info.target_sdk || '?'}</Badge>
                    <Badge variant="accent" size="xs" mono>{result.apk_info.dex_count} DEX</Badge>
                    <Badge variant="purple" size="xs" mono>{result.apk_info.so_files?.length || 0} SO</Badge>
                    {#if result.apk_info.has_ns_config}
                      <Badge variant="warning" size="xs">network_security_config.xml</Badge>
                    {/if}
                  </div>
                </div>

                {#if result.apk_info.so_files?.length > 0}
                  <div class="apk-sub">
                    <div class="apk-sub-label">{$t('tools.deepTrace.nativeLibraries', { count: result.apk_info.so_files.length })}</div>
                    <div class="chip-wrap">
                      {#each result.apk_info.so_files as so}
                        {@const soBase = String(so || '').split('/').pop() || so}
                        <span class="so-chip-group">
                          <button
                            type="button"
                            class="so-chip-main mono"
                            title={$t('traceGraph.handoffs.soOpenStaticTitle', { so: soBase })}
                            on:click={() =>
                              openItemInStaticRE({
                                isNative: true,
                                soFile: so,
                                query: soBase,
                              })}
                          >
                            <Icon name="cpu" size={11} />
                            <span>{so}</span>
                          </button>
                          <button
                            type="button"
                            class="so-chip-hook"
                            title={$t('traceGraph.handoffs.soHookFridaTitle', { so: soBase })}
                            on:click={() =>
                              hookItemInFrida({
                                isNative: true,
                                soFile: soBase,
                                title: `Native · ${soBase}`,
                                reason: `APK library ${so}`,
                              })}
                          >
                            <Icon name="zap" size={11} />
                          </button>
                        </span>
                      {/each}
                    </div>
                  </div>
                {/if}

                {#if result.apk_info.permissions?.length > 0}
                  <div class="apk-sub">
                    <button type="button" class="collapse-toggle" on:click={() => (showPermissions = !showPermissions)}>
                      <Icon name={showPermissions ? 'chevron-down' : 'chevron-right'} size={13} />
                      <span>{$t('tools.deepTrace.permissions', { count: result.apk_info.permissions.length })}</span>
                    </button>
                    {#if showPermissions}
                      <div class="chip-wrap">
                        {#each result.apk_info.permissions as perm}
                          <span class="mono-chip">{perm}</span>
                        {/each}
                      </div>
                    {/if}
                  </div>
                {/if}

                {#if result.apk_info.activities?.length > 0}
                  <div class="apk-sub">
                    <button type="button" class="collapse-toggle" on:click={() => (showActivities = !showActivities)}>
                      <Icon name={showActivities ? 'chevron-down' : 'chevron-right'} size={13} />
                      <span>{$t('tools.deepTrace.activities', { count: result.apk_info.activities.length })}</span>
                    </button>
                    {#if showActivities}
                      <div class="chip-wrap">
                        {#each result.apk_info.activities as act}
                          <span class="mono-chip">{act}</span>
                        {/each}
                      </div>
                    {/if}
                  </div>
                {/if}
              </div>
            </div>
          {/if}

          {#if traceLogs.length > 0}
            <div class="section-block">
              <div class="section-head-row">
                <h3 class="section-heading">{$t('tools.deepTrace.traceLog')}</h3>
                <Button variant="ghost" size="xs" icon="copy" on:click={copyConsoleLogs}>
                  {$t('tools.deepTrace.copyLog')}
                </Button>
              </div>
              <div class="log-stream cap-card mono">
                {#each traceLogs as entry}
                  <div class="log-line s-{entry.status}">
                    <span class="log-time tabular-nums">[{formatElapsedClock(entry.elapsed_ms)}]</span>
                    <span class="log-stage">[{stageLabel(entry.stage, $t)}]</span>
                    <span class="log-msg">{entry.detail}</span>
                  </div>
                {/each}
              </div>
            </div>
          {/if}
        </div>

      <!-- ==================== MERMAID TAB ==================== -->
      {:else if activeView === 'mermaid'}
        <div class="doc-card cap-card">
          <div class="doc-toolbar">
            <span class="doc-title">{$t('tools.deepTrace.mermaidTitle')}</span>
            <div class="doc-toolbar-actions">
              {#if !result.mermaid}
                <Button
                  variant="secondary"
                  size="xs"
                  icon="refresh"
                  loading={loadingMermaid}
                  disabled={loadingMermaid}
                  on:click={fetchMermaidDiagram}
                >
                  {loadingMermaid ? $t('traceGraph.mermaid.fetching') : $t('traceGraph.mermaid.fetchBtn')}
                </Button>
              {/if}
              <Button
                variant="secondary"
                size="xs"
                icon="copy"
                loading={loadingMermaid}
                disabled={loadingMermaid}
                on:click={copyMermaidDiagram}
              >
                {$t('tools.deepTrace.copyMermaid')}
              </Button>
              <Button
                variant="primary"
                size="xs"
                icon="download"
                loading={loadingMermaid}
                disabled={loadingMermaid}
                title={$t('traceGraph.mermaid.exportTitle')}
                on:click={exportMermaidDiagram}
              >
                {$t('traceGraph.mermaid.saveBtn')}
              </Button>
            </div>
          </div>
          <pre class="doc-pre mermaid-pre mono">{result.mermaid || $t('tools.deepTrace.noMermaid')}</pre>
        </div>
      {/if}
    </div>
  {:else if !tracing && traceStatus === 'idle'}
    <!-- Polished Onboarding / Empty State -->
    <div class="onboarding-wrap">
      <EmptyState
        icon="git-branch"
        title={$t('tools.deepTrace.empty.onboardingTitle')}
        description={$t('tools.deepTrace.empty.onboardingDesc')}
      >
        <div class="pipeline-preview">
          <div class="pipe-step">
            <Icon name="globe" size={14} />
            <span>{$t('tools.deepTrace.empty.stageHttp')}</span>
          </div>
          <Icon name="arrow-right" size={13} />
          <div class="pipe-step">
            <Icon name="database" size={14} />
            <span>{$t('tools.deepTrace.empty.stageDex')}</span>
          </div>
          <Icon name="arrow-right" size={13} />
          <div class="pipe-step">
            <Icon name="file-code" size={14} />
            <span>{$t('tools.deepTrace.empty.stageJava')}</span>
          </div>
          <Icon name="arrow-right" size={13} />
          <div class="pipe-step">
            <Icon name="cpu" size={14} />
            <span>{$t('tools.deepTrace.empty.stageNative')}</span>
          </div>
        </div>

        <div class="prereq-grid">
          <div class="prereq-card">
            <Badge variant="success" size="xs" mono>{$t('tools.deepTrace.empty.prereqBuiltIn')}</Badge>
            <div class="prereq-name">{$t('tools.deepTrace.empty.prereqDexTitle')}</div>
            <div class="prereq-desc">{$t('tools.deepTrace.empty.prereqDexDesc')}</div>
          </div>
          <div class="prereq-card">
            <Badge variant="accent" size="xs" mono>jadx</Badge>
            <div class="prereq-name">{$t('tools.deepTrace.empty.prereqJavaTitle')}</div>
            <div class="prereq-desc">{$t('tools.deepTrace.empty.prereqJavaDesc')}</div>
          </div>
          <div class="prereq-card">
            <Badge variant="purple" size="xs" mono>r2</Badge>
            <div class="prereq-name">{$t('tools.deepTrace.empty.prereqNativeTitle')}</div>
            <div class="prereq-desc">{$t('tools.deepTrace.empty.prereqNativeDesc')}</div>
          </div>
        </div>
      </EmptyState>
    </div>
  {/if}
</div>

<style>
  .trace-page {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
  }

  /* Configuration Panel */
  .config-panel {
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    padding: 10px 16px 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex-shrink: 0;
  }

  .tools-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .tools-left,
  .tools-right {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .tools-label {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-faint);
  }

  .tools-probing {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .tool-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    font-size: 11px;
    max-width: 190px;
  }

  .tool-pill.ready {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .tool-ver {
    font-size: 10px;
    opacity: 0.8;
    max-width: 96px;
  }

  .config-grid {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .flow-field {
    flex: 2;
    min-width: 260px;
  }

  .pkg-field {
    flex: 1.3;
    min-width: 220px;
  }

  .action-field {
    flex-shrink: 0;
  }

  .field-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
  }

  .inline-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-xs);
    cursor: pointer;
    padding: 0;
    transition: opacity var(--transition-fast);
  }

  .inline-link:hover:not(:disabled) {
    text-decoration: underline;
  }

  .inline-link:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .pkg-input {
    width: 100%;
    height: 34px;
  }

  .pkg-input-wrap {
    position: relative;
  }

  .app-dropdown {
    position: absolute;
    top: calc(100% + 4px);
    left: 0;
    right: 0;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-md);
    z-index: var(--z-dropdown);
    overflow: hidden;
  }

  .dropdown-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 10px;
    border-bottom: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .dropdown-close {
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    display: flex;
    padding: 2px;
    border-radius: var(--radius-xs);
  }

  .dropdown-close:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .dropdown-list {
    max-height: 220px;
    overflow-y: auto;
    padding: 4px;
  }

  .dropdown-item {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    border-radius: var(--radius-xs);
    cursor: pointer;
    text-align: left;
  }

  .dropdown-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .options-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .apk-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .apk-toggle:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .apk-toggle.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .apk-badge {
    max-width: 180px;
    font-size: 10.5px;
    opacity: 0.85;
  }

  .apk-inline-input {
    display: flex;
    align-items: center;
    gap: 4px;
    flex: 1;
    min-width: 220px;
    max-width: 460px;
  }

  .apk-path-input {
    flex: 1;
    height: 26px;
    font-size: var(--text-xs);
  }

  .icon-clear {
    border: none;
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    display: flex;
    padding: 3px;
  }

  .icon-clear:hover {
    color: var(--text-primary);
  }

  .options-spacer {
    flex: 1;
  }

  .force-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .force-check input {
    accent-color: var(--accent);
    cursor: pointer;
  }

  .flow-preview {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    min-width: 0;
  }

  .preview-url {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    flex: 1;
    min-width: 0;
  }

  .preview-meta {
    font-size: var(--text-xs);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .sign-strip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding-left: 8px;
    border-left: 1px solid var(--border-default);
    color: var(--status-warning);
    flex-shrink: 0;
  }

  .sign-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Progress Panel */
  .progress-panel {
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-default);
    padding: 12px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex-shrink: 0;
  }

  .progress-panel.is-error {
    border-bottom-color: var(--status-danger-border);
  }

  .progress-panel.is-cancelled {
    border-bottom-color: var(--status-warning-border);
  }

  .progress-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-width: 0;
  }

  .progress-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .spin-wrap {
    display: inline-flex;
    color: var(--accent);
    animation: cap-spin 1s linear infinite;
    flex-shrink: 0;
  }

  .stage-counter {
    font-size: var(--text-xs);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .current-stage-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .current-detail {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    min-width: 0;
  }

  .progress-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .elapsed-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .pct-readout {
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--accent);
    min-width: 38px;
    text-align: right;
  }

  .progress-track {
    height: 6px;
    border-radius: var(--radius-full);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width 220ms ease-out;
  }

  .progress-fill.animated {
    background: linear-gradient(90deg, var(--accent), var(--accent-hover), var(--accent));
    background-size: 200% 100%;
    animation: trace-shimmer 1.6s linear infinite;
  }

  .progress-fill.done {
    background: var(--status-success);
  }

  .progress-fill.cancelled {
    background: var(--status-warning);
  }

  .progress-fill.error {
    background: var(--status-danger);
  }

  @keyframes trace-shimmer {
    0% {
      background-position: 100% 0;
    }
    100% {
      background-position: -100% 0;
    }
  }

  .stepper-grid {
    display: grid;
    grid-template-columns: repeat(8, minmax(0, 1fr));
    gap: 6px;
  }

  .stepper-node {
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .stepper-node.s-running {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .stepper-node.s-ok {
    border-color: var(--status-success-border);
  }

  .stepper-node.s-error {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .stepper-node.s-cancelled {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .node-top {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .node-icon {
    display: inline-flex;
    flex-shrink: 0;
    color: var(--text-faint);
  }

  .node-icon.spinning {
    animation: cap-spin 1s linear infinite;
  }

  .stepper-node.s-running .node-icon {
    color: var(--accent);
  }

  .stepper-node.s-ok .node-icon {
    color: var(--status-success);
  }

  .stepper-node.s-error .node-icon {
    color: var(--status-danger);
  }

  .stepper-node.s-cancelled .node-icon {
    color: var(--status-warning);
  }

  .node-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .stepper-node.s-running .node-label,
  .stepper-node.s-ok .node-label {
    color: var(--text-primary);
  }

  .node-sub {
    font-size: 10px;
    color: var(--text-faint);
  }

  .stepper-node.s-running .node-sub {
    color: var(--accent);
  }

  .live-hits-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .live-hit {
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
    padding: 3px 9px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .hit-k {
    font-size: 11px;
    color: var(--text-muted);
  }

  .hit-v {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
  }

  .hit-v.success {
    color: var(--status-success);
  }

  .hit-v.accent {
    color: var(--accent);
  }

  .state-banner {
    margin-left: auto;
    font-size: var(--text-xs);
    font-weight: 500;
    max-width: 420px;
  }

  .state-banner.warn {
    color: var(--status-warning);
  }

  .state-banner.err {
    color: var(--status-danger);
  }

  .console-box {
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .console-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 5px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .console-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .console-count {
    font-size: 10.5px;
    color: var(--text-faint);
    font-weight: 400;
  }

  .console-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .log-stream {
    max-height: 180px;
    overflow-y: auto;
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .log-empty {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  .log-line {
    font-size: var(--text-xs);
    line-height: 1.5;
    display: flex;
    gap: 7px;
    color: var(--text-secondary);
  }

  .log-time {
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .log-stage {
    color: var(--accent);
    flex-shrink: 0;
  }

  .log-line.s-ok .log-msg {
    color: var(--status-success);
  }

  .log-line.s-skip .log-msg {
    color: var(--text-faint);
  }

  .log-line.s-cancelled .log-msg {
    color: var(--status-warning);
  }

  .log-line.s-error .log-msg {
    color: var(--status-danger);
  }

  /* Metrics Strip */
  .metrics-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 16px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .metric-card {
    display: flex;
    align-items: baseline;
    gap: 6px;
    padding: 4px 10px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .metric-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .metric-val {
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--text-primary);
  }

  .metric-val.accent {
    color: var(--accent);
  }

  .metric-val.success {
    color: var(--status-success);
  }

  .tools-used {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .tool-pills {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
  }

  /* Tabs Bar */
  .tabs-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 0 16px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .tabs-list {
    display: flex;
    align-items: center;
    gap: 2px;
    overflow-x: auto;
  }

  .tab-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 38px;
    padding: 0 11px;
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-sm);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .tab-btn:hover {
    color: var(--text-primary);
  }

  .tab-btn.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
  }

  .tab-count {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .tab-btn.active .tab-count {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .filter-box {
    display: flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    width: 210px;
    flex-shrink: 0;
  }

  .filter-box:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .filter-input {
    border: none;
    background: transparent;
    outline: none;
    font-size: var(--text-xs);
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .filter-clear {
    border: none;
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    display: flex;
    padding: 1px;
  }

  .filter-clear:hover {
    color: var(--text-primary);
  }

  /* Main Results Viewport */
  .trace-body {
    flex: 1;
    overflow-y: auto;
    padding: 16px;
    min-height: 0;
  }

  .trace-body.graph-body {
    overflow: hidden;
    padding: 12px;
    display: flex;
  }

  /* ==================== REPORT TAB STYLES ==================== */
  .report-layout {
    display: flex;
    flex-direction: column;
    gap: 20px;
    max-width: 1120px;
    margin: 0 auto;
    padding-bottom: 24px;
  }

  .exec-card {
    padding: 16px 18px;
  }

  .exec-top {
    display: flex;
    align-items: flex-start;
    gap: 16px;
  }

  .gauge-wrap {
    position: relative;
    width: 64px;
    height: 64px;
    flex-shrink: 0;
  }

  .gauge-svg {
    width: 64px;
    height: 64px;
    transform: rotate(-90deg);
  }

  .gauge-bg {
    fill: none;
    stroke: var(--border-default);
    stroke-width: 5;
  }

  .gauge-fg {
    fill: none;
    stroke-width: 5;
    stroke-linecap: round;
    transition: stroke-dashoffset 400ms ease-out;
  }

  .gauge-center {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    line-height: 1;
  }

  .gauge-num {
    font-size: 16px;
    font-weight: 700;
    color: var(--text-primary);
  }

  .gauge-den {
    font-size: 9px;
    color: var(--text-faint);
    margin-top: 2px;
  }

  .exec-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .exec-head-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .exec-pkg {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .exec-exports {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .exec-summary {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: 1.6;
  }

  .highlight-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 11px;
    font-weight: 500;
  }

  .reasons-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .reason-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 11px;
  }

  .report-section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .section-title-block h3 {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .section-title-block p {
    font-size: var(--text-xs);
    color: var(--text-muted);
    margin-top: 2px;
  }

  /* Origin Chain */
  .origin-timeline {
    display: flex;
    flex-direction: column;
    gap: 0;
  }

  .origin-hop {
    display: flex;
    gap: 12px;
    align-items: stretch;
  }

  .hop-rail {
    display: flex;
    flex-direction: column;
    align-items: center;
    width: 28px;
    flex-shrink: 0;
  }

  .hop-num {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 11px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .hop-connector {
    width: 2px;
    flex: 1;
    min-height: 14px;
    background: var(--border-default);
    margin: 3px 0;
  }

  .hop-card {
    flex: 1;
    min-width: 0;
    padding: 11px 14px;
    margin-bottom: 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .hop-head {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .hop-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .hop-module {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .hop-spacer {
    flex: 1;
  }

  .hop-symbol-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .symbol-link {
    border: none;
    background: transparent;
    padding: 0;
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    text-align: left;
    word-break: break-all;
  }

  .symbol-link:hover {
    text-decoration: underline;
  }

  .hop-file {
    font-size: 11px;
    color: var(--text-faint);
    max-width: 340px;
  }

  .hop-detail {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  .hop-evidence {
    font-size: 11px;
    color: var(--status-success);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 5px 8px;
    word-break: break-all;
  }

  /* Modules Matrix */
  .modules-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 12px;
  }

  .module-card {
    padding: 13px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .mod-head {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .mod-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .mod-role {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .mod-stats {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }

  .mod-ev {
    color: var(--accent);
    margin-left: auto;
  }

  .mod-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    margin-top: auto;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  /* Parameter Provenance Table */
  .prov-table {
    overflow: hidden;
  }

  .prov-thead,
  .prov-row {
    display: grid;
    grid-template-columns: 1.4fr 86px 96px 1.6fr 84px;
    align-items: center;
    gap: 10px;
    padding: 9px 14px;
  }

  .prov-thead {
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
  }

  .prov-row-group {
    border-bottom: 1px solid var(--border-subtle);
  }

  .prov-row-group:last-child {
    border-bottom: none;
  }

  .prov-row {
    width: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    text-align: left;
    cursor: pointer;
    font-size: var(--text-xs);
    transition: background var(--transition-fast);
  }

  .prov-row:hover {
    background: var(--bg-hover);
  }

  .prov-name {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .prov-sample {
    color: var(--text-muted);
    font-size: 11px;
  }

  .align-right {
    text-align: right;
    justify-self: end;
  }

  .prov-refs {
    padding: 10px 14px 12px 32px;
    background: var(--bg-input);
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .prov-ref-item {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .prov-ref-head {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .prov-ref-sym {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--accent);
    word-break: break-all;
  }

  .prov-ref-file {
    font-size: 10.5px;
    color: var(--text-faint);
    margin-left: auto;
    max-width: 260px;
  }

  .mini-copy {
    border: none;
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    display: inline-flex;
    padding: 3px;
    border-radius: var(--radius-xs);
  }

  .mini-copy:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .prov-ref-snip {
    margin: 0;
    font-size: 11px;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-all;
  }

  .prov-no-refs {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  /* Request Anatomy & Security Posture */
  .two-col-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }

  .posture-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .card-head-title {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .anatomy-url-bar {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    min-width: 0;
  }

  .kv-grid-3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }

  .kv-box {
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .kv-k {
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-faint);
  }

  .kv-v {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .sub-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .sub-k {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .notes-list {
    margin: 0;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  /* ==================== INTERACTIVE GRAPH TAB ==================== */
  .graph-workspace {
    display: flex;
    gap: 12px;
    flex: 1;
    min-height: 0;
    min-width: 0;
  }

  .graph-canvas-wrap {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
  }

  .node-inspector {
    width: 310px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .insp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .insp-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .insp-body {
    flex: 1;
    overflow-y: auto;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .insp-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .insp-symbol-box {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .insp-label {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    word-break: break-all;
  }

  .insp-sublabel {
    font-size: var(--text-xs);
    color: var(--accent);
    margin-top: 2px;
    word-break: break-all;
  }

  .insp-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .insp-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  .neighbor-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .neighbor-btn {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    text-align: left;
  }

  .neighbor-btn:hover {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  .insp-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  /* ==================== DEX XREFS & EVIDENCE TABS ==================== */
  .dex-subbar {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 12px;
    flex-wrap: wrap;
  }

  .f-pill {
    padding: 3px 9px;
    height: 24px;
    font-size: 11px;
    font-weight: 500;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-muted);
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .f-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .f-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .xref-sig {
    font-size: var(--text-sm);
    word-break: break-all;
  }

  .xref-class {
    color: var(--text-primary);
    font-weight: 600;
  }

  .xref-method {
    color: var(--accent);
    font-weight: 600;
  }

  .xref-desc {
    color: var(--text-faint);
    font-size: var(--text-xs);
  }

  .xref-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .steps-layout {
    display: flex;
    flex-direction: column;
    gap: 18px;
    max-width: 980px;
  }

  .section-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .section-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .section-heading {
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
  }

  .timeline {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .timeline-card {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
  }

  .timeline-icon {
    margin-top: 2px;
    flex-shrink: 0;
  }

  .timeline-icon.s-ok {
    color: var(--status-success);
  }

  .timeline-icon.s-skip {
    color: var(--text-faint);
  }

  .timeline-icon.s-cancelled {
    color: var(--status-warning);
  }

  .timeline-icon.s-error {
    color: var(--status-danger);
  }

  .timeline-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .timeline-top {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .step-idx {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  .step-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .step-dur {
    margin-left: auto;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .step-detail {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.5;
  }

  /* APK Card */
  .apk-card {
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .apk-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .apk-title-row {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }

  .apk-icon {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .apk-pkg {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .apk-path {
    font-size: var(--text-xs);
    color: var(--text-muted);
    max-width: 460px;
  }

  .apk-badges {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }

  .apk-sub {
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .apk-sub-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .collapse-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
    width: fit-content;
  }

  .collapse-toggle:hover {
    color: var(--text-primary);
  }

  .chip-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .mono-chip {
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    word-break: break-all;
  }

  .cards-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .evidence-card {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .ev-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .ev-meta {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    color: var(--text-muted);
  }

  .ev-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .ev-offset {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .dex-value {
    font-size: var(--text-sm);
    color: var(--status-success);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    word-break: break-all;
  }

  .dex-ctx-block,
  .native-methods-row,
  .nr-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .ctx-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .ref-file {
    font-size: var(--text-xs);
    color: var(--accent);
    font-weight: 500;
  }

  .ref-line {
    color: var(--text-faint);
  }

  .ref-symbol {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .nr-func {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .code-viewer {
    font-size: var(--text-xs);
    line-height: 1.6;
    color: var(--text-primary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 10px 12px;
    overflow-x: auto;
    margin: 0;
  }

  .doc-card {
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .doc-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 14px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-subtle);
  }

  .doc-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .doc-pre {
    padding: 14px;
    font-size: var(--text-xs);
    line-height: 1.65;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    margin: 0;
  }

  .mermaid-pre {
    color: var(--status-success);
  }

  .onboarding-wrap {
    flex: 1;
    overflow-y: auto;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }

  .pipeline-preview {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: center;
    margin-top: 8px;
    color: var(--text-faint);
  }

  .pipe-step {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  .prereq-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(160px, 210px));
    gap: 10px;
    margin-top: 14px;
    text-align: left;
  }

  .prereq-card {
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
  }

  .prereq-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .prereq-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  /* Multi-device picker controls inside app dropdown */
  .dropdown-dev-select {
    height: 22px;
    max-width: 155px;
    font-size: 10.5px;
    padding: 0 4px;
    margin-left: auto;
  }

  .dropdown-serial {
    font-size: 10.5px;
    color: var(--text-faint);
    max-width: 130px;
    margin-left: auto;
  }

  .dropdown-empty {
    padding: 10px 8px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    text-align: center;
  }

  /* Breakthrough Context Banner */
  .bt-ctx-banner {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
  }

  .bt-ctx-head {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .bt-ctx-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 700;
    color: var(--accent);
    flex-shrink: 0;
  }

  .bt-ctx-endpoint {
    font-size: 11px;
    color: var(--text-primary);
    max-width: 340px;
  }

  .bt-ctx-goal {
    font-size: 11px;
    color: var(--text-secondary);
    flex: 1;
    min-width: 0;
  }

  .bt-ctx-clear {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 20px;
    padding: 0 6px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 10.5px;
    cursor: pointer;
  }

  .bt-ctx-clear:hover {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .bt-ctx-groups {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 14px;
    align-items: center;
  }

  .bt-ctx-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .bt-ctx-lbl {
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
    margin-right: 2px;
  }

  .bt-chip {
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: 10.5px;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .bt-chip.warn {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .bt-chip.accent {
    border-color: var(--accent-border);
    background: var(--bg-elevated);
    color: var(--accent);
  }

  .bt-chip.info {
    border-color: var(--status-info-border);
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .bt-chip.danger {
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .bt-chip:hover {
    filter: brightness(1.08);
  }

  /* Origin chain & Provenance interactive handoffs */
  .hop-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    padding-top: 5px;
    border-top: 1px solid var(--border-subtle);
  }

  .prov-expand-btn,
  .prov-hits-btn {
    border: none;
    background: transparent;
    padding: 0;
    cursor: pointer;
    text-align: left;
    color: inherit;
  }

  .prov-expand-btn:hover {
    color: var(--accent);
  }

  .prov-sample-cell {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .prov-sample-cell .prov-sample {
    flex: 1;
    min-width: 0;
  }

  .prov-crypto-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 10px;
    font-weight: 600;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .prov-crypto-btn:hover {
    background: var(--accent);
    color: var(--bg-app);
  }

  /* Interactive APK .so chips */
  .so-chip-group {
    display: inline-flex;
    align-items: stretch;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    overflow: hidden;
  }

  .so-chip-main,
  .so-chip-hook {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    padding: 2px 7px;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .so-chip-main:hover {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .so-chip-hook {
    padding: 2px 6px;
    border-left: 1px solid var(--border-subtle);
    color: var(--status-warning);
  }

  .so-chip-hook:hover {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .doc-toolbar-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  @media (max-width: 1060px) {
    .two-col-grid {
      grid-template-columns: 1fr;
    }
    .graph-workspace {
      flex-direction: column;
    }
    .node-inspector {
      width: 100%;
      max-height: 240px;
    }
  }

  @media (max-width: 980px) {
    .stepper-grid {
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
  }
</style>
