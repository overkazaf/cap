<script context="module">
  let lastHandledCopilotSelectSeq = 0
  let lastHandledCopilotFilterAt = 0
</script>

<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/core.js'
  import '../lib/locales/copilot.js'
  import { t, translate } from '../lib/i18n.js'
  import { navigate } from '../lib/navigation.js'
  import { flowsState as FS } from '../lib/captureState.js'
  import { formatBytes, formatDuration, formatTime, copyToClipboard } from '../lib/format.js'
  import { isEditableTarget } from '../lib/shortcuts.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { openParityCheck } from '../lib/pipelineState.js'
  import { activeWorkspace, workspaceScopeFlows } from '../lib/workspaceState.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import { breakthroughDossier } from '../lib/breakthroughState.js'
  import {
    copilotFlowFilter,
    copilotFlowSelectRequest,
    copilotSelectedFlowId,
    clearCopilotFlowFilter,
  } from '../lib/copilotState.js'
  import { toast } from '../lib/toast.js'
  import { registerCommands } from '../lib/commandPalette.js'
  import { saveTextArtifact } from '../lib/exportUtils.js'
  import {
    handoffToBreakthrough,
    handoffToCopilot,
    handoffToCryptoLab,
    handoffToDeepTrace,
    handoffToFrida,
    handoffToGateway,
    handoffToNote,
    handoffToRecon,
    handoffTo3DBlackboard,
  } from '../lib/reHandoff.js'
  import { refreshDevicesShared, pickPreferredDevice } from '../lib/workbenchContext.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import EmptyState from '../components/EmptyState.svelte'
  import Kbd from '../components/Kbd.svelte'
  import SplitPane from '../components/SplitPane.svelte'
  import PluginWorkbench from '../components/PluginWorkbench.svelte'
  import SearchInput from '../components/ui/SearchInput.svelte'
  import Select from '../components/ui/Select.svelte'
  import PathPickerInput from '../components/ui/PathPickerInput.svelte'
  import REHandoffBar from '../components/ui/REHandoffBar.svelte'
  import CodePayloadViewer from '../components/ui/CodePayloadViewer.svelte'
  import SegmentedTabs from '../components/ui/SegmentedTabs.svelte'

  const appApi = () => window?.go?.wailsgui?.App

  $: hasActiveBreakthroughDossier = Boolean(
    $breakthroughDossier?.flow_id &&
    (!$activeRECase?.id ||
      !$breakthroughDossier.case_id ||
      $breakthroughDossier.case_id === $activeRECase.id ||
      $breakthroughDossier.case_id === 'default')
  )

  function extractFlowReconHost(flow) {
    if (!flow) return ''
    if (flow.url) {
      try {
        const u = new URL(flow.url)
        if (u.hostname) return u.hostname.replace(/^\[|\]$/g, '')
      } catch (_) {}
    }
    const raw = String(flow.host || '').trim()
    if (!raw) return ''
    if (raw.startsWith('[')) {
      const end = raw.indexOf(']')
      if (end > 1) return raw.slice(1, end)
    }
    return raw.replace(/:\d+$/, '')
  }

  function openFlowInRecon(flow) {
    const host = extractFlowReconHost(flow)
    if (!host) return
    handoffToRecon({ target: host, tab: 'domain', autoRun: true })
  }

  function pinFlowToNotes(flow) {
    if (!flow) return
    const signList = Array.isArray(flow.sign_params) && flow.sign_params.length > 0
      ? ` · sign: ${flow.sign_params.join(', ')}`
      : ''
    handoffToNote({
      tab: 'artifact',
      kind: 'api',
      label: `${flow.method || 'HTTP'} ${flow.path || flow.host || 'endpoint'}`.slice(0, 80),
      value: flow.url || `${flow.host || ''}${flow.path || ''}`,
      module: 'flows',
      note: `Flow #${flow.id || ''} · HTTP ${flow.status || '-'}${signList}`,
      pinned: true,
    })
  }

  // Flow data & filters
  let flows = []
  let selectedFlow = null
  let detailLoading = false
  let filterHost = FS.filterHost
  let filterMethod = FS.filterMethod
  let filterStatus = FS.filterStatus
  let filterType = FS.filterType
  let filterSearch = FS.filterSearch

  // Progressive disclosure & overflow menus
  let filtersOpen = false
  let moreMenuOpen = false
  let moreMenuEl = null

  function normalizeInitialFlowTab(raw) {
    const id = String(raw || '').trim()
    if (id === 'request' || id === 'req-headers') return { tab: 'request', reqSub: 'headers', deep: false }
    if (id === 'req-body') return { tab: 'request', reqSub: 'body', deep: false }
    if (id === 'response' || id === 'resp-headers') return { tab: 'response', respSub: 'headers', deep: false }
    if (id === 'resp-body') return { tab: 'response', respSub: 'body', deep: false }
    if (id === 'streams' || id === 'ws') return { tab: 'streams', streamSub: 'ws', deep: true }
    if (id === 'sse') return { tab: 'streams', streamSub: 'sse', deep: true }
    if (id === 'sign') return { tab: 'sign', deep: true }
    if (id === 'replay') return { tab: 'replay', deep: true }
    if (id === 'diff') return { tab: 'diff', deep: true }
    if (id === 'raw-export' || id === 'raw') return { tab: 'raw-export', rawSub: 'raw', deep: true }
    if (id === 'export') return { tab: 'raw-export', rawSub: 'export', deep: true }
    return { tab: 'overview', deep: false }
  }

  // Workspace layout & modes
  const initTabCfg = normalizeInitialFlowTab(FS.activeTab)
  let viewMode = FS.viewMode || 'list' // 'list' | 'grouped'
  let splitDirection = FS.splitDirection || 'horizontal' // 'horizontal' | 'vertical'
  let liveFollow = FS.liveFollow ?? true
  let rightPanel = FS.rightPanel || 'detail' // 'detail' | 'device'
  let activeTab = initTabCfg.tab
  let deepInspectOpen = initTabCfg.deep
  let reqSubTab = initTabCfg.reqSub || 'body' // 'body' | 'headers' | 'params'
  let respSubTab = initTabCfg.respSub || 'body' // 'body' | 'headers'
  let streamSubTab = initTabCfg.streamSub || 'ws' // 'ws' | 'sse'
  let rawExportSubTab = initTabCfg.rawSub || 'raw' // 'raw' | 'export'
  let wordWrap = FS.wordWrap ?? true

  // Inspector sub-states
  let bodyFormat = 'auto' // 'auto' | 'json' | 'xml' | 'jwt' | 'b64' | 'proto' | 'hex' | 'raw'
  let headerSearch = ''
  let reqHex = ''
  let respHex = ''
  let reqProto = ''
  let respProto = ''
  let hexCache = {}
  let protoCache = {}

  // WebSocket Frames & SSE Events
  let wsFrames = []
  let wsLoading = false
  let wsDirFilter = 'all' // 'all' | 'client' | 'server'
  let wsSearch = ''
  let selectedWsFrameId = ''
  let wsPreviewMode = 'text' // 'text' | 'hex' | 'proto'
  let wsApiSupported = true

  let sseEvents = []
  let sseLoading = false
  let sseSearch = ''
  let ssePrettyJson = true
  let sseApiSupported = true

  // Multi-select & Sequence Replay
  let checkedFlowIds = []
  let showSequenceModal = false
  let seqName = ''
  let savedSequences = []
  let seqListLoading = false
  let seqSaving = false
  let seqReplayingName = ''
  let seqDeletingName = ''
  let seqReplayResult = null
  let seqReplayTarget = ''
  let expandedSeqSteps = {}

  // Export
  let languages = ['curl', 'python', 'go', 'java', 'js']
  let exportLang = FS.exportLang || 'curl'
  let exportCode = ''
  let exportLoading = false

  // Sign analysis
  let signResults = []
  let signLoading = false

  // Replay
  let replayDraftFlowId = ''
  let replayURL = ''
  let replayMethod = ''
  let replayBody = ''
  let replayHeaders = ''
  let replayResult = null
  let showReplayHeaders = true
  let replaying = false

  // Compare / Diff
  let compareBaseId = FS.compareBaseId || ''
  let compareBaseLabel = FS.compareBaseLabel || ''
  let compareResult = null
  let compareLoading = false

  // HAR Import & Plugin Output modal
  let showHarImport = false
  let harPath = ''
  let harImporting = false
  let pluginModal = null // { name, output, error }

  // API Groups
  let apiGroups = []

  // Device screen mirror (native MJPEG stream) & shell
  let screenSrc = ''
  let streamUrl = ''
  let screenActive = false
  let screenStarting = false
  let screenInterrupted = false
  let screenError = ''
  let screenStartSeq = 0
  let screenSize = [1080, 2400]
  let deviceSerial = ''
  let screenQuality = 70 // 35 = Low 320p, 70 = Balanced 540p, 90 = HD 720p
  let screenEngine = 'auto' // 'auto' | 'scrcpy' | 'fast'
  let activeScreenEngine = '' // 'scrcpy' | 'fast' | ''
  let screenFallbackReason = ''
  let scrcpyReady = false
  let scrcpyDeploying = false
  let streamStats = { active: false, engine: '', fps: 0, latency_ms: 0, frames: 0, errors: 0 }
  let statsTimer = null
  let statsInFlight = false
  let fallbackTimer = null
  let fallbackInFlight = false
  let qualityDebounceTimer = null
  let screenImgEl = null
  let screenBoxEl = null
  let pointerGesture = null // { pointerId, startX, startY, curX, curY, startTime, devX1, devY1, devX2, devY2, isDrag }
  let tapRipple = null // { x, y, id }
  let tapRippleTimer = null
  let shellTabs = []
  let activeShellTab = null
  let shellTabCounter = 0

  // Capture pause & events
  let capturePaused = false
  let unsubs = []
  let flowRefreshTimer = null
  let searchDebounceTimer = null
  let pollInterval = null
  let unregisterCmds = null

  function debouncedLoadFlows() {
    clearTimeout(searchDebounceTimer)
    searchDebounceTimer = setTimeout(loadFlows, 120)
  }

  // Context menu & Rules/Plugins
  let ctxMenu = null // { x, y, flow }
  let pluginList = []
  let activeRules = []

  // DOM refs
  let searchInputEl = null
  let listBodyEl = null

  // Persist lightweight UI state across route switches
  $: {
    FS.filterHost = filterHost
    FS.filterMethod = filterMethod
    FS.filterStatus = filterStatus
    FS.filterType = filterType
    FS.filterSearch = filterSearch
    FS.viewMode = viewMode
    FS.splitDirection = splitDirection
    FS.liveFollow = liveFollow
    FS.rightPanel = rightPanel
    FS.activeTab = activeTab
    FS.exportLang = exportLang
    FS.wordWrap = wordWrap
    FS.compareBaseId = compareBaseId
    FS.compareBaseLabel = compareBaseLabel
  }

  const METHODS = ['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
  $: STATUS_CLASSES = [
    { id: '', label: $t('core.flows.facetAll') },
    { id: '2xx', label: '2xx' },
    { id: '3xx', label: '3xx' },
    { id: '4xx', label: '4xx' },
    { id: '5xx', label: '5xx' },
  ]
  $: CONTENT_TYPES = [
    { id: '', label: $t('core.flows.facetAllTypes') },
    { id: 'json', label: $t('core.flows.facetJson') },
    { id: 'html', label: $t('core.flows.facetHtml') },
    { id: 'xml', label: $t('core.flows.facetXml') },
    { id: 'form', label: $t('core.flows.facetForm') },
    { id: 'text', label: $t('core.flows.facetText') },
    { id: 'media', label: $t('core.flows.facetMedia') },
  ]

  function classifyContentType(bodyType) {
    const bt = String(bodyType || '').toLowerCase()
    if (!bt) return 'other'
    if (bt.includes('json')) return 'json'
    if (bt.includes('html')) return 'html'
    if (bt.includes('xml')) return 'xml'
    if (bt.includes('form') || bt.includes('urlencoded') || bt.includes('multipart')) return 'form'
    if (bt.includes('image') || bt.includes('video') || bt.includes('audio') || bt.includes('font')) return 'media'
    if (bt.includes('text') || bt.includes('javascript') || bt.includes('css')) return 'text'
    return 'other'
  }

  function shortContentType(bodyType) {
    const bt = String(bodyType || '').toLowerCase()
    if (!bt) return '—'
    if (bt.includes('json')) return 'json'
    if (bt.includes('html')) return 'html'
    if (bt.includes('xml')) return 'xml'
    if (bt.includes('form') || bt.includes('urlencoded')) return 'form'
    if (bt.includes('javascript')) return 'js'
    if (bt.includes('css')) return 'css'
    if (bt.includes('protobuf') || bt.includes('grpc')) return 'proto'
    if (bt.includes('image')) return 'img'
    if (bt.includes('octet-stream')) return 'bin'
    if (bt.includes('text/plain')) return 'txt'
    const slash = bt.indexOf('/')
    if (slash >= 0) {
      return bt.slice(slash + 1).split(';')[0].slice(0, 6)
    }
    return bt.slice(0, 6)
  }

  function matchStatusFilter(status, facet) {
    if (!facet) return true
    const s = Number(status) || 0
    if (facet === '2xx') return s >= 200 && s < 300
    if (facet === '3xx') return s >= 300 && s < 400
    if (facet === '4xx') return s >= 400 && s < 500
    if (facet === '5xx') return s >= 500
    return true
  }

  function splitPathQuery(f) {
    try {
      const u = new URL(f.url)
      return { path: u.pathname || f.path || '/', query: u.search || '' }
    } catch (_) {
      const raw = String(f.path || '/')
      const qIdx = raw.indexOf('?')
      if (qIdx >= 0) return { path: raw.slice(0, qIdx), query: raw.slice(qIdx) }
      return { path: raw, query: '' }
    }
  }

  // Distinct hosts for quick filter dropdown/chips
  $: distinctHosts = Array.from(new Set(flows.map((f) => f.host).filter(Boolean))).slice(0, 20)

  function matchesWorkspaceDomains(flow, domains) {
    if (!Array.isArray(domains) || domains.length === 0) return true
    const host = extractFlowReconHost(flow).toLowerCase()
    if (!host) return false
    return domains.some((d) => {
      const dom = String(d || '').trim().toLowerCase()
      if (!dom) return false
      return host === dom || host.endsWith(`.${dom}`)
    })
  }

  $: wsScopedDomains = $activeWorkspace?.scoped_domains || []
  $: wsDomainFilterActive = Boolean($activeWorkspace && $workspaceScopeFlows && wsScopedDomains.length > 0)
  $: wsScopeTooltip = !$activeWorkspace
    ? ''
    : wsScopedDomains.length === 0
      ? $t('workspace.scope.flowsTooltipUnscoped', { name: $activeWorkspace.name })
      : $workspaceScopeFlows
        ? $t('workspace.scope.flowsTooltipActive', { domains: wsScopedDomains.join(', ') })
        : $t('workspace.scope.flowsTooltipOff', { domains: wsScopedDomains.join(', ') })

  function matchesCopilotFilter(f, filter, idSet) {
    if (!filter) return true
    if (idSet && idSet.size > 0) {
      return idSet.has(String(f?.id || '').trim())
    }
    const hostTerm = String(filter.host || '').trim().toLowerCase()
    if (hostTerm && !String(f?.host || '').toLowerCase().includes(hostTerm)) {
      return false
    }
    const methodTerm = String(filter.method || '').trim().toUpperCase()
    if (methodTerm && String(f?.method || '').toUpperCase() !== methodTerm) {
      return false
    }
    const queryTerm = String(filter.query || '').trim()
    if (queryTerm) {
      const haystack = [
        f?.method || '',
        f?.host || '',
        f?.path || '',
        f?.url || '',
        f?.body_type || '',
        Array.isArray(f?.sign_params) ? f.sign_params.join(' ') : '',
      ].join(' ')
      let matched = false
      try {
        const re = new RegExp(queryTerm, 'i')
        matched = re.test(haystack)
      } catch (_) {
        matched = haystack.toLowerCase().includes(queryTerm.toLowerCase())
      }
      if (!matched) {
        const tokens = queryTerm.toLowerCase().split(/[\s,|]+/).filter(Boolean)
        if (tokens.length > 1) {
          const lower = haystack.toLowerCase()
          matched = tokens.some((tok) => lower.includes(tok))
        }
      }
      if (!matched) return false
    }
    return true
  }

  $: copilotFilterIdSet =
    $copilotFlowFilter && Array.isArray($copilotFlowFilter.flow_ids) && $copilotFlowFilter.flow_ids.length > 0
      ? new Set($copilotFlowFilter.flow_ids.map((id) => String(id || '').trim()).filter(Boolean))
      : null

  $: copilotFilterActive = Boolean(
    $copilotFlowFilter &&
    (copilotFilterIdSet?.size > 0 ||
      $copilotFlowFilter.query ||
      $copilotFlowFilter.host ||
      $copilotFlowFilter.method)
  )

  // When Copilot applies a fresh flow filter, switch to list view and clear conflicting backend search filters
  $: if ($copilotFlowFilter && ($copilotFlowFilter.appliedAt || 0) > lastHandledCopilotFilterAt) {
    lastHandledCopilotFilterAt = $copilotFlowFilter.appliedAt || Date.now()
    if (viewMode !== 'list') {
      viewMode = 'list'
    }
    if (filterHost || filterMethod || filterSearch) {
      filterHost = ''
      filterMethod = ''
      filterSearch = ''
      void loadFlows()
    } else if (flows.length === 0) {
      void loadFlows()
    }
  }

  // Handle cross-module flow selection requests from Copilot
  $: if ($copilotFlowSelectRequest && $copilotFlowSelectRequest.seq > lastHandledCopilotSelectSeq) {
    lastHandledCopilotSelectSeq = $copilotFlowSelectRequest.seq
    const targetFlowId = String($copilotFlowSelectRequest.flow_id || '').trim()
    if (targetFlowId) {
      if (viewMode !== 'list') viewMode = 'list'
      void selectFlowById(targetFlowId)
    }
  }

  // Keep Copilot aware of whichever flow is currently inspected
  $: copilotSelectedFlowId.set(selectedFlow?.id || '')

  // Client-side facet filtering on top of backend GetFlows results
  $: filteredFlows = flows.filter((f) => {
    if (wsDomainFilterActive && !matchesWorkspaceDomains(f, wsScopedDomains)) return false
    if (copilotFilterActive && !matchesCopilotFilter(f, $copilotFlowFilter, copilotFilterIdSet)) return false
    if (!matchStatusFilter(f.status, filterStatus)) return false
    if (filterType && classifyContentType(f.body_type) !== filterType) return false
    return true
  })

  $: maxLatency = filteredFlows.reduce((max, f) => Math.max(max, Number(f.latency_ms) || 0), 1)
  $: hasActiveFilters = Boolean(
    filterHost || filterMethod || filterStatus || filterType || filterSearch || copilotFilterActive
  )

  function latencyTone(ms) {
    const n = Number(ms) || 0
    if (n >= 1000) return 'slow'
    if (n >= 300) return 'med'
    return 'fast'
  }

  function resetFilters() {
    filterHost = ''
    filterMethod = ''
    filterStatus = ''
    filterType = ''
    filterSearch = ''
    clearCopilotFlowFilter()
    loadFlows()
  }

  // ==================== Backend Calls ====================

  async function loadFlows() {
    const api = appApi()
    if (!api?.GetFlows) return
    try {
      const prevTopId = flows[0]?.id
      const res = (await api.GetFlows(filterHost, filterMethod, filterSearch, 0)) || []
      flows = res
      if (liveFollow && listBodyEl && res.length > 0 && res[0]?.id !== prevTopId) {
        await tick()
        listBodyEl.scrollTop = 0
      }
    } catch (e) {
      console.error(e)
    }
  }

  function queueFlowRefresh() {
    clearTimeout(flowRefreshTimer)
    flowRefreshTimer = setTimeout(() => {
      loadFlows()
      if (viewMode === 'grouped') loadGroups()
    }, 100)
  }

  async function loadPlugins() {
    try {
      pluginList = (await appApi()?.ListPlugins?.()) || []
    } catch (_) {}
  }

  async function loadActiveRules() {
    try {
      activeRules = (await appApi()?.ListRules?.()) || []
    } catch (_) {}
  }

  async function loadLanguages() {
    try {
      const langs = await appApi()?.GetLanguages?.()
      if (Array.isArray(langs) && langs.length > 0) languages = langs
    } catch (_) {}
  }

  async function toggleCapturePause() {
    const api = appApi()
    if (!api) return
    try {
      if (capturePaused) {
        await api.ResumeCapture()
        capturePaused = false
        toast.info(translate('core.flows.toast.captureResumed'))
      } else {
        await api.PauseCapture()
        capturePaused = true
        toast.warning(translate('core.flows.toast.capturePaused'))
      }
    } catch (e) {
      toast.error(translate('core.flows.toast.captureToggleFailed', { err: e }))
    }
  }

  async function clearFlows() {
    const api = appApi()
    if (!api?.ClearFlows) return
    try {
      await api.ClearFlows()
      flows = []
      apiGroups = []
      checkedFlowIds = []
      selectedFlow = null
      exportCode = ''
      signResults = []
      replayResult = null
      compareResult = null
      hexCache = {}
      protoCache = {}
      toast.success(translate('core.flows.toast.clearedFlows'))
    } catch (e) {
      toast.error(translate('core.flows.toast.clearFailed', { err: e }))
    }
  }

  async function selectFlow(f, opts = {}) {
    if (!f) return
    const api = appApi()
    if (!api?.GetFlowDetail) return
    detailLoading = true
    try {
      selectedFlow = await api.GetFlowDetail(f.id)
      if (opts.openPlugins) {
        if (screenActive || screenStarting) stopScreen()
        rightPanel = 'plugins'
      } else if (opts.forceDetail || rightPanel !== 'plugins') {
        if (screenActive || screenStarting) stopScreen()
        rightPanel = 'detail'
      }
      bodyFormat = 'auto'
      headerSearch = ''
      signResults = []
      replayResult = null
      replayDraftFlowId = ''
      compareResult = null
      reqHex = ''
      respHex = ''
      reqProto = ''
      respProto = ''
      wsFrames = []
      sseEvents = []
      selectedWsFrameId = ''
      reqSubTab = selectedFlow?.req_body ? 'body' : 'headers'
      respSubTab = selectedFlow?.resp_body ? 'body' : 'headers'
      if (activeTab === 'raw-export' && rawExportSubTab === 'export') {
        generateExport()
      } else if (activeTab === 'replay') {
        populateReplayDraft(selectedFlow)
      }
      void loadFlowStreams(selectedFlow?.id)
    } catch (e) {
      toast.error(translate('core.flows.toast.loadDetailFailed', { id: f.id, err: e }))
    }
    detailLoading = false
  }

  async function selectFlowById(flowId) {
    if (!flowId) return
    const match = flows.find((item) => item.id === flowId) || { id: flowId }
    await selectFlow(match, { forceDetail: true })
    await tick()
    const row = listBodyEl?.querySelector(`[data-flow-id="${CSS.escape(String(flowId))}"]`)
    row?.scrollIntoView({ block: 'nearest' })
  }

  async function generateExport() {
    if (!selectedFlow) return
    const api = appApi()
    if (!api?.ExportCode) return
    exportLoading = true
    try {
      if (exportLang === 'jsonl') {
        exportCode = await api.ExportAgent()
      } else {
        exportCode = await api.ExportCode(selectedFlow.id, exportLang)
      }
    } catch (e) {
      exportCode = `Error: ${e}`
    }
    exportLoading = false
  }

  async function exportAgentJSONL() {
    const api = appApi()
    if (!api?.ExportAgent) return
    exportLoading = true
    try {
      const code = await api.ExportAgent()
      exportLang = 'jsonl'
      exportCode = code
      await saveTextArtifact({
        filename: 'cap-flows.jsonl',
        content: code,
        mime: 'application/x-ndjson;charset=utf-8',
      })
    } catch (e) {
      toast.error(translate('core.flows.toast.exportJsonlFailed', { err: e }))
    }
    exportLoading = false
  }

  async function copyAsCurl(flowId) {
    const api = appApi()
    if (!api?.ExportCode) return
    try {
      const code = await api.ExportCode(flowId, 'curl')
      await copyToClipboard(code, translate('core.flows.toast.copiedCurl'))
    } catch (e) {
      toast.error(translate('core.flows.toast.curlFailed', { err: e }))
    }
  }

  async function importHar() {
    const api = appApi()
    if (!api?.ImportHARFile || !harPath.trim()) return
    harImporting = true
    try {
      const count = await api.ImportHARFile(harPath.trim())
      toast.success(translate('core.flows.toast.harImported', { count }))
      showHarImport = false
      harPath = ''
      await loadFlows()
    } catch (e) {
      toast.error(translate('core.flows.toast.harFailed', { err: e }))
    }
    harImporting = false
  }

  async function publishFlowToGateway(flow) {
    if (!flow?.id) return
    let enriched = flow
    const api = appApi()
    if (!Array.isArray(flow.sign_params) && api?.GetFlowDetail) {
      try {
        const detail = await api.GetFlowDetail(flow.id)
        if (detail) enriched = detail
      } catch (_) {}
    }
    handoffToGateway({
      ...enriched,
      sig_count: Array.isArray(enriched?.sign_params) ? enriched.sign_params.length : 0,
      caseId: $activeWorkspace?.id || $activeRECase?.id || '',
    })
  }

  function sendFlowToDeepTrace(flow) {
    if (!flow?.id) return
    handoffToDeepTrace(
      {
        flowId: flow.id,
        host: flow.host || '',
        path: flow.path || '',
        signParams: Array.isArray(flow.sign_params) ? [...flow.sign_params] : [],
        searchKeywords: [flow.path, flow.host].filter(Boolean),
      },
      { toastMessage: translate('core.flows.toast.sentToDeepTrace', { id: flow.id }) }
    )
  }

  function sendFlowToFrida(flow) {
    if (!flow) return
    const host = flow.host || extractFlowReconHost(flow) || ''
    const path = flow.path || '/'
    const signParams = Array.isArray(flow.sign_params) ? flow.sign_params : []
    const safeMatch = JSON.stringify(path.slice(0, 64))
    const safeHost = JSON.stringify(host)
    const snippet = [
      `// Flow #${flow.id || ''} · ${flow.method || 'HTTP'} ${host}${path}`,
      signParams.length > 0 ? `// Sign params: ${signParams.join(', ')}` : '',
      `Java.perform(function () {`,
      `  const TARGET_HOST = ${safeHost};`,
      `  const TARGET_PATH = ${safeMatch};`,
      `  try {`,
      `    const RealCall = Java.use('okhttp3.RealCall');`,
      `    RealCall.execute.implementation = function () {`,
      `      const req = this.request();`,
      `      const url = req.url().toString();`,
      `      if ((!TARGET_HOST || url.indexOf(TARGET_HOST) !== -1) && (!TARGET_PATH || url.indexOf(TARGET_PATH) !== -1)) {`,
      `        console.log('[FLOW_HOOK] ' + req.method() + ' ' + url);`,
      `        console.log('[FLOW_HEADERS] ' + req.headers().toString());`,
      `      }`,
      `      return this.execute();`,
      `    };`,
      `  } catch (e) {`,
      `    console.log('[FLOW_HOOK] OkHttp hook skipped: ' + e);`,
      `  }`,
      `});`,
    ]
      .filter(Boolean)
      .join('\n')

    handoffToFrida({
      target: String($activeRECase?.package_name || '').trim(),
      mode: 'attach',
      scriptName: `Flow Hook · ${(path || host || 'http').slice(0, 36)}`,
      scriptCategory: 'trace',
      scriptDescription: `Inspect ${flow.method || 'HTTP'} ${host}${path} at runtime`,
      scriptCode: snippet,
    })
  }

  async function pinFlowToBlackboard(flow) {
    if (!flow) return
    const api = appApi()
    const caseId = String($activeRECase?.id || '').trim()
    const signList = Array.isArray(flow.sign_params) && flow.sign_params.length > 0
      ? `Sign params: ${flow.sign_params.join(', ')}`
      : ''
    const value = flow.url || `${flow.host || ''}${flow.path || ''}`
    const title = `${flow.method || 'HTTP'} ${flow.path || flow.host || 'endpoint'}`.slice(0, 80)
    const detail = [`Flow #${flow.id || ''}`, `HTTP ${flow.status || '-'}`, signList].filter(Boolean).join(' · ')

    if (api?.AddAISwarmBlackboardEntry && caseId) {
      try {
        await api.AddAISwarmBlackboardEntry({
          case_id: caseId,
          phase: 'traffic',
          kind: 'endpoint',
          title,
          value,
          detail,
          source: 'operator_flows',
        })
        toast.success(translate('core.flows.toast.pinnedBlackboard'), {
          action: {
            label: translate('core.flows.openBlackboardBtn'),
            onClick: () => handoffTo3DBlackboard(caseId),
          },
        })
        return
      } catch (e) {
        toast.warning(translate('core.flows.toast.blackboardFallback', { err: e?.message || e }))
      }
    }
    pinFlowToNotes(flow)
  }

  function sendBodyToCryptoLab(rawBody, fmt, isReq) {
    if (!rawBody) return
    if (fmt === 'proto') {
      const hexKey = `${selectedFlow?.id}-${isReq}`
      const rawHex = hexCache[hexKey] && hexCache[hexKey] !== '(empty)' ? hexCache[hexKey] : ''
      handoffToCryptoLab({
        input: rawHex || rawBody,
        inputEncoding: rawHex ? 'hex' : 'utf8',
        mode: 'protobuf',
        protoInput: rawHex || rawBody,
      })
      return
    }
    if (fmt === 'hex') {
      const hexKey = `${selectedFlow?.id}-${isReq}`
      const rawHex = hexCache[hexKey] && hexCache[hexKey] !== '(empty)' ? hexCache[hexKey] : ''
      handoffToCryptoLab({
        input: rawHex || rawBody,
        inputEncoding: rawHex ? 'hex' : 'utf8',
        mode: 'pipeline',
      })
      return
    }
    handoffToCryptoLab({
      input: rawBody,
      inputEncoding: 'utf8',
      mode: 'pipeline',
    })
  }

  async function analyzeSign() {
    if (!selectedFlow) return
    const api = appApi()
    if (!api?.AnalyzeSign) return
    rightPanel = 'detail'
    deepInspectOpen = true
    activeTab = 'sign'
    signLoading = true
    try {
      signResults = (await api.AnalyzeSign(selectedFlow.id)) || []
      if (signResults.length === 0) {
        toast.info(translate('core.flows.toast.noSignDetected'))
      }
    } catch (e) {
      signResults = [{ param_name: 'error', value: String(e), encoding: '', possible_algs: [], confidence: 0 }]
    }
    signLoading = false
  }

  async function replayFlow(flowId = null) {
    const id = flowId || selectedFlow?.id
    if (!id) return
    const api = appApi()
    if (!api?.ReplayFlow) return
    rightPanel = 'detail'
    deepInspectOpen = true
    activeTab = 'replay'
    if (selectedFlow && replayDraftFlowId !== selectedFlow.id) {
      populateReplayDraft(selectedFlow)
    }
    replaying = true
    try {
      replayResult = await api.ReplayFlow(id)
      toast.success(translate('core.flows.toast.replayed', { status: replayResult.status, ms: replayResult.latency_ms }))
    } catch (e) {
      replayResult = { error: String(e) }
      toast.error(translate('core.flows.toast.replayFailed', { err: e }))
    }
    replaying = false
  }

  async function replayModified() {
    if (!selectedFlow) return
    const api = appApi()
    if (!api?.ReplayModified) return
    replaying = true
    const setHeaders = {}
    const editedKeysLower = new Set()
    if (replayHeaders.trim()) {
      for (const line of replayHeaders.split('\n')) {
        const idx = line.indexOf(':')
        if (idx > 0) {
          const k = line.slice(0, idx).trim()
          const v = line.slice(idx + 1).trim()
          if (k) {
            setHeaders[k] = v
            editedKeysLower.add(k.toLowerCase())
          }
        }
      }
    }
    const delHeaders = []
    for (const origKey of Object.keys(selectedFlow.req_headers || {})) {
      if (!editedKeysLower.has(origKey.toLowerCase())) {
        delHeaders.push(origKey)
      }
    }
    try {
      replayResult = await api.ReplayModified({
        flow_id: selectedFlow.id,
        url: replayURL || '',
        method: replayMethod || '',
        set_headers: setHeaders,
        del_headers: delHeaders,
        body: replayBody || '',
      })
      toast.success(translate('core.flows.toast.modifiedReplayed', { status: replayResult.status, ms: replayResult.latency_ms }))
    } catch (e) {
      replayResult = { error: String(e) }
      toast.error(translate('core.flows.toast.replayFailed', { err: e }))
    }
    replaying = false
  }

  function populateReplayDraft(flow) {
    if (!flow) return
    replayDraftFlowId = flow.id
    replayURL = flow.url || ''
    replayMethod = flow.method || 'GET'
    replayBody = flow.req_body || ''
    replayHeaders = Object.entries(flow.req_headers || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n')
  }

  function openReplayEditor() {
    if (!selectedFlow) return
    if (replayDraftFlowId !== selectedFlow.id) {
      populateReplayDraft(selectedFlow)
    }
    rightPanel = 'detail'
    deepInspectOpen = true
    activeTab = 'replay'
  }

  // ==================== Flow Compare / Diff ====================

  function pinCompareBase(f) {
    if (!f) return
    compareBaseId = f.id
    compareBaseLabel = `#${f.id} ${f.method} ${f.path}`
    toast.info(translate('core.flows.toast.pinnedCompare', { id: f.id }))
  }

  function clearCompareBase() {
    compareBaseId = ''
    compareBaseLabel = ''
    compareResult = null
  }

  async function runCompareWith(targetFlow) {
    if (!compareBaseId || !targetFlow) return
    const api = appApi()
    if (!api?.CompareFlows) return
    compareLoading = true
    try {
      compareResult = await api.CompareFlows(compareBaseId, targetFlow.id)
      rightPanel = 'detail'
      deepInspectOpen = true
      activeTab = 'diff'
    } catch (e) {
      toast.error(translate('core.flows.toast.compareFailed', { err: e }))
    }
    compareLoading = false
  }

  // ==================== Rules & Context Menu ====================

  function matchingRule(f, rulesList = activeRules) {
    return (rulesList || []).find(
      (r) =>
        r.enabled &&
        (!r.match?.method || r.match.method === f.method) &&
        (!r.match?.host || f.host.includes(r.match.host)) &&
        (!r.match?.path || f.path.includes(r.match.path))
    )
  }

  function ruleIconName(rule) {
    if (!rule) return ''
    switch (rule.action?.type) {
      case 'breakpoint': return 'pause'
      case 'mock': return 'layers'
      case 'modify_request':
      case 'modify_response': return 'edit'
      case 'drop': return 'ban'
      default: return 'target'
    }
  }

  function showContextMenu(e, f) {
    e.preventDefault()
    const menuW = 240
    const menuH = 320
    const x = Math.min(e.clientX, window.innerWidth - menuW - 8)
    const y = Math.min(e.clientY, window.innerHeight - menuH - 8)
    ctxMenu = { x: Math.max(8, x), y: Math.max(8, y), flow: f }
  }

  function hideContextMenu() {
    ctxMenu = null
  }

  async function ctxAddRule(type, name, action) {
    if (!ctxMenu) return
    const f = ctxMenu.flow
    try {
      await appApi().AddRule({
        id: 'r-' + Date.now(),
        name,
        enabled: true,
        priority: type === 'breakpoint' ? 5 : 10,
        match: { method: f.method, host: f.host, path: f.path },
        action,
      })
      await loadActiveRules()
      hideContextMenu()
      toast.success(translate('core.flows.toast.ruleCreated', { name }), {
        action: { label: translate('core.flows.toast.openRules'), onClick: () => navigate('rules') },
      })
    } catch (e) {
      toast.error(translate('core.flows.toast.addRuleFailed', { err: e }))
    }
  }

  function ctxAddBreakpoint() {
    const f = ctxMenu?.flow
    if (!f) return
    ctxAddRule('breakpoint', `Break ${f.method} ${f.path}`, { type: 'breakpoint', break_on_req: true, break_on_resp: false })
  }

  function ctxAddMockRule() {
    const f = ctxMenu?.flow
    if (!f) return
    ctxAddRule('mock', `Mock ${f.method} ${f.path}`, { type: 'mock', mock_status: 200, mock_body: '', mock_headers: {} })
  }

  function ctxAddModifyRule() {
    const f = ctxMenu?.flow
    if (!f) return
    ctxAddRule('modify', `Modify ${f.method} ${f.path}`, { type: 'modify_request', set_headers: {}, del_headers: [] })
  }

  function ctxAddDropRule() {
    const f = ctxMenu?.flow
    if (!f) return
    ctxAddRule('drop', `Block ${f.host}${f.path}`, { type: 'drop' })
  }

  async function ctxRunPlugin(pluginName) {
    if (!ctxMenu) return
    const flowId = ctxMenu.flow.id
    hideContextMenu()
    try {
      const result = await appApi().RunPlugin(pluginName, flowId)
      pluginModal = {
        name: pluginName,
        flowId,
        output: result?.output || '',
        error: result?.error || '',
      }
    } catch (e) {
      toast.error(translate('core.flows.toast.pluginError', { name: pluginName, err: e }))
    }
  }

  // ==================== Body Parsing, Formatting & Syntax Highlighting ====================

  function parseParams(flow) {
    if (!flow) return []
    const params = []
    try {
      const url = new URL(flow.url)
      for (const [k, v] of url.searchParams) {
        params.push({ source: 'query', key: k, value: v })
      }
    } catch (_) {}

    const reqCT =
      Object.entries(flow.req_headers || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] || ''

    if (flow.req_body && (reqCT.includes('form') || (flow.body_type && flow.body_type.includes('form')))) {
      try {
        for (const pair of flow.req_body.split('&')) {
          if (!pair) continue
          const [k, ...rest] = pair.split('=')
          params.push({
            source: 'form',
            key: decodeURIComponent(k || ''),
            value: decodeURIComponent(rest.join('=') || ''),
          })
        }
      } catch (_) {}
    }

    if (flow.req_body) {
      try {
        const obj = JSON.parse(flow.req_body)
        if (typeof obj === 'object' && obj !== null && !Array.isArray(obj)) {
          for (const [k, v] of Object.entries(obj)) {
            params.push({
              source: 'json',
              key: k,
              value: typeof v === 'object' ? JSON.stringify(v) : String(v),
            })
          }
        }
      } catch (_) {}
    }
    return params
  }

  function isSignParam(key, flow) {
    const sp = flow?.sign_params || []
    return sp.some((p) => p.toLowerCase() === String(key).toLowerCase())
  }

  function getHeaderCI(headers, name) {
    if (!headers || typeof headers !== 'object') return ''
    const target = String(name || '').toLowerCase()
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target) return String(v ?? '')
    }
    return ''
  }

  function formatXmlPretty(xml) {
    try {
      const reg = /(>)(<)(\/*)/g
      const formatted = xml.replace(reg, '$1\n$2$3')
      let pad = 0
      return formatted
        .split('\n')
        .map((line) => {
          let indent = 0
          if (line.match(/.+<\/\w[^>]*>$/)) indent = 0
          else if (line.match(/^<\/\w/)) {
            if (pad > 0) pad -= 1
          } else if (line.match(/^<\w([^>]*[^/])?>.*$/)) indent = 1
          const out = '  '.repeat(pad) + line
          pad += indent
          return out
        })
        .join('\n')
    } catch (_) {
      return xml
    }
  }

  function detectFormat(body, contentType) {
    if (!body) return 'raw'
    const ct = String(contentType || '').toLowerCase()
    const trimmed = body.trim()
    if (ct.includes('json') || ((trimmed.startsWith('{') || trimmed.startsWith('[')) && trimmed.length < 400000)) {
      try {
        JSON.parse(body)
        return 'json'
      } catch (_) {}
    }
    if (ct.includes('xml') || ct.includes('html') || trimmed.startsWith('<')) {
      return 'xml'
    }
    return 'raw'
  }

  function getFormattedBodyText(body, contentType, fmt) {
    if (!body) return ''
    if (fmt === 'raw') return body
    const effective = fmt === 'auto' ? detectFormat(body, contentType) : fmt
    if (effective === 'json') {
      try {
        return JSON.stringify(JSON.parse(body), null, 2)
      } catch (_) {
        return body
      }
    }
    if (effective === 'xml') {
      return formatXmlPretty(body)
    }
    return body
  }

  // ==================== Inline JWT & Base64 Decoders ====================

  function base64UrlToBytes(input) {
    const clean = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
    if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null
    const pad = clean.length % 4
    if (pad === 1) return null
    const padded = pad ? clean + '='.repeat(4 - pad) : clean
    try {
      const bin = atob(padded)
      const bytes = new Uint8Array(bin.length)
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i)
      }
      return bytes
    } catch (_) {
      return null
    }
  }

  function bytesToUtf8(bytes) {
    if (!bytes) return ''
    try {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    } catch (_) {
      let out = ''
      for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i])
      return out
    }
  }

  function bytesToHex(bytes) {
    if (!bytes) return ''
    let out = ''
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0')
    }
    return out
  }

  function decodeJwtToken(token, sourceLabel) {
    const parts = String(token || '').trim().split('.')
    if (parts.length !== 3) return null
    const hdrBytes = base64UrlToBytes(parts[0])
    const payBytes = base64UrlToBytes(parts[1])
    if (!hdrBytes || !payBytes) return null
    try {
      const header = JSON.parse(bytesToUtf8(hdrBytes))
      const payload = JSON.parse(bytesToUtf8(payBytes))
      const sigBytes = base64UrlToBytes(parts[2])
      const sigHex = sigBytes ? bytesToHex(sigBytes) : ''
      const expMs = typeof payload?.exp === 'number' ? payload.exp * 1000 : null
      const iatMs = typeof payload?.iat === 'number' ? payload.iat * 1000 : null
      return {
        source: sourceLabel,
        raw: token,
        alg: header?.alg || '',
        headerJson: JSON.stringify(header, null, 2),
        payloadJson: JSON.stringify(payload, null, 2),
        signatureHex: sigHex,
        expText: expMs ? new Date(expMs).toISOString() : '',
        iatText: iatMs ? new Date(iatMs).toISOString() : '',
        expired: expMs !== null ? expMs < Date.now() : false,
      }
    } catch (_) {
      return null
    }
  }

  function extractJwtDecodes(body, headers) {
    const found = []
    const seen = new Set()
    const re = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g

    const scanText = (txt, label) => {
      if (!txt) return
      re.lastIndex = 0
      let m
      while ((m = re.exec(String(txt))) !== null) {
        const tok = m[0]
        if (seen.has(tok)) continue
        const decoded = decodeJwtToken(tok, label)
        if (decoded) {
          seen.add(tok)
          found.push(decoded)
          if (found.length >= 6) return
        }
      }
    }

    scanText(body, 'body')
    if (headers && typeof headers === 'object') {
      for (const [k, v] of Object.entries(headers)) {
        if (found.length >= 6) break
        scanText(v, `header:${k}`)
      }
    }
    return found
  }

  function decodeBase64Items(body) {
    const raw = String(body || '').trim()
    if (!raw) return []
    const results = []
    const seen = new Set()

    const tryPush = (candidate, label) => {
      const c = String(candidate || '').trim()
      if (c.length < 8 || seen.has(c)) return
      const bytes = base64UrlToBytes(c)
      if (!bytes || bytes.length === 0) return
      seen.add(c)
      let text = bytesToUtf8(bytes)
      let isJson = false
      const tTrim = text.trim()
      if ((tTrim.startsWith('{') && tTrim.endsWith('}')) || (tTrim.startsWith('[') && tTrim.endsWith(']'))) {
        try {
          text = JSON.stringify(JSON.parse(tTrim), null, 2)
          isJson = true
        } catch (_) {}
      }
      const rawHex = bytesToHex(bytes)
      results.push({
        label,
        raw: c,
        byteLen: bytes.length,
        text,
        isJson,
        rawHex,
        hexDump: formatHex(rawHex),
      })
    }

    // 1. Try whole body directly
    tryPush(raw, 'body')

    // 2. If whole body wasn't base64, try JSON string values or standalone base64 blobs
    if (results.length === 0) {
      try {
        const parsed = JSON.parse(raw)
        if (parsed && typeof parsed === 'object') {
          const stack = [[parsed, '']]
          while (stack.length > 0 && results.length < 8) {
            const [node, path] = stack.pop()
            if (typeof node === 'string') {
              if (node.length >= 16 && /^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(node.trim())) {
                tryPush(node, path || 'value')
              }
            } else if (Array.isArray(node)) {
              for (let i = 0; i < Math.min(node.length, 20); i++) {
                stack.push([node[i], `${path}[${i}]`])
              }
            } else if (node && typeof node === 'object') {
              for (const [k, v] of Object.entries(node)) {
                stack.push([v, path ? `${path}.${k}` : k])
              }
            }
          }
        }
      } catch (_) {
        const re = /\b[A-Za-z0-9+/_-]{24,}={0,2}\b/g
        let m
        while ((m = re.exec(raw)) !== null && results.length < 6) {
          tryPush(m[0], `match#${results.length + 1}`)
        }
      }
    }
    return results
  }

  // ==================== WebSocket & SSE Helpers ====================

  function normalizeWsDirection(dir) {
    const d = String(dir || '').toLowerCase()
    if (d === 'client' || d === 'send' || d === 'out' || d === 'tx' || d === 'c2s') return 'client'
    return 'server'
  }

  function wsFrameBytes(frame) {
    if (!frame) return new Uint8Array(0)
    if (frame.payload_b64) {
      const b = base64UrlToBytes(frame.payload_b64)
      if (b) return b
    }
    if (typeof frame.payload === 'string' && frame.payload.length > 0) {
      return new TextEncoder().encode(frame.payload)
    }
    return new Uint8Array(0)
  }

  function wsFrameTextPreview(frame) {
    if (!frame) return ''
    let raw = typeof frame.payload === 'string' && frame.payload.length > 0
      ? frame.payload
      : bytesToUtf8(wsFrameBytes(frame))
    const trimmed = raw.trim()
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2)
      } catch (_) {}
    }
    return raw
  }

  function decodeProtobufWireQuick(bytes) {
    if (!bytes || bytes.length === 0) return '(empty)'
    const lines = []
    let pos = 0
    const readVarint = () => {
      let val = 0n
      let shift = 0n
      while (pos < bytes.length && shift < 70n) {
        const b = bytes[pos++]
        val |= BigInt(b & 0x7f) << shift
        if ((b & 0x80) === 0) return val
        shift += 7n
      }
      return null
    }
    let count = 0
    while (pos < bytes.length && count < 120) {
      const tag = readVarint()
      if (tag === null) {
        lines.push(`@0x${pos.toString(16)}: truncated tag`)
        break
      }
      const fieldNum = Number(tag >> 3n)
      const wireType = Number(tag & 7n)
      if (fieldNum <= 0) {
        lines.push(`(not valid protobuf wire format at byte ${pos})`)
        break
      }
      if (wireType === 0) {
        const v = readVarint()
        if (v === null) break
        lines.push(`field #${fieldNum} (varint): ${v.toString()}`)
      } else if (wireType === 1) {
        if (pos + 8 > bytes.length) break
        const slice = bytes.slice(pos, pos + 8)
        pos += 8
        lines.push(`field #${fieldNum} (fixed64): 0x${bytesToHex(slice)}`)
      } else if (wireType === 2) {
        const lenBig = readVarint()
        if (lenBig === null) break
        const len = Number(lenBig)
        if (len < 0 || pos + len > bytes.length) {
          lines.push(`field #${fieldNum} (bytes, invalid len ${len})`)
          break
        }
        const slice = bytes.slice(pos, pos + len)
        pos += len
        const txt = bytesToUtf8(slice)
        const printable = /^[\x20-\x7e\r\n\t]*$/.test(txt)
        lines.push(
          printable && len > 0
            ? `field #${fieldNum} (string, ${len}B): ${JSON.stringify(txt.slice(0, 160))}`
            : `field #${fieldNum} (bytes, ${len}B): 0x${bytesToHex(slice.slice(0, 48))}${len > 48 ? '…' : ''}`
        )
      } else if (wireType === 5) {
        if (pos + 4 > bytes.length) break
        const slice = bytes.slice(pos, pos + 4)
        pos += 4
        lines.push(`field #${fieldNum} (fixed32): 0x${bytesToHex(slice)}`)
      } else {
        lines.push(`(unsupported wire type ${wireType} at byte ${pos})`)
        break
      }
      count += 1
    }
    return lines.length > 0 ? lines.join('\n') : '(no protobuf fields decoded)'
  }

  function wsFramePreviewText(frame, mode) {
    if (!frame) return ''
    if (mode === 'hex') {
      const hexStr = bytesToHex(wsFrameBytes(frame))
      return hexStr ? formatHex(hexStr) : '(empty)'
    }
    if (mode === 'proto') {
      return decodeProtobufWireQuick(wsFrameBytes(frame))
    }
    return wsFrameTextPreview(frame) || '(empty)'
  }

  function sendWsFrameToCryptoLab(frame, mode) {
    if (!frame) return
    const bytes = wsFrameBytes(frame)
    const rawHex = bytesToHex(bytes)
    if (mode === 'proto') {
      handoffToCryptoLab({
        input: rawHex || frame.payload || '',
        inputEncoding: rawHex ? 'hex' : 'utf8',
        mode: 'protobuf',
        protoInput: rawHex || frame.payload || '',
      })
      return
    }
    if (mode === 'hex' || String(frame.opcode || '').toLowerCase() === 'binary') {
      handoffToCryptoLab({
        input: rawHex,
        inputEncoding: 'hex',
        mode: 'pipeline',
      })
      return
    }
    handoffToCryptoLab({
      input: wsFrameTextPreview(frame),
      inputEncoding: 'utf8',
      mode: 'pipeline',
    })
  }

  function formatSseEventData(data, pretty) {
    const raw = String(data ?? '')
    if (!pretty || !raw) return raw
    const trimmed = raw.trim()
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2)
      } catch (_) {}
    }
    return raw
  }

  async function loadFlowStreams(flowId) {
    if (!flowId) return
    const api = appApi()
    if (api?.GetFlowWSFrames) {
      wsApiSupported = true
      wsLoading = true
      try {
        const list = await api.GetFlowWSFrames(flowId)
        if (selectedFlow?.id === flowId) {
          wsFrames = Array.isArray(list) ? list : []
          if (wsFrames.length > 0 && !selectedWsFrameId) {
            selectedWsFrameId = wsFrames[0].id || '0'
          }
        }
      } catch (_) {
        if (selectedFlow?.id === flowId) wsFrames = []
      } finally {
        wsLoading = false
      }
    } else {
      wsApiSupported = false
    }

    if (api?.GetFlowSSEEvents) {
      sseApiSupported = true
      sseLoading = true
      try {
        const list = await api.GetFlowSSEEvents(flowId)
        if (selectedFlow?.id === flowId) {
          sseEvents = Array.isArray(list) ? list : []
          if (sseEvents.length > 0 && wsFrames.length === 0) {
            streamSubTab = 'sse'
          }
        }
      } catch (_) {
        if (selectedFlow?.id === flowId) sseEvents = []
      } finally {
        sseLoading = false
      }
    } else {
      sseApiSupported = false
    }
  }

  // ==================== Multi-Select & Sequence Replay ====================

  function isFlowChecked(flowId, checkedList) {
    return checkedList.includes(flowId)
  }

  function flowCheckOrder(flowId, checkedList) {
    const idx = checkedList.indexOf(flowId)
    return idx >= 0 ? idx + 1 : 0
  }

  function toggleFlowCheck(flowId) {
    if (!flowId) return
    if (checkedFlowIds.includes(flowId)) {
      checkedFlowIds = checkedFlowIds.filter((id) => id !== flowId)
    } else {
      checkedFlowIds = [...checkedFlowIds, flowId]
    }
  }

  function toggleSelectAllVisible(visibleList, currentChecked) {
    const visibleIds = visibleList.map((f) => f.id)
    const allChecked = visibleIds.length > 0 && visibleIds.every((id) => currentChecked.includes(id))
    if (allChecked) {
      const visibleSet = new Set(visibleIds)
      checkedFlowIds = currentChecked.filter((id) => !visibleSet.has(id))
    } else {
      const next = [...currentChecked]
      for (const id of visibleIds) {
        if (!next.includes(id)) next.push(id)
      }
      checkedFlowIds = next
    }
  }

  function moveCheckedFlow(idx, delta) {
    const targetIdx = idx + delta
    if (targetIdx < 0 || targetIdx >= checkedFlowIds.length) return
    const next = [...checkedFlowIds]
    const [moved] = next.splice(idx, 1)
    next.splice(targetIdx, 0, moved)
    checkedFlowIds = next
  }

  function lookupFlowById(flowId, flowList) {
    return flowList.find((f) => f.id === flowId) || null
  }

  async function loadSavedSequences() {
    const api = appApi()
    if (!api?.ListSequences) return
    seqListLoading = true
    try {
      const list = await api.ListSequences()
      savedSequences = Array.isArray(list) ? list : []
    } catch (e) {
      toast.error(translate('core.flows.toast.seqLoadFailed', { err: e?.message || e }))
    } finally {
      seqListLoading = false
    }
  }

  function openSequenceModal() {
    showSequenceModal = true
    if (!seqName.trim() && checkedFlowIds.length > 0) {
      seqName = `seq-${new Date().toISOString().slice(11, 19).replace(/:/g, '')}`
    }
    void loadSavedSequences()
  }

  async function saveNewSequence() {
    const cleanName = seqName.trim()
    if (!cleanName) {
      toast.warning(translate('core.flows.toast.seqNameRequired'))
      return
    }
    if (checkedFlowIds.length === 0) {
      toast.warning(translate('core.flows.toast.seqFlowsRequired'))
      return
    }
    const api = appApi()
    if (!api?.CreateSequence) {
      toast.error(translate('core.flows.toast.seqApiUnavailable'))
      return
    }
    seqSaving = true
    try {
      await api.CreateSequence(cleanName, checkedFlowIds)
      toast.success(translate('core.flows.toast.seqSaved', { name: cleanName, count: checkedFlowIds.length }))
      seqName = ''
      await loadSavedSequences()
    } catch (e) {
      toast.error(translate('core.flows.toast.seqSaveFailed', { err: e?.message || e }))
    } finally {
      seqSaving = false
    }
  }

  async function runSavedSequence(name) {
    if (!name) return
    const api = appApi()
    if (!api?.ReplaySequence) {
      toast.error(translate('core.flows.toast.seqApiUnavailable'))
      return
    }
    seqReplayingName = name
    seqReplayTarget = name
    seqReplayResult = null
    expandedSeqSteps = {}
    try {
      const res = await api.ReplaySequence(name)
      seqReplayResult = res
      if (res?.success) {
        toast.success(translate('core.flows.toast.seqReplayed', { name, count: res?.steps?.length || 0 }))
      } else {
        toast.warning(translate('core.flows.toast.seqReplayError', { name, err: res?.error || 'failed' }))
      }
    } catch (e) {
      seqReplayResult = { success: false, error: String(e?.message || e), steps: [], variables: [] }
      toast.error(translate('core.flows.toast.seqReplayError', { name, err: e?.message || e }))
    } finally {
      seqReplayingName = ''
    }
  }

  async function deleteSavedSequence(name) {
    if (!name) return
    const api = appApi()
    if (!api?.DeleteSequence) return
    seqDeletingName = name
    try {
      await api.DeleteSequence(name)
      savedSequences = savedSequences.filter((s) => s !== name)
      if (seqReplayTarget === name) {
        seqReplayTarget = ''
        seqReplayResult = null
      }
      toast.info(translate('core.flows.toast.seqDeleted', { name }))
    } catch (e) {
      toast.error(translate('core.flows.toast.seqDeleteFailed', { err: e?.message || e }))
    } finally {
      seqDeletingName = ''
    }
  }

  function toggleSeqStepExpand(stepIdx) {
    expandedSeqSteps = {
      ...expandedSeqSteps,
      [stepIdx]: !expandedSeqSteps[stepIdx],
    }
  }

  function formatHex(hexStr) {
    if (!hexStr || hexStr === '(empty)') return hexStr || ''
    const lines = []
    for (let i = 0; i < hexStr.length; i += 32) {
      const chunk = hexStr.slice(i, i + 32)
      const offset = (i / 2).toString(16).padStart(8, '0')
      const pairs = chunk.match(/.{1,2}/g) || []
      const ascii = pairs
        .map((h) => {
          const c = parseInt(h, 16)
          return c >= 32 && c < 127 ? String.fromCharCode(c) : '.'
        })
        .join('')
      lines.push(`${offset}  ${pairs.join(' ').padEnd(48)}  ${ascii}`)
    }
    return lines.join('\n')
  }

  async function loadHexFor(isReq) {
    if (!selectedFlow) return ''
    const key = `${selectedFlow.id}-${isReq}`
    if (!hexCache[key]) {
      try {
        hexCache[key] = await appApi().GetBodyHex(selectedFlow.id, isReq)
      } catch (e) {
        hexCache[key] = `Error: ${e}`
      }
    }
    return formatHex(hexCache[key])
  }

  async function loadProtoFor(isReq) {
    if (!selectedFlow) return ''
    const key = `${selectedFlow.id}-${isReq}`
    if (!protoCache[key]) {
      try {
        protoCache[key] = await appApi().DecodeProtobuf(selectedFlow.id, isReq)
      } catch (e) {
        protoCache[key] = `Error: ${e}`
      }
    }
    return protoCache[key]
  }

  async function switchBodyFormat(fmt) {
    bodyFormat = fmt
    if (!selectedFlow) return
    if (fmt === 'hex') {
      reqHex = await loadHexFor(true)
      respHex = await loadHexFor(false)
    } else if (fmt === 'proto') {
      reqProto = await loadProtoFor(true)
      respProto = await loadProtoFor(false)
    }
  }

  function buildRawRequest(flow) {
    if (!flow) return ''
    const { path, query } = splitPathQuery(flow)
    const lines = [`${flow.method} ${path}${query} HTTP/1.1`, `Host: ${flow.host}`]
    for (const [k, v] of Object.entries(flow.req_headers || {})) {
      if (k.toLowerCase() !== 'host') lines.push(`${k}: ${v}`)
    }
    lines.push('')
    if (flow.req_body) lines.push(flow.req_body)
    return lines.join('\n')
  }

  function buildRawResponse(flow) {
    if (!flow) return ''
    const lines = [`HTTP/1.1 ${flow.status}`]
    for (const [k, v] of Object.entries(flow.resp_headers || {})) {
      lines.push(`${k}: ${v}`)
    }
    lines.push('')
    if (flow.resp_body) lines.push(flow.resp_body)
    return lines.join('\n')
  }

  function filterHeaderEntries(headersObj, q) {
    const entries = Object.entries(headersObj || {}).sort(([a], [b]) => a.localeCompare(b))
    const term = q.trim().toLowerCase()
    if (!term) return entries
    return entries.filter(([k, v]) => k.toLowerCase().includes(term) || String(v).toLowerCase().includes(term))
  }

  function byteLength(str) {
    if (!str) return 0
    return new Blob([str]).size
  }

  function headersByteLength(obj) {
    return Object.entries(obj || {}).reduce((acc, [k, v]) => acc + k.length + String(v).length + 4, 0)
  }

  // Reactive inspector derived views
  $: selectedParams = selectedFlow ? parseParams(selectedFlow) : []
  $: reqHeaderCount = Object.keys(selectedFlow?.req_headers || {}).length
  $: respHeaderCount = Object.keys(selectedFlow?.resp_headers || {}).length
  $: reqBodySize = byteLength(selectedFlow?.req_body)
  $: respBodySize = byteLength(selectedFlow?.resp_body)
  $: reqContentType =
    Object.entries(selectedFlow?.req_headers || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] || ''
  $: respContentType =
    selectedFlow?.body_type ||
    Object.entries(selectedFlow?.resp_headers || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ||
    ''

  $: activeFacetCount = (filterMethod ? 1 : 0) + (filterStatus ? 1 : 0) + (filterType ? 1 : 0)
  $: showFacetsBar =
    filtersOpen || activeFacetCount > 0 || checkedFlowIds.length > 0 || Boolean(compareBaseId)

  $: rightPanelTabItems = [
    {
      id: 'detail',
      label: $t('core.flows.modeInspector'),
      icon: 'activity',
      count: selectedFlow ? `#${selectedFlow.id}` : undefined,
    },
    {
      id: 'device',
      label: $t('core.flows.modeDevice'),
      icon: 'smartphone',
      dot: screenActive,
      dotTone: 'success',
      pulse: screenActive,
    },
    {
      id: 'plugins',
      label: $t('core.flows.modePlugins'),
      icon: 'puzzle',
    },
  ]

  function isProtobufContent(ct) {
    const lower = String(ct || '').toLowerCase()
    return lower.includes('protobuf') || lower.includes('grpc') || lower.includes('x-proto')
  }

  function buildDeepSignalLabels(wsCount, sseCount, protoFlag, signCount, diffFlag, tr) {
    const list = []
    if (wsCount > 0) list.push(`${tr('core.flows.tabs.wsFrames')} (${wsCount})`)
    if (sseCount > 0) list.push(`${tr('core.flows.tabs.sseEvents')} (${sseCount})`)
    if (protoFlag) list.push(tr('core.flows.deepInspect.protoDetected'))
    if (signCount > 0) list.push(`${tr('core.flows.tabs.signAnalysis')} (${signCount})`)
    if (diffFlag) list.push(tr('core.flows.tabs.diff'))
    return list
  }

  $: reqIsProto = Boolean(selectedFlow && isProtobufContent(reqContentType))
  $: respIsProto = Boolean(selectedFlow && (isProtobufContent(respContentType) || isProtobufContent(selectedFlow.body_type)))
  $: hasProtoSignal = reqIsProto || respIsProto
  $: hasStreamSignals = wsFrames.length > 0 || sseEvents.length > 0
  $: signBadgeCount = signResults.length > 0 ? signResults.length : (selectedFlow?.sign_params?.length || 0)
  $: hasSignSignals = signBadgeCount > 0
  $: hasReplaySignals = Boolean(replayResult)
  $: hasDiffSignals = Boolean(compareResult || (compareBaseId && selectedFlow && compareBaseId !== selectedFlow.id))
  $: deepSignalLabels = buildDeepSignalLabels(
    wsFrames.length,
    sseEvents.length,
    hasProtoSignal,
    signBadgeCount,
    hasDiffSignals,
    $t
  )
  $: deepSignalCount = deepSignalLabels.length
  $: isDeepTabActive = ['streams', 'sign', 'replay', 'diff', 'raw-export'].includes(activeTab)
  $: showDeepTabs = deepInspectOpen || isDeepTabActive

  $: coreInspectorTabItems = [
    {
      id: 'overview',
      label: $t('ia.progressive.overview'),
      count: selectedParams.length > 0 ? selectedParams.length : undefined,
    },
    {
      id: 'request',
      label: $t('ia.progressive.request'),
      count: reqBodySize > 0 ? formatBytes(reqBodySize) : (reqHeaderCount > 0 ? reqHeaderCount : undefined),
      dot: reqIsProto,
      dotTone: 'purple',
    },
    {
      id: 'response',
      label: $t('ia.progressive.response'),
      count: respBodySize > 0 ? formatBytes(respBodySize) : (respHeaderCount > 0 ? respHeaderCount : undefined),
      dot: respIsProto,
      dotTone: 'purple',
    },
  ]

  $: deepInspectorTabItems = [
    {
      id: 'streams',
      separatorBefore: true,
      label: $t('core.flows.tabs.streams'),
      count: wsFrames.length + sseEvents.length > 0 ? wsFrames.length + sseEvents.length : undefined,
      dot: hasStreamSignals,
      dotTone: 'accent',
    },
    {
      id: 'sign',
      label: $t('core.flows.tabs.signAnalysis'),
      count: signBadgeCount > 0 ? signBadgeCount : undefined,
      dot: hasSignSignals,
      dotTone: 'warning',
    },
    {
      id: 'replay',
      label: $t('core.flows.tabs.modifyReplay'),
      dot: hasReplaySignals,
      dotTone: replayResult?.error ? 'danger' : 'success',
    },
    {
      id: 'diff',
      label: $t('core.flows.tabs.diff'),
      dot: hasDiffSignals,
      dotTone: 'info',
    },
    {
      id: 'raw-export',
      label: $t('core.flows.tabs.rawExport'),
      dot: hasProtoSignal,
      dotTone: 'purple',
    },
  ]

  $: inspectorTabItems = showDeepTabs
    ? [...coreInspectorTabItems, ...deepInspectorTabItems]
    : coreInspectorTabItems

  $: reqSubTabItems = [
    { id: 'body', label: $t('core.flows.tabs.body'), count: reqBodySize > 0 ? formatBytes(reqBodySize) : undefined, dot: reqIsProto, dotTone: 'purple' },
    { id: 'headers', label: $t('core.flows.tabs.headers'), count: reqHeaderCount > 0 ? reqHeaderCount : undefined },
    { id: 'params', label: $t('core.flows.tabs.params'), count: selectedParams.length > 0 ? selectedParams.length : undefined },
  ]

  $: respSubTabItems = [
    { id: 'body', label: $t('core.flows.tabs.body'), count: respBodySize > 0 ? formatBytes(respBodySize) : undefined, dot: respIsProto, dotTone: 'purple' },
    { id: 'headers', label: $t('core.flows.tabs.headers'), count: respHeaderCount > 0 ? respHeaderCount : undefined },
  ]

  $: streamSubTabItems = [
    { id: 'ws', label: $t('core.flows.tabs.wsFrames'), count: wsFrames.length > 0 ? wsFrames.length : undefined, dot: wsFrames.length > 0, dotTone: 'accent' },
    { id: 'sse', label: $t('core.flows.tabs.sseEvents'), count: sseEvents.length > 0 ? sseEvents.length : undefined, dot: sseEvents.length > 0, dotTone: 'info' },
  ]

  $: rawExportSubTabItems = [
    { id: 'raw', label: $t('core.flows.tabs.rawHttp') },
    { id: 'export', label: $t('core.flows.tabs.codeExport') },
  ]

  const BODY_FORMAT_TAB_ITEMS = ['auto', 'json', 'xml', 'jwt', 'b64', 'proto', 'hex', 'raw'].map((fmt) => ({
    id: fmt,
    label: fmt,
  }))

  $: wsDirTabItems = ['all', 'client', 'server'].map((dir) => ({
    id: dir,
    label: $t(`core.flows.ws.dir.${dir}`),
  }))

  $: wsModeTabItems = ['text', 'hex', 'proto'].map((mode) => ({
    id: mode,
    label: $t(`core.flows.ws.mode.${mode}`),
  }))

  $: exportLangTabItems = [
    ...languages.map((lang) => ({ id: lang, label: lang })),
    { id: 'jsonl', label: 'JSONL' },
  ]

  function exportFileExt(lang) {
    switch (String(lang || '').toLowerCase()) {
      case 'python': return 'py'
      case 'go': return 'go'
      case 'java': return 'java'
      case 'js': return 'js'
      case 'jsonl': return 'jsonl'
      case 'curl': return 'sh'
      default: return 'txt'
    }
  }

  function buildActiveBodyText(isReq, flow, fmt, rHex, rProto, rsHex, rsProto, rCT, rsCT) {
    if (!flow) return ''
    const rawBody = isReq ? flow.req_body : flow.resp_body
    if (!rawBody) return ''
    if (fmt === 'hex') return (isReq ? rHex : rsHex) || ''
    if (fmt === 'proto') return (isReq ? rProto : rsProto) || ''
    return getFormattedBodyText(rawBody, isReq ? rCT : rsCT, fmt)
  }

  $: activeBodySide =
    activeTab === 'request' && reqSubTab === 'body'
      ? 'req'
      : activeTab === 'response' && respSubTab === 'body'
        ? 'resp'
        : ''

  $: activeBodyText =
    activeBodySide && bodyFormat !== 'jwt' && bodyFormat !== 'b64'
      ? buildActiveBodyText(
          activeBodySide === 'req',
          selectedFlow,
          bodyFormat,
          reqHex,
          reqProto,
          respHex,
          respProto,
          reqContentType,
          respContentType
        )
      : ''

  function buildFlowSummaryActions(flow, tr, { isReplaying, isSignLoading, tab }) {
    if (!flow) return []
    const cryptoInput = flow.resp_body || flow.req_body || flow.url || ''
    return [
      {
        id: 'replay',
        label: tr('core.flows.replayBtn'),
        icon: 'play',
        primary: true,
        tone: 'secondary',
        loading: isReplaying,
        onClick: () => replayFlow(),
      },
      {
        id: 'modify',
        label: tr('core.flows.modifyBtn'),
        icon: 'edit',
        primary: true,
        tone: tab === 'replay' ? 'accent' : 'secondary',
        onClick: openReplayEditor,
      },
      {
        id: 'breakthrough',
        label: tr('core.flows.breakthroughAnalyzeBtn'),
        icon: 'target',
        primary: true,
        tone: 'primary',
        title: tr('core.flows.breakthroughAnalyzeTitle'),
        onClick: () => handoffToBreakthrough({ flowId: flow.id }),
      },
      {
        id: 'sign',
        label: tr('core.flows.signBtn'),
        icon: 'key',
        loading: isSignLoading,
        onClick: analyzeSign,
      },
      {
        id: 'parity',
        label: tr('core.flows.parityBtn'),
        icon: 'shield-check',
        onClick: () => openParityCheck(flow),
      },
      {
        id: 'deeptrace',
        label: tr('core.flows.sendDeepTraceBtn'),
        icon: 'git-branch',
        title: tr('core.flows.sendDeepTraceTitle'),
        onClick: () => sendFlowToDeepTrace(flow),
      },
      {
        id: 'frida',
        label: tr('core.flows.sendFridaBtn'),
        icon: 'zap',
        title: tr('core.flows.sendFridaTitle'),
        onClick: () => sendFlowToFrida(flow),
      },
      {
        id: 'cryptolab',
        label: tr('core.flows.cryptoLabShort'),
        icon: 'key',
        title: tr('core.flows.sendCryptoLabTitle'),
        onClick: () => handoffToCryptoLab({ input: cryptoInput, mode: 'pipeline' }),
      },
      {
        id: 'gateway',
        label: tr('core.flows.publishGatewayBtn'),
        icon: 'globe',
        title: tr('core.flows.publishGatewayTitle'),
        onClick: () => publishFlowToGateway(flow),
      },
      {
        id: 'recon',
        label: tr('core.flows.reconBtn'),
        icon: 'radar',
        onClick: () => openFlowInRecon(flow),
      },
      {
        id: 'blackboard',
        label: tr('core.flows.pinBlackboardBtn'),
        icon: 'layers',
        title: tr('core.flows.pinBlackboardTitle'),
        onClick: () => pinFlowToBlackboard(flow),
      },
      {
        id: 'note',
        label: tr('core.flows.pinNoteBtn'),
        icon: 'bookmark',
        onClick: () => pinFlowToNotes(flow),
      },
      {
        id: 'export',
        label: tr('core.flows.codeBtn'),
        icon: 'code',
        tone: tab === 'raw-export' ? 'accent' : 'default',
        onClick: () => switchTab('export'),
      },
    ]
  }

  $: activeBodyJwtItems =
    activeBodySide && bodyFormat === 'jwt' && selectedFlow
      ? extractJwtDecodes(
          activeBodySide === 'req' ? selectedFlow.req_body : selectedFlow.resp_body,
          activeBodySide === 'req' ? selectedFlow.req_headers : selectedFlow.resp_headers
        )
      : []

  $: activeBodyB64Items =
    activeBodySide && bodyFormat === 'b64' && selectedFlow
      ? decodeBase64Items(activeBodySide === 'req' ? selectedFlow.req_body : selectedFlow.resp_body)
      : []

  $: replayRespHeaderEntries = Object.entries(replayResult?.headers || {}).sort(([a], [b]) => a.localeCompare(b))
  $: replayRespContentType = getHeaderCI(replayResult?.headers, 'content-type')

  $: filteredWsFrames = wsFrames.filter((fr) => {
    const dir = normalizeWsDirection(fr.direction)
    if (wsDirFilter !== 'all' && dir !== wsDirFilter) return false
    const q = wsSearch.trim().toLowerCase()
    if (!q) return true
    return (
      String(fr.opcode || '').toLowerCase().includes(q) ||
      String(fr.payload || '').toLowerCase().includes(q) ||
      wsFrameTextPreview(fr).toLowerCase().includes(q)
    )
  })

  $: selectedWsFrame =
    filteredWsFrames.find((fr, idx) => String(fr.id || idx) === String(selectedWsFrameId)) ||
    filteredWsFrames[0] ||
    null

  $: filteredSseEvents = sseEvents.filter((ev) => {
    const q = sseSearch.trim().toLowerCase()
    if (!q) return true
    return (
      String(ev.event || '').toLowerCase().includes(q) ||
      String(ev.event_id || '').toLowerCase().includes(q) ||
      String(ev.data || '').toLowerCase().includes(q)
    )
  })

  $: allVisibleChecked =
    filteredFlows.length > 0 && filteredFlows.every((f) => checkedFlowIds.includes(f.id))

  $: filteredReqHeaders = filterHeaderEntries(selectedFlow?.req_headers, headerSearch)
  $: filteredRespHeaders = filterHeaderEntries(selectedFlow?.resp_headers, headerSearch)

  function toggleDeepInspect() {
    if (showDeepTabs) {
      deepInspectOpen = false
      if (isDeepTabActive) {
        activeTab = 'overview'
      }
    } else {
      deepInspectOpen = true
    }
  }

  function openProtobufBody() {
    if (!selectedFlow) return
    if (respIsProto || !reqIsProto) {
      activeTab = 'response'
      respSubTab = 'body'
    } else {
      activeTab = 'request'
      reqSubTab = 'body'
    }
    void switchBodyFormat('proto')
  }

  function switchTab(tabId) {
    let target = tabId
    if (tabId === 'export') {
      target = 'raw-export'
      rawExportSubTab = 'export'
    } else if (tabId === 'raw') {
      target = 'raw-export'
      rawExportSubTab = 'raw'
    } else if (tabId === 'ws') {
      target = 'streams'
      streamSubTab = 'ws'
    } else if (tabId === 'sse') {
      target = 'streams'
      streamSubTab = 'sse'
    }

    activeTab = target
    if (['streams', 'sign', 'replay', 'diff', 'raw-export'].includes(target)) {
      deepInspectOpen = true
    }

    if (target === 'raw-export' && rawExportSubTab === 'export' && selectedFlow) {
      generateExport()
    } else if (target === 'streams' && selectedFlow) {
      void loadFlowStreams(selectedFlow.id)
    } else if (target === 'replay' && selectedFlow && replayDraftFlowId !== selectedFlow.id) {
      populateReplayDraft(selectedFlow)
    } else if (target === 'sign' && selectedFlow && signResults.length === 0 && !signLoading && selectedFlow.sign_params?.length > 0) {
      void analyzeSign()
    }
  }

  // ==================== API Groups ====================

  async function loadGroups() {
    try {
      apiGroups = (await appApi()?.GetAPIGroups?.()) || []
    } catch (e) {
      console.error(e)
    }
  }

  function setViewMode(mode) {
    viewMode = mode
    if (mode === 'grouped') loadGroups()
  }

  // ==================== Device Screen Mirror (Native MJPEG) & Shell ====================

  const QUALITY_PRESETS = [
    { value: 35, labelKey: 'core.flows.devQualityLow' },
    { value: 70, labelKey: 'core.flows.devQualityBalanced' },
    { value: 90, labelKey: 'core.flows.devQualityHd' },
  ]

  function clearStreamTimers() {
    if (statsTimer) {
      clearInterval(statsTimer)
      statsTimer = null
    }
    if (fallbackTimer) {
      clearTimeout(fallbackTimer)
      fallbackTimer = null
    }
    if (qualityDebounceTimer) {
      clearTimeout(qualityDebounceTimer)
      qualityDebounceTimer = null
    }
    if (tapRippleTimer) {
      clearTimeout(tapRippleTimer)
      tapRippleTimer = null
    }
  }

  async function pollStreamStats() {
    if (!screenActive || statsInFlight) return
    const api = appApi()
    if (!api?.GetScreenStreamStats) return
    statsInFlight = true
    try {
      const st = await api.GetScreenStreamStats()
      if (st && screenActive) {
        streamStats = st
        if (st.engine) activeScreenEngine = st.engine
        if (st.width > 0 && st.height > 0) screenSize = [st.width, st.height]
      }
    } catch (_) {}
    statsInFlight = false
  }

  async function startScreen() {
    const api = appApi()
    if (!api) return
    const seq = ++screenStartSeq
    clearStreamTimers()
    screenStarting = true
    screenInterrupted = false
    screenError = ''
    screenFallbackReason = ''
    streamUrl = ''
    screenSrc = ''

    try {
      const devs = await refreshDevicesShared({ force: false })
      if (seq !== screenStartSeq) return
      if (devs && devs.length > 0) {
        const preferred = pickPreferredDevice(devs, deviceSerial)
        if (preferred?.serial) {
          deviceSerial = preferred.serial
        }
      } else {
        deviceSerial = ''
        screenActive = false
        screenStarting = false
        return
      }
    } catch (e) {
      if (seq !== screenStartSeq) return
      screenError = String(e)
      screenActive = false
      screenStarting = false
      return
    }

    if (shellTabs.length === 0) addShellTab()

    // Prefer native loopback HTTP MJPEG stream (WebKit C++ off-main-thread decode)
    if (api.StartScreenStream) {
      try {
        const targetFps = screenEngine === 'fast' ? 15 : 30
        const info = await api.StartScreenStream(deviceSerial, screenEngine, screenQuality, targetFps)
        if (seq !== screenStartSeq) {
          api.StopScreenStream?.().catch(() => {})
          return
        }
        streamUrl = info?.url || ''
        activeScreenEngine = info?.engine || (screenEngine === 'auto' ? 'fast' : screenEngine)
        scrcpyReady = Boolean(info?.scrcpy_ready)
        screenFallbackReason = info?.fallback_reason || ''
        if (info?.width > 0 && info?.height > 0) {
          screenSize = [info.width, info.height]
        }
        screenActive = true
        screenStarting = false
        streamStats = {
          active: true,
          engine: activeScreenEngine,
          fps: 0,
          latency_ms: 0,
          frames: 0,
          errors: 0,
        }
        pollStreamStats()
        statsTimer = setInterval(pollStreamStats, 1500)
        return
      } catch (e) {
        if (seq !== screenStartSeq) return
        screenError = String(e)
        screenActive = false
        screenStarting = false
        toast.error(translate('core.flows.devStreamError', { err: e }))
        return
      }
    }

    // Legacy single-flight guarded fallback (only if StartScreenStream is unavailable)
    try {
      const sz = await api.GetScreenSize?.(deviceSerial)
      if (Array.isArray(sz) && sz.length === 2) screenSize = sz
      scrcpyReady = Boolean(await api.IsScrcpyReady?.(deviceSerial))
    } catch (_) {}
    if (seq !== screenStartSeq) return
    activeScreenEngine = screenEngine === 'scrcpy' && scrcpyReady ? 'scrcpy' : 'fast'
    screenActive = true
    screenStarting = false
    captureFrameFallback(seq)
  }

  function stopScreen() {
    screenStartSeq += 1
    screenActive = false
    screenStarting = false
    screenInterrupted = false
    pointerGesture = null
    clearStreamTimers()
    streamUrl = ''
    screenSrc = ''
    streamStats = { active: false, engine: '', fps: 0, latency_ms: 0, frames: 0, errors: 0 }
    if (screenImgEl) {
      try {
        screenImgEl.src = ''
      } catch (_) {}
    }
    appApi()?.StopScreenStream?.().catch(() => {})
  }

  async function captureFrameFallback(seq) {
    if (!screenActive || seq !== screenStartSeq || fallbackInFlight) return
    const api = appApi()
    if (!api) return
    fallbackInFlight = true
    try {
      if (activeScreenEngine === 'scrcpy' && api.CaptureScrcpy) {
        screenSrc = await api.CaptureScrcpy(deviceSerial)
      } else if (api.CaptureScreenScaled) {
        screenSrc = await api.CaptureScreenScaled(deviceSerial, screenQuality)
      }
    } catch (_) {
      /* skip frame */
    }
    fallbackInFlight = false
    if (screenActive && seq === screenStartSeq && !streamUrl) {
      const delay = activeScreenEngine === 'scrcpy' ? 60 : 250
      fallbackTimer = setTimeout(() => captureFrameFallback(seq), delay)
    }
  }

  function handleStreamError() {
    if (!screenActive || !streamUrl) return
    screenInterrupted = true
  }

  function handleStreamLoad() {
    screenInterrupted = false
    screenError = ''
  }

  async function switchEngine(engine) {
    if (screenEngine === engine && screenActive) return
    screenEngine = engine
    if (screenActive || rightPanel === 'device') {
      await startScreen()
    }
  }

  function selectQuality(q) {
    if (screenQuality === q) return
    screenQuality = q
    if (screenActive) {
      clearTimeout(qualityDebounceTimer)
      qualityDebounceTimer = setTimeout(() => {
        if (screenActive) startScreen()
      }, 180)
    }
  }

  async function deployScrcpy() {
    const api = appApi()
    if (!api?.DeployScrcpy) return
    scrcpyDeploying = true
    try {
      const msg = await api.DeployScrcpy(deviceSerial)
      scrcpyReady = true
      toast.success(msg || translate('core.flows.toast.scrcpyDeployed'))
      if (screenActive) {
        screenEngine = 'auto'
        await startScreen()
      }
    } catch (e) {
      toast.error(translate('core.flows.toast.scrcpyDeployFailed', { err: e }))
    }
    scrcpyDeploying = false
  }

  function mapClientToDevice(clientX, clientY) {
    if (!screenImgEl) return null
    const rect = screenImgEl.getBoundingClientRect()
    if (rect.width <= 0 || rect.height <= 0) return null

    // Account for object-fit: contain letterboxing inside the img element
    const natW = screenImgEl.naturalWidth || screenSize[0] || 1080
    const natH = screenImgEl.naturalHeight || screenSize[1] || 2400
    const boxAspect = rect.width / rect.height
    const imgAspect = natW / natH

    let renderW = rect.width
    let renderH = rect.height
    let offsetX = 0
    let offsetY = 0

    if (boxAspect > imgAspect) {
      renderW = rect.height * imgAspect
      offsetX = (rect.width - renderW) / 2
    } else if (boxAspect < imgAspect) {
      renderH = rect.width / imgAspect
      offsetY = (rect.height - renderH) / 2
    }

    const relX = clientX - rect.left - offsetX
    const relY = clientY - rect.top - offsetY
    const nx = Math.max(0, Math.min(1, relX / renderW))
    const ny = Math.max(0, Math.min(1, relY / renderH))

    const boxRect = screenBoxEl ? screenBoxEl.getBoundingClientRect() : rect
    return {
      devX: Math.round(nx * (screenSize[0] || natW)),
      devY: Math.round(ny * (screenSize[1] || natH)),
      uiX: clientX - boxRect.left,
      uiY: clientY - boxRect.top,
    }
  }

  function handleScreenPointerDown(e) {
    if (e.button !== 0 || !deviceSerial) return
    const pt = mapClientToDevice(e.clientX, e.clientY)
    if (!pt) return
    e.preventDefault()
    try {
      e.currentTarget.setPointerCapture(e.pointerId)
    } catch (_) {}
    pointerGesture = {
      pointerId: e.pointerId,
      startX: pt.uiX,
      startY: pt.uiY,
      curX: pt.uiX,
      curY: pt.uiY,
      startTime: performance.now(),
      devX1: pt.devX,
      devY1: pt.devY,
      devX2: pt.devX,
      devY2: pt.devY,
      isDrag: false,
    }
  }

  function handleScreenPointerMove(e) {
    if (!pointerGesture || e.pointerId !== pointerGesture.pointerId) return
    const pt = mapClientToDevice(e.clientX, e.clientY)
    if (!pt) return
    const dist = Math.hypot(pt.uiX - pointerGesture.startX, pt.uiY - pointerGesture.startY)
    pointerGesture = {
      ...pointerGesture,
      curX: pt.uiX,
      curY: pt.uiY,
      devX2: pt.devX,
      devY2: pt.devY,
      isDrag: pointerGesture.isDrag || dist > 8,
    }
  }

  async function handleScreenPointerUp(e) {
    if (!pointerGesture || e.pointerId !== pointerGesture.pointerId) return
    const g = pointerGesture
    pointerGesture = null
    try {
      e.currentTarget.releasePointerCapture(e.pointerId)
    } catch (_) {}

    const api = appApi()
    if (!api || !deviceSerial) return

    if (g.isDrag && api.DeviceSwipe) {
      const duration = Math.max(80, Math.min(800, Math.round(performance.now() - g.startTime)))
      try {
        await api.DeviceSwipe(deviceSerial, g.devX1, g.devY1, g.devX2, g.devY2, duration)
      } catch (err) {
        console.error(err)
      }
    } else if (api.DeviceTap) {
      tapRipple = { x: g.startX, y: g.startY, id: Date.now() }
      clearTimeout(tapRippleTimer)
      tapRippleTimer = setTimeout(() => {
        tapRipple = null
      }, 380)
      try {
        await api.DeviceTap(deviceSerial, g.devX1, g.devY1)
      } catch (err) {
        console.error(err)
      }
    }
  }

  function handleScreenPointerCancel() {
    pointerGesture = null
  }

  async function deviceBack() {
    if (!deviceSerial) return
    await appApi()?.DeviceBack?.(deviceSerial)
  }

  async function deviceHome() {
    if (!deviceSerial) return
    await appApi()?.DeviceHome?.(deviceSerial)
  }

  async function deviceRecent() {
    if (!deviceSerial) return
    await appApi()?.DeviceKeyEvent?.(deviceSerial, 187)
  }

  function toggleRightPanel(panel) {
    rightPanel = panel
    if (panel === 'device') {
      if (!screenActive && !screenStarting) startScreen()
    } else if (screenActive || screenStarting) {
      stopScreen()
    }
  }

  function addShellTab() {
    shellTabCounter++
    const tab = {
      id: `sh-${shellTabCounter}`,
      label: `sh-${shellTabCounter}`,
      content: '$ ',
      inputStart: 2,
      history: [],
      histIdx: -1,
    }
    shellTabs = [...shellTabs, tab]
    activeShellTab = tab.id
  }

  function closeShellTab(id) {
    shellTabs = shellTabs.filter((t) => t.id !== id)
    if (activeShellTab === id) {
      activeShellTab = shellTabs.length > 0 ? shellTabs[shellTabs.length - 1].id : null
    }
  }

  function getShellTab(id) {
    return shellTabs.find((t) => t.id === id)
  }

  async function handleShellKey(e, tabId) {
    const tab = getShellTab(tabId)
    if (!tab) return

    if (e.key === 'l' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault()
      tab.content = '$ '
      tab.inputStart = 2
      shellTabs = shellTabs
      return
    }
    if ((e.ctrlKey || e.metaKey) && e.key === 't') {
      e.preventDefault()
      addShellTab()
      return
    }
    if (e.key === 'Enter') {
      e.preventDefault()
      const input = tab.content.slice(tab.inputStart).trim()
      if (input) {
        tab.history = [...tab.history, input]
        tab.histIdx = -1
      }
      tab.content += '\n'
      if (input === 'clear' || input === 'cls') {
        tab.content = ''
      } else if (input) {
        try {
          const r = await appApi().ExecCommand(input)
          if (r) tab.content += r + '\n'
        } catch (err) {
          tab.content += `error: ${err}\n`
        }
      }
      tab.content += '$ '
      tab.inputStart = tab.content.length
      shellTabs = shellTabs
      await tick()
      const el = e.target
      if (el) {
        el.scrollTop = el.scrollHeight
        el.setSelectionRange(tab.content.length, tab.content.length)
      }
      return
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (tab.history.length > 0) {
        if (tab.histIdx < 0) tab.histIdx = tab.history.length
        tab.histIdx = Math.max(0, tab.histIdx - 1)
        tab.content = tab.content.slice(0, tab.inputStart) + tab.history[tab.histIdx]
        shellTabs = shellTabs
      }
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (tab.histIdx >= 0) {
        tab.histIdx++
        tab.content =
          tab.histIdx >= tab.history.length
            ? tab.content.slice(0, tab.inputStart)
            : tab.content.slice(0, tab.inputStart) + tab.history[tab.histIdx]
        if (tab.histIdx >= tab.history.length) tab.histIdx = -1
        shellTabs = shellTabs
      }
      return
    }
    if (e.target.selectionStart < tab.inputStart && (e.key === 'Backspace' || e.key.length === 1)) {
      e.preventDefault()
      e.target.setSelectionRange(tab.content.length, tab.content.length)
    }
  }

  function handleShellInput(e, tabId) {
    const tab = getShellTab(tabId)
    if (!tab) return
    if (e.target.value.length < tab.inputStart) {
      e.target.value = tab.content
      e.target.setSelectionRange(tab.content.length, tab.content.length)
    } else {
      tab.content = e.target.value
    }
    shellTabs = shellTabs
  }

  // ==================== Keyboard Navigation ====================

  async function stepSelection(delta) {
    if (viewMode !== 'list' || filteredFlows.length === 0) return
    const currentIdx = selectedFlow ? filteredFlows.findIndex((f) => f.id === selectedFlow.id) : -1
    let nextIdx
    if (currentIdx === -1) {
      nextIdx = delta > 0 ? 0 : filteredFlows.length - 1
    } else {
      nextIdx = Math.max(0, Math.min(filteredFlows.length - 1, currentIdx + delta))
    }
    const target = filteredFlows[nextIdx]
    if (target && target.id !== selectedFlow?.id) {
      await selectFlow(target)
      await tick()
      const row = listBodyEl?.querySelector(`[data-flow-id="${CSS.escape(String(target.id))}"]`)
      row?.scrollIntoView({ block: 'nearest' })
    }
  }

  function handleWindowMouseDown(e) {
    if (moreMenuOpen && moreMenuEl && !moreMenuEl.contains(e.target)) {
      moreMenuOpen = false
    }
  }

  function handleKeydown(e) {
    if (e.key === 'Escape') {
      if (moreMenuOpen) {
        moreMenuOpen = false
        return
      }
      if (ctxMenu) {
        ctxMenu = null
        return
      }
      if (pluginModal) {
        pluginModal = null
        return
      }
      if (showSequenceModal) {
        showSequenceModal = false
        return
      }
      if (showHarImport) {
        showHarImport = false
        return
      }
      if (compareResult) {
        compareResult = null
        return
      }
      if (selectedFlow && !isEditableTarget(e.target)) {
        selectedFlow = null
        return
      }
      return
    }

    if (isEditableTarget(e.target)) return
    if (e.metaKey || e.ctrlKey || e.altKey) return

    if (e.key === '/') {
      e.preventDefault()
      searchInputEl?.focus()
      searchInputEl?.select()
      return
    }
    if (e.key === 'ArrowDown' || e.key === 'j') {
      e.preventDefault()
      stepSelection(1)
      return
    }
    if (e.key === 'ArrowUp' || e.key === 'k') {
      e.preventDefault()
      stepSelection(-1)
      return
    }
  }

  // ==================== Lifecycle ====================

  // Re-register command palette items reactively when locale changes
  $: {
    const _t = $t
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
    if (typeof window !== 'undefined') {
      const cat = _t('nav.flows.title') !== 'nav.flows.title' ? _t('nav.flows.title') : 'Traffic Inspector'
      unregisterCmds = registerCommands([
        {
          id: 'flows:toggle-layout',
          label: _t('core.flows.cmd.toggleLayout'),
          category: cat,
          icon: 'columns',
          run: () => (splitDirection = splitDirection === 'horizontal' ? 'vertical' : 'horizontal'),
        },
        {
          id: 'flows:toggle-grouping',
          label: _t('core.flows.cmd.toggleGrouping'),
          category: cat,
          icon: 'layers',
          run: () => setViewMode(viewMode === 'list' ? 'grouped' : 'list'),
        },
        {
          id: 'flows:open-plugin-workbench',
          label: _t('core.flows.cmd.openPluginWorkbench'),
          category: cat,
          icon: 'puzzle',
          run: () => toggleRightPanel('plugins'),
        },
        {
          id: 'flows:import-har',
          label: _t('core.flows.cmd.importHar'),
          category: cat,
          icon: 'upload',
          run: () => (showHarImport = true),
        },
        {
          id: 'flows:export-jsonl',
          label: _t('core.flows.cmd.exportJsonl'),
          category: cat,
          icon: 'download',
          run: exportAgentJSONL,
        },
      ])
    }
  }

  onMount(async () => {
    loadFlows()
    loadPlugins()
    loadActiveRules()
    loadLanguages()

    try {
      capturePaused = Boolean(await appApi()?.IsPaused?.())
    } catch (_) {}

    if (rightPanel === 'device') {
      startScreen()
    }

    if (window.runtime?.EventsOn) {
      const offFlow = window.runtime.EventsOn('proxy:flow', queueFlowRefresh)
      if (typeof offFlow === 'function') unsubs.push(offFlow)

      const offCap = window.runtime.EventsOn('proxy:capture', (ev) => {
        if (typeof ev?.paused === 'boolean') capturePaused = ev.paused
      })
      if (typeof offCap === 'function') unsubs.push(offCap)

      const offWs = window.runtime.EventsOn('flow:ws-frame', (frame) => {
        if (!frame || !selectedFlow) return
        if (String(frame.flow_id || '') !== String(selectedFlow.id)) return
        wsApiSupported = true
        const fid = String(frame.id || `${frame.timestamp || Date.now()}-${wsFrames.length}`)
        if (wsFrames.some((existing) => String(existing.id || '') === fid)) return
        wsFrames = [...wsFrames, { ...frame, id: fid }].slice(-2000)
      })
      if (typeof offWs === 'function') unsubs.push(offWs)

      const offSse = window.runtime.EventsOn('flow:sse-event', (ev) => {
        if (!ev || !selectedFlow) return
        if (String(ev.flow_id || '') !== String(selectedFlow.id)) return
        sseApiSupported = true
        const eid = String(ev.id || `${ev.timestamp || Date.now()}-${sseEvents.length}`)
        if (sseEvents.some((existing) => String(existing.id || '') === eid)) return
        sseEvents = [...sseEvents, { ...ev, id: eid }].slice(-2000)
      })
      if (typeof offSse === 'function') unsubs.push(offSse)
    }

    pollInterval = setInterval(() => {
      loadFlows()
      loadActiveRules()
    }, 2000)
  })

  onDestroy(() => {
    clearInterval(pollInterval)
    clearTimeout(flowRefreshTimer)
    clearTimeout(searchDebounceTimer)
    for (const off of unsubs) {
      try { off() } catch (_) {}
    }
    unsubs = []
    if (unregisterCmds) unregisterCmds()
    stopScreen()
  })
</script>

<svelte:window on:keydown={handleKeydown} on:mousedown={handleWindowMouseDown} />

<div class="flows-page">
  <!-- Tier 1: Streamlined 6-Control Primary Toolbar -->
  <header class="toolbar-primary">
    <div class="flows-search-wrap">
      <SearchInput
        bind:inputEl={searchInputEl}
        bind:value={filterSearch}
        size="xs"
        kbd="/"
        placeholder={$t('core.flows.searchPlaceholder')}
        ariaLabel={$t('core.flows.searchAria')}
        on:input={debouncedLoadFlows}
        on:clear={loadFlows}
      />
    </div>

    <div class="host-box">
      <Icon name="globe" size={13} />
      <input
        type="text"
        list="cap-host-suggestions"
        bind:value={filterHost}
        on:input={debouncedLoadFlows}
        placeholder={$t('core.flows.hostPlaceholder')}
        aria-label={$t('core.flows.hostAria')}
      />
      {#if filterHost}
        <button class="clear-x" type="button" title={$t('core.flows.clearHost')} on:click={() => { filterHost = ''; loadFlows() }}>
          <Icon name="x" size={12} />
        </button>
      {/if}
      <datalist id="cap-host-suggestions">
        {#each distinctHosts as h}
          <option value={h} />
        {/each}
      </datalist>
    </div>

    {#if $activeWorkspace}
      <button
        type="button"
        class="ws-scope-pill"
        class:active={$workspaceScopeFlows}
        class:enforced={wsDomainFilterActive}
        title={wsScopeTooltip}
        aria-pressed={$workspaceScopeFlows}
        on:click={() => workspaceScopeFlows.update((v) => !v)}
      >
        <Icon name="folder" size={12} />
        <span class="ws-scope-label">{$t('workspace.scope.pillLabel')}</span>
        {#if wsScopedDomains.length > 0}
          <span class="ws-scope-cnt mono tabular-nums">{wsScopedDomains.length}</span>
        {/if}
      </button>
    {/if}

    <div class="toolbar-count mono tabular-nums" title={$t('core.flows.countTitle')}>
      {#if filteredFlows.length !== flows.length}
        <span class="cnt-hi">{filteredFlows.length}</span><span class="cnt-sep">/</span>{flows.length}
      {:else}
        <span class="cnt-hi">{flows.length}</span>
      {/if}
      <span class="cnt-label">{$t('core.flows.flowsUnit')}</span>
    </div>

    <div class="toolbar-actions">
      <Button
        variant="secondary"
        size="xs"
        icon="arrow-down"
        active={liveFollow}
        title={$t('core.flows.followTitle')}
        on:click={() => (liveFollow = !liveFollow)}
      >
        {$t('core.flows.follow')}
      </Button>

      <Button
        variant={capturePaused ? 'success' : 'secondary'}
        size="xs"
        icon={capturePaused ? 'play' : 'pause'}
        title={capturePaused ? $t('core.flows.resumeTitle') : $t('core.flows.pauseTitle')}
        on:click={toggleCapturePause}
      >
        {capturePaused ? $t('core.flows.resume') : $t('core.flows.pause')}
      </Button>

      <Button
        variant="secondary"
        size="xs"
        icon="filter"
        iconRight={showFacetsBar ? 'chevron-up' : 'chevron-down'}
        active={showFacetsBar || activeFacetCount > 0}
        on:click={() => (filtersOpen = !filtersOpen)}
      >
        {$t('ui.filters')}{#if activeFacetCount > 0} ({activeFacetCount}){/if}
      </Button>

      <div class="more-menu-wrap" bind:this={moreMenuEl}>
        <Button
          variant="secondary"
          size="xs"
          icon="more-vertical"
          iconRight="chevron-down"
          active={moreMenuOpen || hasActiveBreakthroughDossier || showHarImport || checkedFlowIds.length > 0}
          aria-haspopup="menu"
          aria-expanded={moreMenuOpen}
          on:click={() => (moreMenuOpen = !moreMenuOpen)}
        >
          {$t('ui.more')}
        </Button>

        {#if moreMenuOpen}
          <div class="more-popover" role="menu">
            <button
              type="button"
              role="menuitem"
              class="more-item accent"
              title={$t('core.flows.breakthroughToolbarTitle')}
              on:click={() => { moreMenuOpen = false; handoffToBreakthrough({ mode: 'discover' }) }}
            >
              <Icon name="target" size={13} />
              <span>{$t('core.flows.breakthroughToolbarBtn')}</span>
              {#if hasActiveBreakthroughDossier}
                <span class="bt-active-dot" aria-hidden="true"></span>
              {/if}
            </button>

            <button
              type="button"
              role="menuitem"
              class="more-item"
              title={$t('core.flows.seqToolbarTitle')}
              on:click={() => { moreMenuOpen = false; openSequenceModal() }}
            >
              <Icon name="repeat" size={13} />
              <span>{$t('core.flows.seqToolbarBtn')}{#if checkedFlowIds.length > 0} ({checkedFlowIds.length}){/if}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              class="more-item"
              title={$t('core.flows.harTitle')}
              on:click={() => { moreMenuOpen = false; showHarImport = !showHarImport }}
            >
              <Icon name="upload" size={13} />
              <span>{$t('core.flows.harBtn')}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              class="more-item"
              title={$t('core.flows.jsonlTitle')}
              on:click={() => { moreMenuOpen = false; exportAgentJSONL() }}
            >
              <Icon name="download" size={13} />
              <span>{$t('core.flows.jsonlBtn')}</span>
            </button>

            <div class="more-sep"></div>

            <button
              type="button"
              role="menuitem"
              class="more-item"
              title={viewMode === 'list' ? $t('core.flows.viewGroupedTitle') : $t('core.flows.viewFlatTitle')}
              on:click={() => { setViewMode(viewMode === 'list' ? 'grouped' : 'list'); moreMenuOpen = false }}
            >
              <Icon name={viewMode === 'list' ? 'layers' : 'list'} size={13} />
              <span>{viewMode === 'list' ? $t('core.flows.viewGroupedTitle') : $t('core.flows.viewFlatTitle')}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              class="more-item"
              title={splitDirection === 'horizontal' ? $t('core.flows.splitVerticalTitle') : $t('core.flows.splitHorizontalTitle')}
              on:click={() => { splitDirection = splitDirection === 'horizontal' ? 'vertical' : 'horizontal'; moreMenuOpen = false }}
            >
              <Icon name={splitDirection === 'horizontal' ? 'rows' : 'columns'} size={13} />
              <span>{splitDirection === 'horizontal' ? $t('core.flows.splitVerticalTitle') : $t('core.flows.splitHorizontalTitle')}</span>
            </button>

            <div class="more-sep"></div>

            <button
              type="button"
              role="menuitem"
              class="more-item danger"
              title={$t('core.flows.clearAllTitle')}
              on:click={() => { moreMenuOpen = false; clearFlows() }}
            >
              <Icon name="trash" size={13} />
              <span>{$t('core.flows.clearAllTitle')}</span>
            </button>
          </div>
        {/if}
      </div>
    </div>
  </header>

  <!-- Tier 2: Progressive Disclosure Quick Facet Filter Pills (0px by default) -->
  {#if showFacetsBar}
    <div class="toolbar-facets">
      <div class="facet-group">
        {#each METHODS as m}
          <button
            class="facet-pill method-pill"
            class:active={filterMethod === m}
            data-method={m || 'ALL'}
            type="button"
            on:click={() => { filterMethod = m; loadFlows() }}
          >
            {m || $t('core.flows.facetAll')}
          </button>
        {/each}
      </div>

      <span class="facet-divider"></span>

      <div class="facet-group">
        {#each STATUS_CLASSES as st}
          <button
            class="facet-pill status-pill"
            class:active={filterStatus === st.id}
            data-status={st.id || 'all'}
            type="button"
            on:click={() => (filterStatus = st.id)}
          >
            {st.label}
          </button>
        {/each}
      </div>

      <span class="facet-divider"></span>

      <div class="facet-group">
        {#each CONTENT_TYPES as ct}
          <button
            class="facet-pill"
            class:active={filterType === ct.id}
            type="button"
            on:click={() => (filterType = ct.id)}
          >
            {ct.label}
          </button>
        {/each}
      </div>

      {#if hasActiveFilters}
        <button class="facet-reset" type="button" on:click={resetFilters}>
          <Icon name="x" size={11} />
          <span>{$t('core.flows.resetFilters')}</span>
        </button>
      {/if}

      {#if checkedFlowIds.length > 0}
        <div class="seq-select-chip">
          <Icon name="repeat" size={12} />
          <span class="mono">{$t('core.flows.seqSelectedCount', { count: checkedFlowIds.length })}</span>
          <button type="button" class="seq-chip-act" on:click={openSequenceModal}>
            {$t('core.flows.seqCreateOpenBtn')}
          </button>
          <button type="button" title={$t('core.flows.seqClearSelection')} on:click={() => (checkedFlowIds = [])}>
            <Icon name="x" size={11} />
          </button>
        </div>
      {/if}

      {#if compareBaseId}
        <div class="compare-chip">
          <Icon name="diff" size={12} />
          <span class="mono truncate">{$t('core.flows.compareBase', { label: compareBaseLabel })}</span>
          <button type="button" title={$t('core.flows.clearCompareBase')} on:click={clearCompareBase}>
            <Icon name="x" size={11} />
          </button>
        </div>
      {/if}
    </div>
  {/if}

  <!-- Collapsible HAR Import Bar -->
  {#if showHarImport}
    <div class="har-bar">
      <Icon name="upload" size={14} />
      <span class="har-label">{$t('core.flows.harLabel')}</span>
      <form class="har-picker-wrap" on:submit|preventDefault={importHar}>
        <PathPickerInput
          bind:value={harPath}
          mode="file"
          size="xs"
          exts={['har', 'json']}
          title={$t('core.flows.harDialogTitle')}
          placeholder={$t('core.flows.harPlaceholder')}
        />
      </form>
      <Button variant="primary" size="xs" loading={harImporting} disabled={!harPath.trim()} on:click={importHar}>{$t('core.flows.harImportBtn')}</Button>
      <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('core.flows.harCloseTitle')} on:click={() => (showHarImport = false)} />
    </div>
  {/if}

  <!-- Main Resizable Split Workspace -->
  <div class="workspace">
    <SplitPane
      direction={splitDirection}
      initialSize={46}
      minPrimary={24}
      minSecondary={26}
      storageKey="cap.flows.splitSize"
    >
      <!-- PRIMARY PANE: Flow List / API Groups -->
      <div slot="primary" class="list-pane">
        {#if copilotFilterActive}
          <div class="copilot-filter-banner" role="status">
            <div class="cfb-left">
              <span class="cfb-icon" aria-hidden="true">
                <Icon name="sparkles" size={13} />
              </span>
              <span class="cfb-prefix">{$t('copilot.flowBanner.prefix')}</span>
              <span
                class="cfb-reason truncate"
                title={maskPathsInText($copilotFlowFilter?.reason || $copilotFlowFilter?.query || $copilotFlowFilter?.host || '', $privacyConfig)}
              >
                {maskPathsInText($copilotFlowFilter?.reason || $copilotFlowFilter?.query || $copilotFlowFilter?.host || $copilotFlowFilter?.method || 'Flows', $privacyConfig)}
              </span>
              <span class="cfb-sep">·</span>
              <span class="cfb-count mono tabular-nums">
                {$t('copilot.flowBanner.matched', { count: filteredFlows.length })}
              </span>
            </div>
            <div class="cfb-actions">
              <button
                type="button"
                class="cfb-ask-btn"
                on:click={() => handoffToCopilot({
                  caseId: $activeRECase?.id || '',
                  module: 'flows',
                  selectedFlowId: selectedFlow?.id || '',
                })}
              >
                <Icon name="sparkles" size={11} />
                <span>{$t('copilot.flowBanner.askMore')}</span>
              </button>
              <button
                type="button"
                class="cfb-clear-btn"
                on:click={clearCopilotFlowFilter}
              >
                <Icon name="x" size={11} />
                <span>{$t('copilot.flowBanner.clear')}</span>
              </button>
            </div>
          </div>
        {/if}

        {#if viewMode === 'list'}
          <div class="table-head mono">
            <span class="c-chk" title={$t('core.flows.seqSelectAllTitle')}>
              <input
                type="checkbox"
                checked={allVisibleChecked}
                disabled={filteredFlows.length === 0}
                aria-label={$t('core.flows.seqSelectAllTitle')}
                on:change={() => toggleSelectAllVisible(filteredFlows, checkedFlowIds)}
              />
            </span>
            <span class="c-rule" title={$t('core.flows.colRuleTitle')}></span>
            <span class="c-id">#</span>
            <span class="c-method">{$t('core.flows.colMethod')}</span>
            <span class="c-status">{$t('core.flows.colStatus')}</span>
            <span class="c-endpoint">{$t('core.flows.colEndpoint')}</span>
            <span class="c-type">{$t('core.flows.colType')}</span>
            <span class="c-lat">{$t('core.flows.colLatency')}</span>
            <span class="c-time">{$t('core.flows.colTime')}</span>
          </div>
        {/if}

        <div class="list-scroll" bind:this={listBodyEl}>
          {#if viewMode === 'grouped'}
            {#if apiGroups.length === 0}
              <EmptyState
                icon="layers"
                title={$t('core.flows.emptyGroupsTitle')}
                description={$t('core.flows.emptyGroupsDesc')}
                compact
              >
                <Button variant="secondary" size="xs" icon="list" on:click={() => setViewMode('list')}>
                  {$t('core.flows.flatListBtn')}
                </Button>
              </EmptyState>
            {:else}
              {#each apiGroups as group}
                <div class="group-section">
                  <div class="group-head">
                    <Icon name="globe" size={12} />
                    <span class="group-host mono">{group.host}</span>
                    <span class="group-prefix mono truncate">{group.prefix}</span>
                    <Badge variant="neutral" size="xs" mono>{group.count}</Badge>
                  </div>
                  {#each group.endpoints || [] as ep}
                    <button
                      class="group-ep-row"
                      type="button"
                      on:click={() => {
                        filterHost = group.host
                        filterSearch = ep.path
                        viewMode = 'list'
                        loadFlows()
                      }}
                    >
                      <Badge method={ep.method} size="xs" />
                      <span class="ep-path mono truncate">{ep.path}</span>
                      <span class="ep-lat mono tabular-nums">{formatDuration(ep.avg_ms)}</span>
                      <span class="ep-hits mono tabular-nums">×{ep.count}</span>
                    </button>
                  {/each}
                </div>
              {/each}
            {/if}
          {:else if filteredFlows.length === 0}
            <EmptyState
              icon={hasActiveFilters ? 'filter' : 'radar'}
              title={hasActiveFilters ? $t('core.flows.emptyFilterTitle') : $t('core.flows.emptyTrafficTitle')}
              description={hasActiveFilters
                ? $t('core.flows.emptyFilterDesc')
                : $t('core.flows.emptyTrafficDesc')}
            >
              {#if hasActiveFilters}
                <Button variant="secondary" size="sm" icon="x" on:click={resetFilters}>
                  {$t('core.flows.resetFiltersBtn')}
                </Button>
              {:else}
                <Button variant="primary" size="sm" icon="radio" on:click={() => navigate('capture')}>
                  {$t('core.flows.openCaptureBtn')}
                </Button>
              {/if}
            </EmptyState>
          {:else}
            {#each filteredFlows as f (f.id)}
              {@const rule = matchingRule(f, activeRules)}
              {@const parts = splitPathQuery(f)}
              {@const latPct = Math.min(100, Math.max(4, Math.round(((Number(f.latency_ms) || 0) / maxLatency) * 100)))}
              {@const checked = isFlowChecked(f.id, checkedFlowIds)}
              {@const seqOrder = flowCheckOrder(f.id, checkedFlowIds)}
              <div
                class="flow-row-wrap"
                class:selected={selectedFlow && selectedFlow.id === f.id}
                class:has-rule={Boolean(rule)}
                class:is-base={compareBaseId === f.id}
                class:is-checked={checked}
                data-flow-id={f.id}
                role="row"
              >
                <span class="c-chk" title={seqOrder ? $t('core.flows.seqStepBadge', { n: seqOrder }) : $t('core.flows.seqToggleTitle')}>
                  <input
                    type="checkbox"
                    {checked}
                    aria-label={$t('core.flows.seqToggleTitle')}
                    on:change={() => toggleFlowCheck(f.id)}
                  />
                </span>
                <button
                  class="flow-row"
                  type="button"
                  on:click={() => selectFlow(f)}
                  on:contextmenu={(e) => showContextMenu(e, f)}
                >
                  <span class="c-rule" title={rule ? $t('core.flows.ruleTooltip', { name: rule.name }) : ''}>
                    {#if rule}
                      <Icon name={ruleIconName(rule)} size={11} />
                    {/if}
                  </span>
                  <span class="c-id mono tabular-nums">{f.id}</span>
                  <span class="c-method">
                    <Badge method={f.method} size="xs" />
                  </span>
                  <span class="c-status">
                    <Badge status={f.status} size="xs" />
                  </span>
                  <span class="c-endpoint mono" title={f.url}>
                    <span class="ep-host">{f.host}</span><span class="ep-p">{parts.path}</span>{#if parts.query}<span class="ep-q">{parts.query}</span>{/if}
                  </span>
                  <span class="c-type mono">{shortContentType(f.body_type)}</span>
                  <span class="c-lat mono tabular-nums lat-{latencyTone(f.latency_ms)}">
                    <span class="lat-val">{formatDuration(f.latency_ms)}</span>
                    <span class="lat-track"><span class="lat-fill" style="width:{latPct}%"></span></span>
                  </span>
                  <span class="c-time mono tabular-nums">{f.time}</span>
                </button>
              </div>
            {/each}
          {/if}
        </div>
      </div>

      <!-- SECONDARY PANE: Inspector / Device Mirror -->
      <div slot="secondary" class="inspector-pane">
        <!-- Secondary Mode Bar -->
        <div class="pane-mode-bar">
          <SegmentedTabs
            variant="underline"
            size="sm"
            active={rightPanel}
            items={rightPanelTabItems}
            ariaLabel={$t('core.flows.modeInspector')}
            on:change={(e) => toggleRightPanel(e.detail.id)}
          />

          <div class="pane-mode-right">
            {#if rightPanel === 'detail' && selectedFlow}
              {#if compareBaseId && compareBaseId !== selectedFlow.id}
                <Button
                  variant="subtle"
                  size="xs"
                  icon="diff"
                  loading={compareLoading}
                  on:click={() => runCompareWith(selectedFlow)}
                >
                  {$t('core.flows.diffVs', { id: compareBaseId })}
                </Button>
              {:else}
                <Button
                  variant="ghost"
                  size="xs"
                  icon="diff"
                  title={$t('core.flows.comparePinTitle')}
                  on:click={() => pinCompareBase(selectedFlow)}
                >
                  {$t('core.flows.compareBtn')}
                </Button>
              {/if}
              <Button
                variant="ghost"
                size="xs"
                icon="x"
                iconOnly
                title={$t('core.flows.closeInspectorTitle')}
                on:click={() => { selectedFlow = null; compareResult = null }}
              />
            {/if}
          </div>
        </div>

        {#if rightPanel === 'plugins'}
          <!-- Single-Page Plugin Debug Workbench -->
          <div class="plugins-panel">
            <PluginWorkbench
              {selectedFlow}
              compact={true}
              on:selectFlow={(e) => selectFlowById(e.detail?.flowId)}
            />
          </div>
        {:else if rightPanel === 'device'}
          <!-- Device Screen Mirror (Native MJPEG) + Multi-Tab Shell -->
          <div class="device-panel">
            <SplitPane direction="vertical" initialSize={66} minPrimary={28} minSecondary={18} storageKey="cap.flows.deviceSplit">
              <div slot="primary" class="device-stage">
                <!-- Live Stream Telemetry Bar -->
                <div class="device-telemetry-bar">
                  <div class="telemetry-left">
                    {#if activeScreenEngine}
                      <Badge variant={activeScreenEngine === 'scrcpy' ? 'success' : 'info'} size="xs" dot={screenActive && !screenInterrupted} pulse={screenActive && !screenInterrupted} mono>
                        {activeScreenEngine === 'scrcpy' ? $t('core.flows.devScrcpy') : $t('core.flows.devFast')}
                      </Badge>
                    {/if}
                    {#if screenActive}
                      <span class="telemetry-metric mono tabular-nums">
                        {$t('core.flows.devTelemetryFps', { fps: (streamStats?.fps || 0).toFixed(1) })}
                      </span>
                      <span class="telemetry-sep">·</span>
                      <span class="telemetry-metric mono tabular-nums">
                        {$t('core.flows.devTelemetryLatency', { ms: Math.round(streamStats?.latency_ms || 0) })}
                      </span>
                    {/if}
                    {#if deviceSerial}
                      <span class="telemetry-serial mono truncate" title={deviceSerial}>{deviceSerial}</span>
                    {/if}
                  </div>
                  <span class="telemetry-hint">{$t('core.flows.devSwipeHint')}</span>
                </div>

                {#if screenActive && activeScreenEngine === 'fast' && !scrcpyReady}
                  <div class="device-fallback-bar">
                    <Icon name="zap" size={12} />
                    <span class="truncate">
                      {screenFallbackReason
                        ? $t('core.flows.devFallbackHint', { reason: screenFallbackReason })
                        : $t('core.flows.devFallbackShort')}
                    </span>
                    <Button variant="subtle" size="xs" icon="download" loading={scrcpyDeploying} on:click={deployScrcpy}>
                      {$t('core.flows.devDeploy')}
                    </Button>
                  </div>
                {/if}

                <div class="device-viewport">
                  <div
                    bind:this={screenBoxEl}
                    class="device-screen-box"
                    style="aspect-ratio: {screenSize[0]} / {screenSize[1]}"
                  >
                    {#if (streamUrl || screenSrc) && !screenInterrupted}
                      <!-- svelte-ignore a11y-no-noninteractive-element-interactions -->
                      <img
                        bind:this={screenImgEl}
                        class="device-img"
                        src={streamUrl || screenSrc}
                        alt={$t('core.flows.deviceAlt')}
                        draggable="false"
                        on:load={handleStreamLoad}
                        on:error={handleStreamError}
                        on:pointerdown={handleScreenPointerDown}
                        on:pointermove={handleScreenPointerMove}
                        on:pointerup={handleScreenPointerUp}
                        on:pointercancel={handleScreenPointerCancel}
                      />

                      <!-- Subtle Touch / Swipe Visual Feedback Overlay -->
                      {#if pointerGesture?.isDrag || tapRipple}
                        <svg class="gesture-overlay" aria-hidden="true">
                          {#if pointerGesture?.isDrag}
                            <line
                              x1={pointerGesture.startX}
                              y1={pointerGesture.startY}
                              x2={pointerGesture.curX}
                              y2={pointerGesture.curY}
                              class="swipe-line"
                            />
                            <circle cx={pointerGesture.startX} cy={pointerGesture.startY} r="4" class="swipe-start" />
                            <circle cx={pointerGesture.curX} cy={pointerGesture.curY} r="6" class="swipe-end" />
                          {/if}
                          {#if tapRipple}
                            <circle cx={tapRipple.x} cy={tapRipple.y} r="14" class="tap-ring" />
                          {/if}
                        </svg>
                      {/if}
                    {:else}
                      <div class="device-connecting">
                        <Icon name={screenInterrupted || screenError ? 'alert-triangle' : 'smartphone'} size={24} />
                        <span>
                          {#if screenStarting}
                            {$t('core.flows.devConnecting')}
                          {:else if screenInterrupted}
                            {$t('core.flows.devReconnecting')}
                          {:else if screenError}
                            {$t('core.flows.devStreamError', { err: screenError })}
                          {:else if deviceSerial}
                            {$t('core.flows.deviceStreaming', { serial: deviceSerial })}
                          {:else}
                            {$t('core.flows.devNoDevice')}
                          {/if}
                        </span>
                        {#if !screenStarting}
                          <Button variant="secondary" size="xs" icon="refresh" on:click={startScreen}>
                            {$t('core.flows.devRefresh')}
                          </Button>
                        {/if}
                      </div>
                    {/if}
                  </div>
                </div>

                <div class="device-toolbar">
                  <div class="dev-nav-btns">
                    <Button variant="secondary" size="xs" icon="chevron-left" iconOnly title={$t('core.flows.devBack')} disabled={!deviceSerial} on:click={deviceBack} />
                    <Button variant="secondary" size="xs" icon="square" iconOnly title={$t('core.flows.devHome')} disabled={!deviceSerial} on:click={deviceHome} />
                    <Button variant="secondary" size="xs" icon="layers" iconOnly title={$t('core.flows.devRecent')} disabled={!deviceSerial} on:click={deviceRecent} />
                    <Button variant="secondary" size="xs" icon="refresh" iconOnly title={$t('core.flows.devRefresh')} loading={screenStarting} on:click={startScreen} />
                  </div>

                  <div class="seg-group">
                    <button
                      class="seg-btn"
                      class:active={screenEngine === 'auto'}
                      type="button"
                      on:click={() => switchEngine('auto')}
                    >
                      {$t('core.flows.devAuto')}
                    </button>
                    <button
                      class="seg-btn"
                      class:active={screenEngine === 'scrcpy'}
                      disabled={!scrcpyReady}
                      type="button"
                      on:click={() => switchEngine('scrcpy')}
                    >
                      {$t('core.flows.devScrcpy')}
                    </button>
                    <button
                      class="seg-btn"
                      class:active={screenEngine === 'fast'}
                      type="button"
                      on:click={() => switchEngine('fast')}
                    >
                      {$t('core.flows.devFast')}
                    </button>
                  </div>

                  <div class="seg-group">
                    {#each QUALITY_PRESETS as preset}
                      <button
                        class="seg-btn"
                        class:active={screenQuality === preset.value}
                        type="button"
                        on:click={() => selectQuality(preset.value)}
                      >
                        {$t(preset.labelKey)}
                      </button>
                    {/each}
                  </div>
                </div>
              </div>

              <div slot="secondary" class="device-shell">
                <div class="shell-tabs">
                  {#each shellTabs as st}
                    <div class="sh-tab" class:active={st.id === activeShellTab}>
                      <button class="sh-tab-btn mono" type="button" on:click={() => (activeShellTab = st.id)}>
                        <Icon name="terminal" size={11} />
                        <span>{st.label}</span>
                      </button>
                      <button class="sh-tab-x" type="button" on:click={() => closeShellTab(st.id)}>
                        <Icon name="x" size={10} />
                      </button>
                    </div>
                  {/each}
                  <button class="sh-add" type="button" title={$t('core.flows.newShellTab')} on:click={addShellTab}>
                    <Icon name="plus" size={12} />
                  </button>
                </div>
                {#each shellTabs as st}
                  {#if st.id === activeShellTab}
                    <textarea
                      class="shell-textarea mono"
                      bind:value={st.content}
                      on:keydown={(e) => handleShellKey(e, st.id)}
                      on:input={(e) => handleShellInput(e, st.id)}
                      spellcheck="false"
                    ></textarea>
                  {/if}
                {/each}
              </div>
            </SplitPane>
          </div>
        {:else if selectedFlow}
          <!-- Flow Detail Inspector -->
          <div class="detail-shell" class:is-loading={detailLoading}>
            <!-- Request Summary Header -->
            <div class="detail-summary">
              <div class="summary-top">
                <Badge method={selectedFlow.method} size="sm" />
                <Badge status={selectedFlow.status} size="sm" />
                <span class="summary-url mono truncate" title={selectedFlow.url}>{selectedFlow.url}</span>
                <Button
                  variant="ghost"
                  size="xs"
                  icon="copy"
                  iconOnly
                  title={$t('core.flows.copyUrlTitle')}
                  on:click={() => copyToClipboard(selectedFlow.url, translate('core.flows.copiedUrl'))}
                />
              </div>

              <div class="summary-meta-bar">
                <div class="meta-pills mono tabular-nums">
                  <span class="meta-item"><Icon name="clock" size={11} /> {formatDuration(selectedFlow.latency_ms)}</span>
                  <span class="meta-item">{selectedFlow.time}</span>
                  <span class="meta-item">{$t('core.flows.reqLabel', { size: formatBytes(reqBodySize) })}</span>
                  <span class="meta-item">{$t('core.flows.respLabel', { size: formatBytes(respBodySize) })}</span>
                  {#if selectedFlow.sign_params?.length > 0}
                    <button type="button" class="meta-signal-btn warn" on:click={analyzeSign}>
                      <Icon name="key" size={10} />
                      <span>{$t('core.flows.signCount', { count: selectedFlow.sign_params.length })}</span>
                    </button>
                  {/if}
                  {#if hasProtoSignal}
                    <button type="button" class="meta-signal-btn proto" on:click={openProtobufBody}>
                      <Icon name="code" size={10} />
                      <span>{$t('core.flows.deepInspect.protoDetected')}</span>
                    </button>
                  {/if}
                </div>

                <div class="summary-actions">
                  <REHandoffBar
                    maxVisible={3}
                    size="xs"
                    menuLabel={$t('ui.analyzeAndSend')}
                    actions={buildFlowSummaryActions(selectedFlow, $t, {
                      isReplaying: replaying,
                      isSignLoading: signLoading,
                      tab: activeTab,
                    })}
                  />
                </div>
              </div>
            </div>

            <!-- Inspector Tab Bar: 3 Crisp Core Tabs (Overview | Request | Response) + Progressive Deep Inspect Toggle -->
            <div class="inspector-tabs">
              <div class="inspector-tabs-scroll">
                <SegmentedTabs
                  variant="underline"
                  size="xs"
                  active={activeTab}
                  items={inspectorTabItems}
                  ariaLabel={$t('core.flows.modeInspector')}
                  on:change={(e) => switchTab(e.detail.id)}
                />
              </div>

              <button
                type="button"
                class="deep-inspect-toggle"
                class:active={showDeepTabs}
                class:has-signals={!showDeepTabs && deepSignalCount > 0}
                aria-expanded={showDeepTabs}
                title={deepSignalCount > 0
                  ? $t('core.flows.deepInspect.detected', { signals: deepSignalLabels.join(', ') })
                  : $t('core.flows.deepInspect.tooltip')}
                on:click={toggleDeepInspect}
              >
                {#if !showDeepTabs && deepSignalCount > 0}
                  <span class="deep-signal-dot" aria-hidden="true"></span>
                {/if}
                <span>{$t('ia.progressive.deepInspect')}</span>
                {#if !showDeepTabs && deepSignalCount > 0}
                  <span class="deep-signal-cnt mono tabular-nums">{deepSignalCount}</span>
                {/if}
                <Icon name={showDeepTabs ? 'chevron-up' : 'chevron-down'} size={11} />
              </button>
            </div>

            <!-- Inspector Tab Content -->
            <div class="inspector-content">
              {#if activeTab === 'overview'}
                {@const reqHdrSz = headersByteLength(selectedFlow.req_headers)}
                {@const respHdrSz = headersByteLength(selectedFlow.resp_headers)}
                {@const totalSz = Math.max(1, reqHdrSz + reqBodySize + respHdrSz + respBodySize)}
                <div class="overview-scroll">
                  <div class="timing-card">
                    <div class="timing-head">
                      <span>{$t('core.flows.timingTotalLatency')}</span>
                      <span class="mono tabular-nums timing-big">{formatDuration(selectedFlow.latency_ms)}</span>
                    </div>
                    <div class="timing-bar">
                      <div class="timing-bar-fill lat-{latencyTone(selectedFlow.latency_ms)}" style="width: {Math.min(100, Math.max(8, (Number(selectedFlow.latency_ms) || 0) / 10))}%"></div>
                    </div>
                    <div class="timing-meta mono">
                      <span>{$t('core.flows.timingCapturedAt', { time: selectedFlow.time })}</span>
                      <span>{$t('core.flows.timingFlowId', { id: selectedFlow.id })}</span>
                    </div>
                  </div>

                  <div class="timing-grid">
                    <div class="timing-card">
                      <div class="timing-subhead">{$t('core.flows.timingReqPayload')}</div>
                      <div class="timing-kv"><span>{$t('core.flows.timingHeadersCount', { count: reqHeaderCount })}</span><span class="mono tabular-nums">{formatBytes(reqHdrSz)}</span></div>
                      <div class="timing-kv"><span>{$t('core.flows.timingBody')}</span><span class="mono tabular-nums">{formatBytes(reqBodySize)}</span></div>
                      <div class="timing-kv total"><span>{$t('core.flows.timingTotalSent')}</span><span class="mono tabular-nums">{formatBytes(reqHdrSz + reqBodySize)}</span></div>
                    </div>

                    <div class="timing-card">
                      <div class="timing-subhead">{$t('core.flows.timingRespPayload')}</div>
                      <div class="timing-kv"><span>{$t('core.flows.timingHeadersCount', { count: respHeaderCount })}</span><span class="mono tabular-nums">{formatBytes(respHdrSz)}</span></div>
                      <div class="timing-kv"><span>{$t('core.flows.timingBody')}</span><span class="mono tabular-nums">{formatBytes(respBodySize)}</span></div>
                      <div class="timing-kv total"><span>{$t('core.flows.timingTotalReceived')}</span><span class="mono tabular-nums">{formatBytes(respHdrSz + respBodySize)}</span></div>
                    </div>
                  </div>

                  <div class="timing-card">
                    <div class="timing-subhead">{$t('core.flows.timingComposition', { total: formatBytes(totalSz) })}</div>
                    <div class="size-stack">
                      <div class="ss-req" style="width: {((reqHdrSz + reqBodySize) / totalSz) * 100}%"></div>
                      <div class="ss-resp" style="width: {((respHdrSz + respBodySize) / totalSz) * 100}%"></div>
                    </div>
                    <div class="size-legend">
                      <span><i class="dot-req"></i> {$t('core.flows.timingReqPct', { pct: Math.round(((reqHdrSz + reqBodySize) / totalSz) * 100) })}</span>
                      <span><i class="dot-resp"></i> {$t('core.flows.timingRespPct', { pct: Math.round(((respHdrSz + respBodySize) / totalSz) * 100) })}</span>
                    </div>
                  </div>

                  {#if selectedFlow.tags?.length > 0 || selectedFlow.source_ref}
                    <div class="timing-card">
                      <div class="timing-subhead">{$t('core.flows.timingMetadata')}</div>
                      {#if selectedFlow.tags?.length > 0}
                        <div class="tag-row">
                          {#each selectedFlow.tags as tag}
                            <Badge variant="accent" size="xs">{tag}</Badge>
                          {/each}
                        </div>
                      {/if}
                      {#if selectedFlow.source_ref}
                        <div class="mono source-ref">
                          {selectedFlow.source_ref.file}:{selectedFlow.source_ref.line} {selectedFlow.source_ref.function || ''}
                        </div>
                      {/if}
                    </div>
                  {/if}

                  <!-- Extracted Request Parameters -->
                  <div class="overview-params-card">
                    <div class="overview-params-head">
                      <div class="rr-left">
                        <span class="timing-subhead">{$t('core.flows.tabs.params')}</span>
                        <Badge variant="neutral" size="xs" mono>{selectedParams.length}</Badge>
                      </div>
                      <div class="rr-right">
                        {#if selectedFlow.sign_params?.length > 0}
                          <Button variant="subtle" size="xs" icon="key" loading={signLoading} on:click={analyzeSign}>
                            {$t('core.flows.deepInspect.runSignBtn')}
                          </Button>
                        {/if}
                        {#if hasProtoSignal}
                          <Button variant="subtle" size="xs" icon="code" on:click={openProtobufBody}>
                            {$t('core.flows.deepInspect.viewProtoBody')}
                          </Button>
                        {/if}
                        {#if selectedParams.length > 0}
                          <Button
                            variant="ghost"
                            size="xs"
                            icon="copy"
                            on:click={() => copyToClipboard(selectedParams.map((p) => `${p.key}=${p.value}`).join('\n'), translate('core.flows.copiedAllParams'))}
                          >
                            {$t('core.flows.copyAll')}
                          </Button>
                        {/if}
                      </div>
                    </div>

                    {#if selectedParams.length > 0}
                      <div class="kv-table overview-kv">
                        <div class="kv-head params-grid mono">
                          <span>{$t('core.flows.colSource')}</span>
                          <span>{$t('core.flows.colKey')}</span>
                          <span>{$t('core.flows.colValue')}</span>
                          <span></span>
                        </div>
                        {#each selectedParams as p}
                          {@const signed = isSignParam(p.key, selectedFlow)}
                          <div class="kv-row params-grid" class:row-signed={signed}>
                            <span>
                              <Badge
                                variant={p.source === 'query' ? 'info' : p.source === 'form' ? 'purple' : 'success'}
                                size="xs"
                              >
                                {p.source}
                              </Badge>
                            </span>
                            <span class="kv-key mono" class:is-sign={signed}>
                              {p.key}
                              {#if signed}<Badge variant="warning" size="xs">{$t('core.flows.signTag')}</Badge>{/if}
                            </span>
                            <span class="kv-val mono">{p.value}</span>
                            <div class="kv-row-acts">
                              <button
                                class="kv-copy"
                                type="button"
                                title={$t('core.flows.sendCryptoLabTitle')}
                                on:click={() => handoffToCryptoLab({ input: p.value, mode: 'pipeline' })}
                              >
                                <Icon name="key" size={12} />
                              </button>
                              <button class="kv-copy" type="button" title={$t('core.flows.copyValTitle')} on:click={() => copyToClipboard(p.value, translate('core.flows.copiedKey', { key: p.key }))}>
                                <Icon name="copy" size={12} />
                              </button>
                            </div>
                          </div>
                        {/each}
                      </div>
                    {:else}
                      <div class="overview-empty-hint">{$t('core.flows.noParamsDesc')}</div>
                    {/if}
                  </div>
                </div>

              {:else if activeTab === 'request' || activeTab === 'response'}
                {@const isReq = activeTab === 'request'}
                {@const curSubTab = isReq ? reqSubTab : respSubTab}
                <div class="sub-toolbar sub-nav-bar">
                  <SegmentedTabs
                    variant="pill"
                    size="xs"
                    active={curSubTab}
                    items={isReq ? reqSubTabItems : respSubTabItems}
                    ariaLabel={isReq ? $t('ia.progressive.request') : $t('ia.progressive.response')}
                    on:change={(e) => {
                      if (isReq) reqSubTab = e.detail.id
                      else respSubTab = e.detail.id
                    }}
                  />

                  {#if curSubTab === 'headers'}
                    {@const hdrList = isReq ? filteredReqHeaders : filteredRespHeaders}
                    <div class="tb-right">
                      <div class="inline-search-wrap">
                        <SearchInput
                          size="xs"
                          bind:value={headerSearch}
                          placeholder={$t('core.flows.filterHeadersPlaceholder')}
                        />
                      </div>
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="copy"
                        on:click={() =>
                          copyToClipboard(
                            hdrList.map(([k, v]) => `${k}: ${v}`).join('\n'),
                            translate(isReq ? 'core.flows.copiedReqHeaders' : 'core.flows.copiedRespHeaders')
                          )}
                      >
                        {$t('core.flows.copyAll')}
                      </Button>
                    </div>
                  {:else if curSubTab === 'params'}
                    <div class="tb-right">
                      <span class="sub-tb-info">{$t('core.flows.paramsSummary', { count: selectedParams.length })}</span>
                      {#if selectedParams.length > 0}
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="copy"
                          on:click={() => copyToClipboard(selectedParams.map((p) => `${p.key}=${p.value}`).join('\n'), translate('core.flows.copiedAllParams'))}
                        >
                          {$t('core.flows.copyAll')}
                        </Button>
                      {/if}
                    </div>
                  {:else}
                    {@const rawBody = isReq ? selectedFlow.req_body : selectedFlow.resp_body}
                    <div class="tb-right">
                      <SegmentedTabs
                        variant="pill"
                        size="xs"
                        active={bodyFormat}
                        items={BODY_FORMAT_TAB_ITEMS}
                        on:change={(e) => switchBodyFormat(e.detail.id)}
                      />
                      <Button
                        variant="subtle"
                        size="xs"
                        icon="key"
                        disabled={!rawBody}
                        title={$t('core.flows.sendCryptoLabTitle')}
                        on:click={() => sendBodyToCryptoLab(rawBody, bodyFormat, isReq)}
                      >
                        {$t('core.flows.cryptoLabShort')}
                      </Button>
                    </div>
                  {/if}
                </div>

                {#if curSubTab === 'params' && isReq}
                  {#if selectedParams.length > 0}
                    <div class="kv-table">
                      <div class="kv-head params-grid mono">
                        <span>{$t('core.flows.colSource')}</span>
                        <span>{$t('core.flows.colKey')}</span>
                        <span>{$t('core.flows.colValue')}</span>
                        <span></span>
                      </div>
                      {#each selectedParams as p}
                        {@const signed = isSignParam(p.key, selectedFlow)}
                        <div class="kv-row params-grid" class:row-signed={signed}>
                          <span>
                            <Badge
                              variant={p.source === 'query' ? 'info' : p.source === 'form' ? 'purple' : 'success'}
                              size="xs"
                            >
                              {p.source}
                            </Badge>
                          </span>
                          <span class="kv-key mono" class:is-sign={signed}>
                            {p.key}
                            {#if signed}<Badge variant="warning" size="xs">{$t('core.flows.signTag')}</Badge>{/if}
                          </span>
                          <span class="kv-val mono">{p.value}</span>
                          <div class="kv-row-acts">
                            <button
                              class="kv-copy"
                              type="button"
                              title={$t('core.flows.sendCryptoLabTitle')}
                              on:click={() => handoffToCryptoLab({ input: p.value, mode: 'pipeline' })}
                            >
                              <Icon name="key" size={12} />
                            </button>
                            <button class="kv-copy" type="button" title={$t('core.flows.copyValTitle')} on:click={() => copyToClipboard(p.value, translate('core.flows.copiedKey', { key: p.key }))}>
                              <Icon name="copy" size={12} />
                            </button>
                          </div>
                        </div>
                      {/each}
                    </div>
                  {:else}
                    <EmptyState icon="sliders" title={$t('core.flows.noParamsTitle')} description={$t('core.flows.noParamsDesc')} compact />
                  {/if}
                {:else if curSubTab === 'headers'}
                  {@const hdrList = isReq ? filteredReqHeaders : filteredRespHeaders}
                  {#if hdrList.length === 0}
                    <EmptyState icon="file-text" title={$t('core.flows.noHeadersTitle')} description={$t('core.flows.noHeadersDesc')} compact />
                  {:else}
                    <div class="kv-table">
                      {#each hdrList as [k, v]}
                        <div class="kv-row hdr-grid">
                          <span class="kv-key mono">{k}</span>
                          <span class="kv-val mono">{v}</span>
                          <button class="kv-copy" type="button" title={$t('core.flows.copyHeaderValTitle')} on:click={() => copyToClipboard(v, translate('core.flows.copiedKey', { key: k }))}>
                            <Icon name="copy" size={12} />
                          </button>
                        </div>
                      {/each}
                    </div>
                  {/if}
                {:else}
                  {@const rawBody = isReq ? selectedFlow.req_body : selectedFlow.resp_body}
                  {@const ct = isReq ? reqContentType : respContentType}
                  {#if bodyFormat === 'jwt'}
                    {#if activeBodyJwtItems.length === 0}
                      <EmptyState icon="key" title={$t('core.flows.jwtEmptyTitle')} description={$t('core.flows.jwtEmptyDesc')} compact />
                    {:else}
                      <div class="decode-scroll">
                        {#each activeBodyJwtItems as jwt, idx (idx)}
                          <div class="decode-card">
                            <div class="decode-head">
                              <div class="decode-head-left">
                                <Badge variant="accent" size="xs" mono>JWT #{idx + 1}</Badge>
                                <Badge variant="neutral" size="xs" mono>{jwt.source}</Badge>
                                {#if jwt.alg}<Badge variant="info" size="xs" mono>{jwt.alg}</Badge>{/if}
                                {#if jwt.expText}
                                  <Badge variant={jwt.expired ? 'danger' : 'success'} size="xs" mono>
                                    {jwt.expired ? $t('core.flows.jwtExpired') : $t('core.flows.jwtValid')}
                                  </Badge>
                                {/if}
                              </div>
                              <div class="decode-head-right">
                                <Button
                                  variant="subtle"
                                  size="xs"
                                  icon="key"
                                  on:click={() => handoffToCryptoLab({ input: jwt.raw, mode: 'pipeline' })}
                                >
                                  {$t('core.flows.cryptoLabShort')}
                                </Button>
                              </div>
                            </div>
                            <div class="decode-grid">
                              <div class="decode-block">
                                <CodePayloadViewer
                                  title={$t('core.flows.jwtHeaderLabel')}
                                  content={jwt.headerJson}
                                  language="json"
                                  compact
                                  maxHeight="180px"
                                />
                              </div>
                              <div class="decode-block">
                                <CodePayloadViewer
                                  title={jwt.expText ? `${$t('core.flows.jwtPayloadLabel')} · exp: ${jwt.expText}` : $t('core.flows.jwtPayloadLabel')}
                                  content={jwt.payloadJson}
                                  language="json"
                                  compact
                                  maxHeight="180px"
                                  filename={`jwt-${idx + 1}-payload.json`}
                                />
                              </div>
                            </div>
                            {#if jwt.signatureHex}
                              <div class="decode-sig mono">
                                <span class="decode-label">{$t('core.flows.jwtSigHexLabel')}:</span>
                                <span class="decode-sig-val">{jwt.signatureHex}</span>
                              </div>
                            {/if}
                          </div>
                        {/each}
                      </div>
                    {/if}
                  {:else if bodyFormat === 'b64'}
                    {#if !rawBody}
                      <EmptyState icon="file-code" title={$t('core.flows.emptyBodyTitle')} description={isReq ? $t('core.flows.emptyReqBodyDesc') : $t('core.flows.emptyRespBodyDesc')} compact />
                    {:else if activeBodyB64Items.length === 0}
                      <EmptyState icon="code" title={$t('core.flows.b64EmptyTitle')} description={$t('core.flows.b64EmptyDesc')} compact />
                    {:else}
                      <div class="decode-scroll">
                        {#each activeBodyB64Items as item, idx (idx)}
                          <div class="decode-card">
                            <div class="decode-head">
                              <div class="decode-head-left">
                                <Badge variant="info" size="xs" mono>{item.label}</Badge>
                                <Badge variant="neutral" size="xs" mono>{formatBytes(item.byteLen)}</Badge>
                                {#if item.isJson}<Badge variant="success" size="xs" mono>JSON</Badge>{/if}
                              </div>
                              <div class="decode-head-right">
                                <Button
                                  variant="subtle"
                                  size="xs"
                                  icon="key"
                                  on:click={() => handoffToCryptoLab({ input: item.text, mode: 'pipeline' })}
                                >
                                  {$t('core.flows.cryptoLabShort')}
                                </Button>
                              </div>
                            </div>
                            <div class="decode-block">
                              <CodePayloadViewer
                                title={$t('core.flows.b64Utf8Label')}
                                content={item.text}
                                language={item.isJson ? 'json' : 'text'}
                                compact
                                maxHeight="180px"
                                filename={`b64-${idx + 1}.txt`}
                              />
                            </div>
                            <div class="decode-block">
                              <CodePayloadViewer
                                title={$t('core.flows.b64HexLabel')}
                                content={item.hexDump}
                                language="hex"
                                compact
                                maxHeight="160px"
                              />
                            </div>
                          </div>
                        {/each}
                      </div>
                    {/if}
                  {:else if !rawBody}
                    <EmptyState icon="file-code" title={$t('core.flows.emptyBodyTitle')} description={isReq ? $t('core.flows.emptyReqBodyDesc') : $t('core.flows.emptyRespBodyDesc')} compact />
                  {:else}
                    <div class="body-viewer-wrap">
                      <CodePayloadViewer
                        content={activeBodyText}
                        bind:wrap={wordWrap}
                        searchable
                        language={bodyFormat === 'auto' ? (shortContentType(ct) || 'text') : bodyFormat}
                        filename={`${isReq ? 'req' : 'resp'}-${selectedFlow.id}.${bodyFormat === 'json' ? 'json' : bodyFormat === 'xml' ? 'xml' : 'txt'}`}
                        maxHeight=""
                      />
                    </div>
                  {/if}
                {/if}

              {:else if activeTab === 'streams'}
                <div class="sub-toolbar sub-nav-bar">
                  <SegmentedTabs
                    variant="pill"
                    size="xs"
                    bind:active={streamSubTab}
                    items={streamSubTabItems}
                    ariaLabel={$t('core.flows.tabs.streams')}
                  />

                  {#if streamSubTab === 'ws'}
                    <div class="tb-right">
                      <SegmentedTabs
                        variant="pill"
                        size="xs"
                        bind:active={wsDirFilter}
                        items={wsDirTabItems}
                      />
                      <div class="inline-search-wrap">
                        <SearchInput
                          size="xs"
                          bind:value={wsSearch}
                          placeholder={$t('core.flows.ws.searchPlaceholder')}
                        />
                      </div>
                      <Button variant="ghost" size="xs" icon="refresh" loading={wsLoading} on:click={() => loadFlowStreams(selectedFlow.id)}>
                        {$t('core.flows.ws.refresh')}
                      </Button>
                    </div>
                  {:else}
                    <div class="tb-right">
                      <div class="inline-search-wrap">
                        <SearchInput
                          size="xs"
                          bind:value={sseSearch}
                          placeholder={$t('core.flows.sse.searchPlaceholder')}
                        />
                      </div>
                      <Button variant="ghost" size="xs" active={ssePrettyJson} on:click={() => (ssePrettyJson = !ssePrettyJson)}>
                        {$t('core.flows.sse.prettyJson')}
                      </Button>
                      <Button variant="ghost" size="xs" icon="refresh" loading={sseLoading} on:click={() => loadFlowStreams(selectedFlow.id)}>
                        {$t('core.flows.ws.refresh')}
                      </Button>
                    </div>
                  {/if}
                </div>

                {#if streamSubTab === 'ws'}
                  {#if !wsApiSupported && wsFrames.length === 0}
                    <EmptyState icon="radio" title={$t('core.flows.ws.unavailableTitle')} description={$t('core.flows.ws.unavailableDesc')} compact />
                  {:else if filteredWsFrames.length === 0}
                    <EmptyState icon="radio" title={$t('core.flows.ws.emptyTitle')} description={$t('core.flows.ws.emptyDesc')} compact />
                  {:else}
                    <div class="stream-split">
                      <div class="ws-list">
                        {#each filteredWsFrames as fr, idx (`${fr.id || idx}`)}
                          {@const dir = normalizeWsDirection(fr.direction)}
                          {@const activeKey = String(fr.id || idx)}
                          <button
                            type="button"
                            class="ws-row"
                            class:selected={selectedWsFrame && String(selectedWsFrame.id || '') === String(fr.id || '')}
                            on:click={() => (selectedWsFrameId = activeKey)}
                          >
                            <span class="ws-dir dir-{dir}">
                              <Icon name={dir === 'client' ? 'arrow-up' : 'arrow-down'} size={11} />
                              <span>{dir}</span>
                            </span>
                            <Badge variant={fr.opcode === 'binary' ? 'purple' : fr.opcode === 'close' ? 'danger' : 'neutral'} size="xs" mono>
                              {fr.opcode || 'text'}
                            </Badge>
                            <span class="ws-preview mono truncate">{wsFrameTextPreview(fr).replace(/\s+/g, ' ').slice(0, 96) || '(binary)'}</span>
                            <span class="ws-size mono tabular-nums">{formatBytes(fr.size || wsFrameBytes(fr).length)}</span>
                            <span class="ws-time mono tabular-nums">{fr.timestamp ? formatTime(fr.timestamp) : ''}</span>
                          </button>
                        {/each}
                      </div>

                      {#if selectedWsFrame}
                        <div class="ws-detail">
                          <div class="sub-toolbar">
                            <SegmentedTabs
                              variant="pill"
                              size="xs"
                              active={wsPreviewMode}
                              items={wsModeTabItems}
                              on:change={(e) => (wsPreviewMode = e.detail.id)}
                            />
                            <div class="tb-right">
                              <Button
                                variant="subtle"
                                size="xs"
                                icon="key"
                                on:click={() => sendWsFrameToCryptoLab(selectedWsFrame, wsPreviewMode)}
                              >
                                {$t('core.flows.sendCryptoLabBtn')}
                              </Button>
                            </div>
                          </div>
                          <div class="body-viewer-wrap">
                            <CodePayloadViewer
                              content={wsFramePreviewText(selectedWsFrame, wsPreviewMode)}
                              language={wsPreviewMode}
                              searchable
                              compact
                              maxHeight=""
                              filename={`ws-frame-${selectedWsFrame.id || '0'}.txt`}
                            />
                          </div>
                        </div>
                      {/if}
                    </div>
                  {/if}
                {:else}
                  {#if !sseApiSupported && sseEvents.length === 0}
                    <EmptyState icon="activity" title={$t('core.flows.sse.unavailableTitle')} description={$t('core.flows.sse.unavailableDesc')} compact />
                  {:else if filteredSseEvents.length === 0}
                    <EmptyState icon="activity" title={$t('core.flows.sse.emptyTitle')} description={$t('core.flows.sse.emptyDesc')} compact />
                  {:else}
                    <div class="decode-scroll">
                      {#each filteredSseEvents as ev, idx (`${ev.id || idx}`)}
                        <div class="decode-card">
                          <div class="decode-head">
                            <div class="decode-head-left">
                              <Badge variant="accent" size="xs" mono>{ev.event || 'message'}</Badge>
                              {#if ev.event_id}
                                <Badge variant="neutral" size="xs" mono>id: {ev.event_id}</Badge>
                              {/if}
                              {#if ev.retry}
                                <Badge variant="info" size="xs" mono>retry: {ev.retry}ms</Badge>
                              {/if}
                              {#if ev.timestamp}
                                <span class="sse-ts mono tabular-nums">{formatTime(ev.timestamp)}</span>
                              {/if}
                            </div>
                            <div class="decode-head-right">
                              <Button
                                variant="subtle"
                                size="xs"
                                icon="key"
                                on:click={() => handoffToCryptoLab({ input: String(ev.data || ''), mode: 'pipeline' })}
                              >
                                {$t('core.flows.cryptoLabShort')}
                              </Button>
                            </div>
                          </div>
                          <CodePayloadViewer
                            content={formatSseEventData(ev.data, ssePrettyJson)}
                            language={ssePrettyJson ? 'json' : 'text'}
                            compact
                            maxHeight="220px"
                            filename={`sse-${ev.event_id || idx}.txt`}
                          />
                        </div>
                      {/each}
                    </div>
                  {/if}
                {/if}

              {:else if activeTab === 'sign'}
                <div class="sub-toolbar">
                  <div class="rr-left">
                    <span class="sub-tb-info">{$t('core.flows.signDrawerTitle', { count: signResults.length })}</span>
                    {#if selectedFlow.sign_params?.length > 0}
                      <Badge variant="warning" size="xs" mono>{selectedFlow.sign_params.join(', ')}</Badge>
                    {/if}
                  </div>
                  <div class="tb-right">
                    <Button variant="secondary" size="xs" icon="shield-check" on:click={() => openParityCheck(selectedFlow)}>
                      {$t('core.flows.parityBtn')}
                    </Button>
                    <Button variant="primary" size="xs" icon="key" loading={signLoading} on:click={analyzeSign}>
                      {$t('core.flows.deepInspect.runSignBtn')}
                    </Button>
                  </div>
                </div>

                {#if signResults.length > 0}
                  <div class="sign-list sign-tab-list">
                    {#each signResults as sr}
                      <div class="sign-row mono">
                        <span class="sr-param">{sr.param_name}</span>
                        {#if sr.encoding}<Badge variant="neutral" size="xs">{sr.encoding}</Badge>{/if}
                        <span class="sr-algs">{(sr.possible_algs || []).join(', ') || $t('core.flows.signUnknown')}</span>
                        <Badge variant={sr.confidence >= 0.7 ? 'success' : 'warning'} size="xs" mono>{Math.round((sr.confidence || 0) * 100)}%</Badge>
                        {#if sr.input_guess}<span class="sr-guess truncate" title={sr.input_guess}>{sr.input_guess}</span>{/if}
                        {#if sr.value || sr.input_guess}
                          <Button
                            variant="ghost"
                            size="xs"
                            icon="key"
                            title={$t('core.flows.sendCryptoLabTitle')}
                            on:click={() => handoffToCryptoLab({ input: sr.value || sr.input_guess || '', mode: 'pipeline' })}
                          >
                            {$t('core.flows.cryptoLabShort')}
                          </Button>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {:else}
                  <EmptyState
                    icon="key"
                    title={$t('core.flows.deepInspect.signEmptyTitle')}
                    description={$t('core.flows.deepInspect.signEmptyDesc')}
                    compact
                  >
                    <Button variant="primary" size="xs" icon="key" loading={signLoading} on:click={analyzeSign}>
                      {$t('core.flows.deepInspect.runSignBtn')}
                    </Button>
                  </EmptyState>
                {/if}

              {:else if activeTab === 'replay'}
                <div class="deep-pane-scroll">
                  <div class="deep-section-card">
                    <div class="deep-section-head">
                      <span class="drawer-title"><Icon name="edit" size={12} /> {$t('core.flows.replayDrawerTitle')}</span>
                      <div class="rr-right">
                        <Button variant="secondary" size="xs" icon="play" loading={replaying} on:click={() => replayFlow()}>
                          {$t('core.flows.deepInspect.replayOrigBtn')}
                        </Button>
                        <Button variant="primary" size="xs" icon="send" loading={replaying} on:click={replayModified}>
                          {$t('core.flows.sendModifiedBtn')}
                        </Button>
                      </div>
                    </div>
                    <div class="replay-form">
                      <div class="rf-row">
                        <div class="rf-method">
                          <Select
                            options={['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']}
                            bind:value={replayMethod}
                            size="md"
                            mono={true}
                            fullWidth={true}
                            ariaLabel={$t('core.flows.replayDrawerTitle')}
                          />
                        </div>
                        <input type="text" class="cap-input mono flex-1" bind:value={replayURL} placeholder={$t('core.flows.replayUrlPlaceholder')} />
                      </div>
                      <div class="rf-grid">
                        <div class="rf-col">
                          <label class="rf-label" for="replay-hdrs">{$t('core.flows.replayHeadersLabel')}</label>
                          <textarea id="replay-hdrs" class="cap-textarea mono" bind:value={replayHeaders} placeholder="Authorization: Bearer ..."></textarea>
                        </div>
                        <div class="rf-col">
                          <label class="rf-label" for="replay-body">{$t('core.flows.replayBodyLabel')}</label>
                          <textarea id="replay-body" class="cap-textarea mono" bind:value={replayBody}></textarea>
                        </div>
                      </div>
                    </div>
                  </div>

                  {#if replayResult}
                    <div class="deep-section-card">
                      <div class="deep-section-head">
                        <div class="rr-left">
                          <span class="drawer-title"><Icon name="repeat" size={12} /> {$t('core.flows.replayRespTitle')}</span>
                          {#if replayResult.error}
                            <Badge variant="danger" size="xs">{replayResult.error}</Badge>
                          {:else}
                            <Badge status={replayResult.status} size="xs" />
                            <span class="mono tabular-nums rr-lat">{formatDuration(replayResult.latency_ms)}</span>
                            {#if replayResult.status_diff}
                              <Badge variant="warning" size="xs">{replayResult.status_diff}</Badge>
                            {/if}
                          {/if}
                        </div>
                        <div class="rr-right">
                          {#if replayRespHeaderEntries.length > 0}
                            <Button
                              variant="ghost"
                              size="xs"
                              icon={showReplayHeaders ? 'chevron-up' : 'chevron-down'}
                              on:click={() => (showReplayHeaders = !showReplayHeaders)}
                            >
                              {$t('core.flows.replayHeadersCount', { count: replayRespHeaderEntries.length })}
                            </Button>
                          {/if}
                          {#if replayResult.body}
                            <Button
                              variant="ghost"
                              size="xs"
                              icon="key"
                              title={$t('core.flows.sendCryptoLabTitle')}
                              on:click={() => handoffToCryptoLab({ input: replayResult.body, mode: 'pipeline' })}
                            >
                              {$t('core.flows.cryptoLabShort')}
                            </Button>
                          {/if}
                          <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('core.flows.dismissReplayTitle')} on:click={() => (replayResult = null)} />
                        </div>
                      </div>
                      {#if showReplayHeaders && replayRespHeaderEntries.length > 0}
                        <div class="rr-headers mono">
                          {#each replayRespHeaderEntries as [hk, hv] (hk)}
                            <div class="rr-hdr-row">
                              <span class="rr-hdr-k">{hk}:</span>
                              <span class="rr-hdr-v">{hv}</span>
                            </div>
                          {/each}
                        </div>
                      {/if}
                      {#if replayResult.body}
                        <div class="drawer-viewer-pad">
                          <CodePayloadViewer
                            content={getFormattedBodyText(replayResult.body, replayRespContentType, 'auto')}
                            language={shortContentType(replayRespContentType) || 'text'}
                            searchable
                            compact
                            maxHeight="280px"
                            filename={`replay-${selectedFlow?.id || 'flow'}.txt`}
                          />
                        </div>
                      {/if}
                    </div>
                  {/if}
                </div>

              {:else if activeTab === 'diff'}
                <div class="sub-toolbar">
                  <div class="rr-left">
                    {#if compareBaseId}
                      <Badge variant="info" size="xs" mono>{$t('core.flows.compareBase', { label: compareBaseLabel })}</Badge>
                    {:else}
                      <span class="sub-tb-info">{$t('core.flows.deepInspect.diffEmptyTitle')}</span>
                    {/if}
                  </div>
                  <div class="tb-right">
                    {#if compareBaseId && compareBaseId !== selectedFlow.id}
                      <Button variant="primary" size="xs" icon="diff" loading={compareLoading} on:click={() => runCompareWith(selectedFlow)}>
                        {$t('core.flows.diffVs', { id: compareBaseId })}
                      </Button>
                    {/if}
                    <Button variant="secondary" size="xs" icon="pin" on:click={() => pinCompareBase(selectedFlow)}>
                      {$t('core.flows.deepInspect.pinCurrentBtn')}
                    </Button>
                    {#if compareBaseId}
                      <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('core.flows.clearCompareBase')} on:click={clearCompareBase} />
                    {/if}
                  </div>
                </div>

                {#if compareResult}
                  <div class="compare-body compare-tab-body mono">
                    <div class="cmp-meta">
                      <span>{$t('core.flows.diffTitle', { a: compareResult.flow_a, b: compareResult.flow_b })}</span>
                      <Badge variant="info" size="xs">{compareResult.summary || $t('core.flows.diffCompared')}</Badge>
                    </div>
                    <div class="cmp-meta">
                      <span>{$t('core.flows.diffStatus')}: <b>{compareResult.status?.a}</b> -> <b>{compareResult.status?.b}</b></span>
                      <span>{$t('core.flows.diffLatency')}: <b>{compareResult.latency?.a}ms</b> -> <b>{compareResult.latency?.b}ms</b> ({compareResult.latency?.percent})</span>
                      <span>{$t('core.flows.diffHeaders')}: +{compareResult.headers?.added?.length || 0} / -{compareResult.headers?.removed?.length || 0} / ~{compareResult.headers?.changed?.length || 0}</span>
                    </div>
                    {#if compareResult.headers?.changed?.length > 0 || compareResult.headers?.added?.length > 0 || compareResult.headers?.removed?.length > 0}
                      <div class="cmp-section">
                        <div class="cmp-sec-title">{$t('core.flows.diffHeaderChanges')}</div>
                        {#each compareResult.headers.added || [] as h}
                          <div class="cmp-line add">+ {h.key}: {h.value}</div>
                        {/each}
                        {#each compareResult.headers.removed || [] as h}
                          <div class="cmp-line rem">- {h.key}: {h.value}</div>
                        {/each}
                        {#each compareResult.headers.changed || [] as h}
                          <div class="cmp-line chg">~ {h.key}: {h.value_a} -> {h.value_b}</div>
                        {/each}
                      </div>
                    {/if}
                    {#if compareResult.resp_body && compareResult.resp_body.type !== 'identical'}
                      <div class="cmp-section">
                        <div class="cmp-sec-title">{$t('core.flows.diffRespBody', { type: compareResult.resp_body.type, sizeA: formatBytes(compareResult.resp_body.size_a), sizeB: formatBytes(compareResult.resp_body.size_b) })}</div>
                        {#if compareResult.resp_body.json_diff}
                          {#each compareResult.resp_body.json_diff.added || [] as p}
                            <div class="cmp-line add">+ {p}</div>
                          {/each}
                          {#each compareResult.resp_body.json_diff.removed || [] as p}
                            <div class="cmp-line rem">- {p}</div>
                          {/each}
                          {#each compareResult.resp_body.json_diff.changed || [] as c}
                            <div class="cmp-line chg">~ {c.path}: {c.value_a} -> {c.value_b}</div>
                          {/each}
                        {:else if compareResult.resp_body.text_diff}
                          <CodePayloadViewer
                            content={compareResult.resp_body.text_diff}
                            language="diff"
                            searchable
                            compact
                            maxHeight="320px"
                            filename={`diff-${compareResult.flow_a}-${compareResult.flow_b}.diff`}
                          />
                        {/if}
                      </div>
                    {/if}
                  </div>
                {:else}
                  <EmptyState
                    icon="diff"
                    title={$t('core.flows.deepInspect.diffEmptyTitle')}
                    description={$t('core.flows.deepInspect.diffEmptyDesc')}
                    compact
                  >
                    {#if compareBaseId && compareBaseId !== selectedFlow.id}
                      <Button variant="primary" size="xs" icon="diff" loading={compareLoading} on:click={() => runCompareWith(selectedFlow)}>
                        {$t('core.flows.diffVs', { id: compareBaseId })}
                      </Button>
                    {:else}
                      <Button variant="secondary" size="xs" icon="pin" on:click={() => pinCompareBase(selectedFlow)}>
                        {$t('core.flows.deepInspect.pinCurrentBtn')}
                      </Button>
                    {/if}
                  </EmptyState>
                {/if}

              {:else if activeTab === 'raw-export'}
                <div class="sub-toolbar sub-nav-bar">
                  <SegmentedTabs
                    variant="pill"
                    size="xs"
                    active={rawExportSubTab}
                    items={rawExportSubTabItems}
                    ariaLabel={$t('core.flows.tabs.rawExport')}
                    on:change={(e) => {
                      rawExportSubTab = e.detail.id
                      if (rawExportSubTab === 'export' && selectedFlow) generateExport()
                    }}
                  />
                  {#if rawExportSubTab === 'export'}
                    <div class="tb-right">
                      <SegmentedTabs
                        variant="pill"
                        size="xs"
                        active={exportLang}
                        items={exportLangTabItems}
                        on:change={(e) => { exportLang = e.detail.id; generateExport() }}
                      />
                    </div>
                  {/if}
                </div>

                {#if rawExportSubTab === 'raw'}
                  <div class="raw-split">
                    <div class="raw-block">
                      <CodePayloadViewer
                        title={$t('core.flows.rawRequestTitle')}
                        content={buildRawRequest(selectedFlow)}
                        language="http"
                        searchable
                        compact
                        maxHeight=""
                        filename={`raw-req-${selectedFlow.id}.http`}
                      />
                    </div>
                    <div class="raw-block">
                      <CodePayloadViewer
                        title={$t('core.flows.rawResponseTitle')}
                        content={buildRawResponse(selectedFlow)}
                        language="http"
                        searchable
                        compact
                        maxHeight=""
                        filename={`raw-resp-${selectedFlow.id}.http`}
                      />
                    </div>
                  </div>
                {:else}
                  <div class="body-viewer-wrap">
                    <CodePayloadViewer
                      content={exportLoading ? $t('core.flows.generatingSnippet') : exportCode}
                      language={exportLang}
                      searchable
                      maxHeight=""
                      filename={`flow-${selectedFlow?.id || 'all'}.${exportFileExt(exportLang)}`}
                    />
                  </div>
                {/if}
              {/if}
            </div>
          </div>
        {:else}
          <EmptyState
            icon="activity"
            title={$t('core.flows.selectFlowTitle')}
            description={$t('core.flows.selectFlowDesc')}
          >
            <div class="shortcut-hints">
              <span class="hint"><Kbd keys={['↑', '↓']} size="xs" /> {$t('core.flows.hintNavigate')}</span>
              <span class="hint"><Kbd keys="/" size="xs" /> {$t('core.flows.hintSearch')}</span>
              <span class="hint"><Kbd keys="Esc" size="xs" /> {$t('core.flows.hintClose')}</span>
            </div>
          </EmptyState>
        {/if}
      </div>
    </SplitPane>
  </div>
</div>

<!-- Right-click Context Menu -->
{#if ctxMenu}
  <!-- svelte-ignore a11y-click-events-have-key-events -->
  <!-- svelte-ignore a11y-no-static-element-interactions -->
  <div class="ctx-backdrop" on:click={hideContextMenu}></div>
  <div class="ctx-menu" style="left:{ctxMenu.x}px; top:{ctxMenu.y}px" role="menu">
    <div class="ctx-title mono truncate">{ctxMenu.flow.method} {ctxMenu.flow.host}{ctxMenu.flow.path}</div>

    <button
      class="ctx-item accent"
      type="button"
      title={$t('core.flows.breakthroughAnalyzeTitle')}
      on:click={() => {
        const fid = ctxMenu.flow.id
        hideContextMenu()
        handoffToBreakthrough({ flowId: fid })
      }}
    >
      <Icon name="target" size={13} /> <span>{$t('core.flows.ctx.breakthroughAnalyze')}</span>
    </button>
    <div class="ctx-sep"></div>

    <button class="ctx-item" type="button" on:click={() => { copyToClipboard(ctxMenu.flow.url, translate('core.flows.copiedUrl')); hideContextMenu() }}>
      <Icon name="copy" size={13} /> <span>{$t('core.flows.ctx.copyUrl')}</span>
    </button>
    <button class="ctx-item" type="button" on:click={() => { copyAsCurl(ctxMenu.flow.id); hideContextMenu() }}>
      <Icon name="code" size={13} /> <span>{$t('core.flows.ctx.copyCurl')}</span>
    </button>
    <button
      class="ctx-item"
      type="button"
      on:click={async () => {
        const f = ctxMenu.flow
        hideContextMenu()
        await selectFlow(f, { forceDetail: true })
        await replayFlow(f.id)
      }}
    >
      <Icon name="play" size={13} /> <span>{$t('core.flows.ctx.replay')}</span>
    </button>
    <button class="ctx-item" type="button" on:click={() => { const f = ctxMenu.flow; hideContextMenu(); selectFlow(f, { openPlugins: true }) }}>
      <Icon name="puzzle" size={13} /> <span>{$t('core.flows.ctx.debugInPlugins')}</span>
    </button>
    <button
      class="ctx-item"
      type="button"
      title={$t('core.flows.publishGatewayTitle')}
      on:click={() => {
        const f = ctxMenu.flow
        hideContextMenu()
        void publishFlowToGateway(f)
      }}
    >
      <Icon name="globe" size={13} /> <span>{$t('core.flows.ctx.publishGateway')}</span>
    </button>
    <button
      class="ctx-item"
      type="button"
      on:click={() => {
        const f = ctxMenu.flow
        hideContextMenu()
        sendFlowToDeepTrace(f)
      }}
    >
      <Icon name="git-branch" size={13} /> <span>{$t('core.flows.ctx.sendDeepTrace')}</span>
    </button>
    <button
      class="ctx-item"
      type="button"
      on:click={() => {
        const f = ctxMenu.flow
        hideContextMenu()
        sendFlowToFrida(f)
      }}
    >
      <Icon name="zap" size={13} /> <span>{$t('core.flows.ctx.sendFrida')}</span>
    </button>
    <button
      class="ctx-item"
      type="button"
      on:click={() => {
        const f = ctxMenu.flow
        hideContextMenu()
        void pinFlowToBlackboard(f)
      }}
    >
      <Icon name="layers" size={13} /> <span>{$t('core.flows.ctx.pinBlackboard')}</span>
    </button>

    <div class="ctx-sep"></div>

    <button class="ctx-item" type="button" on:click={() => { pinCompareBase(ctxMenu.flow); hideContextMenu() }}>
      <Icon name="pin" size={13} /> <span>{$t('core.flows.ctx.pinCompare')}</span>
    </button>
    {#if compareBaseId && compareBaseId !== ctxMenu.flow.id}
      <button class="ctx-item" type="button" on:click={() => { const f = ctxMenu.flow; hideContextMenu(); selectFlow(f).then(() => runCompareWith(f)) }}>
        <Icon name="diff" size={13} /> <span>{$t('core.flows.ctx.compareVs', { id: compareBaseId })}</span>
      </button>
    {/if}

    <div class="ctx-sep"></div>

    <button class="ctx-item" type="button" on:click={ctxAddBreakpoint}>
      <Icon name="pause" size={13} /> <span>{$t('core.flows.ctx.addBreakpoint')}</span>
    </button>
    <button class="ctx-item" type="button" on:click={ctxAddMockRule}>
      <Icon name="layers" size={13} /> <span>{$t('core.flows.ctx.addMock')}</span>
    </button>
    <button class="ctx-item" type="button" on:click={ctxAddModifyRule}>
      <Icon name="edit" size={13} /> <span>{$t('core.flows.ctx.addModify')}</span>
    </button>
    <button class="ctx-item danger" type="button" on:click={ctxAddDropRule}>
      <Icon name="ban" size={13} /> <span>{$t('core.flows.ctx.addBlock')}</span>
    </button>

    {#if pluginList.length > 0}
      <div class="ctx-sep"></div>
      <div class="ctx-group-label">{$t('core.flows.ctx.runPluginGroup')}</div>
      {#each pluginList as p}
        <button class="ctx-item" type="button" on:click={() => ctxRunPlugin(p.name)}>
          <Icon name="puzzle" size={13} /> <span>{p.name}</span>
        </button>
      {/each}
    {/if}
  </div>
{/if}

<!-- Plugin Execution Output Modal -->
{#if pluginModal}
  <!-- svelte-ignore a11y-click-events-have-key-events -->
  <!-- svelte-ignore a11y-no-static-element-interactions -->
  <div class="modal-backdrop" on:click={() => (pluginModal = null)}>
    <div class="modal-card cap-card" on:click|stopPropagation>
      <div class="modal-head">
        <div class="modal-title">
          <Icon name="puzzle" size={14} />
          <span>{$t('core.flows.pluginTitle', { name: pluginModal.name })}</span>
          <Badge variant="neutral" size="xs" mono>#{pluginModal.flowId}</Badge>
        </div>
        <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('core.flows.closeModalTitle')} on:click={() => (pluginModal = null)} />
      </div>
      <div class="modal-body">
        <CodePayloadViewer
          content={pluginModal.error || pluginModal.output}
          tone={pluginModal.error ? 'error' : 'default'}
          searchable
          maxHeight="360px"
          filename={`plugin-${pluginModal.name || 'output'}.txt`}
          emptyText={$t('core.flows.noOutput')}
        />
      </div>
      <div class="modal-foot">
        <Button variant="primary" size="xs" on:click={() => (pluginModal = null)}>{$t('core.flows.closeBtn')}</Button>
      </div>
    </div>
  </div>
{/if}

<!-- Multi-Step Sequence Replay Modal -->
{#if showSequenceModal}
  <!-- svelte-ignore a11y-click-events-have-key-events -->
  <!-- svelte-ignore a11y-no-static-element-interactions -->
  <div class="modal-backdrop" on:click={() => (showSequenceModal = false)}>
    <div class="modal-card seq-modal cap-card" on:click|stopPropagation>
      <div class="modal-head">
        <div class="modal-title">
          <Icon name="repeat" size={14} />
          <span>{$t('core.flows.seq.modalTitle')}</span>
          <Badge variant="neutral" size="xs" mono>{savedSequences.length}</Badge>
        </div>
        <div class="rr-right">
          <Button variant="ghost" size="xs" icon="refresh" iconOnly loading={seqListLoading} title={$t('core.flows.ws.refresh')} on:click={loadSavedSequences} />
          <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('core.flows.closeModalTitle')} on:click={() => (showSequenceModal = false)} />
        </div>
      </div>

      <div class="modal-body seq-modal-body">
        <!-- Create Sequence from Checked Flows -->
        <div class="seq-section">
          <div class="seq-sec-head">
            <span class="seq-sec-title">{$t('core.flows.seq.createTitle', { count: checkedFlowIds.length })}</span>
            {#if checkedFlowIds.length > 0}
              <Button variant="ghost" size="xs" on:click={() => (checkedFlowIds = [])}>
                {$t('core.flows.seqClearSelection')}
              </Button>
            {/if}
          </div>

          <div class="seq-create-bar">
            <input
              type="text"
              class="cap-input mono flex-1"
              bind:value={seqName}
              placeholder={$t('core.flows.seq.namePlaceholder')}
              on:keydown={(e) => e.key === 'Enter' && saveNewSequence()}
            />
            <Button
              variant="primary"
              size="xs"
              icon="save"
              disabled={checkedFlowIds.length === 0 || !seqName.trim()}
              loading={seqSaving}
              on:click={saveNewSequence}
            >
              {$t('core.flows.seq.saveBtn')}
            </Button>
          </div>

          {#if checkedFlowIds.length === 0}
            <div class="seq-hint">{$t('core.flows.seq.selectHint')}</div>
          {:else}
            <div class="seq-selected-list">
              {#each checkedFlowIds as fid, idx (fid)}
                {@const fObj = lookupFlowById(fid, flows)}
                <div class="seq-step-pill mono">
                  <Badge variant="accent" size="xs" mono>#{idx + 1}</Badge>
                  {#if fObj}
                    <Badge method={fObj.method} size="xs" />
                    <span class="truncate flex-1" title={fObj.url}>{fObj.host}{fObj.path}</span>
                  {:else}
                    <span class="truncate flex-1">Flow #{fid}</span>
                  {/if}
                  <div class="seq-step-ctrl">
                    <button type="button" class="seq-mini-btn" disabled={idx === 0} on:click={() => moveCheckedFlow(idx, -1)}>
                      <Icon name="chevron-up" size={11} />
                    </button>
                    <button type="button" class="seq-mini-btn" disabled={idx === checkedFlowIds.length - 1} on:click={() => moveCheckedFlow(idx, 1)}>
                      <Icon name="chevron-down" size={11} />
                    </button>
                    <button type="button" class="seq-mini-btn" on:click={() => toggleFlowCheck(fid)}>
                      <Icon name="x" size={11} />
                    </button>
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>

        <!-- Saved Sequences -->
        <div class="seq-section">
          <div class="seq-sec-head">
            <span class="seq-sec-title">{$t('core.flows.seq.savedTitle')}</span>
          </div>
          {#if savedSequences.length === 0}
            <div class="seq-hint">{$t('core.flows.seq.emptySaved')}</div>
          {:else}
            <div class="seq-saved-list">
              {#each savedSequences as sName (sName)}
                <div class="seq-saved-row" class:active={seqReplayTarget === sName}>
                  <span class="mono fw-600 truncate flex-1">{sName}</span>
                  <div class="seq-saved-actions">
                    <Button
                      variant="primary"
                      size="xs"
                      icon="play"
                      loading={seqReplayingName === sName}
                      disabled={Boolean(seqReplayingName && seqReplayingName !== sName)}
                      on:click={() => runSavedSequence(sName)}
                    >
                      {$t('core.flows.seq.replayBtn')}
                    </Button>
                    {#if typeof window !== 'undefined' && window?.go?.wailsgui?.App?.DeleteSequence}
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="trash"
                        iconOnly
                        loading={seqDeletingName === sName}
                        title={$t('core.flows.seq.deleteBtn')}
                        on:click={() => deleteSavedSequence(sName)}
                      />
                    {/if}
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>

        <!-- Sequence Replay Results -->
        {#if seqReplayResult}
          <div class="seq-section">
            <div class="seq-sec-head">
              <div class="rr-left">
                <span class="seq-sec-title">{$t('core.flows.seq.resultTitle', { name: seqReplayTarget })}</span>
                <Badge variant={seqReplayResult.success ? 'success' : 'danger'} size="xs">
                  {seqReplayResult.success ? $t('core.flows.seq.statusOk') : $t('core.flows.seq.statusFailed')}
                </Badge>
              </div>
              <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (seqReplayResult = null)} />
            </div>

            {#if seqReplayResult.error}
              <div class="seq-err-banner mono">{seqReplayResult.error}</div>
            {/if}

            {#if seqReplayResult.variables?.length > 0}
              <div class="seq-vars">
                <div class="decode-label">{$t('core.flows.seq.variablesTitle', { count: seqReplayResult.variables.length })}</div>
                <div class="seq-var-list">
                  {#each seqReplayResult.variables as v (v.name)}
                    <div class="seq-var-chip mono">
                      <span class="seq-var-k">{v.name}=</span>
                      <span class="seq-var-v truncate" title={v.value}>{v.value}</span>
                      <button type="button" class="seq-mini-btn" title={$t('core.flows.sendCryptoLabTitle')} on:click={() => handoffToCryptoLab({ input: v.value, mode: 'pipeline' })}>
                        <Icon name="key" size={10} />
                      </button>
                      <button type="button" class="seq-mini-btn" title={$t('core.flows.copyValTitle')} on:click={() => copyToClipboard(v.value, translate('core.flows.copiedKey', { key: v.name }))}>
                        <Icon name="copy" size={10} />
                      </button>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <div class="seq-steps-res">
              {#each seqReplayResult.steps || [] as step (step.step_index)}
                {@const isExp = Boolean(expandedSeqSteps[step.step_index])}
                {@const stepCT = getHeaderCI(step.headers, 'content-type')}
                <div class="seq-res-card">
                  <button type="button" class="seq-res-head" on:click={() => toggleSeqStepExpand(step.step_index)}>
                    <Badge variant="neutral" size="xs" mono>Step #{step.step_index + 1}</Badge>
                    {#if step.status}
                      <Badge status={step.status} size="xs" />
                    {/if}
                    <span class="mono tabular-nums rr-lat">{formatDuration(step.latency_ms)}</span>
                    {#if step.error}
                      <Badge variant="danger" size="xs">{step.error}</Badge>
                    {/if}
                    <span class="seq-res-chev">
                      <Icon name={isExp ? 'chevron-up' : 'chevron-down'} size={12} />
                    </span>
                  </button>
                  {#if isExp}
                    <div class="seq-res-body">
                      {#if step.headers && Object.keys(step.headers).length > 0}
                        <div class="rr-headers mono">
                          {#each Object.entries(step.headers) as [hk, hv] (hk)}
                            <div class="rr-hdr-row">
                              <span class="rr-hdr-k">{hk}:</span>
                              <span class="rr-hdr-v">{hv}</span>
                            </div>
                          {/each}
                        </div>
                      {/if}
                      {#if step.body}
                        <CodePayloadViewer
                          content={getFormattedBodyText(step.body, stepCT, 'auto')}
                          language={shortContentType(stepCT) || 'text'}
                          searchable
                          compact
                          maxHeight="220px"
                          filename={`seq-step-${step.step_index + 1}.txt`}
                        />
                      {/if}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}
      </div>

      <div class="modal-foot">
        <Button variant="primary" size="xs" on:click={() => (showSequenceModal = false)}>{$t('core.flows.closeBtn')}</Button>
      </div>
    </div>
  </div>
{/if}

<style>
  .flows-page {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
  }

  /* Primary Toolbar */
  .toolbar-primary {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .flows-search-wrap {
    flex: 1 1 200px;
    min-width: 160px;
  }

  .host-box {
    display: flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 8px;
    flex: 0 1 175px;
    min-width: 120px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .host-box:hover {
    border-color: var(--border-strong);
  }

  .host-box:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .host-box input {
    flex: 1;
    min-width: 0;
    height: 100%;
    padding: 0;
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    box-shadow: none;
  }

  .host-box input:focus,
  .host-box input:focus-visible {
    outline: none;
    box-shadow: none;
  }

  .host-box input::placeholder {
    color: var(--text-muted);
    opacity: 0.78;
  }

  .clear-x {
    background: none;
    border: none;
    color: var(--text-muted);
    cursor: pointer;
    display: flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-xs);
  }

  .clear-x:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .toolbar-count {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding: 0 6px;
    white-space: nowrap;
  }

  .cnt-hi {
    color: var(--text-primary);
    font-weight: 600;
  }

  .cnt-sep {
    margin: 0 2px;
    color: var(--text-faint);
  }

  .cnt-label {
    margin-left: 3px;
    color: var(--text-faint);
  }

  .toolbar-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .more-menu-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .more-popover {
    position: absolute;
    top: calc(100% + 4px);
    right: 0;
    z-index: var(--z-dropdown);
    min-width: 204px;
    padding: 4px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-strong);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-popover);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .more-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 4px 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    white-space: nowrap;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .more-item:hover {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .more-item.accent {
    color: var(--accent);
    font-weight: 600;
  }

  .more-item.danger:hover {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .more-sep {
    height: 1px;
    background: var(--border-subtle);
    margin: 3px 0;
  }

  .bt-active-dot {
    width: 6px;
    height: 6px;
    margin-left: auto;
    border-radius: var(--radius-full);
    background: var(--status-success);
    box-shadow: 0 0 0 2px var(--bg-surface);
    flex-shrink: 0;
  }

  .seg-group {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    gap: 1px;
  }

  .seg-btn {
    height: 20px;
    padding: 0 7px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: all var(--transition-fast);
  }

  .seg-btn:hover:not(:disabled) {
    color: var(--text-primary);
  }

  .seg-btn.active {
    background: var(--bg-elevated);
    color: var(--accent);
    box-shadow: var(--shadow-sm);
  }

  .seg-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  /* Tier 2: Facets Strip */
  .toolbar-facets {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .toolbar-facets::-webkit-scrollbar {
    display: none;
  }

  .facet-group {
    display: flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
  }

  .facet-divider {
    width: 1px;
    height: 14px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .facet-pill {
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: all var(--transition-fast);
  }

  .facet-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .facet-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .method-pill.active[data-method='GET'] { color: var(--method-get); border-color: color-mix(in srgb, var(--method-get) 40%, transparent); background: color-mix(in srgb, var(--method-get) 14%, transparent); }
  .method-pill.active[data-method='POST'] { color: var(--method-post); border-color: color-mix(in srgb, var(--method-post) 40%, transparent); background: color-mix(in srgb, var(--method-post) 14%, transparent); }
  .method-pill.active[data-method='PUT'] { color: var(--method-put); border-color: color-mix(in srgb, var(--method-put) 40%, transparent); background: color-mix(in srgb, var(--method-put) 14%, transparent); }
  .method-pill.active[data-method='PATCH'] { color: var(--method-patch); border-color: color-mix(in srgb, var(--method-patch) 40%, transparent); background: color-mix(in srgb, var(--method-patch) 14%, transparent); }
  .method-pill.active[data-method='DELETE'] { color: var(--method-delete); border-color: color-mix(in srgb, var(--method-delete) 40%, transparent); background: color-mix(in srgb, var(--method-delete) 14%, transparent); }

  .status-pill.active[data-status='2xx'] { color: var(--status-success); background: var(--status-success-bg); border-color: var(--status-success-border); }
  .status-pill.active[data-status='3xx'] { color: var(--status-info); background: var(--status-info-bg); border-color: var(--status-info-border); }
  .status-pill.active[data-status='4xx'] { color: var(--status-warning); background: var(--status-warning-bg); border-color: var(--status-warning-border); }
  .status-pill.active[data-status='5xx'] { color: var(--status-danger); background: var(--status-danger-bg); border-color: var(--status-danger-border); }

  .facet-reset {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    flex-shrink: 0;
  }

  .facet-reset:hover {
    color: var(--status-danger);
    border-color: var(--status-danger-border);
  }

  .compare-chip {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    max-width: 220px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    background: var(--status-purple-bg);
    border: 1px solid var(--status-purple-border);
    color: var(--status-purple);
    font-size: 10.5px;
    flex-shrink: 0;
  }

  .compare-chip button {
    background: none;
    border: none;
    color: inherit;
    cursor: pointer;
    display: flex;
    align-items: center;
  }

  /* HAR Import Bar */
  .har-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 12px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    flex-shrink: 0;
  }

  .har-label {
    font-weight: 600;
    color: var(--text-primary);
  }

  .har-picker-wrap {
    flex: 1;
    max-width: 460px;
    min-width: 180px;
  }

  /* Split Workspace */
  .workspace {
    flex: 1;
    min-height: 0;
    display: flex;
  }

  /* Primary Flow List Pane */
  .list-pane {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
  }

  .copilot-filter-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 6px 10px;
    background: var(--accent-soft);
    border-bottom: 1px solid var(--accent-border);
    flex-shrink: 0;
  }

  .cfb-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    font-size: var(--text-xs);
  }

  .cfb-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
    flex-shrink: 0;
  }

  .cfb-prefix {
    font-weight: 600;
    color: var(--accent);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .cfb-reason {
    color: var(--text-primary);
    font-weight: 500;
    min-width: 0;
  }

  .cfb-sep {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .cfb-count {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--accent);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .cfb-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .cfb-ask-btn,
  .cfb-clear-btn {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .cfb-ask-btn {
    border: 1px solid var(--accent-border);
    background: var(--bg-surface);
    color: var(--accent);
  }

  .cfb-ask-btn:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .cfb-clear-btn {
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
  }

  .cfb-clear-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .table-head {
    display: grid;
    grid-template-columns: 20px 16px 38px 58px 44px minmax(120px, 1fr) 44px 66px 70px;
    gap: 6px;
    align-items: center;
    padding: 6px 10px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .list-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  .flow-row-wrap {
    display: grid;
    grid-template-columns: 20px minmax(0, 1fr);
    gap: 6px;
    align-items: center;
    padding: 0 10px;
    border-bottom: 1px solid var(--border-subtle);
    border-left: 2px solid transparent;
    transition: background var(--transition-fast);
  }

  .flow-row-wrap:hover {
    background: var(--bg-hover);
  }

  .flow-row-wrap.has-rule {
    border-left-color: var(--status-warning);
  }

  .flow-row-wrap.is-base {
    border-left-color: var(--status-purple);
  }

  .flow-row-wrap.is-checked {
    background: color-mix(in srgb, var(--accent-soft) 45%, transparent);
  }

  .flow-row-wrap.selected {
    background: var(--bg-active);
    border-left-color: var(--accent);
  }

  .c-chk {
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .c-chk input {
    margin: 0;
    accent-color: var(--accent);
    cursor: pointer;
  }

  .flow-row {
    display: grid;
    grid-template-columns: 16px 38px 58px 44px minmax(120px, 1fr) 44px 66px 70px;
    gap: 6px;
    align-items: center;
    width: 100%;
    padding: 5px 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
  }

  .c-rule {
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--status-warning);
  }

  .c-id {
    font-size: 10.5px;
    color: var(--text-faint);
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .c-method,
  .c-status {
    display: flex;
    align-items: center;
  }

  .c-endpoint {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 11.5px;
  }

  .ep-host {
    color: var(--text-muted);
    margin-right: 1px;
  }

  .ep-p {
    color: var(--text-primary);
    font-weight: 500;
  }

  .ep-q {
    color: var(--accent);
    opacity: 0.85;
  }

  .c-type {
    font-size: 10px;
    color: var(--text-faint);
    text-align: center;
    text-transform: uppercase;
  }

  .c-lat {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 2px;
    font-size: 10.5px;
  }

  .lat-fast .lat-val { color: var(--text-secondary); }
  .lat-med .lat-val { color: var(--status-warning); }
  .lat-slow .lat-val { color: var(--status-danger); font-weight: 600; }

  .lat-track {
    width: 100%;
    height: 2px;
    background: var(--bg-subtle);
    border-radius: 2px;
    overflow: hidden;
  }

  .lat-fill {
    display: block;
    height: 100%;
    border-radius: 2px;
    background: var(--accent);
  }

  .lat-med .lat-fill { background: var(--status-warning); }
  .lat-slow .lat-fill { background: var(--status-danger); }

  .c-time {
    font-size: 10.5px;
    color: var(--text-faint);
    text-align: right;
  }

  /* API Groups View */
  .group-section {
    border-bottom: 1px solid var(--border-subtle);
  }

  .group-head {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 7px 12px;
    background: var(--bg-header);
    color: var(--text-muted);
    font-size: var(--text-xs);
    position: sticky;
    top: 0;
  }

  .group-host {
    color: var(--accent);
    font-weight: 600;
  }

  .group-prefix {
    flex: 1;
    color: var(--text-secondary);
  }

  .group-ep-row {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 12px 6px 24px;
    border: none;
    border-top: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
  }

  .group-ep-row:hover {
    background: var(--bg-hover);
  }

  .ep-path {
    flex: 1;
    color: var(--text-primary);
  }

  .ep-lat,
  .ep-hits {
    font-size: 11px;
    color: var(--text-muted);
  }

  /* Secondary Inspector Pane */
  .inspector-pane {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-surface);
  }

  .pane-mode-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 34px;
    padding: 0 8px 0 6px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .pane-mode-right {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  /* Detail Shell */
  .detail-shell {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    transition: opacity var(--transition-fast);
  }

  .detail-shell.is-loading {
    opacity: 0.72;
  }

  .detail-summary {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 10px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .summary-top {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .summary-url {
    flex: 1;
    font-size: var(--text-sm);
    color: var(--text-primary);
    user-select: text;
  }

  .summary-meta-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .meta-pills {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }

  .meta-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .summary-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  /* Deep Inspect Specialist Panes */
  .deep-pane-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .deep-section-card {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-app);
    overflow: hidden;
    flex-shrink: 0;
  }

  .deep-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .drawer-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .replay-form {
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .rf-row {
    display: flex;
    gap: 6px;
  }

  .rf-method {
    width: 100px;
    flex-shrink: 0;
  }

  .flex-1 {
    flex: 1;
    min-width: 0;
  }

  .rf-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }

  .rf-col {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .rf-label {
    font-size: 10px;
    color: var(--text-muted);
    font-weight: 500;
  }

  .rf-col .cap-textarea {
    min-height: 58px;
    max-height: 120px;
    padding: 6px 8px;
    font-size: 11.5px;
  }



  .rr-left,
  .rr-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .rr-lat {
    font-size: 11px;
    color: var(--text-muted);
  }

  .drawer-viewer-pad {
    padding: 8px 10px;
  }

  /* Compare Drawer */
  .compare-body {
    max-height: 240px;
    overflow-y: auto;
    padding: 8px 12px;
    font-size: 11px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .cmp-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    color: var(--text-secondary);
  }

  .cmp-sec-title {
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
    margin-bottom: 4px;
  }

  .cmp-line {
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    word-break: break-all;
  }

  .cmp-line.add { color: var(--status-success); background: var(--status-success-bg); }
  .cmp-line.rem { color: var(--status-danger); background: var(--status-danger-bg); }
  .cmp-line.chg { color: var(--status-warning); background: var(--status-warning-bg); }

  /* Sign Results */
  .sign-list {
    padding: 6px 12px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    max-height: 130px;
    overflow-y: auto;
  }

  .sign-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11.5px;
    padding: 3px 0;
  }

  .sr-param {
    color: var(--accent);
    font-weight: 600;
    min-width: 72px;
  }

  .sr-algs {
    color: var(--status-success);
    font-weight: 500;
  }

  .sr-guess {
    color: var(--text-muted);
    font-style: italic;
    margin-left: auto;
    max-width: 240px;
  }

  .meta-signal-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    border: 1px solid transparent;
    font-size: 10.5px;
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .meta-signal-btn.warn {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .meta-signal-btn.proto {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .meta-signal-btn:hover {
    filter: brightness(1.08);
  }

  /* Inspector Tabs + Progressive Deep Inspect Toggle */
  .inspector-tabs {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 0 8px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .inspector-tabs-scroll {
    flex: 1;
    min-width: 0;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .inspector-tabs-scroll::-webkit-scrollbar {
    display: none;
  }

  .deep-inspect-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .deep-inspect-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .deep-inspect-toggle.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .deep-inspect-toggle.has-signals {
    border-color: var(--accent-border);
    color: var(--text-primary);
  }

  .deep-signal-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
  }

  .deep-signal-cnt {
    font-size: 10px;
    font-weight: 600;
    padding: 0 4px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .sub-nav-bar {
    padding: 5px 10px;
  }

  .sign-tab-list {
    flex: 1;
    max-height: none;
    padding: 10px 12px;
  }

  .compare-tab-body {
    flex: 1;
    max-height: none;
    padding: 10px 12px;
  }

  .inspector-content {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .sub-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .sub-tb-info {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .inline-search-wrap {
    flex: 0 1 210px;
    min-width: 140px;
  }

  .tb-right {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  /* KV Tables (Params & Headers) */
  .kv-table {
    flex: 1;
    overflow-y: auto;
  }

  .kv-head {
    padding: 6px 12px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    position: sticky;
    top: 0;
  }

  .params-grid {
    display: grid;
    grid-template-columns: 62px minmax(110px, 180px) minmax(0, 1fr) 50px;
    gap: 8px;
    align-items: center;
  }

  .kv-row-acts {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 2px;
  }

  .hdr-grid {
    display: grid;
    grid-template-columns: minmax(120px, 200px) minmax(0, 1fr) 26px;
    gap: 8px;
    align-items: start;
  }

  .kv-row {
    padding: 6px 12px;
    border-bottom: 1px solid var(--border-subtle);
    font-size: 12px;
  }

  .kv-row:hover {
    background: var(--bg-hover);
  }

  .kv-row.row-signed {
    background: color-mix(in srgb, var(--status-warning-bg) 45%, transparent);
  }

  .kv-key {
    color: var(--accent);
    font-weight: 500;
    word-break: break-word;
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .kv-key.is-sign {
    color: var(--status-warning);
  }

  .kv-val {
    color: var(--text-secondary);
    word-break: break-all;
    user-select: text;
  }

  .kv-copy {
    width: 22px;
    height: 22px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transition: opacity var(--transition-fast), color var(--transition-fast);
  }

  .kv-row:hover .kv-copy,
  .kv-copy:focus-visible {
    opacity: 1;
  }

  .kv-copy:hover {
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  /* Body / Payload Viewer Wrappers */
  .body-viewer-wrap {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 8px;
    background: var(--bg-app);
  }

  .body-viewer-wrap :global(.code-viewer),
  .raw-block :global(.code-viewer) {
    flex: 1;
    min-height: 0;
  }

  .body-viewer-wrap :global(.viewer-body),
  .raw-block :global(.viewer-body) {
    flex: 1;
    min-height: 0;
  }

  /* Raw Dual View */
  .raw-split {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-rows: 1fr 1fr;
    gap: 8px;
    padding: 8px;
    background: var(--bg-app);
  }

  .raw-block {
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  /* Overview & Timing View */
  .overview-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .overview-params-card {
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-app);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .overview-params-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .overview-kv {
    max-height: 280px;
  }

  .overview-empty-hint {
    padding: 10px 12px;
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  .timing-card {
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .timing-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .timing-big {
    font-size: var(--text-lg);
    font-weight: 700;
    color: var(--text-primary);
  }

  .timing-bar {
    height: 8px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    overflow: hidden;
  }

  .timing-bar-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--status-success);
  }

  .timing-bar-fill.lat-med { background: var(--status-warning); }
  .timing-bar-fill.lat-slow { background: var(--status-danger); }

  .timing-meta {
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--text-faint);
  }

  .timing-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .timing-subhead {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
  }

  .timing-kv {
    display: flex;
    justify-content: space-between;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .timing-kv.total {
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
    color: var(--text-primary);
    font-weight: 600;
  }

  .size-stack {
    display: flex;
    height: 8px;
    border-radius: var(--radius-full);
    overflow: hidden;
    background: var(--bg-elevated);
  }

  .ss-req { background: var(--accent); }
  .ss-resp { background: var(--status-success); }

  .size-legend {
    display: flex;
    gap: 14px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .size-legend i {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    margin-right: 4px;
  }

  .dot-req { background: var(--accent); }
  .dot-resp { background: var(--status-success); }

  .tag-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .source-ref {
    font-size: 11.5px;
    color: var(--text-secondary);
  }

  /* Plugin Workbench & Device Mirror Panels */
  .plugins-panel,
  .device-panel {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .device-stage {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
  }

  .device-telemetry-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 10px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    font-size: 11px;
    flex-shrink: 0;
  }

  .telemetry-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .telemetry-metric {
    color: var(--text-primary);
    font-weight: 600;
    font-size: 11px;
  }

  .telemetry-sep {
    color: var(--text-faint);
  }

  .telemetry-serial {
    color: var(--text-muted);
    font-size: 10.5px;
    max-width: 140px;
  }

  .telemetry-hint {
    color: var(--text-faint);
    font-size: 10.5px;
    white-space: nowrap;
  }

  .device-fallback-bar {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 4px 10px;
    background: var(--status-info-bg);
    border-bottom: 1px solid var(--status-info-border);
    color: var(--status-info);
    font-size: 11px;
    flex-shrink: 0;
  }

  .device-fallback-bar span {
    flex: 1;
    min-width: 0;
  }

  .device-viewport {
    flex: 1;
    min-height: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 8px;
    overflow: hidden;
  }

  .device-screen-box {
    position: relative;
    height: 100%;
    max-width: 100%;
    border-radius: var(--radius-lg);
    overflow: hidden;
    border: 1px solid var(--border-strong);
    background: var(--terminal-bg);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .device-img {
    width: 100%;
    height: 100%;
    object-fit: contain;
    cursor: crosshair;
    display: block;
    user-select: none;
    touch-action: none;
    -webkit-user-drag: none;
  }

  .gesture-overlay {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    overflow: visible;
  }

  .swipe-line {
    stroke: var(--accent);
    stroke-width: 2.5;
    stroke-linecap: round;
    stroke-dasharray: 4 3;
  }

  .swipe-start {
    fill: var(--accent);
    opacity: 0.85;
  }

  .swipe-end {
    fill: var(--accent-soft);
    stroke: var(--accent);
    stroke-width: 2;
  }

  .tap-ring {
    fill: var(--accent-soft);
    stroke: var(--accent);
    stroke-width: 2;
    animation: tap-pulse 360ms ease-out forwards;
  }

  @keyframes tap-pulse {
    from {
      opacity: 0.95;
    }
    to {
      opacity: 0;
    }
  }

  .device-connecting {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    padding: 24px;
    color: var(--text-muted);
    font-size: var(--text-xs);
    text-align: center;
  }

  .device-toolbar {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .dev-nav-btns {
    display: flex;
    gap: 4px;
  }

  .device-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--terminal-bg);
  }

  .shell-tabs {
    display: flex;
    align-items: center;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    padding: 0 4px;
    flex-shrink: 0;
  }

  .sh-tab {
    display: inline-flex;
    align-items: center;
    border-bottom: 2px solid transparent;
    color: var(--text-muted);
  }

  .sh-tab.active {
    color: var(--status-success);
    border-bottom-color: var(--status-success);
  }

  .sh-tab-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 7px;
    border: none;
    background: transparent;
    color: inherit;
    font-size: 11px;
    cursor: pointer;
  }

  .sh-tab-x,
  .sh-add {
    border: none;
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    padding: 4px 6px;
    display: flex;
    align-items: center;
  }

  .sh-tab-x:hover { color: var(--status-danger); }
  .sh-add:hover { color: var(--status-success); }

  .shell-textarea {
    flex: 1;
    width: 100%;
    resize: none;
    border: none;
    border-radius: 0;
    outline: none;
    box-shadow: none;
    background: var(--terminal-bg);
    color: var(--terminal-fg);
    font-size: 12px;
    line-height: 1.5;
    padding: 8px 10px;
    caret-color: var(--terminal-fg);
  }

  .shell-textarea:focus,
  .shell-textarea:focus-visible {
    outline: none;
    box-shadow: none;
  }

  /* Shortcut hints in EmptyState */
  .shortcut-hints {
    display: flex;
    align-items: center;
    gap: 14px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .hint {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  /* Context Menu */
  .ctx-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-dropdown);
  }

  .ctx-menu {
    position: fixed;
    z-index: calc(var(--z-dropdown) + 1);
    width: 236px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 4px;
    box-shadow: var(--shadow-popover);
  }

  .ctx-title {
    padding: 6px 8px;
    font-size: 10.5px;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border-subtle);
    margin-bottom: 3px;
  }

  .ctx-group-label {
    padding: 4px 8px 2px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
  }

  .ctx-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 4px 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .ctx-item:hover {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .ctx-item.accent {
    color: var(--accent);
    font-weight: 600;
  }

  .ctx-item.danger:hover {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .ctx-sep {
    height: 1px;
    background: var(--border-subtle);
    margin: 4px 0;
  }

  /* Plugin Modal */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(0, 0, 0, 0.55);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-card {
    width: min(640px, 100%);
    max-height: 80vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-shadow: var(--shadow-lg);
  }

  .modal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 14px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .modal-title {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .modal-body {
    flex: 1;
    overflow: auto;
    padding: 12px 14px;
    background: var(--bg-app);
  }

  .modal-foot {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 10px 14px;
    background: var(--bg-surface);
    border-top: 1px solid var(--border-subtle);
  }

  /* Responsive polish at 900x650 */
  @media (max-width: 1020px) {
    .table-head {
      grid-template-columns: 20px 14px 34px 54px 40px minmax(100px, 1fr) 58px;
    }

    .flow-row {
      grid-template-columns: 14px 34px 54px 40px minmax(100px, 1fr) 58px;
    }

    .c-type,
    .c-time {
      display: none;
    }

    .rf-grid,
    .timing-grid,
    .decode-grid {
      grid-template-columns: 1fr;
    }
  }

  /* Replay Response Headers */
  .rr-headers {
    max-height: 110px;
    overflow-y: auto;
    padding: 6px 12px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    font-size: 11px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .rr-hdr-row {
    display: flex;
    gap: 6px;
    word-break: break-all;
  }

  .rr-hdr-k {
    color: var(--accent);
    font-weight: 500;
    flex-shrink: 0;
  }

  .rr-hdr-v {
    color: var(--text-secondary);
  }

  /* Inline JWT, Base64 & SSE Cards */
  .decode-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--bg-app);
  }

  .decode-card {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .decode-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .decode-head-left,
  .decode-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .decode-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }

  .decode-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .decode-label {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
  }

  .decode-sig {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    padding-top: 4px;
    border-top: 1px dashed var(--border-subtle);
  }

  .decode-sig-val {
    color: var(--text-secondary);
    word-break: break-all;
    user-select: text;
  }

  .sse-ts {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  /* WebSocket Frames Split */
  .stream-split {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-rows: minmax(110px, 46%) minmax(120px, 54%);
  }

  .ws-list {
    overflow-y: auto;
    border-bottom: 1px solid var(--border-default);
    background: var(--bg-surface);
  }

  .ws-row {
    display: grid;
    grid-template-columns: 62px 56px minmax(80px, 1fr) 58px 66px;
    gap: 6px;
    align-items: center;
    width: 100%;
    padding: 5px 10px;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-primary);
    font-size: 11px;
    text-align: left;
    cursor: pointer;
  }

  .ws-row:hover {
    background: var(--bg-hover);
  }

  .ws-row.selected {
    background: var(--bg-active);
  }

  .ws-dir {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
  }

  .ws-dir.dir-client {
    color: var(--status-info);
  }

  .ws-dir.dir-server {
    color: var(--status-success);
  }

  .ws-preview {
    color: var(--text-secondary);
  }

  .ws-size,
  .ws-time {
    font-size: 10.5px;
    color: var(--text-faint);
    text-align: right;
  }

  .ws-detail {
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  /* Sequence Selection Chip & Modal */
  .seq-select-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 11px;
    font-weight: 500;
  }

  .seq-select-chip button {
    border: none;
    background: transparent;
    color: inherit;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    padding: 0 2px;
  }

  .seq-chip-act {
    font-size: 10.5px;
    font-weight: 600;
    text-decoration: underline;
  }

  .seq-modal {
    width: min(740px, 100%);
    max-height: 84vh;
  }

  .seq-modal-body {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .seq-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .seq-sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .seq-sec-title {
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
  }

  .seq-create-bar {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .seq-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .seq-selected-list,
  .seq-saved-list,
  .seq-steps-res {
    display: flex;
    flex-direction: column;
    gap: 5px;
    max-height: 180px;
    overflow-y: auto;
  }

  .seq-step-pill,
  .seq-saved-row {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    font-size: 11.5px;
    color: var(--text-primary);
  }

  .seq-saved-row.active {
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent-soft) 35%, var(--bg-app));
  }

  .seq-step-ctrl,
  .seq-saved-actions {
    display: flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
  }

  .seq-mini-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 2px;
    border-radius: var(--radius-xs);
  }

  .seq-mini-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .seq-mini-btn:disabled {
    opacity: 0.35;
    cursor: default;
  }

  .seq-err-banner {
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: 11px;
  }

  .seq-vars {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .seq-var-list {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .seq-var-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 100%;
    padding: 3px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
  }

  .seq-var-k {
    color: var(--accent);
    font-weight: 600;
  }

  .seq-var-v {
    color: var(--text-secondary);
    max-width: 220px;
  }

  .seq-res-card {
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    overflow: hidden;
  }

  .seq-res-head {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 8px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: 11.5px;
    cursor: pointer;
    text-align: left;
  }

  .seq-res-head:hover {
    background: var(--bg-hover);
  }

  .seq-res-chev {
    margin-left: auto;
    color: var(--text-muted);
    display: inline-flex;
  }

  .seq-res-body {
    border-top: 1px solid var(--border-subtle);
  }

  .fw-600 {
    font-weight: 600;
  }

  .ws-scope-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
  }

  .ws-scope-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .ws-scope-pill.active {
    border-color: var(--border-focus);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .ws-scope-pill.enforced {
    font-weight: 600;
  }

  .ws-scope-label {
    white-space: nowrap;
  }

  .ws-scope-cnt {
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    font-size: 10.5px;
    line-height: 16px;
  }
</style>
