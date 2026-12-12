<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/frida.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { fridaState as S, fridaHandoff } from '../lib/fridaState.js'
  import { openRELab, openRELabCrypto } from '../lib/reLabState.js'
  import { openAIHealModal } from '../lib/aiState.js'
  import { activeRECase, openCase3DBlackboard, refreshRECases } from '../lib/notebookState.js'
  import { loadAISwarmSession } from '../lib/aiSwarmState.js'
  import { navigate } from '../lib/navigation.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard } from '../lib/format.js'
  import { hasPrimaryMod, MOD_LABEL } from '../lib/shortcuts.js'
  import { registerCommands } from '../lib/commandPalette.js'
  import { privacyConfig, maskLocalPath, maskPathsInText } from '../lib/privacyState.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import SplitPane from '../components/SplitPane.svelte'
  import CodeEditor from '../components/CodeEditor.svelte'
  import EmptyState from '../components/EmptyState.svelte'

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  // Fullscreen Studio mode
  let studioFullscreen = false

  // Dynamic Evidence Capture Modal state
  const EVIDENCE_KINDS = [
    'hook_finding',
    'crypto_key',
    'signature_algo',
    'endpoint',
    'symbol',
    'script_artifact',
    'note',
  ]
  let showEvidenceModal = false
  let evidenceSaving = false
  let evidenceTitle = ''
  let evidenceSummary = ''
  let evidenceKind = 'hook_finding'
  let evidenceIncludeScript = true
  let evidenceIncludeLogs = true
  let evidenceLogScope = 'all' // 'all' | 'filtered'
  let evidenceAddToBlackboard = true
  let lastSavedEvidence = null

  // Inline AI Frida Script Co-Writer state
  const AI_COWRITER_MODES = ['generate', 'modify', 'fix_errors', 'add_stealth', 'explain']
  const AI_COWRITER_PRESETS = [
    {
      key: 'signCrypto',
      actionMode: 'generate',
      promptEN:
        'Use the active Case and Swarm Blackboard findings (classes, .so offsets, endpoints) to hook the signing/crypto entry point, capture plaintext inputs, keys, and return signatures, and emit structured send() events.',
      promptZH:
        '结合当前 Case 与黑板证据中的类名、SO 偏移与接口线索，编写签名/加密核心入口 Hook 脚本，捕获明文入参、密钥与返回值，并通过 send() 输出结构化事件。',
    },
    {
      key: 'okhttpStack',
      actionMode: 'generate',
      promptEN:
        'Hook OkHttp3 RealCall / Interceptor to log request URL, headers, body, response status, and full Java call stack to locate where signature headers are computed.',
      promptZH:
        'Hook OkHttp3 请求拦截点，打印请求 URL、关键签名 Header、请求体与完整 Java 调用栈，用于定位签名生成位置。',
    },
    {
      key: 'nativeHexdump',
      actionMode: 'generate',
      promptEN:
        'Hook the target Native .so function (waiting on android_dlopen_ext if not yet loaded), safely hexdump args[0]/args[1] buffers and return value, and report via structured send().',
      promptZH:
        'Hook 目标 Native .so 导出函数或偏移（若尚未加载则监听 android_dlopen_ext 延迟挂载），安全打印入参与返回缓冲区 hexdump，并通过 send() 上报。',
    },
    {
      key: 'addStealth',
      actionMode: 'add_stealth',
      promptEN:
        'Harden the current script with defensive try/catch guards, classloader fallback, null-pointer checks, and stealthy structured send() logging without crashing the app.',
      promptZH:
        '为当前脚本补充防御性 try/catch、ClassLoader 兜底、空指针保护与隐蔽结构化 send() 日志上报，避免注入崩溃或触发反检测。',
    },
    {
      key: 'fixErrors',
      actionMode: 'fix_errors',
      promptEN:
        'Analyze the recent Frida runtime/syntax errors in the logs and fix the current script so it attaches and hooks cleanly.',
      promptZH:
        '根据最近动态日志中的 Frida 运行时或语法报错，诊断根因并修复当前脚本，确保稳定挂载并输出命中事件。',
    },
  ]
  let showAICowriter = false
  let aiCowriterActionMode = 'generate'
  let aiCowriterInstruction = ''
  let aiCowriterIncludeCode = true
  let aiCowriterIncludeLogs = true
  let aiCowriterIncludeCase = true
  let aiCowriterLoading = false
  let aiCowriterResult = null
  let aiCowriterError = ''
  let prevCodeBeforeAI = null

  function formatFridaEventLogLines(list) {
    return (Array.isArray(list) ? list : []).map((ev) => {
      const ts = formatEventTime(ev.timestamp_ms)
      const lvl = String(ev.level || 'info').toUpperCase()
      const cat = ev.category ? `[${ev.category}] ` : ''
      let line = `[${ts}] [${lvl}] ${cat}${ev.message || ''}`
      if (ev.payload && typeof ev.payload === 'object') {
        try {
          const compact = JSON.stringify(ev.payload)
          if (compact && compact !== '{}' && !line.includes(compact)) {
            line += ` | ${compact.length > 600 ? compact.slice(0, 600) + '…' : compact}`
          }
        } catch (_) {}
      }
      if (ev.data_hex) {
        const hexPreview = ev.data_hex.length > 256 ? ev.data_hex.slice(0, 256) + '…' : ev.data_hex
        line += ` | hex=${hexPreview}`
      }
      return line
    })
  }

  function pinFridaScriptToNotes() {
    openEvidenceCaptureModal()
  }

  function openEvidenceCaptureModal() {
    refreshRECases()
    const cleanScript = String(scriptCode || '').trim()
    const defaultTitle =
      String(scriptName || '').trim() ||
      (target.trim() ? `${target.trim()} Dynamic Finding` : 'Frida Dynamic Finding')
    evidenceTitle = defaultTitle
    evidenceIncludeScript = Boolean(cleanScript)
    evidenceIncludeLogs = events.length > 0
    evidenceLogScope =
      (consoleFilter !== 'all' || consoleSearch.trim() !== '') && filteredEvents.length > 0
        ? 'filtered'
        : 'all'
    evidenceAddToBlackboard = true
    showEvidenceModal = true
  }

  async function submitDynamicEvidence(openBlackboardAfter = false) {
    const app = api()
    if (!app?.SaveFridaDynamicEvidence || evidenceSaving) return

    const chosenEvents = evidenceLogScope === 'filtered' ? filteredEvents : events
    const logLines = evidenceIncludeLogs ? formatFridaEventLogLines(chosenEvents) : []
    const hasScript = evidenceIncludeScript && String(scriptCode || '').trim().length > 0
    const hasSummary = evidenceSummary.trim().length > 0

    if (!hasSummary && !hasScript && logLines.length === 0) {
      toast.warning(translate('frida.toast.evidenceEmpty'))
      return
    }

    evidenceSaving = true
    try {
      const res = await app.SaveFridaDynamicEvidence({
        case_id: $activeRECase?.id || '',
        title: evidenceTitle.trim(),
        target: target.trim(),
        mode,
        summary: evidenceSummary.trim(),
        script_name: scriptName.trim(),
        script_code: evidenceIncludeScript ? scriptCode : '',
        include_script: evidenceIncludeScript,
        logs: logLines,
        include_logs: evidenceIncludeLogs,
        add_to_blackboard: evidenceAddToBlackboard,
        blackboard_kind: evidenceKind,
      })

      lastSavedEvidence = res || null
      await Promise.all([
        refreshRECases(),
        loadAISwarmSession(res?.case_id || $activeRECase?.id || ''),
      ])

      const detailParts = []
      if (res?.script_rel_path) {
        detailParts.push(maskLocalPath(res.script_rel_path, $privacyConfig, { isDir: false }))
      }
      if (res?.log_rel_path) {
        detailParts.push(maskLocalPath(res.log_rel_path, $privacyConfig, { isDir: false }))
      }
      if (res?.blackboard_entry) {
        detailParts.push(translate('frida.evidence.savedBlackboard'))
      }
      const details = detailParts.length > 0 ? detailParts.join(' · ') : res?.case_id || 'Case'
      toast.success(translate('frida.toast.evidenceSaved', { details: maskPathsInText(details, $privacyConfig) }))

      evidenceSummary = ''
      showEvidenceModal = false

      if (openBlackboardAfter) {
        studioFullscreen = false
        openCase3DBlackboard(res?.case_id || '')
      }
    } catch (e) {
      toast.error(
        translate('frida.toast.evidenceSaveFailed', {
          err: maskPathsInText(e?.message || String(e), $privacyConfig),
        })
      )
    } finally {
      evidenceSaving = false
    }
  }

  function applyAICowriterPreset(preset) {
    if (!preset) return
    aiCowriterActionMode = preset.actionMode || 'generate'
    aiCowriterInstruction = $locale === 'zh-CN' ? preset.promptZH : preset.promptEN
    if (preset.actionMode === 'fix_errors') {
      aiCowriterIncludeCode = true
      aiCowriterIncludeLogs = true
    } else if (preset.actionMode === 'add_stealth') {
      aiCowriterIncludeCode = true
    }
  }

  async function runAICowriter() {
    const app = api()
    if (!app?.AssistFridaScript || aiCowriterLoading) return

    const instr = aiCowriterInstruction.trim()
    const hasCode = Boolean(String(scriptCode || '').trim())
    if (
      !instr &&
      aiCowriterActionMode !== 'fix_errors' &&
      aiCowriterActionMode !== 'add_stealth' &&
      aiCowriterActionMode !== 'explain'
    ) {
      toast.warning(translate('frida.toast.aiCowriterNeedPrompt'))
      return
    }
    if (!instr && !hasCode && events.length === 0) {
      toast.warning(translate('frida.toast.aiCowriterNeedPrompt'))
      return
    }

    aiCowriterLoading = true
    aiCowriterError = ''
    try {
      const recentLogLines = aiCowriterIncludeLogs ? formatFridaEventLogLines(events.slice(-120)) : []
      const res = await app.AssistFridaScript({
        case_id: $activeRECase?.id || '',
        target: target.trim(),
        mode,
        instruction: instr,
        action_mode: aiCowriterActionMode,
        current_code: aiCowriterIncludeCode ? scriptCode : '',
        recent_logs: recentLogLines,
        include_case_context: aiCowriterIncludeCase,
        locale: $locale || 'en',
      })
      aiCowriterResult = res || null
    } catch (e) {
      aiCowriterError = maskPathsInText(e?.message || String(e), $privacyConfig)
      toast.error(translate('frida.toast.aiCowriterFailed', { err: aiCowriterError }))
    } finally {
      aiCowriterLoading = false
    }
  }

  async function applyAICowriterScript(applyKind = 'replace') {
    const draft = String(aiCowriterResult?.script || '').trim()
    if (!draft) return

    prevCodeBeforeAI = scriptCode
    if (applyKind === 'append') {
      const base = String(scriptCode || '').trimEnd()
      const merged = base ? `${base}\n\n${draft}\n` : `${draft}\n`
      applyPatchedFridaCode(merged)
      toast.success(translate('frida.toast.aiCowriterAppended'))
      return
    }

    applyPatchedFridaCode(draft)
    if (applyKind === 'hot_reload' && isSessionRunning && canHotReload) {
      await tick()
      await hotReloadScript()
    } else {
      toast.success(translate('frida.toast.aiCowriterApplied'))
    }
  }

  function undoLastAIReplace() {
    if (prevCodeBeforeAI === null) return
    const restored = prevCodeBeforeAI
    prevCodeBeforeAI = null
    applyPatchedFridaCode(restored)
    toast.info(translate('frida.toast.aiCowriterUndone'))
  }

  // Device & Server state
  let devices = []
  let selectedDevice = S.selectedDevice
  let serverStatus = null
  let toolchain = null
  let refreshingEnv = false
  let serverBusy = false

  // Compatibility & Stability Advisor state
  let compatReport = null
  let checkingCompat = false
  let showCompatPanel = false
  let compatDismissed = false
  let applyingFix = ''
  let syncingHost = false
  let compatSeq = 0
  let compatDebounceTimer = null

  // Inline Deploy & Runtime Config panels
  let showDeployPanel = false
  let deployVersion = ''
  let deployArch = ''
  let deployRemoteName = 'frida-server'
  let deployPort = S.port || 27042
  let deployLocalBin = ''
  let deployAutoStart = true
  let deployForwardPort = true
  let deploying = false
  let deployProgress = null

  let showRuntimePanel = false
  let customPythonPath = ''
  let customFridaCLIPath = ''
  let savingRuntime = false

  // Target & Processes
  let target = S.target
  let mode = S.mode || 'attach'
  let noPause = S.noPause ?? true
  let processes = []
  let loadingProcs = false
  let showProcPicker = false
  let procFilter = ''

  // Script Library & Editor
  let scripts = []
  let scriptDir = ''
  let leftTab = S.leftTab || 'scripts'
  let scriptCategoryFilter = S.scriptCategoryFilter || 'all'
  let scriptSearch = S.scriptSearch || ''

  let scriptId = S.scriptId
  let scriptName = S.scriptName
  let scriptCategory = S.scriptCategory
  let scriptDescription = S.scriptDescription
  let scriptCode = S.scriptCode
  let scriptBuiltin = S.scriptBuiltin
  let dirty = S.dirty
  let savingScript = false
  let editorRef = null

  // CodeShare
  let codeshareQuery = S.codeshareQuery
  let codeshareResults = S.codeshareResults
  let codeshareLoading = false
  let fingerprintLoading = false
  let fingerprintResult = S.fingerprintResult

  // From DeepTrace
  let traceState = null
  let traceGenOpts = { ...S.traceGenOpts }
  let generatingHook = false
  let lastGeneratedHook = S.lastGeneratedHook

  // Active Session & Live Console
  let session = null
  let sessionStarting = false
  let reloadingScript = false
  let consolePaneTab = 'logs' // 'logs' | 'rpc'
  let consoleFilter = S.consoleFilter || 'all'
  let consoleSearch = S.consoleSearch || ''
  let autoScroll = S.autoScroll ?? true
  let expandedEvents = new Set()
  let consoleEl = null
  let elapsedTick = Date.now()
  let clockTimer = null
  let importingExecTrace = false

  // Interactive RPC Exports Caller & Live JS Eval state
  let rpcExports = []
  let loadingRpcExports = false
  let rpcMethodName = ''
  let rpcArgsJson = '[]'
  let callingRpc = false
  let rpcLastResult = null
  let evalCode = ''
  let evaluatingJs = false
  let evalLastResult = null
  let rpcEvalHistory = []
  let rpcHistorySeq = 0
  let rpcCaps = {
    listExports: false,
    callRpc: false,
    evalJs: false,
    importExecTrace: false,
  }

  const EVAL_PRESETS = [
    { label: 'Process.arch', code: 'Process.arch' },
    { label: 'Java.available', code: 'Java.available' },
    { label: 'Modules (10)', code: 'Process.enumerateModules().slice(0, 10).map(m => ({ name: m.name, base: m.base.toString(), size: m.size }))' },
    { label: 'rpc.exports', code: 'Object.keys(rpc.exports || {})' },
  ]

  let unsubs = []
  let unsubHandoff = null
  let unregisterCmds = null

  const CATEGORIES = ['all', 'unpin', 'anti-detect', 'network', 'crypto', 'native', 'trace', 'codeshare', 'custom']
  const EDIT_CATEGORIES = ['custom', 'unpin', 'anti-detect', 'network', 'crypto', 'native', 'trace', 'codeshare']

  const SNIPPETS = [
    {
      key: 'javaPerform',
      code: `Java.perform(function () {\n    // your Java hooks\n});\n`,
    },
    {
      key: 'hookMethod',
      code: `Java.perform(function () {\n    const Cls = Java.use('com.example.TargetClass');\n    Cls.targetMethod.overloads.forEach(function (ov) {\n        ov.implementation = function () {\n            const ret = ov.apply(this, arguments);\n            send({ cap_cat: 'trace', hook: 'TargetClass.targetMethod', args: Array.from(arguments).map(String), retval: String(ret) });\n            return ret;\n        };\n    });\n});\n`,
    },
    {
      key: 'interceptor',
      code: `const addr = Module.findExportByName('libtarget.so', 'target_func');\nif (addr) {\n    Interceptor.attach(addr, {\n        onEnter(args) {\n            this.arg0 = args[0].readUtf8String();\n        },\n        onLeave(retval) {\n            send({ cap_cat: 'native', hook: 'libtarget.so!target_func', arg0: this.arg0, retval: retval.toString() });\n        }\n    });\n}\n`,
    },
    {
      key: 'sendEvent',
      code: `send({ cap_cat: 'trace', hook: 'myHook', detail: 'triggered' });\n`,
    },
    {
      key: 'stackTrace',
      code: `const stack = Java.use('android.util.Log').getStackTraceString(Java.use('java.lang.Exception').$new());\nconsole.log(stack);\n`,
    },
    {
      key: 'hexdump',
      code: `console.log(hexdump(args[0], { offset: 0, length: 64, header: true, ansi: false }));\n`,
    },
  ]

  // Persist lightweight state across route changes
  $: {
    S.selectedDevice = selectedDevice
    S.target = target
    S.mode = mode
    S.noPause = noPause
    S.port = deployPort
    S.scriptId = scriptId
    S.scriptName = scriptName
    S.scriptCategory = scriptCategory
    S.scriptDescription = scriptDescription
    S.scriptCode = scriptCode
    S.scriptBuiltin = scriptBuiltin
    S.dirty = dirty
    S.leftTab = leftTab
    S.scriptCategoryFilter = scriptCategoryFilter
    S.scriptSearch = scriptSearch
    S.consoleFilter = consoleFilter
    S.consoleSearch = consoleSearch
    S.autoScroll = autoScroll
    S.codeshareQuery = codeshareQuery
    S.codeshareResults = codeshareResults
    S.fingerprintResult = fingerprintResult
    S.traceGenOpts = traceGenOpts
    S.lastGeneratedHook = lastGeneratedHook
  }

  $: isSessionRunning = Boolean(session?.running)
  $: activeSessionId = String(session?.id || session?.session_id || '').trim()
  $: canHotReload = Boolean(isSessionRunning && session?.can_hot_reload)
  $: events = session?.events || []
  $: capTraceEventCount = events.filter((ev) => isCapTraceEvent(ev)).length
  $: rpcArgsValidation = validateRpcArgsJson(rpcArgsJson)
  $: hasAnyRpcBackend = Boolean(rpcCaps.listExports || rpcCaps.callRpc || rpcCaps.evalJs)
  let lastSessionError = ''
  $: hasFridaErrors = Boolean(
    lastSessionError ||
    session?.status === 'error' ||
    session?.error ||
    eventCounts.error > 0
  )
  $: liveElapsedMs = isSessionRunning && session?.started_at_ms
    ? Math.max(0, elapsedTick - session.started_at_ms)
    : (session?.elapsed_ms || 0)

  $: filteredScripts = scripts.filter((sc) => {
    if (scriptCategoryFilter !== 'all' && sc.category !== scriptCategoryFilter) return false
    const q = scriptSearch.trim().toLowerCase()
    if (!q) return true
    return (
      (sc.name || '').toLowerCase().includes(q) ||
      (sc.description || '').toLowerCase().includes(q) ||
      (sc.tags || []).some((tag) => tag.toLowerCase().includes(q))
    )
  })

  $: filteredProcs = processes.filter((p) => {
    const q = procFilter.trim().toLowerCase()
    if (!q) return true
    return (
      (p.name || '').toLowerCase().includes(q) ||
      (p.identifier || '').toLowerCase().includes(q) ||
      String(p.pid || '').includes(q)
    )
  })

  $: eventCounts = {
    all: events.length,
    hook: events.filter((e) => e.level === 'hook' || e.level === 'send').length,
    console: events.filter((e) => e.level === 'console' || e.level === 'info' || e.level === 'warn').length,
    error: events.filter((e) => e.level === 'error').length,
    system: events.filter((e) => e.level === 'system').length,
  }

  $: filteredEvents = events.filter((ev) => {
    if (consoleFilter === 'hook' && ev.level !== 'hook' && ev.level !== 'send') return false
    if (consoleFilter === 'console' && ev.level !== 'console' && ev.level !== 'info' && ev.level !== 'warn') return false
    if (consoleFilter === 'error' && ev.level !== 'error') return false
    if (consoleFilter === 'system' && ev.level !== 'system') return false
    const q = consoleSearch.trim().toLowerCase()
    if (!q) return true
    return (
      (ev.message || '').toLowerCase().includes(q) ||
      (ev.category || '').toLowerCase().includes(q) ||
      (ev.raw || '').toLowerCase().includes(q)
    )
  })

  $: serverBadgeVariant = serverStatus?.running
    ? 'success'
    : serverStatus?.binary_path
      ? 'warning'
      : 'neutral'

  $: runtimeBadgeVariant = toolchain?.driver === 'python-bridge'
    ? 'success'
    : toolchain?.driver === 'frida-cli'
      ? 'warning'
      : 'danger'

  $: compatIssues = compatReport?.issues || []
  $: compatRecommended = compatReport?.recommended_versions || []
  $: compatPrimaryVer = compatRecommended.find((r) => r.primary)?.version || compatRecommended[0]?.version || ''
  $: selectedStableVer = /^\d+\.\d+\.\d+$/.test(deployVersion.trim()) ? deployVersion.trim() : compatPrimaryVer
  $: compatBadgeVariant = compatReport?.risk_level === 'high'
    ? 'danger'
    : compatReport?.risk_level === 'caution'
      ? 'warning'
      : 'success'
  $: showCompatCard = Boolean(
    compatReport && (showCompatPanel || showDeployPanel || (compatReport.risk_level === 'high' && !compatDismissed))
  )
  $: startupLogText = serverStatus?.startup_log || compatReport?.startup_log || ''

  // Register Command Palette shortcuts
  $: {
    const _t = $t
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
    if (typeof window !== 'undefined') {
      unregisterCmds = registerCommands([
        {
          id: 'frida:run',
          label: `Frida: ${_t('frida.targetBar.runHook')}`,
          category: 'Frida',
          icon: 'zap',
          keywords: 'frida inject spawn attach hook',
          run: startSession,
        },
        {
          id: 'frida:deploy',
          label: `Frida: ${_t('frida.deploy.title')}`,
          category: 'Frida',
          icon: 'download',
          keywords: 'frida server deploy push download',
          run: () => {
            showDeployPanel = true
            showRuntimePanel = false
          },
        },
      ])
    }
  }

  function formatClock(ms) {
    const safe = Math.max(0, Number(ms) || 0)
    const totalSec = Math.floor(safe / 1000)
    const mins = Math.floor(totalSec / 60)
    const secs = totalSec % 60
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`
  }

  function formatEventTime(tsMs) {
    if (!tsMs) return ''
    try {
      return new Date(tsMs).toLocaleTimeString('en-US', { hour12: false })
    } catch (_) {
      return ''
    }
  }

  function categoryVariant(cat) {
    switch (cat) {
      case 'unpin':
      case 'ssl':
        return 'success'
      case 'anti-detect':
        return 'purple'
      case 'network':
      case 'http':
        return 'info'
      case 'crypto':
        return 'warning'
      case 'native':
      case 'jni':
        return 'danger'
      case 'trace':
        return 'accent'
      default:
        return 'neutral'
    }
  }

  async function scrollConsole() {
    if (!autoScroll) return
    await tick()
    if (consoleEl) {
      consoleEl.scrollTop = consoleEl.scrollHeight
    }
  }

  function toggleEventExpand(seq) {
    const next = new Set(expandedEvents)
    if (next.has(seq)) next.delete(seq)
    else next.add(seq)
    expandedEvents = next
  }

  function payloadEntries(payload) {
    if (!payload || typeof payload !== 'object') return []
    return Object.entries(payload).filter(([k]) => k !== 'cap_cat' && k !== 'stack')
  }

  function formatPayloadValue(val) {
    if (val === null || val === undefined) return String(val)
    if (typeof val === 'string') return val
    try {
      return JSON.stringify(val, null, 2)
    } catch (_) {
      return String(val)
    }
  }

  // ==================== Backend Loading ====================

  async function loadEnvironment(forceToolchain = false) {
    const app = api()
    if (!app) return
    refreshingEnv = true
    try {
      const [tc, devs, settings] = await Promise.all([
        app.GetFridaToolchain?.(forceToolchain).catch(() => null),
        app.ListDevices?.().catch(() => []),
        app.GetSettings?.().catch(() => null),
      ])
      if (tc) toolchain = tc
      if (settings) {
        customPythonPath = settings.frida_python_path || ''
        customFridaCLIPath = settings.frida_cli_path || ''
        if (settings.frida_default_port && !deployPort) {
          deployPort = Number(settings.frida_default_port) || 27042
        }
      }
      devices = Array.isArray(devs) ? devs : []
      if (devices.length > 0 && !devices.some((d) => d.serial === selectedDevice)) {
        const ready = devices.find((d) => d.state === 'device') || devices[0]
        selectedDevice = ready.serial
      }
      if (selectedDevice) {
        await refreshServerStatus()
      } else {
        serverStatus = null
        compatReport = null
      }
    } finally {
      refreshingEnv = false
    }
  }

  async function refreshServerStatus() {
    const app = api()
    if (!app?.GetFridaServerStatus || !selectedDevice) {
      serverStatus = null
      compatReport = null
      return
    }
    try {
      serverStatus = await app.GetFridaServerStatus(selectedDevice, Number(deployPort) || 27042)
      if (serverStatus?.port) {
        deployPort = serverStatus.port
      }
    } catch (_) {}
    await diagnoseCompatibility(deployVersion)
  }

  async function diagnoseCompatibility(targetVer = deployVersion) {
    const app = api()
    if (!app?.DiagnoseFridaCompatibility || !selectedDevice) {
      compatReport = null
      return
    }
    const reqId = ++compatSeq
    checkingCompat = true
    try {
      const rep = await app.DiagnoseFridaCompatibility(
        selectedDevice,
        Number(deployPort) || 27042,
        String(targetVer || '').trim()
      )
      if (reqId === compatSeq && rep) {
        compatReport = rep
      }
    } catch (_) {
    } finally {
      if (reqId === compatSeq) {
        checkingCompat = false
      }
    }
  }

  function scheduleCompatibilityCheck() {
    if (compatDebounceTimer) clearTimeout(compatDebounceTimer)
    compatDismissed = false
    compatDebounceTimer = setTimeout(() => {
      diagnoseCompatibility(deployVersion)
    }, 280)
  }

  async function applyStabilityFix(action) {
    const app = api()
    if (!app?.ApplyFridaStabilityFix || !selectedDevice || applyingFix) return
    applyingFix = action
    try {
      const res = await app.ApplyFridaStabilityFix(selectedDevice, action)
      if (res?.status) {
        serverStatus = res.status
      }
      toast.success(translate('frida.toast.fixApplied', { msg: res?.message || action }))
      await diagnoseCompatibility(deployVersion)
    } catch (e) {
      toast.error(translate('frida.toast.fixFailed', { err: e?.message || e }))
      await refreshServerStatus()
    } finally {
      applyingFix = ''
    }
  }

  function selectRecommendedVersion(ver) {
    if (!ver) return
    deployVersion = ver
    compatDismissed = false
    diagnoseCompatibility(ver)
  }

  async function deployRecommendedVersion(ver) {
    if (!ver || deploying) return
    deployVersion = ver
    showDeployPanel = true
    showRuntimePanel = false
    await handleDeployServer()
  }

  async function syncHostFrida(ver) {
    const app = api()
    if (!app?.SyncHostFridaVersion || !ver || syncingHost) return
    syncingHost = true
    try {
      const res = await app.SyncHostFridaVersion(ver)
      if (res?.toolchain) {
        toolchain = res.toolchain
      }
      toast.success(translate('frida.toast.hostSynced', { version: res?.installed_version || ver }))
      await refreshServerStatus()
    } catch (e) {
      toast.error(translate('frida.toast.hostSyncFailed', { err: e?.message || e }))
    } finally {
      syncingHost = false
    }
  }

  function switchToLaunchAttach() {
    mode = 'launch_attach'
    toast.info(translate('frida.toast.switchedLaunchAttach'))
  }

  async function loadScripts() {
    const app = api()
    if (!app?.ListFridaScripts) return
    try {
      const [list, dir] = await Promise.all([
        app.ListFridaScripts(),
        app.GetFridaScriptDir?.().catch(() => ''),
      ])
      scripts = Array.isArray(list) ? list : []
      scriptDir = dir || ''
      if (!scriptCode && scripts.length > 0) {
        selectScript(scripts[0], false)
      }
    } catch (_) {}
  }

  async function reloadScriptsFromDisk() {
    const app = api()
    if (!app?.ReloadFridaScripts) return
    try {
      const list = await app.ReloadFridaScripts()
      scripts = Array.isArray(list) ? list : []
      toast.info(translate('frida.toast.scriptsReloaded', { count: scripts.length }))
    } catch (_) {}
  }

  async function restoreSessionAndTrace() {
    const app = api()
    if (!app) return
    try {
      const [sess, tr] = await Promise.all([
        app.GetFridaSessionState?.().catch(() => null),
        app.GetDeepTraceState?.().catch(() => null),
      ])
      if (sess) {
        session = sess
        if (sess.running && sess.target && !target) {
          target = sess.target
        }
      }
      if (tr) {
        traceState = tr
      }
    } catch (_) {}
  }

  // ==================== Server Actions ====================

  async function handleStartServer() {
    const app = api()
    if (!app?.StartFridaServer || !selectedDevice || serverBusy) return
    serverBusy = true
    try {
      serverStatus = await app.StartFridaServer({
        serial: selectedDevice,
        binary_path: serverStatus?.binary_path || '',
        port: Number(deployPort) || 27042,
        listen_host: '127.0.0.1',
        forward_port: true,
        safe_mode: true,
      })
      toast.success(translate('frida.toast.serverStarted', { serial: selectedDevice }))
      await diagnoseCompatibility(deployVersion)
    } catch (e) {
      toast.error(translate('frida.toast.serverFailed', { err: e?.message || e }))
      await refreshServerStatus()
    } finally {
      serverBusy = false
    }
  }

  async function handleStopServer() {
    const app = api()
    if (!app?.StopFridaServer || !selectedDevice || serverBusy) return
    serverBusy = true
    try {
      serverStatus = await app.StopFridaServer(
        selectedDevice,
        serverStatus?.binary_name || '',
        Number(deployPort) || 27042
      )
      toast.info(translate('frida.toast.serverStopped'))
      await diagnoseCompatibility(deployVersion)
    } catch (e) {
      toast.error(translate('frida.toast.serverFailed', { err: e?.message || e }))
    } finally {
      serverBusy = false
    }
  }

  async function handleDeployServer() {
    const app = api()
    if (!app?.DeployFridaServer || !selectedDevice || deploying) return
    deploying = true
    deployProgress = { stage: 'resolve', detail: 'Preparing deployment…', percent: 5 }
    try {
      const res = await app.DeployFridaServer({
        serial: selectedDevice,
        version: deployVersion.trim(),
        arch: deployArch.trim(),
        local_binary_path: deployLocalBin.trim(),
        remote_name: deployRemoteName.trim() || 'frida-server',
        port: Number(deployPort) || 27042,
        auto_start: deployAutoStart,
        forward_port: deployForwardPort,
        safe_mode: true,
      })
      if (res?.status) {
        serverStatus = res.status
      } else {
        await refreshServerStatus()
      }
      await diagnoseCompatibility(deployVersion)
      toast.success(translate('frida.toast.deployDone', { msg: res?.message || 'OK' }))
      showDeployPanel = false
    } catch (e) {
      toast.error(translate('frida.toast.deployFailed', { err: e?.message || e }))
    } finally {
      deploying = false
    }
  }

  async function saveRuntimeConfig() {
    const app = api()
    if (!app?.UpdateFridaToolchainConfig) return
    savingRuntime = true
    try {
      toolchain = await app.UpdateFridaToolchainConfig(customPythonPath.trim(), customFridaCLIPath.trim())
      toast.success(translate('frida.toast.runtimeUpdated', { driver: toolchain?.driver || 'none' }))
      await refreshServerStatus()
    } catch (e) {
      toast.error(translate('frida.toast.serverFailed', { err: e?.message || e }))
    } finally {
      savingRuntime = false
    }
  }

  // ==================== Process Picker ====================

  async function loadProcesses() {
    const app = api()
    if (!app?.ListFridaProcesses || loadingProcs) return
    loadingProcs = true
    try {
      const remoteHost = serverStatus?.forwarded ? serverStatus.remote_endpoint : ''
      const list = await app.ListFridaProcesses(selectedDevice, remoteHost)
      processes = Array.isArray(list) ? list : []
      showProcPicker = true
    } catch (e) {
      toast.error(e?.message || String(e))
    } finally {
      loadingProcs = false
    }
  }

  function pickProcess(p) {
    target = p.identifier || (p.pid > 0 ? String(p.pid) : p.name)
    if (p.running && p.pid > 0) {
      mode = 'attach'
    } else {
      mode = compatReport?.recommend_launch_attach ? 'launch_attach' : 'spawn'
    }
    showProcPicker = false
  }

  // ==================== Script Management ====================

  function selectScript(sc, resetEd = true) {
    if (!sc) return
    scriptId = sc.id || ''
    scriptName = sc.name || 'Untitled'
    scriptCategory = sc.category === 'ssl' ? 'unpin' : (sc.category || 'custom')
    scriptDescription = sc.description || ''
    scriptCode = sc.code || ''
    scriptBuiltin = Boolean(sc.builtin)
    dirty = false
    if (resetEd && editorRef?.resetHistory) {
      editorRef.resetHistory(scriptCode)
    }
  }

  function createNewScript() {
    scriptId = ''
    scriptName = 'Custom Hook'
    scriptCategory = 'custom'
    scriptDescription = ''
    scriptCode = `'use strict';\n\nJava.perform(function () {\n    send({ cap_cat: 'trace', hook: 'init', detail: 'Custom Frida hook active' });\n});\n`
    scriptBuiltin = false
    dirty = true
    editorRef?.resetHistory?.(scriptCode)
  }

  async function saveCurrentScript() {
    const app = api()
    if (!app?.SaveFridaScript || savingScript) return
    savingScript = true
    try {
      const nameToSave = scriptName.trim() || 'Untitled Script'
      const saved = await app.SaveFridaScript({
        id: scriptBuiltin ? '' : scriptId,
        name: scriptBuiltin ? `${nameToSave} (Custom)` : nameToSave,
        description: scriptDescription,
        category: scriptCategory || 'custom',
        code: scriptCode,
        target_package: target.trim(),
      })
      if (saved) {
        scriptId = saved.id
        scriptName = saved.name
        scriptBuiltin = false
        dirty = false
      }
      await loadScripts()
      toast.success(translate('frida.toast.scriptSaved', { name: saved?.name || nameToSave }))
    } catch (e) {
      toast.error(translate('frida.toast.scriptSaveFailed', { err: e?.message || e }))
    } finally {
      savingScript = false
    }
  }

  async function deleteCustomScript(sc, ev) {
    ev?.stopPropagation?.()
    if (!sc || sc.builtin) return
    const app = api()
    if (!app?.DeleteFridaScript) return
    try {
      await app.DeleteFridaScript(sc.id)
      if (scriptId === sc.id) {
        scriptId = ''
      }
      await loadScripts()
      toast.info(translate('frida.toast.scriptDeleted', { name: sc.name }))
    } catch (e) {
      toast.error(e?.message || String(e))
    }
  }

  function insertSnippet(snippet) {
    if (editorRef?.insertAtCursor) {
      editorRef.insertAtCursor(snippet.code)
      dirty = true
    } else {
      scriptCode = (scriptCode ? scriptCode + '\n' : '') + snippet.code
      dirty = true
    }
  }

  // ==================== Session Controls ====================

  async function startSession() {
    const app = api()
    if (!app?.StartFridaSession || sessionStarting) return
    const tTarget = target.trim()
    if (!tTarget) {
      toast.warning(translate('frida.toast.selectTargetFirst'))
      return
    }
    sessionStarting = true
    lastSessionError = ''
    try {
      const portNum = Number(deployPort) || 27042
      const remoteHost = serverStatus?.forwarded
        ? (serverStatus.remote_endpoint || `127.0.0.1:${portNum}`)
        : ''
      session = await app.StartFridaSession({
        serial: selectedDevice,
        target: tTarget,
        mode,
        script_code: scriptCode,
        script_id: scriptId,
        script_name: scriptName || 'Untitled Script',
        port: portNum,
        remote_host: remoteHost,
        no_pause: noPause,
      })
      rpcExports = []
      toast.success(translate('frida.toast.sessionStarted', { target: tTarget }))
      if (consolePaneTab === 'rpc' && typeof app.ListFridaRPCExports === 'function') {
        void listRpcExports(true)
      }
    } catch (e) {
      lastSessionError = e?.message || String(e)
      toast.error(translate('frida.toast.sessionStartFailed', { err: lastSessionError }))
    } finally {
      sessionStarting = false
    }
  }

  async function stopSession() {
    const app = api()
    if (!app?.StopFridaSession) return
    try {
      await app.StopFridaSession()
      toast.info(translate('frida.toast.sessionStopped'))
    } catch (e) {
      toast.error(e?.message || String(e))
    }
  }

  async function hotReloadScript() {
    const app = api()
    if (!app?.ReloadFridaSessionScript || !canHotReload || reloadingScript) return
    reloadingScript = true
    lastSessionError = ''
    try {
      await app.ReloadFridaSessionScript(scriptCode)
      toast.success(translate('frida.toast.hotReloaded'))
    } catch (e) {
      lastSessionError = e?.message || String(e)
      toast.error(translate('frida.toast.hotReloadFailed', { err: lastSessionError }))
    } finally {
      reloadingScript = false
    }
  }

  function applyPatchedFridaCode(patchedCode) {
    if (typeof patchedCode !== 'string') return
    if (editorRef?.replaceValue) {
      editorRef.replaceValue(patchedCode, { undoable: true })
    } else {
      scriptCode = patchedCode
    }
    dirty = true
  }

  function collectFridaErrorAndLogs() {
    const errEvents = events.filter((ev) => ev && ev.level === 'error')
    const errorText =
      lastSessionError ||
      session?.error ||
      errEvents[errEvents.length - 1]?.message ||
      ''
    const logLines = events.slice(-150).map((ev) => {
      const cat = ev.category ? `[${ev.category}] ` : ''
      const base = `[${(ev.level || 'info').toUpperCase()}] ${cat}${ev.message || ''}`
      return ev.raw && ev.raw !== ev.message ? `${base}\n${ev.raw}` : base
    })
    if (lastSessionError && !logLines.some((l) => l.includes(lastSessionError))) {
      logLines.push(`[ERROR] ${lastSessionError}`)
    }
    return { errorText, logs: logLines.join('\n') }
  }

  function openFridaAIHeal() {
    const { errorText, logs } = collectFridaErrorAndLogs()
    openAIHealModal({
      scope: 'frida',
      title: `${scriptName.trim() || 'Frida Script'} — ${translate('frida.console.aiFixBtn')}`,
      code: scriptCode,
      language: 'javascript',
      errorText,
      logs,
      metadata: {
        target: target.trim(),
        mode,
        script_name: scriptName.trim(),
      },
      undoKey: `frida:${scriptId || scriptName.trim() || 'scratch'}`,
      onApplyPatch: (patchedCode) => {
        applyPatchedFridaCode(patchedCode)
      },
      onApplyAndRerun: async (patchedCode) => {
        applyPatchedFridaCode(patchedCode)
        await tick()
        if (isSessionRunning && canHotReload) {
          await hotReloadScript()
        } else if (target.trim()) {
          await startSession()
        }
      },
    })
  }

  async function resumeSpawnedProcess() {
    const app = api()
    if (!app?.ResumeFridaSession) return
    try {
      await app.ResumeFridaSession()
      toast.success(translate('frida.toast.resumed'))
    } catch (e) {
      toast.error(e?.message || String(e))
    }
  }

  function clearConsole() {
    api()?.ClearFridaSessionLogs?.()
    lastSessionError = ''
    if (session) {
      session = { ...session, events: [], event_count: 0, hook_count: 0, error_count: 0 }
    }
    expandedEvents = new Set()
  }

  function copyConsole() {
    const text = filteredEvents
      .map((ev) => `[${formatEventTime(ev.timestamp_ms)}] [${ev.level.toUpperCase()}] [${ev.category}] ${ev.message}`)
      .join('\n')
    copyToClipboard(text, translate('frida.toast.copiedConsole'))
  }

  async function exportConsoleJsonl() {
    const lines = filteredEvents.map((ev) => JSON.stringify(ev)).join('\n')
    const filename = `frida-${(target || 'session').replace(/[^a-zA-Z0-9._-]+/g, '_')}.jsonl`
    const app = api()
    if (typeof app?.SaveTextWithDialog === 'function') {
      try {
        const savedPath = await app.SaveTextWithDialog(filename, lines)
        if (savedPath) {
          toast.success(translate('frida.toast.exportedJsonl', { count: filteredEvents.length }))
        }
        return
      } catch (_) {
        // Fallback to browser Blob download
      }
    }
    const blob = new Blob([lines], { type: 'application/x-ndjson;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    toast.success(translate('frida.toast.exportedJsonl', { count: filteredEvents.length }))
  }

  // ==================== Interactive RPC, Live JS Eval & ExecTrace Import ====================

  function validateRpcArgsJson(raw) {
    const text = String(raw ?? '').trim()
    if (!text) {
      return { valid: true, normalized: '[]', count: 0, errorKind: '', errorDetail: '' }
    }
    try {
      const parsed = JSON.parse(text)
      if (!Array.isArray(parsed)) {
        return { valid: false, normalized: '', count: 0, errorKind: 'notArray', errorDetail: '' }
      }
      return { valid: true, normalized: JSON.stringify(parsed), count: parsed.length, errorKind: '', errorDetail: '' }
    } catch (err) {
      return {
        valid: false,
        normalized: '',
        count: 0,
        errorKind: 'invalidJson',
        errorDetail: err?.message || String(err),
      }
    }
  }

  function formatRpcValue(val) {
    if (val === undefined) return 'undefined'
    if (val === null) return 'null'
    if (typeof val === 'string') return val
    try {
      return JSON.stringify(val, null, 2)
    } catch (_) {
      return String(val)
    }
  }

  function extractCryptoInputText(val) {
    if (val === undefined || val === null) return ''
    if (typeof val === 'string') return val
    try {
      return JSON.stringify(val)
    } catch (_) {
      return String(val)
    }
  }

  function isCapTraceEvent(ev) {
    if (!ev) return false
    const raw = String(ev.raw || '')
    const msg = String(ev.message || '')
    return raw.includes('[CAP_TRACE]') || msg.includes('[CAP_TRACE]')
  }

  function extractCapTraceLines(list) {
    const out = []
    for (const ev of Array.isArray(list) ? list : []) {
      if (!ev) continue
      const raw = String(ev.raw || '')
      if (raw.includes('[CAP_TRACE]')) {
        out.push(raw)
        continue
      }
      const msg = String(ev.message || '')
      if (msg.includes('[CAP_TRACE]')) {
        out.push(msg)
      }
    }
    return out
  }

  function probeRpcCapabilities() {
    const app = api()
    rpcCaps = {
      listExports: typeof app?.ListFridaRPCExports === 'function',
      callRpc: typeof app?.CallFridaRPC === 'function',
      evalJs: typeof app?.EvalFridaJS === 'function',
      importExecTrace: typeof app?.ImportExecTraceFromFrida === 'function',
    }
  }

  function openRpcWorkbenchTab() {
    consolePaneTab = 'rpc'
    probeRpcCapabilities()
    if (isSessionRunning && activeSessionId && rpcExports.length === 0 && typeof api()?.ListFridaRPCExports === 'function') {
      void listRpcExports(true)
    }
  }

  function recordRpcHistory(entry) {
    rpcEvalHistory = [{ id: ++rpcHistorySeq, ts: Date.now(), ...entry }, ...rpcEvalHistory].slice(0, 40)
  }

  async function listRpcExports(silent = false) {
    probeRpcCapabilities()
    const app = api()
    if (typeof app?.ListFridaRPCExports !== 'function') {
      if (!silent) toast.info(translate('frida.toast.rpcExportsUnavailable'))
      return
    }
    if (!isSessionRunning || !activeSessionId || loadingRpcExports) return
    loadingRpcExports = true
    try {
      const list = await app.ListFridaRPCExports(activeSessionId)
      const names = Array.isArray(list)
        ? list.map((x) => String(x || '').trim()).filter(Boolean)
        : []
      rpcExports = names
      if (!rpcMethodName.trim() && names.length > 0) {
        rpcMethodName = names[0]
      }
      if (!silent) {
        toast.success(translate('frida.toast.rpcExportsLoaded', { count: names.length }))
      }
    } catch (e) {
      if (!silent) {
        toast.error(translate('frida.toast.rpcExportsFailed', { err: e?.message || String(e) }))
      }
    } finally {
      loadingRpcExports = false
    }
  }

  async function callFridaRpc() {
    probeRpcCapabilities()
    const app = api()
    if (typeof app?.CallFridaRPC !== 'function') {
      toast.info(translate('frida.toast.rpcCallUnavailable'))
      return
    }
    if (!isSessionRunning || !activeSessionId || callingRpc) return
    const method = rpcMethodName.trim()
    if (!method) {
      toast.warning(translate('frida.toast.rpcMethodRequired'))
      return
    }
    const validation = validateRpcArgsJson(rpcArgsJson)
    if (!validation.valid) return

    callingRpc = true
    try {
      const res = await app.CallFridaRPC(activeSessionId, method, validation.normalized)
      const normalized = {
        method,
        argsJson: validation.normalized,
        ok: Boolean(res?.ok),
        result: res?.result,
        error: String(res?.error || ''),
        duration_ms: Number(res?.duration_ms) || 0,
      }
      rpcLastResult = normalized
      recordRpcHistory({
        kind: 'rpc',
        label: `${method}(${validation.count})`,
        method,
        argsJson: rpcArgsJson,
        code: '',
        ok: normalized.ok,
        duration_ms: normalized.duration_ms,
        result: normalized.result,
        error: normalized.error,
      })
    } catch (e) {
      const errMsg = e?.message || String(e)
      rpcLastResult = {
        method,
        argsJson: validation.normalized,
        ok: false,
        result: null,
        error: errMsg,
        duration_ms: 0,
      }
      recordRpcHistory({
        kind: 'rpc',
        label: `${method}(${validation.count})`,
        method,
        argsJson: rpcArgsJson,
        code: '',
        ok: false,
        duration_ms: 0,
        result: null,
        error: errMsg,
      })
      toast.error(translate('frida.toast.rpcCallFailed', { err: errMsg }))
    } finally {
      callingRpc = false
    }
  }

  async function evalFridaJs() {
    probeRpcCapabilities()
    const app = api()
    if (typeof app?.EvalFridaJS !== 'function') {
      toast.info(translate('frida.toast.evalUnavailable'))
      return
    }
    if (!isSessionRunning || !activeSessionId || evaluatingJs) return
    const code = evalCode.trim()
    if (!code) {
      toast.warning(translate('frida.toast.evalCodeRequired'))
      return
    }

    evaluatingJs = true
    try {
      const res = await app.EvalFridaJS(activeSessionId, code)
      const normalized = {
        code,
        ok: Boolean(res?.ok),
        result: res?.result,
        error: String(res?.error || ''),
        duration_ms: Number(res?.duration_ms) || 0,
      }
      evalLastResult = normalized
      recordRpcHistory({
        kind: 'eval',
        label: code.split('\n')[0].slice(0, 64),
        method: '',
        argsJson: '',
        code,
        ok: normalized.ok,
        duration_ms: normalized.duration_ms,
        result: normalized.result,
        error: normalized.error,
      })
    } catch (e) {
      const errMsg = e?.message || String(e)
      evalLastResult = {
        code,
        ok: false,
        result: null,
        error: errMsg,
        duration_ms: 0,
      }
      recordRpcHistory({
        kind: 'eval',
        label: code.split('\n')[0].slice(0, 64),
        method: '',
        argsJson: '',
        code,
        ok: false,
        duration_ms: 0,
        result: null,
        error: errMsg,
      })
      toast.error(translate('frida.toast.evalFailed', { err: errMsg }))
    } finally {
      evaluatingJs = false
    }
  }

  function sendResultToCryptoLab(val) {
    const input = extractCryptoInputText(val)
    if (!input) return
    studioFullscreen = false
    openRELabCrypto({ input })
    toast.success(translate('frida.toast.sentToCryptoLab'))
  }

  function restoreHistoryItem(item) {
    if (!item) return
    if (item.kind === 'rpc') {
      rpcMethodName = item.method || ''
      rpcArgsJson = item.argsJson || '[]'
      rpcLastResult = {
        method: item.method,
        argsJson: item.argsJson,
        ok: item.ok,
        result: item.result,
        error: item.error,
        duration_ms: item.duration_ms,
      }
    } else {
      evalCode = item.code || ''
      evalLastResult = {
        code: item.code,
        ok: item.ok,
        result: item.result,
        error: item.error,
        duration_ms: item.duration_ms,
      }
    }
  }

  function clearRpcHistory() {
    rpcEvalHistory = []
  }

  async function importStalkerTraceToExecTrace() {
    probeRpcCapabilities()
    const app = api()
    if (importingExecTrace) return

    const safeTarget = String(target || session?.target || 'session')
      .trim()
      .replace(/[^a-zA-Z0-9._-]+/g, '_')
    const defaultName = `frida-trace-${safeTarget}`

    importingExecTrace = true
    try {
      if (typeof app?.ImportExecTraceFromFrida === 'function' && activeSessionId) {
        const res = await app.ImportExecTraceFromFrida(activeSessionId, defaultName)
        studioFullscreen = false
        toast.success(translate('frida.toast.importTraceSuccess', { name: res?.name || defaultName }))
        openRELab({ subTab: 'exectrace', traceId: res?.id || '' })
        return
      }

      const localTraceLines = extractCapTraceLines(events)
      if (localTraceLines.length === 0) {
        if (typeof app?.ImportExecTraceFromFrida !== 'function' && typeof app?.ImportExecTrace !== 'function') {
          toast.info(translate('frida.toast.importTraceUnavailable'))
        } else {
          toast.warning(translate('frida.toast.importTraceEmpty'))
        }
        return
      }

      if (typeof app?.ImportExecTrace === 'function') {
        const res = await app.ImportExecTrace(defaultName, 'auto', localTraceLines.join('\n'), '')
        studioFullscreen = false
        toast.success(
          translate('frida.toast.importTraceFallbackSuccess', { count: localTraceLines.length })
        )
        openRELab({ subTab: 'exectrace', traceId: res?.id || '' })
        return
      }

      toast.info(translate('frida.toast.importTraceUnavailable'))
    } catch (e) {
      toast.error(translate('frida.toast.importTraceFailed', { err: e?.message || String(e) }))
    } finally {
      importingExecTrace = false
    }
  }

  // ==================== CodeShare & Fingerprint ====================

  async function searchCodeShare(popular = false) {
    const app = api()
    if (!app?.SearchFridaCodeShare) return
    codeshareLoading = true
    try {
      const list = popular
        ? await app.BrowseFridaCodeShare(1)
        : await app.SearchFridaCodeShare(codeshareQuery.trim())
      codeshareResults = Array.isArray(list) ? list : []
    } catch (e) {
      toast.error(translate('frida.toast.codeshareFailed', { err: e?.message || e }))
    } finally {
      codeshareLoading = false
    }
  }

  async function runAppFingerprint() {
    const app = api()
    if (!app?.FingerprintDeviceApp) return
    const pkg = target.trim()
    if (!pkg) {
      toast.warning(translate('frida.toast.selectTargetFirst'))
      return
    }
    fingerprintLoading = true
    try {
      const bundle = await app.FingerprintDeviceApp(selectedDevice, pkg, true)
      fingerprintResult = bundle?.fingerprint || null
      if (Array.isArray(bundle?.scripts) && bundle.scripts.length > 0) {
        codeshareResults = bundle.scripts
      }
      toast.success(translate('frida.toast.fingerprintDone', { pkg, count: bundle?.scripts?.length || 0 }))
    } catch (e) {
      toast.error(translate('frida.toast.fingerprintFailed', { err: e?.message || e }))
    } finally {
      fingerprintLoading = false
    }
  }

  async function fetchCodeShareEntry(entry, saveLocally = false) {
    const app = api()
    if (!app?.FetchFridaCodeShareScript || !entry?.slug) return
    codeshareLoading = true
    try {
      const fetched = await app.FetchFridaCodeShareScript(entry.slug)
      if (!fetched?.source) return
      scriptId = ''
      scriptName = fetched.title || entry.title || entry.slug
      scriptCategory = 'codeshare'
      scriptDescription = entry.description || `CodeShare ${entry.slug}`
      scriptCode = fetched.source
      scriptBuiltin = false
      dirty = !saveLocally
      editorRef?.resetHistory?.(scriptCode)
      if (saveLocally) {
        await saveCurrentScript()
      } else {
        toast.success(translate('frida.toast.codeshareLoaded', { title: scriptName }))
      }
    } catch (e) {
      toast.error(translate('frida.toast.codeshareFailed', { err: e?.message || e }))
    } finally {
      codeshareLoading = false
    }
  }

  // ==================== DeepTrace -> Frida Hook Generator ====================

  async function generateFromTrace() {
    const app = api()
    if (!app?.GenerateFridaHookFromTrace || generatingHook) return
    generatingHook = true
    try {
      const gen = await app.GenerateFridaHookFromTrace({
        ...traceGenOpts,
        target_package: target.trim() || traceState?.package || '',
      })
      if (gen) {
        lastGeneratedHook = gen
        if (gen.target_package && !target.trim()) {
          target = gen.target_package
        }
        scriptId = ''
        scriptName = gen.script_name || 'DeepTrace Hook'
        scriptCategory = 'trace'
        scriptDescription = gen.summary || ''
        scriptCode = gen.code || ''
        scriptBuiltin = false
        dirty = true
        editorRef?.resetHistory?.(scriptCode)
        toast.success(
          translate('frida.toast.traceHookGenerated', {
            java: gen.java_targets?.length || 0,
            native: gen.native_targets?.length || 0,
          })
        )
      }
    } catch (e) {
      toast.error(translate('frida.toast.traceHookFailed', { err: e?.message || e }))
    } finally {
      generatingHook = false
    }
  }

  // ==================== Events & Shortcuts ====================

  function applyHandoff(h) {
    if (!h) return
    if (h.serial) selectedDevice = h.serial
    if (h.target) target = h.target
    if (h.mode === 'spawn' || h.mode === 'attach' || h.mode === 'launch_attach') mode = h.mode
    if (h.leftTab) leftTab = h.leftTab
    if (h.scriptCode) {
      scriptId = ''
      scriptName = h.scriptName || 'DeepTrace Hook'
      scriptCategory = h.scriptCategory === 'ssl' ? 'unpin' : (h.scriptCategory || 'trace')
      scriptDescription = h.scriptDescription || ''
      scriptCode = h.scriptCode
      scriptBuiltin = false
      dirty = true
      editorRef?.resetHistory?.(scriptCode)
    }
    if (h.generatedHook) {
      lastGeneratedHook = h.generatedHook
    }
  }

  function subscribeEvents() {
    const rt = runtimeApi()
    if (!rt?.EventsOn) return
    const on = (name, fn) => {
      const off = rt.EventsOn(name, fn)
      if (typeof off === 'function') unsubs.push(off)
    }
    on('frida:log', (ev) => {
      if (!ev) return
      if (!session) {
        session = { id: ev.session_id, status: 'running', running: true, events: [ev], event_count: 1, hook_count: 0, error_count: 0 }
      } else {
        const nextEvents = [...(session.events || []), ev].slice(-1000)
        session = {
          ...session,
          events: nextEvents,
          event_count: (session.event_count || 0) + 1,
          hook_count: (session.hook_count || 0) + (ev.level === 'hook' || ev.level === 'send' ? 1 : 0),
          error_count: (session.error_count || 0) + (ev.level === 'error' ? 1 : 0),
        }
      }
      scrollConsole()
    })
    on('frida:status', (st) => {
      if (!st) return
      session = {
        ...st,
        events: Array.isArray(st.events) && st.events.length >= (session?.events?.length || 0)
          ? st.events
          : (session?.events || []),
      }
    })
    on('frida:deploy_progress', (ev) => {
      if (ev) deployProgress = ev
    })
  }

  $: scriptLineCount = scriptCode ? scriptCode.split('\n').length : 0
  $: scriptCharCount = scriptCode ? scriptCode.length : 0

  function handleKeydown(e) {
    if (e.key === 'Escape') {
      if (showEvidenceModal) {
        showEvidenceModal = false
        e.preventDefault()
        return
      }
      if (showProcPicker) {
        showProcPicker = false
        e.preventDefault()
        return
      }
      if (showDeployPanel || showRuntimePanel) {
        showDeployPanel = false
        showRuntimePanel = false
        e.preventDefault()
        return
      }
      if (studioFullscreen) {
        studioFullscreen = false
        e.preventDefault()
        return
      }
    }
    if (!hasPrimaryMod(e)) return
    const k = e.key.toLowerCase()
    if (k === 's') {
      e.preventDefault()
      saveCurrentScript()
    } else if (k === 'enter') {
      if (showAICowriter && document.activeElement?.closest?.('.ai-cowriter-pane')) {
        e.preventDefault()
        runAICowriter()
        return
      }
      if (consolePaneTab === 'rpc' && document.activeElement?.closest?.('.rpc-call-box')) {
        e.preventDefault()
        callFridaRpc()
        return
      }
      if (consolePaneTab === 'rpc' && document.activeElement?.closest?.('.rpc-eval-box')) {
        e.preventDefault()
        evalFridaJs()
        return
      }
      e.preventDefault()
      if (isSessionRunning && canHotReload) {
        hotReloadScript()
      } else if (!isSessionRunning) {
        startSession()
      }
    } else if (k === 'r' && canHotReload) {
      e.preventDefault()
      hotReloadScript()
    }
  }

  onMount(async () => {
    probeRpcCapabilities()
    subscribeEvents()
    unsubHandoff = fridaHandoff.subscribe((h) => {
      if (h) applyHandoff(h)
    })
    await Promise.all([loadEnvironment(false), loadScripts(), restoreSessionAndTrace()])
    if (scriptCode && editorRef?.resetHistory) {
      editorRef.resetHistory(scriptCode)
    }
    clockTimer = setInterval(() => {
      if (isSessionRunning) elapsedTick = Date.now()
    }, 500)
  })

  onDestroy(() => {
    if (clockTimer) clearInterval(clockTimer)
    if (compatDebounceTimer) clearTimeout(compatDebounceTimer)
    if (unsubHandoff) unsubHandoff()
    if (unregisterCmds) unregisterCmds()
    for (const off of unsubs) {
      try { off() } catch (_) {}
    }
    unsubs = []
  })
</script>

<svelte:window on:keydown={handleKeydown} />

<div class="frida-page" class:studio-fullscreen={studioFullscreen}>
  <!-- 1. Top Control Strip: Device + frida-server Lifecycle + Host Toolchain -->
  <section class="env-strip">
    <div class="env-group">
      <span class="strip-label">
        <Icon name="smartphone" size={13} />
        <span>{$t('frida.topbar.device')}</span>
      </span>
      <select
        class="cap-input device-select mono"
        bind:value={selectedDevice}
        on:change={refreshServerStatus}
      >
        {#if devices.length === 0}
          <option value="">{$t('frida.topbar.noDevices')}</option>
        {:else}
          {#each devices as d (d.serial)}
            <option value={d.serial}>{d.serial} ({d.state})</option>
          {/each}
        {/if}
      </select>
      <Button
        variant="ghost"
        size="xs"
        icon="refresh"
        iconOnly
        loading={refreshingEnv}
        title={$t('frida.topbar.refreshDevices')}
        on:click={() => loadEnvironment(true)}
      />
    </div>

    <span class="v-sep"></span>

    <!-- Server Status & Controls -->
    <div class="env-group">
      <span class="strip-label">
        <Icon name="shield" size={13} />
        <span>{$t('frida.topbar.server')}</span>
      </span>

      <Badge variant={serverBadgeVariant} size="xs" dot pulse={Boolean(serverStatus?.running)}>
        {#if serverStatus?.running}
          {$t('frida.topbar.running')}{serverStatus.pid ? ` #${serverStatus.pid}` : ''}
        {:else if serverStatus?.binary_path}
          {$t('frida.topbar.stopped')}
        {:else}
          {$t('frida.topbar.missing')}
        {/if}
      </Badge>

      {#if serverStatus?.frida_arch}
        <Badge variant="neutral" size="xs" mono>{serverStatus.frida_arch}</Badge>
      {/if}
      {#if serverStatus?.server_version}
        <Badge
          variant={serverStatus.version_match === 'major_mismatch'
            ? 'danger'
            : serverStatus.version_match === 'minor_diff'
              ? 'warning'
              : 'info'}
          size="xs"
          mono
        >
          v{serverStatus.server_version}
        </Badge>
      {/if}
      {#if serverStatus?.running && serverStatus?.port}
        <Badge variant="neutral" size="xs" mono>:{serverStatus.port}</Badge>
      {/if}

      {#if serverStatus?.running}
        <Button variant="danger" size="xs" icon="square" loading={serverBusy} on:click={handleStopServer}>
          {$t('frida.topbar.stopServer')}
        </Button>
      {:else if serverStatus?.binary_path}
        <Button variant="success" size="xs" icon="play" loading={serverBusy} on:click={handleStartServer}>
          {$t('frida.topbar.startServer')}
        </Button>
      {/if}

      <Button
        variant="secondary"
        size="xs"
        icon="download"
        active={showDeployPanel}
        disabled={!selectedDevice}
        on:click={() => {
          showDeployPanel = !showDeployPanel
          if (showDeployPanel) showRuntimePanel = false
        }}
      >
        {$t('frida.topbar.deployServer')}
      </Button>

      {#if compatReport}
        <button
          type="button"
          class="compat-pill risk-{compatReport.risk_level}"
          class:active={showCompatCard}
          title={$t('frida.topbar.compatTitle')}
          on:click={() => {
            if (showCompatCard) {
              showCompatPanel = false
              compatDismissed = true
            } else {
              showCompatPanel = true
              compatDismissed = false
            }
          }}
        >
          <Badge variant={compatBadgeVariant} size="xs" dot pulse={compatReport.risk_level === 'high'}>
            {#if compatReport.risk_level === 'high'}
              {$t('frida.topbar.compatHigh', { count: compatIssues.length })}
            {:else if compatReport.risk_level === 'caution'}
              {$t('frida.topbar.compatCaution', { count: compatIssues.length })}
            {:else}
              {$t('frida.topbar.compatSafe')}
            {/if}
          </Badge>
          <Icon name={showCompatCard ? 'chevron-up' : 'chevron-down'} size={11} />
        </button>
      {/if}
    </div>

    <div class="env-spacer"></div>

    <!-- Host Toolchain Readiness Pill -->
    <button
      type="button"
      class="runtime-pill"
      class:active={showRuntimePanel}
      title={$t('frida.topbar.configureRuntime')}
      on:click={() => {
        showRuntimePanel = !showRuntimePanel
        if (showRuntimePanel) showDeployPanel = false
      }}
    >
      <Badge variant={runtimeBadgeVariant} size="xs" dot>
        {#if toolchain?.driver === 'python-bridge'}
          {$t('frida.topbar.bridgeReady')} v{toolchain.frida_version}
        {:else if toolchain?.driver === 'frida-cli'}
          {$t('frida.topbar.cliFallback')}
        {:else}
          {$t('frida.topbar.runtimeMissing')}
        {/if}
      </Badge>
      <Icon name="settings" size={12} />
    </button>

    <Button
      variant={studioFullscreen ? 'primary' : 'secondary'}
      size="xs"
      icon={studioFullscreen ? 'minimize' : 'maximize'}
      title={$t('frida.topbar.fullscreenTitle')}
      on:click={() => (studioFullscreen = !studioFullscreen)}
    >
      {studioFullscreen ? $t('frida.topbar.exitFullscreen') : $t('frida.topbar.fullscreen')}
    </Button>
  </section>

  <!-- Device Compatibility & Anti-Reboot Advisor Card -->
  {#if showCompatCard && compatReport}
    <section class="compat-card risk-{compatReport.risk_level}">
      <div class="compat-head">
        <div class="compat-head-left">
          <span class="compat-icon risk-{compatReport.risk_level}">
            <Icon
              name={compatReport.risk_level === 'high'
                ? 'alert-circle'
                : compatReport.risk_level === 'caution'
                  ? 'alert-triangle'
                  : 'shield-check'}
              size={14}
            />
          </span>
          <div class="compat-title-block">
            <div class="compat-title-row">
              <span class="compat-title">{$t('frida.compat.title')}</span>
              <Badge variant={compatBadgeVariant} size="xs" dot>
                {#if compatReport.risk_level === 'high'}
                  {$t('frida.compat.riskHigh')}
                {:else if compatReport.risk_level === 'caution'}
                  {$t('frida.compat.riskCaution')}
                {:else}
                  {$t('frida.compat.riskSafe')}
                {/if}
              </Badge>
              <span class="compat-device mono truncate">{compatReport.device_summary}</span>
            </div>
            <div class="compat-env-pills">
              {#if compatReport.is_pixel_tensor}
                <Badge variant="purple" size="xs" mono>{$t('frida.compat.pillPixelTensor')}</Badge>
              {/if}
              {#if compatReport.selinux_mode}
                <Badge
                  variant={compatReport.selinux_mode === 'Enforcing' ? 'warning' : 'success'}
                  size="xs"
                  mono
                >
                  {$t('frida.compat.pillSelinux', { val: compatReport.selinux_mode })}
                </Badge>
              {/if}
              {#if compatReport.android_sdk >= 33}
                <Badge
                  variant={compatReport.usap_enabled === 'false'
                    ? 'success'
                    : compatReport.usap_enabled === 'true'
                      ? 'warning'
                      : 'neutral'}
                  size="xs"
                  mono
                >
                  {#if compatReport.usap_enabled === 'true'}
                    {$t('frida.compat.pillUsapOn')}
                  {:else if compatReport.usap_enabled === 'false'}
                    {$t('frida.compat.pillUsapOff')}
                  {:else}
                    {$t('frida.compat.pillUsapUnknown')}
                  {/if}
                </Badge>
              {/if}
              {#if compatReport.root_framework}
                <Badge variant="neutral" size="xs" mono>
                  {$t('frida.compat.pillRoot', { val: compatReport.root_framework })}
                </Badge>
              {/if}
              {#if compatReport.zygisk_modules?.length > 0}
                <Badge variant="warning" size="xs" mono>
                  {$t('frida.compat.pillZygisk', { count: compatReport.zygisk_modules.length })}
                </Badge>
              {/if}
              {#if compatReport.stale_temp_found}
                <Badge variant="danger" size="xs" mono>{$t('frida.compat.pillStaleTemp')}</Badge>
              {/if}
            </div>
          </div>
        </div>
        <div class="compat-head-actions">
          <Button
            variant="ghost"
            size="xs"
            icon="refresh"
            loading={checkingCompat}
            on:click={() => diagnoseCompatibility(deployVersion)}
          >
            {$t('frida.compat.recheck')}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            icon="x"
            on:click={() => {
              showCompatPanel = false
              compatDismissed = true
            }}
          >
            {$t('frida.compat.collapse')}
          </Button>
        </div>
      </div>

      {#if compatIssues.length > 0}
        <div class="compat-issues">
          {#each compatIssues as iss (iss.id + ':' + iss.title)}
            <div class="compat-issue sev-{iss.severity}">
              <span class="ci-icon sev-{iss.severity}">
                <Icon
                  name={iss.severity === 'critical'
                    ? 'alert-circle'
                    : iss.severity === 'warning'
                      ? 'alert-triangle'
                      : 'info'}
                  size={13}
                />
              </span>
              <div class="ci-body">
                <div class="ci-title">{iss.title}</div>
                <div class="ci-detail">{iss.detail}</div>
              </div>
              {#if iss.fix_action}
                <Button
                  variant={iss.severity === 'critical' ? 'primary' : 'secondary'}
                  size="xs"
                  icon="zap"
                  loading={applyingFix === iss.fix_action}
                  disabled={Boolean(applyingFix)}
                  on:click={() => applyStabilityFix(iss.fix_action)}
                >
                  {applyingFix === iss.fix_action
                    ? $t('frida.compat.applyingFix')
                    : $t(`frida.compat.fixActions.${iss.fix_action}`)}
                </Button>
              {/if}
            </div>
          {/each}
        </div>
      {:else}
        <div class="compat-safe-note">
          <Icon name="check-circle" size={13} />
          <span>{$t('frida.compat.noIssuesSummary', { device: compatReport.device_summary })}</span>
        </div>
      {/if}

      {#if compatReport.recommend_launch_attach && mode !== 'launch_attach'}
        <div class="compat-tip-row">
          <Icon name="shield" size={12} />
          <span class="compat-tip-text">{$t('frida.compat.launchAttachHint')}</span>
          <Button variant="secondary" size="xs" icon="shield-check" on:click={switchToLaunchAttach}>
            {$t('frida.compat.useLaunchAttach')}
          </Button>
        </div>
      {/if}

      {#if startupLogText}
        <div class="compat-log-box">
          <div class="compat-log-head">
            <Icon name="terminal" size={12} />
            <span>{$t('frida.compat.startupLogTitle')}</span>
          </div>
          <pre class="compat-log-pre mono">{startupLogText}</pre>
        </div>
      {/if}

      {#if compatRecommended.length > 0}
        <div class="compat-picks-bar">
          <span class="compat-picks-label">{$t('frida.compat.quickPicksLabel')}</span>
          <div class="compat-picks-list">
            {#each compatRecommended as rec (rec.version)}
              <button
                type="button"
                class="ver-chip mono"
                class:active={selectedStableVer === rec.version}
                class:primary={rec.primary}
                title={`${rec.label}: ${rec.note}`}
                on:click={() => selectRecommendedVersion(rec.version)}
              >
                <span>v{rec.version}</span>
                {#if rec.primary}
                  <span class="ver-chip-tag">{$t('frida.compat.primaryTag')}</span>
                {/if}
              </button>
            {/each}
          </div>
          <div class="env-spacer"></div>
          <div class="compat-picks-actions">
            {#if selectedStableVer}
              <Button
                variant="primary"
                size="xs"
                icon="download"
                loading={deploying}
                disabled={!selectedDevice || deploying}
                on:click={() => deployRecommendedVersion(selectedStableVer)}
              >
                {$t('frida.compat.deployStableBtn', { version: selectedStableVer })}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                icon="refresh"
                loading={syncingHost}
                disabled={syncingHost}
                on:click={() => syncHostFrida(selectedStableVer)}
              >
                {syncingHost
                  ? $t('frida.compat.syncingHost')
                  : $t('frida.compat.syncHostBtn', { version: selectedStableVer })}
              </Button>
            {/if}
            {#if serverStatus?.binary_path}
              <Button
                variant="ghost"
                size="xs"
                icon="refresh"
                loading={applyingFix === 'graceful_restart'}
                disabled={Boolean(applyingFix)}
                on:click={() => applyStabilityFix('graceful_restart')}
              >
                {$t('frida.compat.fixActions.graceful_restart')}
              </Button>
            {/if}
          </div>
        </div>
      {/if}
    </section>
  {/if}

  <!-- Optional Collapsible: Deploy frida-server Panel -->
  {#if showDeployPanel}
    <section class="drawer-panel cap-card">
      <div class="drawer-head">
        <div>
          <div class="drawer-title">{$t('frida.deploy.title')}</div>
          <div class="drawer-sub">{$t('frida.deploy.subtitle')}</div>
        </div>
        <Button variant="ghost" size="xs" icon="x" on:click={() => (showDeployPanel = false)}>
          {$t('frida.deploy.close')}
        </Button>
      </div>

      <div class="drawer-grid">
        <label class="d-field">
          <span>{$t('frida.deploy.versionLabel')}</span>
          <input
            type="text"
            class="cap-input mono"
            bind:value={deployVersion}
            on:input={scheduleCompatibilityCheck}
            placeholder={toolchain?.frida_version || $t('frida.deploy.versionPlaceholder')}
          />
        </label>
        <label class="d-field">
          <span>{$t('frida.deploy.archLabel')}</span>
          <select class="cap-input mono" bind:value={deployArch}>
            <option value="">{$t('frida.deploy.archAuto')} {serverStatus?.frida_arch ? `(${serverStatus.frida_arch})` : ''}</option>
            <option value="arm64">arm64</option>
            <option value="arm">arm</option>
            <option value="x86_64">x86_64</option>
            <option value="x86">x86</option>
          </select>
        </label>
        <label class="d-field">
          <span>{$t('frida.deploy.remoteNameLabel')}</span>
          <input
            type="text"
            class="cap-input mono"
            bind:value={deployRemoteName}
            placeholder="frida-server"
            title={$t('frida.deploy.remoteNameHint')}
          />
        </label>
        <label class="d-field narrow">
          <span>{$t('frida.deploy.portLabel')}</span>
          <input type="number" class="cap-input mono" bind:value={deployPort} min="1024" max="65535" />
        </label>
      </div>

      <div class="drawer-row">
        <label class="d-field wide">
          <span>{$t('frida.deploy.localBinLabel')}</span>
          <input
            type="text"
            class="cap-input mono"
            bind:value={deployLocalBin}
            placeholder={$t('frida.deploy.localBinPlaceholder')}
          />
        </label>
      </div>

      <div class="drawer-foot">
        <label class="check-opt">
          <input type="checkbox" bind:checked={deployAutoStart} />
          <span>{$t('frida.deploy.autoStart')}</span>
        </label>
        <label class="check-opt">
          <input type="checkbox" bind:checked={deployForwardPort} />
          <span>{$t('frida.deploy.forwardPort')}</span>
        </label>
        <div class="env-spacer"></div>
        {#if deployProgress}
          <span class="deploy-status mono">
            [{deployProgress.percent}%] {deployProgress.detail}
          </span>
        {/if}
        <Button variant="primary" size="sm" icon="download" loading={deploying} on:click={handleDeployServer}>
          {deploying ? $t('frida.deploy.deploying') : $t('frida.deploy.deployBtn')}
        </Button>
      </div>
    </section>
  {/if}

  <!-- Optional Collapsible: Host Runtime Config Panel -->
  {#if showRuntimePanel}
    <section class="drawer-panel cap-card">
      <div class="drawer-head">
        <div>
          <div class="drawer-title">{$t('frida.runtimeConfig.title')}</div>
          <div class="drawer-sub">{$t('frida.runtimeConfig.subtitle')}</div>
        </div>
        <Button variant="ghost" size="xs" icon="x" on:click={() => (showRuntimePanel = false)}>
          {$t('frida.deploy.close')}
        </Button>
      </div>

      <div class="drawer-grid two-col">
        <label class="d-field">
          <span>{$t('frida.runtimeConfig.pythonLabel')}</span>
          <input
            type="text"
            class="cap-input mono"
            bind:value={customPythonPath}
            placeholder={$t('frida.runtimeConfig.pythonPlaceholder')}
          />
        </label>
        <label class="d-field">
          <span>{$t('frida.runtimeConfig.cliLabel')}</span>
          <input
            type="text"
            class="cap-input mono"
            bind:value={customFridaCLIPath}
            placeholder={$t('frida.runtimeConfig.cliPlaceholder')}
          />
        </label>
      </div>

      {#if toolchain?.issues?.length > 0}
        <div class="issues-box">
          {#each toolchain.issues as iss}
            <div class="issue-line">
              <Icon name="alert-triangle" size={12} />
              <span>{maskPathsInText(iss, $privacyConfig)}</span>
            </div>
          {/each}
        </div>
      {/if}

      <div class="drawer-foot">
        <span class="mono hint-muted">
          {$t('frida.runtimeConfig.detectedPython')}: <span class:privacy-blur-target={$privacyConfig.enabled && Boolean(toolchain?.python_path)}>{toolchain?.python_path ? maskLocalPath(toolchain.python_path, $privacyConfig, { isDir: false }) : '—'}</span> · {$t('frida.runtimeConfig.detectedFrida')}: {toolchain?.frida_version || '—'}
        </span>
        <div class="env-spacer"></div>
        <Button variant="primary" size="sm" icon="check" loading={savingRuntime} on:click={saveRuntimeConfig}>
          {$t('frida.runtimeConfig.saveProbe')}
        </Button>
      </div>
    </section>
  {/if}

  <!-- 2. Target & Session Action Bar -->
  <section class="target-bar">
    <div class="target-picker-wrap">
      <div class="target-input-group">
        <Icon name="target" size={13} />
        <input
          type="text"
          class="cap-input target-input mono"
          bind:value={target}
          disabled={isSessionRunning}
          placeholder={$t('frida.targetBar.targetPlaceholder')}
          on:keydown={(e) => {
            if (e.key === 'Enter' && !isSessionRunning) startSession()
          }}
        />
        <Button
          variant="secondary"
          size="xs"
          icon="list"
          loading={loadingProcs}
          disabled={!selectedDevice}
          on:click={() => {
            if (showProcPicker) showProcPicker = false
            else loadProcesses()
          }}
        >
          {loadingProcs ? $t('frida.targetBar.loadingProcesses') : $t('frida.targetBar.pickProcess')}
        </Button>
      </div>

      {#if showProcPicker}
        <div class="proc-dropdown">
          <div class="proc-head">
            <Icon name="search" size={12} />
            <input
              type="text"
              class="proc-search"
              bind:value={procFilter}
              placeholder={$t('frida.targetBar.processSearch')}
            />
            <button type="button" class="mini-icon-btn" on:click={() => (showProcPicker = false)}>
              <Icon name="x" size={12} />
            </button>
          </div>
          <div class="proc-list">
            {#each filteredProcs.slice(0, 120) as p (p.pid + ':' + p.identifier + ':' + p.name)}
              <button type="button" class="proc-item" on:click={() => pickProcess(p)}>
                <span class="proc-dot" class:running={p.running}></span>
                <span class="proc-ident mono truncate">{p.identifier || p.name}</span>
                {#if p.name && p.identifier && p.name !== p.identifier}
                  <span class="proc-name truncate">{p.name}</span>
                {/if}
                <span class="proc-pid mono tabular-nums">{p.pid > 0 ? `#${p.pid}` : '—'}</span>
              </button>
            {/each}
          </div>
        </div>
      {/if}
    </div>

    <!-- Mode Segmented Toggle -->
    <div class="seg-toggle" role="group">
      <button
        type="button"
        class="seg-btn"
        class:active={mode === 'spawn'}
        disabled={isSessionRunning}
        on:click={() => (mode = 'spawn')}
      >
        {$t('frida.targetBar.modeSpawn')}
      </button>
      <button
        type="button"
        class="seg-btn"
        class:active={mode === 'launch_attach'}
        disabled={isSessionRunning}
        title={$t('frida.targetBar.modeLaunchAttachTitle')}
        on:click={() => (mode = 'launch_attach')}
      >
        <span>{$t('frida.targetBar.modeLaunchAttach')}</span>
        {#if compatReport?.recommend_launch_attach}
          <span class="seg-rec">{$t('frida.targetBar.modeRecommendedTag')}</span>
        {/if}
      </button>
      <button
        type="button"
        class="seg-btn"
        class:active={mode === 'attach'}
        disabled={isSessionRunning}
        on:click={() => (mode = 'attach')}
      >
        {$t('frida.targetBar.modeAttach')}
      </button>
    </div>

    {#if mode === 'spawn' && !isSessionRunning}
      <label class="check-opt compact">
        <input type="checkbox" bind:checked={noPause} />
        <span>{$t('frida.targetBar.noPause')}</span>
      </label>
    {/if}

    <!-- Primary Session Buttons -->
    <div class="session-actions">
      {#if !isSessionRunning}
        <Button
          variant="primary"
          size="sm"
          icon="zap"
          loading={sessionStarting}
          disabled={!target.trim() || !scriptCode.trim()}
          on:click={startSession}
        >
          {sessionStarting ? $t('frida.targetBar.starting') : $t('frida.targetBar.runHook')}
        </Button>
      {:else}
        {#if canHotReload}
          <Button
            variant="secondary"
            size="sm"
            icon="refresh"
            loading={reloadingScript}
            on:click={hotReloadScript}
          >
            {reloadingScript ? $t('frida.targetBar.reloading') : $t('frida.targetBar.hotReload')}
          </Button>
        {/if}
        {#if session?.paused}
          <Button variant="success" size="sm" icon="play" on:click={resumeSpawnedProcess}>
            {$t('frida.targetBar.resume')}
          </Button>
        {/if}
        <Button variant="danger" size="sm" icon="square" on:click={stopSession}>
          {$t('frida.targetBar.stopDetach')}
        </Button>
      {/if}
    </div>

    <div class="env-spacer"></div>

    <!-- Live Session Telemetry -->
    {#if session && session.status !== 'idle'}
      <div class="session-telemetry mono tabular-nums">
        <Badge
          variant={isSessionRunning ? 'success' : session.status === 'error' ? 'danger' : 'neutral'}
          size="xs"
          dot
          pulse={isSessionRunning}
        >
          {session.status.toUpperCase()}{session.pid ? ` · PID ${session.pid}` : ''}
        </Badge>
        <span class="tele-item">{formatClock(liveElapsedMs)}</span>
        <span class="tele-item accent">{$t('frida.targetBar.hooksCount', { count: session.hook_count || 0 })}</span>
        {#if session.reload_count > 0}
          <span class="tele-item">{$t('frida.targetBar.reloadsCount', { count: session.reload_count })}</span>
        {/if}
        {#if session.error_count > 0}
          <span class="tele-item danger">{$t('frida.targetBar.errorsCount', { count: session.error_count })}</span>
        {/if}
      </div>
    {/if}
  </section>

  <!-- 3. Main Split Workspace: Left Library/CodeShare/Trace | Right Editor + Console -->
  <div class="frida-body">
    <SplitPane direction="horizontal" initialSize={27} minPrimary={20} minSecondary={52} storageKey="cap.frida.hsplit">
      <!-- LEFT PANE -->
      <div slot="primary" class="left-pane">
        <div class="left-tabs" role="tablist">
          <button
            type="button"
            class="ltab"
            class:active={leftTab === 'scripts'}
            on:click={() => (leftTab = 'scripts')}
          >
            <Icon name="file-code" size={13} />
            <span>{$t('frida.leftTabs.scripts')}</span>
            <span class="ltab-cnt mono">{scripts.length}</span>
          </button>
          <button
            type="button"
            class="ltab"
            class:active={leftTab === 'codeshare'}
            on:click={() => (leftTab = 'codeshare')}
          >
            <Icon name="globe" size={13} />
            <span>{$t('frida.leftTabs.codeshare')}</span>
          </button>
          <button
            type="button"
            class="ltab"
            class:active={leftTab === 'trace'}
            on:click={() => {
              leftTab = 'trace'
              restoreSessionAndTrace()
            }}
          >
            <Icon name="git-branch" size={13} />
            <span>{$t('frida.leftTabs.trace')}</span>
          </button>
        </div>

        <!-- Tab 1: Script Library -->
        {#if leftTab === 'scripts'}
          <div class="left-toolbar">
            <div class="search-box">
              <Icon name="search" size={12} />
              <input
                type="text"
                class="search-input"
                bind:value={scriptSearch}
                placeholder={$t('frida.scripts.searchPlaceholder')}
              />
            </div>
            <Button variant="secondary" size="xs" icon="plus" on:click={createNewScript}>
              {$t('frida.scripts.newScript')}
            </Button>
            <Button
              variant="ghost"
              size="xs"
              icon="refresh"
              iconOnly
              title={$t('frida.scripts.openDirTitle', { dir: scriptDir })}
              on:click={reloadScriptsFromDisk}
            />
          </div>

          <div class="cat-pills">
            {#each CATEGORIES as cat}
              <button
                type="button"
                class="cat-pill"
                class:active={scriptCategoryFilter === cat}
                on:click={() => (scriptCategoryFilter = cat)}
              >
                {cat === 'all' ? $t('frida.scripts.allCategories') : $t(`frida.scripts.categories.${cat}`)}
              </button>
            {/each}
          </div>

          <div class="left-scroll">
            {#if filteredScripts.length === 0}
              <EmptyState
                icon="file-code"
                title={$t('frida.scripts.emptyTitle')}
                description={$t('frida.scripts.emptyDesc')}
                compact
              />
            {:else}
              {#each filteredScripts as sc (sc.id)}
                <button
                  type="button"
                  class="script-card"
                  class:active={scriptId === sc.id}
                  on:click={() => selectScript(sc)}
                >
                  <div class="sc-top">
                    <Badge variant={categoryVariant(sc.category)} size="xs">
                      {$t(`frida.scripts.categories.${sc.category}`)}
                    </Badge>
                    <span class="sc-origin">
                      {sc.builtin ? $t('frida.scripts.builtin') : $t('frida.scripts.custom')}
                    </span>
                    {#if !sc.builtin}
                      <span
                        class="sc-del"
                        role="button"
                        tabindex="0"
                        title={$t('common.actions.delete')}
                        on:click={(ev) => deleteCustomScript(sc, ev)}
                        on:keydown={(ev) => { if (ev.key === 'Enter') deleteCustomScript(sc, ev) }}
                      >
                        <Icon name="trash" size={11} />
                      </span>
                    {/if}
                  </div>
                  <div class="sc-name truncate">{sc.name}</div>
                  {#if sc.description}
                    <div class="sc-desc">{sc.description}</div>
                  {/if}
                </button>
              {/each}
            {/if}
          </div>

        <!-- Tab 2: CodeShare Explorer & App Fingerprint -->
        {:else if leftTab === 'codeshare'}
          <div class="cs-controls">
            <div class="cs-search-row">
              <input
                type="text"
                class="cap-input cs-input"
                bind:value={codeshareQuery}
                placeholder={$t('frida.codeshare.searchPlaceholder')}
                on:keydown={(e) => { if (e.key === 'Enter') searchCodeShare(false) }}
              />
              <Button variant="primary" size="xs" icon="search" loading={codeshareLoading} on:click={() => searchCodeShare(false)}>
                {$t('frida.codeshare.searchBtn')}
              </Button>
            </div>
            <div class="cs-action-row">
              <Button variant="secondary" size="xs" icon="flame" loading={codeshareLoading} on:click={() => searchCodeShare(true)}>
                {$t('frida.codeshare.browsePopular')}
              </Button>
              <Button
                variant="secondary"
                size="xs"
                icon="radar"
                loading={fingerprintLoading}
                disabled={!selectedDevice || !target.trim()}
                on:click={runAppFingerprint}
              >
                {fingerprintLoading ? $t('frida.codeshare.fingerprinting') : $t('frida.codeshare.fingerprintBtn')}
              </Button>
            </div>

            {#if fingerprintResult}
              <div class="fp-card">
                <div class="fp-pkg mono truncate">{fingerprintResult.package}</div>
                <div class="fp-chips">
                  {#each fingerprintResult.frameworks || [] as fw}
                    <Badge variant="info" size="xs" mono>{fw}</Badge>
                  {/each}
                  {#each fingerprintResult.pinning || [] as pin}
                    <Badge variant="warning" size="xs" mono>{pin}</Badge>
                  {/each}
                  {#each fingerprintResult.security || [] as sec}
                    <Badge variant="danger" size="xs" mono>{sec}</Badge>
                  {/each}
                </div>
              </div>
            {/if}
          </div>

          <div class="left-scroll">
            {#if codeshareResults.length === 0}
              <EmptyState
                icon="globe"
                title={$t('frida.codeshare.emptyTitle')}
                description={$t('frida.codeshare.emptyDesc')}
                compact
              />
            {:else}
              {#each codeshareResults as entry (entry.slug)}
                <div class="cs-card">
                  <div class="cs-title truncate">{entry.title}</div>
                  <div class="cs-meta mono">
                    <span>{entry.author || entry.slug}</span>
                    {#if entry.likes}<span class="cs-stat"><Icon name="flame" size={11} /> {entry.likes}</span>{/if}
                    {#if entry.views}<span class="cs-stat"><Icon name="eye" size={11} /> {entry.views}</span>{/if}
                  </div>
                  {#if entry.description}
                    <div class="sc-desc">{entry.description}</div>
                  {/if}
                  <div class="cs-btns">
                    <Button variant="secondary" size="xs" icon="code" on:click={() => fetchCodeShareEntry(entry, false)}>
                      {$t('frida.codeshare.loadToEditor')}
                    </Button>
                    <Button variant="ghost" size="xs" icon="save" on:click={() => fetchCodeShareEntry(entry, true)}>
                      {$t('frida.codeshare.saveLocal')}
                    </Button>
                  </div>
                </div>
              {/each}
            {/if}
          </div>

        <!-- Tab 3: From DeepTrace -->
        {:else if leftTab === 'trace'}
          <div class="left-scroll trace-panel">
            {#if traceState?.result}
              <div class="trace-head-box">
                <div class="trace-title">{$t('frida.fromTrace.title')}</div>
                <div class="trace-sub">{$t('frida.fromTrace.subtitle')}</div>
                <div class="trace-meta mono">
                  <div><span>{$t('frida.fromTrace.sourcePkg')}:</span> {traceState.result.package || traceState.package}</div>
                  <div><span>{$t('frida.fromTrace.sourceFlow')}:</span> {traceState.result.method} {traceState.result.url}</div>
                </div>
              </div>

              <div class="trace-opts">
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_java} /><span>{$t('frida.fromTrace.includeJava')} ({traceState.result.java_trace?.length || 0})</span></label>
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_dex_xrefs} /><span>{$t('frida.fromTrace.includeDex')} ({traceState.result.dex_xrefs?.length || 0})</span></label>
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_native} /><span>{$t('frida.fromTrace.includeNative')} ({traceState.result.native_trace?.length || 0})</span></label>
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_crypto} /><span>{$t('frida.fromTrace.includeCrypto')}</span></label>
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_ssl_unpin} /><span>{$t('frida.fromTrace.includeUnpin')}</span></label>
                <label class="check-opt"><input type="checkbox" bind:checked={traceGenOpts.include_backtrace} /><span>{$t('frida.fromTrace.includeBacktrace')}</span></label>
              </div>

              <Button variant="primary" size="sm" icon="zap" fullWidth loading={generatingHook} on:click={generateFromTrace}>
                {$t('frida.fromTrace.generateBtn')}
              </Button>

              {#if lastGeneratedHook}
                <div class="gen-summary">
                  <Badge variant="success" size="xs" dot>{$t('frida.fromTrace.lastGenerated', { summary: lastGeneratedHook.summary })}</Badge>
                </div>
              {/if}
            {:else}
              <EmptyState
                icon="git-branch"
                title={$t('frida.fromTrace.noTraceTitle')}
                description={$t('frida.fromTrace.noTraceDesc')}
                compact
              >
                <Button variant="secondary" size="xs" icon="arrow-right" on:click={() => navigate('trace')}>
                  {$t('frida.fromTrace.openDeepTrace')}
                </Button>
              </EmptyState>
            {/if}
          </div>
        {/if}
      </div>

      <!-- RIGHT PANE: Editor (Top) + Live Structured Console (Bottom) -->
      <div slot="secondary" class="right-pane">
        <SplitPane direction="vertical" initialSize={56} minPrimary={25} minSecondary={24} storageKey="cap.frida.vsplit">
          <!-- TOP: JS Script Editor -->
          <div slot="primary" class="editor-pane">
            <div class="editor-header">
              <input
                type="text"
                class="cap-input ed-name"
                bind:value={scriptName}
                placeholder={$t('frida.editor.namePlaceholder')}
                on:input={() => (dirty = true)}
              />
              <select class="cap-input ed-cat" bind:value={scriptCategory} on:change={() => (dirty = true)}>
                {#each EDIT_CATEGORIES as cat}
                  <option value={cat}>{$t(`frida.scripts.categories.${cat}`)}</option>
                {/each}
              </select>
              {#if dirty}
                <Badge variant="warning" size="xs">●</Badge>
              {/if}
              <div class="env-spacer"></div>
              <Button
                variant={showAICowriter ? 'primary' : 'secondary'}
                size="xs"
                icon="sparkles"
                title={$t('frida.editor.aiCowriterTitle')}
                on:click={() => (showAICowriter = !showAICowriter)}
              >
                {$t('frida.editor.aiCowriterBtn')}
              </Button>
              {#if prevCodeBeforeAI !== null}
                <Button
                  variant="ghost"
                  size="xs"
                  icon="undo"
                  title={$t('frida.editor.undoAiReplaceTitle')}
                  on:click={undoLastAIReplace}
                >
                  {$t('frida.editor.undoAiReplace')}
                </Button>
              {/if}
              <Button
                variant="subtle"
                size="xs"
                icon="bookmark"
                title={$t('frida.editor.captureEvidenceTitle')}
                on:click={pinFridaScriptToNotes}
              >
                {$t('frida.editor.captureEvidence')}
              </Button>
              <Button variant="ghost" size="xs" icon="copy" on:click={() => copyToClipboard(scriptCode, translate('frida.toast.copiedJs'))}>
                {$t('frida.editor.copyJs')}
              </Button>
              <Button variant="secondary" size="xs" icon="save" loading={savingScript} on:click={saveCurrentScript}>
                {scriptBuiltin ? $t('frida.editor.forkSave') : $t('frida.editor.save')}
              </Button>
            </div>

            <div class="snippet-strip">
              <span class="snip-label">{$t('frida.editor.snippetsLabel')}</span>
              {#each SNIPPETS as sn}
                <button type="button" class="snip-chip mono" on:click={() => insertSnippet(sn)}>
                  + {$t(`frida.editor.snippets.${sn.key}`)}
                </button>
              {/each}
            </div>

            <div class="editor-workspace">
              <div class="editor-host">
                <CodeEditor
                  bind:this={editorRef}
                  bind:value={scriptCode}
                  runtime="node"
                  minHeight="140px"
                  placeholder={$t('frida.editor.placeholder')}
                  shortcutHint={$t('frida.editor.shortcutHint', { mod: MOD_LABEL })}
                  on:input={() => (dirty = true)}
                  on:save={saveCurrentScript}
                  on:run={() => (isSessionRunning && canHotReload ? hotReloadScript() : startSession())}
                />
              </div>

              {#if showAICowriter}
                <aside class="ai-cowriter-pane">
                  <div class="ai-cw-head">
                    <div class="ai-cw-title-wrap">
                      <span class="ai-cw-title">
                        <Icon name="sparkles" size={13} />
                        <span>{$t('frida.aiCowriter.title')}</span>
                      </span>
                      <span class="ai-cw-sub">{$t('frida.aiCowriter.subtitle')}</span>
                    </div>
                    <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (showAICowriter = false)} />
                  </div>

                  <div class="ai-cw-body">
                    <div class="ai-cw-modes" role="group">
                      {#each AI_COWRITER_MODES as m}
                        <button
                          type="button"
                          class="ai-mode-pill"
                          class:active={aiCowriterActionMode === m}
                          on:click={() => (aiCowriterActionMode = m)}
                        >
                          {$t(`frida.aiCowriter.modes.${m}`)}
                        </button>
                      {/each}
                    </div>

                    <div class="ai-cw-presets">
                      <span class="ai-cw-label">{$t('frida.aiCowriter.presetsLabel')}</span>
                      <div class="ai-cw-preset-list">
                        {#each AI_COWRITER_PRESETS as preset (preset.key)}
                          <button
                            type="button"
                            class="ai-preset-chip"
                            on:click={() => applyAICowriterPreset(preset)}
                          >
                            {$t(`frida.aiCowriter.presets.${preset.key}`)}
                          </button>
                        {/each}
                      </div>
                    </div>

                    <label class="ai-cw-field">
                      <span class="ai-cw-label">{$t('frida.aiCowriter.instructionLabel')}</span>
                      <textarea
                        class="cap-input ai-cw-textarea"
                        rows="3"
                        bind:value={aiCowriterInstruction}
                        placeholder={$t('frida.aiCowriter.instructionPlaceholder')}
                      ></textarea>
                    </label>

                    <div class="ai-cw-checks">
                      <label class="check-opt compact">
                        <input type="checkbox" bind:checked={aiCowriterIncludeCode} />
                        <span>{$t('frida.aiCowriter.includeCurrentCode')}</span>
                      </label>
                      <label class="check-opt compact">
                        <input type="checkbox" bind:checked={aiCowriterIncludeLogs} />
                        <span>{$t('frida.aiCowriter.includeRecentLogs', { count: Math.min(events.length, 120) })}</span>
                      </label>
                      <label class="check-opt compact">
                        <input type="checkbox" bind:checked={aiCowriterIncludeCase} />
                        <span>{$t('frida.aiCowriter.includeCaseContext')}</span>
                      </label>
                    </div>

                    <div class="ai-cw-run-row">
                      <span class="ai-cw-hint mono">{$t('frida.aiCowriter.shortcutHint', { mod: MOD_LABEL })}</span>
                      <div class="env-spacer"></div>
                      {#if prevCodeBeforeAI !== null}
                        <Button variant="ghost" size="xs" icon="undo" on:click={undoLastAIReplace}>
                          {$t('frida.aiCowriter.undoLastReplace')}
                        </Button>
                      {/if}
                      <Button
                        variant="primary"
                        size="xs"
                        icon="sparkles"
                        loading={aiCowriterLoading}
                        on:click={runAICowriter}
                      >
                        {aiCowriterLoading ? $t('frida.aiCowriter.generating') : $t('frida.aiCowriter.generateBtn')}
                      </Button>
                    </div>

                    {#if aiCowriterError}
                      <div class="ai-cw-err mono">
                        <Icon name="alert-circle" size={12} />
                        <span>{aiCowriterError}</span>
                      </div>
                    {/if}

                    {#if aiCowriterResult}
                      <div class="ai-cw-result">
                        <div class="ai-cw-res-head">
                          <span class="ai-cw-res-title">{$t('frida.aiCowriter.resultTitle')}</span>
                          <div class="ai-cw-res-meta">
                            {#if aiCowriterResult.model}
                              <Badge variant="info" size="xs" mono>{aiCowriterResult.model}</Badge>
                            {/if}
                            {#if aiCowriterResult.latency_ms}
                              <Badge variant="neutral" size="xs" mono>{aiCowriterResult.latency_ms}ms</Badge>
                            {/if}
                            {#if aiCowriterResult.suggested_mode}
                              <Badge variant="success" size="xs" mono>
                                {$t('frida.aiCowriter.suggestedMode', { mode: aiCowriterResult.suggested_mode })}
                              </Badge>
                            {/if}
                          </div>
                        </div>

                        {#if aiCowriterResult.explanation}
                          <p class="ai-cw-expl">{aiCowriterResult.explanation}</p>
                        {/if}

                        {#if aiCowriterResult.highlights?.length > 0}
                          <ul class="ai-cw-highlights">
                            {#each aiCowriterResult.highlights as hl}
                              <li>{hl}</li>
                            {/each}
                          </ul>
                        {/if}

                        {#if aiCowriterResult.script}
                          <div class="ai-cw-code-wrap">
                            <pre class="ai-cw-code mono">{aiCowriterResult.script}</pre>
                          </div>

                          <div class="ai-cw-apply-bar">
                            <Button
                              variant="primary"
                              size="xs"
                              icon="check"
                              on:click={() => applyAICowriterScript('replace')}
                            >
                              {$t('frida.aiCowriter.applyReplace')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="xs"
                              icon="plus"
                              on:click={() => applyAICowriterScript('append')}
                            >
                              {$t('frida.aiCowriter.applyAppend')}
                            </Button>
                            {#if isSessionRunning && canHotReload}
                              <Button
                                variant="success"
                                size="xs"
                                icon="zap"
                                loading={reloadingScript}
                                on:click={() => applyAICowriterScript('hot_reload')}
                              >
                                {$t('frida.aiCowriter.applyHotReload')}
                              </Button>
                            {/if}
                            <div class="env-spacer"></div>
                            <Button
                              variant="ghost"
                              size="xs"
                              icon="copy"
                              on:click={() => copyToClipboard(aiCowriterResult.script, translate('frida.toast.copiedJs'))}
                            >
                              {$t('frida.aiCowriter.copyDraft')}
                            </Button>
                          </div>
                        {/if}
                      </div>
                    {/if}
                  </div>
                </aside>
              {/if}
            </div>
          </div>

          <!-- BOTTOM: Live Hook Console & Interactive RPC / Eval Workbench -->
          <div slot="secondary" class="console-pane">
            <div class="console-bar">
              <div class="console-mode-group">
                <div class="seg-toggle compact-seg" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={consolePaneTab === 'logs'}
                    class="seg-btn"
                    class:active={consolePaneTab === 'logs'}
                    on:click={() => (consolePaneTab = 'logs')}
                  >
                    <Icon name="terminal" size={11} />
                    <span>{$t('frida.console.tabLogs')}</span>
                    <span class="mono">{eventCounts.all}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={consolePaneTab === 'rpc'}
                    class="seg-btn"
                    class:active={consolePaneTab === 'rpc'}
                    on:click={openRpcWorkbenchTab}
                  >
                    <Icon name="code" size={11} />
                    <span>{$t('frida.console.tabRpc')}</span>
                    {#if rpcExports.length > 0}
                      <span class="mono">{rpcExports.length}</span>
                    {:else if isSessionRunning}
                      <span class="rpc-live-dot"></span>
                    {/if}
                  </button>
                </div>

                {#if consolePaneTab === 'logs'}
                  <div class="c-tabs">
                    <button type="button" class="c-tab" class:active={consoleFilter === 'all'} on:click={() => (consoleFilter = 'all')}>
                      {$t('frida.console.filterAll')} <span class="mono">{eventCounts.all}</span>
                    </button>
                    <button type="button" class="c-tab" class:active={consoleFilter === 'hook'} on:click={() => (consoleFilter = 'hook')}>
                      {$t('frida.console.filterHook')} <span class="mono">{eventCounts.hook}</span>
                    </button>
                    <button type="button" class="c-tab" class:active={consoleFilter === 'console'} on:click={() => (consoleFilter = 'console')}>
                      {$t('frida.console.filterConsole')} <span class="mono">{eventCounts.console}</span>
                    </button>
                    <button type="button" class="c-tab" class:active={consoleFilter === 'error'} on:click={() => (consoleFilter = 'error')}>
                      {$t('frida.console.filterError')} <span class="mono">{eventCounts.error}</span>
                    </button>
                    <button type="button" class="c-tab" class:active={consoleFilter === 'system'} on:click={() => (consoleFilter = 'system')}>
                      {$t('frida.console.filterSystem')} <span class="mono">{eventCounts.system}</span>
                    </button>
                  </div>
                {:else}
                  <div class="rpc-bar-meta">
                    <Badge variant={isSessionRunning ? 'success' : 'neutral'} size="xs" dot pulse={isSessionRunning}>
                      {isSessionRunning
                        ? $t('frida.rpc.sessionBadge', { id: activeSessionId.slice(0, 14) || 'live' })
                        : $t('frida.topbar.stopped')}
                    </Badge>
                  </div>
                {/if}
              </div>

              <div class="c-tools">
                {#if consolePaneTab === 'logs'}
                  <div class="search-box small">
                    <Icon name="search" size={11} />
                    <input
                      type="text"
                      class="search-input"
                      bind:value={consoleSearch}
                      placeholder={$t('frida.console.searchPlaceholder')}
                    />
                  </div>
                  <label class="check-opt compact">
                    <input type="checkbox" bind:checked={autoScroll} />
                    <span>{$t('frida.console.autoScroll')}</span>
                  </label>
                  <Button
                    variant={capTraceEventCount > 0 ? 'primary' : 'secondary'}
                    size="xs"
                    icon="activity"
                    loading={importingExecTrace}
                    disabled={importingExecTrace || (!activeSessionId && capTraceEventCount === 0)}
                    title={$t('frida.console.importTraceTitle')}
                    on:click={importStalkerTraceToExecTrace}
                  >
                    {importingExecTrace ? $t('frida.console.importingTrace') : $t('frida.console.importTraceBtn')}
                    {#if capTraceEventCount > 0 && !importingExecTrace}
                      ({capTraceEventCount})
                    {/if}
                  </Button>
                  <Button
                    variant="subtle"
                    size="xs"
                    icon="bookmark"
                    title={$t('frida.console.captureEvidenceTitle')}
                    on:click={openEvidenceCaptureModal}
                  >
                    {$t('frida.console.captureEvidenceBtn')}
                  </Button>
                  {#if hasFridaErrors}
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="sparkles"
                      title={$t('frida.console.aiFixTitle')}
                      on:click={openFridaAIHeal}
                    >
                      {$t('frida.console.aiFixBtn')}
                    </Button>
                  {/if}
                  <Button variant="ghost" size="xs" icon="download" disabled={filteredEvents.length === 0} on:click={exportConsoleJsonl}>
                    {$t('frida.console.exportJsonl')}
                  </Button>
                  <Button variant="ghost" size="xs" icon="copy" disabled={filteredEvents.length === 0} on:click={copyConsole}>
                    {$t('frida.console.copyAll')}
                  </Button>
                  <Button variant="ghost" size="xs" icon="trash" disabled={events.length === 0} on:click={clearConsole}>
                    {$t('frida.console.clear')}
                  </Button>
                {:else}
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="refresh"
                    loading={loadingRpcExports}
                    disabled={!isSessionRunning || !activeSessionId || loadingRpcExports}
                    on:click={() => listRpcExports(false)}
                  >
                    {loadingRpcExports ? $t('frida.rpc.refreshingExports') : $t('frida.rpc.refreshExports')}
                  </Button>
                  <Button
                    variant={capTraceEventCount > 0 ? 'primary' : 'secondary'}
                    size="xs"
                    icon="activity"
                    loading={importingExecTrace}
                    disabled={importingExecTrace || (!activeSessionId && capTraceEventCount === 0)}
                    title={$t('frida.console.importTraceTitle')}
                    on:click={importStalkerTraceToExecTrace}
                  >
                    {importingExecTrace ? $t('frida.console.importingTrace') : $t('frida.console.importTraceBtn')}
                  </Button>
                  {#if rpcEvalHistory.length > 0}
                    <Button variant="ghost" size="xs" icon="trash" on:click={clearRpcHistory}>
                      {$t('frida.rpc.clearHistory')}
                    </Button>
                  {/if}
                {/if}
              </div>
            </div>

            {#if consolePaneTab === 'logs'}
              {#if lastSavedEvidence}
                <div class="saved-ev-banner mono">
                  <Icon name="check-circle" size={13} />
                  <span class="saved-ev-text">
                    {$t('frida.evidence.savedSummary', { caseId: lastSavedEvidence.case_id })}
                    {#if lastSavedEvidence.script_rel_path}
                      · {$t('frida.evidence.savedScriptPath', { path: maskLocalPath(lastSavedEvidence.script_rel_path, $privacyConfig, { isDir: false }) })}
                    {/if}
                    {#if lastSavedEvidence.log_rel_path}
                      · {$t('frida.evidence.savedLogPath', { path: maskLocalPath(lastSavedEvidence.log_rel_path, $privacyConfig, { isDir: false }) })}
                    {/if}
                    {#if lastSavedEvidence.blackboard_entry}
                      · {$t('frida.evidence.savedBlackboard')}
                    {/if}
                  </span>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="layers"
                    on:click={() => {
                      studioFullscreen = false
                      openCase3DBlackboard(lastSavedEvidence?.case_id || '')
                    }}
                  >
                    {$t('frida.evidence.openBlackboardBtn')}
                  </Button>
                  <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (lastSavedEvidence = null)} />
                </div>
              {/if}

              {#if lastSessionError || session?.error}
                <div class="ai-err-banner mono">
                  <Icon name="alert-circle" size={13} />
                  <span class="ai-err-text">{lastSessionError || session?.error}</span>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="sparkles"
                    title={$t('frida.console.aiFixTitle')}
                    on:click={openFridaAIHeal}
                  >
                    {$t('frida.console.aiFixBtn')}
                  </Button>
                  {#if lastSessionError}
                    <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (lastSessionError = '')} />
                  {/if}
                </div>
              {/if}

              <div class="console-stream" bind:this={consoleEl}>
                {#if filteredEvents.length === 0}
                  <EmptyState
                    icon="zap"
                    title={$t('frida.console.emptyTitle')}
                    description={$t('frida.console.emptyDesc')}
                    compact
                  />
                {:else}
                  {#each filteredEvents as ev (ev.seq)}
                    {@const hasDetails = Boolean(ev.payload || ev.data_hex)}
                    {@const isExpanded = expandedEvents.has(ev.seq)}
                    <div class="ev-row lvl-{ev.level}">
                      <button
                        type="button"
                        class="ev-head"
                        class:clickable={hasDetails}
                        on:click={() => hasDetails && toggleEventExpand(ev.seq)}
                      >
                        <span class="ev-time mono tabular-nums">{formatEventTime(ev.timestamp_ms)}</span>
                        <Badge variant={ev.level === 'error' ? 'danger' : categoryVariant(ev.category)} size="xs" mono>
                          {ev.category || ev.level}
                        </Badge>
                        <span class="ev-msg mono">{ev.message}</span>
                        {#if hasDetails}
                          <span class="ev-chevron">
                            <Icon name={isExpanded ? 'chevron-down' : 'chevron-right'} size={12} />
                          </span>
                        {/if}
                      </button>

                      {#if hasDetails && isExpanded}
                        <div class="ev-detail mono">
                          {#each payloadEntries(ev.payload) as [k, v]}
                            <div class="kv-row">
                              <span class="kv-k">{k}</span>
                              <pre class="kv-v">{formatPayloadValue(v)}</pre>
                            </div>
                          {/each}
                          {#if ev.data_hex}
                            <div class="kv-row">
                              <span class="kv-k">{$t('frida.console.binaryData')}</span>
                              <pre class="kv-v">{ev.data_hex}</pre>
                            </div>
                          {/if}
                          {#if ev.payload?.stack}
                            <div class="kv-row">
                              <span class="kv-k">{$t('frida.console.stackTrace')}</span>
                              <pre class="kv-v stack">{ev.payload.stack}</pre>
                            </div>
                          {/if}
                        </div>
                      {/if}
                    </div>
                  {/each}
                {/if}
              </div>
            {:else}
              <div class="rpc-workbench">
                {#if !isSessionRunning}
                  <div class="rpc-notice warn">
                    <Icon name="info" size={13} />
                    <span>{$t('frida.rpc.detachedNotice')}</span>
                  </div>
                {/if}
                {#if !hasAnyRpcBackend}
                  <div class="rpc-notice info">
                    <Icon name="alert-triangle" size={13} />
                    <span>{$t('frida.rpc.backendNotice')}</span>
                  </div>
                {/if}

                <div class="rpc-grid">
                  <!-- Left Column: rpc.exports Caller -->
                  <section class="rpc-card rpc-call-box">
                    <div class="rpc-card-head">
                      <span class="rpc-card-title">
                        <Icon name="zap" size={12} />
                        <span>{$t('frida.rpc.exportsTitle')}</span>
                      </span>
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="refresh"
                        loading={loadingRpcExports}
                        disabled={!isSessionRunning || !activeSessionId || loadingRpcExports}
                        on:click={() => listRpcExports(false)}
                      >
                        {loadingRpcExports ? $t('frida.rpc.refreshingExports') : $t('frida.rpc.refreshExports')}
                      </Button>
                    </div>

                    {#if rpcExports.length > 0}
                      <div class="rpc-export-pills">
                        {#each rpcExports as exp (exp)}
                          <button
                            type="button"
                            class="rpc-exp-pill mono"
                            class:active={rpcMethodName.trim() === exp}
                            on:click={() => (rpcMethodName = exp)}
                          >
                            {exp}
                          </button>
                        {/each}
                      </div>
                    {:else}
                      <div class="rpc-empty-hint">{$t('frida.rpc.noExportsHint')}</div>
                    {/if}

                    <label class="rpc-field">
                      <span class="rpc-field-label">{$t('frida.rpc.methodLabel')}</span>
                      <input
                        type="text"
                        class="cap-input mono rpc-input"
                        bind:value={rpcMethodName}
                        disabled={!isSessionRunning}
                        placeholder={$t('frida.rpc.methodPlaceholder')}
                        on:keydown={(e) => {
                          if (e.key === 'Enter' && isSessionRunning && rpcArgsValidation.valid) {
                            e.preventDefault()
                            callFridaRpc()
                          }
                        }}
                      />
                    </label>

                    <label class="rpc-field">
                      <span class="rpc-field-head">
                        <span class="rpc-field-label">{$t('frida.rpc.argsLabel')}</span>
                        {#if rpcArgsValidation.valid}
                          <span class="rpc-valid-note ok mono">
                            {$t('frida.rpc.argsValid', { count: rpcArgsValidation.count })}
                          </span>
                        {:else if rpcArgsValidation.errorKind === 'notArray'}
                          <span class="rpc-valid-note err">{$t('frida.rpc.argsNotArray')}</span>
                        {:else}
                          <span class="rpc-valid-note err">
                            {$t('frida.rpc.argsInvalidJson', { err: rpcArgsValidation.errorDetail })}
                          </span>
                        {/if}
                      </span>
                      <textarea
                        class="cap-input mono rpc-textarea"
                        class:input-invalid={!rpcArgsValidation.valid}
                        rows="3"
                        bind:value={rpcArgsJson}
                        disabled={!isSessionRunning}
                        placeholder={$t('frida.rpc.argsPlaceholder')}
                      ></textarea>
                    </label>

                    <div class="rpc-run-row">
                      <span class="rpc-shortcut mono">{$t('frida.rpc.rpcShortcutHint', { mod: MOD_LABEL })}</span>
                      <div class="env-spacer"></div>
                      <Button
                        variant="primary"
                        size="xs"
                        icon="play"
                        loading={callingRpc}
                        disabled={!isSessionRunning || !activeSessionId || !rpcMethodName.trim() || !rpcArgsValidation.valid || callingRpc}
                        on:click={callFridaRpc}
                      >
                        {callingRpc ? $t('frida.rpc.calling') : $t('frida.rpc.callBtn')}
                      </Button>
                    </div>

                    {#if rpcLastResult}
                      <div class="rpc-result-box" class:is-err={!rpcLastResult.ok}>
                        <div class="rpc-res-head">
                          <Badge variant={rpcLastResult.ok ? 'success' : 'danger'} size="xs" dot>
                            {rpcLastResult.ok ? $t('frida.rpc.statusOk') : $t('frida.rpc.statusErr')}
                          </Badge>
                          <span class="mono rpc-res-method truncate">{rpcLastResult.method}</span>
                          <Badge variant="neutral" size="xs" mono>{rpcLastResult.duration_ms}ms</Badge>
                          <div class="env-spacer"></div>
                          <Button
                            variant="ghost"
                            size="xs"
                            icon="copy"
                            on:click={() =>
                              copyToClipboard(
                                rpcLastResult.ok ? formatRpcValue(rpcLastResult.result) : rpcLastResult.error,
                                translate('frida.toast.rpcResultCopied')
                              )}
                          >
                            {$t('frida.rpc.copyResult')}
                          </Button>
                          {#if rpcLastResult.ok && extractCryptoInputText(rpcLastResult.result)}
                            <Button
                              variant="secondary"
                              size="xs"
                              icon="key"
                              title={$t('frida.rpc.sendToCryptoLabTitle')}
                              on:click={() => sendResultToCryptoLab(rpcLastResult.result)}
                            >
                              {$t('frida.rpc.sendToCryptoLab')}
                            </Button>
                          {/if}
                        </div>
                        <pre class="rpc-res-pre mono">{rpcLastResult.ok ? formatRpcValue(rpcLastResult.result) : rpcLastResult.error}</pre>
                      </div>
                    {/if}
                  </section>

                  <!-- Right Column: Live JS Eval + History -->
                  <section class="rpc-card rpc-eval-box">
                    <div class="rpc-card-head">
                      <span class="rpc-card-title">
                        <Icon name="terminal" size={12} />
                        <span>{$t('frida.rpc.evalTitle')}</span>
                      </span>
                      <div class="rpc-preset-row">
                        <span class="rpc-preset-lbl">{$t('frida.rpc.evalPresetsLabel')}</span>
                        {#each EVAL_PRESETS as preset (preset.label)}
                          <button
                            type="button"
                            class="rpc-preset-chip mono"
                            disabled={!isSessionRunning}
                            on:click={() => (evalCode = preset.code)}
                          >
                            {preset.label}
                          </button>
                        {/each}
                      </div>
                    </div>

                    <textarea
                      class="cap-input mono rpc-textarea eval-ta"
                      rows="4"
                      bind:value={evalCode}
                      disabled={!isSessionRunning}
                      placeholder={$t('frida.rpc.evalPlaceholder')}
                      aria-label={$t('frida.rpc.evalTitle')}
                    ></textarea>

                    <div class="rpc-run-row">
                      <span class="rpc-shortcut mono">{$t('frida.rpc.rpcShortcutHint', { mod: MOD_LABEL })}</span>
                      <div class="env-spacer"></div>
                      <Button
                        variant="primary"
                        size="xs"
                        icon="play"
                        loading={evaluatingJs}
                        disabled={!isSessionRunning || !activeSessionId || !evalCode.trim() || evaluatingJs}
                        on:click={evalFridaJs}
                      >
                        {evaluatingJs ? $t('frida.rpc.evaluating') : $t('frida.rpc.evalBtn')}
                      </Button>
                    </div>

                    {#if evalLastResult}
                      <div class="rpc-result-box" class:is-err={!evalLastResult.ok}>
                        <div class="rpc-res-head">
                          <Badge variant={evalLastResult.ok ? 'success' : 'danger'} size="xs" dot>
                            {evalLastResult.ok ? $t('frida.rpc.statusOk') : $t('frida.rpc.statusErr')}
                          </Badge>
                          <Badge variant="neutral" size="xs" mono>{evalLastResult.duration_ms}ms</Badge>
                          <div class="env-spacer"></div>
                          <Button
                            variant="ghost"
                            size="xs"
                            icon="copy"
                            on:click={() =>
                              copyToClipboard(
                                evalLastResult.ok ? formatRpcValue(evalLastResult.result) : evalLastResult.error,
                                translate('frida.toast.rpcResultCopied')
                              )}
                          >
                            {$t('frida.rpc.copyResult')}
                          </Button>
                          {#if evalLastResult.ok && extractCryptoInputText(evalLastResult.result)}
                            <Button
                              variant="secondary"
                              size="xs"
                              icon="key"
                              title={$t('frida.rpc.sendToCryptoLabTitle')}
                              on:click={() => sendResultToCryptoLab(evalLastResult.result)}
                            >
                              {$t('frida.rpc.sendToCryptoLab')}
                            </Button>
                          {/if}
                        </div>
                        <pre class="rpc-res-pre mono">{evalLastResult.ok ? formatRpcValue(evalLastResult.result) : evalLastResult.error}</pre>
                      </div>
                    {/if}

                    <div class="rpc-hist-block">
                      <div class="rpc-hist-head">
                        <span class="rpc-field-label">{$t('frida.rpc.historyTitle')} ({rpcEvalHistory.length})</span>
                      </div>
                      {#if rpcEvalHistory.length === 0}
                        <div class="rpc-empty-hint">{$t('frida.rpc.historyEmpty')}</div>
                      {:else}
                        <div class="rpc-hist-list">
                          {#each rpcEvalHistory as item (item.id)}
                            {@const histOut = item.ok ? formatRpcValue(item.result) : item.error}
                            <div class="rpc-hist-row">
                              <button
                                type="button"
                                class="rpc-hist-main"
                                title={$t('frida.rpc.historyRestoreTitle')}
                                on:click={() => restoreHistoryItem(item)}
                              >
                                <Badge variant={item.kind === 'rpc' ? 'accent' : 'purple'} size="xs" mono>
                                  {item.kind.toUpperCase()}
                                </Badge>
                                <Badge variant={item.ok ? 'success' : 'danger'} size="xs" dot />
                                <span class="rpc-hist-label mono truncate">{item.label}</span>
                                <span class="rpc-hist-dur mono tabular-nums">{item.duration_ms}ms</span>
                                <span class="rpc-hist-time mono tabular-nums">{formatEventTime(item.ts)}</span>
                              </button>
                              <div class="rpc-hist-actions">
                                <button
                                  type="button"
                                  class="mini-icon-btn"
                                  title={$t('frida.rpc.copyResult')}
                                  on:click={() => copyToClipboard(histOut, translate('frida.toast.rpcResultCopied'))}
                                >
                                  <Icon name="copy" size={11} />
                                </button>
                                {#if item.ok && extractCryptoInputText(item.result)}
                                  <button
                                    type="button"
                                    class="mini-icon-btn"
                                    title={$t('frida.rpc.sendToCryptoLabTitle')}
                                    on:click={() => sendResultToCryptoLab(item.result)}
                                  >
                                    <Icon name="key" size={11} />
                                  </button>
                                {/if}
                              </div>
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  </section>
                </div>
              </div>
            {/if}
          </div>
        </SplitPane>
      </div>
    </SplitPane>
  </div>

  <!-- Dynamic Evidence Capture Modal (Script + Live Logs -> Notes, Workspace & 3D Blackboard) -->
  {#if showEvidenceModal}
    <div
      class="ev-modal-backdrop"
      role="presentation"
      on:click|self={() => {
        if (!evidenceSaving) showEvidenceModal = false
      }}
    >
      <div class="ev-modal cap-card" role="dialog" aria-modal="true" aria-label={$t('frida.evidence.title')}>
        <div class="ev-modal-head">
          <div class="ev-modal-title-group">
            <div class="ev-modal-title">
              <Icon name="bookmark" size={15} />
              <span>{$t('frida.evidence.title')}</span>
            </div>
            <div class="ev-modal-sub">{$t('frida.evidence.subtitle')}</div>
          </div>
          <Button
            variant="ghost"
            size="xs"
            icon="x"
            iconOnly
            disabled={evidenceSaving}
            on:click={() => (showEvidenceModal = false)}
          />
        </div>

        <div class="ev-modal-body">
          <div class="ev-modal-meta-row">
            <span class="ev-meta-pill">
              <Icon name="folder" size={12} />
              <span>{$t('frida.evidence.targetCase')}:</span>
              <strong class="mono">{$activeRECase?.name || $t('frida.evidence.autoCaseFallback')}</strong>
            </span>
            {#if target.trim()}
              <Badge variant="info" size="xs" mono>{target.trim()}</Badge>
            {/if}
            <Badge variant="neutral" size="xs" mono>{mode}</Badge>
          </div>

          <div class="ev-modal-grid">
            <label class="ev-field">
              <span class="ev-label">{$t('frida.evidence.titleLabel')}</span>
              <input
                type="text"
                class="cap-input"
                bind:value={evidenceTitle}
                placeholder={$t('frida.evidence.titlePlaceholder')}
              />
            </label>

            <label class="ev-field">
              <span class="ev-label">{$t('frida.evidence.kindLabel')}</span>
              <select class="cap-input" bind:value={evidenceKind}>
                {#each EVIDENCE_KINDS as kind}
                  <option value={kind}>{$t(`frida.evidence.kinds.${kind}`)}</option>
                {/each}
              </select>
            </label>
          </div>

          <label class="ev-field">
            <span class="ev-label">{$t('frida.evidence.summaryLabel')}</span>
            <textarea
              class="cap-input ev-textarea"
              rows="3"
              bind:value={evidenceSummary}
              placeholder={$t('frida.evidence.summaryPlaceholder')}
            ></textarea>
          </label>

          <div class="ev-check-card">
            <label class="ev-check-row">
              <input
                type="checkbox"
                bind:checked={evidenceIncludeScript}
                disabled={!scriptCode || !scriptCode.trim()}
              />
              <span class="ev-check-label">{$t('frida.evidence.includeScript')}</span>
              <span class="ev-check-meta mono">
                {$t('frida.evidence.scriptMeta', { lines: scriptLineCount, chars: scriptCharCount })}
              </span>
            </label>

            <div class="ev-check-row">
              <label class="ev-check-inline">
                <input
                  type="checkbox"
                  bind:checked={evidenceIncludeLogs}
                  disabled={events.length === 0}
                />
                <span class="ev-check-label">{$t('frida.evidence.includeLogs')}</span>
              </label>

              {#if events.length > 0}
                <div class="ev-scope-pills" role="group">
                  <button
                    type="button"
                    class="ev-scope-btn"
                    class:active={evidenceLogScope === 'all'}
                    disabled={!evidenceIncludeLogs}
                    on:click={() => (evidenceLogScope = 'all')}
                  >
                    {$t('frida.evidence.logScopeAll', { count: events.length })}
                  </button>
                  <button
                    type="button"
                    class="ev-scope-btn"
                    class:active={evidenceLogScope === 'filtered'}
                    disabled={!evidenceIncludeLogs || filteredEvents.length === 0}
                    on:click={() => (evidenceLogScope = 'filtered')}
                  >
                    {$t('frida.evidence.logScopeFiltered', { count: filteredEvents.length })}
                  </button>
                </div>
              {:else}
                <span class="ev-check-meta">{$t('frida.evidence.noLogsHint')}</span>
              {/if}
            </div>

            <label class="ev-check-row">
              <input type="checkbox" bind:checked={evidenceAddToBlackboard} />
              <span class="ev-check-label">{$t('frida.evidence.addToBlackboard')}</span>
              <Badge variant="purple" size="xs">Phase 2 · Dynamic</Badge>
            </label>
          </div>
        </div>

        <div class="ev-modal-foot">
          <Button
            variant="ghost"
            size="sm"
            disabled={evidenceSaving}
            on:click={() => (showEvidenceModal = false)}
          >
            {$t('frida.evidence.cancel')}
          </Button>
          <div class="env-spacer"></div>
          <Button
            variant="secondary"
            size="sm"
            icon="save"
            loading={evidenceSaving}
            on:click={() => submitDynamicEvidence(false)}
          >
            {evidenceSaving ? $t('frida.evidence.saving') : $t('frida.evidence.saveBtn')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon="layers"
            loading={evidenceSaving}
            on:click={() => submitDynamicEvidence(true)}
          >
            {evidenceSaving ? $t('frida.evidence.saving') : $t('frida.evidence.saveAndOpenBtn')}
          </Button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .frida-page {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
    overflow: hidden;
  }

  /* ==================== Top Environment & Server Strip ==================== */
  .env-strip {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 14px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-default);
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .env-group {
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .strip-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .v-sep {
    width: 1px;
    height: 18px;
    background: var(--border-default);
  }

  .env-spacer {
    flex: 1;
  }

  .device-select {
    height: 26px;
    min-width: 170px;
    max-width: 240px;
    font-size: var(--text-xs);
  }

  .runtime-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .runtime-pill:hover,
  .runtime-pill.active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  /* ==================== Collapsible Drawer Panels ==================== */
  .drawer-panel {
    margin: 10px 14px 0;
    padding: 12px 14px;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex-shrink: 0;
  }

  .drawer-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .drawer-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .drawer-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
    margin-top: 2px;
  }

  .drawer-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
  }

  .drawer-grid.two-col {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .drawer-row {
    display: flex;
    gap: 10px;
  }

  .d-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .d-field.wide {
    flex: 1;
  }

  .drawer-foot {
    display: flex;
    align-items: center;
    gap: 14px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .deploy-status {
    font-size: var(--text-xs);
    color: var(--accent);
  }

  .issues-box {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-xs);
  }

  .issue-line {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .hint-muted {
    font-size: 11px;
    color: var(--text-muted);
  }

  /* ==================== Target & Session Bar ==================== */
  .target-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 14px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .target-picker-wrap {
    position: relative;
  }

  .target-input-group {
    display: flex;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
  }

  .target-input {
    width: 250px;
    height: 28px;
    font-size: var(--text-xs);
  }

  .proc-dropdown {
    position: absolute;
    top: calc(100% + 4px);
    left: 0;
    width: 390px;
    max-height: 320px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-lg);
    z-index: 40;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .proc-head {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .proc-search {
    flex: 1;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .proc-list {
    overflow-y: auto;
    max-height: 270px;
  }

  .proc-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 10px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
  }

  .proc-item:hover {
    background: var(--bg-hover);
  }

  .proc-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--border-strong);
    flex-shrink: 0;
  }

  .proc-dot.running {
    background: var(--status-success);
  }

  .proc-ident {
    flex: 1;
    font-size: 11px;
  }

  .proc-name {
    max-width: 110px;
    color: var(--text-muted);
    font-size: 11px;
  }

  .proc-pid {
    font-size: 11px;
    color: var(--text-muted);
  }

  .seg-toggle {
    display: inline-flex;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
  }

  .seg-btn {
    height: 22px;
    padding: 0 9px;
    border: none;
    border-radius: calc(var(--radius-sm) - 2px);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
  }

  .seg-btn.active {
    background: var(--bg-elevated);
    color: var(--text-primary);
    box-shadow: var(--shadow-sm);
  }

  .check-opt {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .check-opt.compact {
    gap: 4px;
    font-size: 11px;
  }

  .session-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .session-telemetry {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .tele-item.accent {
    color: var(--accent);
    font-weight: 600;
  }

  .tele-item.danger {
    color: var(--status-danger);
    font-weight: 600;
  }

  /* ==================== Main Split Body ==================== */
  .frida-body {
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }

  .left-pane {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg-surface);
  }

  .left-tabs {
    display: flex;
    border-bottom: 1px solid var(--border-default);
    background: var(--bg-panel);
    flex-shrink: 0;
  }

  .ltab {
    flex: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 34px;
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
  }

  .ltab:hover {
    color: var(--text-primary);
  }

  .ltab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    background: var(--bg-surface);
  }

  .ltab-cnt {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: 99px;
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .left-toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .search-box {
    flex: 1;
    display: flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
  }

  .search-box.small {
    flex: 0 0 150px;
    height: 22px;
  }

  .search-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .cat-pills {
    display: flex;
    gap: 4px;
    padding: 6px 8px;
    overflow-x: auto;
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .cat-pill {
    height: 20px;
    padding: 0 7px;
    border-radius: 99px;
    border: 1px solid var(--border-default);
    background: transparent;
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
  }

  .cat-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .left-scroll {
    flex: 1;
    overflow-y: auto;
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .script-card,
  .cs-card {
    display: flex;
    flex-direction: column;
    gap: 4px;
    width: 100%;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    text-align: left;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .script-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .script-card.active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .sc-top {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .sc-origin {
    font-size: 10px;
    color: var(--text-muted);
    margin-left: auto;
  }

  .sc-del {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-xs);
    color: var(--text-muted);
  }

  .sc-del:hover {
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .sc-name,
  .cs-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .sc-desc {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  /* CodeShare */
  .cs-controls {
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .cs-search-row,
  .cs-action-row {
    display: flex;
    gap: 6px;
  }

  .cs-input {
    flex: 1;
    height: 26px;
    font-size: var(--text-xs);
  }

  .cs-card {
    cursor: default;
  }

  .cs-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 10px;
    color: var(--text-muted);
  }

  .cs-stat {
    display: inline-flex;
    align-items: center;
    gap: 3px;
  }

  .cs-btns {
    display: flex;
    gap: 6px;
    margin-top: 4px;
  }

  .fp-card {
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-panel);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .fp-pkg {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .fp-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }

  /* From DeepTrace */
  .trace-panel {
    gap: 10px;
  }

  .trace-head-box {
    padding: 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .trace-title {
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
  }

  .trace-sub {
    font-size: 11px;
    color: var(--text-muted);
    margin-top: 3px;
    line-height: 1.4;
  }

  .trace-meta {
    margin-top: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
    font-size: 11px;
    color: var(--text-secondary);
    display: flex;
    flex-direction: column;
    gap: 2px;
    word-break: break-all;
  }

  .trace-meta span {
    color: var(--text-muted);
  }

  .trace-opts {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 6px 4px;
  }

  .gen-summary {
    display: flex;
    flex-wrap: wrap;
  }

  /* ==================== Right Pane: Editor + Console ==================== */
  .right-pane {
    height: 100%;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .editor-pane {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
  }

  .editor-header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .ed-name {
    width: 240px;
    height: 26px;
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .ed-cat {
    height: 26px;
    font-size: var(--text-xs);
  }

  .snippet-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    overflow-x: auto;
    flex-shrink: 0;
  }

  .snip-label {
    font-size: 11px;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .snip-chip {
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11px;
    white-space: nowrap;
    cursor: pointer;
  }

  .snip-chip:hover {
    border-color: var(--accent-border);
    color: var(--accent);
    background: var(--accent-soft);
  }

  .editor-host {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* ==================== Live Console ==================== */
  .console-pane {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-surface);
  }

  .console-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 10px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-default);
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .c-tabs {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .c-tab {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
  }

  .c-tab:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .c-tab.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .c-tools {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .console-stream {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 6px 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .ev-row {
    border-radius: var(--radius-xs);
    border-left: 2px solid transparent;
    background: var(--bg-elevated);
  }

  .ev-row.lvl-hook,
  .ev-row.lvl-send {
    border-left-color: var(--accent);
  }

  .ev-row.lvl-error {
    border-left-color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .ev-row.lvl-system {
    border-left-color: var(--status-info);
    background: transparent;
  }

  .ev-head {
    display: flex;
    align-items: center;
    gap: 7px;
    width: 100%;
    padding: 4px 8px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    text-align: left;
    font-size: 11.5px;
  }

  .ev-head.clickable {
    cursor: pointer;
  }

  .ev-head.clickable:hover {
    background: var(--bg-hover);
  }

  .ev-time {
    font-size: 10.5px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .ev-msg {
    flex: 1;
    min-width: 0;
    white-space: pre-wrap;
    word-break: break-word;
    line-height: 1.4;
  }

  .ev-chevron {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .ev-detail {
    padding: 6px 10px 8px 24px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11px;
  }

  .kv-row {
    display: grid;
    grid-template-columns: 110px minmax(0, 1fr);
    gap: 8px;
    align-items: start;
  }

  .kv-k {
    color: var(--text-muted);
    font-weight: 600;
    word-break: break-word;
  }

  .kv-v {
    margin: 0;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-all;
    line-height: 1.4;
  }

  .kv-v.stack {
    color: var(--text-secondary);
    font-size: 10.5px;
  }

  .mini-icon-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    padding: 2px;
    display: inline-flex;
  }

  .mini-icon-btn:hover {
    color: var(--text-primary);
  }

  .ai-err-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--status-danger-bg);
    border-bottom: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: 11px;
  }

  .ai-err-text {
    flex: 1;
    min-width: 0;
    word-break: break-word;
  }

  /* ==================== Stability & Compatibility Advisor ==================== */
  .compat-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .compat-pill:hover,
  .compat-pill.active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  .compat-pill.risk-high {
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
  }

  .compat-pill.risk-caution {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
  }

  .compat-card {
    margin: 8px 14px 0;
    padding: 10px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }

  .compat-card.risk-high {
    border-color: var(--status-danger-border);
    box-shadow: inset 3px 0 0 var(--status-danger);
  }

  .compat-card.risk-caution {
    border-color: var(--status-warning-border);
    box-shadow: inset 3px 0 0 var(--status-warning);
  }

  .compat-card.risk-safe {
    border-color: var(--status-success-border);
    box-shadow: inset 3px 0 0 var(--status-success);
  }

  .compat-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .compat-head-left {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .compat-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    flex-shrink: 0;
    margin-top: 1px;
  }

  .compat-icon.risk-high {
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .compat-icon.risk-caution {
    color: var(--status-warning);
    background: var(--status-warning-bg);
  }

  .compat-icon.risk-safe {
    color: var(--status-success);
    background: var(--status-success-bg);
  }

  .compat-title-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
    flex: 1;
  }

  .compat-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .compat-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .compat-device {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .compat-env-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .compat-head-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .compat-issues {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 180px;
    overflow-y: auto;
  }

  .compat-issue {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .compat-issue.sev-critical {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .compat-issue.sev-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .ci-icon {
    flex-shrink: 0;
    display: inline-flex;
  }

  .ci-icon.sev-critical {
    color: var(--status-danger);
  }

  .ci-icon.sev-warning {
    color: var(--status-warning);
  }

  .ci-icon.sev-info {
    color: var(--status-info);
  }

  .ci-body {
    flex: 1;
    min-width: 0;
  }

  .ci-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .ci-detail {
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.4;
    margin-top: 2px;
  }

  .compat-safe-note {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--status-success);
  }

  .compat-tip-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .compat-tip-text {
    flex: 1;
    min-width: 0;
  }

  .compat-log-box {
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-danger-border);
    background: var(--bg-input);
    overflow: hidden;
  }

  .compat-log-head {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--status-danger-bg);
    color: var(--status-danger);
    font-size: 11px;
    font-weight: 600;
  }

  .compat-log-pre {
    margin: 0;
    padding: 6px 8px;
    max-height: 110px;
    overflow: auto;
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .compat-picks-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .compat-picks-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .compat-picks-list {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .ver-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .ver-chip:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .ver-chip.active {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .ver-chip-tag {
    font-size: 9.5px;
    padding: 0 4px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    color: var(--status-success);
    font-weight: 600;
  }

  .compat-picks-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .seg-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .seg-rec {
    font-size: 9.5px;
    line-height: 1.2;
    padding: 1px 4px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    color: var(--status-success);
    font-weight: 600;
  }

  /* ==================== Fullscreen Studio Mode ==================== */
  .frida-page.studio-fullscreen {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: var(--bg-app);
    padding: 12px 16px;
    width: 100vw;
    height: 100vh;
  }

  /* ==================== Editor + Inline AI Co-Writer ==================== */
  .editor-workspace {
    flex: 1;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .ai-cowriter-pane {
    width: 390px;
    max-width: 48%;
    min-width: 300px;
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border-left: 1px solid var(--border-default);
    min-height: 0;
    overflow: hidden;
    flex-shrink: 0;
  }

  .ai-cw-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .ai-cw-title-wrap {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .ai-cw-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--accent);
  }

  .ai-cw-sub {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.35;
  }

  .ai-cw-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .ai-cw-modes {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .ai-mode-pill {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .ai-mode-pill:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .ai-mode-pill.active {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .ai-cw-presets {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .ai-cw-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .ai-cw-preset-list {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .ai-preset-chip {
    padding: 3px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    text-align: left;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .ai-preset-chip:hover {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .ai-cw-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .ai-cw-textarea {
    height: auto;
    min-height: 68px;
    padding: 7px 9px;
    resize: vertical;
    line-height: 1.45;
  }

  .ai-cw-checks {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .ai-cw-run-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .ai-cw-hint {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .ai-cw-err {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
    font-size: 11px;
    line-height: 1.4;
    word-break: break-word;
  }

  .ai-cw-result {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px;
    border-radius: var(--radius-md);
    border: 1px solid var(--accent-border);
    background: var(--bg-elevated);
  }

  .ai-cw-res-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .ai-cw-res-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .ai-cw-res-meta {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .ai-cw-expl {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .ai-cw-highlights {
    margin: 0;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .ai-cw-code-wrap {
    max-height: 220px;
    overflow: auto;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    padding: 8px;
  }

  .ai-cw-code {
    margin: 0;
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-primary);
    white-space: pre;
  }

  .ai-cw-apply-bar {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  /* ==================== Saved Evidence Banner & Modal ==================== */
  .saved-ev-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--status-success-bg);
    border-bottom: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: 11px;
    flex-shrink: 0;
  }

  .saved-ev-text {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .ev-modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: calc(var(--z-modal) + 20);
    background: rgba(0, 0, 0, 0.58);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .ev-modal {
    width: 580px;
    max-width: 100%;
    max-height: 88vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-shadow: var(--shadow-lg);
    border-color: var(--border-strong);
  }

  .ev-modal-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 16px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-default);
  }

  .ev-modal-title-group {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .ev-modal-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .ev-modal-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .ev-modal-body {
    padding: 14px 16px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .ev-modal-meta-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .ev-meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .ev-modal-grid {
    display: grid;
    grid-template-columns: 1.5fr 1fr;
    gap: 10px;
  }

  .ev-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .ev-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .ev-textarea {
    height: auto;
    min-height: 76px;
    padding: 8px 10px;
    resize: vertical;
    line-height: 1.45;
  }

  .ev-check-card {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
  }

  .ev-check-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: var(--text-sm);
    color: var(--text-primary);
  }

  .ev-check-inline {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
  }

  .ev-check-label {
    font-size: var(--text-sm);
    color: var(--text-primary);
  }

  .ev-check-meta {
    margin-left: auto;
    font-size: 11px;
    color: var(--text-muted);
  }

  .ev-scope-pills {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .ev-scope-btn {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
  }

  .ev-scope-btn.active {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .ev-scope-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .ev-modal-foot {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 16px;
    background: var(--bg-elevated);
    border-top: 1px solid var(--border-default);
    flex-wrap: wrap;
  }

  /* ==================== Interactive RPC & Live JS Eval Workbench ==================== */
  .console-mode-group {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .compact-seg {
    padding: 1px;
  }

  .rpc-live-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
  }

  .rpc-bar-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .rpc-workbench {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .rpc-notice {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    line-height: 1.4;
  }

  .rpc-notice.warn {
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
  }

  .rpc-notice.info {
    background: var(--status-info-bg);
    border: 1px solid var(--status-info-border);
    color: var(--status-info);
  }

  .rpc-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    flex: 1;
    min-height: 0;
  }

  .rpc-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    min-width: 0;
  }

  .rpc-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .rpc-card-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .rpc-export-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    max-height: 68px;
    overflow-y: auto;
  }

  .rpc-exp-pill {
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast), color var(--transition-fast);
  }

  .rpc-exp-pill:hover {
    border-color: var(--accent-border);
    color: var(--text-primary);
  }

  .rpc-exp-pill.active {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .rpc-empty-hint {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .rpc-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .rpc-field-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .rpc-field-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .rpc-valid-note {
    font-size: 10.5px;
  }

  .rpc-valid-note.ok {
    color: var(--status-success);
  }

  .rpc-valid-note.err {
    color: var(--status-danger);
  }

  .rpc-input {
    height: 27px;
    font-size: var(--text-xs);
  }

  .rpc-textarea {
    height: auto;
    min-height: 58px;
    padding: 6px 8px;
    font-size: 11.5px;
    line-height: 1.45;
    resize: vertical;
  }

  .rpc-textarea.eval-ta {
    min-height: 76px;
  }

  .rpc-textarea.input-invalid {
    border-color: var(--status-danger);
  }

  .rpc-run-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .rpc-shortcut {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .rpc-preset-row {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .rpc-preset-lbl {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .rpc-preset-chip {
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: 10px;
    cursor: pointer;
  }

  .rpc-preset-chip:hover:not(:disabled) {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .rpc-preset-chip:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .rpc-result-box {
    border-radius: var(--radius-sm);
    border: 1px solid var(--status-success-border);
    background: var(--bg-input);
    overflow: hidden;
  }

  .rpc-result-box.is-err {
    border-color: var(--status-danger-border);
  }

  .rpc-res-head {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 8px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .rpc-res-method {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
    max-width: 160px;
  }

  .rpc-res-pre {
    margin: 0;
    padding: 7px 9px;
    max-height: 140px;
    overflow: auto;
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .rpc-result-box.is-err .rpc-res-pre {
    color: var(--status-danger);
  }

  .rpc-hist-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .rpc-hist-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .rpc-hist-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    max-height: 140px;
    overflow-y: auto;
  }

  .rpc-hist-row {
    display: flex;
    align-items: center;
    gap: 4px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    padding-right: 4px;
  }

  .rpc-hist-main {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 7px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    text-align: left;
    cursor: pointer;
    font-size: 11px;
  }

  .rpc-hist-main:hover {
    background: var(--bg-hover);
  }

  .rpc-hist-label {
    flex: 1;
    min-width: 0;
    color: var(--text-primary);
  }

  .rpc-hist-dur,
  .rpc-hist-time {
    font-size: 10px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .rpc-hist-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    flex-shrink: 0;
  }

  @media (max-width: 1080px) {
    .rpc-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
