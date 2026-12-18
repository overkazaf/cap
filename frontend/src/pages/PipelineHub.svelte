<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/pipeline.js'
  import '../lib/locales/pkgVault.js'
  import '../lib/locales/breakthrough.js'
  import '../lib/locales/platform.js'
  import { t, translate } from '../lib/i18n.js'
  import {
    TARGET_PLATFORMS,
    activeTargetPlatform,
    setActiveTargetPlatform,
    syncPlatformForWorkspace,
  } from '../lib/platformWorkflow.js'
  import {
    pipelineSnapshot,
    pipelineIntakeRunning,
    pipelineProgressEvents,
    pipelineProgressPercent,
    pipelineHubTab,
    refreshPipelineSnapshot,
    jumpToPipelineStage,
  } from '../lib/pipelineState.js'
  import {
    reCases,
    activeRECase,
    refreshRECases,
    selectRECase,
  } from '../lib/notebookState.js'
  import { isAIConfigured } from '../lib/aiState.js'
  import { promptGoalAfterAPKImport, openAISwarmDrawer, aiDrawerMode } from '../lib/aiAgentState.js'
  import { reHarnessRunning } from '../lib/reHarnessState.js'
  import {
    activeWorkflowRun,
    workflowStudioOpen,
    summarizeRunProgress,
  } from '../lib/workflowState.js'
  import {
    navigate,
    activeDeepView,
    pillarDeepViews,
    setDeepView,
  } from '../lib/navigation.js'
  import {
    workspacesList,
    activeWorkspace,
    refreshWorkspaces,
    switchWorkspace,
    workspaceTerminalUseCwd,
  } from '../lib/workspaceState.js'
  import { pkgVaultItems, refreshPackages } from '../lib/pkgVaultState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import {
    breakthroughDossier,
    openBreakthroughForFlow,
  } from '../lib/breakthroughState.js'
  import { toast } from '../lib/toast.js'
  import { formatBytes, formatDuration, formatTime } from '../lib/format.js'
  import { copyTextWithFeedback } from '../lib/exportUtils.js'
  import { registerCommands } from '../lib/commandPalette.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import SegmentedTabs from '../components/ui/SegmentedTabs.svelte'
  import DrilldownHeader from '../components/ui/DrilldownHeader.svelte'
  import PathPickerInput from '../components/ui/PathPickerInput.svelte'
  import Select from '../components/ui/Select.svelte'
  import REHarnessPanel from '../components/REHarnessPanel.svelte'
  import WorkspaceHubPanel from '../components/WorkspaceHubPanel.svelte'
  import PackageVaultPanel from '../components/PackageVaultPanel.svelte'
  import OneShotLaunchCard from '../components/OneShotLaunchCard.svelte'
  import WorkflowStudio from '../components/WorkflowStudio.svelte'
  import Notebook from './Notebook.svelte'

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  const CASES_DEEP_VIEWS = ['workspaces', 'notebook', 'workflows', 'harness']
  const INTAKE_STEP_ORDER = [
    'inspect_apk',
    'tls_scan',
    'deobf_scan',
    'jadx_jni',
    'r2_analyze',
    'record_case',
  ]
  const CASE_TARGET_EXTS = ['apk', 'xapk', 'apks', 'ipa', 'wxapkg', 'har', 'so', 'dylib', 'dll', 'exe']
  const CASE_BINARY_EXTS = ['so', 'dylib', 'dll', 'dex', 'bin']

  let oneShotCardRef = null

  // Lifecycle guards
  let destroyed = false
  let unsubs = []
  let unregisterCmds = null

  // UI & sync state
  let switchingCase = false
  let refreshing = false
  let healthInfo = null
  let intakeExpanded = false
  let prevIntakeRunning = false
  let lastSyncedPlatformWorkspaceId = null
  let lastSyncedCaseId = ''
  let lastCasesDeepView = ''

  // Bound package missing-on-disk verification state
  let boundFileMissing = false
  let boundCheckGen = 0
  let lastBoundCheckKey = ''

  // Intake Runner state (collapsed progressive disclosure in Launch)
  let intakeApkPath = ''
  let intakeTargetSo = ''
  let skipJadx = false
  let skipR2 = false
  let autoRecordFindings = true
  let cancellingIntake = false
  let localIntakeResult = null

  // New / Import Case modal state
  let showNewCaseModal = false
  let newCaseForm = emptyCaseForm()
  let scanningNewApk = false
  let newApkScanInfo = null
  let savingNewCase = false

  function emptyCaseForm() {
    return {
      name: '',
      target_apk: '',
      package_name: '',
      target_so: '',
      target_domain: '',
      apk_sha256: '',
      apk_size_bytes: 0,
      native_libs: [],
    }
  }

  // ==================== Legacy Tab Redirection & Deep View Sync ====================
  $: if ($pipelineHubTab === 'parity') {
    pipelineHubTab.set('overview')
    navigate('parity')
  } else if ($pipelineHubTab === 'marketplace') {
    pipelineHubTab.set('overview')
    navigate('marketplace')
  } else if (
    $pipelineHubTab === 'workspaces' ||
    $pipelineHubTab === 'notebook' ||
    $pipelineHubTab === 'workflows' ||
    $pipelineHubTab === 'harness'
  ) {
    const targetDeep = $pipelineHubTab
    lastCasesDeepView = targetDeep
    pipelineHubTab.set('cases')
    setDeepView(targetDeep)
  } else if (
    $pipelineHubTab === 'workflow' ||
    $pipelineHubTab === 'workflow-studio' ||
    $pipelineHubTab === 'workflow-builder'
  ) {
    lastCasesDeepView = 'workflows'
    pipelineHubTab.set('cases')
    setDeepView('workflows')
  } else if ($pipelineHubTab === 'notes' || $pipelineHubTab === 'general') {
    lastCasesDeepView = 'notebook'
    pipelineHubTab.set('cases')
    setDeepView('notebook')
  }

  $: if ($workflowStudioOpen) {
    lastCasesDeepView = 'workflows'
    navigate('workflows')
    workflowStudioOpen.set(false)
  }

  $: workflowRunProgress = summarizeRunProgress($activeWorkflowRun)
  $: wfRunActive = Boolean(workflowRunProgress.isActive)

  $: if (CASES_DEEP_VIEWS.includes($activeDeepView)) {
    lastCasesDeepView = $activeDeepView
  }

  $: activePillar =
    $pipelineHubTab === 'packages'
      ? 'packages'
      : $pipelineHubTab === 'cases'
        ? 'cases'
        : 'overview'

  $: resolvedCasesDeepView = CASES_DEEP_VIEWS.includes($activeDeepView)
    ? $activeDeepView
    : CASES_DEEP_VIEWS.includes($pillarDeepViews?.['pipeline:cases'])
      ? $pillarDeepViews['pipeline:cases']
      : lastCasesDeepView || 'workspaces'

  // ==================== Reactive Derivations ====================
  $: snap = $pipelineSnapshot
  $: entryMode = snap?.entry_mode === 'live-device' ? 'live-device' : 'apk-only'
  $: activeIntake = localIntakeResult || snap?.last_intake || null
  $: healthSummary = summarizeHealth(healthInfo)
  $: stepStateMap = buildStepStateMap($pipelineProgressEvents, activeIntake?.stages)
  $: latestProgress =
    $pipelineProgressEvents.length > 0
      ? $pipelineProgressEvents[$pipelineProgressEvents.length - 1]
      : null

  $: activePlatformMeta =
    TARGET_PLATFORMS.find((p) => p.id === $activeTargetPlatform) || TARGET_PLATFORMS[0]

  $: effectivePlatformWorkspaceId = String($activeWorkspace?.id || '').trim()
  $: if (effectivePlatformWorkspaceId !== lastSyncedPlatformWorkspaceId) {
    lastSyncedPlatformWorkspaceId = effectivePlatformWorkspaceId
    syncPlatformForWorkspace(effectivePlatformWorkspaceId)
  }

  $: if ($pipelineIntakeRunning && !prevIntakeRunning) {
    intakeExpanded = true
  }
  $: prevIntakeRunning = $pipelineIntakeRunning

  // Active bound target resolution for Zone 1 status pill
  $: effectiveBoundPath = String($activeRECase?.target_apk || snap?.target_apk || '').trim()
  $: effectiveBoundPkgName = String($activeRECase?.package_name || snap?.package_name || '').trim()
  $: matchedVaultPkg = ($pkgVaultItems || []).find(
    (p) =>
      p &&
      ((effectiveBoundPath && p.file_path === effectiveBoundPath) ||
        ($activeRECase?.id && p.case_id === $activeRECase.id)),
  )
  $: boundDisplayLabel = effectiveBoundPath
    ? maskLocalPath(basename(effectiveBoundPath), $privacyConfig, { isDir: false })
    : matchedVaultPkg?.name || matchedVaultPkg?.file_name || effectiveBoundPkgName || ''
  $: boundDisplayTooltip = effectiveBoundPath
    ? maskTooltipPath(effectiveBoundPath, $privacyConfig, { isDir: false })
    : matchedVaultPkg?.file_path
      ? maskTooltipPath(matchedVaultPkg.file_path, $privacyConfig, { isDir: false })
      : effectiveBoundPkgName || $t('pipeline.launch.boundPackageTooltip')

  $: boundCheckKey = `${$activeRECase?.id || ''}|${effectiveBoundPath}|${$activeTargetPlatform || ''}`
  $: if (boundCheckKey !== lastBoundCheckKey) {
    lastBoundCheckKey = boundCheckKey
    void checkBoundFileExistence($activeRECase, effectiveBoundPath, $activeTargetPlatform)
  }
  $: isBoundPackageMissing = Boolean(
    effectiveBoundPath && (boundFileMissing || matchedVaultPkg?.exists_on_disk === false),
  )

  $: lockedBreakthroughDossier =
    $breakthroughDossier?.flow_id &&
    (!$activeRECase?.id ||
      !$breakthroughDossier.case_id ||
      $breakthroughDossier.case_id === $activeRECase.id ||
      $breakthroughDossier.case_id === 'default')
      ? $breakthroughDossier
      : null

  $: lockedBreakthroughPillText = lockedBreakthroughDossier
    ? `${String(lockedBreakthroughDossier.method || 'GET').toUpperCase()} ${maskPathsInText(
        lockedBreakthroughDossier.path ||
          lockedBreakthroughDossier.url ||
          lockedBreakthroughDossier.host ||
          '',
        $privacyConfig,
      )}`
    : ''

  // Sync intake inputs when active case changes
  $: {
    const cid = $activeRECase?.id || ''
    if (cid !== lastSyncedCaseId) {
      lastSyncedCaseId = cid
      intakeApkPath = $activeRECase?.target_apk || ''
      intakeTargetSo = $activeRECase?.target_so || ''
      localIntakeResult = null
      if (cid) {
        refreshPipelineSnapshot(cid)
      }
    } else if (!intakeApkPath && $activeRECase?.target_apk) {
      intakeApkPath = $activeRECase.target_apk
    }
  }

  // 3 Crisp Top Pillars: Launch | Packages | Cases
  $: hubTabItems = [
    {
      id: 'overview',
      label: $t('ia.pillars.launch.label'),
      icon: 'zap',
      dot: $pipelineIntakeRunning,
      dotTone: 'accent',
      pulse: $pipelineIntakeRunning,
    },
    {
      id: 'packages',
      label: $t('ia.pillars.packages.label'),
      icon: 'box',
      count: $pkgVaultItems?.length > 0 ? $pkgVaultItems.length : undefined,
    },
    {
      id: 'cases',
      label: $t('ia.pillars.cases.label'),
      icon: 'folder',
      count:
        $reCases?.length > 0
          ? $reCases.length
          : $workspacesList?.length > 0
            ? $workspacesList.length
            : undefined,
      dot: $reHarnessRunning || wfRunActive,
      dotTone: $activeWorkflowRun?.status === 'looping' ? 'warning' : 'accent',
      pulse: $reHarnessRunning || wfRunActive,
    },
  ]

  // Level-2 Cases Deep View Tabs inside DrilldownHeader
  $: casesDeepTabs = [
    {
      id: 'workspaces',
      label: $t('ia.deep.workspaces.label'),
      icon: 'folder',
      count: $workspacesList?.length > 0 ? $workspacesList.length : undefined,
    },
    {
      id: 'notebook',
      label: $t('ia.deep.notebook.label'),
      icon: 'bookmark',
      count: $reCases?.length > 0 ? $reCases.length : undefined,
    },
    {
      id: 'workflows',
      label: $t('ia.deep.workflows.label'),
      icon: 'repeat',
      dot: wfRunActive,
      dotTone: $activeWorkflowRun?.status === 'looping' ? 'warning' : 'accent',
      pulse: wfRunActive,
    },
    {
      id: 'harness',
      label: $t('ia.deep.harness.label'),
      icon: 'columns',
      dot: $reHarnessRunning,
      dotTone: 'accent',
      pulse: $reHarnessRunning,
    },
  ]

  // Top 4 Recent Cases enriched with workspace progress when available
  $: workspaceById = new Map(($workspacesList || []).filter(Boolean).map((w) => [w.id, w]))
  $: recentCases = buildRecentCases($reCases, $activeRECase?.id || '', workspaceById)

  // Quick Entry Path Cards (Zone 3)
  $: quickEntryPaths = [
    {
      id: 'capture',
      stageNum: '02',
      stageLabel: $t('ia.stages.capture.full'),
      title: $t('pipeline.launch.pathCaptureTitle'),
      desc: $t('pipeline.launch.pathCaptureDesc'),
      icon: 'activity',
      badge: '',
      onClick: () => jumpToPipelineStage('capture-hub', 'capture', $activeRECase),
    },
    {
      id: 'analyze',
      stageNum: '03',
      stageLabel: $t('ia.stages.analyze.full'),
      title: $t('pipeline.launch.pathAnalyzeTitle'),
      desc: $t('pipeline.launch.pathAnalyzeDesc'),
      icon: 'git-branch',
      badge: '',
      onClick: () => jumpToPipelineStage('reverse-hub', 're-static', $activeRECase),
    },
    {
      id: 'publish',
      stageNum: '04',
      stageLabel: $t('ia.stages.publish.full'),
      title: $t('pipeline.launch.pathPublishTitle'),
      desc: $t('pipeline.launch.pathPublishDesc'),
      icon: 'globe',
      badge: snap?.promoted_route_slug ? `/gw/${snap.promoted_route_slug}` : '',
      onClick: () => jumpToPipelineStage('publish-hub', 'gateway', $activeRECase),
    },
  ]

  // Register Command Palette shortcuts reactively
  $: {
    const _t = $t
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
    if (typeof window !== 'undefined') {
      unregisterCmds = registerCommands([
        {
          id: 'pipeline.oneshot-launch',
          label: _t('pipeline.commands.oneShotLaunch'),
          category: _t('pipeline.commands.category'),
          icon: 'zap',
          keywords: 'oneshot one-shot pure static reverse intel github arxiv 一键 静态 逆向 情报',
          run: () => {
            navigate('pipeline')
            handleSelectHubPillar('overview')
            void tick().then(() => oneShotCardRef?.focusGoal?.())
          },
        },
        {
          id: 'pipeline.tab-overview',
          label: _t('pipeline.commands.tabOverview'),
          category: _t('pipeline.commands.category'),
          icon: 'zap',
          keywords: 'start launch overview mission',
          run: () => handleSelectHubPillar('overview'),
        },
        {
          id: 'pipeline.tab-packages',
          label: _t('pipeline.commands.tabPackages'),
          category: _t('pipeline.commands.category'),
          icon: 'box',
          keywords: 'apk ipa package vault download pull manage 应用包 包管理 下载 分类',
          run: () => {
            navigate('pipeline')
            handleSelectHubPillar('packages')
          },
        },
        {
          id: 'pipeline.tab-parity',
          label: _t('pipeline.commands.tabParity'),
          category: _t('pipeline.commands.category'),
          icon: 'shield-check',
          keywords: 'parity verify signature promote gateway signer',
          run: () => navigate('parity'),
        },
        {
          id: 'pipeline.tab-notebook',
          label: _t('pipeline.commands.tabNotebook'),
          category: _t('pipeline.commands.category'),
          icon: 'bookmark',
          keywords: 'notebook cases artifacts notes',
          run: () => navigate('notebook'),
        },
        {
          id: 'pipeline.tab-harness',
          label: _t('pipeline.commands.tabHarness'),
          category: _t('pipeline.commands.category'),
          icon: 'columns',
          keywords: 'harness multi model compare writeup arxiv consensus',
          run: () => navigate('harness'),
        },
        {
          id: 'pipeline.tab-marketplace',
          label: _t('pipeline.commands.tabMarketplace'),
          category: _t('pipeline.commands.category'),
          icon: 'box',
          keywords: 'marketplace cases showcase deliverables preview 案例 市场 预览',
          run: () => navigate('marketplace'),
        },
        {
          id: 'pipeline.run-intake',
          label: _t('pipeline.commands.runIntake'),
          category: _t('pipeline.commands.category'),
          icon: 'zap',
          keywords: 'apk intake scan auto',
          run: () => {
            handleSelectHubPillar('overview')
            intakeExpanded = true
            handleRunIntake()
          },
        },
        {
          id: 'pipeline.import-apk',
          label: _t('pipeline.commands.importApk'),
          category: _t('pipeline.commands.category'),
          icon: 'plus',
          keywords: 'import apk new case',
          run: () => openNewCaseModal(),
        },
      ])
    }
  }

  // ==================== Pure Helpers ====================
  function buildRecentCases(casesList, activeId, wsMap) {
    if (!Array.isArray(casesList) || casesList.length === 0) return []
    const items = casesList
      .filter((c) => c && c.id)
      .map((c) => {
        const ws = wsMap.get(c.id) || null
        const ts = Date.parse(c.updated_at || ws?.updated_at || c.created_at || '') || 0
        return {
          id: c.id,
          name: c.name || c.package_name || c.id,
          package_name: c.package_name || ws?.package_name || '',
          target_apk: c.target_apk || ws?.target_apk || '',
          target_domain: c.target_domain || '',
          progress_pct: ws ? Number(ws.progress_pct) || 0 : null,
          isActive: c.id === activeId,
          ts,
        }
      })

    items.sort((a, b) => {
      if (a.isActive !== b.isActive) return a.isActive ? -1 : 1
      return b.ts - a.ts
    })

    return items.slice(0, 4)
  }

  function buildStepStateMap(liveEvents, resultStages) {
    const map = {}
    for (const step of INTAKE_STEP_ORDER) {
      map[step] = { status: 'pending', message: '', elapsed_ms: 0 }
    }
    const source =
      Array.isArray(liveEvents) && liveEvents.length > 0
        ? liveEvents
        : Array.isArray(resultStages)
          ? resultStages
          : []
    for (const ev of source) {
      if (ev?.step && map[ev.step]) {
        map[ev.step] = {
          status: ev.status || 'running',
          message: ev.message || '',
          elapsed_ms: Number(ev.elapsed_ms) || 0,
        }
      }
    }
    return map
  }

  function summarizeHealth(info) {
    if (!info || typeof info !== 'object') return null
    const tools = info.tools
    let readyCount = 0
    let totalCount = 0
    if (Array.isArray(tools) && tools.length > 0) {
      for (const item of tools) {
        totalCount += 1
        if (Boolean(item?.ready || item?.available || item?.ok)) readyCount += 1
      }
    } else if (tools && typeof tools === 'object' && Object.keys(tools).length > 0) {
      for (const v of Object.values(tools)) {
        totalCount += 1
        if (typeof v === 'boolean' ? v : Boolean(v?.ready || v?.available || v?.ok)) readyCount += 1
      }
    } else {
      const readinessFields = ['notes_ready', 'gateway_ready', 'retools_ready', 'flow_lookup_ready']
      for (const key of readinessFields) {
        if (typeof info[key] === 'boolean') {
          totalCount += 1
          if (info[key]) readyCount += 1
        }
      }
    }
    return {
      ready: Boolean(info.ready),
      readyCount,
      totalCount,
    }
  }

  function stepLabel(step, _t) {
    const k = `pipeline.intake.steps.${step}`
    const val = _t(k)
    return val === k ? step : val
  }

  function riskVariant(score) {
    const n = Number(score) || 0
    if (n >= 70) return 'danger'
    if (n >= 35) return 'warning'
    return 'success'
  }

  function basename(p) {
    const s = String(p || '').trim()
    if (!s) return ''
    const parts = s.split(/[\\/]/)
    return parts[parts.length - 1] || s
  }

  function recentCaseSubtitle(c, cfg) {
    if (c.package_name) return c.package_name
    if (c.target_apk) return maskLocalPath(basename(c.target_apk), cfg, { isDir: false })
    if (c.target_domain) return c.target_domain
    return ''
  }

  // ==================== Navigation & Pillar Handlers ====================
  function handleSelectHubPillar(id) {
    if (!id) return
    if (id === 'cases') {
      pipelineHubTab.set('cases')
      const nextDeep = CASES_DEEP_VIEWS.includes($activeDeepView)
        ? $activeDeepView
        : CASES_DEEP_VIEWS.includes($pillarDeepViews?.['pipeline:cases'])
          ? $pillarDeepViews['pipeline:cases']
          : lastCasesDeepView || 'workspaces'
      lastCasesDeepView = nextDeep
      setDeepView(nextDeep)
      return
    }
    pipelineHubTab.set(id)
    if (CASES_DEEP_VIEWS.includes($activeDeepView)) {
      setDeepView('')
    }
  }

  function handleSelectCasesDeepView(viewId) {
    if (!viewId || !CASES_DEEP_VIEWS.includes(viewId)) return
    lastCasesDeepView = viewId
    setDeepView(viewId)
  }

  function handleSelectOverviewPlatform(platformId) {
    setActiveTargetPlatform(platformId, effectivePlatformWorkspaceId)
  }

  function handleOpenSwarmFromWorkflow() {
    const run = $activeWorkflowRun
    const caseId = String(run?.case_id || $activeRECase?.id || '').trim()
    const goalText = String(run?.goal || '').trim()
    aiDrawerMode.set('swarm')
    openAISwarmDrawer({ caseId, goal: goalText })
  }

  // ==================== Backend Actions ====================
  async function checkBoundFileExistence(caseObj, targetPath, platform) {
    const cleanPath = String(targetPath || '').trim()
    if (!cleanPath) {
      boundFileMissing = false
      return
    }
    const gen = ++boundCheckGen
    const a = api()
    if (typeof a?.PreflightSwarmLaunch === 'function') {
      try {
        const res = await a.PreflightSwarmLaunch({
          goal: '',
          case_id: String(caseObj?.id || '').trim(),
          case_name: String(caseObj?.name || '').trim(),
          case_package_name: String(caseObj?.package_name || '').trim(),
          target_apk: cleanPath,
          target_path: cleanPath,
          target_platform: String(platform || 'android').trim(),
        })
        if (destroyed || gen !== boundCheckGen) return
        const missingByBound = res?.bound_target?.exists_on_disk === false
        const missingByIssue =
          Array.isArray(res?.issues) &&
          res.issues.some((issue) => issue?.code === 'target_missing_on_disk')
        boundFileMissing = Boolean(missingByBound || missingByIssue)
        return
      } catch (_) {}
    }
    if (!destroyed && gen === boundCheckGen) {
      boundFileMissing = false
    }
  }

  async function loadAllData() {
    refreshing = true
    try {
      const { activeCase } = await refreshRECases()
      const cid = activeCase?.id || ''
      lastBoundCheckKey = ''
      await Promise.all([
        refreshPipelineSnapshot(cid),
        refreshWorkspaces().catch(() => {}),
        refreshPackages().catch(() => {}),
        loadHealth(),
      ])
    } finally {
      if (!destroyed) refreshing = false
    }
  }

  async function loadHealth() {
    const a = api()
    if (!a?.CheckPipelineHealth) return
    try {
      const info = await a.CheckPipelineHealth()
      if (!destroyed && info) healthInfo = info
    } catch (_) {}
  }

  async function handleSwitchCaseById(id) {
    const cleanId = String(id || '').trim()
    if (!cleanId || switchingCase || cleanId === $activeRECase?.id) return
    switchingCase = true
    try {
      if (api()?.SwitchWorkspace) {
        await switchWorkspace(cleanId)
      } else {
        await selectRECase(cleanId)
        await refreshPipelineSnapshot(cleanId)
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(String(e?.message || e))
      }
    } finally {
      if (!destroyed) switchingCase = false
    }
  }

  $: caseSelectOptions = (() => {
    const list = Array.isArray($reCases) ? $reCases : []
    const items = []
    if (list.length === 0 || !$activeRECase?.id) {
      items.push({ value: '', label: $t('pipeline.topbar.noCaseOption') })
    }
    for (const c of list) {
      items.push({
        value: c.id,
        label: c.name,
        desc: c.package_name || '',
      })
    }
    return items
  })()

  $: platformSelectOptions = TARGET_PLATFORMS.map((plat) => ({
    value: plat.id,
    label: $t(plat.shortLabelKey),
    desc: $t(plat.taglineKey),
    icon: plat.icon,
  }))

  async function handleCaseSelect(e) {
    const id = e?.detail?.value || ''
    await handleSwitchCaseById(id)
  }

  async function handleRunIntake() {
    if ($pipelineIntakeRunning) return
    const apkPath = String(intakeApkPath || $activeRECase?.target_apk || '').trim()
    if (!apkPath) {
      toast.warning(translate('pipeline.errors.apkPathRequired'))
      return
    }
    const a = api()
    if (!a?.RunAPKIntakePipeline) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }

    pipelineIntakeRunning.set(true)
    pipelineProgressEvents.set([])
    pipelineProgressPercent.set(4)
    localIntakeResult = null

    try {
      const req = {
        case_id: $activeRECase?.id || '',
        case_name: $activeRECase?.name || '',
        apk_path: apkPath,
        target_so: String(intakeTargetSo || '').trim(),
        entry_mode: entryMode,
        skip_jadx: Boolean(skipJadx),
        skip_r2: Boolean(skipR2),
        auto_record_findings: Boolean(autoRecordFindings),
      }
      const res = await a.RunAPKIntakePipeline(req)
      if (destroyed) return
      localIntakeResult = res
      pipelineProgressPercent.set(100)
      await refreshRECases()
      await refreshPipelineSnapshot(res?.case_id || $activeRECase?.id || '')
      if (res?.error) {
        toast.warning(translate('pipeline.errors.intakeFailed', { error: res.error }))
      } else {
        toast.success(
          translate('pipeline.toast.intakeCompleted', { artifacts: Number(res?.artifacts_added) || 0 }),
        )
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.intakeFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) {
        pipelineIntakeRunning.set(false)
        cancellingIntake = false
      }
    }
  }

  async function handleCancelIntake() {
    if (!$pipelineIntakeRunning || cancellingIntake) return
    const a = api()
    if (!a?.CancelAPKIntakePipeline) return
    cancellingIntake = true
    try {
      await a.CancelAPKIntakePipeline()
      if (!destroyed) {
        toast.info(translate('pipeline.toast.intakeCancelled'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.cancelFailed', { error: e?.message || e }))
        cancellingIntake = false
      }
    }
  }

  // ==================== New / Import Case Modal ====================
  function openNewCaseModal() {
    newCaseForm = emptyCaseForm()
    newApkScanInfo = null
    showNewCaseModal = true
  }

  function closeNewCaseModal() {
    showNewCaseModal = false
    scanningNewApk = false
  }

  async function handleScanNewApk() {
    const apkPath = String(newCaseForm.target_apk || '').trim()
    if (!apkPath) {
      toast.warning(translate('pipeline.errors.apkPathRequired'))
      return
    }
    const a = api()
    if (!a?.InspectAPKForCase) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }
    scanningNewApk = true
    try {
      const info = await a.InspectAPKForCase(apkPath)
      if (destroyed) return
      newApkScanInfo = info
      const libs = Array.isArray(info?.native_libs) ? info.native_libs : []
      const suggestedName =
        info?.package_name ||
        (info?.file_name ? info.file_name.replace(/\.apk$/i, '') : '') ||
        basename(apkPath).replace(/\.apk$/i, '')
      newCaseForm = {
        ...newCaseForm,
        target_apk: info?.apk_path || apkPath,
        name: newCaseForm.name.trim() ? newCaseForm.name : suggestedName,
        package_name: info?.package_name || newCaseForm.package_name,
        target_so: info?.suggested_so || newCaseForm.target_so || libs[0] || '',
        apk_sha256: info?.sha256 || newCaseForm.apk_sha256,
        apk_size_bytes: Number(info?.file_size) || newCaseForm.apk_size_bytes,
        native_libs: libs,
      }
      toast.success(
        translate('pipeline.toast.apkScanned', { libs: libs.length, dex: Number(info?.dex_count) || 0 }),
      )
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.apkScanFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) scanningNewApk = false
    }
  }

  async function handleCreateNewCase() {
    const name = String(newCaseForm.name || '').trim()
    if (!name) {
      toast.warning(translate('pipeline.errors.caseNameRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertRECase) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }
    savingNewCase = true
    try {
      const saved = await a.UpsertRECase({
        id: '',
        name,
        description: '',
        target_apk: String(newCaseForm.target_apk || '').trim(),
        package_name: String(newCaseForm.package_name || '').trim(),
        target_so: String(newCaseForm.target_so || '').trim(),
        target_domain: String(newCaseForm.target_domain || '').trim(),
        apk_sha256: String(newCaseForm.apk_sha256 || '').trim(),
        apk_size_bytes: Number(newCaseForm.apk_size_bytes) || 0,
        native_libs: Array.isArray(newCaseForm.native_libs) ? newCaseForm.native_libs : [],
        status: 'active',
      })
      if (saved?.id && a.SetActiveRECase) {
        await a.SetActiveRECase(saved.id)
      }
      await Promise.all([
        refreshRECases(),
        refreshWorkspaces().catch(() => {}),
        refreshPipelineSnapshot(saved?.id || ''),
      ])
      if (!destroyed) {
        intakeApkPath = saved?.target_apk || newCaseForm.target_apk || ''
        intakeTargetSo = saved?.target_so || newCaseForm.target_so || ''
        lastBoundCheckKey = ''
        showNewCaseModal = false
        toast.success(translate('pipeline.toast.caseCreated', { name: saved?.name || name }))
        if ($isAIConfigured && saved?.target_apk) {
          promptGoalAfterAPKImport(saved)
        }
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.saveCaseFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) savingNewCase = false
    }
  }

  function handleNewCaseTargetPicked(e) {
    const picked = String(e?.detail?.value || '').trim()
    if (!picked) return
    const suggestedName = basename(picked).replace(
      /\.(apk|xapk|apks|ipa|wxapkg|har|so|dylib|dll|exe)$/i,
      '',
    )
    newCaseForm = {
      ...newCaseForm,
      target_apk: picked,
      name: newCaseForm.name.trim() ? newCaseForm.name : suggestedName,
    }
  }

  async function handleWorkspaceOpenTerminal(ws) {
    const wsId = String(ws?.id || '').trim()
    try {
      if (wsId && wsId !== String($activeWorkspace?.id || '').trim()) {
        await switchWorkspace(wsId)
      }
      if (wsId || $activeWorkspace?.id) {
        workspaceTerminalUseCwd.set(true)
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(String(err?.message || err))
      }
    }
    navigate('terminal')
  }

  function handlePackageBindAndIntake(pkg, boundCase = null) {
    const isAndroid = String(pkg?.platform || '').toLowerCase() === 'android'
    const apkPath = String(
      (isAndroid ? pkg?.file_path : '') || boundCase?.target_apk || $activeRECase?.target_apk || '',
    ).trim()
    const targetSo = String(pkg?.primary_so || boundCase?.target_so || $activeRECase?.target_so || '').trim()
    if (apkPath) intakeApkPath = apkPath
    if (targetSo) intakeTargetSo = targetSo
    lastBoundCheckKey = ''
    intakeExpanded = true
    handleSelectHubPillar('overview')
  }

  function handlePackageLaunchSwarm(pkg, boundCase = null) {
    const caseId = String(pkg?.case_id || boundCase?.id || $activeRECase?.id || '').trim()
    if (pkg?.platform) {
      setActiveTargetPlatform(pkg.platform, caseId || effectivePlatformWorkspaceId)
    }
    const name = String(pkg?.name || pkg?.file_name || 'target').trim()
    const pkgId = String(pkg?.package_name || pkg?.file_name || name).trim()
    const soName = String(pkg?.primary_so || pkg?.format || 'core modules').trim()
    const goal = translate('pkgVault.pipelineActions.swarmGoalTemplate', {
      name,
      pkg: pkgId,
      so: soName,
    })
    openAISwarmDrawer({ caseId, goal, focusGoalInput: true })
  }

  function handleWindowKeydown(e) {
    if (e.key === 'Escape' && showNewCaseModal) {
      closeNewCaseModal()
    }
  }

  // ==================== Lifecycle ====================
  onMount(() => {
    loadAllData()
    const rt = runtimeApi()
    if (rt?.EventsOn) {
      const offProgress = rt.EventsOn('pipeline:progress', (ev) => {
        if (destroyed || !ev || typeof ev !== 'object') return
        pipelineProgressEvents.update((prev) => {
          const next = [...prev, ev]
          return next.length > 100 ? next.slice(next.length - 100) : next
        })
        if (typeof ev.percent === 'number' && Number.isFinite(ev.percent)) {
          pipelineProgressPercent.set(Math.max(0, Math.min(100, Math.round(ev.percent))))
        }
        if (ev.status === 'running') {
          pipelineIntakeRunning.set(true)
        }
      })
      if (typeof offProgress === 'function') {
        unsubs.push(offProgress)
      }
    }
  })

  onDestroy(() => {
    destroyed = true
    for (const off of unsubs) {
      try {
        off()
      } catch (_) {}
    }
    unsubs = []
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
  })
</script>

<svelte:window on:keydown={handleWindowKeydown} />

<div class="pipeline-hub">
  <!-- ==================== 3-Pillar Stage 01 Header Bar ==================== -->
  <header class="hub-bar" data-tour="pipeline-tabs">
    <div class="hub-bar-tabs">
      <SegmentedTabs
        items={hubTabItems}
        active={activePillar}
        variant="pill"
        size="sm"
        ariaLabel={$t('ia.stages.start.full')}
        on:change={(e) => handleSelectHubPillar(e.detail.id)}
      />
    </div>

    <div class="hub-bar-actions">
      {#if healthSummary}
        <Badge
          variant={healthSummary.ready ? 'success' : 'warning'}
          size="xs"
          dot={true}
          mono={true}
        >
          {healthSummary.ready
            ? $t('pipeline.topbar.healthReady')
            : $t('pipeline.topbar.healthPartial', {
                ready: healthSummary.readyCount,
                total: healthSummary.totalCount,
              })}
        </Badge>
      {/if}

      <Button
        variant="ghost"
        size="xs"
        icon="refresh"
        iconOnly={true}
        loading={refreshing}
        title={$t('pipeline.topbar.refreshTooltip')}
        aria-label={$t('pipeline.topbar.refreshTooltip')}
        on:click={loadAllData}
      />
    </div>
  </header>

  <!-- ==================== Pillar 1: Launch (Calm 3-Zone Front Door) ==================== -->
  {#if activePillar === 'overview'}
    <div class="hub-scroll launch-scroll">
      <div class="launch-canvas">
        <!-- ZONE 1: Ultra-Clean Active Case & Target Context Strip -->
        <section class="launch-context-strip" aria-label={$t('pipeline.launch.contextAria')}>
          <div class="context-left">
            <!-- Active Case Pill + Selector -->
            <div class="case-pill">
              <span class="pill-k">{$t('pipeline.launch.activeCaseLabel')}</span>
              <div class="case-select-wrap">
                <Select
                  options={caseSelectOptions}
                  value={$activeRECase?.id || ''}
                  size="xs"
                  icon="folder"
                  placeholder={$t('pipeline.topbar.noCaseOption')}
                  disabled={switchingCase}
                  ariaLabel={$t('pipeline.topbar.caseSelectAria')}
                  menuMinWidth="220px"
                  on:change={handleCaseSelect}
                />
              </div>
            </div>

            <Button variant="secondary" size="xs" icon="plus" on:click={openNewCaseModal}>
              {$t('pipeline.launch.newCaseBtn')}
            </Button>

            <span class="ctx-divider" aria-hidden="true"></span>

            <!-- Bound Package Status Pill -->
            <button
              type="button"
              class="bound-pkg-pill"
              class:is-empty={!boundDisplayLabel}
              class:is-missing={isBoundPackageMissing}
              title={boundDisplayTooltip}
              on:click={() => handleSelectHubPillar('packages')}
            >
              <Icon name="box" size={12} />
              <span class="bound-pkg-label mono truncate privacy-blur-target">
                {boundDisplayLabel || $t('pipeline.launch.noBoundPackage')}
              </span>
            </button>

            {#if isBoundPackageMissing}
              <button
                type="button"
                class="bound-missing-pill"
                title={$t('pipeline.launch.boundMissingTooltip')}
                on:click={() => handleSelectHubPillar('packages')}
              >
                <Icon name="alert-triangle" size={11} />
                <span>{$t('pipeline.launch.boundMissingBadge')}</span>
              </button>
            {/if}
          </div>

          <div class="context-right">
            {#if lockedBreakthroughDossier}
              <button
                type="button"
                class="locked-target-pill"
                title={$t('pipeline.overview.lockedPillTooltip')}
                on:click={() =>
                  openBreakthroughForFlow(lockedBreakthroughDossier.flow_id, {
                    autoAnalyze: false,
                  })}
              >
                <span class="locked-dot" aria-hidden="true"></span>
                <span class="locked-text mono truncate">{lockedBreakthroughPillText}</span>
              </button>
            {/if}

            <!-- Compact Platform Badge / Quick Switcher -->
            <div class="platform-select-wrap" data-tour="pipeline-mode">
              <Select
                options={platformSelectOptions}
                value={$activeTargetPlatform}
                size="xs"
                variant="pill"
                align="right"
                icon={activePlatformMeta.icon}
                ariaLabel={$t('platform.header.selectorLabel')}
                title={$t(activePlatformMeta.taglineKey)}
                menuMinWidth="200px"
                on:change={(e) => handleSelectOverviewPlatform(e.detail.value)}
              />
            </div>
          </div>
        </section>

        <!-- ZONE 2: Calm Centered Mission Entry -->
        <section class="cap-card mission-card" data-tour="pipeline-intake">
          <div class="mission-card-body">
            <OneShotLaunchCard bind:this={oneShotCardRef} embedded={true} />
          </div>

          <!-- Quiet Progressive-Disclosure APK Auto-Intake -->
          <details class="intake-disclosure" bind:open={intakeExpanded}>
            <summary class="intake-disclosure-summary">
              <div class="intake-summary-left">
                <span class="intake-summary-icon" aria-hidden="true">
                  <Icon name="zap" size={12} />
                </span>
                <span class="intake-summary-title">{$t('pipeline.overview.intakeCompactTitle')}</span>
                {#if $pipelineIntakeRunning}
                  <Badge variant="accent" size="xs" dot={true} pulse={true} mono={true}>
                    {$t('pipeline.intake.runningBadge', { pct: $pipelineProgressPercent })}
                  </Badge>
                {:else if activeIntake}
                  <span class="intake-mini-pills mono tabular-nums">
                    <span class="mini-stat">
                      {$t('pipeline.overview.intakeStatTls')}: {activeIntake.tls_summary?.has_pinning
                        ? $t('pipeline.intake.metrics.tlsPinningYes')
                        : $t('pipeline.intake.metrics.tlsPinningNo')}
                    </span>
                    <span class="mini-stat">
                      {$t('pipeline.overview.intakeStatDeobf')}: {Number(activeIntake.deobf_summary?.risk_score) || 0}/100
                    </span>
                    <span class="mini-stat is-ok">
                      +{Number(activeIntake.artifacts_added) || 0} {$t('pipeline.overview.intakeStatArtifacts')}
                    </span>
                  </span>
                {:else}
                  <span class="intake-summary-hint truncate">
                    {$t('pipeline.launch.intakeCollapsedHint')}
                  </span>
                {/if}
              </div>

              <span class="intake-summary-chevron" aria-hidden="true">
                <Icon name="chevron-down" size={12} />
              </span>
            </summary>

            <div class="intake-disclosure-body">
              <div class="intake-form-grid">
                <div class="field-group field-wide">
                  <label class="field-label" for="intake-apk-path">{$t('pipeline.intake.apkPathLabel')}</label>
                  <PathPickerInput
                    bind:value={intakeApkPath}
                    mode="apk"
                    icon="box"
                    size="sm"
                    inputId="intake-apk-path"
                    placeholder={$t('pipeline.intake.apkPathPlaceholder')}
                    disabled={$pipelineIntakeRunning}
                  />
                </div>

                <div class="field-group">
                  <label class="field-label" for="intake-target-so">{$t('pipeline.intake.targetSoLabel')}</label>
                  <input
                    id="intake-target-so"
                    type="text"
                    class="cap-input mono"
                    bind:value={intakeTargetSo}
                    placeholder={$t('pipeline.intake.targetSoPlaceholder')}
                    disabled={$pipelineIntakeRunning}
                  />
                </div>
              </div>

              <div class="intake-action-bar">
                <div class="intake-options-row">
                  <label class="check-pill">
                    <input type="checkbox" bind:checked={skipJadx} disabled={$pipelineIntakeRunning} />
                    <span>{$t('pipeline.intake.skipJadx')}</span>
                  </label>
                  <label class="check-pill">
                    <input type="checkbox" bind:checked={skipR2} disabled={$pipelineIntakeRunning} />
                    <span>{$t('pipeline.intake.skipR2')}</span>
                  </label>
                  <label class="check-pill">
                    <input
                      type="checkbox"
                      bind:checked={autoRecordFindings}
                      disabled={$pipelineIntakeRunning}
                    />
                    <span>{$t('pipeline.intake.autoRecord')}</span>
                  </label>
                </div>

                <div class="intake-cta-group">
                  {#if $pipelineIntakeRunning}
                    <Button
                      variant="danger"
                      size="xs"
                      icon="square"
                      loading={cancellingIntake}
                      on:click={handleCancelIntake}
                    >
                      {cancellingIntake ? $t('pipeline.intake.cancellingBtn') : $t('pipeline.intake.cancelBtn')}
                    </Button>
                  {:else}
                    <Button variant="secondary" size="xs" icon="play" on:click={handleRunIntake}>
                      {activeIntake
                        ? $t('pipeline.overview.intakeRerunShort')
                        : $t('pipeline.overview.intakeRunShort')}
                    </Button>
                  {/if}
                </div>
              </div>

              {#if $pipelineIntakeRunning || $pipelineProgressEvents.length > 0 || activeIntake}
                <div class="progress-panel">
                  <div class="progress-meta">
                    <span class="progress-label">
                      {$t('pipeline.intake.progressLabel')}
                      {#if latestProgress?.message}
                        <span class="progress-msg">— {latestProgress.message}</span>
                      {/if}
                    </span>
                    <span class="progress-stats mono tabular-nums">
                      {#if activeIntake?.elapsed_ms}
                        {$t('pipeline.intake.elapsedLabel', { time: formatDuration(activeIntake.elapsed_ms) })} ·
                      {/if}
                      {#if activeIntake?.completed_at && !$pipelineIntakeRunning}
                        {$t('pipeline.intake.completedAt', { time: formatTime(activeIntake.completed_at) })} ·
                      {/if}
                      {$pipelineIntakeRunning ? $pipelineProgressPercent : 100}%
                    </span>
                  </div>

                  <div class="progress-track">
                    <div
                      class="progress-fill"
                      class:running={$pipelineIntakeRunning}
                      style="width: {$pipelineIntakeRunning ? $pipelineProgressPercent : 100}%"
                    ></div>
                  </div>

                  <div class="steps-strip">
                    {#each INTAKE_STEP_ORDER as stepKey (stepKey)}
                      {@const st = stepStateMap[stepKey]}
                      <div
                        class="step-chip"
                        class:step-running={st.status === 'running'}
                        class:step-done={st.status === 'done'}
                        class:step-skipped={st.status === 'skipped'}
                        class:step-error={st.status === 'error'}
                        title={st.message || stepLabel(stepKey, $t)}
                      >
                        <Icon
                          name={st.status === 'done'
                            ? 'check-circle'
                            : st.status === 'error'
                              ? 'x-circle'
                              : st.status === 'running'
                                ? 'zap'
                                : 'circle'}
                          size={11}
                        />
                        <span>{stepLabel(stepKey, $t)}</span>
                        {#if st.elapsed_ms > 0}
                          <span class="step-ms mono tabular-nums">{formatDuration(st.elapsed_ms)}</span>
                        {/if}
                      </div>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if activeIntake}
                <div class="metrics-grid">
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="lock" size={12} />
                      <span>{$t('pipeline.intake.metrics.tlsTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <Badge
                        variant={activeIntake.tls_summary?.has_pinning ? 'warning' : 'success'}
                        size="xs"
                      >
                        {activeIntake.tls_summary?.has_pinning
                          ? $t('pipeline.intake.metrics.tlsPinningYes')
                          : $t('pipeline.intake.metrics.tlsPinningNo')}
                      </Badge>
                      {#if activeIntake.tls_summary?.has_mtls}
                        <Badge variant="purple" size="xs">{$t('pipeline.intake.metrics.tlsMtls')}</Badge>
                      {/if}
                    </div>
                    <div class="metric-sub mono tabular-nums">
                      {$t('pipeline.intake.metrics.tlsCerts', {
                        count: Number(activeIntake.tls_summary?.cert_count) || 0,
                      })} · {$t('pipeline.intake.metrics.tlsPins', {
                        count: Number(activeIntake.tls_summary?.pin_count) || 0,
                      })}
                    </div>
                  </div>

                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="shield" size={12} />
                      <span>{$t('pipeline.intake.metrics.deobfTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <span class="metric-big mono tabular-nums">
                        {$t('pipeline.intake.metrics.deobfScore', {
                          score: Number(activeIntake.deobf_summary?.risk_score) || 0,
                        })}
                      </span>
                      {#if activeIntake.deobf_summary?.hardening_level}
                        <Badge variant={riskVariant(activeIntake.deobf_summary?.risk_score)} size="xs">
                          {activeIntake.deobf_summary.hardening_level}
                        </Badge>
                      {/if}
                    </div>
                    <div class="metric-sub mono tabular-nums">
                      {$t('pipeline.intake.metrics.deobfAntiDebug', {
                        count: Number(activeIntake.deobf_summary?.anti_debug_count) || 0,
                      })} · {$t('pipeline.intake.metrics.deobfSo', {
                        count: Number(activeIntake.deobf_summary?.so_count) || 0,
                      })}
                    </div>
                  </div>

                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="code" size={12} />
                      <span>{$t('pipeline.intake.metrics.jadxTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <span class="metric-big mono tabular-nums">
                        {$t('pipeline.intake.metrics.jadxClasses', {
                          count: Number(activeIntake.jadx_jni_summary?.class_count) || 0,
                        })}
                      </span>
                      <Badge variant="info" size="xs" mono={true}>
                        {$t('pipeline.intake.metrics.jadxNative', {
                          count: Number(activeIntake.jadx_jni_summary?.total_native_methods) || 0,
                        })}
                      </Badge>
                    </div>
                    <div class="metric-sub mono tabular-nums">
                      {$t('pipeline.intake.metrics.jadxSplit', {
                        staticCount: Number(activeIntake.jadx_jni_summary?.static_count) || 0,
                        dynamicCount: Number(activeIntake.jadx_jni_summary?.dynamic_count) || 0,
                      })}
                    </div>
                  </div>

                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="cpu" size={12} />
                      <span>{$t('pipeline.intake.metrics.r2Title')}</span>
                    </div>
                    {#if activeIntake.r2_summary?.binary_name}
                      <div class="metric-value-row">
                        <span class="metric-big mono truncate">{activeIntake.r2_summary.binary_name}</span>
                        {#if activeIntake.r2_summary.arch}
                          <Badge variant="purple" size="xs" mono={true}>
                            {activeIntake.r2_summary.arch}
                          </Badge>
                        {/if}
                      </div>
                      <div class="metric-sub mono tabular-nums">
                        {$t('pipeline.intake.metrics.r2Exports', {
                          count: Number(activeIntake.r2_summary.export_count) || 0,
                        })} · {$t('pipeline.intake.metrics.r2Funcs', {
                          count: Number(activeIntake.r2_summary.function_count) || 0,
                        })}
                      </div>
                    {:else}
                      <div class="metric-sub">{$t('pipeline.intake.metrics.r2NoBinary')}</div>
                    {/if}
                  </div>

                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="pin" size={12} />
                      <span>{$t('pipeline.intake.metrics.recordedTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <Badge variant="success" size="xs" mono={true}>
                        {$t('pipeline.intake.metrics.recordedArtifacts', {
                          count: Number(activeIntake.artifacts_added) || 0,
                        })}
                      </Badge>
                      <Badge variant="neutral" size="xs" mono={true}>
                        {$t('pipeline.intake.metrics.recordedNotes', {
                          count: Number(activeIntake.notes_added) || 0,
                        })}
                      </Badge>
                    </div>
                    {#if activeIntake.extracted_so_path}
                      <div class="extracted-row">
                        <span
                          class="metric-sub mono truncate privacy-blur-target"
                          title={maskTooltipPath(activeIntake.extracted_so_path, $privacyConfig)}
                        >
                          {basename(activeIntake.extracted_so_path)}
                        </span>
                        <button
                          type="button"
                          class="mini-icon-btn"
                          title={$t('pipeline.intake.copyPathTooltip')}
                          on:click={() =>
                            copyTextWithFeedback(activeIntake.extracted_so_path, { maskPrivacy: true })}
                        >
                          <Icon name="copy" size={11} />
                        </button>
                      </div>
                    {/if}
                  </div>
                </div>
              {/if}
            </div>
          </details>
        </section>

        <!-- ZONE 3: 3 Focused Quick Entry Path Cards + Compact Recent Cases Strip -->
        <section class="launch-bottom-zone" data-tour="pipeline-dag">
          <div class="section-head-row">
            <h2 class="section-heading">{$t('pipeline.launch.quickPathsTitle')}</h2>
          </div>

          <div class="quick-paths-grid">
            {#each quickEntryPaths as path (path.id)}
              <button type="button" class="quick-path-card" on:click={path.onClick}>
                <div class="qp-top">
                  <span class="qp-stage mono tabular-nums">
                    <Icon name={path.icon} size={13} />
                    <span>{path.stageLabel}</span>
                  </span>
                  <span class="qp-arrow" aria-hidden="true">
                    <Icon name="arrow-right" size={13} />
                  </span>
                </div>

                <div class="qp-body">
                  <div class="qp-title">{path.title}</div>
                  <p class="qp-desc">{path.desc}</p>
                </div>

                {#if path.badge}
                  <div class="qp-foot">
                    <span class="qp-live-badge mono truncate">{path.badge}</span>
                  </div>
                {/if}
              </button>
            {/each}
          </div>

          <!-- Compact Recent Cases Strip (Top 4 Cases with 1-Click Switch) -->
          <div class="recent-cases-section">
            <div class="section-head-row">
              <h2 class="section-heading">{$t('pipeline.launch.recentCasesTitle')}</h2>
              <button
                type="button"
                class="quiet-link-btn"
                on:click={() => handleSelectHubPillar('cases')}
              >
                <span>{$t('pipeline.launch.viewAllCases')}</span>
                <Icon name="chevron-right" size={12} />
              </button>
            </div>

            {#if recentCases.length === 0}
              <div class="recent-empty-strip">
                <span class="recent-empty-text">{$t('pipeline.launch.recentCasesEmpty')}</span>
                <Button variant="secondary" size="xs" icon="plus" on:click={openNewCaseModal}>
                  {$t('pipeline.launch.newCaseBtn')}
                </Button>
              </div>
            {:else}
              <div class="recent-cases-grid">
                {#each recentCases as rc (rc.id)}
                  {@const rcSub = recentCaseSubtitle(rc, $privacyConfig)}
                  <button
                    type="button"
                    class="recent-case-card"
                    class:is-active={rc.isActive}
                    disabled={switchingCase}
                    on:click={() => handleSwitchCaseById(rc.id)}
                  >
                    <div class="rc-head">
                      <span class="rc-dot" class:is-active={rc.isActive} aria-hidden="true"></span>
                      <span class="rc-name truncate" title={rc.name}>{rc.name}</span>
                      {#if rc.isActive}
                        <span class="rc-active-tag">{$t('pipeline.launch.activeCaseTag')}</span>
                      {:else if rc.progress_pct !== null}
                        <span class="rc-pct mono tabular-nums">{rc.progress_pct}%</span>
                      {/if}
                    </div>
                    {#if rcSub}
                      <div class="rc-sub mono truncate privacy-blur-target" title={rcSub}>
                        {rcSub}
                      </div>
                    {/if}
                  </button>
                {/each}
              </div>
            {/if}
          </div>
        </section>
      </div>
    </div>

  <!-- ==================== Pillar 2: Packages (Direct Mount, Zero Extra Chrome) ==================== -->
  {:else if activePillar === 'packages'}
    <div class="pillar-scroll-flush">
      <PackageVaultPanel
        onBindAndIntake={handlePackageBindAndIntake}
        onLaunchSwarm={handlePackageLaunchSwarm}
      />
    </div>

  <!-- ==================== Pillar 3: Cases (Unified Case & Evidence Hub) ==================== -->
  {:else if activePillar === 'cases'}
    <div class="cases-stage">
      <DrilldownHeader
        trail={[$t('ia.stages.start.label'), $t('ia.pillars.cases.label')]}
        items={casesDeepTabs}
        active={resolvedCasesDeepView}
        ariaLabel={$t('ia.pillars.cases.label')}
        on:change={(e) => handleSelectCasesDeepView(e.detail.id)}
      />

      <div class="cases-body">
        {#if resolvedCasesDeepView === 'workspaces'}
          <WorkspaceHubPanel
            embedded={true}
            onOpenSwarm={(ws) => openAISwarmDrawer({ caseId: ws?.id || $activeRECase?.id || '' })}
            onOpenTerminal={handleWorkspaceOpenTerminal}
            onSelectOverview={() => handleSelectHubPillar('overview')}
          />
        {:else if resolvedCasesDeepView === 'workflows'}
          <div class="workflow-embed">
            <WorkflowStudio embedded={true} on:openSwarm={handleOpenSwarmFromWorkflow} />
          </div>
        {:else if resolvedCasesDeepView === 'harness'}
          <div class="cases-scroll">
            <REHarnessPanel embedded={true} />
          </div>
        {:else}
          <div class="notebook-embed">
            <Notebook embedded={true} />
          </div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<!-- ==================== New / Import Case Modal ==================== -->
{#if showNewCaseModal}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div class="modal-backdrop" role="presentation" on:click|self={closeNewCaseModal}>
    <div
      class="cap-card modal-panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-apk-modal-title"
    >
      <div class="modal-head">
        <div>
          <h2 id="new-apk-modal-title" class="modal-title">{$t('pipeline.modal.title')}</h2>
          <p class="section-desc">{$t('pipeline.modal.subtitle')}</p>
        </div>
        <button
          type="button"
          class="mini-icon-btn"
          on:click={closeNewCaseModal}
          aria-label={$t('pipeline.modal.cancelBtn')}
        >
          <Icon name="x" size={14} />
        </button>
      </div>

      <div class="form-stack">
        <div class="field-group">
          <label class="field-label" for="modal-apk-path">{$t('pipeline.modal.apkPathLabel')}</label>
          <div class="inline-action-row">
            <div class="flex-1">
              <PathPickerInput
                bind:value={newCaseForm.target_apk}
                mode="file"
                title={$t('pipeline.modal.pickTargetTitle')}
                exts={CASE_TARGET_EXTS}
                icon="box"
                size="sm"
                inputId="modal-apk-path"
                placeholder={$t('pipeline.modal.apkPathPlaceholder')}
                on:pick={handleNewCaseTargetPicked}
              />
            </div>
            <Button
              variant="secondary"
              size="sm"
              icon="search"
              loading={scanningNewApk}
              on:click={handleScanNewApk}
            >
              {$t('pipeline.modal.scanBtn')}
            </Button>
          </div>
          {#if newApkScanInfo}
            <div class="scan-chip mono tabular-nums">
              <Icon name="check-circle" size={12} />
              <span>
                {$t('pipeline.modal.scanMeta', {
                  dex: Number(newApkScanInfo.dex_count) || 0,
                  libs: Array.isArray(newApkScanInfo.native_libs)
                    ? newApkScanInfo.native_libs.length
                    : 0,
                  size: formatBytes(newApkScanInfo.file_size || 0),
                })}
              </span>
            </div>
          {/if}
        </div>

        <div class="two-col">
          <div class="field-group">
            <label class="field-label" for="modal-case-name">{$t('pipeline.modal.nameLabel')}</label>
            <input
              id="modal-case-name"
              type="text"
              class="cap-input"
              bind:value={newCaseForm.name}
              placeholder={$t('pipeline.modal.namePlaceholder')}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="modal-pkg-name">{$t('pipeline.modal.packageLabel')}</label>
            <input
              id="modal-pkg-name"
              type="text"
              class="cap-input mono"
              bind:value={newCaseForm.package_name}
              placeholder={$t('pipeline.modal.packagePlaceholder')}
            />
          </div>
        </div>

        <div class="two-col">
          <div class="field-group">
            <label class="field-label" for="modal-target-so">{$t('pipeline.modal.targetSoLabel')}</label>
            <PathPickerInput
              bind:value={newCaseForm.target_so}
              mode="file"
              title={$t('pipeline.modal.pickBinaryTitle')}
              exts={CASE_BINARY_EXTS}
              icon="cpu"
              size="sm"
              inputId="modal-target-so"
              placeholder={$t('pipeline.modal.targetSoPlaceholder')}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="modal-domain">{$t('pipeline.modal.domainLabel')}</label>
            <input
              id="modal-domain"
              type="text"
              class="cap-input mono"
              bind:value={newCaseForm.target_domain}
              placeholder={$t('pipeline.modal.domainPlaceholder')}
            />
          </div>
        </div>
      </div>

      <div class="modal-foot">
        <Button variant="ghost" size="sm" on:click={closeNewCaseModal}>
          {$t('pipeline.modal.cancelBtn')}
        </Button>
        <Button
          variant="primary"
          size="sm"
          icon="check"
          loading={savingNewCase}
          on:click={handleCreateNewCase}
        >
          {$t('pipeline.modal.saveBtn')}
        </Button>
      </div>
    </div>
  </div>
{/if}

<style>
  .pipeline-hub {
    display: flex;
    flex-direction: column;
    width: 100%;
    height: 100%;
    min-height: 0;
    overflow: hidden;
    background: var(--bg-app);
  }

  /* ==================== 3-Pillar Stage 01 Bar ==================== */
  .hub-bar {
    height: 36px;
    flex-shrink: 0;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    padding: 0 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    user-select: none;
  }

  .hub-bar-tabs {
    display: flex;
    align-items: center;
    min-width: 0;
    flex: 1;
    overflow-x: auto;
    scrollbar-width: none;
  }

  .hub-bar-tabs::-webkit-scrollbar {
    display: none;
  }

  .hub-bar-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  /* ==================== Scroll & Flush Pillar Containers ==================== */
  .hub-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  .launch-scroll {
    padding: 16px 20px 28px;
  }

  .launch-canvas {
    width: 100%;
    max-width: 1080px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .pillar-scroll-flush {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }

  /* ==================== Pillar 3: Cases Unified Stage ==================== */
  .cases-stage {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .cases-body {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .cases-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 16px 24px;
  }

  .notebook-embed {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .notebook-embed > :global(*) {
    flex: 1;
    min-height: 0;
  }

  .workflow-embed {
    flex: 1;
    min-height: 0;
    padding: 8px 10px 10px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .workflow-embed > :global(*) {
    flex: 1;
    min-height: 0;
  }

  /* ==================== ZONE 1: Calm Active Context Strip ==================== */
  .launch-context-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 7px 11px;
    border-radius: var(--radius-lg);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .context-left,
  .context-right {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .context-right {
    margin-left: auto;
  }

  .case-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .pill-k {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .case-select-wrap {
    min-width: 132px;
    max-width: 230px;
  }

  .ctx-divider {
    width: 1px;
    height: 15px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .bound-pkg-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    max-width: 240px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .bound-pkg-pill:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .bound-pkg-pill.is-empty {
    color: var(--text-faint);
    border-style: dashed;
    background: transparent;
  }

  .bound-pkg-pill.is-missing {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .bound-pkg-label {
    min-width: 0;
  }

  .bound-missing-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    transition: opacity var(--transition-fast);
  }

  .bound-missing-pill:hover {
    opacity: 0.88;
  }

  .locked-target-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    max-width: 220px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--status-success-border);
    background: var(--status-success-bg);
    color: var(--status-success);
    font-size: 11px;
    cursor: pointer;
  }

  .locked-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    flex-shrink: 0;
  }

  .locked-text {
    color: var(--text-primary);
    min-width: 0;
  }

  .platform-select-wrap {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  /* ==================== ZONE 2: Centered Mission Card ==================== */
  .mission-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    overflow: hidden;
  }

  .mission-card-body {
    padding: 14px 16px;
  }

  /* Quiet Collapsible APK Auto-Intake Disclosure */
  .intake-disclosure {
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
  }

  .intake-disclosure-summary {
    list-style: none;
    min-height: 34px;
    padding: 6px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    cursor: pointer;
    user-select: none;
    transition: background var(--transition-fast);
  }

  .intake-disclosure-summary::-webkit-details-marker {
    display: none;
  }

  .intake-disclosure-summary:hover {
    background: var(--bg-hover);
  }

  .intake-summary-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .intake-summary-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .intake-summary-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .intake-summary-hint {
    font-size: 11px;
    color: var(--text-faint);
    min-width: 0;
  }

  .intake-mini-pills {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }

  .mini-stat.is-ok {
    color: var(--status-success);
    font-weight: 600;
  }

  .intake-summary-chevron {
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    transition: transform var(--transition-fast);
    flex-shrink: 0;
  }

  .intake-disclosure[open] .intake-summary-chevron {
    transform: rotate(180deg);
  }

  .intake-disclosure-body {
    padding: 12px 14px 14px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .intake-form-grid {
    display: grid;
    grid-template-columns: 1.6fr 1fr;
    gap: 10px;
  }

  .field-wide {
    min-width: 0;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .intake-action-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .intake-options-row {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .intake-cta-group {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
  }

  .check-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .check-pill input[type='checkbox'] {
    accent-color: var(--accent);
    width: 13px;
    height: 13px;
    cursor: pointer;
  }

  .progress-panel {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .progress-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: var(--text-xs);
  }

  .progress-label {
    font-weight: 600;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .progress-msg {
    font-weight: 400;
    color: var(--text-muted);
    margin-left: 4px;
  }

  .progress-stats {
    color: var(--accent);
    font-weight: 600;
    flex-shrink: 0;
  }

  .progress-track {
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--status-success);
    transition: width 220ms ease;
  }

  .progress-fill.running {
    background: var(--accent);
  }

  .steps-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .step-chip {
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 10.5px;
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .step-chip.step-running {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .step-chip.step-done {
    border-color: var(--status-success-border);
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .step-chip.step-error {
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .step-chip.step-skipped {
    opacity: 0.6;
    border-style: dashed;
  }

  .step-ms {
    font-size: 10px;
    opacity: 0.85;
  }

  .metrics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 8px;
  }

  .metric-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .metric-head {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .metric-value-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .metric-big {
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--text-primary);
  }

  .metric-sub {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .extracted-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  /* ==================== ZONE 3: Quick Entry Paths + Recent Cases ==================== */
  .launch-bottom-zone {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .section-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .section-heading {
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-faint);
  }

  .quick-paths-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
  }

  .quick-path-card {
    text-align: left;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
    padding: 14px 15px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast);
  }

  .quick-path-card:hover {
    border-color: var(--accent-border);
    background: var(--bg-elevated);
  }

  .qp-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .qp-stage {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 600;
    color: var(--accent);
  }

  .qp-arrow {
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    transition: transform var(--transition-fast), color var(--transition-fast);
  }

  .quick-path-card:hover .qp-arrow {
    color: var(--accent);
    transform: translateX(2px);
  }

  .qp-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .qp-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .qp-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.48;
  }

  .qp-foot {
    margin-top: auto;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .qp-live-badge {
    display: inline-flex;
    align-items: center;
    height: 19px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: 10.5px;
    max-width: 100%;
  }

  /* Compact Recent Cases Strip */
  .recent-cases-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 4px;
  }

  .quiet-link-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 2px;
    cursor: pointer;
    padding: 0;
    transition: color var(--transition-fast);
  }

  .quiet-link-btn:hover {
    color: var(--accent);
  }

  .recent-empty-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-default);
    background: var(--bg-surface);
  }

  .recent-empty-text {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .recent-cases-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .recent-case-card {
    text-align: left;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast);
  }

  .recent-case-card:hover:not(:disabled) {
    border-color: var(--border-strong);
    background: var(--bg-elevated);
  }

  .recent-case-card.is-active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .recent-case-card:disabled {
    opacity: 0.6;
    cursor: wait;
  }

  .rc-head {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .rc-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--border-strong);
    flex-shrink: 0;
  }

  .rc-dot.is-active {
    background: var(--accent);
  }

  .rc-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .rc-active-tag {
    font-size: 10px;
    font-weight: 600;
    color: var(--accent);
    flex-shrink: 0;
  }

  .rc-pct {
    font-size: 10.5px;
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .rc-sub {
    font-size: 10.5px;
    color: var(--text-muted);
    padding-left: 12px;
  }

  /* ==================== Shared Modal & Utility Styles ==================== */
  .section-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 11px;
  }

  .two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .inline-action-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .flex-1 {
    flex: 1;
    min-width: 0;
  }

  .mini-icon-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .mini-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(0, 0, 0, 0.56);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-panel {
    width: 100%;
    max-width: 560px;
    padding: 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
  }

  .modal-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .modal-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    margin-bottom: 2px;
  }

  .modal-foot {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .scan-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: 11px;
    width: fit-content;
  }

  @media (max-width: 920px) {
    .quick-paths-grid {
      grid-template-columns: 1fr;
    }

    .recent-cases-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .intake-form-grid,
    .two-col {
      grid-template-columns: 1fr;
    }
  }
</style>
