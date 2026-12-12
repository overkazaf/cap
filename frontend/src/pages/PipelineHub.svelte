<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/pipeline.js'
  import '../lib/locales/pkgVault.js'
  import '../lib/locales/copilot.js'
  import '../lib/locales/breakthrough.js'
  import '../lib/locales/platform.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import {
    TARGET_PLATFORMS,
    activeTargetPlatform,
    setActiveTargetPlatform,
    syncPlatformForWorkspace,
  } from '../lib/platformWorkflow.js'
  import { MOD_LABEL } from '../lib/shortcuts.js'
  import {
    pipelineSnapshot,
    pipelineIntakeRunning,
    pipelineProgressEvents,
    pipelineProgressPercent,
    promotePrefill,
    parityPrefill,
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
  import { promptGoalAfterAPKImport, openAISwarmDrawer, openAICopilot } from '../lib/aiAgentState.js'
  import { copilotRunning } from '../lib/copilotState.js'
  import { reHarnessRunning } from '../lib/reHarnessState.js'
  import { navigate } from '../lib/navigation.js'
  import {
    workspacesList,
    activeWorkspace,
    refreshWorkspaces,
    switchWorkspace,
    workspaceTerminalUseCwd,
  } from '../lib/workspaceState.js'
  import { pkgVaultItems, refreshPackages } from '../lib/pkgVaultState.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath, maskPathsInText } from '../lib/privacyState.js'
  import {
    BREAKTHROUGH_SCENARIOS,
    breakthroughDossier,
    openBreakthroughDiscover,
    openBreakthroughForFlow,
    advanceToStaticWorkspace,
    advanceToDynamicDebug,
    advanceTo3DBlackboard,
    advanceToSwarmAutomation,
  } from '../lib/breakthroughState.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatBytes, formatDuration, formatTime } from '../lib/format.js'
  import { registerCommands } from '../lib/commandPalette.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import REHarnessPanel from '../components/REHarnessPanel.svelte'
  import WorkspaceHubPanel from '../components/WorkspaceHubPanel.svelte'
  import PackageVaultPanel from '../components/PackageVaultPanel.svelte'
  import PlatformPipelineCard from '../components/PlatformPipelineCard.svelte'
  import OneShotLaunchCard from '../components/OneShotLaunchCard.svelte'
  import MarketplacePanel from '../components/MarketplacePanel.svelte'
  import Notebook from './Notebook.svelte'

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let oneShotCardRef = null

  // Overview 3-Zone UI state
  let missionMode = 'oneshot' // 'oneshot' | 'breakthrough'
  let showPlatformGuide = false
  let intakeExpanded = false
  let prevIntakeRunning = false
  let lastSyncedPlatformWorkspaceId = null

  const QUICK_BT_SCENARIOS = BREAKTHROUGH_SCENARIOS.slice(0, 3)
  let btHubGoal = ''

  $: lockedBreakthroughDossier =
    $breakthroughDossier?.flow_id &&
    (!$activeRECase?.id ||
      !$breakthroughDossier.case_id ||
      $breakthroughDossier.case_id === $activeRECase.id ||
      $breakthroughDossier.case_id === 'default')
      ? $breakthroughDossier
      : null

  $: lockedBreakthroughSignCount = Array.isArray(lockedBreakthroughDossier?.params)
    ? lockedBreakthroughDossier.params.filter((p) => p?.category === 'signature').length
    : 0

  $: lockedBreakthroughUrl = lockedBreakthroughDossier
    ? maskPathsInText(
        lockedBreakthroughDossier.url ||
          `${lockedBreakthroughDossier.host || ''}${lockedBreakthroughDossier.path || ''}`,
        $privacyConfig
      )
    : ''

  $: lockedBreakthroughPillText = lockedBreakthroughDossier
    ? `${String(lockedBreakthroughDossier.method || 'GET').toUpperCase()} ${maskPathsInText(
        lockedBreakthroughDossier.path ||
          lockedBreakthroughDossier.url ||
          lockedBreakthroughDossier.host ||
          '',
        $privacyConfig
      )}`
    : ''

  $: lockedBreakthroughOracle = lockedBreakthroughDossier?.response_analysis?.success_oracle
    ? maskPathsInText(lockedBreakthroughDossier.response_analysis.success_oracle, $privacyConfig)
    : ''

  $: effectivePlatformWorkspaceId = String($activeWorkspace?.id || '').trim()
  $: if (effectivePlatformWorkspaceId !== lastSyncedPlatformWorkspaceId) {
    lastSyncedPlatformWorkspaceId = effectivePlatformWorkspaceId
    syncPlatformForWorkspace(effectivePlatformWorkspaceId)
  }

  $: if ($pipelineIntakeRunning && !prevIntakeRunning) {
    intakeExpanded = true
  }
  $: prevIntakeRunning = $pipelineIntakeRunning

  function handleSelectOverviewPlatform(platformId) {
    setActiveTargetPlatform(platformId, effectivePlatformWorkspaceId)
  }

  function handleBtHubDiscover() {
    openBreakthroughDiscover(btHubGoal, { autoRun: true })
  }

  function handleBtHubScenario(sc) {
    const prompt = translate(sc.promptKey)
    btHubGoal = prompt
    openBreakthroughDiscover(prompt, { autoRun: true })
  }

  function handleBtHubKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleBtHubDiscover()
    }
  }

  const INTAKE_STEP_ORDER = [
    'inspect_apk',
    'tls_scan',
    'deobf_scan',
    'jadx_jni',
    'r2_analyze',
    'record_case',
  ]

  const FALLBACK_STAGES = [
    { id: 'stage-1-intake', order: 1, target_page: 'capture-hub', target_sub_tab: 'capture', status: 'ready', artifact_count: 0, note_count: 0 },
    { id: 'stage-2-traffic', order: 2, target_page: 'capture-hub', target_sub_tab: 'flows', status: 'pending', artifact_count: 0, note_count: 0 },
    { id: 'stage-3-reverse', order: 3, target_page: 'reverse-hub', target_sub_tab: 're-static', status: 'pending', artifact_count: 0, note_count: 0 },
    { id: 'stage-4-emulate', order: 4, target_page: 'reverse-hub', target_sub_tab: 're-emulate', status: 'pending', artifact_count: 0, note_count: 0 },
    { id: 'stage-5-gateway', order: 5, target_page: 'publish-hub', target_sub_tab: 'gateway', status: 'pending', artifact_count: 0, note_count: 0 },
  ]

  const PROMOTE_ENGINES = ['python', 'node', 'shell', 'unidbg', 'qiling', 'http']

  const STARTER_CODE = {
    python: `import hashlib, json, sys

req = json.load(sys.stdin)
q = req.get("query") or {}
canonical = "&".join(f"{k}={q[k]}" for k in sorted(q.keys()))
ts = str(req.get("timestamp") or "")
sig = hashlib.sha256(f"{canonical}|{ts}".encode()).hexdigest()

json.dump({
    "sign": sig,
    "headers": {"X-Cap-Sig": sig}
}, sys.stdout)
`,
    node: `const crypto = require('crypto');
const fs = require('fs');

const req = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
const q = req.query || {};
const canonical = Object.keys(q).sort().map((k) => \`\${k}=\${q[k]}\`).join('&');
const sig = crypto.createHash('sha256').update(\`\${canonical}|\${req.timestamp || ''}\`).digest('hex');

process.stdout.write(JSON.stringify({
  sign: sig,
  headers: { 'X-Cap-Sig': sig }
}));
`,
    shell: `#!/bin/sh
INPUT=$(cat)
SIG=$(printf "%s" "$INPUT" | shasum -a 256 | awk '{print $1}')
printf '{"sign":"%s"}\n' "$SIG"
`,
    unidbg: `// Unidbg Signer Harness (stdin JSON -> stdout {"sign":"..."})
// Place your reproduced native call here.
`,
    qiling: `# Qiling Signer Harness (stdin JSON -> stdout {"sign":"..."})
import json, sys

req = json.load(sys.stdin)
json.dump({"sign": "qiling-sig"}, sys.stdout)
`,
  }

  // Lifecycle guards
  let destroyed = false
  let unsubs = []
  let unregisterCmds = null

  // Topbar / global controls
  let switchingCase = false
  let switchingMode = false
  let refreshing = false
  let healthInfo = null

  // Intake Runner state
  let intakeApkPath = ''
  let intakeTargetSo = ''
  let skipJadx = false
  let skipR2 = false
  let autoRecordFindings = true
  let cancellingIntake = false
  let localIntakeResult = null
  let lastSyncedCaseId = ''

  // Parity Verifier state
  let flows = []
  let loadingFlows = false
  let signers = []
  let parityFlowId = ''
  let flowQuickFields = []
  let parityField = 'X-Sign'
  let parityExpected = ''
  let paritySource = 'direct' // 'direct' | 'signer'
  let parityCandidate = ''
  let paritySignerId = ''
  let parityPayloadJson = '{\n  "query": {},\n  "headers": {}\n}'
  let parityCaseInsensitive = false
  let verifyingParity = false
  let localParityResult = null

  // Promote to Gateway Signer state
  let promoteName = ''
  let promoteEngine = 'python'
  let promoteCode = STARTER_CODE.python
  let promoteCommand = ''
  let promoteEndpointUrl = ''
  let promoteTimeoutSec = 15
  let promotePoolSize = 2
  let promoteBindFlowId = ''
  let promoteRouteSlug = ''
  let promoteRouteName = ''
  let promoteTargetHeader = 'X-Cap-Sig'
  let promoteRequireProxy = false
  let promoteRequireDevice = false
  let promoting = false
  let promoteResult = null
  let consumedPrefillSeq = 0
  let consumedParityPrefillSeq = 0
  let showPrefillBanner = false

  // New / Import APK modal state
  let showNewCaseModal = false
  let newCaseForm = emptyCaseForm()
  let scanningNewApk = false
  let newApkScanInfo = null
  let savingNewCase = false
  let modalApkInputEl = null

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

  // ==================== Reactive Derivations ====================
  $: activeTab = $pipelineHubTab || 'overview'
  $: snap = $pipelineSnapshot
  $: entryMode = snap?.entry_mode === 'live-device' ? 'live-device' : 'apk-only'
  $: displayStages = buildDisplayStages(snap, entryMode)
  $: activeIntake = localIntakeResult || snap?.last_intake || null
  $: effectiveIntakeApkPath = String(
    intakeApkPath ||
      $activeRECase?.target_apk ||
      snap?.target_apk ||
      activeIntake?.apk_info?.apk_path ||
      activeIntake?.apk_info?.file_name ||
      ''
  ).trim()
  $: effectiveIntakeSoName = basename(
    intakeTargetSo ||
      $activeRECase?.target_so ||
      snap?.target_so ||
      activeIntake?.r2_summary?.binary_name ||
      activeIntake?.extracted_so_path ||
      ''
  )
  $: activeParity = localParityResult || snap?.last_parity || null
  $: recommendations = (Array.isArray(snap?.recommendations) && snap.recommendations.length > 0)
    ? snap.recommendations
    : (Array.isArray(activeIntake?.recommendations) ? activeIntake.recommendations : [])
  $: healthSummary = summarizeHealth(healthInfo)
  $: stepStateMap = buildStepStateMap($pipelineProgressEvents, activeIntake?.stages)
  $: latestProgress = $pipelineProgressEvents.length > 0
    ? $pipelineProgressEvents[$pipelineProgressEvents.length - 1]
    : null
  $: hasParityIndicator = Boolean(activeParity?.matched || snap?.promoted_route_slug || snap?.promoted_signer_id)
  $: firstDiffOffset = activeParity && !activeParity.matched
    ? findFirstDiffIndex(activeParity.expected_value, activeParity.actual_value)
    : -1

  // Sync intake inputs when active case changes
  $: {
    const cid = $activeRECase?.id || ''
    if (cid !== lastSyncedCaseId) {
      lastSyncedCaseId = cid
      intakeApkPath = $activeRECase?.target_apk || ''
      intakeTargetSo = $activeRECase?.target_so || ''
      localIntakeResult = null
      localParityResult = null
      promoteResult = null
      if (cid) {
        refreshPipelineSnapshot(cid)
      }
    } else if (!intakeApkPath && $activeRECase?.target_apk) {
      intakeApkPath = $activeRECase.target_apk
    }
  }

  // Consume promote prefill from RELab Emulate or other workspaces
  $: if ($promotePrefill && $promotePrefill.seq > consumedPrefillSeq) {
    consumedPrefillSeq = $promotePrefill.seq
    const p = $promotePrefill
    if (p.signer_name) promoteName = p.signer_name
    if (PROMOTE_ENGINES.includes(p.engine)) promoteEngine = p.engine
    if (p.script_code) promoteCode = p.script_code
    if (p.command) promoteCommand = p.command
    if (p.endpoint_url) promoteEndpointUrl = p.endpoint_url
    if (p.timeout_sec) promoteTimeoutSec = p.timeout_sec
    if (p.pool_size) promotePoolSize = p.pool_size
    if (p.bind_flow_id) promoteBindFlowId = p.bind_flow_id
    if (p.route_slug) promoteRouteSlug = p.route_slug
    if (p.route_name) promoteRouteName = p.route_name
    if (p.target_header) promoteTargetHeader = p.target_header
    promoteRequireProxy = Boolean(p.require_proxy)
    promoteRequireDevice = Boolean(p.require_device)
    showPrefillBanner = true
  }

  // Consume parity flow prefill from Flows Inspector 1-click Parity Check or Demo Sandbox
  $: if ($parityPrefill && $parityPrefill.seq > consumedParityPrefillSeq) {
    consumedParityPrefillSeq = $parityPrefill.seq
    const pf = $parityPrefill
    const field = pf.expected_field || pf.field_name
    const expected = pf.expected_value || pf.expected_sig
    const candidate = pf.candidate_value || pf.candidate_sig
    if (field) parityField = field
    if (expected) parityExpected = expected
    if (candidate) {
      paritySource = 'direct'
      parityCandidate = candidate
    }
    if (pf.flow_id) {
      loadParityFlowDetail(pf.flow_id)
    }
  }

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
            pipelineHubTab.set('overview')
            missionMode = 'oneshot'
            void tick().then(() => oneShotCardRef?.focusGoal?.())
          },
        },
        {
          id: 'pipeline.tab-overview',
          label: _t('pipeline.commands.tabOverview'),
          category: _t('pipeline.commands.category'),
          icon: 'layers',
          keywords: 'pipeline dag overview stages',
          run: () => pipelineHubTab.set('overview'),
        },
        {
          id: 'pipeline.tab-packages',
          label: _t('pipeline.commands.tabPackages'),
          category: _t('pipeline.commands.category'),
          icon: 'box',
          keywords: 'apk ipa package vault download pull manage 应用包 包管理 下载 分类',
          run: () => {
            navigate('pipeline')
            pipelineHubTab.set('packages')
          },
        },
        {
          id: 'pipeline.tab-parity',
          label: _t('pipeline.commands.tabParity'),
          category: _t('pipeline.commands.category'),
          icon: 'shield-check',
          keywords: 'parity verify signature promote gateway signer',
          run: () => pipelineHubTab.set('parity'),
        },
        {
          id: 'pipeline.tab-notebook',
          label: _t('pipeline.commands.tabNotebook'),
          category: _t('pipeline.commands.category'),
          icon: 'bookmark',
          keywords: 'notebook cases artifacts notes',
          run: () => pipelineHubTab.set('notebook'),
        },
        {
          id: 'pipeline.tab-harness',
          label: _t('pipeline.commands.tabHarness'),
          category: _t('pipeline.commands.category'),
          icon: 'columns',
          keywords: 'harness multi model compare writeup arxiv consensus',
          run: () => pipelineHubTab.set('harness'),
        },
        {
          id: 'pipeline.tab-marketplace',
          label: _t('pipeline.commands.tabMarketplace'),
          category: _t('pipeline.commands.category'),
          icon: 'box',
          keywords: 'marketplace cases showcase deliverables preview 案例 市场 预览',
          run: () => pipelineHubTab.set('marketplace'),
        },
        {
          id: 'pipeline.run-intake',
          label: _t('pipeline.commands.runIntake'),
          category: _t('pipeline.commands.category'),
          icon: 'zap',
          keywords: 'apk intake scan auto',
          run: () => {
            pipelineHubTab.set('overview')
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
  function buildDisplayStages(snapshot, mode) {
    const raw = Array.isArray(snapshot?.stages) && snapshot.stages.length > 0
      ? [...snapshot.stages].sort((a, b) => (Number(a?.order) || 0) - (Number(b?.order) || 0))
      : FALLBACK_STAGES.map((s) => ({
          ...s,
          status: mode === 'apk-only' && s.id === 'stage-2-traffic' ? 'skipped' : s.status,
        }))
    return raw
  }

  function buildStepStateMap(liveEvents, resultStages) {
    const map = {}
    for (const step of INTAKE_STEP_ORDER) {
      map[step] = { status: 'pending', message: '', elapsed_ms: 0 }
    }
    const source = Array.isArray(liveEvents) && liveEvents.length > 0
      ? liveEvents
      : (Array.isArray(resultStages) ? resultStages : [])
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
    const list = []
    if (Array.isArray(tools) && tools.length > 0) {
      for (const item of tools) {
        totalCount += 1
        const ok = Boolean(item?.ready || item?.available || item?.ok)
        if (ok) readyCount += 1
        list.push({ name: item?.name || 'tool', ready: ok })
      }
    } else if (tools && typeof tools === 'object' && Object.keys(tools).length > 0) {
      for (const [k, v] of Object.entries(tools)) {
        totalCount += 1
        const ok = typeof v === 'boolean' ? v : Boolean(v?.ready || v?.available || v?.ok)
        if (ok) readyCount += 1
        list.push({ name: k, ready: ok })
      }
    } else {
      const readinessFields = [
        ['notes', 'notes_ready'],
        ['gateway', 'gateway_ready'],
        ['retools', 'retools_ready'],
        ['flow_lookup', 'flow_lookup_ready'],
      ]
      for (const [label, key] of readinessFields) {
        if (typeof info[key] === 'boolean') {
          totalCount += 1
          if (info[key]) readyCount += 1
          list.push({ name: label, ready: info[key] })
        }
      }
    }
    return {
      ready: Boolean(info.ready),
      readyCount,
      totalCount,
      list,
    }
  }

  function stageIcon(stage) {
    switch (stage?.id || stage?.target_page) {
      case 'stage-1-intake':
      case 'stage-intake':
        return 'radar'
      case 'stage-2-traffic':
      case 'stage-traffic':
      case 'capture-hub':
        return 'activity'
      case 'stage-3-reverse':
      case 'stage-reverse':
      case 'reverse-hub':
        return 'file-code'
      case 'stage-4-emulate':
      case 'stage-emulate':
        return 'cpu'
      case 'stage-5-gateway':
      case 'stage-gateway':
      case 'publish-hub':
        return 'globe'
      default:
        return 'layers'
    }
  }

  function stageStatusLabel(status, _t) {
    const key = `pipeline.status.${status || 'pending'}`
    const val = _t(key)
    return val === key ? String(status || 'pending') : val
  }

  function stageTitle(stage, curLocale, _t) {
    const isZh = curLocale === 'zh-CN'
    const fromSnap = isZh ? stage?.title_zh : stage?.title_en
    if (fromSnap && String(fromSnap).trim()) return fromSnap
    return _t(`pipeline.dag.stages.${stage?.id}.title`)
  }

  function stageSummary(stage, curLocale, _t) {
    const isZh = curLocale === 'zh-CN'
    const fromSnap = isZh ? stage?.summary_zh : stage?.summary_en
    if (fromSnap && String(fromSnap).trim()) return fromSnap
    return _t(`pipeline.dag.stages.${stage?.id}.summary`)
  }

  function recTitle(rec, curLocale) {
    return (curLocale === 'zh-CN' ? rec?.title_zh : rec?.title_en) || rec?.title_en || rec?.title_zh || ''
  }

  function recDetail(rec, curLocale) {
    return (curLocale === 'zh-CN' ? rec?.detail_zh : rec?.detail_en) || rec?.detail_en || rec?.detail_zh || ''
  }

  function severityLabel(sev, _t) {
    const k = `pipeline.recommendations.severity.${sev || 'info'}`
    const val = _t(k)
    return val === k ? String(sev || 'info') : val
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

  function findFirstDiffIndex(a, b) {
    const sa = String(a ?? '')
    const sb = String(b ?? '')
    const minLen = Math.min(sa.length, sb.length)
    for (let i = 0; i < minLen; i++) {
      if (sa[i] !== sb[i]) return i
    }
    return sa.length !== sb.length ? minLen : -1
  }

  function basename(p) {
    const s = String(p || '').trim()
    if (!s) return ''
    const parts = s.split(/[\\/]/)
    return parts[parts.length - 1] || s
  }

  function deriveSlugFromFlow(flow) {
    if (!flow) return ''
    let raw = String(flow.path || '').trim()
    if (!raw && flow.url) {
      try {
        raw = new URL(flow.url).pathname || ''
      } catch (_) {
        raw = ''
      }
    }
    const clean = raw
      .replace(/^\/+|\/+$/g, '')
      .replace(/\//g, '-')
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^[-._]+|[-._]+$/g, '')
    return clean || 'api-route'
  }

  function flowLabel(f) {
    const method = String(f?.method || 'GET').toUpperCase()
    const code = f?.status ?? f?.status_code
    const status = code ? ` [${code}]` : ''
    let target = String(f?.url || `${f?.host || ''}${f?.path || ''}`)
    if (target.length > 72) target = `${target.slice(0, 71)}…`
    return `${method}${status} ${target}`
  }

  // ==================== Backend Actions ====================
  async function loadAllData() {
    refreshing = true
    try {
      const { activeCase } = await refreshRECases()
      const cid = activeCase?.id || ''
      await Promise.all([
        refreshPipelineSnapshot(cid),
        refreshWorkspaces().catch(() => {}),
        refreshPackages().catch(() => {}),
        loadHealth(),
        loadFlowsAndSigners(),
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

  async function loadFlowsAndSigners() {
    const a = api()
    if (!a) return
    loadingFlows = true
    try {
      const [flowRes, signerRes] = await Promise.all([
        a.GetFlows ? a.GetFlows('', '', '', 50).catch(() => []) : Promise.resolve([]),
        a.ListGatewaySigners ? a.ListGatewaySigners().catch(() => []) : Promise.resolve([]),
      ])
      if (destroyed) return
      flows = Array.isArray(flowRes) ? flowRes : []
      signers = Array.isArray(signerRes) ? signerRes : []
    } finally {
      if (!destroyed) loadingFlows = false
    }
  }

  async function handleCaseChange(event) {
    const id = event?.currentTarget?.value || ''
    if (!id || switchingCase) return
    switchingCase = true
    try {
      await selectRECase(id)
      await refreshPipelineSnapshot(id)
    } catch (e) {
      if (!destroyed) {
        toast.error(String(e?.message || e))
      }
    } finally {
      if (!destroyed) switchingCase = false
    }
  }

  async function handleSetEntryMode(mode) {
    if (switchingMode || mode === entryMode) return
    const a = api()
    if (!a?.SetPipelineEntryMode) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }
    switchingMode = true
    try {
      const cid = $activeRECase?.id || snap?.case_id || ''
      const updated = await a.SetPipelineEntryMode(cid, mode)
      if (!destroyed && updated && typeof updated === 'object') {
        pipelineSnapshot.set(updated)
        const modeLabel = mode === 'apk-only'
          ? translate('pipeline.topbar.modeApkOnly')
          : translate('pipeline.topbar.modeLiveDevice')
        toast.info(translate('pipeline.toast.modeSwitched', { mode: modeLabel }))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.modeSwitchFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) switchingMode = false
    }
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
        toast.success(translate('pipeline.toast.intakeCompleted', { artifacts: Number(res?.artifacts_added) || 0 }))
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

  async function handleSelectParityFlow(event) {
    const selectedId = event?.currentTarget?.value || ''
    await loadParityFlowDetail(selectedId)
  }

  async function loadParityFlowDetail(selectedId) {
    parityFlowId = String(selectedId || '').trim()
    flowQuickFields = []
    if (!parityFlowId) return
    const a = api()
    if (!a?.GetFlowDetail) return
    try {
      const detail = await a.GetFlowDetail(parityFlowId)
      if (destroyed || !detail) return
      if (!flows.some((fl) => fl?.id === parityFlowId)) {
        flows = [
          {
            id: parityFlowId,
            method: detail.method || 'HTTP',
            host: detail.host || '',
            path: detail.path || detail.url || '',
            status: detail.status || 0,
          },
          ...flows,
        ]
      }
      const candidates = []
      const reqHeaders = detail.request_headers || detail.req_headers || detail.request?.headers || {}
      if (reqHeaders && typeof reqHeaders === 'object') {
        for (const [k, rawVal] of Object.entries(reqHeaders)) {
          const val = Array.isArray(rawVal) ? rawVal[0] : String(rawVal ?? '')
          if (!val) continue
          const lower = k.toLowerCase()
          const isSigLike = lower.includes('sign') || lower.includes('sig') || lower.includes('token') || lower.includes('gorgon') || lower.includes('argus') || lower.includes('ladon') || lower.includes('auth') || lower.includes('hash')
          candidates.push({ field: k, value: val, priority: isSigLike ? 0 : 1 })
        }
      }
      if (detail.url) {
        try {
          const u = new URL(detail.url)
          u.searchParams.forEach((v, k) => {
            if (!v) return
            const lower = k.toLowerCase()
            const isSigLike = lower.includes('sign') || lower.includes('sig') || lower.includes('token') || lower.includes('hash')
            candidates.push({ field: k, value: v, priority: isSigLike ? 0 : 2 })
          })
        } catch (_) {}
      }
      candidates.sort((aItem, bItem) => aItem.priority - bItem.priority)
      flowQuickFields = candidates.slice(0, 10)
      if (candidates.length > 0 && candidates[0].priority === 0) {
        parityField = candidates[0].field
        parityExpected = candidates[0].value
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pipeline.errors.flowDetailFailed', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    }
  }

  function applyQuickField(item) {
    parityField = item.field
    parityExpected = item.value
  }

  async function handleVerifyParity() {
    if (verifyingParity) return
    const expected = String(parityExpected || '').trim()
    const candidate = String(parityCandidate || '').trim()
    const signerId = paritySource === 'signer' ? String(paritySignerId || '').trim() : ''

    if (!expected || (!candidate && !signerId)) {
      toast.warning(translate('pipeline.errors.parityInputsRequired'))
      return
    }

    let testPayload = {}
    if (paritySource === 'signer' && parityPayloadJson.trim()) {
      try {
        const parsed = JSON.parse(parityPayloadJson)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          toast.warning(translate('pipeline.errors.invalidPayloadJson'))
          return
        }
        testPayload = parsed
      } catch (_) {
        toast.warning(translate('pipeline.errors.invalidPayloadJson'))
        return
      }
    }

    const a = api()
    if (!a?.VerifySignatureParity) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }

    verifyingParity = true
    try {
      const req = {
        case_id: $activeRECase?.id || snap?.case_id || '',
        flow_id: parityFlowId,
        expected_field: String(parityField || '').trim(),
        expected_value: expected,
        candidate_value: paritySource === 'direct' ? candidate : '',
        signer_id: signerId,
        test_payload: testPayload,
        case_insensitive: Boolean(parityCaseInsensitive),
      }
      const res = await a.VerifySignatureParity(req)
      if (destroyed) return
      localParityResult = res
      await refreshPipelineSnapshot($activeRECase?.id || snap?.case_id || '')
      if (res?.matched) {
        toast.success(translate('pipeline.toast.parityMatched'))
      } else {
        toast.warning(translate('pipeline.toast.parityMismatch'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.parityFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) verifyingParity = false
    }
  }

  function handleBindFlowChange(event) {
    promoteBindFlowId = event?.currentTarget?.value || ''
    if (!promoteBindFlowId) return
    const flow = flows.find((f) => f.id === promoteBindFlowId)
    if (flow) {
      if (!promoteRouteSlug.trim()) {
        promoteRouteSlug = deriveSlugFromFlow(flow)
      }
      if (!promoteRouteName.trim()) {
        promoteRouteName = `${String(flow.method || 'GET').toUpperCase()} ${flow.path || '/'}`
      }
    }
  }

  function handleInsertStarter() {
    if (STARTER_CODE[promoteEngine]) {
      promoteCode = STARTER_CODE[promoteEngine]
    }
  }

  async function handlePromoteSigner() {
    if (promoting) return
    const signerName = String(promoteName || '').trim()
    if (!signerName) {
      toast.warning(translate('pipeline.errors.promoteNameRequired'))
      return
    }
    const hasCode = Boolean(String(promoteCode || '').trim())
    const hasCmd = Boolean(String(promoteCommand || '').trim())
    const hasUrl = Boolean(String(promoteEndpointUrl || '').trim())
    if (!hasCode && !hasCmd && !hasUrl) {
      toast.warning(translate('pipeline.errors.promoteCodeRequired'))
      return
    }

    const a = api()
    if (!a?.PromoteToGatewaySigner) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }

    promoting = true
    try {
      const req = {
        case_id: $activeRECase?.id || snap?.case_id || $promotePrefill?.case_id || '',
        signer_name: signerName,
        engine: promoteEngine,
        script_code: promoteEngine === 'http' ? '' : promoteCode,
        command: String(promoteCommand || '').trim(),
        endpoint_url: promoteEngine === 'http' ? String(promoteEndpointUrl || '').trim() : '',
        timeout_sec: Math.max(1, Number(promoteTimeoutSec) || 15),
        pool_size: Math.max(1, Number(promotePoolSize) || 2),
        bind_flow_id: String(promoteBindFlowId || '').trim(),
        route_slug: String(promoteRouteSlug || '').trim(),
        route_name: String(promoteRouteName || '').trim(),
        target_header: String(promoteTargetHeader || 'X-Cap-Sig').trim(),
        require_proxy: Boolean(promoteRequireProxy),
        require_device: Boolean(promoteRequireDevice),
      }
      const res = await a.PromoteToGatewaySigner(req)
      if (destroyed) return
      promoteResult = res
      showPrefillBanner = false
      await Promise.all([
        refreshRECases(),
        refreshPipelineSnapshot($activeRECase?.id || snap?.case_id || ''),
        loadFlowsAndSigners(),
      ])
      if (res?.bound && res?.endpoint_path) {
        toast.success(translate('pipeline.toast.promotedRoute', { name: res.signer_name || signerName, endpoint: res.endpoint_path }))
      } else {
        toast.success(translate('pipeline.toast.promotedSigner', { name: res?.signer_name || signerName }))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.promoteFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) promoting = false
    }
  }

  // ==================== New / Import APK Case Modal ====================
  async function openNewCaseModal() {
    newCaseForm = emptyCaseForm()
    newApkScanInfo = null
    showNewCaseModal = true
    await tick()
    modalApkInputEl?.focus?.()
  }

  function closeNewCaseModal() {
    showNewCaseModal = false
    scanningNewApk = false
  }

  async function handleScanNewApk() {
    const apkPath = String(newCaseForm.target_apk || '').trim()
    if (!apkPath) {
      toast.warning(translate('pipeline.errors.apkPathRequired'))
      modalApkInputEl?.focus?.()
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
      toast.success(translate('pipeline.toast.apkScanned', { libs: libs.length, dex: Number(info?.dex_count) || 0 }))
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
      await refreshRECases()
      await refreshPipelineSnapshot(saved?.id || '')
      if (!destroyed) {
        intakeApkPath = saved?.target_apk || newCaseForm.target_apk || ''
        intakeTargetSo = saved?.target_so || newCaseForm.target_so || ''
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

  async function handlePickNewCaseTarget() {
    const a = api()
    try {
      let picked = ''
      if (typeof a?.OpenFileDialog === 'function') {
        picked = String(
          (await a.OpenFileDialog(translate('pipeline.modal.pickTargetTitle'), [
            '*.apk',
            '*.xapk',
            '*.apks',
            '*.ipa',
            '*.wxapkg',
            '*.har',
            '*.so',
            '*.dylib',
            '*.dll',
            '*.exe',
          ])) || '',
        ).trim()
      } else if (typeof a?.PickAPKFile === 'function') {
        picked = String((await a.PickAPKFile()) || '').trim()
      } else {
        toast.warning(translate('pipeline.errors.filePickerUnavailable'))
        return
      }
      if (destroyed || !picked) return
      const suggestedName = basename(picked).replace(
        /\.(apk|xapk|apks|ipa|wxapkg|har|so|dylib|dll|exe)$/i,
        '',
      )
      newCaseForm = {
        ...newCaseForm,
        target_apk: picked,
        name: newCaseForm.name.trim() ? newCaseForm.name : suggestedName,
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.apkScanFailed', { error: e?.message || e }))
      }
    }
  }

  async function handlePickNewCaseBinary() {
    const a = api()
    if (typeof a?.OpenFileDialog !== 'function') {
      toast.warning(translate('pipeline.errors.filePickerUnavailable'))
      return
    }
    try {
      const picked = String(
        (await a.OpenFileDialog(translate('pipeline.modal.pickBinaryTitle'), [
          '*.so',
          '*.dylib',
          '*.dll',
          '*.dex',
          '*.bin',
        ])) || '',
      ).trim()
      if (destroyed || !picked) return
      newCaseForm = {
        ...newCaseForm,
        target_so: picked,
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(String(e?.message || e))
      }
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
    intakeExpanded = true
    pipelineHubTab.set('overview')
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
  <!-- ==================== Top Command Bar ==================== -->
  <header class="cmd-bar">
    <div class="cmd-bar-top">
      <div class="cmd-left">
        <!-- Active Case Picker -->
        <div class="case-picker-wrap">
          <Icon name="box" size={13} />
          <select
            class="cap-input case-select"
            aria-label={$t('pipeline.topbar.caseSelectAria')}
            value={$activeRECase?.id || ''}
            disabled={switchingCase}
            on:change={handleCaseChange}
          >
            {#if !$reCases || $reCases.length === 0}
              <option value="">{$t('pipeline.topbar.noCaseOption')}</option>
            {:else}
              {#if !$activeRECase?.id}
                <option value="">{$t('pipeline.topbar.noCaseOption')}</option>
              {/if}
              {#each $reCases as c (c.id)}
                <option value={c.id}>
                  {c.name}{c.package_name ? ` (${c.package_name})` : ''}
                </option>
              {/each}
            {/if}
          </select>
        </div>

        <!-- Mode Segmented Toggle -->
        <div class="mode-toggle" role="group" aria-label={$t('pipeline.topbar.modeLabel')} data-tour="pipeline-mode">
          <button
            type="button"
            class="mode-seg"
            class:active={entryMode === 'apk-only'}
            disabled={switchingMode}
            on:click={() => handleSetEntryMode('apk-only')}
          >
            <Icon name="box" size={12} />
            <span>{$t('pipeline.topbar.modeApkOnly')}</span>
          </button>
          <button
            type="button"
            class="mode-seg"
            class:active={entryMode === 'live-device'}
            disabled={switchingMode}
            on:click={() => handleSetEntryMode('live-device')}
          >
            <Icon name="smartphone" size={12} />
            <span>{$t('pipeline.topbar.modeLiveDevice')}</span>
          </button>
        </div>
      </div>

      <div class="cmd-right">
        {#if healthSummary}
          <Badge
            variant={healthSummary.ready ? 'success' : 'warning'}
            size="sm"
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

        <button
          type="button"
          class="hub-copilot-btn"
          class:running={$copilotRunning}
          title={$t('copilot.summon.tooltip', {
            module: $t('copilot.modules.pipeline'),
            mod: MOD_LABEL,
          })}
          on:click={() => openAICopilot({ caseId: $activeRECase?.id || '', module: 'pipeline' })}
        >
          <Icon name="sparkles" size={13} />
          <span>{$t('copilot.summon.label')}</span>
          {#if $copilotRunning}
            <span class="hub-copilot-dot" aria-hidden="true"></span>
          {/if}
        </button>

        <Button
          variant="primary"
          size="sm"
          icon="plus"
          on:click={openNewCaseModal}
        >
          {$t('pipeline.topbar.newImportApk')}
        </Button>

        <Button
          variant="secondary"
          size="sm"
          icon="refresh"
          iconOnly={true}
          loading={refreshing}
          title={$t('pipeline.topbar.refreshTooltip')}
          on:click={loadAllData}
        />
      </div>
    </div>

    <!-- Top Sub-Tabs -->
    <div class="hub-tab-row" role="tablist" data-tour="pipeline-tabs">
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'overview'}
        class="hub-tab"
        class:active={activeTab === 'overview'}
        on:click={() => pipelineHubTab.set('overview')}
      >
        <Icon name="layers" size={13} />
        <span>{$t('pipeline.tabs.overview')}</span>
        {#if $pipelineIntakeRunning}
          <span class="tab-pulse" aria-hidden="true"></span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'workspaces'}
        class="hub-tab"
        class:active={activeTab === 'workspaces'}
        on:click={() => pipelineHubTab.set('workspaces')}
      >
        <Icon name="folder" size={13} />
        <span>{$t('workspace.pipelineTab.label')}</span>
        {#if $workspacesList?.length > 0}
          <span class="tab-badge mono tabular-nums">{$workspacesList.length}</span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'packages'}
        class="hub-tab"
        class:active={activeTab === 'packages'}
        on:click={() => pipelineHubTab.set('packages')}
      >
        <Icon name="box" size={13} />
        <span>{$t('pipeline.tabs.packages')}</span>
        {#if $pkgVaultItems?.length > 0}
          <span class="tab-badge mono tabular-nums">{$pkgVaultItems.length}</span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'harness'}
        class="hub-tab"
        class:active={activeTab === 'harness'}
        on:click={() => pipelineHubTab.set('harness')}
      >
        <Icon name="columns" size={13} />
        <span>{$t('pipeline.tabs.harness')}</span>
        {#if $reHarnessRunning}
          <span class="tab-pulse" aria-hidden="true"></span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'notebook'}
        class="hub-tab"
        class:active={activeTab === 'notebook'}
        on:click={() => pipelineHubTab.set('notebook')}
      >
        <Icon name="bookmark" size={13} />
        <span>{$t('pipeline.tabs.notebook')}</span>
        {#if $reCases?.length > 0}
          <span class="tab-badge mono tabular-nums">{$reCases.length}</span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'parity'}
        class="hub-tab"
        class:active={activeTab === 'parity'}
        on:click={() => pipelineHubTab.set('parity')}
      >
        <Icon name="shield-check" size={13} />
        <span>{$t('pipeline.tabs.parity')}</span>
        {#if hasParityIndicator}
          <span class="tab-ok-dot" aria-hidden="true"></span>
        {/if}
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeTab === 'marketplace'}
        class="hub-tab"
        class:active={activeTab === 'marketplace'}
        on:click={() => pipelineHubTab.set('marketplace')}
      >
        <Icon name="box" size={13} />
        <span>{$t('pipeline.tabs.marketplace')}</span>
        <span class="tab-preview-pill">{$t('pipeline.tabs.previewPill')}</span>
      </button>
    </div>
  </header>

  <!-- ==================== Tab 1: Pipeline Overview (3-Zone Command Deck) ==================== -->
  {#if activeTab === 'overview'}
    <div class="hub-scroll overview-scroll">
      <div class="overview-deck">
        <!-- ==================== ZONE 1: Unified Mission Command Deck ==================== -->
        <section
          class="cap-card mission-deck"
          class:is-locked={missionMode === 'breakthrough' && Boolean(lockedBreakthroughDossier)}
          aria-label={$t('pipeline.overview.missionDeckAria')}
        >
          <div class="mission-deck-head">
            <div class="mission-switcher" role="tablist" aria-label={$t('pipeline.overview.missionDeckAria')}>
              <button
                type="button"
                role="tab"
                aria-selected={missionMode === 'oneshot'}
                class="mission-tab"
                class:active={missionMode === 'oneshot'}
                on:click={() => (missionMode = 'oneshot')}
              >
                <Icon name="zap" size={12} />
                <span>{$t('pipeline.overview.tabOneShot')}</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={missionMode === 'breakthrough'}
                class="mission-tab"
                class:active={missionMode === 'breakthrough'}
                on:click={() => (missionMode = 'breakthrough')}
              >
                <Icon name="target" size={12} />
                <span>{$t('pipeline.overview.tabBreakthrough')}</span>
                {#if lockedBreakthroughDossier}
                  <span class="mission-locked-dot" aria-hidden="true"></span>
                {/if}
              </button>
            </div>

            <div class="mission-head-right">
              {#if missionMode === 'oneshot'}
                {#if lockedBreakthroughDossier}
                  <button
                    type="button"
                    class="locked-inline-pill"
                    title={$t('pipeline.overview.lockedPillTooltip')}
                    on:click={() => (missionMode = 'breakthrough')}
                  >
                    <span class="locked-pill-dot" aria-hidden="true"></span>
                    <span class="locked-pill-k">{$t('pipeline.overview.lockedPillPrefix')}:</span>
                    <span class="locked-pill-v mono truncate">{lockedBreakthroughPillText}</span>
                    <Icon name="chevron-right" size={11} />
                  </button>
                {:else}
                  <span class="mission-quiet-hint">{$t('oneShotIntel.card.badge')}</span>
                {/if}
              {:else if lockedBreakthroughDossier}
                <span class="locked-status-tag">
                  <span class="locked-pill-dot" aria-hidden="true"></span>
                  <span>{$t('breakthrough.hubCard.lockedBadge')}</span>
                </span>
                <Button
                  variant="ghost"
                  size="xs"
                  icon="search"
                  on:click={() => openBreakthroughDiscover()}
                >
                  {$t('breakthrough.hubCard.rediscoverBtn')}
                </Button>
              {:else}
                <span class="mission-quiet-hint">{$t('breakthrough.hubCard.badge')}</span>
              {/if}
            </div>
          </div>

          <div class="mission-deck-body">
            {#if missionMode === 'oneshot'}
              <OneShotLaunchCard bind:this={oneShotCardRef} embedded={true} />
            {:else if lockedBreakthroughDossier}
              <div class="bt-locked-strip">
                <div class="bt-locked-meta">
                  <div class="bt-locked-endpoint">
                    <Badge variant="accent" size="xs" mono={true}>
                      {lockedBreakthroughDossier.method || 'GET'}
                    </Badge>
                    <span class="bt-locked-url mono truncate" title={lockedBreakthroughUrl}>
                      {lockedBreakthroughUrl}
                    </span>
                    <Badge variant={lockedBreakthroughSignCount > 0 ? 'warning' : 'neutral'} size="xs">
                      <Icon name="key" size={10} />
                      <span>
                        {lockedBreakthroughSignCount > 0
                          ? $t('breakthrough.hubCard.signCount', { count: lockedBreakthroughSignCount })
                          : $t('breakthrough.hubCard.noSignParams')}
                      </span>
                    </Badge>
                  </div>

                  {#if lockedBreakthroughOracle}
                    <div class="bt-locked-oracle truncate" title={lockedBreakthroughOracle}>
                      <Icon name="check-circle" size={12} />
                      <span class="bt-oracle-label">{$t('breakthrough.hubCard.oraclePrefix')}:</span>
                      <span class="bt-oracle-val mono truncate">{lockedBreakthroughOracle}</span>
                    </div>
                  {/if}
                </div>

                <div class="bt-locked-actions">
                  <Button
                    variant="primary"
                    size="xs"
                    icon="layers"
                    on:click={() =>
                      openBreakthroughForFlow(lockedBreakthroughDossier.flow_id, { autoAnalyze: false })}
                  >
                    {$t('breakthrough.hubCard.viewDossierBtn')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="code"
                    on:click={() => advanceToStaticWorkspace(lockedBreakthroughDossier)}
                  >
                    {$t('breakthrough.hubCard.staticBtn')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="zap"
                    on:click={() => advanceToDynamicDebug(lockedBreakthroughDossier)}
                  >
                    {$t('breakthrough.hubCard.dynamicBtn')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="pin"
                    on:click={() =>
                      advanceTo3DBlackboard(lockedBreakthroughDossier, $activeRECase?.id || '')}
                  >
                    {$t('breakthrough.hubCard.blackboardBtn')}
                  </Button>
                  <Button
                    variant="subtle"
                    size="xs"
                    icon="cpu"
                    on:click={() => advanceToSwarmAutomation(lockedBreakthroughDossier)}
                  >
                    {$t('breakthrough.hubCard.swarmBtn')}
                  </Button>
                </div>
              </div>
            {:else}
              <div class="bt-hub-composer">
                <div class="bt-hub-input-row">
                  <div class="bt-hub-input-wrap">
                    <span class="bt-input-icon" aria-hidden="true">
                      <Icon name="search" size={14} />
                    </span>
                    <input
                      type="text"
                      class="bt-hub-input"
                      placeholder={$t('breakthrough.hubCard.goalPlaceholder')}
                      bind:value={btHubGoal}
                      on:keydown={handleBtHubKeydown}
                    />
                  </div>
                  <Button variant="primary" size="md" icon="target" on:click={handleBtHubDiscover}>
                    {$t('breakthrough.hubCard.discoverCta')}
                  </Button>
                </div>

                <div class="bt-hub-chips">
                  {#each QUICK_BT_SCENARIOS as sc (sc.id)}
                    <button
                      type="button"
                      class="bt-hub-chip"
                      on:click={() => handleBtHubScenario(sc)}
                    >
                      <Icon name={sc.icon} size={11} />
                      <span>{$t(sc.labelKey)}</span>
                    </button>
                  {/each}
                </div>
              </div>
            {/if}
          </div>
        </section>

        <!-- ==================== ZONE 2: Unified 5-Stage Pipeline Strip ==================== -->
        <section class="panel-section pipeline-zone" data-tour="pipeline-dag">
          <div class="zone-head">
            <div class="zone-head-left">
              <h2 class="zone-title">{$t('pipeline.dag.title')}</h2>
              <span class="zone-sep" aria-hidden="true"></span>

              <div
                class="plat-pill-bar"
                role="tablist"
                aria-label={$t('platform.header.selectorLabel')}
              >
                {#each TARGET_PLATFORMS as plat (plat.id)}
                  {@const selected = plat.id === $activeTargetPlatform}
                  <button
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    class="plat-pill"
                    class:active={selected}
                    title={$t(plat.taglineKey)}
                    on:click={() => handleSelectOverviewPlatform(plat.id)}
                  >
                    <Icon name={plat.icon} size={11} />
                    <span>{$t(plat.shortLabelKey)}</span>
                  </button>
                {/each}
              </div>
            </div>

            <div class="zone-head-right">
              {#if $activeRECase?.package_name || snap?.package_name}
                <span
                  class="context-chip mono truncate"
                  title={$activeRECase?.package_name || snap?.package_name}
                >
                  {$activeRECase?.package_name || snap?.package_name}
                </span>
              {/if}
              {#if snap?.promoted_route_slug}
                <span class="context-chip tone-success mono">
                  <span class="chip-dot" aria-hidden="true"></span>
                  <span>/gw/{snap.promoted_route_slug}</span>
                </span>
              {/if}

              <button
                type="button"
                class="quiet-toggle-btn"
                class:active={showPlatformGuide}
                aria-expanded={showPlatformGuide}
                title={$t('pipeline.overview.platformGuideTooltip')}
                on:click={() => (showPlatformGuide = !showPlatformGuide)}
              >
                <Icon name="layers" size={12} />
                <span>
                  {showPlatformGuide
                    ? $t('pipeline.overview.platformGuideHide')
                    : $t('pipeline.overview.platformGuideShow')}
                </span>
                <Icon name={showPlatformGuide ? 'chevron-up' : 'chevron-down'} size={11} />
              </button>
            </div>
          </div>

          <!-- Collapsible On-Demand 5-Platform Template Card -->
          {#if showPlatformGuide}
            <div class="platform-guide-drawer">
              <PlatformPipelineCard
                workspaceId={$activeWorkspace?.id || ''}
                caseId={$activeRECase?.id || ''}
                compact={true}
              />
            </div>
          {/if}

          <!-- Centerpiece 5-Stage Visual Pipeline DAG -->
          <div class="dag-grid">
            {#each displayStages as stage, idx (stage.id)}
              {@const isSkipped = stage.status === 'skipped' || (entryMode === 'apk-only' && stage.id === 'stage-2-traffic')}
              {@const effectiveStatus = isSkipped ? 'skipped' : (stage.status || 'pending')}
              <div
                class="dag-node"
                class:is-skipped={isSkipped}
                class:is-done={effectiveStatus === 'done'}
                class:is-active={effectiveStatus === 'active'}
                class:is-ready={effectiveStatus === 'ready'}
                class:is-error={effectiveStatus === 'error'}
              >
                <div class="dag-node-top">
                  <div class="dag-step-id">
                    <span class="dag-order mono tabular-nums">0{stage.order || idx + 1}</span>
                    <span class="dag-icon">
                      <Icon name={stageIcon(stage)} size={13} />
                    </span>
                  </div>
                  <span class="dag-status st-{effectiveStatus}">
                    <span
                      class="dag-status-dot"
                      class:pulse={effectiveStatus === 'active'}
                      aria-hidden="true"
                    ></span>
                    <span>{stageStatusLabel(effectiveStatus, $t)}</span>
                  </span>
                </div>

                <div class="dag-node-body">
                  <div class="dag-title">{stageTitle(stage, $locale, $t)}</div>
                  <p class="dag-summary" title={stageSummary(stage, $locale, $t)}>
                    {stageSummary(stage, $locale, $t)}
                  </p>
                </div>

                <div class="dag-node-footer">
                  <div class="dag-counts mono tabular-nums">
                    {#if isSkipped}
                      <span class="skipped-hint">{$t('pipeline.dag.optionalSkippedHint')}</span>
                    {:else}
                      <span>{$t('pipeline.dag.artifactsBadge', { count: Number(stage.artifact_count) || 0 })}</span>
                      {#if Number(stage.note_count) > 0}
                        <span class="count-dot">·</span>
                        <span>{$t('pipeline.dag.notesBadge', { count: Number(stage.note_count) || 0 })}</span>
                      {/if}
                    {/if}
                  </div>
                  <button
                    type="button"
                    class="dag-enter-btn"
                    class:primary={effectiveStatus === 'active'}
                    on:click={() => jumpToPipelineStage(stage.target_page || stage.id, stage.target_sub_tab || '', $activeRECase)}
                  >
                    <span>{$t('pipeline.overview.stageEnterShort')}</span>
                    <Icon name="arrow-right" size={11} />
                  </button>
                </div>
              </div>

              {#if idx < displayStages.length - 1}
                <div class="dag-connector" class:dimmed={isSkipped} aria-hidden="true">
                  <span class="connector-line"></span>
                  <Icon name="chevron-right" size={12} />
                </div>
              {/if}
            {/each}
          </div>
        </section>

        <!-- ==================== ZONE 3: 2-Column Operational Deck ==================== -->
        <div class="ops-deck" class:is-compact={!intakeExpanded && !$pipelineIntakeRunning}>
          <!-- Left Column (~58%): Progressive-Disclosure APK Auto-Intake -->
          <section class="cap-card ops-card intake-card" data-tour="pipeline-intake">
            <div class="ops-card-head">
              <div class="ops-head-left">
                <span class="ops-head-icon" aria-hidden="true">
                  <Icon name="zap" size={13} />
                </span>
                <h2 class="ops-card-title">{$t('pipeline.overview.intakeCompactTitle')}</h2>
                {#if $pipelineIntakeRunning}
                  <Badge variant="accent" size="xs" dot={true} pulse={true} mono={true}>
                    {$t('pipeline.intake.runningBadge', { pct: $pipelineProgressPercent })}
                  </Badge>
                {:else if activeIntake?.completed_at}
                  <span class="ops-meta-text mono tabular-nums">
                    {$t('pipeline.intake.completedAt', { time: formatTime(activeIntake.completed_at) })}
                  </span>
                {/if}
              </div>

              <div class="ops-head-right">
                <button
                  type="button"
                  class="quiet-toggle-btn"
                  class:active={intakeExpanded}
                  aria-expanded={intakeExpanded || $pipelineIntakeRunning}
                  disabled={$pipelineIntakeRunning}
                  on:click={() => (intakeExpanded = !intakeExpanded)}
                >
                  <Icon name="sliders" size={11} />
                  <span>
                    {intakeExpanded
                      ? $t('pipeline.overview.intakeCollapse')
                      : $t('pipeline.overview.intakeConfigure')}
                  </span>
                  <Icon name={intakeExpanded ? 'chevron-up' : 'chevron-down'} size={11} />
                </button>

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
                {:else if activeIntake || intakeExpanded}
                  <Button
                    variant={activeIntake ? 'secondary' : 'primary'}
                    size="xs"
                    icon="play"
                    on:click={handleRunIntake}
                  >
                    {activeIntake
                      ? $t('pipeline.overview.intakeRerunShort')
                      : $t('pipeline.overview.intakeRunShort')}
                  </Button>
                {/if}
              </div>
            </div>

            {#if !intakeExpanded && !$pipelineIntakeRunning}
              {#if activeIntake}
                <!-- Compact Completed Summary Card -->
                <div class="intake-compact-body">
                  <div class="intake-target-line">
                    <span
                      class="intake-target-apk mono truncate privacy-blur-target"
                      title={maskTooltipPath(effectiveIntakeApkPath, $privacyConfig)}
                    >
                      <Icon name="box" size={12} />
                      <span class="truncate">
                        {effectiveIntakeApkPath
                          ? maskLocalPath(effectiveIntakeApkPath, $privacyConfig)
                          : $t('pipeline.overview.intakeNoTarget')}
                      </span>
                    </span>
                    {#if effectiveIntakeSoName}
                      <span
                        class="intake-so-pill mono truncate privacy-blur-target"
                        title={maskTooltipPath(
                          intakeTargetSo || activeIntake.extracted_so_path || effectiveIntakeSoName,
                          $privacyConfig
                        )}
                      >
                        <Icon name="cpu" size={10} />
                        <span>{effectiveIntakeSoName}</span>
                      </span>
                    {/if}
                  </div>

                  <div class="intake-stat-pills">
                    <div
                      class="stat-pill"
                      class:tone-warn={Boolean(activeIntake.tls_summary?.has_pinning)}
                      class:tone-ok={!activeIntake.tls_summary?.has_pinning}
                    >
                      <span class="stat-k">{$t('pipeline.overview.intakeStatTls')}</span>
                      <span class="stat-v mono tabular-nums">
                        {activeIntake.tls_summary?.has_pinning
                          ? $t('pipeline.intake.metrics.tlsPinningYes')
                          : $t('pipeline.intake.metrics.tlsPinningNo')}
                      </span>
                    </div>

                    <div
                      class="stat-pill"
                      class:tone-danger={(Number(activeIntake.deobf_summary?.risk_score) || 0) >= 70}
                      class:tone-warn={(Number(activeIntake.deobf_summary?.risk_score) || 0) >= 35 &&
                        (Number(activeIntake.deobf_summary?.risk_score) || 0) < 70}
                    >
                      <span class="stat-k">{$t('pipeline.overview.intakeStatDeobf')}</span>
                      <span class="stat-v mono tabular-nums">
                        {Number(activeIntake.deobf_summary?.risk_score) || 0}/100
                      </span>
                    </div>

                    <div class="stat-pill">
                      <span class="stat-k">{$t('pipeline.overview.intakeStatJadx')}</span>
                      <span class="stat-v mono tabular-nums">
                        {Number(activeIntake.jadx_jni_summary?.class_count) || 0}c / {Number(activeIntake.jadx_jni_summary?.total_native_methods) || 0} JNI
                      </span>
                    </div>

                    <div class="stat-pill">
                      <span class="stat-k">{$t('pipeline.overview.intakeStatR2')}</span>
                      <span class="stat-v mono tabular-nums">
                        {activeIntake.r2_summary?.binary_name
                          ? `${Number(activeIntake.r2_summary.export_count) || 0} exp`
                          : '—'}
                      </span>
                    </div>

                    <div class="stat-pill tone-ok">
                      <span class="stat-k">{$t('pipeline.overview.intakeStatArtifacts')}</span>
                      <span class="stat-v mono tabular-nums">
                        +{Number(activeIntake.artifacts_added) || 0}
                      </span>
                    </div>
                  </div>

                  <div class="intake-compact-foot">
                    <span class="ops-meta-text mono tabular-nums truncate">
                      {#if activeIntake.elapsed_ms}
                        {$t('pipeline.intake.elapsedLabel', { time: formatDuration(activeIntake.elapsed_ms) })}
                      {/if}
                      {#if activeIntake.extracted_so_path}
                        {#if activeIntake.elapsed_ms} · {/if}
                        <span
                          class="privacy-blur-target"
                          title={maskTooltipPath(activeIntake.extracted_so_path, $privacyConfig)}
                        >
                          {basename(activeIntake.extracted_so_path)}
                        </span>
                      {/if}
                    </span>
                    <button
                      type="button"
                      class="inline-text-btn"
                      on:click={() => (intakeExpanded = true)}
                    >
                      <span>{$t('pipeline.overview.intakeDetailsLink')}</span>
                      <Icon name="chevron-down" size={11} />
                    </button>
                  </div>
                </div>
              {:else}
                <!-- Compact Idle Single-Row Input + Run CTA -->
                <div class="intake-idle-body">
                  <div class="intake-quick-row">
                    <div class="intake-quick-input-wrap">
                      <Icon name="box" size={13} />
                      <input
                        id="intake-apk-path-compact"
                        type="text"
                        class="intake-quick-input mono"
                        class:privacy-blur-target={$privacyConfig.enabled && Boolean(intakeApkPath)}
                        bind:value={intakeApkPath}
                        placeholder={$t('pipeline.intake.apkPathPlaceholder')}
                        aria-label={$t('pipeline.intake.apkPathLabel')}
                        disabled={$pipelineIntakeRunning}
                        on:keydown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault()
                            handleRunIntake()
                          }
                        }}
                      />
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon="play"
                      on:click={handleRunIntake}
                    >
                      {$t('pipeline.overview.intakeRunShort')}
                    </Button>
                  </div>

                  <div class="intake-idle-meta">
                    <p class="ops-hint-line">{$t('pipeline.intake.subtitle')}</p>
                    {#if intakeTargetSo}
                      <span
                        class="intake-so-pill mono truncate privacy-blur-target"
                        title={maskTooltipPath(intakeTargetSo, $privacyConfig)}
                      >
                        <Icon name="cpu" size={10} />
                        <span>{basename(intakeTargetSo)}</span>
                      </span>
                    {/if}
                  </div>
                </div>
              {/if}
            {:else}
              <!-- Expanded Full Configuration Form + Progress + Full 5-Metric Grid -->
              <div class="intake-form-grid">
                <div class="field-group field-wide">
                  <label class="field-label" for="intake-apk-path">{$t('pipeline.intake.apkPathLabel')}</label>
                  <input
                    id="intake-apk-path"
                    type="text"
                    class="cap-input mono"
                    class:privacy-blur-target={$privacyConfig.enabled && Boolean(intakeApkPath)}
                    bind:value={intakeApkPath}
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
                  <input type="checkbox" bind:checked={autoRecordFindings} disabled={$pipelineIntakeRunning} />
                  <span>{$t('pipeline.intake.autoRecord')}</span>
                </label>
              </div>

              <!-- Live Progress Bar & Step Strip -->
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
                          size={12}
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

              <!-- Full Summary Metrics Grid -->
              {#if activeIntake}
                <div class="metrics-grid">
                  <!-- Metric 1: TLS / Pinning -->
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="lock" size={13} />
                      <span>{$t('pipeline.intake.metrics.tlsTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <Badge
                        variant={activeIntake.tls_summary?.has_pinning ? 'warning' : 'success'}
                        size="sm"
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
                      {$t('pipeline.intake.metrics.tlsCerts', { count: Number(activeIntake.tls_summary?.cert_count) || 0 })}
                      ·
                      {$t('pipeline.intake.metrics.tlsPins', { count: Number(activeIntake.tls_summary?.pin_count) || 0 })}
                    </div>
                  </div>

                  <!-- Metric 2: Deobf Risk Score -->
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="shield" size={13} />
                      <span>{$t('pipeline.intake.metrics.deobfTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <span class="metric-big mono tabular-nums">
                        {$t('pipeline.intake.metrics.deobfScore', { score: Number(activeIntake.deobf_summary?.risk_score) || 0 })}
                      </span>
                      {#if activeIntake.deobf_summary?.hardening_level}
                        <Badge variant={riskVariant(activeIntake.deobf_summary?.risk_score)} size="xs">
                          {activeIntake.deobf_summary.hardening_level}
                        </Badge>
                      {/if}
                    </div>
                    <div class="metric-sub mono tabular-nums">
                      {$t('pipeline.intake.metrics.deobfAntiDebug', { count: Number(activeIntake.deobf_summary?.anti_debug_count) || 0 })}
                      ·
                      {$t('pipeline.intake.metrics.deobfVmp', { count: Number(activeIntake.deobf_summary?.vmp_count) || 0 })}
                      ·
                      {$t('pipeline.intake.metrics.deobfSo', { count: Number(activeIntake.deobf_summary?.so_count) || 0 })}
                    </div>
                    {#if activeIntake.deobf_summary?.packers?.length > 0}
                      <div class="metric-extra truncate">
                        {$t('pipeline.intake.metrics.deobfPackers', { list: activeIntake.deobf_summary.packers.join(', ') })}
                      </div>
                    {/if}
                  </div>

                  <!-- Metric 3: JADX & JNI Bindings -->
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="code" size={13} />
                      <span>{$t('pipeline.intake.metrics.jadxTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <span class="metric-big mono tabular-nums">
                        {$t('pipeline.intake.metrics.jadxClasses', { count: Number(activeIntake.jadx_jni_summary?.class_count) || 0 })}
                      </span>
                      <Badge variant="info" size="xs" mono={true}>
                        {$t('pipeline.intake.metrics.jadxNative', { count: Number(activeIntake.jadx_jni_summary?.total_native_methods) || 0 })}
                      </Badge>
                    </div>
                    <div class="metric-sub mono tabular-nums">
                      {$t('pipeline.intake.metrics.jadxSplit', {
                        staticCount: Number(activeIntake.jadx_jni_summary?.static_count) || 0,
                        dynamicCount: Number(activeIntake.jadx_jni_summary?.dynamic_count) || 0,
                      })}
                    </div>
                    {#if activeIntake.jadx_jni_summary?.top_bindings?.length > 0}
                      <div class="metric-extra mono truncate">
                        {activeIntake.jadx_jni_summary.top_bindings[0].native_symbol || activeIntake.jadx_jni_summary.top_bindings[0].java_method}
                      </div>
                    {/if}
                  </div>

                  <!-- Metric 4: r2 Binary Exports -->
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="cpu" size={13} />
                      <span>{$t('pipeline.intake.metrics.r2Title')}</span>
                    </div>
                    {#if activeIntake.r2_summary?.binary_name}
                      <div class="metric-value-row">
                        <span class="metric-big mono truncate">{activeIntake.r2_summary.binary_name}</span>
                        {#if activeIntake.r2_summary.arch}
                          <Badge variant="purple" size="xs" mono={true}>{activeIntake.r2_summary.arch}</Badge>
                        {/if}
                      </div>
                      <div class="metric-sub mono tabular-nums">
                        {$t('pipeline.intake.metrics.r2Exports', { count: Number(activeIntake.r2_summary.export_count) || 0 })}
                        ·
                        {$t('pipeline.intake.metrics.r2Funcs', { count: Number(activeIntake.r2_summary.function_count) || 0 })}
                        ·
                        {$t('pipeline.intake.metrics.r2Imports', { count: Number(activeIntake.r2_summary.import_count) || 0 })}
                      </div>
                    {:else}
                      <div class="metric-sub">{$t('pipeline.intake.metrics.r2NoBinary')}</div>
                    {/if}
                  </div>

                  <!-- Metric 5: Recorded Evidence -->
                  <div class="metric-card">
                    <div class="metric-head">
                      <Icon name="pin" size={13} />
                      <span>{$t('pipeline.intake.metrics.recordedTitle')}</span>
                    </div>
                    <div class="metric-value-row">
                      <Badge variant="success" size="sm" mono={true}>
                        {$t('pipeline.intake.metrics.recordedArtifacts', { count: Number(activeIntake.artifacts_added) || 0 })}
                      </Badge>
                      <Badge variant="neutral" size="xs" mono={true}>
                        {$t('pipeline.intake.metrics.recordedNotes', { count: Number(activeIntake.notes_added) || 0 })}
                      </Badge>
                    </div>
                    {#if activeIntake.extracted_so_path}
                      <div class="extracted-row">
                        <span
                          class="metric-sub mono truncate privacy-blur-target"
                          title={maskTooltipPath(activeIntake.extracted_so_path, $privacyConfig)}
                        >
                          {$t('pipeline.intake.extractedSoLabel')}: {basename(activeIntake.extracted_so_path)}
                        </span>
                        <button
                          type="button"
                          class="mini-icon-btn"
                          title={$t('pipeline.intake.copyPathTooltip')}
                          on:click={() => copyToClipboard(activeIntake.extracted_so_path)}
                        >
                          <Icon name="copy" size={11} />
                        </button>
                      </div>
                    {:else}
                      <div class="metric-sub">{$t('pipeline.intake.metrics.recordedNone')}</div>
                    {/if}
                  </div>
                </div>
              {/if}
            {/if}
          </section>

          <!-- Right Column (~42%): Crisp Compact Next Steps List -->
          <section class="cap-card ops-card next-steps-card">
            <div class="ops-card-head">
              <div class="ops-head-left">
                <span class="ops-head-icon" aria-hidden="true">
                  <Icon name="sparkles" size={13} />
                </span>
                <h2 class="ops-card-title">{$t('pipeline.overview.nextStepsTitle')}</h2>
                {#if recommendations.length > 0}
                  <span class="ops-count-pill mono tabular-nums">{recommendations.length}</span>
                {/if}
              </div>
            </div>

            {#if recommendations.length === 0}
              <div class="next-empty">
                <Icon name="info" size={14} />
                <span>{$t('pipeline.overview.nextStepsEmpty')}</span>
              </div>
            {:else}
              <ul class="next-list">
                {#each recommendations as rec (rec.id || `${rec.action_stage}-${rec.title_en}`)}
                  <li class="next-row">
                    <span
                      class="next-dot sev-{rec.severity || 'info'}"
                      title={severityLabel(rec.severity, $t)}
                      aria-hidden="true"
                    ></span>

                    <div class="next-row-main">
                      <div class="next-row-top">
                        <span class="next-row-title truncate">{recTitle(rec, $locale)}</span>
                        {#if rec.action_stage}
                          <span class="next-row-stage mono">
                            {rec.action_stage}{rec.action_sub_tab ? `/${rec.action_sub_tab}` : ''}
                          </span>
                        {/if}
                      </div>
                      <p class="next-row-detail truncate" title={recDetail(rec, $locale)}>
                        {recDetail(rec, $locale)}
                      </p>
                    </div>

                    <button
                      type="button"
                      class="next-row-btn"
                      class:high={rec.severity === 'high'}
                      title={$t('pipeline.recommendations.executeBtn')}
                      aria-label={`${recTitle(rec, $locale)} - ${$t('pipeline.overview.nextStepsRunAria')}`}
                      on:click={() => jumpToPipelineStage(rec.action_stage || 'reverse-hub', rec.action_sub_tab || '', $activeRECase)}
                    >
                      <Icon name="arrow-right" size={13} />
                    </button>
                  </li>
                {/each}
              </ul>
            {/if}
          </section>
        </div>
      </div>
    </div>

  <!-- ==================== Tab 2: Signature Parity & Promote ==================== -->
  {:else if activeTab === 'parity'}
    <div class="hub-scroll">
      <div class="parity-grid">
        <!-- Left Card: Signature Parity Verifier -->
        <section class="cap-card parity-card" data-tour="pipeline-parity">
          <div class="card-head">
            <div class="card-head-title">
              <Icon name="shield-check" size={15} />
              <h2>{$t('pipeline.parity.verifierTitle')}</h2>
            </div>
            <p class="section-desc">{$t('pipeline.parity.verifierSubtitle')}</p>
          </div>

          <div class="form-stack">
            <div class="field-group">
              <div class="field-label-row">
                <label class="field-label" for="parity-flow">{$t('pipeline.parity.flowLabel')}</label>
                <button
                  type="button"
                  class="mini-icon-btn"
                  title={$t('pipeline.parity.refreshFlowsTooltip')}
                  disabled={loadingFlows}
                  on:click={loadFlowsAndSigners}
                >
                  <Icon name="refresh" size={12} />
                </button>
              </div>
              <select
                id="parity-flow"
                class="cap-input mono"
                value={parityFlowId}
                on:change={handleSelectParityFlow}
              >
                <option value="">{$t('pipeline.parity.flowNone')}</option>
                {#each flows as f (f.id)}
                  <option value={f.id}>{flowLabel(f)}</option>
                {/each}
              </select>
            </div>

            {#if flowQuickFields.length > 0}
              <div class="quick-fields">
                <span class="quick-fields-label">{$t('pipeline.parity.quickExtractLabel')}</span>
                <div class="quick-chips">
                  {#each flowQuickFields as item (`${item.field}-${item.value}`)}
                    <button
                      type="button"
                      class="quick-chip mono"
                      class:active={parityField === item.field && parityExpected === item.value}
                      on:click={() => applyQuickField(item)}
                    >
                      {item.field}
                    </button>
                  {/each}
                </div>
              </div>
            {/if}

            <div class="two-col">
              <div class="field-group">
                <label class="field-label" for="parity-field">{$t('pipeline.parity.expectedFieldLabel')}</label>
                <input
                  id="parity-field"
                  type="text"
                  class="cap-input mono"
                  bind:value={parityField}
                  placeholder={$t('pipeline.parity.expectedFieldPlaceholder')}
                />
              </div>

              <div class="field-group">
                <span class="field-label">{$t('pipeline.parity.candidateSourceLabel')}</span>
                <div class="seg-mini">
                  <button
                    type="button"
                    class="seg-mini-btn"
                    class:active={paritySource === 'direct'}
                    on:click={() => (paritySource = 'direct')}
                  >
                    {$t('pipeline.parity.sourceDirect')}
                  </button>
                  <button
                    type="button"
                    class="seg-mini-btn"
                    class:active={paritySource === 'signer'}
                    on:click={() => (paritySource = 'signer')}
                  >
                    {$t('pipeline.parity.sourceSigner')}
                  </button>
                </div>
              </div>
            </div>

            <div class="field-group">
              <label class="field-label" for="parity-expected">{$t('pipeline.parity.expectedValueLabel')}</label>
              <textarea
                id="parity-expected"
                rows="2"
                class="cap-textarea mono"
                bind:value={parityExpected}
                placeholder={$t('pipeline.parity.expectedValuePlaceholder')}
              ></textarea>
            </div>

            {#if paritySource === 'direct'}
              <div class="field-group">
                <label class="field-label" for="parity-candidate">{$t('pipeline.parity.candidateValueLabel')}</label>
                <textarea
                  id="parity-candidate"
                  rows="2"
                  class="cap-textarea mono"
                  bind:value={parityCandidate}
                  placeholder={$t('pipeline.parity.candidateValuePlaceholder')}
                ></textarea>
              </div>
            {:else}
              <div class="field-group">
                <label class="field-label" for="parity-signer">{$t('pipeline.parity.signerLabel')}</label>
                <select id="parity-signer" class="cap-input mono" bind:value={paritySignerId}>
                  <option value="">{$t('pipeline.parity.signerNone')}</option>
                  {#each signers as s (s.id)}
                    <option value={s.id}>{s.name} ({s.kind || 'script'})</option>
                  {/each}
                </select>
              </div>

              <div class="field-group">
                <label class="field-label" for="parity-payload">{$t('pipeline.parity.testPayloadLabel')}</label>
                <textarea
                  id="parity-payload"
                  rows="3"
                  class="cap-textarea mono"
                  bind:value={parityPayloadJson}
                  placeholder={$t('pipeline.parity.testPayloadPlaceholder')}
                ></textarea>
              </div>
            {/if}

            <div class="parity-footer-row">
              <label class="check-pill">
                <input type="checkbox" bind:checked={parityCaseInsensitive} />
                <span>{$t('pipeline.parity.caseInsensitive')}</span>
              </label>

              <Button
                variant="primary"
                size="md"
                icon="diff"
                loading={verifyingParity}
                on:click={handleVerifyParity}
              >
                {$t('pipeline.parity.verifyBtn')}
              </Button>
            </div>
          </div>

          <!-- Verification Result Banner -->
          {#if activeParity}
            <div
              class="parity-banner"
              class:is-match={activeParity.matched}
              class:is-mismatch={!activeParity.matched}
            >
              <div class="parity-banner-head">
                <div class="parity-banner-title">
                  <Icon name={activeParity.matched ? 'check-circle' : 'x-circle'} size={18} />
                  <span>
                    {#if activeParity.matched && activeParity.match_mode === 'case_insensitive'}
                      {$t('pipeline.parity.ciMatchBanner')}
                    {:else if activeParity.matched}
                      {$t('pipeline.parity.exactMatchBanner')}
                    {:else}
                      {$t('pipeline.parity.mismatchBanner')}
                    {/if}
                  </span>
                </div>
                <div class="parity-banner-meta mono tabular-nums">
                  {#if activeParity.latency_ms !== undefined}
                    <span>{$t('pipeline.parity.latencyLabel', { time: formatDuration(activeParity.latency_ms) })}</span>
                  {/if}
                  {#if activeParity.verified_at}
                    <span>· {$t('pipeline.parity.verifiedAtLabel', { time: formatTime(activeParity.verified_at) })}</span>
                  {/if}
                </div>
              </div>

              {#if activeParity.diff_summary}
                <div class="parity-diff-summary mono">{activeParity.diff_summary}</div>
              {/if}

              {#if activeParity.error}
                <div class="parity-diff-summary mono">{activeParity.error}</div>
              {/if}

              <div class="diff-compare">
                <div class="diff-row">
                  <span class="diff-k mono">
                    {$t('pipeline.parity.expectedShort', { len: String(activeParity.expected_value || '').length })}
                  </span>
                  <code class="diff-v">{activeParity.expected_value || '—'}</code>
                </div>
                <div class="diff-row">
                  <span class="diff-k mono">
                    {$t('pipeline.parity.actualShort', { len: String(activeParity.actual_value || '').length })}
                    {#if firstDiffOffset >= 0}
                      · @idx {firstDiffOffset}
                    {/if}
                  </span>
                  <code class="diff-v">{activeParity.actual_value || '—'}</code>
                </div>
              </div>
            </div>
          {/if}
        </section>

        <!-- Right Card: Promote to Gateway Signer -->
        <section class="cap-card parity-card" data-tour="pipeline-promote">
          <div class="card-head">
            <div class="card-head-title">
              <Icon name="globe" size={15} />
              <h2>{$t('pipeline.parity.promoteTitle')}</h2>
            </div>
            <p class="section-desc">{$t('pipeline.parity.promoteSubtitle')}</p>
          </div>

          {#if showPrefillBanner}
            <div class="prefill-notice">
              <Icon name="sparkles" size={14} />
              <span>{$t('pipeline.parity.prefillNotice')}</span>
            </div>
          {/if}

          <div class="form-stack">
            <div class="two-col">
              <div class="field-group">
                <label class="field-label" for="promote-name">{$t('pipeline.parity.signerNameLabel')}</label>
                <input
                  id="promote-name"
                  type="text"
                  class="cap-input"
                  bind:value={promoteName}
                  placeholder={$t('pipeline.parity.signerNamePlaceholder')}
                />
              </div>

              <div class="field-group">
                <label class="field-label" for="promote-engine">{$t('pipeline.parity.engineLabel')}</label>
                <select id="promote-engine" class="cap-input mono" bind:value={promoteEngine}>
                  {#each PROMOTE_ENGINES as eng (eng)}
                    <option value={eng}>{eng}</option>
                  {/each}
                </select>
              </div>
            </div>

            {#if promoteEngine === 'http'}
              <div class="field-group">
                <label class="field-label" for="promote-endpoint">{$t('pipeline.parity.endpointUrlLabel')}</label>
                <input
                  id="promote-endpoint"
                  type="text"
                  class="cap-input mono"
                  bind:value={promoteEndpointUrl}
                  placeholder={$t('pipeline.parity.endpointUrlPlaceholder')}
                />
              </div>
            {:else}
              <div class="field-group">
                <div class="field-label-row">
                  <label class="field-label" for="promote-code">{$t('pipeline.parity.scriptCodeLabel')}</label>
                  {#if STARTER_CODE[promoteEngine]}
                    <button type="button" class="text-link-btn" on:click={handleInsertStarter}>
                      <Icon name="code" size={11} />
                      <span>{$t('pipeline.parity.loadStarterBtn')}</span>
                    </button>
                  {/if}
                </div>
                <textarea
                  id="promote-code"
                  rows="7"
                  class="cap-textarea code-area mono"
                  bind:value={promoteCode}
                  placeholder={$t('pipeline.parity.scriptCodePlaceholder')}
                ></textarea>
              </div>

              <div class="field-group">
                <label class="field-label" for="promote-cmd">{$t('pipeline.parity.commandLabel')}</label>
                <input
                  id="promote-cmd"
                  type="text"
                  class="cap-input mono"
                  bind:value={promoteCommand}
                  placeholder={$t('pipeline.parity.commandPlaceholder')}
                />
              </div>
            {/if}

            <div class="two-col">
              <div class="field-group">
                <label class="field-label" for="promote-timeout">{$t('pipeline.parity.timeoutLabel')}</label>
                <input
                  id="promote-timeout"
                  type="number"
                  min="1"
                  max="300"
                  class="cap-input mono tabular-nums"
                  bind:value={promoteTimeoutSec}
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="promote-pool">{$t('pipeline.parity.poolSizeLabel')}</label>
                <input
                  id="promote-pool"
                  type="number"
                  min="1"
                  max="64"
                  class="cap-input mono tabular-nums"
                  bind:value={promotePoolSize}
                />
              </div>
            </div>

            <!-- Optional Flow & Route Binding -->
            <div class="bind-box">
              <div class="bind-box-title">
                <Icon name="link" size={13} />
                <span>{$t('pipeline.parity.bindSectionTitle')}</span>
              </div>

              <div class="field-group">
                <label class="field-label" for="promote-bind-flow">{$t('pipeline.parity.bindFlowLabel')}</label>
                <select
                  id="promote-bind-flow"
                  class="cap-input mono"
                  value={promoteBindFlowId}
                  on:change={handleBindFlowChange}
                >
                  <option value="">{$t('pipeline.parity.bindFlowNone')}</option>
                  {#each flows as f (f.id)}
                    <option value={f.id}>{flowLabel(f)}</option>
                  {/each}
                </select>
              </div>

              <div class="two-col">
                <div class="field-group">
                  <label class="field-label" for="promote-slug">{$t('pipeline.parity.routeSlugLabel')}</label>
                  <div class="slug-input-wrap">
                    <span class="slug-prefix mono">/gw/</span>
                    <input
                      id="promote-slug"
                      type="text"
                      class="cap-input slug-input mono"
                      bind:value={promoteRouteSlug}
                      placeholder={$t('pipeline.parity.routeSlugPlaceholder')}
                    />
                  </div>
                </div>

                <div class="field-group">
                  <label class="field-label" for="promote-header">{$t('pipeline.parity.targetHeaderLabel')}</label>
                  <input
                    id="promote-header"
                    type="text"
                    class="cap-input mono"
                    bind:value={promoteTargetHeader}
                    placeholder={$t('pipeline.parity.targetHeaderPlaceholder')}
                  />
                </div>
              </div>

              <div class="field-group">
                <label class="field-label" for="promote-route-name">{$t('pipeline.parity.routeNameLabel')}</label>
                <input
                  id="promote-route-name"
                  type="text"
                  class="cap-input"
                  bind:value={promoteRouteName}
                  placeholder={$t('pipeline.parity.routeNamePlaceholder')}
                />
              </div>

              <div class="intake-options-row">
                <label class="check-pill">
                  <input type="checkbox" bind:checked={promoteRequireProxy} />
                  <span>{$t('pipeline.parity.requireProxy')}</span>
                </label>
                <label class="check-pill">
                  <input type="checkbox" bind:checked={promoteRequireDevice} />
                  <span>{$t('pipeline.parity.requireDevice')}</span>
                </label>
              </div>
            </div>

            <div class="promote-cta-row">
              <Button
                variant="primary"
                size="md"
                icon="send"
                fullWidth={true}
                loading={promoting}
                on:click={handlePromoteSigner}
              >
                {$t('pipeline.parity.promoteBtn')}
              </Button>
            </div>
          </div>

          <!-- Promote Success Banner -->
          {#if promoteResult || snap?.promoted_signer_id}
            {@const showSignerId = promoteResult?.signer_id || snap?.promoted_signer_id}
            {@const showEndpoint = promoteResult?.endpoint_path || (snap?.promoted_route_slug ? `/gw/${snap.promoted_route_slug}` : '')}
            <div class="promote-success">
              <div class="promote-success-head">
                <div class="promote-success-title">
                  <Icon name="check-circle" size={16} />
                  <span>{$t('pipeline.parity.promoteSuccessTitle')}</span>
                </div>
                <Button
                  variant="success"
                  size="xs"
                  iconRight="arrow-right"
                  on:click={() => jumpToPipelineStage('publish-hub', 'gateway', $activeRECase)}
                >
                  {$t('pipeline.parity.goToGatewayBtn')}
                </Button>
              </div>

              <div class="promote-kv">
                {#if showSignerId}
                  <div class="kv-row">
                    <span class="kv-k">{$t('pipeline.parity.promotedSignerId')}</span>
                    <code class="kv-v">{showSignerId}</code>
                    <button type="button" class="mini-icon-btn" on:click={() => copyToClipboard(showSignerId)}>
                      <Icon name="copy" size={11} />
                    </button>
                  </div>
                {/if}
                {#if showEndpoint}
                  <div class="kv-row">
                    <span class="kv-k">{$t('pipeline.parity.promotedEndpoint')}</span>
                    <code class="kv-v accent">{showEndpoint}</code>
                    <button type="button" class="mini-icon-btn" on:click={() => copyToClipboard(showEndpoint)}>
                      <Icon name="copy" size={11} />
                    </button>
                  </div>
                {/if}
                {#if promoteResult?.script_path}
                  <div class="kv-row">
                    <span class="kv-k">{$t('pipeline.parity.promotedScriptPath')}</span>
                    <code
                      class="kv-v truncate"
                      class:privacy-blur-target={$privacyConfig.enabled}
                      title={maskTooltipPath(promoteResult.script_path, $privacyConfig, { isDir: false })}
                    >{maskLocalPath(promoteResult.script_path, $privacyConfig, { isDir: false })}</code>
                    <button type="button" class="mini-icon-btn" on:click={() => copyToClipboard(promoteResult.script_path)}>
                      <Icon name="copy" size={11} />
                    </button>
                  </div>
                {/if}
              </div>
            </div>
          {/if}
        </section>
      </div>
    </div>

  <!-- ==================== Tab 3: Embedded RE Notebook ==================== -->
  {:else if activeTab === 'notebook'}
    <div class="notebook-embed">
      <Notebook />
    </div>

  <!-- ==================== Tab 4: Multi-Model RE Harness & Writeup Studio ==================== -->
  {:else if activeTab === 'harness'}
    <div class="hub-scroll">
      <REHarnessPanel />
    </div>

  <!-- ==================== Tab 5: Unified Workspaces & Local Files ==================== -->
  {:else if activeTab === 'workspaces'}
    <div class="hub-scroll">
      <WorkspaceHubPanel
        onOpenSwarm={(ws) => openAISwarmDrawer({ caseId: ws?.id || $activeRECase?.id || '' })}
        onOpenTerminal={handleWorkspaceOpenTerminal}
        onSelectOverview={() => pipelineHubTab.set('overview')}
      />
    </div>

  <!-- ==================== Tab 6: Multi-Platform Package Vault ==================== -->
  {:else if activeTab === 'packages'}
    <div class="hub-scroll">
      <PackageVaultPanel
        onBindAndIntake={handlePackageBindAndIntake}
        onLaunchSwarm={handlePackageLaunchSwarm}
      />
    </div>

  <!-- ==================== Tab 6: Case Marketplace Preview ==================== -->
  {:else if activeTab === 'marketplace'}
    <div class="hub-scroll">
      <MarketplacePanel />
    </div>
  {/if}
</div>

<!-- ==================== New / Import APK Case Modal ==================== -->
{#if showNewCaseModal}
  <div class="modal-backdrop" role="presentation" on:click|self={closeNewCaseModal}>
    <div class="cap-card modal-panel" role="dialog" aria-modal="true" aria-labelledby="new-apk-modal-title">
      <div class="modal-head">
        <div>
          <h2 id="new-apk-modal-title" class="modal-title">{$t('pipeline.modal.title')}</h2>
          <p class="section-desc">{$t('pipeline.modal.subtitle')}</p>
        </div>
        <button type="button" class="mini-icon-btn" on:click={closeNewCaseModal} aria-label={$t('pipeline.modal.cancelBtn')}>
          <Icon name="x" size={14} />
        </button>
      </div>

      <div class="form-stack">
        <div class="field-group">
          <label class="field-label" for="modal-apk-path">{$t('pipeline.modal.apkPathLabel')}</label>
          <div class="inline-action-row">
            <input
              id="modal-apk-path"
              bind:this={modalApkInputEl}
              type="text"
              class="cap-input mono flex-1"
              bind:value={newCaseForm.target_apk}
              placeholder={$t('pipeline.modal.apkPathPlaceholder')}
            />
            <Button
              variant="secondary"
              size="sm"
              icon="folder"
              on:click={handlePickNewCaseTarget}
            >
              {$t('pipeline.modal.browseBtn')}
            </Button>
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
                  libs: Array.isArray(newApkScanInfo.native_libs) ? newApkScanInfo.native_libs.length : 0,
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
            <div class="inline-action-row">
              <input
                id="modal-target-so"
                type="text"
                class="cap-input mono flex-1"
                bind:value={newCaseForm.target_so}
                placeholder={$t('pipeline.modal.targetSoPlaceholder')}
              />
              <Button
                variant="secondary"
                size="sm"
                icon="folder"
                on:click={handlePickNewCaseBinary}
              >
                {$t('pipeline.modal.browseBtn')}
              </Button>
            </div>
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
        <Button variant="primary" size="sm" icon="check" loading={savingNewCase} on:click={handleCreateNewCase}>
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

  /* ==================== Top Command Bar ==================== */
  .cmd-bar {
    flex-shrink: 0;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    padding: 0 20px;
    display: flex;
    flex-direction: column;
  }

  .cmd-bar-top {
    min-height: 44px;
    padding: 7px 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .cmd-left {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .case-picker-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
  }

  .case-select {
    min-width: 190px;
    max-width: 270px;
    height: 28px;
    padding-right: 22px;
    font-size: var(--text-xs);
    border-color: var(--border-subtle);
  }

  .case-select:hover:not(:disabled) {
    border-color: var(--border-default);
  }

  .mode-toggle {
    display: inline-flex;
    align-items: center;
    height: 28px;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    gap: 2px;
  }

  .mode-seg {
    height: 22px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .mode-seg:hover:not(:disabled) {
    color: var(--text-primary);
  }

  .mode-seg.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
  }

  .cmd-right {
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .hub-copilot-btn {
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .hub-copilot-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .hub-copilot-btn.running {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .hub-copilot-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    animation: cap-pulse 1.5s ease-in-out infinite;
    flex-shrink: 0;
  }

  .hub-tab-row {
    display: flex;
    align-items: center;
    gap: 2px;
    border-top: 1px solid var(--border-subtle);
    overflow-x: auto;
  }

  .hub-tab {
    position: relative;
    height: 33px;
    padding: 0 10px;
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    white-space: nowrap;
    cursor: pointer;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .hub-tab:hover {
    color: var(--text-primary);
  }

  .hub-tab.active {
    color: var(--text-primary);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }

  .tab-pulse {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--accent);
    animation: cap-pulse 1.4s ease-in-out infinite;
  }

  .tab-ok-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--status-success);
  }

  .tab-badge {
    height: 15px;
    min-width: 16px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    font-size: 10px;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .hub-tab.active .tab-badge {
    color: var(--text-secondary);
  }

  .tab-preview-pill {
    height: 15px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 9.5px;
    font-weight: 600;
    letter-spacing: 0.02em;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  /* ==================== Scroll Area & 3-Zone Overview Layout ==================== */
  .hub-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 16px 20px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .overview-scroll {
    padding: 16px 20px 20px;
  }

  .overview-deck {
    width: 100%;
    max-width: 1440px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 16px;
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

  .panel-section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .section-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* ==================== ZONE 1: Unified Mission Command Deck ==================== */
  .mission-deck {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    overflow: hidden;
    transition: border-color var(--transition-fast);
  }

  .mission-deck.is-locked {
    border-color: var(--status-success-border);
  }

  .mission-deck-head {
    min-height: 40px;
    padding: 6px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .mission-switcher {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    gap: 2px;
  }

  .mission-tab {
    height: 24px;
    padding: 0 10px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .mission-tab:hover:not(.active) {
    color: var(--text-primary);
  }

  .mission-tab.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
  }

  .mission-locked-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    flex-shrink: 0;
  }

  .mission-head-right {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .mission-quiet-hint {
    font-size: var(--text-xs);
    color: var(--text-faint);
    white-space: nowrap;
  }

  .locked-inline-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 420px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .locked-inline-pill:hover {
    background: color-mix(in srgb, var(--status-success) 20%, transparent);
  }

  .locked-pill-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    flex-shrink: 0;
  }

  .locked-pill-k {
    font-weight: 600;
    flex-shrink: 0;
  }

  .locked-pill-v {
    color: var(--text-primary);
    min-width: 0;
  }

  .locked-status-tag {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--status-success);
  }

  .mission-deck-body {
    padding: 12px 14px;
  }

  /* ==================== ZONE 2: Unified 5-Stage Pipeline Strip ==================== */
  .pipeline-zone {
    gap: 10px;
  }

  .zone-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    min-height: 28px;
  }

  .zone-head-left {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .zone-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.01em;
    white-space: nowrap;
  }

  .zone-sep {
    width: 1px;
    height: 14px;
    background: var(--border-default);
    flex-shrink: 0;
  }

  .plat-pill-bar {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    gap: 2px;
    flex-wrap: wrap;
  }

  .plat-pill {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .plat-pill:hover:not(.active) {
    color: var(--text-primary);
  }

  .plat-pill.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
  }

  .zone-head-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-left: auto;
  }

  .context-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 220px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }

  .context-chip.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .chip-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    flex-shrink: 0;
  }

  .quiet-toggle-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .quiet-toggle-btn:hover:not(:disabled) {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .quiet-toggle-btn.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .quiet-toggle-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .platform-guide-drawer {
    margin-bottom: 2px;
  }

  /* ==================== 5-Stage Visual Pipeline DAG ==================== */
  .dag-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 16px minmax(0, 1fr) 16px minmax(0, 1fr) 16px minmax(0, 1fr) 16px minmax(0, 1fr);
    align-items: stretch;
    gap: 0;
  }

  .dag-node {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 12px 13px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 9px;
    min-height: 126px;
    min-width: 0;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast);
  }

  .dag-node:hover {
    border-color: var(--border-strong);
    background: var(--bg-elevated);
  }

  .dag-node.is-active {
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent-soft) 45%, var(--bg-surface));
  }

  .dag-node.is-ready {
    border-color: var(--border-default);
  }

  .dag-node.is-done {
    border-color: var(--status-success-border);
  }

  .dag-node.is-error {
    border-color: var(--status-danger-border);
  }

  .dag-node.is-skipped {
    opacity: 0.56;
    border-style: dashed;
    background: var(--bg-input);
  }

  .dag-node-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .dag-step-id {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .dag-order {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-faint);
    letter-spacing: 0.02em;
  }

  .dag-node.is-active .dag-order {
    color: var(--accent);
  }

  .dag-node.is-done .dag-order {
    color: var(--status-success);
  }

  .dag-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
  }

  .dag-node.is-active .dag-icon {
    color: var(--accent);
  }

  .dag-node.is-done .dag-icon {
    color: var(--status-success);
  }

  .dag-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 10.5px;
    font-weight: 500;
    color: var(--text-faint);
    white-space: nowrap;
  }

  .dag-status-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    flex-shrink: 0;
  }

  .dag-status-dot.pulse {
    animation: cap-pulse 1.6s ease-in-out infinite;
  }

  .dag-status.st-active,
  .dag-status.st-running {
    color: var(--accent);
    font-weight: 600;
  }

  .dag-status.st-done {
    color: var(--status-success);
    font-weight: 600;
  }

  .dag-status.st-ready {
    color: var(--status-info);
  }

  .dag-status.st-error {
    color: var(--status-danger);
    font-weight: 600;
  }

  .dag-node-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
    min-width: 0;
  }

  .dag-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .dag-summary {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.42;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  .dag-node-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .dag-counts {
    font-size: 10.5px;
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
    overflow: hidden;
  }

  .skipped-hint {
    color: var(--text-faint);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .count-dot {
    color: var(--text-faint);
  }

  .dag-enter-btn {
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .dag-enter-btn:hover,
  .dag-node:hover .dag-enter-btn {
    background: var(--bg-subtle);
    color: var(--text-primary);
  }

  .dag-enter-btn.primary {
    color: var(--accent);
    background: var(--accent-soft);
  }

  .dag-enter-btn.primary:hover {
    background: var(--accent);
    color: var(--text-inverse);
  }

  .dag-connector {
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-faint);
    position: relative;
  }

  .dag-connector.dimmed {
    opacity: 0.4;
  }

  .connector-line {
    position: absolute;
    left: 0;
    right: 5px;
    height: 1px;
    background: var(--border-subtle);
  }

  /* ==================== ZONE 3: 2-Column Operational Deck ==================== */
  .ops-deck {
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
    gap: 14px;
    align-items: start;
  }

  .ops-deck.is-compact {
    align-items: stretch;
  }

  .ops-card {
    padding: 13px 15px;
    display: flex;
    flex-direction: column;
    gap: 11px;
    border-color: var(--border-subtle);
    min-width: 0;
  }

  .ops-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    min-height: 24px;
  }

  .ops-head-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .ops-head-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .ops-card-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .ops-meta-text {
    font-size: 11px;
    color: var(--text-faint);
  }

  .ops-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
  }

  .ops-count-pill {
    height: 16px;
    min-width: 18px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  /* Compact Progressive-Disclosure Intake Body */
  .intake-compact-body,
  .intake-idle-body {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .intake-compact-foot {
    margin-top: auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .intake-target-line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .intake-target-apk {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    min-width: 0;
    flex: 1;
  }

  .intake-so-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 160px;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 10.5px;
    flex-shrink: 0;
  }

  .intake-stat-pills {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .stat-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
  }

  .stat-k {
    color: var(--text-faint);
    font-weight: 500;
  }

  .stat-v {
    color: var(--text-primary);
    font-weight: 600;
  }

  .stat-pill.tone-ok .stat-v {
    color: var(--status-success);
  }

  .stat-pill.tone-warn .stat-v {
    color: var(--status-warning);
  }

  .stat-pill.tone-danger .stat-v {
    color: var(--status-danger);
  }

  .inline-text-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    cursor: pointer;
    flex-shrink: 0;
    transition: color var(--transition-fast);
  }

  .inline-text-btn:hover {
    color: var(--accent);
  }

  .intake-quick-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .intake-quick-input-wrap {
    flex: 1;
    min-width: 0;
    height: 30px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 7px;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .intake-quick-input-wrap:hover {
    border-color: var(--border-strong);
  }

  .intake-quick-input-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .intake-quick-input {
    flex: 1;
    min-width: 0;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .intake-quick-input::placeholder {
    color: var(--text-faint);
  }

  .intake-idle-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .ops-hint-line {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.45;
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

  .field-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .intake-options-row {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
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

  /* Progress Panel */
  .progress-panel {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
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
    height: 5px;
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
    background: linear-gradient(90deg, var(--accent) 0%, var(--status-purple) 100%);
  }

  .steps-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .step-chip {
    height: 21px;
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

  /* Summary Metrics Grid (Expanded Intake) */
  .metrics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 8px;
  }

  .metric-card {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 5px;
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

  .metric-extra {
    font-size: 10.5px;
    color: var(--accent);
  }

  .extracted-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  /* ==================== Crisp Compact Next Steps List ==================== */
  .next-empty {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 11px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .next-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    margin: 0;
    padding: 0;
  }

  .next-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 4px;
    border-top: 1px solid var(--border-subtle);
    min-width: 0;
    transition: background var(--transition-fast);
  }

  .next-row:first-child {
    border-top: none;
    padding-top: 2px;
  }

  .next-row:last-child {
    padding-bottom: 2px;
  }

  .next-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--accent);
  }

  .next-dot.sev-high {
    background: var(--status-danger);
  }

  .next-dot.sev-medium {
    background: var(--status-warning);
  }

  .next-dot.sev-info {
    background: var(--status-info);
  }

  .next-row-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .next-row-top {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .next-row-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .next-row-stage {
    font-size: 10px;
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .next-row-detail {
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.35;
  }

  .next-row-btn {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .next-row-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .next-row-btn.high {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .next-row-btn.high:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  /* ==================== Tab 2: Parity & Promote ==================== */
  .parity-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.15fr);
    gap: 14px;
    align-items: start;
  }

  .parity-card {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .card-head {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .card-head-title {
    display: flex;
    align-items: center;
    gap: 7px;
    color: var(--accent);
  }

  .card-head-title h2 {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
  }

  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .two-col {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .cap-textarea {
    width: 100%;
    padding: 8px 10px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    resize: vertical;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .cap-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .code-area {
    background: var(--terminal-bg);
    color: var(--text-primary);
    font-size: 11.5px;
    tab-size: 2;
  }

  .quick-fields {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .quick-fields-label {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .quick-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .quick-chip {
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10.5px;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .quick-chip:hover,
  .quick-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .seg-mini {
    display: grid;
    grid-template-columns: 1fr 1fr;
    height: 30px;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    gap: 2px;
  }

  .seg-mini-btn {
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .seg-mini-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .parity-footer-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 4px;
  }

  .parity-banner {
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .parity-banner.is-match {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .parity-banner.is-mismatch {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .parity-banner-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .parity-banner-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-base);
    font-weight: 700;
  }

  .parity-banner.is-match .parity-banner-title {
    color: var(--status-success);
  }

  .parity-banner.is-mismatch .parity-banner-title {
    color: var(--status-danger);
  }

  .parity-banner-meta {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .parity-diff-summary {
    font-size: 11.5px;
    color: var(--text-primary);
  }

  .diff-compare {
    display: flex;
    flex-direction: column;
    gap: 5px;
    background: var(--bg-input);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    border: 1px solid var(--border-subtle);
  }

  .diff-row {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .diff-k {
    font-size: 10px;
    color: var(--text-muted);
  }

  .diff-v {
    font-size: 11.5px;
    color: var(--text-primary);
    word-break: break-all;
  }

  .prefill-notice {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  .text-link-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: 11px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
  }

  .text-link-btn:hover {
    color: var(--accent-hover);
  }

  .bind-box {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .bind-box-title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 700;
    color: var(--text-primary);
  }

  .slug-input-wrap {
    display: flex;
    align-items: center;
  }

  .slug-prefix {
    height: 30px;
    padding: 0 8px;
    display: inline-flex;
    align-items: center;
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    border-right: none;
    border-radius: var(--radius-sm) 0 0 var(--radius-sm);
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .slug-input {
    border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
    flex: 1;
    min-width: 0;
  }

  .promote-cta-row {
    padding-top: 2px;
  }

  .promote-success {
    border-radius: var(--radius-md);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .promote-success-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .promote-success-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--status-success);
    font-size: var(--text-sm);
    font-weight: 700;
  }

  .promote-kv {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .kv-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
  }

  .kv-k {
    color: var(--text-muted);
    min-width: 84px;
    flex-shrink: 0;
  }

  .kv-v {
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .kv-v.accent {
    color: var(--accent);
    font-weight: 700;
  }

  .mini-icon-btn {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
  }

  .mini-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* ==================== New Case Modal ==================== */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(0, 0, 0, 0.58);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-panel {
    width: 100%;
    max-width: 560px;
    padding: 18px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    box-shadow: var(--shadow-lg);
  }

  .modal-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .modal-title {
    font-size: var(--text-lg);
    font-weight: 700;
    color: var(--text-primary);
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

  .scan-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--status-success);
    margin-top: 2px;
  }

  .modal-foot {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  /* ==================== Target Breakthrough Embedded View (Zone 1) ==================== */
  .bt-hub-composer {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bt-hub-input-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .bt-hub-input-wrap {
    flex: 1 1 360px;
    display: flex;
    align-items: center;
    gap: 8px;
    height: 34px;
    padding: 0 11px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .bt-hub-input-wrap:hover {
    border-color: var(--border-strong);
  }

  .bt-hub-input-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .bt-input-icon {
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    opacity: 0.85;
  }

  .bt-hub-input {
    flex: 1;
    min-width: 0;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-base);
    outline: none;
  }

  .bt-hub-input::placeholder {
    color: var(--text-faint);
  }

  .bt-hub-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .bt-hub-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast), background var(--transition-fast);
  }

  .bt-hub-chip:hover {
    border-color: var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-primary);
  }

  .bt-locked-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .bt-locked-meta {
    flex: 1 1 320px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .bt-locked-endpoint {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .bt-locked-url {
    flex: 1 1 180px;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .bt-locked-oracle {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--status-success);
  }

  .bt-oracle-label {
    font-weight: 600;
    flex-shrink: 0;
  }

  .bt-oracle-val {
    color: var(--text-secondary);
    min-width: 0;
  }

  .bt-locked-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  /* ==================== Responsive Breakpoints ==================== */
  @media (max-width: 1180px) {
    .dag-grid {
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 10px;
    }

    .dag-connector {
      display: none;
    }

    .parity-grid {
      grid-template-columns: 1fr;
    }
  }

  @media (max-width: 1024px) {
    .ops-deck {
      grid-template-columns: 1fr;
    }
  }

  @media (max-width: 780px) {
    .intake-form-grid,
    .two-col {
      grid-template-columns: 1fr;
    }
  }
</style>
