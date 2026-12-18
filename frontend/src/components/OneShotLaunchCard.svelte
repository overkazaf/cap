<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/oneShotIntel.js'
  import '../lib/locales/preflight.js'
  import '../lib/locales/workflow.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { activeRECase, refreshRECases } from '../lib/notebookState.js'
  import { isAIConfigured } from '../lib/aiState.js'
  import { openAISwarmDrawer, aiDrawerMode } from '../lib/aiAgentState.js'
  import { aiDrawerFullscreen } from '../lib/aiSwarmState.js'
  import { breakthroughDossier } from '../lib/breakthroughState.js'
  import { selectedAgentSkillIds } from '../lib/reHarnessState.js'
  import { pkgVaultItems, refreshPackages } from '../lib/pkgVaultState.js'
  import { pipelineHubTab } from '../lib/pipelineState.js'
  import { navigate } from '../lib/navigation.js'
  import { activeTargetPlatform } from '../lib/platformWorkflow.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import { formatBytes } from '../lib/format.js'
  import { copyTextWithFeedback, pickNativePath } from '../lib/exportUtils.js'
  import { toast } from '../lib/toast.js'
  import {
    INTEL_SOURCES,
    DEFAULT_ONESHOT_INTEL_POLICY,
    MAX_ONESHOT_IMAGES,
    MAX_ONESHOT_IMAGE_BYTES,
    createDefaultIntelPolicy,
    normalizeIntelPolicy,
    toggleIntelSource,
    getIntelSourceMeta,
    formatIntelRelevancePct,
    isSafeExternalUrl,
    buildSuggestedIntelQuery,
    searchExternalIntel,
    fetchExternalIntelDoc,
    startOneShotReverse,
    validateImageAttachment,
    formatBytesCompact,
    hasReadLocalImageRpc,
    readLocalImageBase64,
  } from '../lib/intelState.js'
  import {
    activeDownloadCount,
    initDownloadListeners,
    enqueueDownload,
    isValidDownloadURL,
  } from '../lib/pkgDownloadState.js'
  import { runLaunchPreflight, hasBlockingPreflight } from '../lib/preflightState.js'
  import {
    workflows,
    activeWorkflowRun,
    workflowRecommendations,
    detectPlatformFromIntent,
    initWorkflowListeners,
    listWorkflows,
    recommendWorkflowsForIntent,
    startWorkflowRun,
    hasStartWorkflowRunRpc,
    openWorkflowStudio,
    summarizeRunProgress,
  } from '../lib/workflowState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Select from './ui/Select.svelte'
  import SegmentedTabs from './ui/SegmentedTabs.svelte'
  import CollapsibleDrawer from './ui/CollapsibleDrawer.svelte'
  import CodePayloadViewer from './ui/CodePayloadViewer.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'
  import PackageDownloadManager from './PackageDownloadManager.svelte'
  import LaunchPreflightModal from './LaunchPreflightModal.svelte'

  export let embedded = false

  let destroyed = false
  let goalInputEl = null
  let cardEl = null
  let intelMenuEl = null
  let fileInputEl = null
  let intelPopoverOpen = false

  let goal = ''
  let includeDynamic = false
  let intelPolicy = createDefaultIntelPolicy()

  // Optional target binding: '' = follow active case (if any), 'none' = explicit goal-only,
  // 'pkg:<id>' = bound Package Vault item, or 'dl:<id>' = bound direct downloaded package
  let bindingChoice = ''
  let downloadedTarget = null
  let downloadDrawerOpen = false

  // Multimodal visual screenshot context state
  let contextImages = []
  let dragDepth = 0
  let dragActive = false
  let lightboxImage = null
  let imageSeq = 0

  // Inline Preview Intel drawer state
  let previewOpen = false
  let searchingIntel = false
  let launching = false
  let preflightChecking = false
  let preflightModalOpen = false
  let preflightResult = null
  let pendingFreshCaseHint = null
  let previewResult = null
  let previewError = ''
  let selectedIntelMap = {} // key -> normalized IntelItem
  let activeDocUrl = ''
  let docCache = {} // url -> { loading, data, error }
  let unsubDownloadListener = null
  let unsubWorkflowListener = null

  // Iterative workflow intent recommendation & selection state
  let selectedWorkflowId = ''
  let workflowUserSelected = false
  let workflowUserSelectedPlatform = ''
  let lastDetectedPlatform = ''
  let lastRequestedPlatform = ''
  let wfRecTimer = null
  let wfRecGen = 0
  let lastWfRecSig = ''

  onMount(() => {
    unsubDownloadListener = initDownloadListeners()
    unsubWorkflowListener = initWorkflowListeners()
    void listWorkflows().catch(() => {})
  })

  onDestroy(() => {
    destroyed = true
    if (wfRecTimer) {
      clearTimeout(wfRecTimer)
      wfRecTimer = null
    }
    if (typeof unsubDownloadListener === 'function') {
      unsubDownloadListener()
      unsubDownloadListener = null
    }
    if (typeof unsubWorkflowListener === 'function') {
      unsubWorkflowListener()
      unsubWorkflowListener = null
    }
  })

  export async function focusGoal() {
    await tick()
    if (cardEl && typeof cardEl.scrollIntoView === 'function') {
      cardEl.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
    goalInputEl?.focus?.()
  }

  $: vaultList = Array.isArray($pkgVaultItems) ? $pkgVaultItems : []
  $: hasActiveCaseTarget = Boolean(
    $activeRECase && ($activeRECase.target_apk || $activeRECase.package_name || $activeRECase.target_so),
  )
  $: if (!hasActiveCaseTarget && bindingChoice === 'none') {
    bindingChoice = ''
  }

  $: boundTarget = resolveBoundTarget(
    bindingChoice,
    $activeRECase,
    vaultList,
    $activeTargetPlatform,
    downloadedTarget,
  )
  $: hasAnyTargetBinding = Boolean(
    boundTarget.targetApk || boundTarget.targetPath || boundTarget.packageName || boundTarget.targetSo,
  )
  $: canAddMoreImages = contextImages.length < MAX_ONESHOT_IMAGES
  $: nativeImagePickerAvailable = hasReadLocalImageRpc()
  $: defaultDownloadPlatform = mapToDownloadPlatform($activeTargetPlatform)

  $: selectedIntelList = Object.values(selectedIntelMap)
  $: selectedIntelCount = selectedIntelList.length
  $: previewItems = Array.isArray(previewResult?.items) ? previewResult.items : []
  $: activeSourceCount = Array.isArray(intelPolicy?.sources) ? intelPolicy.sources.length : 0

  $: workflowList = Array.isArray($workflows) ? $workflows : []
  $: topWorkflowRec =
    Array.isArray($workflowRecommendations) && $workflowRecommendations.length > 0
      ? $workflowRecommendations[0]
      : null
  $: recommendedWorkflowId = topWorkflowRec?.workflow_id || workflowList[0]?.id || ''
  $: if (
    (!selectedWorkflowId || !workflowList.some((w) => w.id === selectedWorkflowId)) &&
    recommendedWorkflowId
  ) {
    selectedWorkflowId = recommendedWorkflowId
  }
  $: selectedWorkflow =
    workflowList.find((w) => w.id === selectedWorkflowId) || workflowList[0] || null
  $: isRecommendedSelected = Boolean(
    selectedWorkflow && recommendedWorkflowId && selectedWorkflow.id === recommendedWorkflowId,
  )
  $: selectedWorkflowMaxIter = Number(selectedWorkflow?.loop_policy?.max_iterations) || 0
  $: selectedWorkflowLoopEnabled = Boolean(
    selectedWorkflow?.loop_policy?.enabled && selectedWorkflowMaxIter > 0,
  )

  $: fallbackPlatform = String(boundTarget.platform || $activeTargetPlatform || 'android')
    .trim()
    .toLowerCase()
  $: wfRecTargetPath = String(boundTarget.targetPath || boundTarget.targetApk || '').trim()
  $: detectedPlatform =
    detectPlatformFromIntent(String(goal || '').trim(), wfRecTargetPath, fallbackPlatform) ||
    fallbackPlatform
  $: detectedPlatformMeta = getDetectedPlatformMeta(detectedPlatform, $t)
  $: if (detectedPlatform !== lastDetectedPlatform) {
    const prevPlatform = lastDetectedPlatform
    lastDetectedPlatform = detectedPlatform
    if (prevPlatform && workflowUserSelected && workflowUserSelectedPlatform !== detectedPlatform) {
      workflowUserSelected = false
      workflowUserSelectedPlatform = ''
    }
  }
  $: wfRecSig = `${String(goal || '').trim()}|${detectedPlatform}|${boundTarget.packageName}|${wfRecTargetPath}|${includeDynamic ? '1' : '0'}|${hasAnyTargetBinding ? '1' : '0'}`
  $: if (wfRecSig !== lastWfRecSig) {
    lastWfRecSig = wfRecSig
    scheduleWorkflowRecommendation(
      String(goal || '').trim(),
      detectedPlatform,
      wfRecTargetPath,
      Boolean(includeDynamic),
      hasAnyTargetBinding,
    )
  }

  $: workflowSelectOptions = buildWorkflowSelectOptions(
    workflowList,
    recommendedWorkflowId,
    topWorkflowRec,
    $t,
  )
  $: targetSelectOptions = buildTargetSelectOptions(
    hasActiveCaseTarget,
    $activeRECase,
    downloadedTarget,
    vaultList,
    $t,
  )

  $: activeRunDef = $activeWorkflowRun?.workflow_id
    ? workflowList.find((w) => w.id === $activeWorkflowRun.workflow_id) || null
    : null
  $: activeRunProgress = summarizeRunProgress($activeWorkflowRun, activeRunDef)
  $: showActiveWorkflowStrip = Boolean($activeWorkflowRun && activeRunProgress.isActive)
  $: activeRunTitle =
    $activeWorkflowRun?.workflow_name ||
    activeRunDef?.name ||
    $activeWorkflowRun?.workflow_id ||
    ''

  $: modeTabItems = [
    {
      id: 'static',
      label: embedded ? $t('oneShotIntel.card.modePureStaticShort') : $t('oneShotIntel.card.modePureStatic'),
      icon: 'shield-check',
      title: $t('oneShotIntel.card.modePureStatic'),
    },
    {
      id: 'dynamic',
      label: embedded ? $t('oneShotIntel.card.modeWithDynamicShort') : $t('oneShotIntel.card.modeWithDynamic'),
      icon: 'smartphone',
      title: $t('oneShotIntel.card.modeWithDynamic'),
    },
  ]

  function mapToDownloadPlatform(activePlatform) {
    const clean = String(activePlatform || '').trim().toLowerCase()
    if (clean === 'android' || clean === 'ios' || clean === 'miniapp') return clean
    return 'auto'
  }

  function handleWindowClick(e) {
    if (intelPopoverOpen && intelMenuEl && !intelMenuEl.contains(e.target)) {
      intelPopoverOpen = false
    }
  }

  function handleWindowKeydown(e) {
    if (e.key === 'Escape') {
      if (lightboxImage) {
        lightboxImage = null
        return
      }
      if (intelPopoverOpen) {
        intelPopoverOpen = false
      }
    }
  }

  function isAndroidPackageTarget(filePath, platform = '') {
    const cleanPath = String(filePath || '').trim().toLowerCase()
    const cleanPlat = String(platform || '').trim().toLowerCase()
    if (cleanPlat === 'android') return true
    if (
      cleanPath.endsWith('.apk') ||
      cleanPath.endsWith('.aab') ||
      cleanPath.endsWith('.xapk') ||
      cleanPath.endsWith('.apks')
    ) {
      return !cleanPlat || cleanPlat === 'android'
    }
    return false
  }

  function resolveBoundTarget(choice, activeCase, vaultItems, activePlatform = 'android', dlTarget = null) {
    const defaultPlatform = String(activePlatform || 'android').trim().toLowerCase() || 'android'
    if (choice === 'none') {
      return {
        label: '',
        targetApk: '',
        targetPath: '',
        packageId: '',
        packageName: '',
        targetSo: '',
        platform: defaultPlatform,
        source: 'none',
      }
    }
    if (choice && choice.startsWith('dl:') && dlTarget && dlTarget.id === choice.slice(3)) {
      const dlPlatform = String(dlTarget.platform || '').trim().toLowerCase() || defaultPlatform
      const rawPath = String(dlTarget.targetPath || '').trim()
      const isAndroid = isAndroidPackageTarget(rawPath, dlPlatform)
      return {
        label: String(dlTarget.label || baseFileName(rawPath)).trim(),
        targetApk: isAndroid ? rawPath : '',
        targetPath: rawPath,
        packageId: '',
        packageName: '',
        targetSo: '',
        platform: dlPlatform,
        source: 'download',
      }
    }
    if (choice && choice.startsWith('pkg:')) {
      const pkgId = choice.slice(4)
      const found = (vaultItems || []).find((p) => p && p.id === pkgId)
      if (found) {
        const pkgPlatform = String(found.platform || '').trim().toLowerCase() || defaultPlatform
        const rawPath = String(found.file_path || '').trim()
        const isAndroid = isAndroidPackageTarget(rawPath, pkgPlatform)
        return {
          label: String(found.name || found.file_name || found.package_name || '').trim(),
          targetApk: isAndroid ? rawPath : '',
          targetPath: rawPath,
          packageId: String(found.id || '').trim(),
          packageName: String(found.package_name || '').trim(),
          targetSo: String(found.primary_so || '').trim(),
          platform: pkgPlatform,
          source: 'vault',
        }
      }
    }
    if (activeCase && (activeCase.target_apk || activeCase.package_name || activeCase.target_so)) {
      const rawApk = String(activeCase.target_apk || '').trim()
      const isAndroid = rawApk ? isAndroidPackageTarget(rawApk, defaultPlatform) : defaultPlatform === 'android'
      return {
        label: String(activeCase.name || activeCase.package_name || '').trim(),
        targetApk: isAndroid ? rawApk : '',
        targetPath: rawApk,
        packageId: '',
        packageName: String(activeCase.package_name || '').trim(),
        targetSo: String(activeCase.target_so || '').trim(),
        platform: defaultPlatform,
        source: 'case',
      }
    }
    return {
      label: '',
      targetApk: '',
      targetPath: '',
      packageId: '',
      packageName: '',
      targetSo: '',
      platform: defaultPlatform,
      source: 'none',
    }
  }

  function intelKey(item) {
    return String(item?.url || item?.id || '').trim().toLowerCase()
  }

  function isIntelSelected(item, map) {
    const k = intelKey(item)
    return Boolean(k && map && Object.prototype.hasOwnProperty.call(map, k))
  }

  function toggleIntelSelection(item) {
    const k = intelKey(item)
    if (!k) return
    const next = { ...selectedIntelMap }
    if (Object.prototype.hasOwnProperty.call(next, k)) {
      delete next[k]
    } else {
      next[k] = item
    }
    selectedIntelMap = next
  }

  function selectAllPreviewIntel() {
    const next = { ...selectedIntelMap }
    for (const item of previewItems) {
      const k = intelKey(item)
      if (k) next[k] = item
    }
    selectedIntelMap = next
  }

  function clearSelectedIntel() {
    selectedIntelMap = {}
  }

  function handleToggleAutoScout(e) {
    const checked =
      typeof e === 'boolean'
        ? e
        : typeof e?.detail?.checked === 'boolean'
          ? e.detail.checked
          : Boolean(e?.currentTarget?.checked)
    const cur = normalizeIntelPolicy(intelPolicy)
    const nextSources =
      checked && cur.sources.length === 0
        ? [...DEFAULT_ONESHOT_INTEL_POLICY.sources]
        : cur.sources
    intelPolicy = {
      ...cur,
      sources: nextSources,
      enabled: checked ? true : nextSources.length > 0 && cur.enabled,
      auto_scout_first: checked,
    }
  }

  function handleToggleSource(sourceId) {
    const next = toggleIntelSource(intelPolicy, sourceId)
    if (next.sources.length === 0) {
      intelPolicy = {
        ...next,
        enabled: false,
        auto_scout_first: false,
      }
    } else {
      intelPolicy = {
        ...next,
        enabled: true,
      }
    }
  }

  function getDetectedPlatformMeta(plat, tr) {
    const clean = String(plat || '').trim().toLowerCase()
    switch (clean) {
      case 'android':
        return { id: 'android', icon: 'smartphone', tone: 'success', label: tr('wf.platforms.android') }
      case 'ios':
        return { id: 'ios', icon: 'cpu', tone: 'info', label: tr('wf.platforms.ios') }
      case 'windows':
        return { id: 'windows', icon: 'terminal', tone: 'accent', label: tr('wf.platforms.windows') }
      case 'macos':
        return { id: 'macos', icon: 'terminal', tone: 'accent', label: tr('wf.platforms.macos') }
      case 'desktop':
        return { id: 'desktop', icon: 'terminal', tone: 'accent', label: tr('wf.platforms.desktop') }
      case 'miniapp':
        return { id: 'miniapp', icon: 'puzzle', tone: 'purple', label: tr('wf.platforms.miniapp') }
      case 'web':
        return { id: 'web', icon: 'globe', tone: 'warning', label: tr('wf.platforms.web') }
      default:
        return null
    }
  }

  function inferQuickIntentKind(rawGoal, hasTarget) {
    const clean = String(rawGoal || '').trim()
    if (/(下载|download|获取最新|pull\s+apk|拉取)/i.test(clean)) {
      return 'acquire_and_analyze'
    }
    if (!hasTarget && /(抓包|流量|har|curl|capture)/i.test(clean)) {
      return 'capture_live'
    }
    return hasTarget ? 'analyze_existing' : ''
  }

  function scheduleWorkflowRecommendation(goalText, platform, targetPath, hasHardening, hasTarget) {
    if (wfRecTimer) {
      clearTimeout(wfRecTimer)
      wfRecTimer = null
    }
    const gen = ++wfRecGen
    const platformChanged = Boolean(lastRequestedPlatform && platform !== lastRequestedPlatform)
    lastRequestedPlatform = platform
    const delayMs = gen === 1 || platformChanged ? 0 : 220
    wfRecTimer = setTimeout(async () => {
      wfRecTimer = null
      try {
        const recs = await recommendWorkflowsForIntent({
          intent_kind: inferQuickIntentKind(goalText, hasTarget),
          platform,
          target_path: targetPath,
          goal: goalText,
          has_hardening: hasHardening,
        })
        if (destroyed || gen !== wfRecGen) return
        const topId = recs?.[0]?.workflow_id || ''
        const manualOverrideActive =
          workflowUserSelected && workflowUserSelectedPlatform === platform
        if (
          topId &&
          (!manualOverrideActive || !workflowList.some((w) => w.id === selectedWorkflowId))
        ) {
          selectedWorkflowId = topId
        }
      } catch (_) {}
    }, delayMs)
  }

  function buildWorkflowSelectOptions(list, recId, topRec, tr) {
    if (!Array.isArray(list) || list.length === 0) return []
    const ordered = [...list].sort((a, b) => {
      if (a.id === recId && b.id !== recId) return -1
      if (b.id === recId && a.id !== recId) return 1
      if (Boolean(a.builtin) !== Boolean(b.builtin)) return a.builtin ? -1 : 1
      return 0
    })
    return ordered.map((wf) => {
      const isRec = wf.id === recId
      const maxIter = Number(wf.loop_policy?.max_iterations) || 0
      const loopEnabled = Boolean(wf.loop_policy?.enabled && maxIter > 0)
      let badge = ''
      if (isRec) {
        badge = tr('oneShotIntel.card.workflowAutoBadge')
      } else if (!wf.builtin) {
        badge = tr('oneShotIntel.card.workflowCustomBadge')
      } else if (loopEnabled) {
        badge = tr('oneShotIntel.card.workflowLoopBadge', { max: maxIter })
      }
      const descParts = []
      if (isRec && topRec?.reason) descParts.push(topRec.reason)
      if (wf.description) descParts.push(wf.description)
      return {
        value: wf.id,
        label: wf.name,
        desc: descParts.join(' — '),
        badge,
        icon: wf.builtin ? 'repeat' : 'sparkles',
      }
    })
  }

  function buildTargetSelectOptions(hasActiveCase, activeCase, dlTarget, vaultItems, tr) {
    const opts = []
    if (hasActiveCase) {
      opts.push({
        value: '',
        label: `${tr('oneShotIntel.card.activeCaseTarget')}: ${activeCase?.package_name || activeCase?.name || ''}`,
        desc: activeCase?.target_apk ? baseFileName(activeCase.target_apk) : '',
        icon: 'folder',
      })
      opts.push({
        value: 'none',
        label: tr('oneShotIntel.card.noPkgBound'),
        icon: 'sparkles',
      })
    } else {
      opts.push({
        value: '',
        label: tr('oneShotIntel.card.noPkgBound'),
        icon: 'sparkles',
      })
    }
    if (dlTarget) {
      opts.push({
        value: `dl:${dlTarget.id}`,
        label: `${tr('oneShotIntel.card.downloadedTargetPrefix')}: ${dlTarget.label}`,
        desc: dlTarget.targetPath ? baseFileName(dlTarget.targetPath) : '',
        icon: 'download',
      })
    }
    for (const pkg of vaultItems || []) {
      if (!pkg?.id) continue
      opts.push({
        value: `pkg:${pkg.id}`,
        label: pkg.name || pkg.file_name || pkg.id,
        desc: pkg.package_name || pkg.file_name || '',
        icon: 'box',
      })
    }
    return opts
  }

  function handleTargetSelectChange(e) {
    bindingChoice = String(e?.detail?.value ?? '')
  }

  function handleWorkflowSelectChange(e) {
    const nextId = String(e?.detail?.value || '').trim()
    if (!nextId) return
    selectedWorkflowId = nextId
    workflowUserSelected = nextId !== recommendedWorkflowId
    workflowUserSelectedPlatform = workflowUserSelected ? detectedPlatform : ''
  }

  function handlePreflightWorkflowChange(e) {
    const nextId = String(e?.detail?.workflowId || '').trim()
    if (!nextId) return
    selectedWorkflowId = nextId
    workflowUserSelected = nextId !== recommendedWorkflowId
    workflowUserSelectedPlatform = workflowUserSelected ? detectedPlatform : ''
  }

  function handleEditWorkflowClick() {
    openWorkflowStudio({
      mode: 'builder',
      workflowId: selectedWorkflowId || recommendedWorkflowId || '',
    })
  }

  function handleViewLiveWorkflow() {
    const run = $activeWorkflowRun
    openWorkflowStudio({
      mode: 'live',
      workflowId: run?.workflow_id || selectedWorkflowId || '',
      runId: run?.id || '',
    })
  }

  function handleOpenActiveSwarm() {
    const run = $activeWorkflowRun
    const caseId = String(run?.case_id || $activeRECase?.id || '').trim()
    const runGoal = String(run?.goal || goal || '').trim()
    aiDrawerMode.set('swarm')
    aiDrawerFullscreen.set(true)
    openAISwarmDrawer({ caseId, goal: runGoal })
  }

  function clearBinding() {
    downloadedTarget = null
    bindingChoice = hasActiveCaseTarget ? 'none' : ''
  }

  function openPackagesVault() {
    pipelineHubTab.set('packages')
  }

  function isSourceActive(policy, sourceId) {
    return Array.isArray(policy?.sources) && policy.sources.includes(sourceId)
  }

  function baseFileName(rawPath) {
    const clean = String(rawPath || '').trim()
    if (!clean) return ''
    const parts = clean.replace(/\\/g, '/').split('/').filter(Boolean)
    return parts[parts.length - 1] || clean
  }

  async function handlePreviewIntel() {
    if (searchingIntel) return
    const cleanGoal = String(goal || '').trim()
    const query = buildSuggestedIntelQuery({
      goal: cleanGoal,
      packageName: boundTarget.packageName,
      targetSO: boundTarget.targetSo,
      role: 'static-analyst',
      platform: boundTarget.platform || $activeTargetPlatform || 'android',
    })

    if (!cleanGoal && !boundTarget.packageName && !boundTarget.targetSo) {
      toast.warning(translate('oneShotIntel.card.goalRequiredToast'))
      goalInputEl?.focus?.()
      return
    }

    searchingIntel = true
    previewOpen = true
    previewError = ''
    try {
      const res = await searchExternalIntel({
        query,
        sources: intelPolicy.sources,
        max_per_src: intelPolicy.max_per_source,
        target_hint: boundTarget.packageName || baseFileName(boundTarget.targetSo),
      })
      if (destroyed) return
      previewResult = res
    } catch (err) {
      if (destroyed) return
      const errMsg = err?.message || String(err || 'unknown')
      previewError = errMsg
      toast.error(translate('oneShotIntel.card.searchFailedToast', { error: errMsg }))
    } finally {
      if (!destroyed) searchingIntel = false
    }
  }

  async function handleInspectDoc(item) {
    const url = String(item?.url || '').trim()
    if (!url) return
    if (activeDocUrl === url) {
      activeDocUrl = ''
      return
    }
    activeDocUrl = url
    if (docCache[url]?.data || docCache[url]?.loading) return

    docCache = {
      ...docCache,
      [url]: { loading: true, data: null, error: '' },
    }
    try {
      const doc = await fetchExternalIntelDoc(url)
      if (destroyed) return
      docCache = {
        ...docCache,
        [url]: { loading: false, data: doc, error: '' },
      }
    } catch (err) {
      if (destroyed) return
      const errMsg = err?.message || String(err || 'unknown')
      docCache = {
        ...docCache,
        [url]: { loading: false, data: null, error: errMsg },
      }
      toast.error(translate('oneShotIntel.card.docFailedToast', { error: errMsg }))
    }
  }

  function handleCopyUrl(url) {
    const clean = String(url || '').trim()
    if (!clean) return
    void copyTextWithFeedback(clean, { label: translate('ui.urlCopied') })
  }

  async function handleLaunchOneShot() {
    if (launching || preflightChecking) return
    const cleanGoal = String(goal || '').trim()
    if (!cleanGoal) {
      toast.warning(translate('oneShotIntel.card.goalRequiredToast'))
      goalInputEl?.focus?.()
      return
    }
    if (!$isAIConfigured) {
      toast.error(translate('oneShotIntel.card.noAIProfileToast'))
      return
    }

    const activeCase = $activeRECase
    const followActiveCase = bindingChoice === ''
    const unbindStaleChoice = bindingChoice === 'none'
    const caseId = followActiveCase ? String(activeCase?.id || '').trim() : ''
    const caseName = followActiveCase
      ? String(activeCase?.name || boundTarget.label || '').trim()
      : unbindStaleChoice
        ? ''
        : String(boundTarget.label || '').trim()
    const targetPlatform = unbindStaleChoice ? '' : boundTarget.platform || $activeTargetPlatform || 'android'

    preflightChecking = true
    try {
      const preflightRes = await runLaunchPreflight(
        {
          goal: cleanGoal,
          target_apk: boundTarget.targetApk,
          target_path: boundTarget.targetPath,
          package_id: boundTarget.packageId,
          target_platform: targetPlatform,
          case_id: caseId,
          case_name: caseName,
          case_package_name: boundTarget.packageName,
          unbind_stale_target: bindingChoice === 'none',
          execution_mode: includeDynamic ? 'adaptive' : 'oneshot',
          context_image_count: contextImages.length,
        },
        { vaultItems: vaultList },
      )
      if (destroyed) return
      if (hasBlockingPreflight(preflightRes)) {
        preflightResult = preflightRes
        preflightModalOpen = true
        return
      }
      const intentRecId = String(preflightRes?.intent?.recommended_workflow_id || '').trim()
      const manualOverrideActive =
        workflowUserSelected && workflowUserSelectedPlatform === detectedPlatform
      if (
        intentRecId &&
        !manualOverrideActive &&
        workflowList.some((w) => w.id === intentRecId)
      ) {
        selectedWorkflowId = intentRecId
      }
    } finally {
      if (!destroyed) preflightChecking = false
    }

    const carriedHint = pendingFreshCaseHint
    pendingFreshCaseHint = null
    await executeOneShotLaunch(carriedHint)
  }

  async function executeOneShotLaunch(patch = null) {
    if (launching) return
    const cleanGoal = String(goal || '').trim()
    if (!cleanGoal) return

    const activeCase = $activeRECase
    const useFreshCase = Boolean(patch?.create_fresh_case)
    const freshCaseName = String(patch?.fresh_case_name || '').trim()
    const unbindStale = Boolean(patch?.unbind_stale_target || bindingChoice === 'none')
    const switchedTargetPkg =
      patch?.action_id === 'pull_device_match' ||
      patch?.action_id === 'download_completed_pkg' ||
      patch?.action_id === 'select_vault_match' ||
      patch?.action_id === 'pick_local_file'

    const caseId = useFreshCase ? '' : String(activeCase?.id || '').trim()
    const caseName = useFreshCase
      ? freshCaseName
      : String(activeCase?.name || boundTarget.label || '').trim()
    const flowId =
      useFreshCase || unbindStale || switchedTargetPkg
        ? ''
        : String($breakthroughDossier?.flow_id || '').trim()

    const effectiveTargetPlatform =
      String(patch?.target_platform || '').trim() ||
      detectedPlatform ||
      boundTarget.platform ||
      $activeTargetPlatform ||
      'android'
    const effectiveTargetApk =
      patch && patch.action_id && patch.action_id !== 'continue_bound'
        ? String(patch.target_apk || '').trim()
        : boundTarget.targetApk
    const effectiveTargetPath =
      patch && patch.action_id && patch.action_id !== 'continue_bound'
        ? String(patch.target_path || '').trim()
        : boundTarget.targetPath
    const effectivePackageId =
      patch && patch.action_id && patch.action_id !== 'continue_bound'
        ? String(patch.package_id || '').trim()
        : boundTarget.packageId
    const effectivePackageName =
      patch && patch.action_id && patch.action_id !== 'continue_bound'
        ? String(patch.package_name || '').trim()
        : boundTarget.packageName
    const effectiveTargetSo =
      patch && patch.action_id && patch.action_id !== 'continue_bound'
        ? String(patch.target_so || '').trim()
        : boundTarget.targetSo

    const hasActiveSources = Array.isArray(intelPolicy.sources) && intelPolicy.sources.length > 0
    const effectivePolicy = normalizeIntelPolicy({
      ...intelPolicy,
      enabled: hasActiveSources && Boolean(intelPolicy.enabled || intelPolicy.auto_scout_first),
      auto_scout_first: hasActiveSources && Boolean(intelPolicy.auto_scout_first),
    })

    const effectiveWorkflowId = String(
      patch?.workflow_id || selectedWorkflowId || recommendedWorkflowId || '',
    ).trim()
    if (effectiveWorkflowId && effectiveWorkflowId !== selectedWorkflowId) {
      selectedWorkflowId = effectiveWorkflowId
    }
    const effectiveWorkflowObj =
      workflowList.find((w) => w.id === effectiveWorkflowId) || selectedWorkflow

    launching = true
    const useWorkflowEngine = Boolean(hasStartWorkflowRunRpc() && effectiveWorkflowId)
    if (!useWorkflowEngine) {
      // Fallback: Open the AI Swarm War-Room so the operator can watch live progress.
      aiDrawerMode.set('swarm')
      aiDrawerFullscreen.set(true)
      openAISwarmDrawer({ caseId, goal: cleanGoal })
    }

    try {
      if (useWorkflowEngine) {
        const startedRun = await startWorkflowRun({
          workflow_id: effectiveWorkflowId,
          goal: cleanGoal,
          platform: effectiveTargetPlatform,
          case_id: caseId,
          package_id: effectivePackageId,
          target_path: effectiveTargetPath,
          target_apk: effectiveTargetApk,
          device_serial: String(patch?.device_serial || '').trim(),
          allow_intel: Boolean(effectivePolicy.enabled),
          max_iterations: Number(effectiveWorkflowObj?.loop_policy?.max_iterations) || 0,
          unbind_stale_target: unbindStale,
          create_fresh_case: useFreshCase,
          fresh_case_name: freshCaseName,
          context_images: contextImages,
        })
        if (useFreshCase) {
          void refreshRECases().catch(() => {})
        }
        if (!destroyed) {
          toast.success(
            translate('oneShotIntel.card.workflowLaunchedToast', {
              name: startedRun?.workflow_name || effectiveWorkflowObj?.name || effectiveWorkflowId,
            }),
          )
          openWorkflowStudio({
            mode: 'live',
            workflowId: startedRun?.workflow_id || effectiveWorkflowId,
            runId: startedRun?.id || '',
          })
        }
      } else {
        await startOneShotReverse({
          case_id: caseId,
          case_name: caseName,
          goal: cleanGoal,
          target_platform: effectiveTargetPlatform,
          target_apk: effectiveTargetApk,
          package_id: effectivePackageId,
          target_path: effectiveTargetPath,
          package_name: effectivePackageName,
          target_so: effectiveTargetSo,
          unbind_stale_target: unbindStale,
          create_fresh_case: useFreshCase,
          fresh_case_name: freshCaseName,
          flow_id: flowId,
          device_serial: String(patch?.device_serial || '').trim(),
          include_dynamic: includeDynamic,
          intel_policy: effectivePolicy,
          selected_intel: selectedIntelList,
          context_images: contextImages,
          role_models: {},
          skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
          locale: $locale,
        })
        if (useFreshCase) {
          void refreshRECases().catch(() => {})
        }
        if (!destroyed) {
          toast.success(translate('oneShotIntel.card.launchedToast'))
        }
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('oneShotIntel.card.launchFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) launching = false
    }
  }

  async function handlePreflightResolve(e) {
    const patch = e?.detail?.patch
    const actionId = e?.detail?.actionId || e?.detail?.action?.id || patch?.action_id || ''
    preflightModalOpen = false
    if (!patch) return

    if (patch.open_download_manager) {
      pendingFreshCaseHint = patch.create_fresh_case
        ? {
            create_fresh_case: true,
            fresh_case_name: patch.fresh_case_name || '',
            unbind_stale_target: true,
          }
        : null
      downloadDrawerOpen = true
      if (patch.download_url && isValidDownloadURL(patch.download_url)) {
        try {
          const task = await enqueueDownload({
            url: patch.download_url,
            platform: patch.download_platform || defaultDownloadPlatform,
            auto_import: true,
          })
          if (!destroyed) {
            toast.success(
              translate('preflight.toast.downloadStarted', {
                name: task?.filename || patch.download_url,
              }),
            )
          }
        } catch (err) {
          if (!destroyed) {
            toast.error(
              translate('preflight.toast.downloadFailed', {
                error: err?.message || String(err || 'unknown'),
              }),
            )
          }
        }
      } else {
        toast.info(translate('preflight.toast.downloadOpened'))
      }
      return
    }

    if (patch.navigate_to === 'packages') {
      pipelineHubTab.set('packages')
      navigate('pipeline')
      toast.info(translate('preflight.toast.pullDeviceNav'))
      return
    }

    if (actionId === 'pull_device_match' || actionId === 'download_completed_pkg') {
      pendingFreshCaseHint = null
      downloadDrawerOpen = false
      const displayName =
        patch.selected_vault_item?.name ||
        patch.selected_vault_item?.file_name ||
        baseFileName(patch.target_path || patch.target_apk) ||
        patch.package_name ||
        patch.package_id
      if (patch.package_id) {
        try {
          await refreshPackages()
        } catch (_) {}
        if (destroyed) return
        downloadedTarget = null
        bindingChoice = `pkg:${patch.package_id}`
      } else if (patch.target_path || patch.target_apk) {
        const targetPath = patch.target_path || patch.target_apk
        const dlId = `${actionId === 'pull_device_match' ? 'adb' : 'dl'}-${Date.now()}`
        downloadedTarget = {
          id: dlId,
          label: displayName,
          targetPath,
          platform: patch.target_platform || '',
        }
        bindingChoice = `dl:${dlId}`
      }
      toast.success(
        translate(
          actionId === 'pull_device_match'
            ? 'preflight.toast.devicePulled'
            : 'preflight.toast.downloadAutoLaunch',
          { name: displayName },
        ),
      )
    } else if (actionId === 'select_vault_match' && patch.package_id) {
      downloadedTarget = null
      bindingChoice = `pkg:${patch.package_id}`
      const label =
        patch.selected_vault_item?.name ||
        patch.selected_vault_item?.file_name ||
        patch.package_id
      toast.success(translate('preflight.toast.vaultBound', { name: label }))
    } else if (actionId === 'pick_local_file' && patch.target_path) {
      const dlId = `local-${Date.now()}`
      const name = baseFileName(patch.target_path)
      downloadedTarget = {
        id: dlId,
        label: name,
        targetPath: patch.target_path,
        platform: patch.target_platform || '',
      }
      bindingChoice = `dl:${dlId}`
      toast.success(translate('preflight.toast.localPicked', { name }))
    } else if (actionId === 'fresh_case_research' || actionId === 'unbind_and_continue') {
      downloadedTarget = null
      bindingChoice = hasActiveCaseTarget ? 'none' : ''
      toast.info(translate('preflight.toast.unboundResearch'))
    }

    if (patch.should_launch) {
      await executeOneShotLaunch(patch)
    }
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      if (typeof FileReader === 'undefined') {
        reject(new Error('FileReader unavailable'))
        return
      }
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result || ''))
      reader.onerror = () => reject(reader.error || new Error('File read failed'))
      reader.readAsDataURL(file)
    })
  }

  function readImageDimensions(dataUrl) {
    return new Promise((resolve) => {
      if (typeof Image === 'undefined' || !dataUrl) {
        resolve({ width: 0, height: 0 })
        return
      }
      const img = new Image()
      img.onload = () => resolve({ width: img.naturalWidth || 0, height: img.naturalHeight || 0 })
      img.onerror = () => resolve({ width: 0, height: 0 })
      img.src = dataUrl
    })
  }

  function showImageValidationToast(code, name) {
    const label = name || 'image'
    if (code === 'max_count') {
      toast.warning(translate('oneShotIntel.card.imageMaxToast', { max: MAX_ONESHOT_IMAGES }))
    } else if (code === 'too_large') {
      toast.warning(
        translate('oneShotIntel.card.imageTooLargeToast', {
          name: label,
          limit: formatBytesCompact(MAX_ONESHOT_IMAGE_BYTES),
        }),
      )
    } else if (code === 'unsupported_mime') {
      toast.warning(translate('oneShotIntel.card.imageUnsupportedToast', { name: label }))
    } else {
      toast.error(translate('oneShotIntel.card.imageReadFailedToast', { error: label }))
    }
  }

  async function addImageFiles(rawFiles) {
    const files = Array.from(rawFiles || []).filter(Boolean)
    if (files.length === 0) return

    let addedCount = 0
    for (const file of files) {
      if (destroyed) return
      if (contextImages.length >= MAX_ONESHOT_IMAGES) {
        showImageValidationToast('max_count', file.name)
        break
      }
      try {
        const dataUrl = await readFileAsDataUrl(file)
        if (destroyed) return
        const dims = await readImageDimensions(dataUrl)
        if (destroyed) return
        const candidateName =
          String(file.name || '').trim() || `clipboard-${contextImages.length + 1}.png`
        const res = validateImageAttachment(
          {
            id: `img-${Date.now()}-${++imageSeq}`,
            name: candidateName,
            mime_type: file.type || '',
            data_base64: dataUrl,
            path: '',
            width: dims.width,
            height: dims.height,
            size_bytes: file.size || 0,
            note: '',
          },
          contextImages.length,
        )
        if (!res.ok) {
          showImageValidationToast(res.code, candidateName)
          continue
        }
        contextImages = [...contextImages, res.item]
        addedCount += 1
      } catch (err) {
        if (!destroyed) {
          toast.error(
            translate('oneShotIntel.card.imageReadFailedToast', {
              error: err?.message || String(err || 'unknown'),
            }),
          )
        }
      }
    }

    if (addedCount > 0 && !destroyed) {
      toast.success(translate('oneShotIntel.card.imageAddedToast', { count: addedCount }))
    }
  }

  function handlePaste(e) {
    const dt = e?.clipboardData
    if (!dt) return
    const imageFiles = []
    if (dt.items && dt.items.length > 0) {
      for (const item of Array.from(dt.items)) {
        if (item.kind === 'file' && String(item.type || '').startsWith('image/')) {
          const f = item.getAsFile()
          if (f) imageFiles.push(f)
        }
      }
    } else if (dt.files && dt.files.length > 0) {
      for (const f of Array.from(dt.files)) {
        if (String(f.type || '').startsWith('image/')) {
          imageFiles.push(f)
        }
      }
    }
    if (imageFiles.length > 0) {
      e.preventDefault()
      void addImageFiles(imageFiles)
    }
  }

  function isFileDragEvent(e) {
    const types = e?.dataTransfer?.types
    if (!types) return false
    return Array.from(types).includes('Files')
  }

  function handleDragEnter(e) {
    if (!isFileDragEvent(e)) return
    e.preventDefault()
    dragDepth += 1
    dragActive = true
  }

  function handleDragOver(e) {
    if (!isFileDragEvent(e)) return
    e.preventDefault()
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = 'copy'
    }
    dragActive = true
  }

  function handleDragLeave(e) {
    if (!dragActive) return
    if (e) e.preventDefault()
    dragDepth = Math.max(0, dragDepth - 1)
    if (dragDepth === 0) {
      dragActive = false
    }
  }

  function handleDrop(e) {
    dragDepth = 0
    dragActive = false
    if (!e?.dataTransfer?.files || e.dataTransfer.files.length === 0) return
    e.preventDefault()
    void addImageFiles(e.dataTransfer.files)
  }

  function handleAddScreenshotClick() {
    if (!canAddMoreImages) {
      showImageValidationToast('max_count', '')
      return
    }
    if (fileInputEl && typeof fileInputEl.click === 'function') {
      try {
        fileInputEl.click()
        return
      } catch (_) {}
    }
    void handlePickLocalImage()
  }

  function handleFileInputChange(e) {
    const input = e?.currentTarget
    const files = input?.files
    if (files && files.length > 0) {
      void addImageFiles(files)
    }
    if (input) {
      input.value = ''
    }
  }

  async function handlePickLocalImage() {
    if (!canAddMoreImages) {
      showImageValidationToast('max_count', '')
      return
    }
    const selectedPath = await pickNativePath({
      mode: 'file',
      title: translate('oneShotIntel.card.addScreenshotBtn'),
      exts: ['png', 'jpg', 'jpeg', 'webp', 'gif'],
    })
    if (!selectedPath || destroyed) return
    try {
      const item = await readLocalImageBase64(selectedPath, contextImages.length)
      if (destroyed) return
      let enriched = { ...item, id: `img-${Date.now()}-${++imageSeq}` }
      if (!enriched.width || !enriched.height) {
        const dims = await readImageDimensions(
          `data:${enriched.mime_type};base64,${enriched.data_base64}`,
        )
        if (destroyed) return
        enriched = { ...enriched, width: dims.width, height: dims.height }
      }
      contextImages = [...contextImages, enriched]
      toast.success(translate('oneShotIntel.card.imageAddedToast', { count: 1 }))
    } catch (err) {
      if (!destroyed) {
        if (err?.code) {
          showImageValidationToast(err.code, baseFileName(selectedPath))
        } else {
          toast.error(
            translate('oneShotIntel.card.imageReadFailedToast', {
              error: err?.message || String(err || 'unknown'),
            }),
          )
        }
      }
    }
  }

  function handleImageNoteChange(id, rawValue) {
    const nextNote = String(rawValue ?? '').slice(0, 240)
    contextImages = contextImages.map((img) => (img.id === id ? { ...img, note: nextNote } : img))
    if (lightboxImage && lightboxImage.id === id) {
      lightboxImage = { ...lightboxImage, note: nextNote }
    }
  }

  function removeContextImage(id) {
    contextImages = contextImages.filter((img) => img.id !== id)
    if (lightboxImage && lightboxImage.id === id) {
      lightboxImage = null
    }
  }

  function clearContextImages() {
    contextImages = []
    lightboxImage = null
  }

  function openLightbox(img) {
    lightboxImage = img
  }

  function closeLightbox() {
    lightboxImage = null
  }

  async function handleDownloadedPkg(e) {
    const task = e?.detail?.task
    if (!task) return
    const displayName = task.filename || baseFileName(task.file_path) || task.id
    if (task.package_id) {
      try {
        await refreshPackages()
      } catch (_) {}
      if (destroyed) return
      downloadedTarget = null
      bindingChoice = `pkg:${task.package_id}`
    } else if (task.file_path) {
      downloadedTarget = {
        id: task.id,
        label: displayName,
        targetPath: task.file_path,
        platform: task.platform || '',
      }
      bindingChoice = `dl:${task.id}`
    } else {
      return
    }
    toast.success(translate('oneShotIntel.card.downloadedBoundToast', { name: displayName }))
  }

  function handleGoalKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (embedded) {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault()
        handleLaunchOneShot()
      }
      return
    }
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      handleLaunchOneShot()
    }
  }
</script>

<svelte:window on:click={handleWindowClick} on:keydown={handleWindowKeydown} />

<section
  bind:this={cardEl}
  class:os-card={!embedded}
  class:os-embedded={embedded}
  class:is-drag-over={dragActive}
  aria-label={$t('oneShotIntel.card.title')}
  on:paste={handlePaste}
  on:dragenter={handleDragEnter}
  on:dragover={handleDragOver}
  on:dragleave={handleDragLeave}
  on:drop={handleDrop}
>
  <input
    bind:this={fileInputEl}
    type="file"
    accept="image/png,image/jpeg,image/webp,image/gif"
    multiple
    class="os-hidden-file"
    tabindex="-1"
    aria-hidden="true"
    on:change={handleFileInputChange}
  />

  {#if embedded}
    <!-- Embedded Mode: Single-Row Command Input + Inline CTAs -->
    <div class="os-emb-primary">
      <div class="os-emb-input-wrap">
        <span class="os-emb-input-icon" aria-hidden="true">
          <Icon name="zap" size={14} />
        </span>
        <input
          bind:this={goalInputEl}
          type="text"
          class="os-emb-input"
          bind:value={goal}
          placeholder={$t('oneShotIntel.card.goalPlaceholder')}
          aria-label={$t('oneShotIntel.card.goalLabel')}
          on:keydown={handleGoalKeydown}
        />
        {#if contextImages.length > 0}
          <span class="os-selected-pill mono tabular-nums">
            <Icon name="upload" size={10} />
            <span>{$t('oneShotIntel.card.imageCountBadge', { count: contextImages.length, max: MAX_ONESHOT_IMAGES })}</span>
          </span>
        {/if}
        {#if selectedIntelCount > 0}
          <span class="os-selected-pill mono tabular-nums">
            <Icon name="globe" size={10} />
            <span>{$t('oneShotIntel.card.selectedIntelBadge', { count: selectedIntelCount })}</span>
          </span>
        {/if}
      </div>

      <div class="os-emb-cta">
        <Button
          variant="secondary"
          size="md"
          icon="search"
          loading={searchingIntel}
          title={$t('oneShotIntel.card.previewBtn')}
          on:click={handlePreviewIntel}
        >
          {searchingIntel ? $t('oneShotIntel.card.previewingBtn') : $t('oneShotIntel.card.previewShortBtn')}
        </Button>

        <Button
          variant="primary"
          size="md"
          icon="zap"
          loading={launching || preflightChecking}
          title={$t('oneShotIntel.card.launchBtn')}
          on:click={handleLaunchOneShot}
        >
          {launching ? $t('oneShotIntel.card.launchingBtn') : $t('oneShotIntel.card.launchShortBtn')}
        </Button>
      </div>
    </div>

    <!-- Embedded Mode: Single Quiet Low-Contrast Control Bar -->
    <div class="os-emb-toolbar">
      <div class="os-emb-bar-left">
        <SegmentedTabs
          items={modeTabItems}
          active={includeDynamic ? 'dynamic' : 'static'}
          variant="segmented"
          size="xs"
          ariaLabel={$t('oneShotIntel.card.modeLabel')}
          on:change={(e) => (includeDynamic = e.detail.id === 'dynamic')}
        />

        <span class="os-emb-sep" aria-hidden="true"></span>

        <div class="os-intel-pop-wrap" bind:this={intelMenuEl}>
          <button
            type="button"
            class="os-intel-chip-btn"
            class:active={intelPopoverOpen || (intelPolicy.auto_scout_first && activeSourceCount > 0)}
            aria-expanded={intelPopoverOpen}
            aria-haspopup="true"
            title={$t('oneShotIntel.card.autoScoutFirst')}
            on:click|stopPropagation={() => (intelPopoverOpen = !intelPopoverOpen)}
          >
            <Icon name="globe" size={11} />
            <span>{$t('oneShotIntel.card.autoScoutShort')}</span>
            <span class="os-intel-count mono tabular-nums">{activeSourceCount}</span>
            <Icon name={intelPopoverOpen ? 'chevron-up' : 'chevron-down'} size={11} />
          </button>

          {#if intelPopoverOpen}
            <div class="os-intel-popover" role="group" aria-label={$t('oneShotIntel.card.intelRowLabel')}>
              <div class="os-intel-pop-toggle">
                <ToggleSwitch
                  checked={intelPolicy.auto_scout_first}
                  size="xs"
                  label={$t('oneShotIntel.card.autoScoutFirst')}
                  on:change={handleToggleAutoScout}
                />
              </div>
              <div class="os-intel-pop-sources">
                {#each INTEL_SOURCES as src (src.id)}
                  {@const active = isSourceActive(intelPolicy, src.id)}
                  <button
                    type="button"
                    class="os-src-chip tone-{src.tone}"
                    class:active
                    aria-pressed={active}
                    on:click={() => handleToggleSource(src.id)}
                  >
                    <Icon name={src.icon} size={11} />
                    <span>{$t(src.labelKey)}</span>
                  </button>
                {/each}
              </div>
            </div>
          {/if}
        </div>

        <button
          type="button"
          class="os-intel-chip-btn"
          class:active={contextImages.length > 0}
          disabled={!canAddMoreImages}
          title={$t('oneShotIntel.card.addScreenshotTitle')}
          on:click={handleAddScreenshotClick}
        >
          <Icon name="upload" size={11} />
          <span>{$t('oneShotIntel.card.addScreenshotShort')}</span>
          {#if contextImages.length > 0}
            <span class="os-intel-count mono tabular-nums">
              {$t('oneShotIntel.card.imageCountBadge', { count: contextImages.length, max: MAX_ONESHOT_IMAGES })}
            </span>
          {/if}
        </button>
      </div>

      <div class="os-emb-bar-right">
        <div class="os-emb-target-wrap">
          <Select
            options={targetSelectOptions}
            value={bindingChoice}
            size="xs"
            variant="subtle"
            align="right"
            icon="box"
            menuMinWidth="260px"
            ariaLabel={$t('oneShotIntel.card.pkgVaultQuickPick')}
            title={hasAnyTargetBinding
              ? maskTooltipPath(boundTarget.targetApk || boundTarget.targetPath || boundTarget.packageName || boundTarget.label, $privacyConfig)
              : $t('oneShotIntel.card.optionalHint')}
            on:change={handleTargetSelectChange}
          />
        </div>

        <button
          type="button"
          class="os-intel-chip-btn"
          class:active={downloadDrawerOpen || $activeDownloadCount > 0}
          aria-expanded={downloadDrawerOpen}
          title={$t('oneShotIntel.card.downloadPkgTitle')}
          on:click={() => (downloadDrawerOpen = !downloadDrawerOpen)}
        >
          <Icon name="download" size={11} />
          <span>{$t('oneShotIntel.card.downloadPkgShort')}</span>
          {#if $activeDownloadCount > 0}
            <span class="os-intel-count mono tabular-nums">{$activeDownloadCount}</span>
          {/if}
        </button>

        {#if hasAnyTargetBinding && boundTarget.targetSo}
          <span
            class="os-emb-so-tag mono truncate privacy-blur-target"
            title={maskTooltipPath(boundTarget.targetSo, $privacyConfig)}
          >
            {baseFileName(boundTarget.targetSo)}
          </span>
        {/if}

        {#if hasAnyTargetBinding}
          <button
            type="button"
            class="os-clear-chip"
            title={$t('oneShotIntel.card.clearBinding')}
            aria-label={$t('oneShotIntel.card.clearBinding')}
            on:click={clearBinding}
          >
            <Icon name="x" size={10} />
          </button>
        {/if}

        <button
          type="button"
          class="os-emb-vault-link"
          title={$t('oneShotIntel.card.openPackagesTab')}
          on:click={openPackagesVault}
        >
          <span>{$t('oneShotIntel.card.vaultShortBtn')}</span>
          <Icon name="arrow-right" size={10} />
        </button>
      </div>
    </div>

    <!-- Embedded Mode: Sleek Intent-Recommended Iterative Workflow Strip -->
    <div class="os-workflow-strip">
      <div class="os-wf-left">
        <span class="os-wf-label">
          <Icon name="repeat" size={11} />
          <span>{$t('oneShotIntel.card.workflowLabel')}</span>
        </span>
        {#if detectedPlatformMeta}
          <span
            class="os-wf-badge is-platform tone-{detectedPlatformMeta.tone}"
            title={$t('wf.platformBadge.detectedTitle', { platform: detectedPlatformMeta.label })}
          >
            <Icon name={detectedPlatformMeta.icon} size={10} />
            <span>{detectedPlatformMeta.label}</span>
          </span>
        {/if}
        <div class="os-wf-select-wrap">
          <Select
            options={workflowSelectOptions}
            value={selectedWorkflowId}
            size="xs"
            variant="subtle"
            icon="repeat"
            menuMinWidth="310px"
            ariaLabel={$t('oneShotIntel.card.workflowSelectAria')}
            on:change={handleWorkflowSelectChange}
          />
        </div>
        {#if isRecommendedSelected}
          <span class="os-wf-badge is-auto">{$t('oneShotIntel.card.workflowAutoBadge')}</span>
        {/if}
        {#if selectedWorkflowLoopEnabled}
          <span class="os-wf-badge is-loop mono tabular-nums">
            {$t('oneShotIntel.card.workflowLoopBadge', { max: selectedWorkflowMaxIter })}
          </span>
        {/if}
        {#if selectedWorkflow && !selectedWorkflow.builtin}
          <span class="os-wf-badge is-custom">{$t('oneShotIntel.card.workflowCustomBadge')}</span>
        {/if}
      </div>

      <button
        type="button"
        class="os-intel-chip-btn os-wf-edit-btn"
        title={$t('oneShotIntel.card.workflowEditTitle')}
        on:click={handleEditWorkflowClick}
      >
        <Icon name="sliders" size={11} />
        <span>{$t('oneShotIntel.card.workflowEditBtn')}</span>
      </button>
    </div>
  {:else}
    <!-- Standalone Card Mode -->
    <!-- Top Accent Header -->
    <header class="os-head">
      <div class="os-title-wrap">
        <span class="os-brand-mark" aria-hidden="true">
          <Icon name="zap" size={14} />
        </span>
        <h2 class="os-title">{$t('oneShotIntel.card.title')}</h2>
        <span class="os-flow-pill">
          <Icon name="sparkles" size={11} />
          <span>{$t('oneShotIntel.card.badge')}</span>
        </span>
      </div>

      <div class="os-head-right">
        {#if contextImages.length > 0}
          <span class="os-selected-pill mono tabular-nums">
            <Icon name="upload" size={11} />
            <span>{$t('oneShotIntel.card.imageCountBadge', { count: contextImages.length, max: MAX_ONESHOT_IMAGES })}</span>
          </span>
        {/if}
        {#if selectedIntelCount > 0}
          <span class="os-selected-pill mono tabular-nums">
            <Icon name="globe" size={11} />
            <span>{$t('oneShotIntel.card.selectedIntelBadge', { count: selectedIntelCount })}</span>
          </span>
        {/if}
      </div>
    </header>

    <!-- Primary Single Goal Input -->
    <div class="os-goal-row">
      <textarea
        bind:this={goalInputEl}
        class="cap-textarea os-goal-input"
        rows="2"
        bind:value={goal}
        placeholder={$t('oneShotIntel.card.goalPlaceholder')}
        aria-label={$t('oneShotIntel.card.goalLabel')}
        on:keydown={handleGoalKeydown}
      ></textarea>
    </div>

    <!-- Optional Compact Target Binding Chips + Vault Quick-Pick -->
    <div class="os-binding-row">
      <div class="os-binding-left">
        <span class="os-row-label">{$t('oneShotIntel.card.optionalBinding')}</span>

        <div class="os-vault-select-wrap">
          <Select
            options={targetSelectOptions}
            value={bindingChoice}
            size="xs"
            icon="box"
            menuMinWidth="260px"
            ariaLabel={$t('oneShotIntel.card.pkgVaultQuickPick')}
            on:change={handleTargetSelectChange}
          />
        </div>

        <button
          type="button"
          class="os-link-chip"
          class:active={downloadDrawerOpen || $activeDownloadCount > 0}
          aria-expanded={downloadDrawerOpen}
          title={$t('oneShotIntel.card.downloadPkgTitle')}
          on:click={() => (downloadDrawerOpen = !downloadDrawerOpen)}
        >
          <Icon name="download" size={11} />
          <span>{$t('oneShotIntel.card.downloadPkgBtn')}</span>
          {#if $activeDownloadCount > 0}
            <span class="os-intel-count mono tabular-nums">{$activeDownloadCount}</span>
          {/if}
        </button>

        <button
          type="button"
          class="os-link-chip"
          class:active={contextImages.length > 0}
          disabled={!canAddMoreImages}
          title={$t('oneShotIntel.card.addScreenshotTitle')}
          on:click={handleAddScreenshotClick}
        >
          <Icon name="upload" size={11} />
          <span>{$t('oneShotIntel.card.addScreenshotBtn')}</span>
          {#if contextImages.length > 0}
            <span class="os-intel-count mono tabular-nums">
              {$t('oneShotIntel.card.imageCountBadge', { count: contextImages.length, max: MAX_ONESHOT_IMAGES })}
            </span>
          {/if}
        </button>

        <button
          type="button"
          class="os-link-chip"
          on:click={openPackagesVault}
        >
          <Icon name="box" size={11} />
          <span>{$t('oneShotIntel.card.openPackagesTab')}</span>
          <Icon name="arrow-right" size={10} />
        </button>
      </div>

      <div class="os-binding-chips">
        {#if hasAnyTargetBinding}
          {#if boundTarget.packageName}
            <span class="os-ctx-chip tone-accent mono truncate" title={boundTarget.packageName}>
              <span class="os-ctx-k">{$t('oneShotIntel.card.pkgChip')}</span>
              <span class="truncate">{boundTarget.packageName}</span>
            </span>
          {/if}
          {#if boundTarget.targetApk || boundTarget.targetPath}
            {@const displayTargetPath = boundTarget.targetApk || boundTarget.targetPath}
            <span
              class="os-ctx-chip mono truncate privacy-blur-target"
              title={maskTooltipPath(displayTargetPath, $privacyConfig)}
            >
              <Icon name="box" size={10} />
              <span class="os-ctx-k">
                {boundTarget.targetApk
                  ? $t('oneShotIntel.card.apkChip')
                  : $t('oneShotIntel.card.targetLabelShort')}
              </span>
              <span class="truncate">{maskLocalPath(displayTargetPath, $privacyConfig)}</span>
            </span>
          {/if}
          {#if boundTarget.targetSo}
            <span
              class="os-ctx-chip mono truncate privacy-blur-target"
              title={maskTooltipPath(boundTarget.targetSo, $privacyConfig)}
            >
              <Icon name="cpu" size={10} />
              <span class="os-ctx-k">{$t('oneShotIntel.card.soChip')}</span>
              <span class="truncate">{baseFileName(boundTarget.targetSo)}</span>
            </span>
          {/if}
          <button
            type="button"
            class="os-clear-chip"
            title={$t('oneShotIntel.card.clearBinding')}
            aria-label={$t('oneShotIntel.card.clearBinding')}
            on:click={clearBinding}
          >
            <Icon name="x" size={10} />
          </button>
        {:else}
          <span class="os-optional-hint">{$t('oneShotIntel.card.optionalHint')}</span>
        {/if}
      </div>
    </div>

    <!-- Control Row: Mode Segmented Pill + External Resource Lookup Row + 2 CTAs -->
    <div class="os-controls-bar">
      <div class="os-controls-left">
        <!-- Mode Toggle Pill -->
        <SegmentedTabs
          items={modeTabItems}
          active={includeDynamic ? 'dynamic' : 'static'}
          variant="segmented"
          size="xs"
          ariaLabel={$t('oneShotIntel.card.modeLabel')}
          on:change={(e) => (includeDynamic = e.detail.id === 'dynamic')}
        />

        <!-- External Resource Lookup Toggle & Source Chips -->
        <div class="os-intel-row">
          <ToggleSwitch
            checked={intelPolicy.auto_scout_first}
            size="xs"
            label={$t('oneShotIntel.card.autoScoutFirst')}
            on:change={handleToggleAutoScout}
          />

          <div class="os-source-chips" role="group" aria-label={$t('oneShotIntel.card.intelRowLabel')}>
            {#each INTEL_SOURCES as src (src.id)}
              {@const active = isSourceActive(intelPolicy, src.id)}
              <button
                type="button"
                class="os-src-chip tone-{src.tone}"
                class:active
                aria-pressed={active}
                on:click={() => handleToggleSource(src.id)}
              >
                <Icon name={src.icon} size={11} />
                <span>{$t(src.labelKey)}</span>
              </button>
            {/each}
          </div>
        </div>
      </div>

      <!-- 2 Crisp CTAs -->
      <div class="os-cta-row">
        <Button
          variant="secondary"
          size="sm"
          icon="search"
          loading={searchingIntel}
          on:click={handlePreviewIntel}
        >
          {searchingIntel ? $t('oneShotIntel.card.previewingBtn') : $t('oneShotIntel.card.previewBtn')}
        </Button>

        <Button
          variant="primary"
          size="sm"
          icon="zap"
          loading={launching || preflightChecking}
          on:click={handleLaunchOneShot}
        >
          {launching ? $t('oneShotIntel.card.launchingBtn') : $t('oneShotIntel.card.launchBtn')}
        </Button>
      </div>
    </div>

    <!-- Standalone Mode: Sleek Intent-Recommended Iterative Workflow Strip -->
    <div class="os-workflow-strip">
      <div class="os-wf-left">
        <span class="os-wf-label">
          <Icon name="repeat" size={11} />
          <span>{$t('oneShotIntel.card.workflowLabel')}</span>
        </span>
        {#if detectedPlatformMeta}
          <span
            class="os-wf-badge is-platform tone-{detectedPlatformMeta.tone}"
            title={$t('wf.platformBadge.detectedTitle', { platform: detectedPlatformMeta.label })}
          >
            <Icon name={detectedPlatformMeta.icon} size={10} />
            <span>{detectedPlatformMeta.label}</span>
          </span>
        {/if}
        <div class="os-wf-select-wrap">
          <Select
            options={workflowSelectOptions}
            value={selectedWorkflowId}
            size="xs"
            icon="repeat"
            menuMinWidth="310px"
            ariaLabel={$t('oneShotIntel.card.workflowSelectAria')}
            on:change={handleWorkflowSelectChange}
          />
        </div>
        {#if isRecommendedSelected}
          <span class="os-wf-badge is-auto">{$t('oneShotIntel.card.workflowAutoBadge')}</span>
        {/if}
        {#if selectedWorkflowLoopEnabled}
          <span class="os-wf-badge is-loop mono tabular-nums">
            {$t('oneShotIntel.card.workflowLoopBadge', { max: selectedWorkflowMaxIter })}
          </span>
        {/if}
        {#if selectedWorkflow && !selectedWorkflow.builtin}
          <span class="os-wf-badge is-custom">{$t('oneShotIntel.card.workflowCustomBadge')}</span>
        {/if}
      </div>

      <button
        type="button"
        class="os-link-chip"
        title={$t('oneShotIntel.card.workflowEditTitle')}
        on:click={handleEditWorkflowClick}
      >
        <Icon name="sliders" size={11} />
        <span>{$t('oneShotIntel.card.workflowEditBtn')}</span>
      </button>
    </div>
  {/if}

  {#if showActiveWorkflowStrip}
    <div class="os-live-wf-strip" class:is-looping={activeRunProgress.status === 'looping'}>
      <div class="os-live-wf-info">
        <span
          class="os-live-dot"
          class:is-looping={activeRunProgress.status === 'looping'}
          aria-hidden="true"
        ></span>
        <span class="os-live-wf-name truncate">
          {activeRunProgress.status === 'looping'
            ? $t('oneShotIntel.card.workflowLoopingStatus', { name: activeRunTitle })
            : $t('oneShotIntel.card.workflowRunningStatus', { name: activeRunTitle })}
        </span>
        <span class="os-live-wf-iter mono tabular-nums">
          {$t('oneShotIntel.card.workflowIterMeta', {
            current: activeRunProgress.currentIteration,
            max: activeRunProgress.maxIterations,
          })}
        </span>
        {#if activeRunProgress.totalNodes > 0}
          <span class="os-live-wf-nodes mono tabular-nums">
            {activeRunProgress.passedCount}/{activeRunProgress.totalNodes}
          </span>
        {/if}
      </div>

      <div class="os-live-wf-actions">
        <Button
          variant="primary"
          size="xs"
          icon="repeat"
          on:click={handleViewLiveWorkflow}
        >
          {$t('oneShotIntel.card.workflowViewGraphBtn')}
        </Button>
        <Button
          variant="secondary"
          size="xs"
          icon="radar"
          on:click={handleOpenActiveSwarm}
        >
          {$t('oneShotIntel.card.workflowOpenSwarmBtn')}
        </Button>
      </div>
    </div>
  {/if}

  {#if dragActive}
    <div class="os-drop-banner" aria-live="polite">
      <Icon name="upload" size={13} />
      <span>{$t('oneShotIntel.card.imageDropHint')}</span>
    </div>
  {/if}

  <!-- Compact Visual Reference Screenshot Strip (Multimodal Context) -->
  {#if contextImages.length > 0}
    <div class="os-img-strip">
      <div class="os-img-strip-head">
        <span class="os-img-count-badge mono tabular-nums">
          <Icon name="upload" size={10} />
          <span>{$t('oneShotIntel.card.imageCountBadge', { count: contextImages.length, max: MAX_ONESHOT_IMAGES })}</span>
        </span>
        <span class="os-img-hint">{$t('oneShotIntel.card.imageStripHint')}</span>

        <div class="os-img-strip-actions">
          {#if canAddMoreImages}
            <button
              type="button"
              class="os-mini-link"
              on:click={handleAddScreenshotClick}
            >
              + {$t('oneShotIntel.card.addScreenshotShort')}
            </button>
            {#if nativeImagePickerAvailable}
              <span class="os-dot" aria-hidden="true">·</span>
              <button
                type="button"
                class="os-mini-link"
                title={$t('oneShotIntel.card.pickLocalImageTitle')}
                on:click={handlePickLocalImage}
              >
                {$t('oneShotIntel.card.pickLocalImageBtn')}
              </button>
            {/if}
          {/if}
          {#if contextImages.length > 1}
            <span class="os-dot" aria-hidden="true">·</span>
            <button type="button" class="os-mini-link" on:click={clearContextImages}>
              {$t('oneShotIntel.card.imageClearAll')}
            </button>
          {/if}
        </div>
      </div>

      <div class="os-img-cards">
        {#each contextImages as img (img.id)}
          {@const imgSrc = `data:${img.mime_type};base64,${img.data_base64}`}
          <div class="os-img-card">
            <button
              type="button"
              class="os-img-thumb-btn"
              title={$t('oneShotIntel.card.imagePreviewTitle')}
              aria-label={$t('oneShotIntel.card.imagePreviewTitle')}
              on:click={() => openLightbox(img)}
            >
              <img
                src={imgSrc}
                alt={img.name}
                class="os-img-thumb"
                width="48"
                height="36"
              />
            </button>

            <div class="os-img-meta">
              <div class="os-img-meta-top">
                <span class="os-img-name mono truncate" title={img.name}>{img.name}</span>
                <span class="os-img-size mono tabular-nums">{formatBytesCompact(img.size_bytes)}</span>
              </div>
              <input
                type="text"
                class="os-img-note-input"
                value={img.note}
                placeholder={$t('oneShotIntel.card.imageNotePlaceholder')}
                aria-label={$t('oneShotIntel.card.imageNoteAria', { name: img.name })}
                on:input={(e) => handleImageNoteChange(img.id, e.currentTarget.value)}
              />
            </div>

            <button
              type="button"
              class="os-img-remove"
              title={$t('oneShotIntel.card.imageRemoveAria', { name: img.name })}
              aria-label={$t('oneShotIntel.card.imageRemoveAria', { name: img.name })}
              on:click={() => removeContextImage(img.id)}
            >
              <Icon name="x" size={11} />
            </button>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <!-- Quick Inline Package Download Manager Drawer -->
  <CollapsibleDrawer
    bind:open={downloadDrawerOpen}
    title={$t('oneShotIntel.card.downloadDrawerTitle')}
    icon="download"
    compact={true}
  >
    <PackageDownloadManager
      compact={true}
      defaultPlatform={defaultDownloadPlatform}
      on:completed={handleDownloadedPkg}
      on:useInOneShot={handleDownloadedPkg}
      on:openPackage={openPackagesVault}
    />
  </CollapsibleDrawer>

  <!-- Expandable Inline Ranked Intel Preview Drawer -->
  <CollapsibleDrawer
    bind:open={previewOpen}
    title={$t('oneShotIntel.card.previewDrawerTitle')}
    subtitle={previewResult ? $t('oneShotIntel.card.previewCount', { count: previewItems.length }) : ''}
    icon="globe"
    compact={true}
  >
    <svelte:fragment slot="headerActions">
      {#if previewResult?.cached}
        <span class="os-meta-pill tone-info">{$t('oneShotIntel.card.previewCached')}</span>
      {/if}
      {#if previewItems.length > 0}
        <button type="button" class="os-mini-link" on:click={selectAllPreviewIntel}>
          {$t('oneShotIntel.card.selectAllIntel')}
        </button>
        {#if selectedIntelCount > 0}
          <span class="os-dot" aria-hidden="true">·</span>
          <button type="button" class="os-mini-link" on:click={clearSelectedIntel}>
            {$t('oneShotIntel.card.clearIntelSelection')}
          </button>
        {/if}
      {/if}
    </svelte:fragment>

      {#if searchingIntel}
        <div class="os-preview-loading">
          <span class="os-spinner" aria-hidden="true"></span>
          <span>{$t('oneShotIntel.card.previewingBtn')}</span>
        </div>
      {:else if previewError}
        <div class="os-preview-empty tone-danger">
          <Icon name="alert-circle" size={13} />
          <span>{maskPathsInText(previewError, $privacyConfig)}</span>
        </div>
      {:else if previewItems.length === 0}
        <div class="os-preview-empty">
          <Icon name="search" size={13} />
          <span>{$t('oneShotIntel.card.previewEmpty')}</span>
        </div>
      {:else}
        {#if Array.isArray(previewResult?.warnings) && previewResult.warnings.length > 0}
          <div class="os-preview-warnings">
            <Icon name="alert-triangle" size={11} />
            <span>{maskPathsInText(previewResult.warnings.join(' · '), $privacyConfig)}</span>
          </div>
        {/if}

        <div class="os-preview-list">
          {#each previewItems as item (item.id || item.url)}
            {@const srcMeta = getIntelSourceMeta(item.source)}
            {@const checked = isIntelSelected(item, selectedIntelMap)}
            {@const relPct = formatIntelRelevancePct(item.relevance)}
            {@const docEntry = item.url ? docCache[item.url] : null}
            {@const docOpen = Boolean(item.url && activeDocUrl === item.url)}

            <div class="os-intel-item" class:selected={checked}>
              <div class="os-intel-item-top">
                <label class="os-check-wrap">
                  <input
                    type="checkbox"
                    class="os-native-check"
                    checked={checked}
                    aria-label={item.title}
                    on:change={() => toggleIntelSelection(item)}
                  />
                  <span class="os-check-box" class:checked aria-hidden="true">
                    {#if checked}
                      <Icon name="check" size={10} strokeWidth={2.5} />
                    {/if}
                  </span>
                </label>

                <div class="os-intel-main">
                  <div class="os-intel-head-line">
                    <span class="os-src-badge tone-{srcMeta.tone}">
                      <Icon name={srcMeta.icon} size={10} />
                      <span>{$t(srcMeta.labelKey)}</span>
                    </span>
                    <span class="os-intel-title">{maskPathsInText(item.title, $privacyConfig)}</span>
                    {#if item.stars > 0}
                      <span class="os-meta-pill mono tabular-nums">
                        {$t('oneShotIntel.card.starsLabel', { count: item.stars })}
                      </span>
                    {/if}
                    {#if item.language}
                      <span class="os-meta-pill mono">{item.language}</span>
                    {/if}
                    {#if relPct > 0}
                      <span class="os-meta-pill tone-accent mono tabular-nums">{relPct}%</span>
                    {/if}
                  </div>

                  {#if item.summary || item.snippet}
                    <p class="os-intel-summary">
                      {maskPathsInText(item.summary || item.snippet, $privacyConfig)}
                    </p>
                  {/if}

                  <div class="os-intel-foot">
                    {#if item.author}
                      <span class="os-intel-meta mono">{item.author}</span>
                    {/if}
                    {#if isSafeExternalUrl(item.url)}
                      <span class="os-intel-url mono truncate" title={item.url}>{item.url}</span>
                    {/if}
                    <div class="os-intel-item-actions">
                      {#if item.url}
                        <button
                          type="button"
                          class="os-item-btn"
                          on:click={() => handleCopyUrl(item.url)}
                        >
                          <Icon name="copy" size={10} />
                          <span>{$t('oneShotIntel.card.openUrlBtn')}</span>
                        </button>
                        <button
                          type="button"
                          class="os-item-btn"
                          class:active={docOpen}
                          disabled={Boolean(docEntry?.loading)}
                          on:click={() => handleInspectDoc(item)}
                        >
                          <Icon name={docOpen ? 'eye-off' : 'eye'} size={10} />
                          <span>
                            {docEntry?.loading
                              ? $t('oneShotIntel.card.inspectingDocBtn')
                              : docOpen
                                ? $t('oneShotIntel.card.closeDocBtn')
                                : $t('oneShotIntel.card.inspectDocBtn')}
                          </span>
                        </button>
                      {/if}
                    </div>
                  </div>
                </div>
              </div>

              {#if docOpen}
                <div class="os-doc-pane">
                  {#if docEntry?.loading}
                    <div class="os-preview-loading sm">
                      <span class="os-spinner" aria-hidden="true"></span>
                      <span>{$t('oneShotIntel.card.inspectingDocBtn')}</span>
                    </div>
                  {:else if docEntry?.error}
                    <div class="os-doc-error">{maskPathsInText(docEntry.error, $privacyConfig)}</div>
                  {:else if docEntry?.data}
                    <CodePayloadViewer
                      content={docEntry.data.content || ''}
                      title={maskPathsInText(docEntry.data.title || item.title, $privacyConfig)}
                      privacyMask={true}
                      compact={true}
                      maxHeight="200px"
                    >
                      <svelte:fragment slot="actions">
                        {#if docEntry.data.truncated}
                          <span class="os-meta-pill tone-warning mono">
                            {$t('oneShotIntel.card.docTruncated', {
                              bytes: formatBytes(docEntry.data.bytes_read || 0),
                            })}
                          </span>
                        {/if}
                      </svelte:fragment>
                    </CodePayloadViewer>
                  {/if}
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
  </CollapsibleDrawer>

  {#if lightboxImage}
    {@const lbSrc = `data:${lightboxImage.mime_type};base64,${lightboxImage.data_base64}`}
    <div
      class="os-lightbox"
      role="dialog"
      aria-modal="true"
      aria-label={lightboxImage.name}
    >
      <button
        type="button"
        class="os-lightbox-scrim"
        aria-label={$t('oneShotIntel.card.imageLightboxClose')}
        on:click={closeLightbox}
      ></button>

      <div class="os-lightbox-dialog">
        <header class="os-lightbox-head">
          <div class="os-lightbox-title-wrap">
            <span class="os-lightbox-name mono truncate">{lightboxImage.name}</span>
            {#if lightboxImage.width > 0 && lightboxImage.height > 0}
              <span class="os-meta-pill mono tabular-nums">
                {lightboxImage.width}x{lightboxImage.height}
              </span>
            {/if}
            <span class="os-meta-pill mono tabular-nums">
              {formatBytesCompact(lightboxImage.size_bytes)}
            </span>
          </div>
          <button
            type="button"
            class="os-lightbox-close"
            title={$t('oneShotIntel.card.imageLightboxClose')}
            aria-label={$t('oneShotIntel.card.imageLightboxClose')}
            on:click={closeLightbox}
          >
            <Icon name="x" size={14} />
          </button>
        </header>

        <div class="os-lightbox-body">
          <img src={lbSrc} alt={lightboxImage.name} class="os-lightbox-img" />
        </div>

        <footer class="os-lightbox-foot">
          <input
            type="text"
            class="cap-input os-lightbox-note"
            value={lightboxImage.note}
            placeholder={$t('oneShotIntel.card.imageNotePlaceholder')}
            aria-label={$t('oneShotIntel.card.imageNoteAria', { name: lightboxImage.name })}
            on:input={(e) => handleImageNoteChange(lightboxImage.id, e.currentTarget.value)}
          />
          <Button
            variant="danger"
            size="xs"
            icon="trash"
            on:click={() => removeContextImage(lightboxImage.id)}
          >
            {$t('ui.clear')}
          </Button>
          <Button variant="secondary" size="xs" on:click={closeLightbox}>
            {$t('ui.close')}
          </Button>
        </footer>
      </div>
    </div>
  {/if}

  <LaunchPreflightModal
    open={preflightModalOpen}
    result={preflightResult}
    {goal}
    busy={launching}
    selectedWorkflowId={selectedWorkflowId}
    workflowUserSelected={workflowUserSelected}
    manualOverridePlatform={workflowUserSelected ? workflowUserSelectedPlatform : ''}
    workflowsList={workflowList}
    recommendedWorkflow={topWorkflowRec}
    on:workflowChange={handlePreflightWorkflowChange}
    on:close={() => (preflightModalOpen = false)}
    on:resolve={handlePreflightResolve}
  />
</section>

<style>
  .os-card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 13px 15px;
    background: var(--bg-surface);
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-sm);
  }

  /* ==================== Embedded Mission Deck Mode ==================== */
  .os-embedded {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .os-emb-primary {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .os-emb-input-wrap {
    flex: 1 1 360px;
    min-width: 0;
    height: 34px;
    padding: 0 11px;
    display: flex;
    align-items: center;
    gap: 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .os-emb-input-wrap:hover {
    border-color: var(--border-strong);
  }

  .os-emb-input-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .os-emb-input-icon {
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    opacity: 0.85;
  }

  .os-emb-input {
    flex: 1;
    min-width: 0;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-base);
    outline: none;
  }

  .os-emb-input:focus,
  .os-emb-input:focus-visible {
    outline: none;
    border-color: transparent;
    box-shadow: none;
  }

  .os-emb-input::placeholder {
    color: var(--text-faint);
  }

  .os-emb-cta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .os-emb-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .os-emb-bar-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    min-width: 0;
  }

  .os-emb-bar-right {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    margin-left: auto;
    min-width: 0;
  }

  .os-emb-sep {
    width: 1px;
    height: 14px;
    background: var(--border-subtle);
    flex-shrink: 0;
  }

  .os-intel-pop-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .os-intel-chip-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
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

  .os-intel-chip-btn:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .os-intel-chip-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-intel-count {
    font-size: 10px;
    padding: 0 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
  }

  .os-intel-popover {
    position: absolute;
    top: calc(100% + 5px);
    left: 0;
    min-width: 276px;
    padding: 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-strong);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-popover);
    z-index: var(--z-dropdown);
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .os-intel-pop-toggle {
    padding-bottom: 7px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .os-intel-pop-sources {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .os-emb-target-wrap {
    max-width: 230px;
    min-width: 136px;
  }

  .os-workflow-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px 10px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .os-wf-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    min-width: 0;
    flex: 1 1 240px;
  }

  .os-wf-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
    white-space: nowrap;
  }

  .os-wf-select-wrap {
    min-width: 190px;
    max-width: 290px;
    flex: 0 1 250px;
  }

  .os-wf-badge {
    display: inline-flex;
    align-items: center;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
    border: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .os-wf-badge.is-auto {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-wf-badge.is-loop {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .os-wf-badge.is-custom {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .os-wf-badge.is-platform {
    gap: 3px;
  }

  .os-wf-badge.is-platform.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-wf-badge.is-platform.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .os-wf-badge.is-platform.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .os-wf-badge.is-platform.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .os-wf-badge.is-platform.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .os-wf-edit-btn {
    flex-shrink: 0;
  }

  .os-live-wf-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 7%, var(--bg-elevated));
    border: 1px solid var(--accent-border);
  }

  .os-live-wf-strip.is-looping {
    background: color-mix(in srgb, var(--status-warning) 8%, var(--bg-elevated));
    border-color: var(--status-warning-border);
  }

  .os-live-wf-info {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1 1 220px;
  }

  .os-live-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .os-live-dot.is-looping {
    background: var(--status-warning);
  }

  .os-live-wf-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .os-live-wf-iter,
  .os-live-wf-nodes {
    display: inline-flex;
    align-items: center;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .os-live-wf-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .os-emb-so-tag {
    height: 22px;
    max-width: 120px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 10.5px;
    display: inline-flex;
    align-items: center;
  }

  .os-emb-vault-link {
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .os-emb-vault-link:hover {
    background: var(--bg-subtle);
    color: var(--text-primary);
  }

  .os-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-title-wrap {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-brand-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .os-title {
    font-size: var(--text-md);
    font-weight: 650;
    color: var(--text-primary);
    letter-spacing: -0.01em;
  }

  .os-flow-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .os-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .os-selected-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 21px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .os-goal-row {
    display: flex;
    flex-direction: column;
  }

  .os-goal-input {
    width: 100%;
    min-height: 52px;
    padding: 8px 11px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    resize: vertical;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .os-goal-input::placeholder {
    color: var(--text-faint);
  }

  .os-goal-input:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .os-binding-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-binding-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 7px;
  }

  .os-row-label {
    font-size: var(--text-2xs);
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .os-vault-select-wrap {
    min-width: 170px;
    max-width: 260px;
  }

  .os-link-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 26px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast);
  }

  .os-link-chip:hover {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-binding-chips {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    min-width: 0;
  }

  .os-ctx-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 220px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
  }

  .os-ctx-chip.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-ctx-k {
    color: var(--text-muted);
    font-weight: 600;
  }

  .os-clear-chip {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
  }

  .os-clear-chip:hover {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .os-optional-hint {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  .os-controls-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .os-controls-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
  }

  .os-intel-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-check-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .os-native-check {
    position: absolute;
    opacity: 0;
    width: 1px;
    height: 1px;
    pointer-events: none;
  }

  .os-check-box {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid var(--border-strong);
    background: var(--bg-input);
    color: var(--text-inverse);
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .os-check-box.checked {
    background: var(--accent);
    border-color: var(--accent);
  }

  .os-source-chips {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .os-src-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .os-src-chip:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .os-src-chip.active.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .os-src-chip.active.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .os-src-chip.active.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .os-src-chip.active.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .os-cta-row {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-left: auto;
  }

  /* ==================== Expandable Preview Drawer Helpers ==================== */
  .os-mini-link {
    background: transparent;
    border: none;
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .os-mini-link:hover {
    text-decoration: underline;
  }

  .os-dot {
    color: var(--text-faint);
  }

  .os-preview-loading {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .os-preview-loading.sm {
    padding: 6px 0;
  }

  .os-spinner {
    width: 13px;
    height: 13px;
    border-radius: 50%;
    border: 2px solid var(--border-strong);
    border-top-color: var(--accent);
    animation: cap-spin 0.75s linear infinite;
    flex-shrink: 0;
  }

  .os-preview-empty {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .os-preview-empty.tone-danger {
    color: var(--status-danger);
    border-color: var(--status-danger-border);
    background: var(--status-danger-bg);
  }

  .os-preview-warnings {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-2xs);
  }

  .os-preview-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 340px;
    overflow-y: auto;
    padding-right: 2px;
  }

  .os-intel-item {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .os-intel-item.selected {
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent-soft) 36%, var(--bg-surface));
  }

  .os-intel-item-top {
    display: flex;
    align-items: flex-start;
    gap: 9px;
  }

  .os-intel-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .os-intel-head-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .os-src-badge {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    font-size: 10px;
    font-weight: 650;
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
  }

  .os-src-badge.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .os-src-badge.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .os-src-badge.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .os-src-badge.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .os-intel-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .os-meta-pill {
    display: inline-flex;
    align-items: center;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 10px;
  }

  .os-meta-pill.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-meta-pill.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .os-meta-pill.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .os-intel-summary {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .os-intel-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-intel-meta {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .os-intel-url {
    flex: 1;
    min-width: 120px;
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .os-intel-item-actions {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .os-item-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10.5px;
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast), background var(--transition-fast);
  }

  .os-item-btn:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .os-item-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-doc-pane {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .os-doc-error {
    font-size: var(--text-xs);
    color: var(--status-danger);
  }

  /* ==================== Multimodal Screenshot Context & Lightbox ==================== */
  .os-hidden-file {
    display: none;
  }

  .os-card.is-drag-over,
  .os-embedded.is-drag-over {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
    border-radius: var(--radius-lg);
  }

  .os-link-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .os-link-chip:disabled,
  .os-intel-chip-btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }

  .os-drop-banner {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px dashed var(--accent);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .os-img-strip {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .os-img-strip-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .os-img-count-badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 10px;
    font-weight: 650;
  }

  .os-img-hint {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .os-img-strip-actions {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    margin-left: auto;
  }

  .os-img-cards {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .os-img-card {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 4px 6px 4px 4px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    min-width: 220px;
    max-width: 300px;
    flex: 1 1 220px;
  }

  .os-img-thumb-btn {
    padding: 0;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    overflow: hidden;
    width: 48px;
    height: 36px;
    flex-shrink: 0;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .os-img-thumb-btn:hover {
    border-color: var(--accent);
  }

  .os-img-thumb {
    width: 48px;
    height: 36px;
    object-fit: cover;
    display: block;
  }

  .os-img-meta {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .os-img-meta-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 5px;
    min-width: 0;
  }

  .os-img-name {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .os-img-size {
    font-size: 10px;
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .os-img-note-input {
    width: 100%;
    height: 20px;
    padding: 0 5px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: 10.5px;
    outline: none;
    transition: border-color var(--transition-fast);
  }

  .os-img-note-input::placeholder {
    color: var(--text-faint);
  }

  .os-img-note-input:focus {
    border-color: var(--accent);
  }

  .os-img-remove {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .os-img-remove:hover {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .os-lightbox {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .os-lightbox-scrim {
    position: absolute;
    inset: 0;
    border: none;
    background: rgba(7, 9, 14, 0.84);
    cursor: pointer;
  }

  .os-lightbox-dialog {
    position: relative;
    z-index: 1;
    width: min(860px, 92vw);
    max-height: 88vh;
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
  }

  .os-lightbox-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 12px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .os-lightbox-title-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .os-lightbox-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .os-lightbox-close {
    width: 24px;
    height: 24px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .os-lightbox-close:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .os-lightbox-body {
    flex: 1;
    min-height: 180px;
    overflow: auto;
    padding: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--bg-app);
  }

  .os-lightbox-img {
    max-width: 100%;
    max-height: 64vh;
    object-fit: contain;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
  }

  .os-lightbox-foot {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
  }

  .os-lightbox-note {
    flex: 1;
    min-width: 0;
    height: 26px;
    font-size: var(--text-xs);
  }
</style>
