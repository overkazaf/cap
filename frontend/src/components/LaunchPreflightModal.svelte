<script>
  import { onMount, onDestroy, createEventDispatcher } from 'svelte'
  import '../lib/locales/preflight.js'
  import '../lib/locales/pkgDownload.js'
  import { t, translate } from '../lib/i18n.js'
  import { privacyConfig, maskLocalPath, maskPathsInText } from '../lib/privacyState.js'
  import { formatBytes } from '../lib/format.js'
  import { pickNativePath, openExternalURL } from '../lib/exportUtils.js'
  import { pullDeviceAPK, refreshPackages } from '../lib/pkgVaultState.js'
  import {
    downloadTasks,
    hasDownloadManagerRpc,
    hasSourceDiscoveryRpc,
    initDownloadListeners,
    enqueueDownload,
    cancelDownload,
    retryDownload,
    discoverPackageSources,
    isValidDownloadURL,
    isDirectPackageURL,
    sourceKindBadgeMeta,
    formatDownloadBytes,
    formatSpeed,
    formatETA,
    maskUrlForDisplay,
  } from '../lib/pkgDownloadState.js'
  import { toast } from '../lib/toast.js'
  import {
    PREFLIGHT_PACKAGE_EXTS,
    buildPreflightResolutionPatch,
    resolveInitialPreflightWorkflowId,
  } from '../lib/preflightState.js'
  import {
    workflows,
    detectPlatformFromIntent,
    recommendWorkflowsFallback,
  } from '../lib/workflowState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Select from './ui/Select.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'

  export let open = false
  export let result = null
  export let goal = ''
  export let busy = false
  export let selectedWorkflowId = ''
  export let workflowUserSelected = false
  export let manualOverridePlatform = ''
  export let workflowsList = []
  export let recommendedWorkflow = null

  const dispatch = createEventDispatcher()

  let destroyed = false
  let unsubDownloadListener = null
  let lastResultRef = null
  let wasOpen = false
  let downloadUrl = ''
  let createFreshCase = false
  let freshCaseName = ''
  let pickingLocal = false
  let chosenWorkflowId = ''

  // Connected ADB device direct pull state
  let pullingDeviceKey = ''
  let pullDeviceError = ''

  // Safe package source discovery state
  let discoveryQuery = ''
  let discoveryLoading = false
  let discoveryResult = null
  let discoveryError = ''
  let discoverySearched = false
  let discoveryWarningsExpanded = false
  let discoveryGen = 0

  // In-modal live download -> auto-resume state
  let activeModalDownloadId = ''
  let activeModalDownloadMeta = null
  let modalDownloadStarting = false
  let modalDownloadActionBusy = false
  let modalDownloadError = ''
  let autoResumeHandledId = ''

  onMount(() => {
    unsubDownloadListener = initDownloadListeners()
  })

  onDestroy(() => {
    destroyed = true
    discoveryGen += 1
    if (typeof unsubDownloadListener === 'function') {
      unsubDownloadListener()
      unsubDownloadListener = null
    }
  })

  function portalToBody(node) {
    if (typeof document !== 'undefined' && document.body) {
      document.body.appendChild(node)
    }
    return {
      destroy() {
        if (node && node.parentNode) {
          node.parentNode.removeChild(node)
        }
      },
    }
  }

  $: if (open && (result !== lastResultRef || !wasOpen)) {
    lastResultRef = result
    wasOpen = true
    const dlAction = (result?.suggested_actions || []).find((a) => a?.id === 'download_package')
    const rawUrls = Array.isArray(result?.intent?.download_urls) ? result.intent.download_urls : []
    downloadUrl = String(rawUrls[0] || dlAction?.download_url || '').trim()
    createFreshCase = Boolean(result?.intent?.wants_new_case)
    freshCaseName = String(result?.suggested_case_name || '').trim()
    const initWorkflows =
      Array.isArray(workflowsList) && workflowsList.length > 0
        ? workflowsList
        : Array.isArray($workflows)
          ? $workflows
          : []
    const resIntent = result?.intent || {}
    const resDetectedPlat = String(
      resIntent.detected_platform ||
        resIntent.requested_platform ||
        detectPlatformFromIntent(
          goal,
          result?.bound_target?.file_path || '',
          result?.bound_target?.platform || '',
        ),
    )
      .trim()
      .toLowerCase()
    const resIntentRecId = String(resIntent.recommended_workflow_id || '').trim()
    const validIntentRecId =
      resIntentRecId && initWorkflows.some((w) => w.id === resIntentRecId) ? resIntentRecId : ''
    const topForDetectedPlat =
      resDetectedPlat && initWorkflows.length > 0
        ? recommendWorkflowsFallback(initWorkflows, {
            intent_kind: resIntent.kind || '',
            platform: resDetectedPlat,
            target_path: result?.bound_target?.file_path || '',
            goal,
          })[0]?.workflow_id || ''
        : ''
    chosenWorkflowId = resolveInitialPreflightWorkflowId({
      workflowsList: initWorkflows,
      selectedWorkflowId,
      workflowUserSelected,
      manualOverridePlatform,
      detectedPlatform: resDetectedPlat,
      intentRecommendedId: validIntentRecId,
      topForDetectedPlatform: topForDetectedPlat,
      recommendedWorkflowId: recommendedWorkflow?.workflow_id || '',
    })

    pullingDeviceKey = ''
    pullDeviceError = ''

    const landingUrl = rawUrls.find((u) => isValidDownloadURL(u) && !isDirectPackageURL(u)) || ''
    const extractedTargets = Array.isArray(result?.intent?.extracted_targets)
      ? result.intent.extracted_targets
      : []
    discoveryQuery = String(
      landingUrl || extractedTargets.join(' ') || result?.suggested_case_name || '',
    ).trim()
    discoveryLoading = false
    discoveryResult = null
    discoveryError = ''
    discoverySearched = false
    discoveryWarningsExpanded = false
    discoveryGen += 1

    activeModalDownloadId = ''
    activeModalDownloadMeta = null
    modalDownloadStarting = false
    modalDownloadActionBusy = false
    modalDownloadError = ''
    autoResumeHandledId = ''

    const hasVault = Array.isArray(result?.vault_matches) && result.vault_matches.length > 0
    const hasDevice = Array.isArray(result?.device_matches) && result.device_matches.length > 0
    const hasDirectUrl = rawUrls.some((u) => isDirectPackageURL(u))

    if (
      hasSourceDiscoveryRpc() &&
      Boolean(result?.intent?.wants_download) &&
      !hasVault &&
      !hasDevice &&
      !hasDirectUrl &&
      (discoveryQuery || extractedTargets.length > 0)
    ) {
      void runSourceDiscovery({
        input: discoveryQuery,
        targets: extractedTargets,
        platform: resDetectedPlat || result?.intent?.requested_platform || '',
      })
    }
  } else if (!open && wasOpen) {
    wasOpen = false
    discoveryGen += 1
    discoveryLoading = false
    pullingDeviceKey = ''
    pullDeviceError = ''
    activeModalDownloadId = ''
    activeModalDownloadMeta = null
    modalDownloadStarting = false
    modalDownloadActionBusy = false
    modalDownloadError = ''
    autoResumeHandledId = ''
  }

  $: intent = result?.intent || {
    kind: 'analyze_existing',
    wants_download: false,
    wants_new_case: false,
    requested_platform: '',
    detected_platform: '',
    recommended_workflow_id: '',
    recommended_workflow_name: '',
    extracted_targets: [],
    download_urls: [],
  }
  $: boundTarget = result?.bound_target || {
    case_id: '',
    case_name: '',
    case_package_name: '',
    package_id: '',
    file_path: '',
    file_name: '',
    platform: '',
    exists_on_disk: false,
    file_size: 0,
  }
  $: detectedPlatform = String(
    intent.detected_platform ||
      intent.requested_platform ||
      detectPlatformFromIntent(goal, boundTarget.file_path || '', boundTarget.platform || ''),
  )
    .trim()
    .toLowerCase()
  $: issues = Array.isArray(result?.issues) ? result.issues : []
  $: vaultMatches = Array.isArray(result?.vault_matches) ? result.vault_matches : []
  $: deviceMatches = Array.isArray(result?.device_matches) ? result.device_matches : []
  $: suggestedActions = Array.isArray(result?.suggested_actions) ? result.suggested_actions : []

  $: effectiveWorkflows =
    Array.isArray(workflowsList) && workflowsList.length > 0
      ? workflowsList
      : Array.isArray($workflows)
        ? $workflows
        : []
  $: intentRecommendedId = String(intent.recommended_workflow_id || '').trim()
  $: hasValidIntentRec = Boolean(
    intentRecommendedId && effectiveWorkflows.some((w) => w.id === intentRecommendedId),
  )
  $: platformFallbackRec =
    recommendWorkflowsFallback(effectiveWorkflows, {
      intent_kind: intent.kind,
      platform: detectedPlatform,
      target_path: boundTarget.file_path || '',
      goal,
    })[0] || null
  $: computedWorkflowRec = hasValidIntentRec
    ? {
        workflow_id: intentRecommendedId,
        workflow_name:
          String(intent.recommended_workflow_name || '').trim() ||
          effectiveWorkflows.find((w) => w.id === intentRecommendedId)?.name ||
          intentRecommendedId,
      }
    : platformFallbackRec || recommendedWorkflow || null
  $: recommendedWorkflowId = String(
    computedWorkflowRec?.workflow_id || effectiveWorkflows[0]?.id || '',
  ).trim()
  $: if (
    open &&
    (!chosenWorkflowId || !effectiveWorkflows.some((w) => w.id === chosenWorkflowId)) &&
    recommendedWorkflowId
  ) {
    chosenWorkflowId = recommendedWorkflowId
  }
  $: chosenWorkflow =
    effectiveWorkflows.find((w) => w.id === chosenWorkflowId) || effectiveWorkflows[0] || null
  $: isChosenRecommended = Boolean(
    chosenWorkflow && recommendedWorkflowId && chosenWorkflow.id === recommendedWorkflowId,
  )
  $: chosenLoopMax = Number(chosenWorkflow?.loop_policy?.max_iterations) || 0
  $: chosenLoopEnabled = Boolean(chosenWorkflow?.loop_policy?.enabled && chosenLoopMax > 0)
  $: workflowSelectOptions = buildWorkflowOptions(
    effectiveWorkflows,
    recommendedWorkflowId,
    $t,
  )

  $: hasBoundTarget = Boolean(
    boundTarget.file_path || boundTarget.file_name || boundTarget.case_name || boundTarget.case_package_name,
  )
  $: hasBoundFile = Boolean(boundTarget.file_path || boundTarget.file_name)
  $: boundMissingOnDisk = Boolean(
    (hasBoundFile && boundTarget.exists_on_disk === false) ||
      issues.some((it) => it?.code === 'target_missing_on_disk'),
  )
  $: hasTargetMismatch = issues.some((it) => it?.code === 'target_mismatch')
  $: hasPlatformMismatch = issues.some((it) => it?.code === 'platform_mismatch')
  $: canContinueBound = Boolean(hasBoundTarget && !boundMissingOnDisk && boundTarget.exists_on_disk === true)
  $: showFreshCaseControls = Boolean(
    intent.wants_new_case ||
      intent.wants_download ||
      hasTargetMismatch ||
      hasPlatformMismatch ||
      boundMissingOnDisk ||
      hasBoundTarget,
  )

  $: hasValidUrlInput = isValidDownloadURL(downloadUrl)
  $: isDirectUrlInput = hasValidUrlInput && isDirectPackageURL(downloadUrl)
  $: isLandingPageUrlInput = hasValidUrlInput && !isDirectUrlInput
  $: downloadRpcAvailable = open ? hasDownloadManagerRpc() : false
  $: sourceDiscoveryRpcAvailable = open ? hasSourceDiscoveryRpc() : false

  $: discoveryCandidates = Array.isArray(discoveryResult?.candidates)
    ? discoveryResult.candidates
    : []
  $: discoveryCheckedSources = Array.isArray(discoveryResult?.sources_checked)
    ? discoveryResult.sources_checked
    : []
  $: discoveryWarnings = Array.isArray(discoveryResult?.warnings)
    ? discoveryResult.warnings
    : []

  $: activeModalTask = activeModalDownloadId
    ? ($downloadTasks || []).find((task) => task && task.id === activeModalDownloadId) || null
    : null
  $: modalDownloadActive = Boolean(
    modalDownloadStarting ||
      (activeModalTask &&
        (activeModalTask.status === 'queued' || activeModalTask.status === 'downloading')),
  )
  $: modalDownloadFailed = Boolean(
    activeModalTask?.status === 'failed' ||
      (!activeModalTask && !modalDownloadStarting && Boolean(modalDownloadError)),
  )
  $: modalDownloadCancelled = activeModalTask?.status === 'cancelled'
  $: showLiveDownloadCard = Boolean(
    modalDownloadStarting || activeModalTask || modalDownloadError,
  )

  $: actionLocked = Boolean(
    busy || pickingLocal || Boolean(pullingDeviceKey) || modalDownloadActive,
  )
  $: closeLocked = Boolean(
    busy || pickingLocal || Boolean(pullingDeviceKey) || modalDownloadStarting,
  )

  $: recommendedId =
    suggestedActions.find((a) => a?.recommended)?.id ||
    (vaultMatches.length > 0
      ? 'select_vault_match'
      : deviceMatches.length > 0
        ? 'pull_device_match'
        : intent.wants_download
          ? 'download_package'
          : 'pick_local_file')

  // Seamless Auto-Resume: the moment the confirmed in-modal download completes,
  // refresh Package Vault and emit `resolve` with `download_completed_pkg` so
  // OneShotLaunchCard / AISwarmPanel immediately launch the original mission!
  $: if (
    open &&
    activeModalDownloadId &&
    activeModalTask &&
    activeModalTask.status === 'completed' &&
    (activeModalTask.package_id || activeModalTask.file_path) &&
    autoResumeHandledId !== activeModalTask.id
  ) {
    autoResumeHandledId = activeModalTask.id
    void completeInModalDownload(activeModalTask)
  }

  function platformIcon(plat) {
    switch (String(plat || '').toLowerCase()) {
      case 'android':
        return 'smartphone'
      case 'ios':
        return 'cpu'
      case 'desktop':
      case 'windows':
      case 'macos':
        return 'terminal'
      case 'miniapp':
        return 'puzzle'
      case 'web':
        return 'globe'
      default:
        return 'box'
    }
  }

  function platformLabel(plat, tr) {
    const clean = String(plat || '').trim().toLowerCase()
    if (
      clean === 'android' ||
      clean === 'ios' ||
      clean === 'windows' ||
      clean === 'macos' ||
      clean === 'desktop' ||
      clean === 'miniapp' ||
      clean === 'web'
    ) {
      return tr(`preflight.platforms.${clean}`)
    }
    return tr('preflight.platforms.unknown')
  }

  function intentKindLabel(kind, tr) {
    const clean = String(kind || '').trim()
    if (
      clean === 'acquire_and_analyze' ||
      clean === 'analyze_existing' ||
      clean === 'research_only' ||
      clean === 'capture_live'
    ) {
      return tr(`preflight.intentKind.${clean}`)
    }
    return tr('preflight.intentKind.analyze_existing')
  }

  function resolveIssueTitle(issue, tr, privCfg) {
    const code = String(issue?.code || '').trim()
    const key = code ? `preflight.issues.codes.${code}.title` : ''
    const localized = key ? tr(key) : ''
    if (localized && localized !== key) {
      return localized
    }
    return maskPathsInText(String(issue?.title || '').trim(), privCfg)
  }

  function resolveIssueDetail(issue, tr, privCfg) {
    const rawDetail = String(issue?.detail || '').trim()
    if (rawDetail) {
      return maskPathsInText(rawDetail, privCfg)
    }
    const code = String(issue?.code || '').trim()
    const key = code ? `preflight.issues.codes.${code}.detail` : ''
    const localized = key ? tr(key) : ''
    return localized && localized !== key ? localized : ''
  }

  function deviceMatchKey(match) {
    return `${String(match?.device_serial || 'default').trim()}:${String(match?.package_name || '').trim()}`
  }

  function liveProgressCaption(task, tr) {
    if (!task) return tr('preflight.liveDownload.queuedStatus')
    const done = formatDownloadBytes(task.bytes_done)
    if (task.total_bytes > 0) {
      return `${done} / ${formatDownloadBytes(task.total_bytes)}`
    }
    if (task.bytes_done > 0) {
      return `${done} (${tr('pkgDownload.task.unknownTotal')})`
    }
    return tr('preflight.liveDownload.queuedStatus')
  }

  function closeModal() {
    if (closeLocked) return
    dispatch('close')
  }

  function handleWindowKeydown(e) {
    if (!open || e.defaultPrevented) return
    if (e.key === 'Escape') {
      e.preventDefault()
      closeModal()
    }
  }

  function buildWorkflowOptions(list, recId, tr) {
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
      const hasLoop = Boolean(wf.loop_policy?.enabled && maxIter > 0)
      return {
        value: wf.id,
        label: wf.name,
        desc: wf.description || '',
        badge: isRec
          ? tr('preflight.detected.workflowAutoBadge')
          : hasLoop
            ? tr('preflight.detected.workflowLoopBadge', { max: maxIter })
            : '',
        icon: wf.builtin ? 'repeat' : 'sparkles',
      }
    })
  }

  function handleWorkflowSelect(e) {
    const nextId = String(e?.detail?.value || '').trim()
    if (!nextId) return
    chosenWorkflowId = nextId
    dispatch('workflowChange', { workflowId: nextId })
  }

  function emitResolution(actionId, extraOpts = {}) {
    if (actionLocked) return
    const patch = {
      ...buildPreflightResolutionPatch(actionId, result, {
        createFreshCase,
        freshCaseName: freshCaseName.trim(),
        ...extraOpts,
      }),
      workflow_id: chosenWorkflowId || recommendedWorkflowId || '',
    }
    dispatch('resolve', { actionId, action: { id: actionId }, patch })
  }

  function handleSelectVault(item) {
    emitResolution('select_vault_match', { vaultItem: item, packageId: item.id })
  }

  async function handlePullDeviceMatch(match) {
    if (!match?.package_name || actionLocked) return
    const key = deviceMatchKey(match)
    pullingDeviceKey = key
    pullDeviceError = ''
    try {
      const pulled = await pullDeviceAPK({
        serial: String(match.device_serial || '').trim(),
        package_name: String(match.package_name || '').trim(),
      })
      if (destroyed) return
      await refreshPackages().catch(() => {})
      if (destroyed || !open) return
      const patch = {
        ...buildPreflightResolutionPatch('pull_device_match', result, {
          pulledPackage: pulled,
          packageId: pulled?.id || '',
          targetPath: pulled?.file_path || '',
          packageName: pulled?.package_name || match.package_name,
          platform: pulled?.platform || 'android',
          deviceSerial: String(match.device_serial || '').trim(),
          createFreshCase,
          freshCaseName: freshCaseName.trim(),
        }),
        workflow_id: chosenWorkflowId || recommendedWorkflowId || '',
      }
      dispatch('resolve', {
        actionId: 'pull_device_match',
        action: { id: 'pull_device_match' },
        patch,
      })
    } catch (err) {
      if (!destroyed) {
        const errMsg = err?.message || String(err || 'unknown')
        pullDeviceError = errMsg
        toast.error(translate('preflight.toast.devicePullFailed', { error: errMsg }))
      }
    } finally {
      if (!destroyed) pullingDeviceKey = ''
    }
  }

  async function runSourceDiscovery({ input = '', pageUrl = '', targets = [], platform = '' } = {}) {
    if (!hasSourceDiscoveryRpc()) {
      discoveryError = translate('preflight.discovery.rpcUnavailable')
      return
    }
    const cleanInput = String(input || '').trim()
    const explicitPageUrl = String(pageUrl || '').trim()
    const effectivePageUrl =
      explicitPageUrl || (isValidDownloadURL(cleanInput) ? cleanInput : '')
    const effectiveQuery =
      explicitPageUrl
        ? String(targets.join(' ') || '').trim()
        : isValidDownloadURL(cleanInput)
          ? String(targets.join(' ') || '').trim()
          : cleanInput

    if (!effectiveQuery && !effectivePageUrl && targets.length === 0) {
      return
    }

    const gen = ++discoveryGen
    discoveryLoading = true
    discoveryError = ''
    discoverySearched = true
    discoveryWarningsExpanded = false

    try {
      const res = await discoverPackageSources({
        query: effectiveQuery,
        targets,
        platform: String(platform || detectedPlatform || intent.requested_platform || '').trim(),
        page_url: effectivePageUrl,
        include_github: true,
        include_fdroid: true,
        include_device: true,
      })
      if (destroyed || gen !== discoveryGen) return
      discoveryResult = res
    } catch (err) {
      if (destroyed || gen !== discoveryGen) return
      discoveryError = err?.message || String(err || 'unknown')
    } finally {
      if (!destroyed && gen === discoveryGen) {
        discoveryLoading = false
      }
    }
  }

  function handleManualDiscover() {
    if (discoveryLoading || actionLocked) return
    void runSourceDiscovery({
      input: discoveryQuery,
      targets: intent.extracted_targets,
      platform: detectedPlatform || intent.requested_platform || '',
    })
  }

  function handleDiscoveryKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      handleManualDiscover()
    }
  }

  function handleExtractLinksFromUrl() {
    const cleanUrl = String(downloadUrl || '').trim()
    if (!isValidDownloadURL(cleanUrl)) {
      toast.warning(translate('preflight.toast.invalidDownloadUrl'))
      return
    }
    discoveryQuery = cleanUrl
    void runSourceDiscovery({
      pageUrl: cleanUrl,
      targets: intent.extracted_targets,
      platform: detectedPlatform || intent.requested_platform || '',
    })
  }

  async function startInModalDownload({
    url,
    filename = '',
    platform = '',
    expected_sha256 = '',
    label = '',
  }) {
    if (actionLocked) return
    const cleanUrl = String(url || '').trim()
    if (!isValidDownloadURL(cleanUrl)) {
      toast.warning(translate('preflight.toast.invalidDownloadUrl'))
      return
    }

    modalDownloadError = ''
    modalDownloadStarting = true
    autoResumeHandledId = ''
    activeModalDownloadMeta = {
      url: cleanUrl,
      filename: String(filename || '').trim(),
      platform: String(platform || detectedPlatform || intent.requested_platform || 'auto').trim(),
      expected_sha256: String(expected_sha256 || '').trim(),
      label: String(label || filename || cleanUrl).trim(),
    }

    try {
      const task = await enqueueDownload({
        url: cleanUrl,
        filename: activeModalDownloadMeta.filename,
        platform: activeModalDownloadMeta.platform,
        expected_sha256: activeModalDownloadMeta.expected_sha256,
        auto_import: true,
      })
      if (destroyed) return
      if (task?.id) {
        activeModalDownloadId = task.id
        if (task.status === 'completed' && (task.package_id || task.file_path)) {
          autoResumeHandledId = task.id
          void completeInModalDownload(task)
        }
      } else {
        modalDownloadError = translate('preflight.discovery.downloadStartFailed')
      }
    } catch (err) {
      if (!destroyed) {
        const msg = err?.message || String(err || 'unknown')
        modalDownloadError = msg
        toast.error(translate('preflight.toast.downloadFailed', { error: msg }))
      }
    } finally {
      if (!destroyed) modalDownloadStarting = false
    }
  }

  async function completeInModalDownload(task) {
    if (!task || destroyed) return
    try {
      await refreshPackages()
    } catch (_) {}
    if (destroyed || !open) return

    const patch = {
      ...buildPreflightResolutionPatch('download_completed_pkg', result, {
        downloadTask: task,
        packageId: task.package_id,
        targetPath: task.file_path,
        platform:
          task.platform ||
          activeModalDownloadMeta?.platform ||
          detectedPlatform ||
          intent.requested_platform ||
          '',
        createFreshCase,
        freshCaseName: freshCaseName.trim(),
      }),
      workflow_id: chosenWorkflowId || recommendedWorkflowId || '',
    }

    activeModalDownloadId = ''
    activeModalDownloadMeta = null
    modalDownloadError = ''
    dispatch('resolve', {
      actionId: 'download_completed_pkg',
      action: { id: 'download_completed_pkg' },
      patch,
    })
  }

  async function handleCancelModalDownload() {
    if (!activeModalTask?.id || modalDownloadActionBusy) return
    modalDownloadActionBusy = true
    try {
      await cancelDownload(activeModalTask.id)
    } catch (err) {
      if (!destroyed) {
        modalDownloadError = err?.message || String(err || 'unknown')
      }
    } finally {
      if (!destroyed) modalDownloadActionBusy = false
    }
  }

  async function handleRetryModalDownload() {
    if (modalDownloadActionBusy) return
    if (activeModalTask?.id) {
      modalDownloadActionBusy = true
      modalDownloadError = ''
      autoResumeHandledId = ''
      try {
        const retried = await retryDownload(activeModalTask.id)
        if (!destroyed && retried?.id) {
          activeModalDownloadId = retried.id
        }
      } catch (err) {
        if (!destroyed) {
          modalDownloadError = err?.message || String(err || 'unknown')
        }
      } finally {
        if (!destroyed) modalDownloadActionBusy = false
      }
      return
    }
    if (activeModalDownloadMeta?.url) {
      await startInModalDownload(activeModalDownloadMeta)
    }
  }

  function handleDismissModalDownload() {
    if (modalDownloadActive) return
    activeModalDownloadId = ''
    activeModalDownloadMeta = null
    modalDownloadError = ''
    autoResumeHandledId = ''
  }

  function handleConfirmCandidate(cand) {
    if (!cand || actionLocked) return
    if (cand.source_kind === 'adb_device' && cand.package_name) {
      void handlePullDeviceMatch({
        device_serial: cand.device_serial,
        package_name: cand.package_name,
        app_name: cand.name,
      })
      return
    }
    if (!cand.download_url) return
    if (hasDownloadManagerRpc()) {
      void startInModalDownload({
        url: cand.download_url,
        filename: cand.file_name || '',
        platform:
          cand.platform && cand.platform !== 'auto'
            ? cand.platform
            : detectedPlatform || intent.requested_platform || 'auto',
        expected_sha256: cand.sha256 || '',
        label: cand.file_name || cand.name || cand.download_url,
      })
    } else {
      emitResolution('download_package', {
        downloadUrl: cand.download_url,
        platform: cand.platform || detectedPlatform || intent.requested_platform || '',
      })
    }
  }

  function handleDownloadAction() {
    const cleanUrl = String(downloadUrl || '').trim()
    if (cleanUrl && !isValidDownloadURL(cleanUrl)) {
      toast.warning(translate('preflight.toast.invalidDownloadUrl'))
      return
    }
    if (cleanUrl && isDirectPackageURL(cleanUrl) && hasDownloadManagerRpc()) {
      void startInModalDownload({
        url: cleanUrl,
        platform: detectedPlatform || intent.requested_platform || 'auto',
        label: cleanUrl,
      })
      return
    }
    emitResolution('download_package', {
      downloadUrl: cleanUrl,
      platform: detectedPlatform || intent.requested_platform || '',
    })
  }

  function handleOpenDownloadManager() {
    const cleanUrl = String(downloadUrl || '').trim()
    emitResolution('download_package', {
      downloadUrl: isValidDownloadURL(cleanUrl) ? cleanUrl : '',
      platform: detectedPlatform || intent.requested_platform || '',
    })
  }

  async function handlePickLocalFile() {
    if (actionLocked) return
    pickingLocal = true
    try {
      const picked = await pickNativePath({
        mode: 'file',
        title: translate('preflight.actions.pickLocalTitle'),
        exts: [...PREFLIGHT_PACKAGE_EXTS],
      })
      if (!picked) {
        return
      }
      const patch = {
        ...buildPreflightResolutionPatch('pick_local_file', result, {
          filePath: picked,
          createFreshCase,
          freshCaseName: freshCaseName.trim(),
        }),
        workflow_id: chosenWorkflowId || recommendedWorkflowId || '',
      }
      dispatch('resolve', { actionId: 'pick_local_file', action: { id: 'pick_local_file' }, patch })
    } finally {
      pickingLocal = false
    }
  }

  function handlePullDevice() {
    emitResolution('pull_device')
  }

  function handleRunResearch() {
    const researchActionId = createFreshCase ? 'fresh_case_research' : 'unbind_and_continue'
    emitResolution(researchActionId, { createFreshCase })
  }

  function handleContinueBound() {
    if (!canContinueBound) return
    emitResolution('continue_bound', { createFreshCase: false, freshCaseName: '' })
  }

  function handleDownloadUrlKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      if (isLandingPageUrlInput && sourceDiscoveryRpcAvailable) {
        handleExtractLinksFromUrl()
      } else {
        handleDownloadAction()
      }
    }
  }
</script>

<svelte:window on:keydown={handleWindowKeydown} />

{#if open && result}
  <div class="pf-portal" use:portalToBody>
    <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
    <div class="pf-scrim" on:click|self={closeModal}>
      <div
        class="pf-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="pf-modal-title"
      >
        <!-- Header -->
        <header class="pf-head">
          <div class="pf-head-left">
            <span class="pf-emblem" class:is-danger={boundMissingOnDisk}>
              <Icon name={boundMissingOnDisk ? 'alert-circle' : 'alert-triangle'} size={15} />
            </span>
            <div class="pf-head-copy">
              <h2 id="pf-modal-title" class="pf-title">{$t('preflight.modal.title')}</h2>
              <p class="pf-subtitle">{$t('preflight.modal.subtitle')}</p>
            </div>
          </div>

          <button
            type="button"
            class="pf-close-btn"
            disabled={closeLocked}
            aria-label={$t('preflight.modal.closeAria')}
            title={$t('preflight.modal.closeAria')}
            on:click={closeModal}
          >
            <Icon name="x" size={14} />
          </button>
        </header>

        <!-- Scrollable Body -->
        <div class="pf-body">
          <!-- Section 1: Side-by-Side Comparison Strip -->
          <div class="pf-compare-grid">
            <!-- Left: Your Mission Goal -->
            <section class="pf-compare-card">
              <div class="pf-card-kicker">
                <Icon name="target" size={11} />
                <span>{$t('preflight.detected.goalHeading')}</span>
              </div>

              <p class="pf-goal-quote" title={maskPathsInText(goal, $privacyConfig)}>
                {maskPathsInText(goal || result.summary || $t('preflight.modal.summaryFallback'), $privacyConfig)}
              </p>

              <div class="pf-meta-badges">
                {#if intent.extracted_targets.length > 0}
                  {#each intent.extracted_targets as targetName (targetName)}
                    <span class="pf-pill tone-accent">
                      <Icon name="target" size={10} />
                      <span>{targetName}</span>
                    </span>
                  {/each}
                {:else}
                  <span class="pf-pill tone-neutral">
                    <span>{$t('preflight.detected.noTargetsExtracted')}</span>
                  </span>
                {/if}

                {#if detectedPlatform}
                  <span class="pf-pill tone-info" title={$t('preflight.detected.detectedPlatformLabel')}>
                    <Icon name={platformIcon(detectedPlatform)} size={10} />
                    <span>
                      {$t('preflight.detected.detectedPlatformBadge', {
                        platform: platformLabel(detectedPlatform, $t),
                      })}
                    </span>
                  </span>
                {/if}

                {#if intent.wants_download}
                  <span class="pf-pill tone-warning">
                    <Icon name="download" size={10} />
                    <span>{$t('preflight.detected.downloadIntentBadge')}</span>
                  </span>
                {:else}
                  <span class="pf-pill tone-neutral">
                    <span>{intentKindLabel(intent.kind, $t)}</span>
                  </span>
                {/if}
              </div>
            </section>

            <!-- Right: Currently Bound Target -->
            <section
              class="pf-compare-card"
              class:is-danger={boundMissingOnDisk}
              class:is-warning={!boundMissingOnDisk && (hasTargetMismatch || hasPlatformMismatch)}
            >
              <div class="pf-card-kicker">
                <Icon name="box" size={11} />
                <span>{$t('preflight.detected.boundHeading')}</span>
              </div>

              {#if hasBoundTarget}
                <div class="pf-bound-rows">
                  {#if boundTarget.case_name || boundTarget.case_package_name}
                    <div class="pf-bound-row">
                      <span class="pf-bound-k">{$t('preflight.detected.caseLabel')}</span>
                      <span
                        class="pf-bound-v mono truncate privacy-blur-target"
                        title={maskPathsInText(boundTarget.case_name || boundTarget.case_package_name, $privacyConfig)}
                      >
                        {maskPathsInText(boundTarget.case_name || boundTarget.case_package_name, $privacyConfig)}
                      </span>
                    </div>
                  {/if}
                  {#if hasBoundFile}
                    <div class="pf-bound-row">
                      <span class="pf-bound-k">{$t('preflight.detected.fileLabel')}</span>
                      <span
                        class="pf-bound-v mono truncate privacy-blur-target"
                        title={maskLocalPath(boundTarget.file_path || boundTarget.file_name, $privacyConfig)}
                      >
                        {maskLocalPath(boundTarget.file_path || boundTarget.file_name, $privacyConfig)}
                      </span>
                    </div>
                  {/if}
                </div>

                <div class="pf-meta-badges">
                  {#if boundMissingOnDisk}
                    <span class="pf-pill tone-danger">
                      <Icon name="x-circle" size={10} />
                      <span>{$t('preflight.detected.missingOnDiskBadge')}</span>
                    </span>
                  {:else if hasBoundFile}
                    <span class="pf-pill tone-success">
                      <Icon name="check-circle" size={10} />
                      <span>{$t('preflight.detected.onDiskBadge')}</span>
                    </span>
                  {/if}

                  {#if hasTargetMismatch}
                    <span class="pf-pill tone-warning">
                      <Icon name="alert-triangle" size={10} />
                      <span>{$t('preflight.detected.mismatchBadge')}</span>
                    </span>
                  {/if}

                  {#if hasPlatformMismatch}
                    <span class="pf-pill tone-warning">
                      <Icon name="alert-triangle" size={10} />
                      <span>{$t('preflight.detected.platformMismatchBadge')}</span>
                    </span>
                  {/if}

                  {#if boundTarget.platform}
                    <span class="pf-pill tone-neutral">
                      <Icon name={platformIcon(boundTarget.platform)} size={10} />
                      <span>{platformLabel(boundTarget.platform, $t)}</span>
                    </span>
                  {/if}
                </div>
              {:else}
                <p class="pf-bound-empty">{$t('preflight.detected.noBoundTarget')}</p>
              {/if}
            </section>
          </div>

          <!-- Section 1b: Recommended Iterative Workflow Summary & Selector -->
          {#if workflowSelectOptions.length > 0}
            <section class="pf-workflow-row">
              <div class="pf-wf-meta">
                <span class="pf-wf-kicker">
                  <Icon name="repeat" size={12} />
                  <span>{$t('preflight.detected.workflowLabel')}</span>
                </span>
                {#if detectedPlatform}
                  <span class="pf-pill tone-info" title={$t('preflight.detected.detectedPlatformLabel')}>
                    <Icon name={platformIcon(detectedPlatform)} size={10} />
                    <span>{platformLabel(detectedPlatform, $t)}</span>
                  </span>
                {/if}
                {#if isChosenRecommended}
                  <span class="pf-pill tone-accent">
                    <span>{$t('preflight.detected.workflowAutoBadge')}</span>
                  </span>
                {/if}
                {#if chosenLoopEnabled}
                  <span class="pf-pill tone-purple mono tabular-nums">
                    <span>{$t('preflight.detected.workflowLoopBadge', { max: chosenLoopMax })}</span>
                  </span>
                {/if}
              </div>

              <div class="pf-wf-select-wrap">
                <Select
                  options={workflowSelectOptions}
                  value={chosenWorkflowId}
                  size="xs"
                  align="right"
                  icon="repeat"
                  disabled={actionLocked}
                  menuMinWidth="290px"
                  ariaLabel={$t('preflight.detected.workflowSelectAria')}
                  on:change={handleWorkflowSelect}
                />
              </div>
            </section>
          {/if}

          <!-- Section 2: Flagged Issues -->
          {#if issues.length > 0}
            <section class="pf-section">
              <div class="pf-section-label">
                {$t('preflight.issues.heading', { count: issues.length })}
              </div>
              <div class="pf-issue-list">
                {#each issues as issue, idx (`${issue.code}-${idx}`)}
                  <div class="pf-issue-row sev-{issue.severity}">
                    <span class="pf-issue-icon" aria-hidden="true">
                      <Icon name={issue.severity === 'error' ? 'alert-circle' : 'alert-triangle'} size={13} />
                    </span>
                    <div class="pf-issue-body">
                      <div class="pf-issue-title">{resolveIssueTitle(issue, $t, $privacyConfig)}</div>
                      {#if resolveIssueDetail(issue, $t, $privacyConfig)}
                        <div class="pf-issue-detail">{resolveIssueDetail(issue, $t, $privacyConfig)}</div>
                      {/if}
                    </div>
                  </div>
                {/each}
              </div>
            </section>
          {/if}

          <!-- Section 3: Fresh Case Isolation Toggle -->
          {#if showFreshCaseControls}
            <section class="pf-case-box">
              <div class="pf-case-top">
                <ToggleSwitch
                  checked={createFreshCase}
                  size="xs"
                  label={$t('preflight.caseOption.createFreshLabel')}
                  on:change={(e) => (createFreshCase = Boolean(e.detail.checked))}
                />
                <span class="pf-case-desc">{$t('preflight.caseOption.createFreshDesc')}</span>
              </div>

              {#if createFreshCase}
                <div class="pf-case-name-row">
                  <label class="pf-field-label" for="pf-fresh-case-input">
                    {$t('preflight.caseOption.caseNameLabel')}
                  </label>
                  <input
                    id="pf-fresh-case-input"
                    type="text"
                    class="cap-input pf-input mono"
                    bind:value={freshCaseName}
                    placeholder={$t('preflight.caseOption.caseNamePlaceholder')}
                  />
                </div>
              {/if}
            </section>
          {/if}

          <!-- Section 4: Actionable One-Click Resolutions -->
          <section class="pf-section">
            <div class="pf-section-label">{$t('preflight.actions.heading')}</div>

            <!-- 4.0 Live In-Modal Download Progress -> Seamless Auto-Resume -->
            {#if showLiveDownloadCard}
              <div
                class="pf-live-dl-card"
                class:is-danger={modalDownloadFailed}
                class:is-warning={modalDownloadCancelled}
              >
                <div class="pf-live-dl-top">
                  <div class="pf-live-dl-title-row">
                    <span
                      class="pf-action-icon"
                      class:tone-accent={!modalDownloadFailed && !modalDownloadCancelled}
                      class:tone-danger={modalDownloadFailed}
                      class:tone-warning={modalDownloadCancelled}
                    >
                      <Icon
                        name={modalDownloadFailed ? 'alert-circle' : modalDownloadCancelled ? 'ban' : 'download'}
                        size={13}
                      />
                    </span>
                    <div class="pf-live-dl-copy">
                      <div class="pf-live-dl-heading">
                        {#if modalDownloadFailed}
                          {$t('preflight.liveDownload.failedTitle')}
                        {:else if modalDownloadCancelled}
                          {$t('preflight.liveDownload.cancelledTitle')}
                        {:else}
                          {$t('preflight.liveDownload.title')}
                        {/if}
                      </div>
                      <div
                        class="pf-live-dl-file mono truncate privacy-blur-target"
                        title={maskUrlForDisplay(
                          activeModalTask?.filename || activeModalDownloadMeta?.label || '',
                          $privacyConfig,
                          { forceTextRedact: true },
                        )}
                      >
                        {activeModalTask?.filename ||
                          maskUrlForDisplay(activeModalDownloadMeta?.label || '', $privacyConfig)}
                      </div>
                    </div>
                  </div>

                  <div class="pf-live-dl-actions">
                    {#if modalDownloadActive && activeModalTask?.id}
                      <Button
                        variant="danger"
                        size="xs"
                        icon="square"
                        loading={modalDownloadActionBusy}
                        on:click={handleCancelModalDownload}
                      >
                        {$t('preflight.liveDownload.cancelBtn')}
                      </Button>
                    {:else if modalDownloadFailed || modalDownloadCancelled}
                      <Button
                        variant="primary"
                        size="xs"
                        icon="refresh"
                        loading={modalDownloadActionBusy}
                        on:click={handleRetryModalDownload}
                      >
                        {$t('preflight.liveDownload.retryBtn')}
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        disabled={modalDownloadActionBusy}
                        on:click={handleDismissModalDownload}
                      >
                        {$t('preflight.liveDownload.dismissBtn')}
                      </Button>
                    {/if}
                  </div>
                </div>

                {#if activeModalTask && (modalDownloadActive || activeModalTask.bytes_done > 0)}
                  {@const pctVal = Math.max(0, Math.min(100, Number(activeModalTask.percent) || 0))}
                  {@const isIndeterminate = activeModalTask.status === 'downloading' && activeModalTask.total_bytes === 0}
                  <div class="pf-live-dl-progress">
                    <div
                      class="pf-progress-track"
                      role="progressbar"
                      aria-valuenow={Math.round(pctVal)}
                      aria-valuemin={0}
                      aria-valuemax={100}
                    >
                      <div
                        class="pf-progress-fill"
                        class:indeterminate={isIndeterminate}
                        class:tone-danger={modalDownloadFailed}
                        class:tone-warning={modalDownloadCancelled}
                        style={isIndeterminate ? 'width: 38%;' : `width: ${pctVal}%;`}
                      ></div>
                    </div>

                    <div class="pf-progress-meta mono tabular-nums">
                      {#if activeModalTask.total_bytes > 0}
                        <span class="pf-progress-pct">{Math.round(pctVal)}%</span>
                        <span class="pf-meta-sep" aria-hidden="true">·</span>
                      {/if}
                      <span>{liveProgressCaption(activeModalTask, $t)}</span>
                      {#if activeModalTask.status === 'downloading' && activeModalTask.speed_bps > 0}
                        <span class="pf-meta-sep" aria-hidden="true">·</span>
                        <span class="pf-progress-speed">{formatSpeed(activeModalTask.speed_bps)}</span>
                      {/if}
                      {#if activeModalTask.status === 'downloading' && activeModalTask.eta_sec > 0}
                        <span class="pf-meta-sep" aria-hidden="true">·</span>
                        <span>{$t('pkgDownload.task.etaPrefix')} {formatETA(activeModalTask.eta_sec)}</span>
                      {/if}
                    </div>
                  </div>
                {:else if modalDownloadStarting}
                  <div class="pf-progress-meta">
                    <span>{$t('preflight.liveDownload.queuedStatus')}</span>
                  </div>
                {/if}

                {#if activeModalTask?.error || modalDownloadError}
                  <div class="pf-inline-error">
                    <Icon name="alert-triangle" size={11} />
                    <span>{maskPathsInText(activeModalTask?.error || modalDownloadError, $privacyConfig)}</span>
                  </div>
                {/if}
              </div>
            {/if}

            <!-- 4a. Matching Packages Already in Vault -->
            {#if vaultMatches.length > 0}
              <div class="pf-vault-block">
                <div class="pf-vault-head">
                  <Icon name="box" size={12} />
                  <span>{$t('preflight.actions.vaultHeading')}</span>
                  {#if recommendedId === 'select_vault_match'}
                    <span class="pf-rec-badge">{$t('preflight.actions.recommendedBadge')}</span>
                  {/if}
                </div>
                <div class="pf-vault-list">
                  {#each vaultMatches as item (item.id || item.file_path)}
                    <div class="pf-vault-row">
                      <div class="pf-vault-info">
                        <div class="pf-vault-title-line">
                          <span class="pf-vault-name truncate">{item.name || item.file_name}</span>
                          {#if item.version}
                            <span class="pf-mini-tag mono">v{item.version}</span>
                          {/if}
                          <span class="pf-mini-tag">
                            <Icon name={platformIcon(item.platform)} size={10} />
                            <span>{platformLabel(item.platform, $t)}</span>
                          </span>
                          {#if item.file_size > 0}
                            <span class="pf-mini-tag mono tabular-nums">{formatBytes(item.file_size)}</span>
                          {/if}
                        </div>
                        <div
                          class="pf-vault-sub mono truncate privacy-blur-target"
                          title={maskLocalPath(item.file_path || item.file_name, $privacyConfig)}
                        >
                          {item.package_name || maskLocalPath(item.file_path || item.file_name, $privacyConfig)}
                        </div>
                      </div>
                      <Button
                        variant="primary"
                        size="xs"
                        icon="play"
                        disabled={actionLocked}
                        on:click={() => handleSelectVault(item)}
                      >
                        {$t('preflight.actions.vaultUseBtn')}
                      </Button>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- 4a2. Matching Apps Installed on Connected ADB Device -->
            {#if deviceMatches.length > 0}
              <div class="pf-device-block">
                <div class="pf-vault-head">
                  <Icon name="smartphone" size={12} />
                  <span>{$t('preflight.actions.deviceHeading')}</span>
                  {#if recommendedId === 'pull_device_match'}
                    <span class="pf-rec-badge">{$t('preflight.actions.recommendedBadge')}</span>
                  {/if}
                </div>
                <div class="pf-vault-list">
                  {#each deviceMatches as match (deviceMatchKey(match))}
                    {@const dKey = deviceMatchKey(match)}
                    {@const isPullingThis = pullingDeviceKey === dKey}
                    <div class="pf-vault-row">
                      <div class="pf-vault-info">
                        <div class="pf-vault-title-line">
                          <span class="pf-vault-name truncate">{match.app_name || match.package_name}</span>
                          <span class="pf-pill tone-success">
                            <Icon name="usb" size={10} />
                            <span>{match.device_model || match.device_serial || 'ADB'}</span>
                          </span>
                        </div>
                        <div class="pf-vault-sub mono truncate" title={match.package_name}>
                          {match.package_name}
                        </div>
                      </div>
                      <Button
                        variant={recommendedId === 'pull_device_match' ? 'primary' : 'secondary'}
                        size="xs"
                        icon="smartphone"
                        loading={isPullingThis}
                        disabled={actionLocked && !isPullingThis}
                        on:click={() => handlePullDeviceMatch(match)}
                      >
                        {isPullingThis
                          ? $t('preflight.actions.devicePullingBtn')
                          : $t('preflight.actions.pullDeviceMatch')}
                      </Button>
                    </div>
                  {/each}
                </div>
                {#if pullDeviceError}
                  <div class="pf-inline-error">
                    <Icon name="alert-triangle" size={11} />
                    <span>{maskPathsInText(pullDeviceError, $privacyConfig)}</span>
                  </div>
                {/if}
              </div>
            {/if}

            <!-- 4b. Safe Package Source Discovery (Confirm-to-Download -> Auto-Launch) -->
            <div class="pf-action-card pf-discovery-card">
              <div class="pf-action-head">
                <span class="pf-action-icon tone-info">
                  <Icon name="search" size={13} />
                </span>
                <div class="pf-action-copy">
                  <div class="pf-action-title-row">
                    <span class="pf-action-title">{$t('preflight.discovery.heading')}</span>
                    {#if discoveryCandidates.length > 0}
                      <span class="pf-pill tone-info tabular-nums">
                        {$t('preflight.discovery.foundCount', { count: discoveryCandidates.length })}
                      </span>
                    {/if}
                  </div>
                  <p class="pf-action-desc">{$t('preflight.discovery.desc')}</p>
                </div>
              </div>

              <div class="pf-dl-row">
                <div class="pf-dl-input-wrap">
                  <span class="pf-dl-icon" aria-hidden="true">
                    <Icon name="search" size={11} />
                  </span>
                  <input
                    type="text"
                    class="pf-dl-input"
                    bind:value={discoveryQuery}
                    placeholder={$t('preflight.discovery.queryPlaceholder')}
                    aria-label={$t('preflight.discovery.queryAria')}
                    on:keydown={handleDiscoveryKeydown}
                  />
                </div>
                <Button
                  variant="secondary"
                  size="xs"
                  icon="search"
                  loading={discoveryLoading}
                  disabled={actionLocked || !sourceDiscoveryRpcAvailable || (!discoveryQuery.trim() && intent.extracted_targets.length === 0)}
                  on:click={handleManualDiscover}
                >
                  {discoveryLoading
                    ? $t('preflight.discovery.searchingBtn')
                    : $t('preflight.discovery.findBtn')}
                </Button>
              </div>

              {#if !sourceDiscoveryRpcAvailable}
                <div class="pf-discovery-hint">
                  <Icon name="info" size={11} />
                  <span>{$t('preflight.discovery.rpcUnavailable')}</span>
                </div>
              {:else if discoveryLoading}
                <div class="pf-discovery-hint">
                  <Icon name="search" size={11} />
                  <span>{$t('preflight.discovery.searchingHint')}</span>
                </div>
              {:else if discoveryError}
                <div class="pf-inline-error">
                  <Icon name="alert-triangle" size={11} />
                  <span>{maskPathsInText(discoveryError, $privacyConfig)}</span>
                </div>
              {:else if discoveryResult}
                {#if discoveryCheckedSources.length > 0}
                  <div class="pf-discovery-meta mono">
                    <span>
                      {$t('preflight.discovery.checkedPrefix')}: {discoveryCheckedSources.join(', ')}
                    </span>
                    {#if discoveryResult.duration_ms > 0}
                      <span class="pf-meta-sep" aria-hidden="true">·</span>
                      <span class="tabular-nums">{discoveryResult.duration_ms}ms</span>
                    {/if}
                  </div>
                {/if}

                {#if discoveryCandidates.length > 0}
                  <div class="pf-cand-list">
                    {#each discoveryCandidates as cand (cand.id)}
                      {@const badge = sourceKindBadgeMeta(cand.source_kind, cand.trust_tier)}
                      {@const isDeviceCand = cand.source_kind === 'adb_device' && Boolean(cand.package_name)}
                      <div class="pf-cand-row">
                        <div class="pf-cand-info">
                          <div class="pf-cand-badges">
                            <span class="pf-pill tone-{badge.tone}">
                              <Icon name={badge.icon} size={10} />
                              <span>{cand.source_label || $t(badge.labelKey)}</span>
                            </span>
                            {#if cand.host}
                              <span class="pf-mini-tag mono">
                                <Icon name="globe" size={10} />
                                <span>{cand.host}</span>
                              </span>
                            {/if}
                            <span class="pf-pill tone-{badge.trustTone}">
                              <Icon name={badge.trustIcon} size={10} />
                              <span>{$t(badge.trustLabelKey)}</span>
                            </span>
                            {#if cand.source_page_url && isValidDownloadURL(cand.source_page_url)}
                              <button
                                type="button"
                                class="pf-link-icon-btn"
                                title={$t('preflight.discovery.openPageTitle')}
                                aria-label={$t('preflight.discovery.openPageTitle')}
                                on:click={() => openExternalURL(cand.source_page_url)}
                              >
                                <Icon name="external-link" size={10} />
                              </button>
                            {/if}
                          </div>

                          <div class="pf-cand-title-line">
                            <span
                              class="pf-vault-name mono truncate"
                              title={cand.file_name || cand.name}
                            >
                              {cand.file_name || cand.name}
                            </span>
                            {#if cand.version}
                              <span class="pf-mini-tag mono">v{cand.version}</span>
                            {/if}
                            {#if cand.arch}
                              <span class="pf-mini-tag mono">{cand.arch}</span>
                            {/if}
                            {#if cand.platform && cand.platform !== 'auto'}
                              <span class="pf-mini-tag">
                                <Icon name={platformIcon(cand.platform)} size={10} />
                                <span>{platformLabel(cand.platform, $t)}</span>
                              </span>
                            {/if}
                            {#if cand.size_bytes > 0}
                              <span class="pf-mini-tag mono tabular-nums">
                                {formatDownloadBytes(cand.size_bytes)}
                              </span>
                            {/if}
                          </div>

                          {#if cand.sha256 || cand.description || cand.package_name}
                            <div class="pf-cand-sub mono truncate">
                              {#if cand.package_name}
                                <span>{cand.package_name}</span>
                              {/if}
                              {#if cand.sha256}
                                {#if cand.package_name}
                                  <span class="pf-meta-sep" aria-hidden="true">·</span>
                                {/if}
                                <span title={cand.sha256}>
                                  {$t('preflight.discovery.sha256Prefix')}: {cand.sha256.slice(0, 12)}
                                </span>
                              {/if}
                              {#if cand.description}
                                {#if cand.package_name || cand.sha256}
                                  <span class="pf-meta-sep" aria-hidden="true">·</span>
                                {/if}
                                <span>{cand.description}</span>
                              {/if}
                            </div>
                          {/if}
                        </div>

                        <div class="pf-cand-cta">
                          <Button
                            variant="primary"
                            size="xs"
                            icon={isDeviceCand ? 'smartphone' : 'download'}
                            disabled={actionLocked}
                            on:click={() => handleConfirmCandidate(cand)}
                          >
                            {isDeviceCand
                              ? $t('preflight.actions.pullDeviceMatch')
                              : $t('preflight.discovery.confirmDownloadBtn')}
                          </Button>
                        </div>
                      </div>
                    {/each}
                  </div>

                  {#if discoveryWarnings.length > 0}
                    <div class="pf-discovery-notes">
                      <button
                        type="button"
                        class="pf-discovery-notes-toggle"
                        aria-expanded={discoveryWarningsExpanded}
                        on:click={() => (discoveryWarningsExpanded = !discoveryWarningsExpanded)}
                      >
                        <Icon name="info" size={10} />
                        <span>{$t('preflight.discovery.partialNotesToggle', { count: discoveryWarnings.length })}</span>
                        <Icon name={discoveryWarningsExpanded ? 'chevron-down' : 'chevron-right'} size={10} />
                      </button>
                      {#if discoveryWarningsExpanded}
                        <div class="pf-discovery-notes-list">
                          {#each discoveryWarnings as warn, wIdx (`note-${wIdx}`)}
                            <div class="pf-discovery-note-row">
                              <span>{maskPathsInText(warn, $privacyConfig)}</span>
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  {/if}
                {:else if discoverySearched}
                  {#if discoveryWarnings.length > 0}
                    <div class="pf-discovery-warnings">
                      {#each discoveryWarnings as warn, wIdx (`warn-${wIdx}`)}
                        <div class="pf-discovery-warn-row">
                          <Icon name="info" size={11} />
                          <span>{maskPathsInText(warn, $privacyConfig)}</span>
                        </div>
                      {/each}
                    </div>
                  {/if}

                  <div class="pf-discovery-hint pf-discovery-hint-stack">
                    <div class="pf-discovery-hint-line">
                      <Icon name="info" size={11} />
                      <span>{$t('preflight.discovery.noCandidates')}</span>
                    </div>
                    <div class="pf-discovery-hint-sub">
                      {$t('preflight.discovery.actionableHint')}
                    </div>
                  </div>
                {/if}
              {/if}
            </div>

            <!-- 4c. Download New Package by URL -->
            <div class="pf-action-card" class:is-recommended={recommendedId === 'download_package'}>
              <div class="pf-action-head">
                <span class="pf-action-icon tone-accent">
                  <Icon name="download" size={13} />
                </span>
                <div class="pf-action-copy">
                  <div class="pf-action-title-row">
                    <span class="pf-action-title">{$t('preflight.actions.downloadTitle')}</span>
                    {#if recommendedId === 'download_package'}
                      <span class="pf-rec-badge">{$t('preflight.actions.recommendedBadge')}</span>
                    {/if}
                  </div>
                  <p class="pf-action-desc">{$t('preflight.actions.downloadDesc')}</p>
                </div>
              </div>

              <div class="pf-dl-row">
                <div class="pf-dl-input-wrap">
                  <span class="pf-dl-icon" aria-hidden="true">
                    <Icon name="link" size={11} />
                  </span>
                  <input
                    type="url"
                    class="pf-dl-input mono"
                    bind:value={downloadUrl}
                    placeholder={$t('preflight.actions.downloadUrlPlaceholder')}
                    aria-label={$t('preflight.actions.downloadUrlAria')}
                    on:keydown={handleDownloadUrlKeydown}
                  />
                </div>
                {#if isLandingPageUrlInput && sourceDiscoveryRpcAvailable}
                  <Button
                    variant="primary"
                    size="xs"
                    icon="search"
                    loading={discoveryLoading}
                    disabled={actionLocked}
                    on:click={handleExtractLinksFromUrl}
                  >
                    {$t('preflight.actions.extractLinksBtn')}
                  </Button>
                {/if}
                <Button
                  variant={recommendedId === 'download_package' && !isLandingPageUrlInput ? 'primary' : 'secondary'}
                  size="xs"
                  icon="download"
                  disabled={actionLocked}
                  on:click={handleDownloadAction}
                >
                  {#if isDirectUrlInput && downloadRpcAvailable}
                    {$t('preflight.actions.downloadDirectBtn')}
                  {:else if hasValidUrlInput}
                    {$t('preflight.actions.downloadEnqueueBtn')}
                  {:else}
                    {$t('preflight.actions.downloadOpenMgrBtn')}
                  {/if}
                </Button>
                {#if isDirectUrlInput && downloadRpcAvailable}
                  <Button
                    variant="ghost"
                    size="xs"
                    icon="external-link"
                    iconOnly={true}
                    title={$t('preflight.actions.downloadOpenMgrBtn')}
                    aria-label={$t('preflight.actions.downloadOpenMgrBtn')}
                    disabled={actionLocked}
                    on:click={handleOpenDownloadManager}
                  />
                {/if}
              </div>
            </div>

            <!-- 4d. Compact Grid: Pick Local File + Pull ADB Device -->
            <div class="pf-action-grid">
              <div class="pf-action-card compact" class:is-recommended={recommendedId === 'pick_local_file'}>
                <div class="pf-action-head">
                  <span class="pf-action-icon tone-info">
                    <Icon name="folder" size={13} />
                  </span>
                  <div class="pf-action-copy">
                    <div class="pf-action-title-row">
                      <span class="pf-action-title">{$t('preflight.actions.pickLocalTitle')}</span>
                      {#if recommendedId === 'pick_local_file'}
                        <span class="pf-rec-badge">{$t('preflight.actions.recommendedBadge')}</span>
                      {/if}
                    </div>
                    <p class="pf-action-desc">{$t('preflight.actions.pickLocalDesc')}</p>
                  </div>
                </div>
                <div class="pf-action-cta">
                  <Button
                    variant={recommendedId === 'pick_local_file' ? 'primary' : 'secondary'}
                    size="xs"
                    icon="folder"
                    loading={pickingLocal}
                    disabled={actionLocked && !pickingLocal}
                    on:click={handlePickLocalFile}
                  >
                    {$t('preflight.actions.pickLocalBtn')}
                  </Button>
                </div>
              </div>

              <div class="pf-action-card compact">
                <div class="pf-action-head">
                  <span class="pf-action-icon tone-success">
                    <Icon name="smartphone" size={13} />
                  </span>
                  <div class="pf-action-copy">
                    <div class="pf-action-title-row">
                      <span class="pf-action-title">{$t('preflight.actions.pullDeviceTitle')}</span>
                    </div>
                    <p class="pf-action-desc">{$t('preflight.actions.pullDeviceDesc')}</p>
                  </div>
                </div>
                <div class="pf-action-cta">
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="smartphone"
                    iconRight="arrow-right"
                    disabled={actionLocked}
                    on:click={handlePullDevice}
                  >
                    {$t('preflight.actions.pullDeviceBtn')}
                  </Button>
                </div>
              </div>
            </div>

            <!-- 4e. Unbind Old Target & Run Pure Research / Intel -->
            <div class="pf-action-card research-card">
              <div class="pf-action-head">
                <span class="pf-action-icon tone-purple">
                  <Icon name="globe" size={13} />
                </span>
                <div class="pf-action-copy">
                  <div class="pf-action-title-row">
                    <span class="pf-action-title">{$t('preflight.actions.researchTitle')}</span>
                  </div>
                  <p class="pf-action-desc">{$t('preflight.actions.researchDesc')}</p>
                </div>
                <div class="pf-action-inline-cta">
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="unlock"
                    disabled={actionLocked}
                    on:click={handleRunResearch}
                  >
                    {$t('preflight.actions.researchBtn')}
                  </Button>
                </div>
              </div>
            </div>
          </section>
        </div>

        <!-- Footer -->
        <footer class="pf-foot">
          <div class="pf-foot-left">
            {#if hasBoundTarget}
              <Button
                variant="ghost"
                size="xs"
                icon="play"
                disabled={!canContinueBound || actionLocked}
                title={canContinueBound
                  ? $t('preflight.actions.continueBoundDesc')
                  : $t('preflight.actions.continueBoundDisabledTip')}
                on:click={handleContinueBound}
              >
                {$t('preflight.actions.continueBoundBtn')}
              </Button>
              {#if !canContinueBound}
                <span class="pf-disabled-hint">
                  <Icon name="info" size={11} />
                  <span>{$t('preflight.actions.continueBoundDisabledTip')}</span>
                </span>
              {/if}
            {/if}
          </div>

          <Button
            variant="secondary"
            size="xs"
            disabled={closeLocked}
            on:click={closeModal}
          >
            {$t('preflight.actions.cancelBtn')}
          </Button>
        </footer>
      </div>
    </div>
  </div>
{/if}

<style>
  .pf-portal {
    position: fixed;
    inset: 0;
    z-index: 240;
  }

  .pf-scrim {
    position: fixed;
    inset: 0;
    background: rgba(8, 10, 14, 0.72);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .pf-dialog {
    width: min(760px, 100%);
    max-height: min(88vh, 800px);
    display: flex;
    flex-direction: column;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
  }

  .pf-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 16px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .pf-head-left {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-width: 0;
  }

  .pf-emblem {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-sm);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
  }

  .pf-emblem.is-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .pf-head-copy {
    min-width: 0;
  }

  .pf-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.3;
  }

  .pf-subtitle {
    margin-top: 2px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .pf-close-btn {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .pf-close-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .pf-close-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .pf-body {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .pf-compare-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .pf-compare-card {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  .pf-compare-card.is-danger {
    border-color: var(--status-danger-border);
    background: color-mix(in srgb, var(--status-danger) 5%, var(--bg-elevated));
  }

  .pf-compare-card.is-warning {
    border-color: var(--status-warning-border);
    background: color-mix(in srgb, var(--status-warning) 5%, var(--bg-elevated));
  }

  .pf-card-kicker {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-muted);
  }

  .pf-goal-quote {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: 1.45;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    word-break: break-word;
  }

  .pf-bound-rows {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .pf-bound-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    min-width: 0;
  }

  .pf-bound-k {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .pf-bound-v {
    color: var(--text-primary);
    min-width: 0;
  }

  .pf-bound-empty {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .pf-meta-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .pf-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-full);
    font-size: 10px;
    font-weight: 600;
    line-height: 1.3;
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .pf-pill.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .pf-pill.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .pf-pill.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .pf-pill.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .pf-pill.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .pf-pill.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .pf-workflow-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
    padding: 8px 11px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .pf-wf-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    min-width: 0;
  }

  .pf-wf-kicker {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .pf-wf-select-wrap {
    min-width: 210px;
    max-width: 310px;
    flex: 0 1 260px;
  }

  .pf-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-section-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .pf-issue-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .pf-issue-row {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
  }

  .pf-issue-row.sev-error {
    border-color: var(--status-danger-border);
    background: color-mix(in srgb, var(--status-danger) 7%, var(--bg-input));
  }

  .pf-issue-row.sev-warning {
    border-color: var(--status-warning-border);
    background: color-mix(in srgb, var(--status-warning) 7%, var(--bg-input));
  }

  .pf-issue-icon {
    margin-top: 1px;
    flex-shrink: 0;
  }

  .pf-issue-row.sev-error .pf-issue-icon {
    color: var(--status-danger);
  }

  .pf-issue-row.sev-warning .pf-issue-icon {
    color: var(--status-warning);
  }

  .pf-issue-body {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .pf-issue-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pf-issue-detail {
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.4;
    word-break: break-word;
  }

  .pf-case-box {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-case-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .pf-case-desc {
    font-size: 11px;
    color: var(--text-muted);
  }

  .pf-case-name-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .pf-field-label {
    font-size: 11px;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .pf-input {
    flex: 1 1 auto;
    min-width: 0;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .pf-input:focus {
    outline: none;
    border-color: var(--accent-border);
    box-shadow: var(--focus-ring);
  }

  .pf-live-dl-card {
    border-radius: var(--radius-md);
    border: 1px solid var(--accent-border);
    background: color-mix(in srgb, var(--accent) 6%, var(--bg-elevated));
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-live-dl-card.is-danger {
    border-color: var(--status-danger-border);
    background: color-mix(in srgb, var(--status-danger) 6%, var(--bg-elevated));
  }

  .pf-live-dl-card.is-warning {
    border-color: var(--status-warning-border);
    background: color-mix(in srgb, var(--status-warning) 6%, var(--bg-elevated));
  }

  .pf-live-dl-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .pf-live-dl-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1 1 220px;
  }

  .pf-live-dl-copy {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .pf-live-dl-heading {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pf-live-dl-file {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .pf-live-dl-actions {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .pf-live-dl-progress {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .pf-progress-track {
    width: 100%;
    height: 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .pf-progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width 160ms linear;
  }

  .pf-progress-fill.tone-danger {
    background: var(--status-danger);
  }

  .pf-progress-fill.tone-warning {
    background: var(--status-warning);
  }

  .pf-progress-fill.indeterminate {
    animation: cap-pulse 1.2s ease-in-out infinite;
  }

  .pf-progress-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .pf-progress-pct {
    color: var(--text-primary);
    font-weight: 600;
  }

  .pf-progress-speed {
    color: var(--accent);
    font-weight: 500;
  }

  .pf-meta-sep {
    color: var(--text-faint);
  }

  .pf-inline-error {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: 11px;
    line-height: 1.35;
  }

  .pf-vault-block {
    border-radius: var(--radius-md);
    border: 1px solid var(--accent-border);
    background: color-mix(in srgb, var(--accent) 5%, var(--bg-elevated));
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-device-block {
    border-radius: var(--radius-md);
    border: 1px solid var(--status-success-border);
    background: color-mix(in srgb, var(--status-success) 5%, var(--bg-elevated));
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-vault-head {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pf-vault-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .pf-vault-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .pf-vault-info {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .pf-vault-title-line {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .pf-vault-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pf-vault-sub {
    font-size: 11px;
    color: var(--text-muted);
  }

  .pf-mini-tag {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: 10px;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .pf-discovery-hint {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 11px;
    line-height: 1.4;
  }

  .pf-discovery-hint-stack {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }

  .pf-discovery-hint-line {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    color: var(--text-secondary);
  }

  .pf-discovery-hint-sub {
    padding-left: 17px;
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .pf-discovery-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .pf-discovery-warnings {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
  }

  .pf-discovery-warn-row {
    display: flex;
    align-items: flex-start;
    gap: 5px;
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--status-warning);
  }

  .pf-discovery-notes {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .pf-discovery-notes-toggle {
    align-self: flex-start;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 10.5px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .pf-discovery-notes-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-secondary);
  }

  .pf-discovery-notes-list {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 5px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .pf-discovery-note-row {
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--text-muted);
  }

  .pf-cand-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 230px;
    overflow-y: auto;
    padding-right: 2px;
  }

  .pf-cand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .pf-cand-info {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .pf-cand-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .pf-cand-title-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    min-width: 0;
  }

  .pf-cand-sub {
    font-size: 10.5px;
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 5px;
  }

  .pf-cand-cta {
    flex-shrink: 0;
  }

  .pf-link-icon-btn {
    width: 18px;
    height: 18px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .pf-link-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .pf-action-card {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .pf-action-card.is-recommended {
    border-color: var(--accent-border);
    background: color-mix(in srgb, var(--accent) 5%, var(--bg-elevated));
  }

  .pf-action-card.compact {
    justify-content: space-between;
  }

  .pf-action-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .pf-action-head {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    min-width: 0;
  }

  .pf-action-icon {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .pf-action-icon.tone-accent {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .pf-action-icon.tone-info {
    background: var(--status-info-bg);
    color: var(--status-info);
  }

  .pf-action-icon.tone-success {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .pf-action-icon.tone-purple {
    background: var(--status-purple-bg);
    color: var(--status-purple);
  }

  .pf-action-icon.tone-danger {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .pf-action-icon.tone-warning {
    background: var(--status-warning-bg);
    color: var(--status-warning);
  }

  .pf-action-copy {
    flex: 1;
    min-width: 0;
  }

  .pf-action-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .pf-action-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pf-action-desc {
    margin-top: 2px;
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .pf-rec-badge {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 10px;
    font-weight: 600;
  }

  .pf-dl-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .pf-dl-input-wrap {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .pf-dl-input-wrap:hover {
    border-color: var(--border-strong);
  }

  .pf-dl-input-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .pf-dl-icon {
    color: var(--text-muted);
    display: inline-flex;
    flex-shrink: 0;
  }

  .pf-dl-input {
    flex: 1 1 auto;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: 11px;
    outline: none;
  }

  .pf-dl-input:focus,
  .pf-dl-input:focus-visible {
    outline: none;
    border-color: transparent;
    box-shadow: none;
  }

  .pf-action-cta {
    display: flex;
    justify-content: flex-end;
  }

  .pf-action-inline-cta {
    flex-shrink: 0;
    align-self: center;
  }

  .pf-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 11px 16px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .pf-foot-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .pf-disabled-hint {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .truncate {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  @media (max-width: 640px) {
    .pf-compare-grid,
    .pf-action-grid {
      grid-template-columns: 1fr;
    }

    .pf-dl-row,
    .pf-cand-row {
      flex-direction: column;
      align-items: stretch;
    }

    .pf-cand-cta {
      display: flex;
      justify-content: flex-end;
    }
  }
</style>
