<script>
  import { onMount, onDestroy, createEventDispatcher } from 'svelte'
  import '../lib/locales/pkgDownload.js'
  import '../lib/locales/pkgVault.js'
  import { t, translate } from '../lib/i18n.js'
  import {
    privacyConfig,
    maskPathsInText,
    maskTooltipPath,
  } from '../lib/privacyState.js'
  import { revealPathInSystem, openExternalURL } from '../lib/exportUtils.js'
  import { dispatchREHandoff } from '../lib/reHandoff.js'
  import {
    PKG_EDITABLE_CATEGORIES,
    getCategoryLabelKey,
    pullDeviceAPK,
    refreshPackages,
  } from '../lib/pkgVaultState.js'
  import { toast } from '../lib/toast.js'
  import {
    DOWNLOAD_PLATFORMS,
    downloadTasks,
    downloadLoading,
    downloadStats,
    hasDownloadManagerRpc,
    hasSourceDiscoveryRpc,
    initDownloadListeners,
    refreshPackageDownloads,
    enqueueDownload,
    cancelDownload,
    retryDownload,
    removeDownload,
    clearCompletedDownloads,
    discoverPackageSources,
    inferPlatformFromURL,
    isValidDownloadURL,
    isDirectPackageURL,
    isValidSha256Hex,
    formatDownloadBytes,
    formatSpeed,
    formatETA,
    getDownloadPlatformMeta,
    getDownloadStatusMeta,
    sourceKindBadgeMeta,
    resolveStaticRETarget,
    maskUrlForDisplay,
  } from '../lib/pkgDownloadState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Select from './ui/Select.svelte'
  import MetricStrip from './ui/MetricStrip.svelte'
  import SegmentedTabs from './ui/SegmentedTabs.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'

  export let compact = false
  export let defaultPlatform = 'auto'
  export let defaultCategory = 'other'

  const dispatch = createEventDispatcher()

  let destroyed = false
  let unsubscribe = null
  let rpcAvailable = false
  let discoveryRpcAvailable = false

  // Mode toggle: 'direct' | 'discover'
  let inputMode = 'direct'

  // Form state
  let urlInput = ''
  let selectedPlatform = DOWNLOAD_PLATFORMS.includes(defaultPlatform) ? defaultPlatform : 'auto'
  let platformTouched = false
  let selectedCategory = PKG_EDITABLE_CATEGORIES.includes(defaultCategory) ? defaultCategory : 'other'
  let categoryTouched = false
  let optionsOpen = false
  let customFilename = ''
  let expectedSha256 = ''
  let autoImport = true
  let enqueuing = false
  let clearing = false
  let busyTaskIds = {}
  const notifiedCompletedIds = new Set()

  // Safe source discovery state
  let discoverQuery = ''
  let discovering = false
  let discoveryResult = null
  let discoveryError = ''
  let discoveryWarningsExpanded = false
  let discoveryGen = 0
  let busyCandidateIds = {}

  $: normalizedDefaultCategory = PKG_EDITABLE_CATEGORIES.includes(defaultCategory)
    ? defaultCategory
    : 'other'

  $: if (!platformTouched && DOWNLOAD_PLATFORMS.includes(defaultPlatform)) {
    selectedPlatform = defaultPlatform
  }

  $: if (!categoryTouched) {
    selectedCategory = normalizedDefaultCategory
  }

  $: inferredPlatform = inferPlatformFromURL(urlInput)
  $: isLandingPageUrl = Boolean(
    isValidDownloadURL(urlInput) && !isDirectPackageURL(urlInput),
  )
  $: discoveryCandidates = Array.isArray(discoveryResult?.candidates)
    ? discoveryResult.candidates
    : []
  $: discoveryCheckedSources = Array.isArray(discoveryResult?.sources_checked)
    ? discoveryResult.sources_checked
    : []
  $: discoveryWarnings = Array.isArray(discoveryResult?.warnings)
    ? discoveryResult.warnings
    : []
  $: modeTabItems = [
    {
      id: 'direct',
      label: $t('pkgDownload.modes.direct'),
      icon: 'link',
    },
    {
      id: 'discover',
      label: $t('pkgDownload.modes.discover'),
      icon: 'search',
      count: discoveryCandidates.length > 0 ? discoveryCandidates.length : undefined,
    },
  ]
  $: hasCustomOptions = Boolean(
    customFilename.trim() ||
      expectedSha256.trim() ||
      selectedCategory !== normalizedDefaultCategory ||
      !autoImport,
  )
  $: shaValid = isValidSha256Hex(expectedSha256)
  $: platformSelectOptions = DOWNLOAD_PLATFORMS.map((plat) => {
    const meta = getDownloadPlatformMeta(plat)
    return {
      value: plat,
      label: $t(`pkgDownload.platforms.${plat}`),
      icon: meta?.icon || 'box',
    }
  })
  $: categorySelectOptions = PKG_EDITABLE_CATEGORIES.map((cat) => ({
    value: cat,
    label: $t(getCategoryLabelKey(cat)),
  }))
  $: metricItems = [
    {
      id: 'active',
      label: $t('pkgDownload.metrics.active'),
      value: $downloadStats.active,
      icon: 'download',
      tone: $downloadStats.active > 0 ? 'accent' : 'neutral',
    },
    {
      id: 'queued',
      label: $t('pkgDownload.metrics.queued'),
      value: $downloadStats.queued,
      icon: 'clock',
      tone: $downloadStats.queued > 0 ? 'info' : 'neutral',
    },
    {
      id: 'completed',
      label: $t('pkgDownload.metrics.completed'),
      value: $downloadStats.completed,
      icon: 'check-circle',
      tone: $downloadStats.completed > 0 ? 'success' : 'neutral',
    },
    {
      id: 'failed',
      label: $t('pkgDownload.metrics.failed'),
      value: $downloadStats.failed,
      icon: 'alert-circle',
      tone: $downloadStats.failed > 0 ? 'danger' : 'neutral',
    },
  ]

  function handleTaskEvent(task, prevTask) {
    if (destroyed || !task) return
    const wasCompleted = prevTask?.status === 'completed'
    if (task.status === 'completed' && !wasCompleted && !notifiedCompletedIds.has(task.id)) {
      notifiedCompletedIds.add(task.id)
      if (task.package_id) {
        void refreshPackages().catch(() => {})
      }
      dispatch('completed', { task })
      toast.success(
        translate('pkgDownload.task.completedToast', {
          name: task.filename || task.id,
        }),
      )
    }
  }

  onMount(() => {
    rpcAvailable = hasDownloadManagerRpc()
    discoveryRpcAvailable = hasSourceDiscoveryRpc()
    unsubscribe = initDownloadListeners(handleTaskEvent)
    if (rpcAvailable) {
      void refreshPackageDownloads().catch(() => {})
    }
  })

  onDestroy(() => {
    destroyed = true
    discoveryGen += 1
    if (typeof unsubscribe === 'function') {
      unsubscribe()
      unsubscribe = null
    }
  })

  function setCandidateBusy(id, active) {
    if (active) {
      busyCandidateIds = { ...busyCandidateIds, [id]: true }
    } else {
      const next = { ...busyCandidateIds }
      delete next[id]
      busyCandidateIds = next
    }
  }

  async function handleDiscoverSources(overrideInput = null) {
    const rawInput = String(overrideInput !== null ? overrideInput : discoverQuery).trim()
    if (!rawInput) {
      toast.warning(translate('pkgDownload.discovery.queryRequiredToast'))
      return
    }
    discoveryRpcAvailable = hasSourceDiscoveryRpc()
    if (!discoveryRpcAvailable) {
      discoveryError = translate('pkgDownload.discovery.backendUnavailable')
      return
    }

    const gen = ++discoveryGen
    discovering = true
    discoveryError = ''
    discoveryWarningsExpanded = false

    const isUrl = isValidDownloadURL(rawInput)
    try {
      const res = await discoverPackageSources({
        query: isUrl ? '' : rawInput,
        page_url: isUrl ? rawInput : '',
        platform: selectedPlatform === 'auto' ? '' : selectedPlatform,
        include_github: true,
        include_fdroid: true,
        include_device: true,
      })
      if (destroyed || gen !== discoveryGen) return
      discoveryResult = res
    } catch (err) {
      if (destroyed || gen !== discoveryGen) return
      const errMsg = err?.message || String(err || 'unknown')
      discoveryError = errMsg
      toast.error(translate('pkgDownload.discovery.searchFailedToast', { error: errMsg }))
    } finally {
      if (!destroyed && gen === discoveryGen) {
        discovering = false
      }
    }
  }

  function handleDiscoverKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      void handleDiscoverSources()
    }
  }

  function handleSwitchToExtractLinks() {
    const cleanUrl = String(urlInput || '').trim()
    if (!isValidDownloadURL(cleanUrl)) return
    discoverQuery = cleanUrl
    inputMode = 'discover'
    void handleDiscoverSources(cleanUrl)
  }

  async function handleCandidateDownload(cand) {
    if (!cand || busyCandidateIds[cand.id]) return
    if (cand.source_kind === 'adb_device' && cand.package_name) {
      setCandidateBusy(cand.id, true)
      try {
        const pulled = await pullDeviceAPK({
          serial: cand.device_serial || '',
          package_name: cand.package_name,
          category: selectedCategory,
        })
        if (destroyed) return
        await refreshPackages().catch(() => {})
        if (destroyed) return
        const displayName = pulled?.name || pulled?.file_name || cand.name || cand.package_name
        toast.success(translate('pkgDownload.discovery.pullSuccessToast', { name: displayName }))
        if (pulled) {
          dispatch('completed', {
            task: {
              id: `adb-${pulled.id || Date.now()}`,
              filename: pulled.file_name || displayName,
              file_path: pulled.file_path || '',
              package_id: pulled.id || '',
              platform: pulled.platform || 'android',
              status: 'completed',
            },
          })
        }
      } catch (err) {
        if (!destroyed) {
          toast.error(
            translate('pkgDownload.discovery.pullFailedToast', {
              error: err?.message || String(err || 'unknown'),
            }),
          )
        }
      } finally {
        if (!destroyed) setCandidateBusy(cand.id, false)
      }
      return
    }

    if (!cand.download_url) return
    setCandidateBusy(cand.id, true)
    try {
      const candPlat =
        cand.platform && cand.platform !== 'auto' ? cand.platform : selectedPlatform
      const task = await enqueueDownload({
        url: cand.download_url,
        filename: cand.file_name || '',
        platform: candPlat,
        category: selectedCategory,
        expected_sha256: cand.sha256 || '',
        auto_import: autoImport,
      })
      if (destroyed) return
      toast.success(
        translate('pkgDownload.form.enqueuedToast', {
          name: task?.filename || cand.file_name || cand.name,
        }),
      )
      if (task?.status === 'completed' && !notifiedCompletedIds.has(task.id)) {
        handleTaskEvent(task, null)
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.form.enqueueFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) setCandidateBusy(cand.id, false)
    }
  }

  function setTaskBusy(id, active) {
    if (active) {
      busyTaskIds = { ...busyTaskIds, [id]: true }
    } else {
      const next = { ...busyTaskIds }
      delete next[id]
      busyTaskIds = next
    }
  }

  function handlePlatformChange(e) {
    selectedPlatform = String(e?.detail?.value ?? e?.currentTarget?.value ?? 'auto')
    platformTouched = true
  }

  function handleCategoryChange(e) {
    const val = String(e?.detail?.value ?? e?.currentTarget?.value ?? 'other').trim().toLowerCase()
    selectedCategory = PKG_EDITABLE_CATEGORIES.includes(val) ? val : 'other'
    categoryTouched = true
  }

  async function handleEnqueue() {
    if (enqueuing) return
    const cleanUrl = String(urlInput || '').trim()
    if (!isValidDownloadURL(cleanUrl)) {
      toast.warning(translate('pkgDownload.form.invalidUrlToast'))
      return
    }
    const cleanSha = String(expectedSha256 || '').trim()
    if (!isValidSha256Hex(cleanSha)) {
      toast.warning(translate('pkgDownload.form.invalidShaToast'))
      return
    }

    enqueuing = true
    try {
      const task = await enqueueDownload({
        url: cleanUrl,
        filename: customFilename.trim(),
        platform: selectedPlatform,
        category: selectedCategory,
        expected_sha256: cleanSha,
        auto_import: autoImport,
      })
      if (destroyed) return
      urlInput = ''
      customFilename = ''
      expectedSha256 = ''
      toast.success(
        translate('pkgDownload.form.enqueuedToast', {
          name: task?.filename || cleanUrl,
        }),
      )
      if (task?.status === 'completed' && !notifiedCompletedIds.has(task.id)) {
        handleTaskEvent(task, null)
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.form.enqueueFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) enqueuing = false
    }
  }

  function handleUrlKeydown(e) {
    if (e.isComposing || e.keyCode === 229) return
    if (e.key === 'Enter') {
      e.preventDefault()
      void handleEnqueue()
    }
  }

  async function handleRefresh() {
    rpcAvailable = hasDownloadManagerRpc()
    if (!rpcAvailable) return
    try {
      await refreshPackageDownloads()
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.task.actionFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    }
  }

  async function handleClearCompleted() {
    if (clearing || $downloadStats.finished === 0) return
    clearing = true
    try {
      const count = await clearCompletedDownloads()
      if (!destroyed && count > 0) {
        toast.success(translate('pkgDownload.metrics.clearedToast', { count }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.task.actionFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) clearing = false
    }
  }

  async function handleCancel(task) {
    if (!task?.id || busyTaskIds[task.id]) return
    setTaskBusy(task.id, true)
    try {
      await cancelDownload(task.id)
      if (!destroyed) {
        toast.info(translate('pkgDownload.task.cancelledToast'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.task.actionFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) setTaskBusy(task.id, false)
    }
  }

  async function handleRetry(task) {
    if (!task?.id || busyTaskIds[task.id]) return
    setTaskBusy(task.id, true)
    notifiedCompletedIds.delete(task.id)
    try {
      await retryDownload(task.id)
      if (!destroyed) {
        toast.success(translate('pkgDownload.task.retriedToast'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.task.actionFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) setTaskBusy(task.id, false)
    }
  }

  async function handleRemove(task) {
    if (!task?.id || busyTaskIds[task.id]) return
    setTaskBusy(task.id, true)
    try {
      await removeDownload(task.id, false)
      if (!destroyed) {
        toast.info(translate('pkgDownload.task.removedToast'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pkgDownload.task.actionFailedToast', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    } finally {
      if (!destroyed) setTaskBusy(task.id, false)
    }
  }

  function handleUseTask(task) {
    dispatch('useInOneShot', { task })
  }

  function handleOpenPackage(task) {
    dispatch('openPackage', { task })
  }

  function handleStaticRE(task) {
    const target = resolveStaticRETarget(task)
    dispatchREHandoff('staticre', target)
  }

  function handleReveal(task) {
    if (!task?.file_path) return
    void revealPathInSystem(task.file_path)
  }

  function progressCaption(task, tr) {
    const done = formatDownloadBytes(task.bytes_done)
    if (task.total_bytes > 0) {
      return `${done} / ${formatDownloadBytes(task.total_bytes)}`
    }
    if (task.bytes_done > 0) {
      return `${done} (${tr('pkgDownload.task.unknownTotal')})`
    }
    return tr('pkgDownload.task.unknownTotal')
  }
</script>

<div class="dl-mgr" class:compact>
  <!-- Compact Mode Switcher: Direct URL | Find Sources -->
  <div class="dl-mode-bar">
    <SegmentedTabs
      items={modeTabItems}
      bind:active={inputMode}
      variant="segmented"
      size="xs"
      ariaLabel={$t('pkgDownload.modes.ariaLabel')}
    />
  </div>

  {#if inputMode === 'direct'}
    <!-- Compact Enqueue Bar -->
    <div class="dl-enqueue-bar">
      <div class="dl-url-wrap">
        <span class="dl-url-icon" aria-hidden="true">
          <Icon name="link" size={12} />
        </span>
        <input
          type="url"
          class="dl-url-input"
          bind:value={urlInput}
          placeholder={$t('pkgDownload.form.urlPlaceholder')}
          aria-label={$t('pkgDownload.form.urlAria')}
          on:keydown={handleUrlKeydown}
        />
        {#if selectedPlatform === 'auto' && inferredPlatform !== 'auto'}
          <span class="dl-inferred-pill">
            {$t('pkgDownload.form.inferredHint', {
              platform: $t(`pkgDownload.platforms.${inferredPlatform}`),
            })}
          </span>
        {/if}
      </div>

      <div class="dl-plat-wrap">
        <Select
          options={platformSelectOptions}
          value={selectedPlatform}
          size={compact ? 'xs' : 'sm'}
          ariaLabel={$t('pkgDownload.form.platformAria')}
          menuMinWidth="148px"
          on:change={handlePlatformChange}
        />
      </div>

      <Button
        variant="secondary"
        size={compact ? 'xs' : 'sm'}
        icon="sliders"
        active={optionsOpen || hasCustomOptions}
        title={$t('pkgDownload.form.optionsTitle')}
        on:click={() => (optionsOpen = !optionsOpen)}
      >
        {$t('pkgDownload.form.optionsBtn')}
      </Button>

      {#if isLandingPageUrl && discoveryRpcAvailable}
        <Button
          variant="secondary"
          size={compact ? 'xs' : 'sm'}
          icon="search"
          title={$t('pkgDownload.form.extractLinksTitle')}
          on:click={handleSwitchToExtractLinks}
        >
          {$t('pkgDownload.form.extractLinksBtn')}
        </Button>
      {/if}

      <Button
        variant="primary"
        size={compact ? 'xs' : 'sm'}
        icon="download"
        loading={enqueuing}
        disabled={!urlInput.trim() || !shaValid}
        on:click={handleEnqueue}
      >
        {enqueuing ? $t('pkgDownload.form.downloadingBtn') : $t('pkgDownload.form.downloadBtn')}
      </Button>
    </div>

    <!-- Collapsible Optional Fields -->
    {#if optionsOpen}
      <div class="dl-options-panel">
        <div class="dl-opt-field">
          <span class="dl-opt-label">{$t('pkgDownload.form.filenameLabel')}</span>
          <input
            type="text"
            class="cap-input dl-opt-input"
            bind:value={customFilename}
            placeholder={$t('pkgDownload.form.filenamePlaceholder')}
            aria-label={$t('pkgDownload.form.filenameLabel')}
          />
        </div>

        <div class="dl-opt-field">
          <span class="dl-opt-label">{$t('pkgDownload.form.categoryLabel')}</span>
          <Select
            options={categorySelectOptions}
            value={selectedCategory}
            size="sm"
            fullWidth={true}
            ariaLabel={$t('pkgDownload.form.categoryLabel')}
            on:change={handleCategoryChange}
          />
        </div>

        <div class="dl-opt-field">
          <span class="dl-opt-label">{$t('pkgDownload.form.sha256Label')}</span>
          <input
            type="text"
            class="cap-input dl-opt-input mono"
            class:invalid={!shaValid}
            bind:value={expectedSha256}
            placeholder={$t('pkgDownload.form.sha256Placeholder')}
            aria-label={$t('pkgDownload.form.sha256Label')}
          />
        </div>

        <div class="dl-opt-toggle">
          <ToggleSwitch
            bind:checked={autoImport}
            size="xs"
            label={$t('pkgDownload.form.autoImportLabel')}
            description={compact ? '' : $t('pkgDownload.form.autoImportDesc')}
          />
        </div>
      </div>
    {/if}
  {:else}
    <!-- Safe Source Discovery Mode -->
    <div class="dl-enqueue-bar">
      <div class="dl-url-wrap">
        <span class="dl-url-icon" aria-hidden="true">
          <Icon name="search" size={12} />
        </span>
        <input
          type="text"
          class="dl-url-input"
          bind:value={discoverQuery}
          placeholder={$t('pkgDownload.discovery.queryPlaceholder')}
          aria-label={$t('pkgDownload.discovery.queryAria')}
          on:keydown={handleDiscoverKeydown}
        />
      </div>

      <div class="dl-plat-wrap">
        <Select
          options={platformSelectOptions}
          value={selectedPlatform}
          size={compact ? 'xs' : 'sm'}
          ariaLabel={$t('pkgDownload.form.platformAria')}
          menuMinWidth="148px"
          on:change={handlePlatformChange}
        />
      </div>

      <Button
        variant="primary"
        size={compact ? 'xs' : 'sm'}
        icon="search"
        loading={discovering}
        disabled={!discoverQuery.trim() || !discoveryRpcAvailable}
        on:click={() => handleDiscoverSources()}
      >
        {discovering ? $t('pkgDownload.discovery.findingBtn') : $t('pkgDownload.discovery.findBtn')}
      </Button>
    </div>

    {#if !discoveryRpcAvailable}
      <div class="dl-notice">
        <Icon name="info" size={12} />
        <span>{$t('pkgDownload.discovery.backendUnavailable')}</span>
      </div>
    {:else if discoveryError}
      <div class="dl-error-line">
        <Icon name="alert-triangle" size={11} />
        <span>{maskPathsInText(discoveryError, $privacyConfig)}</span>
      </div>
    {:else if discoveryResult}
      <div class="dl-discovery-panel">
        <div class="dl-discovery-meta mono">
          <span class="dl-discovery-count tabular-nums">
            {$t('pkgDownload.discovery.foundCount', { count: discoveryCandidates.length })}
          </span>
          {#if discoveryCheckedSources.length > 0}
            <span class="dl-meta-sep" aria-hidden="true">·</span>
            <span>{$t('pkgDownload.discovery.checkedPrefix')}: {discoveryCheckedSources.join(', ')}</span>
          {/if}
          {#if discoveryResult.duration_ms > 0}
            <span class="dl-meta-sep" aria-hidden="true">·</span>
            <span class="tabular-nums">{discoveryResult.duration_ms}ms</span>
          {/if}
        </div>

        {#if discoveryCandidates.length === 0}
          {#if discoveryWarnings.length > 0}
            <div class="dl-discovery-warnings">
              {#each discoveryWarnings as warn, wIdx (`dl-warn-${wIdx}`)}
                <div class="dl-discovery-warn-line">
                  <Icon name="info" size={11} />
                  <span>{maskPathsInText(warn, $privacyConfig)}</span>
                </div>
              {/each}
            </div>
          {/if}

          <div class="dl-empty dl-empty-stack">
            <div class="dl-empty-line">
              <Icon name="search" size={12} />
              <span>
                {$t('pkgDownload.discovery.noResults', {
                  query: discoveryResult.query || discoverQuery,
                })}
              </span>
            </div>
            <div class="dl-empty-hint">
              {$t('pkgDownload.discovery.actionableHint')}
            </div>
          </div>
        {:else}
          <div class="dl-cand-list">
            {#each discoveryCandidates as cand (cand.id)}
              {@const badge = sourceKindBadgeMeta(cand.source_kind, cand.trust_tier)}
              {@const isDeviceCand = cand.source_kind === 'adb_device' && Boolean(cand.package_name)}
              {@const candBusy = Boolean(busyCandidateIds[cand.id])}
              <div class="dl-cand-row">
                <div class="dl-cand-info">
                  <div class="dl-cand-top">
                    <span class="dl-pill tone-{badge.tone}">
                      <Icon name={badge.icon} size={10} />
                      <span>{cand.source_label || $t(badge.labelKey)}</span>
                    </span>
                    {#if cand.host}
                      <span class="dl-pill mono">
                        <Icon name="globe" size={10} />
                        <span>{cand.host}</span>
                      </span>
                    {/if}
                    <span class="dl-pill tone-{badge.trustTone}">
                      <Icon name={badge.trustIcon} size={10} />
                      <span>{$t(badge.trustLabelKey)}</span>
                    </span>
                    {#if cand.source_page_url && isValidDownloadURL(cand.source_page_url)}
                      <button
                        type="button"
                        class="dl-ext-btn"
                        title={$t('pkgDownload.discovery.openPageTitle')}
                        aria-label={$t('pkgDownload.discovery.openPageTitle')}
                        on:click={() => openExternalURL(cand.source_page_url)}
                      >
                        <Icon name="external-link" size={10} />
                      </button>
                    {/if}
                  </div>

                  <div class="dl-cand-name-line">
                    <span class="dl-filename mono truncate" title={cand.file_name || cand.name}>
                      {cand.file_name || cand.name}
                    </span>
                    {#if cand.version}
                      <span class="dl-pill mono">v{cand.version}</span>
                    {/if}
                    {#if cand.arch}
                      <span class="dl-pill mono">{cand.arch}</span>
                    {/if}
                    {#if cand.size_bytes > 0}
                      <span class="dl-pill mono tabular-nums">
                        {formatDownloadBytes(cand.size_bytes)}
                      </span>
                    {/if}
                  </div>

                  {#if cand.sha256 || cand.package_name || (!compact && cand.description)}
                    <div class="dl-url-sub mono truncate">
                      {#if cand.package_name}
                        <span>{cand.package_name}</span>
                      {/if}
                      {#if cand.sha256}
                        {#if cand.package_name}
                          <span class="dl-meta-sep" aria-hidden="true">·</span>
                        {/if}
                        <span title={cand.sha256}>SHA-256: {cand.sha256.slice(0, 12)}</span>
                      {/if}
                      {#if !compact && cand.description}
                        {#if cand.package_name || cand.sha256}
                          <span class="dl-meta-sep" aria-hidden="true">·</span>
                        {/if}
                        <span>{cand.description}</span>
                      {/if}
                    </div>
                  {/if}
                </div>

                <div class="dl-row-actions">
                  <Button
                    variant="primary"
                    size="xs"
                    icon={isDeviceCand ? 'smartphone' : 'download'}
                    loading={candBusy}
                    on:click={() => handleCandidateDownload(cand)}
                  >
                    {#if isDeviceCand}
                      {candBusy ? $t('pkgDownload.discovery.pullingBtn') : $t('pkgDownload.discovery.pullBtn')}
                    {:else}
                      {$t('pkgDownload.discovery.downloadBtn')}
                    {/if}
                  </Button>
                </div>
              </div>
            {/each}
          </div>

          {#if discoveryWarnings.length > 0}
            <div class="dl-discovery-notes">
              <button
                type="button"
                class="dl-discovery-notes-toggle"
                aria-expanded={discoveryWarningsExpanded}
                on:click={() => (discoveryWarningsExpanded = !discoveryWarningsExpanded)}
              >
                <Icon name="info" size={10} />
                <span>{$t('pkgDownload.discovery.partialNotesToggle', { count: discoveryWarnings.length })}</span>
                <Icon name={discoveryWarningsExpanded ? 'chevron-down' : 'chevron-right'} size={10} />
              </button>
              {#if discoveryWarningsExpanded}
                <div class="dl-discovery-notes-list">
                  {#each discoveryWarnings as warn, wIdx (`dl-note-${wIdx}`)}
                    <div class="dl-discovery-note-line">
                      <span>{maskPathsInText(warn, $privacyConfig)}</span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}
        {/if}
      </div>
    {:else}
      <div class="dl-empty">
        <Icon name="search" size={12} />
        <span>{$t('pkgDownload.discovery.emptyHint')}</span>
      </div>
    {/if}
  {/if}

  <!-- Single-Line MetricStrip + Clear Completed -->
  <MetricStrip items={metricItems} compact={true} dense={compact}>
    <svelte:fragment slot="right">
      <Button
        variant="ghost"
        size="xs"
        icon="refresh"
        iconOnly={true}
        loading={$downloadLoading}
        title={$t('pkgDownload.metrics.refreshBtn')}
        aria-label={$t('pkgDownload.metrics.refreshBtn')}
        on:click={handleRefresh}
      />
      {#if $downloadStats.finished > 0}
        <Button
          variant="ghost"
          size="xs"
          icon="trash"
          loading={clearing}
          on:click={handleClearCompleted}
        >
          {$t('pkgDownload.metrics.clearCompletedBtn')}
        </Button>
      {/if}
    </svelte:fragment>
  </MetricStrip>

  {#if !rpcAvailable}
    <div class="dl-notice">
      <Icon name="info" size={12} />
      <span>{$t('pkgDownload.form.backendUnavailable')}</span>
    </div>
  {/if}

  <!-- Live Task Rows -->
  {#if $downloadTasks.length === 0}
    <div class="dl-empty">
      <Icon name="download" size={13} />
      <span>
        {compact ? $t('pkgDownload.task.emptyCompactHint') : $t('pkgDownload.task.emptyTitle')}
      </span>
    </div>
  {:else}
    <div class="dl-task-list">
      {#each $downloadTasks as task (task.id)}
        {@const platMeta = getDownloadPlatformMeta(task.platform)}
        {@const statusMeta = getDownloadStatusMeta(task.status)}
        {@const staticTarget = resolveStaticRETarget(task)}
        {@const busy = Boolean(busyTaskIds[task.id])}
        {@const isActive = task.status === 'downloading' || task.status === 'queued'}
        {@const isRetryable = task.status === 'failed' || task.status === 'cancelled'}
        {@const isCompleted = task.status === 'completed'}
        {@const showProgress = isActive || (isRetryable && task.bytes_done > 0)}
        {@const displayUrl = maskUrlForDisplay(task.url, $privacyConfig)}
        {@const tooltipUrl = maskUrlForDisplay(task.url, $privacyConfig, { forceTextRedact: true })}
        {@const pctLabel = `${Math.round(task.percent)}%`}

        <div class="dl-row" class:is-active={task.status === 'downloading'} class:is-failed={task.status === 'failed'}>
          <div class="dl-row-top">
            <div class="dl-row-identity">
              <span class="dl-pill tone-{platMeta.tone}">
                <Icon name={platMeta.icon} size={10} />
                <span>{$t(platMeta.labelKey)}</span>
              </span>

              <span
                class="dl-filename mono truncate privacy-blur-target"
                title={maskTooltipPath(task.file_path || task.filename || task.url, $privacyConfig)}
              >
                {task.filename || displayUrl || task.id}
              </span>

              <span class="dl-pill tone-{statusMeta.tone}">
                <Icon name={statusMeta.icon} size={10} />
                <span>{$t(statusMeta.labelKey)}</span>
              </span>

              {#if isRetryable && task.resumable}
                <span class="dl-pill tone-info">{$t('pkgDownload.task.resumableTag')}</span>
              {/if}

              {#if isCompleted && task.package_id}
                <button
                  type="button"
                  class="dl-pill interactive tone-success"
                  on:click={() => handleOpenPackage(task)}
                >
                  <Icon name="box" size={10} />
                  <span>{$t('pkgDownload.task.vaultTag')}</span>
                </button>
              {/if}

              {#if isCompleted && task.expected_sha256 && task.sha256 && task.sha256 === task.expected_sha256}
                <span class="dl-pill tone-success">
                  <Icon name="shield-check" size={10} />
                  <span>{$t('pkgDownload.task.shaVerified')}</span>
                </span>
              {/if}
            </div>

            <div class="dl-row-actions">
              {#if isActive}
                <Button
                  variant="danger"
                  size="xs"
                  icon="square"
                  loading={busy}
                  on:click={() => handleCancel(task)}
                >
                  {$t('pkgDownload.task.cancelBtn')}
                </Button>
              {:else if isRetryable}
                <Button
                  variant="secondary"
                  size="xs"
                  icon={task.resumable ? 'play' : 'refresh'}
                  loading={busy}
                  on:click={() => handleRetry(task)}
                >
                  {task.resumable ? $t('pkgDownload.task.resumeBtn') : $t('pkgDownload.task.retryBtn')}
                </Button>
                <Button
                  variant="ghost"
                  size="xs"
                  icon="trash"
                  iconOnly={true}
                  loading={busy}
                  title={$t('pkgDownload.task.removeBtn')}
                  aria-label={$t('pkgDownload.task.removeBtn')}
                  on:click={() => handleRemove(task)}
                />
              {:else if isCompleted}
                <Button
                  variant="primary"
                  size="xs"
                  icon="zap"
                  title={$t('pkgDownload.task.useTitle')}
                  on:click={() => handleUseTask(task)}
                >
                  {$t('pkgDownload.task.useBtn')}
                </Button>
                {#if task.file_path}
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="file-code"
                    title={$t('pkgDownload.task.staticRETitle', { mode: staticTarget.nativeMode.toUpperCase() })}
                    on:click={() => handleStaticRE(task)}
                  >
                    {$t('pkgDownload.task.staticREBtn')}
                  </Button>
                  <Button
                    variant="ghost"
                    size="xs"
                    icon="folder"
                    iconOnly={compact}
                    title={$t('pkgDownload.task.revealTitle')}
                    aria-label={$t('pkgDownload.task.revealTitle')}
                    on:click={() => handleReveal(task)}
                  >
                    {#if !compact}
                      {$t('pkgDownload.task.revealBtn')}
                    {/if}
                  </Button>
                {/if}
                <Button
                  variant="ghost"
                  size="xs"
                  icon="trash"
                  iconOnly={true}
                  loading={busy}
                  title={$t('pkgDownload.task.removeBtn')}
                  aria-label={$t('pkgDownload.task.removeBtn')}
                  on:click={() => handleRemove(task)}
                />
              {/if}
            </div>
          </div>

          {#if displayUrl && displayUrl !== task.filename}
            <div class="dl-url-sub mono truncate privacy-blur-target" title={tooltipUrl}>
              {displayUrl}
            </div>
          {/if}

          {#if showProgress}
            <div class="dl-progress-row">
              <div class="dl-progress-track" role="progressbar" aria-valuenow={Math.round(task.percent)} aria-valuemin={0} aria-valuemax={100}>
                <div
                  class="dl-progress-fill"
                  class:indeterminate={task.status === 'downloading' && task.total_bytes === 0}
                  class:tone-warning={task.status === 'cancelled'}
                  class:tone-danger={task.status === 'failed'}
                  style={task.status === 'downloading' && task.total_bytes === 0 ? 'width: 38%;' : `width: ${Math.max(0, Math.min(100, task.percent))}%;`}
                ></div>
              </div>

              <div class="dl-progress-meta mono tabular-nums">
                {#if task.total_bytes > 0}
                  <span class="dl-pct">{pctLabel}</span>
                {/if}
                <span>{progressCaption(task, $t)}</span>
                {#if task.status === 'downloading' && task.speed_bps > 0}
                  <span class="dl-meta-sep" aria-hidden="true">·</span>
                  <span class="dl-speed">{formatSpeed(task.speed_bps)}</span>
                {/if}
                {#if task.status === 'downloading' && task.eta_sec > 0}
                  <span class="dl-meta-sep" aria-hidden="true">·</span>
                  <span>{$t('pkgDownload.task.etaPrefix')} {formatETA(task.eta_sec)}</span>
                {/if}
              </div>
            </div>
          {:else if isCompleted && (task.total_bytes > 0 || task.bytes_done > 0)}
            <div class="dl-done-meta mono tabular-nums">
              <span>{formatDownloadBytes(task.total_bytes || task.bytes_done)}</span>
              {#if task.sha256}
                <span class="dl-meta-sep" aria-hidden="true">·</span>
                <span class="truncate" title={task.sha256}>SHA-256: {task.sha256.slice(0, 12)}</span>
              {/if}
            </div>
          {/if}

          {#if task.error}
            <div class="dl-error-line">
              <Icon name="alert-triangle" size={11} />
              <span>{maskPathsInText(task.error, $privacyConfig)}</span>
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .dl-mgr {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  .dl-mode-bar {
    display: flex;
    align-items: center;
    justify-content: flex-start;
  }

  .dl-discovery-panel {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .dl-discovery-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .dl-discovery-count {
    color: var(--text-secondary);
    font-weight: 600;
  }

  .dl-discovery-warnings {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
  }

  .dl-discovery-warn-line {
    display: flex;
    align-items: flex-start;
    gap: 5px;
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--status-warning);
  }

  .dl-discovery-notes {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .dl-discovery-notes-toggle {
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

  .dl-discovery-notes-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-secondary);
  }

  .dl-discovery-notes-list {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 5px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .dl-discovery-note-line {
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--text-muted);
  }

  .dl-empty-stack {
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
  }

  .dl-empty-line {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    color: var(--text-secondary);
  }

  .dl-empty-hint {
    padding-left: 18px;
    font-size: 10.5px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .dl-cand-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
    max-height: 260px;
    overflow-y: auto;
    padding-right: 2px;
  }

  .compact .dl-cand-list {
    max-height: 190px;
  }

  .dl-cand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .dl-cand-info {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1 1 200px;
  }

  .dl-cand-top,
  .dl-cand-name-line {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
    min-width: 0;
  }

  .dl-ext-btn {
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

  .dl-ext-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .dl-enqueue-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .dl-url-wrap {
    flex: 1 1 240px;
    min-width: 0;
    height: 28px;
    padding: 0 8px;
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .compact .dl-url-wrap {
    height: 24px;
  }

  .dl-url-wrap:hover {
    border-color: var(--border-strong);
  }

  .dl-url-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .dl-url-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .dl-url-input {
    flex: 1;
    min-width: 0;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .dl-url-input:focus,
  .dl-url-input:focus-visible {
    outline: none;
    border-color: transparent;
    box-shadow: none;
  }

  .dl-url-input::placeholder {
    color: var(--text-faint);
  }

  .dl-inferred-pill {
    flex-shrink: 0;
    height: 17px;
    padding: 0 5px;
    border-radius: var(--radius-xs);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: 10px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    white-space: nowrap;
  }

  .dl-plat-wrap {
    flex-shrink: 0;
    min-width: 112px;
  }

  .dl-options-panel {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 8px;
    align-items: end;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .dl-opt-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .dl-opt-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .dl-opt-input {
    height: 28px;
    width: 100%;
    font-size: var(--text-xs);
  }

  .dl-opt-input.invalid {
    border-color: var(--status-danger);
  }

  .dl-opt-toggle {
    display: flex;
    align-items: center;
    min-height: 26px;
  }

  .dl-notice {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-info-bg);
    border: 1px solid var(--status-info-border);
    color: var(--status-info);
    font-size: var(--text-xs);
  }

  .dl-empty {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px dashed var(--border-default);
    color: var(--text-muted);
    font-size: var(--text-xs);
  }

  .dl-task-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 300px;
    overflow-y: auto;
    padding-right: 2px;
  }

  .compact .dl-task-list {
    max-height: 220px;
  }

  .dl-row {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    transition: border-color var(--transition-fast);
  }

  .dl-row.is-active {
    border-color: var(--accent-border);
  }

  .dl-row.is-failed {
    border-color: var(--status-danger-border);
  }

  .dl-row-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .dl-row-identity {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    flex: 1 1 200px;
    flex-wrap: wrap;
  }

  .dl-filename {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    max-width: 240px;
  }

  .dl-row-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
    margin-left: auto;
  }

  .dl-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10px;
    font-weight: 600;
    white-space: nowrap;
  }

  .dl-pill.interactive {
    cursor: pointer;
  }

  .dl-pill.tone-accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .dl-pill.tone-info {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
    color: var(--status-info);
  }

  .dl-pill.tone-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .dl-pill.tone-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .dl-pill.tone-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .dl-pill.tone-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--status-purple);
  }

  .dl-url-sub {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .dl-progress-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .dl-progress-track {
    width: 100%;
    height: 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .dl-progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width 160ms linear;
  }

  .dl-progress-fill.tone-warning {
    background: var(--status-warning);
  }

  .dl-progress-fill.tone-danger {
    background: var(--status-danger);
  }

  .dl-progress-fill.indeterminate {
    animation: cap-pulse 1.2s ease-in-out infinite;
  }

  .dl-progress-meta,
  .dl-done-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .dl-pct {
    color: var(--text-primary);
    font-weight: 600;
  }

  .dl-speed {
    color: var(--accent);
    font-weight: 500;
  }

  .dl-meta-sep {
    color: var(--text-faint);
  }

  .dl-error-line {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: 10.5px;
  }
</style>
