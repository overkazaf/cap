<script>
  import { onDestroy, tick } from 'svelte'
  import '../lib/locales/oneShotIntel.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { isAIConfigured } from '../lib/aiState.js'
  import { openAISwarmDrawer, aiDrawerMode } from '../lib/aiAgentState.js'
  import { aiDrawerFullscreen } from '../lib/aiSwarmState.js'
  import { breakthroughDossier } from '../lib/breakthroughState.js'
  import { selectedAgentSkillIds } from '../lib/reHarnessState.js'
  import { pkgVaultItems } from '../lib/pkgVaultState.js'
  import { pipelineHubTab } from '../lib/pipelineState.js'
  import { activeTargetPlatform } from '../lib/platformWorkflow.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import { copyToClipboard, formatBytes } from '../lib/format.js'
  import { toast } from '../lib/toast.js'
  import {
    INTEL_SOURCES,
    DEFAULT_ONESHOT_INTEL_POLICY,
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
  } from '../lib/intelState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'

  export let embedded = false

  let destroyed = false
  let goalInputEl = null
  let cardEl = null

  let goal = ''
  let includeDynamic = false
  let intelPolicy = createDefaultIntelPolicy()

  // Optional target binding: '' = follow active case (if any), 'none' = explicit goal-only,
  // or 'pkg:<id>' = bound Package Vault item
  let bindingChoice = ''

  // Inline Preview Intel drawer state
  let previewOpen = false
  let searchingIntel = false
  let launching = false
  let previewResult = null
  let previewError = ''
  let selectedIntelMap = {} // key -> normalized IntelItem
  let activeDocUrl = ''
  let docCache = {} // url -> { loading, data, error }

  onDestroy(() => {
    destroyed = true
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

  $: boundTarget = resolveBoundTarget(bindingChoice, $activeRECase, vaultList, $activeTargetPlatform)
  $: hasAnyTargetBinding = Boolean(
    boundTarget.targetApk || boundTarget.targetPath || boundTarget.packageName || boundTarget.targetSo,
  )

  $: selectedIntelList = Object.values(selectedIntelMap)
  $: selectedIntelCount = selectedIntelList.length
  $: previewItems = Array.isArray(previewResult?.items) ? previewResult.items : []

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

  function resolveBoundTarget(choice, activeCase, vaultItems, activePlatform = 'android') {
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
    const checked = Boolean(e?.currentTarget?.checked)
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

  function handleBindingChange(e) {
    bindingChoice = String(e?.currentTarget?.value || '')
  }

  function clearBinding() {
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
    void copyToClipboard(clean, translate('oneShotIntel.card.openUrlBtn'))
  }

  async function handleLaunchOneShot() {
    if (launching) return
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
    const caseId = String(activeCase?.id || '').trim()
    const caseName = String(activeCase?.name || boundTarget.label || '').trim()
    const flowId = String($breakthroughDossier?.flow_id || '').trim()
    const targetPlatform = boundTarget.platform || $activeTargetPlatform || 'android'
    const hasActiveSources = Array.isArray(intelPolicy.sources) && intelPolicy.sources.length > 0
    const effectivePolicy = normalizeIntelPolicy({
      ...intelPolicy,
      enabled: hasActiveSources && Boolean(intelPolicy.enabled || intelPolicy.auto_scout_first),
      auto_scout_first: hasActiveSources && Boolean(intelPolicy.auto_scout_first),
    })

    launching = true
    // Open the AI Swarm War-Room so the operator can watch live progress while awaiting RPC confirmation.
    aiDrawerMode.set('swarm')
    aiDrawerFullscreen.set(true)
    openAISwarmDrawer({ caseId, goal: cleanGoal })

    try {
      await startOneShotReverse({
        case_id: caseId,
        case_name: caseName,
        goal: cleanGoal,
        target_platform: targetPlatform,
        target_apk: boundTarget.targetApk,
        package_id: boundTarget.packageId,
        target_path: boundTarget.targetPath,
        package_name: boundTarget.packageName,
        target_so: boundTarget.targetSo,
        flow_id: flowId,
        device_serial: '',
        include_dynamic: includeDynamic,
        intel_policy: effectivePolicy,
        selected_intel: selectedIntelList,
        role_models: {},
        skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
        locale: $locale,
      })
      if (!destroyed) {
        toast.success(translate('oneShotIntel.card.launchedToast'))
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

<section
  bind:this={cardEl}
  class:os-card={!embedded}
  class:os-embedded={embedded}
  aria-label={$t('oneShotIntel.card.title')}
>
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
          loading={launching}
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
        <div class="os-emb-seg" role="group" aria-label={$t('oneShotIntel.card.modeLabel')}>
          <button
            type="button"
            class="os-emb-seg-btn"
            class:active={!includeDynamic}
            aria-pressed={!includeDynamic}
            title={$t('oneShotIntel.card.modePureStatic')}
            on:click={() => (includeDynamic = false)}
          >
            <Icon name="shield-check" size={11} />
            <span>{$t('oneShotIntel.card.modePureStaticShort')}</span>
          </button>
          <button
            type="button"
            class="os-emb-seg-btn"
            class:active={includeDynamic}
            aria-pressed={includeDynamic}
            title={$t('oneShotIntel.card.modeWithDynamic')}
            on:click={() => (includeDynamic = true)}
          >
            <Icon name="smartphone" size={11} />
            <span>{$t('oneShotIntel.card.modeWithDynamicShort')}</span>
          </button>
        </div>

        <span class="os-emb-sep" aria-hidden="true"></span>

        <label class="os-emb-check" title={$t('oneShotIntel.card.autoScoutFirst')}>
          <input
            type="checkbox"
            class="os-native-check"
            checked={intelPolicy.auto_scout_first}
            on:change={handleToggleAutoScout}
          />
          <span class="os-check-box" class:checked={intelPolicy.auto_scout_first} aria-hidden="true">
            {#if intelPolicy.auto_scout_first}
              <Icon name="check" size={9} strokeWidth={2.5} />
            {/if}
          </span>
          <span>{$t('oneShotIntel.card.autoScoutShort')}</span>
        </label>

        <div class="os-emb-sources" role="group" aria-label={$t('oneShotIntel.card.intelRowLabel')}>
          {#each INTEL_SOURCES as src (src.id)}
            {@const active = isSourceActive(intelPolicy, src.id)}
            <button
              type="button"
              class="os-emb-src"
              class:active
              aria-pressed={active}
              on:click={() => handleToggleSource(src.id)}
            >
              <Icon name={src.icon} size={10} />
              <span>{$t(src.labelKey)}</span>
            </button>
          {/each}
        </div>
      </div>

      <div class="os-emb-bar-right">
        <div class="os-emb-target">
          <Icon name="box" size={11} />
          <select
            class="os-emb-target-select"
            aria-label={$t('oneShotIntel.card.pkgVaultQuickPick')}
            title={hasAnyTargetBinding
              ? maskTooltipPath(boundTarget.targetApk || boundTarget.targetPath || boundTarget.packageName || boundTarget.label, $privacyConfig)
              : $t('oneShotIntel.card.optionalHint')}
            value={bindingChoice}
            on:change={handleBindingChange}
          >
            {#if hasActiveCaseTarget}
              <option value="">
                {$t('oneShotIntel.card.activeCaseTarget')}: {$activeRECase?.package_name || $activeRECase?.name}
              </option>
              <option value="none">{$t('oneShotIntel.card.noPkgBound')}</option>
            {:else}
              <option value="">{$t('oneShotIntel.card.noPkgBound')}</option>
            {/if}
            {#each vaultList as pkg (pkg.id)}
              <option value={`pkg:${pkg.id}`}>
                {pkg.name || pkg.file_name}{pkg.package_name ? ` (${pkg.package_name})` : ''}
              </option>
            {/each}
          </select>
        </div>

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
        class="os-goal-input"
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

        <select
          class="cap-input os-vault-select"
          aria-label={$t('oneShotIntel.card.pkgVaultQuickPick')}
          value={bindingChoice}
          on:change={handleBindingChange}
        >
          {#if hasActiveCaseTarget}
            <option value="">
              {$t('oneShotIntel.card.activeCaseTarget')}: {$activeRECase?.package_name || $activeRECase?.name}
            </option>
            <option value="none">{$t('oneShotIntel.card.noPkgBound')}</option>
          {:else}
            <option value="">{$t('oneShotIntel.card.noPkgBound')}</option>
          {/if}
          {#each vaultList as pkg (pkg.id)}
            <option value={`pkg:${pkg.id}`}>
              {pkg.name || pkg.file_name}{pkg.package_name ? ` (${pkg.package_name})` : ''}
            </option>
          {/each}
        </select>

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
        <div class="os-mode-seg" role="group" aria-label={$t('oneShotIntel.card.modeLabel')}>
          <button
            type="button"
            class="os-mode-btn"
            class:active={!includeDynamic}
            aria-pressed={!includeDynamic}
            on:click={() => (includeDynamic = false)}
          >
            <Icon name="shield-check" size={12} />
            <span>{$t('oneShotIntel.card.modePureStatic')}</span>
          </button>
          <button
            type="button"
            class="os-mode-btn"
            class:active={includeDynamic}
            aria-pressed={includeDynamic}
            on:click={() => (includeDynamic = true)}
          >
            <Icon name="smartphone" size={12} />
            <span>{$t('oneShotIntel.card.modeWithDynamic')}</span>
          </button>
        </div>

        <!-- External Resource Lookup Toggle & Source Chips -->
        <div class="os-intel-row">
          <label class="os-check-label">
            <input
              type="checkbox"
              class="os-native-check"
              checked={intelPolicy.auto_scout_first}
              on:change={handleToggleAutoScout}
            />
            <span class="os-check-box" class:checked={intelPolicy.auto_scout_first} aria-hidden="true">
              {#if intelPolicy.auto_scout_first}
                <Icon name="check" size={10} strokeWidth={2.5} />
              {/if}
            </span>
            <Icon name="globe" size={12} />
            <span>{$t('oneShotIntel.card.autoScoutFirst')}</span>
          </label>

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
          loading={launching}
          on:click={handleLaunchOneShot}
        >
          {launching ? $t('oneShotIntel.card.launchingBtn') : $t('oneShotIntel.card.launchBtn')}
        </Button>
      </div>
    </div>
  {/if}

  <!-- Expandable Inline Ranked Intel Preview Drawer -->
  {#if previewOpen}
    <div class="os-preview-drawer">
      <div class="os-preview-head">
        <div class="os-preview-title-wrap">
          <Icon name="globe" size={12} />
          <span class="os-preview-title">{$t('oneShotIntel.card.previewDrawerTitle')}</span>
          {#if previewResult}
            <span class="os-meta-pill mono tabular-nums">
              {$t('oneShotIntel.card.previewCount', { count: previewItems.length })}
            </span>
            {#if previewResult.cached}
              <span class="os-meta-pill tone-info">{$t('oneShotIntel.card.previewCached')}</span>
            {/if}
          {/if}
        </div>

        <div class="os-preview-actions">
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
          <button
            type="button"
            class="os-collapse-btn"
            aria-label={$t('oneShotIntel.card.previewCollapse')}
            on:click={() => (previewOpen = false)}
          >
            <Icon name="chevron-up" size={12} />
            <span>{$t('oneShotIntel.card.previewCollapse')}</span>
          </button>
        </div>
      </div>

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
                    <div class="os-doc-head">
                      <span class="os-doc-title truncate">
                        {maskPathsInText(docEntry.data.title || item.title, $privacyConfig)}
                      </span>
                      {#if docEntry.data.truncated}
                        <span class="os-meta-pill tone-warning mono">
                          {$t('oneShotIntel.card.docTruncated', {
                            bytes: formatBytes(docEntry.data.bytes_read || 0),
                          })}
                        </span>
                      {/if}
                    </div>
                    <pre class="os-doc-pre mono">{maskPathsInText(
                        docEntry.data.content || '',
                        $privacyConfig,
                      )}</pre>
                  {/if}
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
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

  .os-emb-seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    gap: 2px;
  }

  .os-emb-seg-btn {
    height: 21px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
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

  .os-emb-seg-btn:hover:not(.active) {
    color: var(--text-primary);
  }

  .os-emb-seg-btn.active {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
  }

  .os-emb-sep {
    width: 1px;
    height: 14px;
    background: var(--border-subtle);
    flex-shrink: 0;
  }

  .os-emb-check {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    cursor: pointer;
    user-select: none;
    white-space: nowrap;
  }

  .os-emb-check:hover {
    color: var(--text-secondary);
  }

  .os-emb-sources {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 3px;
  }

  .os-emb-src {
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-faint);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .os-emb-src:hover {
    color: var(--text-secondary);
    background: var(--bg-subtle);
  }

  .os-emb-src.active {
    background: var(--bg-elevated);
    border-color: var(--border-subtle);
    color: var(--text-secondary);
  }

  .os-emb-target {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    max-width: 245px;
    transition: border-color var(--transition-fast);
  }

  .os-emb-target:hover,
  .os-emb-target:focus-within {
    border-color: var(--border-default);
    color: var(--text-secondary);
  }

  .os-emb-target-select {
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    max-width: 215px;
    min-width: 0;
    padding-right: 4px;
    outline: none;
    cursor: pointer;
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

  .os-vault-select {
    height: 26px;
    max-width: 260px;
    padding: 0 8px;
    font-size: var(--text-xs);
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

  .os-mode-seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    gap: 2px;
  }

  .os-mode-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 25px;
    padding: 0 9px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 550;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .os-mode-btn:hover {
    color: var(--text-primary);
  }

  .os-mode-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 650;
  }

  .os-intel-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-check-label,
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

  /* ==================== Expandable Preview Drawer ==================== */
  .os-preview-drawer {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
  }

  .os-preview-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .os-preview-title-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-primary);
  }

  .os-preview-title {
    font-size: var(--text-xs);
    font-weight: 650;
  }

  .os-preview-actions {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }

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

  .os-collapse-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
  }

  .os-collapse-btn:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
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
    padding: 8px 10px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .os-doc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .os-doc-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .os-doc-pre {
    margin: 0;
    max-height: 200px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    font-size: 11px;
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .os-doc-error {
    font-size: var(--text-xs);
    color: var(--status-danger);
  }
</style>
