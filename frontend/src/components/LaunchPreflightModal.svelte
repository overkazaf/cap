<script>
  import { createEventDispatcher } from 'svelte'
  import '../lib/locales/preflight.js'
  import { t, translate } from '../lib/i18n.js'
  import { privacyConfig, maskLocalPath, maskPathsInText } from '../lib/privacyState.js'
  import { formatBytes } from '../lib/format.js'
  import { pickNativePath } from '../lib/exportUtils.js'
  import { isValidDownloadURL } from '../lib/pkgDownloadState.js'
  import { toast } from '../lib/toast.js'
  import {
    PREFLIGHT_PACKAGE_EXTS,
    buildPreflightResolutionPatch,
  } from '../lib/preflightState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'

  export let open = false
  export let result = null
  export let goal = ''
  export let busy = false

  const dispatch = createEventDispatcher()

  let lastResultRef = null
  let wasOpen = false
  let downloadUrl = ''
  let createFreshCase = false
  let freshCaseName = ''
  let pickingLocal = false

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
    downloadUrl = String(result?.intent?.download_urls?.[0] || dlAction?.download_url || '').trim()
    createFreshCase = Boolean(result?.intent?.wants_new_case)
    freshCaseName = String(result?.suggested_case_name || '').trim()
  } else if (!open && wasOpen) {
    wasOpen = false
  }

  $: intent = result?.intent || {
    kind: 'analyze_existing',
    wants_download: false,
    wants_new_case: false,
    requested_platform: '',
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
  $: issues = Array.isArray(result?.issues) ? result.issues : []
  $: vaultMatches = Array.isArray(result?.vault_matches) ? result.vault_matches : []
  $: suggestedActions = Array.isArray(result?.suggested_actions) ? result.suggested_actions : []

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
  $: recommendedId = (suggestedActions.find((a) => a?.recommended)?.id) || (vaultMatches.length > 0 ? 'select_vault_match' : intent.wants_download ? 'download_package' : 'pick_local_file')

  function platformIcon(plat) {
    switch (String(plat || '').toLowerCase()) {
      case 'android':
        return 'smartphone'
      case 'ios':
        return 'cpu'
      case 'desktop':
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
    if (clean === 'android' || clean === 'ios' || clean === 'desktop' || clean === 'miniapp' || clean === 'web') {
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

  function closeModal() {
    if (busy || pickingLocal) return
    dispatch('close')
  }

  function handleWindowKeydown(e) {
    if (!open) return
    if (e.key === 'Escape') {
      e.preventDefault()
      closeModal()
    }
  }

  function emitResolution(actionId, extraOpts = {}) {
    if (busy || pickingLocal) return
    const patch = buildPreflightResolutionPatch(actionId, result, {
      createFreshCase,
      freshCaseName: freshCaseName.trim(),
      ...extraOpts,
    })
    dispatch('resolve', { actionId, patch })
  }

  function handleSelectVault(item) {
    emitResolution('select_vault_match', { vaultItem: item, packageId: item.id })
  }

  function handleDownloadAction() {
    const cleanUrl = String(downloadUrl || '').trim()
    if (cleanUrl && !isValidDownloadURL(cleanUrl)) {
      toast.warning(translate('preflight.toast.invalidDownloadUrl'))
      return
    }
    emitResolution('download_package', {
      downloadUrl: cleanUrl,
      platform: intent.requested_platform || '',
    })
  }

  async function handlePickLocalFile() {
    if (busy || pickingLocal) return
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
      const patch = buildPreflightResolutionPatch('pick_local_file', result, {
        filePath: picked,
        createFreshCase,
        freshCaseName: freshCaseName.trim(),
      })
      dispatch('resolve', { actionId: 'pick_local_file', patch })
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
      handleDownloadAction()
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
            disabled={busy || pickingLocal}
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

                {#if intent.requested_platform}
                  <span class="pf-pill tone-info">
                    <Icon name={platformIcon(intent.requested_platform)} size={10} />
                    <span>{platformLabel(intent.requested_platform, $t)}</span>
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
                    class="pf-input mono"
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
                        disabled={busy || pickingLocal}
                        on:click={() => handleSelectVault(item)}
                      >
                        {$t('preflight.actions.vaultUseBtn')}
                      </Button>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <!-- 4b. Download New Package by URL -->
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
                <Button
                  variant={recommendedId === 'download_package' ? 'primary' : 'secondary'}
                  size="xs"
                  icon="download"
                  disabled={busy || pickingLocal}
                  on:click={handleDownloadAction}
                >
                  {hasValidUrlInput
                    ? $t('preflight.actions.downloadEnqueueBtn')
                    : $t('preflight.actions.downloadOpenMgrBtn')}
                </Button>
              </div>
            </div>

            <!-- 4c. Compact Grid: Pick Local File + Pull ADB Device -->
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
                    disabled={busy}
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
                    disabled={busy || pickingLocal}
                    on:click={handlePullDevice}
                  >
                    {$t('preflight.actions.pullDeviceBtn')}
                  </Button>
                </div>
              </div>
            </div>

            <!-- 4d. Unbind Old Target & Run Pure Research / Intel -->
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
                    disabled={busy || pickingLocal}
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
                disabled={!canContinueBound || busy || pickingLocal}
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
            disabled={busy || pickingLocal}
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
    width: min(740px, 100%);
    max-height: min(86vh, 760px);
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

  .pf-vault-block {
    border-radius: var(--radius-md);
    border: 1px solid var(--accent-border);
    background: color-mix(in srgb, var(--accent) 5%, var(--bg-elevated));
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
    gap: 8px;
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
  }

  .pf-dl-input-wrap:focus-within {
    border-color: var(--accent-border);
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

    .pf-dl-row {
      flex-direction: column;
      align-items: stretch;
    }
  }
</style>
