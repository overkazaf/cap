<script>
  import { onMount } from 'svelte'
  import '../lib/locales/avd.js'
  import { t } from '../lib/i18n.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath, maskPathsInText } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Badge from './Badge.svelte'

  export let proxyPort = 8080
  export let compact = false
  export let onRefreshDevices = null
  export let onSelectSerial = null

  const appApi = () => window?.go?.wailsgui?.App

  let overview = null
  let loading = false
  let busyKey = ''
  let busyMessage = ''
  let errorText = ''
  let notice = null // { variant: 'success'|'warning', message: string, logPath?: string, installCmd?: string }
  let bootstrapResult = null
  let confirmDeleteName = ''
  let copiedCmd = ''

  // Launch options
  let writableSystem = true
  let useProxy = true
  let coldBoot = false
  let headless = false

  $: toolchain = overview?.toolchain || null
  $: localAVDs = Array.isArray(overview?.avds) ? overview.avds : []
  $: presets = Array.isArray(overview?.presets) ? overview.presets : []
  $: resolvedProxyPort = Number(proxyPort) > 0 ? Number(proxyPort) : (overview?.proxy_port || 8080)
  $: preferredABI = toolchain?.preferred_abi || 'arm64-v8a'
  $: isBusy = busyKey !== ''

  $: toolPills = toolchain
    ? [
        { id: 'emulator', label: 'emulator', ok: Boolean(toolchain.emulator_path) },
        { id: 'avdmanager', label: 'avdmanager', ok: Boolean(toolchain.avdmanager_path) },
        { id: 'sdkmanager', label: 'sdkmanager', ok: Boolean(toolchain.sdkmanager_path) },
        { id: 'adb', label: 'adb', ok: Boolean(toolchain.adb_path) },
      ]
    : []

  function presetName(preset) {
    if (!preset) return ''
    const key = `avd.presetsSection.items.${preset.id}.name`
    const val = $t(key)
    return val === key ? preset.name : val
  }

  function presetSummary(preset) {
    if (!preset) return ''
    const key = `avd.presetsSection.items.${preset.id}.summary`
    const val = $t(key)
    return val === key ? preset.summary : val
  }

  function bootstrapStepLabel(step) {
    if (!step) return ''
    const key = `avd.bootstrap.steps.${step.id}`
    const val = $t(key)
    return val === key ? (step.name || step.id) : val
  }

  function buildManualInstallCmd(systemImage) {
    return `sdkmanager --install "${systemImage}"`
  }

  async function copyCommand(cmd) {
    if (!cmd) return
    try {
      await navigator.clipboard.writeText(cmd)
      copiedCmd = cmd
      setTimeout(() => {
        if (copiedCmd === cmd) copiedCmd = ''
      }, 1800)
    } catch (_) {
      // Fallback ignored in restricted webviews
    }
  }

  async function loadOverview() {
    const api = appApi()
    if (!api?.GetAVDOverview) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    loading = true
    errorText = ''
    try {
      overview = await api.GetAVDOverview()
    } catch (err) {
      errorText = $t('avd.errors.loadFailed', { error: err?.message || String(err) })
    } finally {
      loading = false
    }
  }

  async function handleCreatePreset(preset, autoInstall) {
    const api = appApi()
    if (!api?.CreatePresetAVD) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    errorText = ''
    notice = null
    busyKey = `create:${preset.id}`
    busyMessage = autoInstall
      ? $t('avd.feedback.downloadingAndCreating', { name: preset.avd_name })
      : $t('avd.feedback.creating', { name: preset.avd_name })
    try {
      const res = await api.CreatePresetAVD({
        preset_id: preset.id,
        auto_install_image: Boolean(autoInstall),
        force: true,
      })
      notice = {
        variant: 'success',
        message: res?.message || $t('avd.feedback.createdOk', { name: preset.avd_name }),
      }
      await loadOverview()
    } catch (err) {
      errorText = $t('avd.errors.actionFailed', { error: err?.message || String(err) })
    } finally {
      busyKey = ''
      busyMessage = ''
    }
  }

  async function handleLaunchAVD(avdName) {
    const api = appApi()
    if (!api?.LaunchAVD) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    errorText = ''
    notice = null
    confirmDeleteName = ''
    busyKey = `launch:${avdName}`
    busyMessage = $t('avd.feedback.launching', { name: avdName })
    try {
      const res = await api.LaunchAVD({
        avd_name: avdName,
        writable_system: writableSystem,
        use_proxy: useProxy,
        proxy_port: resolvedProxyPort,
        cold_boot: coldBoot,
        headless,
      })
      notice = {
        variant: 'success',
        message: res?.pid
          ? $t('avd.feedback.launchedOk', { name: avdName, pid: res.pid })
          : (res?.message || avdName),
        logPath: res?.log_path || '',
      }
      await loadOverview()
      if (typeof onRefreshDevices === 'function') {
        onRefreshDevices()
      }
    } catch (err) {
      errorText = $t('avd.errors.actionFailed', { error: err?.message || String(err) })
    } finally {
      busyKey = ''
      busyMessage = ''
    }
  }

  async function handleStopAVD(serial) {
    const api = appApi()
    if (!api?.StopAVD) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    errorText = ''
    notice = null
    busyKey = `stop:${serial}`
    busyMessage = $t('avd.feedback.stopping', { serial })
    try {
      await api.StopAVD(serial)
      notice = {
        variant: 'success',
        message: $t('avd.feedback.stoppedOk', { serial }),
      }
      await loadOverview()
      if (typeof onRefreshDevices === 'function') {
        onRefreshDevices()
      }
    } catch (err) {
      errorText = $t('avd.errors.actionFailed', { error: err?.message || String(err) })
    } finally {
      busyKey = ''
      busyMessage = ''
    }
  }

  async function handleDeleteAVD(name) {
    const api = appApi()
    if (!api?.DeleteAVD) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    errorText = ''
    notice = null
    busyKey = `delete:${name}`
    busyMessage = $t('avd.feedback.deleting', { name })
    try {
      await api.DeleteAVD(name)
      confirmDeleteName = ''
      notice = {
        variant: 'success',
        message: $t('avd.feedback.deletedOk', { name }),
      }
      await loadOverview()
    } catch (err) {
      errorText = $t('avd.errors.actionFailed', { error: err?.message || String(err) })
    } finally {
      busyKey = ''
      busyMessage = ''
    }
  }

  async function handleBootstrap(serial) {
    const api = appApi()
    if (!api?.BootstrapAVDForCAP) {
      errorText = $t('avd.errors.apiUnavailable')
      return
    }
    errorText = ''
    notice = null
    bootstrapResult = null
    busyKey = `bootstrap:${serial}`
    busyMessage = $t('avd.feedback.bootstrapping', { serial })
    try {
      const res = await api.BootstrapAVDForCAP(serial, resolvedProxyPort)
      bootstrapResult = res
      if (typeof onRefreshDevices === 'function') {
        onRefreshDevices()
      }
      if (typeof onSelectSerial === 'function' && serial) {
        onSelectSerial(serial)
      }
    } catch (err) {
      errorText = $t('avd.errors.actionFailed', { error: err?.message || String(err) })
    } finally {
      busyKey = ''
      busyMessage = ''
    }
  }

  onMount(() => {
    loadOverview()
  })
</script>

<section class="avd-panel" class:compact>
  <!-- SDK Toolchain Status Header -->
  <header class="panel-header">
    <div class="header-left">
      <div class="header-icon" aria-hidden="true">
        <Icon name="smartphone" size={16} />
      </div>
      <div class="title-group">
        <div class="title-row">
          <h3 class="panel-title">{$t('avd.title')}</h3>
          {#if toolchain}
            <Badge variant={toolchain.ready ? 'success' : 'warning'} size="xs" dot>
              {toolchain.ready ? $t('avd.toolchain.ready') : $t('avd.toolchain.incomplete')}
            </Badge>
            <Badge variant="accent" size="xs" mono>
              {$t('avd.toolchain.archLabel', { arch: toolchain.host_arch || 'host', abi: preferredABI })}
            </Badge>
          {/if}
        </div>
        <p class="panel-subtitle">{$t('avd.subtitle')}</p>
      </div>
    </div>

    <div class="header-actions">
      <Button
        variant="secondary"
        size="xs"
        icon="refresh"
        loading={loading}
        disabled={isBusy}
        on:click={loadOverview}
      >
        {$t('avd.actions.refresh')}
      </Button>
    </div>
  </header>

  <!-- Toolchain Status Pills -->
  {#if toolchain}
    <div class="toolchain-strip">
      <div class="pill-row">
        {#each toolPills as tool (tool.id)}
          <span class="tool-pill" class:ok={tool.ok} class:missing={!tool.ok}>
            <Icon name={tool.ok ? 'check-circle' : 'x-circle'} size={12} />
            <span class="mono">{tool.label}</span>
          </span>
        {/each}
        <span class="meta-pill">
          <Icon name="layers" size={12} />
          <span>{$t('avd.toolchain.imagesCount', { count: toolchain.installed_images?.length || 0 })}</span>
        </span>
      </div>
      {#if toolchain.sdk_root}
        <div class="sdk-root-line mono truncate" title={maskTooltipPath(toolchain.sdk_root, $privacyConfig, { isDir: true })}>
          {$t('avd.toolchain.sdkRoot', { path: maskLocalPath(toolchain.sdk_root, $privacyConfig, { isDir: true }) })}
        </div>
      {/if}
    </div>

    {#if !toolchain.ready}
      <div class="sdk-guidance" role="status">
        <div class="guidance-icon" aria-hidden="true">
          <Icon name="alert-triangle" size={15} />
        </div>
        <div class="guidance-body">
          <div class="guidance-title">{$t('avd.toolchain.missingSdkTitle')}</div>
          <p class="guidance-text">{$t('avd.toolchain.missingSdkHint')}</p>
          {#if toolchain.missing_tools?.length > 0}
            <div class="guidance-missing mono">
              {$t('avd.toolchain.missingTools', { tools: toolchain.missing_tools.join(', ') })}
            </div>
          {/if}
        </div>
      </div>
    {/if}
  {/if}

  <!-- Launch Options Bar -->
  <div class="launch-bar">
    <div class="launch-bar-label">
      <Icon name="sliders" size={13} />
      <span>{$t('avd.launchOptions.label')}</span>
    </div>
    <div class="launch-flags">
      <label class="flag-check">
        <input type="checkbox" bind:checked={writableSystem} disabled={isBusy} />
        <span>{$t('avd.launchOptions.writableSystem')}</span>
      </label>
      <label class="flag-check">
        <input type="checkbox" bind:checked={useProxy} disabled={isBusy} />
        <span>{$t('avd.launchOptions.useProxy', { port: resolvedProxyPort })}</span>
      </label>
      <label class="flag-check">
        <input type="checkbox" bind:checked={coldBoot} disabled={isBusy} />
        <span>{$t('avd.launchOptions.coldBoot')}</span>
      </label>
      <label class="flag-check">
        <input type="checkbox" bind:checked={headless} disabled={isBusy} />
        <span>{$t('avd.launchOptions.headless')}</span>
      </label>
    </div>
  </div>

  <!-- Busy Progress Strip -->
  {#if isBusy || (loading && !overview)}
    <div class="busy-strip" role="status">
      <span class="busy-spinner" aria-hidden="true"></span>
      <span>{busyMessage || $t('avd.feedback.loading')}</span>
    </div>
  {/if}

  <!-- Error Alert -->
  {#if errorText}
    <div class="feedback-banner is-error" role="alert">
      <Icon name="alert-circle" size={14} />
      <span class="feedback-text">{maskPathsInText(errorText, $privacyConfig)}</span>
      <button
        type="button"
        class="dismiss-btn"
        aria-label={$t('avd.actions.dismiss')}
        on:click={() => (errorText = '')}
      >
        <Icon name="x" size={13} />
      </button>
    </div>
  {/if}

  <!-- Action Notice -->
  {#if notice}
    <div class="feedback-banner is-success" role="status">
      <Icon name="check-circle" size={14} />
      <div class="feedback-content">
        <span class="feedback-text">{maskPathsInText(notice.message, $privacyConfig)}</span>
        {#if notice.logPath}
          <span class="feedback-sub mono" title={maskTooltipPath(notice.logPath, $privacyConfig, { isDir: false })}>
            {$t('avd.feedback.logPath', { path: maskLocalPath(notice.logPath, $privacyConfig, { isDir: false }) })}
          </span>
        {/if}
      </div>
      <button
        type="button"
        class="dismiss-btn"
        aria-label={$t('avd.actions.dismiss')}
        on:click={() => (notice = null)}
      >
        <Icon name="x" size={13} />
      </button>
    </div>
  {/if}

  <!-- Inline Bootstrap Result Summary Banner -->
  {#if bootstrapResult}
    <div
      class="bootstrap-banner"
      class:is-ok={bootstrapResult.success}
      class:is-warn={!bootstrapResult.success}
      role="status"
    >
      <div class="bootstrap-head">
        <div class="bootstrap-title-row">
          <Icon name={bootstrapResult.success ? 'shield-check' : 'alert-triangle'} size={15} />
          <span class="bootstrap-title">
            {bootstrapResult.success
              ? $t('avd.bootstrap.titleSuccess', { serial: bootstrapResult.serial })
              : $t('avd.bootstrap.titlePartial', { serial: bootstrapResult.serial })}
          </span>
        </div>
        <button
          type="button"
          class="dismiss-btn"
          aria-label={$t('avd.actions.dismiss')}
          on:click={() => (bootstrapResult = null)}
        >
          <Icon name="x" size={13} />
        </button>
      </div>
      <div class="bootstrap-steps">
        {#each bootstrapResult.steps || [] as step (step.id)}
          <div class="bootstrap-step" class:step-ok={step.ok} class:step-fail={!step.ok}>
            <div class="step-head">
              <Icon name={step.ok ? 'check-circle' : 'x-circle'} size={13} />
              <span class="step-name">{bootstrapStepLabel(step)}</span>
              <Badge variant={step.ok ? 'success' : 'danger'} size="xs">
                {step.ok ? $t('avd.bootstrap.stepPass') : $t('avd.bootstrap.stepFail')}
              </Badge>
            </div>
            {#if step.message}
              <p class="step-msg mono">{maskPathsInText(step.message, $privacyConfig)}</p>
            {/if}
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <!-- Local AVDs Section -->
  <div class="section-block">
    <div class="section-head">
      <span class="section-label">{$t('avd.localSection.title', { count: localAVDs.length })}</span>
    </div>

    {#if localAVDs.length === 0}
      <div class="empty-box">
        <Icon name="info" size={14} />
        <span>{$t('avd.localSection.empty')}</span>
      </div>
    {:else}
      <div class="local-list">
        {#each localAVDs as avd (avd.name)}
          <div class="avd-row" class:is-running={avd.running}>
            <div class="avd-info">
              <div class="avd-name-line">
                <Badge
                  variant={avd.running ? 'success' : 'neutral'}
                  size="xs"
                  dot
                  pulse={avd.running}
                >
                  {avd.running ? $t('avd.localSection.running') : $t('avd.localSection.stopped')}
                </Badge>
                <span class="avd-name mono" title={avd.path ? maskTooltipPath(avd.path, $privacyConfig, { isDir: true }) : avd.name}>{avd.name}</span>
                {#if avd.serial}
                  <Badge variant="accent" size="xs" mono>{avd.serial}</Badge>
                {/if}
              </div>

              <div class="avd-meta-pills">
                {#if avd.api_level > 0}
                  <Badge variant="info" size="xs" mono>{$t('avd.localSection.apiBadge', { api: avd.api_level })}</Badge>
                {/if}
                {#if avd.abi}
                  <Badge variant="neutral" size="xs" mono>{avd.abi}</Badge>
                {/if}
                {#if avd.ram_mb > 0}
                  <Badge variant="neutral" size="xs" mono>{$t('avd.localSection.ramBadge', { ram: avd.ram_mb })}</Badge>
                {/if}
                <Badge variant={avd.rootable ? 'success' : 'warning'} size="xs">
                  {avd.rootable ? $t('avd.localSection.rootable') : $t('avd.localSection.playStore')}
                </Badge>
              </div>
            </div>

            <div class="avd-actions">
              {#if avd.running}
                <Button
                  variant="primary"
                  size="xs"
                  icon="zap"
                  title={$t('avd.actions.bootstrapTitle')}
                  loading={busyKey === `bootstrap:${avd.serial}`}
                  disabled={isBusy || !avd.serial}
                  on:click={() => handleBootstrap(avd.serial)}
                >
                  {$t('avd.actions.bootstrap')}
                </Button>
                {#if typeof onSelectSerial === 'function' && avd.serial}
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="smartphone"
                    disabled={isBusy}
                    on:click={() => onSelectSerial(avd.serial)}
                  >
                    {$t('avd.actions.selectDevice')}
                  </Button>
                {/if}
                <Button
                  variant="danger"
                  size="xs"
                  icon="square"
                  loading={busyKey === `stop:${avd.serial}`}
                  disabled={isBusy || !avd.serial}
                  on:click={() => handleStopAVD(avd.serial)}
                >
                  {$t('avd.actions.stop')}
                </Button>
              {:else if confirmDeleteName === avd.name}
                <span class="confirm-hint">{$t('avd.localSection.confirmDeleteHint', { name: avd.name })}</span>
                <Button
                  variant="danger"
                  size="xs"
                  icon="trash"
                  loading={busyKey === `delete:${avd.name}`}
                  disabled={isBusy}
                  on:click={() => handleDeleteAVD(avd.name)}
                >
                  {$t('avd.actions.confirmDelete')}
                </Button>
                <Button
                  variant="ghost"
                  size="xs"
                  disabled={isBusy}
                  on:click={() => (confirmDeleteName = '')}
                >
                  {$t('avd.actions.cancel')}
                </Button>
              {:else}
                <Button
                  variant="success"
                  size="xs"
                  icon="play"
                  loading={busyKey === `launch:${avd.name}`}
                  disabled={isBusy || !toolchain?.emulator_path}
                  on:click={() => handleLaunchAVD(avd.name)}
                >
                  {$t('avd.actions.start')}
                </Button>
                <Button
                  variant="ghost"
                  size="xs"
                  icon="trash"
                  disabled={isBusy || !toolchain?.avdmanager_path}
                  on:click={() => (confirmDeleteName = avd.name)}
                >
                  {$t('avd.actions.delete')}
                </Button>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <!-- Curated RE Preset AVDs Grid -->
  <div class="section-block">
    <div class="section-head">
      <span class="section-label">{$t('avd.presetsSection.title', { count: presets.length })}</span>
      <span class="section-sub">{$t('avd.presetsSection.subtitle', { abi: preferredABI })}</span>
    </div>

    <div class="preset-grid">
      {#each presets as preset (preset.id)}
        {@const manualCmd = buildManualInstallCmd(preset.system_image)}
        <article class="preset-card" class:is-created={preset.avd_created} class:is-running={preset.running}>
          <div class="preset-top">
            <div class="preset-title-wrap">
              <h4 class="preset-title">{presetName(preset)}</h4>
              <span class="preset-avd-id mono">{preset.avd_name}</span>
            </div>
            {#if preset.running}
              <Badge variant="success" size="xs" dot pulse>
                {$t('avd.presetsSection.runningBadge', { serial: preset.serial || 'emulator' })}
              </Badge>
            {:else if preset.avd_created}
              <Badge variant="accent" size="xs">{$t('avd.presetsSection.avdCreated')}</Badge>
            {/if}
          </div>

          <div class="preset-badges">
            <Badge variant="info" size="xs" mono>Android {preset.android_release} · API {preset.api_level}</Badge>
            {#if preset.rootable}
              <Badge variant="success" size="xs">{$t('avd.presetsSection.rootableBadge')}</Badge>
            {/if}
            <Badge variant="purple" size="xs" mono>{$t('avd.presetsSection.fridaBadge', { version: preset.recommended_frida })}</Badge>
            <Badge variant={preset.image_installed ? 'success' : 'warning'} size="xs">
              {preset.image_installed
                ? $t('avd.presetsSection.imageInstalled')
                : $t('avd.presetsSection.imageMissing')}
            </Badge>
          </div>

          <p class="preset-summary">{presetSummary(preset)}</p>

          <div class="preset-specs mono">
            <span><Icon name="cpu" size={11} /> {preset.abi}</span>
            <span>{$t('avd.presetsSection.ramDisk', { ram: preset.ram_mb, disk: preset.disk_mb })}</span>
          </div>

          {#if !preset.image_installed && !preset.avd_created}
            <div class="install-cmd-box">
              <div class="install-cmd-head">
                <Icon name="terminal" size={11} />
                <span>{$t('avd.presetsSection.installCmdLabel')}</span>
                <button
                  type="button"
                  class="copy-mini-btn"
                  on:click={() => copyCommand(manualCmd)}
                >
                  <Icon name={copiedCmd === manualCmd ? 'check' : 'copy'} size={11} />
                  <span>{copiedCmd === manualCmd ? $t('avd.actions.copied') : $t('avd.actions.copyCmd')}</span>
                </button>
              </div>
              <code class="install-cmd-code mono truncate" title={manualCmd}>{manualCmd}</code>
            </div>
          {/if}

          <div class="preset-footer">
            {#if preset.running}
              <Button
                variant="primary"
                size="xs"
                icon="zap"
                loading={busyKey === `bootstrap:${preset.serial}`}
                disabled={isBusy || !preset.serial}
                on:click={() => handleBootstrap(preset.serial)}
              >
                {$t('avd.actions.bootstrap')}
              </Button>
              <Button
                variant="danger"
                size="xs"
                icon="square"
                loading={busyKey === `stop:${preset.serial}`}
                disabled={isBusy || !preset.serial}
                on:click={() => handleStopAVD(preset.serial)}
              >
                {$t('avd.actions.stop')}
              </Button>
            {:else if preset.avd_created}
              <Button
                variant="success"
                size="xs"
                icon="play"
                loading={busyKey === `launch:${preset.avd_name}`}
                disabled={isBusy || !toolchain?.emulator_path}
                on:click={() => handleLaunchAVD(preset.avd_name)}
              >
                {$t('avd.actions.start')}
              </Button>
            {:else if preset.image_installed}
              <Button
                variant="primary"
                size="xs"
                icon="plus"
                loading={busyKey === `create:${preset.id}`}
                disabled={isBusy || !toolchain?.avdmanager_path}
                on:click={() => handleCreatePreset(preset, false)}
              >
                {$t('avd.actions.createPreset')}
              </Button>
            {:else}
              <Button
                variant="primary"
                size="xs"
                icon="download"
                title={!toolchain?.sdkmanager_path ? $t('avd.presetsSection.sdkManagerMissingHint') : ''}
                loading={busyKey === `create:${preset.id}`}
                disabled={isBusy || !toolchain?.avdmanager_path || !toolchain?.sdkmanager_path}
                on:click={() => handleCreatePreset(preset, true)}
              >
                {$t('avd.actions.downloadAndCreate')}
              </Button>
            {/if}
          </div>
        </article>
      {/each}
    </div>
  </div>
</section>

<style>
  .avd-panel {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 14px 16px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
  }

  .avd-panel.compact {
    padding: 10px 12px;
    gap: 10px;
  }

  .panel-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .header-left {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-width: 0;
  }

  .header-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 30px;
    height: 30px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .title-group {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .panel-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.3;
  }

  .panel-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  /* Toolchain Strip */
  .toolchain-strip {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .pill-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .tool-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    font-size: var(--text-xs);
    border: 1px solid transparent;
  }

  .tool-pill.ok {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .tool-pill.missing {
    color: var(--status-warning);
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
  }

  .sdk-root-line {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .sdk-guidance {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--text-primary);
  }

  .guidance-icon {
    color: var(--status-warning);
    margin-top: 1px;
    flex-shrink: 0;
  }

  .guidance-body {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .guidance-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--status-warning);
  }

  .guidance-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .guidance-missing {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* Launch Options Bar */
  .launch-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
  }

  .launch-bar-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .launch-flags {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .flag-check {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    cursor: pointer;
    user-select: none;
  }

  .flag-check input {
    accent-color: var(--accent);
    cursor: pointer;
  }

  /* Busy Strip */
  .busy-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .busy-spinner {
    width: 12px;
    height: 12px;
    border-radius: 50%;
    border: 2px solid color-mix(in srgb, var(--accent) 28%, transparent);
    border-top-color: var(--accent);
    animation: cap-spin 0.7s linear infinite;
    flex-shrink: 0;
  }

  /* Feedback Banners */
  .feedback-banner {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-xs);
    border: 1px solid transparent;
  }

  .feedback-banner.is-error {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .feedback-banner.is-success {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .feedback-content {
    display: flex;
    flex-direction: column;
    gap: 2px;
    flex: 1;
    min-width: 0;
  }

  .feedback-text {
    flex: 1;
    color: var(--text-primary);
    line-height: 1.4;
    word-break: break-word;
  }

  .feedback-sub {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    word-break: break-all;
  }

  .dismiss-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .dismiss-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Bootstrap Result Summary Banner */
  .bootstrap-banner {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid transparent;
  }

  .bootstrap-banner.is-ok {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .bootstrap-banner.is-warn {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .bootstrap-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bootstrap-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bootstrap-steps {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 8px;
  }

  .bootstrap-step {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .bootstrap-step.step-ok {
    border-color: var(--status-success-border);
  }

  .bootstrap-step.step-fail {
    border-color: var(--status-danger-border);
  }

  .step-head {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .step-ok .step-head {
    color: var(--status-success);
  }

  .step-fail .step-head {
    color: var(--status-danger);
  }

  .step-name {
    color: var(--text-primary);
    flex: 1;
  }

  .step-msg {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.35;
    word-break: break-word;
  }

  /* Sections */
  .section-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .section-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    letter-spacing: 0.02em;
  }

  .section-sub {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .empty-box {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px dashed var(--border-default);
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Local AVD List */
  .local-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .avd-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
  }

  .avd-row.is-running {
    border-color: var(--status-success-border);
  }

  .avd-info {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .avd-name-line {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .avd-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .avd-meta-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .avd-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .confirm-hint {
    font-size: var(--text-xs);
    color: var(--status-danger);
    font-weight: 500;
  }

  /* Preset Grid */
  .preset-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
    gap: 10px;
  }

  .preset-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    transition: border-color var(--transition-fast);
  }

  .preset-card.is-created {
    border-color: var(--accent-border);
  }

  .preset-card.is-running {
    border-color: var(--status-success-border);
  }

  .preset-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }

  .preset-title-wrap {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .preset-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.35;
  }

  .preset-avd-id {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .preset-badges {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .preset-summary {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .preset-specs {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .preset-specs span {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .install-cmd-box {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .install-cmd-head {
    display: flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .copy-mini-btn {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 2px 5px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .copy-mini-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .install-cmd-code {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    display: block;
  }

  .preset-footer {
    margin-top: auto;
    padding-top: 4px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
</style>
