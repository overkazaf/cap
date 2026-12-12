<script context="module">
  let lastConsumedCopilotDoctorSeq = 0
</script>

<script>
  import { onMount, onDestroy } from 'svelte'
  import '../lib/locales/captureDoctor.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { copyToClipboard } from '../lib/format.js'
  import { toast } from '../lib/toast.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import { isAIConfigured, activeAIProfile, refreshAIConfig } from '../lib/aiState.js'
  import { copilotCaptureDoctorTrigger } from '../lib/copilotState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import Badge from './Badge.svelte'

  export let selectedSerial = ''
  export let targetPackage = ''
  export let compact = false
  export let onOpenFrida = null
  export let onRefreshDevices = null

  const appApi = () => window?.go?.wailsgui?.App

  const CHECK_ORDER = [
    { id: 'proxy_listen', icon: 'activity' },
    { id: 'adb_connection', icon: 'usb' },
    { id: 'device_network', icon: 'wifi' },
    { id: 'device_proxy', icon: 'globe' },
    { id: 'adb_reverse', icon: 'link' },
    { id: 'ca_trust', icon: 'shield-check' },
    { id: 'companion_guard', icon: 'shield' },
    { id: 'traffic_tls', icon: 'lock' },
  ]

  let autoFix = true
  let running = false
  let cancelling = false
  let probing = false
  let destroyed = false
  let livePhase = ''
  let liveRound = 0
  let liveMessage = ''
  let liveThinking = ''
  let snapshot = null
  let result = null
  let liveSteps = []
  let errorText = ''
  let thinkingExpanded = false
  let expandedSteps = {}
  let unsubEvent = null

  $: displaySteps = (result && Array.isArray(result.steps) && result.steps.length > 0)
    ? result.steps
    : liveSteps

  $: displayThinking = (result?.thinking || liveThinking || '').trim()

  $: checkMap = buildCheckMap(snapshot?.checks)

  $: statusKey = running
    ? 'running'
    : (result?.status || (snapshot ? (snapshot.overall_healthy ? 'healthy' : 'partial') : 'idle'))

  $: statusBadgeVariant = resolveStatusVariant(statusKey)

  $: showUserActionCallout = !running && Boolean(
    result?.status === 'needs_user_action' || (result?.user_action_needed && result.user_action_needed.trim() !== '')
  )

  $: showPinningCallout = !running && Boolean(
    result?.status === 'pinning_detected' || result?.frida_recommended
  )

  $: hasAnalysis = Boolean(
    result?.root_cause || result?.summary || displayThinking
  )

  function buildCheckMap(checks) {
    const map = {}
    if (Array.isArray(checks)) {
      for (const item of checks) {
        if (item && item.id) {
          map[item.id] = item
        }
      }
    }
    return map
  }

  function resolveStatusVariant(st) {
    if (st === 'healthy' || st === 'healed') return 'success'
    if (st === 'running') return 'accent'
    if (st === 'needs_user_action' || st === 'partial') return 'warning'
    if (st === 'pinning_detected') return 'purple'
    if (st === 'error') return 'danger'
    return 'neutral'
  }

  function checkStatusIcon(st) {
    if (st === 'pass') return 'check-circle'
    if (st === 'warn') return 'alert-triangle'
    if (st === 'fail') return 'x-circle'
    return 'circle'
  }

  function formatActionLabel(action) {
    const clean = String(action || '').trim()
    if (!clean) return ''
    const key = `captureDoctor.timeline.actions.${clean}`
    const label = $t(key)
    return label === key ? clean : label
  }

  function stepStatusMeta(step) {
    if (!step) return { cls: 'st-skip', icon: 'circle', label: $t('captureDoctor.timeline.skipped') }
    if (!step.executed && step.error) {
      return { cls: 'st-fail', icon: 'x-circle', label: $t('captureDoctor.timeline.rejected') }
    }
    if (!step.executed) {
      return { cls: 'st-skip', icon: 'info', label: $t('captureDoctor.timeline.skipped') }
    }
    if (step.success) {
      return { cls: 'st-pass', icon: 'check', label: $t('captureDoctor.timeline.executed') }
    }
    return { cls: 'st-fail', icon: 'x', label: $t('captureDoctor.timeline.failed') }
  }

  function toggleStepExpand(idx) {
    expandedSteps = {
      ...expandedSteps,
      [idx]: !expandedSteps[idx],
    }
  }

  function handleDoctorEvent(ev) {
    if (destroyed || !ev || typeof ev !== 'object') return
    if (ev.phase) livePhase = ev.phase
    if (typeof ev.round === 'number' && ev.round > 0) liveRound = ev.round
    if (typeof ev.message === 'string' && ev.message.trim() !== '') {
      liveMessage = ev.message
    }
    if (typeof ev.thinking === 'string' && ev.thinking.trim() !== '') {
      liveThinking = ev.thinking
    }
    if (ev.snapshot) {
      snapshot = ev.snapshot
    }
    if (ev.step) {
      liveSteps = [...liveSteps, ev.step]
    }
    if (ev.result) {
      result = ev.result
      if (ev.result.after) {
        snapshot = ev.result.after
      } else if (ev.result.before) {
        snapshot = ev.result.before
      }
      if (Array.isArray(ev.result.steps)) {
        liveSteps = ev.result.steps
      }
    }
    if (ev.phase === 'done' || ev.phase === 'error' || ev.phase === 'cancelled') {
      running = false
      cancelling = false
    }
  }

  async function runProbeOnly() {
    const api = appApi()
    if (!api?.ProbeDeviceCapture) {
      errorText = $t('captureDoctor.errors.apiUnavailable')
      return
    }
    errorText = ''
    probing = true
    try {
      const snap = await api.ProbeDeviceCapture(selectedSerial || '')
      if (destroyed) return
      snapshot = snap
      if (typeof onRefreshDevices === 'function') {
        onRefreshDevices()
      }
    } catch (err) {
      if (destroyed) return
      errorText = $t('captureDoctor.errors.probeFailed', { error: err?.message || String(err) })
    } finally {
      if (!destroyed) probing = false
    }
  }

  async function runDoctor(forceAutoFix = null, overrideSerial = '') {
    const api = appApi()
    if (!api?.AutoDiagnoseAndHealCapture) {
      errorText = $t('captureDoctor.errors.apiUnavailable')
      return
    }
    errorText = ''
    running = true
    cancelling = false
    livePhase = 'probing'
    liveRound = 1
    liveMessage = ''
    liveThinking = ''
    liveSteps = []
    expandedSteps = {}
    result = null

    const shouldFix = typeof forceAutoFix === 'boolean' ? forceAutoFix : autoFix
    const targetSerial = String(overrideSerial || selectedSerial || '').trim()

    try {
      const res = await api.AutoDiagnoseAndHealCapture({
        device_serial: targetSerial,
        target_package: targetPackage || '',
        auto_fix: shouldFix,
        max_rounds: 3,
        locale: $locale || 'zh-CN',
      })
      if (destroyed) return
      result = res
      if (res?.after) {
        snapshot = res.after
      } else if (res?.before) {
        snapshot = res.before
      }
      if (Array.isArray(res?.steps)) {
        liveSteps = res.steps
      }
      if (typeof onRefreshDevices === 'function') {
        onRefreshDevices()
      }
    } catch (err) {
      if (destroyed) return
      errorText = $t('captureDoctor.errors.diagnoseFailed', { error: err?.message || String(err) })
    } finally {
      if (!destroyed) {
        running = false
        cancelling = false
      }
    }
  }

  async function cancelDoctor() {
    if (cancelling || !running) return
    const api = appApi()
    if (!api?.CancelCaptureAIDoctor) {
      errorText = translate('captureDoctor.errors.apiUnavailable')
      return
    }
    cancelling = true
    try {
      await api.CancelCaptureAIDoctor()
    } catch (err) {
      if (!destroyed) {
        const msg = translate('captureDoctor.errors.cancelFailed', { error: err?.message || String(err) })
        errorText = msg
        toast.error(msg)
      }
    } finally {
      if (!destroyed) cancelling = false
    }
  }

  function copyDiagnosticBundle() {
    if (!snapshot && !result) return
    const lines = [
      '# CAP Capture AI Doctor Diagnostic Bundle',
      `- Status: ${statusKey}`,
      `- Device: ${snapshot?.device_model ? `${snapshot.device_model} (${snapshot.device_serial || 'unknown'})` : (snapshot?.device_serial || selectedSerial || 'none')}`,
    ]
    if (targetPackage) {
      lines.push(`- Target Package: ${targetPackage}`)
    }
    lines.push('')
    lines.push('## 8-Point Health Probe')
    for (const item of CHECK_ORDER) {
      const chk = checkMap[item.id]
      const st = chk?.status || 'skip'
      const summary = chk?.summary || '-'
      const detail = chk?.detail ? ` | ${chk.detail}` : ''
      lines.push(`- [${st.toUpperCase()}] ${item.id}: ${summary}${detail}`)
    }
    if (result?.root_cause || result?.summary) {
      lines.push('')
      lines.push('## AI Analysis')
      if (result.root_cause) lines.push(`- Root Cause: ${result.root_cause}`)
      if (result.summary) lines.push(`- Summary: ${result.summary}`)
      if (result.user_action_needed) lines.push(`- User Action Needed: ${result.user_action_needed}`)
    }
    if (displaySteps.length > 0) {
      lines.push('')
      lines.push('## Remediation Timeline')
      for (const st of displaySteps) {
        const outcome = !st.executed ? (st.error ? 'BLOCKED' : 'SKIPPED') : st.success ? 'APPLIED' : 'FAILED'
        lines.push(`- [R${st.round || 1}][${outcome}] ${st.action || 'step'}${st.error ? ` — error: ${st.error}` : ''}`)
        if (st.output) {
          lines.push(`  ${String(st.output).trim().slice(0, 400)}`)
        }
      }
    }
    const rawText = lines.join('\n')
    const pCfg = $privacyConfig
    const safeText = pCfg?.enabled ? maskPathsInText(rawText, pCfg) : rawText
    copyToClipboard(safeText, translate('captureDoctor.toast.bundleCopied'))
  }

  function handleRecheckAfterUserAction() {
    if (typeof onRefreshDevices === 'function') {
      onRefreshDevices()
    }
    runDoctor(autoFix)
  }

  function handleOpenFrida() {
    if (typeof onOpenFrida === 'function') {
      onOpenFrida(targetPackage || '')
    }
  }

  // Automatically kick off Capture AI Doctor once per trigger when requested by Module Copilot
  $: if ($copilotCaptureDoctorTrigger && $copilotCaptureDoctorTrigger.seq > lastConsumedCopilotDoctorSeq) {
    lastConsumedCopilotDoctorSeq = $copilotCaptureDoctorTrigger.seq
    const trig = $copilotCaptureDoctorTrigger
    const forceFix = trig.auto_fix === undefined ? true : Boolean(trig.auto_fix)
    autoFix = forceFix
    if (!running) {
      void runDoctor(forceFix, trig.device_serial || '')
    }
  }

  onMount(() => {
    refreshAIConfig().catch(() => {})
    const rt = window?.runtime
    if (rt?.EventsOn) {
      const off = rt.EventsOn('capture:ai-doctor', handleDoctorEvent)
      if (typeof off === 'function') {
        unsubEvent = off
      }
    }
  })

  onDestroy(() => {
    destroyed = true
    if (typeof unsubEvent === 'function') {
      try {
        unsubEvent()
      } catch (_) {}
      unsubEvent = null
    }
  })
</script>

<section class="doctor-card" class:compact>
  <!-- Header -->
  <header class="doctor-header">
    <div class="header-left">
      <span class="aurora-icon" aria-hidden="true">
        <Icon name="sparkles" size={14} />
      </span>
      <div class="title-group">
        <div class="title-row">
          <h3 class="doctor-title">{$t('captureDoctor.title')}</h3>
          <Badge variant={statusBadgeVariant} size="xs" dot pulse={running}>
            {$t(`captureDoctor.status.${statusKey}`)}
          </Badge>
          {#if $isAIConfigured}
            <Badge variant="accent" size="xs">
              {$activeAIProfile?.model
                ? $t('captureDoctor.mode.aiReadyModel', { model: $activeAIProfile.model })
                : $t('captureDoctor.mode.aiReady')}
            </Badge>
          {:else}
            <Badge variant="neutral" size="xs">
              {$t('captureDoctor.mode.offline')}
            </Badge>
          {/if}
        </div>
        {#if !compact}
          <p class="doctor-subtitle">{$t('captureDoctor.subtitle')}</p>
        {/if}
      </div>
    </div>

    <div class="header-actions">
      <label class="autofix-toggle" title={$t('captureDoctor.controls.autoFixHint')}>
        <input type="checkbox" bind:checked={autoFix} disabled={running} />
        <span>{$t('captureDoctor.controls.autoFix')}</span>
      </label>

      <Button
        variant="secondary"
        size="xs"
        icon="refresh"
        loading={probing}
        disabled={running}
        on:click={runProbeOnly}
      >
        {$t('captureDoctor.controls.probeOnly')}
      </Button>

      {#if snapshot || result}
        <Button
          variant="ghost"
          size="xs"
          icon="copy"
          title={$t('captureDoctor.controls.copyBundleTitle')}
          on:click={copyDiagnosticBundle}
        >
          {$t('captureDoctor.controls.copyBundle')}
        </Button>
      {/if}

      {#if running}
        <Button
          variant="danger"
          size="xs"
          icon="square"
          loading={cancelling}
          disabled={cancelling}
          on:click={cancelDoctor}
        >
          {cancelling ? $t('captureDoctor.controls.stopping') : $t('captureDoctor.controls.stop')}
        </Button>
      {:else}
        <Button
          variant="primary"
          size="xs"
          icon="sparkles"
          on:click={() => runDoctor(autoFix)}
        >
          {autoFix
            ? $t('captureDoctor.controls.runDiagnoseFix')
            : $t('captureDoctor.controls.runDiagnoseOnly')}
        </Button>
      {/if}
    </div>
  </header>

  <!-- Live Progress Strip -->
  {#if running}
    <div class="live-strip" role="status" aria-live="polite">
      <span class="live-spinner" aria-hidden="true"></span>
      <span class="live-phase">
        {$t(`captureDoctor.phases.${livePhase || 'probing'}`, { round: liveRound || 1 })}
      </span>
      {#if liveMessage}
        <span class="live-msg truncate">{liveMessage}</span>
      {/if}
    </div>
  {/if}

  <!-- Error Banner -->
  {#if errorText}
    <div class="callout callout-danger" role="alert">
      <Icon name="alert-triangle" size={14} />
      <span>{errorText}</span>
    </div>
  {/if}

  <!-- 8-Point Live Health Grid -->
  <div class="section-block">
    <div class="section-head">
      <span class="section-label">{$t('captureDoctor.checks.sectionTitle')}</span>
      {#if snapshot?.device_serial}
        <span class="device-chip mono">
          {snapshot.device_model ? `${snapshot.device_model} · ` : ''}{snapshot.device_serial}
        </span>
      {/if}
    </div>

    {#if !snapshot && !running}
      <p class="empty-hint">{$t('captureDoctor.checks.emptyHint')}</p>
    {/if}

    <div class="health-grid" class:compact-grid={compact}>
      {#each CHECK_ORDER as item (item.id)}
        {@const chk = checkMap[item.id]}
        {@const st = chk?.status || 'skip'}
        <div
          class="health-chip st-{st}"
          title={chk?.detail || chk?.summary || ''}
        >
          <div class="chip-top">
            <span class="chip-title">
              <Icon name={item.icon} size={12} />
              <span>{$t(`captureDoctor.checks.${item.id}`)}</span>
            </span>
            <span class="chip-state-icon" aria-label={$t(`captureDoctor.checks.state.${st}`)}>
              <Icon name={checkStatusIcon(st)} size={13} />
            </span>
          </div>
          <div class="chip-summary truncate">
            {chk?.summary || '—'}
          </div>
        </div>
      {/each}
    </div>
  </div>

  <!-- Actionable Callout: Physical User Action Needed -->
  {#if showUserActionCallout}
    <div class="callout callout-warning">
      <div class="callout-icon">
        <Icon name="alert-triangle" size={15} />
      </div>
      <div class="callout-body">
        <div class="callout-title">{$t('captureDoctor.callouts.userActionTitle')}</div>
        <p class="callout-text">{result?.user_action_needed || result?.summary}</p>
      </div>
      <div class="callout-cta">
        <Button variant="secondary" size="xs" icon="refresh" on:click={handleRecheckAfterUserAction}>
          {$t('captureDoctor.controls.recheckAfterAction')}
        </Button>
      </div>
    </div>
  {/if}

  <!-- Actionable Callout: SSL Pinning / Frida Recommended -->
  {#if showPinningCallout}
    <div class="callout callout-purple">
      <div class="callout-icon">
        <Icon name="zap" size={15} />
      </div>
      <div class="callout-body">
        <div class="callout-title">{$t('captureDoctor.callouts.pinningTitle')}</div>
        <p class="callout-text">{$t('captureDoctor.callouts.pinningHint')}</p>
        {#if targetPackage}
          <span class="callout-meta mono">{$t('captureDoctor.callouts.pinningTarget', { pkg: targetPackage })}</span>
        {/if}
      </div>
      {#if typeof onOpenFrida === 'function'}
        <div class="callout-cta">
          <Button variant="primary" size="xs" icon="zap" on:click={handleOpenFrida}>
            {$t('captureDoctor.controls.openFridaBypass')}
          </Button>
        </div>
      {/if}
    </div>
  {/if}

  <!-- AI Thinking & Root Cause Card -->
  {#if hasAnalysis}
    <div class="analysis-card">
      <div class="analysis-meta">
        {#if result?.ai_used && result?.model}
          <span class="meta-pill mono">{$t('captureDoctor.analysis.modelMeta', { model: result.model })}</span>
          {#if result.prompt_tokens > 0 || result.completion_tokens > 0}
            <span class="meta-pill mono">
              {$t('captureDoctor.analysis.tokensMeta', {
                prompt: result.prompt_tokens,
                completion: result.completion_tokens,
              })}
            </span>
          {/if}
        {:else if result}
          <span class="meta-pill">{$t('captureDoctor.analysis.offlineMeta')}</span>
        {/if}
        {#if result?.elapsed_ms > 0}
          <span class="meta-pill mono">{$t('captureDoctor.analysis.elapsedMeta', { ms: result.elapsed_ms })}</span>
        {/if}
      </div>

      {#if result?.root_cause}
        <div class="analysis-row">
          <span class="analysis-label">{$t('captureDoctor.analysis.rootCause')}</span>
          <p class="analysis-text primary">{result.root_cause}</p>
        </div>
      {/if}

      {#if result?.summary && result.summary !== result.root_cause}
        <div class="analysis-row">
          <span class="analysis-label">{$t('captureDoctor.analysis.summary')}</span>
          <p class="analysis-text">{result.summary}</p>
        </div>
      {/if}

      {#if displayThinking}
        <div class="thinking-box">
          <button
            type="button"
            class="thinking-toggle"
            aria-expanded={thinkingExpanded}
            on:click={() => (thinkingExpanded = !thinkingExpanded)}
          >
            <Icon name={thinkingExpanded ? 'chevron-down' : 'chevron-right'} size={12} />
            <span>{$t('captureDoctor.analysis.thinkingToggle')}</span>
          </button>
          {#if thinkingExpanded}
            <pre class="thinking-pre mono">{displayThinking}</pre>
          {/if}
        </div>
      {/if}
    </div>
  {/if}

  <!-- Auto-Fix Execution Timeline -->
  {#if displaySteps.length > 0}
    <div class="section-block">
      <div class="section-head">
        <span class="section-label">
          {$t('captureDoctor.timeline.title', { count: displaySteps.length })}
        </span>
      </div>
      <ol class="timeline-list">
        {#each displaySteps as step, idx (`${step.round}-${step.action}-${idx}`)}
          {@const meta = stepStatusMeta(step)}
          {@const hasDetail = Boolean(step.output || step.error)}
          <li class="timeline-item {meta.cls}">
            <div class="timeline-row">
              <span class="step-icon" aria-hidden="true">
                <Icon name={meta.icon} size={12} />
              </span>
              <span class="round-tag mono">{$t('captureDoctor.timeline.roundTag', { round: step.round || 1 })}</span>
              <span class="step-action">{formatActionLabel(step.action)}</span>
              <span class="step-code mono">{step.action}</span>
              <span class="step-state-pill">{meta.label}</span>
              {#if step.duration_ms > 0}
                <span class="step-dur mono">{$t('captureDoctor.timeline.durationMs', { ms: step.duration_ms })}</span>
              {/if}
              {#if hasDetail}
                <button
                  type="button"
                  class="detail-toggle"
                  aria-expanded={Boolean(expandedSteps[idx])}
                  on:click={() => toggleStepExpand(idx)}
                >
                  <Icon name={expandedSteps[idx] ? 'chevron-down' : 'chevron-right'} size={11} />
                  <span>{$t('captureDoctor.timeline.outputToggle')}</span>
                </button>
              {/if}
            </div>
            {#if step.reason}
              <p class="step-reason">{step.reason}</p>
            {/if}
            {#if hasDetail && expandedSteps[idx]}
              <pre class="step-output mono" class:is-error={Boolean(step.error)}>{step.error || step.output}</pre>
            {/if}
          </li>
        {/each}
      </ol>
    </div>
  {/if}
</section>

<style>
  .doctor-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 14px 16px;
    background:
      linear-gradient(
        135deg,
        color-mix(in srgb, var(--accent) 6%, var(--bg-surface)) 0%,
        var(--bg-surface) 52%,
        color-mix(in srgb, var(--status-purple) 5%, var(--bg-surface)) 100%
      );
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
  }

  .doctor-card.compact {
    padding: 10px 12px;
    gap: 10px;
  }

  .doctor-header {
    display: flex;
    align-items: center;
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

  .aurora-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    flex-shrink: 0;
  }

  .title-group {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .doctor-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.3;
  }

  .doctor-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .autofix-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .autofix-toggle input {
    accent-color: var(--accent);
    cursor: pointer;
  }

  /* Live Progress Strip */
  .live-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text-primary);
    font-size: var(--text-xs);
  }

  .live-spinner {
    width: 12px;
    height: 12px;
    border-radius: 50%;
    border: 2px solid color-mix(in srgb, var(--accent) 28%, transparent);
    border-top-color: var(--accent);
    animation: doctor-spin 0.75s linear infinite;
    flex-shrink: 0;
  }

  .live-phase {
    font-weight: 600;
    color: var(--accent);
    white-space: nowrap;
  }

  .live-msg {
    color: var(--text-secondary);
    min-width: 0;
  }

  /* 8-Point Health Grid */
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
  }

  .section-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    letter-spacing: 0.02em;
  }

  .device-chip {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 6px;
  }

  .empty-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .health-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .health-grid.compact-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  @media (max-width: 860px) {
    .health-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  .health-chip {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    min-width: 0;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .health-chip.st-pass {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .health-chip.st-warn {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .health-chip.st-fail {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .health-chip.st-skip {
    background: var(--bg-subtle);
    border-color: var(--border-subtle);
  }

  .chip-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .chip-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .chip-state-icon {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .health-chip.st-pass .chip-state-icon {
    color: var(--status-success);
  }

  .health-chip.st-warn .chip-state-icon {
    color: var(--status-warning);
  }

  .health-chip.st-fail .chip-state-icon {
    color: var(--status-danger);
  }

  .health-chip.st-skip .chip-state-icon {
    color: var(--text-faint);
  }

  .chip-summary {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    line-height: 1.35;
  }

  /* Callouts */
  .callout {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
  }

  .callout-warning {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--text-primary);
  }

  .callout-warning .callout-icon {
    color: var(--status-warning);
    flex-shrink: 0;
    margin-top: 1px;
  }

  .callout-purple {
    background: var(--status-purple-bg);
    border-color: var(--status-purple-border);
    color: var(--text-primary);
  }

  .callout-purple .callout-icon {
    color: var(--status-purple);
    flex-shrink: 0;
    margin-top: 1px;
  }

  .callout-danger {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
    align-items: center;
  }

  .callout-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .callout-title {
    font-weight: 600;
    color: var(--text-primary);
  }

  .callout-text {
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .callout-meta {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .callout-cta {
    flex-shrink: 0;
    align-self: center;
  }

  /* AI Analysis Card */
  .analysis-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .analysis-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .meta-pill {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 6px;
  }

  .analysis-row {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .analysis-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .analysis-text {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .analysis-text.primary {
    color: var(--text-primary);
    font-weight: 500;
  }

  .thinking-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle);
  }

  .thinking-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    align-self: flex-start;
    background: transparent;
    border: none;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    padding: 2px 0;
  }

  .thinking-toggle:hover {
    color: var(--text-primary);
  }

  .thinking-pre {
    margin: 0;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 180px;
    overflow-y: auto;
  }

  /* Timeline */
  .timeline-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 0;
    padding: 0;
  }

  .timeline-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .timeline-item.st-pass {
    border-left: 3px solid var(--status-success);
  }

  .timeline-item.st-fail {
    border-left: 3px solid var(--status-danger);
  }

  .timeline-item.st-skip {
    border-left: 3px solid var(--border-strong);
  }

  .timeline-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: var(--text-xs);
  }

  .step-icon {
    display: inline-flex;
    align-items: center;
  }

  .timeline-item.st-pass .step-icon {
    color: var(--status-success);
  }

  .timeline-item.st-fail .step-icon {
    color: var(--status-danger);
  }

  .timeline-item.st-skip .step-icon {
    color: var(--text-muted);
  }

  .round-tag {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 5px;
  }

  .step-action {
    font-weight: 600;
    color: var(--text-primary);
  }

  .step-code {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .step-state-pill {
    font-size: var(--text-2xs);
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .step-dur {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    margin-left: auto;
  }

  .detail-toggle {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    background: transparent;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 6px;
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    cursor: pointer;
  }

  .detail-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .step-reason {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding-left: 18px;
  }

  .step-output {
    margin: 2px 0 0 18px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 140px;
    overflow-y: auto;
  }

  .step-output.is-error {
    color: var(--status-danger);
    border-color: var(--status-danger-border);
  }

  .truncate {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .mono {
    font-family: var(--font-mono);
  }

  @keyframes doctor-spin {
    to {
      transform: rotate(360deg);
    }
  }
</style>
