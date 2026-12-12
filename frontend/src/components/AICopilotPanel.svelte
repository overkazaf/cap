<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/copilot.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatCount, formatDuration, formatTime } from '../lib/format.js'
  import { parseMarkdownBlocks, parseInlineTokens } from '../lib/markdown.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import {
    activeAIProfile,
    isAIConfigured,
    AI_COPILOT_MAX_STEPS_UNLIMITED,
    AI_COPILOT_MAX_STEPS_PRESETS,
  } from '../lib/aiState.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { activeWorkspace } from '../lib/workspaceState.js'
  import { openBreakthroughForFlow } from '../lib/breakthroughState.js'
  import {
    activeTargetPlatform,
    pendingPlatformCopilotPrompt,
  } from '../lib/platformWorkflow.js'
  import {
    EVENT_AI_COPILOT,
    copilotSession,
    copilotRunning,
    copilotLiveStatus,
    copilotLiveToolSteps,
    copilotLiveRound,
    copilotLiveMaxSteps,
    copilotLiveThinking,
    copilotLiveTimeline,
    copilotLiveStartedAt,
    copilotLiveActiveTool,
    copilotMaxSteps,
    copilotShowThinking,
    copilotContextModule,
    copilotSelectedFlowId,
    copilotAppliedActionIds,
    normalizeCopilotModule,
    getModulePromptGroup,
    getQuickPromptsForModule,
    getModuleIcon,
    getActionIcon,
    buildActionKey,
    isSafeAutoApplyAction,
    setCopilotContextModule,
    setCopilotSelectedFlowId,
    setCopilotMaxSteps,
    setCopilotShowThinking,
    loadAICopilotSession,
    sendAICopilotMessage,
    nudgeAICopilot,
    cancelAICopilot,
    clearAICopilotSession,
    applyCopilotEvent,
    executeCopilotUIAction,
  } from '../lib/copilotState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'

  export let caseId = ''
  export let activeModule = ''
  export let compact = true
  export let onSwitchToSwarm = null
  export let onResumeSwarm = null
  export let onCheckFrida = null

  let destroyed = false
  let unsubCopilotEvent = null

  // Local UI state
  let inputText = ''
  let textareaEl = null
  let feedEl = null
  let liveThinkEl = null
  let confirmingClear = false
  let clearing = false
  let stopping = false
  let nudging = false
  let showQuickPromptsTray = false
  let showLoopPopover = false
  let customStepsDraft = ''
  let liveCompactView = false
  let liveStreamCollapsed = false
  let expandedLiveSteps = {}
  let expandedThinking = {}
  let expandedRawStepThinking = {}
  let expandedTools = {}
  let runningActions = {}

  // Live elapsed timer while Cipher is thinking
  let elapsedSeconds = 0
  let elapsedTimer = null

  // Smart sticky-bottom auto-scroll
  let autoFollow = true
  let hasUnread = false
  let programmaticScroll = false
  let lastScrollSig = ''
  let lastLoadedCaseId = '__init__'

  // Resolve active case & module reactively
  $: effectiveCaseId = String(caseId || $activeWorkspace?.case_id || $activeRECase?.id || '').trim()
  $: effectiveWorkspaceName = String(
    $activeWorkspace?.name || $activeRECase?.name || ''
  ).trim()
  $: effectiveModule = normalizeCopilotModule(activeModule || $copilotContextModule || 'flows')
  $: moduleIcon = getModuleIcon(effectiveModule)
  $: moduleLabel = $t(`copilot.modules.${effectiveModule}`)
  $: quickPrompts = getQuickPromptsForModule(effectiveModule)
  $: promptGroup = getModulePromptGroup(effectiveModule)
  $: composerPlaceholder = $copilotRunning
    ? $t('copilot.live.nudgePlaceholder')
    : resolvePlaceholder(effectiveModule, promptGroup, $t)

  $: messages = Array.isArray($copilotSession?.messages) ? $copilotSession.messages : []
  $: latestAssistantId = findLatestAssistantId(messages)
  $: totalTokens =
    (Number($copilotSession?.total_prompt_tokens) || 0) +
    (Number($copilotSession?.total_completion_tokens) || 0)
  $: hasMessages = messages.length > 0
  $: isUnlimitedBudget = $copilotMaxSteps === AI_COPILOT_MAX_STEPS_UNLIMITED
  $: isCustomLoopBudget =
    !isUnlimitedBudget && !AI_COPILOT_MAX_STEPS_PRESETS.includes($copilotMaxSteps)
  $: liveRoundLabel =
    $copilotLiveMaxSteps === AI_COPILOT_MAX_STEPS_UNLIMITED
      ? $t('copilot.live.roundUnlimited', { round: Math.max(1, $copilotLiveRound || 1) })
      : $t('copilot.live.roundFinite', {
          round: Math.max(1, $copilotLiveRound || 1),
          max: $copilotLiveMaxSteps || 16,
        })
  $: liveWhisper = resolveLiveWhisper($copilotLiveActiveTool, $copilotLiveStatus, $t)
  $: contextFocusChip = resolveContextFocusChip(effectiveModule, promptGroup, $t)

  // Live elapsed seconds ticker
  $: if ($copilotRunning) {
    startElapsedTicker()
  } else {
    stopElapsedTicker()
  }

  // Keep live streaming thought box pinned to bottom as chunks arrive
  $: if ($copilotRunning && $copilotShowThinking && $copilotLiveThinking && !liveStreamCollapsed && !liveCompactView) {
    void pinLiveThinkingBottom()
  }

  // Keep shared module store synced when parent passes activeModule
  $: if (activeModule) {
    const normalized = normalizeCopilotModule(activeModule)
    if (normalized !== $copilotContextModule) {
      setCopilotContextModule(normalized)
    }
  }

  // Consume pending platform stage prompt dispatched from PlatformPipelineCard ("Ask Cipher")
  let lastConsumedPlatformPromptTs = 0
  $: if (
    $pendingPlatformCopilotPrompt &&
    $pendingPlatformCopilotPrompt.ts &&
    $pendingPlatformCopilotPrompt.ts !== lastConsumedPlatformPromptTs
  ) {
    const pending = $pendingPlatformCopilotPrompt
    lastConsumedPlatformPromptTs = pending.ts
    pendingPlatformCopilotPrompt.set(null)
    if (pending.module) {
      setCopilotContextModule(pending.module)
    }
    if (pending.prompt) {
      if ($copilotRunning) {
        inputText = pending.prompt
        void tick().then(() => {
          resizeComposer()
          textareaEl?.focus?.()
        })
      } else {
        void submitPrompt(pending.prompt, {
          caseId: pending.caseId || effectiveCaseId,
          module: pending.module || effectiveModule,
          targetPlatform: pending.platformId || $activeTargetPlatform,
        })
      }
    }
  }

  // Load persisted session whenever active case changes
  $: if (effectiveCaseId !== lastLoadedCaseId) {
    const changed = lastLoadedCaseId !== '__init__'
    lastLoadedCaseId = effectiveCaseId
    if (changed) {
      confirmingClear = false
      expandedThinking = {}
      expandedRawStepThinking = {}
      expandedTools = {}
      expandedLiveSteps = {}
    }
    void loadAICopilotSession(effectiveCaseId)
  }

  // Auto-scroll signature tracks new messages, live status, round, thinking stream & live timeline
  $: scrollSig = [
    messages.length,
    messages.length > 0 ? messages[messages.length - 1]?.id || '' : '',
    $copilotRunning ? 1 : 0,
    $copilotLiveRound,
    $copilotLiveStatus || '',
    $copilotLiveToolSteps.length,
    $copilotLiveTimeline.length,
    $copilotLiveThinking ? Math.floor($copilotLiveThinking.length / 120) : 0,
  ].join('|')

  $: if (scrollSig !== lastScrollSig) {
    lastScrollSig = scrollSig
    if (autoFollow) {
      void scrollToBottom()
    } else if (hasMessages || $copilotRunning) {
      hasUnread = true
    }
  }

  function findLatestAssistantId(list) {
    if (!Array.isArray(list)) return ''
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i]?.role === 'assistant') return list[i].id || ''
    }
    return ''
  }

  function startElapsedTicker() {
    if (elapsedTimer) return
    const update = () => {
      const started = $copilotLiveStartedAt || Date.now()
      elapsedSeconds = Math.max(0, (Date.now() - started) / 1000)
    }
    update()
    elapsedTimer = setInterval(update, 200)
  }

  function stopElapsedTicker() {
    if (elapsedTimer) {
      clearInterval(elapsedTimer)
      elapsedTimer = null
    }
    elapsedSeconds = 0
  }

  async function pinLiveThinkingBottom() {
    await tick()
    if (liveThinkEl) {
      liveThinkEl.scrollTop = liveThinkEl.scrollHeight
    }
  }

  function resolveLiveWhisper(activeTool, statusText, tr) {
    switch (String(activeTool || '').trim()) {
      case 'flows_search':
        return tr('copilot.live.whisperScanningFlows')
      case 'flow_detail':
        return tr('copilot.live.whisperFlowDetail')
      case 'swarm_inspect':
        return tr('copilot.live.whisperSwarm')
      case 'frida_env_check':
        return tr('copilot.live.whisperFrida')
      case 'probe_capture':
        return tr('copilot.live.whisperCapture')
      case 'list_workspace_files':
      case 'read_workspace_file':
        return tr('copilot.live.whisperWorkspace')
      case 'read_case_notes':
        return tr('copilot.live.whisperNotes')
      case 'gateway_status':
        return tr('copilot.live.whisperGateway')
      default:
        return statusText || tr('copilot.live.whisperThinking')
    }
  }

  function resolveContextFocusChip(mod, group, tr) {
    if (mod === 'capture') {
      return {
        label: tr('copilot.live.quickFocusCapture'),
        prompt: tr('copilot.live.quickFocusCapturePrompt'),
      }
    }
    if (mod === 'flows' || group === 'flows') {
      return {
        label: tr('copilot.live.quickFocusFlows'),
        prompt: tr('copilot.live.quickFocusFlowsPrompt'),
      }
    }
    if (group === 'reverse') {
      return {
        label: tr('copilot.live.quickFocusReverse'),
        prompt: tr('copilot.live.quickFocusReversePrompt'),
      }
    }
    return {
      label: tr('copilot.live.quickFocusDefault'),
      prompt: tr('copilot.live.quickFocusDefaultPrompt'),
    }
  }

  function resolvePlaceholder(mod, group, tr) {
    if (mod === 'flows') return tr('copilot.composer.placeholders.flows')
    if (mod === 'capture') return tr('copilot.composer.placeholders.capture')
    if (group === 'reverse') return tr('copilot.composer.placeholders.reverse')
    if (group === 'publish') return tr('copilot.composer.placeholders.publish')
    return tr('copilot.composer.placeholders.default')
  }

  function getActionCallbacks() {
    return {
      caseId: effectiveCaseId,
      onSwitchToSwarm,
      onResumeSwarm,
      onCheckFrida,
    }
  }

  function handleCopilotEvent(ev) {
    if (destroyed) return
    applyCopilotEvent(ev, getActionCallbacks())
  }

  onMount(() => {
    const rt = typeof window !== 'undefined' ? window?.runtime : null
    if (rt?.EventsOn) {
      unsubCopilotEvent = rt.EventsOn(EVENT_AI_COPILOT, handleCopilotEvent)
    }
  })

  onDestroy(() => {
    destroyed = true
    stopElapsedTicker()
    if (typeof unsubCopilotEvent === 'function') {
      try {
        unsubCopilotEvent()
      } catch (_) {}
      unsubCopilotEvent = null
    }
  })

  async function scrollToBottom() {
    await tick()
    if (!feedEl) return
    programmaticScroll = true
    feedEl.scrollTop = feedEl.scrollHeight
    hasUnread = false
    requestAnimationFrame(() => {
      programmaticScroll = false
    })
  }

  function handleFeedScroll() {
    if (!feedEl || programmaticScroll) return
    const distance = feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight
    const nearBottom = distance < 48
    autoFollow = nearBottom
    if (nearBottom) {
      hasUnread = false
    }
  }

  function resizeComposer() {
    if (!textareaEl) return
    textareaEl.style.height = 'auto'
    const nextHeight = Math.min(132, Math.max(36, textareaEl.scrollHeight))
    textareaEl.style.height = `${nextHeight}px`
  }

  async function submitPrompt(rawText, opts = null) {
    const clean = String(rawText ?? inputText).trim()
    if (!clean) return

    // While Cipher is thinking, composer acts as a live mid-run steering nudge!
    if ($copilotRunning) {
      await sendNudgeNote(clean, rawText === undefined)
      return
    }

    if (rawText === undefined) {
      inputText = ''
      await tick()
      resizeComposer()
    }
    showQuickPromptsTray = false
    showLoopPopover = false
    confirmingClear = false
    expandedLiveSteps = {}
    autoFollow = true

    try {
      await sendAICopilotMessage(
        {
          case_id: opts?.caseId || effectiveCaseId,
          module: opts?.module || effectiveModule,
          target_platform: opts?.targetPlatform || $activeTargetPlatform,
          message: clean,
          selected_flow_id: $copilotSelectedFlowId,
          max_steps: $copilotMaxSteps,
        },
        getActionCallbacks()
      )
    } catch (err) {
      const msg = err?.message || String(err)
      toast.error(translate('copilot.toast.sendFailed', { error: msg }))
    }
  }

  async function sendNudgeNote(noteText, clearInput = false) {
    const clean = String(noteText || '').trim()
    if (!clean || !$copilotRunning || nudging) return
    nudging = true
    if (clearInput) {
      inputText = ''
      await tick()
      resizeComposer()
    }
    try {
      const ok = await nudgeAICopilot(effectiveCaseId, clean)
      if (ok) {
        toast.info(translate('copilot.toast.nudgeSent'))
      } else {
        toast.warning(translate('copilot.toast.nudgeFailed'))
      }
    } finally {
      nudging = false
    }
  }

  async function handleSelectLoopPreset(val) {
    customStepsDraft = ''
    await setCopilotMaxSteps(val)
    toast.success(translate('copilot.toast.loopSaved'))
  }

  async function handleApplyCustomLoopSteps() {
    const parsed = parseInt(String(customStepsDraft).trim(), 10)
    if (!Number.isFinite(parsed) || parsed < 1) return
    const clamped = Math.min(200, Math.max(1, parsed))
    customStepsDraft = String(clamped)
    await setCopilotMaxSteps(clamped)
    toast.success(translate('copilot.toast.loopSaved'))
  }

  function handleComposerKeydown(e) {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault()
      void submitPrompt()
    }
  }

  async function handleStop() {
    if (stopping || !$copilotRunning) return
    stopping = true
    try {
      const ok = await cancelAICopilot(effectiveCaseId)
      if (!destroyed) {
        if (ok) {
          toast.info(translate('copilot.toast.cancelled'))
        } else {
          toast.warning(translate('copilot.toast.cancelFailed'))
        }
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('copilot.toast.actionFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) stopping = false
    }
  }

  async function handleConfirmClear() {
    if (clearing) return
    clearing = true
    try {
      await clearAICopilotSession(effectiveCaseId)
      confirmingClear = false
      expandedThinking = {}
      expandedRawStepThinking = {}
      expandedTools = {}
      expandedLiveSteps = {}
      toast.success(translate('copilot.toast.cleared'))
    } catch (err) {
      toast.error(translate('copilot.toast.clearFailed', { error: err?.message || err }))
    } finally {
      clearing = false
    }
  }

  function isMessageReasoningExpanded(msgId) {
    if (Object.prototype.hasOwnProperty.call(expandedThinking, msgId)) {
      return Boolean(expandedThinking[msgId])
    }
    return Boolean($copilotShowThinking && msgId && msgId === latestAssistantId)
  }

  function toggleThinking(msgId) {
    const currentlyOpen = isMessageReasoningExpanded(msgId)
    expandedThinking = {
      ...expandedThinking,
      [msgId]: !currentlyOpen,
    }
  }

  function toggleRawStepThinking(key) {
    expandedRawStepThinking = {
      ...expandedRawStepThinking,
      [key]: !expandedRawStepThinking[key],
    }
  }

  function toggleLiveStep(stepId) {
    expandedLiveSteps = {
      ...expandedLiveSteps,
      [stepId]: !expandedLiveSteps[stepId],
    }
  }

  function toggleToolStep(msgId, idx) {
    const key = `${msgId}::${idx}`
    expandedTools = {
      ...expandedTools,
      [key]: !expandedTools[key],
    }
  }

  async function handleRunAction(msgId, action, idx) {
    const key = buildActionKey(msgId, action, idx)
    if (runningActions[key]) return
    runningActions = { ...runningActions, [key]: true }
    try {
      await executeCopilotUIAction(action, {
        ...getActionCallbacks(),
        actionKey: key,
      })
    } finally {
      const next = { ...runningActions }
      delete next[key]
      runningActions = next
    }
  }

  function formatAutoAppliedLabel(action) {
    if (action.kind === 'select_flow') {
      return $t('copilot.actions.autoAppliedSelectFlow')
    }
    const flowIds = Array.isArray(action.params?.flow_ids) ? action.params.flow_ids : []
    if (flowIds.length > 0) {
      return $t('copilot.actions.autoAppliedFlowsCount', { count: flowIds.length })
    }
    return $t('copilot.actions.autoAppliedFlows')
  }

  function toolStatusIcon(status) {
    if (status === 'error') return 'alert-circle'
    if (status === 'done') return 'check'
    return 'activity'
  }
</script>

<section class="copilot-panel" class:compact aria-label={$t('copilot.title')}>
  <!-- Top Contextual Strip -->
  <header class="context-strip">
    <div class="context-pills">
      <span class="ctx-pill module-pill" title="{$t('copilot.header.modulePrefix')}{moduleLabel}">
        <Icon name={moduleIcon} size={12} />
        <span class="ctx-prefix">{$t('copilot.header.modulePrefix')}</span>
        <span class="ctx-strong">{moduleLabel}</span>
      </span>

      <span class="ctx-pill workspace-pill truncate" title={effectiveWorkspaceName || $t('copilot.header.workspaceFallback')}>
        <Icon name="folder" size={11} />
        <span class="truncate">{effectiveWorkspaceName || $t('copilot.header.workspaceFallback')}</span>
      </span>

      {#if totalTokens > 0}
        <span class="ctx-pill token-pill mono tabular-nums">
          {$t('copilot.header.tokensMeta', { total: formatCount(totalTokens) })}
        </span>
      {/if}

      <span class="ctx-pill mode-pill" class:ai-ready={$isAIConfigured}>
        <span class="mode-dot" aria-hidden="true"></span>
        <span>
          {$isAIConfigured
            ? ($activeAIProfile?.model
                ? $t('copilot.header.aiReadyModel', { model: $activeAIProfile.model })
                : $t('copilot.header.aiReady'))
            : $t('copilot.header.offlineMode')}
        </span>
      </span>
    </div>

    <div class="context-actions">
      {#if hasMessages}
        {#if confirmingClear}
          <div class="clear-confirm-group">
            <Button
              variant="danger"
              size="xs"
              loading={clearing}
              on:click={handleConfirmClear}
            >
              {clearing ? $t('copilot.header.clearing') : $t('copilot.header.clearConfirm')}
            </Button>
            <Button
              variant="ghost"
              size="xs"
              disabled={clearing}
              on:click={() => (confirmingClear = false)}
            >
              {$t('copilot.header.clearCancel')}
            </Button>
          </div>
        {:else}
          <Button
            variant="ghost"
            size="xs"
            icon="trash"
            disabled={$copilotRunning}
            title={$t('copilot.header.clear')}
            on:click={() => (confirmingClear = true)}
          >
            {$t('copilot.header.clear')}
          </Button>
        {/if}
      {/if}
    </div>
  </header>

  <!-- Multi-Turn Conversational Feed -->
  <div class="feed-wrap">
    <div
      class="feed-scroll"
      bind:this={feedEl}
      on:scroll={handleFeedScroll}
      role="log"
      aria-live="polite"
    >
      {#if !hasMessages && !$copilotRunning}
        <!-- Calm Welcoming Empty State with Contextual Quick-Prompt Chips -->
        <div class="empty-state">
          <div class="empty-medallion" aria-hidden="true">
            <Icon name="sparkles" size={18} />
          </div>
          <h3 class="empty-title">{$t('copilot.empty.title')}</h3>
          <p class="empty-subtitle">{$t('copilot.empty.subtitle')}</p>

          <div class="prompts-section">
            <div class="prompts-heading">
              {$t('copilot.empty.promptsHeading', { module: moduleLabel })}
            </div>
            <div class="prompts-list">
              {#each quickPrompts as prompt (prompt.id)}
                {@const promptText = $t(prompt.labelKey)}
                <button
                  type="button"
                  class="prompt-card"
                  disabled={$copilotRunning}
                  on:click={() => submitPrompt(promptText)}
                >
                  <span class="prompt-icon">
                    <Icon name={prompt.icon} size={13} />
                  </span>
                  <span class="prompt-text">{promptText}</span>
                  <span class="prompt-arrow" aria-hidden="true">
                    <Icon name="arrow-right" size={12} />
                  </span>
                </button>
              {/each}
            </div>
          </div>
        </div>
      {:else}
        <div class="messages-list">
          {#each messages as msg, msgIdx (msg.id || msgIdx)}
            {#if msg.role === 'user'}
              <!-- User Message Bubble -->
              <article class="msg-row user-row">
                <div class="user-bubble">
                  <div class="user-meta">
                    {#if msg.module}
                      {@const msgMod = normalizeCopilotModule(msg.module)}
                      <span class="msg-mod-tag">
                        <Icon name={getModuleIcon(msgMod)} size={10} />
                        <span>{$t(`copilot.modules.${msgMod}`)}</span>
                      </span>
                    {/if}
                    {#if msg.timestamp}
                      <span class="msg-time mono tabular-nums">{formatTime(msg.timestamp)}</span>
                    {/if}
                  </div>
                  <p class="user-text">{maskPathsInText(msg.content, $privacyConfig)}</p>
                </div>
              </article>
            {:else}
              <!-- Assistant Readable Card -->
              {@const contentBlocks = parseMarkdownBlocks(maskPathsInText(msg.content, $privacyConfig))}
              {@const hasReasoningSteps = Array.isArray(msg.reasoning_steps) && msg.reasoning_steps.length > 0}
              {@const hasReasoning = hasReasoningSteps || Boolean(msg.thinking)}
              {@const isThinkingOpen =
                Object.prototype.hasOwnProperty.call(expandedThinking, msg.id)
                  ? Boolean(expandedThinking[msg.id])
                  : Boolean($copilotShowThinking && msg.id && msg.id === latestAssistantId)}
              <article class="msg-row assistant-row">
                <div class="assistant-card">
                  <header class="assistant-head">
                    <div class="assistant-id">
                      <span class="assistant-avatar" aria-hidden="true">
                        <Icon name="sparkles" size={12} />
                      </span>
                      <span class="assistant-name">{$t('copilot.message.assistantLabel')}</span>
                      {#if msg.fallback}
                        <span class="meta-tag warn-tag">{$t('copilot.message.fallbackBadge')}</span>
                      {:else if msg.model}
                        <span class="meta-tag mono">{msg.model}</span>
                      {/if}
                      {#if msg.latency_ms > 0}
                        <span class="meta-dim mono tabular-nums">{formatDuration(msg.latency_ms)}</span>
                      {/if}
                    </div>
                    <div class="assistant-head-actions">
                      {#if msg.timestamp}
                        <span class="msg-time mono tabular-nums">{formatTime(msg.timestamp)}</span>
                      {/if}
                      <button
                        type="button"
                        class="icon-ghost-btn"
                        title={$t('copilot.message.copy')}
                        aria-label={$t('copilot.message.copy')}
                        on:click={() => copyToClipboard(msg.content, translate('copilot.message.copied'))}
                      >
                        <Icon name="copy" size={12} />
                      </button>
                    </div>
                  </header>

                  <!-- Structured Reasoning Summary / Collapsible Thinking -->
                  {#if hasReasoning}
                    <div class="thinking-block" class:open={isThinkingOpen}>
                      <button
                        type="button"
                        class="thinking-toggle"
                        aria-expanded={isThinkingOpen}
                        on:click={() => toggleThinking(msg.id)}
                      >
                        <Icon name={isThinkingOpen ? 'chevron-down' : 'chevron-right'} size={12} />
                        <Icon name="sparkles" size={11} />
                        <span>
                          {#if hasReasoningSteps}
                            {$t('copilot.message.reasoningSummary', { count: msg.reasoning_steps.length })}
                          {:else}
                            {isThinkingOpen
                              ? $t('copilot.message.thinkingHide')
                              : $t('copilot.message.thinkingToggle')}
                          {/if}
                        </span>
                      </button>

                      {#if isThinkingOpen}
                        {#if hasReasoningSteps}
                          <div class="reasoning-trace-box">
                            {#each msg.reasoning_steps as rStep, rIdx (`${msg.id}_rs_${rIdx}`)}
                              {@const rawKey = `${msg.id}_rs_raw_${rIdx}`}
                              <div class="reasoning-trace-item">
                                <span class="round-pill mono tabular-nums">
                                  {$t('copilot.message.roundTag', { round: rStep.round || rIdx + 1 })}
                                </span>
                                <div class="reasoning-trace-main">
                                  {#if rStep.thought}
                                    <div class="reasoning-thought-line">
                                      {maskPathsInText(rStep.thought, $privacyConfig)}
                                    </div>
                                  {/if}
                                  {#if rStep.tool}
                                    <div class="reasoning-tool-line">
                                      <span class="reasoning-tool-badge st-{rStep.status || 'done'}">
                                        <Icon name={toolStatusIcon(rStep.status || 'done')} size={10} />
                                        <span class="mono">{rStep.tool}</span>
                                      </span>
                                      {#if rStep.args_summary}
                                        <span class="reasoning-args mono truncate" title={maskPathsInText(rStep.args_summary, $privacyConfig)}>
                                          {maskPathsInText(rStep.args_summary, $privacyConfig)}
                                        </span>
                                      {/if}
                                      {#if rStep.duration_ms > 0}
                                        <span class="tool-dur mono tabular-nums">{formatDuration(rStep.duration_ms)}</span>
                                      {/if}
                                    </div>
                                    {#if rStep.result_summary}
                                      <div class="reasoning-result-line">
                                        {maskPathsInText(rStep.result_summary, $privacyConfig)}
                                      </div>
                                    {/if}
                                  {/if}
                                  {#if rStep.thinking}
                                    <button
                                      type="button"
                                      class="raw-think-toggle"
                                      on:click={() => toggleRawStepThinking(rawKey)}
                                    >
                                      <Icon name={expandedRawStepThinking[rawKey] ? 'chevron-down' : 'chevron-right'} size={10} />
                                      <span>{$t('copilot.message.rawThinkingToggle')}</span>
                                    </button>
                                    {#if expandedRawStepThinking[rawKey]}
                                      <div class="raw-think-body mono">{maskPathsInText(rStep.thinking, $privacyConfig)}</div>
                                    {/if}
                                  {/if}
                                </div>
                              </div>
                            {/each}
                          </div>
                        {:else if msg.thinking}
                          <div class="thinking-body">{maskPathsInText(msg.thinking, $privacyConfig)}</div>
                        {/if}
                      {/if}
                    </div>
                  {/if}

                  <!-- Compact Live Tool Query Chips -->
                  {#if msg.tool_steps && msg.tool_steps.length > 0}
                    <div class="tool-chips-block">
                      <div class="tool-chips-row">
                        {#each msg.tool_steps as step, sIdx (`${msg.id}_tool_${sIdx}`)}
                          {@const tKey = `${msg.id}::${sIdx}`}
                          {@const isExpanded = Boolean(expandedTools[tKey])}
                          <button
                            type="button"
                            class="tool-chip st-{step.status}"
                            class:expanded={isExpanded}
                            aria-expanded={isExpanded}
                            title={maskPathsInText(step.summary || step.tool, $privacyConfig)}
                            on:click={() => toggleToolStep(msg.id, sIdx)}
                          >
                            <Icon name={toolStatusIcon(step.status)} size={11} />
                            <span class="mono">{step.tool}</span>
                            {#if step.duration_ms > 0}
                              <span class="tool-dur mono tabular-nums">{formatDuration(step.duration_ms)}</span>
                            {/if}
                            <Icon name={isExpanded ? 'chevron-down' : 'chevron-right'} size={10} />
                          </button>
                        {/each}
                      </div>

                      {#each msg.tool_steps as step, sIdx (`${msg.id}_tooldetail_${sIdx}`)}
                        {@const tKey = `${msg.id}::${sIdx}`}
                        {#if expandedTools[tKey]}
                          <div class="tool-detail-box">
                            <div class="tool-detail-head">
                              <span class="mono tool-detail-name">{step.tool}</span>
                              {#if step.summary}
                                <span class="tool-detail-summary">{maskPathsInText(step.summary, $privacyConfig)}</span>
                              {/if}
                            </div>
                            {#if step.output}
                              <pre class="tool-detail-output mono">{maskPathsInText(step.output, $privacyConfig)}</pre>
                            {:else if !step.summary}
                              <p class="tool-detail-empty">{$t('copilot.message.toolNoOutput')}</p>
                            {/if}
                          </div>
                        {/if}
                      {/each}
                    </div>
                  {/if}

                  <!-- Clean Declarative Content Body (pure Svelte nodes, zero raw HTML) -->
                  {#if contentBlocks.length > 0}
                    <div class="reply-body">
                      {#each contentBlocks as block, bIdx (`${msg.id}_${block.id || bIdx}`)}
                        {#if block.type === 'heading'}
                          <div class="md-heading lvl-{block.level}">
                            {#each parseInlineTokens(block.text) as tok, tokIdx (tokIdx)}
                              {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                            {/each}
                          </div>
                        {:else if block.type === 'table'}
                          <div class="md-table-wrap">
                            <table class="md-table">
                              <thead>
                                <tr>
                                  {#each block.headers as header, ci (ci)}
                                    <th style="text-align: {block.alignments[ci] || 'left'}">
                                      {#each parseInlineTokens(header) as tok, tokIdx (tokIdx)}
                                        {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                                      {/each}
                                    </th>
                                  {/each}
                                </tr>
                              </thead>
                              <tbody>
                                {#each block.rows as row, ri (ri)}
                                  <tr>
                                    {#each row as cell, ci (ci)}
                                      <td style="text-align: {block.alignments[ci] || 'left'}">
                                        {#each parseInlineTokens(cell) as tok, tokIdx (tokIdx)}
                                          {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                                        {/each}
                                      </td>
                                    {/each}
                                  </tr>
                                {/each}
                              </tbody>
                            </table>
                          </div>
                        {:else if block.type === 'code' || block.type === 'mermaid'}
                          <div class="code-block">
                            <div class="code-block-head">
                              <span class="code-lang mono">
                                {block.type === 'mermaid' ? 'mermaid' : block.lang || 'text'}
                              </span>
                              <button
                                type="button"
                                class="icon-ghost-btn"
                                title={$t('copilot.message.copyCode')}
                                aria-label={$t('copilot.message.copyCode')}
                                on:click={() => copyToClipboard(block.code, translate('copilot.message.copiedCode'))}
                              >
                                <Icon name="copy" size={11} />
                              </button>
                            </div>
                            <pre class="code-pre mono">{block.code}</pre>
                          </div>
                        {:else if block.type === 'blockquote'}
                          <blockquote class="md-blockquote">
                            {#each block.paragraphs as para, pIdx (pIdx)}
                              <p class="md-blockquote-p">
                                {#each parseInlineTokens(para) as tok, tokIdx (tokIdx)}
                                  {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                                {/each}
                              </p>
                            {/each}
                          </blockquote>
                        {:else if block.type === 'hr'}
                          <hr class="md-hr" />
                        {:else if block.type === 'list'}
                          {#if block.ordered}
                            <ol class="md-list ordered">
                              {#each block.items as item, liIdx (liIdx)}
                                <li>
                                  {#each parseInlineTokens(item) as tok, tokIdx (tokIdx)}
                                    {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                                  {/each}
                                </li>
                              {/each}
                            </ol>
                          {:else}
                            <ul class="md-list">
                              {#each block.items as item, liIdx (liIdx)}
                                <li>
                                  {#each parseInlineTokens(item) as tok, tokIdx (tokIdx)}
                                    {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                                  {/each}
                                </li>
                              {/each}
                            </ul>
                          {/if}
                        {:else}
                          <p class="md-para">
                            {#each (block.lines || [block.text]) as line, lIdx (lIdx)}
                              {#if lIdx > 0}<br />{/if}
                              {#each parseInlineTokens(line) as tok, tokIdx (tokIdx)}
                                {#if tok.type === 'code'}<code class="inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'strike'}<del class="md-strike">{tok.text}</del>{:else if tok.type === 'link'}<a class="md-link" href={tok.href} target="_blank" rel="noopener noreferrer">{tok.text}</a>{:else}{tok.text}{/if}
                              {/each}
                            {/each}
                          </p>
                        {/if}
                      {/each}
                    </div>
                  {/if}

                  <!-- Inline Executable Action Bar -->
                  {#if msg.actions && msg.actions.length > 0}
                    <div class="actions-bar">
                      {#each msg.actions as action, aIdx (`${msg.id}_act_${action.id || aIdx}`)}
                        {@const aKey = buildActionKey(msg.id, action, aIdx)}
                        {@const isApplied = Boolean($copilotAppliedActionIds[aKey])}
                        {@const isRunning = Boolean(runningActions[aKey])}
                        {@const isAutoSafeView = isSafeAutoApplyAction(action)}

                        {#if isAutoSafeView && isApplied}
                          <div class="auto-applied-pill" title={action.description || action.label}>
                            <span class="auto-applied-status">
                              <Icon name="check-circle" size={13} />
                              <span>{formatAutoAppliedLabel(action)}</span>
                            </span>
                            <button
                              type="button"
                              class="auto-applied-view-btn"
                              disabled={isRunning}
                              on:click={() => handleRunAction(msg.id, action, aIdx)}
                            >
                              <span>{$t('copilot.actions.viewInFlows')}</span>
                              <Icon name="arrow-right" size={11} />
                            </button>
                            {#if action.kind === 'select_flow' && action.params?.flow_id}
                              <button
                                type="button"
                                class="auto-applied-bt-btn"
                                title={$t('copilot.actions.breakthroughDissectTitle')}
                                on:click={() => openBreakthroughForFlow(action.params.flow_id)}
                              >
                                <Icon name="target" size={11} />
                                <span>{$t('copilot.actions.breakthroughDissect')}</span>
                              </button>
                            {/if}
                          </div>
                        {:else}
                          <button
                            type="button"
                            class="action-cta"
                            class:applied={isApplied}
                            disabled={isRunning}
                            title={action.description || action.label}
                            on:click={() => handleRunAction(msg.id, action, aIdx)}
                          >
                            <Icon name={isApplied ? 'check' : getActionIcon(action.kind)} size={12} />
                            <span>{action.label}</span>
                            {#if isRunning}
                              <span class="action-state">{$t('copilot.actions.runningBadge')}</span>
                            {:else if isApplied}
                              <span class="action-state">{$t('copilot.actions.appliedBadge')}</span>
                            {/if}
                          </button>
                        {/if}
                      {/each}
                    </div>
                  {/if}

                  <!-- Follow-Up Suggestion Chips + Subtle Continue Deeper Pill -->
                  {#if (msg.next_suggestions && msg.next_suggestions.length > 0) || (msg.id === latestAssistantId && !$copilotRunning)}
                    <div class="suggestions-bar">
                      {#if msg.next_suggestions && msg.next_suggestions.length > 0}
                        <span class="suggestions-label">{$t('copilot.message.nextSuggestionsTitle')}</span>
                      {/if}
                      <div class="suggestions-row">
                        {#if msg.next_suggestions && msg.next_suggestions.length > 0}
                          {#each msg.next_suggestions as suggestion, sugIdx (`${msg.id}_sug_${sugIdx}`)}
                            <button
                              type="button"
                              class="suggestion-chip"
                              disabled={$copilotRunning}
                              on:click={() => submitPrompt(suggestion)}
                            >
                              <span>{suggestion}</span>
                              <Icon name="arrow-right" size={11} />
                            </button>
                          {/each}
                        {/if}
                        {#if msg.id === latestAssistantId && !$copilotRunning}
                          <button
                            type="button"
                            class="suggestion-chip continue-deeper-chip"
                            disabled={$copilotRunning}
                            on:click={() => submitPrompt($t('copilot.message.continueDeeperPrompt'))}
                          >
                            <Icon name="sparkles" size={11} />
                            <span>{$t('copilot.message.continueDeeper')}</span>
                            <Icon name="arrow-right" size={11} />
                          </button>
                        {/if}
                      </div>
                    </div>
                  {/if}
                </div>
              </article>
            {/if}
          {/each}

          <!-- Warm Interactive Cipher Live Reasoning Card -->
          {#if $copilotRunning}
            <article class="msg-row assistant-row">
              <div class="live-card" class:compact-live={liveCompactView} role="status" aria-live="polite">
                <div class="live-top">
                  <div class="live-indicator">
                    <span class="cipher-emblem" aria-hidden="true">
                      <Icon name="sparkles" size={12} />
                    </span>
                    <span class="live-round-badge mono tabular-nums" class:unlimited={$copilotLiveMaxSteps === AI_COPILOT_MAX_STEPS_UNLIMITED}>
                      {liveRoundLabel}
                    </span>
                    <span class="live-elapsed mono tabular-nums">
                      <Icon name="clock" size={10} />
                      <span>{elapsedSeconds.toFixed(1)}s</span>
                    </span>
                  </div>

                  <div class="live-head-controls">
                    <button
                      type="button"
                      class="live-mode-btn"
                      title={liveCompactView ? $t('copilot.live.viewDetailed') : $t('copilot.live.viewCompact')}
                      on:click={() => (liveCompactView = !liveCompactView)}
                    >
                      <Icon name={liveCompactView ? 'chevron-down' : 'chevron-up'} size={11} />
                      <span>{liveCompactView ? $t('copilot.live.viewDetailed') : $t('copilot.live.viewCompact')}</span>
                    </button>
                    <Button
                      variant="subtle"
                      size="xs"
                      icon="square"
                      loading={stopping}
                      on:click={handleStop}
                    >
                      {stopping ? $t('copilot.live.stopping') : $t('copilot.live.stop')}
                    </Button>
                  </div>
                </div>

                <!-- Warm Companion Context-Aware Status Whisper -->
                <div class="live-whisper-row">
                  <span class="live-pulse-dot" aria-hidden="true"></span>
                  <span class="live-status-text">
                    {maskPathsInText(liveWhisper, $privacyConfig)}
                  </span>
                </div>

                {#if !liveCompactView}
                  <!-- Live Step-by-Step Interactive Reasoning Timeline -->
                  {#if $copilotLiveTimeline.length > 0}
                    <div class="live-timeline">
                      {#each $copilotLiveTimeline as entry (entry.id)}
                        {#if entry.kind === 'nudge'}
                          <div class="live-nudge-pill" class:acked={entry.acknowledged}>
                            <span class="nudge-badge">
                              <Icon name="send" size={10} />
                              <span>{$t('copilot.live.nudgeBadge')}</span>
                            </span>
                            <span class="nudge-text">{maskPathsInText(entry.note, $privacyConfig)}</span>
                            {#if entry.acknowledged}
                              <span class="nudge-ack-icon" title={entry.ackMessage || ''}>
                                <Icon name="check" size={10} />
                              </span>
                            {/if}
                          </div>
                        {:else}
                          {@const stepExpanded = Boolean(expandedLiveSteps[entry.id])}
                          <div class="live-step-item st-{entry.status}">
                            <div class="live-step-head">
                              <span class="round-pill mono tabular-nums">
                                {$t('copilot.message.roundTag', { round: entry.round || 1 })}
                              </span>
                              <div class="live-step-content">
                                {#if entry.thought}
                                  <div class="live-step-thought">
                                    {maskPathsInText(entry.thought, $privacyConfig)}
                                  </div>
                                {/if}
                                {#if entry.tool}
                                  <div class="live-step-tool-bar">
                                    <button
                                      type="button"
                                      class="live-tool-btn st-{entry.status}"
                                      aria-expanded={stepExpanded}
                                      on:click={() => toggleLiveStep(entry.id)}
                                    >
                                      {#if entry.status === 'running'}
                                        <span class="mini-spinner" aria-hidden="true"></span>
                                      {:else}
                                        <Icon name={toolStatusIcon(entry.status)} size={10} />
                                      {/if}
                                      <span class="mono live-tool-name">{entry.tool}</span>
                                      {#if entry.argsSummary}
                                        <span class="live-tool-args mono truncate">
                                          {maskPathsInText(entry.argsSummary, $privacyConfig)}
                                        </span>
                                      {/if}
                                      {#if entry.durationMs > 0}
                                        <span class="tool-dur mono tabular-nums">{formatDuration(entry.durationMs)}</span>
                                      {/if}
                                      {#if entry.output || entry.summary}
                                        <Icon name={stepExpanded ? 'chevron-down' : 'chevron-right'} size={10} />
                                      {/if}
                                    </button>

                                    {#if entry.status === 'done'}
                                      <button
                                        type="button"
                                        class="focus-step-btn"
                                        disabled={nudging}
                                        title={$t('copilot.live.nudgeFocusStep')}
                                        on:click={() =>
                                          sendNudgeNote(
                                            translate('copilot.live.nudgeFocusPrompt', {
                                              tool: entry.tool,
                                              hint: entry.argsSummary || entry.summary || entry.tool,
                                            })
                                          )}
                                      >
                                        <Icon name="pin" size={10} />
                                        <span>{$t('copilot.live.nudgeFocusStep')}</span>
                                      </button>
                                    {/if}
                                  </div>

                                  {#if stepExpanded && (entry.summary || entry.output)}
                                    <div class="live-step-detail">
                                      {#if entry.summary}
                                        <div class="live-step-summary">
                                          {maskPathsInText(entry.summary, $privacyConfig)}
                                        </div>
                                      {/if}
                                      {#if entry.output}
                                        <pre class="live-step-output mono">{maskPathsInText(entry.output, $privacyConfig)}</pre>
                                      {/if}
                                    </div>
                                  {/if}
                                {/if}
                              </div>
                            </div>
                          </div>
                        {/if}
                      {/each}
                    </div>
                  {:else if $copilotLiveToolSteps.length > 0}
                    <div class="live-tools-row">
                      {#each $copilotLiveToolSteps as lStep, lsIdx (`live_tool_${lsIdx}_${lStep.tool}`)}
                        <span class="live-tool-pill st-{lStep.status}">
                          {#if lStep.status === 'running'}
                            <span class="mini-spinner" aria-hidden="true"></span>
                          {:else}
                            <Icon name={toolStatusIcon(lStep.status)} size={11} />
                          {/if}
                          <span class="mono">{lStep.tool}</span>
                          {#if lStep.duration_ms > 0}
                            <span class="tool-dur mono tabular-nums">{formatDuration(lStep.duration_ms)}</span>
                          {/if}
                        </span>
                      {/each}
                    </div>
                  {/if}

                  <!-- Live Streaming Model Reasoning Box -->
                  {#if $copilotShowThinking && $copilotLiveThinking}
                    <div class="live-stream-box">
                      <div class="live-stream-head">
                        <span class="live-stream-title">
                          <Icon name="sparkles" size={11} />
                          <span>{$t('copilot.live.streamTitle')}</span>
                          <span class="live-stream-count mono tabular-nums">{$copilotLiveThinking.length}</span>
                        </span>
                        <button
                          type="button"
                          class="live-stream-toggle"
                          on:click={() => (liveStreamCollapsed = !liveStreamCollapsed)}
                        >
                          {liveStreamCollapsed ? $t('copilot.live.streamExpand') : $t('copilot.live.streamCollapse')}
                        </button>
                      </div>
                      {#if !liveStreamCollapsed}
                        <pre class="live-stream-body mono" bind:this={liveThinkEl}>{maskPathsInText($copilotLiveThinking, $privacyConfig)}</pre>
                      {/if}
                    </div>
                  {/if}
                {/if}

                <!-- 1-Click Interactive Quick-Nudge Chips -->
                <div class="quick-nudge-row">
                  <button
                    type="button"
                    class="quick-nudge-chip wrapup"
                    disabled={nudging}
                    on:click={() => sendNudgeNote($t('copilot.live.quickWrapUpPrompt'))}
                  >
                    <Icon name="zap" size={11} />
                    <span>{$t('copilot.live.quickWrapUp')}</span>
                  </button>
                  <button
                    type="button"
                    class="quick-nudge-chip"
                    disabled={nudging}
                    on:click={() => sendNudgeNote(contextFocusChip.prompt)}
                  >
                    <Icon name="target" size={11} />
                    <span>{contextFocusChip.label}</span>
                  </button>
                  <button
                    type="button"
                    class="quick-nudge-chip"
                    disabled={nudging}
                    on:click={() => sendNudgeNote($t('copilot.live.quickDigDeeperPrompt'))}
                  >
                    <Icon name="search" size={11} />
                    <span>{$t('copilot.live.quickDigDeeper')}</span>
                  </button>
                </div>
              </div>
            </article>
          {/if}
        </div>
      {/if}
    </div>

    {#if !autoFollow && hasUnread}
      <button type="button" class="jump-latest-btn" on:click={scrollToBottom}>
        <Icon name="arrow-down" size={12} />
        <span>{$t('copilot.live.jumpLatest')}</span>
      </button>
    {/if}
  </div>

  <!-- Docked Bottom Composer -->
  <footer class="composer-dock">
    {#if showLoopPopover}
      <div class="loop-popover">
        <div class="loop-popover-head">
          <span class="loop-popover-title">
            <Icon name="repeat" size={11} />
            <span>{$t('copilot.loop.title')}</span>
          </span>
          <button
            type="button"
            class="icon-ghost-btn"
            aria-label="Close"
            on:click={() => (showLoopPopover = false)}
          >
            <Icon name="x" size={11} />
          </button>
        </div>

        <div class="loop-presets-row">
          {#each AI_COPILOT_MAX_STEPS_PRESETS as preset (preset)}
            <button
              type="button"
              class="loop-preset-btn mono tabular-nums"
              class:active={$copilotMaxSteps === preset}
              class:unlimited={preset === AI_COPILOT_MAX_STEPS_UNLIMITED}
              on:click={() => handleSelectLoopPreset(preset)}
            >
              {preset === AI_COPILOT_MAX_STEPS_UNLIMITED
                ? $t('copilot.loop.unlimited')
                : $t('copilot.loop.roundsUnit', { count: preset })}
            </button>
          {/each}
        </div>

        <div class="loop-popover-foot">
          <div class="loop-custom-group">
            <input
              type="number"
              min="1"
              max="200"
              class="loop-custom-input mono tabular-nums"
              class:active-custom={isCustomLoopBudget}
              bind:value={customStepsDraft}
              placeholder={isCustomLoopBudget
                ? String($copilotMaxSteps)
                : $t('copilot.loop.customPlaceholder')}
              on:keydown={(e) => {
                if (e.key === 'Enter') handleApplyCustomLoopSteps()
              }}
            />
            <button
              type="button"
              class="loop-apply-btn"
              disabled={!String(customStepsDraft).trim()}
              on:click={handleApplyCustomLoopSteps}
            >
              {$t('copilot.loop.apply')}
            </button>
          </div>

          <label class="loop-think-toggle">
            <input
              type="checkbox"
              checked={$copilotShowThinking}
              on:change={(e) => setCopilotShowThinking(e.currentTarget.checked)}
            />
            <span>{$t('copilot.loop.showThinkingToggle')}</span>
          </label>
        </div>

        {#if isUnlimitedBudget}
          <div class="loop-unlimited-hint">{$t('copilot.loop.unlimitedHint')}</div>
        {/if}
      </div>
    {/if}

    {#if showQuickPromptsTray && hasMessages && !$copilotRunning}
      <div class="quick-tray">
        {#each quickPrompts as prompt (prompt.id)}
          {@const promptText = $t(prompt.labelKey)}
          <button
            type="button"
            class="quick-tray-chip"
            disabled={$copilotRunning}
            on:click={() => submitPrompt(promptText)}
          >
            <Icon name={prompt.icon} size={11} />
            <span class="truncate">{promptText}</span>
          </button>
        {/each}
      </div>
    {/if}

    <div class="composer-meta-row">
      <div class="composer-meta-left">
        <button
          type="button"
          class="loop-budget-pill mono tabular-nums"
          class:unlimited={isUnlimitedBudget}
          class:open={showLoopPopover}
          aria-expanded={showLoopPopover}
          title={$t('copilot.loop.title')}
          on:click={() => (showLoopPopover = !showLoopPopover)}
        >
          <Icon name="repeat" size={10} />
          <span>
            {isUnlimitedBudget
              ? $t('copilot.loop.pillUnlimited')
              : $t('copilot.loop.pillFinite', { count: $copilotMaxSteps })}
          </span>
        </button>

        {#if $copilotSelectedFlowId}
          <span class="selected-flow-pill mono">
            <Icon name="activity" size={10} />
            <span>{$t('copilot.composer.selectedFlowChip', { id: $copilotSelectedFlowId })}</span>
            <button
              type="button"
              class="pill-clear-btn"
              title={$t('copilot.composer.clearSelectedFlow')}
              aria-label={$t('copilot.composer.clearSelectedFlow')}
              on:click={() => setCopilotSelectedFlowId('')}
            >
              <Icon name="x" size={10} />
            </button>
          </span>
        {/if}
      </div>

      {#if hasMessages && !$copilotRunning}
        <button
          type="button"
          class="prompts-toggle-btn"
          class:active={showQuickPromptsTray}
          aria-expanded={showQuickPromptsTray}
          on:click={() => (showQuickPromptsTray = !showQuickPromptsTray)}
        >
          <Icon name="sparkles" size={11} />
          <span>{$t('copilot.prompts.toggle')}</span>
        </button>
      {/if}
    </div>

    <div class="composer-shell" class:nudging-shell={$copilotRunning}>
      <textarea
        bind:this={textareaEl}
        bind:value={inputText}
        rows="1"
        class="composer-input"
        placeholder={composerPlaceholder}
        on:input={resizeComposer}
        on:keydown={handleComposerKeydown}
      ></textarea>

      <div class="composer-send">
        {#if $copilotRunning}
          <Button
            variant="primary"
            size="sm"
            icon="send"
            disabled={!inputText.trim() || nudging}
            loading={nudging}
            on:click={() => submitPrompt()}
          >
            {$t('copilot.live.nudgeSend')}
          </Button>
          <Button
            variant="danger"
            size="sm"
            iconOnly
            icon="square"
            loading={stopping}
            title={$t('copilot.live.stop')}
            on:click={handleStop}
          />
        {:else}
          <Button
            variant="primary"
            size="sm"
            icon="send"
            disabled={!inputText.trim()}
            on:click={() => submitPrompt()}
          >
            {$t('copilot.composer.send')}
          </Button>
        {/if}
      </div>
    </div>

    <div class="composer-hint">
      {$copilotRunning ? $t('copilot.live.nudgeHint') : $t('copilot.composer.hint')}
    </div>
  </footer>
</section>

<style>
  .copilot-panel {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
    color: var(--text-primary);
    font-family: var(--font-sans);
  }

  /* Top Contextual Strip */
  .context-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 8px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .context-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
    flex: 1;
  }

  .ctx-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    line-height: 1;
    max-width: 210px;
  }

  .module-pill {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .ctx-prefix {
    color: var(--text-muted);
  }

  .ctx-strong {
    font-weight: 600;
    color: var(--text-primary);
  }

  .workspace-pill {
    max-width: 150px;
  }

  .token-pill {
    color: var(--text-muted);
  }

  .mode-pill {
    color: var(--text-muted);
  }

  .mode-pill.ai-ready {
    color: var(--text-secondary);
  }

  .mode-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-faint);
    flex-shrink: 0;
  }

  .mode-pill.ai-ready .mode-dot {
    background: var(--status-success);
  }

  .context-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .clear-confirm-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  /* Feed Area */
  .feed-wrap {
    position: relative;
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .feed-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 14px 12px 18px;
  }

  .copilot-panel:not(.compact) .feed-scroll {
    padding: 18px 20px 24px;
  }

  /* Welcoming Empty State */
  .empty-state {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 10px;
    max-width: 580px;
    margin: 12px auto 0;
    padding: 4px 2px;
  }

  .empty-medallion {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .empty-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .empty-subtitle {
    font-size: var(--text-sm);
    color: var(--text-muted);
    line-height: var(--leading-relaxed);
  }

  .prompts-section {
    width: 100%;
    margin-top: 6px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .prompts-heading {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.02em;
  }

  .prompts-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .prompt-card {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 10px 12px;
    text-align: left;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .prompt-card:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-default);
  }

  .prompt-card:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .prompt-icon {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .prompt-text {
    flex: 1;
    min-width: 0;
  }

  .prompt-arrow {
    color: var(--text-faint);
    flex-shrink: 0;
    transition: color var(--transition-fast), transform var(--transition-fast);
  }

  .prompt-card:hover:not(:disabled) .prompt-arrow {
    color: var(--text-secondary);
    transform: translateX(2px);
  }

  /* Message Stream */
  .messages-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-width: 780px;
    margin: 0 auto;
  }

  .msg-row {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .user-row {
    align-items: flex-end;
  }

  .user-bubble {
    max-width: 88%;
    padding: 9px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .user-meta {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
  }

  .msg-mod-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    padding: 1px 6px;
    border-radius: var(--radius-full);
  }

  .msg-time {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .user-text {
    font-size: var(--text-base);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Assistant Card */
  .assistant-row {
    align-items: stretch;
  }

  .assistant-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 9px;
    min-width: 0;
  }

  .assistant-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .assistant-id {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .assistant-avatar {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .assistant-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .meta-tag {
    font-size: var(--text-2xs);
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    color: var(--text-muted);
    border: 1px solid var(--border-subtle);
  }

  .warn-tag {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .meta-dim {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .assistant-head-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .icon-ghost-btn {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .icon-ghost-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Collapsible Thinking */
  .thinking-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .thinking-toggle {
    align-self: flex-start;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .thinking-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-secondary);
  }

  .thinking-body {
    padding: 8px 10px;
    background: var(--bg-subtle);
    border-left: 2px solid var(--border-strong);
    border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
    color: var(--text-muted);
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Structured Reasoning Trace on Completed Messages */
  .reasoning-trace-box {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .reasoning-trace-item {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    min-width: 0;
  }

  .round-pill {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 24px;
    height: 18px;
    padding: 0 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    margin-top: 1px;
  }

  .reasoning-trace-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .reasoning-thought-line {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  .reasoning-tool-line {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .reasoning-tool-badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 19px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
  }

  .reasoning-tool-badge.st-done {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .reasoning-tool-badge.st-error {
    color: var(--status-danger);
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .reasoning-args {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    max-width: 280px;
  }

  .reasoning-result-line {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  .raw-think-toggle {
    align-self: flex-start;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 1px 5px;
    border: none;
    background: transparent;
    color: var(--text-faint);
    font-size: var(--text-2xs);
    cursor: pointer;
    border-radius: var(--radius-xs);
  }

  .raw-think-toggle:hover {
    color: var(--text-secondary);
    background: var(--bg-hover);
  }

  .raw-think-body {
    padding: 6px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    line-height: var(--leading-normal);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 140px;
    overflow-y: auto;
  }

  /* Live Tool Query Chips */
  .tool-chips-block {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .tool-chips-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .tool-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .tool-chip:hover,
  .tool-chip.expanded {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .tool-chip.st-done {
    color: var(--text-secondary);
  }

  .tool-chip.st-error {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  .tool-dur {
    color: var(--text-faint);
    font-size: var(--text-2xs);
  }

  .tool-detail-box {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .tool-detail-head {
    display: flex;
    align-items: baseline;
    gap: 8px;
    flex-wrap: wrap;
  }

  .tool-detail-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .tool-detail-summary {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .tool-detail-output {
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-secondary);
    max-height: 180px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .tool-detail-empty {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  /* Reply Body Declarative Markdown Blocks */
  .reply-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
    font-size: var(--text-base);
    line-height: var(--leading-relaxed);
    color: var(--text-primary);
    word-break: break-word;
  }

  .md-heading {
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    margin-top: 6px;
    letter-spacing: -0.01em;
  }

  .md-heading:first-child {
    margin-top: 0;
  }

  .md-heading.lvl-1 {
    font-size: var(--text-lg);
    padding-bottom: 3px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .md-heading.lvl-2 {
    font-size: var(--text-md);
  }

  .md-heading.lvl-3 {
    font-size: var(--text-base);
    color: var(--text-primary);
  }

  .md-heading.lvl-4 {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .md-para {
    margin: 0;
  }

  .md-list {
    margin: 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .md-list.ordered {
    list-style-type: decimal;
  }

  .md-blockquote {
    margin: 2px 0;
    padding: 7px 11px;
    border-left: 3px solid var(--accent);
    border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
    background: var(--accent-soft);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .md-blockquote-p {
    margin: 0;
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .md-hr {
    border: none;
    border-top: 1px solid var(--border-default);
    margin: 4px 0;
  }

  .md-table-wrap {
    width: 100%;
    max-width: 100%;
    overflow-x: auto;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
  }

  .md-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    word-break: normal;
    overflow-wrap: break-word;
  }

  .md-table th {
    padding: 7px 10px;
    font-weight: 600;
    color: var(--text-primary);
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-strong);
    white-space: nowrap;
    min-width: 72px;
  }

  .md-table td {
    padding: 6px 10px;
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border-subtle);
    vertical-align: top;
    min-width: 84px;
    max-width: 280px;
    white-space: normal;
    word-break: normal;
    overflow-wrap: break-word;
  }

  .md-table td:first-child {
    min-width: 72px;
    color: var(--text-primary);
  }

  .md-table tbody tr:last-child td {
    border-bottom: none;
  }

  .md-table tbody tr:nth-child(even) {
    background: var(--bg-subtle);
  }

  .md-table tbody tr:hover {
    background: var(--bg-hover);
  }

  .md-table strong {
    color: var(--text-primary);
    font-weight: 600;
  }

  .md-table .inline-code {
    font-size: 0.88em;
    overflow-wrap: break-word;
  }

  .inline-code {
    font-size: 0.88em;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--accent);
    overflow-wrap: break-word;
  }

  .md-strike {
    color: var(--text-muted);
    text-decoration: line-through;
  }

  .md-link {
    color: var(--accent);
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .md-link:hover {
    color: var(--accent-hover);
  }

  .code-block {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }

  .code-block-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 4px 8px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border-subtle);
  }

  .code-lang {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    text-transform: lowercase;
  }

  .code-pre {
    padding: 8px 10px;
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-primary);
    overflow-x: auto;
    white-space: pre;
  }

  /* Executable Actions Bar */
  .actions-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .auto-applied-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 4px 6px 4px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  .auto-applied-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .auto-applied-view-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--status-success-border);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .auto-applied-view-btn:hover:not(:disabled) {
    background: var(--bg-hover);
  }

  .auto-applied-bt-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .auto-applied-bt-btn:hover {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--text-inverse);
  }

  .action-cta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .action-cta:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .action-cta:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .action-cta.applied {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .action-state {
    font-size: var(--text-2xs);
    opacity: 0.85;
  }

  /* Follow-Up Suggestions */
  .suggestions-bar {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-top: 4px;
  }

  .suggestions-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .suggestions-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .suggestion-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 10px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .suggestion-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .suggestion-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .continue-deeper-chip {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .continue-deeper-chip:hover:not(:disabled) {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--text-primary);
  }

  /* Warm Interactive Cipher Live Thinking Card */
  .live-card {
    background: var(--bg-surface);
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-lg);
    padding: 11px 12px;
    display: flex;
    flex-direction: column;
    gap: 9px;
    box-shadow: var(--shadow-sm);
  }

  .live-card.compact-live {
    gap: 6px;
    padding: 9px 11px;
  }

  .live-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .live-indicator {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .cipher-emblem {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    animation: cap-pulse 1.9s ease-in-out infinite;
  }

  .live-round-badge {
    display: inline-flex;
    align-items: center;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-2xs);
    font-weight: 600;
  }

  .live-round-badge.unlimited {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .live-elapsed {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .live-head-controls {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .live-mode-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .live-mode-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .live-whisper-row {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .live-pulse-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .live-status-text {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  /* Live Step-by-Step Interactive Timeline */
  .live-timeline {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 9px;
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    max-height: 260px;
    overflow-y: auto;
  }

  .live-step-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .live-step-head {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    min-width: 0;
  }

  .live-step-content {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .live-step-thought {
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-normal);
    word-break: break-word;
  }

  .live-step-tool-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .live-tool-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 100%;
    min-width: 0;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .live-tool-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .live-tool-btn.st-done {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .live-tool-btn.st-error {
    color: var(--status-danger);
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .live-tool-name {
    font-weight: 600;
    flex-shrink: 0;
  }

  .live-tool-args {
    color: var(--text-muted);
    max-width: 210px;
  }

  .focus-step-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    background: transparent;
    border: 1px dashed var(--border-default);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .focus-step-btn:hover:not(:disabled) {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .focus-step-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .live-step-detail {
    padding: 6px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .live-step-summary {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .live-step-output {
    font-size: var(--text-2xs);
    line-height: var(--leading-normal);
    color: var(--text-muted);
    max-height: 120px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .live-nudge-pill {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .live-nudge-pill.acked {
    background: var(--status-info-bg);
    border-color: var(--status-info-border);
  }

  .nudge-badge {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--accent);
  }

  .nudge-text {
    flex: 1;
    min-width: 0;
    word-break: break-word;
  }

  .nudge-ack-icon {
    color: var(--status-success);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  /* Live Streaming Model Reasoning Box */
  .live-stream-box {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }

  .live-stream-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 4px 8px;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border-subtle);
  }

  .live-stream-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .live-stream-count {
    font-weight: 400;
    color: var(--text-faint);
  }

  .live-stream-toggle {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    cursor: pointer;
    padding: 1px 4px;
    border-radius: var(--radius-xs);
  }

  .live-stream-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .live-stream-body {
    padding: 7px 9px;
    max-height: 148px;
    overflow-y: auto;
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
    color: var(--text-muted);
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Interactive Quick-Nudge Chips inside Live Card */
  .quick-nudge-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    padding-top: 2px;
  }

  .quick-nudge-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 23px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .quick-nudge-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .quick-nudge-chip.wrapup {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .quick-nudge-chip.wrapup:hover:not(:disabled) {
    background: var(--status-warning-bg);
    color: var(--text-primary);
  }

  .quick-nudge-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .live-tools-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .live-tool-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .live-tool-pill.st-done {
    color: var(--status-success);
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .live-tool-pill.st-error {
    color: var(--status-danger);
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .mini-spinner {
    width: 10px;
    height: 10px;
    border: 1.5px solid var(--text-muted);
    border-top-color: transparent;
    border-radius: 50%;
    animation: cap-spin 0.7s linear infinite;
  }

  /* Jump to Latest Floating Pill */
  .jump-latest-btn {
    position: absolute;
    left: 50%;
    bottom: 12px;
    transform: translateX(-50%);
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 11px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-strong);
    color: var(--text-primary);
    font-size: var(--text-xs);
    box-shadow: var(--shadow-md);
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .jump-latest-btn:hover {
    background: var(--bg-hover);
  }

  /* Docked Bottom Composer */
  .composer-dock {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 9px 12px 10px;
    background: var(--bg-surface);
    border-top: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .quick-tray {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding-bottom: 4px;
  }

  .quick-tray-chip {
    display: flex;
    align-items: center;
    gap: 7px;
    width: 100%;
    padding: 6px 9px;
    text-align: left;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .quick-tray-chip:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .composer-meta-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .composer-meta-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  /* Loop Budget Pill & Inline Popover */
  .loop-budget-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 21px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .loop-budget-pill:hover,
  .loop-budget-pill.open {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .loop-budget-pill.unlimited {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .loop-popover {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    box-shadow: var(--shadow-md);
  }

  .loop-popover-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .loop-popover-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .loop-presets-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .loop-preset-btn {
    height: 23px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .loop-preset-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .loop-preset-btn.active {
    background: var(--bg-active);
    border-color: var(--border-strong);
    color: var(--text-primary);
    font-weight: 600;
  }

  .loop-preset-btn.unlimited.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .loop-popover-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .loop-custom-group {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .loop-custom-input {
    width: 68px;
    height: 23px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    font-size: var(--text-2xs);
  }

  .loop-custom-input.active-custom {
    border-color: var(--accent-border);
  }

  .loop-apply-btn {
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    cursor: pointer;
  }

  .loop-apply-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .loop-apply-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .loop-think-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .loop-unlimited-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .composer-shell.nudging-shell {
    border-color: var(--accent-border);
  }

  .composer-send {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    gap: 5px;
  }

  .selected-flow-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 20px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
  }

  .pill-clear-btn {
    width: 14px;
    height: 14px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    border-radius: var(--radius-xs);
  }

  .pill-clear-btn:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .prompts-toggle-btn {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-muted);
    font-size: var(--text-2xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .prompts-toggle-btn:hover,
  .prompts-toggle-btn.active {
    background: var(--bg-subtle);
    border-color: var(--border-subtle);
    color: var(--text-secondary);
  }

  .composer-shell {
    display: flex;
    align-items: flex-end;
    gap: 8px;
    padding: 6px 8px 6px 10px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    transition: border-color var(--transition-fast);
  }

  .composer-shell:focus-within {
    border-color: var(--border-strong);
  }

  .composer-input {
    flex: 1;
    min-width: 0;
    min-height: 28px;
    max-height: 132px;
    padding: 4px 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    resize: none;
    outline: none;
  }

  .composer-input:focus-visible {
    box-shadow: none;
  }

  .composer-input::placeholder {
    color: var(--text-faint);
  }

  .composer-hint {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    padding: 0 2px;
  }
</style>
