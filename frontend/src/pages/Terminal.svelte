<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import { slide } from 'svelte/transition'
  import '../lib/locales/tools.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { isMac, MOD_LABEL } from '../lib/shortcuts.js'
  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import Kbd from '../components/Kbd.svelte'
  import SegmentedTabs from '../components/ui/SegmentedTabs.svelte'
  import { toast } from '../lib/toast.js'
  import { formatDuration, formatTime } from '../lib/format.js'
  import { saveTextArtifact, copyTextWithFeedback } from '../lib/exportUtils.js'
  import {
    activeWorkspace,
    workspaceTerminalUseCwd,
    shortenWorkspacePath,
  } from '../lib/workspaceState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import {
    terminalState,
    activeTerminalTab,
    quickShellOpen,
    quickShellFocusSeq,
    ensureDefaultTerminalTab,
    addTerminalTab,
    closeTerminalTab,
    selectTerminalTab,
    updateTerminalTabInput,
    clearActiveTerminalSession,
    executeTerminalCommand,
    killTerminalCommand,
    stripAnsiCodes,
    toggleTerminalPresets,
    toggleTerminalWordWrap,
    stepTerminalHistory,
    flushTerminalPersistence,
  } from '../lib/terminalState.js'
  import { paletteOpen } from '../lib/commandPalette.js'

  export let embedded = false

  const isWindows =
    typeof navigator !== 'undefined' &&
    /Win/i.test(navigator.platform || navigator.userAgent || '')

  const PRESETS_PREF_KEY = 'cap.ui.terminal.presetsExpanded'

  function readInitialPresetsOpen() {
    try {
      return typeof localStorage !== 'undefined' && localStorage.getItem(PRESETS_PREF_KEY) === '1'
    } catch (_) {
      return false
    }
  }

  let promptEl
  let viewportEl
  let mounted = false
  let lastAutoScrollKey = ''
  let lastRunningTabKey = ''
  let lastHandledFocusSeq = 0
  let proxyPort = '8080'
  let showPresets = false
  let userToggledPresets = false
  let savingTranscript = false

  function parsePortFromSettings(s) {
    if (!s || typeof s !== 'object') return '8080'
    const rawPort = String(s.proxy_port || '').trim()
    const portNum = Number.parseInt(rawPort, 10)
    if (Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535) {
      return String(portNum)
    }
    const rawAddr = String(s.proxy_addr || '').trim()
    const colonIdx = rawAddr.lastIndexOf(':')
    if (colonIdx !== -1) {
      const addrPort = Number.parseInt(rawAddr.slice(colonIdx + 1), 10)
      if (Number.isInteger(addrPort) && addrPort >= 1 && addrPort <= 65535) {
        return String(addrPort)
      }
    }
    return '8080'
  }

  function buildPresetSpecs(port) {
    const cleanPort = String(port || '8080').trim() || '8080'
    if (isWindows) {
      return [
        { key: 'adbDevices', cmd: 'adb devices -l', icon: 'smartphone' },
        { key: 'reToolchain', cmd: 'where adb jadx r2 frida', icon: 'cpu' },
        { key: 'port8080', cmd: `netstat -ano | findstr :${cleanPort}`, icon: 'radio', port: cleanPort },
        { key: 'localIps', cmd: 'ipconfig | findstr IPv4', icon: 'wifi' },
        { key: 'capFiles', cmd: 'dir %USERPROFILE%\\.cap', icon: 'folder' },
        { key: 'workingDir', cmd: 'cd', icon: 'terminal' },
      ]
    }
    if (isMac) {
      return [
        { key: 'adbDevices', cmd: 'adb devices -l', icon: 'smartphone' },
        { key: 'reToolchain', cmd: 'which adb jadx r2 frida 2>&1 || true', icon: 'cpu' },
        { key: 'port8080', cmd: `lsof -nP -iTCP:${cleanPort} -sTCP:LISTEN || echo "Port ${cleanPort} free"`, icon: 'radio', port: cleanPort },
        { key: 'localIps', cmd: 'ifconfig | grep "inet " | grep -v 127.0.0.1', icon: 'wifi' },
        { key: 'capFiles', cmd: 'ls -lh ~/.cap', icon: 'folder' },
        { key: 'workingDir', cmd: 'pwd', icon: 'terminal' },
      ]
    }
    return [
      { key: 'adbDevices', cmd: 'adb devices -l', icon: 'smartphone' },
      { key: 'reToolchain', cmd: 'which adb jadx r2 frida 2>&1 || true', icon: 'cpu' },
      { key: 'port8080', cmd: `(ss -ltnp "sport = :${cleanPort}" 2>/dev/null || lsof -nP -iTCP:${cleanPort} -sTCP:LISTEN) || echo "Port ${cleanPort} free"`, icon: 'radio', port: cleanPort },
      { key: 'localIps', cmd: '(ip -4 addr show 2>/dev/null || ifconfig) | grep "inet " | grep -v 127.0.0.1', icon: 'wifi' },
      { key: 'capFiles', cmd: 'ls -lh ~/.cap', icon: 'folder' },
      { key: 'workingDir', cmd: 'pwd', icon: 'terminal' },
    ]
  }

  $: isZh = $locale === 'zh-CN'
  $: tabs = $terminalState.tabs
  $: activeTabId = $terminalState.activeTabId
  $: wordWrap = $terminalState.wordWrap
  $: activeTab = $activeTerminalTab
  $: tabItems = tabs.map((tab) => ({
    id: tab.id,
    label: tab.label,
    icon: 'terminal',
    dot: Boolean(tab.running),
    dotTone: 'accent',
    pulse: Boolean(tab.running),
    count: tab.blocks?.length > 0 ? tab.blocks.length : undefined,
  }))
  $: presets = buildPresetSpecs(proxyPort).map((p) => ({
    ...p,
    label:
      p.key === 'port8080' && p.port && p.port !== '8080'
        ? isZh
          ? `端口 ${p.port}`
          : `Port ${p.port}`
        : $t(`tools.terminal.presets.${p.key}`),
  }))

  $: activeLastBlock = activeTab?.blocks?.length ? activeTab.blocks[activeTab.blocks.length - 1] : null
  $: activeScrollKey = activeTab
    ? `${activeTab.id}:${activeTab.blocks.length}:${activeLastBlock?.id ?? ''}:${activeLastBlock?.status ?? ''}`
    : ''

  $: if (mounted && activeScrollKey && activeScrollKey !== lastAutoScrollKey) {
    lastAutoScrollKey = activeScrollKey
    scrollToBottom()
  }

  $: {
    const runningKey = activeTab ? `${activeTab.id}:${activeTab.running ? '1' : '0'}` : ''
    if (mounted && activeTab && lastRunningTabKey === `${activeTab.id}:1` && !activeTab.running) {
      focusPrompt()
    }
    lastRunningTabKey = runningKey
  }

  $: if (mounted && embedded && $quickShellOpen && $quickShellFocusSeq !== lastHandledFocusSeq) {
    lastHandledFocusSeq = $quickShellFocusSeq
    scrollToBottom()
    focusPrompt()
  }

  function addTab() {
    addTerminalTab()
    focusPrompt()
  }

  function closeTab(id) {
    closeTerminalTab(id)
    focusPrompt()
  }

  function selectTab(id) {
    selectTerminalTab(id)
    focusPrompt()
  }

  async function focusPrompt() {
    await tick()
    if (!mounted) return
    promptEl?.focus()
  }

  async function scrollToBottom() {
    await tick()
    if (!mounted) return
    if (viewportEl) {
      viewportEl.scrollTop = viewportEl.scrollHeight
    }
  }

  function clearActiveSession() {
    if (!activeTab) return
    clearActiveTerminalSession(activeTab.id)
    focusPrompt()
  }

  function executeCommand(rawCmd, targetTabId = activeTabId) {
    const clean = String(rawCmd || '').trim()
    if (clean && showPresets && !userToggledPresets) {
      showPresets = false
      toggleTerminalPresets(false)
    }
    return executeTerminalCommand(rawCmd, targetTabId).then((res) => {
      if (mounted && res?.cleared) {
        focusPrompt()
      }
      return res
    })
  }

  function handleTogglePresets() {
    userToggledPresets = true
    showPresets = !showPresets
    if (!embedded) {
      try {
        localStorage.setItem(PRESETS_PREF_KEY, showPresets ? '1' : '0')
      } catch (_) {}
      toggleTerminalPresets(showPresets)
    }
  }

  async function stopActiveCommand(targetTabId = activeTabId) {
    if (!targetTabId) return
    const killed = await killTerminalCommand(targetTabId)
    if (killed) {
      toast.info(isZh ? '已发送终止信号 (Ctrl+C)' : 'Sent interrupt signal (Ctrl+C)')
    } else if (typeof window?.go?.wailsgui?.App?.KillTerminalCommand !== 'function') {
      toast.warning(isZh ? '当前后端版本不支持中止正在运行的命令' : 'Backend does not support cancelling running commands')
    }
  }

  function handlePromptKeydown(e) {
    if (!activeTab) return

    if (e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'c' && activeTab.running) {
      const sel = window.getSelection?.()?.toString() || ''
      if (isMac || !sel) {
        e.preventDefault()
        e.stopPropagation()
        stopActiveCommand(activeTab.id)
        return
      }
    }

    if (e.key.toLowerCase() === 'l' && (e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey) {
      e.preventDefault()
      clearActiveSession()
      return
    }

    if (e.key === 'Enter') {
      e.preventDefault()
      if (!activeTab.running) {
        executeCommand(activeTab.input, activeTab.id)
      }
      return
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault()
      stepTerminalHistory('up', activeTab.id)
      return
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault()
      stepTerminalHistory('down', activeTab.id)
      return
    }
  }

  function runPreset(preset, event) {
    if (!activeTab) return
    if (event.shiftKey) {
      updateTerminalTabInput(activeTab.id, preset.cmd)
      focusPrompt()
      return
    }
    if (!activeTab.running) {
      executeCommand(preset.cmd, activeTab.id)
    }
  }

  function formatBlockOutput(rawOutput, pCfg) {
    const clean = stripAnsiCodes(rawOutput || '')
    return pCfg?.enabled ? maskPathsInText(clean, pCfg) : clean
  }

  function copyBlockOutput(block, pCfg) {
    if (!block) return
    const raw = stripAnsiCodes(block.output || block.cmd || '')
    void copyTextWithFeedback(raw, {
      maskPrivacy: Boolean(pCfg?.enabled),
      label: translate('tools.terminal.toast.blockCopied'),
    })
  }

  function buildSessionTranscript(tab) {
    if (!tab || !Array.isArray(tab.blocks) || tab.blocks.length === 0) return ''
    return tab.blocks
      .map((b) => {
        const cleanOut = stripAnsiCodes(b.output || '')
        return `$ ${b.cmd}${cleanOut ? '\n' + cleanOut : ''}`
      })
      .join('\n\n')
  }

  function copySessionTranscript() {
    const raw = buildSessionTranscript(activeTab)
    if (!raw) {
      toast.info(translate('tools.terminal.toast.nothingToCopy'))
      return
    }
    void copyTextWithFeedback(raw, {
      maskPrivacy: Boolean($privacyConfig?.enabled),
      label: translate('tools.terminal.toast.transcriptCopied'),
    })
  }

  async function saveSessionTranscript() {
    const raw = buildSessionTranscript(activeTab)
    if (!raw) {
      toast.info(translate('tools.terminal.toast.nothingToCopy'))
      return
    }
    if (savingTranscript) return
    savingTranscript = true
    try {
      const safeLabel = String(activeTab?.label || 'session').replace(/[^a-zA-Z0-9_-]/g, '_')
      await saveTextArtifact({
        filename: `cap-terminal-${safeLabel}.log`,
        content: raw,
        mime: 'text/plain;charset=utf-8',
        maskPrivacy: Boolean($privacyConfig?.enabled),
      })
    } finally {
      savingTranscript = false
    }
  }

  function handleViewportClick() {
    const sel = window.getSelection?.()
    if (sel && String(sel).length > 0) return
    focusPrompt()
  }

  function handleGlobalKey(e) {
    if (e.defaultPrevented || $paletteOpen) return
    if (!embedded && $quickShellOpen) return
    if (embedded && !$quickShellOpen) return

    if (e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 'c' && activeTab?.running) {
      const sel = window.getSelection?.()?.toString() || ''
      if (isMac || !sel) {
        e.preventDefault()
        stopActiveCommand(activeTab.id)
        return
      }
    }
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 't') {
      e.preventDefault()
      addTab()
      return
    }
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'w') {
      e.preventDefault()
      if (activeTabId) closeTab(activeTabId)
      return
    }
    if (e.ctrlKey && !e.metaKey && !e.altKey && e.key === 'Tab') {
      e.preventDefault()
      const idx = tabs.findIndex((tItem) => tItem.id === activeTabId)
      if (idx >= 0 && tabs.length > 1) {
        const next = (idx + (e.shiftKey ? tabs.length - 1 : 1)) % tabs.length
        selectTab(tabs[next].id)
      }
    }
  }

  async function loadTerminalSettings() {
    try {
      const s = await window?.go?.wailsgui?.App?.GetSettings?.()
      if (mounted && s) {
        proxyPort = parsePortFromSettings(s)
      }
    } catch (_) {}
  }

  onMount(() => {
    mounted = true
    ensureDefaultTerminalTab()
    if (!embedded) {
      showPresets = readInitialPresetsOpen()
      userToggledPresets = showPresets
      toggleTerminalPresets(showPresets)
    } else {
      lastHandledFocusSeq = $quickShellFocusSeq
    }
    loadTerminalSettings()
    window.addEventListener('keydown', handleGlobalKey)
    scrollToBottom()
    focusPrompt()
  })

  onDestroy(() => {
    mounted = false
    window.removeEventListener('keydown', handleGlobalKey)
    flushTerminalPersistence({ onlyIfPending: true })
  })
</script>

<div class="terminal-page" class:embedded>
  <!-- Session Tab Bar & Controls -->
  <div class="term-chrome">
    <div class="tabs-strip">
      <SegmentedTabs
        items={tabItems}
        active={activeTabId}
        variant="pill"
        size="xs"
        ariaLabel={$t('tools.terminal.welcomeTitle')}
        on:change={(e) => selectTab(e.detail.id)}
      />

      {#if activeTab}
        <button
          type="button"
          class="tab-close"
          title={tabs.length > 1 ? $t('tools.terminal.closeSessionTitle') : $t('tools.terminal.clearSessionTitle')}
          aria-label={tabs.length > 1 ? $t('tools.terminal.closeSessionTitle') : $t('tools.terminal.clearSessionTitle')}
          on:click={() => closeTab(activeTab.id)}
        >
          <Icon name="x" size={11} />
        </button>
      {/if}

      <button
        type="button"
        class="tab-add"
        on:click={addTab}
        title={$t('tools.terminal.newTabTitle', { mod: MOD_LABEL })}
        aria-label={$t('tools.terminal.newTabTitle', { mod: MOD_LABEL })}
      >
        <Icon name="plus" size={13} />
        {#if !embedded}
          <span>{$t('tools.terminal.newTab')}</span>
        {/if}
      </button>
    </div>

    <div class="chrome-actions">
      {#if !embedded && $activeWorkspace?.workspace_dir}
        {@const cwdTooltipPath = maskTooltipPath($activeWorkspace.workspace_dir, $privacyConfig, { isDir: true })}
        <button
          type="button"
          class="ws-cwd-pill"
          class:active={$workspaceTerminalUseCwd}
          aria-pressed={$workspaceTerminalUseCwd}
          title={$workspaceTerminalUseCwd
            ? $t('workspace.terminal.cwdActiveTooltip', { path: cwdTooltipPath })
            : $t('workspace.terminal.cwdInactiveTooltip', { path: cwdTooltipPath })}
          on:click={() => workspaceTerminalUseCwd.update((v) => !v)}
        >
          <Icon name="folder" size={12} />
          <span class="mono truncate" class:privacy-blur-target={$privacyConfig.enabled}>
            {$privacyConfig.enabled
              ? maskLocalPath($activeWorkspace.workspace_dir, $privacyConfig, { isDir: true })
              : shortenWorkspacePath($activeWorkspace.workspace_dir, 28)}
          </span>
        </button>
      {/if}
      <Button
        variant="ghost"
        size="xs"
        icon="sparkles"
        active={showPresets}
        title={showPresets ? $t('ui.hidePresets') : $t('ui.showPresets')}
        on:click={handleTogglePresets}
      >
        {$t('tools.terminal.presetsBtn')}
      </Button>
      <Button
        variant="ghost"
        size="xs"
        icon="rows"
        active={wordWrap}
        title={$t('tools.terminal.wrapToggleTitle')}
        on:click={() => toggleTerminalWordWrap()}
      >
        {$t('tools.terminal.wrapBtn')}
      </Button>
      <Button
        variant="ghost"
        size="xs"
        icon="copy"
        disabled={!activeTab?.blocks?.length}
        title={$t('tools.terminal.copyAllTitle')}
        on:click={copySessionTranscript}
      >
        {$t('tools.terminal.copyAll')}
      </Button>
      <Button
        variant="ghost"
        size="xs"
        icon="download"
        loading={savingTranscript}
        disabled={!activeTab?.blocks?.length}
        title={$t('tools.terminal.saveTranscriptTitle')}
        on:click={saveSessionTranscript}
      >
        {$t('tools.terminal.saveTranscript')}
      </Button>
      <Button
        variant="ghost"
        size="xs"
        icon="trash"
        disabled={!activeTab?.blocks?.length}
        title={$t('tools.terminal.clearTitle')}
        on:click={clearActiveSession}
      >
        {$t('tools.terminal.clearBtn')}
      </Button>
    </div>
  </div>

  <!-- Quick Command Presets Strip (auto-collapses after first command) -->
  {#if showPresets}
    <div class="presets-bar" transition:slide={{ duration: 140 }}>
      <span class="presets-label">{$t('tools.terminal.quickCommands')}</span>
      <div class="presets-list">
        {#each presets as p}
          <button
            type="button"
            class="preset-chip"
            title={$t('tools.terminal.presetTooltip', { cmd: maskPathsInText(p.cmd, $privacyConfig) })}
            disabled={activeTab?.running}
            on:click={(e) => runPreset(p, e)}
          >
            <Icon name={p.icon} size={11} />
            <span>{p.label}</span>
          </button>
        {/each}
      </div>
    </div>
  {/if}

  <!-- Console Surface (Always sleek dark terminal canvas) -->
  <!-- svelte-ignore a11y-click-events-have-key-events -->
  <!-- svelte-ignore a11y-no-static-element-interactions -->
  <div class="console-surface" bind:this={viewportEl} on:click={handleViewportClick}>
    {#if activeTab && activeTab.blocks.length === 0}
      <div class="welcome-banner">
        <div class="welcome-head">
          <span class="welcome-icon"><Icon name="terminal" size={16} /></span>
          <div>
            <div class="welcome-title">{$t('tools.terminal.welcomeTitle')}</div>
            <div class="welcome-sub">{$t('tools.terminal.welcomeSub')}</div>
          </div>
        </div>
        <div class="welcome-hints">
          <span class="hint-item"><Kbd keys={['↑', '↓']} size="xs" /> {$t('tools.terminal.hintHistory')}</span>
          <span class="hint-item"><Kbd keys={['Ctrl', 'C']} size="xs" /> {isZh ? '终止运行中的命令' : 'Stop running command'}</span>
          <span class="hint-item"><Kbd keys={['Ctrl', 'L']} size="xs" /> {$t('tools.terminal.hintClear')}</span>
          <span class="hint-item"><Kbd keys={['Mod', 'T']} size="xs" /> {$t('tools.terminal.hintNewTab')}</span>
          <span class="hint-item"><Kbd keys={['Shift']} size="xs" /> {$t('tools.terminal.hintShiftPreset')}</span>
        </div>
      </div>
    {/if}

    {#if activeTab}
      <div class="blocks-list">
        {#each activeTab.blocks as block (block.id)}
          <article class="cmd-block status-{block.status}">
            <div class="block-header">
              <div class="block-cmd mono">
                <span class="prompt-glyph">$</span>
                <span class="cmd-text">{maskPathsInText(block.cmd, $privacyConfig)}</span>
              </div>
              <div class="block-meta">
                <span class="block-time mono tabular-nums">{formatTime(block.timestamp)}</span>
                {#if block.status === 'running'}
                  <Badge variant="accent" size="xs" dot pulse>{$t('tools.terminal.runningBadge')}</Badge>
                {:else if block.status === 'cancelled' || block.cancelled}
                  <Badge variant="warning" size="xs" mono>{isZh ? '已中止' : 'STOPPED'}{#if block.durationMs !== null && block.durationMs !== undefined} · {formatDuration(block.durationMs)}{/if}</Badge>
                {:else if block.status === 'error'}
                  <Badge variant="danger" size="xs" mono>
                    {block.timedOut ? (isZh ? '超时' : 'TIMEOUT') : block.exitCode !== null && block.exitCode !== undefined ? `EXIT ${block.exitCode}` : $t('tools.terminal.statusErr')}
                    {#if block.durationMs !== null && block.durationMs !== undefined} · {formatDuration(block.durationMs)}{/if}
                  </Badge>
                {:else}
                  <Badge variant="success" size="xs" mono>{$t('tools.terminal.statusOk')}{#if block.durationMs !== null && block.durationMs !== undefined} · {formatDuration(block.durationMs)}{/if}</Badge>
                {/if}
                <div class="block-actions">
                  {#if block.status === 'running'}
                    <button
                      type="button"
                      class="blk-btn blk-stop"
                      title={isZh ? '停止命令 (Ctrl+C)' : 'Stop command (Ctrl+C)'}
                      disabled={activeTab.cancelling}
                      on:click|stopPropagation={() => stopActiveCommand(activeTab.id)}
                    >
                      <Icon name="square" size={11} />
                    </button>
                  {/if}
                  <button
                    type="button"
                    class="blk-btn"
                    title={$t('tools.terminal.rerunTitle')}
                    disabled={activeTab.running}
                    on:click|stopPropagation={() => executeCommand(block.cmd, activeTab.id)}
                  >
                    <Icon name="repeat" size={12} />
                  </button>
                  <button
                    type="button"
                    class="blk-btn"
                    title={$t('tools.terminal.copyBlockTitle')}
                    on:click|stopPropagation={() => copyBlockOutput(block, $privacyConfig)}
                  >
                    <Icon name="copy" size={12} />
                  </button>
                </div>
              </div>
            </div>

            {#if block.status === 'running'}
              <div class="block-running mono">
                <span class="spin-dot"></span>
                <span>{activeTab.cancelling ? (isZh ? '正在终止命令…' : 'Stopping command…') : $t('tools.terminal.executing')}</span>
                <button
                  type="button"
                  class="inline-stop-btn"
                  disabled={activeTab.cancelling}
                  on:click|stopPropagation={() => stopActiveCommand(activeTab.id)}
                >
                  <Icon name="square" size={10} />
                  <span>{isZh ? '停止 (Ctrl+C)' : 'Stop (Ctrl+C)'}</span>
                </button>
              </div>
            {:else if block.output}
              <pre class="block-output mono" class:wrap={wordWrap} class:is-err={block.status === 'error'}>{formatBlockOutput(block.output, $privacyConfig)}</pre>
            {:else}
              <div class="block-empty mono">{block.cancelled ? (isZh ? '(已中止)' : '(cancelled)') : $t('tools.terminal.noOutput')}</div>
            {/if}
          </article>
        {/each}
      </div>
    {/if}
  </div>

  <!-- Bottom Prompt Bar -->
  {#if activeTab}
    <div class="prompt-bar">
      <div class="prompt-prefix mono">
        <span class="prefix-tag">{activeTab.label}</span>
        {#if activeTab.cwd}
          <span
            class="prefix-cwd truncate"
            class:privacy-blur-target={$privacyConfig.enabled}
            title={maskTooltipPath(activeTab.cwd, $privacyConfig, { isDir: true })}
          >
            {$privacyConfig.enabled
              ? maskLocalPath(activeTab.cwd, $privacyConfig, { isDir: true })
              : shortenWorkspacePath(activeTab.cwd, 24)}
          </span>
        {/if}
        <span class="prefix-dollar">$</span>
      </div>
      <input
        bind:this={promptEl}
        type="text"
        class="prompt-input mono"
        value={activeTab.input}
        disabled={activeTab.running}
        on:input={(e) => updateTerminalTabInput(activeTab.id, e.currentTarget.value)}
        on:keydown={handlePromptKeydown}
        placeholder={$t('tools.terminal.promptPlaceholder')}
        spellcheck="false"
        autocomplete="off"
      />
      <div class="prompt-right">
        {#if activeTab.history.length > 0}
          <span class="hist-count mono tabular-nums" title={$t('tools.terminal.historyTooltip')}>
            {$t('tools.terminal.historyCount', { count: activeTab.history.length })}
          </span>
        {/if}
        {#if activeTab.running}
          <Button
            variant="danger"
            size="xs"
            icon="square"
            loading={activeTab.cancelling}
            disabled={activeTab.cancelling}
            title={isZh ? '停止命令 (Ctrl+C)' : 'Stop running command (Ctrl+C)'}
            on:click={() => stopActiveCommand(activeTab.id)}
          >
            {isZh ? '停止' : 'Stop'}
          </Button>
        {:else}
          <Button
            variant="primary"
            size="xs"
            icon="play"
            disabled={!activeTab.input.trim()}
            on:click={() => executeCommand(activeTab.input, activeTab.id)}
          >
            {$t('tools.terminal.run')}
          </Button>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .terminal-page {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--terminal-bg);
    color: #e2e8f0;
  }

  /* Tab Bar Chrome */
  .term-chrome {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 0 10px;
    height: 36px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .tabs-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    overflow-x: auto;
    min-width: 0;
  }

  .tab-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-faint);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .tab-close:hover {
    background: var(--bg-subtle);
    color: var(--status-danger);
  }

  .tab-add {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border: 1px dashed var(--border-default);
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .tab-add:hover {
    border-color: var(--accent-border);
    color: var(--accent);
    background: var(--accent-soft);
  }

  .chrome-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  /* Quick Presets Bar */
  .presets-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-default);
    overflow-x: auto;
    flex-shrink: 0;
  }

  .presets-label {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
    white-space: nowrap;
  }

  .presets-list {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .preset-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 23px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
    transition: all var(--transition-fast);
  }

  .preset-chip:hover:not(:disabled) {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .preset-chip:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  /* Console Viewport — dedicated high-contrast dark terminal surface */
  .console-surface {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px;
    background: var(--terminal-bg);
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .welcome-banner {
    padding: 16px 18px;
    border-radius: var(--radius-lg);
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid rgba(255, 255, 255, 0.08);
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-width: 680px;
  }

  .welcome-head {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .welcome-icon {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    background: rgba(52, 211, 153, 0.14);
    border: 1px solid rgba(52, 211, 153, 0.32);
    color: var(--terminal-fg);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .welcome-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: #f1f5f9;
  }

  .welcome-sub {
    font-size: var(--text-xs);
    color: #94a3b8;
    margin-top: 2px;
  }

  .welcome-hints {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
    padding-top: 10px;
    border-top: 1px solid rgba(255, 255, 255, 0.06);
  }

  .hint-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: #94a3b8;
  }

  /* Command Blocks */
  .blocks-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .cmd-block {
    border-radius: var(--radius-md);
    background: rgba(255, 255, 255, 0.025);
    border: 1px solid rgba(255, 255, 255, 0.08);
    overflow: hidden;
  }

  .cmd-block.status-error {
    border-color: rgba(248, 113, 113, 0.32);
  }

  .cmd-block.status-cancelled {
    border-color: rgba(251, 191, 36, 0.32);
  }

  .blk-btn.blk-stop {
    color: #f87171;
  }

  .blk-btn.blk-stop:hover:not(:disabled) {
    background: rgba(248, 113, 113, 0.16);
    color: #fca5a5;
  }

  .inline-stop-btn {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 8px;
    border-radius: var(--radius-xs);
    border: 1px solid rgba(248, 113, 113, 0.4);
    background: rgba(248, 113, 113, 0.12);
    color: #fca5a5;
    font-size: 11px;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .inline-stop-btn:hover:not(:disabled) {
    background: rgba(248, 113, 113, 0.22);
    border-color: rgba(248, 113, 113, 0.65);
  }

  .inline-stop-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .prefix-cwd {
    max-width: 180px;
    font-size: 11px;
    color: #94a3b8;
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    background: rgba(255, 255, 255, 0.05);
  }

  .block-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 7px 11px;
    background: rgba(255, 255, 255, 0.03);
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
  }

  .block-cmd {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 12.5px;
    min-width: 0;
    flex: 1;
  }

  .prompt-glyph {
    color: var(--terminal-fg);
    font-weight: 700;
    user-select: none;
  }

  .cmd-text {
    color: #f8fafc;
    font-weight: 500;
    word-break: break-all;
  }

  .block-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .block-time {
    font-size: 10.5px;
    color: #64748b;
  }

  .block-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
  }

  .blk-btn {
    width: 22px;
    height: 22px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: #94a3b8;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .blk-btn:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.08);
    color: #f8fafc;
  }

  .blk-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .block-output {
    padding: 10px 12px;
    margin: 0;
    font-size: 12.5px;
    line-height: 1.6;
    color: #cbd5e1;
    overflow-x: auto;
    white-space: pre;
  }

  .block-output.wrap {
    white-space: pre-wrap;
    word-break: break-word;
  }

  .block-output.is-err {
    color: #fca5a5;
  }

  .block-running,
  .block-empty {
    padding: 8px 12px;
    font-size: 11.5px;
    color: #64748b;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .spin-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    border: 1.5px solid var(--accent);
    border-top-color: transparent;
    animation: cap-spin 0.7s linear infinite;
  }

  /* Bottom Prompt Bar */
  .prompt-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 12px;
    background: rgba(15, 17, 24, 0.96);
    border-top: 1px solid rgba(255, 255, 255, 0.10);
    flex-shrink: 0;
    transition: border-color var(--transition-fast);
  }

  .prompt-bar:focus-within {
    border-top-color: var(--accent-border);
  }

  .prompt-prefix {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    user-select: none;
  }

  .prefix-tag {
    font-size: 10.5px;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: rgba(52, 211, 153, 0.14);
    color: var(--terminal-fg);
    font-weight: 600;
  }

  .prefix-dollar {
    color: var(--terminal-fg);
    font-weight: 700;
    font-size: 13px;
  }

  .prompt-input {
    flex: 1;
    min-width: 0;
    height: 28px;
    border: none;
    background: transparent;
    color: #f8fafc;
    font-size: 13px;
    outline: none;
    caret-color: var(--terminal-fg);
  }

  .prompt-input:focus,
  .prompt-input:focus-visible {
    outline: none;
    border-color: transparent;
    box-shadow: none;
  }

  .prompt-input::placeholder {
    color: #475569;
  }

  .prompt-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .hist-count {
    font-size: 10.5px;
    color: #64748b;
  }

  .ws-cwd-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 220px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
  }

  .ws-cwd-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .ws-cwd-pill.active {
    border-color: var(--border-focus);
    background: var(--accent-soft);
    color: var(--accent);
  }

  /* Slim Embedded Mode (QuickTerminalDrawer) */
  .terminal-page.embedded .term-chrome {
    height: 30px;
    padding: 0 8px;
    gap: 6px;
    background: var(--bg-surface);
  }

  .terminal-page.embedded .tab-add {
    width: 22px;
    height: 22px;
    padding: 0;
    justify-content: center;
  }

  .terminal-page.embedded .chrome-actions {
    gap: 2px;
  }

  .terminal-page.embedded .presets-bar {
    padding: 5px 10px;
  }

  .terminal-page.embedded .console-surface {
    padding: 10px 12px;
    gap: 8px;
  }

  .terminal-page.embedded .welcome-banner {
    padding: 10px 12px;
    gap: 8px;
    max-width: none;
  }

  .terminal-page.embedded .welcome-icon {
    width: 28px;
    height: 28px;
  }

  .terminal-page.embedded .welcome-hints {
    padding-top: 6px;
    gap: 10px;
  }

  .terminal-page.embedded .prompt-bar {
    padding: 6px 10px;
    gap: 8px;
  }

  .terminal-page.embedded .prompt-input {
    height: 24px;
    font-size: 12.5px;
  }
</style>
