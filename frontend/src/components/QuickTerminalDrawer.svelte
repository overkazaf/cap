<script>
  import { onDestroy } from 'svelte'
  import { fly } from 'svelte/transition'
  import '../lib/locales/tools.js'
  import { t } from '../lib/i18n.js'
  import { isMac, MOD_LABEL } from '../lib/shortcuts.js'
  import {
    activeWorkspace,
    workspaceTerminalUseCwd,
    shortenWorkspacePath,
  } from '../lib/workspaceState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
  } from '../lib/privacyState.js'
  import {
    quickShellOpen,
    quickShellHeight,
    activeTerminalTab,
    QUICK_SHELL_DEFAULT_HEIGHT,
    QUICK_SHELL_MIN_HEIGHT,
    QUICK_SHELL_MAX_HEIGHT,
    setQuickShellHeight,
    closeQuickShell,
    openFullTerminal,
  } from '../lib/terminalState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Kbd from './Kbd.svelte'
  import Terminal from '../pages/Terminal.svelte'

  const fullTermKeys = isMac ? ['Mod', '⇧', 'T'] : ['Mod', 'Shift', 'T']
  const fullTermLabel = isMac ? `${MOD_LABEL}⇧T` : `${MOD_LABEL}+Shift+T`
  const quickShellKeys = isMac ? ['⌃', '`'] : ['Ctrl', '`']
  const quickShellLabel = isMac ? '⌃`' : 'Ctrl+`'

  let drawerEl = null
  let resizing = false
  let dragStartY = 0
  let dragStartHeight = QUICK_SHELL_DEFAULT_HEIGHT
  let prevBodyCursor = ''
  let prevBodyUserSelect = ''

  function computeMaxDrawerHeight() {
    if (typeof window === 'undefined') return QUICK_SHELL_MAX_HEIGHT
    return Math.max(
      QUICK_SHELL_MIN_HEIGHT,
      Math.min(QUICK_SHELL_MAX_HEIGHT, Math.floor(window.innerHeight - 96)),
    )
  }

  function handleWindowMouseMove(e) {
    if (!resizing) return
    const deltaY = dragStartY - e.clientY
    setQuickShellHeight(dragStartHeight + deltaY, {
      persist: false,
      maxHeight: computeMaxDrawerHeight(),
    })
  }

  function handleWindowMouseUp() {
    stopResize(true)
  }

  function stopResize(persist = true) {
    if (!resizing) return
    resizing = false
    if (typeof window !== 'undefined') {
      window.removeEventListener('mousemove', handleWindowMouseMove)
      window.removeEventListener('mouseup', handleWindowMouseUp)
    }
    if (typeof document !== 'undefined' && document.body) {
      document.body.style.cursor = prevBodyCursor
      document.body.style.userSelect = prevBodyUserSelect
    }
    if (persist) {
      setQuickShellHeight($quickShellHeight, {
        persist: true,
        maxHeight: computeMaxDrawerHeight(),
      })
    }
  }

  function handleResizeStart(e) {
    if (e.button !== 0) return
    e.preventDefault()
    dragStartY = e.clientY
    const renderedHeight = drawerEl ? Math.round(drawerEl.getBoundingClientRect().height) : 0
    dragStartHeight = renderedHeight >= QUICK_SHELL_MIN_HEIGHT ? renderedHeight : $quickShellHeight
    resizing = true
    if (typeof document !== 'undefined' && document.body) {
      prevBodyCursor = document.body.style.cursor
      prevBodyUserSelect = document.body.style.userSelect
      document.body.style.cursor = 'ns-resize'
      document.body.style.userSelect = 'none'
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('mousemove', handleWindowMouseMove)
      window.addEventListener('mouseup', handleWindowMouseUp)
    }
  }

  function handleResizeReset() {
    setQuickShellHeight(QUICK_SHELL_DEFAULT_HEIGHT, {
      persist: true,
      maxHeight: computeMaxDrawerHeight(),
    })
  }

  function handleResizeKeydown(e) {
    if (e.key === 'ArrowUp') {
      e.preventDefault()
      setQuickShellHeight($quickShellHeight + 24, {
        persist: true,
        maxHeight: computeMaxDrawerHeight(),
      })
    } else if (e.key === 'ArrowDown') {
      e.preventDefault()
      setQuickShellHeight($quickShellHeight - 24, {
        persist: true,
        maxHeight: computeMaxDrawerHeight(),
      })
    } else if (e.key === 'Home') {
      e.preventDefault()
      setQuickShellHeight(computeMaxDrawerHeight(), {
        persist: true,
        maxHeight: computeMaxDrawerHeight(),
      })
    } else if (e.key === 'End') {
      e.preventDefault()
      setQuickShellHeight(QUICK_SHELL_MIN_HEIGHT, {
        persist: true,
        maxHeight: computeMaxDrawerHeight(),
      })
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      handleResizeReset()
    }
  }

  $: activeCwd = String($activeTerminalTab?.cwd || '').trim()
  $: workspaceDir = String($activeWorkspace?.workspace_dir || '').trim()
  $: showDistinctLiveCwd = Boolean(activeCwd && activeCwd !== workspaceDir)

  onDestroy(() => {
    stopResize(false)
  })
</script>

{#if $quickShellOpen}
  <section
    bind:this={drawerEl}
    class="quick-shell-drawer"
    class:is-resizing={resizing}
    style="height: {$quickShellHeight}px"
    aria-label={$t('tools.terminal.quickShell.drawerAria')}
    transition:fly={{ y: 20, duration: 140 }}
  >
    <button
      type="button"
      class="qs-resize-handle"
      aria-label={$t('tools.terminal.quickShell.resizeHandleAria')}
      title={$t('tools.terminal.quickShell.resizeHandleTitle')}
      on:mousedown={handleResizeStart}
      on:dblclick={handleResizeReset}
      on:keydown={handleResizeKeydown}
    >
      <span class="qs-resize-grip" aria-hidden="true"></span>
    </button>

    <header class="qs-header">
      <div class="qs-header-left">
        <span class="qs-title-icon">
          <Icon name="terminal" size={13} />
        </span>
        <span class="qs-title">{$t('tools.terminal.quickShell.title')}</span>

        {#if $activeTerminalTab?.running}
          <Badge variant="accent" size="xs" dot pulse>{$t('tools.terminal.runningBadge')}</Badge>
        {/if}

        {#if workspaceDir}
          {@const wsTipPath = maskTooltipPath(workspaceDir, $privacyConfig, { isDir: true })}
          <button
            type="button"
            class="qs-cwd-pill"
            class:active={$workspaceTerminalUseCwd}
            aria-pressed={$workspaceTerminalUseCwd}
            title={$workspaceTerminalUseCwd
              ? $t('workspace.terminal.cwdActiveTooltip', { path: wsTipPath })
              : $t('workspace.terminal.cwdInactiveTooltip', { path: wsTipPath })}
            on:click={() => workspaceTerminalUseCwd.update((v) => !v)}
          >
            <Icon name="folder" size={11} />
            <span class="mono truncate" class:privacy-blur-target={$privacyConfig.enabled}>
              {$privacyConfig.enabled
                ? maskLocalPath(workspaceDir, $privacyConfig, { isDir: true })
                : shortenWorkspacePath(workspaceDir, 28)}
            </span>
          </button>
        {/if}

        {#if showDistinctLiveCwd}
          {@const liveTipPath = maskTooltipPath(activeCwd, $privacyConfig, { isDir: true })}
          <span
            class="qs-live-cwd mono truncate"
            class:privacy-blur-target={$privacyConfig.enabled}
            title={$t('tools.terminal.quickShell.cwdTooltip', { path: liveTipPath })}
          >
            <Icon name="folder" size={11} />
            <span class="truncate">
              {$privacyConfig.enabled
                ? maskLocalPath(activeCwd, $privacyConfig, { isDir: true })
                : shortenWorkspacePath(activeCwd, 32)}
            </span>
          </span>
        {/if}
      </div>

      <div class="qs-header-right">
        <button
          type="button"
          class="qs-btn qs-btn-max"
          title={$t('tools.terminal.quickShell.maximizeTitle', { shortcut: fullTermLabel })}
          on:click={() => openFullTerminal()}
        >
          <Icon name="maximize" size={12} />
          <span>{$t('tools.terminal.quickShell.maximizeBtn')}</span>
          <Kbd keys={fullTermKeys} size="xs" />
        </button>

        <button
          type="button"
          class="qs-btn qs-btn-close"
          title={$t('tools.terminal.quickShell.closeTitle', { shortcut: quickShellLabel })}
          aria-label={$t('tools.terminal.quickShell.closeAria')}
          on:click={closeQuickShell}
        >
          <Kbd keys={quickShellKeys} size="xs" />
          <Icon name="x" size={13} />
        </button>
      </div>
    </header>

    <div class="qs-body">
      <Terminal embedded={true} />
    </div>
  </section>
{/if}

<style>
  .quick-shell-drawer {
    position: absolute;
    left: 0;
    right: 0;
    bottom: var(--statusbar-height);
    z-index: 80;
    min-height: 180px;
    max-height: calc(100% - var(--topbar-height) - var(--statusbar-height) - 16px);
    display: flex;
    flex-direction: column;
    background: var(--terminal-bg);
    border-top: 1px solid var(--border-strong);
    box-shadow: 0 -10px 30px rgba(0, 0, 0, 0.48);
    overflow: hidden;
  }

  .quick-shell-drawer.is-resizing {
    border-top-color: var(--accent);
  }

  .qs-resize-handle {
    width: 100%;
    height: 8px;
    flex-shrink: 0;
    border: none;
    padding: 0;
    background: var(--bg-header);
    cursor: ns-resize;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background var(--transition-fast);
  }

  .qs-resize-handle:hover,
  .qs-resize-handle:focus-visible,
  .quick-shell-drawer.is-resizing .qs-resize-handle {
    background: var(--bg-hover);
    box-shadow: none;
  }

  .qs-resize-grip {
    width: 38px;
    height: 3px;
    border-radius: var(--radius-full);
    background: var(--border-strong);
    transition: background var(--transition-fast), width var(--transition-fast);
  }

  .qs-resize-handle:hover .qs-resize-grip,
  .qs-resize-handle:focus-visible .qs-resize-grip,
  .quick-shell-drawer.is-resizing .qs-resize-grip {
    width: 56px;
    background: var(--accent);
  }

  .qs-header {
    height: 32px;
    flex-shrink: 0;
    padding: 0 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    user-select: none;
  }

  .qs-header-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .qs-title-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--terminal-fg);
    flex-shrink: 0;
  }

  .qs-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .qs-cwd-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 240px;
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    min-width: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .qs-cwd-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .qs-cwd-pill.active {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .qs-live-cwd {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 260px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 10.5px;
    min-width: 0;
  }

  .qs-header-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .qs-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .qs-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .qs-btn-max:hover {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .qs-btn-close {
    padding: 0 6px;
  }

  .qs-btn-close:hover {
    border-color: var(--status-danger-border);
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .qs-body {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
</style>
