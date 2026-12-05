<script>
  import { onMount, tick } from 'svelte'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import {
    workspacesList,
    activeWorkspace,
    workspacesLoading,
    workspaceCreateModalOpen,
    refreshWorkspaces,
    switchWorkspace,
    openWorkspaceInFinder,
    shortenWorkspacePath,
  } from '../lib/workspaceState.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'

  export let onManageAll = null
  export let onOpenCreate = null
  export let onOpenTerminal = null

  let open = false
  let searchQuery = ''
  let switchingId = ''
  let rootEl = null
  let searchInputEl = null

  onMount(() => {
    if ($workspacesList.length === 0 && !$workspacesLoading) {
      refreshWorkspaces().catch(() => {})
    }
  })

  $: showSearch = $workspacesList.length > 4
  $: normalizedQuery = searchQuery.trim().toLowerCase()
  $: filteredWorkspaces = !normalizedQuery
    ? $workspacesList
    : $workspacesList.filter((ws) => {
        const hay = [
          ws.name,
          ws.package_name,
          ws.workspace_dir,
          ws.target_apk,
          ...(ws.scoped_domains || []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        return hay.includes(normalizedQuery)
      })

  $: activeProgressComplete =
    Boolean($activeWorkspace) &&
    ($activeWorkspace.progress_pct >= 100 ||
      ($activeWorkspace.total_milestones > 0 &&
        $activeWorkspace.verified_milestones >= $activeWorkspace.total_milestones))

  $: activeHasBlockers = Boolean($activeWorkspace && $activeWorkspace.pending_blockers > 0)

  $: triggerTooltip = $activeWorkspace
    ? $t('workspace.switcher.tooltipWithPath', {
        name: $activeWorkspace.name,
        path: $privacyConfig.enabled
          ? maskTooltipPath($activeWorkspace.workspace_dir, $privacyConfig, { isDir: true }) || '—'
          : shortenWorkspacePath($activeWorkspace.workspace_dir, 56) || '—',
      })
    : $t('workspace.switcher.tooltipEmpty')

  async function toggleOpen() {
    open = !open
    if (open) {
      searchQuery = ''
      refreshWorkspaces().catch(() => {})
      if (showSearch) {
        await tick()
        searchInputEl?.focus?.()
      }
    }
  }

  function closePopover() {
    if (open) {
      open = false
      searchQuery = ''
    }
  }

  function handleWindowClick(e) {
    if (!open || !rootEl) return
    if (!rootEl.contains(e.target)) {
      closePopover()
    }
  }

  function handleWindowKeydown(e) {
    if (open && e.key === 'Escape') {
      e.preventDefault()
      closePopover()
    }
  }

  async function handleSelectWorkspace(ws) {
    if (!ws || !ws.id || switchingId) return
    if ($activeWorkspace?.id === ws.id) {
      closePopover()
      return
    }
    switchingId = ws.id
    try {
      const switched = await switchWorkspace(ws.id)
      toast.success(
        translate('workspace.toast.switched', { name: switched?.name || ws.name }),
      )
      closePopover()
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    } finally {
      switchingId = ''
    }
  }

  async function handleOpenFinder(ws, e) {
    if (e) e.stopPropagation()
    const targetId = ws?.id || $activeWorkspace?.id || ''
    if (!targetId) return
    try {
      await openWorkspaceInFinder(targetId, '')
      toast.info(translate('workspace.toast.finderOpened'))
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  function handleNewWorkspace() {
    closePopover()
    if (typeof onOpenCreate === 'function') {
      onOpenCreate()
    } else {
      workspaceCreateModalOpen.set(true)
    }
  }

  function handleManageAll() {
    closePopover()
    if (typeof onManageAll === 'function') {
      onManageAll()
    }
  }

  function handleOpenTerminal() {
    closePopover()
    if (typeof onOpenTerminal === 'function') {
      onOpenTerminal($activeWorkspace)
    }
  }

  function workspaceCaption(ws) {
    const parts = []
    if (ws.package_name) parts.push(ws.package_name)
    if (ws.scoped_domains?.length > 0) parts.push(ws.scoped_domains[0])
    return parts.join(' · ')
  }

  function swarmStatusTone(status) {
    if (status === 'running') return 'info'
    if (status === 'completed') return 'success'
    if (status === 'paused') return 'warning'
    if (status === 'error') return 'danger'
    return 'neutral'
  }
</script>

<svelte:window on:click={handleWindowClick} on:keydown={handleWindowKeydown} />

<div class="ws-switcher" bind:this={rootEl}>
  <button
    type="button"
    class="ws-trigger"
    class:open
    class:has-active={Boolean($activeWorkspace)}
    aria-haspopup="menu"
    aria-expanded={open}
    aria-label={$t('workspace.switcher.triggerAria')}
    title={triggerTooltip}
    on:click|stopPropagation={toggleOpen}
  >
    <span class="trigger-icon" aria-hidden="true">
      <Icon name={$activeWorkspace ? 'folder' : 'layers'} size={13} strokeWidth={1.8} />
    </span>

    <span class="trigger-name truncate">
      {$activeWorkspace?.name || $t('workspace.switcher.emptyName')}
    </span>

    {#if $activeWorkspace}
      <span
        class="trigger-progress mono tabular-nums"
        class:done={activeProgressComplete}
      >
        {#if activeProgressComplete}
          <Icon name="check" size={10} strokeWidth={2.4} />
        {:else}
          {$t('workspace.switcher.milestonesPill', {
            verified: $activeWorkspace.verified_milestones,
            total: $activeWorkspace.total_milestones,
          })}
        {/if}
      </span>
    {/if}

    {#if activeHasBlockers}
      <span
        class="blocker-dot"
        title={$t('workspace.switcher.blockersChip', {
          count: $activeWorkspace.pending_blockers,
        })}
        aria-hidden="true"
      ></span>
    {/if}

    <span class="trigger-chevron" class:rotated={open} aria-hidden="true">
      <Icon name="chevron-down" size={12} strokeWidth={2} />
    </span>
  </button>

  {#if open}
    <div class="ws-popover" role="menu" aria-label={$t('workspace.switcher.headerTitle')}>
      <div class="pop-header">
        <div class="pop-header-left">
          <Icon name="layers" size={13} />
          <span class="pop-title">{$t('workspace.switcher.headerTitle')}</span>
          {#if $workspacesList.length > 0}
            <span class="pop-count mono tabular-nums">{$workspacesList.length}</span>
          {/if}
        </div>
        <button
          type="button"
          class="pop-new-btn"
          on:click={handleNewWorkspace}
        >
          <Icon name="plus" size={12} strokeWidth={2.1} />
          <span>{$t('workspace.switcher.newBtn')}</span>
        </button>
      </div>

      {#if showSearch}
        <div class="pop-search-wrap">
          <span class="search-icon" aria-hidden="true">
            <Icon name="search" size={12} />
          </span>
          <input
            bind:this={searchInputEl}
            type="text"
            class="pop-search-input"
            bind:value={searchQuery}
            placeholder={$t('workspace.switcher.searchPlaceholder')}
          />
          {#if searchQuery}
            <button
              type="button"
              class="search-clear"
              aria-label={$t('workspace.hub.board.resetFilter')}
              on:click={() => (searchQuery = '')}
            >
              <Icon name="x" size={11} />
            </button>
          {/if}
        </div>
      {/if}

      <div class="pop-list">
        {#if filteredWorkspaces.length === 0}
          <div class="pop-empty">
            <Icon name="folder" size={16} strokeWidth={1.6} />
            <span>
              {$workspacesList.length === 0
                ? $t('workspace.switcher.emptyHint')
                : $t('workspace.switcher.noMatches')}
            </span>
          </div>
        {:else}
          {#each filteredWorkspaces as ws (ws.id)}
            {@const isCurrent = $activeWorkspace?.id === ws.id || ws.active}
            {@const caption = workspaceCaption(ws)}
            {@const isComplete = ws.progress_pct >= 100}
            <div class="ws-row" class:current={isCurrent}>
              <button
                type="button"
                role="menuitemradio"
                aria-checked={isCurrent}
                class="ws-row-main"
                disabled={switchingId === ws.id}
                on:click={() => handleSelectWorkspace(ws)}
              >
                <span class="row-check" class:visible={isCurrent} aria-hidden="true">
                  {#if isCurrent}
                    <Icon name="check" size={12} strokeWidth={2.3} />
                  {/if}
                </span>

                <div class="row-body">
                  <div class="row-top">
                    <span class="row-name truncate">{ws.name}</span>
                    <div class="row-chips">
                      {#if ws.swarm_status && ws.swarm_status !== 'idle'}
                        <span class="mini-chip tone-{swarmStatusTone(ws.swarm_status)}">
                          {#if ws.swarm_status === 'running'}
                            <span class="live-dot"></span>
                          {/if}
                          {$t(`workspace.hub.status.${ws.swarm_status}`)}
                        </span>
                      {/if}
                      {#if ws.pending_blockers > 0}
                        <span class="mini-chip tone-warning tabular-nums">
                          {$t('workspace.switcher.blockersChip', { count: ws.pending_blockers })}
                        </span>
                      {/if}
                      {#if ws.audit_score > 0}
                        <span class="mini-chip tone-neutral mono tabular-nums">
                          {$t('workspace.switcher.auditChip', { score: ws.audit_score })}
                        </span>
                      {/if}
                    </div>
                  </div>

                  {#if caption}
                    <div class="row-caption truncate">{caption}</div>
                  {/if}

                  <div class="row-progress">
                    <div class="progress-track">
                      <div
                        class="progress-fill"
                        class:complete={isComplete}
                        style="width: {ws.progress_pct}%;"
                      ></div>
                    </div>
                    <span class="progress-pct mono tabular-nums">
                      {$t('workspace.switcher.progressPct', { pct: ws.progress_pct })}
                    </span>
                  </div>

                  {#if ws.workspace_dir}
                    <div
                      class="row-path mono truncate"
                      class:privacy-blur-target={$privacyConfig.enabled}
                      title={maskTooltipPath(ws.workspace_dir, $privacyConfig, { isDir: true })}
                    >
                      {$privacyConfig.enabled
                        ? maskLocalPath(ws.workspace_dir, $privacyConfig, { isDir: true })
                        : shortenWorkspacePath(ws.workspace_dir, 38)}
                    </div>
                  {/if}
                </div>
              </button>

              {#if ws.workspace_dir}
                <button
                  type="button"
                  class="row-finder-btn"
                  title={$t('workspace.switcher.openFinderRowTooltip')}
                  aria-label={$t('workspace.switcher.openFinderRowTooltip')}
                  on:click={(e) => handleOpenFinder(ws, e)}
                >
                  <Icon name="external-link" size={12} />
                </button>
              {/if}
            </div>
          {/each}
        {/if}
      </div>

      <div class="pop-footer">
        <button
          type="button"
          class="footer-btn primary-link"
          on:click={handleManageAll}
        >
          <Icon name="layers" size={12} />
          <span class="truncate">{$t('workspace.switcher.manageAllBtn')}</span>
        </button>

        <div class="footer-actions">
          {#if typeof onOpenTerminal === 'function' && $activeWorkspace}
            <button
              type="button"
              class="footer-icon-btn"
              title={$t('workspace.switcher.openTerminalTooltip')}
              aria-label={$t('workspace.switcher.openTerminalTooltip')}
              on:click={handleOpenTerminal}
            >
              <Icon name="terminal" size={12} />
            </button>
          {/if}
          <button
            type="button"
            class="footer-btn"
            disabled={!$activeWorkspace?.workspace_dir}
            title={$t('workspace.switcher.openFinderFooterBtn')}
            on:click={(e) => handleOpenFinder($activeWorkspace, e)}
          >
            <Icon name="folder" size={12} />
            <span class="truncate">{$t('workspace.switcher.openFinderFooterBtn')}</span>
          </button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .ws-switcher {
    position: relative;
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .ws-trigger {
    height: 28px;
    max-width: 224px;
    padding: 0 8px 0 9px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .ws-trigger:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .ws-trigger.has-active {
    color: var(--text-primary);
  }

  .ws-trigger.open {
    background: var(--bg-active);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .trigger-icon {
    display: inline-flex;
    align-items: center;
    color: var(--accent);
    flex-shrink: 0;
  }

  .trigger-name {
    max-width: 118px;
    min-width: 0;
    font-weight: 500;
  }

  .trigger-progress {
    height: 17px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .trigger-progress.done {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .blocker-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-warning);
    flex-shrink: 0;
  }

  .trigger-chevron {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    transition: transform var(--transition-fast);
    flex-shrink: 0;
  }

  .trigger-chevron.rotated {
    transform: rotate(180deg);
  }

  /* Popover */
  .ws-popover {
    position: absolute;
    top: calc(100% + 6px);
    right: 0;
    width: 348px;
    max-width: calc(100vw - 24px);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    z-index: var(--z-dropdown);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .pop-header {
    padding: 10px 12px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .pop-header-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-primary);
    min-width: 0;
  }

  .pop-header-left :global(.cap-icon) {
    color: var(--accent);
  }

  .pop-title {
    font-size: var(--text-sm);
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  .pop-count {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    background: var(--bg-subtle);
    padding: 1px 6px;
    border-radius: var(--radius-full);
  }

  .pop-new-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .pop-new-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .pop-search-wrap {
    padding: 8px 10px 6px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    gap: 6px;
    position: relative;
  }

  .search-icon {
    position: absolute;
    left: 18px;
    display: inline-flex;
    color: var(--text-muted);
    pointer-events: none;
  }

  .pop-search-input {
    width: 100%;
    height: 28px;
    padding: 0 26px 0 26px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    transition: border-color var(--transition-fast);
  }

  .pop-search-input::placeholder {
    color: var(--text-faint);
  }

  .pop-search-input:focus {
    border-color: var(--accent-border);
  }

  .search-clear {
    position: absolute;
    right: 16px;
    width: 18px;
    height: 18px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    border-radius: var(--radius-xs);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .pop-list {
    max-height: 320px;
    overflow-y: auto;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .pop-empty {
    padding: 24px 12px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
    font-size: var(--text-xs);
    text-align: center;
  }

  .ws-row {
    display: flex;
    align-items: flex-start;
    gap: 4px;
    border-radius: var(--radius-md);
    border: 1px solid transparent;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .ws-row:hover {
    background: var(--bg-hover);
  }

  .ws-row.current {
    background: var(--bg-active);
    border-color: var(--border-subtle);
  }

  .ws-row-main {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 8px 6px 8px 8px;
    display: flex;
    align-items: flex-start;
    gap: 8px;
    text-align: left;
    cursor: pointer;
  }

  .ws-row-main:disabled {
    opacity: 0.6;
    cursor: wait;
  }

  .row-check {
    width: 16px;
    height: 16px;
    margin-top: 1px;
    border-radius: var(--radius-full);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    color: var(--accent);
    background: transparent;
  }

  .row-check.visible {
    background: var(--accent-soft);
  }

  .row-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .row-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }

  .row-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .row-chips {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .mini-chip {
    height: 16px;
    padding: 0 5px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    white-space: nowrap;
  }

  .mini-chip.tone-info {
    color: var(--status-info);
    background: var(--status-info-bg);
  }

  .mini-chip.tone-success {
    color: var(--status-success);
    background: var(--status-success-bg);
  }

  .mini-chip.tone-warning {
    color: var(--status-warning);
    background: var(--status-warning-bg);
  }

  .mini-chip.tone-danger {
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .mini-chip.tone-neutral {
    color: var(--text-secondary);
    background: var(--bg-subtle);
  }

  .live-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    animation: cap-pulse 1.6s ease-in-out infinite;
  }

  .row-caption {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-tight);
  }

  .row-progress {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 1px;
  }

  .progress-track {
    flex: 1;
    height: 4px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .progress-fill.complete {
    background: var(--status-success);
  }

  .progress-pct {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    min-width: 28px;
    text-align: right;
  }

  .row-path {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    line-height: var(--leading-tight);
  }

  .row-finder-btn {
    width: 24px;
    height: 24px;
    margin: 6px 6px 0 0;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    opacity: 0.65;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      opacity var(--transition-fast);
  }

  .ws-row:hover .row-finder-btn {
    opacity: 1;
  }

  .row-finder-btn:hover {
    background: var(--bg-subtle);
    color: var(--text-primary);
  }

  /* Footer */
  .pop-footer {
    padding: 8px 10px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .footer-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }

  .footer-btn {
    height: 26px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    min-width: 0;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .footer-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .footer-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .footer-btn.primary-link {
    color: var(--accent);
  }

  .footer-btn.primary-link:hover {
    background: var(--accent-soft);
  }

  .footer-icon-btn {
    width: 26px;
    height: 26px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .footer-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }
</style>
