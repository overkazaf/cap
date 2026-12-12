<script>
  import { onMount, tick } from 'svelte'
  import '../lib/locales/platform.js'
  import '../lib/locales/pipeline.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatBytes, formatCount, formatTime } from '../lib/format.js'
  import {
    TARGET_PLATFORMS,
    activeTargetPlatform,
    getPersistedPlatform,
    getPlatformStorageKey,
    setActiveTargetPlatform,
  } from '../lib/platformWorkflow.js'
  import { refreshRECases } from '../lib/notebookState.js'
  import {
    WORKSPACE_MILESTONE_KEYS,
    workspacesList,
    activeWorkspace,
    workspacesLoading,
    workspaceFiles,
    workspaceFilesLoading,
    workspaceCreateModalOpen,
    refreshWorkspaces,
    createWorkspace,
    switchWorkspace,
    updateWorkspaceConfig,
    deleteWorkspace,
    pickWorkspaceDirectory,
    pickAPKFile,
    refreshWorkspaceFiles,
    readWorkspaceFile,
    openWorkspaceInFinder,
    parseScopedDomains,
    shortenWorkspacePath,
    apkBasename,
  } from '../lib/workspaceState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  export let onOpenSwarm = null
  export let onOpenTerminal = null
  export let onSelectOverview = null

  const FILE_GROUP_ORDER = ['scripts', 'archive', 'deploy', 'reports', 'evidence', 'root']
  const FILE_CATEGORY_TABS = ['all', 'scripts', 'evidence', 'archive', 'deploy', 'reports']
  const CODE_EXTS = new Set([
    '.py',
    '.js',
    '.mjs',
    '.cjs',
    '.ts',
    '.tsx',
    '.go',
    '.java',
    '.kt',
    '.c',
    '.cc',
    '.cpp',
    '.h',
    '.hpp',
    '.rs',
    '.sh',
    '.bash',
    '.zsh',
    '.rb',
    '.php',
    '.yaml',
    '.yml',
    '.toml',
    '.ini',
    '.conf',
    '.dockerfile',
    '.sql',
    '.svelte',
    '.css',
    '.html',
  ])
  const DATA_EXTS = new Set(['.json', '.jsonl', '.xml', '.proto', '.har', '.csv'])

  // View state
  let activeSubView = 'board' // 'board' | 'files'
  let boardSearch = ''
  let boardFilter = 'all' // 'all' | 'active' | 'blocked' | 'completed'
  let switchingId = ''

  // Inline 2-step delete state
  let confirmDeleteId = ''
  let confirmDeleteFiles = false
  let deletingId = ''

  // File explorer state
  let fileCategory = 'all'
  let fileSearch = ''
  let collapsedGroups = {}
  let selectedFilePath = ''
  let filePreview = null
  let filePreviewLoading = false
  let filePreviewError = ''
  let fileReadSeq = 0
  let lastLoadedFilesWorkspaceId = ''

  // Create / Rebind modal state
  let modalOpen = false
  let modalMode = 'create' // 'create' | 'edit'
  let editingWorkspace = null
  let formName = ''
  let formDirMode = 'default' // 'default' | 'custom'
  let formWorkspaceDir = ''
  let formMigrateFiles = true
  let formTargetApk = ''
  let formPackageName = ''
  let formTargetSo = ''
  let formPlatform = 'android'
  let formDomainsText = ''
  let formDescription = ''
  let formError = ''
  let formSaving = false
  let nameInputEl = null

  onMount(() => {
    refreshWorkspaces().catch(() => {})
  })

  // Listen for external requests to open the Create Workspace modal
  $: if ($workspaceCreateModalOpen) {
    workspaceCreateModalOpen.set(false)
    openCreateModal()
  }

  // Automatically load files when entering File Explorer or switching active workspace
  $: activeId = $activeWorkspace?.id || ''
  $: if (activeSubView === 'files' && activeId && activeId !== lastLoadedFilesWorkspaceId) {
    lastLoadedFilesWorkspaceId = activeId
    selectedFilePath = ''
    filePreview = null
    filePreviewError = ''
    void loadFilesForActive(activeId)
  }

  $: if (!activeId && lastLoadedFilesWorkspaceId) {
    lastLoadedFilesWorkspaceId = ''
    selectedFilePath = ''
    filePreview = null
    filePreviewError = ''
  }

  // Board filtering
  $: normalizedBoardQuery = boardSearch.trim().toLowerCase()
  $: boardCounts = {
    all: $workspacesList.length,
    active: $workspacesList.filter((w) => w.progress_pct < 100 && w.pending_blockers === 0).length,
    blocked: $workspacesList.filter((w) => w.pending_blockers > 0).length,
    completed: $workspacesList.filter((w) => w.progress_pct >= 100).length,
  }

  $: filteredWorkspaces = $workspacesList.filter((ws) => {
    if (boardFilter === 'active' && (ws.progress_pct >= 100 || ws.pending_blockers > 0)) return false
    if (boardFilter === 'blocked' && ws.pending_blockers <= 0) return false
    if (boardFilter === 'completed' && ws.progress_pct < 100) return false
    if (!normalizedBoardQuery) return true
    const hay = [
      ws.name,
      ws.description,
      ws.package_name,
      ws.target_apk,
      ws.target_so,
      ws.workspace_dir,
      ...(ws.scoped_domains || []),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(normalizedBoardQuery)
  })

  // File explorer entries & grouping
  $: allFileEntries = ($workspaceFiles?.entries || []).filter((entry) => entry && !entry.is_dir)
  $: normalizedFileQuery = fileSearch.trim().toLowerCase()

  $: fileCategoryCounts = (() => {
    const counts = {
      all: allFileEntries.length,
      scripts: 0,
      evidence: 0,
      archive: 0,
      deploy: 0,
      reports: 0,
      root: 0,
    }
    for (const entry of allFileEntries) {
      if (counts[entry.category] !== undefined) {
        counts[entry.category] += 1
      } else {
        counts.root += 1
      }
    }
    return counts
  })()

  $: filteredFileEntries = allFileEntries.filter((entry) => {
    if (fileCategory !== 'all' && entry.category !== fileCategory) return false
    if (!normalizedFileQuery) return true
    const hay = `${entry.rel_path} ${entry.name} ${entry.category}`.toLowerCase()
    return hay.includes(normalizedFileQuery)
  })

  $: groupedFiles = (() => {
    const buckets = new Map(FILE_GROUP_ORDER.map((cat) => [cat, []]))
    for (const entry of filteredFileEntries) {
      const key = buckets.has(entry.category) ? entry.category : 'root'
      buckets.get(key).push(entry)
    }
    return FILE_GROUP_ORDER.map((key) => {
      const files = (buckets.get(key) || []).slice().sort((a, b) => a.rel_path.localeCompare(b.rel_path))
      return {
        key,
        dirLabel: key === 'root' ? $t('workspace.hub.files.categories.root') : `${key}/`,
        files,
      }
    }).filter((g) => g.files.length > 0)
  })()

  $: selectedFileEntry =
    allFileEntries.find((e) => e.rel_path === selectedFilePath) || null

  $: previewLines =
    filePreview && !filePreview.is_binary && typeof filePreview.content === 'string'
      ? filePreview.content.length === 0
        ? []
        : filePreview.content.split(/\r?\n/)
      : []

  // Modal derived helpers
  $: parsedModalDomains = parseScopedDomains(formDomainsText)
  $: showMigrateCheckbox =
    modalMode === 'edit' &&
    Boolean(editingWorkspace) &&
    ((formDirMode === 'custom' &&
      formWorkspaceDir.trim() !== '' &&
      formWorkspaceDir.trim() !== (editingWorkspace.workspace_dir || '').trim()) ||
      (formDirMode === 'default' && Boolean(editingWorkspace.is_custom_dir)))

  async function loadFilesForActive(targetId = activeId) {
    if (!targetId) return
    try {
      const res = await refreshWorkspaceFiles(targetId)
      const files = (res?.entries || []).filter((e) => e && !e.is_dir)
      if (selectedFilePath && files.some((f) => f.rel_path === selectedFilePath)) {
        await selectFile(selectedFilePath, targetId)
      } else if (files.length > 0 && !selectedFilePath) {
        const preferred =
          files.find((f) => f.category === 'scripts') ||
          files.find((f) => f.name.endsWith('.json') || f.name.endsWith('.md')) ||
          files[0]
        if (preferred) {
          await selectFile(preferred.rel_path, targetId)
        }
      } else if (files.length === 0) {
        selectedFilePath = ''
        filePreview = null
        filePreviewError = ''
      }
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  async function handleRefreshAll() {
    try {
      const res = await refreshWorkspaces()
      const currentId = res?.active?.id || activeId
      if (activeSubView === 'files' && currentId) {
        lastLoadedFilesWorkspaceId = currentId
        await loadFilesForActive(currentId)
      }
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  async function handleSwitchWorkspace(ws, opts = {}) {
    if (!ws || !ws.id) return false
    if ($activeWorkspace?.id === ws.id && ws.active) {
      if (opts.openOverview && typeof onSelectOverview === 'function') {
        onSelectOverview(ws)
      }
      return true
    }
    switchingId = ws.id
    try {
      const switched = await switchWorkspace(ws.id)
      if (!opts.silent) {
        toast.success(
          translate('workspace.toast.switched', { name: switched?.name || ws.name }),
        )
      }
      if (opts.openOverview && typeof onSelectOverview === 'function') {
        onSelectOverview(switched || ws)
      }
      return true
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
      return false
    } finally {
      switchingId = ''
    }
  }

  async function handleOpenSwarmFor(ws) {
    if (!ws) return
    const ok = await handleSwitchWorkspace(ws, { silent: true })
    if (ok && typeof onOpenSwarm === 'function') {
      onOpenSwarm(ws)
    }
  }

  async function handleBrowseFilesFor(ws) {
    if (!ws) return
    const ok = await handleSwitchWorkspace(ws, { silent: true })
    if (!ok) return
    activeSubView = 'files'
    fileCategory = 'all'
    fileSearch = ''
    lastLoadedFilesWorkspaceId = ws.id
    selectedFilePath = ''
    filePreview = null
    filePreviewError = ''
    await loadFilesForActive(ws.id)
  }

  async function handleOpenFinder(wsOrId, relPath = '') {
    const id = typeof wsOrId === 'string' ? wsOrId : wsOrId?.id || activeId
    if (!id) return
    try {
      await openWorkspaceInFinder(id, relPath)
      toast.info(translate('workspace.toast.finderOpened'))
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  function handleOpenTerminal(ws = $activeWorkspace) {
    if (typeof onOpenTerminal === 'function') {
      onOpenTerminal(ws)
    }
  }

  async function selectFile(relPath, targetCaseId = activeId) {
    const cleanPath = String(relPath || '').trim()
    if (!cleanPath || !targetCaseId) return
    selectedFilePath = cleanPath
    filePreviewLoading = true
    filePreviewError = ''
    const seq = ++fileReadSeq
    try {
      const content = await readWorkspaceFile(targetCaseId, cleanPath)
      if (seq !== fileReadSeq) return
      filePreview = content
    } catch (err) {
      if (seq !== fileReadSeq) return
      filePreview = null
      filePreviewError = err?.message || String(err)
    } finally {
      if (seq === fileReadSeq) {
        filePreviewLoading = false
      }
    }
  }

  function toggleGroup(groupKey) {
    collapsedGroups = {
      ...collapsedGroups,
      [groupKey]: !collapsedGroups[groupKey],
    }
  }

  function fileIconName(entry) {
    const ext = (entry?.ext || '').toLowerCase()
    if (DATA_EXTS.has(ext)) return 'code'
    if (CODE_EXTS.has(ext)) return 'file-code'
    if (ext === '.md' || ext === '.txt' || ext === '.log') return 'file-text'
    if (ext === '.apk' || ext === '.so' || ext === '.dex' || ext === '.zip' || ext === '.tar') {
      return 'box'
    }
    return 'file-text'
  }

  function fullSelectedFilePath() {
    const base = ($workspaceFiles?.workspace_dir || $activeWorkspace?.workspace_dir || '').replace(
      /[\\/]+$/,
      '',
    )
    if (!selectedFilePath) return base
    return base ? `${base}/${selectedFilePath}` : selectedFilePath
  }

  // 2-step inline delete handlers
  function startInlineDelete(ws) {
    confirmDeleteId = ws.id
    confirmDeleteFiles = false
  }

  function cancelInlineDelete() {
    confirmDeleteId = ''
    confirmDeleteFiles = false
  }

  async function executeInlineDelete(ws) {
    if (!ws || !ws.id || deletingId) return
    deletingId = ws.id
    const allowDeleteFiles = !ws.is_custom_dir && Boolean(confirmDeleteFiles)
    try {
      await deleteWorkspace(ws.id, allowDeleteFiles)
      toast.success(translate('workspace.toast.deleted', { name: ws.name }))
      confirmDeleteId = ''
      confirmDeleteFiles = false
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    } finally {
      deletingId = ''
    }
  }

  // Modal handlers
  async function openCreateModal() {
    modalMode = 'create'
    editingWorkspace = null
    formName = ''
    formDirMode = 'default'
    formWorkspaceDir = ''
    formMigrateFiles = true
    formTargetApk = ''
    formPackageName = ''
    formTargetSo = ''
    formPlatform = $activeTargetPlatform || 'android'
    formDomainsText = ''
    formDescription = ''
    formError = ''
    formSaving = false
    modalOpen = true
    await tick()
    nameInputEl?.focus?.()
  }

  async function openEditModal(ws) {
    if (!ws) return
    modalMode = 'edit'
    editingWorkspace = ws
    formName = ws.name || ''
    formDirMode = ws.is_custom_dir ? 'custom' : 'default'
    formWorkspaceDir = ws.is_custom_dir ? ws.workspace_dir || '' : ''
    formMigrateFiles = true
    formTargetApk = ws.target_apk || ''
    formPackageName = ws.package_name || ''
    formTargetSo = ws.target_so || ''
    formPlatform = getPersistedPlatform(ws.id)
    formDomainsText = (ws.scoped_domains || []).join(', ')
    formDescription = ws.description || ''
    formError = ''
    formSaving = false
    modalOpen = true
    await tick()
    nameInputEl?.focus?.()
  }

  function closeModal() {
    if (formSaving) return
    modalOpen = false
    formError = ''
  }

  function handleBackdropClick(e) {
    if (e.target === e.currentTarget) {
      closeModal()
    }
  }

  function handleWindowKeydown(e) {
    if (modalOpen && e.key === 'Escape') {
      e.preventDefault()
      closeModal()
    }
  }

  async function handlePickFolder() {
    try {
      const picked = await pickWorkspaceDirectory()
      if (picked) {
        formDirMode = 'custom'
        formWorkspaceDir = picked
        formError = ''
      }
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  function inferPlatformFromPath(filePath) {
    const lower = String(filePath || '').trim().toLowerCase()
    if (lower.endsWith('.ipa')) return 'ios'
    if (lower.endsWith('.wxapkg')) return 'miniapp'
    if (lower.endsWith('.har') || lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.wasm')) {
      return 'web'
    }
    if (lower.endsWith('.apk') || lower.endsWith('.xapk') || lower.endsWith('.apks') || lower.endsWith('.aab')) {
      return 'android'
    }
    if (lower.endsWith('.exe') || lower.endsWith('.dll') || lower.endsWith('.dylib') || lower.endsWith('.elf')) {
      return 'desktop'
    }
    return ''
  }

  async function handlePickApk() {
    try {
      const app = window?.go?.wailsgui?.App
      let picked = ''
      if (typeof app?.OpenFileDialog === 'function') {
        picked = String(
          (await app.OpenFileDialog(translate('pipeline.modal.pickTargetTitle'), [
            '*.apk',
            '*.xapk',
            '*.apks',
            '*.ipa',
            '*.wxapkg',
            '*.har',
            '*.so',
            '*.dylib',
            '*.dll',
            '*.exe',
          ])) || '',
        ).trim()
      } else {
        picked = await pickAPKFile()
      }
      if (picked) {
        formTargetApk = picked
        const inferred = inferPlatformFromPath(picked)
        if (inferred) {
          formPlatform = inferred
        }
        if (!formName.trim()) {
          const base = apkBasename(picked).replace(
            /\.(apk|xapk|apks|aab|ipa|wxapkg|har|so|dylib|dll|exe)$/i,
            '',
          )
          if (base) formName = base
        }
      }
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  async function handlePickTargetSo() {
    try {
      const app = window?.go?.wailsgui?.App
      if (typeof app?.OpenFileDialog !== 'function') {
        toast.warning(translate('pipeline.errors.filePickerUnavailable'))
        return
      }
      const picked = String(
        (await app.OpenFileDialog(translate('pipeline.modal.pickBinaryTitle'), [
          '*.so',
          '*.dylib',
          '*.dll',
          '*.dex',
          '*.bin',
        ])) || '',
      ).trim()
      if (picked) {
        formTargetSo = picked
      }
    } catch (err) {
      toast.error(
        translate('workspace.toast.actionFailed', { error: err?.message || String(err) }),
      )
    }
  }

  async function handleModalSubmit() {
    if (formSaving) return
    const cleanName = formName.trim()
    if (!cleanName) {
      formError = translate('workspace.hub.modal.nameRequired')
      return
    }
    const cleanDir = formDirMode === 'custom' ? formWorkspaceDir.trim() : ''
    if (formDirMode === 'custom' && !cleanDir) {
      formError = translate('workspace.hub.modal.dirPathRequired')
      return
    }

    formError = ''
    formSaving = true
    try {
      const cleanApk = formTargetApk.trim()
      const cleanPkg = formPackageName.trim()
      const cleanSo = formTargetSo.trim()
      const cleanDomains = parseScopedDomains(formDomainsText)
      if (modalMode === 'create') {
        const created = await createWorkspace({
          name: cleanName,
          description: formDescription.trim(),
          target_apk: cleanApk,
          package_name: cleanPkg,
          target_so: cleanSo,
          workspace_dir: cleanDir,
          scoped_domains: cleanDomains,
        })
        setActiveTargetPlatform(formPlatform, created?.id || '')
        toast.success(
          translate('workspace.toast.created', { name: created?.name || cleanName }),
        )
        modalOpen = false
      } else if (editingWorkspace) {
        const updated = await updateWorkspaceConfig({
          case_id: editingWorkspace.id,
          name: cleanName,
          description: formDescription.trim(),
          workspace_dir: cleanDir,
          scoped_domains: cleanDomains,
          migrate_files: showMigrateCheckbox ? Boolean(formMigrateFiles) : false,
        })
        const targetsChanged =
          cleanApk !== String(editingWorkspace.target_apk || '').trim() ||
          cleanPkg !== String(editingWorkspace.package_name || '').trim() ||
          cleanSo !== String(editingWorkspace.target_so || '').trim()
        const app = window?.go?.wailsgui?.App
        if (targetsChanged && typeof app?.UpsertRECase === 'function') {
          let existingCase = null
          if (typeof app?.GetRECase === 'function') {
            existingCase = await app.GetRECase(editingWorkspace.id).catch(() => null)
          }
          await app.UpsertRECase({
            id: editingWorkspace.id,
            name: cleanName,
            description: formDescription.trim(),
            target_apk: cleanApk,
            package_name: cleanPkg,
            target_so: cleanSo,
            target_domain: existingCase?.target_domain || '',
            apk_sha256: existingCase?.apk_sha256 || '',
            apk_size_bytes: Number(existingCase?.apk_size_bytes) || 0,
            native_libs: Array.isArray(existingCase?.native_libs) ? existingCase.native_libs : [],
            workspace_dir: cleanDir,
            scoped_domains: cleanDomains,
            status: existingCase?.status || editingWorkspace.status || 'active',
          })
          await Promise.all([
            refreshWorkspaces().catch(() => null),
            refreshRECases().catch(() => null),
          ])
        }
        if (editingWorkspace.id === String($activeWorkspace?.id || '').trim()) {
          setActiveTargetPlatform(formPlatform, editingWorkspace.id)
        } else {
          try {
            if (typeof localStorage !== 'undefined') {
              localStorage.setItem(getPlatformStorageKey(editingWorkspace.id), formPlatform)
            }
          } catch (_) {}
        }
        toast.success(
          translate('workspace.toast.updated', { name: updated?.name || cleanName }),
        )
        modalOpen = false
      }
    } catch (err) {
      formError = err?.message || String(err)
    } finally {
      formSaving = false
    }
  }

  function swarmTone(status) {
    if (status === 'running') return 'info'
    if (status === 'completed') return 'success'
    if (status === 'paused') return 'warning'
    if (status === 'error') return 'danger'
    return 'neutral'
  }

  function auditTone(ws) {
    if (ws.audit_verdict === 'verified' || ws.audit_score >= 85) return 'success'
    if (ws.audit_verdict === 'fixation_risk' || ws.fixation_risk_level === 'high') return 'danger'
    if (ws.audit_verdict === 'needs_falsification' || ws.audit_score >= 60) return 'warning'
    return 'neutral'
  }
</script>

<svelte:window on:keydown={handleWindowKeydown} />

<section class="ws-hub">
  <!-- Top Header Strip -->
  <header class="hub-header">
    <div class="header-left">
      <div class="title-row">
        <span class="title-icon" aria-hidden="true">
          <Icon name="layers" size={16} strokeWidth={1.8} />
        </span>
        <h2 class="hub-title">{$t('workspace.hub.title')}</h2>
        <span class="count-pill mono tabular-nums">
          {$t('workspace.hub.countBadge', { count: $workspacesList.length })}
        </span>
      </div>
      <p class="hub-subtitle">{$t('workspace.hub.subtitle')}</p>
    </div>

    <div class="header-right">
      {#if $activeWorkspace?.workspace_dir}
        <div
          class="active-dir-pill"
          title={maskTooltipPath($activeWorkspace.workspace_dir, $privacyConfig, { isDir: true })}
        >
          <Icon name="folder" size={13} />
          <span class="dir-label">{$t('workspace.hub.activeFolderLabel')}:</span>
          <button
            type="button"
            class="dir-path-btn mono truncate"
            class:privacy-blur-target={$privacyConfig.enabled}
            title={$t('workspace.hub.copyPath')}
            on:click={() =>
              copyToClipboard(
                $activeWorkspace.workspace_dir,
                translate('workspace.toast.pathCopied'),
              )}
          >
            {$privacyConfig.enabled
              ? maskLocalPath($activeWorkspace.workspace_dir, $privacyConfig, { isDir: true })
              : shortenWorkspacePath($activeWorkspace.workspace_dir, 42)}
          </button>
          <button
            type="button"
            class="dir-mini-btn"
            title={$t('workspace.hub.copyPath')}
            aria-label={$t('workspace.hub.copyPath')}
            on:click={() =>
              copyToClipboard(
                $activeWorkspace.workspace_dir,
                translate('workspace.toast.pathCopied'),
              )}
          >
            <Icon name="copy" size={12} />
          </button>
          <button
            type="button"
            class="dir-mini-btn"
            title={$t('workspace.hub.openFinder')}
            aria-label={$t('workspace.hub.openFinder')}
            on:click={() => handleOpenFinder($activeWorkspace)}
          >
            <Icon name="external-link" size={12} />
          </button>
          {#if typeof onOpenTerminal === 'function'}
            <button
              type="button"
              class="dir-mini-btn"
              title={$t('workspace.hub.openTerminal')}
              aria-label={$t('workspace.hub.openTerminal')}
              on:click={() => handleOpenTerminal($activeWorkspace)}
            >
              <Icon name="terminal" size={12} />
            </button>
          {/if}
        </div>
      {/if}

      <div class="header-actions">
        <Button
          variant="secondary"
          size="sm"
          icon="refresh"
          loading={$workspacesLoading}
          on:click={handleRefreshAll}
        >
          {$t('workspace.hub.refresh')}
        </Button>
        <Button variant="primary" size="sm" icon="plus" on:click={openCreateModal}>
          {$t('workspace.hub.createBtn')}
        </Button>
      </div>
    </div>
  </header>

  <!-- Sub-View Switcher Strip -->
  <div class="subview-bar">
    <div class="segmented" role="tablist" aria-label={$t('workspace.hub.views.ariaLabel')}>
      <button
        type="button"
        role="tab"
        aria-selected={activeSubView === 'board'}
        class="seg-btn"
        class:active={activeSubView === 'board'}
        on:click={() => (activeSubView = 'board')}
      >
        <Icon name="layers" size={13} />
        <span>{$t('workspace.hub.views.board')}</span>
        <span class="seg-badge mono tabular-nums">{$workspacesList.length}</span>
      </button>

      <button
        type="button"
        role="tab"
        aria-selected={activeSubView === 'files'}
        class="seg-btn"
        class:active={activeSubView === 'files'}
        on:click={() => (activeSubView = 'files')}
      >
        <Icon name="folder" size={13} />
        <span>{$t('workspace.hub.views.files')}</span>
        {#if $activeWorkspace}
          <span class="seg-badge mono tabular-nums">{$activeWorkspace.total_files}</span>
        {/if}
      </button>
    </div>

    {#if activeSubView === 'board'}
      <div class="board-controls">
        <div class="filter-pills">
          <button
            type="button"
            class="filter-pill"
            class:active={boardFilter === 'all'}
            on:click={() => (boardFilter = 'all')}
          >
            <span>{$t('workspace.hub.board.filterAll')}</span>
            <span class="pill-num mono tabular-nums">{boardCounts.all}</span>
          </button>
          <button
            type="button"
            class="filter-pill"
            class:active={boardFilter === 'active'}
            on:click={() => (boardFilter = 'active')}
          >
            <span>{$t('workspace.hub.board.filterActive')}</span>
            <span class="pill-num mono tabular-nums">{boardCounts.active}</span>
          </button>
          <button
            type="button"
            class="filter-pill"
            class:active={boardFilter === 'blocked'}
            on:click={() => (boardFilter = 'blocked')}
          >
            <span>{$t('workspace.hub.board.filterBlocked')}</span>
            <span class="pill-num mono tabular-nums">{boardCounts.blocked}</span>
          </button>
          <button
            type="button"
            class="filter-pill"
            class:active={boardFilter === 'completed'}
            on:click={() => (boardFilter = 'completed')}
          >
            <span>{$t('workspace.hub.board.filterCompleted')}</span>
            <span class="pill-num mono tabular-nums">{boardCounts.completed}</span>
          </button>
        </div>

        <div class="search-box">
          <span class="search-ico" aria-hidden="true">
            <Icon name="search" size={13} />
          </span>
          <input
            type="text"
            class="cap-input search-input"
            bind:value={boardSearch}
            placeholder={$t('workspace.hub.board.searchPlaceholder')}
          />
          {#if boardSearch}
            <button
              type="button"
              class="search-clear"
              aria-label={$t('workspace.hub.board.resetFilter')}
              on:click={() => (boardSearch = '')}
            >
              <Icon name="x" size={12} />
            </button>
          {/if}
        </div>
      </div>
    {:else if $activeWorkspace}
      <div class="files-ws-meta">
        <span class="ws-meta-label">{$t('workspace.hub.files.workspaceLabel')}:</span>
        <span class="ws-meta-name">{$activeWorkspace.name}</span>
        <span class="ws-meta-stats mono tabular-nums">
          {$t('workspace.hub.files.statsSummary', {
            files: $workspaceFiles?.stats?.total_files ?? allFileEntries.length,
            size: formatBytes($workspaceFiles?.stats?.total_bytes ?? $activeWorkspace.total_bytes),
          })}
        </span>
      </div>
    {/if}
  </div>

  <!-- Main Content Region -->
  {#if activeSubView === 'board'}
    <div class="board-scroll">
      {#if $workspacesList.length === 0 && !$workspacesLoading}
        <EmptyState
          icon="layers"
          title={$t('workspace.hub.board.emptyTitle')}
          description={$t('workspace.hub.board.emptyDesc')}
        >
          <Button variant="primary" size="md" icon="plus" on:click={openCreateModal}>
            {$t('workspace.hub.createBtn')}
          </Button>
        </EmptyState>
      {:else if filteredWorkspaces.length === 0}
        <EmptyState
          icon="search"
          compact
          title={$t('workspace.hub.board.noMatchesTitle')}
          description={$t('workspace.hub.board.noMatchesDesc')}
        >
          <Button
            variant="secondary"
            size="sm"
            on:click={() => {
              boardSearch = ''
              boardFilter = 'all'
            }}
          >
            {$t('workspace.hub.board.resetFilter')}
          </Button>
        </EmptyState>
      {:else}
        <div class="workspace-grid">
          {#each filteredWorkspaces as ws (ws.id)}
            {@const isActive = $activeWorkspace?.id === ws.id || ws.active}
            {@const isComplete = ws.progress_pct >= 100}
            {@const apkName = apkBasename(ws.target_apk)}
            {@const visibleDomains = (ws.scoped_domains || []).slice(0, 3)}
            {@const extraDomains = Math.max(0, (ws.scoped_domains || []).length - visibleDomains.length)}
            <article class="ws-card" class:is-active={isActive}>
              <!-- Card Top Header -->
              <div class="card-head">
                <div class="card-title-block">
                  <div class="card-name-row">
                    {#if isActive}
                      <span class="active-dot" aria-hidden="true"></span>
                    {/if}
                    <h3 class="card-name truncate" title={ws.name}>{ws.name}</h3>
                    {#if isActive}
                      <span class="soft-pill tone-accent">
                        {$t('workspace.hub.board.activeBadge')}
                      </span>
                    {/if}
                  </div>

                  <div class="card-sub-meta">
                    {#if ws.package_name}
                      <span class="meta-item mono truncate" title={ws.package_name}>
                        <Icon name="smartphone" size={11} />
                        {ws.package_name}
                      </span>
                    {/if}
                    {#if apkName}
                      <span
                        class="meta-item mono truncate"
                        class:privacy-blur-target={$privacyConfig.enabled && $privacyConfig.style === 'blur'}
                        title={maskTooltipPath(ws.target_apk, $privacyConfig, { isDir: false })}
                      >
                        <Icon name="box" size={11} />
                        {$privacyConfig.enabled && $privacyConfig.style === 'strict'
                          ? maskLocalPath(apkName, $privacyConfig, { isDir: false })
                          : maskPathsInText(apkName, $privacyConfig)}
                      </span>
                    {:else if !ws.package_name}
                      <span class="meta-item faint">{$t('workspace.hub.board.noApk')}</span>
                    {/if}
                  </div>
                </div>

                <div class="card-badges">
                  {#if ws.swarm_status && ws.swarm_status !== 'idle'}
                    <span class="soft-pill tone-{swarmTone(ws.swarm_status)}">
                      {#if ws.swarm_status === 'running'}
                        <span class="pulse-dot"></span>
                      {/if}
                      {$t(`workspace.hub.status.${ws.swarm_status}`)}
                    </span>
                  {/if}
                </div>
              </div>

              <!-- Scoped Domains Row -->
              <div class="domain-row">
                <span class="domain-icon" aria-hidden="true">
                  <Icon name="globe" size={12} />
                </span>
                {#if visibleDomains.length > 0}
                  <div class="domain-chips">
                    {#each visibleDomains as dom (dom)}
                      <span class="domain-chip mono">{dom}</span>
                    {/each}
                    {#if extraDomains > 0}
                      <span class="domain-chip muted mono">
                        {$t('workspace.hub.board.moreDomains', { count: extraDomains })}
                      </span>
                    {/if}
                  </div>
                {:else}
                  <span class="domain-empty">{$t('workspace.hub.board.noDomains')}</span>
                {/if}
              </div>

              <!-- Unified 5-Stage Progress Block -->
              <div class="progress-block">
                <div class="progress-head">
                  <span class="progress-label">{$t('workspace.hub.board.progressLabel')}</span>
                  <div class="progress-numbers mono tabular-nums">
                    <span class="ratio">
                      {$t('workspace.hub.board.milestonesRatio', {
                        verified: ws.verified_milestones,
                        total: ws.total_milestones,
                      })}
                    </span>
                    <span class="pct" class:complete={isComplete}>{ws.progress_pct}%</span>
                  </div>
                </div>

                <div class="progress-bar-track">
                  <div
                    class="progress-bar-fill"
                    class:complete={isComplete}
                    style="width: {ws.progress_pct}%;"
                  ></div>
                </div>

                <div class="milestones-telemetry">
                  <div class="milestone-dots">
                    {#each WORKSPACE_MILESTONE_KEYS as mKey (mKey)}
                      {@const done = Boolean(ws.milestones?.[mKey])}
                      <span
                        class="m-dot"
                        class:done
                        title={$t(`workspace.hub.milestones.${mKey}.label`)}
                      >
                        {$t(`workspace.hub.milestones.${mKey}.short`)}
                      </span>
                    {/each}
                  </div>

                  <div class="telemetry-chips">
                    {#if ws.audit_score > 0}
                      <span class="soft-pill tone-{auditTone(ws)} mono tabular-nums">
                        <Icon name="shield-check" size={11} />
                        {$t('workspace.hub.board.auditScore', { score: ws.audit_score })}
                      </span>
                    {/if}
                    {#if ws.pending_blockers > 0}
                      <span class="soft-pill tone-warning tabular-nums">
                        <Icon name="alert-triangle" size={11} />
                        {$t('workspace.hub.board.blockersChip', { count: ws.pending_blockers })}
                      </span>
                    {/if}
                    {#if ws.total_tokens > 0}
                      <span class="soft-pill tone-neutral mono tabular-nums">
                        {$t('workspace.hub.board.tokensChip', {
                          val: formatCount(ws.total_tokens),
                        })}
                      </span>
                    {/if}
                  </div>
                </div>
              </div>

              <!-- Unified Local Folder Strip -->
              <div class="folder-strip">
                <div class="folder-top">
                  <div class="folder-path-wrap">
                    <Icon name="folder" size={12} />
                    <button
                      type="button"
                      class="folder-path-btn mono truncate"
                      class:privacy-blur-target={$privacyConfig.enabled && Boolean(ws.workspace_dir)}
                      title={ws.workspace_dir
                        ? maskTooltipPath(ws.workspace_dir, $privacyConfig, { isDir: true })
                        : '—'}
                      on:click={() =>
                        ws.workspace_dir &&
                        copyToClipboard(
                          ws.workspace_dir,
                          translate('workspace.toast.pathCopied'),
                        )}
                    >
                      {ws.workspace_dir
                        ? ($privacyConfig.enabled
                            ? maskLocalPath(ws.workspace_dir, $privacyConfig, { isDir: true })
                            : shortenWorkspacePath(ws.workspace_dir, 40))
                        : '—'}
                    </button>
                  </div>
                  <div class="folder-tags">
                    <span class="dir-tag" class:custom={ws.is_custom_dir}>
                      {ws.is_custom_dir
                        ? $t('workspace.hub.board.customDirBadge')
                        : $t('workspace.hub.board.defaultDirBadge')}
                    </span>
                    {#if !ws.dir_exists}
                      <span class="dir-tag warn">
                        {$t('workspace.hub.board.dirMissingBadge')}
                      </span>
                    {/if}
                  </div>
                </div>

                <div class="folder-stats">
                  <span class="stat-text tabular-nums">
                    {$t('workspace.hub.board.filesSummary', {
                      scripts: ws.script_count,
                      archive: ws.archive_count,
                      deploy: ws.deploy_count,
                      reports: ws.report_count,
                    })}
                  </span>
                  <span class="stat-sep" aria-hidden="true">·</span>
                  <span class="stat-text tabular-nums">
                    {$t('workspace.hub.board.notesEvidence', {
                      notes: ws.note_count,
                      evidence: ws.evidence_count,
                    })}
                  </span>
                </div>
              </div>

              <!-- Card Action Row (or 2-step Inline Delete Bar) -->
              {#if confirmDeleteId === ws.id}
                <div class="delete-confirm-bar">
                  {#if !ws.is_custom_dir}
                    <label class="delete-files-check">
                      <input type="checkbox" bind:checked={confirmDeleteFiles} />
                      <span>{$t('workspace.hub.board.actions.deleteFilesOpt')}</span>
                    </label>
                  {:else}
                    <span class="delete-safe-hint">{ws.name}</span>
                  {/if}
                  <div class="delete-confirm-btns">
                    <Button
                      variant="ghost"
                      size="xs"
                      disabled={deletingId === ws.id}
                      on:click={cancelInlineDelete}
                    >
                      {$t('workspace.hub.board.actions.cancel')}
                    </Button>
                    <Button
                      variant="danger"
                      size="xs"
                      icon="trash"
                      loading={deletingId === ws.id}
                      on:click={() => executeInlineDelete(ws)}
                    >
                      {$t('workspace.hub.board.actions.confirmDelete')}
                    </Button>
                  </div>
                </div>
              {:else}
                <div class="card-actions">
                  <div class="card-actions-primary">
                    {#if isActive}
                      <button
                        type="button"
                        class="act-btn act-current"
                        on:click={() =>
                          typeof onSelectOverview === 'function' && onSelectOverview(ws)}
                      >
                        <Icon name="check" size={12} strokeWidth={2.3} />
                        <span>{$t('workspace.hub.board.actions.current')}</span>
                      </button>
                    {:else}
                      <button
                        type="button"
                        class="act-btn act-switch"
                        disabled={switchingId === ws.id}
                        on:click={() => handleSwitchWorkspace(ws)}
                      >
                        <Icon name="arrow-right" size={12} />
                        <span>{$t('workspace.hub.board.actions.switch')}</span>
                      </button>
                    {/if}

                    <button
                      type="button"
                      class="act-btn"
                      on:click={() => handleOpenSwarmFor(ws)}
                    >
                      <Icon name="zap" size={12} />
                      <span>{$t('workspace.hub.board.actions.swarm')}</span>
                    </button>

                    <button
                      type="button"
                      class="act-btn"
                      on:click={() => handleBrowseFilesFor(ws)}
                    >
                      <Icon name="folder" size={12} />
                      <span>{$t('workspace.hub.board.actions.files')}</span>
                    </button>
                  </div>

                  <div class="card-actions-tools">
                    <button
                      type="button"
                      class="tool-icon-btn"
                      title={$t('workspace.hub.board.actions.configure')}
                      aria-label={$t('workspace.hub.board.actions.configure')}
                      on:click={() => openEditModal(ws)}
                    >
                      <Icon name="sliders" size={13} />
                    </button>
                    <button
                      type="button"
                      class="tool-icon-btn"
                      disabled={!ws.workspace_dir}
                      title={$t('workspace.hub.board.actions.finder')}
                      aria-label={$t('workspace.hub.board.actions.finder')}
                      on:click={() => handleOpenFinder(ws)}
                    >
                      <Icon name="external-link" size={13} />
                    </button>
                    <button
                      type="button"
                      class="tool-icon-btn danger"
                      title={$t('workspace.hub.board.actions.delete')}
                      aria-label={$t('workspace.hub.board.actions.delete')}
                      on:click={() => startInlineDelete(ws)}
                    >
                      <Icon name="trash" size={13} />
                    </button>
                  </div>
                </div>
              {/if}
            </article>
          {/each}
        </div>
      {/if}
    </div>
  {:else}
    <!-- Workspace File Explorer (IDE Split-Pane) -->
    <div class="files-view">
      {#if !$activeWorkspace}
        <EmptyState
          icon="folder"
          title={$t('workspace.hub.files.emptyNoWorkspaceTitle')}
          description={$t('workspace.hub.files.emptyNoWorkspaceDesc')}
        >
          <Button variant="primary" size="sm" icon="plus" on:click={openCreateModal}>
            {$t('workspace.hub.createBtn')}
          </Button>
        </EmptyState>
      {:else}
        <!-- File Explorer Toolbar -->
        <div class="files-toolbar">
          <div class="cat-pills">
            {#each FILE_CATEGORY_TABS as cat (cat)}
              <button
                type="button"
                class="filter-pill"
                class:active={fileCategory === cat}
                on:click={() => (fileCategory = cat)}
              >
                <span class:mono={cat !== 'all'}>
                  {$t(`workspace.hub.files.categories.${cat}`)}
                </span>
                <span class="pill-num mono tabular-nums">{fileCategoryCounts[cat] || 0}</span>
              </button>
            {/each}
            {#if fileCategoryCounts.root > 0}
              <button
                type="button"
                class="filter-pill"
                class:active={fileCategory === 'root'}
                on:click={() => (fileCategory = 'root')}
              >
                <span>{$t('workspace.hub.files.categories.root')}</span>
                <span class="pill-num mono tabular-nums">{fileCategoryCounts.root}</span>
              </button>
            {/if}
          </div>

          <div class="files-toolbar-right">
            <div class="search-box compact">
              <span class="search-ico" aria-hidden="true">
                <Icon name="search" size={12} />
              </span>
              <input
                type="text"
                class="cap-input search-input"
                bind:value={fileSearch}
                placeholder={$t('workspace.hub.files.searchPlaceholder')}
              />
              {#if fileSearch}
                <button
                  type="button"
                  class="search-clear"
                  aria-label={$t('workspace.hub.board.resetFilter')}
                  on:click={() => (fileSearch = '')}
                >
                  <Icon name="x" size={11} />
                </button>
              {/if}
            </div>

            <Button
              variant="secondary"
              size="xs"
              icon="refresh"
              loading={$workspaceFilesLoading}
              on:click={() => loadFilesForActive($activeWorkspace.id)}
            >
              {$t('workspace.hub.files.refreshFiles')}
            </Button>

            <Button
              variant="secondary"
              size="xs"
              icon="external-link"
              disabled={!$activeWorkspace.workspace_dir}
              on:click={() => handleOpenFinder($activeWorkspace)}
            >
              {$t('workspace.hub.files.openFinder')}
            </Button>
          </div>
        </div>

        <!-- Split Pane Body -->
        <div class="files-split">
          <!-- Left Tree Pane -->
          <aside class="file-tree-pane">
            {#if allFileEntries.length === 0 && !$workspaceFilesLoading}
              <div class="tree-empty">
                <Icon name="folder" size={20} strokeWidth={1.5} />
                <div class="tree-empty-title">{$t('workspace.hub.files.emptyFilesTitle')}</div>
                <p class="tree-empty-desc">{$t('workspace.hub.files.emptyFilesDesc')}</p>
              </div>
            {:else if groupedFiles.length === 0}
              <div class="tree-empty">
                <Icon name="search" size={18} strokeWidth={1.5} />
                <div class="tree-empty-desc">{$t('workspace.hub.files.noMatches')}</div>
              </div>
            {:else}
              {#each groupedFiles as group (group.key)}
                {@const isCollapsed = Boolean(collapsedGroups[group.key])}
                <div class="tree-group">
                  <button
                    type="button"
                    class="tree-group-header"
                    aria-expanded={!isCollapsed}
                    on:click={() => toggleGroup(group.key)}
                  >
                    <Icon
                      name={isCollapsed ? 'chevron-right' : 'chevron-down'}
                      size={12}
                      strokeWidth={2}
                    />
                    <Icon name="folder" size={13} />
                    <span class="group-name mono">{group.dirLabel}</span>
                    <span class="group-count mono tabular-nums">
                      {$t('workspace.hub.files.groupCount', { count: group.files.length })}
                    </span>
                  </button>

                  {#if !isCollapsed}
                    <div class="tree-group-list">
                      {#each group.files as entry (entry.rel_path)}
                        {@const isSelected = selectedFilePath === entry.rel_path}
                        {@const subLabel =
                          entry.rel_path.startsWith(`${group.key}/`)
                            ? entry.rel_path.slice(group.key.length + 1)
                            : entry.rel_path}
                        <button
                          type="button"
                          class="tree-file-row"
                          class:selected={isSelected}
                          title={entry.rel_path}
                          on:click={() => selectFile(entry.rel_path)}
                        >
                          <span class="file-ico" aria-hidden="true">
                            <Icon name={fileIconName(entry)} size={13} />
                          </span>
                          <span class="file-name mono truncate">{subLabel}</span>
                          <span class="file-size mono tabular-nums">
                            {formatBytes(entry.size_bytes)}
                          </span>
                        </button>
                      {/each}
                    </div>
                  {/if}
                </div>
              {/each}
            {/if}
          </aside>

          <!-- Right Preview Pane -->
          <div class="file-preview-pane">
            {#if !selectedFilePath}
              <EmptyState
                icon="file-code"
                compact
                title={$t('workspace.hub.files.selectFileTitle')}
                description={$t('workspace.hub.files.selectFileDesc')}
              />
            {:else}
              <div class="preview-header">
                <div class="preview-path-block">
                  <div class="preview-path-row">
                    <Icon
                      name={selectedFileEntry ? fileIconName(selectedFileEntry) : 'file-text'}
                      size={14}
                    />
                    <span class="preview-rel-path mono truncate" title={selectedFilePath}>
                      {selectedFilePath}
                    </span>
                    {#if filePreview?.category || selectedFileEntry?.category}
                      <span class="soft-pill tone-neutral mono">
                        {filePreview?.category || selectedFileEntry?.category}
                      </span>
                    {/if}
                  </div>
                  <div class="preview-meta mono tabular-nums">
                    <span>
                      {formatBytes(filePreview?.size_bytes ?? selectedFileEntry?.size_bytes ?? 0)}
                    </span>
                    {#if !filePreview?.is_binary && previewLines.length > 0}
                      <span>·</span>
                      <span>
                        {$t('workspace.hub.files.linesCount', { count: previewLines.length })}
                      </span>
                    {/if}
                    {#if filePreview?.mod_time || selectedFileEntry?.mod_time}
                      <span>·</span>
                      <span>{formatTime(filePreview?.mod_time || selectedFileEntry?.mod_time)}</span>
                    {/if}
                  </div>
                </div>

                <div class="preview-actions">
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="copy"
                    on:click={() =>
                      copyToClipboard(
                        fullSelectedFilePath(),
                        translate('workspace.toast.pathCopied'),
                      )}
                  >
                    {$t('workspace.hub.files.copyPath')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="file-text"
                    disabled={!filePreview || filePreview.is_binary}
                    on:click={() =>
                      copyToClipboard(
                        filePreview?.content || '',
                        translate('workspace.toast.contentCopied'),
                      )}
                  >
                    {$t('workspace.hub.files.copyContent')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="external-link"
                    on:click={() => handleOpenFinder($activeWorkspace, selectedFilePath)}
                  >
                    {$t('workspace.hub.files.revealFinder')}
                  </Button>
                </div>
              </div>

              {#if filePreview?.truncated}
                <div class="preview-notice">
                  <Icon name="info" size={13} />
                  <span>{$t('workspace.hub.files.truncatedNotice')}</span>
                </div>
              {/if}

              <div class="preview-body">
                {#if filePreviewLoading}
                  <div class="preview-status">
                    <span class="preview-spinner" aria-hidden="true"></span>
                    <span>{$t('workspace.hub.files.loadingFile')}</span>
                  </div>
                {:else if filePreviewError}
                  <div class="preview-error">
                    <Icon name="alert-circle" size={16} />
                    <span>
                      {$t('workspace.hub.files.readError', { error: filePreviewError })}
                    </span>
                  </div>
                {:else if filePreview?.is_binary}
                  <div class="binary-card">
                    <div class="binary-icon">
                      <Icon name="box" size={24} strokeWidth={1.6} />
                    </div>
                    <h4 class="binary-title">{$t('workspace.hub.files.binaryTitle')}</h4>
                    <p class="binary-desc">
                      {$t('workspace.hub.files.binaryDesc', {
                        size: formatBytes(filePreview.size_bytes),
                      })}
                    </p>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon="external-link"
                      on:click={() => handleOpenFinder($activeWorkspace, selectedFilePath)}
                    >
                      {$t('workspace.hub.files.revealFinder')}
                    </Button>
                  </div>
                {:else if previewLines.length === 0}
                  <div class="preview-empty-text">
                    {$t('workspace.hub.files.emptyFileContent')}
                  </div>
                {:else}
                  <div class="code-viewer mono">
                    {#each previewLines as line, idx (idx)}
                      <div class="code-line">
                        <span class="line-no tabular-nums">{idx + 1}</span>
                        <span class="line-text">{maskPathsInText(line, $privacyConfig) || ' '}</span>
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>
            {/if}
          </div>
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- Create / Edit & Rebind Workspace Modal -->
{#if modalOpen}
  <div class="modal-backdrop" role="presentation" on:click={handleBackdropClick}>
    <div
      class="modal-card"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ws-modal-title"
    >
      <div class="modal-header">
        <div class="modal-title-wrap">
          <h3 id="ws-modal-title" class="modal-title">
            {modalMode === 'create'
              ? $t('workspace.hub.modal.createTitle')
              : $t('workspace.hub.modal.editTitle')}
          </h3>
          <p class="modal-subtitle">
            {modalMode === 'create'
              ? $t('workspace.hub.modal.subtitleCreate')
              : $t('workspace.hub.modal.subtitleEdit')}
          </p>
        </div>
        <button
          type="button"
          class="modal-close"
          aria-label={$t('workspace.hub.modal.closeAria')}
          on:click={closeModal}
        >
          <Icon name="x" size={15} />
        </button>
      </div>

      <form class="modal-body" on:submit|preventDefault={handleModalSubmit}>
        <!-- Workspace Name -->
        <div class="form-field">
          <label class="field-label" for="ws-name-input">
            {$t('workspace.hub.modal.nameLabel')}
            <span class="req-mark">*</span>
          </label>
          <input
            id="ws-name-input"
            bind:this={nameInputEl}
            type="text"
            class="cap-input full-input"
            bind:value={formName}
            placeholder={$t('workspace.hub.modal.namePlaceholder')}
            required
          />
        </div>

        <!-- Directory Location Mode -->
        <div class="form-field">
          <div class="field-label">{$t('workspace.hub.modal.dirModeLabel')}</div>
          <div class="dir-mode-grid">
            <label class="mode-card" class:selected={formDirMode === 'default'}>
              <input
                type="radio"
                name="wsDirMode"
                value="default"
                bind:group={formDirMode}
              />
              <div class="mode-copy">
                <span class="mode-title">{$t('workspace.hub.modal.dirModeDefault')}</span>
                <span class="mode-hint mono">{maskPathsInText($t('workspace.hub.modal.dirModeDefaultHint'), $privacyConfig)}</span>
              </div>
            </label>

            <label class="mode-card" class:selected={formDirMode === 'custom'}>
              <input
                type="radio"
                name="wsDirMode"
                value="custom"
                bind:group={formDirMode}
              />
              <div class="mode-copy">
                <span class="mode-title">{$t('workspace.hub.modal.dirModeCustom')}</span>
                <span class="mode-hint">{$t('workspace.hub.modal.dirModeCustomHint')}</span>
              </div>
            </label>
          </div>

          {#if formDirMode === 'custom'}
            <div class="path-picker-row">
              <input
                type="text"
                class="cap-input full-input mono"
                class:privacy-blur-target={$privacyConfig.enabled && Boolean(formWorkspaceDir)}
                bind:value={formWorkspaceDir}
                placeholder={$t('workspace.hub.modal.dirPathPlaceholder')}
                aria-label={$t('workspace.hub.modal.dirPathLabel')}
              />
              <Button variant="secondary" size="sm" icon="folder" on:click={handlePickFolder}>
                {$t('workspace.hub.modal.pickFolderBtn')}
              </Button>
            </div>
          {/if}

          {#if showMigrateCheckbox}
            <label class="migrate-check">
              <input type="checkbox" bind:checked={formMigrateFiles} />
              <div class="migrate-copy">
                <span class="migrate-title">{$t('workspace.hub.modal.migrateLabel')}</span>
                <span class="migrate-hint">{$t('workspace.hub.modal.migrateHint')}</span>
              </div>
            </label>
          {/if}
        </div>

        <!-- Target Platform & Binary / Package Binding (shown in both Create & Edit modes) -->
        <div class="form-field">
          <label class="field-label" for="ws-platform-select">
            {$t('pipeline.modal.platformLabel')}
          </label>
          <select
            id="ws-platform-select"
            class="cap-input full-input"
            bind:value={formPlatform}
          >
            {#each TARGET_PLATFORMS as plat (plat.id)}
              <option value={plat.id}>{$t(plat.labelKey)}</option>
            {/each}
          </select>
        </div>

        <div class="form-field">
          <label class="field-label" for="ws-apk-input">
            {$t('workspace.hub.modal.apkLabel')}
            <span class="opt-tag">{$t('workspace.hub.modal.optionalTag')}</span>
          </label>
          <div class="path-picker-row">
            <input
              id="ws-apk-input"
              type="text"
              class="cap-input full-input mono"
              class:privacy-blur-target={$privacyConfig.enabled && Boolean(formTargetApk)}
              bind:value={formTargetApk}
              placeholder={$t('pipeline.modal.apkPathPlaceholder')}
            />
            <Button variant="secondary" size="sm" icon="folder" on:click={handlePickApk}>
              {$t('pipeline.modal.browseBtn')}
            </Button>
          </div>
        </div>

        <div class="form-row-2">
          <div class="form-field">
            <label class="field-label" for="ws-pkg-input">
              {$t('workspace.hub.modal.packageLabel')}
              <span class="opt-tag">{$t('workspace.hub.modal.optionalTag')}</span>
            </label>
            <input
              id="ws-pkg-input"
              type="text"
              class="cap-input full-input mono"
              bind:value={formPackageName}
              placeholder={$t('workspace.hub.modal.packagePlaceholder')}
            />
          </div>

          <div class="form-field">
            <label class="field-label" for="ws-so-input">
              {$t('workspace.hub.modal.targetSoLabel')}
              <span class="opt-tag">{$t('workspace.hub.modal.optionalTag')}</span>
            </label>
            <div class="path-picker-row">
              <input
                id="ws-so-input"
                type="text"
                class="cap-input full-input mono"
                bind:value={formTargetSo}
                placeholder={$t('workspace.hub.modal.targetSoPlaceholder')}
              />
              <Button
                variant="secondary"
                size="sm"
                icon="folder"
                iconOnly={true}
                title={$t('pipeline.modal.pickBinaryTitle')}
                on:click={handlePickTargetSo}
              />
            </div>
          </div>
        </div>

        <!-- Scoped Domains -->
        <div class="form-field">
          <label class="field-label" for="ws-domains-input">
            {$t('workspace.hub.modal.domainsLabel')}
            <span class="opt-tag">{$t('workspace.hub.modal.optionalTag')}</span>
          </label>
          <input
            id="ws-domains-input"
            type="text"
            class="cap-input full-input mono"
            bind:value={formDomainsText}
            placeholder={$t('workspace.hub.modal.domainsPlaceholder')}
          />
          <span class="field-hint">{$t('workspace.hub.modal.domainsHint')}</span>
          {#if parsedModalDomains.length > 0}
            <div class="domain-preview-chips">
              {#each parsedModalDomains as dom (dom)}
                <span class="domain-chip mono">{dom}</span>
              {/each}
            </div>
          {/if}
        </div>

        <!-- Description -->
        <div class="form-field">
          <label class="field-label" for="ws-desc-input">
            {$t('workspace.hub.modal.descLabel')}
            <span class="opt-tag">{$t('workspace.hub.modal.optionalTag')}</span>
          </label>
          <textarea
            id="ws-desc-input"
            class="cap-textarea"
            rows="2"
            bind:value={formDescription}
            placeholder={$t('workspace.hub.modal.descPlaceholder')}
          ></textarea>
        </div>

        {#if formError}
          <div class="form-error">
            <Icon name="alert-circle" size={14} />
            <span>{formError}</span>
          </div>
        {/if}

        <div class="modal-footer">
          <Button variant="ghost" size="sm" disabled={formSaving} on:click={closeModal}>
            {$t('workspace.hub.modal.cancelBtn')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="sm"
            icon={modalMode === 'create' ? 'plus' : 'save'}
            loading={formSaving}
          >
            {formSaving
              ? $t('workspace.hub.modal.saving')
              : modalMode === 'create'
                ? $t('workspace.hub.modal.createSubmit')
                : $t('workspace.hub.modal.saveSubmit')}
          </Button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .ws-hub {
    height: 100%;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    background: var(--bg-app);
    color: var(--text-primary);
  }

  /* Header Strip */
  .hub-header {
    flex-shrink: 0;
    padding: 14px 18px 12px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
  }

  .header-left {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .title-icon {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .hub-title {
    font-size: var(--text-md);
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text-primary);
  }

  .count-pill {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    background: var(--bg-subtle);
    padding: 2px 8px;
    border-radius: var(--radius-full);
  }

  .hub-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding-left: 34px;
  }

  .header-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .active-dir-pill {
    height: 28px;
    padding: 0 6px 0 9px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-app);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    max-width: 420px;
  }

  .active-dir-pill :global(.cap-icon) {
    color: var(--text-muted);
  }

  .dir-label {
    color: var(--text-muted);
    white-space: nowrap;
  }

  .dir-path-btn {
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    cursor: pointer;
    max-width: 220px;
    padding: 0;
    text-align: left;
  }

  .dir-path-btn:hover {
    color: var(--accent);
  }

  .dir-mini-btn {
    width: 20px;
    height: 20px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .dir-mini-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .header-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  /* Sub-View Switcher Bar */
  .subview-bar {
    flex-shrink: 0;
    padding: 9px 18px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-header);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .segmented {
    display: inline-flex;
    align-items: center;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    gap: 2px;
  }

  .seg-btn {
    height: 26px;
    padding: 0 11px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .seg-btn:hover {
    color: var(--text-primary);
  }

  .seg-btn.active {
    background: var(--bg-elevated);
    color: var(--text-primary);
    box-shadow: var(--shadow-sm);
    font-weight: 600;
  }

  .seg-btn.active :global(.cap-icon) {
    color: var(--accent);
  }

  .seg-badge {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-subtle);
    padding: 1px 5px;
    border-radius: var(--radius-full);
  }

  .board-controls {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .filter-pills,
  .cat-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .filter-pill {
    height: 24px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-full);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .filter-pill:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .filter-pill.active {
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .pill-num {
    font-size: var(--text-2xs);
    opacity: 0.8;
  }

  .search-box {
    position: relative;
    width: 240px;
  }

  .search-box.compact {
    width: 200px;
  }

  .search-ico {
    position: absolute;
    left: 9px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--text-muted);
    display: inline-flex;
    pointer-events: none;
  }

  .search-input {
    width: 100%;
    height: 26px;
    padding: 0 24px 0 28px;
    font-size: var(--text-xs);
  }

  .search-clear {
    position: absolute;
    right: 5px;
    top: 50%;
    transform: translateY(-50%);
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .files-ws-meta {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .ws-meta-name {
    font-weight: 600;
    color: var(--text-primary);
  }

  .ws-meta-stats {
    padding: 2px 8px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  /* Board Scroll & Cards */
  .board-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 16px 18px 24px;
  }

  .workspace-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
    gap: 14px;
    align-items: start;
  }

  .ws-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 11px;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .ws-card:hover {
    border-color: var(--border-strong);
  }

  .ws-card.is-active {
    border-color: var(--accent-border);
    box-shadow: var(--shadow-sm);
  }

  .card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .card-title-block {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .card-name-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .active-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
  }

  .card-name {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .card-sub-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .meta-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    max-width: 100%;
  }

  .meta-item.faint {
    color: var(--text-faint);
  }

  .card-badges {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  /* Soft Tonal Pills (Nordic Aurora) */
  .soft-pill {
    height: 19px;
    padding: 0 7px;
    border-radius: var(--radius-full);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
  }

  .soft-pill.tone-accent {
    color: var(--accent);
    background: var(--accent-soft);
  }

  .soft-pill.tone-success {
    color: var(--status-success);
    background: var(--status-success-bg);
  }

  .soft-pill.tone-info {
    color: var(--status-info);
    background: var(--status-info-bg);
  }

  .soft-pill.tone-warning {
    color: var(--status-warning);
    background: var(--status-warning-bg);
  }

  .soft-pill.tone-danger {
    color: var(--status-danger);
    background: var(--status-danger-bg);
  }

  .soft-pill.tone-neutral {
    color: var(--text-secondary);
    background: var(--bg-subtle);
  }

  .pulse-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: currentColor;
    animation: cap-pulse 1.6s ease-in-out infinite;
  }

  /* Domains */
  .domain-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-height: 20px;
  }

  .domain-icon {
    color: var(--text-faint);
    display: inline-flex;
    flex-shrink: 0;
  }

  .domain-chips,
  .domain-preview-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .domain-chip {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    background: var(--bg-subtle);
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    line-height: 1.3;
  }

  .domain-chip.muted {
    color: var(--text-muted);
  }

  .domain-empty {
    font-size: var(--text-xs);
    color: var(--text-faint);
  }

  /* Unified 5-Stage Progress */
  .progress-block {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 10px;
    border-radius: var(--radius-md);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
  }

  .progress-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .progress-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .progress-numbers {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
  }

  .progress-numbers .ratio {
    color: var(--text-muted);
  }

  .progress-numbers .pct {
    font-weight: 600;
    color: var(--text-primary);
  }

  .progress-numbers .pct.complete {
    color: var(--status-success);
  }

  .progress-bar-track {
    width: 100%;
    height: 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .progress-bar-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .progress-bar-fill.complete {
    background: var(--status-success);
  }

  .milestones-telemetry {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .milestone-dots {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .m-dot {
    width: 20px;
    height: 20px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    color: var(--text-faint);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: default;
  }

  .m-dot.done {
    background: var(--status-success-bg);
    color: var(--status-success);
  }

  .telemetry-chips {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  /* Unified Local Folder Strip */
  .folder-strip {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
  }

  .folder-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-width: 0;
  }

  .folder-path-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
    color: var(--text-muted);
  }

  .folder-path-btn {
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    padding: 0;
    min-width: 0;
    text-align: left;
  }

  .folder-path-btn:hover {
    color: var(--accent);
  }

  .folder-tags {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .dir-tag {
    font-size: var(--text-2xs);
    font-weight: 500;
    color: var(--text-muted);
    background: var(--bg-surface);
    padding: 1px 6px;
    border-radius: var(--radius-xs);
  }

  .dir-tag.custom {
    color: var(--status-purple);
    background: var(--status-purple-bg);
  }

  .dir-tag.warn {
    color: var(--status-warning);
    background: var(--status-warning-bg);
  }

  .folder-stats {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .stat-sep {
    color: var(--text-faint);
  }

  /* Card Actions & Inline Delete */
  .card-actions {
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .card-actions-primary {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .card-actions-tools {
    display: inline-flex;
    align-items: center;
    gap: 2px;
  }

  .act-btn {
    height: 26px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .act-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .act-btn:disabled {
    opacity: 0.55;
    cursor: wait;
  }

  .act-btn.act-current {
    background: var(--accent-soft);
    border-color: transparent;
    color: var(--accent);
    font-weight: 600;
  }

  .act-btn.act-switch {
    background: var(--bg-active);
    border-color: var(--border-default);
    color: var(--text-primary);
    font-weight: 600;
  }

  .act-btn.act-switch:hover:not(:disabled) {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .tool-icon-btn {
    width: 26px;
    height: 26px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .tool-icon-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .tool-icon-btn.danger:hover:not(:disabled) {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .tool-icon-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .delete-confirm-bar {
    padding-top: 10px;
    border-top: 1px solid var(--status-danger-border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .delete-files-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .delete-safe-hint {
    font-size: var(--text-xs);
    color: var(--status-danger);
    font-weight: 500;
  }

  .delete-confirm-btns {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
  }

  /* ==================== File Explorer (Split Pane) ==================== */
  .files-view {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .files-toolbar {
    flex-shrink: 0;
    padding: 8px 16px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .files-toolbar-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .files-split {
    flex: 1;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .file-tree-pane {
    width: 300px;
    min-width: 260px;
    max-width: 320px;
    flex-shrink: 0;
    min-height: 0;
    overflow-y: auto;
    border-right: 1px solid var(--border-subtle);
    background: var(--bg-sidebar);
    padding: 8px 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .tree-empty {
    padding: 28px 14px;
    text-align: center;
    color: var(--text-muted);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
  }

  .tree-empty-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .tree-empty-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .tree-group {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .tree-group-header {
    width: 100%;
    height: 26px;
    padding: 0 8px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 600;
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    text-align: left;
  }

  .tree-group-header:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .group-name {
    flex: 1;
    min-width: 0;
  }

  .group-count {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    background: var(--bg-subtle);
    padding: 0 5px;
    border-radius: var(--radius-full);
  }

  .tree-group-list {
    display: flex;
    flex-direction: column;
    gap: 1px;
    padding-left: 10px;
  }

  .tree-file-row {
    width: 100%;
    height: 27px;
    padding: 0 8px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    display: flex;
    align-items: center;
    gap: 7px;
    cursor: pointer;
    text-align: left;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .tree-file-row:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .tree-file-row.selected {
    background: var(--bg-active);
    color: var(--text-primary);
    font-weight: 600;
  }

  .tree-file-row.selected .file-ico {
    color: var(--accent);
  }

  .file-ico {
    display: inline-flex;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .file-name {
    flex: 1;
    min-width: 0;
  }

  .file-size {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    flex-shrink: 0;
  }

  /* Right Preview Pane */
  .file-preview-pane {
    flex: 1;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    background: var(--bg-app);
  }

  .preview-header {
    flex-shrink: 0;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .preview-path-block {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .preview-path-row {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    color: var(--text-primary);
  }

  .preview-path-row :global(.cap-icon) {
    color: var(--accent);
  }

  .preview-rel-path {
    font-size: var(--text-sm);
    font-weight: 600;
    min-width: 0;
  }

  .preview-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
    padding-left: 21px;
  }

  .preview-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .preview-notice {
    flex-shrink: 0;
    padding: 7px 14px;
    background: var(--status-warning-bg);
    border-bottom: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-xs);
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .preview-body {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 10px 0;
  }

  .preview-status {
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    color: var(--text-muted);
    font-size: var(--text-sm);
  }

  .preview-spinner {
    width: 14px;
    height: 14px;
    border: 1.75px solid var(--accent);
    border-top-color: transparent;
    border-radius: 50%;
    animation: cap-spin 0.65s linear infinite;
  }

  .preview-error {
    margin: 18px;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-sm);
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .binary-card {
    max-width: 380px;
    margin: 48px auto;
    padding: 24px 20px;
    border-radius: var(--radius-lg);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }

  .binary-icon {
    width: 44px;
    height: 44px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 4px;
  }

  .binary-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .binary-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
    margin-bottom: 6px;
  }

  .preview-empty-text {
    padding: 24px;
    font-size: var(--text-xs);
    color: var(--text-faint);
    text-align: center;
  }

  .code-viewer {
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    min-width: max-content;
  }

  .code-line {
    display: flex;
    padding: 0 16px 0 0;
  }

  .code-line:hover {
    background: var(--bg-subtle);
  }

  .line-no {
    width: 48px;
    padding-right: 12px;
    text-align: right;
    color: var(--text-faint);
    user-select: none;
    flex-shrink: 0;
  }

  .line-text {
    white-space: pre;
    color: var(--text-primary);
  }

  /* ==================== Modal Overlay ==================== */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(8, 10, 15, 0.68);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-card {
    width: 100%;
    max-width: 560px;
    max-height: calc(100vh - 40px);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .modal-header {
    padding: 16px 18px 12px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .modal-title-wrap {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .modal-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .modal-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .modal-close {
    width: 28px;
    height: 28px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
  }

  .modal-close:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .modal-body {
    padding: 16px 18px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .form-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .form-row-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .req-mark {
    color: var(--status-danger);
  }

  .opt-tag {
    font-size: var(--text-2xs);
    font-weight: 500;
    color: var(--text-faint);
  }

  .full-input {
    width: 100%;
    height: 32px;
  }

  .cap-textarea {
    width: 100%;
    padding: 8px 10px;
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

  .cap-textarea::placeholder {
    color: var(--text-faint);
  }

  .cap-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .dir-mode-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }

  .mode-card {
    padding: 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    display: flex;
    align-items: flex-start;
    gap: 8px;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .mode-card:hover {
    border-color: var(--border-strong);
  }

  .mode-card.selected {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .mode-card input[type='radio'] {
    margin-top: 2px;
    accent-color: var(--accent);
  }

  .mode-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .mode-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .mode-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-tight);
  }

  .path-picker-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .migrate-check {
    margin-top: 2px;
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    align-items: flex-start;
    gap: 8px;
    cursor: pointer;
  }

  .migrate-check input[type='checkbox'] {
    margin-top: 2px;
    accent-color: var(--accent);
  }

  .migrate-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .migrate-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .migrate-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .field-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .form-error {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .modal-footer {
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
