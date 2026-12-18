<script>
  import { onMount, onDestroy } from 'svelte'
  import '../lib/locales/pkgVault.js'
  import '../lib/locales/pkgDownload.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { formatDuration } from '../lib/format.js'
  import { copyTextWithFeedback, revealPathInSystem } from '../lib/exportUtils.js'
  import { refreshDevicesShared } from '../lib/workbenchContext.js'
  import { activeRECase, refreshRECases } from '../lib/notebookState.js'
  import { refreshPipelineSnapshot, jumpToPipelineStage } from '../lib/pipelineState.js'
  import { openRELab } from '../lib/reLabState.js'
  import { navigate } from '../lib/navigation.js'
  import { setActiveTargetPlatform } from '../lib/platformWorkflow.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import {
    PKG_PLATFORMS,
    PKG_CATEGORIES,
    PKG_EDITABLE_PLATFORMS,
    PKG_EDITABLE_CATEGORIES,
    pkgVaultItems,
    pkgVaultLoading,
    pkgVaultCounts,
    pkgVaultDir,
    filterPackagesLocal,
    formatBytesCompact,
    getPlatformBadgeMeta,
    getCategoryLabelKey,
    parseTagsInput,
    canInstallOnAndroid,
    refreshPackages,
    importPackageFile,
    pickAndImportPackage,
    scanPackageDir,
    pickAndScanPackageDir,
    listDeviceApps,
    pullDeviceAPK,
    installVaultPkg,
    updatePkgMeta,
    reinspectPkg,
    deletePkg,
    openPkgFolder,
    bindPkgToCase,
    hasWxapkgRpc,
    listWxapkgFiles,
    readWxapkgEntry,
    unpackWxapkg,
    importHarToFlows,
  } from '../lib/pkgVaultState.js'
  import {
    activeDownloadCount,
    hasDownloadManagerRpc,
    initDownloadListeners,
    refreshPackageDownloads,
  } from '../lib/pkgDownloadState.js'

  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'
  import MetricStrip from './ui/MetricStrip.svelte'
  import SegmentedTabs from './ui/SegmentedTabs.svelte'
  import SearchInput from './ui/SearchInput.svelte'
  import CollapsibleDrawer from './ui/CollapsibleDrawer.svelte'
  import PathPickerInput from './ui/PathPickerInput.svelte'
  import ToggleSwitch from './ui/ToggleSwitch.svelte'
  import CodePayloadViewer from './ui/CodePayloadViewer.svelte'
  import REHandoffBar from './ui/REHandoffBar.svelte'
  import PackageDownloadManager from './PackageDownloadManager.svelte'

  export let onBindAndIntake = null
  export let onLaunchSwarm = null

  let destroyed = false
  let unsubDownload = null
  let importMenuOpen = false
  let importMenuEl = null
  let importOptionsOpen = false

  // Filter state
  let activePlatform = 'all'
  let activeCategory = 'all'
  let starredOnly = false
  let searchQuery = ''

  // Default acquisition options
  let defaultImportCategory = 'other'
  let copyIntoVault = true

  // Busy flags for top acquisition bar
  let importingFile = false
  let scanningDir = false

  // Inline acquisition drawer: '' | 'pull' | 'download'
  let activeDrawer = ''

  // Pull from Device drawer state
  let adbDevices = []
  let loadingDevices = false
  let pullSerial = ''
  let pullThirdPartyOnly = true
  let pullApps = []
  let loadingPullApps = false
  let pullSearch = ''
  let pullCategory = 'other'
  let pullTagsInput = ''
  let pullingPackageName = ''

  // Track completed download tasks already synchronized into Package Vault
  const handledCompletedDownloadIds = new Set()

  // Selected package & inspector state
  let selectedId = ''
  let showAllNativeLibs = false
  let bindingAction = ''
  let installSerial = ''
  let installing = false
  let lastInstallResult = null
  let importingHar = false

  // MiniApp (.wxapkg) Unpack & JS Browser state
  let wxBrowserOpen = false
  let wxidInput = ''
  let wxUnpacking = false
  let wxListing = false
  let wxReadingEntry = false
  let wxUnpackResult = null
  let wxFiles = []
  let wxSearch = ''
  let wxSelectedPath = ''
  let wxEntryContent = ''
  let wxError = ''
  let wxReadSeq = 0

  // Desktop Electron (.asar) Archive Browser state
  let asarBrowserOpen = false
  let asarUnpacking = false
  let asarListing = false
  let asarReadingEntry = false
  let asarUnpackResult = null
  let asarFiles = []
  let asarSearch = ''
  let asarSelectedPath = ''
  let asarEntryContent = ''
  let asarError = ''
  let asarReadSeq = 0

  // Inline metadata editor state
  let lastEditedId = ''
  let editName = ''
  let editPlatform = 'android'
  let editCategory = 'other'
  let editTagsText = ''
  let editNotes = ''
  let savingMeta = false
  let reinspecting = false

  // 2-step safe delete state
  let confirmDeleteOpen = false
  let deleteManagedCopy = false
  let deleting = false

  // ==================== Reactive Derivations ====================
  $: filteredPackages = filterPackagesLocal($pkgVaultItems, {
    platform: activePlatform,
    category: activeCategory,
    search: searchQuery,
    starredOnly,
  })

  $: hasActiveFilters =
    activePlatform !== 'all' ||
    activeCategory !== 'all' ||
    starredOnly ||
    Boolean(searchQuery.trim())

  function pruneStaleSelection(items) {
    if (selectedId && !items.some((item) => item.id === selectedId)) {
      selectedId = ''
      lastEditedId = ''
      confirmDeleteOpen = false
      lastInstallResult = null
    }
  }

  $: pruneStaleSelection($pkgVaultItems)

  $: selectedPkg = selectedId
    ? $pkgVaultItems.find((item) => item.id === selectedId) || null
    : null

  $: if (selectedPkg && selectedPkg.id !== lastEditedId) {
    syncEditorFromItem(selectedPkg)
  }

  $: otherPlatformsCount =
    (Number($pkgVaultCounts?.platforms?.miniapp) || 0) +
    (Number($pkgVaultCounts?.platforms?.web) || 0) +
    (Number($pkgVaultCounts?.platforms?.desktop) || 0)

  $: filteredPullApps = filterPullApps(pullApps, pullSearch)
  $: downloadDefaultPlatform = mapVaultPlatformToDownload(activePlatform)

  const IOS_DEDICATED_META_KEYS = new Set([
    'url_schemes',
    'entitlements',
    'entitlements_summary',
    'entitlement_keys',
    'entitlements_app_id',
    'entitlements_team',
    'entitlements_get_task_allow',
    'entitlements_aps_env',
    'entitlements_keychain_groups',
    'entitlements_app_groups',
    'entitlements_associated_domains',
    'ats',
    'ats_policy',
    'ats_allows_arbitrary_loads',
    'ns_app_transport_security',
    'ats_exceptions',
    'ats_exception_domains',
    'pie',
    'nx',
    'arc',
    'stack_canary',
  ])

  $: selectedIosMeta = buildIosInspectorMeta(selectedPkg)

  $: selectedExtraEntries = selectedPkg?.extra_meta
    ? Object.entries(selectedPkg.extra_meta).filter(([k, v]) => {
        if (String(v || '').trim() === '') return false
        if (selectedPkg.platform === 'ios' && IOS_DEDICATED_META_KEYS.has(k)) return false
        return true
      })
    : []

  $: filteredWxFiles = filterWxFiles(wxFiles, wxSearch)
  $: filteredAsarFiles = filterWxFiles(asarFiles, asarSearch)

  $: selectedLibsToRender = selectedPkg
    ? showAllNativeLibs
      ? selectedPkg.native_libs
      : selectedPkg.native_libs.slice(0, 8)
    : []

  $: vaultMetricItems = [
    {
      id: 'all',
      label: $t('pkgVault.metrics.total'),
      value: $pkgVaultCounts.total,
      icon: 'layers',
      tone: 'accent',
      onClick: () => (activePlatform = 'all'),
    },
    {
      id: 'android',
      label: $t('pkgVault.metrics.android'),
      value: $pkgVaultCounts.platforms.android || 0,
      icon: 'smartphone',
      tone: 'success',
      onClick: () => (activePlatform = 'android'),
    },
    {
      id: 'ios',
      label: $t('pkgVault.metrics.ios'),
      value: $pkgVaultCounts.platforms.ios || 0,
      icon: 'cpu',
      tone: 'purple',
      onClick: () => (activePlatform = 'ios'),
    },
    {
      id: 'other',
      label: $t('pkgVault.metrics.other'),
      value: otherPlatformsCount,
      icon: 'globe',
      tone: 'info',
      onClick: () => (activePlatform = activePlatform === 'miniapp' ? 'web' : 'miniapp'),
    },
  ]

  $: platformTabItems = PKG_PLATFORMS.map((plat) => {
    const meta = getPlatformBadgeMeta(plat)
    return {
      id: plat,
      label: $t(meta.labelKey),
      icon: meta.icon,
      count: platformCount(plat, $pkgVaultCounts, $pkgVaultItems),
    }
  })

  $: pullScopeItems = [
    { id: 'third', label: $t('pkgVault.pullDrawer.thirdPartyOnly') },
    { id: 'all', label: $t('pkgVault.pullDrawer.allApps') },
  ]

  $: pkgQuickActions = buildPkgQuickActions(
    selectedPkg,
    bindingAction,
    wxListing,
    asarListing,
    importingHar,
    $t,
  )

  $: wxFileName = wxSelectedPath ? wxSelectedPath.split('/').pop() || 'wx-entry.js' : ''
  $: asarFileName = asarSelectedPath ? asarSelectedPath.split('/').pop() || 'asar-entry.js' : ''

  function inferMultiPlatformStaticMode(pkg) {
    if (!pkg) return 'elf'
    const fmt = String(pkg.format || '').trim().toLowerCase()
    const fp = String(pkg.file_path || pkg.file_name || '').trim().toLowerCase().replace(/[\\/]+$/, '')
    if (pkg.platform === 'ios' || fmt === 'ipa' || fp.endsWith('.ipa')) return 'ios'
    if (
      fmt === 'exe' ||
      fmt === 'dll' ||
      fmt === 'sys' ||
      fmt === 'ocx' ||
      fmt === 'pe' ||
      fp.endsWith('.exe') ||
      fp.endsWith('.dll') ||
      fp.endsWith('.sys') ||
      fp.endsWith('.ocx')
    ) {
      return 'pe'
    }
    if (
      fmt === 'app' ||
      fmt === 'dmg' ||
      fmt === 'asar' ||
      fp.endsWith('.app') ||
      fp.endsWith('.dmg') ||
      fp.endsWith('.asar')
    ) {
      return 'macos'
    }
    return 'elf'
  }

  function isAsarPackage(pkg) {
    if (!pkg) return false
    const fmt = String(pkg.format || '').trim().toLowerCase()
    const fp = String(pkg.file_path || pkg.file_name || '').trim().toLowerCase()
    return fmt === 'asar' || fp.endsWith('.asar')
  }

  function buildPkgQuickActions(pkg, curBindingAction, curWxListing, curAsarListing, curImportingHar, _t) {
    if (!pkg) return []
    const busy = Boolean(curBindingAction)
    const swarmAction = {
      id: 'swarm',
      label: _t('pkgVault.pipelineActions.launchSwarmBtn'),
      icon: 'sparkles',
      primary: true,
      tone: 'secondary',
      loading: curBindingAction === 'swarm',
      disabled: busy && curBindingAction !== 'swarm',
      onClick: () => handlePipelineAction('swarm'),
    }
    if (pkg.platform === 'android') {
      return [
        {
          id: 'intake',
          label: _t('pkgVault.pipelineActions.bindAndIntakeBtn'),
          icon: 'play',
          primary: true,
          tone: 'primary',
          loading: curBindingAction === 'intake',
          disabled: busy && curBindingAction !== 'intake',
          onClick: () => handlePipelineAction('intake'),
        },
        swarmAction,
        {
          id: 'static',
          label: _t('pkgVault.pipelineActions.staticReBtn'),
          icon: 'file-code',
          primary: true,
          loading: curBindingAction === 'static',
          disabled: busy && curBindingAction !== 'static',
          onClick: () => handlePipelineAction('static'),
        },
        {
          id: 'defense',
          label: _t('pkgVault.pipelineActions.defenseAuditBtn'),
          icon: 'shield',
          loading: curBindingAction === 'defense',
          disabled: busy && curBindingAction !== 'defense',
          onClick: () => handlePipelineAction('defense'),
        },
      ]
    }
    if (pkg.platform === 'ios' || inferMultiPlatformStaticMode(pkg) === 'ios') {
      return [
        {
          id: 'ios_analyze',
          label: _t('pkgVault.pipelineActions.analyzeIosBtn'),
          icon: 'cpu',
          primary: true,
          tone: 'primary',
          loading: curBindingAction === 'ios_analyze',
          disabled: busy && curBindingAction !== 'ios_analyze',
          onClick: () => handlePipelineAction('ios_analyze'),
        },
        swarmAction,
      ]
    }
    if (pkg.platform === 'miniapp') {
      return [
        {
          id: 'wx_unpack',
          label: _t('pkgVault.pipelineActions.wxapkgUnpackActionBtn'),
          icon: 'puzzle',
          primary: true,
          tone: 'primary',
          loading: curWxListing,
          onClick: () => {
            wxBrowserOpen = true
            if (wxFiles.length === 0) void handleListWxFiles()
          },
        },
        swarmAction,
      ]
    }
    if (pkg.platform === 'web') {
      return [
        isHarPackage(pkg)
          ? {
              id: 'import_har',
              label: curImportingHar
                ? _t('pkgVault.pipelineActions.importingHarBtn')
                : _t('pkgVault.pipelineActions.importHarBtn'),
              icon: 'activity',
              primary: true,
              tone: 'primary',
              loading: curImportingHar,
              onClick: handleImportHarToFlows,
            }
          : {
              id: 'web_recon',
              label: _t('pkgVault.pipelineActions.webReconBtn'),
              icon: 'globe',
              primary: true,
              tone: 'primary',
              loading: curBindingAction === 'web_recon',
              disabled: busy && curBindingAction !== 'web_recon',
              onClick: () => handlePipelineAction('web_recon'),
            },
        swarmAction,
      ]
    }
    const desktopMode = inferMultiPlatformStaticMode(pkg)
    const staticLabel =
      desktopMode === 'pe'
        ? _t('mp.pkgVault.peStaticReBtn')
        : desktopMode === 'macos'
          ? _t('mp.pkgVault.macosStaticReBtn')
          : _t('pkgVault.pipelineActions.nativeStaticReBtn')
    const staticIcon = desktopMode === 'pe' ? 'box' : desktopMode === 'macos' ? 'layers' : 'file-code'
    const actions = [
      {
        id: 'desktop_static',
        label: staticLabel,
        icon: staticIcon,
        primary: true,
        tone: 'primary',
        loading: curBindingAction === 'desktop_static',
        disabled: busy && curBindingAction !== 'desktop_static',
        onClick: () => handlePipelineAction('desktop_static'),
      },
    ]
    if (isAsarPackage(pkg)) {
      actions.push({
        id: 'asar_browse',
        label: _t('mp.pkgVault.browseAsarBtn'),
        icon: 'folder',
        primary: true,
        tone: 'secondary',
        loading: curAsarListing,
        onClick: () => {
          asarBrowserOpen = true
          if (asarFiles.length === 0) void handleListAsarFiles()
        },
      })
    }
    actions.push(swarmAction)
    return actions
  }

  // ==================== Helpers ====================
  function syncEditorFromItem(item) {
    lastEditedId = item?.id || ''
    editName = item?.name || ''
    editPlatform = item?.platform || 'android'
    editCategory = item?.category || 'other'
    editTagsText = Array.isArray(item?.tags) ? item.tags.join(', ') : ''
    editNotes = item?.notes || ''
    confirmDeleteOpen = false
    deleteManagedCopy = false
    showAllNativeLibs = false
    lastInstallResult = null
    // Reset MiniApp wxapkg browser state when switching packages
    wxBrowserOpen = item?.platform === 'miniapp'
    wxidInput = ''
    wxUnpacking = false
    wxListing = false
    wxReadingEntry = false
    wxUnpackResult = null
    wxFiles = []
    wxSearch = ''
    wxSelectedPath = ''
    wxEntryContent = ''
    wxError = ''
    wxReadSeq += 1
    // Reset Electron ASAR browser state when switching packages
    asarBrowserOpen = isAsarPackage(item)
    asarUnpacking = false
    asarListing = false
    asarReadingEntry = false
    asarUnpackResult = null
    asarFiles = []
    asarSearch = ''
    asarSelectedPath = ''
    asarEntryContent = ''
    asarError = ''
    asarReadSeq += 1
  }

  function isHarPackage(pkg) {
    if (!pkg) return false
    const fmt = String(pkg.format || '').trim().toLowerCase()
    const fp = String(pkg.file_path || pkg.file_name || '').trim().toLowerCase()
    return fmt === 'har' || fp.endsWith('.har')
  }

  function buildIosInspectorMeta(pkg) {
    if (!pkg || pkg.platform !== 'ios') return null
    const extra = pkg.extra_meta && typeof pkg.extra_meta === 'object' ? pkg.extra_meta : {}
    const schemesRaw = String(extra.url_schemes || '').trim()
    const urlSchemes = schemesRaw
      ? schemesRaw
          .split(/[,;\n]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : []
    const entitlementParts = []
    const legacyEnt = String(
      extra.entitlements || extra.entitlements_summary || extra.entitlement_keys || '',
    ).trim()
    if (legacyEnt) entitlementParts.push(legacyEnt)
    if (String(extra.entitlements_app_id || '').trim()) {
      entitlementParts.push(`app-id=${String(extra.entitlements_app_id).trim()}`)
    }
    if (String(extra.entitlements_team || '').trim()) {
      entitlementParts.push(`team=${String(extra.entitlements_team).trim()}`)
    }
    if (
      extra.entitlements_get_task_allow !== undefined &&
      String(extra.entitlements_get_task_allow).trim() !== ''
    ) {
      entitlementParts.push(`get-task-allow=${String(extra.entitlements_get_task_allow).trim()}`)
    }
    if (String(extra.entitlements_aps_env || '').trim()) {
      entitlementParts.push(`aps=${String(extra.entitlements_aps_env).trim()}`)
    }
    if (String(extra.entitlements_keychain_groups || '').trim()) {
      entitlementParts.push(`keychain=${String(extra.entitlements_keychain_groups).trim()}`)
    }
    if (String(extra.entitlements_app_groups || '').trim()) {
      entitlementParts.push(`app-groups=${String(extra.entitlements_app_groups).trim()}`)
    }
    if (String(extra.entitlements_associated_domains || '').trim()) {
      entitlementParts.push(`domains=${String(extra.entitlements_associated_domains).trim()}`)
    }
    const entitlements = entitlementParts.filter(Boolean).join(' · ')
    const atsParts = []
    if (extra.ats) atsParts.push(String(extra.ats).trim())
    if (extra.ats_policy) atsParts.push(String(extra.ats_policy).trim())
    if (extra.ats_allows_arbitrary_loads) {
      atsParts.push(`NSAllowsArbitraryLoads=${extra.ats_allows_arbitrary_loads}`)
    }
    if (extra.ns_app_transport_security) atsParts.push(String(extra.ns_app_transport_security).trim())
    if (extra.ats_exceptions) atsParts.push(String(extra.ats_exceptions).trim())
    if (String(extra.ats_exception_domains || '').trim()) {
      atsParts.push(`exceptions=${String(extra.ats_exception_domains).trim()}`)
    }
    const ats = atsParts.filter(Boolean).join(' · ')
    const mitigations = []
    if (extra.pie !== undefined) mitigations.push({ label: 'PIE', enabled: extra.pie === 'true' })
    if (extra.nx !== undefined) mitigations.push({ label: 'NX', enabled: extra.nx === 'true' })
    if (extra.arc !== undefined) mitigations.push({ label: 'ARC', enabled: extra.arc === 'true' })
    if (extra.stack_canary !== undefined) {
      mitigations.push({ label: 'Canary', enabled: extra.stack_canary === 'true' })
    }
    return { urlSchemes, entitlements, ats, mitigations }
  }

  function filterWxFiles(list, query) {
    if (!Array.isArray(list)) return []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return list
    return list.filter((entry) => String(entry?.path || '').toLowerCase().includes(q))
  }

  function filterPullApps(list, query) {
    if (!Array.isArray(list)) return []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return list
    return list.filter((a) => {
      const hay = `${a.package_name} ${a.apk_path}`.toLowerCase()
      return hay.includes(q)
    })
  }

  function formatBadgeText(item) {
    const fmt = String(item?.format || '').trim()
    if (fmt) return fmt.toUpperCase()
    const fn = String(item?.file_name || '')
    const dot = fn.lastIndexOf('.')
    if (dot > 0 && dot < fn.length - 1) return fn.slice(dot + 1).toUpperCase()
    return String(item?.platform || 'BIN').toUpperCase()
  }

  function shortSha(sha) {
    const clean = String(sha || '').trim()
    if (clean.length <= 16) return clean || '—'
    return `${clean.slice(0, 12)}…${clean.slice(-8)}`
  }

  function formatSdkRange(item) {
    const minSdk = String(item?.min_sdk || '').trim()
    const targetSdk = String(item?.target_sdk || '').trim()
    if (!minSdk && !targetSdk) return ''
    if (item?.platform === 'ios') return minSdk ? `iOS ${minSdk}+` : targetSdk
    if (minSdk && targetSdk) return `API ${minSdk} / ${targetSdk}`
    return minSdk ? `min API ${minSdk}` : `target API ${targetSdk}`
  }

  function mapVaultPlatformToDownload(platform) {
    const clean = String(platform || '').trim().toLowerCase()
    if (clean === 'android' || clean === 'ios' || clean === 'miniapp') return clean
    return 'auto'
  }

  function findVaultPackageByTask(items, pkgId, filePath) {
    const list = Array.isArray(items) ? items : []
    if (pkgId) {
      const byId = list.find((item) => item && item.id === pkgId)
      if (byId) return byId
    }
    if (filePath) {
      const byPath = list.find((item) => item && item.file_path === filePath)
      if (byPath) return byPath
    }
    return null
  }

  function platformCount(platform, counts, items) {
    if (platform === 'all') return Number(counts?.total) || (Array.isArray(items) ? items.length : 0)
    return Number(counts?.platforms?.[platform]) || 0
  }

  function categoryCount(category, counts, items) {
    if (category === 'all') return Number(counts?.total) || (Array.isArray(items) ? items.length : 0)
    return Number(counts?.categories?.[category]) || 0
  }

  function safeErrorMessage(err) {
    return maskPathsInText(String(err?.message || err || 'Unknown error'), $privacyConfig)
  }

  function selectPackage(item) {
    if (!item?.id) return
    selectedId = item.id
    syncEditorFromItem(item)
    if (canInstallOnAndroid(item) && adbDevices.length === 0) {
      void loadAdbDevices()
    }
  }

  function closeInspector() {
    selectedId = ''
    lastEditedId = ''
    confirmDeleteOpen = false
    lastInstallResult = null
  }

  function resetFilters() {
    activePlatform = 'all'
    activeCategory = 'all'
    starredOnly = false
    searchQuery = ''
  }

  // ==================== Acquisition Actions ====================
  async function handleRefresh() {
    try {
      await refreshPackages()
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.loadFailed', { error: safeErrorMessage(err) }))
      }
    }
  }

  async function handleImportPackage() {
    if (importingFile) return
    importingFile = true
    try {
      const cat = defaultImportCategory !== 'all' ? defaultImportCategory : 'other'
      const imported = await pickAndImportPackage(cat, copyIntoVault)
      if (destroyed || !imported) return
      selectPackage(imported)
      toast.success(translate('pkgVault.toast.imported', { name: imported.name || imported.file_name }))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.importFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) importingFile = false
    }
  }

  async function handleScanFolder() {
    if (scanningDir) return
    scanningDir = true
    try {
      const cat = defaultImportCategory !== 'all' ? defaultImportCategory : 'other'
      const res = await pickAndScanPackageDir(cat, copyIntoVault)
      if (destroyed || !res) return
      if (res.packages?.length > 0) {
        selectPackage(res.packages[0])
      }
      if (res.imported > 0) {
        toast.success(
          translate('pkgVault.toast.scanned', {
            imported: res.imported,
            skipped: res.skipped,
            scanned: res.scanned,
          }),
        )
      } else {
        toast.info(
          translate('pkgVault.toast.scanSkippedOnly', {
            scanned: res.scanned,
            skipped: res.skipped,
          }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.scanFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) scanningDir = false
    }
  }

  async function handleScanSpecificDir(dirPath) {
    const cleanDir = String(dirPath || '').trim()
    if (!cleanDir || scanningDir) return
    scanningDir = true
    try {
      const cat = defaultImportCategory !== 'all' ? defaultImportCategory : 'other'
      const res = await scanPackageDir({
        dir_path: cleanDir,
        category: cat,
        copy_into_vault: copyIntoVault,
      })
      if (destroyed || !res) return
      if (res.packages?.length > 0) {
        selectPackage(res.packages[0])
      }
      if (res.imported > 0) {
        toast.success(
          translate('pkgVault.toast.scanned', {
            imported: res.imported,
            skipped: res.skipped,
            scanned: res.scanned,
          }),
        )
      } else {
        toast.info(
          translate('pkgVault.toast.scanSkippedOnly', {
            scanned: res.scanned,
            skipped: res.skipped,
          }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.scanFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) scanningDir = false
    }
  }

  async function loadAdbDevices() {
    if (loadingDevices) return
    loadingDevices = true
    try {
      const list = await refreshDevicesShared({ force: true })
      if (!destroyed) {
        adbDevices = Array.isArray(list) ? list : []
        if (pullSerial && !adbDevices.some((d) => d.serial === pullSerial)) {
          pullSerial = ''
        }
        if (installSerial && !adbDevices.some((d) => d.serial === installSerial)) {
          installSerial = ''
        }
      }
    } finally {
      if (!destroyed) loadingDevices = false
    }
  }

  async function loadPullApps() {
    if (loadingPullApps) return
    loadingPullApps = true
    try {
      const apps = await listDeviceApps(pullSerial, pullThirdPartyOnly)
      if (!destroyed) {
        pullApps = apps
      }
    } catch (err) {
      if (!destroyed) {
        pullApps = []
        toast.error(translate('pkgVault.errors.listDeviceAppsFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) loadingPullApps = false
    }
  }

  async function toggleDrawer(mode) {
    if (activeDrawer === mode) {
      activeDrawer = ''
      return
    }
    activeDrawer = mode
    if (mode === 'pull') {
      pullCategory = defaultImportCategory !== 'all' ? defaultImportCategory : 'other'
      await loadAdbDevices()
      await loadPullApps()
    } else if (mode === 'download' && hasDownloadManagerRpc()) {
      void refreshPackageDownloads().catch(() => {})
    }
  }

  function openDownloadDrawer() {
    activeDrawer = 'download'
    if (hasDownloadManagerRpc()) {
      void refreshPackageDownloads().catch(() => {})
    }
  }

  async function handleSetPullScope(thirdParty) {
    if (pullThirdPartyOnly === thirdParty) return
    pullThirdPartyOnly = thirdParty
    await loadPullApps()
  }

  async function handlePullDeviceApp(appItem) {
    if (!appItem?.package_name || pullingPackageName) return
    pullingPackageName = appItem.package_name
    try {
      const item = await pullDeviceAPK({
        serial: pullSerial || appItem.serial || '',
        package_name: appItem.package_name,
        category: pullCategory,
        tags: parseTagsInput(pullTagsInput),
        notes: '',
      })
      if (destroyed || !item) return
      selectPackage(item)
      toast.success(translate('pkgVault.toast.pulled', { name: item.name || item.package_name }))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.pullFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) pullingPackageName = ''
    }
  }

  async function syncCompletedDownloadTask(task) {
    if (!task || destroyed) return
    const taskId = String(task.id || '').trim()
    if (taskId && handledCompletedDownloadIds.has(taskId)) return
    if (taskId) handledCompletedDownloadIds.add(taskId)
    try {
      await refreshPackages()
    } catch (_) {}
    if (destroyed) return
    const found = findVaultPackageByTask(
      pkgVaultItems.get(),
      String(task.package_id || '').trim(),
      String(task.file_path || '').trim(),
    )
    if (found) {
      selectPackage(found)
    }
  }

  function handleBackgroundDownloadEvent(task, prevTask) {
    if (destroyed || !task) return
    const taskId = String(task.id || '').trim()
    if (task.status !== 'completed') {
      if (taskId) handledCompletedDownloadIds.delete(taskId)
      return
    }
    if (prevTask?.status === 'completed') return
    if (activeDrawer !== 'download') {
      void syncCompletedDownloadTask(task)
    }
  }

  async function handleDownloadManagerCompleted(e) {
    const task = e?.detail?.task
    if (!task) return
    await syncCompletedDownloadTask(task)
  }

  async function handleDownloadManagerOpen(e) {
    const task = e?.detail?.task
    if (!task || destroyed) return
    const pkgId = String(task.package_id || '').trim()
    const filePath = String(task.file_path || '').trim()
    if (!pkgId && !filePath) return
    let found = findVaultPackageByTask(pkgVaultItems.get(), pkgId, filePath)
    if (!found) {
      try {
        await refreshPackages()
      } catch (_) {}
      if (destroyed) return
      found = findVaultPackageByTask(pkgVaultItems.get(), pkgId, filePath)
    }
    if (!found) return
    if (!filteredPackages.some((item) => item.id === found.id)) {
      resetFilters()
    }
    selectPackage(found)
  }

  async function handleDownloadManagerUse(e) {
    const task = e?.detail?.task
    if (!task || destroyed) return
    const pkgId = String(task.package_id || '').trim()
    const filePath = String(task.file_path || '').trim()
    let found = findVaultPackageByTask(pkgVaultItems.get(), pkgId, filePath)
    if (!found && (pkgId || filePath)) {
      try {
        await refreshPackages()
      } catch (_) {}
      if (destroyed) return
      found = findVaultPackageByTask(pkgVaultItems.get(), pkgId, filePath)
    }
    if (!found && filePath) {
      try {
        found = await importPackageFile({
          file_path: filePath,
          category:
            task.category || (defaultImportCategory !== 'all' ? defaultImportCategory : 'other'),
          copy_into_vault: false,
          source: 'download',
          source_ref: task.url || '',
        })
      } catch (err) {
        if (!destroyed) {
          toast.error(translate('pkgVault.errors.importFailed', { error: safeErrorMessage(err) }))
        }
        return
      }
    }
    if (!found || destroyed) return
    if (!filteredPackages.some((item) => item.id === found.id)) {
      resetFilters()
    }
    selectPackage(found)
    if (bindingAction) return
    bindingAction = 'download_use'
    try {
      const { bound } = await bindAndRefreshCase(found)
      if (!destroyed) {
        toast.success(
          translate('pkgVault.toast.boundToCase', { name: bound.name || bound.file_name }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.bindFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) bindingAction = ''
    }
  }

  // ==================== Item Actions ====================
  async function handleToggleStar(item) {
    if (!item?.id) return
    const nextStarred = !item.starred
    try {
      const updated = await updatePkgMeta({
        id: item.id,
        starred: nextStarred,
      })
      if (!destroyed && updated) {
        toast.info(
          translate(nextStarred ? 'pkgVault.toast.starred' : 'pkgVault.toast.unstarred', {
            name: updated.name,
          }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.updateFailed', { error: safeErrorMessage(err) }))
      }
    }
  }

  async function handleSaveMeta() {
    if (!selectedPkg || savingMeta) return
    const cleanName = String(editName || '').trim()
    if (!cleanName) {
      toast.warning(translate('pkgVault.errors.nameRequired'))
      return
    }
    savingMeta = true
    try {
      const updated = await updatePkgMeta({
        id: selectedPkg.id,
        name: cleanName,
        platform: editPlatform,
        category: editCategory,
        tags: parseTagsInput(editTagsText),
        notes: editNotes,
        starred: selectedPkg.starred,
        case_id: selectedPkg.case_id,
      })
      if (!destroyed && updated) {
        syncEditorFromItem(updated)
        toast.success(translate('pkgVault.toast.metaSaved', { name: updated.name }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.updateFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) savingMeta = false
    }
  }

  async function handleReinspect() {
    if (!selectedPkg || reinspecting) return
    reinspecting = true
    try {
      const updated = await reinspectPkg(selectedPkg.id)
      if (!destroyed && updated) {
        syncEditorFromItem(updated)
        toast.success(translate('pkgVault.toast.reinspected', { name: updated.name }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.reinspectFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) reinspecting = false
    }
  }

  async function handleConfirmDelete() {
    if (!selectedPkg || deleting) return
    deleting = true
    const removedName = selectedPkg.name || selectedPkg.file_name
    const removeFile = Boolean(selectedPkg.managed && deleteManagedCopy)
    try {
      await deletePkg(selectedPkg.id, removeFile)
      if (!destroyed) {
        closeInspector()
        toast.success(translate('pkgVault.toast.deleted', { name: removedName }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.deleteFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) deleting = false
    }
  }

  async function handleOpenFolder(item) {
    if (!item?.id) return
    try {
      await openPkgFolder(item.id)
      if (!destroyed) {
        toast.info(translate('pkgVault.toast.folderOpened'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.openFolderFailed', { error: safeErrorMessage(err) }))
      }
    }
  }

  async function bindAndRefreshCase(item) {
    const activeId = String($activeRECase?.id || '').trim()
    const bound = await bindPkgToCase(item.id, activeId)
    const { activeCase } = await refreshRECases()
    const targetCaseId = bound?.case_id || activeCase?.id || activeId
    const itemPlatform = String(bound?.platform || item?.platform || 'android').trim().toLowerCase()
    setActiveTargetPlatform(itemPlatform, targetCaseId)
    if (targetCaseId) {
      await refreshPipelineSnapshot(targetCaseId).catch(() => {})
    }
    const isAndroid = itemPlatform === 'android'
    const mergedCase = {
      ...(activeCase || $activeRECase || {}),
      id: targetCaseId,
      target_apk: isAndroid
        ? bound?.file_path || item.file_path || activeCase?.target_apk || ''
        : activeCase?.target_apk || '',
      package_name: bound?.package_name || item.package_name || activeCase?.package_name || '',
      target_so: bound?.primary_so || item.primary_so || activeCase?.target_so || '',
    }
    return { bound: bound || item, mergedCase }
  }

  async function handlePipelineAction(action) {
    if (!selectedPkg || bindingAction) return
    bindingAction = action
    try {
      const { bound, mergedCase } = await bindAndRefreshCase(selectedPkg)
      if (destroyed) return
      toast.success(translate('pkgVault.toast.boundToCase', { name: bound.name || bound.file_name }))
      if (action === 'intake') {
        if (typeof onBindAndIntake === 'function') {
          onBindAndIntake(bound, mergedCase)
        }
      } else if (action === 'swarm') {
        if (typeof onLaunchSwarm === 'function') {
          onLaunchSwarm(bound, mergedCase)
        }
      } else if (action === 'static') {
        jumpToPipelineStage('reverse-hub', 're-static', mergedCase)
      } else if (action === 'defense') {
        jumpToPipelineStage('reverse-hub', 're-defense', mergedCase)
      } else if (action === 'ios_analyze') {
        openRELab({
          subTab: 'native',
          nativeMode: 'ios',
          binaryPath: bound.file_path || selectedPkg.file_path,
          packageName: bound.package_name || selectedPkg.package_name || '',
        })
      } else if (action === 'desktop_static' || action === 'desktop_r2') {
        const targetMode = inferMultiPlatformStaticMode(bound || selectedPkg)
        openRELab({
          subTab: 'native',
          nativeMode: targetMode,
          binaryPath: bound.file_path || selectedPkg.file_path,
          packageName: bound.package_name || selectedPkg.package_name || '',
        })
      } else if (action === 'web_recon') {
        jumpToPipelineStage('capture-hub', 'recon', mergedCase)
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.bindFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) bindingAction = ''
    }
  }

  async function handleImportHarToFlows() {
    if (!selectedPkg?.file_path || importingHar) return
    const app = window?.go?.wailsgui?.App
    if (typeof app?.ImportHARFile !== 'function') {
      toast.error(translate('pkgVault.errors.harRpcUnavailable'))
      return
    }
    importingHar = true
    try {
      setActiveTargetPlatform('web', String(selectedPkg.case_id || $activeRECase?.id || '').trim())
      const count = await importHarToFlows(selectedPkg.file_path)
      if (destroyed) return
      toast.success(translate('pkgVault.toast.harImported', { count }))
      navigate('flows')
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.harImportFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) importingHar = false
    }
  }

  async function handleListWxFiles() {
    if (!selectedPkg || wxListing) return
    const targetRef = selectedPkg.id || selectedPkg.file_path
    if (!targetRef) return
    if (!hasWxapkgRpc()) {
      wxError = translate('pkgVault.inspector.wxRpcUnavailable')
      return
    }
    wxBrowserOpen = true
    wxListing = true
    wxError = ''
    try {
      const files = await listWxapkgFiles(targetRef)
      if (destroyed) return
      wxFiles = files
    } catch (err) {
      if (!destroyed) {
        wxError = safeErrorMessage(err)
        toast.error(translate('pkgVault.errors.wxListFailed', { error: wxError }))
      }
    } finally {
      if (!destroyed) wxListing = false
    }
  }

  async function handleUnpackWxapkg() {
    if (!selectedPkg || wxUnpacking) return
    const targetRef = selectedPkg.id || selectedPkg.file_path
    if (!targetRef) return
    if (!hasWxapkgRpc()) {
      wxError = translate('pkgVault.inspector.wxRpcUnavailable')
      return
    }
    wxBrowserOpen = true
    wxUnpacking = true
    wxError = ''
    try {
      const res = await unpackWxapkg(targetRef, wxidInput.trim())
      if (destroyed) return
      wxUnpackResult = res
      toast.success(
        translate('pkgVault.toast.wxUnpacked', {
          count: res.file_count,
          name: selectedPkg.name || selectedPkg.file_name,
        }),
      )
      await handleListWxFiles()
    } catch (err) {
      if (!destroyed) {
        wxError = safeErrorMessage(err)
        toast.error(translate('pkgVault.errors.wxUnpackFailed', { error: wxError }))
      }
    } finally {
      if (!destroyed) wxUnpacking = false
    }
  }

  async function handleSelectWxEntry(entryPath) {
    if (!selectedPkg || !entryPath) return
    const targetRef = selectedPkg.id || selectedPkg.file_path
    const seq = ++wxReadSeq
    wxSelectedPath = entryPath
    wxReadingEntry = true
    wxEntryContent = ''
    wxError = ''
    try {
      const text = await readWxapkgEntry(targetRef, entryPath)
      if (destroyed || seq !== wxReadSeq) return
      wxEntryContent = text
    } catch (err) {
      if (!destroyed && seq === wxReadSeq) {
        wxError = safeErrorMessage(err)
        toast.error(translate('pkgVault.errors.wxReadFailed', { error: wxError }))
      }
    } finally {
      if (!destroyed && seq === wxReadSeq) wxReadingEntry = false
    }
  }

  async function handleOpenWxOutDir(outDir) {
    const clean = String(outDir || '').trim()
    if (!clean) return
    await revealPathInSystem(clean)
  }

  async function handleListAsarFiles() {
    if (!selectedPkg?.file_path || asarListing) return
    const app = window?.go?.wailsgui?.App
    if (typeof app?.ListASARFiles !== 'function') {
      asarError = translate('mp.pkgVault.asarRpcUnavailable')
      return
    }
    asarBrowserOpen = true
    asarListing = true
    asarError = ''
    try {
      const files = await app.ListASARFiles(selectedPkg.file_path)
      if (destroyed) return
      asarFiles = Array.isArray(files) ? files : []
    } catch (err) {
      if (!destroyed) {
        asarError = safeErrorMessage(err)
        toast.error(translate('mp.pkgVault.asarListFail', { err: asarError }))
      }
    } finally {
      if (!destroyed) asarListing = false
    }
  }

  async function handleUnpackAsar() {
    if (!selectedPkg?.file_path || asarUnpacking) return
    const app = window?.go?.wailsgui?.App
    if (typeof app?.UnpackASAR !== 'function') {
      asarError = translate('mp.pkgVault.asarRpcUnavailable')
      return
    }
    asarBrowserOpen = true
    asarUnpacking = true
    asarError = ''
    try {
      const res = await app.UnpackASAR(selectedPkg.file_path)
      if (destroyed) return
      asarUnpackResult = res || null
      toast.success(
        translate('mp.pkgVault.asarUnpackedToast', {
          count: res?.file_count ?? 0,
          name: selectedPkg.name || selectedPkg.file_name,
        }),
      )
      if (asarFiles.length === 0 && typeof app?.ListASARFiles === 'function') {
        await handleListAsarFiles()
      }
    } catch (err) {
      if (!destroyed) {
        asarError = safeErrorMessage(err)
        toast.error(translate('mp.pkgVault.asarUnpackFail', { err: asarError }))
      }
    } finally {
      if (!destroyed) asarUnpacking = false
    }
  }

  async function handleSelectAsarEntry(entryPath) {
    if (!selectedPkg?.file_path || !entryPath) return
    const app = window?.go?.wailsgui?.App
    if (typeof app?.ReadASAREntry !== 'function') {
      asarError = translate('mp.pkgVault.asarRpcUnavailable')
      return
    }
    const seq = ++asarReadSeq
    asarSelectedPath = entryPath
    asarReadingEntry = true
    asarEntryContent = ''
    asarError = ''
    try {
      const text = await app.ReadASAREntry(selectedPkg.file_path, entryPath)
      if (destroyed || seq !== asarReadSeq) return
      asarEntryContent = String(text ?? '')
    } catch (err) {
      if (!destroyed && seq === asarReadSeq) {
        asarError = safeErrorMessage(err)
        toast.error(translate('mp.pkgVault.asarReadFail', { err: asarError }))
      }
    } finally {
      if (!destroyed && seq === asarReadSeq) asarReadingEntry = false
    }
  }

  async function handleInstallToAndroid() {
    if (!selectedPkg || installing) return
    installing = true
    lastInstallResult = null
    try {
      const res = await installVaultPkg(selectedPkg.id, installSerial)
      if (destroyed) return
      lastInstallResult = res
      const dur = formatDuration(res.duration_ms)
      if (res.ok) {
        toast.success(
          translate('pkgVault.toast.installedOk', {
            name: selectedPkg.name || selectedPkg.package_name || selectedPkg.file_name,
            time: dur,
          }),
        )
      } else {
        toast.error(
          translate('pkgVault.toast.installedFail', {
            name: selectedPkg.name || selectedPkg.file_name,
            error: maskPathsInText(res.output || 'ADB returned non-zero exit', $privacyConfig),
          }),
        )
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('pkgVault.errors.installFailed', { error: safeErrorMessage(err) }))
      }
    } finally {
      if (!destroyed) installing = false
    }
  }

  function handleWindowClick(e) {
    if (importMenuOpen && importMenuEl && !importMenuEl.contains(e.target)) {
      importMenuOpen = false
    }
  }

  function handleWindowKeydown(e) {
    if (e.key === 'Escape') {
      if (importMenuOpen) {
        importMenuOpen = false
      } else if (confirmDeleteOpen) {
        confirmDeleteOpen = false
      } else if (activeDrawer) {
        activeDrawer = ''
      }
    }
  }

  // ==================== Lifecycle ====================
  onMount(() => {
    void handleRefresh()
    unsubDownload = initDownloadListeners(handleBackgroundDownloadEvent)
    if (hasDownloadManagerRpc()) {
      void refreshPackageDownloads().catch(() => {})
    }
  })

  onDestroy(() => {
    destroyed = true
    if (typeof unsubDownload === 'function') {
      try {
        unsubDownload()
      } catch (_) {}
      unsubDownload = null
    }
  })
</script>

<svelte:window on:keydown={handleWindowKeydown} on:click={handleWindowClick} />

<div class="vault-root">
  <!-- ==================== Single 40px Action Toolbar ==================== -->
  <header class="vault-toolbar">
    <div class="toolbar-left">
      <div class="import-split" bind:this={importMenuEl}>
        <Button
          variant="primary"
          size="sm"
          icon="upload"
          loading={importingFile}
          on:click={handleImportPackage}
        >
          {$t('pkgVault.actions.importBtn')}
        </Button>
        <button
          type="button"
          class="split-caret-btn"
          class:open={importMenuOpen}
          aria-haspopup="menu"
          aria-expanded={importMenuOpen}
          aria-label={$t('ui.more')}
          title={$t('ui.more')}
          on:click|stopPropagation={() => (importMenuOpen = !importMenuOpen)}
        >
          <Icon name="chevron-down" size={12} />
        </button>

        {#if importMenuOpen}
          <div class="import-menu" role="menu">
            <button
              type="button"
              role="menuitem"
              class="import-menu-item"
              disabled={importingFile}
              on:click={() => {
                importMenuOpen = false
                handleImportPackage()
              }}
            >
              <Icon name="upload" size={13} />
              <span>{$t('pkgVault.actions.importBtn')}</span>
            </button>
            <button
              type="button"
              role="menuitem"
              class="import-menu-item"
              disabled={scanningDir}
              on:click={() => {
                importMenuOpen = false
                handleScanFolder()
              }}
            >
              <Icon name="folder" size={13} />
              <span>{$t('pkgVault.actions.scanFolderBtn')}</span>
            </button>
            <button
              type="button"
              role="menuitem"
              class="import-menu-item"
              class:active={activeDrawer === 'pull'}
              on:click={() => {
                importMenuOpen = false
                toggleDrawer('pull')
              }}
            >
              <Icon name="usb" size={13} />
              <span>{$t('pkgVault.actions.pullDeviceBtn')}</span>
            </button>
            <button
              type="button"
              role="menuitem"
              class="import-menu-item"
              class:active={activeDrawer === 'download'}
              on:click={() => {
                importMenuOpen = false
                openDownloadDrawer()
              }}
            >
              <Icon name="download" size={13} />
              <span>{$t('pkgVault.actions.downloadUrlBtn')}</span>
            </button>
          </div>
        {/if}
      </div>

      <Button
        variant="secondary"
        size="sm"
        icon="download"
        active={activeDrawer === 'download' || $activeDownloadCount > 0}
        title={$t('pkgVault.actions.downloadsTooltip')}
        aria-expanded={activeDrawer === 'download'}
        on:click={() => toggleDrawer('download')}
      >
        <span>{$t('pkgVault.actions.downloadsBtn')}</span>
        {#if $activeDownloadCount > 0}
          <span class="dl-count-badge mono tabular-nums">{$activeDownloadCount}</span>
        {/if}
      </Button>

      <Button
        variant="secondary"
        size="sm"
        icon="sliders"
        active={importOptionsOpen}
        on:click={() => (importOptionsOpen = !importOptionsOpen)}
      >
        {$t('ui.importOptions')}
      </Button>
    </div>

    <div class="toolbar-right">
      <div class="toolbar-search-wrap">
        <SearchInput
          bind:value={searchQuery}
          size="sm"
          placeholder={$t('pkgVault.filters.searchPlaceholder')}
        />
      </div>

      <button
        type="button"
        class="star-filter-btn"
        class:active={starredOnly}
        on:click={() => (starredOnly = !starredOnly)}
      >
        <Icon name="bookmark" size={12} />
        <span>{$t('pkgVault.filters.starredOnly')}</span>
      </button>

      <Button
        variant="ghost"
        size="sm"
        icon="refresh"
        iconOnly={true}
        loading={$pkgVaultLoading}
        title={$t('pkgVault.header.refreshTooltip')}
        on:click={handleRefresh}
      />
    </div>
  </header>

  <!-- ==================== Sleek 32px MetricStrip ==================== -->
  <MetricStrip items={vaultMetricItems} compact={true}>
    <svelte:fragment slot="right">
      <span class="count-hint mono tabular-nums">
        {$t('pkgVault.filters.showingCount', {
          shown: filteredPackages.length,
          total: $pkgVaultItems.length,
        })}
      </span>
      {#if hasActiveFilters}
        <Button variant="ghost" size="xs" on:click={resetFilters}>
          {$t('pkgVault.filters.resetFilters')}
        </Button>
      {/if}
    </svelte:fragment>
  </MetricStrip>

  <!-- ==================== Collapsible Import Options Drawer ==================== -->
  <CollapsibleDrawer
    bind:open={importOptionsOpen}
    title={$t('ui.importOptions')}
    icon="sliders"
    compact={true}
  >
    <div class="import-options-grid">
      <label class="inline-select-wrap" for="vault-default-cat">
        <span class="inline-select-label">{$t('pkgVault.filters.defaultCategoryLabel')}</span>
        <select
          id="vault-default-cat"
          class="cap-select cap-select-sm"
          bind:value={defaultImportCategory}
        >
          {#each PKG_EDITABLE_CATEGORIES as cat (cat)}
            <option value={cat}>{$t(getCategoryLabelKey(cat))}</option>
          {/each}
        </select>
      </label>

      <ToggleSwitch
        bind:checked={copyIntoVault}
        size="xs"
        label={$t('pkgVault.filters.copyIntoVault')}
        description={$t('pkgVault.filters.copyIntoVaultHint')}
      />

      <div class="vault-dir-picker">
        <span class="inline-select-label">{$t('pkgVault.header.vaultDirLabel')}</span>
        <PathPickerInput
          value={$pkgVaultDir || ''}
          mode="dir"
          icon="folder"
          size="xs"
          readonly={true}
          showCopy={true}
          showReveal={true}
          showClear={false}
          title={$t('pkgVault.header.vaultDirLabel')}
          on:pick={(e) => handleScanSpecificDir(e.detail.value)}
        />
      </div>
    </div>
  </CollapsibleDrawer>

  <!-- ==================== Inline Acquisition Drawer: Pull from Device ==================== -->
  <CollapsibleDrawer
    open={activeDrawer === 'pull'}
    title={$t('pkgVault.pullDrawer.title')}
    subtitle={$t('pkgVault.pullDrawer.subtitle')}
    icon="usb"
    compact={true}
    on:close={() => (activeDrawer = '')}
  >
    <div class="drawer-stack">
      <div class="pull-toolbar">
        <div class="field-inline">
          <label class="field-label" for="pull-device-select">{$t('pkgVault.pullDrawer.deviceLabel')}</label>
          <div class="inline-row">
            <select
              id="pull-device-select"
              class="cap-select pull-control mono device-select"
              bind:value={pullSerial}
              on:change={loadPullApps}
            >
              <option value="">{$t('pkgVault.pullDrawer.defaultDevice')}</option>
              {#each adbDevices as dev (dev.serial)}
                <option value={dev.serial}>{dev.serial} ({dev.state})</option>
              {/each}
            </select>
            <Button
              variant="secondary"
              size="sm"
              icon="refresh"
              loading={loadingDevices || loadingPullApps}
              on:click={async () => {
                await loadAdbDevices()
                await loadPullApps()
              }}
            >
              {$t('pkgVault.pullDrawer.refreshApps')}
            </Button>
          </div>
        </div>

        <div class="field-inline">
          <label class="field-label" for="pull-cat-select">{$t('pkgVault.pullDrawer.categoryLabel')}</label>
          <select id="pull-cat-select" class="cap-select pull-control" bind:value={pullCategory}>
            {#each PKG_EDITABLE_CATEGORIES as cat (cat)}
              <option value={cat}>{$t(getCategoryLabelKey(cat))}</option>
            {/each}
          </select>
        </div>

        <div class="field-inline flex-grow">
          <label class="field-label" for="pull-tags-input">{$t('pkgVault.pullDrawer.tagsLabel')}</label>
          <input
            id="pull-tags-input"
            type="text"
            class="cap-input pull-control"
            bind:value={pullTagsInput}
            placeholder={$t('pkgVault.pullDrawer.tagsPlaceholder')}
          />
        </div>
      </div>

      <div class="pull-filter-bar">
        <div class="flex-grow">
          <SearchInput
            bind:value={pullSearch}
            size="sm"
            placeholder={$t('pkgVault.pullDrawer.searchPlaceholder')}
          />
        </div>

        <SegmentedTabs
          items={pullScopeItems}
          active={pullThirdPartyOnly ? 'third' : 'all'}
          variant="segmented"
          size="xs"
          on:change={(e) => handleSetPullScope(e.detail.id === 'third')}
        />

        <span class="count-hint mono tabular-nums">
          {$t('pkgVault.pullDrawer.countLabel', {
            shown: filteredPullApps.length,
            total: pullApps.length,
          })}
        </span>
      </div>

      <div class="pull-list">
        {#if loadingPullApps}
          <div class="drawer-empty-state">
            <Icon name="refresh" size={16} />
            <span>{$t('pkgVault.pullDrawer.loadingApps')}</span>
          </div>
        {:else if filteredPullApps.length === 0}
          <div class="drawer-empty-state">
            <Icon name="smartphone" size={16} />
            <span>{pullApps.length === 0 ? $t('pkgVault.pullDrawer.noDevicesHint') : $t('pkgVault.pullDrawer.emptyApps')}</span>
          </div>
        {:else}
          {#each filteredPullApps as appItem (appItem.package_name)}
            <div class="pull-row">
              <div class="pull-row-main">
                <div class="pull-pkg-line">
                  <span class="pull-pkg-name mono">{appItem.package_name}</span>
                  <Badge variant={appItem.is_system ? 'neutral' : 'success'} size="xs">
                    {appItem.is_system
                      ? $t('pkgVault.pullDrawer.systemBadge')
                      : $t('pkgVault.pullDrawer.userBadge')}
                  </Badge>
                  {#if appItem.split_count > 1}
                    <Badge variant="info" size="xs" mono={true}>
                      {$t('pkgVault.pullDrawer.splitsBadge', { count: appItem.split_count })}
                    </Badge>
                  {/if}
                </div>
                {#if appItem.apk_path}
                  <div class="pull-apk-path mono truncate">
                    {maskPathsInText(appItem.apk_path, $privacyConfig)}
                  </div>
                {/if}
              </div>

              <Button
                variant="primary"
                size="xs"
                icon="download"
                loading={pullingPackageName === appItem.package_name}
                disabled={Boolean(pullingPackageName) && pullingPackageName !== appItem.package_name}
                on:click={() => handlePullDeviceApp(appItem)}
              >
                {pullingPackageName === appItem.package_name
                  ? $t('pkgVault.pullDrawer.pullingBtn')
                  : $t('pkgVault.pullDrawer.pullBtn')}
              </Button>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  </CollapsibleDrawer>

  <!-- ==================== Inline Acquisition Drawer: Package Download Manager ==================== -->
  <CollapsibleDrawer
    open={activeDrawer === 'download'}
    title={$t('pkgDownload.title')}
    subtitle={$t('pkgDownload.subtitle')}
    icon="download"
    compact={true}
    on:close={() => (activeDrawer = '')}
  >
    <svelte:fragment slot="headerActions">
      {#if $activeDownloadCount > 0}
        <Badge variant="accent" size="xs" dot={true} pulse={true} mono={true}>
          {$activeDownloadCount}
        </Badge>
      {/if}
    </svelte:fragment>

    <PackageDownloadManager
      defaultPlatform={downloadDefaultPlatform}
      defaultCategory={defaultImportCategory !== 'all' ? defaultImportCategory : 'other'}
      on:completed={handleDownloadManagerCompleted}
      on:openPackage={handleDownloadManagerOpen}
      on:useInOneShot={handleDownloadManagerUse}
    />
  </CollapsibleDrawer>

  <!-- ==================== Compact Platform & Category Filter Strip ==================== -->
  <section class="cap-card filter-bar">
    <SegmentedTabs
      items={platformTabItems}
      bind:active={activePlatform}
      variant="pill"
      size="xs"
    />

    <div class="category-chips">
      {#each PKG_CATEGORIES as cat (cat)}
        {@const cnt = categoryCount(cat, $pkgVaultCounts, $pkgVaultItems)}
        <button
          type="button"
          class="cat-chip"
          class:active={activeCategory === cat}
          on:click={() => (activeCategory = cat)}
        >
          <span>{$t(getCategoryLabelKey(cat))}</span>
          {#if cat !== 'all' && cnt > 0}
            <span class="chip-count mono tabular-nums">{cnt}</span>
          {/if}
        </button>
      {/each}
    </div>
  </section>

  <!-- ==================== Split Master-Detail Package Workspace ==================== -->
  <div class="workspace-split" class:has-inspector={Boolean(selectedPkg)}>
    <!-- Left / Main Package Card Grid -->
    <div class="pkg-list-pane">
      {#if $pkgVaultItems.length === 0 && !$pkgVaultLoading}
        <div class="cap-card empty-card">
          <EmptyState
            icon="box"
            title={$t('pkgVault.empty.vaultTitle')}
            description={$t('pkgVault.empty.vaultDesc')}
          >
            <Button variant="primary" size="sm" icon="upload" on:click={handleImportPackage}>
              {$t('pkgVault.actions.importBtn')}
            </Button>
            <Button variant="secondary" size="sm" icon="folder" on:click={handleScanFolder}>
              {$t('pkgVault.actions.scanFolderBtn')}
            </Button>
            <Button variant="secondary" size="sm" icon="usb" on:click={() => toggleDrawer('pull')}>
              {$t('pkgVault.actions.pullDeviceBtn')}
            </Button>
            <Button variant="secondary" size="sm" icon="download" on:click={openDownloadDrawer}>
              {$t('pkgVault.actions.downloadUrlBtn')}
            </Button>
          </EmptyState>
        </div>
      {:else if filteredPackages.length === 0}
        <div class="cap-card empty-card">
          <EmptyState
            icon="filter"
            title={$t('pkgVault.empty.filteredTitle')}
            description={$t('pkgVault.empty.filteredDesc')}
          >
            <Button variant="secondary" size="sm" on:click={resetFilters}>
              {$t('pkgVault.filters.resetFilters')}
            </Button>
          </EmptyState>
        </div>
      {:else}
        <div class="pkg-grid">
          {#each filteredPackages as item (item.id)}
            {@const pMeta = getPlatformBadgeMeta(item.platform)}
            {@const isSelected = selectedPkg?.id === item.id}
            <article class="pkg-card" class:selected={isSelected}>
              <div class="pkg-card-top">
                <div class="pkg-badges-left">
                  <Badge variant={pMeta.tone} size="xs" mono={true}>
                    <Icon name={pMeta.icon} size={11} />
                    <span>{formatBadgeText(item)}</span>
                  </Badge>
                  <Badge variant="neutral" size="xs">
                    {$t(getCategoryLabelKey(item.category))}
                  </Badge>
                  {#if item.case_id}
                    <Badge variant="accent" size="xs" dot={true}>
                      {$t('pkgVault.card.caseBoundBadge')}
                    </Badge>
                  {/if}
                </div>

                <button
                  type="button"
                  class="star-toggle-btn"
                  class:starred={item.starred}
                  title={item.starred ? $t('pkgVault.card.unstarTooltip') : $t('pkgVault.card.starTooltip')}
                  aria-label={item.starred ? $t('pkgVault.card.unstarTooltip') : $t('pkgVault.card.starTooltip')}
                  on:click={() => handleToggleStar(item)}
                >
                  <Icon name="bookmark" size={13} />
                </button>
              </div>

              <button
                type="button"
                class="pkg-card-select"
                on:click={() => selectPackage(item)}
              >
                <div class="pkg-title-block">
                  <div class="pkg-name truncate" title={item.name}>{item.name}</div>
                  <div class="pkg-id mono truncate" title={item.package_name || item.file_name}>
                    {item.package_name || item.file_name || $t('pkgVault.card.noPkgId')}
                  </div>
                </div>

                <div class="pkg-meta-line mono tabular-nums">
                  {#if item.version_name}
                    <span>v{item.version_name}</span>
                    <span class="meta-dot">·</span>
                  {/if}
                  <span>{formatBytesCompact(item.size_bytes)}</span>
                  <span class="meta-dot">·</span>
                  <span>{$t(`pkgVault.sources.${item.source}`)}</span>
                </div>

                <!-- Technical Fingerprint Chips -->
                <div class="pkg-tech-chips">
                  {#if item.primary_so}
                    <span class="tech-chip mono accent-chip truncate" title={item.primary_so}>
                      <Icon name="file-code" size={10} />
                      <span class="truncate">{item.primary_so}</span>
                    </span>
                  {/if}

                  {#each item.abis.slice(0, 2) as abi (abi)}
                    <span class="tech-chip mono">{abi}</span>
                  {/each}

                  {#if item.packer_hints.length > 0}
                    <Badge variant="warning" size="xs">
                      <Icon name="shield" size={10} />
                      <span>{$t('pkgVault.card.packerDetected', { count: item.packer_hints.length })}</span>
                    </Badge>
                  {/if}

                  {#if item.platform === 'ios'}
                    <Badge variant={item.fairplay_encrypted ? 'danger' : 'success'} size="xs">
                      <Icon name={item.fairplay_encrypted ? 'lock' : 'unlock'} size={10} />
                      <span>
                        {item.fairplay_encrypted
                          ? $t('pkgVault.card.fairplayEncrypted')
                          : $t('pkgVault.card.fairplayDecrypted')}
                      </span>
                    </Badge>
                  {/if}

                  {#if item.tls_pin_count > 0}
                    <Badge variant="info" size="xs" mono={true}>
                      {$t('pkgVault.card.tlsPins', { count: item.tls_pin_count })}
                    </Badge>
                  {/if}
                </div>

                {#if item.tags.length > 0}
                  <div class="pkg-tag-row">
                    {#each item.tags.slice(0, 4) as tg (tg)}
                      <span class="pkg-tag">{tg}</span>
                    {/each}
                    {#if item.tags.length > 4}
                      <span class="pkg-tag muted mono">+{item.tags.length - 4}</span>
                    {/if}
                  </div>
                {/if}
              </button>
            </article>
          {/each}
        </div>
      {/if}
    </div>

    <!-- Right Package Inspector Drawer -->
    {#if selectedPkg}
      {@const selMeta = getPlatformBadgeMeta(selectedPkg.platform)}
      {@const selSdk = formatSdkRange(selectedPkg)}
      {@const selPathDisplay = maskLocalPath(selectedPkg.file_path, $privacyConfig, { isDir: false })}
      {@const selPathTooltip = maskTooltipPath(selectedPkg.file_path, $privacyConfig, { isDir: false })}
      <aside class="cap-card inspector-pane" aria-label={$t('pkgVault.inspector.title')}>
        <div class="inspector-head">
          <div class="inspector-title-col">
            <div class="inspector-badges">
              <Badge variant={selMeta.tone} size="xs" mono={true}>
                <Icon name={selMeta.icon} size={11} />
                <span>{formatBadgeText(selectedPkg)}</span>
              </Badge>
              <Badge variant="neutral" size="xs">
                {$t(getCategoryLabelKey(selectedPkg.category))}
              </Badge>
              <Badge variant={selectedPkg.managed ? 'info' : 'neutral'} size="xs">
                {selectedPkg.managed
                  ? $t('pkgVault.card.managedBadge')
                  : $t('pkgVault.card.linkedBadge')}
              </Badge>
            </div>
            <h3 class="inspector-name truncate" title={selectedPkg.name}>{selectedPkg.name}</h3>
            {#if selectedPkg.package_name}
              <div class="inspector-pkg-sub mono truncate">{selectedPkg.package_name}</div>
            {/if}
          </div>

          <div class="inspector-head-actions">
            <button
              type="button"
              class="star-toggle-btn"
              class:starred={selectedPkg.starred}
              title={selectedPkg.starred ? $t('pkgVault.card.unstarTooltip') : $t('pkgVault.card.starTooltip')}
              aria-label={selectedPkg.starred ? $t('pkgVault.card.unstarTooltip') : $t('pkgVault.card.starTooltip')}
              on:click={() => handleToggleStar(selectedPkg)}
            >
              <Icon name="bookmark" size={14} />
            </button>
            <button
              type="button"
              class="mini-icon-btn"
              title={$t('pkgVault.inspector.closeTooltip')}
              aria-label={$t('pkgVault.inspector.closeTooltip')}
              on:click={closeInspector}
            >
              <Icon name="x" size={14} />
            </button>
          </div>
        </div>

        <div class="inspector-scroll">
          <!-- 1. Core Summary (Above the Fold) -->
          <section class="insp-section insp-core-section">
            <div class="core-meta-strip mono tabular-nums">
              {#if selectedPkg.version_name || selectedPkg.version_code}
                <span>
                  v{selectedPkg.version_name || '—'}{#if selectedPkg.version_code} ({selectedPkg.version_code}){/if}
                </span>
                <span class="meta-dot">·</span>
              {/if}
              <span>{formatBytesCompact(selectedPkg.size_bytes)}</span>
              {#if selSdk}
                <span class="meta-dot">·</span>
                <span>{selSdk}</span>
              {/if}
              <span class="meta-dot">·</span>
              <span>{$t(`pkgVault.sources.${selectedPkg.source}`)}</span>
            </div>

            {#if selectedPkg.primary_so || selectedPkg.case_id}
              <div class="kv-list">
                {#if selectedPkg.primary_so}
                  <div class="kv-item">
                    <span class="kv-key">
                      {selectedPkg.platform === 'ios'
                        ? $t('pkgVault.inspector.iosPrimaryBinary')
                        : $t('pkgVault.inspector.primarySo')}
                    </span>
                    <div class="kv-val-wrap">
                      <code class="kv-val accent truncate" title={selectedPkg.primary_so}>
                        {selectedPkg.primary_so}
                      </code>
                      <button
                        type="button"
                        class="mini-icon-btn"
                        aria-label={$t('pkgVault.inspector.copyValue')}
                        on:click={() => copyTextWithFeedback(selectedPkg.primary_so)}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    </div>
                  </div>
                {/if}

                {#if selectedPkg.case_id}
                  <div class="kv-item">
                    <span class="kv-key">{$t('pkgVault.inspector.boundCaseLabel')}</span>
                    <code class="kv-val accent truncate">{selectedPkg.case_id}</code>
                  </div>
                {/if}
              </div>
            {/if}

            {#if selectedPkg.packer_hints.length > 0 || selectedPkg.tls_pin_count > 0 || selectedPkg.platform === 'ios'}
              <div class="chip-wrap">
                {#if selectedPkg.platform === 'ios'}
                  <Badge variant={selectedPkg.fairplay_encrypted ? 'danger' : 'success'} size="xs">
                    <Icon name={selectedPkg.fairplay_encrypted ? 'lock' : 'unlock'} size={10} />
                    <span>
                      {selectedPkg.fairplay_encrypted
                        ? $t('pkgVault.card.fairplayEncrypted')
                        : $t('pkgVault.card.fairplayDecrypted')}
                    </span>
                  </Badge>
                {/if}
                {#if selectedPkg.tls_pin_count > 0}
                  <Badge variant="warning" size="xs" mono={true}>
                    {$t('pkgVault.inspector.tlsPinsDetected', { count: selectedPkg.tls_pin_count })}
                  </Badge>
                {/if}
                {#each selectedPkg.packer_hints as hint (hint)}
                  <Badge variant="warning" size="xs">
                    <Icon name="alert-triangle" size={10} />
                    <span>{hint}</span>
                  </Badge>
                {/each}
              </div>
            {/if}

            <!-- File Path + Open Folder -->
            <div class="filepath-box">
              <div class="filepath-head">
                <span class="kv-key">{$t('pkgVault.inspector.filePath')}</span>
                <div class="filepath-btns">
                  <button
                    type="button"
                    class="text-action-btn"
                    on:click={() => handleOpenFolder(selectedPkg)}
                  >
                    <Icon name="folder" size={11} />
                    <span>{$t('pkgVault.inspector.openFolderBtn')}</span>
                  </button>
                  {#if selectedPkg.file_path}
                    <button
                      type="button"
                      class="mini-icon-btn"
                      aria-label={$t('pkgVault.inspector.copyValue')}
                      on:click={() => copyTextWithFeedback(selectedPkg.file_path, { maskPrivacy: true, label: $t('pkgVault.toast.copiedPath') })}
                    >
                      <Icon name="copy" size={11} />
                    </button>
                  {/if}
                </div>
              </div>
              <code
                class="filepath-val truncate"
                class:privacy-blur-target={$privacyConfig.enabled}
                title={selPathTooltip}
              >{selPathDisplay || $t('pkgVault.inspector.noneValue')}</code>
            </div>
          </section>

          <!-- 2. Primary Actions (Above the Fold, Platform-Branched via REHandoffBar) -->
          <section class="insp-section">
            <div class="insp-section-head">
              <Icon name="zap" size={13} />
              <span>{$t('pkgVault.pipelineActions.title')}</span>
            </div>

            <div class="pipeline-action-bar">
              <REHandoffBar actions={pkgQuickActions} maxVisible={3} size="sm" align="left" />
            </div>

            {#if selectedPkg.platform === 'miniapp' && wxBrowserOpen}
              <div class="wx-browser-box">
                <div class="wx-browser-head">
                  <Icon name="puzzle" size={12} />
                  <span>{$t('pkgVault.inspector.wxapkgTitle')}</span>
                </div>

                <div class="wx-controls">
                  <label class="wx-field-label" for="wx-wxid-input">
                    {$t('pkgVault.inspector.wxidLabel')}
                  </label>
                  <div class="wx-action-row">
                    <input
                      id="wx-wxid-input"
                      type="text"
                      class="cap-input mono flex-grow"
                      bind:value={wxidInput}
                      placeholder={$t('pkgVault.inspector.wxidPlaceholder')}
                    />
                    <Button
                      variant="primary"
                      size="xs"
                      icon="box"
                      loading={wxUnpacking}
                      on:click={handleUnpackWxapkg}
                    >
                      {wxUnpacking
                        ? $t('pkgVault.inspector.wxUnpackingBtn')
                        : $t('pkgVault.inspector.wxUnpackBtn')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="list"
                      loading={wxListing}
                      on:click={handleListWxFiles}
                    >
                      {wxListing
                        ? $t('pkgVault.inspector.wxListingBtn')
                        : $t('pkgVault.inspector.wxBrowseBtn')}
                    </Button>
                  </div>
                </div>

                {#if wxUnpackResult}
                  <div class="wx-unpack-result">
                    <div class="wx-unpack-badges">
                      <Badge variant="success" size="xs" mono={true}>
                        {$t('pkgVault.inspector.wxUnpackedSummary', { count: wxUnpackResult.file_count })}
                      </Badge>
                      {#if wxUnpackResult.decrypted}
                        <Badge variant="info" size="xs">
                          {$t('pkgVault.inspector.wxDecryptedBadge')}
                        </Badge>
                      {/if}
                    </div>
                    {#if wxUnpackResult.out_dir}
                      <div class="wx-outdir-row">
                        <code
                          class="wx-outdir-path truncate"
                          class:privacy-blur-target={$privacyConfig.enabled}
                          title={maskTooltipPath(wxUnpackResult.out_dir, $privacyConfig, { isDir: true })}
                        >
                          {maskLocalPath(wxUnpackResult.out_dir, $privacyConfig, { isDir: true })}
                        </code>
                        <button
                          type="button"
                          class="text-action-btn"
                          on:click={() => handleOpenWxOutDir(wxUnpackResult.out_dir)}
                        >
                          <Icon name="folder" size={11} />
                          <span>{$t('pkgVault.inspector.wxOpenOutDirBtn')}</span>
                        </button>
                      </div>
                    {/if}
                  </div>
                {/if}

                {#if wxError}
                  <div class="wx-error-box">
                    <Icon name="alert-circle" size={12} />
                    <span>{wxError}</span>
                  </div>
                {/if}

                {#if wxFiles.length > 0}
                  <div class="wx-filter-row">
                    <div class="flex-grow">
                      <SearchInput
                        bind:value={wxSearch}
                        size="xs"
                        placeholder={$t('pkgVault.inspector.wxSearchPlaceholder')}
                      />
                    </div>
                    <span class="wx-count mono tabular-nums">
                      {filteredWxFiles.length}/{wxFiles.length}
                    </span>
                  </div>

                  <div class="wx-file-list">
                    {#each filteredWxFiles as entry (entry.path)}
                      <button
                        type="button"
                        class="wx-file-item"
                        class:active={wxSelectedPath === entry.path}
                        on:click={() => handleSelectWxEntry(entry.path)}
                      >
                        <Icon name="file-code" size={11} />
                        <span class="wx-file-path mono truncate" title={entry.path}>{entry.path}</span>
                        <span class="wx-file-size mono tabular-nums">{formatBytesCompact(entry.size)}</span>
                      </button>
                    {/each}
                  </div>
                {:else if !wxListing && !wxError}
                  <div class="wx-empty-hint">{$t('pkgVault.inspector.wxEmptyFiles')}</div>
                {/if}

                {#if wxSelectedPath}
                  {#if wxReadingEntry}
                    <div class="wx-empty-hint">{$t('pkgVault.inspector.wxLoadingEntry')}</div>
                  {:else}
                    <CodePayloadViewer
                      content={wxEntryContent}
                      title={wxSelectedPath}
                      filename={wxFileName}
                      searchable={true}
                      lineNumbers={true}
                      compact={true}
                      maxHeight="240px"
                    />
                  {/if}
                {/if}
              </div>
            {/if}

            {#if isAsarPackage(selectedPkg) && asarBrowserOpen}
              <div class="wx-browser-box">
                <div class="wx-browser-head">
                  <Icon name="layers" size={12} />
                  <span>{$t('mp.pkgVault.asarTitle')}</span>
                </div>

                <div class="wx-controls">
                  <div class="wx-action-row">
                    <Button
                      variant="primary"
                      size="xs"
                      icon="box"
                      loading={asarUnpacking}
                      on:click={handleUnpackAsar}
                    >
                      {asarUnpacking
                        ? $t('mp.pkgVault.asarUnpackingBtn')
                        : $t('mp.pkgVault.asarUnpackBtn')}
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      icon="list"
                      loading={asarListing}
                      on:click={handleListAsarFiles}
                    >
                      {asarListing
                        ? $t('mp.pkgVault.asarListingBtn')
                        : $t('mp.pkgVault.asarBrowseBtn')}
                    </Button>
                  </div>
                </div>

                {#if asarUnpackResult}
                  <div class="wx-unpack-result">
                    <div class="wx-unpack-badges">
                      <Badge variant="success" size="xs" mono={true}>
                        {$t('mp.pkgVault.asarUnpackedSummary', { count: asarUnpackResult.file_count ?? 0 })}
                      </Badge>
                    </div>
                    {#if asarUnpackResult.out_dir}
                      <div class="wx-outdir-row">
                        <code
                          class="wx-outdir-path truncate"
                          class:privacy-blur-target={$privacyConfig.enabled}
                          title={maskTooltipPath(asarUnpackResult.out_dir, $privacyConfig, { isDir: true })}
                        >
                          {maskLocalPath(asarUnpackResult.out_dir, $privacyConfig, { isDir: true })}
                        </code>
                        <button
                          type="button"
                          class="text-action-btn"
                          on:click={() => handleOpenWxOutDir(asarUnpackResult.out_dir)}
                        >
                          <Icon name="folder" size={11} />
                          <span>{$t('mp.pkgVault.asarOpenOutDirBtn')}</span>
                        </button>
                      </div>
                    {/if}
                  </div>
                {/if}

                {#if asarError}
                  <div class="wx-error-box">
                    <Icon name="alert-circle" size={12} />
                    <span>{asarError}</span>
                  </div>
                {/if}

                {#if asarFiles.length > 0}
                  <div class="wx-filter-row">
                    <div class="flex-grow">
                      <SearchInput
                        bind:value={asarSearch}
                        size="xs"
                        placeholder={$t('mp.pkgVault.asarSearchPlaceholder')}
                      />
                    </div>
                    <span class="wx-count mono tabular-nums">
                      {filteredAsarFiles.length}/{asarFiles.length}
                    </span>
                  </div>

                  <div class="wx-file-list">
                    {#each filteredAsarFiles.slice(0, 300) as entry (entry.path)}
                      <button
                        type="button"
                        class="wx-file-item"
                        class:active={asarSelectedPath === entry.path}
                        on:click={() => handleSelectAsarEntry(entry.path)}
                      >
                        <Icon name="file-code" size={11} />
                        <span class="wx-file-path mono truncate" title={entry.path}>{entry.path}</span>
                        {#if entry.unpacked}
                          <Badge variant="info" size="xs" mono={true}>{$t('mp.relab.macos.asar.unpackedTag')}</Badge>
                        {/if}
                        <span class="wx-file-size mono tabular-nums">{formatBytesCompact(entry.size)}</span>
                      </button>
                    {/each}
                  </div>
                {:else if !asarListing && !asarError}
                  <div class="wx-empty-hint">{$t('mp.pkgVault.asarEmptyFiles')}</div>
                {/if}

                {#if asarSelectedPath}
                  {#if asarReadingEntry}
                    <div class="wx-empty-hint">{$t('mp.pkgVault.asarLoadingEntry')}</div>
                  {:else}
                    <CodePayloadViewer
                      content={asarEntryContent}
                      title={asarSelectedPath}
                      filename={asarFileName}
                      searchable={true}
                      lineNumbers={true}
                      privacyMask={true}
                      compact={true}
                      maxHeight="240px"
                    />
                  {/if}
                {/if}
              </div>
            {/if}

            {#if canInstallOnAndroid(selectedPkg)}
              <div class="android-install-box">
                <div class="install-row">
                  <select
                    class="cap-select install-device-select mono flex-grow"
                    aria-label={$t('pkgVault.pipelineActions.installDeviceLabel')}
                    bind:value={installSerial}
                  >
                    <option value="">{$t('pkgVault.pipelineActions.defaultDeviceOption')}</option>
                    {#each adbDevices as dev (dev.serial)}
                      <option value={dev.serial}>{dev.serial} ({dev.state})</option>
                    {/each}
                  </select>
                  <Button
                    variant="ghost"
                    size="sm"
                    icon="refresh"
                    iconOnly={true}
                    loading={loadingDevices}
                    title={$t('pkgVault.pipelineActions.refreshDevicesTooltip')}
                    on:click={loadAdbDevices}
                  />
                </div>
                <Button
                  variant="success"
                  size="sm"
                  icon="smartphone"
                  fullWidth={true}
                  loading={installing}
                  on:click={handleInstallToAndroid}
                >
                  {$t('pkgVault.pipelineActions.installAndroidBtn')}
                </Button>

                {#if lastInstallResult}
                  <div class="install-output-box" class:ok={lastInstallResult.ok} class:err={!lastInstallResult.ok}>
                    <div class="install-output-head">
                      <Icon name={lastInstallResult.ok ? 'check-circle' : 'alert-circle'} size={12} />
                      <span>
                        {lastInstallResult.ok
                          ? $t('pkgVault.pipelineActions.installOk', { time: formatDuration(lastInstallResult.duration_ms) })
                          : $t('pkgVault.pipelineActions.installFailed', { time: formatDuration(lastInstallResult.duration_ms) })}
                      </span>
                    </div>
                    {#if lastInstallResult.output}
                      <CodePayloadViewer
                        content={lastInstallResult.output}
                        tone={lastInstallResult.ok ? 'terminal' : 'error'}
                        privacyMask={true}
                        compact={true}
                        maxHeight="110px"
                      />
                    {/if}
                  </div>
                {/if}
              </div>
            {/if}
          </section>

          <!-- 3. Collapsible Raw Binary Fingerprint & Extra Metadata -->
          <details class="insp-details">
            <summary class="insp-details-summary">
              <span class="insp-details-title">
                <Icon name="shield-check" size={13} />
                <span>{$t('pkgVault.inspector.fingerprintTitle')}</span>
                {#if selectedPkg.native_libs.length > 0 || selectedExtraEntries.length > 0}
                  <span class="insp-details-count mono tabular-nums">
                    {selectedPkg.native_libs.length + selectedExtraEntries.length}
                  </span>
                {/if}
              </span>
              <span class="insp-details-chevron" aria-hidden="true">
                <Icon name="chevron-down" size={12} />
              </span>
            </summary>

            <div class="insp-details-body">
              <div class="kv-list">
                <div class="kv-item">
                  <span class="kv-key">
                    {selectedPkg.platform === 'ios'
                      ? $t('pkgVault.inspector.bundleId')
                      : $t('pkgVault.inspector.packageName')}
                  </span>
                  <div class="kv-val-wrap">
                    <code class="kv-val truncate" title={selectedPkg.package_name || ''}>
                      {selectedPkg.package_name || $t('pkgVault.inspector.noneValue')}
                    </code>
                    {#if selectedPkg.package_name}
                      <button
                        type="button"
                        class="mini-icon-btn"
                        aria-label={$t('pkgVault.inspector.copyValue')}
                        on:click={() => copyTextWithFeedback(selectedPkg.package_name)}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    {/if}
                  </div>
                </div>

                {#if selectedPkg.app_label && selectedPkg.app_label !== selectedPkg.name}
                  <div class="kv-item">
                    <span class="kv-key">{$t('pkgVault.inspector.appLabel')}</span>
                    <span class="kv-val truncate">{selectedPkg.app_label}</span>
                  </div>
                {/if}

                <div class="kv-item">
                  <span class="kv-key">{$t('pkgVault.inspector.version')}</span>
                  <span class="kv-val mono tabular-nums">
                    {#if selectedPkg.version_name || selectedPkg.version_code}
                      {selectedPkg.version_name || '—'}{#if selectedPkg.version_code} ({selectedPkg.version_code}){/if}
                    {:else}
                      {$t('pkgVault.inspector.noneValue')}
                    {/if}
                  </span>
                </div>

                {#if selSdk}
                  <div class="kv-item">
                    <span class="kv-key">{$t('pkgVault.inspector.sdkRange')}</span>
                    <span class="kv-val mono tabular-nums">{selSdk}</span>
                  </div>
                {/if}

                <div class="kv-item">
                  <span class="kv-key">
                    {#if selectedPkg.platform === 'android'}
                      {$t('pkgVault.inspector.dexCount')} / {$t('pkgVault.inspector.entryCount')}
                    {:else if selectedPkg.platform === 'ios'}
                      {$t('pkgVault.inspector.machoEntries')}
                    {:else if isHarPackage(selectedPkg)}
                      {$t('pkgVault.inspector.harEntries')}
                    {:else}
                      {$t('pkgVault.inspector.entriesFiles')}
                    {/if}
                  </span>
                  <span class="kv-val mono tabular-nums">
                    {selectedPkg.platform === 'android' && selectedPkg.dex_count > 0
                      ? `${selectedPkg.dex_count} DEX · `
                      : ''}{selectedPkg.entry_count} · {formatBytesCompact(selectedPkg.size_bytes)}
                  </span>
                </div>

                {#if selectedPkg.platform === 'ios'}
                  <div class="kv-item">
                    <span class="kv-key">{$t('pkgVault.inspector.fairplayStatus')}</span>
                    <Badge variant={selectedPkg.fairplay_encrypted ? 'danger' : 'success'} size="xs">
                      <Icon name={selectedPkg.fairplay_encrypted ? 'lock' : 'unlock'} size={10} />
                      <span>
                        {selectedPkg.fairplay_encrypted
                          ? $t('pkgVault.inspector.fairplayEncryptedVal')
                          : $t('pkgVault.inspector.fairplayDecryptedVal')}
                      </span>
                    </Badge>
                  </div>

                  {#if selectedIosMeta?.ats}
                    <div class="kv-item">
                      <span class="kv-key">{$t('pkgVault.inspector.iosAts')}</span>
                      <span class="kv-val mono truncate" title={selectedIosMeta.ats}>
                        {selectedIosMeta.ats}
                      </span>
                    </div>
                  {/if}

                  {#if selectedIosMeta?.entitlements}
                    <div class="kv-item">
                      <span class="kv-key">{$t('pkgVault.inspector.iosEntitlements')}</span>
                      <span class="kv-val mono truncate" title={selectedIosMeta.entitlements}>
                        {selectedIosMeta.entitlements}
                      </span>
                    </div>
                  {/if}
                {/if}

                {#if selectedPkg.platform === 'android' || selectedPkg.tls_pin_count > 0}
                  <div class="kv-item">
                    <span class="kv-key">{$t('pkgVault.inspector.tlsPins')}</span>
                    <Badge variant={selectedPkg.tls_pin_count > 0 ? 'warning' : 'neutral'} size="xs" mono={true}>
                      {selectedPkg.tls_pin_count > 0
                        ? $t('pkgVault.inspector.tlsPinsDetected', { count: selectedPkg.tls_pin_count })
                        : $t('pkgVault.inspector.tlsPinsNone')}
                    </Badge>
                  </div>
                {/if}

                <div class="kv-item">
                  <span class="kv-key">{$t('pkgVault.inspector.sha256')}</span>
                  <div class="kv-val-wrap">
                    <code class="kv-val mono" title={selectedPkg.sha256}>
                      {shortSha(selectedPkg.sha256)}
                    </code>
                    {#if selectedPkg.sha256}
                      <button
                        type="button"
                        class="mini-icon-btn"
                        title={$t('pkgVault.inspector.copySha256')}
                        aria-label={$t('pkgVault.inspector.copySha256')}
                        on:click={() => copyTextWithFeedback(selectedPkg.sha256, { label: $t('pkgVault.toast.copiedSha') })}
                      >
                        <Icon name="copy" size={11} />
                      </button>
                    {/if}
                  </div>
                </div>

                <div class="kv-item">
                  <span class="kv-key">{$t('pkgVault.inspector.source')}</span>
                  <span class="kv-val truncate" title={maskPathsInText(selectedPkg.source_ref || '', $privacyConfig)}>
                    {$t(`pkgVault.sources.${selectedPkg.source}`)}{selectedPkg.source_ref ? ` · ${maskPathsInText(selectedPkg.source_ref, $privacyConfig)}` : ''}
                  </span>
                </div>
              </div>

              <!-- iOS URL Schemes & Binary Mitigations -->
              {#if selectedPkg.platform === 'ios' && selectedIosMeta?.urlSchemes?.length > 0}
                <div class="chip-group">
                  <div class="chip-group-label">{$t('pkgVault.inspector.iosUrlSchemes')}</div>
                  <div class="chip-wrap">
                    {#each selectedIosMeta.urlSchemes as scheme (scheme)}
                      <Badge variant="purple" size="xs" mono={true}>{scheme}://</Badge>
                    {/each}
                  </div>
                </div>
              {/if}

              {#if selectedPkg.platform === 'ios' && selectedIosMeta?.mitigations?.length > 0}
                <div class="chip-group">
                  <div class="chip-group-label">{$t('pkgVault.inspector.iosMitigations')}</div>
                  <div class="chip-wrap">
                    {#each selectedIosMeta.mitigations as mit (mit.label)}
                      <Badge variant={mit.enabled ? 'success' : 'neutral'} size="xs" mono={true}>
                        {mit.label}: {mit.enabled ? 'ON' : 'OFF'}
                      </Badge>
                    {/each}
                  </div>
                </div>
              {/if}

              <!-- ABIs -->
              {#if selectedPkg.abis.length > 0}
                <div class="chip-group">
                  <div class="chip-group-label">{$t('pkgVault.inspector.abis')}</div>
                  <div class="chip-wrap">
                    {#each selectedPkg.abis as abi (abi)}
                      <Badge variant="neutral" size="xs" mono={true}>{abi}</Badge>
                    {/each}
                  </div>
                </div>
              {/if}

              <!-- Native Libs -->
              {#if selectedPkg.native_libs.length > 0}
                <div class="chip-group">
                  <div class="chip-group-head">
                    <span class="chip-group-label">
                      {$t('pkgVault.inspector.nativeLibs', { count: selectedPkg.native_libs.length })}
                    </span>
                    {#if selectedPkg.native_libs.length > 8}
                      <button
                        type="button"
                        class="text-action-btn"
                        on:click={() => (showAllNativeLibs = !showAllNativeLibs)}
                      >
                        {showAllNativeLibs
                          ? $t('pkgVault.inspector.showLessLibs')
                          : $t('pkgVault.inspector.showAllLibs', { count: selectedPkg.native_libs.length })}
                      </button>
                    {/if}
                  </div>
                  <div class="chip-wrap">
                    {#each selectedLibsToRender as lib (lib)}
                      <span class="tech-chip mono">{lib}</span>
                    {/each}
                  </div>
                </div>
              {/if}

              <!-- Extra Meta (MiniApp / HAR / Web) -->
              {#if selectedExtraEntries.length > 0}
                <div class="chip-group">
                  <div class="chip-group-label">{$t('pkgVault.inspector.extraMeta')}</div>
                  <div class="extra-meta-grid">
                    {#each selectedExtraEntries as [ek, ev] (ek)}
                      <div class="extra-meta-pill">
                        <span class="extra-k mono">{ek}</span>
                        <span class="extra-v mono truncate" title={ev}>{ev}</span>
                      </div>
                    {/each}
                  </div>
                </div>
              {/if}
            </div>
          </details>

          <!-- 4. Collapsible Inline Classification & Metadata Editor -->
          <details class="insp-details">
            <summary class="insp-details-summary">
              <span class="insp-details-title">
                <Icon name="sliders" size={13} />
                <span>{$t('pkgVault.editor.title')}</span>
              </span>
              <span class="insp-details-chevron" aria-hidden="true">
                <Icon name="chevron-down" size={12} />
              </span>
            </summary>

            <div class="insp-details-body">
              <div class="editor-stack">
                <div class="field-group">
                  <label class="field-label" for="edit-pkg-name">{$t('pkgVault.editor.nameLabel')}</label>
                  <input
                    id="edit-pkg-name"
                    type="text"
                    class="cap-input"
                    bind:value={editName}
                    placeholder={$t('pkgVault.editor.namePlaceholder')}
                  />
                </div>

                <div class="two-col">
                  <div class="field-group">
                    <label class="field-label" for="edit-pkg-platform">{$t('pkgVault.editor.platformLabel')}</label>
                    <select id="edit-pkg-platform" class="cap-select" bind:value={editPlatform}>
                      {#each PKG_EDITABLE_PLATFORMS as plat (plat)}
                        <option value={plat}>{$t(getPlatformBadgeMeta(plat).labelKey)}</option>
                      {/each}
                    </select>
                  </div>

                  <div class="field-group">
                    <label class="field-label" for="edit-pkg-category">{$t('pkgVault.editor.categoryLabel')}</label>
                    <select id="edit-pkg-category" class="cap-select" bind:value={editCategory}>
                      {#each PKG_EDITABLE_CATEGORIES as cat (cat)}
                        <option value={cat}>{$t(getCategoryLabelKey(cat))}</option>
                      {/each}
                    </select>
                  </div>
                </div>

                <div class="field-group">
                  <label class="field-label" for="edit-pkg-tags">{$t('pkgVault.editor.tagsLabel')}</label>
                  <input
                    id="edit-pkg-tags"
                    type="text"
                    class="cap-input"
                    bind:value={editTagsText}
                    placeholder={$t('pkgVault.editor.tagsPlaceholder')}
                  />
                </div>

                <div class="field-group">
                  <label class="field-label" for="edit-pkg-notes">{$t('pkgVault.editor.notesLabel')}</label>
                  <textarea
                    id="edit-pkg-notes"
                    rows="3"
                    class="cap-textarea"
                    bind:value={editNotes}
                    placeholder={$t('pkgVault.editor.notesPlaceholder')}
                  ></textarea>
                </div>

                <div class="editor-btn-row">
                  <Button
                    variant="primary"
                    size="sm"
                    icon="save"
                    loading={savingMeta}
                    on:click={handleSaveMeta}
                  >
                    {$t('pkgVault.editor.saveBtn')}
                  </Button>

                  <Button
                    variant="secondary"
                    size="sm"
                    icon="refresh"
                    loading={reinspecting}
                    on:click={handleReinspect}
                  >
                    {$t('pkgVault.editor.reinspectBtn')}
                  </Button>

                  <Button
                    variant="danger"
                    size="sm"
                    icon="trash"
                    on:click={() => {
                      confirmDeleteOpen = !confirmDeleteOpen
                      deleteManagedCopy = false
                    }}
                  >
                    {$t('pkgVault.editor.deleteBtn')}
                  </Button>
                </div>

                <!-- 2-Step Safe Delete Confirmation -->
                {#if confirmDeleteOpen}
                  <div class="delete-confirm-box">
                    <div class="delete-confirm-msg">
                      <Icon name="alert-triangle" size={14} />
                      <span>{$t('pkgVault.editor.confirmDeletePrompt', { name: selectedPkg.name })}</span>
                    </div>

                    {#if selectedPkg.managed}
                      <label class="delete-managed-check">
                        <input type="checkbox" bind:checked={deleteManagedCopy} />
                        <span>{$t('pkgVault.editor.deleteManagedCheckbox')}</span>
                      </label>
                    {/if}

                    <div class="delete-confirm-btns">
                      <Button
                        variant="danger"
                        size="xs"
                        icon="trash"
                        loading={deleting}
                        on:click={handleConfirmDelete}
                      >
                        {$t('pkgVault.editor.confirmDeleteBtn')}
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        disabled={deleting}
                        on:click={() => (confirmDeleteOpen = false)}
                      >
                        {$t('pkgVault.editor.cancelBtn')}
                      </Button>
                    </div>
                  </div>
                {/if}
              </div>
            </div>
          </details>
        </div>
      </aside>
    {/if}
  </div>
</div>

<style>
  .vault-root {
    display: flex;
    flex-direction: column;
    gap: 11px;
    padding: 12px 16px 24px;
    max-width: 1520px;
    margin: 0 auto;
    width: 100%;
    min-width: 0;
  }

  /* ==================== Slim 40px Action Toolbar ==================== */
  .vault-toolbar {
    min-height: 40px;
    padding: 5px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .toolbar-left,
  .toolbar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .toolbar-right {
    flex: 1 1 280px;
    justify-content: flex-end;
  }

  .toolbar-search-wrap {
    flex: 1 1 210px;
    max-width: 340px;
    min-width: 170px;
  }

  .import-split {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 1px;
  }

  .split-caret-btn {
    height: 28px;
    width: 24px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .split-caret-btn:hover,
  .split-caret-btn.open {
    background: var(--accent);
    color: var(--text-inverse);
  }

  .import-menu {
    position: absolute;
    top: calc(100% + 5px);
    left: 0;
    min-width: 190px;
    padding: 4px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-strong);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-popover);
    z-index: var(--z-dropdown);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .import-menu-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 4px 8px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 500;
    text-align: left;
    cursor: pointer;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .import-menu-item:hover:not(:disabled) {
    background: var(--bg-hover);
  }

  .import-menu-item.active {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .import-menu-item:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .import-options-grid {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .vault-dir-picker {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1 1 320px;
    min-width: 0;
  }

  .inline-select-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .inline-select-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
    white-space: nowrap;
  }

  .pull-control,
  .install-device-select {
    height: 28px;
    font-size: var(--text-xs);
  }

  .drawer-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .pull-toolbar {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }

  .field-inline {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .inline-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .device-select {
    min-width: 210px;
  }

  .pull-filter-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .pull-list {
    max-height: 280px;
    overflow-y: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    display: flex;
    flex-direction: column;
  }

  .pull-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .pull-row:last-child {
    border-bottom: none;
  }

  .pull-row:hover {
    background: var(--bg-hover);
  }

  .pull-row-main {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .pull-pkg-line {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .pull-pkg-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pull-apk-path {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .drawer-empty-state {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 24px 14px;
    font-size: var(--text-sm);
    color: var(--text-muted);
  }

  /* Active Download Counter Pill */
  .dl-count-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 16px;
    height: 16px;
    padding: 0 4px;
    border-radius: var(--radius-full);
    background: var(--accent);
    color: var(--text-inverse);
    font-size: 10px;
    font-weight: 700;
    line-height: 1;
  }

  /* ==================== Filter Bar ==================== */
  .filter-bar {
    padding: 7px 10px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .category-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .cat-chip {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .cat-chip:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .cat-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .chip-count {
    font-size: 10px;
    opacity: 0.78;
  }

  .star-filter-btn {
    height: 28px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    display: inline-flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .star-filter-btn:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .star-filter-btn.active {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
    font-weight: 600;
  }

  .count-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
    white-space: nowrap;
  }

  /* ==================== Master-Detail Split Workspace ==================== */
  .workspace-split {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
    align-items: start;
  }

  .workspace-split.has-inspector {
    grid-template-columns: minmax(0, 1fr) 420px;
  }

  .pkg-list-pane {
    min-width: 0;
  }

  .empty-card {
    padding: 18px;
  }

  .pkg-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 10px;
  }

  .pkg-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    padding: 11px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .pkg-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-elevated);
  }

  .pkg-card.selected {
    border-color: var(--accent);
    background: var(--bg-active);
    box-shadow: var(--shadow-sm);
  }

  .pkg-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .pkg-badges-left {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .star-toggle-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .star-toggle-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .star-toggle-btn.starred {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .pkg-card-select {
    display: flex;
    flex-direction: column;
    gap: 7px;
    text-align: left;
    background: transparent;
    border: none;
    padding: 0;
    cursor: pointer;
    width: 100%;
    min-width: 0;
  }

  .pkg-title-block {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .pkg-name {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pkg-id {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .pkg-meta-line {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .meta-dot {
    opacity: 0.45;
  }

  .pkg-tech-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .tech-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    max-width: 100%;
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: 10px;
    color: var(--text-secondary);
  }

  .tech-chip.accent-chip {
    color: var(--accent);
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .pkg-tag-row {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .pkg-tag {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: 10px;
    color: var(--text-muted);
  }

  .pkg-tag.muted {
    color: var(--text-faint);
  }

  /* ==================== Right Inspector Drawer ==================== */
  .inspector-pane {
    display: flex;
    flex-direction: column;
    position: sticky;
    top: 12px;
    max-height: calc(100vh - 148px);
    overflow: hidden;
  }

  .inspector-head {
    padding: 12px 14px;
    border-bottom: 1px solid var(--border-default);
    background: var(--bg-elevated);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .inspector-title-col {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .inspector-badges {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .inspector-name {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .inspector-pkg-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .inspector-head-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .inspector-scroll {
    padding: 12px 14px 16px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .insp-section {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .insp-section:last-child {
    border-bottom: none;
    padding-bottom: 0;
  }

  .insp-core-section {
    gap: 8px;
  }

  .core-meta-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .insp-details {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .insp-details-summary {
    list-style: none;
    min-height: 34px;
    padding: 6px 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    cursor: pointer;
    user-select: none;
    transition: background var(--transition-fast);
  }

  .insp-details-summary::-webkit-details-marker {
    display: none;
  }

  .insp-details-summary:hover {
    background: var(--bg-hover);
  }

  .insp-details-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .insp-details-count {
    padding: 1px 6px;
    border-radius: var(--radius-full);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: 10px;
    color: var(--text-muted);
  }

  .insp-details-chevron {
    color: var(--text-faint);
    display: inline-flex;
    align-items: center;
    transition: transform var(--transition-fast);
    flex-shrink: 0;
  }

  .insp-details[open] .insp-details-chevron {
    transform: rotate(180deg);
  }

  .insp-details-body {
    padding: 10px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .insp-section-head {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
  }

  .kv-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .kv-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: var(--text-xs);
  }

  .kv-key {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .kv-val-wrap {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
    justify-content: flex-end;
  }

  .kv-val {
    color: var(--text-primary);
    font-size: var(--text-xs);
    min-width: 0;
    text-align: right;
  }

  .kv-val.accent {
    color: var(--accent);
  }

  .filepath-box {
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .filepath-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .filepath-btns {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .filepath-val {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .text-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    padding: 0;
  }

  .text-action-btn:hover {
    color: var(--accent-hover);
  }

  .chip-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .chip-group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .chip-group-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .chip-wrap {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .extra-meta-grid {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .extra-meta-pill {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
  }

  .extra-k {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .extra-v {
    color: var(--text-primary);
    min-width: 0;
  }

  /* Pipeline Actions */
  .pipeline-action-bar {
    display: flex;
    align-items: center;
  }

  .android-install-box {
    margin-top: 4px;
    padding: 9px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .install-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .install-output-box {
    padding: 7px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .install-output-box.ok {
    border-color: var(--status-success-border);
  }

  .install-output-box.err {
    border-color: var(--status-danger-border);
  }

  .install-output-head {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .install-output-box.ok .install-output-head {
    color: var(--status-success);
  }

  .install-output-box.err .install-output-head {
    color: var(--status-danger);
  }

  /* Editor */
  .editor-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .field-label {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .editor-btn-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .delete-confirm-box {
    padding: 10px;
    border-radius: var(--radius-md);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .delete-confirm-msg {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--status-danger);
    font-weight: 500;
  }

  .delete-managed-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    cursor: pointer;
  }

  .delete-managed-check input {
    accent-color: var(--status-danger);
  }

  .delete-confirm-btns {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  /* MiniApp (.wxapkg) Unpack & JS Browser */
  .wx-browser-box {
    margin-top: 10px;
    padding: 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-app);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .wx-browser-head {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .wx-controls {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .wx-field-label {
    font-size: 11px;
    color: var(--text-muted);
  }

  .wx-action-row,
  .wx-filter-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .wx-unpack-result {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .wx-unpack-badges,
  .wx-outdir-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }

  .wx-outdir-path {
    font-size: 11px;
    color: var(--text-secondary);
    flex: 1 1 120px;
    min-width: 0;
  }

  .wx-error-box {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: 11px;
  }

  .wx-count {
    font-size: 11px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .wx-file-list {
    max-height: 180px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 4px;
    background: var(--bg-surface);
  }

  .wx-file-item {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 4px 6px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
    text-align: left;
  }

  .wx-file-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .wx-file-item.active {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .wx-file-path {
    flex: 1 1 auto;
    min-width: 0;
  }

  .wx-file-size {
    color: var(--text-muted);
    font-size: 10px;
    flex-shrink: 0;
  }

  .wx-empty-hint {
    font-size: 11px;
    color: var(--text-muted);
    padding: 6px 2px;
  }

  /* Shared utility */
  .flex-grow {
    flex: 1 1 180px;
    min-width: 0;
  }

  .mini-icon-btn {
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
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .mini-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  @media (max-width: 1120px) {
    .workspace-split.has-inspector {
      grid-template-columns: minmax(0, 1fr);
    }

    .inspector-pane {
      position: static;
      max-height: none;
    }
  }
</style>
