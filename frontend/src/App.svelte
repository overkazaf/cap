<script>
  import { onMount, onDestroy } from 'svelte'
  import { applyTheme, currentTheme, getThemeMeta } from './lib/theme.js'
  import {
    PAGES,
    PRIMARY_PAGES,
    SUB_TOOLS,
    currentPage,
    navigate,
    getPageMeta,
    stageSubTabs,
    setStageSubTab,
    activeDeepView,
    setDeepView,
    getDeepViewMeta,
  } from './lib/navigation.js'
  import { reLabState, reLabHandoff } from './lib/reLabState.js'
  import { pipelineIntakeRunning } from './lib/pipelineState.js'
  import { paletteOpen, openPalette, togglePalette } from './lib/commandPalette.js'
  import { hasPrimaryMod, isEditableTarget, isMac, MOD_LABEL } from './lib/shortcuts.js'
  import './lib/locales/tools.js'
  import {
    quickShellOpen,
    anyTerminalTabRunning,
    toggleQuickShell,
    closeQuickShell,
    openFullTerminal,
  } from './lib/terminalState.js'
  import { formatBytes, formatCount, formatRate } from './lib/format.js'
  import { toast } from './lib/toast.js'
  import {
    t,
    locale,
    SUPPORTED_LOCALES,
    setLocale,
    toggleLocale,
    getLocaleMeta,
    syncLocaleFromSettings,
    translate,
  } from './lib/i18n.js'

  import Icon from './components/Icon.svelte'
  import Kbd from './components/Kbd.svelte'
  import ToastHost from './components/ToastHost.svelte'
  import CommandPalette from './components/CommandPalette.svelte'
  import AIHealDrawer from './components/AIHealDrawer.svelte'
  import AIAgentDrawer from './components/AIAgentDrawer.svelte'
  import NoteDrawer from './components/NoteDrawer.svelte'
  import QuickTerminalDrawer from './components/QuickTerminalDrawer.svelte'
  import TargetBreakthroughDrawer from './components/TargetBreakthroughDrawer.svelte'
  import WorkspaceSwitcher from './components/WorkspaceSwitcher.svelte'
  import StageShell from './components/StageShell.svelte'
  import DrilldownHeader from './components/ui/DrilldownHeader.svelte'
  import MarketplacePanel from './components/MarketplacePanel.svelte'
  import PremiumPlaceholderPanel from './components/PremiumPlaceholderPanel.svelte'
  import OnboardingWelcomeModal from './components/OnboardingWelcomeModal.svelte'
  import OnboardingTour from './components/OnboardingTour.svelte'
  import OnboardingChecklist from './components/OnboardingChecklist.svelte'
  import './lib/locales/onboarding.js'
  import {
    openWelcomeModal,
    startTour,
    launchDemoSandbox,
    resetOnboarding,
    maybeAutoOpenWelcome,
  } from './lib/onboardingState.js'
  import { refreshAIConfig, requestOpenAISettings } from './lib/aiState.js'
  import { notifySettingsFocusRequest } from './lib/notifyState.js'
  import { reHarnessRunning } from './lib/reHarnessState.js'
  import {
    openAIAgentDrawer,
    openAISwarmDrawer,
    openAICopilot,
    closeAIAgentDrawer,
    aiAgentDrawerOpen,
    aiAgentRunning,
  } from './lib/aiAgentState.js'
  import { aiSwarmRunning } from './lib/aiSwarmState.js'
  import { copilotRunning } from './lib/copilotState.js'
  import {
    breakthroughDossier,
    openBreakthroughDiscover,
    loadActiveBreakthroughDossier,
  } from './lib/breakthroughState.js'
  import {
    activeRECase,
    refreshRECases,
    openNoteDrawer,
    closeNoteDrawer,
    openCase3DBlackboard,
    noteDrawerOpen,
    RE_MODULES,
  } from './lib/notebookState.js'
  import {
    activeWorkspace,
    refreshWorkspaces,
    workspaceCreateModalOpen,
  } from './lib/workspaceState.js'
  import {
    PRIVACY_STYLES,
    privacyMaskEnabled,
    privacyMaskStyle,
    togglePrivacyMask,
    setPrivacyMaskStyle,
    syncPrivacyFromSettings,
  } from './lib/privacyState.js'

  import { openExternalURL } from './lib/exportUtils.js'
  import { workbenchDevices, refreshDevicesShared } from './lib/workbenchContext.js'
  import ToggleSwitch from './components/ui/ToggleSwitch.svelte'
  import PipelineHub from './pages/PipelineHub.svelte'
  import Capture from './pages/Capture.svelte'
  import Flows from './pages/Flows.svelte'
  import Terminal from './pages/Terminal.svelte'
  import Plugins from './pages/Plugins.svelte'
  import Rules from './pages/Rules.svelte'
  import Recon from './pages/Recon.svelte'
  import DeepTrace from './pages/DeepTrace.svelte'
  import Frida from './pages/Frida.svelte'
  import RELab from './pages/RELab.svelte'
  import Gateway from './pages/Gateway.svelte'
  import Settings from './pages/Settings.svelte'

  const SIDEBAR_KEY = 'cap.ui.sidebarExpanded'
  const GITHUB_REPO_URL = 'https://github.com/overkazaf/cap'
  const DISCORD_COMMUNITY_URL = 'https://discord.gg/yz6QDy4WCK'
  const quickShellShortHint = isMac ? '⌃`' : 'Ctrl+`'
  const fullTerminalShortHint = isMac ? `${MOD_LABEL}⇧T` : `${MOD_LABEL}+Shift+T`

  let sidebarExpanded = true
  let utilityMenuOpen = false
  let utilityMenuEl = null
  let version = 'v0.2.0'
  let proxyRunning = false
  let proxyPaused = false
  let proxyAddr = ''
  let defaultProxyAddr = '0.0.0.0:8080'
  let proxyBusy = false

  let flowCount = 0
  let rate = { req_per_sec: 0, byte_per_sec: 0, total_reqs: 0, total_bytes: 0 }
  let pendingBreakpoints = 0
  let activeRuleCount = 0
  let fridaRunning = false
  let reJobRunning = false
  let reJobEngine = ''
  let reconRunning = false
  let reconKind = ''
  let gatewayRunning = false
  let gatewayAddr = ''

  let pollTimer = null
  let unsubs = []

  const appApi = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  function openExternal(url) {
    openExternalURL(url)
  }

  function toggleSidebar() {
    sidebarExpanded = !sidebarExpanded
    try {
      localStorage.setItem(SIDEBAR_KEY, sidebarExpanded ? '1' : '0')
    } catch (_) {}
  }

  async function selectTheme(name) {
    const resolved = applyTheme(name)
    try {
      await appApi()?.SetSetting?.('theme', resolved)
    } catch (_) {}
    return resolved
  }

  async function toggleLightDark() {
    const target = $currentTheme === 'light' ? 'dark' : 'light'
    await selectTheme(target)
    toast.info(translate('common.toast.themeSwitched', { theme: translate(`common.themes.${target}`) }))
  }

  function handleSelectLocale(code) {
    const next = setLocale(code)
    const meta = getLocaleMeta(next)
    toast.info(translate('common.toast.languageSwitched', { lang: meta.nativeLabel }))
  }

  function toggleUtilityMenu() {
    utilityMenuOpen = !utilityMenuOpen
  }

  function handleWindowClick(e) {
    if (utilityMenuOpen && utilityMenuEl && !utilityMenuEl.contains(e.target)) {
      utilityMenuOpen = false
    }
  }

  function handleToggleLocale() {
    const next = toggleLocale()
    const meta = getLocaleMeta(next)
    toast.info(translate('common.toast.languageSwitched', { lang: meta.nativeLabel }))
  }

  function handleTogglePrivacyMask() {
    const next = togglePrivacyMask()
    if (next) {
      const styleLabel = translate(`privacy.styles.${$privacyMaskStyle}.label`)
      toast.info(translate('privacy.toast.enabled', { style: styleLabel }))
    } else {
      toast.info(translate('privacy.toast.disabled'))
    }
  }

  function handleSelectPrivacyStyle(style) {
    const next = setPrivacyMaskStyle(style)
    toast.info(translate('privacy.toast.styleUpdated', { style: translate(`privacy.styles.${next}.label`) }))
  }

  async function syncShellState() {
    const api = appApi()
    if (!api) return
    try {
      const [running, paused, addr] = await Promise.all([
        api.IsProxyRunning?.().catch(() => false),
        api.IsPaused?.().catch(() => false),
        api.ProxyAddr?.().catch(() => ''),
      ])
      proxyRunning = Boolean(running)
      proxyPaused = Boolean(paused)
      proxyAddr = addr || ''

      if (proxyRunning) {
        const r = await api.GetTrafficRate?.().catch(() => null)
        if (r) rate = r
      } else {
        rate = { req_per_sec: 0, byte_per_sec: 0, total_reqs: rate.total_reqs || 0, total_bytes: rate.total_bytes || 0 }
      }

      const [stats, rulesList, bps, fridaSess, reJob, reconJob, gwStats] = await Promise.all([
        api.GetTrafficStats?.().catch(() => null),
        api.ListRules?.().catch(() => []),
        api.GetPendingBreakpoints?.().catch(() => []),
        api.GetFridaSessionState?.().catch(() => null),
        api.GetREJobState?.().catch(() => null),
        api.GetReconJobState?.().catch(() => null),
        api.GetGatewayStatus?.().catch(() => null),
      ])
      if (fridaSess && typeof fridaSess.running === 'boolean') {
        fridaRunning = fridaSess.running
      }
      if (reJob) {
        reJobRunning = Boolean(reJob.running || reJob.status === 'running')
        reJobEngine = reJob.engine || ''
      }
      if (reconJob) {
        reconRunning = Boolean(reconJob.running || reconJob.status === 'running')
        reconKind = reconJob.kind || ''
      }
      if (gwStats && typeof gwStats.running === 'boolean') {
        gatewayRunning = gwStats.running
        gatewayAddr = gwStats.listen_addr || ''
      }
      if (stats && typeof stats.total_flows === 'number') {
        flowCount = stats.total_flows
      } else if (stats && typeof stats.TotalFlows === 'number') {
        flowCount = stats.TotalFlows
      } else {
        const list = await api.GetFlows?.('', '', '', 1000).catch(() => null)
        if (Array.isArray(list)) flowCount = list.length
      }
      if (Array.isArray(rulesList)) {
        activeRuleCount = rulesList.filter((r) => r?.enabled).length
      }
      if (Array.isArray(bps)) {
        pendingBreakpoints = bps.length
      }
    } catch (_) {}
  }

  async function refreshDeviceCount() {
    await refreshDevicesShared({ ttlMs: 4000 }).catch(() => {})
  }

  async function toggleProxyQuick() {
    const api = appApi()
    if (!api || proxyBusy) return
    proxyBusy = true
    try {
      if (proxyRunning) {
        await api.StopProxy()
        proxyRunning = false
        proxyPaused = false
        proxyAddr = ''
        toast.info(translate('common.toast.proxyStopped'))
      } else {
        const configured = (await api.GetSetting?.('proxy_addr').catch(() => '')) || defaultProxyAddr
        defaultProxyAddr = configured
        await api.StartProxy(configured)
        proxyRunning = true
        proxyPaused = false
        proxyAddr = (await api.ProxyAddr?.().catch(() => configured)) || configured
        toast.success(translate('common.toast.proxyStarted', { addr: proxyAddr }))
      }
    } catch (e) {
      toast.error(translate('common.toast.proxyError', { error: e?.message || e }))
    } finally {
      proxyBusy = false
    }
  }

  async function togglePauseQuick() {
    const api = appApi()
    if (!api || !proxyRunning) return
    try {
      if (proxyPaused) {
        await api.ResumeCapture()
        proxyPaused = false
        toast.info(translate('common.toast.captureResumed'))
      } else {
        await api.PauseCapture()
        proxyPaused = true
        toast.warning(translate('common.toast.capturePaused'))
      }
    } catch (e) {
      toast.error(translate('common.toast.captureToggleFailed', { error: e?.message || e }))
    }
  }

  async function clearAllFlows() {
    const api = appApi()
    if (!api?.ClearFlows) return
    try {
      await api.ClearFlows()
      flowCount = 0
      toast.success(translate('common.toast.flowsCleared'))
    } catch (e) {
      toast.error(translate('common.toast.flowsClearFailed', { error: e?.message || e }))
    }
  }

  function resolveActiveSpecialistModule(pageId, subTabs, deepView) {
    const deep = String(deepView || '').trim()
    if (pageId === 'capture-hub') {
      const tab = subTabs?.['capture-hub'] || 'flows'
      if (tab === 'intercept') {
        return ['rules', 'recon', 'plugins'].includes(deep) ? deep : 'rules'
      }
      return tab
    }
    if (pageId === 'reverse-hub') {
      const tab = subTabs?.['reverse-hub'] || 're-static'
      if (tab === 're-static') {
        return deep === 'trace' || deep === 're-defense' ? deep : 're-static'
      }
      if (tab === 're-restore') {
        return deep === 're-crypto' ? 're-crypto' : 're-emulate'
      }
      return tab
    }
    if (pageId === 'publish-hub') {
      return subTabs?.['publish-hub'] || 'gateway'
    }
    return pageId
  }

  function resolveNoteModule(pageId) {
    const mod = resolveActiveSpecialistModule(pageId, $stageSubTabs, $activeDeepView)
    return RE_MODULES.includes(mod) ? mod : 'general'
  }

  function resolveCopilotModule(pageId) {
    const mod = resolveActiveSpecialistModule(pageId, $stageSubTabs, $activeDeepView)
    if (
      mod === 'pipeline' ||
      mod === 'terminal' ||
      mod === 'rules' ||
      mod === 'plugins' ||
      mod === 'settings' ||
      RE_MODULES.includes(mod)
    ) {
      return mod
    }
    return 'pipeline'
  }

  function openCurrentModuleCopilot() {
    openAICopilot({
      caseId: $activeRECase?.id || '',
      module: resolveCopilotModule($currentPage),
    })
  }

  function toggleQuickNoteDrawer() {
    if ($noteDrawerOpen) {
      closeNoteDrawer()
      return
    }
    openNoteDrawer({ module: resolveNoteModule($currentPage) })
  }

  function toggleAIAgentDrawer() {
    if ($aiAgentDrawerOpen) {
      closeAIAgentDrawer()
      return
    }
    openAIAgentDrawer({ caseId: $activeRECase?.id || '' })
  }

  function handleGlobalKeydown(e) {
    const isBackquote = e.code === 'Backquote' || e.key === '`'
    const isQuickShellToggle =
      isBackquote &&
      !e.shiftKey &&
      ((e.ctrlKey && !e.metaKey && !e.altKey) ||
        (e.altKey && !e.ctrlKey && !e.metaKey) ||
        (e.metaKey && !e.ctrlKey && !e.altKey))

    if (isQuickShellToggle) {
      e.preventDefault()
      toggleQuickShell()
      return
    }

    if (e.key === 'Escape') {
      if (utilityMenuOpen) {
        e.preventDefault()
        utilityMenuOpen = false
        return
      }
      const hasTopModal = typeof document !== 'undefined' && Boolean(document.querySelector('[aria-modal="true"]'))
      if (!$paletteOpen && !$aiAgentDrawerOpen && !$noteDrawerOpen && !hasTopModal && $quickShellOpen) {
        e.preventDefault()
        closeQuickShell()
        return
      }
    }

    if (hasPrimaryMod(e)) {
      const key = e.key.toLowerCase()
      if ((key === 't' || e.code === 'KeyT') && e.shiftKey && !e.altKey) {
        e.preventDefault()
        openFullTerminal()
        return
      }
      if (key === 'k') {
        e.preventDefault()
        togglePalette()
        return
      }
      if ((e.key === '/' || e.code === 'Slash') && !e.shiftKey && !e.altKey && !isEditableTarget(e.target)) {
        e.preventDefault()
        openCurrentModuleCopilot()
        return
      }
      if (key === 'i' && !e.shiftKey && !e.altKey) {
        e.preventDefault()
        toggleAIAgentDrawer()
        return
      }
      if (key === 'j' && !e.shiftKey && !e.altKey) {
        e.preventDefault()
        toggleQuickNoteDrawer()
        return
      }
      if (key === 'b') {
        e.preventDefault()
        toggleSidebar()
        return
      }
      if (!e.shiftKey && !e.altKey && ((key >= '0' && key <= '9') || key === ',')) {
        if (key === '0') {
          e.preventDefault()
          openFullTerminal()
          return
        }
        const target = PAGES.find((p) => p.shortcut && p.shortcut === key)
        if (target) {
          e.preventDefault()
          navigate(target.id)
          return
        }
      }
    }

    if (isEditableTarget(e.target)) return
  }

  function subscribeEvents() {
    const rt = runtimeApi()
    if (!rt?.EventsOn) return

    const on = (event, handler) => {
      const off = rt.EventsOn(event, handler)
      if (typeof off === 'function') unsubs.push(off)
    }

    on('proxy:started', (ev) => {
      proxyRunning = true
      proxyPaused = false
      if (ev?.address) proxyAddr = ev.address
    })
    on('proxy:stopped', () => {
      proxyRunning = false
      proxyPaused = false
      proxyAddr = ''
    })
    on('proxy:capture', (ev) => {
      if (typeof ev?.paused === 'boolean') proxyPaused = ev.paused
    })
    on('proxy:flow', () => {
      flowCount += 1
    })
    on('proxy:error', (ev) => {
      if (ev?.error) toast.error(ev.error)
    })
    on('frida:status', (st) => {
      if (st && typeof st.running === 'boolean') {
        fridaRunning = st.running
      }
    })
    on('re:status', (st) => {
      if (st) {
        reJobRunning = Boolean(st.running || st.status === 'running')
        reJobEngine = st.engine || ''
      }
    })
    on('recon:status', (st) => {
      if (st) {
        reconRunning = Boolean(st.running || st.status === 'running')
        reconKind = st.kind || ''
      }
    })
    on('gateway:status', (st) => {
      if (st && typeof st.running === 'boolean') {
        gatewayRunning = st.running
        gatewayAddr = st.listen_addr || ''
      }
    })
    on('pipeline:progress', (ev) => {
      if (!ev) return
      if (ev.status === 'running') {
        pipelineIntakeRunning.set(true)
      } else if (ev.step === 'record_case' && (ev.status === 'done' || ev.status === 'error')) {
        pipelineIntakeRunning.set(false)
        refreshWorkspaces().catch(() => {})
      }
    })
    on('ai:agent-swarm', (ev) => {
      if (!ev) return
      if (ev.type === 'done' || ev.type === 'error' || ev.type === 'archived' || ev.type === 'milestone_verified') {
        refreshWorkspaces().catch(() => {})
      }
    })
  }

  onMount(async () => {
    try {
      const saved = localStorage.getItem(SIDEBAR_KEY)
      if (saved === '0') sidebarExpanded = false
      else if (saved === '1') sidebarExpanded = true
      else sidebarExpanded = window.innerWidth >= 1120
    } catch (_) {}

    const api = appApi()
    try {
      const [theme, fontSize, addr, ver] = await Promise.all([
        api?.GetSetting?.('theme').catch(() => 'dark'),
        api?.GetSetting?.('font_size').catch(() => ''),
        api?.GetSetting?.('proxy_addr').catch(() => ''),
        api?.GetVersion?.().catch(() => ''),
        syncLocaleFromSettings(),
        syncPrivacyFromSettings(api),
      ])
      applyTheme(theme || 'dark')
      if (fontSize) {
        document.documentElement.style.setProperty('--font-size', `${fontSize}px`)
      }
      if (addr) defaultProxyAddr = addr
      if (ver) version = ver.startsWith('v') ? ver : `v${ver}`
    } catch (_) {
      applyTheme('dark')
    }

    subscribeEvents()
    await syncShellState()
    refreshDeviceCount()
    refreshAIConfig()
    refreshWorkspaces().catch(() => {})
    refreshRECases().then(({ cases, activeCase }) => {
      const hasExistingCases = Boolean(activeCase?.id) || (Array.isArray(cases) && cases.length > 0)
      maybeAutoOpenWelcome(hasExistingCases)
      if (!activeCase?.id) {
        loadActiveBreakthroughDossier('').catch(() => {})
      }
    })
    pollTimer = setInterval(syncShellState, 2500)
  })

  onDestroy(() => {
    if (pollTimer) clearInterval(pollTimer)
    for (const off of unsubs) {
      try { off() } catch (_) {}
    }
    unsubs = []
  })

  $: deviceCount = $workbenchDevices.length
  $: activeMeta = getPageMeta($currentPage)
  let lastSyncedCaseId = ''
  $: {
    const nextCaseId = String($activeRECase?.id || '').trim()
    if (nextCaseId && nextCaseId !== lastSyncedCaseId) {
      lastSyncedCaseId = nextCaseId
      if ($activeWorkspace?.id !== nextCaseId) {
        refreshWorkspaces().catch(() => {})
      }
      loadActiveBreakthroughDossier(nextCaseId).catch(() => {})
    } else if (!nextCaseId && lastSyncedCaseId) {
      lastSyncedCaseId = ''
      loadActiveBreakthroughDossier('').catch(() => {})
    }
  }
  $: activeLocaleMeta = getLocaleMeta($locale)
  $: alternateLocaleMeta = SUPPORTED_LOCALES.find((l) => l.id !== $locale) || SUPPORTED_LOCALES[0]
  $: activeThemeLabel = $t(`common.themes.${$currentTheme}`)

  $: activeCaptureTab = $stageSubTabs?.['capture-hub'] || 'flows'
  $: activeReverseTab = $stageSubTabs?.['reverse-hub'] || 're-static'
  $: activePublishTab = $stageSubTabs?.['publish-hub'] || 'gateway'

  let wasOnFullTerminal = false
  $: {
    const onFullTerminal = $currentPage === 'publish-hub' && activePublishTab === 'terminal'
    if (onFullTerminal && !wasOnFullTerminal && $quickShellOpen) {
      closeQuickShell()
    }
    wasOnFullTerminal = onFullTerminal
  }

  $: activeInterceptDeepView = ['rules', 'recon', 'plugins'].includes($activeDeepView)
    ? $activeDeepView
    : 'rules'
  $: activeStaticDeepView = ['static-binary', 'static-jadx', 'trace', 're-defense'].includes($activeDeepView)
    ? $activeDeepView
    : 'static-binary'
  $: activeRestoreDeepView = ['re-emulate', 're-crypto'].includes($activeDeepView)
    ? $activeDeepView
    : 're-emulate'

  // Keep Stage 03 Static DrilldownHeader in sync with external RELab handoffs (e.g. JADX jump)
  $: if ($currentPage === 'reverse-hub' && activeReverseTab === 're-static' && $reLabHandoff) {
    if ($reLabHandoff.subTab === 'jadx' && $activeDeepView !== 'static-jadx') {
      setDeepView('static-jadx')
    } else if ($reLabHandoff.subTab === 'native' && $activeDeepView !== 'static-binary') {
      setDeepView('static-binary')
    }
  }

  // Sync direct deep-view navigation ('static-jadx' / 'static-binary') into RELab without clobbering active handoffs
  $: if ($currentPage === 'reverse-hub' && activeReverseTab === 're-static' && !$reLabHandoff) {
    if (activeStaticDeepView === 'static-jadx' && reLabState.subTab !== 'jadx') {
      reLabState.subTab = 'jadx'
      reLabState.lastStaticTab = 'jadx'
      reLabHandoff.set({ ts: Date.now(), subTab: 'jadx' })
    } else if (activeStaticDeepView === 'static-binary' && reLabState.subTab !== 'native') {
      reLabState.subTab = 'native'
      reLabState.lastStaticTab = 'native'
      reLabHandoff.set({ ts: Date.now(), subTab: 'native' })
    }
  }

  function handleSelectStaticDeepView(viewId) {
    setDeepView(viewId)
    if (viewId === 'static-jadx') {
      reLabState.subTab = 'jadx'
      reLabState.lastStaticTab = 'jadx'
      reLabHandoff.set({ ts: Date.now(), subTab: 'jadx' })
    } else if (viewId === 'static-binary') {
      reLabState.subTab = 'native'
      reLabState.lastStaticTab = 'native'
      reLabHandoff.set({ ts: Date.now(), subTab: 'native' })
    }
  }

  $: captureHubTabs = [
    { id: 'capture', label: $t('ia.pillars.connect.label'), icon: 'radio', badge: proxyRunning },
    { id: 'flows', label: $t('ia.pillars.traffic.label'), icon: 'activity', badge: flowCount > 0 ? formatCount(flowCount) : '' },
    {
      id: 'intercept',
      label: $t('ia.pillars.intercept.label'),
      icon: 'sliders',
      badge: pendingBreakpoints > 0
        ? pendingBreakpoints
        : (reconRunning ? true : (activeRuleCount > 0 ? activeRuleCount : '')),
    },
  ]

  $: interceptDeepTabs = [
    {
      id: 'rules',
      label: $t('ia.deep.rules.label'),
      icon: 'sliders',
      count: pendingBreakpoints > 0 ? pendingBreakpoints : (activeRuleCount > 0 ? activeRuleCount : undefined),
    },
    {
      id: 'recon',
      label: $t('ia.deep.recon.label'),
      icon: 'radar',
      dot: reconRunning,
      dotTone: 'success',
      pulse: reconRunning,
    },
    { id: 'plugins', label: $t('ia.deep.plugins.label'), icon: 'puzzle' },
  ]

  $: reverseHubTabs = [
    { id: 're-static', label: $t('ia.pillars.static.label'), icon: 'file-code' },
    { id: 'frida', label: $t('ia.pillars.dynamic.label'), icon: 'zap', badge: fridaRunning },
    { id: 're-restore', label: $t('ia.pillars.restore.label'), icon: 'cpu', badge: reJobRunning },
  ]

  $: staticDeepTabs = [
    { id: 'static-binary', label: $t('ia.deep.staticBinary.label'), icon: 'cpu' },
    { id: 'static-jadx', label: $t('ia.deep.staticJadx.label'), icon: 'file-code' },
    { id: 'trace', label: $t('ia.deep.trace.label'), icon: 'git-branch' },
    { id: 're-defense', label: $t('ia.deep.reDefense.label'), icon: 'shield' },
  ]

  $: restoreDeepTabs = [
    {
      id: 're-emulate',
      label: $t('ia.deep.reEmulate.label'),
      icon: 'cpu',
      dot: reJobRunning,
      dotTone: 'success',
      pulse: reJobRunning,
    },
    { id: 're-crypto', label: $t('ia.deep.reCrypto.label'), icon: 'key' },
  ]

  $: publishHubTabs = [
    { id: 'gateway', label: $t('ia.pillars.gateway.label'), icon: 'globe', badge: gatewayRunning },
    { id: 'terminal', label: $t('ia.pillars.terminal.label'), icon: 'terminal' },
  ]

  $: captureDepthHint = activeCaptureTab === 'intercept'
    ? $t(getDeepViewMeta(activeInterceptDeepView)?.labelKey || 'ia.deep.rules.label')
    : ''
  $: captureCopilotModule = activeCaptureTab === 'intercept' ? activeInterceptDeepView : activeCaptureTab

  $: reverseDepthHint = activeReverseTab === 're-static'
    ? $t(getDeepViewMeta(activeStaticDeepView)?.labelKey || 'ia.deep.staticBinary.label')
    : (activeReverseTab === 're-restore'
      ? $t(getDeepViewMeta(activeRestoreDeepView)?.labelKey || 'ia.deep.reEmulate.label')
      : '')
  $: reverseCopilotModule = activeReverseTab === 're-static'
    ? (activeStaticDeepView === 'trace' || activeStaticDeepView === 're-defense' ? activeStaticDeepView : 're-static')
    : (activeReverseTab === 're-restore' ? activeRestoreDeepView : 'frida')

  $: publishDepthHint = activePublishTab === 'gateway' && $activeDeepView === 'parity'
    ? $t('ia.deep.parity.label')
    : ''

  $: paletteCommands = [
    ...PAGES.filter((p) => p.group === 'primary' || p.group === 'footer').map((p) => {
      const label = $t(p.labelKey)
      return {
        id: `nav:${p.id}`,
        label: $t('common.palette.commands.goTo', { label }),
        subtitle: $t(p.subtitleKey),
        category: $t('common.palette.categories.workspaces'),
        icon: p.icon,
        shortcut: p.shortcut ? ['Mod', p.shortcut] : undefined,
        keywords: `${p.id} ${p.label} ${label} ${$t(p.titleKey)} ${$t(p.subtitleKey)}`,
        badge: $currentPage === p.id ? $t('common.palette.badges.active') : '',
        run: () => navigate(p.id),
      }
    }),
    ...SUB_TOOLS.map((tool) => {
      const label = $t(tool.labelKey)
      const crumb = Array.isArray(tool.breadcrumbKeys) && tool.breadcrumbKeys.length > 0
        ? tool.breadcrumbKeys.map((k) => $t(k)).join(' / ')
        : ''
      return {
        id: `tool:${tool.id}`,
        label: $t('common.palette.commands.goTo', { label }),
        subtitle: crumb,
        category: tool.group === 'explore'
          ? $t('ia.progressive.paletteExploreCategory')
          : $t('ia.progressive.paletteDeepCategory'),
        icon: tool.icon,
        shortcut: tool.id === 'terminal'
          ? (isMac ? ['Mod', '⇧', 'T'] : ['Mod', 'Shift', 'T'])
          : (tool.shortcut ? ['Mod', tool.shortcut] : undefined),
        keywords: `${tool.id} ${tool.stageId} ${tool.deepView || ''} ${tool.keywords || ''} ${label} ${crumb} ${$t(tool.titleKey)} ${$t(tool.subtitleKey)}`,
        badge: tool.stageNum,
        run: () => (tool.id === 'terminal' ? openFullTerminal() : navigate(tool.id)),
      }
    }),
    {
      id: 'workspace:manage',
      label: $t('workspace.palette.manageWorkspaces'),
      category: $t('common.palette.categories.workspaces'),
      icon: 'folder',
      keywords: 'workspace workspaces local directory folder files explorer multi project 工作区 目录 文件 浏览器 多项目',
      badge: $activeWorkspace?.name || '',
      run: () => navigate('pipeline', { hubTab: 'workspaces' }),
    },
    {
      id: 'workspace:create',
      label: $t('workspace.palette.newWorkspace'),
      category: $t('common.palette.categories.actions'),
      icon: 'plus',
      keywords: 'new create workspace project folder apk domain 新建 创建 工作区 项目 目录',
      run: () => {
        navigate('pipeline', { hubTab: 'workspaces' })
        workspaceCreateModalOpen.set(true)
      },
    },
    {
      id: 'capture:ai-doctor',
      label: $t('captureDoctor.palette.openDoctor'),
      category: $t('common.palette.categories.actions'),
      icon: 'sparkles',
      keywords: 'capture ai doctor diagnose self heal android phone usb proxy ca pinning 抓包 诊断 修复 手机 代理 证书',
      run: () => navigate('capture'),
    },
    {
      id: 'settings:notifications',
      label: $t('notify.palette.openNotifications'),
      category: $t('common.palette.categories.actions'),
      icon: 'send',
      keywords: 'notify notifications bot feishu dingtalk wecom telegram discord slack webhook desktop alert 消息 通知 机器人 飞书 钉钉 企业微信 告警',
      run: () => {
        notifySettingsFocusRequest.update((n) => n + 1)
        navigate('settings')
      },
    },
    {
      id: 'breakthrough:open',
      label: $t('breakthrough.palette.openTitle'),
      category: $t('common.palette.categories.actions'),
      icon: 'target',
      keywords: 'target breakthrough locate packet flow sign dissect 3d blackboard frida swarm 目标 破局 定位 找包 解剖 签名 黑板 蜂群',
      badge: $breakthroughDossier?.path
        ? `${$breakthroughDossier.method || 'GET'} ${$breakthroughDossier.path}`.slice(0, 32)
        : ($activeRECase?.name || ''),
      run: () => openBreakthroughDiscover(),
    },
    {
      id: 'ai-copilot:open',
      label: $t('copilot.palette.open'),
      category: $t('common.palette.categories.actions'),
      icon: 'sparkles',
      shortcut: ['Mod', '/'],
      keywords: 'ai copilot assistant ask module flows filter audio capture doctor frida swarm 随行 助手 提问 筛选 诊断 阻塞',
      badge: $copilotRunning ? $t('copilot.drawer.running') : ($activeRECase?.name || ''),
      run: openCurrentModuleCopilot,
    },
    {
      id: 'ai-agent:open',
      label: $t('aiAgent.palette.subtitle'),
      category: $t('common.palette.categories.actions'),
      icon: 'sparkles',
      shortcut: ['Mod', 'I'],
      keywords: 'ai agent autonomous goal react thinking apk 自主 智能体 目标 思考',
      badge: $aiAgentRunning ? $t('aiAgent.topbar.runningBadge') : ($activeRECase?.name || ''),
      run: toggleAIAgentDrawer,
    },
    {
      id: 'ai-swarm:open',
      label: $t('aiSwarm.palette.openSwarm'),
      category: $t('common.palette.categories.actions'),
      icon: 'zap',
      keywords: 'ai swarm multi agent concurrent static dynamic algo deploy blackboard gateway 并发 多智能体 蜂群 黑板 静态 动态 算法 部署',
      badge: $aiSwarmRunning ? $t('aiSwarm.drawer.swarmRunning') : ($activeRECase?.name || ''),
      run: () => openAISwarmDrawer({ caseId: $activeRECase?.id || '' }),
    },
    {
      id: 'blackboard3d:open',
      label: $t('blackboard3d.palette.openTitle'),
      category: $t('common.palette.categories.actions'),
      icon: 'layers',
      keywords: '3d blackboard evidence spatial board frida swarm revise rerun notebook 3D 证据黑板 空间黑板 订正 重跑',
      badge: $activeRECase?.name || '',
      run: () => openCase3DBlackboard(),
    },
    {
      id: 're-harness:open',
      label: $t('reHarness.palette.openHarness'),
      category: $t('common.palette.categories.actions'),
      icon: 'columns',
      keywords: 'harness multi model compare consensus writeup arxiv paper 多模型 对比 共识 报告 论文',
      badge: $reHarnessRunning ? $t('reHarness.status.running') : '',
      run: () => navigate('harness'),
    },
    {
      id: 're-skills:manage',
      label: $t('reHarness.palette.manageSkills'),
      category: $t('common.palette.categories.actions'),
      icon: 'sliders',
      keywords: 'skills skill.md playbook prompt import claude reverse 逆向 技能 剧本 导入',
      run: () => {
        requestOpenAISettings()
        navigate('settings')
      },
    },
    {
      id: 'notes:quick-drawer',
      label: $t('common.palette.commands.openQuickNote'),
      category: $t('common.palette.categories.actions'),
      icon: 'bookmark',
      shortcut: ['Mod', 'J'],
      keywords: 'note notebook pin evidence case apk 笔记 案例 证据 抽屉',
      badge: $activeRECase?.name || '',
      run: toggleQuickNoteDrawer,
    },
    {
      id: 'proxy:toggle',
      label: proxyRunning
        ? $t('common.palette.commands.stopProxy')
        : $t('common.palette.commands.startProxy'),
      category: $t('common.palette.categories.proxy'),
      icon: proxyRunning ? 'square' : 'play',
      keywords: 'mitm capture listen server proxy 代理 抓包',
      badge: proxyRunning ? proxyAddr : defaultProxyAddr,
      run: toggleProxyQuick,
    },
    ...(proxyRunning
      ? [
          {
            id: 'proxy:pause',
            label: proxyPaused
              ? $t('common.palette.commands.resumeCapture')
              : $t('common.palette.commands.pauseCapture'),
            category: $t('common.palette.categories.proxy'),
            icon: proxyPaused ? 'play' : 'pause',
            keywords: 'freeze hold capture pause resume 暂停 恢复',
            run: togglePauseQuick,
          },
        ]
      : []),
    {
      id: 'flows:clear',
      label: $t('common.palette.commands.clearFlows'),
      category: $t('common.palette.categories.proxy'),
      icon: 'trash',
      keywords: 'delete reset database history clear flows 清空 流量',
      run: clearAllFlows,
    },
    {
      id: 'privacy:toggle',
      label: $t('privacy.palette.toggle'),
      category: $t('common.palette.categories.interface'),
      icon: $privacyMaskEnabled ? 'eye-off' : 'eye',
      keywords: 'privacy mask redact blur screen recording hide local path directory folder 录屏 隐私 打码 脱敏 目录 路径 隐藏',
      badge: $privacyMaskEnabled
        ? $t('privacy.palette.badgeOn', { style: $t(`privacy.styles.${$privacyMaskStyle}.short`) })
        : $t('privacy.palette.badgeOff'),
      run: handleTogglePrivacyMask,
    },
    ...PRIVACY_STYLES.map((st) => {
      const styleLabel = $t(`privacy.styles.${st}.label`)
      return {
        id: `privacy:style:${st}`,
        label: $t('privacy.palette.switchStyle', { style: styleLabel }),
        category: $t('common.palette.categories.appearance'),
        icon: 'eye-off',
        keywords: `privacy mask style ${st} ${styleLabel} 录屏 打码 样式 脱敏 模糊 严格`,
        badge: $privacyMaskStyle === st ? $t('common.palette.badges.current') : '',
        run: () => handleSelectPrivacyStyle(st),
      }
    }),
    {
      id: 'ui:sidebar',
      label: sidebarExpanded
        ? $t('common.palette.commands.collapseSidebar')
        : $t('common.palette.commands.expandSidebar'),
      category: $t('common.palette.categories.interface'),
      icon: 'panel-left',
      shortcut: ['Mod', 'B'],
      keywords: 'rail layout compact sidebar 侧边栏',
      run: toggleSidebar,
    },
    {
      id: 'lang:toggle',
      label: $t('common.palette.commands.toggleLanguage', { next: alternateLocaleMeta.nativeLabel }),
      category: $t('common.palette.categories.language'),
      icon: 'globe',
      keywords: 'language locale i18n english chinese 中文 英文 切换语言',
      badge: activeLocaleMeta.short,
      run: handleToggleLocale,
    },
    ...SUPPORTED_LOCALES.map((lang) => ({
      id: `lang:${lang.id}`,
      label: $t('common.palette.commands.setLanguage', { lang: lang.nativeLabel }),
      category: $t('common.palette.categories.language'),
      icon: 'globe',
      keywords: `language locale i18n ${lang.id} ${lang.label} ${lang.nativeLabel} 语言 中文`,
      badge: $locale === lang.id ? $t('common.palette.badges.current') : '',
      run: () => handleSelectLocale(lang.id),
    })),
    ...getThemeMeta().map((th) => {
      const thLabel = $t(`common.themes.${th.id}`)
      return {
        id: `theme:${th.id}`,
        label: $t('common.palette.commands.switchTheme', { theme: thLabel }),
        category: $t('common.palette.categories.appearance'),
        icon: th.scheme === 'light' ? 'sun' : 'moon',
        keywords: `color dark light theme ${th.id} ${th.label} ${thLabel} 主题 深色 浅色`,
        badge: $currentTheme === th.id ? $t('common.palette.badges.current') : '',
        run: async () => {
          await selectTheme(th.id)
          toast.info(translate('common.toast.themeSwitched', { theme: translate(`common.themes.${th.id}`) }))
        },
      }
    }),
    {
      id: 'onboarding:wizard',
      label: $t('onboarding.commands.openWizard'),
      category: $t('onboarding.commands.category'),
      icon: 'sparkles',
      keywords: 'onboarding guide wizard welcome scenario start 新手 引导 向导',
      run: openWelcomeModal,
    },
    {
      id: 'onboarding:tour',
      label: $t('onboarding.commands.startTour'),
      category: $t('onboarding.commands.category'),
      icon: 'target',
      keywords: 'onboarding tour spotlight walkthrough guide 导览 聚光灯 教程',
      run: () => startTour(),
    },
    {
      id: 'onboarding:demo',
      label: $t('onboarding.commands.loadDemo'),
      category: $t('onboarding.commands.category'),
      icon: 'play',
      keywords: 'demo sandbox signlab example tutorial 沙盒 演示 演练',
      run: () => launchDemoSandbox({ reset: false, startTourNow: true }),
    },
    {
      id: 'onboarding:reset',
      label: $t('onboarding.commands.resetOnboarding'),
      category: $t('onboarding.commands.category'),
      icon: 'refresh',
      keywords: 'reset onboarding guide checklist clear 重置 引导 清单',
      run: resetOnboarding,
    },
    {
      id: 'link:github',
      label: $t('common.palette.commands.openGithub'),
      category: $t('common.palette.categories.links'),
      icon: 'external-link',
      keywords: 'github repository source code author 0xaf overkazaf license mit 仓库 源码 开源',
      badge: 'overkazaf/cap',
      run: () => openExternal(GITHUB_REPO_URL),
    },
    {
      id: 'link:discord',
      label: $t('common.palette.commands.joinDiscord'),
      category: $t('common.palette.categories.links'),
      icon: 'external-link',
      keywords: 'discord community chat support help forum 社区 讨论群 交流 帮助',
      badge: 'Discord',
      run: () => openExternal(DISCORD_COMMUNITY_URL),
    },
  ]
</script>

<svelte:window on:keydown={handleGlobalKeydown} on:click={handleWindowClick} />

<div class="workbench" class:sidebar-compact={!sidebarExpanded}>
  <!-- Left Navigation Rail -->
  <aside class="sidebar" aria-label={$t('common.nav.primaryAria')}>
    <div class="brand-header">
      <button
        class="brand-btn"
        title={$t('common.app.brandTooltip', { version, mod: MOD_LABEL })}
        on:click={toggleSidebar}
      >
        <span class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
            <rect x="2" y="2" width="20" height="20" rx="6" fill="currentColor" fill-opacity="0.14" stroke="currentColor" stroke-width="1.6"/>
            <path d="M7.5 13.5L10.5 8.5L13.5 15.5L16.5 10.5" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </span>
        {#if sidebarExpanded}
          <span class="brand-text">
            <span class="brand-name">cap</span>
            <span class="brand-ver mono">{version}</span>
          </span>
        {/if}
      </button>
    </div>

    <nav class="nav-scroll">
      {#each PRIMARY_PAGES as page (page.id)}
        <button
          class="nav-item"
          class:active={$currentPage === page.id}
          title={(!sidebarExpanded ? $t(page.labelKey) : $t(page.subtitleKey)) +
            (page.shortcut ? ` (${MOD_LABEL}${page.shortcut})` : '')}
          aria-current={$currentPage === page.id ? 'page' : undefined}
          on:click={() => navigate(page.id)}
        >
          <span class="nav-icon-wrap">
            <Icon name={page.icon} size={16} strokeWidth={1.8} />
            {#if !sidebarExpanded}
              {#if page.id === 'pipeline' && $pipelineIntakeRunning}
                <span class="nav-dot"></span>
              {:else if page.id === 'capture-hub' && pendingBreakpoints > 0}
                <span class="nav-dot warn"></span>
              {:else if page.id === 'capture-hub' && (proxyRunning || reconRunning)}
                <span class="nav-dot" class:paused={proxyRunning && proxyPaused && !reconRunning}></span>
              {:else if page.id === 'reverse-hub' && (fridaRunning || reJobRunning)}
                <span class="nav-dot"></span>
              {:else if page.id === 'publish-hub' && gatewayRunning}
                <span class="nav-dot"></span>
              {/if}
            {/if}
          </span>

          {#if sidebarExpanded}
            <span class="nav-label">{$t(page.labelKey)}</span>
            <span class="nav-meta">
              {#if page.id === 'pipeline' && $pipelineIntakeRunning}
                <span class="pill-live">{$t('common.sidebar.intakeBadge')}</span>
              {:else if page.id === 'capture-hub' && pendingBreakpoints > 0}
                <span class="pill-warn mono tabular-nums">{pendingBreakpoints}</span>
              {:else if page.id === 'capture-hub' && proxyRunning}
                <span class="pill-live" class:paused={proxyPaused}>
                  {proxyPaused ? $t('common.sidebar.pausedBadge') : $t('common.sidebar.liveBadge')}
                </span>
              {:else if page.id === 'capture-hub' && reconRunning}
                <span class="pill-live">{$t('common.sidebar.reconBadge')}</span>
              {:else if page.id === 'capture-hub' && flowCount > 0}
                <span class="pill-count mono tabular-nums">{formatCount(flowCount)}</span>
              {:else if page.id === 'reverse-hub' && fridaRunning}
                <span class="pill-live">{$t('common.sidebar.hookBadge')}</span>
              {:else if page.id === 'reverse-hub' && reJobRunning}
                <span class="pill-live">{$t('common.sidebar.reJobBadge')}</span>
              {:else if page.id === 'publish-hub' && gatewayRunning}
                <span class="pill-live">{$t('common.sidebar.gwBadge')}</span>
              {/if}
            </span>
          {/if}
        </button>
      {/each}
    </nav>

    <div class="sidebar-footer">
      <button
        type="button"
        class="rail-action rail-discord"
        title={$t('common.sidebar.discordTooltip')}
        on:click={() => openExternal(DISCORD_COMMUNITY_URL)}
      >
        <Icon name="send" size={15} />
        {#if sidebarExpanded}
          <span class="rail-action-label">{$t('common.sidebar.discord')}</span>
          <Icon name="external-link" size={11} />
        {/if}
      </button>
      <button
        class="rail-action"
        class:active={$currentPage === 'settings'}
        title={`${$t('common.nav.pages.settings.title')} (${MOD_LABEL},)`}
        aria-current={$currentPage === 'settings' ? 'page' : undefined}
        on:click={() => navigate('settings')}
      >
        <Icon name="settings" size={15} />
        {#if sidebarExpanded}
          <span class="rail-action-label">{$t('common.nav.pages.settings.label')}</span>
          <Kbd keys={['Mod', ',']} size="xs" />
        {/if}
      </button>
      <button
        class="rail-action"
        title={sidebarExpanded
          ? $t('common.sidebar.collapseTooltip', { mod: MOD_LABEL })
          : $t('common.sidebar.expandTooltip', { mod: MOD_LABEL })}
        on:click={toggleSidebar}
      >
        <Icon name="panel-left" size={15} />
        {#if sidebarExpanded}
          <span class="rail-action-label">{$t('common.sidebar.collapse')}</span>
          <Kbd keys={['Mod', 'B']} size="xs" />
        {/if}
      </button>
    </div>
  </aside>

  <!-- Main Shell Column -->
  <div class="shell-main">
    <!-- Top Desktop Workbench Header -->
    <header class="topbar">
      <div class="topbar-left" title={$t(activeMeta.subtitleKey)}>
        <span class="page-icon">
          <Icon name={activeMeta.icon} size={15} />
        </span>
        <span class="page-title">{$t(activeMeta.titleKey)}</span>
      </div>

      <div class="topbar-center">
        <button
          class="palette-trigger"
          data-tour="topbar-cmd"
          on:click={openPalette}
          title={$t('common.topbar.paletteTooltip', { mod: MOD_LABEL })}
        >
          <Icon name="search" size={13} />
          <span class="trigger-text">{$t('common.topbar.paletteTrigger')}</span>
          <Kbd keys={['Mod', 'K']} size="xs" />
        </button>
      </div>

      <div class="topbar-right">
        <!-- 1. Autonomous AI Agent Trigger Pill (Copilot / Single / Swarm) -->
        <button
          class="ai-agent-pill"
          data-tour="topbar-ai"
          class:active={$aiAgentDrawerOpen}
          class:running={$aiAgentRunning || $aiSwarmRunning || $copilotRunning}
          title={$t('aiAgent.topbar.tooltip')}
          on:click={toggleAIAgentDrawer}
        >
          <Icon name="sparkles" size={14} />
          <span class="ai-agent-label">{$t('aiAgent.topbar.label')}</span>
          {#if $aiAgentRunning || $aiSwarmRunning || $copilotRunning}
            <span class="agent-live-dot" aria-hidden="true"></span>
          {/if}
          <Kbd keys={['Mod', 'I']} size="xs" />
        </button>

        <!-- 2. Compact Proxy Quick Pill -->
        {#if proxyRunning}
          <div
            class="proxy-pill"
            data-tour="topbar-proxy"
            class:running={!proxyPaused}
            class:paused={proxyPaused}
          >
            <span class="proxy-indicator"></span>
            <button
              class="proxy-addr-btn mono tabular-nums"
              title={$t('common.topbar.proxyOpenCapture')}
              on:click={() => navigate('capture')}
            >
              {proxyAddr || defaultProxyAddr}
            </button>
            <span class="proxy-rate mono tabular-nums">
              {proxyPaused ? $t('common.topbar.proxyPaused') : formatRate(rate.req_per_sec)}
            </span>
            <button
              class="proxy-mini-btn"
              title={proxyPaused ? $t('common.topbar.proxyResumeTooltip') : $t('common.topbar.proxyPauseTooltip')}
              on:click={togglePauseQuick}
            >
              <Icon name={proxyPaused ? 'play' : 'pause'} size={12} />
            </button>
            <button
              class="proxy-mini-btn danger"
              title={$t('common.topbar.proxyStopTooltip')}
              disabled={proxyBusy}
              on:click={toggleProxyQuick}
            >
              <Icon name="square" size={11} />
            </button>
          </div>
        {:else}
          <button
            class="proxy-pill idle"
            data-tour="topbar-proxy"
            disabled={proxyBusy}
            title={$t('common.topbar.proxyStartTooltip', { addr: defaultProxyAddr })}
            on:click={toggleProxyQuick}
          >
            <span class="proxy-indicator"></span>
            <Icon name="play" size={11} />
            <span>{$t('common.topbar.proxyStartPill')}</span>
          </button>
        {/if}

        <!-- 3. Single Workspace/Case Context Pill + Compact Quick Note Icon Button -->
        <WorkspaceSwitcher
          onManageAll={() => navigate('pipeline', { hubTab: 'workspaces' })}
          onOpenCreate={() => {
            navigate('pipeline', { hubTab: 'workspaces' })
            workspaceCreateModalOpen.set(true)
          }}
          onOpenTerminal={() => openFullTerminal()}
        />

        <button
          type="button"
          class="topbar-icon-btn quick-note-btn"
          data-tour="topbar-note"
          class:active={$noteDrawerOpen}
          class:has-case={Boolean($activeRECase?.name)}
          aria-label={$t('ui.quickNote')}
          title={$activeRECase?.name
            ? $t('common.topbar.quickNoteCaseTooltip', { name: $activeRECase.name, mod: MOD_LABEL })
            : $t('common.topbar.quickNoteTooltip', { mod: MOD_LABEL })}
          on:click={toggleQuickNoteDrawer}
        >
          <Icon name="bookmark" size={14} />
          {#if $activeRECase?.name}
            <span class="note-case-dot" aria-hidden="true"></span>
          {/if}
        </button>

        <!-- 4. One-click Screen-Recording Privacy Path Masking Toggle -->
        <button
          type="button"
          class="privacy-toggle-btn"
          class:active={$privacyMaskEnabled}
          aria-pressed={$privacyMaskEnabled}
          aria-label={$t('privacy.topbar.ariaToggle')}
          title={$privacyMaskEnabled
            ? $t('privacy.topbar.tooltipOn', { style: $t(`privacy.styles.${$privacyMaskStyle}.label`) })
            : $t('privacy.topbar.tooltipOff')}
          on:click={handleTogglePrivacyMask}
        >
          <Icon name={$privacyMaskEnabled ? 'eye-off' : 'eye'} size={14} />
          {#if $privacyMaskEnabled}
            <span class="privacy-badge">{$t('privacy.topbar.badgeOn')}</span>
          {/if}
        </button>

        <!-- 5. Compact Utility Menu Popover (Onboarding / Privacy / Docs) -->
        <div class="utility-menu-wrap" bind:this={utilityMenuEl}>
          <button
            type="button"
            class="topbar-icon-btn"
            class:active={utilityMenuOpen}
            aria-haspopup="menu"
            aria-expanded={utilityMenuOpen}
            aria-label={$t('common.topbar.utilityMenuAria')}
            title={$t('common.topbar.utilityMenuTooltip')}
            on:click|stopPropagation={toggleUtilityMenu}
          >
            <Icon name="more-vertical" size={15} />
          </button>

          {#if utilityMenuOpen}
            <div class="utility-popover" role="menu" aria-label={$t('common.topbar.utilityMenuAria')}>
              <div class="util-section">
                <div class="util-section-label">{$t('common.topbar.menuGuideLabel')}</div>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    openWelcomeModal()
                  }}
                >
                  <Icon name="info" size={13} />
                  <span>{$t('common.topbar.menuOpenWelcome')}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    startTour()
                  }}
                >
                  <Icon name="target" size={13} />
                  <span>{$t('common.topbar.menuStartTour')}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    launchDemoSandbox({ reset: false, startTourNow: true })
                  }}
                >
                  <Icon name="play" size={13} />
                  <span>{$t('onboarding.commands.loadDemo')}</span>
                </button>
              </div>

              <div class="util-divider" aria-hidden="true"></div>

              <div class="util-section">
                <div class="util-privacy-row">
                  <ToggleSwitch
                    checked={$privacyMaskEnabled}
                    size="xs"
                    label={$t('privacy.palette.toggle')}
                    on:change={handleTogglePrivacyMask}
                  />
                </div>
                <div class="util-seg-group">
                  {#each PRIVACY_STYLES as st (st)}
                    <button
                      type="button"
                      role="menuitemradio"
                      aria-checked={$privacyMaskStyle === st}
                      class="util-seg-btn"
                      class:active={$privacyMaskStyle === st}
                      on:click={() => handleSelectPrivacyStyle(st)}
                    >
                      <span>{$t(`privacy.styles.${st}.short`)}</span>
                    </button>
                  {/each}
                </div>
              </div>

              <div class="util-divider" aria-hidden="true"></div>

              <div class="util-section">
                <div class="util-section-label">{$t('ia.progressive.exploreMore')}</div>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    navigate('marketplace')
                  }}
                >
                  <Icon name="box" size={13} />
                  <span class="util-item-label">{$t('ia.deep.marketplace.label')}</span>
                  <span class="util-item-badge">{$t('ia.progressive.previewBadge')}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    navigate('pro-deobf')
                  }}
                >
                  <Icon name="cpu" size={13} />
                  <span class="util-item-label">{$t('ia.deep.proDeobf.label')}</span>
                  <span class="util-item-badge is-pro">{$t('ia.progressive.proPreviewBadge')}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    navigate('pro-cluster')
                  }}
                >
                  <Icon name="globe" size={13} />
                  <span class="util-item-label">{$t('ia.deep.proCluster.label')}</span>
                  <span class="util-item-badge is-pro">{$t('ia.progressive.proPreviewBadge')}</span>
                </button>
              </div>

              <div class="util-divider" aria-hidden="true"></div>

              <div class="util-section">
                <div class="util-section-label">{$t('common.palette.categories.links')}</div>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    openExternal(GITHUB_REPO_URL)
                  }}
                >
                  <Icon name="external-link" size={13} />
                  <span>{$t('common.palette.commands.openGithub')}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  class="util-menu-item"
                  on:click={() => {
                    utilityMenuOpen = false
                    openExternal(DISCORD_COMMUNITY_URL)
                  }}
                >
                  <Icon name="send" size={13} />
                  <span>{$t('common.palette.commands.joinDiscord')}</span>
                </button>
              </div>
            </div>
          {/if}
        </div>
      </div>
    </header>

    <!-- Active Workspace Viewport -->
    <main class="workspace">
      {#if $currentPage === 'pipeline'}
        <PipelineHub />
      {:else if $currentPage === 'capture-hub'}
        <StageShell
          stageNumber="02"
          stageTitle={$t('ia.stages.capture.full')}
          tabs={captureHubTabs}
          activeTab={activeCaptureTab}
          depthHint={captureDepthHint}
          copilotModule={captureCopilotModule}
          nextStageId="reverse-hub"
          nextStageLabel={$t('ia.stages.analyze.full')}
          onSelectTab={(id) => setStageSubTab('capture-hub', id)}
        >
          {#if activeCaptureTab === 'capture'}
            <Capture />
          {:else if activeCaptureTab === 'intercept'}
            <div class="pillar-stage">
              <DrilldownHeader
                trail={[$t('ia.stages.capture.full'), $t('ia.pillars.intercept.label')]}
                items={interceptDeepTabs}
                active={activeInterceptDeepView}
                on:change={(e) => setDeepView(e.detail.id)}
              />
              <div class="pillar-body">
                {#if activeInterceptDeepView === 'recon'}
                  <Recon />
                {:else if activeInterceptDeepView === 'plugins'}
                  <Plugins />
                {:else}
                  <Rules />
                {/if}
              </div>
            </div>
          {:else}
            <Flows />
          {/if}
        </StageShell>
      {:else if $currentPage === 'reverse-hub'}
        <StageShell
          stageNumber="03"
          stageTitle={$t('ia.stages.analyze.full')}
          tabs={reverseHubTabs}
          activeTab={activeReverseTab}
          depthHint={reverseDepthHint}
          copilotModule={reverseCopilotModule}
          nextStageId="publish-hub"
          nextStageLabel={$t('ia.stages.publish.full')}
          onSelectTab={(id) => setStageSubTab('reverse-hub', id)}
        >
          {#if activeReverseTab === 'frida'}
            <Frida />
          {:else if activeReverseTab === 're-restore'}
            <div class="pillar-stage">
              <DrilldownHeader
                trail={[$t('ia.stages.analyze.full'), $t('ia.pillars.restore.label')]}
                items={restoreDeepTabs}
                active={activeRestoreDeepView}
                on:change={(e) => setDeepView(e.detail.id)}
              />
              <div class="pillar-body">
                {#if activeRestoreDeepView === 're-crypto'}
                  <RELab section="re-crypto" />
                {:else}
                  <RELab section="re-emulate" />
                {/if}
              </div>
            </div>
          {:else}
            <div class="pillar-stage">
              <DrilldownHeader
                trail={[$t('ia.stages.analyze.full'), $t('ia.pillars.static.label')]}
                items={staticDeepTabs}
                active={activeStaticDeepView}
                on:change={(e) => handleSelectStaticDeepView(e.detail.id)}
              />
              <div class="pillar-body">
                {#if activeStaticDeepView === 'trace'}
                  <DeepTrace />
                {:else if activeStaticDeepView === 're-defense'}
                  <RELab section="re-defense" />
                {:else}
                  <RELab section="re-static" />
                {/if}
              </div>
            </div>
          {/if}
        </StageShell>
      {:else if $currentPage === 'publish-hub'}
        <StageShell
          stageNumber="04"
          stageTitle={$t('ia.stages.publish.full')}
          tabs={publishHubTabs}
          activeTab={activePublishTab}
          depthHint={publishDepthHint}
          copilotModule={activePublishTab}
          nextStageId="pipeline"
          nextStageLabel={$t('ia.stages.start.full')}
          onSelectTab={(id) => setStageSubTab('publish-hub', id)}
        >
          {#if activePublishTab === 'terminal'}
            <Terminal />
          {:else}
            <Gateway />
          {/if}
        </StageShell>
      {:else if $currentPage === 'marketplace'}
        <div class="pillar-stage">
          <DrilldownHeader
            trail={[$t('ia.stages.explore.full'), $t('ia.deep.marketplace.label')]}
            backLabel={$t('ia.progressive.backToStart')}
            on:back={() => navigate('pipeline')}
          />
          <div class="pillar-body">
            <MarketplacePanel />
          </div>
        </div>
      {:else if $currentPage === 'pro-deobf'}
        <div class="pillar-stage">
          <DrilldownHeader
            trail={[$t('ia.stages.explore.full'), $t('ia.deep.proDeobf.label')]}
            backLabel={$t('ia.progressive.backToStart')}
            on:back={() => navigate('pipeline')}
          />
          <div class="pillar-body">
            <PremiumPlaceholderPanel moduleId="pro-deobf" />
          </div>
        </div>
      {:else if $currentPage === 'pro-cluster'}
        <div class="pillar-stage">
          <DrilldownHeader
            trail={[$t('ia.stages.explore.full'), $t('ia.deep.proCluster.label')]}
            backLabel={$t('ia.progressive.backToStart')}
            on:back={() => navigate('pipeline')}
          />
          <div class="pillar-body">
            <PremiumPlaceholderPanel moduleId="pro-cluster" />
          </div>
        </div>
      {:else if $currentPage === 'settings'}
        <Settings />
      {/if}
    </main>

    <QuickTerminalDrawer />

    <!-- Bottom IDE-Style Status Bar -->
    <footer class="statusbar">
      <div class="status-left">
        <button
          class="status-item"
          class:status-live={proxyRunning && !proxyPaused}
          class:status-warn={proxyRunning && proxyPaused}
          on:click={() => navigate('capture')}
          title={$t('common.statusbar.proxyStatusTooltip')}
        >
          <span class="status-dot"></span>
          <span class="mono tabular-nums">
            {#if proxyRunning && proxyPaused}
              {$t('common.statusbar.paused', { addr: proxyAddr })}
            {:else if proxyRunning}
              {$t('common.statusbar.live', { addr: proxyAddr })}
            {:else}
              {$t('common.statusbar.idle')}
            {/if}
          </span>
        </button>

        <span class="status-sep"></span>

        <button
          class="status-item mono tabular-nums"
          on:click={() => navigate('flows')}
          title={$t('common.statusbar.flowsTooltip')}
        >
          <Icon name="database" size={11} />
          <span>{$t('common.statusbar.flowsCount', { count: flowCount.toLocaleString() })}</span>
        </button>

        {#if proxyRunning}
          <span class="status-sep"></span>
          <span class="status-item static mono tabular-nums">
            {formatRate(rate.req_per_sec)} · {formatBytes(rate.byte_per_sec)}/s
          </span>
        {/if}

        {#if deviceCount > 0}
          <span class="status-sep"></span>
          <button
            class="status-item mono tabular-nums"
            on:click={() => navigate('capture')}
            title={$t('common.statusbar.devicesTooltip')}
          >
            <Icon name="smartphone" size={11} />
            <span>
              {deviceCount === 1
                ? $t('common.statusbar.devicesOne')
                : $t('common.statusbar.devicesMany', { count: deviceCount })}
            </span>
          </button>
        {/if}

        {#if pendingBreakpoints > 0}
          <span class="status-sep"></span>
          <button class="status-item status-bp mono tabular-nums" on:click={() => navigate('rules')}>
            <Icon name="alert-triangle" size={11} />
            <span>
              {pendingBreakpoints === 1
                ? $t('common.statusbar.breakpointsOne')
                : $t('common.statusbar.breakpointsMany', { count: pendingBreakpoints })}
            </span>
          </button>
        {/if}

        {#if gatewayRunning}
          <span class="status-sep"></span>
          <button
            class="status-item status-live mono tabular-nums"
            on:click={() => navigate('gateway')}
            title={$t('common.statusbar.gatewayStatusTooltip')}
          >
            <span class="status-dot"></span>
            <span>{$t('common.statusbar.gatewayLive', { addr: gatewayAddr || '127.0.0.1:9090' })}</span>
          </button>
        {/if}

        {#if reJobRunning}
          <span class="status-sep"></span>
          <button
            class="status-item status-live mono"
            on:click={() => navigate('re-emulate')}
            title={$t('common.statusbar.reJobTooltip')}
          >
            <Icon name="cpu" size={11} />
            <span>{$t('common.statusbar.reJobRunning', { engine: reJobEngine || 'job' })}</span>
          </button>
        {/if}

        {#if reconRunning}
          <span class="status-sep"></span>
          <button
            class="status-item status-live mono"
            on:click={() => navigate('recon')}
            title={$t('common.statusbar.reconTooltip')}
          >
            <Icon name="radar" size={11} />
            <span>{$t('common.statusbar.reconRunning', { kind: reconKind || 'scan' })}</span>
          </button>
        {/if}
      </div>

      <div class="status-right">
        <span class="status-hint">{$t('common.statusbar.hintSwitch', { mod: MOD_LABEL })}</span>
        <span class="status-hint">{$t('common.statusbar.hintPalette', { mod: MOD_LABEL })}</span>
        <span class="status-sep"></span>
        <button
          type="button"
          class="status-item status-shell"
          class:active={$quickShellOpen}
          class:running={$anyTerminalTabRunning}
          aria-pressed={$quickShellOpen}
          on:click={() => toggleQuickShell()}
          title={$t('tools.terminal.quickShell.statusTooltip', {
            shortcut: quickShellShortHint,
            fullShortcut: fullTerminalShortHint,
          })}
        >
          <Icon name="terminal" size={11} />
          <span>{$t('tools.terminal.quickShell.statusLabel')}</span>
          {#if $anyTerminalTabRunning}
            <span class="status-shell-dot" aria-hidden="true"></span>
          {/if}
          <span class="status-shell-kbd mono">{quickShellShortHint}</span>
        </button>
        <span class="status-sep"></span>
        <button
          class="status-item"
          on:click={handleToggleLocale}
          title={$t('common.statusbar.switchLangTooltip')}
        >
          <Icon name="globe" size={11} />
          <span>{activeLocaleMeta.short}</span>
        </button>
        <span class="status-sep"></span>
        <button
          class="status-item"
          on:click={toggleLightDark}
          title={$t('common.statusbar.switchThemeTooltip')}
        >
          <Icon name="palette" size={11} />
          <span>{activeThemeLabel}</span>
        </button>
        <span class="status-sep"></span>
        <button
          class="status-item status-copyright"
          on:click={() => openExternal(GITHUB_REPO_URL)}
          title={$t('common.statusbar.copyrightTooltip')}
        >
          <span>{$t('common.statusbar.copyrightLabel')}</span>
          <Icon name="external-link" size={10} />
        </button>
        <span class="status-sep"></span>
        <span class="status-item static mono">{version}</span>
      </div>
    </footer>
  </div>
</div>

<ToastHost />
<CommandPalette commands={paletteCommands} />
<AIHealDrawer />
<AIAgentDrawer />
<NoteDrawer />
<TargetBreakthroughDrawer />
<OnboardingWelcomeModal />
<OnboardingTour />
<OnboardingChecklist {proxyRunning} {flowCount} />

<style>
  .workbench {
    display: flex;
    width: 100vw;
    height: 100vh;
    overflow: hidden;
    background: var(--bg-app);
    color: var(--text-primary);
  }

  /* ==================== Sidebar Rail ==================== */
  .sidebar {
    width: var(--sidebar-width-expanded);
    flex-shrink: 0;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    transition: width var(--transition-base);
    user-select: none;
  }

  .sidebar-compact .sidebar {
    width: var(--sidebar-width-compact);
  }

  .brand-header {
    height: var(--topbar-height);
    padding: 0 10px;
    display: flex;
    align-items: center;
    border-bottom: 1px solid var(--border-subtle);
  }

  .sidebar-compact .brand-header {
    justify-content: center;
    padding: 0;
  }

  .brand-btn {
    display: flex;
    align-items: center;
    gap: 9px;
    width: 100%;
    height: 30px;
    padding: 0 6px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-primary);
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .sidebar-compact .brand-btn {
    width: 36px;
    justify-content: center;
    padding: 0;
  }

  .brand-btn:hover {
    background: var(--bg-hover);
  }

  .brand-mark {
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
    flex-shrink: 0;
  }

  .brand-text {
    display: flex;
    align-items: baseline;
    gap: 6px;
    min-width: 0;
  }

  .brand-name {
    font-size: 14px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text-primary);
  }

  .brand-ver {
    font-size: 10px;
    color: var(--text-faint);
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
  }

  .nav-scroll {
    flex: 1;
    overflow-y: auto;
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .sidebar-compact .nav-scroll {
    padding: 10px 6px;
    align-items: center;
  }

  .nav-item {
    position: relative;
    width: 100%;
    height: 36px;
    padding: 0 10px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 10px;
    cursor: pointer;
    font-size: var(--text-sm);
    font-weight: 500;
    text-align: left;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .sidebar-compact .nav-item {
    width: 38px;
    height: 36px;
    padding: 0;
    justify-content: center;
  }

  .nav-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .nav-item.active {
    background: var(--bg-active);
    color: var(--text-primary);
    border-color: var(--accent-border);
  }

  .nav-item.active .nav-icon-wrap {
    color: var(--accent);
  }

  .nav-icon-wrap {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .nav-dot {
    position: absolute;
    top: -2px;
    right: -3px;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-success);
    box-shadow: 0 0 0 2px var(--bg-sidebar);
    animation: cap-pulse 1.8s ease-in-out infinite;
  }

  .nav-dot.paused {
    background: var(--status-warning);
    animation: none;
  }

  .nav-dot.warn {
    background: var(--status-warning);
  }

  .nav-label {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .nav-meta {
    display: flex;
    align-items: center;
    flex-shrink: 0;
  }

  .pill-live {
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 0.05em;
    padding: 2px 5px;
    border-radius: var(--radius-xs);
    color: var(--status-success);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
  }

  .pill-live.paused {
    color: var(--status-warning);
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .pill-count {
    font-size: 10px;
    color: var(--text-muted);
    background: var(--bg-subtle);
    padding: 1px 6px;
    border-radius: var(--radius-full);
  }

  .pill-warn {
    font-size: 10px;
    font-weight: 700;
    color: var(--status-warning);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    padding: 1px 6px;
    border-radius: var(--radius-full);
  }

  .sidebar-footer {
    padding: 8px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .sidebar-compact .sidebar-footer {
    padding: 8px 6px;
    align-items: center;
  }

  .rail-action {
    width: 100%;
    height: 30px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 8px;
    cursor: pointer;
    font-size: var(--text-xs);
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .sidebar-compact .rail-action {
    width: 36px;
    padding: 0;
    justify-content: center;
  }

  .rail-action:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .rail-action.rail-discord:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .rail-action.active {
    background: var(--bg-active);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .rail-action-label {
    flex: 1;
    text-align: left;
  }

  /* ==================== Shell Main Column ==================== */
  .shell-main {
    position: relative;
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* ==================== Top Bar ==================== */
  .topbar {
    height: var(--topbar-height);
    flex-shrink: 0;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    padding: 0 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    user-select: none;
  }

  .topbar-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .page-icon {
    display: flex;
    color: var(--accent);
    flex-shrink: 0;
  }

  .page-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .topbar-center {
    flex: 0 1 280px;
    display: flex;
    justify-content: center;
  }

  .palette-trigger {
    width: 100%;
    max-width: 268px;
    height: 26px;
    padding: 0 8px 0 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    color: var(--text-muted);
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-xs);
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .palette-trigger:hover {
    border-color: var(--border-strong);
    color: var(--text-secondary);
  }

  .trigger-text {
    flex: 1;
    text-align: left;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .topbar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .ai-agent-pill {
    height: 26px;
    padding: 0 7px 0 8px;
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    color: var(--text-primary);
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .ai-agent-pill :global(.cap-icon) {
    color: var(--accent);
  }

  .ai-agent-pill:hover {
    background: var(--bg-hover);
    border-color: var(--accent);
    color: var(--accent);
  }

  .ai-agent-pill.active,
  .ai-agent-pill.running {
    border-color: var(--accent);
    color: var(--accent);
  }

  .ai-agent-label {
    white-space: nowrap;
  }

  .agent-live-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
    animation: cap-pulse 1.5s ease-in-out infinite;
  }

  .quick-note-btn {
    position: relative;
  }

  .quick-note-btn.has-case {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .note-case-dot {
    position: absolute;
    top: 3px;
    right: 3px;
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--accent);
  }

  .proxy-pill {
    height: 26px;
    padding: 0 6px 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
  }

  .proxy-pill.running {
    border-color: var(--status-success-border);
    background: var(--status-success-bg);
  }

  .proxy-pill.paused {
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
  }

  .proxy-indicator {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--text-faint);
    flex-shrink: 0;
  }

  .proxy-pill.running .proxy-indicator {
    background: var(--status-success);
    animation: cap-pulse 1.8s ease-in-out infinite;
  }

  .proxy-pill.paused .proxy-indicator {
    background: var(--status-warning);
  }

  .proxy-addr-btn {
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .proxy-rate {
    font-size: 10.5px;
    color: var(--status-success);
    padding-left: 4px;
    border-left: 1px solid var(--border-default);
  }

  .proxy-pill.paused .proxy-rate {
    color: var(--status-warning);
    font-weight: 600;
  }

  .proxy-pill.idle {
    padding: 0 10px;
    color: var(--text-secondary);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .proxy-pill.idle:hover:not(:disabled) {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .proxy-pill.idle:hover:not(:disabled) .proxy-indicator {
    background: var(--status-success);
  }

  .proxy-pill.idle:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .proxy-mini-btn {
    width: 20px;
    height: 20px;
    border: none;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .proxy-mini-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .proxy-mini-btn.danger:hover {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .utility-menu-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .privacy-toggle-btn {
    height: 26px;
    min-width: 26px;
    padding: 0 6px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .privacy-toggle-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .privacy-toggle-btn.active {
    padding: 0 8px;
    border-radius: var(--radius-full);
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .privacy-toggle-btn.active:hover {
    border-color: var(--status-warning);
  }

  .privacy-badge {
    white-space: nowrap;
    line-height: 1;
  }

  .topbar-icon-btn {
    width: 26px;
    height: 26px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .topbar-icon-btn:hover,
  .topbar-icon-btn.active {
    background: var(--bg-hover);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .util-privacy-row {
    padding: 2px 4px;
  }

  .utility-popover {
    position: absolute;
    top: calc(100% + 6px);
    right: 0;
    width: 224px;
    padding: 8px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-strong);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-lg);
    z-index: var(--z-dropdown);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .util-section {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .util-section-label {
    padding: 0 4px;
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-faint);
  }

  .util-seg-group {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 3px;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .util-seg-btn {
    height: 26px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast),
      border-color var(--transition-fast);
  }

  .util-seg-btn:hover {
    color: var(--text-primary);
  }

  .util-seg-btn.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .util-divider {
    height: 1px;
    background: var(--border-subtle);
    margin: 2px 0;
  }

  .util-menu-item {
    width: 100%;
    height: 28px;
    padding: 0 8px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 8px;
    cursor: pointer;
    text-align: left;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .util-menu-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .util-item-label {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .util-item-badge {
    font-size: 9.5px;
    font-weight: 600;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .util-item-badge.is-pro {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  /* ==================== Workspace Viewport ==================== */
  .workspace {
    flex: 1;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    background: var(--bg-app);
  }

  .pillar-stage {
    flex: 1;
    min-width: 0;
    min-height: 0;
    height: 100%;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .pillar-body {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .pillar-body > :global(*) {
    flex: 1;
    min-height: 0;
  }

  /* ==================== Bottom Status Bar ==================== */
  .statusbar {
    height: var(--statusbar-height);
    flex-shrink: 0;
    background: var(--bg-sidebar);
    border-top: 1px solid var(--border-default);
    padding: 0 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    font-size: 11px;
    color: var(--text-muted);
    user-select: none;
  }

  .status-left,
  .status-right {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .status-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 20px;
    padding: 0 5px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .status-item:hover:not(.static) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .status-item.static {
    cursor: default;
  }

  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-faint);
  }

  .status-live {
    color: var(--status-success);
  }

  .status-live .status-dot {
    background: var(--status-success);
  }

  .status-warn {
    color: var(--status-warning);
  }

  .status-warn .status-dot {
    background: var(--status-warning);
  }

  .status-bp {
    color: var(--status-warning);
    background: var(--status-warning-bg);
    font-weight: 600;
  }

  .status-shell {
    gap: 4px;
    padding: 0 6px;
    color: var(--text-secondary);
  }

  .status-shell.active {
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }

  .status-shell.running:not(.active) {
    color: var(--status-success);
  }

  .status-shell-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--status-success);
    flex-shrink: 0;
    animation: cap-pulse 1.6s ease-in-out infinite;
  }

  .status-shell-kbd {
    font-size: 9.5px;
    line-height: 1;
    padding: 1px 4px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-subtle);
    color: var(--text-faint);
  }

  .status-shell.active .status-shell-kbd {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .status-sep {
    width: 1px;
    height: 11px;
    background: var(--border-default);
  }

  .status-hint {
    font-size: 10.5px;
    color: var(--text-faint);
    white-space: nowrap;
  }

  .status-copyright {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .status-copyright:hover {
    color: var(--accent);
  }

  @media (max-width: 1040px) {
    .status-hint {
      display: none;
    }
    .topbar-center {
      flex: 0 1 190px;
    }
  }
</style>
