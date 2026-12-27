<script context="module">
  let lastSyncedCopilotDoctorSeq = 0
  const mpCaptureCache = {
    iosInitialized: false,
    iosDevices: [],
    selectedIosUdid: '',
    iosToolchain: null,
    iosApps: [],
    iosSyslogOutput: '',
    iosSyslogSource: '',
    iosWifiSSID: '',
    iosIncludeProxy: true,
    iosLastProfile: null,
    desktopInitialized: false,
    desktopPlatform: '',
    desktopSetup: null,
    desktopToolchain: null,
    localProcesses: [],
  }
</script>

<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import '../lib/locales/core.js'
  import { t, translate } from '../lib/i18n.js'
  import { state as S, flowsState as FS, appendCaptureLog } from '../lib/captureState.js'
  import { copilotCaptureDoctorTrigger } from '../lib/copilotState.js'
  import { formatBytes, formatDuration, formatCount } from '../lib/format.js'
  import { navigate } from '../lib/navigation.js'
  import { activeRECase } from '../lib/notebookState.js'
  import { privacyConfig, maskPathsInText, maskLocalPath, maskTooltipPath } from '../lib/privacyState.js'
  import { toast } from '../lib/toast.js'
  import { registerCommands } from '../lib/commandPalette.js'
  import {
    copyTextWithFeedback,
    saveTextArtifact,
    revealPathInSystem as revealLocalPath,
  } from '../lib/exportUtils.js'
  import { handoffToFrida, handoffToStaticRE } from '../lib/reHandoff.js'
  import {
    workbenchDevices,
    refreshDevicesShared,
    pickPreferredDevice,
  } from '../lib/workbenchContext.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import EmptyState from '../components/EmptyState.svelte'
  import CaptureAIDoctorPanel from '../components/CaptureAIDoctorPanel.svelte'
  import AVDManagerPanel from '../components/AVDManagerPanel.svelte'
  import MetricStrip from '../components/ui/MetricStrip.svelte'
  import SegmentedTabs from '../components/ui/SegmentedTabs.svelte'
  import SearchInput from '../components/ui/SearchInput.svelte'
  import ToggleSwitch from '../components/ui/ToggleSwitch.svelte'
  import REHandoffBar from '../components/ui/REHandoffBar.svelte'
  import CodePayloadViewer from '../components/ui/CodePayloadViewer.svelte'
  import CollapsibleDrawer from '../components/ui/CollapsibleDrawer.svelte'

  const appApi = () => window?.go?.wailsgui?.App

  let proxyAddr = S.proxyAddr
  let liveAddr = S.liveAddr
  let hostIP = S.hostIP
  let isRunning = S.isRunning
  let isPaused = S.isPaused
  let rate = S.rate
  let stats = S.stats
  let tlsErrors = S.tlsErrors
  let logs = S.logs
  let logFilter = ''

  let devices = S.devices
  let selectedDevice = S.selectedDevice

  // Sync device selector if Copilot triggered Capture Doctor targeting a specific serial
  $: if ($copilotCaptureDoctorTrigger && $copilotCaptureDoctorTrigger.seq > lastSyncedCopilotDoctorSeq) {
    lastSyncedCopilotDoctorSeq = $copilotCaptureDoctorTrigger.seq
    deviceSubTab = 'physical'
    deepToolsOpen = true
    androidDeepTab = 'doctor'
    const trigSerial = String($copilotCaptureDoctorTrigger.device_serial || '').trim()
    if (trigSerial) {
      selectedDevice = trigSerial
      S.selectedDevice = trigSerial
    }
  }

  // Keep devices in sync with shared workbenchContext device cache
  $: if (Array.isArray($workbenchDevices) && $workbenchDevices.length > 0 && devices.length === 0) {
    devices = $workbenchDevices
    if (!selectedDevice) {
      const preferred = pickPreferredDevice(devices, selectedDevice)
      if (preferred?.serial) selectedDevice = preferred.serial
    }
  }
  let deviceConnected = S.deviceConnected
  let connStatus = S.connStatus
  let caCertInfo = S.caCertInfo
  let port = S.port
  let installCert = S.installCert
  let vpnMode = S.vpnMode
  let installCompanion = S.installCompanion
  let deviceEnv = S.deviceEnv
  let fridaStatus = S.fridaStatus
  let wifiAddr = S.wifiAddr
  let apps = S.apps
  let selectedApp = S.selectedApp

  let whitelistText = S.whitelistText
  let blacklistText = S.blacklistText

  const initialLegacyAvd = S.deviceSubTab === 'avd'
  let deviceSubTab = initialLegacyAvd ? 'physical' : (['physical', 'ios', 'desktop'].includes(S.deviceSubTab) ? S.deviceSubTab : 'physical')
  let rightTab = S.rightTab === 'hosts' ? 'hosts' : 'logs'
  let showWifiPanel = S.showWifiPanel
  let showDomainFilter = S.showDomainFilter

  // Progressive Disclosure: Level 2 Deep Tools drawer (collapsed by default)
  let deepToolsOpen = initialLegacyAvd
  let androidDeepTab = initialLegacyAvd ? 'avd' : 'inspector' // 'avd' | 'inspector' | 'logcat' | 'protection' | 'doctor'
  let iosDeepTab = 'apps' // 'apps' | 'syslog' | 'toolchain'
  let desktopDeepTab = 'processes' // 'processes' | 'toolchain'
  let tlsAlertsEl = null
  let deepToolsWrapEl = null

  let proxyBusy = false
  let deviceBusy = false
  let statusLoading = false
  let certBusy = false
  let guardBusy = false
  let envLoading = false
  let fridaBusy = false
  let wifiBusy = false
  let appsLoading = false
  let filterSaving = false
  let syncInFlight = false
  let lastManualCertPrompt = false

  // Device Tools: App Inspector, Pull APK, Processes, Logcat
  let inspectedApp = null
  let inspectingApp = false
  let appInspectSection = 'libs' // 'libs' | 'activities' | 'services' | 'permissions'
  let pullingApk = false
  let pulledApkPath = ''
  let pulledApkPkg = ''
  let deviceProcesses = []
  let processesLoading = false
  let showProcesses = false
  let processFilter = ''

  let logcatFilter = ''
  let logcatLines = 200
  let logcatOutput = ''
  let logcatLoading = false
  let logcatError = ''

  // Non-ADB CA Export / iOS & Desktop Setup
  let showNonAdbSetup = false

  // iOS Companion Sub-Tab State
  let iosDevices = mpCaptureCache.iosDevices
  let selectedIosUdid = mpCaptureCache.selectedIosUdid
  let iosToolchain = mpCaptureCache.iosToolchain
  let iosLoading = false
  let iosTrustingCa = false
  let iosWifiSSID = mpCaptureCache.iosWifiSSID
  let iosIncludeProxy = mpCaptureCache.iosIncludeProxy
  let iosGeneratingProfile = false
  let iosLastProfile = mpCaptureCache.iosLastProfile
  let iosApps = mpCaptureCache.iosApps
  let iosAppsLoading = false
  let iosAppFilter = ''
  let iosLaunchingBundle = ''
  let iosSyslogFilter = ''
  let iosSyslogLines = 200
  let iosSyslogOutput = mpCaptureCache.iosSyslogOutput
  let iosSyslogSource = mpCaptureCache.iosSyslogSource
  let iosSyslogLoading = false

  // Desktop Sub-Tab State (macOS / Windows)
  let desktopPlatform = mpCaptureCache.desktopPlatform || 'macos'
  let desktopSetup = mpCaptureCache.desktopSetup
  let desktopToolchain = mpCaptureCache.desktopToolchain
  let desktopLoading = false
  let desktopCmdId = ''
  let macProxyBusy = false
  let macProxyToggleRev = 0
  let localProcesses = mpCaptureCache.localProcesses
  let localProcFilter = ''
  let localProcsLoading = false

  let logEl = null
  let pollTimer = null
  let unsubs = []
  let unregisterCmds = null

  $: {
    S.proxyAddr = proxyAddr
    S.liveAddr = liveAddr
    S.hostIP = hostIP
    S.isRunning = isRunning
    S.isPaused = isPaused
    S.rate = rate
    S.stats = stats
    S.tlsErrors = tlsErrors
    S.logs = logs
    S.devices = devices
    S.selectedDevice = selectedDevice
    S.deviceConnected = deviceConnected
    S.connStatus = connStatus
    S.caCertInfo = caCertInfo
    S.port = port
    S.installCert = installCert
    S.vpnMode = vpnMode
    S.installCompanion = installCompanion
    S.deviceEnv = deviceEnv
    S.fridaStatus = fridaStatus
    S.wifiAddr = wifiAddr
    S.apps = apps
    S.selectedApp = selectedApp
    S.whitelistText = whitelistText
    S.blacklistText = blacklistText
    S.deviceSubTab = deviceSubTab
    S.rightTab = rightTab
    S.showWifiPanel = showWifiPanel
    S.showDomainFilter = showDomainFilter
    mpCaptureCache.iosDevices = iosDevices
    mpCaptureCache.selectedIosUdid = selectedIosUdid
    mpCaptureCache.iosToolchain = iosToolchain
    mpCaptureCache.iosApps = iosApps
    mpCaptureCache.iosSyslogOutput = iosSyslogOutput
    mpCaptureCache.iosSyslogSource = iosSyslogSource
    mpCaptureCache.iosWifiSSID = iosWifiSSID
    mpCaptureCache.iosIncludeProxy = iosIncludeProxy
    mpCaptureCache.iosLastProfile = iosLastProfile
    mpCaptureCache.desktopPlatform = desktopPlatform
    mpCaptureCache.desktopSetup = desktopSetup
    mpCaptureCache.desktopToolchain = desktopToolchain
    mpCaptureCache.localProcesses = localProcesses
  }

  $: displayAddr = (isRunning && liveAddr) ? liveAddr : proxyAddr
  $: totalFlows = stats?.total_flows ?? rate?.total_reqs ?? 0
  $: totalBytes = stats?.total_bytes ?? rate?.total_bytes ?? 0
  $: activeHosts = stats?.by_host?.length ?? 0
  $: errorRatePct = stats && typeof stats.error_rate === 'number' ? (stats.error_rate * 100) : 0
  $: errorVariant = errorRatePct >= 10 ? 'danger' : errorRatePct > 0 ? 'warning' : 'success'
  $: topHosts = stats?.by_host?.slice(0, 12) || []
  $: filteredLogs = logFilter.trim()
    ? logs.filter((l) => {
        const text = typeof l === 'string' ? l : `${l.time} ${l.level} ${l.msg}`
        return text.toLowerCase().includes(logFilter.trim().toLowerCase())
      })
    : logs

  $: logcatRows = logcatOutput ? logcatOutput.split('\n').filter((line) => line.length > 0) : []
  $: filteredProcesses = filterProcessList(deviceProcesses, processFilter)
  $: effectiveProxyEndpoint =
    hostIP && hostIP !== 'auto'
      ? `${hostIP}:${port || '8080'}`
      : (displayAddr || proxyAddr || '127.0.0.1:8080')
  $: desktopProxyCmd = caCertInfo?.path
    ? `HTTPS_PROXY=http://${effectiveProxyEndpoint} SSL_CERT_FILE="${caCertInfo.path}" curl -I https://example.com`
    : `HTTPS_PROXY=http://${effectiveProxyEndpoint} curl -k -I https://example.com`

  function filterProcessList(list, query) {
    if (!Array.isArray(list)) return []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (p) =>
        String(p?.name || '').toLowerCase().includes(q) ||
        String(p?.pid || '').toLowerCase().includes(q) ||
        String(p?.user || '').toLowerCase().includes(q)
    )
  }

  $: hasDevice = devices.length > 0 && Boolean(selectedDevice)
  $: isWifiDevice = Boolean(selectedDevice && selectedDevice.includes(':'))
  $: isRooted = Boolean(connStatus?.rooted || deviceEnv?.rooted)

  $: certStore = connStatus?.cert_status?.store || 'none'
  $: certMethod = connStatus?.cert_status?.method || ''
  $: certDetails = connStatus?.cert_status?.details || ''
  $: certInstalled = Boolean(connStatus?.cert_status?.installed)
  $: certHash = connStatus?.cert_status?.hash || caCertInfo?.hash || ''
  $: certNeedsReboot = Boolean(connStatus?.cert_status?.needs_reboot)

  $: companion = connStatus?.companion || null
  $: companionInstalled = Boolean(companion?.installed)
  $: companionWatchdog = Boolean(companion?.watchdog_running)
  $: companionPerm = Boolean(companion?.has_secure_settings)

  $: proxyMismatch = Boolean(connStatus?.proxy_mismatch)
  $: activeRouteConnected = Boolean(connStatus ? connStatus.connected : deviceConnected)
  $: activeRouteMode = connStatus?.mode === 'vpn' ? $t('core.capture.device.modeVpn') : $t('core.capture.device.modeProxy')

  $: certStoreLabel =
    certNeedsReboot && !certInstalled
      ? $t('core.capture.protection.certNeedsReboot')
      : certInstalled && certStore === 'system'
        ? $t('core.capture.protection.certStoreSystem')
        : certInstalled && certStore === 'user'
          ? $t('core.capture.protection.certStoreUser')
          : $t('core.capture.protection.certStoreNone')

  $: certStoreVariant =
    certNeedsReboot && !certInstalled
      ? 'warning'
      : certInstalled && certStore === 'system'
        ? 'success'
        : certInstalled && certStore === 'user'
          ? 'info'
          : 'warning'

  $: guardStatusLabel = companionWatchdog
    ? $t('core.capture.protection.guardWatchdogActive')
    : companionInstalled
      ? $t('core.capture.protection.guardInstalledIdle')
      : $t('core.capture.protection.guardNotInstalled')

  $: guardStatusVariant = companionWatchdog ? 'success' : companionInstalled ? 'info' : 'neutral'

  $: hasProtectionWarning = Boolean(
    certNeedsReboot ||
      connStatus?.companion_warning ||
      companion?.error ||
      lastManualCertPrompt ||
      (!certInstalled && (certMethod === 'legacy_system_only' || certMethod === 'fingerprint_mismatch'))
  )

  // 3-Step Connect Readiness per Platform
  $: androidStep1Done = Boolean(isRunning)
  $: androidStep2Done = Boolean(hasDevice && certInstalled && activeRouteConnected && !proxyMismatch)
  $: androidStep3Done = totalFlows > 0
  $: androidStepsDone = (androidStep1Done ? 1 : 0) + (androidStep2Done ? 1 : 0) + (androidStep3Done ? 1 : 0)

  $: iosStep2Done = Boolean(iosLastProfile || isSelectedIosBootedSim || iosDevices.length > 0)
  $: iosStepsDone = (isRunning ? 1 : 0) + (iosStep2Done ? 1 : 0) + (totalFlows > 0 ? 1 : 0)

  $: desktopStep2Done = Boolean(desktopSetup?.ca_trusted || desktopSetup?.system_proxy_enabled)
  $: desktopStepsDone = (isRunning ? 1 : 0) + (desktopStep2Done ? 1 : 0) + (totalFlows > 0 ? 1 : 0)

  function openDeepTool(platform, tabId) {
    if (platform && ['physical', 'ios', 'desktop'].includes(platform)) {
      deviceSubTab = platform
    }
    const targetPlatform = platform || deviceSubTab
    if (targetPlatform === 'ios') {
      iosDeepTab = tabId || iosDeepTab
      if (iosDeepTab === 'toolchain' && !iosToolchain) void refreshIosPanel()
    } else if (targetPlatform === 'desktop') {
      desktopDeepTab = tabId || desktopDeepTab
      if (desktopDeepTab === 'toolchain' && !desktopToolchain) void probeDesktopToolchain()
      if (desktopDeepTab === 'processes' && localProcesses.length === 0) void refreshLocalProcesses()
    } else {
      androidDeepTab = tabId || androidDeepTab
    }
    deepToolsOpen = true
    tick().then(() => {
      deepToolsWrapEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    })
  }

  $: activeDeepTab = deviceSubTab === 'ios' ? iosDeepTab : deviceSubTab === 'desktop' ? desktopDeepTab : androidDeepTab

  function handleDeepTabChange(tabId) {
    if (deviceSubTab === 'ios') {
      iosDeepTab = tabId
      if (tabId === 'toolchain' && !iosToolchain) void refreshIosPanel()
    } else if (deviceSubTab === 'desktop') {
      desktopDeepTab = tabId
      if (tabId === 'toolchain' && !desktopToolchain) void probeDesktopToolchain()
      if (tabId === 'processes' && localProcesses.length === 0) void refreshLocalProcesses()
    } else {
      androidDeepTab = tabId
    }
  }

  $: activeDeepTabItems =
    deviceSubTab === 'ios'
      ? [
          {
            id: 'apps',
            label: $t('core.capture.guide.deepTabs.iosApps'),
            icon: 'box',
            count: iosApps.length > 0 ? iosApps.length : undefined,
          },
          {
            id: 'syslog',
            label: $t('core.capture.guide.deepTabs.iosSyslog'),
            icon: 'file-text',
          },
          {
            id: 'toolchain',
            label: $t('core.capture.guide.deepTabs.iosToolchain'),
            icon: 'shield-check',
            count: iosToolchain ? `${iosToolchain.ready_count ?? 0}/${iosToolchain.total_count ?? 0}` : undefined,
          },
        ]
      : deviceSubTab === 'desktop'
        ? [
            {
              id: 'processes',
              label: $t('core.capture.guide.deepTabs.localProcs'),
              icon: 'list',
              count: localProcesses.length > 0 ? localProcesses.length : undefined,
            },
            {
              id: 'toolchain',
              label: $t('core.capture.guide.deepTabs.desktopToolchain'),
              icon: 'cpu',
              count: desktopToolchain ? `${desktopToolchain.ready_count ?? 0}/${desktopToolchain.total_count ?? 0}` : undefined,
            },
          ]
        : [
            {
              id: 'avd',
              label: $t('core.capture.guide.deepTabs.avd'),
              icon: 'cpu',
            },
            {
              id: 'inspector',
              label: $t('core.capture.guide.deepTabs.inspector'),
              icon: 'eye',
              dot: Boolean(fridaStatus?.status === 'running'),
              dotTone: 'success',
            },
            {
              id: 'logcat',
              label: $t('core.capture.guide.deepTabs.logcat'),
              icon: 'file-text',
              count: logcatRows.length > 0 ? logcatRows.length : undefined,
            },
            {
              id: 'protection',
              label: $t('core.capture.guide.deepTabs.protection'),
              icon: 'shield-check',
              dot: hasProtectionWarning || companionWatchdog,
              dotTone: hasProtectionWarning ? 'warning' : 'success',
              pulse: companionWatchdog && !hasProtectionWarning,
            },
            {
              id: 'doctor',
              label: $t('core.capture.guide.deepTabs.doctor'),
              icon: 'sparkles',
              count: tlsErrors.length > 0 ? tlsErrors.length : undefined,
              dot: tlsErrors.length > 0,
              dotTone: 'warning',
            },
          ]

  $: captureModeId = vpnMode ? 'vpn' : 'proxy'

  $: metricItems = [
    {
      id: 'throughput',
      icon: 'zap',
      label: $t('core.capture.kpi.throughput'),
      value: `${(rate?.req_per_sec || 0).toFixed(1)} ${$t('core.capture.kpi.reqPerSec')}`,
      sub: `${formatBytes(rate?.byte_per_sec || 0)}/s`,
      tone: isRunning && !isPaused ? 'accent' : 'neutral',
    },
    {
      id: 'flows',
      icon: 'database',
      label: $t('core.capture.kpi.capturedFlows'),
      value: formatCount(totalFlows),
      sub: formatBytes(totalBytes),
      onClick: () => navigate('flows'),
    },
    {
      id: 'hosts',
      icon: 'globe',
      label: $t('core.capture.kpi.activeHosts'),
      value: activeHosts,
      sub: stats?.avg_latency_ms ? `${formatDuration(stats.avg_latency_ms)} avg` : '',
      onClick: () => {
        deepToolsOpen = false
        rightTab = 'hosts'
      },
    },
    {
      id: 'errors',
      icon: 'alert-triangle',
      label: $t('core.capture.kpi.errorRate'),
      value: `${errorRatePct.toFixed(1)}%`,
      sub: tlsErrors.length > 0 ? $t('core.capture.kpi.tlsBadge', { count: tlsErrors.length }) : '',
      tone: tlsErrors.length > 0 ? 'warning' : errorVariant,
      onClick: () => {
        if (tlsErrors.length > 0) {
          tlsAlertsEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
        } else {
          openDeepTool('physical', 'doctor')
        }
      },
      title: tlsErrors.length > 0 ? $t('core.capture.kpi.tlsHintSub') : $t('core.capture.kpi.errorRatioSub'),
    },
  ]

  $: deviceSubTabItems = [
    {
      id: 'physical',
      label: $t('mp.capture.tabs.android'),
      icon: 'smartphone',
      count: devices.length > 0 ? devices.length : undefined,
    },
    {
      id: 'ios',
      label: $t('mp.capture.tabs.ios'),
      icon: 'layers',
      count: iosDevices.length > 0 ? iosDevices.length : undefined,
    },
    {
      id: 'desktop',
      label: $t('mp.capture.tabs.desktop'),
      icon: 'terminal',
    },
  ]

  $: selectedIosDevice = iosDevices.find((d) => d.udid === selectedIosUdid) || null
  $: isSelectedIosBootedSim = isIosBootedSimulator(selectedIosDevice)
  $: filteredIosApps = filterIosApps(iosApps, iosAppFilter)
  $: desktopPlatformTabItems = [
    { id: 'macos', label: $t('mp.capture.desktop.macos'), icon: 'command' },
    { id: 'windows', label: $t('mp.capture.desktop.windows'), icon: 'box' },
  ]
  $: desktopCommandItems = Array.isArray(desktopSetup?.commands)
    ? desktopSetup.commands.map((cmd, idx) => ({
        id: cmd.id || `cmd-${idx}`,
        label: cmd.title || cmd.id || `Command ${idx + 1}`,
      }))
    : []
  $: activeDesktopCmd = resolveActiveDesktopCmd(desktopSetup?.commands, desktopCmdId)
  $: desktopMetricItems = buildDesktopMetricItems(desktopSetup, desktopToolchain, $t)
  $: filteredLocalProcesses = filterLocalProcessList(localProcesses, localProcFilter)
  $: isMacHostPlatform = String(desktopToolchain?.host_os || '').toLowerCase() === 'darwin'

  $: if (deviceSubTab === 'ios' && !mpCaptureCache.iosInitialized && !iosLoading) {
    mpCaptureCache.iosInitialized = true
    void refreshIosPanel()
  }
  $: if (deviceSubTab === 'desktop' && !mpCaptureCache.desktopInitialized && !desktopLoading) {
    mpCaptureCache.desktopInitialized = true
    void initDesktopPanel()
  }

  function isIosBootedSimulator(dev) {
    if (!dev || !dev.is_simulator) return false
    const st = String(dev.state || '').trim().toLowerCase()
    return st === 'booted' || st === 'connected' || st === 'online'
  }

  function iosDeviceStateVariant(dev) {
    const st = String(dev?.state || '').trim().toLowerCase()
    if (st === 'booted' || st === 'connected' || st === 'online' || st === 'paired') return 'success'
    if (st === 'shutdown' || st === 'offline' || st === 'disconnected') return 'neutral'
    return 'info'
  }

  function filterIosApps(list, query) {
    if (!Array.isArray(list)) return []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (a) =>
        String(a?.bundle_id || '').toLowerCase().includes(q) ||
        String(a?.name || '').toLowerCase().includes(q),
    )
  }

  function filterLocalProcessList(list, query) {
    if (!Array.isArray(list)) return []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return list
    return list.filter(
      (p) =>
        String(p?.name || '').toLowerCase().includes(q) ||
        String(p?.pid || '').includes(q) ||
        String(p?.user || '').toLowerCase().includes(q) ||
        String(p?.arch || '').toLowerCase().includes(q),
    )
  }

  function resolveActiveDesktopCmd(commands, curId) {
    if (!Array.isArray(commands) || commands.length === 0) return null
    const match = commands.find((c, idx) => (c.id || `cmd-${idx}`) === curId)
    return match || commands[0]
  }

  function buildDesktopMetricItems(setup, tc, _t) {
    const items = []
    const hostOs = tc?.host_os || setup?.platform || ''
    items.push({
      id: 'host-os',
      icon: 'cpu',
      label: _t('mp.capture.desktop.hostOs'),
      value: hostOs || _t('mp.common.unknown'),
      sub: tc?.host_arch || '',
      tone: 'neutral',
    })
    if (setup) {
      items.push({
        id: 'ca-trust',
        icon: 'shield-check',
        label: _t('mp.capture.desktop.caTrust'),
        value: setup.ca_trusted ? _t('mp.capture.desktop.caTrusted') : _t('mp.capture.desktop.caUntrusted'),
        tone: setup.ca_trusted ? 'success' : 'warning',
      })
      items.push({
        id: 'sys-proxy',
        icon: 'globe',
        label: _t('mp.capture.desktop.sysProxy'),
        value: setup.system_proxy_enabled ? _t('mp.capture.desktop.proxyOn') : _t('mp.capture.desktop.proxyOff'),
        sub: setup.system_proxy_service || '',
        tone: setup.system_proxy_enabled ? 'success' : 'neutral',
      })
    }
    return items
  }

  $: captureModeTabItems = [
    {
      id: 'proxy',
      label: $t('core.capture.device.modeProxy'),
      icon: 'wifi',
      disabled: deviceBusy,
    },
    {
      id: 'vpn',
      label: $t('core.capture.device.modeVpn'),
      icon: 'shield',
      disabled: deviceBusy,
      title: !isRooted && hasDevice ? $t('core.capture.device.modeVpnHint') : '',
    },
  ]

  $: consoleTabItems = [
    {
      id: 'logs',
      label: $t('core.capture.console.activityLog'),
      icon: 'terminal',
      count: logs.length,
    },
    {
      id: 'hosts',
      label: $t('core.capture.console.activeHosts'),
      icon: 'globe',
      count: activeHosts,
    },
  ]

  $: appInspectTabItems = inspectedApp
    ? [
        { id: 'libs', label: $t('core.capture.tools.nativeLibs', { count: inspectedApp.native_libs?.length || 0 }) },
        { id: 'activities', label: $t('core.capture.tools.activities', { count: inspectedApp.activities?.length || 0 }) },
        { id: 'services', label: $t('core.capture.tools.services', { count: inspectedApp.services?.length || 0 }) },
        { id: 'permissions', label: $t('core.capture.tools.permissions', { count: inspectedApp.permissions?.length || 0 }) },
      ]
    : []

  function buildTlsHandoffActions(host, _t, serial, pkg) {
    return [
      {
        id: 'frida-unpin',
        target: 'frida',
        label: _t('core.capture.console.tlsFridaUnpin'),
        icon: 'zap',
        primary: true,
        tone: 'subtle',
        title: _t('core.capture.console.tlsFridaUnpinTitle'),
        payload: {
          serial,
          target: pkg,
          scriptCategory: 'unpin',
          scriptName: 'Universal SSL Pinning Bypass',
          scriptDescription: host ? `SSL unpinning for TLS handshake failures on ${host}` : '',
        },
      },
      {
        id: 'ai-doctor',
        label: _t('core.capture.console.tlsAiDoctor'),
        icon: 'sparkles',
        primary: true,
        tone: 'subtle',
        title: _t('core.capture.console.tlsAiDoctorTitle'),
        onClick: () => triggerAIDoctorForTls(host),
      },
      {
        id: 'tls-inspector',
        target: 'defense',
        label: _t('core.capture.console.tlsInspector'),
        icon: 'shield',
        primary: true,
        tone: 'ghost',
        title: _t('core.capture.console.tlsInspectorTitle'),
        payload: {
          deobfView: 'tls',
          packageName: pkg,
        },
      },
    ]
  }

  // Reactive Command Palette registration
  $: {
    const _t = $t
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
    if (typeof window !== 'undefined') {
      const catDevice = _t('nav.capture.title') !== 'nav.capture.title' ? _t('nav.capture.title') : 'Capture'
      unregisterCmds = registerCommands([
        {
          id: 'capture:scan-devices',
          label: _t('core.capture.cmd.scanDevices'),
          category: catDevice,
          icon: 'smartphone',
          keywords: 'adb android usb refresh scan',
          run: refreshDevices,
        },
        {
          id: 'capture:copy-addr',
          label: _t('core.capture.cmd.copyAddr'),
          category: catDevice,
          icon: 'copy',
          keywords: 'ip port host proxy',
          run: copyProxyAddress,
        },
        {
          id: 'capture:install-cert',
          label: _t('core.capture.cmd.installCert'),
          category: catDevice,
          icon: 'shield-check',
          keywords: 'ca certificate ssl mitm android',
          run: installDeviceCert,
        },
        {
          id: 'capture:install-guard',
          label: _t('core.capture.cmd.installGuard'),
          category: catDevice,
          icon: 'shield',
          keywords: 'companion apk watchdog guard android',
          run: installCompanionApk,
        },
      ])
    }
  }

  function extractValidPort(addr) {
    if (!addr || typeof addr !== 'string') return ''
    const trimmed = addr.trim()
    const idx = trimmed.lastIndexOf(':')
    if (idx < 0) return ''
    const candidate = trimmed.slice(idx + 1).trim()
    if (!/^\d{1,5}$/.test(candidate)) return ''
    const num = Number(candidate)
    return num >= 1 && num <= 65535 ? String(num) : ''
  }

  function replaceAddrPort(addr, newPort) {
    const trimmed = String(addr || '').trim()
    const idx = trimmed.lastIndexOf(':')
    const hostPart = idx >= 0 ? trimmed.slice(0, idx) : (trimmed || '0.0.0.0')
    return `${hostPart}:${newPort}`
  }

  function handleProxyAddrInput() {
    const parsed = extractValidPort(proxyAddr)
    if (parsed) port = parsed
  }

  function handlePortInput() {
    if (isRunning) return
    const trimmed = String(port || '').trim()
    if (!/^\d{1,5}$/.test(trimmed)) return
    const num = Number(trimmed)
    if (num >= 1 && num <= 65535) {
      proxyAddr = replaceAddrPort(proxyAddr, String(num))
    }
  }

  async function addLog(msg, level = 'info') {
    logs = appendCaptureLog(msg, level)
    await tick()
    if (logEl && rightTab === 'logs') {
      logEl.scrollTop = logEl.scrollHeight
    }
  }

  async function syncBackendState() {
    const api = appApi()
    if (!api || syncInFlight) return
    syncInFlight = true
    try {
      const [running, paused, addr, ip, st, errs] = await Promise.all([
        api.IsProxyRunning?.().catch(() => isRunning),
        api.IsPaused?.().catch(() => isPaused),
        api.ProxyAddr?.().catch(() => ''),
        api.GetHostIP?.().catch(() => ''),
        api.GetTrafficStats?.().catch(() => null),
        api.GetTLSErrors?.().catch(() => []),
      ])
      isRunning = Boolean(running)
      isPaused = Boolean(paused)
      if (addr) {
        liveAddr = addr
        const livePort = extractValidPort(addr)
        if (isRunning && livePort) port = livePort
      } else if (!isRunning) {
        liveAddr = ''
      }
      if (ip) hostIP = ip
      if (st) stats = st
      if (Array.isArray(errs)) {
        const metaByHost = new Map()
        for (const existing of tlsErrors || []) {
          if (existing?.host) {
            metaByHost.set(existing.host, {
              last_error: existing.last_error || '',
              timestamp: existing.timestamp || '',
            })
          }
        }
        tlsErrors = errs.map((item) => {
          const prev = metaByHost.get(item.host)
          return prev
            ? { ...item, last_error: item.last_error || prev.last_error, timestamp: item.timestamp || prev.timestamp }
            : item
        })
      }

      if (isRunning) {
        const r = await api.GetTrafficRate?.().catch(() => null)
        if (r) rate = r
      } else {
        rate = { ...rate, req_per_sec: 0, byte_per_sec: 0 }
      }
    } catch (_) {}
    syncInFlight = false
  }

  async function loadCACertInfo() {
    const api = appApi()
    if (!api?.GetCACertInfo) return
    try {
      caCertInfo = await api.GetCACertInfo()
    } catch (_) {}
  }

  async function refreshConnectionStatus(serial = selectedDevice) {
    const api = appApi()
    if (!api?.GetDeviceConnectionStatus || !serial) {
      connStatus = null
      deviceConnected = false
      return
    }
    if (statusLoading) return
    statusLoading = true
    try {
      const st = await api.GetDeviceConnectionStatus(serial)
      if (st) {
        connStatus = st
        deviceConnected = Boolean(st.connected)
        if (st.mode === 'vpn') vpnMode = true
      }
    } catch (_) {}
    statusLoading = false
  }

  async function loadDomainFilter() {
    const api = appApi()
    if (!api?.GetDomainFilter) return
    try {
      const df = await api.GetDomainFilter()
      if (df) {
        whitelistText = (df.whitelist || []).join(', ')
        blacklistText = (df.blacklist || []).join(', ')
      }
    } catch (_) {}
  }

  async function saveDomainFilter() {
    const api = appApi()
    if (!api?.SetDomainFilter) return
    filterSaving = true
    try {
      const parseList = (txt) =>
        txt
          .split(/[,\n]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      const wl = parseList(whitelistText)
      const bl = parseList(blacklistText)
      await api.SetDomainFilter(wl, bl)
      addLog(translate('core.capture.logs.domainFilterUpdated', { allow: wl.length, block: bl.length }), 'success')
      toast.success(translate('core.capture.toast.domainFilterUpdated'))
    } catch (e) {
      addLog(translate('core.capture.logs.domainFilterError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.domainFilterFailed', { err: e }))
    }
    filterSaving = false
  }

  async function toggleProxy() {
    const api = appApi()
    if (!api || proxyBusy) return
    proxyBusy = true
    try {
      if (isRunning) {
        await api.StopProxy()
        isRunning = false
        isPaused = false
        liveAddr = ''
        rate = { ...rate, req_per_sec: 0, byte_per_sec: 0 }
        addLog(translate('core.capture.logs.proxyStopped'), 'info')
        toast.info(translate('core.capture.toast.proxyStopped'))
        if (selectedDevice) refreshConnectionStatus(selectedDevice)
      } else {
        await api.StartProxy(proxyAddr)
        isRunning = true
        isPaused = false
        const addr = (await api.ProxyAddr?.().catch(() => proxyAddr)) || proxyAddr
        liveAddr = addr
        const parsedPort = extractValidPort(addr)
        if (parsedPort) port = parsedPort
        addLog(translate('core.capture.logs.proxyListening', { addr }), 'success')
        toast.success(translate('core.capture.toast.proxyStarted', { addr }))
        syncBackendState()
        loadCACertInfo()
      }
    } catch (e) {
      addLog(translate('core.capture.logs.proxyError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.proxyError', { err: e }))
    }
    proxyBusy = false
  }

  async function togglePause() {
    const api = appApi()
    if (!api || !isRunning) return
    try {
      if (isPaused) {
        await api.ResumeCapture()
        isPaused = false
        addLog(translate('core.capture.logs.captureResumed'), 'success')
        toast.info(translate('core.capture.toast.captureResumed'))
      } else {
        await api.PauseCapture()
        isPaused = true
        addLog(translate('core.capture.logs.capturePaused'), 'warn')
        toast.warning(translate('core.capture.toast.capturePaused'))
      }
    } catch (e) {
      addLog(translate('core.capture.logs.captureToggleFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.actionFailed', { err: e }))
    }
  }

  async function copyProxyAddress() {
    const addr = displayAddr || proxyAddr
    await copyTextWithFeedback(addr, { label: translate('core.capture.copiedAddr', { addr }) })
  }

  async function refreshDevices(force = true) {
    const api = appApi()
    if (!api?.ListDevices || deviceBusy) return
    deviceBusy = true
    addLog(translate('core.capture.logs.scanningDevices'), 'info')
    try {
      const devs = await refreshDevicesShared({ force })
      devices = Array.isArray(devs) ? devs : []
      if (devices.length > 0) {
        const preferred = pickPreferredDevice(devices, selectedDevice)
        if (preferred?.serial && preferred.serial !== selectedDevice) {
          selectedDevice = preferred.serial
        }
        addLog(
          translate('core.capture.logs.foundDevices', {
            count: devices.length,
            list: devices.map((d) => d.serial).join(', '),
          }),
          'success'
        )
        await Promise.all([refreshConnectionStatus(selectedDevice), scanEnv()])
      } else {
        selectedDevice = ''
        deviceEnv = null
        fridaStatus = null
        connStatus = null
        deviceConnected = false
        addLog(translate('core.capture.logs.noDevices'), 'warn')
      }
    } catch (e) {
      addLog(translate('core.capture.logs.scanFailed', { err: e }), 'error')
    }
    deviceBusy = false
  }

  async function onDeviceChange() {
    deviceEnv = null
    fridaStatus = null
    connStatus = null
    apps = []
    selectedApp = ''
    inspectedApp = null
    pulledApkPath = ''
    pulledApkPkg = ''
    deviceProcesses = []
    showProcesses = false
    processFilter = ''
    logcatOutput = ''
    logcatError = ''
    lastManualCertPrompt = false
    if (selectedDevice) {
      await Promise.all([refreshConnectionStatus(selectedDevice), scanEnv()])
    }
  }

  async function handleSelectAVDSerial(serial) {
    const clean = String(serial || '').trim()
    if (!clean) return
    selectedDevice = clean
    S.selectedDevice = clean
    deviceSubTab = 'physical'
    deepToolsOpen = false
    await refreshDevices()
    if (selectedDevice !== clean && devices.some((d) => d.serial === clean)) {
      selectedDevice = clean
      S.selectedDevice = clean
      await onDeviceChange()
    }
  }

  async function connectDevice() {
    const api = appApi()
    if (!api || !selectedDevice) {
      toast.warning(translate('core.capture.toast.selectDeviceFirst'))
      return
    }
    deviceBusy = true
    const modeLabel = vpnMode ? translate('core.capture.device.modeVpn') : translate('core.capture.device.modeProxy')
    addLog(
      translate('core.capture.logs.connectingDevice', {
        serial: selectedDevice,
        port,
        mode: modeLabel,
        cert: installCert ? 'on' : 'off',
        guard: installCompanion ? 'on' : 'off',
      }),
      'info'
    )
    try {
      if (api.ConnectDeviceAdvanced) {
        const st = await api.ConnectDeviceAdvanced(selectedDevice, port, installCert, vpnMode, installCompanion)
        if (st) {
          connStatus = st
          deviceConnected = Boolean(st.connected)
          if (st.companion_warning) {
            addLog(translate('core.capture.logs.companionWarning', { msg: st.companion_warning }), 'warn')
          }
        }
      } else {
        await api.ConnectDevice(selectedDevice, port, installCert)
        deviceConnected = true
      }
      addLog(translate('core.capture.logs.deviceConnected', { serial: selectedDevice, mode: modeLabel }), 'success')
      toast.success(translate('core.capture.toast.deviceConnected', { serial: selectedDevice }))
      await Promise.all([refreshConnectionStatus(selectedDevice), scanEnv(), loadCACertInfo()])
    } catch (e) {
      addLog(translate('core.capture.logs.deviceConnectFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.deviceConnectFailed', { err: e }))
    }
    deviceBusy = false
  }

  async function disconnectDevice() {
    const api = appApi()
    if (!api || !selectedDevice) return
    deviceBusy = true
    try {
      await api.DisconnectDevice(selectedDevice)
      deviceConnected = false
      addLog(translate('core.capture.logs.deviceDisconnected', { serial: selectedDevice }), 'info')
      toast.info(translate('core.capture.toast.deviceDisconnected'))
      await refreshConnectionStatus(selectedDevice)
    } catch (e) {
      addLog(translate('core.capture.logs.deviceDisconnectError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.deviceDisconnectFailed', { err: e }))
    }
    deviceBusy = false
  }

  async function installDeviceCert() {
    const api = appApi()
    if (!api?.InstallDeviceCert || !selectedDevice) {
      toast.warning(translate('core.capture.toast.selectDeviceFirst'))
      return
    }
    certBusy = true
    addLog(translate('core.capture.logs.certInstalling', { serial: selectedDevice }), 'info')
    try {
      const res = await api.InstallDeviceCert(selectedDevice)
      lastManualCertPrompt = Boolean(res?.needs_manual)
      await Promise.all([refreshConnectionStatus(selectedDevice), loadCACertInfo()])
      if (res?.needs_manual) {
        addLog(res.message || translate('core.capture.protection.nonRootCertHint'), 'warn')
        toast.info(translate('core.capture.toast.certUserAction'))
      } else {
        const storeLabel = res?.store || 'system'
        addLog(translate('core.capture.logs.certInstalled', { serial: selectedDevice, store: storeLabel }), 'success')
        toast.success(translate('core.capture.toast.certInstalled', { store: storeLabel }))
      }
    } catch (e) {
      addLog(translate('core.capture.logs.certInstallFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.certInstallFailed', { err: e }))
    }
    certBusy = false
  }

  async function installCompanionApk() {
    const api = appApi()
    if (!api?.InstallCompanionAPK || !selectedDevice) {
      toast.warning(translate('core.capture.toast.selectDeviceFirst'))
      return
    }
    guardBusy = true
    addLog(translate('core.capture.logs.guardInstalling', { serial: selectedDevice }), 'info')
    try {
      const st = await api.InstallCompanionAPK(selectedDevice)
      if (st && connStatus) {
        connStatus = { ...connStatus, companion: st }
      }
      await refreshConnectionStatus(selectedDevice)
      addLog(translate('core.capture.logs.guardInstalled', { serial: selectedDevice }), 'success')
      toast.success(translate('core.capture.toast.guardInstalled'))
    } catch (e) {
      addLog(translate('core.capture.logs.guardInstallFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.guardInstallFailed', { err: e }))
    }
    guardBusy = false
  }

  async function scanEnv() {
    const api = appApi()
    if (!api || !selectedDevice || envLoading) return
    envLoading = true
    try {
      const [env, frida] = await Promise.all([
        api.GetDeviceEnv?.(selectedDevice).catch((err) => {
          addLog(translate('core.capture.logs.envScanError', { err }), 'warn')
          return null
        }),
        api.CheckFrida?.(selectedDevice).catch(() => null),
      ])
      if (env) deviceEnv = env
      if (frida) fridaStatus = frida
    } catch (e) {
      addLog(translate('core.capture.logs.envScanError', { err: e }), 'warn')
    }
    envLoading = false
  }

  async function startFridaServer() {
    const api = appApi()
    if (!api?.StartFrida || !selectedDevice) return
    fridaBusy = true
    addLog(translate('core.capture.logs.fridaStarting', { serial: selectedDevice }), 'info')
    try {
      await api.StartFrida(selectedDevice)
      await new Promise((r) => setTimeout(r, 600))
      fridaStatus = await api.CheckFrida?.(selectedDevice).catch(() => fridaStatus)
      addLog(translate('core.capture.logs.fridaStarted'), 'success')
      toast.success(translate('core.capture.toast.fridaStarted'))
    } catch (e) {
      addLog(translate('core.capture.logs.fridaFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.fridaFailed', { err: e }))
    }
    fridaBusy = false
  }

  async function stopFridaServer() {
    const api = appApi()
    if (!api?.StopFridaServer || !selectedDevice) return
    fridaBusy = true
    try {
      await api.StopFridaServer(selectedDevice, '', Number(fridaStatus?.port) || 27042)
      fridaStatus = await api.CheckFrida?.(selectedDevice).catch(() => ({ status: 'not running' }))
      addLog(translate('core.capture.logs.fridaStopped'), 'info')
      toast.info(translate('core.capture.toast.fridaStopped'))
    } catch (e) {
      addLog(translate('core.capture.logs.fridaFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.fridaFailed', { err: e }))
    }
    fridaBusy = false
  }

  function jumpToFridaStudio() {
    handoffToFrida({
      serial: selectedDevice,
      target: selectedApp || '',
    })
  }

  async function connectWifi() {
    const api = appApi()
    if (!api?.ConnectWiFiADB || !wifiAddr.trim()) return
    wifiBusy = true
    addLog(translate('core.capture.logs.wifiConnecting', { addr: wifiAddr.trim() }), 'info')
    try {
      const out = await api.ConnectWiFiADB(wifiAddr.trim())
      addLog(translate('core.capture.logs.wifiConnected', { out: out || 'connected' }), 'success')
      toast.success(out || translate('core.capture.toast.wifiConnected'))
      await refreshDevices()
    } catch (e) {
      addLog(translate('core.capture.logs.wifiFailed', { err: e }), 'error')
      toast.error(translate('core.capture.toast.wifiFailed', { err: e }))
    }
    wifiBusy = false
  }

  async function disconnectWifi() {
    const api = appApi()
    if (!api?.DisconnectWiFiADB || !wifiAddr.trim()) return
    wifiBusy = true
    try {
      const out = await api.DisconnectWiFiADB(wifiAddr.trim())
      addLog(translate('core.capture.logs.wifiDisconnected', { out: out || wifiAddr.trim() }), 'info')
      toast.info(translate('core.capture.toast.wifiDisconnected'))
      await refreshDevices()
    } catch (e) {
      addLog(translate('core.capture.logs.wifiDisconnectError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.deviceDisconnectFailed', { err: e }))
    }
    wifiBusy = false
  }

  async function loadInstalledApps() {
    const api = appApi()
    if (!api?.ListApps || !selectedDevice) return
    appsLoading = true
    try {
      const list = await api.ListApps(selectedDevice)
      apps = list || []
      if (apps.length > 0 && !selectedApp) {
        selectedApp = apps[0].package
      }
      addLog(translate('core.capture.logs.loadedApps', { count: apps.length }), 'info')
    } catch (e) {
      addLog(translate('core.capture.logs.listAppsError', { err: e }), 'warn')
    }
    appsLoading = false
  }

  async function launchSelectedApp() {
    const api = appApi()
    if (!api?.LaunchApp || !selectedDevice || !selectedApp) return
    try {
      await api.LaunchApp(selectedDevice, selectedApp)
      addLog(translate('core.capture.logs.launchedApp', { pkg: selectedApp }), 'success')
      toast.success(translate('core.capture.toast.launchedApp', { pkg: selectedApp }))
    } catch (e) {
      addLog(translate('core.capture.logs.launchAppError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.launchFailed', { err: e }))
    }
  }

  async function inspectSelectedApp() {
    const api = appApi()
    if (!api?.InspectApp || !selectedDevice || !selectedApp) {
      toast.warning(translate('core.capture.toast.selectAppFirst'))
      return
    }
    inspectingApp = true
    try {
      const detail = await api.InspectApp(selectedDevice, selectedApp)
      inspectedApp = detail || null
      if (detail?.native_libs?.length) {
        appInspectSection = 'libs'
      } else if (detail?.activities?.length) {
        appInspectSection = 'activities'
      } else {
        appInspectSection = 'permissions'
      }
      addLog(
        translate('core.capture.logs.inspectedApp', {
          pkg: selectedApp,
          libs: detail?.native_libs?.length || 0,
          acts: detail?.activities?.length || 0,
        }),
        'success'
      )
    } catch (e) {
      addLog(translate('core.capture.logs.inspectAppError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.inspectAppFailed', { err: e }))
    } finally {
      inspectingApp = false
    }
  }

  async function pullSelectedApk() {
    const api = appApi()
    if (!api?.PullAPK || !selectedDevice || !selectedApp) {
      toast.warning(translate('core.capture.toast.selectAppFirst'))
      return
    }
    pullingApk = true
    addLog(translate('core.capture.logs.pullingApk', { pkg: selectedApp }), 'info')
    try {
      const localPath = await api.PullAPK(selectedDevice, selectedApp)
      pulledApkPath = String(localPath || '')
      pulledApkPkg = selectedApp
      addLog(translate('core.capture.logs.pulledApk', { pkg: selectedApp, path: pulledApkPath }), 'success')
      toast.success(translate('core.capture.toast.pulledApk', { pkg: selectedApp }))
    } catch (e) {
      addLog(translate('core.capture.logs.pullApkError', { err: e }), 'error')
      toast.error(translate('core.capture.toast.pullApkFailed', { err: e }))
    } finally {
      pullingApk = false
    }
  }

  function openPulledApkInStaticRE() {
    if (!pulledApkPath) return
    handoffToStaticRE({
      subTab: 'jadx',
      apkPath: pulledApkPath,
      packageName: pulledApkPkg || selectedApp || '',
    })
  }

  async function loadDeviceProcesses() {
    const api = appApi()
    if (!api?.ListProcesses || !selectedDevice) {
      toast.warning(translate('core.capture.toast.selectDeviceFirst'))
      return
    }
    processesLoading = true
    showProcesses = true
    try {
      const procs = await api.ListProcesses(selectedDevice)
      deviceProcesses = Array.isArray(procs) ? procs : []
      addLog(translate('core.capture.logs.loadedProcesses', { count: deviceProcesses.length }), 'info')
    } catch (e) {
      addLog(translate('core.capture.logs.listProcessesError', { err: e }), 'warn')
      toast.error(translate('core.capture.toast.listProcessesFailed', { err: e }))
    } finally {
      processesLoading = false
    }
  }

  function attachProcessInFrida(procName) {
    if (!procName) return
    handoffToFrida({
      serial: selectedDevice,
      target: procName,
      mode: 'attach',
    })
  }

  async function runLogcat() {
    const api = appApi()
    if (!selectedDevice) {
      toast.warning(translate('core.capture.toast.selectDeviceFirst'))
      return
    }
    if (!api?.RunLogcat) {
      logcatError = translate('core.capture.console.logcatApiUnavailable')
      return
    }
    logcatLoading = true
    logcatError = ''
    try {
      const out = await api.RunLogcat(selectedDevice, logcatFilter.trim(), Number(logcatLines) || 200)
      logcatOutput = String(out || '')
    } catch (e) {
      logcatError = String(e?.message || e)
      toast.error(translate('core.capture.toast.logcatFailed', { err: logcatError }))
    } finally {
      logcatLoading = false
    }
  }

  function clearLogcat() {
    logcatOutput = ''
    logcatError = ''
  }

  // ==================== iOS Companion Actions ====================
  async function refreshIosPanel() {
    const api = appApi()
    const hasDevs = typeof api?.ListIOSDevices === 'function'
    const hasProbe = typeof api?.ProbeIOSToolchain === 'function'
    if (!hasDevs && !hasProbe) return
    iosLoading = true
    try {
      const [devs, tc] = await Promise.all([
        hasDevs ? api.ListIOSDevices().catch(() => []) : Promise.resolve([]),
        hasProbe ? api.ProbeIOSToolchain().catch(() => null) : Promise.resolve(null),
      ])
      if (tc) iosToolchain = tc
      const list = Array.isArray(devs) ? devs : []
      iosDevices = list
      if (list.length > 0) {
        if (!selectedIosUdid || !list.some((d) => d.udid === selectedIosUdid)) {
          const preferred = list.find((d) => iosDeviceStateVariant(d) === 'success') || list[0]
          selectedIosUdid = preferred.udid
        }
      } else {
        selectedIosUdid = ''
        iosApps = []
      }
    } finally {
      iosLoading = false
    }
  }

  function selectIosDevice(dev) {
    if (!dev?.udid || dev.udid === selectedIosUdid) return
    selectedIosUdid = dev.udid
    iosApps = []
    iosAppFilter = ''
    iosSyslogOutput = ''
    iosSyslogSource = ''
  }

  async function installIosSimulatorCa() {
    const api = appApi()
    if (!selectedIosDevice?.udid || iosTrustingCa) return
    if (typeof api?.InstallIOSSimulatorCA !== 'function') {
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    iosTrustingCa = true
    try {
      const res = await api.InstallIOSSimulatorCA(selectedIosDevice.udid)
      const msg = res?.message || 'OK'
      if (res?.ok !== false) {
        addLog(translate('mp.capture.ios.trustSimCaOk', { msg }), 'success')
        toast.success(translate('mp.capture.ios.trustSimCaOk', { msg }))
      } else {
        toast.warning(msg)
      }
    } catch (e) {
      const err = maskPathsInText(e?.message || String(e), $privacyConfig)
      addLog(translate('mp.capture.ios.trustSimCaFail', { err }), 'error')
      toast.error(translate('mp.capture.ios.trustSimCaFail', { err }))
    } finally {
      iosTrustingCa = false
    }
  }

  async function exportIosMobileConfig() {
    const api = appApi()
    if (iosGeneratingProfile) return
    if (typeof api?.GenerateIOSMobileConfig !== 'function') {
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    iosGeneratingProfile = true
    try {
      const res = await api.GenerateIOSMobileConfig(iosWifiSSID.trim(), Boolean(iosIncludeProxy))
      if (!res?.content) {
        toast.warning(translate('mp.common.rpcUnavailable'))
        return
      }
      iosLastProfile = res
      const filename = res.filename || 'cap-ios-ca.mobileconfig'
      await saveTextArtifact({
        filename,
        content: res.content,
        mime: 'application/x-apple-aspen-config;charset=utf-8',
        toastLabel: translate('mp.capture.ios.exportProfileOk', { name: filename }),
      })
      addLog(translate('mp.capture.ios.exportProfileOk', { name: filename }), 'success')
    } catch (e) {
      const err = maskPathsInText(e?.message || String(e), $privacyConfig)
      toast.error(translate('mp.capture.ios.exportProfileFail', { err }))
    } finally {
      iosGeneratingProfile = false
    }
  }

  async function loadIosApps() {
    const api = appApi()
    if (!selectedIosDevice?.udid || iosAppsLoading) return
    if (typeof api?.ListIOSApps !== 'function') {
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    iosAppsLoading = true
    try {
      const list = await api.ListIOSApps(selectedIosDevice.udid, Boolean(selectedIosDevice.is_simulator))
      iosApps = Array.isArray(list) ? list : []
    } catch (e) {
      toast.error(maskPathsInText(e?.message || String(e), $privacyConfig))
    } finally {
      iosAppsLoading = false
    }
  }

  async function launchIosSimulatorApp(bundleId) {
    const api = appApi()
    if (!selectedIosDevice?.udid || !bundleId || iosLaunchingBundle) return
    if (typeof api?.LaunchIOSSimulatorApp !== 'function') {
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    iosLaunchingBundle = bundleId
    try {
      await api.LaunchIOSSimulatorApp(selectedIosDevice.udid, bundleId)
      addLog(translate('mp.capture.ios.launchedOk', { bundleId }), 'success')
      toast.success(translate('mp.capture.ios.launchedOk', { bundleId }))
    } catch (e) {
      const err = maskPathsInText(e?.message || String(e), $privacyConfig)
      toast.error(translate('mp.capture.ios.launchFail', { err }))
    } finally {
      iosLaunchingBundle = ''
    }
  }

  function attachIosAppInFrida(bundleId) {
    if (!bundleId) return
    handoffToFrida({
      serial: selectedIosDevice?.is_simulator ? 'local' : (selectedIosDevice?.udid || ''),
      target: bundleId,
      mode: 'attach',
    })
  }

  async function captureIosSyslog() {
    const api = appApi()
    if (!selectedIosDevice?.udid || iosSyslogLoading) return
    if (typeof api?.CaptureIOSSyslog !== 'function') {
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    iosSyslogLoading = true
    try {
      const res = await api.CaptureIOSSyslog(
        selectedIosDevice.udid,
        Boolean(selectedIosDevice.is_simulator),
        iosSyslogFilter.trim(),
        Number(iosSyslogLines) || 200,
      )
      const text = res?.raw || (Array.isArray(res?.lines) ? res.lines.join('\n') : '')
      iosSyslogOutput = String(text || '')
      iosSyslogSource = String(res?.source || '')
      const count = Array.isArray(res?.lines)
        ? res.lines.length
        : (iosSyslogOutput ? iosSyslogOutput.split('\n').length : 0)
      toast.success(translate('mp.capture.ios.syslogCaptured', { count, source: iosSyslogSource || 'syslog' }))
    } catch (e) {
      const err = maskPathsInText(e?.message || String(e), $privacyConfig)
      toast.error(translate('mp.capture.ios.syslogFail', { err }))
    } finally {
      iosSyslogLoading = false
    }
  }

  // ==================== Desktop Capture Actions (macOS / Windows) ====================
  async function initDesktopPanel() {
    await Promise.all([
      loadDesktopSetup(''),
      probeDesktopToolchain(),
      refreshLocalProcesses(),
    ])
  }

  async function loadDesktopSetup(targetPlat = desktopPlatform) {
    const api = appApi()
    if (typeof api?.GetDesktopProxySetup !== 'function') return
    desktopLoading = true
    try {
      const res = await api.GetDesktopProxySetup(targetPlat)
      if (res) {
        desktopSetup = res
        const normPlat = String(res.platform || '').toLowerCase()
        if (!targetPlat) {
          desktopPlatform = normPlat.includes('win') ? 'windows' : 'macos'
        }
        if (Array.isArray(res.commands) && res.commands.length > 0) {
          const validIds = res.commands.map((c, idx) => c.id || `cmd-${idx}`)
          if (!validIds.includes(desktopCmdId)) {
            desktopCmdId = validIds[0]
          }
        } else {
          desktopCmdId = ''
        }
      }
    } catch (e) {
      toast.error(maskPathsInText(e?.message || String(e), $privacyConfig))
    } finally {
      desktopLoading = false
    }
  }

  async function probeDesktopToolchain() {
    const api = appApi()
    if (typeof api?.ProbeDesktopToolchain !== 'function') return
    try {
      const tc = await api.ProbeDesktopToolchain()
      if (tc) desktopToolchain = tc
    } catch (_) {}
  }

  async function handleDesktopPlatformChange(nextPlat) {
    if (nextPlat !== 'macos' && nextPlat !== 'windows') return
    desktopPlatform = nextPlat
    await loadDesktopSetup(nextPlat)
  }

  async function handleToggleMacProxy(enable) {
    const api = appApi()
    if (macProxyBusy) return
    if (typeof api?.ToggleMacOSProxy !== 'function') {
      macProxyToggleRev += 1
      toast.info(translate('mp.common.rpcUnavailable'))
      return
    }
    macProxyBusy = true
    try {
      const service = desktopSetup?.system_proxy_service || ''
      const res = await api.ToggleMacOSProxy(service, Boolean(enable))
      if (res?.ok !== false) {
        const msg = res?.message || (res?.enabled ? 'ON' : 'OFF')
        addLog(translate('mp.capture.desktop.proxyToggledOk', { msg }), 'success')
        toast.success(translate('mp.capture.desktop.proxyToggledOk', { msg }))
        await loadDesktopSetup(desktopPlatform)
      } else {
        macProxyToggleRev += 1
        toast.error(translate('mp.capture.desktop.proxyToggledFail', { err: res?.message || 'Failed' }))
      }
    } catch (e) {
      macProxyToggleRev += 1
      const err = maskPathsInText(e?.message || String(e), $privacyConfig)
      toast.error(translate('mp.capture.desktop.proxyToggledFail', { err }))
    } finally {
      macProxyBusy = false
    }
  }

  async function refreshLocalProcesses() {
    const api = appApi()
    if (localProcsLoading) return
    if (typeof api?.ListLocalProcesses !== 'function') return
    localProcsLoading = true
    try {
      const list = await api.ListLocalProcesses('')
      localProcesses = Array.isArray(list) ? list : []
    } catch (e) {
      toast.error(maskPathsInText(e?.message || String(e), $privacyConfig))
    } finally {
      localProcsLoading = false
    }
  }

  function attachLocalProcessInFrida(proc) {
    if (!proc) return
    handoffToFrida({
      serial: 'local',
      target: proc.pid > 0 ? String(proc.pid) : (proc.name || ''),
      mode: 'attach',
    })
  }

  function parentDirOf(path) {
    const clean = String(path || '').trim()
    const idx = Math.max(clean.lastIndexOf('/'), clean.lastIndexOf('\\'))
    return idx > 0 ? clean.slice(0, idx) : clean
  }

  async function revealPathInSystem(targetPath, preferDir = false) {
    const raw = String(targetPath || '').trim()
    if (!raw) return
    const dest = preferDir ? parentDirOf(raw) : raw
    const fallback = !preferDir && parentDirOf(raw) !== raw ? parentDirOf(raw) : ''
    const res = await revealLocalPath(dest, fallback)
    if (res.ok) {
      toast.info(translate('core.capture.toast.revealedInFinder'))
    }
  }

  async function exportCACertPem() {
    const api = appApi()
    if (!caCertInfo?.path) {
      await loadCACertInfo()
    }
    if (api?.GetCACertPEM) {
      try {
        const pem = await api.GetCACertPEM()
        if (pem) {
          await saveTextArtifact({
            filename: 'cap-ca.crt',
            content: pem,
            mime: 'application/x-pem-file;charset=utf-8',
            toastLabel: translate('core.capture.toast.exportedCaPem'),
          })
          return
        }
      } catch (e) {
        toast.error(translate('core.capture.toast.actionFailed', { err: e?.message || e }))
        return
      }
    }
    if (caCertInfo?.path) {
      await revealPathInSystem(caCertInfo.path, false)
    } else {
      toast.warning(translate('core.capture.protection.caLocalMissing'))
    }
  }

  function handleLiveTlsError(payload) {
    if (!payload) return
    let host = ''
    let errText = ''
    let ts = ''
    if (typeof payload === 'string') {
      const text = payload.trim()
      if (!text) return
      const parts = text.split(/\s+/)
      host = parts[0] || text
      errText = text
    } else if (typeof payload === 'object') {
      host = String(payload.host || payload.Host || '').trim()
      errText = String(payload.error || payload.err || payload.message || '').trim()
      ts = String(payload.timestamp || '').trim()
    }
    if (!host) return

    const idx = tlsErrors.findIndex((item) => item.host === host)
    if (idx >= 0) {
      const updated = {
        ...tlsErrors[idx],
        count: (Number(tlsErrors[idx].count) || 0) + 1,
        last_error: errText || tlsErrors[idx].last_error || '',
        timestamp: ts || tlsErrors[idx].timestamp || '',
      }
      tlsErrors = [...tlsErrors.slice(0, idx), updated, ...tlsErrors.slice(idx + 1)]
    } else {
      tlsErrors = [
        { host, count: 1, last_error: errText, timestamp: ts },
        ...tlsErrors,
      ]
    }
    addLog(
      translate('core.capture.logs.tlsErrorLive', {
        host,
        err: errText ? ` (${errText})` : '',
      }),
      'warn'
    )
  }

  function triggerAIDoctorForTls(host) {
    deviceSubTab = 'physical'
    deepToolsOpen = true
    androidDeepTab = 'doctor'
    const prevSeq = Number($copilotCaptureDoctorTrigger?.seq) || 0
    const nextSeq = Math.max(prevSeq + 1, Date.now())
    copilotCaptureDoctorTrigger.set({
      device_serial: selectedDevice || '',
      auto_fix: true,
      seq: nextSeq,
    })
    addLog(translate('core.capture.logs.tlsDoctorTriggered', { host: host || '' }), 'info')
    tick().then(() => {
      deepToolsWrapEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    })
  }

  function handleTlsHandoffAction(host, e) {
    if (e?.detail?.action?.id === 'tls-inspector' && host) {
      addLog(translate('core.capture.logs.tlsInspectorOpened', { host }), 'info')
    }
  }

  async function clearTlsErrors() {
    const api = appApi()
    if (!api?.ClearTLSErrors) return
    try {
      await api.ClearTLSErrors()
      tlsErrors = []
      toast.info(translate('core.capture.toast.tlsCleared'))
    } catch (e) {
      toast.error(translate('core.capture.toast.actionFailed', { err: e }))
    }
  }

  function clearLogs() {
    logs = []
    S.logs = []
  }

  function copyLogs() {
    const text = filteredLogs
      .map((l) => (typeof l === 'string' ? l : `[${l.time}] [${l.level.toUpperCase()}] ${l.msg}`))
      .join('\n')
    copyTextWithFeedback(text, { label: translate('core.capture.toast.copiedLogs') })
  }

  function subscribeEvents() {
    const rt = window?.runtime
    if (!rt?.EventsOn) return
    const on = (event, fn) => {
      const off = rt.EventsOn(event, fn)
      if (typeof off === 'function') unsubs.push(off)
    }
    on('proxy:started', (ev) => {
      isRunning = true
      isPaused = false
      if (ev?.address) {
        liveAddr = ev.address
        const parsedPort = extractValidPort(ev.address)
        if (parsedPort) port = parsedPort
      }
    })
    on('proxy:stopped', () => {
      isRunning = false
      isPaused = false
      liveAddr = ''
      rate = { ...rate, req_per_sec: 0, byte_per_sec: 0 }
    })
    on('proxy:capture', (ev) => {
      if (typeof ev?.paused === 'boolean') isPaused = ev.paused
    })
    on('proxy:rate', (r) => {
      if (r) rate = r
    })
    on('proxy:error', (ev) => {
      if (ev?.error) addLog(translate('core.capture.logs.proxyError', { err: ev.error }), 'error')
    })
    on('tls:error', (ev) => {
      handleLiveTlsError(ev)
    })
    on('device:status', (st) => {
      if (!st) return
      if (!selectedDevice || !st.serial || st.serial === selectedDevice) {
        connStatus = st
        deviceConnected = Boolean(st.connected)
      }
    })
    on('device:disconnected', (ev) => {
      if (!ev) return
      if (!selectedDevice || !ev.serial || ev.serial === selectedDevice) {
        deviceConnected = false
        if (connStatus) {
          connStatus = {
            ...connStatus,
            connected: false,
            mode: 'none',
            proxy_address: '',
            vpn_active: false,
            adb_state: ev.reason === 'adb_disconnected' ? 'disconnected' : connStatus.adb_state,
          }
        }
      }
      if (ev.reason === 'adb_disconnected') {
        addLog(translate('core.capture.logs.deviceUnplugged', { serial: ev.serial || selectedDevice }), 'warn')
        toast.warning(translate('core.capture.toast.deviceUnplugged'))
      } else if (ev.reason === 'proxy_stopped') {
        addLog(translate('core.capture.logs.deviceProxyStoppedCleanup', { serial: ev.serial || selectedDevice }), 'info')
        toast.info(translate('core.capture.toast.deviceProxyStoppedCleanup'))
      } else if (ev.reason === 'reconnect_cleanup') {
        addLog(translate('core.capture.logs.deviceReconnectCleanup', { serial: ev.serial || selectedDevice }), 'success')
        toast.info(translate('core.capture.toast.deviceReconnectCleanup'))
      }
    })
  }

  onMount(async () => {
    subscribeEvents()
    await Promise.all([syncBackendState(), loadDomainFilter(), loadCACertInfo()])

    if (!S.initialized) {
      S.initialized = true
      refreshDevices(false)
    } else if (selectedDevice) {
      refreshConnectionStatus(selectedDevice)
    }

    pollTimer = setInterval(syncBackendState, 1500)
  })

  onDestroy(() => {
    if (pollTimer) clearInterval(pollTimer)
    for (const off of unsubs) {
      try { off() } catch (_) {}
    }
    unsubs = []
    if (unregisterCmds) unregisterCmds()
  })
</script>

<div class="capture-page">
  <!-- Compact 44px Proxy Control Strip -->
  <section class="proxy-strip cap-card">
    <div class="proxy-strip-left">
      <div class="status-ring" class:live={isRunning && !isPaused} class:paused={isRunning && isPaused}>
        <Icon name="radio" size={14} strokeWidth={2} />
      </div>
      <span class="proxy-strip-title">{$t('core.capture.title')}</span>
      {#if isRunning && isPaused}
        <Badge variant="warning" size="xs" dot>{$t('core.capture.status.paused')}</Badge>
      {:else if isRunning}
        <Badge variant="success" size="xs" dot pulse>{$t('core.capture.status.live')}</Badge>
      {:else}
        <Badge variant="neutral" size="xs" dot>{$t('core.capture.status.stopped')}</Badge>
      {/if}
      {#if hostIP && hostIP !== 'auto'}
        <span class="host-hint mono">{$t('core.capture.lanHint', { ip: hostIP })}</span>
      {/if}
    </div>

    <div class="proxy-strip-controls">
      <div class="addr-field">
        <span class="addr-prefix">
          <Icon name="globe" size={12} />
        </span>
        <input
          type="text"
          class="addr-input mono"
          bind:value={proxyAddr}
          on:input={handleProxyAddrInput}
          disabled={isRunning}
          placeholder="0.0.0.0:8080"
          aria-label={$t('core.capture.addrAria')}
        />
        <button
          class="addr-copy-btn"
          type="button"
          title={$t('core.capture.copyAddrTitle')}
          on:click={copyProxyAddress}
        >
          <Icon name="copy" size={12} />
        </button>
      </div>

      <Button
        variant={isRunning ? 'danger' : 'primary'}
        size="sm"
        icon={isRunning ? 'square' : 'play'}
        loading={proxyBusy}
        on:click={toggleProxy}
      >
        {isRunning ? $t('core.capture.stopProxy') : $t('core.capture.startProxy')}
      </Button>

      {#if isRunning}
        <Button
          variant={isPaused ? 'success' : 'secondary'}
          size="sm"
          icon={isPaused ? 'play' : 'pause'}
          title={isPaused ? $t('core.capture.resumeTitle') : $t('core.capture.pauseTitle')}
          on:click={togglePause}
        >
          {isPaused ? $t('core.capture.resumeCapture') : $t('core.capture.pauseCapture')}
        </Button>
      {/if}
    </div>
  </section>

  <!-- Compact 32px Live Telemetry Strip -->
  <div class="capture-metrics">
    <MetricStrip compact items={metricItems} />
  </div>


  <!-- Live TLS Pinning Alerts (auto-hidden when 0 alerts so the screen stays calm) -->
  {#if tlsErrors.length > 0}
    <section class="cap-card tls-live-card" bind:this={tlsAlertsEl}>
      <div class="tls-live-head">
        <div class="tls-live-left">
          <Icon name="alert-triangle" size={14} />
          <span class="tls-live-title">{$t('core.capture.guide.tlsLiveTitle')}</span>
          <Badge variant="warning" size="xs" dot pulse mono>{tlsErrors.length}</Badge>
          <span class="tls-live-sub truncate">{$t('core.capture.console.tlsBanner')}</span>
        </div>
        <Button variant="ghost" size="xs" icon="trash" on:click={clearTlsErrors}>
          {$t('core.capture.console.clearAlerts')}
        </Button>
      </div>
      <div class="tls-live-list">
        {#each tlsErrors as item (item.host)}
          <div class="tls-row">
            <div class="tls-row-main">
              <div class="tls-row-top">
                <span class="mono truncate fw-600">{item.host}</span>
                <Badge variant="danger" size="xs" mono>{$t('core.capture.console.tlsFailures', { count: item.count })}</Badge>
              </div>
              {#if item.last_error}
                <div class="tls-err-sub mono truncate" title={item.last_error}>{item.last_error}</div>
              {/if}
            </div>
            <div class="tls-row-actions">
              <REHandoffBar
                maxVisible={3}
                size="xs"
                actions={buildTlsHandoffActions(item.host, $t, selectedDevice, selectedApp || $activeRECase?.package_name || '')}
                on:action={(e) => handleTlsHandoffAction(item.host, e)}
              />
            </div>
          </div>
        {/each}
      </div>
    </section>
  {/if}

  <!-- Platform Selector Bar (Android | iOS | Desktop) + Level 2 Deep Tools Toggle -->
  <div class="platform-bar">
    <div class="platform-tabs-wrap">
      <SegmentedTabs
        variant="segmented"
        size="sm"
        bind:active={deviceSubTab}
        items={deviceSubTabItems}
        ariaLabel={$t('core.capture.device.workbenchTitle')}
      />
    </div>
    <div class="platform-bar-right">
      <Button
        variant={deepToolsOpen ? 'subtle' : 'secondary'}
        size="xs"
        icon="sliders"
        iconRight={deepToolsOpen ? 'chevron-up' : 'chevron-down'}
        active={deepToolsOpen}
        on:click={() => (deepToolsOpen = !deepToolsOpen)}
      >
        <span>{$t('ia.progressive.deepTools')}</span>
        {#if deviceSubTab === 'physical' && hasProtectionWarning}
          <span class="deep-warn-dot" aria-hidden="true"></span>
        {/if}
      </Button>
    </div>
  </div>

  <!-- Main Workspace Grid: Focused 3-Step Connect Card (Left) + Calm Console or Deep Tools Drawer (Right) -->
  <div class="workspace-grid">
    <!-- Level 1 Primary Column: ONE Focused 3-Step Connect Card for Selected Platform -->
    <div class="device-column">
      {#if deviceSubTab === 'ios'}
        <section class="cap-card connect-card">
          <div class="section-head">
            <div class="mp-head-left">
              <Icon name="layers" size={14} />
              <span class="section-title-text">{$t('mp.capture.ios.title')}</span>
              <Badge variant={iosStepsDone === 3 ? 'success' : 'neutral'} size="xs" mono>
                {iosStepsDone === 3 ? $t('ui.setupReady') : `${iosStepsDone}/3`}
              </Badge>
            </div>
            <div class="section-head-actions">
              <Button variant="ghost" size="xs" icon="refresh" loading={iosLoading} on:click={refreshIosPanel}>
                {$t('mp.capture.ios.scanBtn')}
              </Button>
            </div>
          </div>

          <div class="guide-steps">
            <!-- Step 1: Proxy Active -->
            <div class="guide-step" class:done={isRunning}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={isRunning}>
                    {#if isRunning}<Icon name="check" size={11} strokeWidth={2.4} />{:else}1{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step1')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step1Title')}</span>
                </div>
                <div class="guide-step-right">
                  {#if isRunning}
                    <Badge variant="success" size="xs" dot>{$t('core.capture.status.live')}</Badge>
                    <Button variant="ghost" size="xs" icon="copy" on:click={copyProxyAddress}>
                      {$t('ui.copy')}
                    </Button>
                  {:else}
                    <Button variant="primary" size="xs" icon="play" loading={proxyBusy} on:click={toggleProxy}>
                      {$t('core.capture.startProxy')}
                    </Button>
                  {/if}
                </div>
              </div>
              <p class="guide-step-desc mono">
                {isRunning
                  ? $t('core.capture.guide.step1RunningDesc', { addr: effectiveProxyEndpoint })
                  : $t('core.capture.guide.step1StoppedDesc')}
              </p>
            </div>

            <!-- Step 2: Trust CA & Device Profile -->
            <div class="guide-step" class:done={iosStep2Done}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={iosStep2Done}>
                    {#if iosStep2Done}<Icon name="check" size={11} strokeWidth={2.4} />{:else}2{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step2')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step2IosTitle')}</span>
                </div>
                <Badge variant={iosDevices.length > 0 ? 'accent' : 'neutral'} size="xs" mono>{iosDevices.length}</Badge>
              </div>

              {#if iosDevices.length === 0}
                <EmptyState
                  icon="smartphone"
                  title={$t('mp.capture.ios.noDevicesTitle')}
                  description={$t('mp.capture.ios.noDevicesDesc')}
                  compact
                >
                  <Button variant="secondary" size="xs" icon="refresh" loading={iosLoading} on:click={refreshIosPanel}>
                    {$t('mp.capture.ios.scanBtn')}
                  </Button>
                </EmptyState>
              {:else}
                <div class="mp-dev-list">
                  {#each iosDevices as dev (dev.udid)}
                    <button
                      type="button"
                      class="mp-dev-row"
                      class:active={selectedIosUdid === dev.udid}
                      on:click={() => selectIosDevice(dev)}
                    >
                      <div class="mp-dev-main">
                        <div class="mp-dev-top">
                          <span class="mp-dev-name truncate">{dev.name || dev.product_type || dev.udid}</span>
                          <Badge variant={dev.is_simulator ? 'purple' : 'info'} size="xs">
                            {dev.is_simulator ? $t('mp.capture.ios.simulatorBadge') : (dev.connection || $t('mp.capture.ios.usbBadge'))}
                          </Badge>
                          <Badge variant={iosDeviceStateVariant(dev)} size="xs" dot>
                            {dev.state || $t('mp.common.unknown')}
                          </Badge>
                        </div>
                        <div class="mp-dev-sub mono truncate">
                          <span>{dev.ios_version ? `iOS ${dev.ios_version}` : (dev.kind || 'iOS')}</span>
                          {#if dev.arch}<span>· {dev.arch}</span>{/if}
                          <span title={dev.udid}>· {dev.udid.length > 16 ? `${dev.udid.slice(0, 12)}…` : dev.udid}</span>
                        </div>
                      </div>
                    </button>
                  {/each}
                </div>
              {/if}

              {#if selectedIosDevice?.is_simulator}
                <div class="prot-block">
                  <div class="prot-row">
                    <div class="prot-head-left">
                      <Icon name="shield-check" size={13} />
                      <span class="prot-name">{$t('mp.capture.ios.trustSimCaBtn')}</span>
                    </div>
                    <Button
                      variant="primary"
                      size="xs"
                      icon="shield-check"
                      disabled={!isSelectedIosBootedSim}
                      loading={iosTrustingCa}
                      on:click={installIosSimulatorCa}
                    >
                      {$t('mp.capture.ios.trustSimCaBtn')}
                    </Button>
                  </div>
                  <p class="prot-desc">
                    {isSelectedIosBootedSim ? $t('mp.capture.ios.trustSimCaHint') : $t('mp.capture.ios.simNotBootedHint')}
                  </p>
                </div>
              {/if}

              <div class="prot-block">
                <div class="prot-row">
                  <div class="prot-head-left">
                    <Icon name="download" size={13} />
                    <span class="prot-name">{$t('mp.capture.ios.mobileConfigTitle')}</span>
                  </div>
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="download"
                    loading={iosGeneratingProfile}
                    on:click={exportIosMobileConfig}
                  >
                    {$t('mp.capture.ios.exportProfileBtn')}
                  </Button>
                </div>
                <p class="prot-desc">{$t('mp.capture.ios.mobileConfigDesc')}</p>
                <div class="mp-inline-form">
                  <input
                    type="text"
                    class="cap-input mono flex-1"
                    bind:value={iosWifiSSID}
                    placeholder={$t('mp.capture.ios.wifiSsidPlaceholder')}
                    aria-label={$t('mp.capture.ios.wifiSsidLabel')}
                  />
                  <ToggleSwitch
                    size="xs"
                    bind:checked={iosIncludeProxy}
                    label={$t('mp.capture.ios.includeWifiProxy')}
                  />
                </div>
                {#if iosLastProfile}
                  <div class="prot-meta mono truncate">
                    {$t('mp.capture.ios.profileMeta', {
                      subject: iosLastProfile.ca_subject || 'cap CA',
                      sha: iosLastProfile.sha256 ? `${iosLastProfile.sha256.slice(0, 16)}…` : '—',
                    })}
                  </div>
                {/if}
              </div>
            </div>

            <!-- Step 3: Launch & Verify Traffic -->
            <div class="guide-step" class:done={totalFlows > 0}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={totalFlows > 0}>
                    {#if totalFlows > 0}<Icon name="check" size={11} strokeWidth={2.4} />{:else}3{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step3')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step3Title')}</span>
                </div>
                {#if totalFlows > 0}
                  <Badge variant="success" size="xs" mono>{formatCount(totalFlows)}</Badge>
                {/if}
              </div>
              <p class="guide-step-desc">
                {totalFlows > 0
                  ? $t('core.capture.guide.step3LiveDesc', { flows: formatCount(totalFlows), hosts: activeHosts })
                  : $t('core.capture.guide.step3IosDesc')}
              </p>
              <div class="step-action-row">
                <Button
                  variant="secondary"
                  size="xs"
                  icon="box"
                  on:click={() => {
                    openDeepTool('ios', 'apps')
                    if (selectedIosDevice && iosApps.length === 0) void loadIosApps()
                  }}
                >
                  {$t('core.capture.guide.deepTabs.iosApps')}
                </Button>
                <Button variant="primary" size="xs" icon="arrow-right" on:click={() => navigate('flows')}>
                  {$t('core.capture.guide.openTraffic')}
                </Button>
              </div>
            </div>
          </div>

          <div class="connect-deep-footer">
            <span class="deep-footer-label">{$t('ia.progressive.deepTools')}:</span>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('ios', 'apps')}>
              <Icon name="box" size={11} />
              <span>{$t('core.capture.guide.deepTabs.iosApps')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('ios', 'syslog')}>
              <Icon name="file-text" size={11} />
              <span>{$t('core.capture.guide.deepTabs.iosSyslog')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('ios', 'toolchain')}>
              <Icon name="shield-check" size={11} />
              <span>{$t('core.capture.guide.deepTabs.iosToolchain')}</span>
            </button>
          </div>
        </section>

      {:else if deviceSubTab === 'desktop'}
        <section class="cap-card connect-card">
          <div class="section-head">
            <div class="mp-head-left">
              <Icon name="terminal" size={14} />
              <span class="section-title-text">{$t('mp.capture.desktop.title')}</span>
              <Badge variant={desktopStepsDone === 3 ? 'success' : 'neutral'} size="xs" mono>
                {desktopStepsDone === 3 ? $t('ui.setupReady') : `${desktopStepsDone}/3`}
              </Badge>
            </div>
            <div class="section-head-actions">
              <Button
                variant="ghost"
                size="xs"
                icon="refresh"
                iconOnly
                loading={desktopLoading}
                title={$t('mp.common.refresh')}
                on:click={() => loadDesktopSetup(desktopPlatform)}
              />
            </div>
          </div>

          <div class="guide-steps">
            <!-- Step 1: Proxy Active -->
            <div class="guide-step" class:done={isRunning}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={isRunning}>
                    {#if isRunning}<Icon name="check" size={11} strokeWidth={2.4} />{:else}1{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step1')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step1Title')}</span>
                </div>
                <div class="guide-step-right">
                  {#if isRunning}
                    <Badge variant="success" size="xs" dot>{$t('core.capture.status.live')}</Badge>
                    <Button variant="ghost" size="xs" icon="copy" on:click={copyProxyAddress}>
                      {$t('ui.copy')}
                    </Button>
                  {:else}
                    <Button variant="primary" size="xs" icon="play" loading={proxyBusy} on:click={toggleProxy}>
                      {$t('core.capture.startProxy')}
                    </Button>
                  {/if}
                </div>
              </div>
              <p class="guide-step-desc mono">
                {isRunning
                  ? $t('core.capture.guide.step1RunningDesc', { addr: effectiveProxyEndpoint })
                  : $t('core.capture.guide.step1StoppedDesc')}
              </p>
            </div>

            <!-- Step 2: Trust CA & Configure System / Electron Proxy -->
            <div class="guide-step" class:done={desktopStep2Done}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={desktopStep2Done}>
                    {#if desktopStep2Done}<Icon name="check" size={11} strokeWidth={2.4} />{:else}2{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step2')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step2DesktopTitle')}</span>
                </div>
                <Button variant="ghost" size="xs" icon="download" on:click={exportCACertPem}>
                  {$t('core.capture.protection.exportPemBtn')}
                </Button>
              </div>

              <div class="mp-plat-bar">
                <SegmentedTabs
                  variant="segmented"
                  size="xs"
                  active={desktopPlatform}
                  items={desktopPlatformTabItems}
                  ariaLabel={$t('mp.capture.desktop.title')}
                  on:change={(e) => handleDesktopPlatformChange(e.detail.id)}
                />
                {#if desktopPlatform === 'macos' && isMacHostPlatform}
                  {#key macProxyToggleRev}
                    <ToggleSwitch
                      size="xs"
                      checked={Boolean(desktopSetup?.system_proxy_enabled)}
                      disabled={macProxyBusy}
                      label={$t('mp.capture.desktop.toggleMacProxy')}
                      on:change={(e) => handleToggleMacProxy(e.detail.checked)}
                    />
                  {/key}
                {/if}
              </div>

              <MetricStrip compact dense items={desktopMetricItems} />

              <div class="prot-block">
                <div class="prot-row">
                  <span class="prot-name">{$t('mp.capture.desktop.commandsTitle')}</span>
                  {#if desktopSetup?.proxy_addr}
                    <Badge variant="neutral" size="xs" mono>{desktopSetup.proxy_addr}</Badge>
                  {/if}
                </div>

                {#if desktopCommandItems.length > 0 && activeDesktopCmd}
                  {#if desktopCommandItems.length > 1}
                    <SegmentedTabs
                      variant="pill"
                      size="xs"
                      wrap
                      bind:active={desktopCmdId}
                      items={desktopCommandItems}
                      ariaLabel={$t('mp.capture.desktop.commandsTitle')}
                    />
                  {/if}
                  {#if activeDesktopCmd.description}
                    <p class="prot-desc">{activeDesktopCmd.description}</p>
                  {/if}
                  <CodePayloadViewer
                    content={activeDesktopCmd.command || ''}
                    language={activeDesktopCmd.shell || 'bash'}
                    tone="terminal"
                    privacyMask
                    compact
                    maxHeight="132px"
                  />
                {:else}
                  <div class="mp-empty-hint">{$t('mp.capture.desktop.noCommands')}</div>
                {/if}
              </div>
            </div>

            <!-- Step 3: Launch & Verify Traffic -->
            <div class="guide-step" class:done={totalFlows > 0}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={totalFlows > 0}>
                    {#if totalFlows > 0}<Icon name="check" size={11} strokeWidth={2.4} />{:else}3{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step3')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step3Title')}</span>
                </div>
                {#if totalFlows > 0}
                  <Badge variant="success" size="xs" mono>{formatCount(totalFlows)}</Badge>
                {/if}
              </div>
              <p class="guide-step-desc">
                {totalFlows > 0
                  ? $t('core.capture.guide.step3LiveDesc', { flows: formatCount(totalFlows), hosts: activeHosts })
                  : $t('core.capture.guide.step3DesktopDesc')}
              </p>
              <div class="step-action-row">
                <Button variant="secondary" size="xs" icon="list" on:click={() => openDeepTool('desktop', 'processes')}>
                  {$t('core.capture.guide.deepTabs.localProcs')}
                </Button>
                <Button variant="primary" size="xs" icon="arrow-right" on:click={() => navigate('flows')}>
                  {$t('core.capture.guide.openTraffic')}
                </Button>
              </div>
            </div>
          </div>

          <div class="connect-deep-footer">
            <span class="deep-footer-label">{$t('ia.progressive.deepTools')}:</span>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('desktop', 'processes')}>
              <Icon name="list" size={11} />
              <span>{$t('core.capture.guide.deepTabs.localProcs')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('desktop', 'toolchain')}>
              <Icon name="cpu" size={11} />
              <span>{$t('core.capture.guide.deepTabs.desktopToolchain')}</span>
            </button>
          </div>
        </section>

      {:else}
        <!-- Android Focused 3-Step Connect Card -->
        <section class="cap-card connect-card" class:card-ready={androidStepsDone === 3}>
          <div class="section-head">
            <div class="mp-head-left">
              <Icon name={androidStepsDone === 3 ? 'check-circle' : 'smartphone'} size={14} />
              <span class="section-title-text">{$t('core.capture.device.workbenchTitle')}</span>
              <Badge variant={androidStepsDone === 3 ? 'success' : proxyMismatch ? 'warning' : 'neutral'} size="xs" mono>
                {androidStepsDone === 3 ? $t('ui.setupReady') : `${androidStepsDone}/3`}
              </Badge>
            </div>
            <div class="section-head-actions">
              <Button
                variant="ghost"
                size="xs"
                icon="refresh"
                loading={deviceBusy}
                on:click={() => refreshDevices(true)}
              >
                {$t('core.capture.device.scan')}
              </Button>
            </div>
          </div>

          <div class="guide-steps">
            <!-- Step 1: Proxy Active -->
            <div class="guide-step" class:done={androidStep1Done}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={androidStep1Done}>
                    {#if androidStep1Done}<Icon name="check" size={11} strokeWidth={2.4} />{:else}1{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step1')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step1Title')}</span>
                </div>
                <div class="guide-step-right">
                  {#if isRunning}
                    <Badge variant="success" size="xs" dot>{$t('core.capture.status.live')}</Badge>
                    <Button variant="ghost" size="xs" icon="copy" on:click={copyProxyAddress}>
                      {$t('ui.copy')}
                    </Button>
                  {:else}
                    <Button variant="primary" size="xs" icon="play" loading={proxyBusy} on:click={toggleProxy}>
                      {$t('core.capture.startProxy')}
                    </Button>
                  {/if}
                </div>
              </div>
              <p class="guide-step-desc mono">
                {isRunning
                  ? $t('core.capture.guide.step1RunningDesc', { addr: effectiveProxyEndpoint })
                  : $t('core.capture.guide.step1StoppedDesc')}
              </p>
            </div>

            <!-- Step 2: Trust CA & Connect Android Target -->
            <div class="guide-step" class:done={androidStep2Done} class:warn={proxyMismatch || hasProtectionWarning}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={androidStep2Done} class:warn={proxyMismatch}>
                    {#if proxyMismatch}
                      <Icon name="alert-triangle" size={11} strokeWidth={2.2} />
                    {:else if androidStep2Done}
                      <Icon name="check" size={11} strokeWidth={2.4} />
                    {:else}
                      2
                    {/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step2')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step2Title')}</span>
                </div>
                <div class="guide-step-badges">
                  <Badge variant={certStoreVariant} size="xs" dot>{certStoreLabel}</Badge>
                  {#if companionWatchdog}
                    <Badge variant="success" size="xs" dot pulse>{$t('core.capture.device.stepGuardActive')}</Badge>
                  {/if}
                </div>
              </div>

              <div class="field-row">
                <label class="field-label" for="device-select">{$t('core.capture.device.targetDevice')}</label>
                <div class="select-wrap">
                  <select
                    id="device-select"
                    class="cap-select device-select mono"
                    bind:value={selectedDevice}
                    on:change={onDeviceChange}
                    disabled={deviceBusy}
                  >
                    {#if devices.length === 0}
                      <option value="">{$t('core.capture.device.noDevicesOpt')}</option>
                    {/if}
                    {#each devices as d}
                      <option value={d.serial}>{d.serial} ({d.state})</option>
                    {/each}
                  </select>
                </div>
              </div>

              <div class="mode-port-row">
                <div class="mode-col">
                  <span class="field-label">{$t('core.capture.device.captureMode')}</span>
                  <SegmentedTabs
                    variant="segmented"
                    size="xs"
                    active={captureModeId}
                    items={captureModeTabItems}
                    ariaLabel={$t('core.capture.device.captureMode')}
                    on:change={(e) => (vpnMode = e.detail.id === 'vpn')}
                  />
                </div>

                <label class="port-col">
                  <span class="field-label">{$t('core.capture.device.proxyPort')}</span>
                  <input
                    type="text"
                    class="cap-input port-input mono tabular-nums"
                    bind:value={port}
                    on:input={handlePortInput}
                    disabled={deviceBusy}
                  />
                </label>
              </div>

              <div class="toggles-stack">
                <ToggleSwitch
                  size="xs"
                  bind:checked={installCert}
                  disabled={deviceBusy}
                  label={$t('core.capture.device.installCertOpt')}
                />
                <ToggleSwitch
                  size="xs"
                  bind:checked={installCompanion}
                  disabled={deviceBusy}
                  label={$t('core.capture.device.installCompanionOpt')}
                  description={$t('core.capture.device.companionHint')}
                />
              </div>

              {#if proxyMismatch}
                <div class="prot-banner warn">
                  <Icon name="alert-triangle" size={14} />
                  <span>
                    {$t('core.capture.device.proxyMismatch', {
                      actual: connStatus?.proxy_address || '—',
                      expected: connStatus?.expected_proxy || displayAddr,
                    })}
                  </span>
                </div>
              {:else if certNeedsReboot}
                <div class="prot-banner warn">
                  <Icon name="alert-triangle" size={13} />
                  <span>{$t('core.capture.protection.certNeedsReboot')}</span>
                </div>
              {/if}

              <div class="action-row">
                <Button
                  variant="primary"
                  size="sm"
                  icon="link"
                  disabled={!selectedDevice}
                  loading={deviceBusy}
                  fullWidth
                  on:click={connectDevice}
                >
                  {$t('core.capture.device.routeDevice')}
                </Button>
                {#if selectedDevice && !certInstalled}
                  <Button
                    variant="secondary"
                    size="sm"
                    icon="shield-check"
                    loading={certBusy}
                    on:click={installDeviceCert}
                  >
                    {$t('core.capture.protection.installCertBtn')}
                  </Button>
                {/if}
                <Button
                  variant="secondary"
                  size="sm"
                  icon="x-circle"
                  disabled={!selectedDevice || deviceBusy}
                  on:click={disconnectDevice}
                >
                  {$t('core.capture.device.teardown')}
                </Button>
              </div>

              <div class="utility-toggles">
                <button
                  class="util-toggle"
                  class:open={showWifiPanel}
                  type="button"
                  on:click={() => (showWifiPanel = !showWifiPanel)}
                >
                  <Icon name="wifi" size={13} />
                  <span>{$t('core.capture.device.wifiAdb')}</span>
                  <Icon name={showWifiPanel ? 'chevron-up' : 'chevron-down'} size={12} />
                </button>
                <button
                  class="util-toggle"
                  class:open={showDomainFilter}
                  type="button"
                  on:click={() => (showDomainFilter = !showDomainFilter)}
                >
                  <Icon name="filter" size={13} />
                  <span>{$t('core.capture.device.scopeFilter')}</span>
                  <Icon name={showDomainFilter ? 'chevron-up' : 'chevron-down'} size={12} />
                </button>
              </div>

              {#if showWifiPanel}
                <div class="sub-panel">
                  <div class="sub-row">
                    <input
                      type="text"
                      class="cap-input mono flex-1"
                      bind:value={wifiAddr}
                      placeholder="192.168.1.50:5555"
                      on:keydown={(e) => e.key === 'Enter' && connectWifi()}
                    />
                    <Button variant="secondary" size="xs" loading={wifiBusy} on:click={connectWifi}>
                      {$t('core.capture.device.wifiConnect')}
                    </Button>
                    <Button variant="ghost" size="xs" disabled={wifiBusy} on:click={disconnectWifi}>
                      {$t('core.capture.device.wifiDrop')}
                    </Button>
                  </div>
                </div>
              {/if}

              {#if showDomainFilter}
                <div class="sub-panel scope-panel">
                  <div class="scope-field">
                    <label class="scope-label" for="wl-input">{$t('core.capture.device.allowlistLabel')}</label>
                    <input
                      id="wl-input"
                      type="text"
                      class="cap-input mono"
                      bind:value={whitelistText}
                      placeholder="api.example.com, *.target.io"
                    />
                  </div>
                  <div class="scope-field">
                    <label class="scope-label" for="bl-input">{$t('core.capture.device.blocklistLabel')}</label>
                    <input
                      id="bl-input"
                      type="text"
                      class="cap-input mono"
                      bind:value={blacklistText}
                      placeholder="googleapis.com, crashlytics.com"
                    />
                  </div>
                  <div class="scope-actions">
                    <Button variant="primary" size="xs" icon="check" loading={filterSaving} on:click={saveDomainFilter}>
                      {$t('core.capture.device.applyScope')}
                    </Button>
                  </div>
                </div>
              {/if}
            </div>

            <!-- Step 3: Launch & Verify Traffic -->
            <div class="guide-step" class:done={androidStep3Done}>
              <div class="guide-step-head">
                <div class="guide-step-title-wrap">
                  <span class="step-num mono" class:done={androidStep3Done}>
                    {#if androidStep3Done}<Icon name="check" size={11} strokeWidth={2.4} />{:else}3{/if}
                  </span>
                  <span class="guide-step-kicker">{$t('ia.progressive.step3')}</span>
                  <span class="guide-step-title">{$t('core.capture.guide.step3Title')}</span>
                </div>
                {#if totalFlows > 0}
                  <Badge variant="success" size="xs" mono>{formatCount(totalFlows)}</Badge>
                {/if}
              </div>
              <p class="guide-step-desc">
                {totalFlows > 0
                  ? $t('core.capture.guide.step3LiveDesc', { flows: formatCount(totalFlows), hosts: activeHosts })
                  : $t('core.capture.guide.step3IdleDesc')}
              </p>
              <div class="app-launcher-row">
                <Button variant="secondary" size="xs" icon="box" disabled={!selectedDevice} loading={appsLoading} on:click={loadInstalledApps}>
                  {apps.length > 0 ? $t('core.capture.profile.appsCount', { count: apps.length }) : $t('core.capture.profile.loadApps')}
                </Button>
                {#if apps.length > 0}
                  <select class="cap-select cap-select-sm app-select mono" bind:value={selectedApp}>
                    {#each apps as a}
                      <option value={a.package}>{a.package}</option>
                    {/each}
                  </select>
                  <Button variant="secondary" size="xs" icon="play" on:click={launchSelectedApp}>
                    {$t('core.capture.profile.launch')}
                  </Button>
                {/if}
                <Button variant="primary" size="xs" icon="arrow-right" on:click={() => navigate('flows')}>
                  {$t('core.capture.guide.openTraffic')}
                </Button>
              </div>
            </div>
          </div>

          <div class="connect-deep-footer">
            <span class="deep-footer-label">{$t('ia.progressive.deepTools')}:</span>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('physical', 'avd')}>
              <Icon name="cpu" size={11} />
              <span>{$t('core.capture.guide.deepTabs.avd')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('physical', 'inspector')}>
              <Icon name="eye" size={11} />
              <span>{$t('core.capture.guide.deepTabs.inspector')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('physical', 'logcat')}>
              <Icon name="file-text" size={11} />
              <span>{$t('core.capture.guide.deepTabs.logcat')}</span>
            </button>
            <button type="button" class="deep-link-chip" class:has-warn={hasProtectionWarning} on:click={() => openDeepTool('physical', 'protection')}>
              <Icon name="shield-check" size={11} />
              <span>{$t('core.capture.guide.deepTabs.protection')}</span>
            </button>
            <button type="button" class="deep-link-chip" on:click={() => openDeepTool('physical', 'doctor')}>
              <Icon name="sparkles" size={11} />
              <span>{$t('core.capture.guide.deepTabs.doctor')}</span>
            </button>
          </div>
        </section>
      {/if}
    </div>

    <!-- Secondary Column: Calm Live Console (Default) OR Structured Deep Tools CollapsibleDrawer (Level 2) -->
    <div class="secondary-column" bind:this={deepToolsWrapEl}>
      {#if deepToolsOpen}
        <div class="deep-tools-drawer-wrap">
          <CollapsibleDrawer
            bind:open={deepToolsOpen}
            title={$t('ia.progressive.deepTools')}
            subtitle={$t('core.capture.guide.deepToolsSubtitle')}
            icon="sliders"
            compact
          >
            <div slot="headerActions" class="deep-drawer-head-actions">
              <Button variant="ghost" size="xs" icon="terminal" on:click={() => (deepToolsOpen = false)}>
                {$t('core.capture.console.activityLog')}
              </Button>
            </div>

            <div class="deep-tools-inner">
              <div class="deep-tabs-strip">
                <SegmentedTabs
                  variant="underline"
                  size="xs"
                  active={activeDeepTab}
                  items={activeDeepTabItems}
                  ariaLabel={$t('ia.progressive.deepTools')}
                  on:change={(e) => handleDeepTabChange(e.detail.id)}
                />
              </div>

              <div class="deep-panel-body">
                {#if deviceSubTab === 'ios'}
                  {#if iosDeepTab === 'apps'}
                    {#if !selectedIosDevice}
                      <EmptyState
                        icon="smartphone"
                        title={$t('mp.capture.ios.appsTitle')}
                        description={$t('core.capture.guide.selectIosFirst')}
                        compact
                      />
                    {:else}
                      <div class="deep-panel-scroll">
                        <div class="deep-sub-head">
                          <span class="deep-sub-title">
                            {iosApps.length > 0 ? $t('mp.capture.ios.appsCount', { count: iosApps.length }) : $t('mp.capture.ios.appsTitle')}
                          </span>
                          <Button variant="secondary" size="xs" icon="refresh" loading={iosAppsLoading} on:click={loadIosApps}>
                            {$t('mp.capture.ios.loadAppsBtn')}
                          </Button>
                        </div>
                        {#if iosApps.length > 0}
                          <SearchInput size="xs" bind:value={iosAppFilter} placeholder={$t('mp.capture.ios.appFilterPlaceholder')} />
                          <div class="mp-list-scroll deep-list-tall">
                            {#each filteredIosApps.slice(0, 120) as appItem (appItem.bundle_id)}
                              <div class="mp-app-row">
                                <div class="mp-app-info">
                                  <div class="mp-app-name-row">
                                    <span class="mp-app-name truncate">{appItem.name || appItem.bundle_id}</span>
                                    {#if appItem.version}
                                      <Badge variant="neutral" size="xs" mono>v{appItem.version}</Badge>
                                    {/if}
                                    <Badge variant={appItem.is_system ? 'neutral' : 'info'} size="xs">
                                      {appItem.is_system ? $t('mp.capture.ios.systemApp') : $t('mp.capture.ios.userApp')}
                                    </Badge>
                                  </div>
                                  <div class="mp-app-bid mono truncate" title={appItem.bundle_id}>{appItem.bundle_id}</div>
                                </div>
                                <div class="mp-row-btns">
                                  {#if selectedIosDevice.is_simulator}
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      icon="play"
                                      loading={iosLaunchingBundle === appItem.bundle_id}
                                      title={$t('mp.capture.ios.launchBtn')}
                                      on:click={() => launchIosSimulatorApp(appItem.bundle_id)}
                                    >
                                      {$t('mp.capture.ios.launchBtn')}
                                    </Button>
                                  {/if}
                                  <Button
                                    variant="subtle"
                                    size="xs"
                                    icon="zap"
                                    title={$t('mp.capture.ios.attachFridaTitle')}
                                    on:click={() => attachIosAppInFrida(appItem.bundle_id)}
                                  >
                                    {$t('mp.capture.ios.attachFridaBtn')}
                                  </Button>
                                </div>
                              </div>
                            {/each}
                          </div>
                        {:else}
                          <div class="mp-empty-hint">{$t('mp.capture.ios.appsEmpty')}</div>
                        {/if}
                      </div>
                    {/if}
                  {:else if iosDeepTab === 'syslog'}
                    {#if !selectedIosDevice}
                      <EmptyState
                        icon="file-text"
                        title={$t('mp.capture.ios.syslogTitle')}
                        description={$t('core.capture.guide.selectIosFirst')}
                        compact
                      />
                    {:else}
                      <div class="deep-panel-scroll">
                        <div class="deep-sub-head">
                          <div class="mp-head-left">
                            <span class="deep-sub-title">{$t('mp.capture.ios.syslogTitle')}</span>
                            {#if iosSyslogSource}
                              <Badge variant="neutral" size="xs" mono>{iosSyslogSource}</Badge>
                            {/if}
                          </div>
                          <Button variant="primary" size="xs" icon="refresh" loading={iosSyslogLoading} on:click={captureIosSyslog}>
                            {$t('mp.capture.ios.captureSyslogBtn')}
                          </Button>
                        </div>
                        <div class="mp-inline-form">
                          <div class="flex-1">
                            <SearchInput size="xs" bind:value={iosSyslogFilter} placeholder={$t('mp.capture.ios.syslogFilterPlaceholder')} />
                          </div>
                          <select class="cap-select cap-select-sm logcat-lines-select mono" bind:value={iosSyslogLines}>
                            {#each [100, 200, 500] as n}
                              <option value={n}>{n}</option>
                            {/each}
                          </select>
                        </div>
                        {#if iosSyslogOutput}
                          <CodePayloadViewer
                            content={iosSyslogOutput}
                            language="syslog"
                            tone="terminal"
                            searchable
                            privacyMask
                            filename="ios-syslog.log"
                            maxHeight="340px"
                            compact
                          />
                        {:else}
                          <div class="mp-empty-hint">{$t('mp.capture.ios.syslogEmpty')}</div>
                        {/if}
                      </div>
                    {/if}
                  {:else}
                    <!-- iOS Toolchain -->
                    <div class="deep-panel-scroll">
                      <div class="deep-sub-head">
                        <span class="deep-sub-title">{$t('mp.capture.ios.toolchainTitle')}</span>
                        <Button variant="ghost" size="xs" icon="refresh" loading={iosLoading} on:click={refreshIosPanel}>
                          {$t('mp.common.refresh')}
                        </Button>
                      </div>
                      {#if iosToolchain}
                        <div class="mp-cap-strip">
                          <Badge variant={iosToolchain.usb_ready ? 'success' : 'neutral'} size="xs" mono>{$t('mp.capture.ios.caps.usb')}</Badge>
                          <Badge variant={iosToolchain.sim_ready ? 'success' : 'neutral'} size="xs" mono>{$t('mp.capture.ios.caps.sim')}</Badge>
                          <Badge variant={iosToolchain.macho_ready ? 'success' : 'neutral'} size="xs" mono>{$t('mp.capture.ios.caps.macho')}</Badge>
                          <Badge variant={iosToolchain.frida_ready ? 'success' : 'neutral'} size="xs" mono>{$t('mp.capture.ios.caps.frida')}</Badge>
                        </div>
                        <div class="mp-tool-list">
                          {#each iosToolchain.tools || [] as tool (`cap-ios:${tool.name}`)}
                            <div class="mp-tool-item" class:is-missing={!tool.found}>
                              <div class="mp-tool-line">
                                <span class="mp-tool-label mono">{tool.name}</span>
                                <Badge variant={tool.found ? 'success' : 'warning'} size="xs">
                                  {tool.found ? (tool.version || $t('mp.common.ready')) : $t('mp.common.missing')}
                                </Badge>
                              </div>
                              {#if !tool.found && tool.install_hint}
                                <div class="mp-hint-inline">
                                  <code class="mono truncate" title={tool.install_hint}>{tool.install_hint}</code>
                                  <Button variant="ghost" size="xs" icon="copy" iconOnly title={$t('mp.common.copyCmd')} on:click={() => copyTextWithFeedback(tool.install_hint)} />
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>
                      {:else}
                        <div class="mp-empty-hint">{$t('mp.common.rpcUnavailable')}</div>
                      {/if}
                    </div>
                  {/if}

                {:else if deviceSubTab === 'desktop'}
                  {#if desktopDeepTab === 'processes'}
                    <div class="deep-panel-scroll">
                      <div class="deep-sub-head">
                        <div class="mp-head-left">
                          <span class="deep-sub-title">{$t('mp.capture.desktop.processesTitle')}</span>
                          <Badge variant="neutral" size="xs" mono>
                            {$t('mp.capture.desktop.processesCount', { shown: filteredLocalProcesses.length, total: localProcesses.length })}
                          </Badge>
                        </div>
                        <Button variant="ghost" size="xs" icon="refresh" loading={localProcsLoading} on:click={refreshLocalProcesses}>
                          {$t('mp.capture.desktop.refreshProcesses')}
                        </Button>
                      </div>
                      <SearchInput
                        size="xs"
                        bind:value={localProcFilter}
                        placeholder={$t('mp.capture.desktop.processFilterPlaceholder')}
                      />
                      <div class="proc-list deep-list-tall mono">
                        {#if filteredLocalProcesses.length === 0}
                          <span class="inspect-empty">{$t('mp.capture.desktop.processesEmpty')}</span>
                        {:else}
                          {#each filteredLocalProcesses.slice(0, 120) as proc (`local-${proc.pid}-${proc.name}`)}
                            <div class="local-proc-row" title={proc.path ? maskTooltipPath(proc.path, $privacyConfig, { isDir: false }) : proc.name}>
                              <span class="proc-pid tabular-nums">{proc.pid}</span>
                              <span class="proc-name flex-1 truncate">{proc.name}</span>
                              {#if proc.user}
                                <span class="proc-user truncate">{proc.user}</span>
                              {/if}
                              {#if proc.arch}
                                <Badge variant="neutral" size="xs" mono>{proc.arch}</Badge>
                              {/if}
                              <button
                                type="button"
                                class="proc-frida-btn"
                                title={$t('mp.capture.desktop.attachFridaTitle', { pid: proc.pid })}
                                on:click={() => attachLocalProcessInFrida(proc)}
                              >
                                <Icon name="zap" size={11} />
                              </button>
                            </div>
                          {/each}
                        {/if}
                      </div>
                    </div>
                  {:else}
                    <!-- Desktop Toolchain -->
                    <div class="deep-panel-scroll">
                      <div class="deep-sub-head">
                        <span class="deep-sub-title">{$t('mp.capture.desktop.toolchainTitle')}</span>
                        <Button variant="ghost" size="xs" icon="refresh" on:click={probeDesktopToolchain}>
                          {$t('mp.common.refresh')}
                        </Button>
                      </div>
                      {#if desktopToolchain}
                        <div class="mp-tool-list">
                          {#each desktopToolchain.tools || [] as tool (`cap-desk:${tool.name}`)}
                            <div class="mp-tool-item" class:is-missing={!tool.found}>
                              <div class="mp-tool-line">
                                <span class="mp-tool-label mono">{tool.name}</span>
                                <Badge variant={tool.found ? 'success' : 'warning'} size="xs">
                                  {tool.found ? (tool.version || $t('mp.common.ready')) : $t('mp.common.missing')}
                                </Badge>
                              </div>
                              {#if !tool.found && tool.install_hint}
                                <div class="mp-hint-inline">
                                  <code class="mono truncate" title={tool.install_hint}>{tool.install_hint}</code>
                                  <Button variant="ghost" size="xs" icon="copy" iconOnly title={$t('mp.common.copyCmd')} on:click={() => copyTextWithFeedback(tool.install_hint)} />
                                </div>
                              {/if}
                            </div>
                          {/each}
                        </div>
                      {:else}
                        <div class="mp-empty-hint">{$t('mp.common.rpcUnavailable')}</div>
                      {/if}
                    </div>
                  {/if}

                {:else}
                  <!-- Android Deep Tools: AVD | App Inspector & Pull APK | Logcat | Protection / Guard | Capture AI Doctor -->
                  {#if androidDeepTab === 'avd'}
                    <div class="deep-panel-scroll">
                      <AVDManagerPanel
                        proxyPort={Number(port) || 8080}
                        compact
                        onRefreshDevices={() => refreshDevices(true)}
                        onSelectSerial={handleSelectAVDSerial}
                      />
                    </div>
                  {:else if androidDeepTab === 'inspector'}
                    <div class="deep-panel-scroll">
                      <div class="deep-sub-head">
                        <div class="mp-head-left">
                          <Icon name="cpu" size={13} />
                          <span class="deep-sub-title">
                            {deviceEnv ? `${deviceEnv.brand || ''} ${deviceEnv.model || ''}`.trim() || $t('core.capture.profile.title') : $t('core.capture.profile.title')}
                          </span>
                          {#if fridaStatus?.status === 'running'}
                            <Badge variant="success" size="xs" dot pulse>Frida</Badge>
                          {:else if deviceEnv?.rooted}
                            <Badge variant="success" size="xs">{$t('core.capture.profile.rooted')}</Badge>
                          {/if}
                        </div>
                        {#if selectedDevice}
                          <Button variant="ghost" size="xs" icon="refresh" loading={envLoading} on:click={scanEnv}>
                            {$t('core.capture.profile.probe')}
                          </Button>
                        {/if}
                      </div>

                      {#if deviceEnv}
                        <div class="env-body deep-env-body">
                          <div class="device-identity">
                            <div>
                              <div class="device-name">{deviceEnv.brand} {deviceEnv.model}</div>
                              <div class="device-meta mono">
                                {$t('core.capture.profile.androidMeta', {
                                  android: deviceEnv.android || '?',
                                  sdk: deviceEnv.sdk ? ` (API ${deviceEnv.sdk})` : '',
                                  cpu: deviceEnv.cpu || 'arm64',
                                  ram: deviceEnv.ram || '—',
                                })}
                              </div>
                            </div>
                            {#if deviceEnv.battery}
                              <Badge variant="neutral" size="xs" mono>{deviceEnv.battery}</Badge>
                            {/if}
                          </div>

                          <div class="cap-badges-grid">
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.root')}</span>
                              <Badge variant={deviceEnv.rooted ? 'success' : 'neutral'} size="xs">
                                {deviceEnv.rooted ? (deviceEnv.root_method || $t('core.capture.profile.rooted')) : $t('core.capture.profile.noRoot')}
                              </Badge>
                            </div>
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.magisk')}</span>
                              <Badge variant={deviceEnv.magisk === 'installed' ? 'success' : 'neutral'} size="xs">
                                {deviceEnv.magisk === 'installed' ? (deviceEnv.magisk_ver || $t('core.capture.profile.installed')) : $t('core.capture.profile.absent')}
                              </Badge>
                            </div>
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.kernelsu')}</span>
                              <Badge variant={deviceEnv.kernelsu ? 'success' : 'neutral'} size="xs">
                                {deviceEnv.kernelsu ? (deviceEnv.kernelsu_ver || $t('core.capture.profile.active')) : $t('core.capture.profile.absent')}
                              </Badge>
                            </div>
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.zygisk')}</span>
                              <Badge variant={deviceEnv.zygisk ? 'info' : 'neutral'} size="xs">
                                {deviceEnv.zygisk ? $t('core.capture.profile.enabled') : $t('core.capture.profile.off')}
                              </Badge>
                            </div>
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.lsposed')}</span>
                              <Badge variant={deviceEnv.lsposed ? 'purple' : 'neutral'} size="xs">
                                {deviceEnv.lsposed ? (deviceEnv.lsposed_ver || $t('core.capture.profile.active')) : $t('core.capture.profile.absent')}
                              </Badge>
                            </div>
                            <div class="cap-item">
                              <span class="cap-key">{$t('core.capture.profile.selinux')}</span>
                              <Badge variant={deviceEnv.selinux === 'Enforcing' ? 'warning' : 'success'} size="xs">
                                {deviceEnv.selinux || $t('core.capture.profile.unknown')}
                              </Badge>
                            </div>
                          </div>

                          <div class="frida-bar">
                            <div class="frida-info">
                              <Icon name="zap" size={14} />
                              <span class="frida-label">{$t('core.capture.profile.fridaServer')}</span>
                              {#if fridaStatus?.status === 'running'}
                                <Badge variant="success" size="xs" dot pulse>
                                  {$t('core.capture.profile.fridaRunning', { pid: fridaStatus.pid ? ` #${fridaStatus.pid}` : '' })}
                                </Badge>
                              {:else if fridaStatus?.binary}
                                <Badge variant="warning" size="xs">{$t('core.capture.profile.fridaStopped')}</Badge>
                              {:else}
                                <Badge variant="neutral" size="xs">{$t('core.capture.profile.fridaNotFound')}</Badge>
                              {/if}
                              {#if fridaStatus?.version}
                                <Badge variant="info" size="xs" mono>v{fridaStatus.version}</Badge>
                              {/if}
                              {#if fridaStatus?.arch}
                                <Badge variant="neutral" size="xs" mono>{fridaStatus.arch}</Badge>
                              {/if}
                            </div>
                            <div class="frida-actions">
                              {#if fridaStatus?.status === 'running'}
                                <Button variant="danger" size="xs" icon="square" loading={fridaBusy} on:click={stopFridaServer}>
                                  {$t('core.capture.profile.stopFrida')}
                                </Button>
                              {:else if fridaStatus?.binary}
                                <Button variant="subtle" size="xs" icon="play" loading={fridaBusy} on:click={startFridaServer}>
                                  {$t('core.capture.profile.startFrida')}
                                </Button>
                              {/if}
                              <Button variant="secondary" size="xs" icon="zap" on:click={jumpToFridaStudio}>
                                {$t('core.capture.profile.openFridaStudio')}
                              </Button>
                            </div>
                          </div>

                          <div class="app-launcher">
                            <div class="app-launcher-row">
                              <Button variant="ghost" size="xs" icon="box" loading={appsLoading} on:click={loadInstalledApps}>
                                {apps.length > 0 ? $t('core.capture.profile.appsCount', { count: apps.length }) : $t('core.capture.profile.loadApps')}
                              </Button>
                              {#if apps.length > 0}
                                <select class="cap-select cap-select-sm app-select mono" bind:value={selectedApp}>
                                  {#each apps as a}
                                    <option value={a.package}>{a.package}</option>
                                  {/each}
                                </select>
                                <Button variant="secondary" size="xs" icon="play" on:click={launchSelectedApp}>
                                  {$t('core.capture.profile.launch')}
                                </Button>
                              {/if}
                            </div>

                            <div class="device-tools-row">
                              <Button
                                variant="subtle"
                                size="xs"
                                icon="eye"
                                disabled={!selectedDevice || !selectedApp}
                                loading={inspectingApp}
                                on:click={inspectSelectedApp}
                              >
                                {$t('core.capture.tools.inspectApp')}
                              </Button>
                              <Button
                                variant="subtle"
                                size="xs"
                                icon="download"
                                disabled={!selectedDevice || !selectedApp}
                                loading={pullingApk}
                                on:click={pullSelectedApk}
                              >
                                {$t('core.capture.tools.pullApk')}
                              </Button>
                              <Button
                                variant="subtle"
                                size="xs"
                                icon="list"
                                disabled={!selectedDevice}
                                loading={processesLoading}
                                active={showProcesses}
                                on:click={() => {
                                  if (showProcesses && deviceProcesses.length > 0) {
                                    showProcesses = false
                                  } else {
                                    loadDeviceProcesses()
                                  }
                                }}
                              >
                                {$t('core.capture.tools.processes')}
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                icon="file-text"
                                disabled={!selectedDevice}
                                on:click={() => {
                                  androidDeepTab = 'logcat'
                                  runLogcat()
                                }}
                              >
                                {$t('core.capture.console.logcat')}
                              </Button>
                            </div>

                            {#if pulledApkPath}
                              <div class="pulled-apk-banner">
                                <div class="pulled-apk-info">
                                  <Icon name="check-circle" size={13} />
                                  <span class="mono truncate" title={maskTooltipPath(pulledApkPath, $privacyConfig)}>
                                    {maskLocalPath(pulledApkPath, $privacyConfig)}
                                  </span>
                                </div>
                                <div class="pulled-apk-actions">
                                  <Button variant="primary" size="xs" icon="code" on:click={openPulledApkInStaticRE}>
                                    {$t('core.capture.tools.openInStaticRe')}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="xs"
                                    icon="external-link"
                                    iconOnly
                                    title={$t('core.capture.protection.revealFolderBtn')}
                                    on:click={() => revealPathInSystem(pulledApkPath, false)}
                                  />
                                  <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (pulledApkPath = '')} />
                                </div>
                              </div>
                            {/if}

                            {#if inspectedApp}
                              <div class="app-inspect-card">
                                <div class="inspect-head">
                                  <div class="inspect-title-row">
                                    <span class="mono fw-600 truncate">{inspectedApp.package}</span>
                                    {#if inspectedApp.version}
                                      <Badge variant="neutral" size="xs" mono>v{inspectedApp.version}</Badge>
                                    {/if}
                                    {#if inspectedApp.debuggable}
                                      <Badge variant="success" size="xs">{$t('core.capture.tools.debuggable')}</Badge>
                                    {/if}
                                  </div>
                                  <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (inspectedApp = null)} />
                                </div>

                                <div class="inspect-meta mono">
                                  {#if inspectedApp.target_sdk}
                                    <span>targetSdk {inspectedApp.target_sdk}</span>
                                  {/if}
                                  {#if inspectedApp.min_sdk}
                                    <span>minSdk {inspectedApp.min_sdk}</span>
                                  {/if}
                                  {#if inspectedApp.uid}
                                    <span>UID {inspectedApp.uid}</span>
                                  {/if}
                                </div>

                                <SegmentedTabs
                                  variant="pill"
                                  size="xs"
                                  bind:active={appInspectSection}
                                  items={appInspectTabItems}
                                  ariaLabel={$t('core.capture.tools.inspectApp')}
                                />

                                <div class="inspect-list mono">
                                  {#if appInspectSection === 'libs'}
                                    {#if inspectedApp.native_libs?.length}
                                      <div class="lib-chips">
                                        {#each inspectedApp.native_libs as lib (lib)}
                                          <span class="lib-chip">{lib}</span>
                                        {/each}
                                      </div>
                                    {:else}
                                      <span class="inspect-empty">{$t('core.capture.tools.noneFound')}</span>
                                    {/if}
                                  {:else if appInspectSection === 'activities'}
                                    {#if inspectedApp.activities?.length}
                                      {#each inspectedApp.activities.slice(0, 40) as act, i (`a-${i}`)}
                                        <div class="inspect-row truncate" title={act}>{act}</div>
                                      {/each}
                                    {:else}
                                      <span class="inspect-empty">{$t('core.capture.tools.noneFound')}</span>
                                    {/if}
                                  {:else if appInspectSection === 'services'}
                                    {#if inspectedApp.services?.length}
                                      {#each inspectedApp.services.slice(0, 40) as svc, i (`s-${i}`)}
                                        <div class="inspect-row truncate" title={svc}>{svc}</div>
                                      {/each}
                                    {:else}
                                      <span class="inspect-empty">{$t('core.capture.tools.noneFound')}</span>
                                    {/if}
                                  {:else if inspectedApp.permissions?.length}
                                    {#each inspectedApp.permissions.slice(0, 50) as perm, i (`p-${i}`)}
                                      <div class="inspect-row truncate" title={perm}>{perm}</div>
                                    {/each}
                                  {:else}
                                    <span class="inspect-empty">{$t('core.capture.tools.noneFound')}</span>
                                  {/if}
                                </div>
                              </div>
                            {/if}

                            {#if showProcesses}
                              <div class="proc-panel">
                                <div class="proc-head">
                                  <span class="proc-title">{$t('core.capture.tools.processesTitle', { count: filteredProcesses.length })}</span>
                                  <div class="proc-head-actions">
                                    <div class="proc-search-wrap">
                                      <SearchInput
                                        size="xs"
                                        bind:value={processFilter}
                                        placeholder={$t('core.capture.tools.filterProcesses')}
                                      />
                                    </div>
                                    <Button variant="ghost" size="xs" icon="refresh" iconOnly loading={processesLoading} on:click={loadDeviceProcesses} />
                                    <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => (showProcesses = false)} />
                                  </div>
                                </div>
                                <div class="proc-list mono">
                                  {#if filteredProcesses.length === 0}
                                    <span class="inspect-empty">{$t('core.capture.tools.noneFound')}</span>
                                  {:else}
                                    {#each filteredProcesses.slice(0, 80) as proc (`${proc.pid}-${proc.name}`)}
                                      <div class="proc-row">
                                        <span class="proc-pid tabular-nums">{proc.pid}</span>
                                        <span class="proc-user truncate">{proc.user}</span>
                                        <span class="proc-name truncate" title={proc.name}>{proc.name}</span>
                                        <button
                                          type="button"
                                          class="proc-frida-btn"
                                          title={$t('core.capture.tools.attachFridaTitle')}
                                          on:click={() => attachProcessInFrida(proc.name)}
                                        >
                                          <Icon name="zap" size={11} />
                                        </button>
                                      </div>
                                    {/each}
                                  {/if}
                                </div>
                              </div>
                            {/if}
                          </div>
                        </div>
                      {:else}
                        <EmptyState
                          icon="usb"
                          title={$t('core.capture.profile.emptyTitle')}
                          description={$t('core.capture.profile.emptyDesc')}
                          compact
                        >
                          <Button variant="secondary" size="xs" icon="refresh" loading={deviceBusy} on:click={() => refreshDevices(true)}>
                            {$t('core.capture.profile.scanAdb')}
                          </Button>
                        </EmptyState>
                      {/if}
                    </div>
                  {:else if androidDeepTab === 'logcat'}
                    <div class="logcat-pane">
                      <div class="logcat-toolbar">
                        <form class="logcat-filter-box" on:submit|preventDefault={runLogcat}>
                          <SearchInput
                            size="xs"
                            bind:value={logcatFilter}
                            placeholder={$t('core.capture.console.logcatFilterPlaceholder')}
                          />
                        </form>
                        <select class="cap-select cap-select-sm logcat-lines-select mono" bind:value={logcatLines} aria-label={$t('core.capture.console.logcatLinesAria')}>
                          {#each [100, 200, 500, 1000] as n}
                            <option value={n}>{$t('core.capture.console.logcatLinesOpt', { count: n })}</option>
                          {/each}
                        </select>
                        <Button
                          variant="primary"
                          size="xs"
                          icon="refresh"
                          disabled={!selectedDevice}
                          loading={logcatLoading}
                          on:click={runLogcat}
                        >
                          {$t('core.capture.console.logcatPull')}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="trash"
                          iconOnly
                          disabled={!logcatOutput && !logcatError}
                          title={$t('core.capture.console.clearLogcatTitle')}
                          on:click={clearLogcat}
                        />
                      </div>

                      {#if !selectedDevice}
                        <EmptyState
                          icon="smartphone"
                          title={$t('core.capture.console.logcatNoDeviceTitle')}
                          description={$t('core.capture.console.logcatNoDeviceDesc')}
                          compact
                        />
                      {:else if logcatError}
                        <div class="logcat-err-box mono">
                          <Icon name="alert-circle" size={13} />
                          <span>{logcatError}</span>
                        </div>
                      {:else if logcatRows.length === 0}
                        <EmptyState
                          icon="file-text"
                          title={$t('core.capture.console.logcatEmptyTitle')}
                          description={$t('core.capture.console.logcatEmptyDesc')}
                          compact
                        >
                          <Button variant="secondary" size="xs" icon="refresh" loading={logcatLoading} on:click={runLogcat}>
                            {$t('core.capture.console.logcatPull')}
                          </Button>
                        </EmptyState>
                      {:else}
                        <div class="logcat-viewer-wrap">
                          <CodePayloadViewer
                            content={logcatOutput}
                            language="logcat"
                            tone="terminal"
                            searchable
                            privacyMask
                            filename="android-logcat.txt"
                            maxHeight=""
                            compact
                          />
                        </div>
                      {/if}
                    </div>
                  {:else if androidDeepTab === 'protection'}
                    <div class="deep-panel-scroll">
                      <div class="deep-sub-head">
                        <div class="mp-head-left">
                          <Icon name="shield-check" size={13} />
                          <span class="deep-sub-title">{$t('core.capture.protection.title')}</span>
                        </div>
                        {#if selectedDevice}
                          <Button
                            variant="ghost"
                            size="xs"
                            icon="refresh"
                            loading={statusLoading}
                            on:click={() => refreshConnectionStatus(selectedDevice)}
                          >
                            {$t('core.capture.protection.verifyBtn')}
                          </Button>
                        {/if}
                      </div>

                      <div class="protection-body deep-prot-body">
                        <div class="prot-block">
                          <div class="prot-row">
                            <div class="prot-head-left">
                              <span class="prot-name">{$t('core.capture.protection.certLabel')}</span>
                              <Badge variant={certStoreVariant} size="xs" dot>{certStoreLabel}</Badge>
                            </div>
                            <Button
                              variant="secondary"
                              size="xs"
                              icon="shield-check"
                              disabled={!selectedDevice}
                              loading={certBusy}
                              on:click={installDeviceCert}
                            >
                              {$t('core.capture.protection.installCertBtn')}
                            </Button>
                          </div>

                          <div class="prot-meta mono">
                            {#if certHash}
                              <span>{$t('core.capture.protection.certHash', { hash: certHash })}</span>
                            {:else if caCertInfo && !caCertInfo.exists}
                              <span>{$t('core.capture.protection.caLocalMissing')}</span>
                            {/if}
                            {#if caCertInfo?.fingerprint}
                              <span class="truncate" title={caCertInfo.fingerprint}>
                                {$t('core.capture.protection.caFingerprint')}: {caCertInfo.fingerprint.slice(0, 23)}…
                              </span>
                            {/if}
                          </div>

                          <div class="ca-local-bar">
                            {#if caCertInfo?.path}
                              <div class="ca-path-row">
                                <Icon name="folder" size={12} />
                                <span
                                  class="ca-path-text mono truncate"
                                  title={maskTooltipPath(caCertInfo.path, $privacyConfig)}
                                >{maskLocalPath(caCertInfo.path, $privacyConfig)}</span>
                              </div>
                            {/if}
                            <div class="ca-local-actions">
                              <Button
                                variant="ghost"
                                size="xs"
                                icon="copy"
                                disabled={!caCertInfo?.path}
                                on:click={() => copyTextWithFeedback(caCertInfo?.path || '', { maskPrivacy: true, label: translate('core.capture.toast.copiedCertPath') })}
                              >
                                {$t('core.capture.protection.copyPathBtn')}
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                icon="external-link"
                                disabled={!caCertInfo?.path}
                                on:click={() => revealPathInSystem(caCertInfo?.path || '', true)}
                              >
                                {$t('core.capture.protection.revealFolderBtn')}
                              </Button>
                              <Button
                                variant="ghost"
                                size="xs"
                                icon="download"
                                on:click={exportCACertPem}
                              >
                                {$t('core.capture.protection.exportPemBtn')}
                              </Button>
                              <Button
                                variant="subtle"
                                size="xs"
                                icon={showNonAdbSetup ? 'chevron-up' : 'chevron-down'}
                                on:click={() => (showNonAdbSetup = !showNonAdbSetup)}
                              >
                                {$t('core.capture.protection.nonAdbSetupBtn')}
                              </Button>
                            </div>

                            {#if showNonAdbSetup}
                              <div class="non-adb-guide">
                                <div class="guide-item">
                                  <span class="guide-badge">{$t('core.capture.protection.iosGuideTitle')}</span>
                                  <p>{$t('core.capture.protection.iosGuideDesc', { endpoint: effectiveProxyEndpoint })}</p>
                                </div>
                                <div class="guide-item">
                                  <span class="guide-badge">{$t('core.capture.protection.desktopGuideTitle')}</span>
                                  <div class="guide-cmd-row">
                                    <code class="guide-cmd mono truncate" title={maskPathsInText(desktopProxyCmd, $privacyConfig)}>
                                      {maskPathsInText(desktopProxyCmd, $privacyConfig)}
                                    </code>
                                    <Button
                                      variant="ghost"
                                      size="xs"
                                      icon="copy"
                                      iconOnly
                                      title={$t('core.capture.protection.copyCmdTitle')}
                                      on:click={() => copyTextWithFeedback(desktopProxyCmd, { maskPrivacy: true, label: translate('core.capture.toast.copiedProxyCmd') })}
                                    />
                                  </div>
                                </div>
                              </div>
                            {/if}
                          </div>

                          {#if certNeedsReboot}
                            <div class="prot-banner warn">
                              <Icon name="alert-triangle" size={13} />
                              <span>{$t('core.capture.protection.certNeedsReboot')}</span>
                            </div>
                          {:else if !certInstalled && (certMethod === 'legacy_system_only' || certMethod === 'fingerprint_mismatch') && certDetails}
                            <div class="prot-banner warn">
                              <Icon name="alert-triangle" size={13} />
                              <span>{certDetails}</span>
                            </div>
                          {:else if hasDevice && !isRooted && (lastManualCertPrompt || certStore !== 'system')}
                            <div class="prot-banner info">
                              <Icon name="info" size={13} />
                              <span>{$t('core.capture.protection.nonRootCertHint')}</span>
                            </div>
                          {/if}
                        </div>

                        <div class="prot-block">
                          <div class="prot-row">
                            <div class="prot-head-left">
                              <span class="prot-name">{$t('core.capture.protection.guardLabel')}</span>
                              <Badge variant={guardStatusVariant} size="xs" dot pulse={companionWatchdog}>
                                {guardStatusLabel}
                              </Badge>
                            </div>
                            <Button
                              variant="secondary"
                              size="xs"
                              icon="shield"
                              disabled={!selectedDevice}
                              loading={guardBusy}
                              on:click={installCompanionApk}
                            >
                              {$t('core.capture.protection.installGuardBtn')}
                            </Button>
                          </div>

                          {#if companionInstalled}
                            <div class="guard-badges">
                              {#if companion?.version}
                                <Badge variant="neutral" size="xs" mono>{$t('core.capture.protection.guardVersion', { ver: companion.version })}</Badge>
                              {/if}
                              <Badge variant={companionPerm ? 'success' : 'warning'} size="xs" mono>
                                {companionPerm ? $t('core.capture.protection.guardPermGranted') : $t('core.capture.protection.guardPermMissing')}
                              </Badge>
                            </div>
                          {/if}

                          {#if connStatus?.companion_warning || companion?.error}
                            <div class="prot-banner warn">
                              <Icon name="alert-triangle" size={13} />
                              <span>{connStatus?.companion_warning || companion?.error}</span>
                            </div>
                          {/if}

                          <p class="prot-desc">{$t('core.capture.protection.guardDesc')}</p>
                        </div>
                      </div>
                    </div>
                  {:else}
                    <!-- Capture AI Doctor -->
                    <div class="deep-panel-scroll">
                      <CaptureAIDoctorPanel
                        selectedSerial={selectedDevice}
                        targetPackage={$activeRECase?.package_name || ''}
                        compact
                        onOpenFrida={() => navigate('frida')}
                        onRefreshDevices={() => refreshDevices(true)}
                      />
                    </div>
                  {/if}
                {/if}
              </div>
            </div>
          </CollapsibleDrawer>
        </div>
      {:else}
        <!-- Calm Default Live Console (Activity Log | Active Hosts) -->
        <section class="cap-card console-card">
          <div class="console-header">
            <SegmentedTabs
              variant="underline"
              size="sm"
              bind:active={rightTab}
              items={consoleTabItems}
              ariaLabel={$t('core.capture.console.activityLog')}
            />

            <div class="console-actions">
              {#if rightTab === 'logs'}
                <div class="console-search-wrap">
                  <SearchInput
                    size="xs"
                    bind:value={logFilter}
                    placeholder={$t('core.capture.console.filterLogsPlaceholder')}
                    ariaLabel={$t('core.capture.console.filterLogsAria')}
                  />
                </div>
                <Button variant="ghost" size="xs" icon="copy" iconOnly title={$t('core.capture.console.copyLogsTitle')} on:click={copyLogs} />
                <Button variant="ghost" size="xs" icon="trash" iconOnly title={$t('core.capture.console.clearLogsTitle')} on:click={clearLogs} />
              {/if}
            </div>
          </div>

          <div class="console-body">
            {#if rightTab === 'logs'}
              <div class="log-stream mono" bind:this={logEl}>
                {#if filteredLogs.length === 0}
                  <EmptyState
                    icon="terminal"
                    title={logs.length === 0 ? $t('core.capture.console.readyTitle') : $t('core.capture.console.noLogMatchTitle')}
                    description={logs.length === 0
                      ? $t('core.capture.console.readyDesc')
                      : $t('core.capture.console.noLogMatchDesc')}
                    compact
                  />
                {:else}
                  {#each filteredLogs as entry (typeof entry === 'string' ? entry : entry.id)}
                    {#if typeof entry === 'string'}
                      <div class="log-row lvl-info">
                        <span class="log-msg">{maskPathsInText(entry, $privacyConfig)}</span>
                      </div>
                    {:else}
                      <div class="log-row lvl-{entry.level}">
                        <span class="log-time tabular-nums">{entry.time}</span>
                        <span class="log-dot"></span>
                        <span class="log-msg">{maskPathsInText(entry.msg, $privacyConfig)}</span>
                      </div>
                    {/if}
                  {/each}
                {/if}
              </div>
            {:else}
              {#if topHosts.length === 0}
                <EmptyState
                  icon="globe"
                  title={$t('core.capture.console.noTrafficTitle')}
                  description={$t('core.capture.console.noTrafficDesc')}
                  compact
                />
              {:else}
                <div class="hosts-table">
                  <div class="hosts-head">
                    <span class="hc-host">{$t('core.capture.console.colHost')}</span>
                    <span class="hc-num">{$t('core.capture.console.colRequests')}</span>
                    <span class="hc-num">{$t('core.capture.console.colAvgLatency')}</span>
                    <span class="hc-num">{$t('core.capture.console.colVolume')}</span>
                  </div>
                  {#each topHosts as h}
                    <button
                      class="host-row"
                      type="button"
                      title={$t('core.capture.console.inspectHostTitle', { host: h.host })}
                      on:click={() => { FS.filterHost = h.host; navigate('flows') }}
                    >
                      <span class="hc-host truncate mono">{h.host}</span>
                      <span class="hc-num mono tabular-nums">{formatCount(h.count)}</span>
                      <span class="hc-num mono tabular-nums">{formatDuration(h.avg_ms)}</span>
                      <span class="hc-num mono tabular-nums">{formatBytes(h.bytes)}</span>
                    </button>
                  {/each}
                </div>
              {/if}
            {/if}
          </div>
        </section>
      {/if}
    </div>
  </div>
</div>

<style>
  .capture-page {
    display: flex;
    flex-direction: column;
    gap: 8px;
    height: 100%;
    padding: 10px 12px;
    overflow: hidden;
    background: var(--bg-app);
  }

  /* Compact 44px Proxy Control Strip */
  .proxy-strip {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 44px;
    padding: 6px 10px;
    flex-wrap: wrap;
  }

  .proxy-strip-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .status-ring {
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    flex-shrink: 0;
    transition: all var(--transition-base);
  }

  .status-ring.live {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .status-ring.paused {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .proxy-strip-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.01em;
    white-space: nowrap;
  }

  .host-hint {
    font-size: 11px;
    color: var(--text-muted);
    padding: 1px 6px;
    background: var(--bg-subtle);
    border-radius: var(--radius-xs);
    white-space: nowrap;
  }

  .proxy-strip-controls {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .addr-field {
    display: flex;
    align-items: center;
    height: 28px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .addr-field:hover {
    border-color: var(--border-strong);
  }

  .addr-field:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .addr-prefix {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0 6px 0 8px;
    color: var(--text-muted);
  }

  .addr-input {
    width: 132px;
    height: 100%;
    padding: 0;
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
    box-shadow: none;
  }

  .addr-input:focus,
  .addr-input:focus-visible {
    outline: none;
    box-shadow: none;
  }

  .addr-input:disabled {
    color: var(--text-secondary);
    cursor: default;
  }

  .addr-copy-btn {
    width: 26px;
    height: 100%;
    border: none;
    border-left: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .addr-copy-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .capture-metrics {
    flex-shrink: 0;
  }

  /* Live TLS Pinning Alerts Strip (only rendered when tlsErrors.length > 0) */
  .tls-live-card {
    flex-shrink: 0;
    border-color: var(--status-warning-border);
    overflow: hidden;
  }

  .tls-live-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    background: var(--status-warning-bg);
    border-bottom: 1px solid var(--status-warning-border);
    color: var(--status-warning);
  }

  .tls-live-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    flex: 1;
  }

  .tls-live-title {
    font-size: var(--text-xs);
    font-weight: 600;
    white-space: nowrap;
  }

  .tls-live-sub {
    font-size: 11px;
    color: var(--text-secondary);
    min-width: 0;
  }

  .tls-live-list {
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 168px;
    overflow-y: auto;
  }

  /* Platform Bar */
  .platform-bar {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .platform-tabs-wrap {
    min-width: 0;
  }

  .platform-bar-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .deep-warn-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-warning);
    margin-left: 2px;
  }

  /* Main Workspace Grid */
  .workspace-grid {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(380px, 470px) minmax(0, 1fr);
    gap: 10px;
  }

  .device-column {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-height: 0;
    overflow-y: auto;
    padding-right: 2px;
  }

  .secondary-column {
    display: flex;
    flex-direction: column;
    min-height: 0;
    min-width: 0;
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 7px 10px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-header);
  }

  .section-title-text {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    min-width: 0;
  }

  .section-head-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  /* Focused 3-Step Connect Card */
  .connect-card {
    display: flex;
    flex-direction: column;
    overflow: hidden;
    flex-shrink: 0;
  }

  .connect-card.card-ready {
    border-color: var(--status-success-border);
  }

  .guide-steps {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px;
  }

  .guide-step {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
  }

  .guide-step.done {
    border-color: var(--status-success-border);
  }

  .guide-step.warn {
    border-color: var(--status-warning-border);
  }

  .guide-step-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .guide-step-title-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .step-num {
    width: 19px;
    height: 19px;
    border-radius: var(--radius-full);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 700;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .step-num.done {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .step-num.warn {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  .guide-step-kicker {
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-faint);
  }

  .guide-step-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .guide-step-right,
  .guide-step-badges {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .guide-step-desc {
    margin: 0;
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.45;
  }

  .step-action-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .connect-deep-footer {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    padding: 7px 10px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-header);
  }

  .deep-footer-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-faint);
    margin-right: 2px;
  }

  .deep-link-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 500;
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast), background var(--transition-fast);
  }

  .deep-link-chip:hover {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
  }

  .deep-link-chip.has-warn {
    border-color: var(--status-warning-border);
    color: var(--status-warning);
  }

  /* Deep Tools Drawer */
  .deep-tools-drawer-wrap {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .deep-tools-drawer-wrap :global(.cap-drawer) {
    flex: 1;
    min-height: 0;
  }

  .deep-tools-drawer-wrap :global(.drawer-body) {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 0;
    overflow: hidden;
  }

  .deep-drawer-head-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .deep-tools-inner {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .deep-tabs-strip {
    padding: 0 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .deep-panel-body {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .deep-panel-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .deep-sub-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .deep-sub-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .deep-list-tall {
    max-height: 360px;
  }

  .deep-env-body,
  .deep-prot-body {
    padding: 0;
  }

  /* Device controls */
  .field-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .field-label {
    font-size: var(--text-xs);
    color: var(--text-muted);
    font-weight: 500;
  }

  .device-select {
    width: 100%;
    cursor: pointer;
  }

  .mode-port-row {
    display: flex;
    align-items: flex-end;
    gap: 8px;
  }

  .mode-col {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .mode-col :global(.seg-tabs) {
    width: 100%;
  }

  .mode-col :global(.seg-tab) {
    flex: 1 1 0;
  }

  .port-col {
    display: flex;
    flex-direction: column;
    gap: 4px;
    width: 72px;
    flex-shrink: 0;
  }

  .port-input {
    width: 100%;
    height: 28px;
    text-align: center;
    padding: 0 6px;
  }

  .toggles-stack {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .action-row {
    display: flex;
    gap: 6px;
  }

  .utility-toggles {
    display: flex;
    gap: 6px;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle);
  }

  .util-toggle {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 25px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .util-toggle:hover,
  .util-toggle.open {
    color: var(--text-primary);
    border-color: var(--border-default);
    background: var(--bg-hover);
  }

  .sub-panel {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .sub-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .flex-1 {
    flex: 1;
    min-width: 0;
  }

  .scope-panel {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .scope-field {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .scope-label {
    font-size: 10px;
    color: var(--text-muted);
    font-weight: 500;
  }

  .scope-actions {
    display: flex;
    justify-content: flex-end;
  }

  /* CA Cert & Companion Guard */
  .protection-body {
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .prot-block {
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .prot-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .prot-head-left {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .prot-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .prot-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 10.5px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }

  .guard-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .prot-banner {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    line-height: 1.4;
  }

  .prot-banner.info {
    background: var(--status-info-bg);
    border: 1px solid var(--status-info-border);
    color: var(--status-info);
  }

  .prot-banner.warn {
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
  }

  .prot-desc {
    margin: 0;
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.45;
  }

  /* Device Environment */
  .env-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .device-identity {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }

  .device-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .device-meta {
    font-size: var(--text-xs);
    color: var(--text-muted);
    margin-top: 2px;
  }

  .cap-badges-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px 12px;
  }

  .cap-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 4px 0;
    border-bottom: 1px solid var(--border-subtle);
  }

  .cap-key {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .frida-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .frida-info {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }

  .frida-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .frida-label {
    font-weight: 600;
    color: var(--text-primary);
  }

  .app-launcher-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .app-select {
    flex: 1;
    min-width: 120px;
    height: 24px;
    font-size: var(--text-xs);
  }

  /* Right Column Console */
  .console-card {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
    min-width: 0;
    overflow: hidden;
  }

  .console-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 0 10px 0 6px;
    height: 36px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .console-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .console-search-wrap {
    width: 148px;
  }

  .console-body {
    flex: 1;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .log-stream {
    flex: 1;
    overflow-y: auto;
    padding: 8px 12px;
    font-size: var(--text-xs);
    line-height: 1.55;
  }

  .log-row {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 2px 4px;
    border-radius: var(--radius-xs);
  }

  .log-row:hover {
    background: var(--bg-subtle);
  }

  .log-time {
    color: var(--text-faint);
    flex-shrink: 0;
    font-size: 10.5px;
  }

  .log-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
    align-self: center;
    background: var(--text-faint);
  }

  .lvl-success .log-dot { background: var(--status-success); }
  .lvl-warn .log-dot { background: var(--status-warning); }
  .lvl-error .log-dot { background: var(--status-danger); }
  .lvl-info .log-dot { background: var(--status-info); }

  .log-msg {
    color: var(--text-secondary);
    word-break: break-word;
  }

  .lvl-error .log-msg { color: var(--status-danger); }
  .lvl-warn .log-msg { color: var(--status-warning); }

  /* Hosts Table */
  .hosts-table {
    flex: 1;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }

  .hosts-head {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 74px 86px 86px;
    padding: 7px 14px;
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-faint);
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    position: sticky;
    top: 0;
  }

  .host-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 74px 86px 86px;
    align-items: center;
    padding: 7px 14px;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    text-align: left;
    cursor: pointer;
    transition: background var(--transition-fast);
  }

  .host-row:hover {
    background: var(--bg-hover);
  }

  .hc-num {
    text-align: right;
    color: var(--text-secondary);
  }

  /* TLS Rows */
  .tls-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-xs);
    flex-wrap: wrap;
  }

  .tls-row-main {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1 1 180px;
  }

  .tls-row-top {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .tls-err-sub {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .tls-row-actions {
    display: flex;
    align-items: center;
    flex-shrink: 0;
  }

  .fw-600 {
    font-weight: 600;
  }

  /* Non-ADB Local CA Export & Setup */
  .ca-local-bar {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px dashed var(--border-subtle);
  }

  .ca-path-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10.5px;
    color: var(--text-secondary);
    min-width: 0;
  }

  .ca-path-text {
    flex: 1;
    min-width: 0;
  }

  .ca-local-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .non-adb-guide {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    font-size: 11px;
    color: var(--text-secondary);
  }

  .guide-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .guide-item p {
    margin: 0;
    line-height: 1.45;
    color: var(--text-muted);
  }

  .guide-badge {
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-primary);
  }

  .guide-cmd-row {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .guide-cmd {
    flex: 1;
    min-width: 0;
    font-size: 10.5px;
    color: var(--text-primary);
  }

  /* Device RE Tools: Inspect App, Pull APK, Processes */
  .app-launcher {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .device-tools-row {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .pulled-apk-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: 11px;
  }

  .pulled-apk-info {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }

  .pulled-apk-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .app-inspect-card,
  .proc-panel {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
  }

  .inspect-head,
  .proc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .inspect-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    font-size: var(--text-xs);
    color: var(--text-primary);
  }

  .inspect-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .inspect-list,
  .proc-list {
    max-height: 170px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .lib-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }

  .lib-chip {
    padding: 2px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    font-size: 10.5px;
    color: var(--text-primary);
  }

  .inspect-row {
    padding: 2px 4px;
    border-radius: var(--radius-xs);
  }

  .inspect-row:hover {
    background: var(--bg-subtle);
  }

  .inspect-empty {
    font-size: 11px;
    color: var(--text-faint);
  }

  .proc-title {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .proc-head-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .proc-search-wrap {
    width: 124px;
  }

  .proc-row {
    display: grid;
    grid-template-columns: 46px 68px minmax(0, 1fr) 22px;
    align-items: center;
    gap: 6px;
    padding: 2px 4px;
    border-radius: var(--radius-xs);
  }

  .local-proc-row {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 3px 5px;
    border-radius: var(--radius-xs);
  }

  .proc-row:hover,
  .local-proc-row:hover {
    background: var(--bg-subtle);
  }

  .proc-pid {
    color: var(--text-faint);
  }

  .proc-user {
    color: var(--text-muted);
  }

  .proc-name {
    color: var(--text-primary);
  }

  .proc-frida-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 2px;
    border-radius: var(--radius-xs);
  }

  .proc-frida-btn:hover {
    background: var(--accent-soft);
  }

  /* Logcat Tab */
  .logcat-pane {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }

  .logcat-toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 7px 10px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .logcat-filter-box {
    flex: 1 1 160px;
    min-width: 0;
  }

  .logcat-lines-select {
    height: 24px;
    padding: 0 24px 0 7px;
    background-position: right 7px center;
    background-size: 11px 11px;
    font-size: 11px;
  }

  .logcat-err-box {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 12px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
  }

  .logcat-viewer-wrap {
    flex: 1;
    min-height: 0;
    padding: 8px;
    display: flex;
    flex-direction: column;
  }

  .logcat-viewer-wrap :global(.code-viewer) {
    flex: 1;
    min-height: 0;
  }

  .logcat-viewer-wrap :global(.viewer-body) {
    flex: 1;
    min-height: 0;
  }

  /* Multi-Platform iOS & Desktop shared pieces */
  .mp-head-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    color: var(--accent);
  }

  .mp-cap-strip {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .mp-tool-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .mp-tool-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .mp-tool-item.is-missing {
    border-color: var(--status-warning-border);
  }

  .mp-tool-line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .mp-tool-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .mp-hint-inline {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }

  .mp-hint-inline code {
    flex: 1;
    min-width: 0;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .mp-dev-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
    max-height: 150px;
    overflow-y: auto;
  }

  .mp-dev-row {
    display: flex;
    align-items: center;
    width: 100%;
    padding: 7px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    text-align: left;
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .mp-dev-row:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .mp-dev-row.active {
    border-color: var(--accent);
    background: var(--accent-soft);
  }

  .mp-dev-main {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    width: 100%;
  }

  .mp-dev-top {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .mp-dev-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .mp-dev-sub {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .mp-inline-form {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .mp-plat-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .mp-list-scroll {
    display: flex;
    flex-direction: column;
    gap: 4px;
    max-height: 200px;
    overflow-y: auto;
  }

  .mp-app-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .mp-app-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }

  .mp-app-name-row {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .mp-app-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .mp-app-bid {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .mp-row-btns {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .mp-empty-hint {
    font-size: var(--text-xs);
    color: var(--text-faint);
    padding: 6px 2px;
  }

  /* Responsive polish for 900x650 compact desktop window */
  @media (max-width: 980px) {
    .capture-page {
      padding: 8px 10px;
      gap: 8px;
      overflow-y: auto;
    }

    .workspace-grid {
      grid-template-columns: 1fr;
      overflow: visible;
    }

    .device-column {
      overflow: visible;
    }

    .console-card,
    .deep-tools-drawer-wrap {
      min-height: 300px;
    }
  }
</style>
