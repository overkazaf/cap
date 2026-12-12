<script>
  import { onMount, onDestroy } from 'svelte'
  import { fade, scale } from 'svelte/transition'
  import '../lib/locales/reHarness.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatCount, formatDuration, formatTime } from '../lib/format.js'
  import {
    aiConfig,
    activeAIProfile,
    refreshAIConfig,
    requestOpenAISettings,
  } from '../lib/aiState.js'
  import { activeRECase, refreshRECases } from '../lib/notebookState.js'
  import { navigate } from '../lib/navigation.js'
  import { listConnectedAndroidDevices } from '../lib/pkgVaultState.js'
  import { state as captureState } from '../lib/captureState.js'
  import {
    privacyConfig,
    maskLocalPath,
    maskTooltipPath,
    maskPathsInText,
  } from '../lib/privacyState.js'
  import {
    agentSkills,
    writeupSkills,
    selectedAgentSkillIds,
    reHarnessRun,
    reHarnessRunning,
    reHarnessPhase,
    reHarnessLiveMessage,
    reHarnessActiveWriteupId,
    reHarnessRunsList,
    HARNESS_STEPS_OPTIONS,
    HARNESS_MAX_STEPS_UNLIMITED,
    refreshRESkills,
    toggleSelectedAgentSkill,
    setSelectedAgentSkillIds,
    loadREHarnessRun,
    listREHarnessRuns,
    selectHistoricalHarnessRun,
    startREHarness,
    cancelREHarness,
    clearREHarnessRun,
    generateREWriteup,
    deleteREWriteup,
    applyHarnessEvent,
    parseMarkdownBlocks,
    parseInlineTokens,
    computeFallbackWriteupQuality,
    htmlToMarkdownText,
  } from '../lib/reHarnessState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  const MAX_SELECTED_MODELS = 6
  const OUTPUT_PREVIEW_LIMIT = 420

  const api = () => window?.go?.wailsgui?.App
  const runtimeApi = () => window?.runtime

  let destroyed = false
  let unsubHarnessEvent = null
  let lastLoadedCaseId = '__init__'

  // Campaign config state
  let selectedProfileIds = []
  let profilesInitialized = false
  let goal = ''
  let maxStepsPerModel = 15
  let parallel = false
  let synthesisProfileId = ''
  let autoWriteup = false
  let autoWriteupSkillId = ''
  let connectedDevices = []
  let selectedDeviceSerial = ''
  let selectedHistoryRunKey = ''

  // Action busy flags
  let launching = false
  let cancelling = false
  let refreshingRun = false
  let confirmClear = false
  let clearingRun = false

  // Per-trial UI expand state
  let expandedTrials = {}
  let expandedOutputs = {}

  // Writeup studio state
  let writeupSkillId = ''
  let writeupProfileId = ''
  let writeupAuthor = '0xAF'
  let writeupNotes = ''
  let writeupRedactSecrets = true
  let writeupSaveToDisk = true
  let generatingWriteup = false
  let htmlViewMode = 'preview' // 'preview' | 'source'
  let mdViewMode = 'preview' // 'preview' | 'source'
  let paperFullscreenOpen = false
  let savingNote = false
  let lastSavedNoteWriteupId = ''
  let confirmDeleteWriteupId = ''
  let confirmDeleteSource = '' // 'history' | 'viewer' | ''
  let deletingWriteupId = ''

  $: profiles = Array.isArray($aiConfig?.profiles) ? $aiConfig.profiles : []
  $: enabledProfiles = profiles.filter((p) => p && p.enabled)
  $: availableAgentSkills = Array.isArray($agentSkills) ? $agentSkills : []
  $: availableWriteupSkills = Array.isArray($writeupSkills) ? $writeupSkills : []
  $: selectedSkillSet = new Set(Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [])

  $: currentCase = $activeRECase
  $: currentCaseId = String(currentCase?.id || '').trim()
  $: currentCaseName = String(currentCase?.name || currentCase?.package_name || '').trim()

  $: run = $reHarnessRun
  $: runsHistory = Array.isArray($reHarnessRunsList) ? $reHarnessRunsList : []
  $: viewingHistoryRun = Boolean(selectedHistoryRunKey)
  $: autoResolvedDeviceSerial =
    String(captureState?.selectedDevice || '').trim() ||
    connectedDevices.find((d) => d?.state === 'device')?.serial ||
    connectedDevices[0]?.serial ||
    String(run?.device_serial || '').trim() ||
    ''
  $: effectiveDeviceSerial = String(selectedDeviceSerial || autoResolvedDeviceSerial || '').trim()
  $: trials = Array.isArray(run?.trials) ? run.trials : []
  $: consensus = run?.consensus || null
  $: writeups = Array.isArray(run?.writeups) ? run.writeups : []
  $: writeupsNewestFirst = [...writeups].reverse()
  $: activeWriteup =
    writeups.find((w) => w.id === $reHarnessActiveWriteupId) ||
    (writeups.length > 0 ? writeups[writeups.length - 1] : null)

  $: activeQuality = activeWriteup
    ? activeWriteup.quality || computeFallbackWriteupQuality(activeWriteup)
    : null
  $: activeQualityMissing = Array.isArray(activeQuality?.missing) ? activeQuality.missing : []
  $: activeQualityMissingTooltip =
    activeQuality && !activeQuality.passed && activeQualityMissing.length > 0
      ? $t('reHarness.harness.writeup.qualityMissingTooltip', {
          items: activeQualityMissing.join(', '),
        })
      : ''
  $: parsedMarkdownBlocks =
    activeWriteup && activeWriteup.format !== 'html_arxiv' && mdViewMode === 'preview'
      ? parseMarkdownBlocks(maskPathsInText(activeWriteup.content, $privacyConfig))
      : []

  $: if (!activeWriteup || activeWriteup.format !== 'html_arxiv') {
    paperFullscreenOpen = false
  }

  $: if (confirmDeleteWriteupId && !writeups.some((w) => w.id === confirmDeleteWriteupId)) {
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
  }

  $: if (
    confirmDeleteWriteupId &&
    confirmDeleteSource === 'viewer' &&
    activeWriteup?.id !== confirmDeleteWriteupId
  ) {
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
  }

  $: finishedTrialsCount = trials.filter((tr) =>
    ['completed', 'error', 'cancelled', 'paused'].includes(tr.status),
  ).length

  $: consensusModelEntries = consensus?.model_comparison
    ? Object.entries(consensus.model_comparison)
    : []

  // Initialize default profile selection once profiles arrive
  $: if (!profilesInitialized && enabledProfiles.length > 0) {
    profilesInitialized = true
    const activeId = $activeAIProfile?.enabled ? $activeAIProfile.id : ''
    const initial = []
    if (activeId) initial.push(activeId)
    for (const p of enabledProfiles) {
      if (initial.length >= 2) break
      if (!initial.includes(p.id)) initial.push(p.id)
    }
    selectedProfileIds = initial
  }

  // Keep selectedProfileIds pruned to existing enabled profiles
  $: {
    const validEnabled = new Set(enabledProfiles.map((p) => p.id))
    const pruned = selectedProfileIds.filter((id) => validEnabled.has(id))
    if (pruned.length !== selectedProfileIds.length) {
      selectedProfileIds = pruned
    }
  }

  // Initialize default writeup skill & author model
  $: if (availableWriteupSkills.length > 0) {
    const validWriteupIds = new Set(availableWriteupSkills.map((s) => s.id))
    if (!autoWriteupSkillId || !validWriteupIds.has(autoWriteupSkillId)) {
      autoWriteupSkillId =
        availableWriteupSkills.find((s) => s.id === 'reverse-writeup')?.id ||
        availableWriteupSkills[0].id
    }
    if (!writeupSkillId || !validWriteupIds.has(writeupSkillId)) {
      writeupSkillId =
        availableWriteupSkills.find((s) => s.id === 'arxiv-writeup')?.id ||
        availableWriteupSkills.find((s) => s.id === 'reverse-writeup')?.id ||
        availableWriteupSkills[0].id
    }
  }

  $: if (enabledProfiles.length > 0) {
    const validEnabled = new Set(enabledProfiles.map((p) => p.id))
    if (!writeupProfileId || !validEnabled.has(writeupProfileId)) {
      writeupProfileId =
        ($activeAIProfile?.enabled ? $activeAIProfile.id : '') || enabledProfiles[0].id
    }
  }

  // Sync harness run when active case changes
  $: if (lastLoadedCaseId !== currentCaseId) {
    lastLoadedCaseId = currentCaseId
    selectedHistoryRunKey = ''
    confirmClear = false
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
    loadREHarnessRun(currentCaseId).then((loaded) => {
      if (destroyed || !loaded) return
      if (loaded.goal && !goal) {
        goal = loaded.goal
      }
    })
  }

  function providerShortLabel(provider) {
    switch (provider) {
      case 'anthropic':
        return 'Claude'
      case 'gemini':
        return 'Gemini'
      case 'ollama':
        return 'Ollama'
      default:
        return 'OpenAI'
    }
  }

  function statusBadgeVariant(status) {
    switch (status) {
      case 'completed':
        return 'success'
      case 'running':
      case 'started':
      case 'trial_started':
      case 'trial_step':
      case 'trial_done':
      case 'synthesizing':
      case 'writing':
        return 'accent'
      case 'cancelled':
      case 'paused':
        return 'warning'
      case 'error':
        return 'danger'
      default:
        return 'neutral'
    }
  }

  function verdictBadgeVariant(verdict) {
    if (verdict === 'confirmed') return 'success'
    if (verdict === 'conditional') return 'warning'
    return 'neutral'
  }

  function formatStatusLabel(status, tr = translate) {
    const key = `reHarness.status.${status}`
    const translated = tr(key)
    return translated === key ? status || '—' : translated
  }

  function formatVerdictLabel(verdict, tr = translate) {
    if (!verdict) return ''
    const key = `reHarness.verdicts.${verdict}`
    const translated = tr(key)
    return translated === key ? verdict : translated
  }

  function historyRunKey(item) {
    return String(item?.id || item?.case_id || '').trim()
  }

  function formatHistoryOption(item, tr = translate) {
    const name = String(item?.case_name || item?.case_id || 'Scratchpad').trim()
    const st = formatStatusLabel(item?.status || 'idle', tr)
    const trialCount = Array.isArray(item?.trials) ? item.trials.length : 0
    const ts = item?.updated_at ? ` · ${formatTime(item.updated_at)}` : ''
    return `${name} [${st}${trialCount > 0 ? ` · ${trialCount}` : ''}]${ts}`
  }

  async function loadConnectedDevices() {
    try {
      const list = await listConnectedAndroidDevices()
      if (destroyed) return
      connectedDevices = Array.isArray(list) ? list : []
      if (!selectedDeviceSerial) {
        const capSerial = String(captureState?.selectedDevice || '').trim()
        if (capSerial && connectedDevices.some((d) => d.serial === capSerial)) {
          selectedDeviceSerial = capSerial
        }
      }
    } catch (_) {}
  }

  async function handleSelectHistoryRun(e) {
    const chosenKey = String(e?.currentTarget?.value || '').trim()
    confirmClear = false
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
    if (!chosenKey) {
      selectedHistoryRunKey = ''
      await loadREHarnessRun(currentCaseId)
      return
    }
    const found = runsHistory.find((r) => historyRunKey(r) === chosenKey)
    if (!found) return
    selectedHistoryRunKey = chosenKey
    selectHistoricalHarnessRun(found)
    if (found.goal) {
      goal = found.goal
    }
  }

  async function handleReturnToActiveCaseRun() {
    selectedHistoryRunKey = ''
    confirmClear = false
    await loadREHarnessRun(currentCaseId)
  }

  function handleOpenExternalUrl(rawUrl) {
    const clean = String(rawUrl || '').trim()
    if (!/^https?:\/\/[^\s"'<>]+$/i.test(clean)) return
    const rt = runtimeApi()
    if (typeof rt?.BrowserOpenURL === 'function') {
      try {
        rt.BrowserOpenURL(clean)
        return
      } catch (_) {}
    }
    if (typeof window !== 'undefined' && typeof window.open === 'function') {
      window.open(clean, '_blank', 'noopener,noreferrer')
    }
  }

  function basenameOf(path) {
    const clean = String(path || '').trim()
    if (!clean) return ''
    const parts = clean.split(/[/\\]/)
    return parts[parts.length - 1] || clean
  }

  function toggleProfile(profileId) {
    if (!profileId) return
    if (selectedProfileIds.includes(profileId)) {
      selectedProfileIds = selectedProfileIds.filter((id) => id !== profileId)
      return
    }
    if (selectedProfileIds.length >= MAX_SELECTED_MODELS) return
    selectedProfileIds = [...selectedProfileIds, profileId]
  }

  function selectAllAgentSkills() {
    setSelectedAgentSkillIds(availableAgentSkills.map((s) => s.id))
  }

  function clearAgentSkills() {
    setSelectedAgentSkillIds([])
  }

  function openAISettings() {
    requestOpenAISettings()
    navigate('settings')
  }

  function toggleTrialSteps(profileId) {
    expandedTrials = {
      ...expandedTrials,
      [profileId]: !expandedTrials[profileId],
    }
  }

  function toggleStepOutput(key) {
    expandedOutputs = {
      ...expandedOutputs,
      [key]: !expandedOutputs[key],
    }
  }

  async function handleRefreshRun() {
    if (refreshingRun) return
    refreshingRun = true
    try {
      await Promise.all([
        refreshAIConfig(),
        refreshRESkills(),
        listREHarnessRuns(),
        loadConnectedDevices(),
        selectedHistoryRunKey ? Promise.resolve() : loadREHarnessRun(currentCaseId),
      ])
    } finally {
      if (!destroyed) refreshingRun = false
    }
  }

  async function handleLaunchHarness() {
    if (launching || $reHarnessRunning) return
    if (selectedProfileIds.length === 0) {
      toast.error(translate('reHarness.harness.validation.selectProfile'))
      return
    }
    const cleanGoal = String(goal || '').trim()
    if (!cleanGoal) {
      toast.error(translate('reHarness.harness.validation.goalRequired'))
      return
    }

    launching = true
    confirmClear = false
    selectedHistoryRunKey = ''
    try {
      const result = await startREHarness({
        case_id: currentCaseId,
        case_name: currentCaseName,
        goal: cleanGoal,
        target_apk: currentCase?.target_apk || '',
        package_name: currentCase?.package_name || '',
        target_so: currentCase?.target_so || '',
        device_serial: effectiveDeviceSerial,
        profile_ids: selectedProfileIds,
        skill_ids: Array.isArray($selectedAgentSkillIds) ? $selectedAgentSkillIds : [],
        writeup_skill_id: autoWriteup ? autoWriteupSkillId : '',
        synthesis_profile_id: synthesisProfileId,
        max_steps_per_model: maxStepsPerModel,
        parallel,
        auto_writeup: autoWriteup,
        locale: $locale,
      })
      void listREHarnessRuns()
      if (destroyed) return
      const count = Array.isArray(result?.trials) ? result.trials.length : selectedProfileIds.length
      toast.success(translate('reHarness.harness.toast.started', { count }))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.harness.toast.startFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) launching = false
    }
  }

  async function handleCancelHarness() {
    if (cancelling) return
    cancelling = true
    try {
      await cancelREHarness(currentCaseId)
      if (!destroyed) {
        toast.info(translate('reHarness.harness.toast.cancelled'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.harness.toast.cancelFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) cancelling = false
    }
  }

  async function handleConfirmClearRun() {
    if (clearingRun) return
    clearingRun = true
    try {
      const targetClearCaseId = viewingHistoryRun ? (run?.case_id || currentCaseId) : currentCaseId
      await clearREHarnessRun(targetClearCaseId)
      void listREHarnessRuns()
      if (destroyed) return
      selectedHistoryRunKey = ''
      confirmClear = false
      confirmDeleteWriteupId = ''
      confirmDeleteSource = ''
      expandedTrials = {}
      expandedOutputs = {}
      toast.success(translate('reHarness.harness.toast.cleared'))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.harness.toast.clearFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) clearingRun = false
    }
  }

  async function handleGenerateWriteup(overrideSkillId = '') {
    if (generatingWriteup) return
    const targetSkillId = String(overrideSkillId || writeupSkillId || '').trim()
    if (!targetSkillId) {
      toast.error(translate('reHarness.harness.validation.selectWriteupSkill'))
      return
    }

    generatingWriteup = true
    try {
      const created = await generateREWriteup({
        case_id: currentCaseId,
        case_name: currentCaseName,
        skill_id: targetSkillId,
        profile_id: writeupProfileId,
        author: String(writeupAuthor || '0xAF').trim() || '0xAF',
        locale: $locale,
        additional_notes: writeupNotes,
        save_to_disk: writeupSaveToDisk,
        redact_secrets: writeupRedactSecrets,
      })
      if (destroyed) return
      void listREHarnessRuns()
      if (created?.format === 'html_arxiv') {
        htmlViewMode = 'preview'
      } else {
        mdViewMode = 'preview'
      }
      toast.success(
        translate('reHarness.harness.toast.writeupGenerated', {
          title: created?.title || created?.skill_name || targetSkillId,
        }),
      )
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('reHarness.harness.toast.writeupFailed', { error: err?.message || err }),
        )
      }
    } finally {
      if (!destroyed) generatingWriteup = false
    }
  }

  async function handleRegenerateWriteup(writeup) {
    if (generatingWriteup) return
    const preferredId = String(writeup?.skill_id || '').trim()
    const validIds = new Set(availableWriteupSkills.map((s) => s.id))
    const targetSkillId =
      preferredId && validIds.has(preferredId)
        ? preferredId
        : writeupSkillId || availableWriteupSkills[0]?.id || ''
    if (targetSkillId && validIds.has(targetSkillId)) {
      writeupSkillId = targetSkillId
    }
    await handleGenerateWriteup(targetSkillId)
  }

  async function copyCodeBlock(code, isMermaid = false) {
    if (!code) return
    const msgKey = isMermaid
      ? 'reHarness.harness.toast.copiedMermaid'
      : 'reHarness.harness.toast.copiedCode'
    await copyToClipboard(code, translate(msgKey))
  }

  function selectHistoryWriteup(item) {
    if (!item?.id || deletingWriteupId) return
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
    reHarnessActiveWriteupId.set(item.id)
    if (item.format === 'html_arxiv') {
      htmlViewMode = 'preview'
    } else {
      mdViewMode = 'preview'
    }
  }

  function requestDeleteWriteup(writeupId, source) {
    if (!writeupId || deletingWriteupId) return
    confirmDeleteWriteupId = writeupId
    confirmDeleteSource = source
  }

  function cancelDeleteWriteup() {
    if (deletingWriteupId) return
    confirmDeleteWriteupId = ''
    confirmDeleteSource = ''
  }

  async function handleConfirmDeleteWriteup(writeup) {
    const targetId = String(writeup?.id || '').trim()
    if (!targetId || deletingWriteupId) return
    deletingWriteupId = targetId
    try {
      await deleteREWriteup(currentCaseId, targetId)
      if (destroyed) return
      if (lastSavedNoteWriteupId === targetId) {
        lastSavedNoteWriteupId = ''
      }
      confirmDeleteWriteupId = ''
      confirmDeleteSource = ''
      toast.success(
        translate('reHarness.harness.toast.writeupDeleted', {
          title: writeup?.title || writeup?.skill_name || writeup?.skill_id || targetId,
        }),
      )
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('reHarness.harness.toast.writeupDeleteFailed', {
            error: err?.message || err,
          }),
        )
      }
    } finally {
      if (!destroyed) deletingWriteupId = ''
    }
  }

  function handleWindowKeydown(e) {
    if (e.key === 'Escape') {
      if (paperFullscreenOpen) {
        e.preventDefault()
        paperFullscreenOpen = false
      } else if (confirmDeleteWriteupId && !deletingWriteupId) {
        e.preventDefault()
        confirmDeleteWriteupId = ''
        confirmDeleteSource = ''
      }
    }
  }

  async function downloadWriteup(writeup) {
    if (!writeup?.content) return
    const isHtml = writeup.format === 'html_arxiv'
    const ext = isHtml ? 'html' : 'md'
    const safeSlug = String(writeup.title || writeup.skill_id || 're-writeup')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64) || 're-writeup'
    const filename = `${safeSlug}.${ext}`
    const app = api()

    if (typeof app?.SaveTextWithDialog === 'function') {
      try {
        const savedPath = await app.SaveTextWithDialog(filename, writeup.content)
        if (!destroyed && savedPath) {
          toast.success(
            translate('reHarness.harness.toast.downloaded', {
              filename: basenameOf(savedPath) || filename,
            }),
          )
        }
        return
      } catch (err) {
        if (!destroyed) {
          toast.error(String(err?.message || err))
        }
        return
      }
    }

    const mime = isHtml ? 'text/html;charset=utf-8' : 'text/markdown;charset=utf-8'
    try {
      const blob = new Blob([writeup.content], { type: mime })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = filename
      document.body.appendChild(anchor)
      anchor.click()
      document.body.removeChild(anchor)
      URL.revokeObjectURL(url)
      toast.success(translate('reHarness.harness.toast.downloaded', { filename }))
    } catch (err) {
      toast.error(String(err?.message || err))
    }
  }

  async function copyWriteupContent(writeup) {
    if (!writeup?.content) return
    const msgKey =
      writeup.format === 'html_arxiv'
        ? 'reHarness.harness.toast.copiedHtml'
        : 'reHarness.harness.toast.copiedMd'
    await copyToClipboard(writeup.content, translate(msgKey))
  }

  async function handleOpenSavedFile(path) {
    const cleanPath = String(path || '').trim()
    if (!cleanPath) return
    const app = api()
    if (app?.OpenFileInSystem) {
      try {
        await app.OpenFileInSystem(cleanPath)
        return
      } catch (err) {
        if (!destroyed) {
          toast.error(translate('reHarness.harness.toast.openFileFailed', { error: err?.message || err }))
        }
        return
      }
    }
    await copyToClipboard(cleanPath, translate('reHarness.harness.toast.copiedPath'))
  }

  async function handleSaveWriteupToNote(writeup) {
    if (!writeup?.content || savingNote) return
    const app = api()
    if (!app?.UpsertRENote) {
      toast.error(translate('reHarness.harness.toast.backendUnavailable'))
      return
    }

    savingNote = true
    try {
      const targetNoteCaseId = currentCaseId === 'scratchpad' ? '' : currentCaseId
      const isHtml = writeup.format === 'html_arxiv'
      const plainBody = isHtml ? htmlToMarkdownText(writeup.content) : writeup.content
      const noteContent = isHtml
        ? `${writeup.title || 'arXiv RE Writeup'}\n\nFormat: html_arxiv\nModel: ${writeup.model || '—'}\nSaved Path: ${writeup.saved_path || '—'}\n\n---\n\n${plainBody.slice(0, 12000)}`
        : plainBody

      await app.UpsertRENote(targetNoteCaseId, {
        id: '',
        title: writeup.title || `${writeup.skill_name || 'RE Writeup'}`,
        category: 'finding',
        module: 'general',
        tags: ['re-harness', 'writeup', writeup.format || 'markdown'],
        content: noteContent,
        pinned: true,
      })
      await refreshRECases()
      if (!destroyed) {
        lastSavedNoteWriteupId = writeup.id
        toast.success(translate('reHarness.harness.toast.noteSaved'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('reHarness.harness.toast.noteSaveFailed', { error: err?.message || err }),
        )
      }
    } finally {
      if (!destroyed) savingNote = false
    }
  }

  onMount(() => {
    refreshAIConfig()
    refreshRESkills()
    refreshRECases()
    void listREHarnessRuns()
    void loadConnectedDevices()

    const rt = runtimeApi()
    if (rt?.EventsOn) {
      unsubHarnessEvent = rt.EventsOn('ai:harness', (ev) => {
        if (!destroyed) {
          applyHarnessEvent(ev)
        }
      })
    }
  })

  onDestroy(() => {
    destroyed = true
    if (typeof unsubHarnessEvent === 'function') {
      try {
        unsubHarnessEvent()
      } catch (_) {}
      unsubHarnessEvent = null
    }
  })
</script>

<svelte:window on:keydown={handleWindowKeydown} />

<div class="re-harness-panel">
  <!-- Active Case Header & Controls -->
  <div class="cap-card case-banner">
    <div class="case-banner-left">
      <div class="title-row">
        <span class="hero-icon">
          <Icon name="sparkles" size={16} />
        </span>
        <div>
          <h2>{$t('reHarness.harness.title')}</h2>
          <p class="subtitle">{$t('reHarness.harness.subtitle')}</p>
        </div>
      </div>

      <div class="case-pills">
        <Badge variant={currentCase ? 'accent' : 'neutral'} size="sm" dot={Boolean(currentCase)}>
          {$t('reHarness.harness.activeCaseLabel')}:
          {currentCaseName || $t('reHarness.harness.scratchpadCase')}
        </Badge>
        {#if currentCase?.package_name}
          <Badge variant="info" size="xs" mono>
            {$t('reHarness.harness.contextPkg')}: {currentCase.package_name}
          </Badge>
        {/if}
        {#if currentCase?.target_apk}
          <Badge variant="neutral" size="xs" mono>
            {$t('reHarness.harness.contextApk')}: {basenameOf(currentCase.target_apk)}
          </Badge>
        {/if}
        {#if currentCase?.target_so}
          <Badge variant="purple" size="xs" mono>
            {$t('reHarness.harness.contextSo')}: {basenameOf(currentCase.target_so)}
          </Badge>
        {/if}
      </div>
    </div>

    <div class="banner-actions">
      {#if runsHistory.length > 0}
        <div class="history-picker">
          <Icon name="clock" size={12} />
          <select
            class="cap-input history-select"
            aria-label={$t('reHarness.harness.historyLabel')}
            value={selectedHistoryRunKey}
            disabled={$reHarnessRunning}
            on:change={handleSelectHistoryRun}
          >
            <option value="">
              {$t('reHarness.harness.historyCurrentOption', {
                name: currentCaseName || $t('reHarness.harness.scratchpadCase'),
              })}
            </option>
            {#each runsHistory as histItem (historyRunKey(histItem))}
              <option value={historyRunKey(histItem)}>
                {formatHistoryOption(histItem, $t)}
              </option>
            {/each}
          </select>
          {#if viewingHistoryRun}
            <Badge variant="warning" size="xs">
              {$t('reHarness.harness.viewingHistoryBadge')}
            </Badge>
            <Button
              variant="ghost"
              size="xs"
              icon="undo"
              on:click={handleReturnToActiveCaseRun}
            >
              {$t('reHarness.harness.backToActiveBtn')}
            </Button>
          {/if}
        </div>
      {/if}

      <Button
        variant="ghost"
        size="xs"
        icon="refresh"
        loading={refreshingRun}
        on:click={handleRefreshRun}
      >
        {$t('reHarness.harness.refreshBtn')}
      </Button>

      {#if run && !$reHarnessRunning}
        {#if confirmClear}
          <Button
            variant="danger"
            size="xs"
            icon="trash"
            loading={clearingRun}
            on:click={handleConfirmClearRun}
          >
            {$t('reHarness.harness.confirmClearBtn')}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            disabled={clearingRun}
            on:click={() => (confirmClear = false)}
          >
            {$t('reHarness.harness.cancelClearBtn')}
          </Button>
        {:else}
          <Button
            variant="ghost"
            size="xs"
            icon="trash"
            on:click={() => (confirmClear = true)}
          >
            {$t('reHarness.harness.clearRunBtn')}
          </Button>
        {/if}
      {/if}
    </div>
  </div>

  <!-- Unconfigured AI Warning -->
  {#if enabledProfiles.length === 0}
    <div class="cap-card unconfigured-card">
      <div class="unconfigured-icon">
        <Icon name="cpu" size={20} />
      </div>
      <div class="unconfigured-copy">
        <h3>{$t('reHarness.harness.unconfigured.title')}</h3>
        <p>{$t('reHarness.harness.unconfigured.desc')}</p>
      </div>
      <Button variant="primary" size="sm" icon="settings" on:click={openAISettings}>
        {$t('reHarness.harness.unconfigured.cta')}
      </Button>
    </div>
  {/if}

  <!-- ==================== SECTION 1: CAMPAIGN CONFIG BAR ==================== -->
  <section class="cap-card section-card">
    <div class="section-head">
      <div class="section-title">
        <Icon name="sliders" size={14} />
        <h3>{$t('reHarness.harness.config.sectionTitle')}</h3>
      </div>
      <Badge variant={selectedProfileIds.length > 0 ? 'accent' : 'neutral'} size="xs" mono>
        {$t('reHarness.harness.config.modelsCount', { count: selectedProfileIds.length })}
      </Badge>
    </div>

    <!-- Multi-Model Selector Checkboxes -->
    {#if profiles.length > 0}
      <div class="config-block">
        <span class="block-label">{$t('reHarness.harness.config.modelsLabel')}</span>
        <div class="model-selector-grid">
          {#each profiles as prof (prof.id)}
            {@const checked = selectedProfileIds.includes(prof.id)}
            {@const atLimit = !checked && selectedProfileIds.length >= MAX_SELECTED_MODELS}
            <label
              class="model-check-card"
              class:selected={checked}
              class:disabled={!prof.enabled || atLimit || $reHarnessRunning}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={!prof.enabled || atLimit || $reHarnessRunning}
                on:change={() => toggleProfile(prof.id)}
              />
              <div class="model-check-body">
                <div class="model-check-top">
                  <span class="model-check-name truncate" title={prof.name || prof.model}>
                    {prof.name || prof.model}
                  </span>
                  <Badge variant="neutral" size="xs" mono>{providerShortLabel(prof.provider)}</Badge>
                </div>
                <div class="model-check-sub">
                  <span class="mono truncate" title={prof.model}>{prof.model}</span>
                  {#if !prof.enabled}
                    <Badge variant="danger" size="xs">
                      {$t('reHarness.harness.config.modelDisabledTag')}
                    </Badge>
                  {:else if $activeAIProfile?.id === prof.id}
                    <Badge variant="success" size="xs">
                      {$t('reHarness.harness.config.activeProfileTag')}
                    </Badge>
                  {/if}
                </div>
              </div>
            </label>
          {/each}
        </div>
      </div>
    {/if}

    <!-- RE Skills Selector Chips -->
    <div class="config-block">
      <div class="block-label-row">
        <span class="block-label">
          {$t('reHarness.harness.config.skillsLabel')}
          <span class="muted-count mono">
            ({$t('reHarness.harness.config.skillsCount', { count: selectedSkillSet.size })})
          </span>
        </span>
        {#if availableAgentSkills.length > 0}
          <div class="mini-links">
            <button
              type="button"
              class="link-btn"
              disabled={$reHarnessRunning}
              on:click={selectAllAgentSkills}
            >
              {$t('reHarness.harness.config.skillsSelectAll')}
            </button>
            <span class="sep">·</span>
            <button
              type="button"
              class="link-btn"
              disabled={$reHarnessRunning || selectedSkillSet.size === 0}
              on:click={clearAgentSkills}
            >
              {$t('reHarness.harness.config.skillsClear')}
            </button>
          </div>
        {/if}
      </div>

      {#if availableAgentSkills.length === 0}
        <div class="subtle-hint">{$t('reHarness.harness.config.skillsEmpty')}</div>
      {:else}
        <div class="skill-chips">
          {#each availableAgentSkills as skill (skill.id)}
            {@const isSelected = selectedSkillSet.has(skill.id)}
            <button
              type="button"
              class="skill-chip"
              class:selected={isSelected}
              disabled={$reHarnessRunning}
              title={skill.description || skill.id}
              on:click={() => toggleSelectedAgentSkill(skill.id)}
            >
              {#if isSelected}
                <Icon name="check" size={11} />
              {:else}
                <span class="chip-dot"></span>
              {/if}
              <span>{skill.name}</span>
              <span class="chip-cat mono">{$t(`reHarness.categories.${skill.category}`)}</span>
            </button>
          {/each}
        </div>
      {/if}
    </div>

    <!-- Goal Input + Quick Presets -->
    <div class="config-block">
      <div class="block-label-row">
        <label class="block-label" for="re-harness-goal">
          {$t('reHarness.harness.config.goalLabel')}
        </label>
        <div class="preset-pills">
          <span class="presets-caption">{$t('reHarness.harness.config.presetsLabel')}</span>
          <button
            type="button"
            class="preset-btn"
            disabled={$reHarnessRunning}
            on:click={() => (goal = translate('reHarness.harness.config.presetTriageGoal'))}
          >
            {$t('reHarness.harness.config.presetTriageLabel')}
          </button>
          <button
            type="button"
            class="preset-btn"
            disabled={$reHarnessRunning}
            on:click={() => (goal = translate('reHarness.harness.config.presetSignGoal'))}
          >
            {$t('reHarness.harness.config.presetSignLabel')}
          </button>
          <button
            type="button"
            class="preset-btn"
            disabled={$reHarnessRunning}
            on:click={() => (goal = translate('reHarness.harness.config.presetDefenseGoal'))}
          >
            {$t('reHarness.harness.config.presetDefenseLabel')}
          </button>
        </div>
      </div>
      <textarea
        id="re-harness-goal"
        class="cap-textarea"
        rows="3"
        disabled={$reHarnessRunning}
        bind:value={goal}
        placeholder={$t('reHarness.harness.config.goalPlaceholder')}
      ></textarea>
    </div>

    <!-- Execution Options Row -->
    <div class="controls-grid">
      <!-- Steps / Model -->
      <div class="control-group">
        <span class="block-label">{$t('reHarness.harness.config.stepsLabel')}</span>
        <div class="segmented-pills">
          {#each HARNESS_STEPS_OPTIONS as opt (opt)}
            {@const isUnlimited = opt === HARNESS_MAX_STEPS_UNLIMITED}
            <button
              type="button"
              class="seg-pill mono"
              class:active={maxStepsPerModel === opt}
              disabled={$reHarnessRunning}
              title={isUnlimited ? $t('reHarness.harness.config.stepsUnlimitedTitle') : String(opt)}
              on:click={() => (maxStepsPerModel = opt)}
            >
              {isUnlimited ? $t('reHarness.harness.config.stepsUnlimited') : opt}
            </button>
          {/each}
        </div>
      </div>

      <!-- Execution Mode -->
      <div class="control-group">
        <span class="block-label">{$t('reHarness.harness.config.modeLabel')}</span>
        <div class="segmented-pills">
          <button
            type="button"
            class="seg-pill"
            class:active={!parallel}
            disabled={$reHarnessRunning}
            on:click={() => (parallel = false)}
          >
            <Icon name="rows" size={12} />
            <span>{$t('reHarness.harness.config.modeSequential')}</span>
          </button>
          <button
            type="button"
            class="seg-pill"
            class:active={parallel}
            disabled={$reHarnessRunning}
            on:click={() => (parallel = true)}
          >
            <Icon name="columns" size={12} />
            <span>{$t('reHarness.harness.config.modeParallel')}</span>
          </button>
        </div>
        <span class="control-hint">
          {parallel
            ? $t('reHarness.harness.config.modeParallelHint')
            : $t('reHarness.harness.config.modeSequentialHint')}
        </span>
      </div>

      <!-- Synthesis Model -->
      <div class="control-group">
        <label class="block-label" for="re-harness-synth">
          {$t('reHarness.harness.config.synthesisModelLabel')}
        </label>
        <select
          id="re-harness-synth"
          class="cap-input"
          disabled={$reHarnessRunning || enabledProfiles.length === 0}
          bind:value={synthesisProfileId}
        >
          <option value="">{$t('reHarness.harness.config.synthesisAutoOption')}</option>
          {#each enabledProfiles as prof (prof.id)}
            <option value={prof.id}>{prof.name || prof.model} ({prof.model})</option>
          {/each}
        </select>
      </div>

      <!-- Target ADB Device Serial -->
      <div class="control-group">
        <label class="block-label" for="re-harness-device">
          {$t('reHarness.harness.config.deviceLabel')}
        </label>
        <select
          id="re-harness-device"
          class="cap-input mono"
          disabled={$reHarnessRunning}
          bind:value={selectedDeviceSerial}
        >
          <option value="">
            {autoResolvedDeviceSerial
              ? $t('reHarness.harness.config.deviceAutoOption', { serial: autoResolvedDeviceSerial })
              : $t('reHarness.harness.config.deviceNoneOption')}
          </option>
          {#each connectedDevices as dev (dev.serial)}
            <option value={dev.serial}>{dev.serial} ({dev.state})</option>
          {/each}
        </select>
      </div>
    </div>

    <!-- Auto Writeup & Launch Action Row -->
    <div class="launch-bar">
      <div class="auto-writeup-controls">
        <label class="inline-check">
          <input type="checkbox" disabled={$reHarnessRunning} bind:checked={autoWriteup} />
          <span>{$t('reHarness.harness.config.autoWriteupLabel')}</span>
        </label>

        {#if autoWriteup}
          <div class="auto-skill-select">
            <label class="sr-only" for="re-harness-auto-writeup-skill">
              {$t('reHarness.harness.config.writeupSkillLabel')}
            </label>
            <select
              id="re-harness-auto-writeup-skill"
              class="cap-input"
              disabled={$reHarnessRunning || availableWriteupSkills.length === 0}
              bind:value={autoWriteupSkillId}
            >
              {#each availableWriteupSkills as skill (skill.id)}
                <option value={skill.id}>
                  {skill.name} ({$t(`reHarness.formats.${skill.output_format || 'markdown'}`)})
                </option>
              {/each}
            </select>
          </div>
        {/if}
      </div>

      <div class="launch-actions">
        {#if $reHarnessRunning}
          <Button
            variant="danger"
            size="md"
            icon="square"
            loading={cancelling}
            on:click={handleCancelHarness}
          >
            {cancelling
              ? $t('reHarness.harness.config.cancellingBtn')
              : $t('reHarness.harness.config.cancelBtn')}
          </Button>
        {:else}
          <Button
            variant="primary"
            size="md"
            icon="zap"
            loading={launching}
            disabled={enabledProfiles.length === 0 || selectedProfileIds.length === 0}
            on:click={handleLaunchHarness}
          >
            {launching
              ? $t('reHarness.harness.config.launchingBtn')
              : $t('reHarness.harness.config.launchBtn')}
          </Button>
        {/if}
      </div>
    </div>

    <!-- Live Status Strip -->
    {#if $reHarnessRunning || $reHarnessLiveMessage || run?.last_error}
      <div class="live-strip" class:is-error={Boolean(run?.last_error && !$reHarnessRunning)}>
        <div class="live-strip-left">
          {#if $reHarnessRunning}
            <Badge variant="accent" size="xs" dot pulse>
              {formatStatusLabel($reHarnessPhase || run?.status || 'running', $t)}
            </Badge>
          {:else if run?.last_error}
            <Badge variant="danger" size="xs" dot>
              {$t('reHarness.status.error')}
            </Badge>
          {/if}
          <span class="live-message">
            {$reHarnessLiveMessage || run?.last_error || $t('reHarness.harness.live.workingFallback')}
          </span>
        </div>

        {#if run}
          <div class="live-strip-metrics mono tabular-nums">
            {#if run.total_tokens > 0}
              <span>{$t('reHarness.harness.live.tokensLabel')}: {formatCount(run.total_tokens)}</span>
            {/if}
            {#if run.elapsed_ms > 0}
              <span>{$t('reHarness.harness.live.elapsedLabel')}: {formatDuration(run.elapsed_ms)}</span>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <!-- ==================== SECTION 2: LIVE MULTI-MODEL COMPARISON GRID ==================== -->
  <section class="section-group">
    <div class="group-head">
      <div class="section-title">
        <Icon name="columns" size={14} />
        <h3>{$t('reHarness.harness.trials.sectionTitle')}</h3>
      </div>
      {#if trials.length > 0}
        <div class="group-badges">
          <Badge variant={statusBadgeVariant(run?.status)} size="xs" dot={$reHarnessRunning} pulse={$reHarnessRunning}>
            {formatStatusLabel(run?.status || 'idle', $t)}
          </Badge>
          <Badge variant="neutral" size="xs" mono>
            {$t('reHarness.harness.trials.countBadge', {
              done: finishedTrialsCount,
              total: trials.length,
            })}
          </Badge>
        </div>
      {/if}
    </div>

    {#if trials.length === 0}
      <div class="cap-card empty-card">
        <EmptyState
          compact
          icon="cpu"
          title={$t('reHarness.harness.trials.emptyTitle')}
          description={$t('reHarness.harness.trials.emptyDesc')}
        />
      </div>
    {:else}
      <div class="trials-grid">
        {#each trials as trial (trial.profile_id || trial.model)}
          {@const trialKey = trial.profile_id || trial.model}
          {@const steps = Array.isArray(trial.steps) ? trial.steps : []}
          {@const isExpanded = Boolean(expandedTrials[trialKey])}
          {@const isRunningTrial = trial.status === 'running'}
          <article
            class="cap-card trial-card"
            class:trial-running={isRunningTrial}
            class:trial-error={trial.status === 'error'}
          >
            <!-- Trial Header -->
            <div class="trial-head">
              <div class="trial-model-info">
                <div class="trial-model-row">
                  <span class="trial-model-name truncate" title={trial.model}>
                    {trial.model || trial.profile_name || trial.profile_id}
                  </span>
                  {#if trial.provider}
                    <Badge variant="neutral" size="xs" mono>
                      {providerShortLabel(trial.provider)}
                    </Badge>
                  {/if}
                </div>
                {#if trial.profile_name && trial.profile_name !== trial.model}
                  <span class="trial-profile-name truncate">{trial.profile_name}</span>
                {/if}
              </div>

              <div class="trial-status-badges">
                <Badge
                  variant={statusBadgeVariant(trial.status)}
                  size="xs"
                  dot
                  pulse={isRunningTrial}
                >
                  {formatStatusLabel(trial.status, $t)}
                </Badge>
                {#if trial.verdict}
                  <Badge variant={verdictBadgeVariant(trial.verdict)} size="xs">
                    {formatVerdictLabel(trial.verdict, $t)}
                  </Badge>
                {/if}
              </div>
            </div>

            <!-- Trial Metrics Bar -->
            <div class="trial-metrics mono tabular-nums">
              <span class="metric-pill">
                <Icon name="list" size={11} />
                <span>{$t('reHarness.harness.trials.stepsCount', { count: steps.length })}</span>
              </span>
              <span class="metric-pill">
                <Icon name="clock" size={11} />
                <span>{formatDuration(trial.elapsed_ms)}</span>
              </span>
              {#if trial.confidence > 0}
                <span class="metric-pill">
                  <span>
                    {$t('reHarness.harness.trials.confidenceLabel', {
                      pct: Math.round(trial.confidence > 1 ? trial.confidence : trial.confidence * 100),
                    })}
                  </span>
                </span>
              {/if}
            </div>

            <div class="trial-tokens mono tabular-nums">
              <Icon name="activity" size={11} />
              <span>
                {$t('reHarness.harness.trials.tokensShort', {
                  prompt: formatCount(trial.prompt_tokens),
                  completion: formatCount(trial.completion_tokens),
                  total: formatCount(trial.total_tokens),
                })}
              </span>
            </div>

            <!-- Trial Error -->
            {#if trial.error}
              <div class="trial-error-box">
                <Icon name="alert-circle" size={13} />
                <span>{trial.error}</span>
              </div>
            {/if}

            <!-- Key Findings -->
            {#if trial.key_findings && trial.key_findings.length > 0}
              <div class="trial-section">
                <div class="trial-section-label">{$t('reHarness.harness.trials.keyFindingsTitle')}</div>
                <ul class="findings-list">
                  {#each trial.key_findings as finding, idx (idx)}
                    <li>
                      <span class="bullet-dot"></span>
                      <span>{finding}</span>
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}

            <!-- Conclusion -->
            {#if trial.conclusion}
              <div class="trial-section">
                <div class="trial-section-label">{$t('reHarness.harness.trials.conclusionTitle')}</div>
                <p class="trial-conclusion">{trial.conclusion}</p>
              </div>
            {/if}

            <!-- Expandable Thinking & Steps Timeline -->
            <div class="trial-timeline-wrap">
              <button
                type="button"
                class="timeline-toggle"
                on:click={() => toggleTrialSteps(trialKey)}
              >
                <Icon name={isExpanded ? 'chevron-up' : 'chevron-down'} size={13} />
                <span>
                  {isExpanded
                    ? $t('reHarness.harness.trials.hideStepsBtn', { count: steps.length })
                    : $t('reHarness.harness.trials.showStepsBtn', { count: steps.length })}
                </span>
              </button>

              {#if isExpanded}
                <div class="steps-timeline">
                  {#if steps.length === 0}
                    <div class="no-steps">{$t('reHarness.harness.trials.noStepsYet')}</div>
                  {:else}
                    {#each steps as step (step.index)}
                      {@const outKey = `${trialKey}:${step.index}`}
                      {@const outLong = (step.output || '').length > OUTPUT_PREVIEW_LIMIT}
                      {@const outExpanded = Boolean(expandedOutputs[outKey])}
                      <div class="step-item">
                        <div class="step-item-head">
                          <span class="step-idx mono">
                            {$t('reHarness.harness.trials.stepLabel', { index: step.index })}
                          </span>
                          {#if step.tool}
                            <Badge variant="info" size="xs" mono>{step.tool}</Badge>
                          {/if}
                          <Badge variant={statusBadgeVariant(step.status)} size="xs">
                            {formatStatusLabel(step.status, $t)}
                          </Badge>
                          {#if step.duration_ms > 0}
                            <span class="step-dur mono tabular-nums">
                              {formatDuration(step.duration_ms)}
                            </span>
                          {/if}
                        </div>

                        {#if step.thinking}
                          <div class="step-detail">
                            <span class="step-detail-label">
                              {$t('reHarness.harness.trials.thinkingLabel')}
                            </span>
                            <p class="step-thinking">{step.thinking}</p>
                          </div>
                        {/if}

                        {#if step.plan}
                          <div class="step-detail">
                            <span class="step-detail-label">
                              {$t('reHarness.harness.trials.planLabel')}
                            </span>
                            <p class="step-plan">{step.plan}</p>
                          </div>
                        {/if}

                        {#if step.output}
                          <div class="step-detail">
                            <div class="step-out-head">
                              <span class="step-detail-label">
                                {$t('reHarness.harness.trials.toolOutputLabel')}
                              </span>
                              {#if outLong}
                                <button
                                  type="button"
                                  class="link-btn"
                                  on:click={() => toggleStepOutput(outKey)}
                                >
                                  {outExpanded
                                    ? $t('reHarness.harness.trials.showLessOutput')
                                    : $t('reHarness.harness.trials.showMoreOutput')}
                                </button>
                              {/if}
                            </div>
                            <pre class="step-output mono">{outLong && !outExpanded
                              ? `${step.output.slice(0, OUTPUT_PREVIEW_LIMIT)}…`
                              : step.output}</pre>
                          </div>
                        {/if}

                        {#if step.error}
                          <div class="step-error mono">{step.error}</div>
                        {/if}
                      </div>
                    {/each}
                  {/if}
                </div>
              {/if}
            </div>
          </article>
        {/each}
      </div>
    {/if}
  </section>

  <!-- ==================== SECTION 3: CROSS-MODEL CONSENSUS & DIVERGENCE ==================== -->
  {#if consensus || $reHarnessPhase === 'synthesizing'}
    <section class="cap-card section-card consensus-card">
      <div class="section-head">
        <div class="section-title">
          <Icon name="diff" size={14} />
          <h3>{$t('reHarness.harness.consensus.sectionTitle')}</h3>
        </div>

        {#if consensus}
          <div class="group-badges">
            {#if consensus.overall_verdict}
              <Badge variant={verdictBadgeVariant(consensus.overall_verdict)} size="sm" dot>
                {formatVerdictLabel(consensus.overall_verdict, $t)}
              </Badge>
            {/if}
            {#if consensus.synthesis_model}
              <Badge variant="purple" size="xs" mono>
                {$t('reHarness.harness.consensus.synthesisModelBadge', {
                  model: consensus.synthesis_model,
                })}
              </Badge>
            {/if}
          </div>
        {/if}
      </div>

      {#if !consensus}
        <div class="synthesizing-banner">
          <Badge variant="accent" size="xs" dot pulse>
            {$t('reHarness.status.synthesizing')}
          </Badge>
          <div>
            <div class="synth-title">{$t('reHarness.harness.consensus.synthesizingTitle')}</div>
            <p class="synth-desc">{$t('reHarness.harness.consensus.synthesizingDesc')}</p>
          </div>
        </div>
      {:else}
        {#if consensus.executive_summary}
          <div class="exec-summary">
            <span class="summary-eyebrow">{$t('reHarness.harness.consensus.executiveSummary')}</span>
            <p>{consensus.executive_summary}</p>
          </div>
        {/if}

        <div class="consensus-columns">
          <!-- Agreed Findings -->
          <div class="consensus-box agreed-box">
            <div class="box-title agreed-title">
              <Icon name="check-circle" size={14} />
              <span>{$t('reHarness.harness.consensus.agreedTitle')}</span>
              <Badge variant="success" size="xs" mono>{consensus.agreed_findings.length}</Badge>
            </div>
            {#if consensus.agreed_findings.length === 0}
              <p class="box-empty">{$t('reHarness.harness.consensus.agreedEmpty')}</p>
            {:else}
              <ul class="consensus-list">
                {#each consensus.agreed_findings as item, idx (idx)}
                  <li>
                    <span class="list-icon success">
                      <Icon name="check" size={12} />
                    </span>
                    <span>{item}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </div>

          <!-- Model Divergences -->
          <div class="consensus-box divergence-box">
            <div class="box-title divergence-title">
              <Icon name="alert-triangle" size={14} />
              <span>{$t('reHarness.harness.consensus.divergencesTitle')}</span>
              <Badge variant="warning" size="xs" mono>{consensus.divergences.length}</Badge>
            </div>
            {#if consensus.divergences.length === 0}
              <p class="box-empty">{$t('reHarness.harness.consensus.divergencesEmpty')}</p>
            {:else}
              <ul class="consensus-list">
                {#each consensus.divergences as item, idx (idx)}
                  <li>
                    <span class="list-icon warning">
                      <Icon name="alert-triangle" size={12} />
                    </span>
                    <span>{item}</span>
                  </li>
                {/each}
              </ul>
            {/if}
          </div>
        </div>

        <!-- Recommended Next Steps -->
        {#if consensus.recommended_next && consensus.recommended_next.length > 0}
          <div class="next-steps-block">
            <div class="box-title">
              <Icon name="arrow-right" size={14} />
              <span>{$t('reHarness.harness.consensus.nextStepsTitle')}</span>
            </div>
            <ol class="next-steps-list">
              {#each consensus.recommended_next as nextStep, idx (idx)}
                <li>
                  <span class="step-num mono">{idx + 1}</span>
                  <span>{nextStep}</span>
                </li>
              {/each}
            </ol>
          </div>
        {/if}

        <!-- Per-Model Comparison Summary -->
        {#if consensusModelEntries.length > 0}
          <div class="model-comp-block">
            <div class="box-title">
              <Icon name="cpu" size={14} />
              <span>{$t('reHarness.harness.consensus.modelComparisonTitle')}</span>
            </div>
            <div class="model-comp-grid">
              {#each consensusModelEntries as [modelName, summary] (modelName)}
                <div class="model-comp-card">
                  <div class="model-comp-name mono">{modelName}</div>
                  <p class="model-comp-text">{summary}</p>
                </div>
              {/each}
            </div>
          </div>
        {/if}
      {/if}
    </section>
  {/if}

  <!-- ==================== SECTION 4: WRITEUP & ARXIV PAPER STUDIO ==================== -->
  <section class="cap-card section-card writeup-studio">
    <div class="section-head">
      <div class="section-title-stack">
        <div class="section-title">
          <Icon name="file-text" size={14} />
          <h3>{$t('reHarness.harness.writeup.sectionTitle')}</h3>
        </div>
        <p class="section-sub">{$t('reHarness.harness.writeup.subtitle')}</p>
      </div>
    </div>

    <!-- Standalone Writeup Generator Bar -->
    <div class="writeup-controls">
      <div class="writeup-grid">
        <div class="field">
          <label class="block-label" for="re-writeup-skill">
            {$t('reHarness.harness.writeup.skillLabel')}
          </label>
          <select
            id="re-writeup-skill"
            class="cap-input"
            disabled={generatingWriteup || availableWriteupSkills.length === 0}
            bind:value={writeupSkillId}
          >
            {#if availableWriteupSkills.length === 0}
              <option value="">{$t('reHarness.harness.writeup.noSkillsOption')}</option>
            {:else}
              {#each availableWriteupSkills as skill (skill.id)}
                <option value={skill.id}>
                  {skill.name} · {$t(`reHarness.formats.${skill.output_format || 'markdown'}`)}
                </option>
              {/each}
            {/if}
          </select>
        </div>

        <div class="field">
          <label class="block-label" for="re-writeup-model">
            {$t('reHarness.harness.writeup.modelLabel')}
          </label>
          <select
            id="re-writeup-model"
            class="cap-input"
            disabled={generatingWriteup || enabledProfiles.length === 0}
            bind:value={writeupProfileId}
          >
            {#each enabledProfiles as prof (prof.id)}
              <option value={prof.id}>{prof.name || prof.model} ({prof.model})</option>
            {/each}
          </select>
        </div>

        <div class="field">
          <label class="block-label" for="re-writeup-author">
            {$t('reHarness.harness.writeup.authorLabel')}
          </label>
          <input
            id="re-writeup-author"
            type="text"
            class="cap-input mono"
            disabled={generatingWriteup}
            bind:value={writeupAuthor}
            placeholder={$t('reHarness.harness.writeup.authorPlaceholder')}
          />
        </div>

        <div class="field">
          <label class="block-label" for="re-writeup-notes">
            {$t('reHarness.harness.writeup.notesLabel')}
          </label>
          <input
            id="re-writeup-notes"
            type="text"
            class="cap-input"
            disabled={generatingWriteup}
            bind:value={writeupNotes}
            placeholder={$t('reHarness.harness.writeup.notesPlaceholder')}
          />
        </div>
      </div>

      <div class="writeup-trigger-row">
        <div class="writeup-toggles">
          <label class="inline-check">
            <input type="checkbox" disabled={generatingWriteup} bind:checked={writeupRedactSecrets} />
            <span>{$t('reHarness.harness.writeup.redactLabel')}</span>
          </label>
          <label class="inline-check">
            <input type="checkbox" disabled={generatingWriteup} bind:checked={writeupSaveToDisk} />
            <span>{$t('reHarness.harness.writeup.saveToDiskLabel')}</span>
          </label>
        </div>

        <Button
          variant="primary"
          size="sm"
          icon="sparkles"
          loading={generatingWriteup}
          disabled={enabledProfiles.length === 0 || !writeupSkillId}
          on:click={() => handleGenerateWriteup()}
        >
          {generatingWriteup
            ? $t('reHarness.harness.writeup.generatingBtn')
            : $t('reHarness.harness.writeup.generateBtn')}
        </Button>
      </div>
    </div>

    <!-- Writeup History Tabs -->
    {#if writeupsNewestFirst.length > 0}
      <div class="writeup-history">
        <span class="block-label">
          {$t('reHarness.harness.writeup.historyLabel', { count: writeupsNewestFirst.length })}
        </span>
        <div class="history-pills">
          {#each writeupsNewestFirst as item (item.id)}
            {@const isCurrent = activeWriteup?.id === item.id}
            {@const isConfirming = confirmDeleteWriteupId === item.id && confirmDeleteSource === 'history'}
            {@const isDeleting = deletingWriteupId === item.id}
            <div
              class="history-pill-item"
              class:active={isCurrent}
              class:confirming={isConfirming}
            >
              <button
                type="button"
                class="history-pill-select"
                disabled={Boolean(deletingWriteupId)}
                on:click={() => selectHistoryWriteup(item)}
              >
                <Badge variant={item.format === 'html_arxiv' ? 'purple' : 'info'} size="xs" mono>
                  {$t(`reHarness.formats.${item.format}`)}
                </Badge>
                <span class="truncate history-title">{item.title || item.skill_name || item.skill_id}</span>
                {#if item.created_at}
                  <span class="history-time mono">{formatTime(item.created_at)}</span>
                {/if}
              </button>

              {#if isConfirming}
                <span class="history-confirm-group">
                  <button
                    type="button"
                    class="history-confirm-btn danger"
                    disabled={Boolean(deletingWriteupId)}
                    on:click={() => handleConfirmDeleteWriteup(item)}
                  >
                    {isDeleting
                      ? $t('reHarness.harness.writeup.deletingBtn')
                      : $t('reHarness.harness.writeup.confirmDeleteBtn')}
                  </button>
                  <button
                    type="button"
                    class="history-confirm-btn cancel"
                    disabled={Boolean(deletingWriteupId)}
                    on:click={cancelDeleteWriteup}
                  >
                    {$t('reHarness.harness.writeup.cancelDeleteBtn')}
                  </button>
                </span>
              {:else}
                <button
                  type="button"
                  class="history-delete-btn"
                  disabled={Boolean(deletingWriteupId)}
                  title={$t('reHarness.harness.writeup.deleteBtn')}
                  aria-label={$t('reHarness.harness.writeup.deleteItemAria', {
                    title: item.title || item.skill_name || item.skill_id,
                  })}
                  on:click={() => requestDeleteWriteup(item.id, 'history')}
                >
                  <Icon name="trash" size={12} />
                </button>
              {/if}
            </div>
          {/each}
        </div>
      </div>
    {/if}

    <!-- Active Writeup Safe Preview -->
    {#if !activeWriteup}
      <div class="writeup-empty">
        <EmptyState
          compact
          icon="file-text"
          title={$t('reHarness.harness.writeup.emptyTitle')}
          description={$t('reHarness.harness.writeup.emptyDesc')}
        />
      </div>
    {:else}
      <div class="writeup-viewer">
        <div class="viewer-toolbar">
          <div class="viewer-meta">
            <h4 class="viewer-title truncate" title={activeWriteup.title}>
              {activeWriteup.title || activeWriteup.skill_name || activeWriteup.skill_id}
            </h4>
            <div class="viewer-badges">
              <Badge
                variant={activeWriteup.format === 'html_arxiv' ? 'purple' : 'info'}
                size="xs"
                mono
              >
                {$t(`reHarness.formats.${activeWriteup.format}`)}
              </Badge>
              {#if activeWriteup.model}
                <Badge variant="neutral" size="xs" mono>{activeWriteup.model}</Badge>
              {/if}
              {#if activeWriteup.format === 'html_arxiv'}
                <Badge variant="success" size="xs" dot>
                  {$t('reHarness.harness.writeup.sandboxBadge')}
                </Badge>
              {/if}
            </div>
          </div>

          <div class="viewer-actions">
            {#if activeWriteup.format === 'html_arxiv'}
              <div class="segmented-pills">
                <button
                  type="button"
                  class="seg-pill"
                  class:active={htmlViewMode === 'preview'}
                  on:click={() => (htmlViewMode = 'preview')}
                >
                  <Icon name="eye" size={12} />
                  <span>{$t('reHarness.harness.writeup.previewTab')}</span>
                </button>
                <button
                  type="button"
                  class="seg-pill"
                  class:active={htmlViewMode === 'source'}
                  on:click={() => (htmlViewMode = 'source')}
                >
                  <Icon name="code" size={12} />
                  <span>{$t('reHarness.harness.writeup.sourceTab')}</span>
                </button>
              </div>

              <Button
                variant="secondary"
                size="xs"
                icon="maximize"
                on:click={() => (paperFullscreenOpen = true)}
              >
                {$t('reHarness.harness.writeup.fullscreenBtn')}
              </Button>
            {:else}
              <div class="segmented-pills">
                <button
                  type="button"
                  class="seg-pill"
                  class:active={mdViewMode === 'preview'}
                  on:click={() => (mdViewMode = 'preview')}
                >
                  <Icon name="eye" size={12} />
                  <span>{$t('reHarness.harness.writeup.mdPreviewTab')}</span>
                </button>
                <button
                  type="button"
                  class="seg-pill"
                  class:active={mdViewMode === 'source'}
                  on:click={() => (mdViewMode = 'source')}
                >
                  <Icon name="code" size={12} />
                  <span>{$t('reHarness.harness.writeup.mdSourceTab')}</span>
                </button>
              </div>
            {/if}

            <Button
              variant="secondary"
              size="xs"
              icon="copy"
              on:click={() => copyWriteupContent(activeWriteup)}
            >
              {activeWriteup.format === 'html_arxiv'
                ? $t('reHarness.harness.writeup.copyHtmlBtn')
                : $t('reHarness.harness.writeup.copyMdBtn')}
            </Button>

            <Button
              variant="secondary"
              size="xs"
              icon="download"
              on:click={() => downloadWriteup(activeWriteup)}
            >
              {activeWriteup.format === 'html_arxiv'
                ? $t('reHarness.harness.writeup.downloadHtmlBtn')
                : $t('reHarness.harness.writeup.downloadMdBtn')}
            </Button>

            <Button
              variant={lastSavedNoteWriteupId === activeWriteup.id ? 'success' : 'secondary'}
              size="xs"
              icon={lastSavedNoteWriteupId === activeWriteup.id ? 'check' : 'bookmark'}
              loading={savingNote}
              on:click={() => handleSaveWriteupToNote(activeWriteup)}
            >
              {#if savingNote}
                {$t('reHarness.harness.writeup.savingNoteBtn')}
              {:else if lastSavedNoteWriteupId === activeWriteup.id}
                {$t('reHarness.harness.writeup.savedNoteBadge')}
              {:else}
                {$t('reHarness.harness.writeup.saveNoteBtn')}
              {/if}
            </Button>

            {#if confirmDeleteWriteupId === activeWriteup.id && confirmDeleteSource === 'viewer'}
              <div class="viewer-delete-confirm">
                <Button
                  variant="danger"
                  size="xs"
                  icon="trash"
                  loading={deletingWriteupId === activeWriteup.id}
                  disabled={Boolean(deletingWriteupId) && deletingWriteupId !== activeWriteup.id}
                  on:click={() => handleConfirmDeleteWriteup(activeWriteup)}
                >
                  {deletingWriteupId === activeWriteup.id
                    ? $t('reHarness.harness.writeup.deletingBtn')
                    : $t('reHarness.harness.writeup.confirmDeleteBtn')}
                </Button>
                <Button
                  variant="ghost"
                  size="xs"
                  disabled={Boolean(deletingWriteupId)}
                  on:click={cancelDeleteWriteup}
                >
                  {$t('reHarness.harness.writeup.cancelDeleteBtn')}
                </Button>
              </div>
            {:else}
              <Button
                variant="ghost"
                size="xs"
                icon="trash"
                disabled={Boolean(deletingWriteupId)}
                title={$t('reHarness.harness.writeup.deleteBtn')}
                on:click={() => requestDeleteWriteup(activeWriteup.id, 'viewer')}
              >
                {$t('reHarness.harness.writeup.deleteBtn')}
              </Button>
            {/if}
          </div>
        </div>

        {#if activeWriteup.saved_path}
          <div class="saved-path-bar">
            <span class="saved-path-label">{$t('reHarness.harness.writeup.savedPathLabel')}</span>
            <button
              type="button"
              class="saved-path-copy mono truncate"
              class:privacy-blur-target={$privacyConfig.enabled}
              title={maskTooltipPath(activeWriteup.saved_path, $privacyConfig, { isDir: false })}
              on:click={() =>
                copyToClipboard(
                  activeWriteup.saved_path,
                  translate('reHarness.harness.toast.copiedPath'),
                )}
            >
              {maskLocalPath(activeWriteup.saved_path, $privacyConfig, { isDir: false })}
            </button>
            <Button
              variant="ghost"
              size="xs"
              icon="external-link"
              on:click={() => handleOpenSavedFile(activeWriteup.saved_path)}
            >
              {$t('reHarness.harness.writeup.openFileBtn')}
            </Button>
          </div>
        {/if}

        <!-- Format & Completeness Quality Telemetry Strip -->
        {#if activeQuality}
          <div
            class="quality-audit-bar"
            class:is-pass={activeQuality.passed}
            class:is-warn={!activeQuality.passed}
          >
            <div class="quality-audit-left">
              <span class="quality-status-wrap" title={activeQualityMissingTooltip || undefined}>
                {#if activeQuality.passed}
                  <Badge variant="success" size="xs" dot>
                    {$t('reHarness.harness.writeup.qualityPass')}
                  </Badge>
                {:else}
                  <Badge variant="warning" size="xs" dot>
                    {$t('reHarness.harness.writeup.qualityNeedsExpansion')}
                  </Badge>
                {/if}
              </span>

              {#if activeQuality.estimated}
                <Badge variant="neutral" size="xs">
                  {$t('reHarness.harness.writeup.qualityEstimatedTag')}
                </Badge>
              {/if}

              <div class="quality-pills mono tabular-nums">
                <span class="quality-pill">
                  {$t('reHarness.harness.writeup.qualitySections', { count: activeQuality.sections })}
                </span>
                <span class="quality-pill">
                  {$t('reHarness.harness.writeup.qualityTables', { count: activeQuality.tables })}
                </span>
                <span class="quality-pill">
                  {$t('reHarness.harness.writeup.qualityFigures', { count: activeQuality.figures })}
                </span>
                <span class="quality-pill">
                  {$t('reHarness.harness.writeup.qualityCode', { count: activeQuality.code_blocks })}
                </span>
                <span class="quality-pill">
                  {$t('reHarness.harness.writeup.qualityChars', {
                    count: formatCount(activeQuality.char_count),
                  })}
                </span>
                {#if activeWriteup.format === 'html_arxiv' && activeQuality.has_house_css}
                  <span class="quality-pill quality-pill-ok">
                    <Icon name="check" size={10} />
                    <span>{$t('reHarness.harness.writeup.qualityHouseCss')}</span>
                  </span>
                {/if}
              </div>

              {#if !activeQuality.passed && activeQualityMissing.length > 0}
                <span class="quality-missing-hint mono truncate" title={activeQualityMissingTooltip}>
                  {activeQualityMissing.join(' · ')}
                </span>
              {/if}
            </div>

            <div class="quality-audit-actions">
              <Button
                variant="secondary"
                size="xs"
                icon="refresh"
                loading={generatingWriteup}
                disabled={enabledProfiles.length === 0 || (!activeWriteup.skill_id && !writeupSkillId)}
                on:click={() => handleRegenerateWriteup(activeWriteup)}
              >
                {$t('reHarness.harness.writeup.regenerateFullBtn')}
              </Button>
            </div>
          </div>
        {/if}

        <!-- Safe Output Body (strict sandbox="" iframe for arXiv HTML, zero raw HTML Markdown reader) -->
        {#if activeWriteup.format === 'html_arxiv' && htmlViewMode === 'preview'}
          <div class="arxiv-frame-wrap">
            <iframe
              class="arxiv-preview-frame"
              title={$t('reHarness.harness.writeup.iframeTitle', {
                title: activeWriteup.title || activeWriteup.skill_name || 'arXiv',
              })}
              sandbox=""
              srcdoc={maskPathsInText(activeWriteup.content, $privacyConfig)}
            ></iframe>
          </div>
        {:else if activeWriteup.format !== 'html_arxiv' && mdViewMode === 'preview'}
          <article class="md-reader">
            {#each parsedMarkdownBlocks as block (block.id)}
              {#if block.type === 'heading'}
                {#if block.level === 1}
                  <h1 class="md-h1">
                    {#each parseInlineTokens(block.text) as tok, ti (ti)}
                      {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                    {/each}
                  </h1>
                {:else if block.level === 2}
                  <h2 class="md-h2">
                    {#each parseInlineTokens(block.text) as tok, ti (ti)}
                      {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                    {/each}
                  </h2>
                {:else if block.level === 3}
                  <h3 class="md-h3">
                    {#each parseInlineTokens(block.text) as tok, ti (ti)}
                      {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                    {/each}
                  </h3>
                {:else}
                  <h4 class="md-h4">
                    {#each parseInlineTokens(block.text) as tok, ti (ti)}
                      {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                    {/each}
                  </h4>
                {/if}
              {:else if block.type === 'table'}
                <div class="md-table-wrap">
                  <table class="md-table">
                    <thead>
                      <tr>
                        {#each block.headers as header, ci (ci)}
                          <th style="text-align: {block.alignments[ci] || 'left'}">
                            {#each parseInlineTokens(header) as tok, ti (ti)}
                              {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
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
                              {#each parseInlineTokens(cell) as tok, ti (ti)}
                                {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                              {/each}
                            </td>
                          {/each}
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {:else if block.type === 'mermaid'}
                <div class="md-diagram-card">
                  <div class="md-card-head">
                    <div class="md-card-head-left">
                      <Icon name="layers" size={12} />
                      <Badge variant="purple" size="xs" dot>
                        {$t('reHarness.harness.writeup.mermaidBadge')}
                      </Badge>
                    </div>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="copy"
                      on:click={() => copyCodeBlock(block.code, true)}
                    >
                      {$t('reHarness.harness.writeup.copyCodeBtn')}
                    </Button>
                  </div>
                  <pre class="md-code-pre mono"><code>{block.code}</code></pre>
                </div>
              {:else if block.type === 'code'}
                <div class="md-code-card">
                  <div class="md-card-head">
                    <div class="md-card-head-left">
                      <Icon name="code" size={12} />
                      <Badge variant="neutral" size="xs" mono>
                        {block.lang || $t('reHarness.harness.writeup.codePlainLabel')}
                      </Badge>
                    </div>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon="copy"
                      on:click={() => copyCodeBlock(block.code, false)}
                    >
                      {$t('reHarness.harness.writeup.copyCodeBtn')}
                    </Button>
                  </div>
                  <pre class="md-code-pre mono"><code>{block.code}</code></pre>
                </div>
              {:else if block.type === 'blockquote'}
                <blockquote class="md-blockquote">
                  {#each block.paragraphs as para, pi (pi)}
                    <p>
                      {#each parseInlineTokens(para) as tok, ti (ti)}
                        {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                      {/each}
                    </p>
                  {/each}
                </blockquote>
              {:else if block.type === 'list'}
                {#if block.ordered}
                  <ol class="md-list md-ol">
                    {#each block.items as item, ii (ii)}
                      <li>
                        {#each parseInlineTokens(item) as tok, ti (ti)}
                          {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                        {/each}
                      </li>
                    {/each}
                  </ol>
                {:else}
                  <ul class="md-list md-ul">
                    {#each block.items as item, ii (ii)}
                      <li>
                        {#each parseInlineTokens(item) as tok, ti (ti)}
                          {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                        {/each}
                      </li>
                    {/each}
                  </ul>
                {/if}
              {:else if block.type === 'hr'}
                <hr class="md-hr" />
              {:else if block.type === 'paragraph'}
                <p class="md-p">
                  {#each parseInlineTokens(block.text) as tok, ti (ti)}
                    {#if tok.type === 'code'}<code class="md-inline-code mono">{tok.text}</code>{:else if tok.type === 'bold'}<strong>{tok.text}</strong>{:else if tok.type === 'bold_code'}<strong><code class="md-inline-code mono">{tok.text}</code></strong>{:else if tok.type === 'italic'}<em>{tok.text}</em>{:else if tok.type === 'link'}<button type="button" class="md-link" title={tok.href} on:click={() => handleOpenExternalUrl(tok.href)}>{tok.text}</button>{:else}{tok.text}{/if}
                  {/each}
                </p>
              {/if}
            {/each}
          </article>
        {:else}
          <pre class="writeup-source mono"><code>{maskPathsInText(activeWriteup.content, $privacyConfig)}</code></pre>
        {/if}
      </div>
    {/if}
  </section>
</div>

<!-- Fullscreen arXiv HTML Paper Reading Modal (strict sandbox="" zero scripts) -->
{#if paperFullscreenOpen && activeWriteup && activeWriteup.format === 'html_arxiv'}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div
    class="paper-modal-backdrop"
    transition:fade={{ duration: 130 }}
    on:click|self={() => (paperFullscreenOpen = false)}
  >
    <div
      class="paper-modal-shell"
      role="dialog"
      aria-modal="true"
      aria-label={$t('reHarness.harness.writeup.fullscreenModalAria', {
        title: activeWriteup.title || activeWriteup.skill_name || 'arXiv',
      })}
      transition:scale={{ start: 0.97, duration: 140 }}
    >
      <header class="paper-modal-header">
        <div class="paper-modal-title-group">
          <h4 class="paper-modal-title truncate" title={activeWriteup.title}>
            {activeWriteup.title || activeWriteup.skill_name || activeWriteup.skill_id}
          </h4>
          <div class="paper-modal-badges">
            <Badge variant="purple" size="xs" mono>
              {$t('reHarness.formats.html_arxiv')}
            </Badge>
            {#if activeWriteup.model}
              <Badge variant="neutral" size="xs" mono>{activeWriteup.model}</Badge>
            {/if}
            <Badge variant="success" size="xs" dot>
              {$t('reHarness.harness.writeup.sandboxBadge')}
            </Badge>
            {#if activeQuality}
              <span class="quality-status-wrap" title={activeQualityMissingTooltip || undefined}>
                <Badge variant={activeQuality.passed ? 'success' : 'warning'} size="xs" dot>
                  {activeQuality.passed
                    ? $t('reHarness.harness.writeup.qualityPass')
                    : $t('reHarness.harness.writeup.qualityNeedsExpansion')}
                </Badge>
              </span>
            {/if}
          </div>
        </div>

        <div class="paper-modal-actions">
          <Button
            variant="secondary"
            size="xs"
            icon="copy"
            on:click={() => copyWriteupContent(activeWriteup)}
          >
            {$t('reHarness.harness.writeup.copyHtmlBtn')}
          </Button>
          <Button
            variant="secondary"
            size="xs"
            icon="download"
            on:click={() => downloadWriteup(activeWriteup)}
          >
            {$t('reHarness.harness.writeup.downloadHtmlBtn')}
          </Button>
          <Button
            variant={lastSavedNoteWriteupId === activeWriteup.id ? 'success' : 'secondary'}
            size="xs"
            icon={lastSavedNoteWriteupId === activeWriteup.id ? 'check' : 'bookmark'}
            loading={savingNote}
            on:click={() => handleSaveWriteupToNote(activeWriteup)}
          >
            {#if savingNote}
              {$t('reHarness.harness.writeup.savingNoteBtn')}
            {:else if lastSavedNoteWriteupId === activeWriteup.id}
              {$t('reHarness.harness.writeup.savedNoteBadge')}
            {:else}
              {$t('reHarness.harness.writeup.saveNoteBtn')}
            {/if}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            icon="x"
            on:click={() => (paperFullscreenOpen = false)}
          >
            {$t('reHarness.harness.writeup.exitFullscreenBtn')}
          </Button>
        </div>
      </header>

      <div class="paper-modal-body">
        <iframe
          class="paper-modal-iframe"
          title={$t('reHarness.harness.writeup.iframeTitle', {
            title: activeWriteup.title || activeWriteup.skill_name || 'arXiv',
          })}
          sandbox=""
          srcdoc={activeWriteup.content}
        ></iframe>
      </div>
    </div>
  </div>
{/if}

<style>
  .re-harness-panel {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  /* Banner */
  .case-banner {
    padding: 16px 18px;
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
  }

  .case-banner-left {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
    flex: 1 1 360px;
  }

  .title-row {
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }

  .hero-icon {
    width: 32px;
    height: 32px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 2px;
  }

  .case-banner h2 {
    font-size: var(--text-lg);
    font-weight: 600;
    color: var(--text-primary);
  }

  .subtitle {
    font-size: var(--text-sm);
    color: var(--text-muted);
    margin-top: 2px;
    line-height: var(--leading-normal);
  }

  .case-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .banner-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  /* Unconfigured Banner */
  .unconfigured-card {
    padding: 16px 18px;
    border-color: var(--status-warning-border);
    background: var(--status-warning-bg);
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .unconfigured-icon {
    width: 38px;
    height: 38px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .unconfigured-copy {
    flex: 1 1 260px;
    min-width: 0;
  }

  .unconfigured-copy h3 {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .unconfigured-copy p {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    margin-top: 2px;
  }

  /* Shared Section Layout */
  .section-card {
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .section-group {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .section-head,
  .group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .section-title-stack {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .section-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--text-primary);
  }

  .section-title h3 {
    font-size: var(--text-md);
    font-weight: 600;
  }

  .section-sub {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .group-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  /* Config Blocks */
  .config-block {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .block-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .block-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .muted-count {
    font-weight: 500;
    color: var(--text-muted);
  }

  .mini-links {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .link-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    padding: 0;
  }

  .link-btn:hover:not(:disabled) {
    color: var(--accent-hover);
    text-decoration: underline;
  }

  .link-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .sep {
    color: var(--text-faint);
  }

  /* Multi-Model Selector */
  .model-selector-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 8px;
  }

  .model-check-card {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast);
  }

  .model-check-card:hover:not(.disabled) {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .model-check-card.selected {
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .model-check-card.disabled {
    opacity: 0.52;
    cursor: not-allowed;
  }

  .model-check-card input[type='checkbox'] {
    margin-top: 2px;
    accent-color: var(--accent);
    flex-shrink: 0;
  }

  .model-check-body {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .model-check-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .model-check-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .model-check-sub {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* Skill Chips */
  .subtle-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .skill-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .skill-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .skill-chip:hover:not(:disabled) {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .skill-chip.selected {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .skill-chip:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .chip-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-faint);
  }

  .chip-cat {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .skill-chip.selected .chip-cat {
    color: var(--accent);
  }

  /* Goal & Presets */
  .preset-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .presets-caption {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .preset-btn {
    height: 22px;
    padding: 0 8px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .preset-btn:hover:not(:disabled) {
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .preset-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .cap-textarea {
    width: 100%;
    padding: 9px 11px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
    resize: vertical;
    min-height: 66px;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .cap-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .cap-textarea:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  /* Controls Row */
  .controls-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
  }

  .control-group {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .control-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: var(--leading-tight);
  }

  .segmented-pills {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    gap: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    width: fit-content;
  }

  .seg-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .seg-pill:hover:not(:disabled) {
    color: var(--text-primary);
  }

  .seg-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .seg-pill:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  /* Launch Bar */
  .launch-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
  }

  .auto-writeup-controls {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .inline-check {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-secondary);
    cursor: pointer;
  }

  .inline-check input[type='checkbox'] {
    accent-color: var(--accent);
  }

  .auto-skill-select select {
    min-width: 210px;
  }

  .launch-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* Live Status Strip */
  .live-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 9px 12px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
  }

  .live-strip.is-error {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .live-strip-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1 1 240px;
  }

  .live-message {
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .live-strip-metrics {
    display: inline-flex;
    align-items: center;
    gap: 12px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  /* ==================== SECTION 2: TRIALS GRID ==================== */
  .empty-card {
    padding: 12px;
  }

  .trials-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 12px;
  }

  .trial-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    transition: border-color var(--transition-fast);
  }

  .trial-card.trial-running {
    border-color: var(--accent-border);
  }

  .trial-card.trial-error {
    border-color: var(--status-danger-border);
  }

  .trial-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .trial-model-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }

  .trial-model-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .trial-model-name {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .trial-profile-name {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .trial-status-badges {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    justify-content: flex-end;
    flex-shrink: 0;
  }

  .trial-metrics {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .metric-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
  }

  .trial-tokens {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .trial-error-box {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
    line-height: var(--leading-normal);
  }

  .trial-section {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .trial-section-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted);
  }

  .findings-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .findings-list li {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .bullet-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--accent);
    margin-top: 6px;
    flex-shrink: 0;
  }

  .trial-conclusion {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
  }

  /* Expandable Steps Timeline */
  .trial-timeline-wrap {
    margin-top: auto;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .timeline-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .timeline-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .steps-timeline {
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-height: 320px;
    overflow-y: auto;
    padding-right: 2px;
  }

  .no-steps {
    font-size: var(--text-xs);
    color: var(--text-muted);
    padding: 6px 4px;
  }

  .step-item {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .step-item-head {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .step-idx {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .step-dur {
    margin-left: auto;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .step-detail {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .step-detail-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
  }

  .step-out-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .step-thinking,
  .step-plan {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    white-space: pre-wrap;
  }

  .step-output {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    background: var(--bg-app);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 6px 8px;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 160px;
    overflow-y: auto;
  }

  .step-error {
    font-size: var(--text-2xs);
    color: var(--status-danger);
  }

  /* ==================== SECTION 3: CONSENSUS CARD ==================== */
  .consensus-card {
    border-color: var(--accent-border);
  }

  .synthesizing-banner {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .synth-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .synth-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    margin-top: 2px;
  }

  .exec-summary {
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .summary-eyebrow {
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--accent);
  }

  .exec-summary p {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: var(--leading-relaxed);
  }

  .consensus-columns {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 12px;
  }

  .consensus-box {
    padding: 12px 14px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .agreed-box {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .divergence-box {
    background: var(--status-warning-bg);
    border-color: var(--status-warning-border);
  }

  .box-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .agreed-title {
    color: var(--status-success);
  }

  .divergence-title {
    color: var(--status-warning);
  }

  .box-empty {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .consensus-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .consensus-list li {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .list-icon {
    margin-top: 2px;
    flex-shrink: 0;
  }

  .list-icon.success {
    color: var(--status-success);
  }

  .list-icon.warning {
    color: var(--status-warning);
  }

  .next-steps-block,
  .model-comp-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .next-steps-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .next-steps-list li {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    font-size: var(--text-xs);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .step-num {
    width: 18px;
    height: 18px;
    border-radius: var(--radius-full);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 1px;
  }

  .model-comp-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 8px;
  }

  .model-comp-card {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .model-comp-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--accent);
  }

  .model-comp-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  /* ==================== SECTION 4: WRITEUP STUDIO ==================== */
  .writeup-controls {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .writeup-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 10px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .writeup-trigger-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .writeup-toggles {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }

  .writeup-history {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .history-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .history-pill-item {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    height: 30px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    overflow: hidden;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .history-pill-item:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .history-pill-item.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--text-primary);
  }

  .history-pill-item.confirming {
    border-color: var(--status-danger-border);
  }

  .history-pill-select {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 280px;
    height: 100%;
    padding: 0 8px 0 9px;
    border: none;
    background: transparent;
    color: inherit;
    font: inherit;
    cursor: pointer;
    min-width: 0;
  }

  .history-pill-select:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .history-delete-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 100%;
    padding: 0;
    border: none;
    border-left: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .history-delete-btn:hover:not(:disabled) {
    background: var(--status-danger-bg);
    color: var(--status-danger);
  }

  .history-delete-btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }

  .history-confirm-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 100%;
    padding: 0 5px;
    border-left: 1px solid var(--status-danger-border);
    background: var(--status-danger-bg);
    flex-shrink: 0;
  }

  .history-confirm-btn {
    display: inline-flex;
    align-items: center;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid transparent;
    font-size: var(--text-2xs);
    font-weight: 600;
    line-height: 1;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast),
      opacity var(--transition-fast);
  }

  .history-confirm-btn.danger {
    background: var(--status-danger);
    border-color: var(--status-danger);
    color: var(--text-inverse);
  }

  .history-confirm-btn.danger:hover:not(:disabled) {
    opacity: 0.9;
  }

  .history-confirm-btn.cancel {
    background: var(--bg-elevated);
    border-color: var(--border-default);
    color: var(--text-secondary);
  }

  .history-confirm-btn.cancel:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .history-confirm-btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }

  .history-title {
    font-weight: 500;
  }

  .history-time {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .viewer-delete-confirm {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .writeup-empty {
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-default);
  }

  .writeup-viewer {
    display: flex;
    flex-direction: column;
    gap: 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    padding: 12px;
  }

  .viewer-toolbar {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .viewer-meta {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
    flex: 1 1 240px;
  }

  .viewer-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .viewer-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .viewer-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .saved-path-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .saved-path-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .saved-path-copy {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--text-2xs);
    text-align: left;
    cursor: pointer;
    padding: 0;
  }

  .saved-path-copy:hover {
    color: var(--accent);
    text-decoration: underline;
  }

  /* Quality Audit Telemetry Strip */
  .quality-audit-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 11px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
  }

  .quality-audit-bar.is-pass {
    border-color: var(--status-success-border);
    background: color-mix(in srgb, var(--status-success-bg) 55%, var(--bg-elevated));
  }

  .quality-audit-bar.is-warn {
    border-color: var(--status-warning-border);
    background: color-mix(in srgb, var(--status-warning-bg) 55%, var(--bg-elevated));
  }

  .quality-audit-left {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
    flex: 1 1 320px;
  }

  .quality-status-wrap {
    display: inline-flex;
    align-items: center;
  }

  .quality-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .quality-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 20px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .quality-pill-ok {
    color: var(--status-success);
    border-color: var(--status-success-border);
    background: var(--status-success-bg);
  }

  .quality-missing-hint {
    max-width: 280px;
    font-size: var(--text-2xs);
    color: var(--status-warning);
  }

  .quality-audit-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  /* arXiv Paper Preview Frame */
  .arxiv-frame-wrap {
    border-radius: var(--radius-md);
    overflow: hidden;
    border: 1px solid var(--border-strong);
    background: #ffffff;
    box-shadow: var(--shadow-sm);
  }

  .arxiv-preview-frame {
    display: block;
    width: 100%;
    height: 760px;
    border: none;
    background: #ffffff;
  }

  /* Pure-Svelte Zero Raw-HTML Formatted Markdown Reader */
  .md-reader {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 22px 26px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-primary);
    max-height: 760px;
    overflow-y: auto;
    line-height: var(--leading-relaxed);
  }

  .md-h1 {
    font-size: var(--text-xl);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border-strong);
    margin-top: 4px;
  }

  .md-h2 {
    font-size: var(--text-lg);
    font-weight: 650;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    padding-bottom: 6px;
    border-bottom: 1px solid var(--border-default);
    margin-top: 10px;
  }

  .md-h3 {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
    line-height: var(--leading-tight);
    margin-top: 6px;
  }

  .md-h4 {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-secondary);
    line-height: var(--leading-tight);
    margin-top: 4px;
  }

  .md-p {
    font-size: var(--text-base);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
  }

  .md-p strong,
  .md-list strong,
  .md-blockquote strong,
  .md-table strong {
    color: var(--text-primary);
    font-weight: 600;
  }

  .md-inline-code {
    font-size: 0.9em;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--accent);
    word-break: break-word;
  }

  .history-picker {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
    flex-wrap: wrap;
  }

  .history-select {
    max-width: 240px;
    height: 26px;
    font-size: var(--text-xs);
    padding: 0 22px 0 8px;
  }

  .md-link {
    display: inline;
    background: none;
    border: none;
    padding: 0;
    margin: 0;
    font: inherit;
    color: var(--accent);
    text-decoration: underline;
    text-underline-offset: 2px;
    cursor: pointer;
    text-align: left;
  }

  .md-link:hover {
    color: var(--accent-hover);
  }

  .md-table-wrap {
    width: 100%;
    overflow-x: auto;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
  }

  .md-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--text-sm);
    line-height: var(--leading-normal);
  }

  .md-table th {
    padding: 8px 12px;
    font-weight: 600;
    color: var(--text-primary);
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-strong);
    white-space: nowrap;
  }

  .md-table td {
    padding: 7px 12px;
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border-subtle);
    vertical-align: top;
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

  .md-code-card,
  .md-diagram-card {
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-app);
    overflow: hidden;
  }

  .md-diagram-card {
    border-color: var(--status-purple-border);
    background: color-mix(in srgb, var(--status-purple-bg) 30%, var(--bg-app));
  }

  .md-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg-elevated);
    border-bottom: 1px solid var(--border-subtle);
  }

  .md-diagram-card .md-card-head {
    background: var(--status-purple-bg);
    border-bottom-color: var(--status-purple-border);
  }

  .md-card-head-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-muted);
  }

  .md-diagram-card .md-card-head-left {
    color: var(--status-purple);
  }

  .md-code-pre {
    margin: 0;
    padding: 12px 14px;
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    color: var(--text-primary);
    overflow-x: auto;
    white-space: pre;
  }

  .md-blockquote {
    margin: 0;
    padding: 10px 14px;
    border-left: 3px solid var(--accent);
    border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
    background: var(--accent-soft);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .md-blockquote p {
    font-size: var(--text-sm);
    color: var(--text-primary);
    line-height: var(--leading-normal);
  }

  .md-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-left: 20px;
    font-size: var(--text-base);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
  }

  .md-ul {
    list-style: disc;
  }

  .md-ol {
    list-style: decimal;
  }

  .md-list li::marker {
    color: var(--accent);
  }

  .md-hr {
    border: none;
    border-top: 1px solid var(--border-default);
    margin: 4px 0;
  }

  .writeup-source {
    margin: 0;
    padding: 14px 16px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-app);
    color: var(--text-primary);
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 760px;
    overflow: auto;
  }

  /* Fullscreen arXiv HTML Paper Reading Modal */
  .paper-modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(7, 9, 14, 0.84);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }

  .paper-modal-shell {
    width: 94vw;
    height: 92vh;
    max-width: 1520px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    border-radius: var(--radius-xl);
    border: 1px solid var(--border-strong);
    background: var(--bg-surface);
    box-shadow: var(--shadow-lg);
  }

  .paper-modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 11px 16px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .paper-modal-title-group {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
    flex: 1 1 320px;
  }

  .paper-modal-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    max-width: 460px;
  }

  .paper-modal-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .paper-modal-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .paper-modal-body {
    flex: 1;
    min-height: 0;
    background: #ffffff;
  }

  .paper-modal-iframe {
    display: block;
    width: 100%;
    height: 100%;
    border: none;
    background: #ffffff;
  }
</style>
