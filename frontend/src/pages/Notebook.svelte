<script>
  import { onMount, onDestroy, tick } from 'svelte'
  import { fade, fly } from 'svelte/transition'
  import '../lib/locales/notebook.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import {
    reCases,
    activeRECase,
    notebookTab,
    notebookPreferredTab,
    ARTIFACT_KINDS,
    NOTE_CATEGORIES,
    RE_MODULES,
    refreshRECases,
    selectRECase,
    openNoteDrawer,
    launchGuideStep,
  } from '../lib/notebookState.js'
  import { openRecon } from '../lib/reconState.js'
  import { navigate } from '../lib/navigation.js'
  import {
    SWARM_ROLE_IDS,
    aiSwarmSession,
    aiSwarmRunning,
    loadAISwarmSession,
    startAISwarm,
    steerAISwarm,
  } from '../lib/aiSwarmState.js'
  import { openAICopilot, openAISwarmDrawer } from '../lib/aiAgentState.js'
  import { pendingPlatformCopilotPrompt } from '../lib/platformWorkflow.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatBytes, formatTime } from '../lib/format.js'
  import { hasPrimaryMod } from '../lib/shortcuts.js'
  import { registerCommands } from '../lib/commandPalette.js'

  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import EmptyState from '../components/EmptyState.svelte'
  import Kbd from '../components/Kbd.svelte'
  import CaseBlackboard3D from '../components/CaseBlackboard3D.svelte'

  const api = () => window?.go?.wailsgui?.App

  const FALLBACK_STEPS = [
    { id: 'step-1-defense', order: 1, target_page: 're-defense', target_sub_tab: 'deobf', done: false },
    { id: 'step-2-static', order: 2, target_page: 're-static', target_sub_tab: 'native', done: false },
    { id: 'step-3-trace', order: 3, target_page: 'trace', target_sub_tab: '', done: false },
    { id: 'step-4-dynamic', order: 4, target_page: 'frida', target_sub_tab: '', done: false },
    { id: 'step-5-emulate', order: 5, target_page: 're-emulate', target_sub_tab: 'emulate', done: false },
    { id: 'step-6-deliver', order: 6, target_page: 'gateway', target_sub_tab: '', done: false },
  ]

  // Lifecycle guards
  let destroyed = false
  let loadingCases = false
  let unregisterCmds = null

  // Left Rail state
  let caseSearch = ''
  let caseStatusFilter = 'all' // 'all' | 'active' | 'archived'
  let switchingCaseId = ''
  let confirmDeleteCase = false
  let deletingCase = false

  // Case Create/Edit Modal state
  let showCaseModal = false
  let caseModalMode = 'create' // 'create' | 'edit'
  let caseForm = emptyCaseForm()
  let scanningApk = false
  let apkScanInfo = null
  let savingCase = false
  let apkInputEl = null

  // Guide step toggling state
  let togglingStepId = ''

  // Artifacts tab state
  let artifactSearch = ''
  let artifactKindFilter = 'all'
  let artifactPinnedOnly = false
  let quickArtifact = {
    kind: 'address',
    label: '',
    value: '',
    module: 're-static',
    note: '',
  }
  let addingArtifact = false
  let editingArtifactId = ''
  let editArtifactForm = {
    kind: 'address',
    label: '',
    value: '',
    module: 're-static',
    note: '',
    pinned: false,
  }
  let savingArtifactEdit = false
  let busyArtifactId = ''

  // Notes tab state
  let noteSearch = ''
  let noteCategoryFilter = 'all'
  let noteModuleFilter = 'all'
  let selectedNoteId = ''
  let noteEditorMode = 'idle' // 'idle' | 'create' | 'edit'
  let noteForm = emptyNoteForm()
  let savingNote = false
  let confirmDeleteNote = false
  let deletingNote = false
  let noteTitleEl = null

  // Export Markdown Modal state
  let showExportModal = false
  let exportRedactSecrets = true
  let exportMarkdown = ''
  let loadingExport = false
  let exportOutPath = ''
  let savingExportFile = false
  let exportSavedPath = ''
  let exportSeq = 0

  function emptyCaseForm() {
    return {
      id: '',
      name: '',
      description: '',
      target_apk: '',
      package_name: '',
      target_so: '',
      target_domain: '',
      apk_sha256: '',
      apk_size_bytes: 0,
      native_libs: [],
      status: 'active',
    }
  }

  function emptyNoteForm(moduleName = 're-static') {
    return {
      id: '',
      title: '',
      category: 'observation',
      module: moduleName,
      tagsText: '',
      content: '',
      pinned: false,
    }
  }

  // ==================== Reactive Derived Data ====================
  $: currentCase = $activeRECase
  $: if ($notebookPreferredTab) {
    const pref = $notebookPreferredTab === 'blackboard' ? 'blackboard3d' : $notebookPreferredTab
    notebookTab.set(pref)
    notebookPreferredTab.set('')
  }
  $: activeTab = $notebookTab === 'blackboard' ? 'blackboard3d' : ($notebookTab || 'guide')
  $: caseSwarmBlackboard =
    $aiSwarmSession &&
    (!currentCase?.id || !$aiSwarmSession.case_id || $aiSwarmSession.case_id === currentCase.id) &&
    Array.isArray($aiSwarmSession.blackboard)
      ? $aiSwarmSession.blackboard
      : []
  $: total3DCards = caseSwarmBlackboard.length + allArtifacts.length + allNotes.length

  $: filteredCases = ($reCases || []).filter((c) => {
    if (!c) return false
    if (caseStatusFilter !== 'all' && (c.status || 'active') !== caseStatusFilter) {
      return false
    }
    const q = caseSearch.trim().toLowerCase()
    if (!q) return true
    return (
      String(c.name || '').toLowerCase().includes(q) ||
      String(c.package_name || '').toLowerCase().includes(q) ||
      String(c.target_domain || '').toLowerCase().includes(q) ||
      String(c.target_apk || '').toLowerCase().includes(q)
    )
  })

  $: caseSteps = normalizeSteps(currentCase?.steps)
  $: stepsDoneCount = caseSteps.filter((s) => s.done).length
  $: stepsTotalCount = caseSteps.length || 6
  $: stepsPct = stepsTotalCount > 0 ? Math.round((stepsDoneCount / stepsTotalCount) * 100) : 0
  $: nextPendingStepId = (caseSteps.find((s) => !s.done) || {}).id || ''

  $: allArtifacts = Array.isArray(currentCase?.artifacts) ? currentCase.artifacts : []
  $: artifactKindCounts = computeKindCounts(allArtifacts)
  $: filteredArtifacts = sortPinnedDesc(allArtifacts).filter((art) => {
    if (!art) return false
    if (artifactPinnedOnly && !art.pinned) return false
    if (artifactKindFilter !== 'all' && art.kind !== artifactKindFilter) return false
    const q = artifactSearch.trim().toLowerCase()
    if (!q) return true
    return (
      String(art.label || '').toLowerCase().includes(q) ||
      String(art.value || '').toLowerCase().includes(q) ||
      String(art.note || '').toLowerCase().includes(q) ||
      String(art.module || '').toLowerCase().includes(q) ||
      String(art.kind || '').toLowerCase().includes(q)
    )
  })

  $: allNotes = Array.isArray(currentCase?.notes) ? currentCase.notes : []
  $: filteredNotes = sortPinnedDesc(allNotes).filter((n) => {
    if (!n) return false
    if (noteCategoryFilter !== 'all' && n.category !== noteCategoryFilter) return false
    if (noteModuleFilter !== 'all' && (n.module || 'general') !== noteModuleFilter) return false
    const q = noteSearch.trim().toLowerCase()
    if (!q) return true
    const tagsJoined = Array.isArray(n.tags) ? n.tags.join(' ').toLowerCase() : ''
    return (
      String(n.title || '').toLowerCase().includes(q) ||
      String(n.content || '').toLowerCase().includes(q) ||
      String(n.module || '').toLowerCase().includes(q) ||
      tagsJoined.includes(q)
    )
  })

  $: sortedNativeLibs = sortNativeLibs(caseForm.native_libs)

  // Reset case-scoped local selections when active case changes
  let lastCaseId = '__init__'
  $: if ((currentCase?.id || '') !== lastCaseId) {
    lastCaseId = currentCase?.id || ''
    confirmDeleteCase = false
    editingArtifactId = ''
    selectedNoteId = ''
    noteEditorMode = 'idle'
    confirmDeleteNote = false
    noteForm = emptyNoteForm()
    if (lastCaseId) {
      void loadAISwarmSession(lastCaseId)
    }
  }

  // Register Command Palette entries reactively so labels update on locale change
  $: {
    const _t = $t
    const hasCase = Boolean(currentCase?.id)
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
    if (typeof window !== 'undefined') {
      const cmds = [
        {
          id: 'notebook.new-case',
          label: _t('notebook.commands.newCase'),
          category: _t('notebook.commands.category'),
          icon: 'plus',
          keywords: 'apk case notebook create',
          run: () => openCreateCaseModal(true),
        },
        {
          id: 'notebook.tab-guide',
          label: _t('notebook.commands.tabGuide'),
          category: _t('notebook.commands.category'),
          icon: 'target',
          keywords: 'roadmap guide apk steps',
          run: () => notebookTab.set('guide'),
        },
        {
          id: 'notebook.tab-blackboard3d',
          label: _t('notebook.commands.tabBlackboard3d'),
          category: _t('notebook.commands.category'),
          icon: 'layers',
          keywords: '3d blackboard evidence spatial frida swarm revise rerun 3D 证据黑板',
          run: () => notebookTab.set('blackboard3d'),
        },
        {
          id: 'notebook.tab-artifacts',
          label: _t('notebook.commands.tabArtifacts'),
          category: _t('notebook.commands.category'),
          icon: 'pin',
          keywords: 'evidence artifact address key symbol',
          run: () => notebookTab.set('artifacts'),
        },
        {
          id: 'notebook.tab-notes',
          label: _t('notebook.commands.tabNotes'),
          category: _t('notebook.commands.category'),
          icon: 'file-text',
          keywords: 'notes journal markdown',
          run: () => notebookTab.set('notes'),
        },
      ]
      if (hasCase) {
        cmds.push(
          {
            id: 'notebook.new-note',
            label: _t('notebook.commands.newNote'),
            category: _t('notebook.commands.category'),
            icon: 'edit',
            keywords: 'note write markdown',
            run: () => {
              notebookTab.set('notes')
              startNewNote()
            },
          },
          {
            id: 'notebook.export-report',
            label: _t('notebook.commands.exportReport'),
            category: _t('notebook.commands.category'),
            icon: 'download',
            keywords: 'export markdown report redact',
            run: () => openExportModal(),
          },
        )
      }
      unregisterCmds = registerCommands(cmds)
    }
  }

  // ==================== Pure Helpers ====================
  function normalizeSteps(rawSteps) {
    const list = Array.isArray(rawSteps) && rawSteps.length > 0 ? rawSteps : FALLBACK_STEPS
    return [...list].sort((a, b) => (Number(a?.order) || 0) - (Number(b?.order) || 0))
  }

  function sortPinnedDesc(items) {
    return [...(items || [])].sort((a, b) => {
      if (Boolean(a?.pinned) !== Boolean(b?.pinned)) {
        return a?.pinned ? -1 : 1
      }
      const ta = String(a?.updated_at || a?.created_at || '')
      const tb = String(b?.updated_at || b?.created_at || '')
      return tb.localeCompare(ta)
    })
  }

  function sortNativeLibs(libs) {
    if (!Array.isArray(libs)) return []
    return [...libs].sort((a, b) => {
      const aArm64 = a.includes('arm64-v8a') ? 0 : 1
      const bArm64 = b.includes('arm64-v8a') ? 0 : 1
      if (aArm64 !== bArm64) return aArm64 - bArm64
      return a.localeCompare(b)
    })
  }

  function computeKindCounts(items) {
    const map = {}
    for (const k of ARTIFACT_KINDS) map[k] = 0
    for (const it of items) {
      if (it?.kind && map[it.kind] !== undefined) {
        map[it.kind] += 1
      }
    }
    return map
  }

  function basename(path) {
    const s = String(path || '').trim()
    if (!s) return ''
    const parts = s.split(/[\\/]/)
    return parts[parts.length - 1] || s
  }

  function shortHash(hash) {
    const s = String(hash || '').trim()
    if (s.length <= 14) return s
    return `${s.slice(0, 12)}…`
  }

  function stepIcon(stepId) {
    switch (stepId) {
      case 'step-1-defense':
        return 'shield'
      case 'step-2-static':
        return 'file-code'
      case 'step-3-trace':
        return 'git-branch'
      case 'step-4-dynamic':
        return 'zap'
      case 'step-5-emulate':
        return 'cpu'
      case 'step-6-deliver':
        return 'globe'
      default:
        return 'target'
    }
  }

  function stepTitle(step, currentLocale, tr = translate) {
    const isZh = currentLocale === 'zh-CN'
    const fromBackend = isZh ? step?.title_zh : step?.title_en
    if (fromBackend && String(fromBackend).trim()) return fromBackend
    const key = `notebook.guide.steps.${step?.id}.title`
    const val = tr(key)
    return val === key ? String(step?.id || '') : val
  }

  function stepWhy(step, currentLocale, tr = translate) {
    const key = `notebook.guide.steps.${step?.id}.why`
    const val = tr(key)
    if (val !== key) return val
    const isZh = currentLocale === 'zh-CN'
    return (isZh ? step?.hint_zh : step?.hint_en) || ''
  }

  function stepFocus(step, currentLocale, tr = translate) {
    const isZh = currentLocale === 'zh-CN'
    const backendHint = (isZh ? step?.hint_zh : step?.hint_en) || ''
    const key = `notebook.guide.steps.${step?.id}.focus`
    const val = tr(key)
    if (val !== key) return val
    return backendHint
  }

  function kindVariant(kind) {
    switch (kind) {
      case 'address':
        return 'accent'
      case 'symbol':
        return 'info'
      case 'api':
        return 'success'
      case 'key':
        return 'warning'
      case 'secret':
        return 'danger'
      case 'hook':
        return 'purple'
      default:
        return 'neutral'
    }
  }

  function kindLabel(kind, tr = translate) {
    const k = `notebook.artifacts.kinds.${kind}`
    const val = tr(k)
    return val === k ? String(kind || '') : val
  }

  function categoryVariant(cat) {
    switch (cat) {
      case 'finding':
        return 'success'
      case 'hypothesis':
        return 'purple'
      case 'snippet':
        return 'accent'
      case 'todo':
        return 'warning'
      default:
        return 'info'
    }
  }

  function categoryLabel(cat, tr = translate) {
    const k = `notebook.notes.categories.${cat}`
    const val = tr(k)
    return val === k ? String(cat || '') : val
  }

  function moduleLabel(mod, tr = translate) {
    if (!mod) return tr('notebook.modules.general')
    const k = `notebook.modules.${mod}`
    const val = tr(k)
    return val === k ? String(mod) : val
  }

  function formatNotePreview(content) {
    const text = String(content || '').trim()
    if (!text) return ''
    return text.replace(/\r\n/g, '\n')
  }

  function parseTagsInput(raw) {
    return String(raw || '')
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean)
  }

  function progressRatio(done, total) {
    const tNum = Number(total) || 6
    const dNum = Number(done) || 0
    if (tNum <= 0) return 0
    return Math.min(100, Math.max(0, Math.round((dNum / tNum) * 100)))
  }

  // ==================== Case CRUD & APK Scan ====================
  async function loadAllCases() {
    loadingCases = true
    try {
      await refreshRECases()
    } finally {
      if (!destroyed) loadingCases = false
    }
  }

  async function handleSelectCase(id) {
    if (!id || id === currentCase?.id || switchingCaseId) return
    switchingCaseId = id
    try {
      const updated = await selectRECase(id)
      if (!destroyed && updated?.name) {
        toast.info(translate('notebook.toast.caseSwitched', { name: updated.name }))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.switchCaseFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) switchingCaseId = ''
    }
  }

  async function openCreateCaseModal(focusApk = false) {
    caseModalMode = 'create'
    caseForm = emptyCaseForm()
    apkScanInfo = null
    showCaseModal = true
    if (focusApk) {
      await tick()
      apkInputEl?.focus?.()
    }
  }

  function openEditCaseModal() {
    if (!currentCase) return
    caseModalMode = 'edit'
    caseForm = {
      id: currentCase.id || '',
      name: currentCase.name || '',
      description: currentCase.description || '',
      target_apk: currentCase.target_apk || '',
      package_name: currentCase.package_name || '',
      target_so: currentCase.target_so || '',
      target_domain: currentCase.target_domain || '',
      apk_sha256: currentCase.apk_sha256 || '',
      apk_size_bytes: Number(currentCase.apk_size_bytes) || 0,
      native_libs: Array.isArray(currentCase.native_libs) ? [...currentCase.native_libs] : [],
      status: currentCase.status || 'active',
    }
    apkScanInfo = null
    showCaseModal = true
  }

  function closeCaseModal() {
    showCaseModal = false
    scanningApk = false
  }

  async function handlePickCaseTargetFile() {
    const a = api()
    try {
      let picked = ''
      if (typeof a?.OpenFileDialog === 'function') {
        picked = String(
          (await a.OpenFileDialog(translate('notebook.caseModal.pickTargetTitle'), [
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
      } else if (typeof a?.PickAPKFile === 'function') {
        picked = String((await a.PickAPKFile()) || '').trim()
      } else {
        toast.warning(translate('notebook.errors.filePickerUnavailable'))
        return
      }
      if (destroyed || !picked) return
      const suggestedName = basename(picked).replace(
        /\.(apk|xapk|apks|ipa|wxapkg|har|so|dylib|dll|exe)$/i,
        '',
      )
      caseForm = {
        ...caseForm,
        target_apk: picked,
        name: caseForm.name.trim() ? caseForm.name : suggestedName,
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.apkScanFailed', { error: e?.message || e }))
      }
    }
  }

  async function handlePickCaseBinaryFile() {
    const a = api()
    if (typeof a?.OpenFileDialog !== 'function') {
      toast.warning(translate('notebook.errors.filePickerUnavailable'))
      return
    }
    try {
      const picked = String(
        (await a.OpenFileDialog(translate('notebook.caseModal.pickBinaryTitle'), [
          '*.so',
          '*.dylib',
          '*.dll',
          '*.dex',
          '*.bin',
        ])) || '',
      ).trim()
      if (destroyed || !picked) return
      caseForm = {
        ...caseForm,
        target_so: picked,
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(String(e?.message || e))
      }
    }
  }

  async function handleScanAPK() {
    const apkPath = String(caseForm.target_apk || '').trim()
    if (!apkPath) {
      toast.warning(translate('notebook.errors.apkPathRequired'))
      apkInputEl?.focus?.()
      return
    }
    const a = api()
    if (!a?.InspectAPKForCase) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    scanningApk = true
    try {
      const info = await a.InspectAPKForCase(apkPath)
      if (destroyed) return
      apkScanInfo = info
      const libs = Array.isArray(info?.native_libs) ? info.native_libs : []
      const suggestedName =
        info?.package_name ||
        (info?.file_name ? info.file_name.replace(/\.apk$/i, '') : '') ||
        basename(apkPath).replace(/\.apk$/i, '')

      caseForm = {
        ...caseForm,
        target_apk: info?.apk_path || apkPath,
        name: caseForm.name.trim() ? caseForm.name : suggestedName,
        package_name: info?.package_name || caseForm.package_name,
        apk_sha256: info?.sha256 || caseForm.apk_sha256,
        apk_size_bytes: Number(info?.file_size) || caseForm.apk_size_bytes,
        native_libs: libs,
        target_so: info?.suggested_so || caseForm.target_so || (libs[0] || ''),
      }
      toast.success(
        translate('notebook.toast.apkScanned', {
          libs: libs.length,
          dex: Number(info?.dex_count) || 0,
        }),
      )
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.apkScanFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) scanningApk = false
    }
  }

  async function handleSaveCase() {
    const name = String(caseForm.name || '').trim()
    if (!name) {
      toast.warning(translate('notebook.errors.caseNameRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertRECase) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    savingCase = true
    try {
      const req = {
        id: caseModalMode === 'edit' ? caseForm.id : '',
        name,
        description: String(caseForm.description || '').trim(),
        target_apk: String(caseForm.target_apk || '').trim(),
        package_name: String(caseForm.package_name || '').trim(),
        target_so: String(caseForm.target_so || '').trim(),
        target_domain: String(caseForm.target_domain || '').trim(),
        apk_sha256: String(caseForm.apk_sha256 || '').trim(),
        apk_size_bytes: Number(caseForm.apk_size_bytes) || 0,
        native_libs: Array.isArray(caseForm.native_libs) ? caseForm.native_libs : [],
        status: caseForm.status === 'archived' ? 'archived' : 'active',
      }
      const saved = await a.UpsertRECase(req)
      if (saved?.id && a.SetActiveRECase) {
        await a.SetActiveRECase(saved.id)
      }
      await refreshRECases()
      if (destroyed) return
      showCaseModal = false
      toast.success(
        translate(
          caseModalMode === 'edit' ? 'notebook.toast.caseUpdated' : 'notebook.toast.caseCreated',
          { name: saved?.name || name },
        ),
      )
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveCaseFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) savingCase = false
    }
  }

  async function handleDeleteCase() {
    if (!currentCase?.id) return
    const a = api()
    if (!a?.DeleteRECase) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }
    deletingCase = true
    try {
      await a.DeleteRECase(currentCase.id)
      await refreshRECases()
      if (!destroyed) {
        confirmDeleteCase = false
        toast.success(translate('notebook.toast.caseDeleted'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.deleteCaseFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) deletingCase = false
    }
  }

  // ==================== Guide Steps ====================
  async function handleToggleStep(step) {
    if (!currentCase?.id || !step?.id || togglingStepId) return
    const a = api()
    if (!a?.ToggleRECaseStep) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }
    togglingStepId = step.id
    try {
      const updated = await a.ToggleRECaseStep(currentCase.id, step.id, !step.done)
      if (updated && typeof updated === 'object') {
        activeRECase.set(updated)
      }
      await refreshRECases()
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.toggleStepFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) togglingStepId = ''
    }
  }

  function handleStepQuickNote(step) {
    const title = stepTitle(step, $locale, $t)
    openNoteDrawer({
      tab: 'note',
      module: step?.target_page || 'general',
      category: 'observation',
      title: `[Step ${step?.order || ''}] ${title}`,
    })
  }

  // ==================== Artifacts CRUD ====================
  async function handleAddArtifact() {
    if (!currentCase?.id) return
    const label = String(quickArtifact.label || '').trim()
    const value = String(quickArtifact.value || '').trim()
    if (!label || !value) {
      toast.warning(translate('notebook.errors.artifactRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertREArtifact) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    addingArtifact = true
    try {
      await a.UpsertREArtifact(currentCase.id, {
        id: '',
        kind: quickArtifact.kind || 'address',
        label,
        value,
        module: quickArtifact.module || 'general',
        note: String(quickArtifact.note || '').trim(),
        pinned: false,
      })
      await refreshRECases()
      if (!destroyed) {
        quickArtifact = {
          ...quickArtifact,
          label: '',
          value: '',
          note: '',
        }
        toast.success(translate('notebook.toast.artifactSaved'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveArtifactFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) addingArtifact = false
    }
  }

  function startEditArtifact(art) {
    editingArtifactId = art.id
    editArtifactForm = {
      kind: art.kind || 'address',
      label: art.label || '',
      value: art.value || '',
      module: art.module || 'general',
      note: art.note || '',
      pinned: Boolean(art.pinned),
    }
  }

  function cancelEditArtifact() {
    editingArtifactId = ''
  }

  async function handleSaveArtifactEdit(artId) {
    if (!currentCase?.id || !artId) return
    const label = String(editArtifactForm.label || '').trim()
    const value = String(editArtifactForm.value || '').trim()
    if (!label || !value) {
      toast.warning(translate('notebook.errors.artifactRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertREArtifact) return

    savingArtifactEdit = true
    try {
      await a.UpsertREArtifact(currentCase.id, {
        id: artId,
        kind: editArtifactForm.kind || 'address',
        label,
        value,
        module: editArtifactForm.module || 'general',
        note: String(editArtifactForm.note || '').trim(),
        pinned: Boolean(editArtifactForm.pinned),
      })
      await refreshRECases()
      if (!destroyed) {
        editingArtifactId = ''
        toast.success(translate('notebook.toast.artifactSaved'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveArtifactFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) savingArtifactEdit = false
    }
  }

  async function handleToggleArtifactPin(art) {
    if (!currentCase?.id || !art?.id || busyArtifactId) return
    const a = api()
    if (!a?.UpsertREArtifact) return
    busyArtifactId = art.id
    try {
      await a.UpsertREArtifact(currentCase.id, {
        id: art.id,
        kind: art.kind || 'ioc',
        label: art.label || '',
        value: art.value || '',
        module: art.module || 'general',
        note: art.note || '',
        pinned: !art.pinned,
      })
      await refreshRECases()
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveArtifactFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) busyArtifactId = ''
    }
  }

  async function handleDeleteArtifact(artId) {
    if (!currentCase?.id || !artId || busyArtifactId) return
    const a = api()
    if (!a?.DeleteREArtifact) return
    busyArtifactId = artId
    try {
      await a.DeleteREArtifact(currentCase.id, artId)
      if (editingArtifactId === artId) editingArtifactId = ''
      await refreshRECases()
      if (!destroyed) {
        toast.success(translate('notebook.toast.artifactDeleted'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.deleteArtifactFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) busyArtifactId = ''
    }
  }

  // ==================== Notes CRUD ====================
  async function startNewNote() {
    selectedNoteId = ''
    confirmDeleteNote = false
    noteEditorMode = 'create'
    noteForm = emptyNoteForm(noteModuleFilter !== 'all' ? noteModuleFilter : 're-static')
    await tick()
    noteTitleEl?.focus?.()
  }

  function selectNoteForEdit(note) {
    if (!note) return
    selectedNoteId = note.id
    confirmDeleteNote = false
    noteEditorMode = 'edit'
    noteForm = {
      id: note.id || '',
      title: note.title || '',
      category: note.category || 'observation',
      module: note.module || 'general',
      tagsText: Array.isArray(note.tags) ? note.tags.join(', ') : '',
      content: note.content || '',
      pinned: Boolean(note.pinned),
    }
  }

  async function handleSaveNote() {
    if (!currentCase?.id) return
    const title = String(noteForm.title || '').trim()
    const content = String(noteForm.content || '').trim()
    if (!title && !content) {
      toast.warning(translate('notebook.errors.noteRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertRENote) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    savingNote = true
    try {
      const saved = await a.UpsertRENote(currentCase.id, {
        id: noteEditorMode === 'edit' ? noteForm.id : '',
        title: title || content.split('\n')[0].slice(0, 60),
        category: noteForm.category || 'observation',
        module: noteForm.module || 'general',
        tags: parseTagsInput(noteForm.tagsText),
        content,
        pinned: Boolean(noteForm.pinned),
      })
      await refreshRECases()
      if (!destroyed && saved) {
        selectNoteForEdit(saved)
        toast.success(translate('notebook.toast.noteSaved'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveNoteFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) savingNote = false
    }
  }

  async function handleDeleteNote() {
    if (!currentCase?.id || !noteForm.id) return
    const a = api()
    if (!a?.DeleteRENote) return
    deletingNote = true
    try {
      await a.DeleteRENote(currentCase.id, noteForm.id)
      await refreshRECases()
      if (!destroyed) {
        selectedNoteId = ''
        noteEditorMode = 'idle'
        confirmDeleteNote = false
        noteForm = emptyNoteForm()
        toast.success(translate('notebook.toast.noteDeleted'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.deleteNoteFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) deletingNote = false
    }
  }

  // ==================== Export Markdown Modal ====================
  async function openExportModal() {
    if (!currentCase?.id) return
    showExportModal = true
    exportSavedPath = ''
    exportOutPath = ''
    await loadExportPreview()
  }

  function closeExportModal() {
    showExportModal = false
  }

  async function loadExportPreview() {
    if (!currentCase?.id) return
    const a = api()
    if (!a?.ExportRECaseMarkdown) {
      exportMarkdown = ''
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }
    const seq = ++exportSeq
    loadingExport = true
    try {
      const md = await a.ExportRECaseMarkdown(currentCase.id, Boolean(exportRedactSecrets))
      if (!destroyed && seq === exportSeq) {
        exportMarkdown = typeof md === 'string' ? md : ''
      }
    } catch (e) {
      if (!destroyed && seq === exportSeq) {
        toast.error(translate('notebook.errors.exportFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed && seq === exportSeq) {
        loadingExport = false
      }
    }
  }

  async function handleToggleExportRedact() {
    await loadExportPreview()
  }

  async function handleCopyExportMarkdown() {
    if (!exportMarkdown) return
    await copyToClipboard(exportMarkdown, translate('notebook.toast.reportCopied'))
  }

  async function handleSaveReportToFile() {
    if (!currentCase?.id) return
    const a = api()
    if (!a?.SaveRECaseReportToFile) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }
    savingExportFile = true
    try {
      const savedPath = await a.SaveRECaseReportToFile(
        currentCase.id,
        Boolean(exportRedactSecrets),
        String(exportOutPath || '').trim(),
      )
      if (!destroyed) {
        exportSavedPath = savedPath || exportOutPath
        toast.success(translate('notebook.toast.reportSaved', { path: exportSavedPath }))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveReportFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) savingExportFile = false
    }
  }

  // ==================== Keyboard Shortcuts ====================
  function handleKeydown(e) {
    if (e.key === 'Escape') {
      if (showExportModal) {
        e.preventDefault()
        closeExportModal()
        return
      }
      if (showCaseModal) {
        e.preventDefault()
        closeCaseModal()
        return
      }
    }
    if (hasPrimaryMod(e) && e.key.toLowerCase() === 's') {
      if (activeTab === 'notes' && noteEditorMode !== 'idle' && !showCaseModal && !showExportModal) {
        e.preventDefault()
        handleSaveNote()
      }
    }
  }

  async function handleBlackboard3DChanged(ev) {
    const cid = currentCase?.id || ''
    await Promise.all([
      ev?.session ? Promise.resolve() : (cid ? loadAISwarmSession(cid) : Promise.resolve()),
      refreshRECases(),
    ])
  }

  async function handleBlackboard3DRerun({ roles = [], instruction = '' } = {}) {
    const cid = currentCase?.id || ''
    openAISwarmDrawer({ caseId: cid })
    try {
      if ($aiSwarmRunning) {
        const targetRole = Array.isArray(roles) && roles.length === 1 ? roles[0] : ''
        await steerAISwarm(cid, targetRole, instruction)
        toast.success(translate('blackboard3d.toast.rerunSteered'))
        return
      }
      await startAISwarm({
        case_id: cid,
        goal: $aiSwarmSession?.goal ? '' : instruction,
        follow_up: instruction,
        target_roles: Array.isArray(roles) ? roles : [],
        roles: [...SWARM_ROLE_IDS],
        resume: true,
        locale: $locale,
      })
      toast.success(
        translate('blackboard3d.toast.rerunStarted', {
          roles: (Array.isArray(roles) ? roles : []).join(', '),
        }),
      )
    } catch (err) {
      toast.error(
        translate('blackboard3d.toast.rerunFailed', {
          error: err?.message || err,
        }),
      )
    }
  }

  function handleBlackboard3DAskCipher(promptText) {
    const cid = currentCase?.id || ''
    pendingPlatformCopilotPrompt.set({
      caseId: cid,
      module: 'notebook',
      prompt: String(promptText || '').trim(),
      ts: Date.now(),
    })
    openAICopilot({ caseId: cid, module: 'notebook' })
  }

  function handleBlackboard3DNavigate(moduleId) {
    if (moduleId) navigate(moduleId)
  }

  onMount(() => {
    loadAllCases()
    if (currentCase?.id) {
      void loadAISwarmSession(currentCase.id)
    }
  })

  onDestroy(() => {
    destroyed = true
    if (unregisterCmds) {
      unregisterCmds()
      unregisterCmds = null
    }
  })
</script>

<svelte:window on:keydown={handleKeydown} />

<div class="notebook-page">
  <!-- LEFT CASE RAIL (260px) -->
  <aside class="case-rail">
    <div class="rail-header">
      <div class="rail-title-row">
        <div class="rail-title">
          <Icon name="bookmark" size={15} />
          <span>{$t('notebook.rail.title')}</span>
        </div>
        <Button
          variant="primary"
          size="xs"
          icon="plus"
          on:click={() => openCreateCaseModal(true)}
        >
          {$t('notebook.rail.newCase')}
        </Button>
      </div>

      <div class="rail-search-wrap">
        <span class="search-icon"><Icon name="search" size={13} /></span>
        <input
          type="text"
          class="cap-input rail-search"
          bind:value={caseSearch}
          placeholder={$t('notebook.rail.searchPlaceholder')}
          aria-label={$t('notebook.rail.searchPlaceholder')}
        />
        {#if caseSearch}
          <button
            type="button"
            class="search-clear"
            aria-label={$t('notebook.caseModal.cancelBtn')}
            on:click={() => (caseSearch = '')}
          >
            <Icon name="x" size={12} />
          </button>
        {/if}
      </div>

      <div class="rail-filters">
        {#each ['all', 'active', 'archived'] as st}
          <button
            type="button"
            class="filter-pill"
            class:active={caseStatusFilter === st}
            on:click={() => (caseStatusFilter = st)}
          >
            {st === 'all'
              ? $t('notebook.rail.filterAll')
              : st === 'active'
                ? $t('notebook.rail.filterActive')
                : $t('notebook.rail.filterArchived')}
          </button>
        {/each}
      </div>
    </div>

    <div class="rail-list">
      {#if filteredCases.length === 0}
        <div class="rail-empty">
          <Icon name="folder" size={20} />
          <span>{$t('notebook.rail.emptyCases')}</span>
        </div>
      {:else}
        {#each filteredCases as item (item.id)}
          {@const isSelected = currentCase?.id === item.id}
          {@const pct = progressRatio(item.steps_done, item.steps_total)}
          <button
            type="button"
            class="case-card"
            class:selected={isSelected}
            disabled={switchingCaseId === item.id}
            on:click={() => handleSelectCase(item.id)}
          >
            <div class="case-card-top">
              <span class="case-card-name truncate">{item.name}</span>
              {#if item.status === 'archived'}
                <Badge variant="neutral" size="xs">{$t('notebook.rail.archivedBadge')}</Badge>
              {:else if isSelected}
                <Badge variant="accent" size="xs" dot>{$t('notebook.rail.activeBadge')}</Badge>
              {/if}
            </div>

            {#if item.package_name}
              <div class="case-pkg-pill mono truncate">{item.package_name}</div>
            {:else if item.target_domain}
              <div class="case-pkg-pill mono truncate">{item.target_domain}</div>
            {/if}

            <div class="case-progress-row">
              <div class="case-progress-track">
                <div class="case-progress-fill" style="width: {pct}%"></div>
              </div>
              <span class="case-progress-text tabular-nums">
                {$t('notebook.rail.stepsProgress', {
                  done: item.steps_done || 0,
                  total: item.steps_total || 6,
                })}
              </span>
            </div>

            <div class="case-card-counts">
              <span class="count-chip">
                <Icon name="pin" size={11} />
                <span>{$t('notebook.rail.artifactsCount', { count: item.artifact_count || 0 })}</span>
              </span>
              <span class="count-chip">
                <Icon name="file-text" size={11} />
                <span>{$t('notebook.rail.notesCount', { count: item.note_count || 0 })}</span>
              </span>
            </div>
          </button>
        {/each}
      {/if}
    </div>
  </aside>

  <!-- RIGHT MAIN WORKSPACE -->
  <section class="workspace">
    {#if ($reCases || []).length === 0 && !currentCase && !loadingCases}
      <!-- FRIENDLY ZERO-CASE HERO EMPTY STATE -->
      <div class="hero-empty-wrap">
        <div class="hero-card cap-card">
          <div class="hero-badge-row">
            <Badge variant="accent" size="md">
              <Icon name="sparkles" size={13} />
              <span>{$t('notebook.empty.badge')}</span>
            </Badge>
          </div>
          <h2 class="hero-title">{$t('notebook.empty.heroTitle')}</h2>
          <p class="hero-desc">{$t('notebook.empty.heroDesc')}</p>

          <div class="hero-actions">
            <Button
              variant="primary"
              size="md"
              icon="folder"
              iconRight="arrow-right"
              on:click={() => openCreateCaseModal(true)}
            >
              {$t('notebook.empty.primaryCta')}
            </Button>
            <Button
              variant="secondary"
              size="md"
              icon="plus"
              on:click={() => openCreateCaseModal(false)}
            >
              {$t('notebook.empty.secondaryCta')}
            </Button>
          </div>

          <div class="hero-highlights">
            <div class="highlight-item">
              <div class="highlight-icon"><Icon name="search" size={16} /></div>
              <div class="highlight-title">{$t('notebook.empty.highlights.step1Title')}</div>
              <div class="highlight-desc">{$t('notebook.empty.highlights.step1Desc')}</div>
            </div>
            <div class="highlight-item">
              <div class="highlight-icon"><Icon name="target" size={16} /></div>
              <div class="highlight-title">{$t('notebook.empty.highlights.step2Title')}</div>
              <div class="highlight-desc">{$t('notebook.empty.highlights.step2Desc')}</div>
            </div>
            <div class="highlight-item">
              <div class="highlight-icon"><Icon name="file-text" size={16} /></div>
              <div class="highlight-title">{$t('notebook.empty.highlights.step3Title')}</div>
              <div class="highlight-desc">{$t('notebook.empty.highlights.step3Desc')}</div>
            </div>
          </div>
        </div>
      </div>
    {:else if !currentCase}
      <EmptyState
        icon="bookmark"
        title={$t('notebook.page.title')}
        description={$t('notebook.header.noCaseSelected')}
      >
        <Button variant="primary" size="sm" icon="plus" on:click={() => openCreateCaseModal(true)}>
          {$t('notebook.rail.newCase')}
        </Button>
      </EmptyState>
    {:else}
      <!-- WORKSPACE HEADER -->
      <header class="ws-header">
        <div class="ws-header-main">
          <div class="ws-title-row">
            <h2 class="ws-title truncate">{currentCase.name}</h2>
            <Badge
              variant={currentCase.status === 'archived' ? 'neutral' : 'success'}
              size="xs"
              dot
            >
              {currentCase.status === 'archived'
                ? $t('notebook.header.statusArchived')
                : $t('notebook.header.statusActive')}
            </Badge>
          </div>
          {#if currentCase.description}
            <p class="ws-desc truncate" title={currentCase.description}>{currentCase.description}</p>
          {/if}

          <div class="meta-pills">
            {#if currentCase.target_apk}
              <button
                type="button"
                class="meta-pill"
                title={currentCase.target_apk}
                on:click={() =>
                  copyToClipboard(
                    currentCase.target_apk,
                    translate('notebook.toast.copied', { label: translate('notebook.header.metaApk') }),
                  )}
              >
                <Icon name="box" size={12} />
                <span class="meta-k">{$t('notebook.header.metaApk')}</span>
                <span class="meta-v mono truncate">{basename(currentCase.target_apk)}</span>
                <Icon name="copy" size={11} />
              </button>
            {/if}

            {#if currentCase.package_name}
              <button
                type="button"
                class="meta-pill accent"
                title={$t('notebook.header.copyValue', { label: currentCase.package_name })}
                on:click={() =>
                  copyToClipboard(
                    currentCase.package_name,
                    translate('notebook.toast.copied', { label: translate('notebook.header.metaPackage') }),
                  )}
              >
                <Icon name="layers" size={12} />
                <span class="meta-k">{$t('notebook.header.metaPackage')}</span>
                <span class="meta-v mono truncate">{currentCase.package_name}</span>
                <Icon name="copy" size={11} />
              </button>
            {/if}

            {#if currentCase.target_so}
              <button
                type="button"
                class="meta-pill"
                title={currentCase.target_so}
                on:click={() =>
                  copyToClipboard(
                    currentCase.target_so,
                    translate('notebook.toast.copied', { label: translate('notebook.header.metaSo') }),
                  )}
              >
                <Icon name="cpu" size={12} />
                <span class="meta-k">{$t('notebook.header.metaSo')}</span>
                <span class="meta-v mono truncate">{basename(currentCase.target_so)}</span>
                <Icon name="copy" size={11} />
              </button>
            {/if}

            {#if currentCase.target_domain}
              <div class="meta-pill-group">
                <button
                  type="button"
                  class="meta-pill"
                  title={$t('notebook.header.copyValue', { label: currentCase.target_domain })}
                  on:click={() =>
                    copyToClipboard(
                      currentCase.target_domain,
                      translate('notebook.toast.copied', { label: translate('notebook.header.metaDomain') }),
                    )}
                >
                  <Icon name="globe" size={12} />
                  <span class="meta-k">{$t('notebook.header.metaDomain')}</span>
                  <span class="meta-v mono truncate">{currentCase.target_domain}</span>
                  <Icon name="copy" size={11} />
                </button>
                <button
                  type="button"
                  class="meta-pivot-btn"
                  title={$t('notebook.header.pivotRecon')}
                  on:click={() => openRecon({ target: currentCase.target_domain, tab: 'domain' })}
                >
                  <Icon name="radar" size={12} />
                </button>
              </div>
            {/if}

            {#if currentCase.apk_sha256}
              <button
                type="button"
                class="meta-pill subtle"
                title={currentCase.apk_sha256}
                on:click={() =>
                  copyToClipboard(
                    currentCase.apk_sha256,
                    translate('notebook.toast.copied', { label: translate('notebook.header.metaSha256') }),
                  )}
              >
                <span class="meta-k">{$t('notebook.header.metaSha256')}</span>
                <span class="meta-v mono">{shortHash(currentCase.apk_sha256)}</span>
              </button>
            {/if}

            {#if Array.isArray(currentCase.native_libs) && currentCase.native_libs.length > 0}
              <span class="meta-static-pill">
                <Icon name="code" size={11} />
                <span>{$t('notebook.header.metaLibs', { count: currentCase.native_libs.length })}</span>
              </span>
            {/if}
          </div>
        </div>

        <div class="ws-header-actions">
          <Button
            variant="subtle"
            size="sm"
            icon="plus"
            on:click={() => openNoteDrawer({ tab: 'note', module: 'general' })}
          >
            {$t('notebook.header.quickNote')}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            icon="download"
            on:click={openExportModal}
          >
            {$t('notebook.header.exportMd')}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            icon="edit"
            on:click={openEditCaseModal}
          >
            {$t('notebook.header.editCase')}
          </Button>
          {#if confirmDeleteCase}
            <Button
              variant="danger"
              size="sm"
              icon="trash"
              loading={deletingCase}
              on:click={handleDeleteCase}
            >
              {$t('notebook.header.confirmDelete')}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              on:click={() => (confirmDeleteCase = false)}
            >
              {$t('notebook.header.cancelDelete')}
            </Button>
          {:else}
            <Button
              variant="ghost"
              size="sm"
              iconOnly
              icon="trash"
              title={$t('notebook.header.deleteCase')}
              aria-label={$t('notebook.header.deleteCase')}
              on:click={() => (confirmDeleteCase = true)}
            />
          {/if}
        </div>
      </header>

      <!-- 4-TAB SUB-NAVIGATION -->
      <nav class="subnav" aria-label={$t('notebook.page.title')}>
        <button
          type="button"
          class="subnav-tab"
          class:active={activeTab === 'guide'}
          on:click={() => notebookTab.set('guide')}
        >
          <Icon name="target" size={14} />
          <span>{$t('notebook.tabs.guide')}</span>
          <Badge variant={stepsDoneCount === stepsTotalCount ? 'success' : 'accent'} size="xs" mono>
            {stepsDoneCount}/{stepsTotalCount}
          </Badge>
        </button>

        <button
          type="button"
          class="subnav-tab"
          class:active={activeTab === 'blackboard3d'}
          on:click={() => {
            notebookTab.set('blackboard3d')
            if (currentCase?.id) void loadAISwarmSession(currentCase.id)
          }}
        >
          <Icon name="layers" size={14} />
          <span>{$t('notebook.tabs.blackboard3d')}</span>
          <Badge variant={activeTab === 'blackboard3d' ? 'accent' : 'neutral'} size="xs" mono>
            {total3DCards}
          </Badge>
        </button>

        <button
          type="button"
          class="subnav-tab"
          class:active={activeTab === 'artifacts'}
          on:click={() => notebookTab.set('artifacts')}
        >
          <Icon name="pin" size={14} />
          <span>{$t('notebook.tabs.artifacts')}</span>
          <Badge variant="neutral" size="xs" mono>{allArtifacts.length}</Badge>
        </button>

        <button
          type="button"
          class="subnav-tab"
          class:active={activeTab === 'notes'}
          on:click={() => notebookTab.set('notes')}
        >
          <Icon name="file-text" size={14} />
          <span>{$t('notebook.tabs.notes')}</span>
          <Badge variant="neutral" size="xs" mono>{allNotes.length}</Badge>
        </button>
      </nav>

      <!-- TAB 1: 6-STEP APK GUIDED WORKFLOW -->
      {#if activeTab === 'guide'}
        <div class="tab-scroll">
          <div class="guide-banner cap-card">
            <div class="guide-banner-top">
              <div>
                <h3 class="guide-banner-title">{$t('notebook.guide.bannerTitle')}</h3>
                <p class="guide-banner-desc">{$t('notebook.guide.bannerDesc')}</p>
              </div>
              <div class="guide-progress-box">
                <span class="guide-progress-label tabular-nums">
                  {$t('notebook.guide.progressLabel', {
                    done: stepsDoneCount,
                    total: stepsTotalCount,
                    pct: stepsPct,
                  })}
                </span>
                <div class="guide-progress-track">
                  <div class="guide-progress-fill" style="width: {stepsPct}%"></div>
                </div>
              </div>
            </div>
          </div>

          <div class="steps-timeline">
            {#each caseSteps as step (step.id)}
              {@const isNext = !step.done && step.id === nextPendingStepId}
              <article
                class="step-card cap-card"
                class:done={step.done}
                class:is-next={isNext}
              >
                <div class="step-left-rail">
                  <button
                    type="button"
                    class="step-check-btn"
                    class:checked={step.done}
                    disabled={togglingStepId === step.id}
                    title={$t('notebook.guide.markDone')}
                    aria-label={$t('notebook.guide.markDone')}
                    aria-pressed={step.done}
                    on:click={() => handleToggleStep(step)}
                  >
                    {#if step.done}
                      <Icon name="check" size={14} strokeWidth={2.5} />
                    {:else}
                      <span class="step-num tabular-nums">{step.order}</span>
                    {/if}
                  </button>
                </div>

                <div class="step-body">
                  <div class="step-head">
                    <div class="step-title-group">
                      <span class="step-icon-pill">
                        <Icon name={stepIcon(step.id)} size={14} />
                      </span>
                      <Badge variant={step.done ? 'success' : isNext ? 'accent' : 'neutral'} size="xs" mono>
                        {$t('notebook.guide.stepBadge', { order: step.order })}
                      </Badge>
                      <h4 class="step-title">{stepTitle(step, $locale, $t)}</h4>
                      <Badge variant="neutral" size="xs">
                        {moduleLabel(step.target_page, $t)}
                      </Badge>
                    </div>

                    <div class="step-status-col">
                      {#if step.done && step.completed_at}
                        <span class="step-completed-at mono">
                          <Icon name="check-circle" size={12} />
                          <span>{$t('notebook.guide.completedAt', { time: formatTime(step.completed_at) })}</span>
                        </span>
                      {:else if isNext}
                        <Badge variant="accent" size="xs" dot>
                          {$t('notebook.guide.stepPendingStatus')}
                        </Badge>
                      {/if}
                    </div>
                  </div>

                  <div class="step-guidance-grid">
                    <div class="guidance-box">
                      <span class="guidance-label">
                        <Icon name="info" size={12} />
                        <span>{$t('notebook.guide.whyTitle')}</span>
                      </span>
                      <p class="guidance-text">{stepWhy(step, $locale, $t)}</p>
                    </div>
                    <div class="guidance-box">
                      <span class="guidance-label">
                        <Icon name="search" size={12} />
                        <span>{$t('notebook.guide.focusTitle')}</span>
                      </span>
                      <p class="guidance-text">{stepFocus(step, $locale, $t)}</p>
                    </div>
                  </div>

                  <div class="step-actions">
                    <Button
                      variant={isNext ? 'primary' : 'secondary'}
                      size="sm"
                      icon={stepIcon(step.id)}
                      iconRight="arrow-right"
                      on:click={() => launchGuideStep(step, currentCase)}
                    >
                      {$t('notebook.guide.launchModule')}
                    </Button>

                    {#if step.id === 'step-1-defense'}
                      <Button
                        variant="subtle"
                        size="sm"
                        icon="lock"
                        on:click={() => launchGuideStep(step, currentCase, { deobfView: 'tls' })}
                      >
                        {$t('notebook.guide.openTls')}
                      </Button>
                    {:else if step.id === 'step-2-static'}
                      <Button
                        variant="subtle"
                        size="sm"
                        icon="code"
                        on:click={() => launchGuideStep(step, currentCase, { targetSubTab: 'jadx' })}
                      >
                        {$t('notebook.guide.openJadx')}
                      </Button>
                    {:else if step.id === 'step-5-emulate'}
                      <Button
                        variant="subtle"
                        size="sm"
                        icon="key"
                        on:click={() => launchGuideStep(step, currentCase, { targetPage: 're-crypto' })}
                      >
                        {$t('notebook.guide.openCrypto')}
                      </Button>
                    {/if}

                    <Button
                      variant="ghost"
                      size="sm"
                      icon="edit"
                      on:click={() => handleStepQuickNote(step)}
                    >
                      {$t('notebook.guide.quickNoteBtn')}
                    </Button>
                  </div>
                </div>
              </article>
            {/each}
          </div>
        </div>

      <!-- TAB 2: INTERACTIVE 3D EVIDENCE BLACKBOARD -->
      {:else if activeTab === 'blackboard3d'}
        <div class="blackboard3d-tab-wrap">
          <CaseBlackboard3D
            caseId={currentCase?.id || ''}
            blackboard={caseSwarmBlackboard}
            artifacts={allArtifacts}
            notes={allNotes}
            swarmRunning={$aiSwarmRunning}
            onBlackboardChanged={handleBlackboard3DChanged}
            onRerunPipeline={handleBlackboard3DRerun}
            onAskCipher={handleBlackboard3DAskCipher}
            onNavigateModule={handleBlackboard3DNavigate}
          />
        </div>

      <!-- TAB 3: KEY EVIDENCE BOARD (ARTIFACTS) -->
      {:else if activeTab === 'artifacts'}
        <div class="tab-scroll">
          <!-- Inline Quick-Add Bar -->
          <form class="quick-add-card cap-card" on:submit|preventDefault={handleAddArtifact}>
            <div class="quick-add-head">
              <span class="quick-add-title">
                <Icon name="pin" size={14} />
                <span>{$t('notebook.artifacts.quickAddTitle')}</span>
              </span>
            </div>
            <div class="quick-add-grid">
              <div class="field-col kind-col">
                <label class="field-label" for="qa-kind">{$t('notebook.artifacts.kindLabel')}</label>
                <select id="qa-kind" class="cap-input" bind:value={quickArtifact.kind}>
                  {#each ARTIFACT_KINDS as k}
                    <option value={k}>{kindLabel(k, $t)}</option>
                  {/each}
                </select>
              </div>
              <div class="field-col label-col">
                <label class="field-label" for="qa-label">{$t('notebook.artifacts.labelLabel')}</label>
                <input
                  id="qa-label"
                  type="text"
                  class="cap-input"
                  bind:value={quickArtifact.label}
                  placeholder={$t('notebook.artifacts.labelPlaceholder')}
                />
              </div>
              <div class="field-col value-col">
                <label class="field-label" for="qa-value">{$t('notebook.artifacts.valueLabel')}</label>
                <input
                  id="qa-value"
                  type="text"
                  class="cap-input mono"
                  bind:value={quickArtifact.value}
                  placeholder={$t('notebook.artifacts.valuePlaceholder')}
                />
              </div>
              <div class="field-col mod-col">
                <label class="field-label" for="qa-mod">{$t('notebook.artifacts.moduleLabel')}</label>
                <select id="qa-mod" class="cap-input" bind:value={quickArtifact.module}>
                  {#each RE_MODULES as mod}
                    <option value={mod}>{moduleLabel(mod, $t)}</option>
                  {/each}
                </select>
              </div>
            </div>
            <div class="quick-add-row2">
              <input
                type="text"
                class="cap-input quick-note-input"
                bind:value={quickArtifact.note}
                placeholder={$t('notebook.artifacts.notePlaceholder')}
                aria-label={$t('notebook.artifacts.noteLabel')}
              />
              <Button
                type="submit"
                variant="primary"
                size="sm"
                icon="plus"
                loading={addingArtifact}
              >
                {addingArtifact ? $t('notebook.artifacts.addingBtn') : $t('notebook.artifacts.addBtn')}
              </Button>
            </div>
          </form>

          <!-- Filter Chips & Search Bar -->
          <div class="toolbar-row">
            <div class="chip-bar">
              <button
                type="button"
                class="kind-chip"
                class:active={artifactKindFilter === 'all'}
                on:click={() => (artifactKindFilter = 'all')}
              >
                <span>{$t('notebook.artifacts.filterAll')}</span>
                <span class="chip-count tabular-nums">{allArtifacts.length}</span>
              </button>
              {#each ARTIFACT_KINDS as k}
                <button
                  type="button"
                  class="kind-chip"
                  class:active={artifactKindFilter === k}
                  on:click={() => (artifactKindFilter = k)}
                >
                  <span>{kindLabel(k, $t)}</span>
                  {#if artifactKindCounts[k] > 0}
                    <span class="chip-count tabular-nums">{artifactKindCounts[k]}</span>
                  {/if}
                </button>
              {/each}
            </div>

            <div class="toolbar-right">
              <div class="inline-search">
                <span class="search-icon"><Icon name="search" size={13} /></span>
                <input
                  type="text"
                  class="cap-input search-input"
                  bind:value={artifactSearch}
                  placeholder={$t('notebook.artifacts.searchPlaceholder')}
                  aria-label={$t('notebook.artifacts.searchPlaceholder')}
                />
              </div>
              <Button
                variant="secondary"
                size="xs"
                icon="pin"
                active={artifactPinnedOnly}
                on:click={() => (artifactPinnedOnly = !artifactPinnedOnly)}
              >
                {$t('notebook.artifacts.pinnedOnly')}
              </Button>
              <span class="count-meta tabular-nums">
                {$t('notebook.artifacts.countLabel', {
                  shown: filteredArtifacts.length,
                  total: allArtifacts.length,
                })}
              </span>
            </div>
          </div>

          <!-- Artifact List -->
          {#if allArtifacts.length === 0}
            <EmptyState
              icon="pin"
              title={$t('notebook.artifacts.emptyTitle')}
              description={$t('notebook.artifacts.emptyDesc')}
              compact
            />
          {:else if filteredArtifacts.length === 0}
            <EmptyState
              icon="filter"
              title={$t('notebook.artifacts.noMatchTitle')}
              description={$t('notebook.artifacts.noMatchDesc')}
              compact
            />
          {:else}
            <div class="artifact-list">
              {#each filteredArtifacts as art (art.id)}
                <div class="artifact-card cap-card" class:pinned={art.pinned}>
                  {#if editingArtifactId === art.id}
                    <div class="artifact-edit-form">
                      <div class="quick-add-grid">
                        <div class="field-col kind-col">
                          <label class="field-label" for="edit-art-kind">{$t('notebook.artifacts.kindLabel')}</label>
                          <select id="edit-art-kind" class="cap-input" bind:value={editArtifactForm.kind}>
                            {#each ARTIFACT_KINDS as k}
                              <option value={k}>{kindLabel(k, $t)}</option>
                            {/each}
                          </select>
                        </div>
                        <div class="field-col label-col">
                          <label class="field-label" for="edit-art-label">{$t('notebook.artifacts.labelLabel')}</label>
                          <input id="edit-art-label" type="text" class="cap-input" bind:value={editArtifactForm.label} />
                        </div>
                        <div class="field-col value-col">
                          <label class="field-label" for="edit-art-val">{$t('notebook.artifacts.valueLabel')}</label>
                          <input id="edit-art-val" type="text" class="cap-input mono" bind:value={editArtifactForm.value} />
                        </div>
                        <div class="field-col mod-col">
                          <label class="field-label" for="edit-art-mod">{$t('notebook.artifacts.moduleLabel')}</label>
                          <select id="edit-art-mod" class="cap-input" bind:value={editArtifactForm.module}>
                            {#each RE_MODULES as mod}
                              <option value={mod}>{moduleLabel(mod, $t)}</option>
                            {/each}
                          </select>
                        </div>
                      </div>
                      <div class="quick-add-row2">
                        <input
                          type="text"
                          class="cap-input quick-note-input"
                          bind:value={editArtifactForm.note}
                          placeholder={$t('notebook.artifacts.notePlaceholder')}
                        />
                        <Button
                          variant="primary"
                          size="xs"
                          icon="save"
                          loading={savingArtifactEdit}
                          on:click={() => handleSaveArtifactEdit(art.id)}
                        >
                          {$t('notebook.artifacts.saveEditBtn')}
                        </Button>
                        <Button variant="ghost" size="xs" on:click={cancelEditArtifact}>
                          {$t('notebook.artifacts.cancelEditBtn')}
                        </Button>
                      </div>
                    </div>
                  {:else}
                    <div class="artifact-main">
                      <div class="artifact-head">
                        <Badge variant={kindVariant(art.kind)} size="sm" mono>
                          {kindLabel(art.kind, $t)}
                        </Badge>
                        <span class="artifact-label">{art.label}</span>
                        {#if art.module}
                          <Badge variant="neutral" size="xs">{moduleLabel(art.module, $t)}</Badge>
                        {/if}
                        {#if art.pinned}
                          <span class="pinned-indicator" title={$t('notebook.artifacts.unpinAction')}>
                            <Icon name="pin" size={12} />
                          </span>
                        {/if}
                      </div>

                      <div class="artifact-value-row">
                        <code class="artifact-value mono">{art.value}</code>
                      </div>

                      {#if art.note}
                        <p class="artifact-note">{art.note}</p>
                      {/if}
                    </div>

                    <div class="artifact-actions">
                      <Button
                        variant="ghost"
                        size="xs"
                        iconOnly
                        icon="copy"
                        title={$t('notebook.artifacts.copyAction')}
                        aria-label={$t('notebook.artifacts.copyAction')}
                        on:click={() =>
                          copyToClipboard(
                            art.value,
                            translate('notebook.toast.copied', { label: art.label }),
                          )}
                      />
                      <Button
                        variant="ghost"
                        size="xs"
                        iconOnly
                        icon="pin"
                        active={art.pinned}
                        disabled={busyArtifactId === art.id}
                        title={art.pinned
                          ? $t('notebook.artifacts.unpinAction')
                          : $t('notebook.artifacts.pinAction')}
                        aria-label={art.pinned
                          ? $t('notebook.artifacts.unpinAction')
                          : $t('notebook.artifacts.pinAction')}
                        on:click={() => handleToggleArtifactPin(art)}
                      />
                      <Button
                        variant="ghost"
                        size="xs"
                        iconOnly
                        icon="edit"
                        title={$t('notebook.artifacts.editAction')}
                        aria-label={$t('notebook.artifacts.editAction')}
                        on:click={() => startEditArtifact(art)}
                      />
                      <Button
                        variant="ghost"
                        size="xs"
                        iconOnly
                        icon="trash"
                        disabled={busyArtifactId === art.id}
                        title={$t('notebook.artifacts.deleteAction')}
                        aria-label={$t('notebook.artifacts.deleteAction')}
                        on:click={() => handleDeleteArtifact(art.id)}
                      />
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </div>

      <!-- TAB 3: INVESTIGATION NOTES -->
      {:else if activeTab === 'notes'}
        <div class="notes-workspace">
          <!-- Notes Filter Toolbar -->
          <div class="notes-toolbar">
            <div class="inline-search notes-search">
              <span class="search-icon"><Icon name="search" size={13} /></span>
              <input
                type="text"
                class="cap-input search-input"
                bind:value={noteSearch}
                placeholder={$t('notebook.notes.searchPlaceholder')}
                aria-label={$t('notebook.notes.searchPlaceholder')}
              />
            </div>

            <div class="chip-bar">
              <button
                type="button"
                class="kind-chip"
                class:active={noteCategoryFilter === 'all'}
                on:click={() => (noteCategoryFilter = 'all')}
              >
                {$t('notebook.notes.categoryAll')}
              </button>
              {#each NOTE_CATEGORIES as cat}
                <button
                  type="button"
                  class="kind-chip"
                  class:active={noteCategoryFilter === cat}
                  on:click={() => (noteCategoryFilter = cat)}
                >
                  {categoryLabel(cat, $t)}
                </button>
              {/each}
            </div>

            <select
              class="cap-input module-filter-select"
              bind:value={noteModuleFilter}
              aria-label={$t('notebook.notes.moduleLabel')}
            >
              <option value="all">{$t('notebook.notes.moduleFilterAll')}</option>
              {#each RE_MODULES as mod}
                <option value={mod}>{moduleLabel(mod, $t)}</option>
              {/each}
            </select>

            <Button variant="primary" size="sm" icon="plus" on:click={startNewNote}>
              {$t('notebook.notes.newNoteBtn')}
            </Button>
          </div>

          <!-- Notes Split Pane (List + Editor) -->
          <div class="notes-split">
            <div class="notes-list-col">
              <div class="notes-list-meta">
                <span class="count-meta tabular-nums">
                  {$t('notebook.notes.countLabel', {
                    shown: filteredNotes.length,
                    total: allNotes.length,
                  })}
                </span>
              </div>

              {#if allNotes.length === 0}
                <EmptyState
                  icon="file-text"
                  title={$t('notebook.notes.emptyTitle')}
                  description={$t('notebook.notes.emptyDesc')}
                  compact
                >
                  <Button variant="primary" size="xs" icon="plus" on:click={startNewNote}>
                    {$t('notebook.notes.newNoteBtn')}
                  </Button>
                </EmptyState>
              {:else if filteredNotes.length === 0}
                <EmptyState
                  icon="filter"
                  title={$t('notebook.notes.noMatchTitle')}
                  description={$t('notebook.notes.noMatchDesc')}
                  compact
                />
              {:else}
                <div class="notes-cards">
                  {#each filteredNotes as note (note.id)}
                    <button
                      type="button"
                      class="note-card"
                      class:selected={selectedNoteId === note.id && noteEditorMode === 'edit'}
                      class:pinned={note.pinned}
                      on:click={() => selectNoteForEdit(note)}
                    >
                      <div class="note-card-head">
                        <div class="note-card-badges">
                          {#if note.pinned}
                            <span class="pinned-indicator"><Icon name="pin" size={11} /></span>
                          {/if}
                          <Badge variant={categoryVariant(note.category)} size="xs">
                            {categoryLabel(note.category, $t)}
                          </Badge>
                          {#if note.module}
                            <Badge variant="neutral" size="xs">
                              {moduleLabel(note.module, $t)}
                            </Badge>
                          {/if}
                        </div>
                        <span class="note-time mono">{formatTime(note.updated_at || note.created_at)}</span>
                      </div>

                      <div class="note-card-title truncate">{note.title}</div>

                      {#if note.content}
                        <p class="note-card-preview">{formatNotePreview(note.content)}</p>
                      {/if}

                      {#if Array.isArray(note.tags) && note.tags.length > 0}
                        <div class="note-tags-row">
                          {#each note.tags as tag}
                            <span class="tag-pill mono">#{tag}</span>
                          {/each}
                        </div>
                      {/if}
                    </button>
                  {/each}
                </div>
              {/if}
            </div>

            <div class="note-editor-col cap-card">
              {#if noteEditorMode === 'idle'}
                <EmptyState
                  icon="edit"
                  title={$t('notebook.notes.selectPromptTitle')}
                  description={$t('notebook.notes.selectPromptDesc')}
                >
                  <Button variant="primary" size="sm" icon="plus" on:click={startNewNote}>
                    {$t('notebook.notes.newNoteBtn')}
                  </Button>
                </EmptyState>
              {:else}
                <div class="editor-head">
                  <div class="editor-head-left">
                    <Icon name={noteEditorMode === 'create' ? 'plus' : 'edit'} size={14} />
                    <span class="editor-heading">
                      {noteEditorMode === 'create'
                        ? $t('notebook.notes.editorNewTitle')
                        : $t('notebook.notes.editorEditTitle')}
                    </span>
                  </div>
                  <div class="editor-head-actions">
                    {#if noteForm.content}
                      <Button
                        variant="ghost"
                        size="xs"
                        icon="copy"
                        on:click={() =>
                          copyToClipboard(
                            noteForm.content,
                            translate('notebook.toast.copied', { label: noteForm.title || 'Note' }),
                          )}
                      >
                        {$t('notebook.notes.copyContentBtn')}
                      </Button>
                    {/if}
                    {#if noteEditorMode === 'edit' && noteForm.id}
                      {#if confirmDeleteNote}
                        <Button
                          variant="danger"
                          size="xs"
                          icon="trash"
                          loading={deletingNote}
                          on:click={handleDeleteNote}
                        >
                          {$t('notebook.notes.confirmDeleteBtn')}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          on:click={() => (confirmDeleteNote = false)}
                        >
                          {$t('notebook.header.cancelDelete')}
                        </Button>
                      {:else}
                        <Button
                          variant="ghost"
                          size="xs"
                          icon="trash"
                          on:click={() => (confirmDeleteNote = true)}
                        >
                          {$t('notebook.notes.deleteBtn')}
                        </Button>
                      {/if}
                    {/if}
                  </div>
                </div>

                <div class="editor-body">
                  <div class="field-col">
                    <label class="field-label" for="note-ed-title">{$t('notebook.notes.titleLabel')}</label>
                    <input
                      id="note-ed-title"
                      bind:this={noteTitleEl}
                      type="text"
                      class="cap-input editor-title-input"
                      bind:value={noteForm.title}
                      placeholder={$t('notebook.notes.titlePlaceholder')}
                    />
                  </div>

                  <div class="editor-meta-grid">
                    <div class="field-col">
                      <label class="field-label" for="note-ed-cat">{$t('notebook.notes.categoryLabel')}</label>
                      <select id="note-ed-cat" class="cap-input" bind:value={noteForm.category}>
                        {#each NOTE_CATEGORIES as cat}
                          <option value={cat}>{categoryLabel(cat, $t)}</option>
                        {/each}
                      </select>
                    </div>
                    <div class="field-col">
                      <label class="field-label" for="note-ed-mod">{$t('notebook.notes.moduleLabel')}</label>
                      <select id="note-ed-mod" class="cap-input" bind:value={noteForm.module}>
                        {#each RE_MODULES as mod}
                          <option value={mod}>{moduleLabel(mod, $t)}</option>
                        {/each}
                      </select>
                    </div>
                    <div class="field-col">
                      <label class="field-label" for="note-ed-tags">{$t('notebook.notes.tagsLabel')}</label>
                      <input
                        id="note-ed-tags"
                        type="text"
                        class="cap-input mono"
                        bind:value={noteForm.tagsText}
                        placeholder={$t('notebook.notes.tagsPlaceholder')}
                      />
                    </div>
                  </div>

                  <label class="checkbox-row">
                    <input type="checkbox" bind:checked={noteForm.pinned} />
                    <Icon name="pin" size={12} />
                    <span>{$t('notebook.notes.pinnedLabel')}</span>
                  </label>

                  <div class="field-col editor-content-col">
                    <label class="field-label" for="note-ed-content">{$t('notebook.notes.contentLabel')}</label>
                    <textarea
                      id="note-ed-content"
                      class="cap-input editor-textarea mono"
                      bind:value={noteForm.content}
                      placeholder={$t('notebook.notes.contentPlaceholder')}
                    ></textarea>
                  </div>
                </div>

                <div class="editor-footer">
                  <span class="shortcut-hint">
                    <Kbd keys="Mod+S" size="xs" />
                    <span>{$t('notebook.notes.saveHint')}</span>
                  </span>
                  <Button
                    variant="primary"
                    size="sm"
                    icon="save"
                    loading={savingNote}
                    on:click={handleSaveNote}
                  >
                    {savingNote ? $t('notebook.notes.savingBtn') : $t('notebook.notes.saveBtn')}
                  </Button>
                </div>
              {/if}
            </div>
          </div>
        </div>
      {/if}
    {/if}
  </section>
</div>

<!-- NEW / EDIT CASE MODAL -->
{#if showCaseModal}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div class="modal-backdrop" transition:fade={{ duration: 120 }} on:click|self={closeCaseModal}>
    <div
      class="modal-panel cap-card"
      role="dialog"
      aria-modal="true"
      aria-label={caseModalMode === 'edit'
        ? $t('notebook.caseModal.editTitle')
        : $t('notebook.caseModal.createTitle')}
      transition:fly={{ y: 16, duration: 150 }}
    >
      <header class="modal-header">
        <div>
          <h3 class="modal-title">
            {caseModalMode === 'edit'
              ? $t('notebook.caseModal.editTitle')
              : $t('notebook.caseModal.createTitle')}
          </h3>
          <p class="modal-subtitle">{$t('notebook.caseModal.subtitle')}</p>
        </div>
        <Button
          variant="ghost"
          size="xs"
          iconOnly
          icon="x"
          aria-label={$t('notebook.caseModal.cancelBtn')}
          on:click={closeCaseModal}
        />
      </header>

      <div class="modal-body">
        <!-- APK Path + Quick Scan -->
        <div class="field-col">
          <label class="field-label" for="case-apk-path">{$t('notebook.caseModal.apkPathLabel')}</label>
          <div class="apk-scan-row">
            <input
              id="case-apk-path"
              bind:this={apkInputEl}
              type="text"
              class="cap-input mono apk-input"
              bind:value={caseForm.target_apk}
              placeholder={$t('notebook.caseModal.apkPathPlaceholder')}
            />
            <Button
              variant="secondary"
              size="sm"
              icon="folder"
              on:click={handlePickCaseTargetFile}
            >
              {$t('notebook.caseModal.browseBtn')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon="radar"
              loading={scanningApk}
              on:click={handleScanAPK}
            >
              {scanningApk
                ? $t('notebook.caseModal.scanningApkBtn')
                : $t('notebook.caseModal.scanApkBtn')}
            </Button>
          </div>
        </div>

        {#if apkScanInfo}
          <div class="apk-scan-summary">
            <div class="scan-summary-head">
              <span class="scan-summary-title">
                <Icon name="check-circle" size={13} />
                <span>{$t('notebook.caseModal.scanResultTitle')}</span>
              </span>
              <span class="mono scan-size">{formatBytes(apkScanInfo.file_size)}</span>
            </div>
            <div class="scan-badges">
              <Badge variant="accent" size="xs" mono>
                {$t('notebook.caseModal.scanDexCount', { count: apkScanInfo.dex_count || 0 })}
              </Badge>
              <Badge variant="neutral" size="xs" mono>
                {$t('notebook.caseModal.scanEntries', { count: apkScanInfo.entry_count || 0 })}
              </Badge>
              <Badge variant={apkScanInfo.has_manifest ? 'success' : 'warning'} size="xs">
                {apkScanInfo.has_manifest
                  ? $t('notebook.caseModal.scanManifestYes')
                  : $t('notebook.caseModal.scanManifestNo')}
              </Badge>
              {#if Array.isArray(apkScanInfo.abis) && apkScanInfo.abis.length > 0}
                <Badge variant="info" size="xs" mono>
                  {$t('notebook.caseModal.scanAbis')}: {apkScanInfo.abis.join(', ')}
                </Badge>
              {/if}
            </div>
            {#if apkScanInfo.sha256}
              <div class="scan-sha mono truncate">SHA-256: {apkScanInfo.sha256}</div>
            {/if}
          </div>
        {/if}

        <div class="modal-grid-2">
          <div class="field-col">
            <label class="field-label" for="case-name">{$t('notebook.caseModal.nameLabel')}</label>
            <input
              id="case-name"
              type="text"
              class="cap-input"
              bind:value={caseForm.name}
              placeholder={$t('notebook.caseModal.namePlaceholder')}
            />
          </div>

          <div class="field-col">
            <label class="field-label" for="case-pkg">{$t('notebook.caseModal.packageLabel')}</label>
            <input
              id="case-pkg"
              type="text"
              class="cap-input mono"
              bind:value={caseForm.package_name}
              placeholder={$t('notebook.caseModal.packagePlaceholder')}
            />
          </div>
        </div>

        <div class="field-col">
          <label class="field-label" for="case-so-input">{$t('notebook.caseModal.targetSoLabel')}</label>
          {#if sortedNativeLibs.length > 0}
            <select
              class="cap-input mono so-select"
              value={sortedNativeLibs.includes(caseForm.target_so) ? caseForm.target_so : ''}
              aria-label={$t('notebook.caseModal.targetSoDiscovered', { count: sortedNativeLibs.length })}
              on:change={(e) => {
                if (e.currentTarget.value) {
                  caseForm = { ...caseForm, target_so: e.currentTarget.value }
                }
              }}
            >
              <option value="">
                {$t('notebook.caseModal.targetSoDiscovered', { count: sortedNativeLibs.length })}
              </option>
              {#each sortedNativeLibs as lib}
                <option value={lib}>{lib}</option>
              {/each}
            </select>
          {/if}
          <div class="apk-scan-row">
            <input
              id="case-so-input"
              type="text"
              class="cap-input mono apk-input"
              bind:value={caseForm.target_so}
              placeholder={$t('notebook.caseModal.targetSoPlaceholder')}
            />
            <Button
              variant="secondary"
              size="sm"
              icon="folder"
              on:click={handlePickCaseBinaryFile}
            >
              {$t('notebook.caseModal.browseBtn')}
            </Button>
          </div>
        </div>

        <div class="modal-grid-2">
          <div class="field-col">
            <label class="field-label" for="case-domain">{$t('notebook.caseModal.domainLabel')}</label>
            <input
              id="case-domain"
              type="text"
              class="cap-input mono"
              bind:value={caseForm.target_domain}
              placeholder={$t('notebook.caseModal.domainPlaceholder')}
            />
          </div>

          <div class="field-col">
            <label class="field-label" for="case-status">{$t('notebook.caseModal.statusLabel')}</label>
            <select id="case-status" class="cap-input" bind:value={caseForm.status}>
              <option value="active">{$t('notebook.header.statusActive')}</option>
              <option value="archived">{$t('notebook.header.statusArchived')}</option>
            </select>
          </div>
        </div>

        <div class="field-col">
          <label class="field-label" for="case-desc">{$t('notebook.caseModal.descriptionLabel')}</label>
          <textarea
            id="case-desc"
            class="cap-input modal-textarea"
            rows="3"
            bind:value={caseForm.description}
            placeholder={$t('notebook.caseModal.descriptionPlaceholder')}
          ></textarea>
        </div>
      </div>

      <footer class="modal-footer">
        <Button variant="ghost" size="sm" on:click={closeCaseModal}>
          {$t('notebook.caseModal.cancelBtn')}
        </Button>
        <Button
          variant="primary"
          size="sm"
          icon="save"
          loading={savingCase}
          on:click={handleSaveCase}
        >
          {savingCase
            ? $t('notebook.caseModal.savingBtn')
            : caseModalMode === 'edit'
              ? $t('notebook.caseModal.saveUpdateBtn')
              : $t('notebook.caseModal.saveCreateBtn')}
        </Button>
      </footer>
    </div>
  </div>
{/if}

<!-- EXPORT MARKDOWN PREVIEW MODAL -->
{#if showExportModal}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div class="modal-backdrop" transition:fade={{ duration: 120 }} on:click|self={closeExportModal}>
    <div
      class="modal-panel export-modal cap-card"
      role="dialog"
      aria-modal="true"
      aria-label={$t('notebook.exportModal.title')}
      transition:fly={{ y: 16, duration: 150 }}
    >
      <header class="modal-header">
        <div>
          <h3 class="modal-title">{$t('notebook.exportModal.title')}</h3>
          <p class="modal-subtitle">{$t('notebook.exportModal.subtitle')}</p>
        </div>
        <Button
          variant="ghost"
          size="xs"
          iconOnly
          icon="x"
          aria-label={$t('notebook.exportModal.closeBtn')}
          on:click={closeExportModal}
        />
      </header>

      <div class="modal-body export-body">
        <label class="checkbox-row redact-toggle">
          <input
            type="checkbox"
            bind:checked={exportRedactSecrets}
            on:change={handleToggleExportRedact}
          />
          <Icon name="shield-check" size={14} />
          <span>{$t('notebook.exportModal.redactLabel')}</span>
        </label>

        <div class="export-preview-box">
          {#if loadingExport}
            <div class="export-loading">
              <Icon name="refresh" size={16} />
              <span>{$t('notebook.exportModal.loadingPreview')}</span>
            </div>
          {:else}
            <pre class="export-pre mono">{exportMarkdown}</pre>
          {/if}
        </div>

        <div class="field-col">
          <label class="field-label" for="export-out-path">
            {$t('notebook.exportModal.outPathLabel')}
          </label>
          <input
            id="export-out-path"
            type="text"
            class="cap-input mono"
            bind:value={exportOutPath}
            placeholder={$t('notebook.exportModal.outPathPlaceholder')}
          />
        </div>

        {#if exportSavedPath}
          <div class="saved-notice">
            <Icon name="check-circle" size={14} />
            <span class="mono truncate">
              {$t('notebook.exportModal.savedNotice', { path: exportSavedPath })}
            </span>
          </div>
        {/if}
      </div>

      <footer class="modal-footer">
        <Button variant="ghost" size="sm" on:click={closeExportModal}>
          {$t('notebook.exportModal.closeBtn')}
        </Button>
        <div class="modal-footer-right">
          <Button
            variant="secondary"
            size="sm"
            icon="copy"
            disabled={!exportMarkdown || loadingExport}
            on:click={handleCopyExportMarkdown}
          >
            {$t('notebook.exportModal.copyBtn')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon="download"
            loading={savingExportFile}
            disabled={loadingExport}
            on:click={handleSaveReportToFile}
          >
            {savingExportFile
              ? $t('notebook.exportModal.savingFileBtn')
              : $t('notebook.exportModal.saveFileBtn')}
          </Button>
        </div>
      </footer>
    </div>
  </div>
{/if}

<style>
  .notebook-page {
    display: flex;
    width: 100%;
    height: 100%;
    min-height: 0;
    background: var(--bg-app);
    overflow: hidden;
  }

  /* ==================== Left Case Rail (260px) ==================== */
  .case-rail {
    width: 260px;
    flex-shrink: 0;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-default);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .rail-header {
    padding: 12px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }

  .rail-title-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .rail-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .rail-search-wrap,
  .inline-search {
    position: relative;
    display: flex;
    align-items: center;
  }

  .search-icon {
    position: absolute;
    left: 8px;
    color: var(--text-faint);
    display: inline-flex;
    pointer-events: none;
  }

  .rail-search,
  .search-input {
    width: 100%;
    padding-left: 26px;
    padding-right: 24px;
  }

  .search-clear {
    position: absolute;
    right: 6px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    display: inline-flex;
    padding: 2px;
    border-radius: var(--radius-xs);
  }

  .search-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .rail-filters {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 4px;
    background: var(--bg-input);
    padding: 3px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
  }

  .filter-pill {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-xs);
    font-weight: 500;
    padding: 4px 6px;
    border-radius: var(--radius-xs);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .filter-pill:hover {
    color: var(--text-primary);
  }

  .filter-pill.active {
    background: var(--bg-elevated);
    color: var(--accent);
    font-weight: 600;
  }

  .rail-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .rail-empty {
    padding: 28px 12px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    text-align: center;
    color: var(--text-muted);
    font-size: var(--text-xs);
  }

  .case-card {
    width: 100%;
    text-align: left;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .case-card:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
  }

  .case-card.selected {
    background: var(--bg-active);
    border-color: var(--accent-border);
  }

  .case-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .case-card-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    min-width: 0;
  }

  .case-pkg-pill {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 2px 6px;
    max-width: 100%;
  }

  .case-progress-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .case-progress-track {
    flex: 1;
    height: 4px;
    background: var(--bg-input);
    border-radius: var(--radius-full);
    overflow: hidden;
  }

  .case-progress-fill {
    height: 100%;
    background: var(--accent);
    border-radius: var(--radius-full);
    transition: width var(--transition-base);
  }

  .case-progress-text {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .case-card-counts {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .count-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* ==================== Right Main Workspace ==================== */
  .workspace {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* Hero Empty State */
  .hero-empty-wrap {
    flex: 1;
    overflow-y: auto;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 28px;
  }

  .hero-card {
    max-width: 720px;
    width: 100%;
    padding: 32px;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 14px;
    background:
      radial-gradient(circle at top center, var(--accent-soft), transparent 58%),
      var(--bg-surface);
    border-color: var(--accent-border);
    box-shadow: var(--shadow-md);
  }

  .hero-badge-row {
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .hero-title {
    font-size: var(--text-xl);
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.01em;
  }

  .hero-desc {
    max-width: 560px;
    font-size: var(--text-base);
    color: var(--text-secondary);
    line-height: var(--leading-relaxed);
  }

  .hero-actions {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 4px;
  }

  .hero-highlights {
    width: 100%;
    margin-top: 12px;
    padding-top: 18px;
    border-top: 1px solid var(--border-subtle);
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    text-align: left;
  }

  .highlight-item {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .highlight-icon {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .highlight-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .highlight-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  /* Workspace Header */
  .ws-header {
    padding: 12px 18px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 14px;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .ws-header-main {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }

  .ws-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .ws-title {
    font-size: var(--text-lg);
    font-weight: 600;
    color: var(--text-primary);
  }

  .ws-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    max-width: 720px;
  }

  .meta-pills {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 2px;
  }

  .meta-pill-group {
    display: inline-flex;
    align-items: center;
    gap: 2px;
  }

  .meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 260px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition: border-color var(--transition-fast), color var(--transition-fast), background var(--transition-fast);
  }

  .meta-pill:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .meta-pill.accent {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .meta-pill.subtle {
    background: var(--bg-subtle);
    border-color: var(--border-subtle);
  }

  .meta-k {
    color: var(--text-muted);
    font-size: var(--text-2xs);
    text-transform: uppercase;
    letter-spacing: 0.03em;
    flex-shrink: 0;
  }

  .meta-v {
    min-width: 0;
  }

  .meta-pivot-btn {
    height: 24px;
    width: 24px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--accent);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .meta-pivot-btn:hover {
    background: var(--accent-soft);
    border-color: var(--accent-border);
  }

  .meta-static-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-xs);
  }

  .ws-header-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  /* Sub-navigation */
  .subnav {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 0 18px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    flex-shrink: 0;
  }

  .subnav-tab {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 38px;
    padding: 0 12px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--text-sm);
    font-weight: 500;
    cursor: pointer;
    transition: color var(--transition-fast);
  }

  .subnav-tab:hover {
    color: var(--text-primary);
  }

  .subnav-tab.active {
    color: var(--accent);
    font-weight: 600;
  }

  .subnav-tab.active::after {
    content: '';
    position: absolute;
    left: 8px;
    right: 8px;
    bottom: 0;
    height: 2px;
    border-radius: var(--radius-full);
    background: var(--accent);
  }

  /* Tab Content Containers */
  .blackboard3d-tab-wrap {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 12px 16px 16px;
    overflow: hidden;
  }

  .tab-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 16px 18px 24px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  /* ==================== Tab 1: Guided Roadmap ==================== */
  .guide-banner {
    padding: 14px 16px;
    background:
      linear-gradient(120deg, var(--accent-soft), transparent 45%),
      var(--bg-surface);
    border-color: var(--accent-border);
  }

  .guide-banner-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }

  .guide-banner-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .guide-banner-desc {
    margin-top: 3px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    max-width: 660px;
  }

  .guide-progress-box {
    min-width: 210px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .guide-progress-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--accent);
    text-align: right;
  }

  .guide-progress-track {
    height: 7px;
    border-radius: var(--radius-full);
    background: var(--bg-input);
    overflow: hidden;
  }

  .guide-progress-fill {
    height: 100%;
    border-radius: var(--radius-full);
    background: var(--accent);
    transition: width var(--transition-base);
  }

  .steps-timeline {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .step-card {
    padding: 14px 16px;
    display: flex;
    gap: 14px;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .step-card.is-next {
    border-color: var(--accent-border);
    box-shadow: var(--shadow-sm);
  }

  .step-card.done {
    border-color: var(--status-success-border);
    background: color-mix(in srgb, var(--status-success-bg) 28%, var(--bg-surface));
  }

  .step-left-rail {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding-top: 2px;
    flex-shrink: 0;
  }

  .step-check-btn {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-full);
    border: 1.5px solid var(--border-strong);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .step-check-btn:hover {
    border-color: var(--accent);
    color: var(--accent);
  }

  .step-check-btn.checked {
    background: var(--status-success);
    border-color: var(--status-success);
    color: var(--text-inverse);
  }

  .step-num {
    font-size: var(--text-xs);
    font-weight: 700;
  }

  .step-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .step-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .step-title-group {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .step-icon-pill {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .step-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .step-status-col {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .step-completed-at {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-xs);
    color: var(--status-success);
  }

  .step-guidance-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .guidance-box {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .guidance-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--text-muted);
  }

  .guidance-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .step-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  /* ==================== Tab 2: Evidence Board ==================== */
  .quick-add-card {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .quick-add-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .quick-add-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .quick-add-grid {
    display: grid;
    grid-template-columns: 120px minmax(150px, 1fr) minmax(200px, 1.5fr) 135px;
    gap: 8px;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .field-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .quick-add-row2 {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .quick-note-input {
    flex: 1;
    min-width: 0;
  }

  .toolbar-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .chip-bar {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
  }

  .kind-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .kind-chip:hover {
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .kind-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .chip-count {
    font-size: var(--text-2xs);
    opacity: 0.8;
  }

  .toolbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .toolbar-right .inline-search {
    width: 220px;
  }

  .count-meta {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .artifact-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .artifact-card {
    padding: 11px 14px;
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    transition: border-color var(--transition-fast);
  }

  .artifact-card:hover {
    border-color: var(--border-strong);
  }

  .artifact-card.pinned {
    border-color: var(--accent-border);
  }

  .artifact-edit-form {
    width: 100%;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .artifact-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .artifact-head {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .artifact-label {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .pinned-indicator {
    color: var(--accent);
    display: inline-flex;
    align-items: center;
  }

  .artifact-value-row {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 6px 9px;
    overflow-x: auto;
  }

  .artifact-value {
    font-size: var(--text-xs);
    color: var(--text-primary);
    word-break: break-all;
  }

  .artifact-note {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .artifact-actions {
    display: flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
  }

  /* ==================== Tab 3: Investigation Notes ==================== */
  .notes-workspace {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 12px 18px 16px;
    gap: 12px;
    overflow: hidden;
  }

  .notes-toolbar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .notes-search {
    width: 230px;
  }

  .module-filter-select {
    width: 148px;
  }

  .notes-split {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(260px, 340px) minmax(0, 1fr);
    gap: 12px;
    overflow: hidden;
  }

  .notes-list-col {
    display: flex;
    flex-direction: column;
    min-height: 0;
    gap: 8px;
  }

  .notes-list-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 2px;
    flex-shrink: 0;
  }

  .notes-cards {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding-right: 2px;
  }

  .note-card {
    width: 100%;
    text-align: left;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .note-card:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
  }

  .note-card.selected {
    background: var(--bg-active);
    border-color: var(--accent-border);
  }

  .note-card.pinned:not(.selected) {
    border-color: color-mix(in srgb, var(--accent-border) 60%, var(--border-default));
  }

  .note-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .note-card-badges {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .note-time {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .note-card-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .note-card-preview {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
    white-space: pre-line;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  .note-tags-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
  }

  .tag-pill {
    font-size: var(--text-2xs);
    color: var(--text-secondary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 5px;
  }

  .note-editor-col {
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }

  .editor-head {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-shrink: 0;
  }

  .editor-head-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--accent);
  }

  .editor-heading {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .editor-head-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .editor-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .editor-title-input {
    height: 34px;
    font-size: var(--text-base);
    font-weight: 600;
  }

  .editor-meta-grid {
    display: grid;
    grid-template-columns: 140px 150px minmax(0, 1fr);
    gap: 8px;
  }

  .checkbox-row {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .editor-content-col {
    flex: 1;
    min-height: 180px;
  }

  .editor-textarea {
    flex: 1;
    width: 100%;
    height: auto;
    min-height: 180px;
    padding: 10px 12px;
    line-height: var(--leading-relaxed);
    resize: vertical;
  }

  .editor-footer {
    padding: 10px 14px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-header);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-shrink: 0;
  }

  .shortcut-hint {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* ==================== Modals ==================== */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(0, 0, 0, 0.68);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-panel {
    width: min(620px, 100%);
    max-height: calc(100vh - 48px);
    background: var(--bg-app);
    border-color: var(--border-strong);
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .export-modal {
    width: min(760px, 100%);
  }

  .modal-header {
    padding: 14px 18px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-shrink: 0;
  }

  .modal-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .modal-subtitle {
    margin-top: 2px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .modal-body {
    padding: 16px 18px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .apk-scan-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .apk-input {
    flex: 1;
    min-width: 0;
  }

  .apk-scan-summary {
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .scan-summary-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .scan-summary-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--status-success);
  }

  .scan-size {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .scan-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .scan-sha {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .modal-grid-2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .so-select {
    margin-bottom: 4px;
  }

  .modal-textarea {
    height: auto;
    padding: 8px 10px;
    resize: vertical;
  }

  .modal-footer {
    padding: 12px 18px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-default);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-shrink: 0;
  }

  .modal-footer-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .export-body {
    min-height: 0;
  }

  .redact-toggle {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
  }

  .export-preview-box {
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    min-height: 260px;
    max-height: 46vh;
    overflow: auto;
  }

  .export-loading {
    height: 240px;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    color: var(--text-muted);
    font-size: var(--text-sm);
  }

  .export-pre {
    padding: 12px 14px;
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    color: var(--text-secondary);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .saved-notice {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-success-bg);
    border: 1px solid var(--status-success-border);
    color: var(--status-success);
    font-size: var(--text-xs);
  }

  @media (max-width: 980px) {
    .step-guidance-grid,
    .hero-highlights,
    .quick-add-grid,
    .notes-split,
    .editor-meta-grid,
    .modal-grid-2 {
      grid-template-columns: 1fr;
    }
  }
</style>
