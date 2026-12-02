import { writable, get } from 'svelte/store'
import './locales/onboarding.js'
import { navigate, setStageSubTab, pipelineHubTab } from './navigation.js'
import { activeRECase, refreshRECases } from './notebookState.js'
import { openAISwarmDrawer } from './aiAgentState.js'
import {
  pipelineSnapshot,
  refreshPipelineSnapshot,
  openParityCheck,
  openPromoteModal,
} from './pipelineState.js'
import { translate } from './i18n.js'
import { toast } from './toast.js'

export const ONBOARDING_STORAGE_KEY = 'cap.ui.onboarding.v1'

export const VALID_SCENARIOS = ['ai-swarm', 'apk-only', 'live-device', 'demo']
const DEFAULT_SCENARIO = 'ai-swarm'

const DEFAULT_ONBOARDING_STATE = {
  seenWelcome: false,
  scenario: '',
  checklistOpen: true,
  checklistDismissed: false,
  stageGuideOpen: {},
  manualDone: {},
}

function normalizeScenario(raw, fallback = '') {
  const s = String(raw || '').trim().toLowerCase()
  return VALID_SCENARIOS.includes(s) ? s : fallback
}

function loadPersistedState() {
  try {
    if (typeof localStorage === 'undefined') {
      return { ...DEFAULT_ONBOARDING_STATE }
    }
    const raw = localStorage.getItem(ONBOARDING_STORAGE_KEY)
    if (!raw) return { ...DEFAULT_ONBOARDING_STATE }
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') {
      return { ...DEFAULT_ONBOARDING_STATE }
    }
    return {
      seenWelcome: Boolean(parsed.seenWelcome),
      scenario: normalizeScenario(parsed.scenario, ''),
      checklistOpen: typeof parsed.checklistOpen === 'boolean' ? parsed.checklistOpen : true,
      checklistDismissed: Boolean(parsed.checklistDismissed),
      stageGuideOpen:
        parsed.stageGuideOpen && typeof parsed.stageGuideOpen === 'object' && !Array.isArray(parsed.stageGuideOpen)
          ? { ...parsed.stageGuideOpen }
          : {},
      manualDone:
        parsed.manualDone && typeof parsed.manualDone === 'object' && !Array.isArray(parsed.manualDone)
          ? { ...parsed.manualDone }
          : {},
    }
  } catch (_) {
    return { ...DEFAULT_ONBOARDING_STATE }
  }
}

function persistState(val) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(ONBOARDING_STORAGE_KEY, JSON.stringify(val))
    }
  } catch (_) {}
}

const initialState = loadPersistedState()

export const onboardingState = writable(initialState)
export const welcomeModalOpen = writable(false)
export const tourActive = writable(false)
export const tourStepIndex = writable(0)
export const tourScenario = writable(normalizeScenario(initialState.scenario, DEFAULT_SCENARIO))
export const demoLoading = writable(false)

onboardingState.subscribe((val) => {
  persistState(val)
})

function makeTourStep(id, stagePage, opts = {}) {
  const i18nKey = opts.i18nKey || id
  return {
    id,
    stagePage,
    subTab: opts.subTab || '',
    hubTab: opts.hubTab || '',
    selector: opts.selector || '',
    titleKey: `onboarding.tour.steps.${i18nKey}.title`,
    whatKey: `onboarding.tour.steps.${i18nKey}.what`,
    whyKey: `onboarding.tour.steps.${i18nKey}.why`,
    outputKey: `onboarding.tour.steps.${i18nKey}.output`,
  }
}

const TOUR_TRACKS = {
  'ai-swarm': [
    makeTourStep('swarm-intake', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="pipeline-intake"]',
      i18nKey: 'swarmIntake',
    }),
    makeTourStep('swarm-proxy-device', 'capture-hub', {
      subTab: 'capture',
      selector: '[data-tour="topbar-proxy"]',
      i18nKey: 'swarmProxyDevice',
    }),
    makeTourStep('swarm-launch', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="topbar-ai"]',
      i18nKey: 'swarmLaunch',
    }),
    makeTourStep('swarm-steer', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="topbar-ai"]',
      i18nKey: 'swarmSteer',
    }),
    makeTourStep('swarm-deploy', 'publish-hub', {
      subTab: 'gateway',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'swarmDeploy',
    }),
    makeTourStep('swarm-writeup', 'pipeline', {
      hubTab: 'harness',
      selector: '[data-tour="pipeline-tabs"]',
      i18nKey: 'swarmWriteup',
    }),
  ],
  'apk-only': [
    makeTourStep('welcome-hub', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="pipeline-dag"]',
      i18nKey: 'apkWelcomeHub',
    }),
    makeTourStep('intake-apk', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="pipeline-intake"]',
      i18nKey: 'intakeApk',
    }),
    makeTourStep('stage-reverse', 'reverse-hub', {
      subTab: 're-static',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'stageReverse',
    }),
    makeTourStep('stage-emulate', 'reverse-hub', {
      subTab: 're-emulate',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'stageEmulate',
    }),
    makeTourStep('parity-promote', 'pipeline', {
      hubTab: 'parity',
      selector: '[data-tour="pipeline-parity"]',
      i18nKey: 'parityPromote',
    }),
    makeTourStep('quick-note', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="topbar-note"]',
      i18nKey: 'quickNote',
    }),
  ],
  'live-device': [
    makeTourStep('welcome-hub', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="pipeline-mode"]',
      i18nKey: 'liveWelcomeHub',
    }),
    makeTourStep('stage-intake-proxy', 'capture-hub', {
      subTab: 'capture',
      selector: '[data-tour="topbar-proxy"]',
      i18nKey: 'stageIntakeProxy',
    }),
    makeTourStep('stage-traffic-flows', 'capture-hub', {
      subTab: 'flows',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'stageTrafficFlows',
    }),
    makeTourStep('stage-reverse-dynamic', 'reverse-hub', {
      subTab: 'trace',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'stageReverseDynamic',
    }),
    makeTourStep('parity-promote', 'pipeline', {
      hubTab: 'parity',
      selector: '[data-tour="pipeline-parity"]',
      i18nKey: 'parityPromote',
    }),
    makeTourStep('stage-gateway', 'publish-hub', {
      subTab: 'gateway',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'stageGateway',
    }),
  ],
  demo: [
    makeTourStep('demo-dag', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="pipeline-dag"]',
      i18nKey: 'demoDag',
    }),
    makeTourStep('demo-notebook', 'pipeline', {
      hubTab: 'notebook',
      selector: '[data-tour="pipeline-tabs"]',
      i18nKey: 'demoNotebook',
    }),
    makeTourStep('demo-static', 'reverse-hub', {
      subTab: 're-static',
      selector: '[data-tour="stage-bar"]',
      i18nKey: 'demoStatic',
    }),
    makeTourStep('demo-parity', 'pipeline', {
      hubTab: 'parity',
      selector: '[data-tour="pipeline-parity"]',
      i18nKey: 'demoParity',
    }),
    makeTourStep('demo-promote', 'pipeline', {
      hubTab: 'parity',
      selector: '[data-tour="pipeline-promote"]',
      i18nKey: 'demoPromote',
    }),
    makeTourStep('demo-cmd-palette', 'pipeline', {
      hubTab: 'overview',
      selector: '[data-tour="topbar-cmd"]',
      i18nKey: 'demoCmdPalette',
    }),
  ],
}

export function getTourSteps(scenario) {
  const key = normalizeScenario(scenario, DEFAULT_SCENARIO)
  return TOUR_TRACKS[key] || TOUR_TRACKS[DEFAULT_SCENARIO]
}

export const STAGE_GUIDES = {
  '01': {
    stageNum: '01',
    icon: 'radar',
    summaryKey: 'onboarding.stageGuides.01.summary',
    inputKey: 'onboarding.stageGuides.01.input',
    actionsKey: 'onboarding.stageGuides.01.actions',
    outputKey: 'onboarding.stageGuides.01.output',
    pitfallKey: 'onboarding.stageGuides.01.pitfall',
  },
  '02': {
    stageNum: '02',
    icon: 'activity',
    summaryKey: 'onboarding.stageGuides.02.summary',
    inputKey: 'onboarding.stageGuides.02.input',
    actionsKey: 'onboarding.stageGuides.02.actions',
    outputKey: 'onboarding.stageGuides.02.output',
    pitfallKey: 'onboarding.stageGuides.02.pitfall',
  },
  '03': {
    stageNum: '03',
    icon: 'git-branch',
    summaryKey: 'onboarding.stageGuides.03.summary',
    inputKey: 'onboarding.stageGuides.03.input',
    actionsKey: 'onboarding.stageGuides.03.actions',
    outputKey: 'onboarding.stageGuides.03.output',
    pitfallKey: 'onboarding.stageGuides.03.pitfall',
  },
  '04': {
    stageNum: '04',
    icon: 'cpu',
    summaryKey: 'onboarding.stageGuides.04.summary',
    inputKey: 'onboarding.stageGuides.04.input',
    actionsKey: 'onboarding.stageGuides.04.actions',
    outputKey: 'onboarding.stageGuides.04.output',
    pitfallKey: 'onboarding.stageGuides.04.pitfall',
  },
  '05': {
    stageNum: '05',
    icon: 'globe',
    summaryKey: 'onboarding.stageGuides.05.summary',
    inputKey: 'onboarding.stageGuides.05.input',
    actionsKey: 'onboarding.stageGuides.05.actions',
    outputKey: 'onboarding.stageGuides.05.output',
    pitfallKey: 'onboarding.stageGuides.05.pitfall',
  },
}

const CHECKLIST_CATALOG = {
  'case-created': {
    id: 'case-created',
    titleKey: 'onboarding.checklist.items.case-created.title',
    descKey: 'onboarding.checklist.items.case-created.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'overview',
    detect: (ctx) => Boolean(ctx?.activeCase?.id),
  },
  'apk-intake': {
    id: 'apk-intake',
    titleKey: 'onboarding.checklist.items.apk-intake.title',
    descKey: 'onboarding.checklist.items.apk-intake.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'overview',
    detect: (ctx) => {
      const intake = ctx?.snapshot?.last_intake
      if (intake && !intake.error && (intake.run_id || intake.completed_at || intake.success)) {
        return true
      }
      return Boolean(ctx?.activeCase?.id && ctx?.activeCase?.target_apk)
    },
  },
  'ai-swarm-launch': {
    id: 'ai-swarm-launch',
    titleKey: 'onboarding.checklist.items.ai-swarm-launch.title',
    descKey: 'onboarding.checklist.items.ai-swarm-launch.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'overview',
    detect: (ctx) => {
      const sess = ctx?.swarmSession
      if (!sess) return false
      return Boolean(
        (Array.isArray(sess.lanes) && sess.lanes.length > 0) ||
          (sess.status && sess.status !== 'idle'),
      )
    },
    runAction: (ctx) => {
      openAISwarmDrawer({ caseId: ctx?.activeCase?.id || get(activeRECase)?.id || '' })
    },
  },
  'ai-swarm-milestones': {
    id: 'ai-swarm-milestones',
    titleKey: 'onboarding.checklist.items.ai-swarm-milestones.title',
    descKey: 'onboarding.checklist.items.ai-swarm-milestones.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'overview',
    detect: (ctx) => {
      const sess = ctx?.swarmSession
      if (!sess) return false
      const milestoneVals =
        sess.milestones && typeof sess.milestones === 'object'
          ? Object.values(sess.milestones)
          : []
      return Boolean(
        milestoneVals.some((status) => status === 'verified') ||
          (Array.isArray(sess.blackboard) && sess.blackboard.length > 0) ||
          (Array.isArray(sess.steering_history) && sess.steering_history.length > 0),
      )
    },
    runAction: (ctx) => {
      openAISwarmDrawer({ caseId: ctx?.activeCase?.id || get(activeRECase)?.id || '' })
    },
  },
  'gateway-deploy': {
    id: 'gateway-deploy',
    titleKey: 'onboarding.checklist.items.gateway-deploy.title',
    descKey: 'onboarding.checklist.items.gateway-deploy.desc',
    targetPage: 'publish-hub',
    targetSubTab: 'gateway',
    hubTab: '',
    detect: (ctx) => {
      const ms = ctx?.swarmSession?.milestones
      if (ms?.parity_verified === 'verified' || ms?.service_deployed === 'verified') {
        return true
      }
      const snap = ctx?.snapshot
      if (snap?.promoted_signer_id || snap?.promoted_route_slug) {
        return true
      }
      const stages = Array.isArray(snap?.stages) ? snap.stages : []
      const stage5 = stages.find(
        (st) => st?.id === 'stage-5-gateway' || Number(st?.order) === 5,
      )
      return Boolean(
        stage5 &&
          (stage5.status === 'done' ||
            stage5.status === 'completed' ||
            stage5.status === 'verified'),
      )
    },
  },
  'writeup-report': {
    id: 'writeup-report',
    titleKey: 'onboarding.checklist.items.writeup-report.title',
    descKey: 'onboarding.checklist.items.writeup-report.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'harness',
    detect: (ctx) =>
      Boolean(Array.isArray(ctx?.harnessRun?.writeups) && ctx.harnessRun.writeups.length > 0),
  },
  'proxy-running': {
    id: 'proxy-running',
    titleKey: 'onboarding.checklist.items.proxy-running.title',
    descKey: 'onboarding.checklist.items.proxy-running.desc',
    targetPage: 'capture-hub',
    targetSubTab: 'capture',
    hubTab: '',
    detect: (ctx) => Boolean(ctx?.proxyRunning),
  },
  'traffic-captured': {
    id: 'traffic-captured',
    titleKey: 'onboarding.checklist.items.traffic-captured.title',
    descKey: 'onboarding.checklist.items.traffic-captured.desc',
    targetPage: 'capture-hub',
    targetSubTab: 'flows',
    hubTab: '',
    detect: (ctx) => Number(ctx?.flowCount || 0) > 0,
  },
  'reverse-artifacts': {
    id: 'reverse-artifacts',
    titleKey: 'onboarding.checklist.items.reverse-artifacts.title',
    descKey: 'onboarding.checklist.items.reverse-artifacts.desc',
    targetPage: 'reverse-hub',
    targetSubTab: 're-static',
    hubTab: '',
    detect: (ctx) => (ctx?.activeCase?.artifacts?.length || 0) >= 2,
  },
  'notes-recorded': {
    id: 'notes-recorded',
    titleKey: 'onboarding.checklist.items.notes-recorded.title',
    descKey: 'onboarding.checklist.items.notes-recorded.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'notebook',
    detect: (ctx) => (ctx?.activeCase?.notes?.length || 0) >= 1,
  },
  'parity-matched': {
    id: 'parity-matched',
    titleKey: 'onboarding.checklist.items.parity-matched.title',
    descKey: 'onboarding.checklist.items.parity-matched.desc',
    targetPage: 'pipeline',
    targetSubTab: '',
    hubTab: 'parity',
    detect: (ctx) => Boolean(ctx?.snapshot?.last_parity?.matched),
  },
  'signer-promoted': {
    id: 'signer-promoted',
    titleKey: 'onboarding.checklist.items.signer-promoted.title',
    descKey: 'onboarding.checklist.items.signer-promoted.desc',
    targetPage: 'publish-hub',
    targetSubTab: 'gateway',
    hubTab: '',
    detect: (ctx) => Boolean(ctx?.snapshot?.promoted_signer_id),
  },
}

const SCENARIO_CHECKLIST_IDS = {
  'ai-swarm': [
    'apk-intake',
    'ai-swarm-launch',
    'ai-swarm-milestones',
    'gateway-deploy',
    'writeup-report',
  ],
  'apk-only': [
    'case-created',
    'apk-intake',
    'reverse-artifacts',
    'notes-recorded',
    'parity-matched',
    'signer-promoted',
  ],
  'live-device': [
    'proxy-running',
    'traffic-captured',
    'case-created',
    'reverse-artifacts',
    'parity-matched',
    'signer-promoted',
  ],
  demo: [
    'case-created',
    'apk-intake',
    'reverse-artifacts',
    'notes-recorded',
    'parity-matched',
    'signer-promoted',
  ],
}

export const SCENARIO_CHECKLISTS = SCENARIO_CHECKLIST_IDS

export function buildOnboardingChecklist(scenario, ctx = {}) {
  const key = normalizeScenario(scenario, DEFAULT_SCENARIO)
  const ids = SCENARIO_CHECKLIST_IDS[key] || SCENARIO_CHECKLIST_IDS[DEFAULT_SCENARIO]
  const manualMap = ctx?.manualDone && typeof ctx.manualDone === 'object' ? ctx.manualDone : {}

  return ids.map((id) => {
    const def = CHECKLIST_CATALOG[id]
    const autoDetected = Boolean(def.detect(ctx))
    const hasManualOverride = typeof manualMap[id] === 'boolean'
    const done = hasManualOverride ? manualMap[id] : autoDetected
    const resolvedSubTab =
      id === 'reverse-artifacts' && key === 'live-device' ? 'trace' : def.targetSubTab
    const resolvedPage =
      id === 'signer-promoted' && key === 'demo' ? 'pipeline' : def.targetPage
    const resolvedHubTab =
      id === 'signer-promoted' && key === 'demo' ? 'parity' : def.hubTab

    return {
      id: def.id,
      titleKey: def.titleKey,
      descKey: def.descKey,
      done,
      autoDetected,
      targetPage: resolvedPage,
      targetSubTab: resolvedSubTab,
      hubTab: resolvedHubTab,
      runAction: typeof def.runAction === 'function' ? def.runAction : null,
    }
  })
}

export const getChecklistItems = buildOnboardingChecklist

export function maybeAutoOpenWelcome(hasExistingCases) {
  const state = get(onboardingState)
  if (!state.seenWelcome && !hasExistingCases) {
    welcomeModalOpen.set(true)
    return true
  }
  return false
}

export function openWelcomeModal() {
  tourActive.set(false)
  welcomeModalOpen.set(true)
}

export function closeWelcomeModal(markSeen = true) {
  welcomeModalOpen.set(false)
  if (markSeen) {
    onboardingState.update((prev) => ({
      ...prev,
      seenWelcome: true,
    }))
  }
}

export function selectScenario(scenario, { startTourNow = true } = {}) {
  const resolved = normalizeScenario(scenario, DEFAULT_SCENARIO)
  onboardingState.update((prev) => ({
    ...prev,
    seenWelcome: true,
    scenario: resolved,
    checklistDismissed: false,
    checklistOpen: true,
  }))
  tourScenario.set(resolved)
  welcomeModalOpen.set(false)

  if (startTourNow) {
    startTour(resolved)
  }
}

export function startTour(scenario) {
  const state = get(onboardingState)
  const resolved = normalizeScenario(scenario || state.scenario || get(tourScenario), DEFAULT_SCENARIO)
  tourScenario.set(resolved)
  tourStepIndex.set(0)
  welcomeModalOpen.set(false)
  onboardingState.update((prev) => ({
    ...prev,
    seenWelcome: true,
    scenario: prev.scenario || resolved,
  }))
  tourActive.set(true)
}

export function goToTourStep(index) {
  const steps = getTourSteps(get(tourScenario))
  if (!steps.length) return
  const clamped = Math.max(0, Math.min(steps.length - 1, Number(index) || 0))
  tourStepIndex.set(clamped)
}

export function nextTourStep() {
  const steps = getTourSteps(get(tourScenario))
  const cur = get(tourStepIndex)
  if (cur + 1 >= steps.length) {
    stopTour(true)
    return
  }
  tourStepIndex.set(cur + 1)
}

export function prevTourStep() {
  const cur = get(tourStepIndex)
  if (cur > 0) {
    tourStepIndex.set(cur - 1)
  }
}

export function stopTour(markCompleted = false) {
  tourActive.set(false)
  if (markCompleted) {
    onboardingState.update((prev) => ({
      ...prev,
      seenWelcome: true,
      checklistDismissed: false,
    }))
    toast.success(translate('onboarding.toast.tourFinished'))
  }
}

export function toggleChecklistOpen() {
  onboardingState.update((prev) => ({
    ...prev,
    checklistOpen: !prev.checklistOpen,
  }))
}

export function dismissChecklist() {
  onboardingState.update((prev) => ({
    ...prev,
    checklistDismissed: true,
  }))
}

export function reopenChecklist() {
  onboardingState.update((prev) => ({
    ...prev,
    scenario: prev.scenario || normalizeScenario(get(tourScenario), DEFAULT_SCENARIO),
    checklistDismissed: false,
    checklistOpen: true,
  }))
}

export function toggleStageGuide(stageNum) {
  const key = String(stageNum || '').trim()
  if (!key) return
  onboardingState.update((prev) => {
    const map = { ...(prev.stageGuideOpen || {}) }
    map[key] = !map[key]
    return {
      ...prev,
      stageGuideOpen: map,
    }
  })
}

export function toggleManualChecklistItem(id, currentAuto = false) {
  const key = String(id || '').trim()
  if (!key) return
  onboardingState.update((prev) => {
    const nextManual = { ...(prev.manualDone || {}) }
    const hasOverride = typeof nextManual[key] === 'boolean'
    const effectiveDone = hasOverride ? nextManual[key] : Boolean(currentAuto)
    const nextDone = !effectiveDone
    if (nextDone === Boolean(currentAuto)) {
      delete nextManual[key]
    } else {
      nextManual[key] = nextDone
    }
    return {
      ...prev,
      manualDone: nextManual,
    }
  })
}

export function resetOnboarding() {
  tourActive.set(false)
  tourStepIndex.set(0)
  tourScenario.set(DEFAULT_SCENARIO)
  welcomeModalOpen.set(false)
  onboardingState.set({
    ...DEFAULT_ONBOARDING_STATE,
    stageGuideOpen: {},
    manualDone: {},
  })
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(ONBOARDING_STORAGE_KEY)
    }
  } catch (_) {}
  toast.info(translate('onboarding.toast.onboardingReset'))
}

export function navigateToChecklistTarget(item, ctx = {}) {
  if (typeof item?.runAction === 'function') {
    item.runAction(ctx)
    return
  }
  if (!item?.targetPage) return
  const opts = {}
  if (item.targetSubTab) {
    setStageSubTab(item.targetPage, item.targetSubTab)
    opts.subTab = item.targetSubTab
  }
  if (item.hubTab && item.targetPage === 'pipeline') {
    pipelineHubTab.set(item.hubTab)
    opts.hubTab = item.hubTab
  }
  navigate(item.targetPage, opts)
}

export async function launchDemoSandbox({ reset = false, startTourNow = true } = {}) {
  const api = window?.go?.wailsgui?.App
  if (!api?.SeedPipelineDemoCase) {
    toast.warning(translate('onboarding.toast.demoUnavailable'))
    return null
  }

  demoLoading.set(true)
  try {
    const res = await api.SeedPipelineDemoCase({
      entry_mode: 'apk-only',
      reset: Boolean(reset),
    })

    await refreshRECases()
    const seededCaseId = res?.case?.id || ''
    const snap = await refreshPipelineSnapshot(seededCaseId)
    if (!snap && res?.snapshot) {
      pipelineSnapshot.set(res.snapshot)
    }

    if (res?.sample_expected_sig || res?.sample_field_name) {
      openParityCheck({
        expected_field: res.sample_field_name || 'X-Cap-Demo-Sig',
        expected_value: res.sample_expected_sig || '',
        candidate_value: res.sample_expected_sig || '',
      })
    }

    if (res?.sample_signer_code) {
      openPromoteModal({
        case_id: seededCaseId,
        signer_name: 'signlab-demo-signer',
        engine: 'python',
        script_code: res.sample_signer_code,
        target_header: res.sample_field_name || 'X-Cap-Demo-Sig',
        route_slug: 'signlab-demo',
        route_name: 'POST /v1/order/quote (Demo Signed)',
      })
    }

    // Unconditionally restore Pipeline Hub overview after prefill calls so
    // the Parity tab never flashes or sticks when launching the demo tour.
    pipelineHubTab.set('overview')
    navigate('pipeline', { hubTab: 'overview' })

    selectScenario('demo', { startTourNow })
    toast.success(translate('onboarding.toast.demoReady'))
    return res
  } catch (err) {
    const message = err?.message || String(err || 'unknown error')
    toast.error(translate('onboarding.toast.demoFailed', { error: message }))
    return null
  } finally {
    demoLoading.set(false)
  }
}
