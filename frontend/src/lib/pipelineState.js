import { writable, get } from 'svelte/store'
import './locales/pipeline.js'
import {
  navigate,
  DEFAULT_STAGE_SUBTABS,
  stageSubTabs,
  pipelineHubTab,
  setStageSubTab as setStageSubTabInNav,
} from './navigation.js'
import { activeRECase } from './notebookState.js'
import { reLabState, reLabHandoff } from './reLabState.js'
import { reconState, reconHandoff } from './reconState.js'
import { fridaState, fridaHandoff } from './fridaState.js'

export { DEFAULT_STAGE_SUBTABS, stageSubTabs, pipelineHubTab }

export const pipelineSnapshot = writable(null)
export const pipelineIntakeRunning = writable(false)
export const pipelineProgressEvents = writable([])
export const pipelineProgressPercent = writable(0)
export const promotePrefill = writable(null)
export const parityPrefill = writable(null)

let snapshotGen = 0
let promoteSeq = 0
let paritySeq = 0

function appApi() {
  return window?.go?.wailsgui?.App
}

/**
 * Update the remembered active sub-tab for one of the multi-tool workspace hubs.
 */
export function setStageSubTab(stageId, subTab) {
  const cleanStage = normalizeStageRoute(stageId)
  const cleanTab = String(subTab || '').trim()
  if (!cleanStage || !cleanTab) return
  setStageSubTabInNav(cleanStage, cleanTab)
}

/**
 * Normalize backend stage IDs (`stage-1-intake`..`stage-5-gateway`) or legacy page IDs
 * into canonical workspace hub routes (`capture-hub` | `reverse-hub` | `publish-hub` | `pipeline`).
 */
export function normalizeStageRoute(rawStage) {
  const s = String(rawStage || '').trim().toLowerCase()
  switch (s) {
    case 'capture-hub':
    case 'stage-1-intake':
    case 'stage-intake':
    case 'capture':
    case 'recon':
    case 'stage-2-traffic':
    case 'stage-traffic':
    case 'flows':
    case 'rules':
    case 'plugins':
      return 'capture-hub'
    case 'reverse-hub':
    case 'stage-3-reverse':
    case 'stage-reverse':
    case 'trace':
    case 're-static':
    case 'relab':
    case 're-defense':
    case 'frida':
    case 'stage-4-emulate':
    case 'stage-emulate':
    case 're-emulate':
    case 're-crypto':
      return 'reverse-hub'
    case 'publish-hub':
    case 'stage-5-gateway':
    case 'stage-gateway':
    case 'gateway':
    case 'terminal':
      return 'publish-hub'
    case 'pipeline':
    case 'notebook':
      return 'pipeline'
    default:
      return s
  }
}

/**
 * Generation-guarded snapshot refresh from backend `GetPipelineSnapshot(caseID)`.
 * Out-of-order responses from earlier requests are discarded cleanly.
 */
export async function refreshPipelineSnapshot(caseId = '') {
  const gen = ++snapshotGen
  const api = appApi()
  if (!api?.GetPipelineSnapshot) {
    return get(pipelineSnapshot)
  }

  const targetCaseId = String(caseId || get(activeRECase)?.id || '').trim()
  try {
    const snap = await api.GetPipelineSnapshot(targetCaseId)
    if (gen !== snapshotGen) {
      return get(pipelineSnapshot)
    }
    if (snap && typeof snap === 'object') {
      pipelineSnapshot.set(snap)
      return snap
    }
    return get(pipelineSnapshot)
  } catch (err) {
    if (gen === snapshotGen) {
      console.error('[pipelineState] refreshPipelineSnapshot failed:', err)
    }
    return get(pipelineSnapshot)
  }
}

/**
 * Open Pipeline Hub on the Signature Parity & Promote-to-Signer tab with pre-filled values
 * (e.g., from RELab Emulate tab with Unidbg/Qiling/Python harness code).
 */
export function openPromoteModal(prefill = {}) {
  const src = prefill && typeof prefill === 'object' ? prefill : {}
  const activeCase = get(activeRECase) || {}

  promotePrefill.set({
    seq: ++promoteSeq,
    ts: Date.now(),
    case_id: String(src.case_id || src.caseId || activeCase.id || '').trim(),
    signer_name: String(src.signer_name || src.signerName || src.name || '').trim(),
    engine: String(src.engine || 'python').trim().toLowerCase(),
    script_code: String(src.script_code || src.scriptCode || src.code || ''),
    command: String(src.command || '').trim(),
    endpoint_url: String(src.endpoint_url || src.endpointUrl || '').trim(),
    timeout_sec: Number(src.timeout_sec || src.timeoutSec) || 15,
    pool_size: Number(src.pool_size || src.poolSize) || 2,
    bind_flow_id: String(src.bind_flow_id || src.bindFlowId || src.flow_id || src.flowId || '').trim(),
    route_slug: String(src.route_slug || src.routeSlug || src.slug || '').trim(),
    route_name: String(src.route_name || src.routeName || '').trim(),
    target_header: String(src.target_header || src.targetHeader || 'X-Cap-Sig').trim(),
    require_proxy: Boolean(src.require_proxy ?? src.requireProxy ?? false),
    require_device: Boolean(src.require_device ?? src.requireDevice ?? false),
  })

  pipelineHubTab.set('parity')
  navigate('pipeline')
}

/**
 * Open Pipeline Hub on the Signature Parity tab with a captured flow pre-selected
 * (e.g., from Flows Traffic Inspector 1-click "Parity Check").
 */
export function openParityCheck(flowOrOpts = {}) {
  const src = flowOrOpts && typeof flowOrOpts === 'object' ? flowOrOpts : {}
  const flowId = String(src.flow_id || src.flowId || src.id || '').trim()
  parityPrefill.set({
    seq: ++paritySeq,
    ts: Date.now(),
    flow_id: flowId,
    expected_field: String(src.expected_field || src.expectedField || src.field_name || src.fieldName || '').trim(),
    expected_value: String(src.expected_value || src.expectedValue || src.expected_sig || src.expectedSig || '').trim(),
    candidate_value: String(src.candidate_value || src.candidateValue || src.candidate_sig || src.candidateSig || '').trim(),
  })
  pipelineHubTab.set('parity')
  navigate('pipeline')
}

function applyRELabCaseContext({ apkPath, binaryPath, packageName, subTab, deobfView, cryptoMode }) {
  if (subTab) {
    reLabState.subTab = subTab
    if (subTab === 'native' || subTab === 'jadx') {
      reLabState.lastStaticTab = subTab
    } else if (subTab === 'emulate' || subTab === 'exectrace') {
      reLabState.lastEmulateTab = subTab
    }
  }
  if (binaryPath) {
    reLabState.binaryPath = binaryPath
    reLabState.projBinaryPath = binaryPath
    reLabState.genSoPath = binaryPath
    reLabState.jadxSoPath = binaryPath
    reLabState.stealthOpts = { ...(reLabState.stealthOpts || {}), target_so: binaryPath }
    reLabState.dfaScriptCfg = { ...(reLabState.dfaScriptCfg || {}), binary_path: binaryPath }
  }
  if (apkPath) {
    reLabState.projAPKPath = apkPath
    reLabState.genApkPath = apkPath
    reLabState.jadxApkPath = apkPath
    reLabState.tlsApkPath = apkPath
    reLabState.dfaScriptCfg = { ...(reLabState.dfaScriptCfg || {}), apk_path: apkPath }
  }
  if (packageName) {
    reLabState.genTargetPkg = packageName
    reLabState.autoStubPkg = packageName
    reLabState.stealthOpts = { ...(reLabState.stealthOpts || {}), target_package: packageName }
    reLabState.tlsFlutterOpts = { ...(reLabState.tlsFlutterOpts || {}), package_name: packageName }
    reLabState.tlsCronetOpts = { ...(reLabState.tlsCronetOpts || {}), package_name: packageName }
    reLabState.tlsMtlsObsOpts = { ...(reLabState.tlsMtlsObsOpts || {}), package_name: packageName }
    reLabState.dfaScriptCfg = { ...(reLabState.dfaScriptCfg || {}), package_name: packageName }
  }
  if (deobfView) {
    reLabState.deobfView = deobfView
    if (apkPath || binaryPath) {
      reLabState.scanPath = apkPath || binaryPath
    }
  }
  if (cryptoMode) {
    reLabState.cryptoMode = cryptoMode
  }

  reLabHandoff.set({
    ts: Date.now(),
    subTab: subTab || reLabState.subTab || 'native',
    deobfView: deobfView || '',
    cryptoMode: cryptoMode || '',
    binaryPath,
    apkPath,
    packageName,
    engine: '',
    generatedHarness: null,
    scanPath: deobfView ? (apkPath || binaryPath) : '',
  })
}

/**
 * Jump to a workspace hub route (`capture-hub`, `reverse-hub`, `publish-hub`, or `pipeline`),
 * updating `stageSubTabs` and pushing active case context into `reLabHandoff`,
 * `reconHandoff`, or `fridaHandoff` before navigating.
 */
export function jumpToPipelineStage(stageId, subTab = '', caseObj = null) {
  const snap = get(pipelineSnapshot)
  const c = caseObj || get(activeRECase) || {}

  const apkPath = String(c.target_apk || snap?.target_apk || '').trim()
  const binaryPath = String(c.target_so || snap?.target_so || '').trim()
  const packageName = String(c.package_name || snap?.package_name || '').trim()
  const targetDomain = String(c.target_domain || snap?.target_domain || '').trim()

  const rawStage = String(stageId || '').trim().toLowerCase()
  const targetStage = normalizeStageRoute(rawStage)
  const rawSub = String(subTab || '').trim().toLowerCase()

  if (targetStage === 'capture-hub') {
    const reconSubTabs = ['recon', 'domain', 'site', 'subdomains', 'ports', 'history']
    if (reconSubTabs.includes(rawSub) || (!rawSub && rawStage === 'recon')) {
      const reconTab = !rawSub || rawSub === 'recon' ? (targetDomain.includes('://') ? 'site' : 'domain') : rawSub
      setStageSubTab('capture-hub', 'recon')
      if (targetDomain) {
        reconState.target = targetDomain
      }
      reconState.activeTab = reconTab
      const payload = {
        ts: Date.now(),
        target: targetDomain,
        tab: reconTab,
        autoRun: false,
      }
      reconState.pendingHandoff = payload
      reconHandoff.set(payload)
    } else if (['flows', 'rules', 'plugins', 'capture'].includes(rawSub)) {
      setStageSubTab('capture-hub', rawSub)
    } else if (!rawSub && (rawStage === 'stage-1-intake' || rawStage === 'stage-intake' || rawStage === 'capture')) {
      setStageSubTab('capture-hub', 'capture')
    } else if (!rawSub && (rawStage === 'rules' || rawStage === 'plugins')) {
      setStageSubTab('capture-hub', rawStage)
    } else {
      setStageSubTab('capture-hub', 'flows')
    }
    navigate('capture-hub')
    return
  }

  if (targetStage === 'reverse-hub') {
    if (
      rawSub === 're-crypto' ||
      rawSub === 'cryptolab' ||
      rawSub === 'dfa' ||
      rawSub === 'protobuf' ||
      rawSub === 'pipeline' ||
      (!rawSub && rawStage === 're-crypto')
    ) {
      const cryptoMode = ['pipeline', 'protobuf', 'dfa'].includes(rawSub) ? rawSub : 'pipeline'
      setStageSubTab('reverse-hub', 're-crypto')
      applyRELabCaseContext({ apkPath, binaryPath, packageName, subTab: 'cryptolab', deobfView: '', cryptoMode })
    } else if (
      rawSub === 're-emulate' ||
      rawSub === 'emulate' ||
      rawSub === 'exectrace' ||
      (!rawSub && (rawStage === 'stage-4-emulate' || rawStage === 'stage-emulate' || rawStage === 're-emulate'))
    ) {
      const emuSub = rawSub === 'exectrace' ? 'exectrace' : 'emulate'
      setStageSubTab('reverse-hub', 're-emulate')
      applyRELabCaseContext({ apkPath, binaryPath, packageName, subTab: emuSub, deobfView: '', cryptoMode: '' })
    } else if (
      rawSub === 're-defense' ||
      rawSub === 'deobf' ||
      rawSub === 'audit' ||
      rawSub === 'scripts' ||
      rawSub === 'vmp_trace' ||
      rawSub === 'tls' ||
      (!rawSub && rawStage === 're-defense')
    ) {
      const deobfView = ['audit', 'scripts', 'vmp_trace', 'tls'].includes(rawSub) ? rawSub : 'audit'
      setStageSubTab('reverse-hub', 're-defense')
      applyRELabCaseContext({ apkPath, binaryPath, packageName, subTab: 'deobf', deobfView, cryptoMode: '' })
    } else if (rawSub === 'frida' || (!rawSub && rawStage === 'frida')) {
      setStageSubTab('reverse-hub', 'frida')
      if (packageName) {
        fridaState.target = packageName
      }
      fridaHandoff.set({
        ts: Date.now(),
        serial: '',
        target: packageName,
        mode: '',
        scriptName: '',
        scriptCategory: 'trace',
        scriptDescription: '',
        scriptCode: '',
        leftTab: '',
        generatedHook: null,
      })
    } else if (rawSub === 'trace' || (!rawSub && rawStage === 'trace')) {
      setStageSubTab('reverse-hub', 'trace')
    } else {
      const staticTab = rawSub === 'jadx' ? 'jadx' : (rawSub === 'native' ? 'native' : (binaryPath ? 'native' : 'jadx'))
      setStageSubTab('reverse-hub', 're-static')
      applyRELabCaseContext({ apkPath, binaryPath, packageName, subTab: staticTab, deobfView: '', cryptoMode: '' })
    }
    navigate('reverse-hub')
    return
  }

  if (targetStage === 'publish-hub') {
    if (rawSub === 'terminal' || (!rawSub && rawStage === 'terminal')) {
      setStageSubTab('publish-hub', 'terminal')
    } else {
      setStageSubTab('publish-hub', 'gateway')
    }
    navigate('publish-hub')
    return
  }

  if (targetStage) {
    navigate(targetStage)
  }
}
