<script>
  import { onMount, onDestroy, createEventDispatcher } from 'svelte'
  import '../../lib/locales/gateway.js'
  import { t, translate } from '../../lib/i18n.js'
  import { toast } from '../../lib/toast.js'
  import { formatDuration, formatTime } from '../../lib/format.js'
  import { copyTextWithFeedback, saveTextArtifact } from '../../lib/exportUtils.js'
  import { activeRECase, refreshRECases } from '../../lib/notebookState.js'
  import {
    pipelineSnapshot,
    refreshPipelineSnapshot,
    promotePrefill,
    parityPrefill,
  } from '../../lib/pipelineState.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath } from '../../lib/privacyState.js'

  import Icon from '../Icon.svelte'
  import Badge from '../Badge.svelte'
  import Button from '../Button.svelte'
  import MetricStrip from '../ui/MetricStrip.svelte'
  import SearchInput from '../ui/SearchInput.svelte'
  import SegmentedTabs from '../ui/SegmentedTabs.svelte'
  import CodePayloadViewer from '../ui/CodePayloadViewer.svelte'

  export let pendingParityFlowId = ''
  export let pendingSignerId = ''
  export let signers = []
  export let activeBaseUrl = 'http://127.0.0.1:9090'

  const dispatch = createEventDispatcher()
  const api = () => window?.go?.wailsgui?.App

  const PROMOTE_ENGINES = ['python', 'node', 'shell', 'unidbg', 'qiling', 'http']

  const STARTER_CODE = {
    python: `import hashlib, json, sys

req = json.load(sys.stdin)
q = req.get("query") or {}
canonical = "&".join(f"{k}={q[k]}" for k in sorted(q.keys()))
ts = str(req.get("timestamp") or "")
sig = hashlib.sha256(f"{canonical}|{ts}".encode()).hexdigest()

json.dump({
    "sign": sig,
    "headers": {"X-Cap-Sig": sig}
}, sys.stdout)
`,
    node: `const crypto = require('crypto');
const fs = require('fs');

const req = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
const q = req.query || {};
const canonical = Object.keys(q).sort().map((k) => \`\${k}=\${q[k]}\`).join('&');
const sig = crypto.createHash('sha256').update(\`\${canonical}|\${req.timestamp || ''}\`).digest('hex');

process.stdout.write(JSON.stringify({
  sign: sig,
  headers: { 'X-Cap-Sig': sig }
}));
`,
    shell: `#!/bin/sh
INPUT=$(cat)
SIG=$(printf "%s" "$INPUT" | shasum -a 256 | awk '{print $1}')
printf '{"sign":"%s"}\n' "$SIG"
`,
    unidbg: `// Unidbg Signer Harness (stdin JSON -> stdout {"sign":"..."})
// Place your reproduced native call here.
`,
    qiling: `# Qiling Signer Harness (stdin JSON -> stdout {"sign":"..."})
import json, sys

req = json.load(sys.stdin)
json.dump({"sign": "qiling-sig"}, sys.stdout)
`,
  }

  let destroyed = false
  let flows = []
  let localSigners = []
  let loadingFlows = false
  let flowFilter = ''
  let selectedFlowDetail = null

  // Parity Verifier state
  let parityFlowId = ''
  let flowQuickFields = []
  let parityField = 'X-Sign'
  let parityExpected = ''
  let paritySource = 'direct' // 'direct' | 'signer'
  let parityCandidate = ''
  let paritySignerId = ''
  let parityPayloadJson = '{\n  "query": {},\n  "headers": {}\n}'
  let parityCaseInsensitive = false
  let verifyingParity = false
  let localParityResult = null

  // Promote to Gateway Signer state
  let promoteName = ''
  let promoteEngine = 'python'
  let promoteCode = STARTER_CODE.python
  let promoteCommand = ''
  let promoteEndpointUrl = ''
  let promoteTimeoutSec = 15
  let promotePoolSize = 2
  let promoteBindFlowId = ''
  let promoteRouteSlug = ''
  let promoteRouteName = ''
  let promoteTargetHeader = 'X-Cap-Sig'
  let promoteRequireProxy = false
  let promoteRequireDevice = false
  let promoting = false
  let promoteResult = null
  let showPrefillBanner = false

  // Handoff sequence guards
  let consumedPromotePrefillSeq = 0
  let consumedParityPrefillSeq = 0
  let lastPendingFlowId = ''
  let lastPendingSignerId = ''
  let lastSyncedCaseId = ''

  $: snap = $pipelineSnapshot
  $: effectiveSigners = Array.isArray(signers) && signers.length > 0 ? signers : localSigners
  $: activeParity = localParityResult || snap?.last_parity || null
  $: firstDiffOffset =
    activeParity && !activeParity.matched
      ? findFirstDiffIndex(activeParity.expected_value, activeParity.actual_value)
      : -1

  $: paritySourceItems = [
    { id: 'direct', label: $t('pipeline.parity.sourceDirect') },
    { id: 'signer', label: $t('pipeline.parity.sourceSigner') },
  ]

  $: filteredFlows = filterFlowList(flows, flowFilter, parityFlowId)
  $: parityProofJson = buildParityProofJson(activeParity, firstDiffOffset, parityFlowId, parityField, paritySignerId)
  $: promotedSignerId = promoteResult?.signer_id || snap?.promoted_signer_id || ''
  $: promotedSlug = extractRouteSlug(promoteResult?.endpoint_path, snap?.promoted_route_slug)
  $: promotedEndpoint = promoteResult?.endpoint_path || (promotedSlug ? `/gw/${promotedSlug}` : '')
  $: parityMetricItems = buildParityMetrics(
    activeParity,
    flows.length,
    effectiveSigners.length,
    promotedSlug,
    $t,
  )

  $: {
    const cid = String($activeRECase?.id || '').trim()
    if (cid !== lastSyncedCaseId) {
      lastSyncedCaseId = cid
      localParityResult = null
      promoteResult = null
    }
  }

  // Consume parity flow prefill from Flows Inspector 1-click "Parity Check" or Demo Sandbox
  $: if ($parityPrefill && $parityPrefill.seq > consumedParityPrefillSeq) {
    consumedParityPrefillSeq = $parityPrefill.seq
    const pf = $parityPrefill
    const field = String(pf.expected_field || '').trim()
    const expected = String(pf.expected_value || '').trim()
    const candidate = String(pf.candidate_value || '').trim()
    if (field) parityField = field
    if (expected) parityExpected = expected
    if (candidate) {
      paritySource = 'direct'
      parityCandidate = candidate
    }
    if (pf.flow_id) {
      void loadParityFlowDetail(pf.flow_id, { preserveExpected: Boolean(expected) })
    }
  }

  // Consume promote prefill from RELab Emulate or Demo Sandbox
  $: if ($promotePrefill && $promotePrefill.seq > consumedPromotePrefillSeq) {
    consumedPromotePrefillSeq = $promotePrefill.seq
    const p = $promotePrefill
    if (p.signer_name) promoteName = p.signer_name
    if (PROMOTE_ENGINES.includes(p.engine)) promoteEngine = p.engine
    if (p.script_code) promoteCode = p.script_code
    if (p.command) promoteCommand = p.command
    if (p.endpoint_url) promoteEndpointUrl = p.endpoint_url
    if (p.timeout_sec) promoteTimeoutSec = p.timeout_sec
    if (p.pool_size) promotePoolSize = p.pool_size
    if (p.bind_flow_id) promoteBindFlowId = p.bind_flow_id
    if (p.route_slug) promoteRouteSlug = p.route_slug
    if (p.route_name) promoteRouteName = p.route_name
    if (p.target_header) promoteTargetHeader = p.target_header
    promoteRequireProxy = Boolean(p.require_proxy)
    promoteRequireDevice = Boolean(p.require_device)
    showPrefillBanner = true
  }

  // Respond to explicit pendingParityFlowId prop handoff
  $: {
    const cleanFlowId = String(pendingParityFlowId || '').trim()
    if (cleanFlowId && cleanFlowId !== lastPendingFlowId) {
      lastPendingFlowId = cleanFlowId
      void loadParityFlowDetail(cleanFlowId)
    }
  }

  // Respond to explicit pendingSignerId prop handoff
  $: {
    const cleanSignerId = String(pendingSignerId || '').trim()
    if (cleanSignerId && cleanSignerId !== lastPendingSignerId) {
      lastPendingSignerId = cleanSignerId
      paritySignerId = cleanSignerId
      paritySource = 'signer'
    }
  }

  function findFirstDiffIndex(a, b) {
    const sa = String(a ?? '')
    const sb = String(b ?? '')
    const minLen = Math.min(sa.length, sb.length)
    for (let i = 0; i < minLen; i++) {
      if (sa[i] !== sb[i]) return i
    }
    return sa.length !== sb.length ? minLen : -1
  }

  function extractRouteSlug(endpointPath, fallbackSlug) {
    const raw = String(endpointPath || '').trim()
    if (raw.startsWith('/gw/')) return raw.slice(4).replace(/^\/+/, '')
    return String(fallbackSlug || '').trim()
  }

  function filterFlowList(list, query, keepId) {
    const arr = Array.isArray(list) ? list : []
    const q = String(query || '').trim().toLowerCase()
    if (!q) return arr
    return arr.filter((f) => {
      if (!f) return false
      if (keepId && f.id === keepId) return true
      const hay = `${f.method || ''} ${f.host || ''} ${f.path || ''} ${f.url || ''} ${f.status || ''}`.toLowerCase()
      return hay.includes(q)
    })
  }

  function deriveSlugFromFlow(flow) {
    if (!flow) return ''
    let raw = String(flow.path || '').trim()
    if (!raw && flow.url) {
      try {
        raw = new URL(flow.url).pathname || ''
      } catch (_) {
        raw = ''
      }
    }
    const clean = raw
      .replace(/^\/+|\/+$/g, '')
      .replace(/\//g, '-')
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^[-._]+|[-._]+$/g, '')
    return clean || 'api-route'
  }

  function flowLabel(f) {
    const method = String(f?.method || 'GET').toUpperCase()
    const code = f?.status ?? f?.status_code
    const status = code ? ` [${code}]` : ''
    let target = String(f?.url || `${f?.host || ''}${f?.path || ''}`)
    if (target.length > 72) target = `${target.slice(0, 71)}…`
    return `${method}${status} ${target}`
  }

  function buildParityMetrics(parity, flowCount, signerCount, slug, _t) {
    let statusVal = _t('gateway.parity.metricIdle')
    let statusTone = 'neutral'
    let statusIcon = 'shield-check'
    if (parity) {
      if (parity.matched && parity.match_mode === 'case_insensitive') {
        statusVal = _t('gateway.parity.metricCiMatch')
        statusTone = 'success'
        statusIcon = 'check-circle'
      } else if (parity.matched) {
        statusVal = _t('gateway.parity.metricMatched')
        statusTone = 'success'
        statusIcon = 'check-circle'
      } else {
        statusVal = _t('gateway.parity.metricMismatch')
        statusTone = 'danger'
        statusIcon = 'x-circle'
      }
    }

    const items = [
      {
        id: 'status',
        icon: statusIcon,
        label: _t('gateway.parity.metricStatus'),
        value: statusVal,
        tone: statusTone,
      },
      {
        id: 'latency',
        icon: 'clock',
        label: _t('gateway.kpi.avgLatency'),
        value: parity && parity.latency_ms !== undefined ? formatDuration(parity.latency_ms) : '—',
        tone: 'neutral',
      },
      {
        id: 'flows',
        icon: 'activity',
        label: _t('gateway.parity.metricFlows'),
        value: flowCount,
        tone: flowCount > 0 ? 'info' : 'neutral',
        onClick: () => void loadFlowsAndSigners(),
      },
      {
        id: 'signers',
        icon: 'key',
        label: _t('gateway.parity.metricSigners'),
        value: signerCount,
        tone: signerCount > 0 ? 'accent' : 'neutral',
        onClick: () => dispatch('openSigner', { signerId: paritySignerId || promotedSignerId || '' }),
      },
    ]

    if (slug) {
      items.push({
        id: 'promoted',
        icon: 'link',
        label: _t('gateway.parity.metricPromoted'),
        value: `/gw/${slug}`,
        tone: 'success',
        onClick: () => dispatch('openRoute', { routeSlug: slug }),
      })
    }
    return items
  }

  function buildParityProofJson(parity, diffIdx, flowId, field, signerId) {
    if (!parity) return ''
    const payload = {
      matched: Boolean(parity.matched),
      match_mode: parity.match_mode || (parity.matched ? 'exact' : 'mismatch'),
      field: parity.expected_field || field || '',
      flow_id: parity.flow_id || flowId || '',
      signer_id: parity.signer_id || signerId || '',
      expected_length: String(parity.expected_value || '').length,
      actual_length: String(parity.actual_value || '').length,
      first_diff_index: diffIdx >= 0 ? diffIdx : null,
      diff_summary: parity.diff_summary || '',
      error: parity.error || '',
      expected_value: parity.expected_value || '',
      actual_value: parity.actual_value || '',
      latency_ms: parity.latency_ms ?? null,
      verified_at: parity.verified_at || '',
    }
    return JSON.stringify(payload, null, 2)
  }

  async function loadFlowsAndSigners() {
    const a = api()
    if (!a) return
    loadingFlows = true
    try {
      const [flowRes, signerRes] = await Promise.all([
        a.GetFlows ? a.GetFlows('', '', '', 60).catch(() => []) : Promise.resolve([]),
        a.ListGatewaySigners ? a.ListGatewaySigners().catch(() => []) : Promise.resolve([]),
      ])
      if (destroyed) return
      const nextFlows = Array.isArray(flowRes) ? flowRes : []
      const currentSelectedId = String(parityFlowId || '').trim()
      if (currentSelectedId && !nextFlows.some((fl) => fl?.id === currentSelectedId)) {
        const existingSynthetic = flows.find((fl) => fl?.id === currentSelectedId)
        if (existingSynthetic) {
          flows = [existingSynthetic, ...nextFlows]
        } else if (selectedFlowDetail && (!selectedFlowDetail.id || selectedFlowDetail.id === currentSelectedId)) {
          flows = [
            {
              id: currentSelectedId,
              method: selectedFlowDetail.method || 'HTTP',
              host: selectedFlowDetail.host || '',
              path: selectedFlowDetail.path || selectedFlowDetail.url || '',
              status: selectedFlowDetail.status || 0,
              url: selectedFlowDetail.url || '',
            },
            ...nextFlows,
          ]
        } else {
          flows = nextFlows
        }
      } else {
        flows = nextFlows
      }
      localSigners = Array.isArray(signerRes) ? signerRes : []
    } finally {
      if (!destroyed) loadingFlows = false
    }
  }

  async function handleSelectParityFlow(event) {
    const selectedId = event?.currentTarget?.value || ''
    await loadParityFlowDetail(selectedId)
  }

  async function loadParityFlowDetail(selectedId, opts = {}) {
    parityFlowId = String(selectedId || '').trim()
    flowQuickFields = []
    selectedFlowDetail = null
    if (!parityFlowId) return
    const a = api()
    if (!a?.GetFlowDetail) return
    try {
      const detail = await a.GetFlowDetail(parityFlowId)
      if (destroyed || !detail) return
      selectedFlowDetail = detail
      if (!flows.some((fl) => fl?.id === parityFlowId)) {
        flows = [
          {
            id: parityFlowId,
            method: detail.method || 'HTTP',
            host: detail.host || '',
            path: detail.path || detail.url || '',
            status: detail.status || 0,
            url: detail.url || '',
          },
          ...flows,
        ]
      }
      const candidates = []
      const reqHeaders = detail.request_headers || detail.req_headers || detail.request?.headers || {}
      if (reqHeaders && typeof reqHeaders === 'object') {
        for (const [k, rawVal] of Object.entries(reqHeaders)) {
          const val = Array.isArray(rawVal) ? rawVal[0] : String(rawVal ?? '')
          if (!val) continue
          const lower = k.toLowerCase()
          const isSigLike =
            lower.includes('sign') ||
            lower.includes('sig') ||
            lower.includes('token') ||
            lower.includes('gorgon') ||
            lower.includes('argus') ||
            lower.includes('ladon') ||
            lower.includes('auth') ||
            lower.includes('hash')
          candidates.push({ field: k, value: val, priority: isSigLike ? 0 : 1 })
        }
      }
      if (detail.url) {
        try {
          const u = new URL(detail.url)
          u.searchParams.forEach((v, k) => {
            if (!v) return
            const lower = k.toLowerCase()
            const isSigLike =
              lower.includes('sign') || lower.includes('sig') || lower.includes('token') || lower.includes('hash')
            candidates.push({ field: k, value: v, priority: isSigLike ? 0 : 2 })
          })
        } catch (_) {}
      }
      candidates.sort((aItem, bItem) => aItem.priority - bItem.priority)
      flowQuickFields = candidates.slice(0, 12)
      if (!opts.preserveExpected && candidates.length > 0 && candidates[0].priority === 0) {
        parityField = candidates[0].field
        parityExpected = candidates[0].value
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(
          translate('pipeline.errors.flowDetailFailed', {
            error: err?.message || String(err || 'unknown'),
          }),
        )
      }
    }
  }

  function applyQuickField(item) {
    parityField = item.field
    parityExpected = item.value
  }

  function fillPayloadFromSelectedFlow() {
    if (!selectedFlowDetail) return
    const query = {}
    if (selectedFlowDetail.url) {
      try {
        const u = new URL(selectedFlowDetail.url)
        u.searchParams.forEach((v, k) => {
          query[k] = v
        })
      } catch (_) {}
    }
    const rawHeaders =
      selectedFlowDetail.request_headers ||
      selectedFlowDetail.req_headers ||
      selectedFlowDetail.request?.headers ||
      {}
    const headers = {}
    if (rawHeaders && typeof rawHeaders === 'object') {
      for (const [k, v] of Object.entries(rawHeaders)) {
        headers[k] = Array.isArray(v) ? v[0] : String(v ?? '')
      }
    }
    const built = {
      method: selectedFlowDetail.method || 'GET',
      url: selectedFlowDetail.url || '',
      query,
      headers,
    }
    const reqBody = selectedFlowDetail.request_body || selectedFlowDetail.req_body || ''
    if (reqBody) built.body = reqBody
    parityPayloadJson = JSON.stringify(built, null, 2)
  }

  async function handleVerifyParity() {
    if (verifyingParity) return
    const expected = String(parityExpected || '').trim()
    const candidate = String(parityCandidate || '').trim()
    const signerId = paritySource === 'signer' ? String(paritySignerId || '').trim() : ''

    if (!expected || (!candidate && !signerId)) {
      toast.warning(translate('pipeline.errors.parityInputsRequired'))
      return
    }

    let testPayload = {}
    if (paritySource === 'signer' && parityPayloadJson.trim()) {
      try {
        const parsed = JSON.parse(parityPayloadJson)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          toast.warning(translate('pipeline.errors.invalidPayloadJson'))
          return
        }
        testPayload = parsed
      } catch (_) {
        toast.warning(translate('pipeline.errors.invalidPayloadJson'))
        return
      }
    }

    const a = api()
    if (!a?.VerifySignatureParity) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }

    verifyingParity = true
    try {
      const req = {
        case_id: $activeRECase?.id || snap?.case_id || '',
        flow_id: parityFlowId,
        expected_field: String(parityField || '').trim(),
        expected_value: expected,
        candidate_value: paritySource === 'direct' ? candidate : '',
        signer_id: signerId,
        test_payload: testPayload,
        case_insensitive: Boolean(parityCaseInsensitive),
      }
      const res = await a.VerifySignatureParity(req)
      if (destroyed) return
      localParityResult = res
      dispatch('verified', { result: res })
      await refreshPipelineSnapshot($activeRECase?.id || snap?.case_id || '')
      if (res?.matched) {
        toast.success(translate('pipeline.toast.parityMatched'))
      } else {
        toast.warning(translate('pipeline.toast.parityMismatch'))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.parityFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) verifyingParity = false
    }
  }

  async function handleExportParityProof() {
    if (!parityProofJson) return
    const safeField = String(parityField || 'signature').replace(/[^a-zA-Z0-9_-]+/g, '_')
    await saveTextArtifact({
      filename: `cap-parity-${safeField}.json`,
      content: parityProofJson,
      mime: 'application/json;charset=utf-8',
      maskPrivacy: Boolean($privacyConfig?.enabled),
    })
  }

  function handleBindFlowChange(event) {
    promoteBindFlowId = event?.currentTarget?.value || ''
    if (!promoteBindFlowId) return
    const flow = flows.find((f) => f.id === promoteBindFlowId)
    if (flow) {
      if (!promoteRouteSlug.trim()) {
        promoteRouteSlug = deriveSlugFromFlow(flow)
      }
      if (!promoteRouteName.trim()) {
        promoteRouteName = `${String(flow.method || 'GET').toUpperCase()} ${flow.path || '/'}`
      }
    }
  }

  function handleInsertStarter() {
    if (STARTER_CODE[promoteEngine]) {
      promoteCode = STARTER_CODE[promoteEngine]
    }
  }

  async function handlePromoteSigner() {
    if (promoting) return
    const signerName = String(promoteName || '').trim()
    if (!signerName) {
      toast.warning(translate('pipeline.errors.promoteNameRequired'))
      return
    }
    const hasCode = Boolean(String(promoteCode || '').trim())
    const hasCmd = Boolean(String(promoteCommand || '').trim())
    const hasUrl = Boolean(String(promoteEndpointUrl || '').trim())
    if (!hasCode && !hasCmd && !hasUrl) {
      toast.warning(translate('pipeline.errors.promoteCodeRequired'))
      return
    }

    const a = api()
    if (!a?.PromoteToGatewaySigner) {
      toast.error(translate('pipeline.errors.backendUnavailable'))
      return
    }

    promoting = true
    try {
      const req = {
        case_id: $activeRECase?.id || snap?.case_id || $promotePrefill?.case_id || '',
        signer_name: signerName,
        engine: promoteEngine,
        script_code: promoteEngine === 'http' ? '' : promoteCode,
        command: String(promoteCommand || '').trim(),
        endpoint_url: promoteEngine === 'http' ? String(promoteEndpointUrl || '').trim() : '',
        timeout_sec: Math.max(1, Number(promoteTimeoutSec) || 15),
        pool_size: Math.max(1, Number(promotePoolSize) || 2),
        bind_flow_id: String(promoteBindFlowId || '').trim(),
        route_slug: String(promoteRouteSlug || '').trim(),
        route_name: String(promoteRouteName || '').trim(),
        target_header: String(promoteTargetHeader || 'X-Cap-Sig').trim(),
        require_proxy: Boolean(promoteRequireProxy),
        require_device: Boolean(promoteRequireDevice),
      }
      const res = await a.PromoteToGatewaySigner(req)
      if (destroyed) return
      promoteResult = res
      showPrefillBanner = false
      await Promise.all([
        refreshRECases().catch(() => {}),
        refreshPipelineSnapshot($activeRECase?.id || snap?.case_id || '').catch(() => {}),
        loadFlowsAndSigners(),
      ])
      const nextSlug = extractRouteSlug(res?.endpoint_path, promoteRouteSlug)
      dispatch('promoted', {
        result: res,
        signerId: res?.signer_id || '',
        routeSlug: nextSlug,
      })
      if (res?.bound && res?.endpoint_path) {
        toast.success(
          translate('pipeline.toast.promotedRoute', {
            name: res.signer_name || signerName,
            endpoint: res.endpoint_path,
          }),
        )
      } else {
        toast.success(translate('pipeline.toast.promotedSigner', { name: res?.signer_name || signerName }))
      }
    } catch (e) {
      if (!destroyed) {
        toast.error(translate('pipeline.errors.promoteFailed', { error: e?.message || e }))
      }
    } finally {
      if (!destroyed) promoting = false
    }
  }

  onMount(() => {
    void loadFlowsAndSigners()
    if ($activeRECase?.id) {
      void refreshPipelineSnapshot($activeRECase.id)
    }
  })

  onDestroy(() => {
    destroyed = true
  })
</script>

<div class="parity-pane">
  <!-- Compact Parity Telemetry Strip -->
  <div class="parity-metrics-bar">
    <MetricStrip items={parityMetricItems} compact={true}>
      <svelte:fragment slot="right">
        {#if activeParity}
          <Button
            variant="ghost"
            size="xs"
            icon="download"
            on:click={handleExportParityProof}
          >
            {$t('gateway.parity.exportProof')}
          </Button>
        {/if}
        <Button
          variant="ghost"
          size="xs"
          icon="refresh"
          iconOnly
          loading={loadingFlows}
          title={$t('pipeline.parity.refreshFlowsTooltip')}
          on:click={loadFlowsAndSigners}
        />
      </svelte:fragment>
    </MetricStrip>
  </div>

  <div class="parity-scroll">
    <div class="parity-grid">
      <!-- Left Card: Byte-Level Signature Parity Verifier -->
      <section class="cap-card parity-card" data-tour="pipeline-parity">
        <div class="card-head">
          <div class="card-head-title">
            <Icon name="shield-check" size={15} />
            <h2>{$t('pipeline.parity.verifierTitle')}</h2>
          </div>
          <p class="section-desc">{$t('pipeline.parity.verifierSubtitle')}</p>
        </div>

        <div class="form-stack">
          <div class="field-group">
            <div class="field-label-row">
              <label class="field-label" for="gw-parity-flow">{$t('pipeline.parity.flowLabel')}</label>
              <button
                type="button"
                class="mini-icon-btn"
                title={$t('pipeline.parity.refreshFlowsTooltip')}
                disabled={loadingFlows}
                on:click={loadFlowsAndSigners}
              >
                <Icon name="refresh" size={12} />
              </button>
            </div>
            <SearchInput
              bind:value={flowFilter}
              size="xs"
              placeholder={$t('gateway.parity.filterFlowsPlaceholder')}
            />
            <select
              id="gw-parity-flow"
              class="cap-select mono"
              value={parityFlowId}
              on:change={handleSelectParityFlow}
            >
              <option value="">{$t('pipeline.parity.flowNone')}</option>
              {#each filteredFlows as f (f.id)}
                <option value={f.id}>{flowLabel(f)}</option>
              {/each}
            </select>
          </div>

          {#if flowQuickFields.length > 0}
            <div class="quick-fields">
              <span class="quick-fields-label">{$t('pipeline.parity.quickExtractLabel')}</span>
              <div class="quick-chips">
                {#each flowQuickFields as item (`${item.field}-${item.value}`)}
                  <button
                    type="button"
                    class="quick-chip mono"
                    class:active={parityField === item.field && parityExpected === item.value}
                    on:click={() => applyQuickField(item)}
                  >
                    {item.field}
                  </button>
                {/each}
              </div>
            </div>
          {/if}

          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="gw-parity-field">{$t('pipeline.parity.expectedFieldLabel')}</label>
              <input
                id="gw-parity-field"
                type="text"
                class="cap-input mono"
                bind:value={parityField}
                placeholder={$t('pipeline.parity.expectedFieldPlaceholder')}
              />
            </div>

            <div class="field-group">
              <span class="field-label">{$t('pipeline.parity.candidateSourceLabel')}</span>
              <SegmentedTabs
                items={paritySourceItems}
                bind:active={paritySource}
                variant="segmented"
                size="sm"
                ariaLabel={$t('pipeline.parity.candidateSourceLabel')}
              />
            </div>
          </div>

          <div class="field-group">
            <label class="field-label" for="gw-parity-expected">{$t('pipeline.parity.expectedValueLabel')}</label>
            <textarea
              id="gw-parity-expected"
              rows="2"
              class="cap-textarea mono"
              bind:value={parityExpected}
              placeholder={$t('pipeline.parity.expectedValuePlaceholder')}
            ></textarea>
          </div>

          {#if paritySource === 'direct'}
            <div class="field-group">
              <label class="field-label" for="gw-parity-candidate">{$t('pipeline.parity.candidateValueLabel')}</label>
              <textarea
                id="gw-parity-candidate"
                rows="2"
                class="cap-textarea mono"
                bind:value={parityCandidate}
                placeholder={$t('pipeline.parity.candidateValuePlaceholder')}
              ></textarea>
            </div>
          {:else}
            <div class="field-group">
              <label class="field-label" for="gw-parity-signer">{$t('pipeline.parity.signerLabel')}</label>
              <select id="gw-parity-signer" class="cap-select mono" bind:value={paritySignerId}>
                <option value="">{$t('pipeline.parity.signerNone')}</option>
                {#each effectiveSigners as s (s.id)}
                  <option value={s.id}>{s.name} ({s.kind || 'script'})</option>
                {/each}
              </select>
            </div>

            <div class="field-group">
              <div class="field-label-row">
                <label class="field-label" for="gw-parity-payload">{$t('pipeline.parity.testPayloadLabel')}</label>
                {#if selectedFlowDetail}
                  <button type="button" class="text-link-btn" on:click={fillPayloadFromSelectedFlow}>
                    <Icon name="activity" size={11} />
                    <span>{$t('gateway.parity.fillPayloadFromFlow')}</span>
                  </button>
                {/if}
              </div>
              <textarea
                id="gw-parity-payload"
                rows="3"
                class="cap-textarea mono"
                bind:value={parityPayloadJson}
                placeholder={$t('pipeline.parity.testPayloadPlaceholder')}
              ></textarea>
            </div>
          {/if}

          <div class="parity-footer-row">
            <label class="check-pill">
              <input type="checkbox" bind:checked={parityCaseInsensitive} />
              <span>{$t('pipeline.parity.caseInsensitive')}</span>
            </label>

            <Button
              variant="primary"
              size="md"
              icon="diff"
              loading={verifyingParity}
              on:click={handleVerifyParity}
            >
              {$t('pipeline.parity.verifyBtn')}
            </Button>
          </div>
        </div>

        <!-- Verification Result Banner + Byte-Level Proof Viewer -->
        {#if activeParity}
          <div
            class="parity-banner"
            class:is-match={activeParity.matched}
            class:is-mismatch={!activeParity.matched}
          >
            <div class="parity-banner-head">
              <div class="parity-banner-title">
                <Icon name={activeParity.matched ? 'check-circle' : 'x-circle'} size={17} />
                <span>
                  {#if activeParity.matched && activeParity.match_mode === 'case_insensitive'}
                    {$t('pipeline.parity.ciMatchBanner')}
                  {:else if activeParity.matched}
                    {$t('pipeline.parity.exactMatchBanner')}
                  {:else}
                    {$t('pipeline.parity.mismatchBanner')}
                  {/if}
                </span>
              </div>
              <div class="parity-banner-meta mono tabular-nums">
                {#if activeParity.latency_ms !== undefined}
                  <span>{$t('pipeline.parity.latencyLabel', { time: formatDuration(activeParity.latency_ms) })}</span>
                {/if}
                {#if activeParity.verified_at}
                  <span>· {$t('pipeline.parity.verifiedAtLabel', { time: formatTime(activeParity.verified_at) })}</span>
                {/if}
              </div>
            </div>

            {#if activeParity.diff_summary}
              <div class="parity-diff-summary mono">{activeParity.diff_summary}</div>
            {/if}

            {#if activeParity.error}
              <div class="parity-diff-summary mono">{activeParity.error}</div>
            {/if}

            <div class="diff-compare">
              <div class="diff-row">
                <span class="diff-k mono">
                  {$t('pipeline.parity.expectedShort', { len: String(activeParity.expected_value || '').length })}
                </span>
                <code class="diff-v">{activeParity.expected_value || '—'}</code>
              </div>
              <div class="diff-row">
                <span class="diff-k mono">
                  {$t('pipeline.parity.actualShort', { len: String(activeParity.actual_value || '').length })}
                  {#if firstDiffOffset >= 0}
                    · @idx {firstDiffOffset}
                  {/if}
                </span>
                <code class="diff-v">{activeParity.actual_value || '—'}</code>
              </div>
            </div>

            <CodePayloadViewer
              title={$t('gateway.parity.proofTitle')}
              content={parityProofJson}
              language="json"
              filename={`cap-parity-${String(parityField || 'signature').replace(/[^a-zA-Z0-9_-]+/g, '_')}.json`}
              privacyMask={true}
              compact={true}
              maxHeight="170px"
            />
          </div>
        {/if}
      </section>

      <!-- Right Card: Promote to Managed Gateway Signer -->
      <section class="cap-card parity-card" data-tour="pipeline-promote">
        <div class="card-head">
          <div class="card-head-title">
            <Icon name="globe" size={15} />
            <h2>{$t('pipeline.parity.promoteTitle')}</h2>
          </div>
          <p class="section-desc">{$t('pipeline.parity.promoteSubtitle')}</p>
        </div>

        {#if showPrefillBanner}
          <div class="prefill-notice">
            <Icon name="sparkles" size={14} />
            <span>{$t('pipeline.parity.prefillNotice')}</span>
          </div>
        {/if}

        <div class="form-stack">
          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="gw-promote-name">{$t('pipeline.parity.signerNameLabel')}</label>
              <input
                id="gw-promote-name"
                type="text"
                class="cap-input"
                bind:value={promoteName}
                placeholder={$t('pipeline.parity.signerNamePlaceholder')}
              />
            </div>

            <div class="field-group">
              <label class="field-label" for="gw-promote-engine">{$t('pipeline.parity.engineLabel')}</label>
              <select id="gw-promote-engine" class="cap-select mono" bind:value={promoteEngine}>
                {#each PROMOTE_ENGINES as eng (eng)}
                  <option value={eng}>{eng}</option>
                {/each}
              </select>
            </div>
          </div>

          {#if promoteEngine === 'http'}
            <div class="field-group">
              <label class="field-label" for="gw-promote-endpoint">{$t('pipeline.parity.endpointUrlLabel')}</label>
              <input
                id="gw-promote-endpoint"
                type="text"
                class="cap-input mono"
                bind:value={promoteEndpointUrl}
                placeholder={$t('pipeline.parity.endpointUrlPlaceholder')}
              />
            </div>
          {:else}
            <div class="field-group">
              <div class="field-label-row">
                <label class="field-label" for="gw-promote-code">{$t('pipeline.parity.scriptCodeLabel')}</label>
                {#if STARTER_CODE[promoteEngine]}
                  <button type="button" class="text-link-btn" on:click={handleInsertStarter}>
                    <Icon name="code" size={11} />
                    <span>{$t('pipeline.parity.loadStarterBtn')}</span>
                  </button>
                {/if}
              </div>
              <textarea
                id="gw-promote-code"
                rows="7"
                class="cap-textarea code-area mono"
                bind:value={promoteCode}
                placeholder={$t('pipeline.parity.scriptCodePlaceholder')}
              ></textarea>
            </div>

            <div class="field-group">
              <label class="field-label" for="gw-promote-cmd">{$t('pipeline.parity.commandLabel')}</label>
              <input
                id="gw-promote-cmd"
                type="text"
                class="cap-input mono"
                bind:value={promoteCommand}
                placeholder={$t('pipeline.parity.commandPlaceholder')}
              />
            </div>
          {/if}

          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="gw-promote-timeout">{$t('pipeline.parity.timeoutLabel')}</label>
              <input
                id="gw-promote-timeout"
                type="number"
                min="1"
                max="300"
                class="cap-input mono tabular-nums"
                bind:value={promoteTimeoutSec}
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="gw-promote-pool">{$t('pipeline.parity.poolSizeLabel')}</label>
              <input
                id="gw-promote-pool"
                type="number"
                min="1"
                max="64"
                class="cap-input mono tabular-nums"
                bind:value={promotePoolSize}
              />
            </div>
          </div>

          <!-- Progressive Optional Flow & Route Binding Accordion -->
          <details class="bind-box" open={Boolean(promoteBindFlowId || promoteRouteSlug)}>
            <summary class="bind-summary">
              <span class="bind-summary-left">
                <span class="bind-chev" aria-hidden="true"><Icon name="chevron-right" size={12} /></span>
                <Icon name="link" size={13} />
                <span>{$t('pipeline.parity.bindSectionTitle')}</span>
              </span>
              <Badge variant={promoteRouteSlug.trim() ? 'accent' : 'neutral'} size="xs" mono>
                {promoteRouteSlug.trim()
                  ? $t('gateway.parity.bindSummaryBound', { slug: promoteRouteSlug.trim() })
                  : $t('gateway.parity.bindSummaryOptional')}
              </Badge>
            </summary>

            <div class="bind-body">
              <div class="field-group">
                <label class="field-label" for="gw-promote-bind-flow">{$t('pipeline.parity.bindFlowLabel')}</label>
                <select
                  id="gw-promote-bind-flow"
                  class="cap-select mono"
                  value={promoteBindFlowId}
                  on:change={handleBindFlowChange}
                >
                  <option value="">{$t('pipeline.parity.bindFlowNone')}</option>
                  {#each flows as f (f.id)}
                    <option value={f.id}>{flowLabel(f)}</option>
                  {/each}
                </select>
              </div>

              <div class="two-col">
                <div class="field-group">
                  <label class="field-label" for="gw-promote-slug">{$t('pipeline.parity.routeSlugLabel')}</label>
                  <div class="slug-input-wrap">
                    <span class="slug-prefix mono">/gw/</span>
                    <input
                      id="gw-promote-slug"
                      type="text"
                      class="cap-input slug-input mono"
                      bind:value={promoteRouteSlug}
                      placeholder={$t('pipeline.parity.routeSlugPlaceholder')}
                    />
                  </div>
                </div>

                <div class="field-group">
                  <label class="field-label" for="gw-promote-header">{$t('pipeline.parity.targetHeaderLabel')}</label>
                  <input
                    id="gw-promote-header"
                    type="text"
                    class="cap-input mono"
                    bind:value={promoteTargetHeader}
                    placeholder={$t('pipeline.parity.targetHeaderPlaceholder')}
                  />
                </div>
              </div>

              <div class="field-group">
                <label class="field-label" for="gw-promote-route-name">{$t('pipeline.parity.routeNameLabel')}</label>
                <input
                  id="gw-promote-route-name"
                  type="text"
                  class="cap-input"
                  bind:value={promoteRouteName}
                  placeholder={$t('pipeline.parity.routeNamePlaceholder')}
                />
              </div>

              <div class="options-row">
                <label class="check-pill">
                  <input type="checkbox" bind:checked={promoteRequireProxy} />
                  <span>{$t('pipeline.parity.requireProxy')}</span>
                </label>
                <label class="check-pill">
                  <input type="checkbox" bind:checked={promoteRequireDevice} />
                  <span>{$t('pipeline.parity.requireDevice')}</span>
                </label>
              </div>
            </div>
          </details>

          <div class="promote-cta-row">
            <Button
              variant="primary"
              size="md"
              icon="send"
              fullWidth={true}
              loading={promoting}
              on:click={handlePromoteSigner}
            >
              {$t('pipeline.parity.promoteBtn')}
            </Button>
          </div>
        </div>

        <!-- Promote Success Banner -->
        {#if promotedSignerId || promotedEndpoint}
          <div class="promote-success">
            <div class="promote-success-head">
              <div class="promote-success-title">
                <Icon name="check-circle" size={16} />
                <span>{$t('pipeline.parity.promoteSuccessTitle')}</span>
              </div>
              <div class="promote-success-actions">
                {#if promotedSignerId}
                  <Button
                    variant="secondary"
                    size="xs"
                    icon="key"
                    on:click={() => dispatch('openSigner', { signerId: promotedSignerId })}
                  >
                    {$t('gateway.parity.openSignerBtn')}
                  </Button>
                {/if}
                {#if promotedSlug}
                  <Button
                    variant="success"
                    size="xs"
                    iconRight="arrow-right"
                    on:click={() => dispatch('openRoute', { routeSlug: promotedSlug })}
                  >
                    {$t('gateway.parity.openRouteBtn')}
                  </Button>
                {/if}
              </div>
            </div>

            <div class="promote-kv">
              {#if promotedSignerId}
                <div class="kv-row">
                  <span class="kv-k">{$t('pipeline.parity.promotedSignerId')}</span>
                  <code class="kv-v mono">{promotedSignerId}</code>
                  <button
                    type="button"
                    class="mini-icon-btn"
                    title={$t('ui.copy')}
                    on:click={() => copyTextWithFeedback(promotedSignerId)}
                  >
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              {/if}
              {#if promotedEndpoint}
                <div class="kv-row">
                  <span class="kv-k">{$t('pipeline.parity.promotedEndpoint')}</span>
                  <code class="kv-v accent mono">{activeBaseUrl}{promotedEndpoint}</code>
                  <button
                    type="button"
                    class="mini-icon-btn"
                    title={$t('ui.copy')}
                    on:click={() => copyTextWithFeedback(`${activeBaseUrl}${promotedEndpoint}`)}
                  >
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              {/if}
              {#if promoteResult?.script_path}
                <div class="kv-row">
                  <span class="kv-k">{$t('pipeline.parity.promotedScriptPath')}</span>
                  <code
                    class="kv-v mono truncate"
                    class:privacy-blur-target={$privacyConfig.enabled}
                    title={maskTooltipPath(promoteResult.script_path, $privacyConfig, { isDir: false })}
                  >{maskLocalPath(promoteResult.script_path, $privacyConfig, { isDir: false })}</code>
                  <button
                    type="button"
                    class="mini-icon-btn"
                    title={$t('ui.copy')}
                    on:click={() => copyTextWithFeedback(promoteResult.script_path, { maskPrivacy: true })}
                  >
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              {/if}
            </div>
          </div>
        {/if}
      </section>
    </div>
  </div>
</div>

<style>
  .parity-pane {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    overflow: hidden;
    background: var(--bg-app);
  }

  .parity-metrics-bar {
    padding: 8px 14px 0;
    flex-shrink: 0;
  }

  .parity-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 14px 18px;
  }

  .parity-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.12fr);
    gap: 14px;
    align-items: start;
  }

  @media (max-width: 1080px) {
    .parity-grid {
      grid-template-columns: 1fr;
    }
  }

  .parity-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .card-head {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .card-head-title {
    display: flex;
    align-items: center;
    gap: 7px;
    color: var(--accent);
  }

  .card-head-title h2 {
    margin: 0;
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
  }

  .section-desc {
    margin: 0;
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .field-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .field-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
  }

  .two-col {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .code-area {
    background: var(--terminal-bg);
    color: var(--text-primary);
    font-size: 11.5px;
    tab-size: 2;
  }

  .mini-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .mini-icon-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .mini-icon-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .quick-fields {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .quick-fields-label {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .quick-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .quick-chip {
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-default);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10.5px;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }

  .quick-chip:hover,
  .quick-chip.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
  }

  .check-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .check-pill input[type='checkbox'] {
    accent-color: var(--accent);
  }

  .parity-footer-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 4px;
  }

  .parity-banner {
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .parity-banner.is-match {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
  }

  .parity-banner.is-mismatch {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
  }

  .parity-banner-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .parity-banner-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sm);
    font-weight: 700;
  }

  .parity-banner.is-match .parity-banner-title {
    color: var(--status-success);
  }

  .parity-banner.is-mismatch .parity-banner-title {
    color: var(--status-danger);
  }

  .parity-banner-meta {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .parity-diff-summary {
    font-size: 11.5px;
    color: var(--text-primary);
  }

  .diff-compare {
    display: flex;
    flex-direction: column;
    gap: 5px;
    background: var(--bg-input);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    border: 1px solid var(--border-subtle);
  }

  .diff-row {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .diff-k {
    font-size: 10px;
    color: var(--text-muted);
  }

  .diff-v {
    font-size: 11.5px;
    color: var(--text-primary);
    word-break: break-all;
  }

  .prefill-notice {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    font-size: var(--text-xs);
    font-weight: 500;
  }

  .text-link-btn {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: 11px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
  }

  .text-link-btn:hover {
    color: var(--accent-hover);
  }

  .bind-box {
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    overflow: hidden;
  }

  .bind-summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 11px;
    cursor: pointer;
    list-style: none;
    user-select: none;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bind-summary::-webkit-details-marker {
    display: none;
  }

  .bind-summary-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .bind-chev {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    transition: transform var(--transition-fast);
  }

  .bind-box[open] .bind-chev {
    transform: rotate(90deg);
  }

  .bind-body {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 0 11px 11px;
    border-top: 1px solid var(--border-subtle);
    padding-top: 9px;
  }

  .slug-input-wrap {
    display: flex;
    align-items: center;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    overflow: hidden;
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .slug-input-wrap:hover {
    border-color: var(--border-strong);
  }

  .slug-input-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .slug-prefix {
    padding: 0 8px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    background: var(--bg-surface);
    border-right: 1px solid var(--border);
    height: 30px;
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }

  .slug-input {
    border: none;
    border-radius: 0;
    flex: 1;
    min-width: 0;
    box-shadow: none;
  }

  .slug-input:focus,
  .slug-input:focus-visible {
    outline: none;
    box-shadow: none;
  }

  .options-row {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .promote-cta-row {
    padding-top: 2px;
  }

  .promote-success {
    border-radius: var(--radius-md);
    border: 1px solid var(--status-success-border);
    background: var(--status-success-bg);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .promote-success-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .promote-success-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    font-weight: 700;
    color: var(--status-success);
  }

  .promote-success-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .promote-kv {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .kv-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    font-size: 11px;
  }

  .kv-k {
    color: var(--text-muted);
    min-width: 96px;
    flex-shrink: 0;
  }

  .kv-v {
    flex: 1;
    min-width: 0;
    color: var(--text-primary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 2px 6px;
  }

  .kv-v.accent {
    color: var(--accent);
    font-weight: 600;
  }
</style>
