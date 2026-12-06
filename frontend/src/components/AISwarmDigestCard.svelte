<script>
  import { onDestroy, createEventDispatcher } from 'svelte'
  import '../lib/locales/swarmDigest.js'
  import { t, translate, locale } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { privacyConfig, maskPathsInText } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'
  import Button from './Button.svelte'

  const MAX_CONCLUSIONS = 5
  const VALID_CATEGORIES = new Set(['verified', 'breakthrough', 'blocker', 'next_action'])

  export let caseId = ''
  export let digest = null
  export let loading = false
  export let running = false
  export let compact = false
  export let disabled = false
  export let autoLoad = true
  export let onDistill = null
  export let onApplyNextAction = null
  export let onCopyText = null

  const dispatch = createEventDispatcher()
  const appApi = () => (typeof window !== 'undefined' ? window?.go?.wailsgui?.App || null : null)

  let destroyed = false
  let internalDigest = null
  let loadingSaved = false
  let distilling = false
  let errorMsg = ''
  let copied = false
  let copyTimer = null
  let lastLoadedCaseId = ''
  let loadSeq = 0

  onDestroy(() => {
    destroyed = true
    if (copyTimer) {
      clearTimeout(copyTimer)
      copyTimer = null
    }
  })

  $: activeDigest = digest && typeof digest === 'object' ? digest : internalDigest
  $: isBusy = Boolean(loading || distilling || loadingSaved)
  $: cleanCaseId = String(caseId || activeDigest?.case_id || '').trim()

  $: normalizedPoints = Array.isArray(activeDigest?.conclusions)
    ? activeDigest.conclusions
        .filter((item) => item && typeof item === 'object' && String(item.point || '').trim())
        .slice(0, MAX_CONCLUSIONS)
        .map((item, idx) => ({
          rank: Number.isFinite(Number(item.rank)) && Number(item.rank) > 0 ? Number(item.rank) : idx + 1,
          category: normalizeCategory(item.category),
          point: String(item.point || '').trim(),
          evidenceRef: String(item.evidence_ref || '').trim(),
        }))
    : []

  $: conclusionCount = normalizedPoints.length
  $: progressPct = clampPct(activeDigest?.progress_pct)
  $: roundNum = Math.max(1, Number(activeDigest?.round) || 1)
  $: sourceReports = Math.max(0, Number(activeDigest?.source_report_count) || 0)
  $: sourceBlackboard = Math.max(0, Number(activeDigest?.source_blackboard_count) || 0)

  $: maskedVerdict = maskPathsInText(activeDigest?.verdict || '', $privacyConfig)
  $: maskedTopNext = maskPathsInText(activeDigest?.top_next_action || '', $privacyConfig)

  $: propCaseId = String(caseId || '').trim()
  $: if (propCaseId !== lastLoadedCaseId) {
    lastLoadedCaseId = propCaseId
    internalDigest = null
    errorMsg = ''
    if (autoLoad && propCaseId && !digest) {
      loadSavedDigest(propCaseId)
    }
  }

  function normalizeCategory(raw) {
    const clean = String(raw || '').trim().toLowerCase()
    return VALID_CATEGORIES.has(clean) ? clean : 'breakthrough'
  }

  function clampPct(raw) {
    const num = Number(raw)
    if (!Number.isFinite(num)) return 0
    return Math.max(0, Math.min(100, Math.round(num)))
  }

  function formatRank(rank) {
    const n = Math.max(1, Math.min(MAX_CONCLUSIONS, Number(rank) || 1))
    return n < 10 ? `0${n}` : String(n)
  }

  function categoryLabel(cat, translateFn) {
    const safe = normalizeCategory(cat)
    const key = `swarmDigest.categories.${safe}`
    const translated = translateFn(key)
    return translated === key ? safe : translated
  }

  async function loadSavedDigest(targetCaseId) {
    const api = appApi()
    if (!api?.GetAISwarmDigest || !targetCaseId) return
    const mySeq = ++loadSeq
    loadingSaved = true
    errorMsg = ''
    try {
      const saved = await api.GetAISwarmDigest(targetCaseId)
      if (destroyed || mySeq !== loadSeq) return
      internalDigest = saved && typeof saved === 'object' ? saved : null
    } catch (_) {
      if (destroyed || mySeq !== loadSeq) return
      internalDigest = null
    } finally {
      if (!destroyed && mySeq === loadSeq) {
        loadingSaved = false
      }
    }
  }

  async function handleDistill() {
    if (isBusy || disabled) return
    errorMsg = ''

    if (typeof onDistill === 'function') {
      distilling = true
      try {
        const res = await onDistill(cleanCaseId, $locale)
        if (destroyed) return
        if (res && typeof res === 'object') {
          internalDigest = res
          dispatch('distilled', res)
        }
      } catch (err) {
        if (destroyed) return
        errorMsg = translate('swarmDigest.errDistillFailed', {
          error: err?.message || String(err || 'unknown error'),
        })
      } finally {
        if (!destroyed) distilling = false
      }
      return
    }

    if (!cleanCaseId) {
      errorMsg = translate('swarmDigest.errNoCase')
      return
    }

    const api = appApi()
    if (!api?.DistillAISwarmBriefing) {
      errorMsg = translate('swarmDigest.errUnavailable')
      return
    }

    distilling = true
    try {
      const res = await api.DistillAISwarmBriefing(cleanCaseId, $locale || '')
      if (destroyed) return
      if (res && typeof res === 'object') {
        internalDigest = res
        dispatch('distilled', res)
        const cnt = Array.isArray(res.conclusions) ? Math.min(res.conclusions.length, MAX_CONCLUSIONS) : 0
        toast.success(translate('swarmDigest.toastDistilled', { count: cnt }))
      }
    } catch (err) {
      if (destroyed) return
      errorMsg = translate('swarmDigest.errDistillFailed', {
        error: err?.message || String(err || 'unknown error'),
      })
    } finally {
      if (!destroyed) distilling = false
    }
  }

  function buildDigestMarkdown() {
    if (!activeDigest) return ''
    const lines = []
    const heading = translate('swarmDigest.markdownTitle')
    lines.push(`## ${heading} (R${roundNum} · ${progressPct}%)`)
    lines.push('')
    if (maskedVerdict) {
      lines.push(`**${translate('swarmDigest.markdownVerdict')}:** ${maskedVerdict}`)
      lines.push('')
    }
    if (normalizedPoints.length > 0) {
      lines.push(`### ${translate('swarmDigest.markdownConclusions')} (${normalizedPoints.length}/${MAX_CONCLUSIONS})`)
      for (const item of normalizedPoints) {
        const cat = categoryLabel(item.category, translate)
        const maskedPt = maskPathsInText(item.point, $privacyConfig)
        const maskedRef = item.evidenceRef ? maskPathsInText(item.evidenceRef, $privacyConfig) : ''
        const suffix = maskedRef ? ` \`${maskedRef}\`` : ''
        lines.push(`${formatRank(item.rank)}. [${cat}] ${maskedPt}${suffix}`)
      }
      lines.push('')
    }
    if (maskedTopNext) {
      lines.push(`**${translate('swarmDigest.markdownNextAction')}:** ${maskedTopNext}`)
    }
    return lines.join('\n').trim()
  }

  async function handleCopyMarkdown() {
    const md = buildDigestMarkdown()
    if (!md) return
    try {
      if (typeof onCopyText === 'function') {
        await onCopyText(md, false)
      } else if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(md)
        toast.success(translate('swarmDigest.toastCopied'))
      }
      copied = true
      if (copyTimer) clearTimeout(copyTimer)
      copyTimer = setTimeout(() => {
        copied = false
        copyTimer = null
      }, 1600)
    } catch (_) {
      // Clipboard may be unavailable in headless tests; ignore silently.
    }
  }

  function handleApplyNext() {
    if (!maskedTopNext || typeof onApplyNextAction !== 'function') return
    onApplyNextAction(String(activeDigest?.top_next_action || '').trim())
  }
</script>

<section class="digest-card" class:is-compact={compact} aria-label={$t('swarmDigest.title')}>
  <header class="digest-header">
    <div class="header-left">
      <span class="header-icon" aria-hidden="true">
        <Icon name="layers" size={13} />
      </span>
      <span class="header-title">{$t('swarmDigest.title')}</span>
      {#if running}
        <span class="live-dot-pulse" aria-hidden="true"></span>
      {/if}
      <span class="cap-badge mono" title={$t('swarmDigest.capBadge')}>
        {$t('swarmDigest.capBadge')}
      </span>
      {#if activeDigest}
        <span class="count-pill mono">
          {$t('swarmDigest.countPill', { count: conclusionCount })}
        </span>
        <span class="progress-pill mono">
          {$t('swarmDigest.progressPill', { pct: progressPct })}
        </span>
      {/if}
    </div>

    <div class="header-right">
      <Button
        variant="secondary"
        size="xs"
        icon="refresh"
        loading={isBusy}
        disabled={disabled || isBusy}
        title={$t('swarmDigest.distillTooltip')}
        on:click={handleDistill}
      >
        {isBusy ? $t('swarmDigest.distillingBtn') : $t('swarmDigest.distillBtn')}
      </Button>
    </div>
  </header>

  {#if errorMsg}
    <div class="digest-error" role="alert">
      <Icon name="alert-circle" size={12} />
      <span>{maskPathsInText(errorMsg, $privacyConfig)}</span>
    </div>
  {/if}

  {#if isBusy && !activeDigest}
    <div class="digest-loading">
      <span class="mini-spinner" aria-hidden="true"></span>
      <span>{$t('swarmDigest.loadingText')}</span>
    </div>
  {:else if !activeDigest}
    <div class="digest-empty">
      <div class="empty-title">{$t('swarmDigest.emptyTitle')}</div>
      <p class="empty-desc">{$t('swarmDigest.emptyDesc')}</p>
    </div>
  {:else}
    <div class="digest-body">
      {#if maskedVerdict}
        <div class="verdict-banner">
          <div class="verdict-meta">
            <span class="verdict-label">{$t('swarmDigest.verdictLabel')}</span>
            <span class="verdict-round mono">{$t('swarmDigest.roundTag', { round: roundNum })}</span>
            {#if activeDigest.fallback}
              <span class="fallback-tag">{$t('swarmDigest.fallbackTag')}</span>
            {/if}
          </div>
          <p class="verdict-text">{maskedVerdict}</p>
        </div>
      {/if}

      {#if normalizedPoints.length > 0}
        <ol class="points-list">
          {#each normalizedPoints as item, idx (`pt-${item.rank}-${idx}`)}
            {@const maskedPoint = maskPathsInText(item.point, $privacyConfig)}
            {@const maskedRef = item.evidenceRef ? maskPathsInText(item.evidenceRef, $privacyConfig) : ''}
            <li class="point-row">
              <span class="point-rank mono">{formatRank(item.rank)}</span>
              <span class="cat-pill cat-{item.category}">
                <span class="cat-dot" aria-hidden="true"></span>
                <span>{categoryLabel(item.category, $t)}</span>
              </span>
              <div class="point-content">
                <span class="point-text">{maskedPoint}</span>
                {#if maskedRef}
                  <code class="evidence-tag mono" title={maskedRef}>{maskedRef}</code>
                {/if}
              </div>
            </li>
          {/each}
        </ol>
      {/if}

      {#if maskedTopNext}
        <div class="next-action-bar">
          <div class="next-action-main">
            <span class="next-action-label">
              <Icon name="arrow-right" size={11} />
              <span>{$t('swarmDigest.nextActionLabel')}</span>
            </span>
            <span class="next-action-text">{maskedTopNext}</span>
          </div>
          {#if typeof onApplyNextAction === 'function'}
            <button
              type="button"
              class="apply-next-btn"
              title={$t('swarmDigest.applyNextActionTooltip')}
              on:click={handleApplyNext}
            >
              <span>{$t('swarmDigest.applyNextAction')}</span>
              <Icon name="arrow-right" size={11} />
            </button>
          {/if}
        </div>
      {/if}

      <footer class="digest-meta-strip">
        <div class="meta-left">
          <span class="meta-sources">
            {$t('swarmDigest.metaSources', {
              reports: sourceReports,
              blackboard: sourceBlackboard,
            })}
          </span>
          {#if activeDigest.model}
            <span class="meta-sep" aria-hidden="true">·</span>
            <span class="meta-model mono">{activeDigest.model}</span>
          {/if}
          {#if activeDigest.latency_ms > 0}
            <span class="meta-sep" aria-hidden="true">·</span>
            <span class="meta-latency mono">
              {$t('swarmDigest.metaLatency', { ms: activeDigest.latency_ms })}
            </span>
          {/if}
        </div>

        <button
          type="button"
          class="copy-md-btn"
          title={$t('swarmDigest.copyTooltip')}
          on:click={handleCopyMarkdown}
        >
          <Icon name={copied ? 'check' : 'copy'} size={11} />
          <span>{copied ? $t('swarmDigest.copiedBtn') : $t('swarmDigest.copyBtn')}</span>
        </button>
      </footer>
    </div>
  {/if}
</section>

<style>
  .digest-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    flex-shrink: 0;
  }

  .digest-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: 8px 12px;
    min-height: 36px;
    background: var(--bg-surface);
  }

  .header-left {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .header-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-secondary);
  }

  .header-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
    letter-spacing: -0.005em;
  }

  .cap-badge,
  .count-pill,
  .progress-pill {
    display: inline-flex;
    align-items: center;
    height: 18px;
    padding: 0 6px;
    border-radius: var(--radius-xs);
    font-size: 10.5px;
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
  }

  .cap-badge {
    background: var(--bg-subtle);
    color: var(--text-muted);
    border: 1px solid var(--border-subtle);
  }

  .count-pill {
    background: color-mix(in srgb, var(--text-primary) 7%, transparent);
    color: var(--text-primary);
  }

  .progress-pill {
    background: color-mix(in srgb, var(--accent) 11%, transparent);
    color: var(--accent);
  }

  .header-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .digest-error {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 7px 12px;
    border-top: 1px solid var(--border-subtle);
    background: color-mix(in srgb, var(--status-danger) 9%, transparent);
    color: var(--status-danger);
    font-size: 11.5px;
    line-height: 1.4;
    word-break: break-word;
  }

  .digest-loading {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
    font-size: 12px;
    color: var(--text-secondary);
  }

  .mini-spinner {
    width: 11px;
    height: 11px;
    border: 1.5px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    flex-shrink: 0;
    animation: cap-spin 0.7s linear infinite;
  }

  .digest-empty {
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .empty-title {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
  }

  .empty-desc {
    margin: 0;
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.5;
  }

  .digest-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .digest-card.is-compact .digest-body {
    gap: 8px;
    padding: 8px 10px;
  }

  .verdict-banner {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
  }

  .verdict-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .verdict-label {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .verdict-round {
    font-size: 10.5px;
    color: var(--text-secondary);
  }

  .fallback-tag {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: var(--radius-xs);
    background: color-mix(in srgb, var(--text-primary) 6%, transparent);
    color: var(--text-muted);
  }

  .verdict-text {
    margin: 0;
    font-size: 12.5px;
    font-weight: 500;
    color: var(--text-primary);
    line-height: 1.45;
    word-break: break-word;
  }

  .points-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .point-row {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-primary) 2.5%, transparent);
    border: 1px solid var(--border-subtle);
    min-width: 0;
  }

  .point-rank {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
    line-height: 1.6;
    flex-shrink: 0;
    user-select: none;
  }

  .cat-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 18px;
    padding: 0 6px;
    margin-top: 1px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: var(--bg-elevated);
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .cat-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--text-muted);
    flex-shrink: 0;
  }

  .cat-pill.cat-verified .cat-dot {
    background: var(--status-success);
  }

  .cat-pill.cat-breakthrough .cat-dot {
    background: var(--text-primary);
  }

  .cat-pill.cat-blocker {
    border-color: color-mix(in srgb, var(--status-warning) 32%, transparent);
  }

  .cat-pill.cat-blocker .cat-dot {
    background: var(--status-warning);
  }

  .cat-pill.cat-next_action .cat-dot {
    background: var(--accent);
  }

  .point-content {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 5px 7px;
    flex: 1;
    min-width: 0;
  }

  .point-text {
    font-size: 12px;
    color: var(--text-primary);
    line-height: 1.5;
    word-break: break-word;
  }

  .evidence-tag {
    display: inline-block;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    padding: 1px 6px;
    border-radius: var(--radius-xs);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 10.5px;
    line-height: 1.4;
  }

  .next-action-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 7%, transparent);
    border: 1px solid color-mix(in srgb, var(--accent) 22%, transparent);
  }

  .next-action-main {
    display: flex;
    flex-direction: column;
    gap: 2px;
    flex: 1;
    min-width: 0;
  }

  .next-action-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    font-weight: 600;
    color: var(--accent);
  }

  .next-action-text {
    font-size: 12px;
    color: var(--text-primary);
    line-height: 1.45;
    word-break: break-word;
  }

  .apply-next-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-xs);
    border: 1px solid color-mix(in srgb, var(--accent) 32%, transparent);
    background: var(--bg-surface);
    color: var(--accent);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .apply-next-btn:hover {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border-color: var(--accent);
  }

  .digest-meta-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--border-subtle);
  }

  .meta-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    font-size: 11px;
    color: var(--text-muted);
    min-width: 0;
  }

  .meta-sep {
    color: var(--text-faint);
  }

  .meta-model,
  .meta-latency {
    font-size: 10.5px;
    color: var(--text-faint);
  }

  .copy-md-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border-radius: var(--radius-xs);
    border: 1px solid var(--border-subtle);
    background: transparent;
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .copy-md-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border-default);
    color: var(--text-primary);
  }

  .live-dot-pulse {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
    animation: digest-live-pulse 1.5s ease-in-out infinite;
  }

  @keyframes digest-live-pulse {
    0%, 100% {
      opacity: 1;
      transform: scale(1);
    }
    50% {
      opacity: 0.45;
      transform: scale(0.85);
    }
  }

  .mono {
    font-family: var(--font-mono);
  }
</style>
