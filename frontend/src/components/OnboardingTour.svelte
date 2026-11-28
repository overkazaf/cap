<script>
  import { onDestroy, tick } from 'svelte'
  import { fade } from 'svelte/transition'
  import '../lib/locales/onboarding.js'
  import { t } from '../lib/i18n.js'
  import { navigate, setStageSubTab, pipelineHubTab } from '../lib/navigation.js'
  import { isEditableTarget } from '../lib/shortcuts.js'
  import {
    tourActive,
    tourStepIndex,
    tourScenario,
    getTourSteps,
    goToTourStep,
    nextTourStep,
    prevTourStep,
    stopTour,
  } from '../lib/onboardingState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  const SPOTLIGHT_PAD = 6
  const CARD_GAP = 14
  const VIEWPORT_MARGIN = 12
  const LOCATE_MAX_MS = 650

  let targetEl = null
  let targetRect = null
  let cardEl = null
  let cardStyle = ''
  let cardPositioned = false
  let centeredFallback = false

  let locateGen = 0
  let rafId = null
  let retryTimer = null
  let repositionRaf = null
  let activeListeners = false

  $: steps = getTourSteps($tourScenario)
  $: clampedIdx = steps.length ? Math.max(0, Math.min(steps.length - 1, $tourStepIndex)) : 0
  $: currentStep = steps[clampedIdx] || null
  $: isFirst = clampedIdx === 0
  $: isLast = steps.length > 0 && clampedIdx === steps.length - 1

  $: if ($tourActive && currentStep) {
    activateStep(currentStep)
  } else {
    cleanupTracking()
    targetEl = null
    targetRect = null
    cardPositioned = false
    centeredFallback = false
  }

  function clearAsyncLocators() {
    if (rafId !== null) {
      cancelAnimationFrame(rafId)
      rafId = null
    }
    if (retryTimer !== null) {
      clearTimeout(retryTimer)
      retryTimer = null
    }
    if (repositionRaf !== null) {
      cancelAnimationFrame(repositionRaf)
      repositionRaf = null
    }
  }

  function attachWindowListeners() {
    if (activeListeners || typeof window === 'undefined') return
    activeListeners = true
    window.addEventListener('resize', scheduleMeasure, { passive: true })
    window.addEventListener('scroll', scheduleMeasure, { capture: true, passive: true })
  }

  function detachWindowListeners() {
    if (!activeListeners || typeof window === 'undefined') return
    activeListeners = false
    window.removeEventListener('resize', scheduleMeasure)
    window.removeEventListener('scroll', scheduleMeasure, true)
  }

  function cleanupTracking() {
    locateGen += 1
    clearAsyncLocators()
    detachWindowListeners()
  }

  function navigateForStep(step) {
    if (!step?.stagePage) return
    const opts = {}
    if (step.subTab) {
      setStageSubTab(step.stagePage, step.subTab)
      opts.subTab = step.subTab
    }
    if (step.hubTab && step.stagePage === 'pipeline') {
      pipelineHubTab.set(step.hubTab)
      opts.hubTab = step.hubTab
    }
    navigate(step.stagePage, opts)
  }

  function isElementVisible(el) {
    if (!el || !el.isConnected) return false
    const rect = el.getBoundingClientRect()
    return rect.width > 0 && rect.height > 0
  }

  function computeRects(el) {
    const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
    const vh = typeof window !== 'undefined' ? window.innerHeight : 800
    const cardW = Math.min(376, vw - VIEWPORT_MARGIN * 2)
    const cardH = Math.min(cardEl?.offsetHeight || 310, vh - VIEWPORT_MARGIN * 2)

    if (!el || !isElementVisible(el)) {
      targetRect = null
      centeredFallback = true
      const left = Math.max(VIEWPORT_MARGIN, Math.round((vw - cardW) / 2))
      const top = Math.max(VIEWPORT_MARGIN, Math.round((vh - cardH) / 2))
      cardStyle = `left:${left}px;top:${top}px;width:${cardW}px;`
      cardPositioned = true
      return
    }

    const r = el.getBoundingClientRect()
    const spotLeft = Math.max(4, Math.round(r.left - SPOTLIGHT_PAD))
    const spotTop = Math.max(4, Math.round(r.top - SPOTLIGHT_PAD))
    const spotRight = Math.min(vw - 4, Math.round(r.right + SPOTLIGHT_PAD))
    const spotBottom = Math.min(vh - 4, Math.round(r.bottom + SPOTLIGHT_PAD))
    const spotW = Math.max(16, spotRight - spotLeft)
    const spotH = Math.max(16, spotBottom - spotTop)

    targetRect = {
      left: spotLeft,
      top: spotTop,
      width: spotW,
      height: spotH,
    }
    centeredFallback = false

    const spaceBelow = vh - spotBottom - VIEWPORT_MARGIN
    const spaceAbove = spotTop - VIEWPORT_MARGIN
    const spaceRight = vw - spotRight - VIEWPORT_MARGIN
    const spaceLeft = spotLeft - VIEWPORT_MARGIN

    let left = spotLeft
    let top = spotBottom + CARD_GAP

    if (spaceBelow >= cardH + CARD_GAP) {
      top = spotBottom + CARD_GAP
      left = spotLeft + (spotW - cardW) / 2
    } else if (spaceAbove >= cardH + CARD_GAP) {
      top = spotTop - cardH - CARD_GAP
      left = spotLeft + (spotW - cardW) / 2
    } else if (spaceRight >= cardW + CARD_GAP) {
      left = spotRight + CARD_GAP
      top = spotTop + (spotH - cardH) / 2
    } else if (spaceLeft >= cardW + CARD_GAP) {
      left = spotLeft - cardW - CARD_GAP
      top = spotTop + (spotH - cardH) / 2
    } else {
      left = (vw - cardW) / 2
      top = (vh - cardH) / 2
    }

    left = Math.max(VIEWPORT_MARGIN, Math.min(vw - cardW - VIEWPORT_MARGIN, Math.round(left)))
    top = Math.max(VIEWPORT_MARGIN, Math.min(vh - cardH - VIEWPORT_MARGIN, Math.round(top)))
    cardStyle = `left:${left}px;top:${top}px;width:${cardW}px;`
    cardPositioned = true
  }

  function scheduleMeasure() {
    if (!$tourActive) return
    if (repositionRaf !== null) cancelAnimationFrame(repositionRaf)
    repositionRaf = requestAnimationFrame(() => {
      repositionRaf = null
      if (!$tourActive) return
      if (targetEl && !targetEl.isConnected && currentStep?.selector) {
        targetEl = document.querySelector(currentStep.selector)
      }
      computeRects(targetEl)
    })
  }

  async function activateStep(step) {
    const gen = ++locateGen
    clearAsyncLocators()
    targetEl = null
    targetRect = null
    cardPositioned = false
    centeredFallback = false

    const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
    const vh = typeof window !== 'undefined' ? window.innerHeight : 800
    const initW = Math.min(376, vw - VIEWPORT_MARGIN * 2)
    const initLeft = Math.max(VIEWPORT_MARGIN, Math.round((vw - initW) / 2))
    const initTop = Math.max(VIEWPORT_MARGIN, Math.round((vh - 310) / 2))
    cardStyle = `left:${initLeft}px;top:${initTop}px;width:${initW}px;`

    navigateForStep(step)
    attachWindowListeners()
    await tick()
    if (gen !== locateGen || !$tourActive) return

    const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now()

    const attemptLocate = () => {
      if (gen !== locateGen || !$tourActive) return
      const found = step.selector ? document.querySelector(step.selector) : null
      if (found && isElementVisible(found)) {
        targetEl = found
        const rect = found.getBoundingClientRect()
        const vw = window.innerWidth
        const vh = window.innerHeight
        const offscreen = rect.top < 16 || rect.bottom > vh - 16 || rect.left < 0 || rect.right > vw
        if (offscreen && typeof found.scrollIntoView === 'function') {
          found.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'smooth' })
          retryTimer = setTimeout(() => {
            if (gen === locateGen && $tourActive) {
              computeRects(targetEl)
            }
          }, 180)
        }
        computeRects(targetEl)
        tick().then(() => {
          if (gen === locateGen && $tourActive) {
            computeRects(targetEl)
          }
        })
        return
      }

      const now = typeof performance !== 'undefined' ? performance.now() : Date.now()
      if (now - startedAt < LOCATE_MAX_MS) {
        rafId = requestAnimationFrame(attemptLocate)
      } else {
        targetEl = null
        computeRects(null)
        tick().then(() => {
          if (gen === locateGen && $tourActive) {
            computeRects(null)
          }
        })
      }
    }

    attemptLocate()
  }

  function onKeydown(e) {
    if (!$tourActive) return
    if (e.key === 'Escape') {
      e.preventDefault()
      stopTour(false)
      return
    }
    if (isEditableTarget(e.target)) return
    if (e.key === 'ArrowRight') {
      e.preventDefault()
      nextTourStep()
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault()
      prevTourStep()
    }
  }

  onDestroy(() => {
    cleanupTracking()
  })
</script>

<svelte:window on:keydown={onKeydown} />

{#if $tourActive && currentStep}
  <div class="tour-layer" transition:fade={{ duration: 120 }}>
    {#if targetRect}
      <div
        class="spotlight-frame"
        style="left:{targetRect.left}px;top:{targetRect.top}px;width:{targetRect.width}px;height:{targetRect.height}px;"
        aria-hidden="true"
      ></div>
    {:else}
      <div class="fallback-scrim" aria-hidden="true"></div>
    {/if}

    <section
      bind:this={cardEl}
      class="tour-card"
      class:measuring={!cardPositioned}
      style={cardStyle}
      role="dialog"
      aria-modal="false"
      aria-labelledby="onboarding-tour-title"
    >
      <div class="card-accent-line" aria-hidden="true"></div>

      <header class="tour-header">
        <div class="header-meta">
          <Badge variant="accent" size="xs" mono={true}>
            {$t('onboarding.tour.stepCounter', {
              current: clampedIdx + 1,
              total: steps.length,
            })}
          </Badge>
          <Badge variant="neutral" size="xs">
            {$t(`onboarding.scenarios.${$tourScenario}.shortLabel`)}
          </Badge>
        </div>

        <button
          type="button"
          class="tour-close"
          aria-label={$t('onboarding.tour.closeAria')}
          on:click={() => stopTour(false)}
        >
          <Icon name="x" size={14} />
        </button>
      </header>

      <div class="tour-body">
        <h3 id="onboarding-tour-title" class="tour-title">
          {$t(currentStep.titleKey)}
        </h3>

        {#if centeredFallback}
          <div class="fallback-note">
            <Icon name="info" size={12} />
            <span>{$t('onboarding.tour.fallbackHint')}</span>
          </div>
        {/if}

        <div class="info-rows">
          <div class="info-row">
            <span class="row-icon icon-what">
              <Icon name="target" size={13} />
            </span>
            <div class="row-copy">
              <span class="row-label">{$t('onboarding.tour.labelWhat')}</span>
              <p class="row-text">{$t(currentStep.whatKey)}</p>
            </div>
          </div>

          <div class="info-row">
            <span class="row-icon icon-why">
              <Icon name="sparkles" size={13} />
            </span>
            <div class="row-copy">
              <span class="row-label">{$t('onboarding.tour.labelWhy')}</span>
              <p class="row-text">{$t(currentStep.whyKey)}</p>
            </div>
          </div>

          <div class="info-row">
            <span class="row-icon icon-out">
              <Icon name="check-circle" size={13} />
            </span>
            <div class="row-copy">
              <span class="row-label">{$t('onboarding.tour.labelOutput')}</span>
              <p class="row-text">{$t(currentStep.outputKey)}</p>
            </div>
          </div>
        </div>
      </div>

      <footer class="tour-footer">
        <div class="dots-and-hint">
          <div class="step-dots" role="tablist" aria-label={$t('onboarding.tour.stepCounter', { current: clampedIdx + 1, total: steps.length })}>
            {#each steps as step, idx (step.id + '-' + idx)}
              <button
                type="button"
                role="tab"
                aria-selected={idx === clampedIdx}
                aria-label={$t('onboarding.tour.stepCounter', { current: idx + 1, total: steps.length })}
                class="step-dot"
                class:active={idx === clampedIdx}
                class:visited={idx < clampedIdx}
                on:click={() => goToTourStep(idx)}
              ></button>
            {/each}
          </div>
          <span class="kbd-hint mono">{$t('onboarding.tour.kbdHint')}</span>
        </div>

        <div class="tour-actions">
          <Button variant="ghost" size="xs" on:click={() => stopTour(false)}>
            {$t('onboarding.tour.skipBtn')}
          </Button>
          <div class="nav-btns">
            {#if !isFirst}
              <Button variant="secondary" size="sm" icon="chevron-left" on:click={prevTourStep}>
                {$t('onboarding.tour.backBtn')}
              </Button>
            {/if}
            <Button
              variant="primary"
              size="sm"
              iconRight={isLast ? 'check' : 'chevron-right'}
              on:click={nextTourStep}
            >
              {isLast ? $t('onboarding.tour.finishBtn') : $t('onboarding.tour.nextBtn')}
            </Button>
          </div>
        </div>
      </footer>
    </section>
  </div>
{/if}

<style>
  .tour-layer {
    position: fixed;
    inset: 0;
    z-index: calc(var(--z-modal) + 20);
    pointer-events: none;
  }

  .fallback-scrim {
    position: fixed;
    inset: 0;
    background: rgba(8, 12, 22, 0.58);
    backdrop-filter: blur(2px);
    pointer-events: auto;
  }

  .spotlight-frame {
    position: fixed;
    border-radius: var(--radius-md);
    border: 2px solid var(--accent);
    box-shadow:
      0 0 0 9999px rgba(8, 12, 22, 0.62),
      0 0 0 4px var(--accent-soft),
      var(--shadow-lg);
    pointer-events: none;
    transition:
      left var(--transition-base),
      top var(--transition-base),
      width var(--transition-base),
      height var(--transition-base);
  }

  .tour-card {
    position: fixed;
    width: min(376px, calc(100vw - 24px));
    pointer-events: auto;
    background: var(--bg-elevated);
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    overflow: hidden;
    display: flex;
    flex-direction: column;
    transition: left var(--transition-base), top var(--transition-base);
  }

  .tour-card.measuring {
    visibility: hidden;
    pointer-events: none;
  }

  .card-accent-line {
    height: 3px;
    width: 100%;
    background: linear-gradient(90deg, var(--accent) 0%, var(--status-success) 100%);
  }

  .tour-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 11px 14px 8px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-subtle);
  }

  .header-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .tour-close {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-xs);
    border: none;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .tour-close:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .tour-body {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .tour-title {
    font-size: var(--text-md);
    font-weight: 700;
    color: var(--text-primary);
    line-height: var(--leading-tight);
  }

  .fallback-note {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 8px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-2xs);
  }

  .info-rows {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .info-row {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 8px 9px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
  }

  .row-icon {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-xs);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    margin-top: 1px;
  }

  .icon-what {
    color: var(--accent);
    background: var(--accent-soft);
  }

  .icon-why {
    color: var(--status-purple);
    background: var(--status-purple-bg);
  }

  .icon-out {
    color: var(--status-success);
    background: var(--status-success-bg);
  }

  .row-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .row-label {
    font-size: var(--text-2xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
  }

  .row-text {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .tour-footer {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 10px 14px 12px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-subtle);
  }

  .dots-and-hint {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .step-dots {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .step-dot {
    width: 7px;
    height: 7px;
    padding: 0;
    border: none;
    border-radius: var(--radius-full);
    background: var(--border-strong);
    cursor: pointer;
    transition: width var(--transition-fast), background var(--transition-fast);
  }

  .step-dot.visited {
    background: var(--status-success);
  }

  .step-dot.active {
    width: 18px;
    background: var(--accent);
  }

  .kbd-hint {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .tour-actions {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .nav-btns {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
</style>
