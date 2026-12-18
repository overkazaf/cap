<script>
  import { createEventDispatcher } from 'svelte'
  import Icon from '../Icon.svelte'
  import Button from '../Button.svelte'
  import { t } from '../../lib/i18n.js'
  import { privacyConfig, maskLocalPath, maskTooltipPath } from '../../lib/privacyState.js'
  import {
    pickNativePath,
    copyTextWithFeedback,
    revealPathInSystem,
  } from '../../lib/exportUtils.js'

  export let value = ''
  /** @type {'file'|'dir'|'apk'} */
  export let mode = 'file'
  export let title = ''
  /** @type {string[] | string} */
  export let exts = []
  export let placeholder = ''
  export let icon = 'folder'
  export let readonly = false
  export let disabled = false
  /** @type {'xs'|'sm'} */
  export let size = 'sm'
  export let showCopy = false
  export let showReveal = false
  export let showClear = true
  export let caseApkPath = ''
  export let inputId = ''
  export let ariaLabel = ''

  const dispatch = createEventDispatcher()

  let focused = false
  let picking = false
  let copied = false
  let copyTimer = null

  $: isDirMode = mode === 'dir'
  $: privacyOn = Boolean($privacyConfig?.enabled)
  $: isBlurPrivacy = privacyOn && $privacyConfig?.style === 'blur'
  $: isRedactPrivacy = privacyOn && $privacyConfig?.style !== 'blur'
  $: maskedValue = value ? maskLocalPath(value, $privacyConfig, { isDir: isDirMode }) : ''
  $: showRawValue = !isRedactPrivacy || (focused && !readonly)
  $: renderedValue = showRawValue ? (value ?? '') : maskedValue
  $: tooltipText = value
    ? maskTooltipPath(value, $privacyConfig, { isDir: isDirMode })
    : (title || placeholder || '')
  $: trimmedCaseApk = String(caseApkPath || '').trim()
  $: showCaseApkChip = Boolean(
    trimmedCaseApk && trimmedCaseApk !== String(value || '').trim() && !disabled
  )
  $: iconSize = size === 'xs' ? 12 : 13
  $: btnSize = size === 'xs' ? 'xs' : 'sm'

  function handleInput(e) {
    if (readonly || disabled) return
    const next = e.currentTarget.value
    value = next
    dispatch('change', { value: next })
  }

  function handleFocus() {
    focused = true
  }

  function handleBlur() {
    focused = false
  }

  async function handlePick() {
    if (disabled || picking) return
    picking = true
    try {
      const picked = await pickNativePath({ mode, title, exts })
      if (picked) {
        value = picked
        dispatch('pick', { value: picked, source: 'dialog' })
        dispatch('change', { value: picked })
      }
    } finally {
      picking = false
    }
  }

  function handleUseCaseApk() {
    if (!trimmedCaseApk || disabled) return
    value = trimmedCaseApk
    dispatch('pick', { value: trimmedCaseApk, source: 'case-apk' })
    dispatch('change', { value: trimmedCaseApk })
  }

  function handleClear() {
    if (disabled || readonly || !value) return
    value = ''
    dispatch('change', { value: '' })
  }

  async function handleCopy() {
    if (!value) return
    const ok = await copyTextWithFeedback(value, { maskPrivacy: privacyOn })
    if (ok) {
      copied = true
      if (copyTimer) clearTimeout(copyTimer)
      copyTimer = setTimeout(() => {
        copied = false
      }, 1400)
    }
  }

  async function handleReveal() {
    if (!value) return
    await revealPathInSystem(value)
  }
</script>

<div class="path-picker s-{size}" class:disabled class:focused>
  <div class="picker-group" title={tooltipText}>
    <div class="input-shell">
      {#if icon}
        <span class="lead-icon" aria-hidden="true">
          <Icon name={icon} size={iconSize} />
        </span>
      {/if}

      <input
        id={inputId || undefined}
        type="text"
        class="path-input mono"
        class:privacy-blur-target={isBlurPrivacy && Boolean(value)}
        class:is-masked={isRedactPrivacy && !showRawValue && Boolean(value)}
        value={renderedValue}
        placeholder={placeholder}
        {readonly}
        {disabled}
        aria-label={ariaLabel || title || placeholder || $t('ui.browse')}
        spellcheck="false"
        autocomplete="off"
        on:input={handleInput}
        on:focus={handleFocus}
        on:blur={handleBlur}
      />

      {#if showClear && value && !disabled && !readonly}
        <button
          type="button"
          class="inline-icon-btn"
          title={$t('ui.clear')}
          aria-label={$t('ui.clear')}
          on:click={handleClear}
        >
          <Icon name="x" size={12} />
        </button>
      {/if}
    </div>

    <button
      type="button"
      class="browse-btn"
      disabled={disabled || picking}
      title={title || $t('ui.browse')}
      on:click={handlePick}
    >
      {#if picking}
        <span class="browse-spinner" aria-hidden="true"></span>
      {:else}
        <Icon name="folder" size={iconSize} />
      {/if}
      <span>{$t('ui.browse')}</span>
    </button>
  </div>

  {#if showCaseApkChip}
    <button
      type="button"
      class="case-chip"
      title={$t('ui.useCaseApkTitle')}
      on:click={handleUseCaseApk}
    >
      <Icon name="box" size={11} />
      <span>{$t('ui.useCaseApk')}</span>
    </button>
  {/if}

  {#if showCopy}
    <Button
      variant="ghost"
      size={btnSize}
      icon={copied ? 'check' : 'copy'}
      iconOnly={true}
      disabled={disabled || !value}
      title={copied ? $t('ui.copied') : $t('ui.copy')}
      aria-label={$t('ui.copy')}
      on:click={handleCopy}
    />
  {/if}

  {#if showReveal}
    <Button
      variant="ghost"
      size={btnSize}
      icon="external-link"
      iconOnly={true}
      disabled={disabled || !value}
      title={$t('ui.openInSystem')}
      aria-label={$t('ui.reveal')}
      on:click={handleReveal}
    />
  {/if}
</div>

<style>
  .path-picker {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    width: 100%;
  }

  .picker-group {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    align-items: stretch;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    box-shadow: var(--control-shadow);
    overflow: hidden;
    transition:
      border-color 140ms cubic-bezier(0.2, 0, 0, 1),
      box-shadow 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .s-sm .picker-group {
    height: 28px;
  }

  .s-xs .picker-group {
    height: 24px;
  }

  .path-picker:not(.disabled) .picker-group:hover {
    border-color: var(--border-strong);
  }

  .path-picker.focused .picker-group,
  .path-picker:not(.disabled) .picker-group:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .path-picker.disabled .picker-group {
    opacity: 0.52;
    cursor: not-allowed;
  }

  .input-shell {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 6px 0 8px;
  }

  .s-xs .input-shell {
    padding: 0 4px 0 7px;
    gap: 5px;
  }

  .lead-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
    transition: color 140ms cubic-bezier(0.2, 0, 0, 1);
  }

  .path-picker.focused .lead-icon {
    color: var(--text-secondary);
  }

  .path-input {
    flex: 1 1 auto;
    min-width: 0;
    width: 100%;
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

  .path-input:focus,
  .path-input:focus-visible {
    outline: none;
    box-shadow: none;
  }

  .path-input::placeholder {
    color: var(--text-muted);
    opacity: 0.78;
    font-family: var(--font-sans);
  }

  .path-input:disabled {
    cursor: not-allowed;
  }

  .path-input.is-masked {
    color: var(--text-secondary);
  }

  .inline-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border: none;
    border-radius: var(--radius-xs);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .inline-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .inline-icon-btn:focus-visible {
    box-shadow: none;
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .browse-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    height: 100%;
    padding: 0 9px;
    border: none;
    border-left: 1px solid var(--border);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    line-height: 1;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    user-select: none;
    transition:
      background-color 120ms cubic-bezier(0.2, 0, 0, 1),
      color 120ms cubic-bezier(0.2, 0, 0, 1),
      border-color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .s-xs .browse-btn {
    padding: 0 7px;
    gap: 4px;
    font-size: var(--text-2xs);
  }

  .browse-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .browse-btn:focus-visible {
    outline: none;
    box-shadow: none;
    background: var(--bg-hover);
    color: var(--accent);
  }

  .browse-btn:disabled {
    cursor: not-allowed;
    opacity: 0.6;
  }

  .browse-spinner {
    width: 11px;
    height: 11px;
    border: 1.75px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    animation: cap-spin 0.65s linear infinite;
  }

  .case-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 7px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--accent-border);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-2xs);
    font-weight: 600;
    white-space: nowrap;
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 120ms cubic-bezier(0.2, 0, 0, 1), border-color 120ms cubic-bezier(0.2, 0, 0, 1);
  }

  .s-sm .case-chip {
    height: 28px;
    padding: 0 8px;
    font-size: var(--text-xs);
  }

  .case-chip:hover {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
  }
</style>
