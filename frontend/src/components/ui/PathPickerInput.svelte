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
  <div class="input-shell" title={tooltipText}>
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

  <Button
    variant="secondary"
    size={btnSize}
    icon="folder"
    loading={picking}
    {disabled}
    title={title || $t('ui.browse')}
    on:click={handlePick}
  >
    {$t('ui.browse')}
  </Button>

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
    gap: 6px;
    min-width: 0;
    width: 100%;
  }

  .input-shell {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    padding: 0 6px 0 8px;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .s-sm .input-shell {
    height: 28px;
  }

  .s-xs .input-shell {
    height: 24px;
    padding: 0 4px 0 7px;
  }

  .path-picker:not(.disabled) .input-shell:hover {
    border-color: var(--border-strong);
  }

  .path-picker.focused .input-shell {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .path-picker.disabled .input-shell {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .lead-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .path-input {
    flex: 1 1 auto;
    min-width: 0;
    width: 100%;
    height: 100%;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--text-xs);
    outline: none;
  }

  .path-input::placeholder {
    color: var(--text-faint);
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
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .inline-icon-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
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
    transition: background var(--transition-fast), border-color var(--transition-fast);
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
