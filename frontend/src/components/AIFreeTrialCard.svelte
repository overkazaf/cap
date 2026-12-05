<script>
  import { onMount, onDestroy, createEventDispatcher } from 'svelte'
  import '../lib/locales/freeRelay.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { activeAIProfile, setAIConfigSnapshot } from '../lib/aiState.js'
  import { privacyMaskEnabled, privacyMaskStyle } from '../lib/privacyState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  export let onActivated = null

  const dispatch = createEventDispatcher()
  const api = () => window?.go?.wailsgui?.App

  const DEFAULT_MODELS = ['deepseek-chat', 'deepseek-reasoner']

  let destroyed = false
  let loadingStatus = true
  let activating = false
  let relayEditorOpen = false
  let errorMsg = ''

  let status = {
    device_fp_preview: '',
    auth_engine: 'c-native-v1',
    default_relay_url: 'https://relay.cap-workbench.example/v1',
    active: false,
    current_profile_id: '',
    current_model: 'deepseek-chat',
    current_relay_url: 'https://relay.cap-workbench.example/v1',
    suggested_models: DEFAULT_MODELS,
  }

  let selectedModel = 'deepseek-chat'
  let relayUrl = 'https://relay.cap-workbench.example/v1'

  $: models =
    Array.isArray(status.suggested_models) && status.suggested_models.length > 0
      ? status.suggested_models
      : DEFAULT_MODELS

  $: isNativeEngine = status.auth_engine === 'c-native-v1'
  $: isProfileActive = $activeAIProfile
    ? $activeAIProfile.provider === 'cap_free_relay' || $activeAIProfile.id === 'cap_free_deepseek'
    : Boolean(status.active)
  $: isBlurPrivacy = Boolean($privacyMaskEnabled && $privacyMaskStyle === 'blur')
  $: isTextPrivacy = Boolean($privacyMaskEnabled && $privacyMaskStyle !== 'blur')

  $: displayedDeviceFP = loadingStatus
    ? $t('freeRelay.card.deviceFpLoading')
    : !status.device_fp_preview
      ? $t('freeRelay.card.deviceFpUnavailable')
      : isTextPrivacy
        ? '••••••••••••'
        : status.device_fp_preview

  $: trimmedRelayUrl = String(relayUrl || status.default_relay_url || '').trim()
  $: displayedRelaySummary = !trimmedRelayUrl
    ? ''
    : isTextPrivacy
      ? 'https://••••/v1'
      : trimmedRelayUrl

  function modelDescriptionKey(modelId) {
    if (String(modelId || '').includes('reasoner')) {
      return 'freeRelay.card.modelReasonerDesc'
    }
    return 'freeRelay.card.modelChatDesc'
  }

  function validateRelayUrl(raw) {
    const trimmed = String(raw || '').trim()
    if (!trimmed) return true
    try {
      const parsed = new URL(trimmed)
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname)
    } catch (_) {
      return false
    }
  }

  async function loadStatus() {
    const app = api()
    if (!app?.GetFreeRelayStatus) {
      loadingStatus = false
      return
    }
    loadingStatus = true
    errorMsg = ''
    try {
      const res = await app.GetFreeRelayStatus()
      if (destroyed) return
      if (res && typeof res === 'object') {
        status = {
          ...status,
          ...res,
        }
        selectedModel = res.current_model || 'deepseek-chat'
        relayUrl = res.current_relay_url || res.default_relay_url || relayUrl
      }
    } catch (err) {
      if (destroyed) return
      errorMsg = translate('freeRelay.card.errStatusFailed', {
        error: err?.message || String(err || 'unknown error'),
      })
    } finally {
      if (!destroyed) {
        loadingStatus = false
      }
    }
  }

  function resetDefaultRelayUrl() {
    relayUrl = status.default_relay_url || 'https://relay.cap-workbench.example/v1'
    errorMsg = ''
  }

  async function handleActivate() {
    if (activating) return
    const trimmedUrl = String(relayUrl || '').trim()
    if (!validateRelayUrl(trimmedUrl)) {
      errorMsg = translate('freeRelay.card.errInvalidUrl')
      return
    }

    const app = api()
    if (!app?.ActivateFreeTrialDeepSeek) {
      return
    }

    const wasActive = Boolean(isProfileActive)
    activating = true
    errorMsg = ''
    try {
      const pubCfg = await app.ActivateFreeTrialDeepSeek(trimmedUrl, selectedModel)
      if (destroyed) return
      if (pubCfg) {
        setAIConfigSnapshot(pubCfg)
      }
      await loadStatus()
      if (destroyed) return

      const toastKey = wasActive ? 'freeRelay.card.toastUpdated' : 'freeRelay.card.toastActivated'
      toast.success(translate(toastKey, { model: selectedModel }))

      if (typeof onActivated === 'function') {
        onActivated(pubCfg)
      }
      dispatch('activated', pubCfg)
    } catch (err) {
      if (destroyed) return
      const msg = translate('freeRelay.card.errActivateFailed', {
        error: err?.message || String(err || 'unknown error'),
      })
      errorMsg = msg
      toast.error(msg)
    } finally {
      if (!destroyed) {
        activating = false
      }
    }
  }

  onMount(() => {
    loadStatus()
  })

  onDestroy(() => {
    destroyed = true
  })
</script>

<section class="free-trial-card cap-card" class:is-active={isProfileActive}>
  <div class="card-header">
    <div class="header-left">
      <div class="sparkle-badge" aria-hidden="true">
        <Icon name="sparkles" size={16} />
      </div>
      <div class="header-copy">
        <div class="title-row">
          <h3 class="card-title">{$t('freeRelay.card.title')}</h3>
          <div class="pill-group">
            <Badge variant="success" size="xs">
              <Icon name="lock" size={10} />
              {$t('freeRelay.card.pillNoKey')}
            </Badge>
            <Badge variant="accent" size="xs">
              <Icon name="shield-check" size={10} />
              {isNativeEngine
                ? $t('freeRelay.card.pillNativeAuth')
                : $t('freeRelay.card.pillFallbackAuth')}
            </Badge>
            {#if isProfileActive}
              <Badge variant="success" size="xs" dot pulse>
                {$t('freeRelay.card.pillActive')}
              </Badge>
            {/if}
          </div>
        </div>
        <p class="card-subtitle">{$t('freeRelay.card.subtitle')}</p>
      </div>
    </div>
  </div>

  <div class="fingerprint-strip">
    <div class="fp-item">
      <span class="fp-label">
        <Icon name="shield-check" size={12} />
        {$t('freeRelay.card.deviceFpLabel')}
      </span>
      <code
        class="fp-value mono"
        class:privacy-blur-target={isBlurPrivacy}
        title={isTextPrivacy ? $t('freeRelay.card.deviceFpPrivacyHidden') : displayedDeviceFP}
      >
        {displayedDeviceFP}
      </code>
    </div>

    <div class="fp-divider" aria-hidden="true"></div>

    <div class="fp-item">
      <span class="fp-label">
        <Icon name="cpu" size={12} />
        {$t('freeRelay.card.engineLabel')}
      </span>
      <Badge variant={isNativeEngine ? 'info' : 'neutral'} size="xs" mono>
        {status.auth_engine || 'c-native-v1'}
      </Badge>
    </div>
  </div>

  <div class="controls-block">
    <div class="field-group">
      <span class="field-label">{$t('freeRelay.card.modelLabel')}</span>
      <div class="model-grid" role="radiogroup" aria-label={$t('freeRelay.card.modelLabel')}>
        {#each models as m}
          <button
            type="button"
            role="radio"
            aria-checked={selectedModel === m}
            class="model-option"
            class:selected={selectedModel === m}
            on:click={() => {
              selectedModel = m
              errorMsg = ''
            }}
          >
            <div class="model-option-top">
              <span class="model-name mono">{m}</span>
              {#if selectedModel === m}
                <Icon name="check-circle" size={13} className="model-check" />
              {/if}
            </div>
            <span class="model-desc">{$t(modelDescriptionKey(m))}</span>
          </button>
        {/each}
      </div>
    </div>

    <div class="relay-section">
      <button
        type="button"
        class="relay-toggle"
        aria-expanded={relayEditorOpen}
        on:click={() => {
          relayEditorOpen = !relayEditorOpen
        }}
      >
        <span class="relay-toggle-left">
          <Icon name="globe" size={13} />
          <span>
            {relayEditorOpen
              ? $t('freeRelay.card.relayToggleCollapse')
              : $t('freeRelay.card.relayToggleExpand')}
          </span>
        </span>
        <span class="relay-toggle-right">
          {#if !relayEditorOpen && displayedRelaySummary}
            <span class="relay-host mono truncate" class:privacy-blur-target={isBlurPrivacy}>
              {$t('freeRelay.card.relayCurrentHost', { url: displayedRelaySummary })}
            </span>
          {/if}
          <Icon name={relayEditorOpen ? 'chevron-up' : 'chevron-down'} size={13} />
        </span>
      </button>

      {#if relayEditorOpen}
        <div class="relay-editor">
          <div class="relay-label-row">
            <label class="field-label" for="cap-free-relay-url">
              {$t('freeRelay.card.relayUrlLabel')}
            </label>
            <button type="button" class="reset-link" on:click={resetDefaultRelayUrl}>
              <Icon name="refresh" size={11} />
              {$t('freeRelay.card.resetUrlBtn')}
            </button>
          </div>
          <input
            id="cap-free-relay-url"
            type="url"
            class="cap-input relay-input mono"
            bind:value={relayUrl}
            placeholder={$t('freeRelay.card.relayUrlPlaceholder')}
            autocomplete="off"
            spellcheck="false"
            on:input={() => {
              errorMsg = ''
            }}
          />
          <p class="field-hint">{$t('freeRelay.card.relayUrlHint')}</p>
        </div>
      {/if}
    </div>
  </div>

  {#if errorMsg}
    <div class="error-banner" role="alert">
      <Icon name="alert-circle" size={14} />
      <span>{errorMsg}</span>
    </div>
  {/if}

  <div class="card-footer">
    <div class="quota-note">
      <Icon name="info" size={13} className="quota-icon" />
      <div class="quota-copy">
        <span class="quota-title">{$t('freeRelay.card.quotaTitle')}</span>
        <span class="quota-desc">{$t('freeRelay.card.quotaDesc')}</span>
      </div>
    </div>

    <div class="cta-wrap">
      <Button
        variant={isProfileActive ? 'success' : 'primary'}
        size="md"
        icon={isProfileActive ? 'check-circle' : 'sparkles'}
        loading={activating}
        disabled={activating}
        on:click={handleActivate}
      >
        {#if activating}
          {$t('freeRelay.card.ctaActivating')}
        {:else if isProfileActive}
          {$t('freeRelay.card.ctaSaveActive')}
        {:else}
          {$t('freeRelay.card.ctaEnable')}
        {/if}
      </Button>
    </div>
  </div>
</section>

<style>
  .free-trial-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 14px 16px;
    border-color: var(--accent-border);
    background: linear-gradient(
      135deg,
      color-mix(in srgb, var(--accent) 8%, var(--bg-surface)) 0%,
      var(--bg-surface) 60%
    );
    transition: border-color var(--transition-fast);
  }

  .free-trial-card.is-active {
    border-color: var(--status-success-border);
    background: linear-gradient(
      135deg,
      color-mix(in srgb, var(--status-success) 7%, var(--bg-surface)) 0%,
      var(--bg-surface) 60%
    );
  }

  .card-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .header-left {
    display: flex;
    align-items: flex-start;
    gap: 11px;
    min-width: 0;
    flex: 1;
  }

  .sparkle-badge {
    width: 34px;
    height: 34px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .is-active .sparkle-badge {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .header-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1;
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .card-title {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.3;
  }

  .pill-group {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .card-subtitle {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: 1.45;
  }

  .fingerprint-strip {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    padding: 8px 11px;
    border-radius: var(--radius-md);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
  }

  .fp-item {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }

  .fp-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-muted);
    white-space: nowrap;
  }

  .fp-value {
    font-size: var(--text-xs);
    color: var(--text-primary);
    padding: 2px 7px;
    border-radius: var(--radius-xs);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
    letter-spacing: 0.02em;
  }

  .fp-divider {
    width: 1px;
    height: 14px;
    background: var(--border-default);
  }

  .controls-block {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .model-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .model-option {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    text-align: left;
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      box-shadow var(--transition-fast);
  }

  .model-option:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .model-option.selected {
    border-color: var(--accent-border);
    background: var(--accent-soft);
  }

  .model-option-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .model-name {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .model-option.selected .model-name {
    color: var(--accent);
  }

  .model-option :global(.model-check) {
    color: var(--accent);
  }

  .model-desc {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.4;
  }

  .relay-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .relay-toggle {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    width: 100%;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-subtle);
    background: var(--bg-input);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    cursor: pointer;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      color var(--transition-fast);
  }

  .relay-toggle:hover {
    border-color: var(--border-default);
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .relay-toggle-left {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 500;
    white-space: nowrap;
  }

  .relay-toggle-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    color: var(--text-muted);
  }

  .relay-host {
    max-width: 280px;
    font-size: var(--text-2xs);
  }

  .relay-editor {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 10px 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
  }

  .relay-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .reset-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--text-xs);
    cursor: pointer;
    padding: 2px 4px;
    border-radius: var(--radius-xs);
  }

  .reset-link:hover {
    background: var(--accent-soft);
  }

  .relay-input {
    width: 100%;
  }

  .field-hint {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .error-banner {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-danger-bg);
    border: 1px solid var(--status-danger-border);
    color: var(--status-danger);
    font-size: var(--text-xs);
    line-height: 1.4;
  }

  .card-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
  }

  .quota-note {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    flex: 1;
    min-width: 220px;
  }

  .quota-note :global(.quota-icon) {
    color: var(--text-muted);
    margin-top: 2px;
  }

  .quota-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .quota-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .quota-desc {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .cta-wrap {
    flex-shrink: 0;
  }
</style>
