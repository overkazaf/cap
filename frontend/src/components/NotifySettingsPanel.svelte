<script>
  import { onMount, onDestroy } from 'svelte'
  import '../lib/locales/notify.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { formatTime } from '../lib/format.js'
  import {
    NOTIFY_EVENTS,
    NOTIFY_COMPLETION_EVENTS,
    NOTIFY_ALERT_EVENTS,
    notifyConfig,
    notifyPresets,
    notifyHistory,
    notifyLoading,
    notifyEnabledBotCount,
    loadNotifyAll,
    refreshNotifyHistory,
    updateNotifySettings,
    saveNotifyBot,
    deleteNotifyBot,
    testNotifyBot,
    clearNotifyHistory,
    prependDeliveryRecord,
  } from '../lib/notifyState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'

  const PROVIDER_ICONS = {
    feishu: 'send',
    dingtalk: 'zap',
    wecom: 'radio',
    telegram: 'send',
    discord: 'sparkles',
    slack: 'layers',
    webhook: 'link',
    desktop: 'smartphone',
  }

  let destroyed = false
  let unsubDelivery = null

  let updatingSettings = false
  let editorOpen = false
  let isEditingExisting = false
  let showSecret = false
  let savingBot = false

  let testingBotId = ''
  let testFeedbackByBot = {}
  let togglingBotId = ''
  let confirmDeleteId = ''
  let deletingBotId = ''

  let refreshingHistory = false
  let confirmClearHistory = false
  let clearingHistory = false

  let headerSeq = 0
  let headerRows = []
  let form = createBlankForm()

  function createBlankForm(provider = 'feishu') {
    const preset = ($notifyPresets || []).find((p) => p.provider === provider)
    const defaultEvents = Array.isArray(preset?.default_events)
      ? [...preset.default_events]
      : [...NOTIFY_EVENTS]
    return {
      id: '',
      name: '',
      provider,
      enabled: true,
      webhook_url: '',
      has_webhook_url: false,
      webhook_url_preview: '',
      secret: '',
      clear_secret: false,
      has_secret: false,
      secret_preview: '',
      chat_id: '',
      events: defaultEvents,
    }
  }

  function mapToHeaderRows(extraHeaders) {
    if (!extraHeaders || typeof extraHeaders !== 'object') return []
    return Object.entries(extraHeaders).map(([key, value]) => ({
      uid: ++headerSeq,
      key: String(key),
      value: String(value ?? ''),
    }))
  }

  function headerRowsToMap(rows) {
    const out = {}
    for (const row of rows) {
      const k = String(row.key || '').trim()
      if (!k) continue
      out[k] = String(row.value ?? '')
    }
    return out
  }

  function providerIcon(provider) {
    return PROVIDER_ICONS[provider] || 'send'
  }

  function providerPreset(provider) {
    return ($notifyPresets || []).find((p) => p.provider === provider) || null
  }

  function openNewFromPreset(preset) {
    const provider = preset?.provider || 'webhook'
    isEditingExisting = false
    editorOpen = true
    showSecret = false
    const blank = createBlankForm(provider)
    blank.name = translate(`notify.presets.items.${provider}.name`)
    form = blank
    headerRows = []
  }

  function openEditBot(bot) {
    if (!bot) return
    isEditingExisting = true
    editorOpen = true
    showSecret = false
    form = {
      id: bot.id || '',
      name: bot.name || '',
      provider: bot.provider || 'webhook',
      enabled: typeof bot.enabled === 'boolean' ? bot.enabled : true,
      webhook_url: '',
      has_webhook_url: Boolean(bot.has_webhook_url),
      webhook_url_preview: bot.webhook_url_preview || '',
      secret: '',
      clear_secret: false,
      has_secret: Boolean(bot.has_secret),
      secret_preview: bot.secret_preview || '',
      chat_id: bot.chat_id || '',
      events: Array.isArray(bot.events) ? [...bot.events] : [],
    }
    headerRows = mapToHeaderRows(bot.extra_headers)
  }

  function closeEditor() {
    editorOpen = false
    showSecret = false
  }

  function handleProviderSelect(nextProvider) {
    form = {
      ...form,
      provider: nextProvider,
      webhook_url: isEditingExisting ? '' : form.webhook_url,
      clear_secret: false,
    }
    if (nextProvider !== 'webhook') {
      headerRows = []
    }
  }

  function toggleEventSelection(ev) {
    const exists = form.events.includes(ev)
    form = {
      ...form,
      events: exists ? form.events.filter((x) => x !== ev) : [...form.events, ev],
    }
  }

  function applyEventPreset(list) {
    form = {
      ...form,
      events: [...list],
    }
  }

  function addHeaderRow() {
    headerRows = [...headerRows, { uid: ++headerSeq, key: '', value: '' }]
  }

  function removeHeaderRow(uid) {
    headerRows = headerRows.filter((r) => r.uid !== uid)
  }

  $: activePreset = providerPreset(form.provider)
  $: needsWebhookField = form.provider !== 'desktop'
  $: isWebhookRequired = form.provider !== 'desktop' && form.provider !== 'telegram'
  $: showSecretField =
    form.provider === 'feishu' ||
    form.provider === 'dingtalk' ||
    form.provider === 'telegram' ||
    form.provider === 'webhook'
  $: showChatIdField = form.provider === 'telegram'
  $: showHeadersField = form.provider === 'webhook'
  $: hasRedactedHeader = headerRows.some((r) => String(r.value || '').includes('[REDACTED]'))

  async function handleSettingToggle(key, checked) {
    updatingSettings = true
    try {
      await updateNotifySettings({ [key]: Boolean(checked) })
      toast.success(translate('notify.toast.settingsUpdated'))
    } catch (e) {
      toast.error(translate('notify.toast.settingsFailed', { error: e?.message || String(e) }))
    } finally {
      if (!destroyed) updatingSettings = false
    }
  }

  async function handleSaveBot() {
    const provider = String(form.provider || '').trim()
    const webhookUrl = String(form.webhook_url || '').trim()
    const secret = String(form.secret || '').trim()
    const chatId = String(form.chat_id || '').trim()

    if (isWebhookRequired && !webhookUrl && !(isEditingExisting && form.has_webhook_url)) {
      toast.error(translate('notify.toast.validationNameOrUrl'))
      return
    }
    if (provider === 'telegram') {
      const hasEffectiveSecret = Boolean(secret) || (isEditingExisting && form.has_secret && !form.clear_secret)
      if (!hasEffectiveSecret || !chatId) {
        toast.error(translate('notify.toast.validationTelegram'))
        return
      }
    }

    savingBot = true
    try {
      const payload = {
        id: isEditingExisting ? form.id : '',
        name: String(form.name || '').trim(),
        provider,
        enabled: Boolean(form.enabled),
        webhook_url: webhookUrl,
        secret,
        clear_secret: Boolean(form.clear_secret),
        chat_id: chatId,
        events: Array.isArray(form.events) ? form.events : [],
        extra_headers: showHeadersField ? headerRowsToMap(headerRows) : undefined,
      }
      const saved = await saveNotifyBot(payload)
      toast.success(translate('notify.toast.saved', { name: saved?.name || payload.name || provider }))
      closeEditor()
    } catch (e) {
      toast.error(translate('notify.toast.saveFailed', { error: e?.message || String(e) }))
    } finally {
      if (!destroyed) savingBot = false
    }
  }

  async function handleToggleBotEnabled(bot, nextEnabled) {
    if (!bot || togglingBotId) return
    togglingBotId = bot.id
    try {
      await saveNotifyBot({
        id: bot.id,
        name: bot.name,
        provider: bot.provider,
        enabled: Boolean(nextEnabled),
        chat_id: bot.chat_id || '',
        events: Array.isArray(bot.events) ? bot.events : [],
        extra_headers: bot.extra_headers || undefined,
      })
    } catch (e) {
      toast.error(translate('notify.toast.saveFailed', { error: e?.message || String(e) }))
    } finally {
      if (!destroyed) togglingBotId = ''
    }
  }

  async function handleTestBot(bot) {
    if (!bot || testingBotId) return
    const id = bot.id
    const name = bot.name || bot.provider
    testingBotId = id
    try {
      const rec = await testNotifyBot(id)
      if (destroyed) return
      testFeedbackByBot = {
        ...testFeedbackByBot,
        [id]: rec,
      }
      if (rec?.success) {
        toast.success(translate('notify.toast.testSuccess', { name, latency: rec.latency_ms ?? 0 }))
      } else {
        toast.error(translate('notify.toast.testFailed', { name, error: rec?.error || 'unknown error' }))
      }
    } catch (e) {
      const errMsg = e?.message || String(e)
      if (!destroyed) {
        testFeedbackByBot = {
          ...testFeedbackByBot,
          [id]: { success: false, latency_ms: 0, error: errMsg },
        }
      }
      toast.error(translate('notify.toast.testFailed', { name, error: errMsg }))
    } finally {
      if (!destroyed) testingBotId = ''
    }
  }

  async function handleTestDesktopGlobal() {
    await handleTestBot({
      id: 'desktop-global',
      name: translate('notify.presets.items.desktop.name'),
      provider: 'desktop',
    })
  }

  async function handleConfirmDelete(id) {
    if (!id || deletingBotId) return
    deletingBotId = id
    try {
      await deleteNotifyBot(id)
      confirmDeleteId = ''
      if (editorOpen && form.id === id) {
        closeEditor()
      }
      toast.info(translate('notify.toast.deleted'))
    } catch (e) {
      toast.error(translate('notify.toast.deleteFailed', { error: e?.message || String(e) }))
    } finally {
      if (!destroyed) deletingBotId = ''
    }
  }

  async function handleRefreshHistory() {
    refreshingHistory = true
    try {
      await refreshNotifyHistory(50)
    } finally {
      if (!destroyed) refreshingHistory = false
    }
  }

  async function handleConfirmClearHistory() {
    clearingHistory = true
    try {
      await clearNotifyHistory()
      confirmClearHistory = false
      toast.info(translate('notify.toast.historyCleared'))
    } finally {
      if (!destroyed) clearingHistory = false
    }
  }

  onMount(() => {
    loadNotifyAll(50)
    if (window?.runtime?.EventsOn) {
      unsubDelivery = window.runtime.EventsOn('notify:delivery', (rec) => {
        if (!destroyed && rec) {
          prependDeliveryRecord(rec)
        }
      })
    }
  })

  onDestroy(() => {
    destroyed = true
    if (typeof unsubDelivery === 'function') {
      unsubDelivery()
      unsubDelivery = null
    }
  })
</script>

<div class="notify-panel">
  <!-- Panel Header -->
  <div class="panel-header">
    <div class="header-copy">
      <div class="header-title-row">
        <Icon name="radio" size={16} />
        <h2 class="panel-title">{$t('notify.header.title')}</h2>
        <Badge variant={$notifyConfig.enabled ? 'success' : 'neutral'} dot={$notifyConfig.enabled} size="sm">
          {$notifyConfig.enabled ? $t('notify.header.statusActive') : $t('notify.header.statusPaused')}
        </Badge>
        <Badge variant="info" size="sm" mono>
          {$t('notify.header.botsCount', {
            enabled: $notifyEnabledBotCount,
            total: ($notifyConfig.bots || []).length,
          })}
        </Badge>
      </div>
      <p class="panel-subtitle">{$t('notify.header.subtitle')}</p>
    </div>
    <div class="header-actions">
      <Button variant="primary" size="sm" icon="plus" on:click={() => openNewFromPreset({ provider: 'webhook' })}>
        {$t('notify.header.addCustom')}
      </Button>
    </div>
  </div>

  <!-- Global Controls Card -->
  <section class="cap-card section-card">
    <div class="section-head">
      <div>
        <h3 class="section-title">
          <Icon name="sliders" size={14} />
          <span>{$t('notify.global.title')}</span>
        </h3>
        <p class="section-desc">{$t('notify.global.desc')}</p>
      </div>
      {#if $notifyConfig.desktop_enabled}
        <Button
          variant="subtle"
          size="xs"
          icon="send"
          loading={testingBotId === 'desktop-global'}
          on:click={handleTestDesktopGlobal}
        >
          {$t('notify.global.testDesktop')}
        </Button>
      {/if}
    </div>

    <div class="toggle-grid">
      <label class="toggle-row" for="notify-master-enable">
        <div class="toggle-copy">
          <span class="toggle-label">{$t('notify.global.masterEnable')}</span>
          <span class="toggle-desc">{$t('notify.global.masterEnableDesc')}</span>
        </div>
        <input
          id="notify-master-enable"
          type="checkbox"
          class="switch-input"
          checked={$notifyConfig.enabled}
          disabled={updatingSettings}
          on:change={(e) => handleSettingToggle('enabled', e.currentTarget.checked)}
        />
      </label>

      <label class="toggle-row" for="notify-desktop-enable">
        <div class="toggle-copy">
          <span class="toggle-label">{$t('notify.global.desktopEnable')}</span>
          <span class="toggle-desc">{$t('notify.global.desktopEnableDesc')}</span>
        </div>
        <input
          id="notify-desktop-enable"
          type="checkbox"
          class="switch-input"
          checked={$notifyConfig.desktop_enabled}
          disabled={updatingSettings}
          on:change={(e) => handleSettingToggle('desktop_enabled', e.currentTarget.checked)}
        />
      </label>

      <label class="toggle-row" for="notify-mask-paths">
        <div class="toggle-copy">
          <span class="toggle-label">
            <Icon name="shield-check" size={13} />
            <span>{$t('notify.global.maskPaths')}</span>
          </span>
          <span class="toggle-desc">{$t('notify.global.maskPathsDesc')}</span>
        </div>
        <input
          id="notify-mask-paths"
          type="checkbox"
          class="switch-input"
          checked={$notifyConfig.mask_local_paths}
          disabled={updatingSettings}
          on:change={(e) => handleSettingToggle('mask_local_paths', e.currentTarget.checked)}
        />
      </label>

      <label class="toggle-row" for="notify-sync-milestones">
        <div class="toggle-copy">
          <span class="toggle-label">{$t('notify.global.syncMilestones')}</span>
          <span class="toggle-desc">{$t('notify.global.syncMilestonesDesc')}</span>
        </div>
        <input
          id="notify-sync-milestones"
          type="checkbox"
          class="switch-input"
          checked={$notifyConfig.sync_swarm_milestones}
          disabled={updatingSettings}
          on:change={(e) => handleSettingToggle('sync_swarm_milestones', e.currentTarget.checked)}
        />
      </label>
    </div>
  </section>

  <!-- Quick-Add Bot Presets -->
  <section class="cap-card section-card">
    <div class="section-head">
      <div>
        <h3 class="section-title">
          <Icon name="sparkles" size={14} />
          <span>{$t('notify.presets.title')}</span>
        </h3>
        <p class="section-desc">{$t('notify.presets.desc')}</p>
      </div>
    </div>

    <div class="preset-grid">
      {#each $notifyPresets as preset (preset.provider)}
        <div class="preset-card">
          <div class="preset-top">
            <span class="preset-icon-box">
              <Icon name={providerIcon(preset.provider)} size={15} />
            </span>
            <div class="preset-meta">
              <span class="preset-name">{$t(`notify.presets.items.${preset.provider}.name`)}</span>
              <span class="preset-provider mono">{preset.provider}</span>
            </div>
            <Button variant="subtle" size="xs" icon="plus" on:click={() => openNewFromPreset(preset)}>
              {$t('notify.presets.addBtn')}
            </Button>
          </div>
          <p class="preset-desc">{$t(`notify.presets.items.${preset.provider}.desc`)}</p>
        </div>
      {/each}
    </div>
  </section>

  <!-- Inline Add / Edit Bot Editor -->
  {#if editorOpen}
    <section class="cap-card section-card editor-card">
      <div class="section-head">
        <h3 class="section-title">
          <Icon name={isEditingExisting ? 'edit' : 'plus'} size={14} />
          <span>{isEditingExisting ? $t('notify.form.titleEdit') : $t('notify.form.titleNew')}</span>
        </h3>
        <Button variant="ghost" size="xs" icon="x" iconOnly title={$t('notify.form.cancelBtn')} on:click={closeEditor} />
      </div>

      <div class="form-grid">
        <div class="field">
          <label class="field-label" for="notify-bot-name">{$t('notify.form.nameLabel')}</label>
          <input
            id="notify-bot-name"
            type="text"
            class="cap-input"
            bind:value={form.name}
            placeholder={$t('notify.form.namePlaceholder')}
          />
        </div>

        <div class="field">
          <label class="field-label" for="notify-bot-provider">{$t('notify.form.providerLabel')}</label>
          <select
            id="notify-bot-provider"
            class="cap-select"
            value={form.provider}
            disabled={isEditingExisting}
            on:change={(e) => handleProviderSelect(e.currentTarget.value)}
          >
            {#each $notifyPresets as preset (preset.provider)}
              <option value={preset.provider}>
                {$t(`notify.presets.items.${preset.provider}.name`)} ({preset.provider})
              </option>
            {/each}
          </select>
        </div>

        {#if needsWebhookField}
          <div class="field field-full">
            <label class="field-label" for="notify-bot-webhook">
              {form.provider === 'telegram' ? $t('notify.form.webhookOptionalLabel') : $t('notify.form.webhookLabel')}
            </label>
            <input
              id="notify-bot-webhook"
              type="url"
              class="cap-input mono"
              bind:value={form.webhook_url}
              placeholder={activePreset?.webhook_example || $t('notify.form.webhookPlaceholder')}
            />
            {#if isEditingExisting && form.has_webhook_url}
              <span class="field-hint mono">
                {$t('notify.form.webhookKeepHint', { preview: form.webhook_url_preview })}
              </span>
            {/if}
          </div>
        {/if}

        {#if showSecretField}
          <div class="field field-full">
            <label class="field-label" for="notify-bot-secret">
              {#if form.provider === 'telegram'}
                {$t('notify.form.secretRequiredLabel')}
              {:else if form.provider === 'webhook'}
                {$t('notify.form.secretWebhookLabel')}
              {:else}
                {$t('notify.form.secretLabel')}
              {/if}
            </label>
            <div class="secret-row">
              {#if showSecret}
                <input
                  id="notify-bot-secret"
                  type="text"
                  class="cap-input mono secret-input"
                  bind:value={form.secret}
                  disabled={form.clear_secret}
                  placeholder={form.provider === 'telegram'
                    ? $t('notify.form.secretTelegramPlaceholder')
                    : $t('notify.form.secretPlaceholder')}
                />
              {:else}
                <input
                  id="notify-bot-secret"
                  type="password"
                  class="cap-input mono secret-input"
                  bind:value={form.secret}
                  disabled={form.clear_secret}
                  placeholder={form.provider === 'telegram'
                    ? $t('notify.form.secretTelegramPlaceholder')
                    : $t('notify.form.secretPlaceholder')}
                />
              {/if}
              <Button
                variant="subtle"
                size="sm"
                icon={showSecret ? 'eye-off' : 'eye'}
                iconOnly
                on:click={() => (showSecret = !showSecret)}
              />
            </div>
            {#if isEditingExisting && form.has_secret}
              <div class="secret-meta-row">
                <span class="field-hint mono">
                  {$t('notify.form.secretKeepHint', { preview: form.secret_preview })}
                </span>
                {#if form.provider !== 'telegram'}
                  <label class="inline-check" for="notify-clear-secret">
                    <input id="notify-clear-secret" type="checkbox" bind:checked={form.clear_secret} />
                    <span>{$t('notify.form.clearSecret')}</span>
                  </label>
                {/if}
              </div>
            {/if}
          </div>
        {/if}

        {#if showChatIdField}
          <div class="field field-full">
            <label class="field-label" for="notify-bot-chatid">{$t('notify.form.chatIdLabel')}</label>
            <input
              id="notify-bot-chatid"
              type="text"
              class="cap-input mono"
              bind:value={form.chat_id}
              placeholder={$t('notify.form.chatIdPlaceholder')}
            />
          </div>
        {/if}

        {#if showHeadersField}
          <div class="field field-full">
            <div class="headers-head">
              <span class="field-label">{$t('notify.form.headersLabel')}</span>
              <Button variant="subtle" size="xs" icon="plus" on:click={addHeaderRow}>
                {$t('notify.form.addHeader')}
              </Button>
            </div>
            {#if headerRows.length > 0}
              <div class="headers-list">
                {#each headerRows as row (row.uid)}
                  <div class="header-row">
                    <input
                      type="text"
                      class="cap-input mono"
                      bind:value={row.key}
                      placeholder={$t('notify.form.headerKeyPlaceholder')}
                      aria-label={$t('notify.form.headerKeyPlaceholder')}
                    />
                    <input
                      type="text"
                      class="cap-input mono"
                      bind:value={row.value}
                      placeholder={$t('notify.form.headerValuePlaceholder')}
                      aria-label={$t('notify.form.headerValuePlaceholder')}
                    />
                    <Button variant="ghost" size="xs" icon="x" iconOnly on:click={() => removeHeaderRow(row.uid)} />
                  </div>
                {/each}
              </div>
            {/if}
            {#if hasRedactedHeader}
              <span class="field-hint">{$t('notify.form.headerRedactedHint')}</span>
            {/if}
          </div>
        {/if}

        <!-- Event Subscription Checkboxes -->
        <div class="field field-full">
          <div class="events-head">
            <span class="field-label">{$t('notify.form.eventsLabel')}</span>
            <div class="events-presets">
              <Button variant="ghost" size="xs" on:click={() => applyEventPreset(NOTIFY_EVENTS)}>
                {$t('notify.form.presetAll')}
              </Button>
              <Button variant="ghost" size="xs" on:click={() => applyEventPreset(NOTIFY_COMPLETION_EVENTS)}>
                {$t('notify.form.presetCompletions')}
              </Button>
              <Button variant="ghost" size="xs" on:click={() => applyEventPreset(NOTIFY_ALERT_EVENTS)}>
                {$t('notify.form.presetAlerts')}
              </Button>
            </div>
          </div>
          <span class="field-hint">{$t('notify.form.eventsAllHint')}</span>
          <div class="events-grid">
            {#each NOTIFY_EVENTS as ev (ev)}
              <label class="event-check" class:checked={form.events.includes(ev)} for={`notify-ev-${ev}`}>
                <input
                  id={`notify-ev-${ev}`}
                  type="checkbox"
                  checked={form.events.includes(ev)}
                  on:change={() => toggleEventSelection(ev)}
                />
                <span>{$t(`notify.events.${ev}`)}</span>
              </label>
            {/each}
          </div>
        </div>

        <div class="field field-full editor-footer">
          <label class="inline-check" for="notify-bot-enabled">
            <input id="notify-bot-enabled" type="checkbox" bind:checked={form.enabled} />
            <span>{$t('notify.form.enabledLabel')}</span>
          </label>
          <div class="editor-actions">
            <Button variant="ghost" size="sm" on:click={closeEditor}>
              {$t('notify.form.cancelBtn')}
            </Button>
            <Button variant="primary" size="sm" icon="save" loading={savingBot} on:click={handleSaveBot}>
              {savingBot ? $t('notify.form.savingBtn') : $t('notify.form.saveBtn')}
            </Button>
          </div>
        </div>
      </div>
    </section>
  {/if}

  <!-- Configured Bots List -->
  <section class="cap-card section-card">
    <div class="section-head">
      <h3 class="section-title">
        <Icon name="send" size={14} />
        <span>{$t('notify.bots.title')}</span>
        <Badge variant="neutral" size="xs" mono>{($notifyConfig.bots || []).length}</Badge>
      </h3>
    </div>

    {#if ($notifyConfig.bots || []).length === 0}
      <div class="empty-box">
        <Icon name="radio" size={20} />
        <p class="empty-title">{$t('notify.bots.emptyTitle')}</p>
        <p class="empty-desc">{$t('notify.bots.emptyDesc')}</p>
      </div>
    {:else}
      <div class="bot-list">
        {#each $notifyConfig.bots as bot (bot.id)}
          {@const feedback = testFeedbackByBot[bot.id]}
          <div class="bot-card" class:is-disabled={!bot.enabled}>
            <div class="bot-card-top">
              <div class="bot-identity">
                <span class="preset-icon-box">
                  <Icon name={providerIcon(bot.provider)} size={15} />
                </span>
                <div class="bot-title-block">
                  <div class="bot-title-row">
                    <span class="bot-name">{bot.name}</span>
                    <Badge variant="accent" size="xs" mono>{bot.provider}</Badge>
                    <Badge variant={bot.enabled ? 'success' : 'neutral'} dot={bot.enabled} size="xs">
                      {bot.enabled ? $t('notify.bots.enabled') : $t('notify.bots.disabled')}
                    </Badge>
                    {#if bot.has_secret}
                      <Badge variant="purple" size="xs">
                        <Icon name="lock" size={10} />
                        <span>{$t('notify.bots.secretSet')}</span>
                      </Badge>
                    {/if}
                  </div>
                  <div class="bot-meta-line mono">
                    {#if bot.webhook_url_preview}
                      <span class="truncate">{bot.webhook_url_preview}</span>
                    {:else if bot.chat_id}
                      <span>{$t('notify.bots.chatIdPrefix')}: {bot.chat_id}</span>
                    {:else if bot.provider === 'desktop'}
                      <span>{$t('notify.presets.items.desktop.desc')}</span>
                    {/if}
                  </div>
                </div>
              </div>

              <div class="bot-actions">
                <input
                  type="checkbox"
                  class="switch-input"
                  checked={bot.enabled}
                  disabled={togglingBotId === bot.id}
                  aria-label={bot.name}
                  on:change={(e) => handleToggleBotEnabled(bot, e.currentTarget.checked)}
                />
                <Button
                  variant="secondary"
                  size="xs"
                  icon="send"
                  loading={testingBotId === bot.id}
                  on:click={() => handleTestBot(bot)}
                >
                  {testingBotId === bot.id ? $t('notify.bots.testing') : $t('notify.bots.sendTest')}
                </Button>
                <Button variant="ghost" size="xs" icon="edit" on:click={() => openEditBot(bot)}>
                  {$t('notify.bots.edit')}
                </Button>
                {#if confirmDeleteId === bot.id}
                  <Button
                    variant="danger"
                    size="xs"
                    loading={deletingBotId === bot.id}
                    on:click={() => handleConfirmDelete(bot.id)}
                  >
                    {$t('notify.bots.confirmDelete')}
                  </Button>
                  <Button variant="ghost" size="xs" on:click={() => (confirmDeleteId = '')}>
                    {$t('notify.bots.cancel')}
                  </Button>
                {:else}
                  <Button variant="ghost" size="xs" icon="trash" on:click={() => (confirmDeleteId = bot.id)}>
                    {$t('notify.bots.delete')}
                  </Button>
                {/if}
              </div>
            </div>

            <!-- Event Pills -->
            <div class="event-pills">
              {#if !bot.events || bot.events.length === 0}
                <Badge variant="info" size="xs">{$t('notify.bots.allEventsBadge')}</Badge>
              {:else}
                {#each bot.events as ev (ev)}
                  <Badge variant="neutral" size="xs">{$t(`notify.events.${ev}`)}</Badge>
                {/each}
              {/if}
            </div>

            <!-- Live Test Result Banner -->
            {#if feedback}
              <div class="test-feedback" class:ok={feedback.success} class:err={!feedback.success}>
                <Icon name={feedback.success ? 'check-circle' : 'x-circle'} size={13} />
                <span>
                  {#if feedback.success}
                    {#if feedback.status_code}
                      {$t('notify.bots.testPassed', {
                        status: feedback.status_code,
                        latency: feedback.latency_ms ?? 0,
                      })}
                    {:else}
                      {$t('notify.bots.testPassedNoStatus', { latency: feedback.latency_ms ?? 0 })}
                    {/if}
                  {:else}
                    {$t('notify.bots.testFailed', {
                      latency: feedback.latency_ms ?? 0,
                      error: feedback.error || 'error',
                    })}
                  {/if}
                </span>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>

  <!-- Recent Delivery History -->
  <section class="cap-card section-card">
    <div class="section-head">
      <h3 class="section-title">
        <Icon name="activity" size={14} />
        <span>{$t('notify.history.title')}</span>
        <Badge variant="neutral" size="xs" mono>{$notifyHistory.length}</Badge>
      </h3>
      <div class="history-actions">
        <Button
          variant="subtle"
          size="xs"
          icon="refresh"
          loading={refreshingHistory || $notifyLoading}
          on:click={handleRefreshHistory}
        >
          {$t('notify.history.refresh')}
        </Button>
        {#if $notifyHistory.length > 0}
          {#if confirmClearHistory}
            <Button variant="danger" size="xs" loading={clearingHistory} on:click={handleConfirmClearHistory}>
              {$t('notify.history.confirmClear')}
            </Button>
            <Button variant="ghost" size="xs" on:click={() => (confirmClearHistory = false)}>
              {$t('notify.history.cancel')}
            </Button>
          {:else}
            <Button variant="ghost" size="xs" icon="trash" on:click={() => (confirmClearHistory = true)}>
              {$t('notify.history.clear')}
            </Button>
          {/if}
        {/if}
      </div>
    </div>

    {#if $notifyHistory.length === 0}
      <div class="empty-box compact">
        <Icon name="clock" size={18} />
        <p class="empty-title">{$t('notify.history.emptyTitle')}</p>
        <p class="empty-desc">{$t('notify.history.emptyDesc')}</p>
      </div>
    {:else}
      <div class="history-list">
        {#each $notifyHistory as rec (rec.id)}
          <div class="history-row" class:is-fail={!rec.success}>
            <div class="history-main">
              <Badge variant={rec.success ? 'success' : 'danger'} size="xs">
                {rec.success ? $t('notify.history.ok') : $t('notify.history.failed')}
              </Badge>
              <span class="history-bot">{rec.bot_name}</span>
              <Badge variant="neutral" size="xs" mono>{rec.provider}</Badge>
              <Badge variant="info" size="xs">{$t(`notify.events.${rec.event}`)}</Badge>
              <span class="history-title truncate">{rec.title}</span>
            </div>
            <div class="history-meta mono">
              {#if rec.status_code}
                <Badge status={rec.status_code} size="xs" />
              {/if}
              <span>{$t('notify.history.latency', { ms: rec.latency_ms ?? 0 })}</span>
              <span>{formatTime(rec.timestamp)}</span>
            </div>
            {#if rec.error}
              <div class="history-error mono">
                <Icon name="alert-triangle" size={12} />
                <span>{rec.error}</span>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>

<style>
  .notify-panel {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .panel-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .header-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1;
  }

  .header-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    color: var(--text-primary);
  }

  .panel-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .panel-subtitle {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .section-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .editor-card {
    border-color: var(--accent-border);
  }

  .section-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .section-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .section-desc {
    margin-top: 3px;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Global Controls */
  .toggle-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 10px;
  }

  .toggle-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    cursor: pointer;
    transition: border-color var(--transition-fast);
  }

  .toggle-row:hover {
    border-color: var(--border-strong);
  }

  .toggle-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .toggle-label {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-sm);
    font-weight: 500;
    color: var(--text-primary);
  }

  .toggle-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .switch-input {
    appearance: none;
    -webkit-appearance: none;
    width: 34px;
    height: 18px;
    border-radius: var(--radius-full);
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    position: relative;
    flex-shrink: 0;
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .switch-input::after {
    content: '';
    position: absolute;
    top: 2px;
    left: 2px;
    width: 12px;
    height: 12px;
    border-radius: 50%;
    background: var(--text-secondary);
    transition: transform var(--transition-fast), background var(--transition-fast);
  }

  .switch-input:checked {
    background: var(--accent-soft);
    border-color: var(--accent);
  }

  .switch-input:checked::after {
    transform: translateX(16px);
    background: var(--accent);
  }

  .switch-input:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  /* Quick-Add Presets Grid */
  .preset-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 10px;
  }

  .preset-card {
    padding: 10px 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 7px;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .preset-card:hover {
    border-color: var(--border-strong);
    background: var(--bg-hover);
  }

  .preset-top {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .preset-icon-box {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    color: var(--accent);
    border: 1px solid var(--accent-border);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .preset-meta {
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
  }

  .preset-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .preset-provider {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .preset-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  /* Editor Form */
  .form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .field-full {
    grid-column: 1 / -1;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .field-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .secret-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .secret-input {
    flex: 1;
    min-width: 0;
  }

  .secret-meta-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .headers-head,
  .events-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .headers-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .header-row {
    display: grid;
    grid-template-columns: minmax(140px, 1fr) minmax(180px, 2fr) auto;
    gap: 6px;
    align-items: center;
  }

  .events-presets {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .events-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
    gap: 6px;
    margin-top: 2px;
  }

  .event-check {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }

  .event-check.checked {
    border-color: var(--accent-border);
    background: var(--accent-soft);
    color: var(--text-primary);
  }

  .inline-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sm);
    color: var(--text-secondary);
    cursor: pointer;
  }

  .editor-footer {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    flex-wrap: wrap;
  }

  .editor-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* Configured Bots List */
  .bot-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .bot-card {
    padding: 12px;
    background: var(--bg-elevated);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bot-card.is-disabled {
    opacity: 0.72;
  }

  .bot-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .bot-identity {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex: 1;
  }

  .bot-title-block {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .bot-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .bot-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .bot-meta-line {
    font-size: var(--text-xs);
    color: var(--text-muted);
    display: flex;
    min-width: 0;
  }

  .bot-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .event-pills {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .test-feedback {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 9px;
    border-radius: var(--radius-sm);
    font-size: var(--text-xs);
    border: 1px solid transparent;
  }

  .test-feedback.ok {
    background: var(--status-success-bg);
    border-color: var(--status-success-border);
    color: var(--status-success);
  }

  .test-feedback.err {
    background: var(--status-danger-bg);
    border-color: var(--status-danger-border);
    color: var(--status-danger);
  }

  /* Delivery History */
  .history-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .history-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 300px;
    overflow-y: auto;
  }

  .history-row {
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .history-row.is-fail {
    border-color: var(--status-danger-border);
  }

  .history-main {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .history-bot {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
  }

  .history-title {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    flex: 1;
    min-width: 120px;
  }

  .history-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .history-error {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--status-danger);
    word-break: break-word;
  }

  /* Empty States */
  .empty-box {
    padding: 22px 16px;
    border: 1px dashed var(--border-default);
    border-radius: var(--radius-md);
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 5px;
    color: var(--text-muted);
  }

  .empty-box.compact {
    padding: 16px 14px;
  }

  .empty-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .empty-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
    max-width: 460px;
  }
</style>
