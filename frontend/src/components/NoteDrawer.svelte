<script>
  import { onDestroy, tick } from 'svelte'
  import { fade, fly } from 'svelte/transition'
  import '../lib/locales/notebook.js'
  import { t, translate } from '../lib/i18n.js'
  import {
    reCases,
    activeRECase,
    noteDrawerOpen,
    noteDrawerTab,
    noteDrawerPrefill,
    ARTIFACT_KINDS,
    NOTE_CATEGORIES,
    RE_MODULES,
    refreshRECases,
    selectRECase,
    closeNoteDrawer,
  } from '../lib/notebookState.js'
  import { navigate } from '../lib/navigation.js'
  import { toast } from '../lib/toast.js'
  import { copyToClipboard, formatTime } from '../lib/format.js'
  import { hasPrimaryMod } from '../lib/shortcuts.js'

  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import Kbd from './Kbd.svelte'

  const api = () => window?.go?.wailsgui?.App

  let destroyed = false
  let lastAppliedSeq = 0
  let switchingCase = false
  let saving = false

  // Quick inline new case creation inside drawer
  let showQuickCaseForm = false
  let quickCaseName = ''
  let creatingQuickCase = false

  // Note quick-entry form
  let noteTitle = ''
  let noteCategory = 'observation'
  let noteModule = 'general'
  let noteTags = ''
  let noteContent = ''
  let notePinned = false
  let noteTitleInput = null

  // Artifact quick-entry form
  let artKind = 'address'
  let artLabel = ''
  let artValue = ''
  let artModule = 'general'
  let artNote = ''
  let artPinned = true
  let artLabelInput = null

  $: open = $noteDrawerOpen
  $: activeTab = $noteDrawerTab === 'artifact' ? 'artifact' : 'note'
  $: currentCase = $activeRECase
  $: casesList = Array.isArray($reCases) ? $reCases : []
  $: recentItems = buildRecentFeed(currentCase)

  // Apply incoming prefill whenever openNoteDrawer bumps seq
  $: if (open && $noteDrawerPrefill && $noteDrawerPrefill.seq !== lastAppliedSeq) {
    applyPrefill($noteDrawerPrefill)
  }

  async function applyPrefill(p) {
    lastAppliedSeq = p.seq
    if (p.tab === 'artifact') {
      noteDrawerTab.set('artifact')
      if (p.kind && ARTIFACT_KINDS.includes(p.kind)) artKind = p.kind
      if (p.label !== undefined && p.label !== '') artLabel = p.label
      if (p.value !== undefined && p.value !== '') artValue = p.value
      if (p.module) artModule = p.module
      if (p.note !== undefined && p.note !== '') artNote = p.note
      if (typeof p.pinned === 'boolean') artPinned = p.pinned
      await tick()
      artLabelInput?.focus?.()
    } else {
      noteDrawerTab.set('note')
      if (p.title !== undefined && p.title !== '') noteTitle = p.title
      if (p.content !== undefined && p.content !== '') noteContent = p.content
      if (p.category && NOTE_CATEGORIES.includes(p.category)) noteCategory = p.category
      if (p.module) noteModule = p.module
      if (Array.isArray(p.tags)) {
        noteTags = p.tags.join(', ')
      } else if (typeof p.tags === 'string' && p.tags) {
        noteTags = p.tags
      }
      if (typeof p.pinned === 'boolean') notePinned = p.pinned
      await tick()
      noteTitleInput?.focus?.()
    }
  }

  function buildRecentFeed(c) {
    if (!c) return []
    const items = []
    for (const n of c.notes || []) {
      items.push({
        type: 'note',
        id: n.id,
        title: n.title || '',
        detail: n.content || '',
        badge: n.category || 'observation',
        module: n.module || '',
        pinned: Boolean(n.pinned),
        ts: n.updated_at || n.created_at || '',
        copyText: n.content || n.title || '',
      })
    }
    for (const a of c.artifacts || []) {
      items.push({
        type: 'artifact',
        id: a.id,
        title: a.label || '',
        detail: a.value || '',
        badge: a.kind || 'ioc',
        module: a.module || '',
        pinned: Boolean(a.pinned),
        ts: a.updated_at || a.created_at || '',
        copyText: a.value || a.label || '',
      })
    }
    items.sort((x, y) => String(y.ts).localeCompare(String(x.ts)))
    return items.slice(0, 5)
  }

  function kindLabel(kind, tr = translate) {
    const k = `notebook.artifacts.kinds.${kind}`
    const val = tr(k)
    return val === k ? String(kind || '') : val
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

  function parseTags(raw) {
    return String(raw || '')
      .split(/[,，]/)
      .map((s) => s.trim())
      .filter(Boolean)
  }

  async function handleSwitchCase(e) {
    const nextId = e.currentTarget.value
    if (!nextId || nextId === currentCase?.id) return
    switchingCase = true
    try {
      await selectRECase(nextId)
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.switchCaseFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) switchingCase = false
    }
  }

  async function handleQuickCreateCase() {
    const name = String(quickCaseName || '').trim()
    if (!name) {
      toast.warning(translate('notebook.errors.caseNameRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertRECase) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }
    creatingQuickCase = true
    try {
      const created = await a.UpsertRECase({
        id: '',
        name,
        status: 'active',
      })
      if (created?.id && a.SetActiveRECase) {
        await a.SetActiveRECase(created.id)
      }
      await refreshRECases()
      if (!destroyed) {
        quickCaseName = ''
        showQuickCaseForm = false
        toast.success(translate('notebook.toast.caseCreated', { name: created?.name || name }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveCaseFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) creatingQuickCase = false
    }
  }

  async function handleSubmitNote() {
    const title = String(noteTitle || '').trim()
    const content = String(noteContent || '').trim()
    if (!title && !content) {
      toast.warning(translate('notebook.errors.noteRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertRENote) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    saving = true
    try {
      await a.UpsertRENote(currentCase?.id || '', {
        id: '',
        title: title || content.split('\n')[0].slice(0, 60),
        category: noteCategory || 'observation',
        module: noteModule || 'general',
        tags: parseTags(noteTags),
        content,
        pinned: Boolean(notePinned),
      })
      await refreshRECases()
      if (!destroyed) {
        noteTitle = ''
        noteContent = ''
        noteTags = ''
        notePinned = false
        toast.success(translate('notebook.toast.noteSaved'))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveNoteFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) saving = false
    }
  }

  async function handleSubmitArtifact() {
    const label = String(artLabel || '').trim()
    const value = String(artValue || '').trim()
    if (!label || !value) {
      toast.warning(translate('notebook.errors.artifactRequired'))
      return
    }
    const a = api()
    if (!a?.UpsertREArtifact) {
      toast.error(translate('notebook.errors.backendUnavailable'))
      return
    }

    saving = true
    try {
      await a.UpsertREArtifact(currentCase?.id || '', {
        id: '',
        kind: artKind || 'address',
        label,
        value,
        module: artModule || 'general',
        note: String(artNote || '').trim(),
        pinned: Boolean(artPinned),
      })
      await refreshRECases()
      if (!destroyed) {
        artLabel = ''
        artValue = ''
        artNote = ''
        toast.success(translate('notebook.toast.artifactPinned', { label }))
      }
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('notebook.errors.saveArtifactFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) saving = false
    }
  }

  function handleSubmitActive() {
    if (saving) return
    if (activeTab === 'artifact') {
      handleSubmitArtifact()
    } else {
      handleSubmitNote()
    }
  }

  function handleOpenFullNotebook() {
    closeNoteDrawer()
    navigate('notebook')
  }

  function handleKeydown(e) {
    if (!open) return
    if (e.key === 'Escape') {
      e.preventDefault()
      closeNoteDrawer()
      return
    }
    if (hasPrimaryMod(e) && e.key === 'Enter') {
      e.preventDefault()
      handleSubmitActive()
    }
  }

  onDestroy(() => {
    destroyed = true
  })
</script>

<svelte:window on:keydown={handleKeydown} />

{#if open}
  <!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
  <div
    class="drawer-backdrop"
    transition:fade={{ duration: 120 }}
    on:click|self={closeNoteDrawer}
  >
    <div
      class="drawer-panel"
      role="dialog"
      aria-modal="true"
      aria-label={$t('notebook.drawer.title')}
      transition:fly={{ x: 40, duration: 160 }}
    >
      <!-- Header -->
      <header class="drawer-header">
        <div class="header-left">
          <div class="header-title-row">
            <span class="header-icon"><Icon name="bookmark" size={15} /></span>
            <h3 class="drawer-title">{$t('notebook.drawer.title')}</h3>
            <Kbd keys="Mod+J" size="xs" />
          </div>
          <p class="drawer-subtitle">{$t('notebook.drawer.subtitle')}</p>
        </div>

        <Button
          variant="ghost"
          size="xs"
          iconOnly
          icon="x"
          title={$t('notebook.drawer.closeAria')}
          aria-label={$t('notebook.drawer.closeAria')}
          on:click={closeNoteDrawer}
        />
      </header>

      <!-- Case Switcher Strip -->
      <div class="case-strip">
        <div class="case-strip-row">
          <label class="strip-label" for="drawer-case-select">{$t('notebook.drawer.caseLabel')}</label>
          <select
            id="drawer-case-select"
            class="cap-input case-select"
            disabled={switchingCase}
            value={currentCase?.id || ''}
            on:change={handleSwitchCase}
          >
            {#if casesList.length === 0}
              <option value="">{$t('notebook.drawer.noCaseOption')}</option>
            {/if}
            {#each casesList as item (item.id)}
              <option value={item.id}>
                {item.name}{item.package_name ? ` (${item.package_name})` : ''}
              </option>
            {/each}
          </select>
          <Button
            variant="subtle"
            size="xs"
            icon={showQuickCaseForm ? 'x' : 'plus'}
            on:click={() => (showQuickCaseForm = !showQuickCaseForm)}
          >
            {$t('notebook.drawer.newCaseQuickBtn')}
          </Button>
        </div>

        {#if showQuickCaseForm}
          <form class="quick-case-form" on:submit|preventDefault={handleQuickCreateCase}>
            <input
              type="text"
              class="cap-input quick-case-input"
              bind:value={quickCaseName}
              placeholder={$t('notebook.drawer.newCaseNamePlaceholder')}
              aria-label={$t('notebook.drawer.newCaseNamePlaceholder')}
            />
            <Button
              type="submit"
              variant="primary"
              size="xs"
              icon="check"
              loading={creatingQuickCase}
            >
              {$t('notebook.drawer.newCaseCreateBtn')}
            </Button>
          </form>
        {/if}
      </div>

      <!-- 2-Tab Mode Switcher -->
      <div class="drawer-tabs">
        <button
          type="button"
          class="drawer-tab"
          class:active={activeTab === 'note'}
          on:click={() => noteDrawerTab.set('note')}
        >
          <Icon name="file-text" size={13} />
          <span>{$t('notebook.drawer.tabNote')}</span>
        </button>
        <button
          type="button"
          class="drawer-tab"
          class:active={activeTab === 'artifact'}
          on:click={() => noteDrawerTab.set('artifact')}
        >
          <Icon name="pin" size={13} />
          <span>{$t('notebook.drawer.tabArtifact')}</span>
        </button>
      </div>

      <!-- Body -->
      <div class="drawer-body">
        {#if activeTab === 'note'}
          <form class="entry-form cap-card" on:submit|preventDefault={handleSubmitNote}>
            <div class="field-col">
              <label class="field-label" for="dn-title">{$t('notebook.notes.titleLabel')}</label>
              <input
                id="dn-title"
                bind:this={noteTitleInput}
                type="text"
                class="cap-input"
                bind:value={noteTitle}
                placeholder={$t('notebook.drawer.noteTitlePlaceholder')}
              />
            </div>

            <div class="grid-2">
              <div class="field-col">
                <label class="field-label" for="dn-cat">{$t('notebook.notes.categoryLabel')}</label>
                <select id="dn-cat" class="cap-input" bind:value={noteCategory}>
                  {#each NOTE_CATEGORIES as cat}
                    <option value={cat}>{categoryLabel(cat, $t)}</option>
                  {/each}
                </select>
              </div>
              <div class="field-col">
                <label class="field-label" for="dn-mod">{$t('notebook.notes.moduleLabel')}</label>
                <select id="dn-mod" class="cap-input" bind:value={noteModule}>
                  {#each RE_MODULES as mod}
                    <option value={mod}>{moduleLabel(mod, $t)}</option>
                  {/each}
                </select>
              </div>
            </div>

            <div class="field-col">
              <label class="field-label" for="dn-tags">{$t('notebook.notes.tagsLabel')}</label>
              <input
                id="dn-tags"
                type="text"
                class="cap-input mono"
                bind:value={noteTags}
                placeholder={$t('notebook.drawer.noteTagsPlaceholder')}
              />
            </div>

            <div class="field-col">
              <label class="field-label" for="dn-content">{$t('notebook.notes.contentLabel')}</label>
              <textarea
                id="dn-content"
                class="cap-input drawer-textarea mono"
                rows="6"
                bind:value={noteContent}
                placeholder={$t('notebook.drawer.noteContentPlaceholder')}
              ></textarea>
            </div>

            <div class="form-footer">
              <label class="pin-check">
                <input type="checkbox" bind:checked={notePinned} />
                <Icon name="pin" size={12} />
                <span>{$t('notebook.drawer.pinToggle')}</span>
              </label>

              <div class="submit-group">
                <span class="shortcut-hint">
                  <Kbd keys="Mod+↵" size="xs" />
                  <span>{$t('notebook.drawer.shortcutSubmit')}</span>
                </span>
                <Button type="submit" variant="primary" size="sm" icon="save" loading={saving}>
                  {saving ? $t('notebook.drawer.savingBtn') : $t('notebook.drawer.submitNoteBtn')}
                </Button>
              </div>
            </div>
          </form>
        {:else}
          <form class="entry-form cap-card" on:submit|preventDefault={handleSubmitArtifact}>
            <div class="grid-2">
              <div class="field-col">
                <label class="field-label" for="da-kind">{$t('notebook.artifacts.kindLabel')}</label>
                <select id="da-kind" class="cap-input" bind:value={artKind}>
                  {#each ARTIFACT_KINDS as k}
                    <option value={k}>{kindLabel(k, $t)}</option>
                  {/each}
                </select>
              </div>
              <div class="field-col">
                <label class="field-label" for="da-mod">{$t('notebook.artifacts.moduleLabel')}</label>
                <select id="da-mod" class="cap-input" bind:value={artModule}>
                  {#each RE_MODULES as mod}
                    <option value={mod}>{moduleLabel(mod, $t)}</option>
                  {/each}
                </select>
              </div>
            </div>

            <div class="field-col">
              <label class="field-label" for="da-label">{$t('notebook.artifacts.labelLabel')}</label>
              <input
                id="da-label"
                bind:this={artLabelInput}
                type="text"
                class="cap-input"
                bind:value={artLabel}
                placeholder={$t('notebook.drawer.artifactLabelPlaceholder')}
              />
            </div>

            <div class="field-col">
              <label class="field-label" for="da-value">{$t('notebook.artifacts.valueLabel')}</label>
              <textarea
                id="da-value"
                class="cap-input drawer-textarea mono"
                rows="3"
                bind:value={artValue}
                placeholder={$t('notebook.drawer.artifactValuePlaceholder')}
              ></textarea>
            </div>

            <div class="field-col">
              <label class="field-label" for="da-note">{$t('notebook.artifacts.noteLabel')}</label>
              <input
                id="da-note"
                type="text"
                class="cap-input"
                bind:value={artNote}
                placeholder={$t('notebook.drawer.artifactNotePlaceholder')}
              />
            </div>

            <div class="form-footer">
              <label class="pin-check">
                <input type="checkbox" bind:checked={artPinned} />
                <Icon name="pin" size={12} />
                <span>{$t('notebook.drawer.pinToggle')}</span>
              </label>

              <div class="submit-group">
                <span class="shortcut-hint">
                  <Kbd keys="Mod+↵" size="xs" />
                  <span>{$t('notebook.drawer.shortcutSubmit')}</span>
                </span>
                <Button type="submit" variant="primary" size="sm" icon="pin" loading={saving}>
                  {saving ? $t('notebook.drawer.savingBtn') : $t('notebook.drawer.submitArtifactBtn')}
                </Button>
              </div>
            </div>
          </form>
        {/if}

        <!-- Recent Feed (Last 5 Notes & Artifacts) -->
        <section class="recent-section">
          <div class="recent-head">
            <span class="recent-title">
              <Icon name="clock" size={13} />
              <span>{$t('notebook.drawer.recentTitle')}</span>
            </span>
            {#if currentCase}
              <span class="recent-case-name truncate">{currentCase.name}</span>
            {/if}
          </div>

          {#if recentItems.length === 0}
            <div class="recent-empty">{$t('notebook.drawer.recentEmpty')}</div>
          {:else}
            <div class="recent-list">
              {#each recentItems as item (`${item.type}-${item.id}`)}
                <div class="recent-row">
                  <div class="recent-main">
                    <div class="recent-row-top">
                      <Badge
                        variant={item.type === 'artifact' ? 'accent' : 'info'}
                        size="xs"
                      >
                        {item.type === 'artifact'
                          ? kindLabel(item.badge, $t)
                          : categoryLabel(item.badge, $t)}
                      </Badge>
                      <span class="recent-item-title truncate">{item.title}</span>
                      <span class="recent-time mono">{formatTime(item.ts)}</span>
                    </div>
                    {#if item.detail}
                      <div class="recent-detail mono truncate">{item.detail}</div>
                    {/if}
                  </div>
                  <Button
                    variant="ghost"
                    size="xs"
                    iconOnly
                    icon="copy"
                    title={$t('notebook.artifacts.copyAction')}
                    aria-label={$t('notebook.artifacts.copyAction')}
                    on:click={() =>
                      copyToClipboard(
                        item.copyText,
                        translate('notebook.toast.copied', { label: item.title }),
                      )}
                  />
                </div>
              {/each}
            </div>
          {/if}
        </section>
      </div>

      <!-- Footer -->
      <footer class="drawer-footer">
        <Button
          variant="secondary"
          size="sm"
          icon="bookmark"
          iconRight="arrow-right"
          fullWidth
          on:click={handleOpenFullNotebook}
        >
          {$t('notebook.drawer.openNotebookBtn')}
        </Button>
      </footer>
    </div>
  </div>
{/if}

<style>
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    background: rgba(0, 0, 0, 0.54);
    backdrop-filter: blur(4px);
    display: flex;
    justify-content: flex-end;
  }

  .drawer-panel {
    width: min(460px, calc(100vw - 24px));
    height: 100%;
    background: var(--bg-app);
    border-left: 1px solid var(--border-strong);
    box-shadow: var(--shadow-lg);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .drawer-header {
    padding: 13px 16px;
    background: var(--bg-header);
    border-bottom: 1px solid var(--border-default);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-shrink: 0;
  }

  .header-left {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .header-title-row {
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .header-icon {
    color: var(--accent);
    display: inline-flex;
  }

  .drawer-title {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .drawer-subtitle {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .case-strip {
    padding: 10px 16px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }

  .case-strip-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .strip-label {
    font-size: var(--text-2xs);
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
    flex-shrink: 0;
  }

  .case-select {
    flex: 1;
    min-width: 0;
  }

  .quick-case-form {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .quick-case-input {
    flex: 1;
    min-width: 0;
  }

  .drawer-tabs {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    padding: 8px 16px 0;
    gap: 6px;
    flex-shrink: 0;
  }

  .drawer-tab {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 32px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-sm);
    font-weight: 500;
    cursor: pointer;
    transition: all var(--transition-fast);
  }

  .drawer-tab:hover {
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .drawer-tab.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .drawer-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px 16px 16px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .entry-form {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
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

  .grid-2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .drawer-textarea {
    height: auto;
    padding: 8px 10px;
    line-height: var(--leading-normal);
    resize: vertical;
  }

  .form-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle);
  }

  .pin-check {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .submit-group {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .shortcut-hint {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* Recent Feed */
  .recent-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .recent-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .recent-title {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .recent-case-name {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    max-width: 180px;
  }

  .recent-empty {
    padding: 16px 12px;
    border: 1px dashed var(--border-default);
    border-radius: var(--radius-md);
    text-align: center;
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .recent-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .recent-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
  }

  .recent-main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .recent-row-top {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .recent-item-title {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    flex: 1;
    min-width: 0;
  }

  .recent-time {
    font-size: var(--text-2xs);
    color: var(--text-faint);
    flex-shrink: 0;
  }

  .recent-detail {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .drawer-footer {
    padding: 12px 16px;
    background: var(--bg-header);
    border-top: 1px solid var(--border-default);
    flex-shrink: 0;
  }
</style>
