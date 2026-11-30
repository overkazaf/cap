<script>
  import { onMount, onDestroy } from 'svelte'
  import '../lib/locales/reHarness.js'
  import { t, translate } from '../lib/i18n.js'
  import { toast } from '../lib/toast.js'
  import { formatBytes } from '../lib/format.js'
  import {
    reSkills,
    reSkillsLoading,
    localSkillCandidates,
    SKILL_CATEGORIES,
    SKILL_ROLES,
    WRITEUP_FORMATS,
    refreshRESkills,
    saveRESkill,
    deleteRESkill,
    discoverLocalSkills,
    importLocalSkill,
  } from '../lib/reHarnessState.js'
  import Icon from './Icon.svelte'
  import Badge from './Badge.svelte'
  import Button from './Button.svelte'
  import EmptyState from './EmptyState.svelte'

  const MAX_PROMPT_BYTES = 256 * 1024
  const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i
  const FILTER_CATEGORIES = ['all', ...SKILL_CATEGORIES]

  let destroyed = false

  // Filtering
  let activeCategory = 'all'
  let searchQuery = ''

  // Local SKILL.md discovery state
  let discoveryOpen = false
  let scanningLocal = false
  let importingPath = ''

  // Editor state
  let editorOpen = false
  let isEditingExisting = false
  let isEditingBuiltin = false
  let idTouched = false
  let savingSkill = false
  let togglingId = ''
  let confirmDeleteId = ''
  let deletingId = ''

  let form = createBlankForm()

  function createBlankForm() {
    return {
      id: '',
      name: '',
      category: 'strategy',
      role: 'agent',
      output_format: 'markdown',
      description: '',
      tagsText: '',
      prompt_body: '',
      enabled: true,
      builtin: false,
      customized: false,
      source_path: '',
    }
  }

  function slugify(text) {
    return String(text || '')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48)
  }

  function categoryBadgeVariant(cat) {
    switch (cat) {
      case 'strategy':
        return 'accent'
      case 'static':
        return 'info'
      case 'dynamic':
        return 'warning'
      case 'emulation':
        return 'purple'
      case 'protocol':
        return 'success'
      case 'writeup':
        return 'purple'
      default:
        return 'neutral'
    }
  }

  function roleBadgeVariant(role) {
    if (role === 'writeup') return 'info'
    if (role === 'both') return 'accent'
    return 'neutral'
  }

  function formatBadgeVariant(fmt) {
    return fmt === 'html_arxiv' ? 'purple' : 'info'
  }

  function utf8ByteLength(str) {
    try {
      return new TextEncoder().encode(String(str || '')).length
    } catch (_) {
      return String(str || '').length
    }
  }

  function handleNameInput(e) {
    form.name = e.currentTarget.value
    if (!isEditingExisting && !idTouched) {
      form.id = slugify(form.name)
    }
  }

  function handleIdInput(e) {
    idTouched = true
    form.id = e.currentTarget.value
  }

  function openNewSkillEditor() {
    isEditingExisting = false
    isEditingBuiltin = false
    idTouched = false
    confirmDeleteId = ''
    form = createBlankForm()
    editorOpen = true
  }

  function openEditSkill(skill) {
    if (!skill) return
    isEditingExisting = true
    isEditingBuiltin = Boolean(skill.builtin)
    idTouched = true
    confirmDeleteId = ''
    form = {
      id: skill.id || '',
      name: skill.name || '',
      category: SKILL_CATEGORIES.includes(skill.category) ? skill.category : 'strategy',
      role: SKILL_ROLES.includes(skill.role) ? skill.role : 'agent',
      output_format: WRITEUP_FORMATS.includes(skill.output_format) ? skill.output_format : 'markdown',
      description: skill.description || '',
      tagsText: Array.isArray(skill.tags) ? skill.tags.join(', ') : '',
      prompt_body: skill.prompt_body || '',
      enabled: Boolean(skill.enabled),
      builtin: Boolean(skill.builtin),
      customized: Boolean(skill.customized),
      source_path: skill.source_path || '',
    }
    editorOpen = true
  }

  function closeEditor() {
    editorOpen = false
  }

  async function handleSaveSkill() {
    const cleanName = String(form.name || '').trim()
    const cleanId = String(form.id || '').trim() || slugify(cleanName)
    const cleanPrompt = String(form.prompt_body || '').trim()

    if (!cleanName) {
      toast.error(translate('reHarness.skills.validation.nameRequired'))
      return
    }
    if (!cleanId || !SLUG_RE.test(cleanId)) {
      toast.error(translate('reHarness.skills.validation.idRequired'))
      return
    }
    if (!cleanPrompt) {
      toast.error(translate('reHarness.skills.validation.promptRequired'))
      return
    }
    if (utf8ByteLength(cleanPrompt) > MAX_PROMPT_BYTES) {
      toast.error(translate('reHarness.skills.validation.promptTooLarge'))
      return
    }

    const tags = String(form.tagsText || '')
      .split(/[,，\n]+/)
      .map((item) => item.trim())
      .filter(Boolean)

    const payload = {
      id: cleanId,
      name: cleanName,
      category: form.category,
      role: form.role,
      output_format: form.role === 'agent' ? '' : form.output_format || 'markdown',
      description: String(form.description || '').trim(),
      tags,
      prompt_body: cleanPrompt,
      enabled: Boolean(form.enabled),
      builtin: Boolean(form.builtin),
      customized: Boolean(form.builtin) ? true : Boolean(form.customized),
      source_path: String(form.source_path || '').trim(),
    }

    savingSkill = true
    try {
      const saved = await saveRESkill(payload)
      if (destroyed) return
      toast.success(translate('reHarness.skills.toast.saved', { name: saved?.name || cleanName }))
      editorOpen = false
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.skills.toast.saveFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) savingSkill = false
    }
  }

  async function handleToggleEnabled(skill) {
    if (!skill || togglingId) return
    togglingId = skill.id
    const nextEnabled = !skill.enabled
    try {
      await saveRESkill({
        ...skill,
        enabled: nextEnabled,
      })
      if (destroyed) return
      toast.info(
        translate('reHarness.skills.toast.toggled', {
          name: skill.name,
          state: translate(
            nextEnabled ? 'reHarness.skills.toast.enabledState' : 'reHarness.skills.toast.disabledState',
          ),
        }),
      )
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.skills.toast.saveFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) togglingId = ''
    }
  }

  async function handleConfirmDeleteOrReset(skill) {
    if (!skill || deletingId) return
    deletingId = skill.id
    try {
      await deleteRESkill(skill.id)
      if (destroyed) return
      if (editorOpen && form.id === skill.id) {
        editorOpen = false
      }
      confirmDeleteId = ''
      toast.success(
        translate(
          skill.builtin ? 'reHarness.skills.toast.reset' : 'reHarness.skills.toast.deleted',
          { name: skill.name },
        ),
      )
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.skills.toast.deleteFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) deletingId = ''
    }
  }

  async function handleScanLocalSkills() {
    discoveryOpen = true
    scanningLocal = true
    try {
      const found = await discoverLocalSkills()
      if (destroyed) return
      toast.info(translate('reHarness.skills.toast.discovered', { count: found.length }))
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.skills.toast.discoverFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) scanningLocal = false
    }
  }

  async function handleImportCandidate(candidate) {
    if (!candidate?.path || importingPath) return
    importingPath = candidate.path
    try {
      const imported = await importLocalSkill(candidate.path, '', '')
      if (destroyed) return
      toast.success(
        translate('reHarness.skills.toast.imported', {
          name: imported?.name || candidate.name,
        }),
      )
    } catch (err) {
      if (!destroyed) {
        toast.error(translate('reHarness.skills.toast.importFailed', { error: err?.message || err }))
      }
    } finally {
      if (!destroyed) importingPath = ''
    }
  }

  $: allSkills = Array.isArray($reSkills) ? $reSkills : []
  $: enabledCount = allSkills.filter((s) => s.enabled).length
  $: categoryCounts = FILTER_CATEGORIES.reduce((acc, cat) => {
    acc[cat] = cat === 'all' ? allSkills.length : allSkills.filter((s) => s.category === cat).length
    return acc
  }, {})

  $: normalizedQuery = String(searchQuery || '').trim().toLowerCase()
  $: filteredSkills = allSkills.filter((skill) => {
    if (activeCategory !== 'all' && skill.category !== activeCategory) return false
    if (!normalizedQuery) return true
    const haystack = [
      skill.id,
      skill.name,
      skill.description,
      skill.category,
      skill.role,
      ...(Array.isArray(skill.tags) ? skill.tags : []),
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(normalizedQuery)
  })

  $: promptBytes = utf8ByteLength(form.prompt_body)
  $: promptLines = form.prompt_body ? form.prompt_body.split('\n').length : 0
  $: promptOverLimit = promptBytes > MAX_PROMPT_BYTES
  $: candidates = Array.isArray($localSkillCandidates) ? $localSkillCandidates : []

  onMount(() => {
    refreshRESkills()
  })

  onDestroy(() => {
    destroyed = true
  })
</script>

<div class="re-skills-panel">
  <!-- Panel Header -->
  <div class="panel-head">
    <div class="head-copy">
      <div class="head-title-row">
        <span class="head-icon">
          <Icon name="puzzle" size={16} />
        </span>
        <h3>{$t('reHarness.skills.title')}</h3>
        <Badge variant="accent" size="xs" mono>
          {$t('reHarness.skills.totalBadge', { enabled: enabledCount, total: allSkills.length })}
        </Badge>
      </div>
      <p>{$t('reHarness.skills.subtitle')}</p>
    </div>

    <div class="head-actions">
      <Button
        variant="secondary"
        size="sm"
        icon="folder"
        loading={scanningLocal}
        on:click={handleScanLocalSkills}
      >
        {scanningLocal ? $t('reHarness.skills.scanningBtn') : $t('reHarness.skills.scanLocalBtn')}
      </Button>
      <Button
        variant="primary"
        size="sm"
        icon="plus"
        on:click={openNewSkillEditor}
      >
        {$t('reHarness.skills.newSkillBtn')}
      </Button>
    </div>
  </div>

  <!-- Category Filter Pills & Search -->
  <div class="filter-bar">
    <div class="category-pills" role="tablist" aria-label={$t('reHarness.skills.title')}>
      {#each FILTER_CATEGORIES as cat (cat)}
        <button
          type="button"
          role="tab"
          aria-selected={activeCategory === cat}
          class="cat-pill"
          class:active={activeCategory === cat}
          on:click={() => (activeCategory = cat)}
        >
          <span>{$t(`reHarness.categories.${cat}`)}</span>
          <span class="pill-count mono tabular-nums">{categoryCounts[cat] || 0}</span>
        </button>
      {/each}
    </div>

    <div class="search-box">
      <span class="search-icon">
        <Icon name="search" size={13} />
      </span>
      <input
        type="text"
        class="cap-input search-input"
        bind:value={searchQuery}
        placeholder={$t('reHarness.skills.searchPlaceholder')}
      />
      {#if searchQuery}
        <button
          type="button"
          class="search-clear"
          aria-label={$t('reHarness.skills.cancelBtn')}
          on:click={() => (searchQuery = '')}
        >
          <Icon name="x" size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- Local SKILL.md Discovery Drawer -->
  {#if discoveryOpen}
    <div class="cap-card discovery-card">
      <div class="card-head">
        <div class="card-head-info">
          <div class="card-title-row">
            <Icon name="folder" size={14} />
            <h4>{$t('reHarness.skills.discovery.title')}</h4>
            <Badge variant="info" size="xs" mono>
              {$t('reHarness.skills.discovery.countBadge', { count: candidates.length })}
            </Badge>
          </div>
          <p class="card-desc">{$t('reHarness.skills.discovery.desc')}</p>
        </div>
        <div class="head-actions">
          <Button
            variant="ghost"
            size="xs"
            icon="refresh"
            loading={scanningLocal}
            on:click={handleScanLocalSkills}
          >
            {$t('reHarness.skills.discovery.rescanBtn')}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            icon="x"
            on:click={() => (discoveryOpen = false)}
          >
            {$t('reHarness.skills.discovery.closeBtn')}
          </Button>
        </div>
      </div>

      {#if candidates.length === 0 && !scanningLocal}
        <div class="discovery-empty">
          <Icon name="info" size={14} />
          <span>{$t('reHarness.skills.discovery.empty')}</span>
        </div>
      {:else if candidates.length > 0}
        <div class="candidate-list">
          {#each candidates as cand (cand.path)}
            <div class="candidate-row">
              <div class="candidate-meta">
                <div class="candidate-top">
                  <span class="candidate-name">{cand.name}</span>
                  {#if cand.id}
                    <span class="candidate-id mono">{cand.id}</span>
                  {/if}
                  {#if cand.source_dir}
                    <Badge variant="neutral" size="xs" mono>{cand.source_dir}</Badge>
                  {/if}
                  {#if cand.already_imported}
                    <Badge variant="success" size="xs" dot>
                      {$t('reHarness.skills.discovery.importedBadge')}
                    </Badge>
                  {/if}
                </div>
                {#if cand.description}
                  <p class="candidate-desc">{cand.description}</p>
                {/if}
                <div class="candidate-path mono truncate" title={cand.path}>{cand.path}</div>
              </div>

              <div class="candidate-action">
                <Button
                  variant={cand.already_imported ? 'secondary' : 'primary'}
                  size="xs"
                  icon="download"
                  loading={importingPath === cand.path}
                  disabled={Boolean(importingPath) && importingPath !== cand.path}
                  on:click={() => handleImportCandidate(cand)}
                >
                  {#if importingPath === cand.path}
                    {$t('reHarness.skills.discovery.importingBtn')}
                  {:else if cand.already_imported}
                    {$t('reHarness.skills.discovery.reimportBtn')}
                  {:else}
                    {$t('reHarness.skills.discovery.importBtn')}
                  {/if}
                </Button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

  <!-- Inline Slide-Down Skill Editor -->
  {#if editorOpen}
    <div class="cap-card editor-card">
      <div class="card-head">
        <div class="card-head-info">
          <div class="card-title-row">
            <Icon name="edit" size={14} />
            <h4>
              {isEditingExisting
                ? $t('reHarness.skills.editor.editTitle', { name: form.name || form.id })
                : $t('reHarness.skills.editor.newTitle')}
            </h4>
          </div>
          {#if isEditingBuiltin}
            <p class="card-desc">{$t('reHarness.skills.editor.idReadonlyHint')}</p>
          {/if}
        </div>
        <Button variant="ghost" size="xs" icon="x" on:click={closeEditor}>
          {$t('reHarness.skills.editor.closeBtn')}
        </Button>
      </div>

      <div class="editor-grid">
        <div class="field">
          <label class="field-label" for="re-skill-name">{$t('reHarness.skills.editor.nameLabel')}</label>
          <input
            id="re-skill-name"
            type="text"
            class="cap-input"
            value={form.name}
            on:input={handleNameInput}
            placeholder={$t('reHarness.skills.editor.namePlaceholder')}
          />
        </div>

        <div class="field">
          <label class="field-label" for="re-skill-id">{$t('reHarness.skills.editor.idLabel')}</label>
          <input
            id="re-skill-id"
            type="text"
            class="cap-input mono"
            value={form.id}
            on:input={handleIdInput}
            disabled={isEditingBuiltin}
            placeholder={$t('reHarness.skills.editor.idPlaceholder')}
          />
        </div>

        <div class="field">
          <label class="field-label" for="re-skill-category">{$t('reHarness.skills.editor.categoryLabel')}</label>
          <select id="re-skill-category" class="cap-input" bind:value={form.category}>
            {#each SKILL_CATEGORIES as cat (cat)}
              <option value={cat}>{$t(`reHarness.categories.${cat}`)}</option>
            {/each}
          </select>
        </div>

        <div class="field">
          <label class="field-label" for="re-skill-role">{$t('reHarness.skills.editor.roleLabel')}</label>
          <select id="re-skill-role" class="cap-input" bind:value={form.role}>
            {#each SKILL_ROLES as role (role)}
              <option value={role}>{$t(`reHarness.roles.${role}`)}</option>
            {/each}
          </select>
        </div>

        <div class="field">
          <label class="field-label" for="re-skill-format">{$t('reHarness.skills.editor.formatLabel')}</label>
          <select
            id="re-skill-format"
            class="cap-input"
            bind:value={form.output_format}
            disabled={form.role === 'agent'}
          >
            {#each WRITEUP_FORMATS as fmt (fmt)}
              <option value={fmt}>{$t(`reHarness.formats.${fmt}`)}</option>
            {/each}
          </select>
        </div>

        <div class="field">
          <label class="field-label" for="re-skill-tags">{$t('reHarness.skills.editor.tagsLabel')}</label>
          <input
            id="re-skill-tags"
            type="text"
            class="cap-input"
            bind:value={form.tagsText}
            placeholder={$t('reHarness.skills.editor.tagsPlaceholder')}
          />
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="re-skill-desc">{$t('reHarness.skills.editor.descLabel')}</label>
        <input
          id="re-skill-desc"
          type="text"
          class="cap-input"
          bind:value={form.description}
          placeholder={$t('reHarness.skills.editor.descPlaceholder')}
        />
      </div>

      <div class="field">
        <div class="field-label-row">
          <label class="field-label" for="re-skill-prompt">{$t('reHarness.skills.editor.promptLabel')}</label>
          <span class="prompt-stats mono tabular-nums" class:over-limit={promptOverLimit}>
            {$t('reHarness.skills.editor.promptStats', {
              lines: promptLines,
              size: formatBytes(promptBytes),
            })}
          </span>
        </div>
        <textarea
          id="re-skill-prompt"
          class="cap-textarea mono"
          rows="10"
          bind:value={form.prompt_body}
          placeholder={$t('reHarness.skills.editor.promptPlaceholder')}
        ></textarea>
      </div>

      <div class="editor-footer">
        <label class="inline-check">
          <input type="checkbox" bind:checked={form.enabled} />
          <span class="inline-check-copy">
            <span class="inline-check-title">{$t('reHarness.skills.editor.enabledLabel')}</span>
            <span class="inline-check-hint">{$t('reHarness.skills.editor.enabledHint')}</span>
          </span>
        </label>

        <div class="head-actions">
          <Button variant="ghost" size="sm" disabled={savingSkill} on:click={closeEditor}>
            {$t('reHarness.skills.editor.cancelBtn')}
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon="save"
            loading={savingSkill}
            disabled={promptOverLimit}
            on:click={handleSaveSkill}
          >
            {savingSkill ? $t('reHarness.skills.editor.savingBtn') : $t('reHarness.skills.editor.saveBtn')}
          </Button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Skills Card Grid -->
  {#if filteredSkills.length === 0 && !$reSkillsLoading}
    <div class="cap-card empty-wrap">
      <EmptyState
        compact
        icon="puzzle"
        title={$t('reHarness.skills.emptyTitle')}
        description={$t('reHarness.skills.emptyDesc')}
      >
        <Button variant="secondary" size="sm" icon="folder" on:click={handleScanLocalSkills}>
          {$t('reHarness.skills.scanLocalBtn')}
        </Button>
        <Button variant="primary" size="sm" icon="plus" on:click={openNewSkillEditor}>
          {$t('reHarness.skills.newSkillBtn')}
        </Button>
      </EmptyState>
    </div>
  {:else}
    <div class="skills-grid">
      {#each filteredSkills as skill (skill.id)}
        <article class="cap-card skill-card" class:disabled-card={!skill.enabled}>
          <div class="skill-card-top">
            <div class="skill-identity">
              <div class="skill-name-row">
                <span class="skill-name truncate" title={skill.name}>{skill.name}</span>
                {#if skill.builtin && skill.customized}
                  <Badge variant="warning" size="xs">{$t('reHarness.skills.customizedBadge')}</Badge>
                {:else if skill.builtin}
                  <Badge variant="neutral" size="xs">{$t('reHarness.skills.builtinBadge')}</Badge>
                {:else}
                  <Badge variant="accent" size="xs">{$t('reHarness.skills.customBadge')}</Badge>
                {/if}
              </div>
              <span class="skill-id mono truncate" title={skill.id}>{skill.id}</span>
            </div>

            <button
              type="button"
              role="switch"
              aria-checked={skill.enabled}
              aria-label={$t('reHarness.skills.enabledAria', { name: skill.name })}
              class="toggle-switch"
              class:on={skill.enabled}
              disabled={togglingId === skill.id}
              on:click={() => handleToggleEnabled(skill)}
            >
              <span class="toggle-knob"></span>
            </button>
          </div>

          <div class="skill-badges">
            <Badge variant={categoryBadgeVariant(skill.category)} size="xs">
              {$t(`reHarness.categories.${skill.category}`)}
            </Badge>
            <Badge variant={roleBadgeVariant(skill.role)} size="xs">
              {$t(`reHarness.roles.${skill.role}`)}
            </Badge>
            {#if skill.output_format}
              <Badge variant={formatBadgeVariant(skill.output_format)} size="xs" mono>
                {$t(`reHarness.formats.${skill.output_format}`)}
              </Badge>
            {/if}
          </div>

          {#if skill.description}
            <p class="skill-desc">{skill.description}</p>
          {/if}

          {#if skill.tags && skill.tags.length > 0}
            <div class="skill-tags">
              {#each skill.tags.slice(0, 6) as tag (tag)}
                <span class="tag-chip mono">#{tag}</span>
              {/each}
            </div>
          {/if}

          {#if skill.source_path}
            <div class="skill-source mono truncate" title={skill.source_path}>
              <Icon name="link" size={11} />
              <span>{$t('reHarness.skills.sourceImported', { path: skill.source_path })}</span>
            </div>
          {/if}

          <div class="skill-card-footer">
            <Button
              variant="secondary"
              size="xs"
              icon="edit"
              on:click={() => openEditSkill(skill)}
            >
              {$t('reHarness.skills.editBtn')}
            </Button>

            <div class="footer-right">
              {#if !skill.builtin || skill.customized}
                {#if confirmDeleteId === skill.id}
                  <Button
                    variant="danger"
                    size="xs"
                    icon={skill.builtin ? 'undo' : 'trash'}
                    loading={deletingId === skill.id}
                    on:click={() => handleConfirmDeleteOrReset(skill)}
                  >
                    {skill.builtin
                      ? $t('reHarness.skills.confirmResetBtn')
                      : $t('reHarness.skills.confirmDeleteBtn')}
                  </Button>
                  <Button
                    variant="ghost"
                    size="xs"
                    disabled={deletingId === skill.id}
                    on:click={() => (confirmDeleteId = '')}
                  >
                    {$t('reHarness.skills.cancelBtn')}
                  </Button>
                {:else}
                  <Button
                    variant="ghost"
                    size="xs"
                    icon={skill.builtin ? 'undo' : 'trash'}
                    on:click={() => (confirmDeleteId = skill.id)}
                  >
                    {skill.builtin
                      ? $t('reHarness.skills.resetBtn')
                      : $t('reHarness.skills.deleteBtn')}
                  </Button>
                {/if}
              {:else}
                <span class="default-hint">{$t('reHarness.skills.defaultLabel')}</span>
              {/if}
            </div>
          </div>
        </article>
      {/each}
    </div>
  {/if}
</div>

<style>
  .re-skills-panel {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .panel-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .head-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1 1 280px;
  }

  .head-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .head-icon {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .head-copy h3 {
    font-size: var(--text-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .head-copy p {
    font-size: var(--text-sm);
    color: var(--text-muted);
    line-height: var(--leading-normal);
  }

  .head-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  /* Filter Bar */
  .filter-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .category-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .cat-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 10px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--text-xs);
    font-weight: 500;
    cursor: pointer;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast),
      color var(--transition-fast);
  }

  .cat-pill:hover {
    background: var(--bg-hover);
    border-color: var(--border-strong);
    color: var(--text-primary);
  }

  .cat-pill.active {
    background: var(--accent-soft);
    border-color: var(--accent-border);
    color: var(--accent);
    font-weight: 600;
  }

  .pill-count {
    font-size: var(--text-2xs);
    padding: 1px 5px;
    border-radius: var(--radius-full);
    background: var(--bg-subtle);
    color: var(--text-muted);
  }

  .cat-pill.active .pill-count {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .search-box {
    position: relative;
    display: flex;
    align-items: center;
    min-width: 210px;
    flex: 0 1 260px;
  }

  .search-icon {
    position: absolute;
    left: 9px;
    color: var(--text-muted);
    display: inline-flex;
    pointer-events: none;
  }

  .search-input {
    width: 100%;
    padding-left: 28px;
    padding-right: 26px;
  }

  .search-clear {
    position: absolute;
    right: 6px;
    width: 18px;
    height: 18px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    border-radius: var(--radius-xs);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Discovery & Editor Cards */
  .discovery-card,
  .editor-card {
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .discovery-card {
    border-color: var(--status-info-border);
  }

  .editor-card {
    border-color: var(--accent-border);
  }

  .card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .card-head-info {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .card-title-row {
    display: flex;
    align-items: center;
    gap: 7px;
    color: var(--text-primary);
  }

  .card-title-row h4 {
    font-size: var(--text-base);
    font-weight: 600;
  }

  .card-desc {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .discovery-empty {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: var(--text-sm);
  }

  .candidate-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-height: 280px;
    overflow-y: auto;
  }

  .candidate-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
  }

  .candidate-meta {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    flex: 1;
  }

  .candidate-top {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .candidate-name {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .candidate-id {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  .candidate-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
  }

  .candidate-path {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .candidate-action {
    flex-shrink: 0;
  }

  /* Editor Form */
  .editor-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .field-label-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .field-label {
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .prompt-stats {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  .prompt-stats.over-limit {
    color: var(--status-danger);
    font-weight: 600;
  }

  .cap-textarea {
    width: 100%;
    padding: 10px 12px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: var(--text-xs);
    line-height: var(--leading-relaxed);
    resize: vertical;
    min-height: 160px;
    outline: none;
    transition: border-color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .cap-textarea:focus {
    border-color: var(--accent);
    box-shadow: var(--focus-ring);
  }

  .editor-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle);
  }

  .inline-check {
    display: inline-flex;
    align-items: flex-start;
    gap: 8px;
    cursor: pointer;
  }

  .inline-check input[type='checkbox'] {
    margin-top: 2px;
    accent-color: var(--accent);
  }

  .inline-check-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .inline-check-title {
    font-size: var(--text-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .inline-check-hint {
    font-size: var(--text-xs);
    color: var(--text-muted);
  }

  /* Skills Card Grid */
  .empty-wrap {
    padding: 12px;
  }

  .skills-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
    gap: 12px;
  }

  .skill-card {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    transition:
      border-color var(--transition-fast),
      background var(--transition-fast),
      opacity var(--transition-fast);
  }

  .skill-card:hover {
    border-color: var(--border-strong);
  }

  .skill-card.disabled-card {
    opacity: 0.68;
  }

  .skill-card-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }

  .skill-identity {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }

  .skill-name-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .skill-name {
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .skill-id {
    font-size: var(--text-2xs);
    color: var(--text-muted);
  }

  /* Accessible Switch */
  .toggle-switch {
    position: relative;
    width: 34px;
    height: 20px;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-default);
    background: var(--bg-input);
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .toggle-switch.on {
    background: var(--accent);
    border-color: var(--accent);
  }

  .toggle-switch:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .toggle-knob {
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background: var(--text-primary);
    transition: transform var(--transition-fast);
  }

  .toggle-switch.on .toggle-knob {
    transform: translateX(14px);
    background: var(--text-inverse);
  }

  .skill-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .skill-desc {
    font-size: var(--text-xs);
    color: var(--text-secondary);
    line-height: var(--leading-normal);
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
    flex: 1;
  }

  .skill-tags {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }

  .tag-chip {
    font-size: var(--text-2xs);
    color: var(--text-muted);
    background: var(--bg-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-xs);
    padding: 1px 6px;
  }

  .skill-source {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }

  .skill-card-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    margin-top: auto;
  }

  .footer-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .default-hint {
    font-size: var(--text-2xs);
    color: var(--text-faint);
  }
</style>
