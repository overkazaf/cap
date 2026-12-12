<script>
  import { createEventDispatcher } from 'svelte'
  import { t } from '../../lib/i18n.js'
  import { privacyConfig, maskLocalPath } from '../../lib/privacyState.js'
  import Icon from '../Icon.svelte'
  import Badge from '../Badge.svelte'
  import Button from '../Button.svelte'
  import CollapsibleDrawer from '../ui/CollapsibleDrawer.svelte'
  import PathPickerInput from '../ui/PathPickerInput.svelte'

  export let open = false
  export let toolchain = null
  export let jadxInfo = null
  export let tcForm = {
    r2_path: '',
    java_path: '',
    mvn_path: '',
    unidbg_dir: '',
    python_path: '',
    qiling_python_path: '',
    angr_python_path: '',
    qiling_rootfs: '',
    jadx_path: '',
  }
  export let pills = []
  export let probing = false
  export let saving = false

  const dispatch = createEventDispatcher()

  function maskPath(p, privCfg, opts = {}) {
    if (!p) return ''
    return maskLocalPath(p, privCfg, opts)
  }

  function tooltipForTool(pill, privCfg) {
    const info = pill?.info
    if (!info) return String(pill?.label || '')
    if (pill.ready) {
      const maskedPath = info.path ? maskLocalPath(info.path, privCfg, { forceTextRedact: true }) : ''
      return `${pill.label}: ${info.version || 'OK'}${maskedPath ? ` (${maskedPath})` : ''}`
    }
    return `${pill.label}: ${info.issue || 'Missing'}${info.install ? ` — ${info.install}` : ''}`
  }

  function updateField(key, nextValue) {
    tcForm = { ...tcForm, [key]: nextValue }
  }
</script>

<div class="tc-drawer-wrap" class:is-open={open}>
  <CollapsibleDrawer
    bind:open
    title={$t('reLab.toolchain.title')}
    subtitle={$t('reLab.toolchain.subtitle')}
    icon="sliders"
    maxHeight="54vh"
    compact
  >
    <svelte:fragment slot="headerActions">
      <Button
        variant="ghost"
        size="xs"
        icon="refresh"
        loading={probing}
        title={$t('reLab.toolchain.reprobe')}
        on:click={() => dispatch('reprobe')}
      >
        {$t('reLab.toolchain.reprobe')}
      </Button>
    </svelte:fragment>

    <div class="tc-body">
      <div class="tc-grid">
        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.r2Path')}</span>
          <PathPickerInput
            value={tcForm.r2_path}
            mode="file"
            size="xs"
            icon="terminal"
            title={$t('reLab.toolchain.r2Path')}
            placeholder={toolchain?.r2?.path || $t('reLab.toolchain.r2Placeholder')}
            on:change={(e) => updateField('r2_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.jadxPath')}</span>
          <PathPickerInput
            value={tcForm.jadx_path}
            mode="file"
            size="xs"
            icon="file-code"
            title={$t('reLab.toolchain.jadxPath')}
            placeholder={jadxInfo?.path || $t('reLab.toolchain.jadxPlaceholder')}
            on:change={(e) => updateField('jadx_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.javaPath')}</span>
          <PathPickerInput
            value={tcForm.java_path}
            mode="file"
            size="xs"
            icon="code"
            title={$t('reLab.toolchain.javaPath')}
            placeholder={toolchain?.java?.path || $t('reLab.toolchain.javaPlaceholder')}
            on:change={(e) => updateField('java_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.mvnPath')}</span>
          <PathPickerInput
            value={tcForm.mvn_path}
            mode="file"
            size="xs"
            icon="box"
            title={$t('reLab.toolchain.mvnPath')}
            placeholder={toolchain?.mvn?.path || $t('reLab.toolchain.mvnPlaceholder')}
            on:change={(e) => updateField('mvn_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.unidbgDir')}</span>
          <PathPickerInput
            value={tcForm.unidbg_dir}
            mode="dir"
            size="xs"
            icon="folder"
            title={$t('reLab.toolchain.unidbgDir')}
            placeholder={toolchain?.unidbg?.path || $t('reLab.toolchain.unidbgPlaceholder')}
            on:change={(e) => updateField('unidbg_dir', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.pythonPath')}</span>
          <PathPickerInput
            value={tcForm.python_path}
            mode="file"
            size="xs"
            icon="terminal"
            title={$t('reLab.toolchain.pythonPath')}
            placeholder={toolchain?.python?.path || $t('reLab.toolchain.pythonPlaceholder')}
            on:change={(e) => updateField('python_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.qilingPythonPath')}</span>
          <PathPickerInput
            value={tcForm.qiling_python_path}
            mode="file"
            size="xs"
            icon="cpu"
            title={$t('reLab.toolchain.qilingPythonPath')}
            placeholder={toolchain?.qiling?.path || $t('reLab.toolchain.qilingPythonPlaceholder')}
            on:change={(e) => updateField('qiling_python_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.angrPythonPath')}</span>
          <PathPickerInput
            value={tcForm.angr_python_path}
            mode="file"
            size="xs"
            icon="sparkles"
            title={$t('reLab.toolchain.angrPythonPath')}
            placeholder={toolchain?.angr?.path || $t('reLab.toolchain.angrPythonPlaceholder')}
            on:change={(e) => updateField('angr_python_path', e.detail.value)}
          />
        </div>

        <div class="tc-field">
          <span class="tc-lbl">{$t('reLab.toolchain.qilingRootfs')}</span>
          <PathPickerInput
            value={tcForm.qiling_rootfs}
            mode="dir"
            size="xs"
            icon="folder"
            title={$t('reLab.toolchain.qilingRootfs')}
            placeholder={toolchain?.qiling_rootfs || $t('reLab.toolchain.qilingPlaceholder')}
            on:change={(e) => updateField('qiling_rootfs', e.detail.value)}
          />
        </div>
      </div>

      <div class="tc-detail-row">
        {#each pills as pill (pill.key)}
          <div class="tc-stat-chip" title={tooltipForTool(pill, $privacyConfig)}>
            <Badge variant={pill.ready ? 'success' : 'neutral'} size="xs" dot>{pill.label}</Badge>
            <span class="mono truncate">
              {pill.info?.version || pill.info?.issue || '—'}{#if (pill.key === 'qiling' || pill.key === 'angr') && pill.ready && pill.info?.path} · {maskPath(pill.info.path, $privacyConfig, { forceTextRedact: true })}{/if}
            </span>
          </div>
        {/each}
        {#if toolchain?.unidbg_mode}
          <Badge variant="accent" size="xs" mono>{$t('reLab.toolchain.unidbgModeLabel', { mode: toolchain.unidbg_mode })}</Badge>
        {/if}
        {#if toolchain?.unidbg_jars?.length > 0}
          <Badge variant="info" size="xs" mono>{$t('reLab.toolchain.jarsFound', { count: toolchain.unidbg_jars.length })}</Badge>
        {/if}
      </div>

      {#if toolchain?.issues?.length > 0}
        <div class="tc-issues">
          {#each toolchain.issues as iss, i (i)}
            <div class="tc-issue-line">
              <Icon name="alert-triangle" size={12} />
              <span>{iss}</span>
            </div>
          {/each}
        </div>
      {/if}
    </div>

    <svelte:fragment slot="footer">
      <span class="tc-foot-hint mono truncate">
        javac: {maskPath(toolchain?.javac_path, $privacyConfig, { forceTextRedact: true }) || '—'} · qiling: {maskPath(toolchain?.qiling?.path || toolchain?.python?.path, $privacyConfig, { forceTextRedact: true }) || '—'} · angr: {maskPath(toolchain?.angr?.path || toolchain?.python?.path, $privacyConfig, { forceTextRedact: true }) || '—'}
      </span>
      <div class="tc-foot-spacer"></div>
      <Button variant="secondary" size="xs" icon="refresh" loading={probing} on:click={() => dispatch('reprobe')}>
        {$t('reLab.toolchain.reprobe')}
      </Button>
      <Button variant="primary" size="xs" icon="check" loading={saving} on:click={() => dispatch('save')}>
        {$t('reLab.toolchain.saveProbe')}
      </Button>
    </svelte:fragment>
  </CollapsibleDrawer>
</div>

<style>
  .tc-drawer-wrap {
    flex-shrink: 0;
  }

  .tc-drawer-wrap.is-open {
    margin: 8px 14px 0;
  }

  .tc-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .tc-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px 10px;
  }

  .tc-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .tc-lbl {
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }

  .tc-detail-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }

  .tc-stat-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 260px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .tc-issues {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--status-warning-bg);
    border: 1px solid var(--status-warning-border);
    color: var(--status-warning);
    font-size: var(--text-xs);
  }

  .tc-issue-line {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .tc-foot-hint {
    font-size: 11px;
    color: var(--text-muted);
    min-width: 0;
    flex: 1 1 auto;
  }

  .tc-foot-spacer {
    flex: 0 0 auto;
  }

  @media (max-width: 1100px) {
    .tc-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
