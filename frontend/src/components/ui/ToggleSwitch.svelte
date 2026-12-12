<script context="module">
  let switchCounter = 0
</script>

<script>
  import { createEventDispatcher } from 'svelte'

  export let checked = false
  export let label = ''
  export let description = ''
  export let disabled = false
  /** @type {'xs'|'sm'} */
  export let size = 'sm'
  export let ariaLabel = ''

  const dispatch = createEventDispatcher()
  const switchId = `cap-toggle-${++switchCounter}`

  function toggle() {
    if (disabled) return
    const next = !checked
    checked = next
    dispatch('change', { checked: next })
  }
</script>

<div class="cap-toggle s-{size}" class:disabled>
  <button
    id={switchId}
    type="button"
    role="switch"
    aria-checked={Boolean(checked)}
    aria-label={ariaLabel || label || undefined}
    {disabled}
    class="switch-track"
    class:checked
    on:click={toggle}
  >
    <span class="switch-thumb" aria-hidden="true"></span>
  </button>

  {#if label || description}
    <label class="switch-copy" for={switchId}>
      {#if label}
        <span class="switch-label">{label}</span>
      {/if}
      {#if description}
        <span class="switch-desc">{description}</span>
      {/if}
    </label>
  {/if}
</div>

<style>
  .cap-toggle {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .cap-toggle.disabled {
    opacity: 0.52;
  }

  .switch-track {
    position: relative;
    display: inline-flex;
    align-items: center;
    padding: 0;
    border-radius: var(--radius-full);
    border: 1px solid var(--border-strong);
    background: var(--bg-input);
    cursor: pointer;
    flex-shrink: 0;
    transition:
      background var(--transition-fast),
      border-color var(--transition-fast);
  }

  .s-sm .switch-track {
    width: 30px;
    height: 17px;
  }

  .s-xs .switch-track {
    width: 24px;
    height: 14px;
  }

  .switch-track:disabled {
    cursor: not-allowed;
  }

  .switch-track.checked {
    background: var(--accent);
    border-color: var(--accent);
  }

  .switch-thumb {
    position: absolute;
    left: 2px;
    border-radius: 50%;
    background: var(--text-secondary);
    transition:
      transform var(--transition-fast),
      background var(--transition-fast);
  }

  .s-sm .switch-thumb {
    width: 11px;
    height: 11px;
  }

  .s-xs .switch-thumb {
    width: 8px;
    height: 8px;
  }

  .switch-track.checked .switch-thumb {
    background: var(--text-inverse);
  }

  .s-sm .switch-track.checked .switch-thumb {
    transform: translateX(13px);
  }

  .s-xs .switch-track.checked .switch-thumb {
    transform: translateX(10px);
  }

  .switch-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    cursor: pointer;
    user-select: none;
  }

  .cap-toggle.disabled .switch-copy {
    cursor: not-allowed;
  }

  .switch-label {
    font-size: var(--text-xs);
    font-weight: 500;
    color: var(--text-primary);
    line-height: 1.3;
  }

  .switch-desc {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.35;
  }
</style>
