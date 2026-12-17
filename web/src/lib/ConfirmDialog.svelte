<script lang="ts">
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  let {
    title,
    message,
    confirmLabel = '确认删除',
    busy = false,
    error = null,
    onconfirm,
    oncancel,
  }: {
    title: string;
    message: string;
    confirmLabel?: string;
    busy?: boolean;
    error?: string | null;
    onconfirm: () => void;
    oncancel: () => void;
  } = $props();
</script>

<Modal {title} onclose={oncancel} dismissible={!busy} width="440px">
  <div class="confirm-body">
    <span class="confirm-icon" aria-hidden="true">
      <Icon name="alert" size={20} />
    </span>
    <p class="confirm-message">{message}</p>
  </div>
  {#if error}
    <div class="banner banner-error" role="alert">{error}</div>
  {/if}
  <div class="modal-footer">
    <button
      type="button"
      class="btn btn-ghost"
      onclick={oncancel}
      disabled={busy}
      data-autofocus
    >
      取消
    </button>
    <button type="button" class="btn btn-danger" onclick={onconfirm} disabled={busy}>
      {#if busy}
        <span class="spinner spinner-sm"></span>
      {/if}
      {confirmLabel}
    </button>
  </div>
</Modal>
