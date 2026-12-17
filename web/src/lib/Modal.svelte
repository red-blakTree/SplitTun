<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import Icon from './Icon.svelte';

  let {
    title,
    onclose,
    dismissible = true,
    width = '560px',
    children,
  }: {
    title: string;
    onclose: () => void;
    dismissible?: boolean;
    width?: string;
    children?: Snippet;
  } = $props();

  let dialog: HTMLDialogElement | undefined = $state();

  onMount(() => {
    dialog?.showModal();
    const target =
      dialog?.querySelector<HTMLElement>('[data-autofocus]') ??
      dialog?.querySelector<HTMLElement>(
        'input:not([disabled]), select:not([disabled]), textarea:not([disabled])',
      );
    target?.focus();
    return () => {
      if (dialog?.open) {
        dialog.close();
      }
    };
  });

  $effect(() => {
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = previous;
    };
  });

  function handleCancel(event: Event) {
    event.preventDefault();
    if (dismissible) {
      onclose();
    }
  }

  function handleBackdropClick(event: MouseEvent) {
    if (event.target === dialog && dismissible) {
      onclose();
    }
  }
</script>

<dialog
  bind:this={dialog}
  class="modal"
  style={`--modal-width: ${width}`}
  aria-label={title}
  oncancel={handleCancel}
  onclick={handleBackdropClick}
>
  <div class="modal-card">
    <header class="modal-header">
      <h2>{title}</h2>
      <button
        type="button"
        class="icon-btn"
        aria-label="关闭对话框"
        onclick={onclose}
        disabled={!dismissible}
      >
        <Icon name="x" size={18} />
      </button>
    </header>
    <div class="modal-body">
      {@render children?.()}
    </div>
  </div>
</dialog>
