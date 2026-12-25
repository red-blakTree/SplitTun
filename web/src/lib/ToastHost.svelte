<script lang="ts">
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';
  import { toast, type ToastKind } from './toast.svelte';

  const KIND_ICON: Record<ToastKind, IconName> = {
    success: 'check',
    error: 'alert',
    warning: 'alert',
    info: 'info',
  };
</script>

<div class="toast-stack" aria-label="操作通知">
  {#each toast.items as item (item.id)}
    {#if item.kind === 'error'}
      <div class="toast toast-error" role="alert">
        <span class="toast-icon" aria-hidden="true"><Icon name={KIND_ICON[item.kind]} size={15} /></span>
        <div class="toast-body">
          <p class="toast-message">{item.message}</p>
          {#if item.detail}
            <p class="toast-detail">{item.detail}</p>
          {/if}
        </div>
        <button type="button" class="toast-close" aria-label="关闭通知" onclick={() => toast.dismiss(item.id)}>
          <Icon name="x" size={13} />
        </button>
      </div>
    {:else}
      <div class="toast toast-{item.kind}" role="status">
        <span class="toast-icon" aria-hidden="true"><Icon name={KIND_ICON[item.kind]} size={15} /></span>
        <div class="toast-body">
          <p class="toast-message">{item.message}</p>
          {#if item.detail}
            <p class="toast-detail">{item.detail}</p>
          {/if}
        </div>
        <button type="button" class="toast-close" aria-label="关闭通知" onclick={() => toast.dismiss(item.id)}>
          <Icon name="x" size={13} />
        </button>
      </div>
    {/if}
  {/each}
</div>
