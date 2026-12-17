<script lang="ts">
  import { onMount } from 'svelte';
  import { friendlyErrorMessage } from './errors';
  import { formatRemaining } from './format';
  import Icon from './Icon.svelte';
  import { vault } from './vault.svelte';

  let loading = $state(true);
  let loadError = $state<string | null>(null);

  async function load() {
    loading = true;
    loadError = null;
    try {
      await vault.refresh();
    } catch (error) {
      loadError = friendlyErrorMessage(error);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
  });

  /* 会话密钥自登录起绝对 300 秒后清零，到期后整个 Web 会话失效并回到登录页。 */
  const countdown = $derived(formatRemaining(vault.remaining));
  const expiring = $derived(vault.remaining !== null && vault.remaining <= 30);
</script>

<section class="card vault-panel" aria-labelledby="vault-title">
  <div class="vault-main">
    <div class="vault-heading">
      <span class="vault-icon" class:unlocked={vault.unlocked} aria-hidden="true">
        <Icon name={vault.locked ? 'lock' : 'unlock'} size={20} />
      </span>
      <div class="vault-copy">
        <h2 id="vault-title" class="card-title">SplitTun 密码</h2>
        {#if !vault.loaded && loading}
          <p class="muted small">正在读取解锁状态…</p>
        {:else if vault.locked}
          <p class="muted small">已锁定。请重新输入 SplitTun 密码登录。</p>
        {:else}
          <p class="muted small">
            已解锁。服务器地址、用户名、已记住的 VPN 密码与服务器列表均由 SplitTun 密码加密保存在 daemon 中。
          </p>
        {/if}
      </div>
    </div>

    <div class="vault-controls">
      {#if !vault.loaded && loading}
        <span class="spinner" aria-hidden="true"></span>
        <span class="muted small">加载中…</span>
      {:else if vault.locked}
        <span class="muted small">未解锁</span>
      {:else}
        <div class="vault-countdown" class:expiring role="timer" aria-label="自动锁定倒计时">
          <span class="countdown-label">自动锁定</span>
          <span class="countdown-value">{countdown}</span>
        </div>
      {/if}
    </div>
  </div>

  {#if loadError}
    <div class="banner banner-error" role="alert">
      <span class="banner-icon"><Icon name="alert" size={16} /></span>
      <span class="banner-text">读取解锁状态失败：{loadError}</span>
      <button type="button" class="btn btn-sm btn-ghost" onclick={load}>重试</button>
    </div>
  {/if}

  <p class="vault-note muted small">
    SplitTun 密码只提交给后端，不写入 localStorage / sessionStorage。密钥自登录起绝对 300 秒后清零，
    到期后整个 Web 会话失效，需要重新输入密码；倒计时不会因操作而延长。
  </p>

  {#if vault.initialized}
    <details class="vault-reset">
      <summary>忘记 SplitTun 密码？</summary>
      <div class="vault-reset-body">
        <p class="muted small">
          密码无法找回，也没有后门。如果确认要放弃已加密的服务器地址、用户名、VPN 密码与服务器列表：
          使用 systemd 时，请停止 splitun-web 与 splitun 服务，删除
          <code>/var/lib/splitun/vault.json</code>，再重新启动服务（非 systemd 部署请停止并重启对应的
          splitun-web / splitun-daemon 进程）：
        </p>
        <pre class="vault-reset-cmd">sudo systemctl stop splitun-web splitun.service
sudo rm /var/lib/splitun/vault.json
sudo systemctl start splitun-web</pre>
        <p class="muted small">
          <strong>删除前请确认：</strong>加密保存的服务器地址、用户名、全部已保存 VPN 密码与服务器列表会永久丢失，
          profile 名称、记住密码开关与分流规则保留；之后需要重新设置 SplitTun 密码并重新填写这些资料。
        </p>
      </div>
    </details>
  {/if}
</section>

<style>
  .vault-reset {
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }

  .vault-reset summary {
    cursor: pointer;
    color: var(--text-secondary);
    font-size: 13px;
    font-weight: 550;
  }

  .vault-reset summary:hover {
    color: var(--text);
  }

  .vault-reset-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 10px;
  }

  .vault-reset-body p {
    line-height: 1.65;
  }

  .vault-reset-body code {
    padding: 1px 5px;
    border: 1px solid var(--border);
    border-radius: 5px;
    background: var(--surface-2);
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .vault-reset-cmd {
    margin: 0;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    font-family: var(--font-mono);
    font-size: 12px;
    line-height: 1.6;
    overflow-x: auto;
    white-space: pre;
  }
</style>
