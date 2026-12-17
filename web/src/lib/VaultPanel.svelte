<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError } from './api';
  import { friendlyErrorMessage } from './errors';
  import { formatRemaining } from './format';
  import Icon from './Icon.svelte';
  import { vault } from './vault.svelte';

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let busy = $state<'unlock' | 'lock' | null>(null);
  let password = $state('');
  let confirmPassword = $state('');
  let actionError = $state<string | null>(null);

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

  async function handleUnlock(event: SubmitEvent) {
    event.preventDefault();
    if (busy !== null || password.length === 0) {
      return;
    }
    const creating = !vault.initialized;
    if (creating && password.length < 8) {
      actionError = '主密码至少需要 8 个字符。';
      return;
    }
    if (creating && password !== confirmPassword) {
      actionError = '两次输入的主密码不一致。';
      return;
    }
    busy = 'unlock';
    actionError = null;
    try {
      await vault.unlock(password, creating);
      password = '';
      confirmPassword = '';
      loadError = null;
    } catch (error) {
      actionError = friendlyErrorMessage(error);
    } finally {
      busy = null;
    }
  }

  async function handleLock() {
    if (busy !== null) {
      return;
    }
    busy = 'lock';
    actionError = null;
    try {
      await vault.lock();
    } catch (error) {
      actionError = friendlyErrorMessage(error);
      if (error instanceof ApiError && error.status === 409) {
        // 状态冲突：以后端状态为准重新同步。
        void load();
      }
    } finally {
      busy = null;
    }
  }

  function retry() {
    actionError = null;
    void load();
  }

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
        <h2 id="vault-title" class="card-title">Vault 主密码</h2>
        {#if !vault.loaded && loading}
          <p class="muted small">正在读取 Vault 状态…</p>
        {:else if vault.locked}
          <p class="muted small">
            {#if vault.initialized}
              已锁定。已保存的密码不能用于连接；解锁后才能保存、连接或删除。
            {:else}
              尚未设置主密码。首次使用请设置一个主密码（至少 8 个字符），用于加密保存记住的 VPN 密码。
            {/if}
          </p>
        {:else}
          <p class="muted small">
            已解锁。缓存密钥仅保存在 splitun-web 内存中，自解锁起绝对 300 秒后自动清零。
          </p>
        {/if}
      </div>
    </div>

    <div class="vault-controls">
      {#if !vault.loaded && loading}
        <span class="spinner" aria-hidden="true"></span>
        <span class="muted small">加载中…</span>
      {:else if vault.locked}
        <form class="vault-unlock" onsubmit={handleUnlock}>
          <input
            class="input"
            type="password"
            bind:value={password}
            placeholder={vault.initialized ? '输入主密码' : '设置主密码'}
            aria-label="主密码"
            autocomplete={vault.initialized ? 'current-password' : 'new-password'}
            disabled={busy !== null}
          />
          {#if !vault.initialized}
            <input
              class="input"
              type="password"
              bind:value={confirmPassword}
              placeholder="确认主密码"
              aria-label="确认主密码"
              autocomplete="new-password"
              disabled={busy !== null}
            />
          {/if}
          <button
            class="btn btn-primary"
            type="submit"
            disabled={busy !== null || password.length === 0}
          >
            {#if busy === 'unlock'}
              <span class="spinner spinner-sm"></span>
              {vault.initialized ? '解锁中…' : '设置中…'}
            {:else}
              {vault.initialized ? '解锁' : '设置主密码'}
            {/if}
          </button>
        </form>
      {:else}
        <div class="vault-countdown" class:expiring role="timer" aria-label="Vault 自动锁定倒计时">
          <span class="countdown-label">自动锁定</span>
          <span class="countdown-value">{countdown}</span>
        </div>
        <button class="btn btn-ghost" type="button" onclick={handleLock} disabled={busy !== null}>
          {#if busy === 'lock'}
            <span class="spinner spinner-sm"></span>
          {:else}
            <Icon name="lock" size={15} />
          {/if}
          立即锁定
        </button>
      {/if}
    </div>
  </div>

  {#if loadError}
    <div class="banner banner-error" role="alert">
      <span class="banner-icon"><Icon name="alert" size={16} /></span>
      <span class="banner-text">读取 Vault 状态失败：{loadError}</span>
      <button type="button" class="btn btn-sm btn-ghost" onclick={retry}>重试</button>
    </div>
  {/if}
  {#if actionError}
    <div class="banner banner-error" role="alert">
      <span class="banner-icon"><Icon name="alert" size={16} /></span>
      <span class="banner-text">{actionError}</span>
    </div>
  {/if}

  <p class="vault-note muted small">
    主密码只随解锁请求提交给后端，不写入 localStorage / sessionStorage。倒计时由前端按解锁时刻计算，
    到期后界面立即回到锁定状态，后续操作不再使用旧密钥。
  </p>

  {#if vault.locked && vault.initialized}
    <details class="vault-reset">
      <summary>忘记主密码？</summary>
      <div class="vault-reset-body">
        <p class="muted small">
          主密码无法找回，也没有后门。如果确认要放弃 Vault 中已保存的密码：使用 systemd 时，请停止
          splitun-web 与 splitun 服务，删除 <code>/var/lib/splitun/vault.json</code>，再重新启动服务
          （非 systemd 部署请停止并重启对应的 splitun-web / splitun-daemon 进程）：
        </p>
        <pre class="vault-reset-cmd">sudo systemctl stop splitun-web splitun.service
sudo rm /var/lib/splitun/vault.json
sudo systemctl start splitun-web</pre>
        <p class="muted small">
          <strong>删除前请确认：</strong>Vault 中的主密码与全部已保存 VPN 密码会永久丢失（profile 与分流规则保留），
          之后需要回到本面板重新设置主密码；如果只是暂时不想使用已保存密码，可以解锁后继续使用。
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
