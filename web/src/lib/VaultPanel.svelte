<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError, errorMessage } from './api';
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
      loadError = errorMessage(error);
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
      actionError = errorMessage(error);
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
      actionError = errorMessage(error);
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
</section>
