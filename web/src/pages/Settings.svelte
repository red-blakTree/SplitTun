<script lang="ts">
  import { onMount } from 'svelte';
  import type { ConnectionState } from '../lib/api';
  import { connectionStore } from '../lib/connection.svelte';
  import { friendlyErrorMessage } from '../lib/errors';
  import { connectionStateLabel } from '../lib/format';
  import Icon from '../lib/Icon.svelte';
  import VaultPanel from '../lib/VaultPanel.svelte';
  import { vault } from '../lib/vault.svelte';

  let loading = $state(false);
  let error = $state<string | null>(null);
  const system = $derived(connectionStore.system);

  async function load() {
    loading = true;
    error = null;
    try {
      await connectionStore.refresh();
    } catch (err) {
      error = friendlyErrorMessage(err);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
  });

  function stateBadgeClass(state: ConnectionState | null): string {
    switch (state) {
      case 'connected':
        return 'badge-success';
      case 'connecting':
      case 'reconnecting':
        return 'badge-info';
      case 'disconnecting':
        return 'badge-warning';
      default:
        return 'badge-neutral';
    }
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">设置</h1>
      <p class="page-subtitle">查看 system 信息，了解 SplitTun 密码、自动锁定与加密保存的行为。</p>
    </div>
    <div class="page-actions">
      <button class="btn" type="button" onclick={() => void load()} disabled={loading}>
        {#if loading}
          <span class="spinner spinner-sm"></span>
        {:else}
          <Icon name="refresh" size={15} />
        {/if}
        刷新
      </button>
    </div>
  </header>

  <VaultPanel />

  <section class="card" aria-labelledby="system-info-title">
    <div class="card-header">
      <div>
        <h2 class="card-title" id="system-info-title">系统信息</h2>
        <p class="card-subtitle">
          数据来自 <code>GET /api/v1/system</code> 与 <code>/api/v1/events</code>；打开本页或点击刷新时重新读取，连接与清理状态实时更新。
        </p>
      </div>
    </div>

    {#if error}
      <div class="banner banner-error" role="alert">
        <span class="banner-icon"><Icon name="alert" size={16} /></span>
        <span class="banner-text">读取系统信息失败：{error}</span>
        <button type="button" class="btn btn-sm btn-ghost" onclick={() => void load()}>重试</button>
      </div>
    {:else if !system}
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在读取系统信息…
      </div>
    {:else}
      <dl class="info-grid">
        <div class="info-item">
          <dt>连接状态</dt>
          <dd>
            {#if connectionStore.state === null}
              <span class="badge badge-neutral">状态未知</span>
            {:else}
              <span class="badge {stateBadgeClass(connectionStore.state)}">
                <span class="status-dot"></span>
                {connectionStateLabel(connectionStore.state)}
              </span>
            {/if}
          </dd>
        </div>
        <div class="info-item">
          <dt>Web 版本</dt>
          <dd class="mono">{system.web_version}</dd>
        </div>
        <div class="info-item">
          <dt>daemon 协议版本</dt>
          <dd class="mono">{system.protocol_version}</dd>
        </div>
        <div class="info-item">
          <dt>Kill switch</dt>
          <dd>
            {#if connectionStore.killSwitch}
              <span class="badge badge-success">已开启</span>
            {:else}
              <span class="badge badge-neutral">未开启</span>
            {/if}
          </dd>
        </div>
        <div class="info-item">
          <dt>清理挂起</dt>
          <dd>
            {#if connectionStore.cleanupPending}
              <span class="badge badge-warning">有清理任务待完成</span>
            {:else}
              <span class="badge badge-neutral">无</span>
            {/if}
          </dd>
        </div>
        <div class="info-item">
          <dt>SplitTun 密码状态</dt>
          <dd>
            {#if !vault.loaded}
              <span class="muted">读取中…</span>
            {:else if vault.locked}
              <span class="badge badge-neutral"><Icon name="lock" size={12} />已锁定</span>
            {:else}
              <span class="badge badge-success"><Icon name="unlock" size={12} />已解锁</span>
            {/if}
          </dd>
        </div>
        <div class="info-item field-full">
          <dt>daemon socket</dt>
          <dd class="mono break-all">{system.daemon_socket}</dd>
        </div>
        <div class="info-item field-full">
          <dt>清理错误</dt>
          <dd>
            {#if connectionStore.cleanupErrors.length === 0}
              <span class="muted">无</span>
            {:else}
              <div class="banner banner-error">
                <span class="banner-icon"><Icon name="alert" size={16} /></span>
                <ul class="cleanup-errors">
                  {#each connectionStore.cleanupErrors as item, index (index)}
                    <li>{item}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </dd>
        </div>
      </dl>
    {/if}
  </section>

  <section class="card" aria-labelledby="vault-help-title">
    <div class="card-header">
      <div>
        <h2 class="card-title" id="vault-help-title">SplitTun 密码与加密数据</h2>
        <p class="card-subtitle">密码只提交给本机 splitun-web / daemon，不会写入浏览器存储。</p>
      </div>
    </div>
    <ul class="notes">
      <li>
        <strong>SplitTun 密码</strong>用于登录本机管理界面，并在 daemon 端派生加密密钥（Argon2id）
        加密保存 profile 的服务器地址、用户名、勾选了“记住密码”的 VPN 密码，以及从 VPN 服务器自动获取的服务器列表。
        密码本身不落盘，也不写入日志。
      </li>
      <li>
        <strong>每次进入与自动锁定</strong>：每次进入 SplitTun 都需要输入 SplitTun 密码。登录成功后，
        splitun-web 只在内存中缓存派生密钥，自登录起<strong>绝对 300 秒</strong>后清零；
        到期后整个 Web 会话失效并回到登录页。页面上的倒计时不会因操作而延长。
      </li>
      <li>
        <strong>记住密码</strong>：profile 打开“记住密码”时，保存 profile 后会把密码提交给 daemon 加密保存。
        连接时若不输入密码，daemon 会使用已保存的密码；否则需要本次输入密码。
      </li>
      <li>
        <strong>自动获取服务器列表</strong>：每次连接成功后，SplitTun 会解析 VPN 服务器下发的
        AnyConnect XML 配置中的 ServerList，并加密保存到 daemon；解锁后在“VPN 配置”页显示。
      </li>
      <li>
        <strong>仅本次使用的密码</strong>：新建/编辑或连接时输入的密码只随本次请求发送，
        不写入 localStorage / sessionStorage，也不会由前端保存派生密钥。
      </li>
      <li>
        <strong>本机访问</strong>：splitun-web 仅监听 127.0.0.1，接口通过 HttpOnly 会话 cookie
        认证，写操作还会校验 Origin / Host。空闲时前端不会轮询 daemon。
      </li>
    </ul>
  </section>
</div>

<style>
  .info-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0;
    margin: 0;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }

  .info-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    min-width: 0;
  }

  .info-item:nth-child(odd):not(.field-full) {
    border-right: 1px solid var(--border);
  }

  .info-item:last-child {
    border-bottom: 0;
  }

  .info-grid dt {
    color: var(--text-muted);
    font-size: 12px;
  }

  .info-grid dd {
    margin: 0;
    color: var(--text);
    font-size: 13.5px;
    overflow-wrap: anywhere;
  }

  .info-grid dd .badge {
    font-size: 12px;
  }

  .cleanup-errors {
    margin: 0;
    padding-left: 18px;
    line-height: 1.65;
    overflow-wrap: anywhere;
  }

  .notes {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin: 0;
    padding-left: 20px;
    color: var(--text-secondary);
    font-size: 13.5px;
    line-height: 1.7;
  }

  .notes strong {
    color: var(--text);
    font-weight: 600;
  }

  @media (max-width: 640px) {
    .info-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .info-item,
    .info-item:nth-child(odd):not(.field-full) {
      border-right: 0;
    }
  }
</style>
