<script lang="ts">
  import { onMount } from 'svelte';
  import Apps from './pages/Apps.svelte';
  import Logs from './pages/Logs.svelte';
  import Overview from './pages/Overview.svelte';
  import Rules from './pages/Rules.svelte';
  import Settings from './pages/Settings.svelte';
  import VpnProfiles from './pages/VpnProfiles.svelte';
  import {
    ApiError,
    login,
    logout,
    setUnauthorizedHandler,
    type ConnectionState,
  } from './lib/api';
  import { connectionStore } from './lib/connection.svelte';
  import { friendlyErrorMessage } from './lib/errors';
  import { connectionStateLabel } from './lib/format';
  import Icon from './lib/Icon.svelte';
  import type { IconName } from './lib/icons';
  import { vault } from './lib/vault.svelte';

  type Phase = 'checking' | 'login' | 'ready' | 'error';
  type PageId = 'overview' | 'vpn' | 'rules' | 'apps' | 'logs' | 'settings';

  interface NavItem {
    id: PageId;
    label: string;
    icon: IconName;
  }

  const NAV_ITEMS: NavItem[] = [
    { id: 'overview', label: '概览', icon: 'overview' },
    { id: 'vpn', label: 'VPN 配置', icon: 'shield' },
    { id: 'rules', label: '分流规则', icon: 'list' },
    { id: 'apps', label: '应用选择', icon: 'grid' },
    { id: 'logs', label: '日志', icon: 'terminal' },
    { id: 'settings', label: '设置', icon: 'settings' },
  ];

  const PAGE_IDS = new Set<string>(NAV_ITEMS.map((item) => item.id));

  /** hash 路由：#/overview、#/vpn、#/rules、#/apps、#/logs、#/settings；未知 hash 回退到概览。 */
  function pageFromHash(): PageId {
    const raw = window.location.hash.replace(/^#\/?/, '');
    return PAGE_IDS.has(raw) ? (raw as PageId) : 'overview';
  }

  let phase = $state<Phase>('checking');
  let page = $state<PageId>(pageFromHash());
  let bootError = $state<string | null>(null);
  let token = $state('');
  let loginBusy = $state(false);
  let loginError = $state<string | null>(null);
  let loginNotice = $state<string | null>(null);
  let logoutBusy = $state(false);

  // phase === 'ready' 时启动 daemon 状态事件流；离开 ready（401 / 登出 / 启动失败）时停止。
  $effect(() => {
    if (phase !== 'ready') {
      return;
    }
    connectionStore.startEvents();
    return () => connectionStore.stopEvents();
  });

  function syncPageFromLocation() {
    page = pageFromHash();
  }

  function clearSessionState() {
    connectionStore.stopEvents();
    connectionStore.reset();
  }

  function handleUnauthorized() {
    if (phase === 'ready') {
      loginNotice = '会话已失效，请重新输入启动 token。';
    }
    clearSessionState();
    token = '';
    loginError = null;
    loginBusy = false;
    logoutBusy = false;
    phase = 'login';
  }

  async function checkSession() {
    phase = 'checking';
    bootError = null;
    loginError = null;
    try {
      await connectionStore.refresh();
      const system = connectionStore.system;
      if (system) {
        vault.applySystem(system);
      }
      phase = 'ready';
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        phase = 'login';
      } else {
        bootError = friendlyErrorMessage(error);
        phase = 'error';
      }
    }
  }

  async function submitLogin(event: SubmitEvent) {
    event.preventDefault();
    const trimmed = token.trim();
    if (loginBusy || !trimmed) {
      return;
    }
    loginBusy = true;
    loginError = null;
    loginNotice = null;
    let loggedIn = false;
    try {
      await login(trimmed);
      loggedIn = true;
      token = '';
      // 登录成功后重试启动时的 GET /api/v1/system 与 /connection。
      await connectionStore.refresh();
      const system = connectionStore.system;
      if (system) {
        vault.applySystem(system);
      }
      phase = 'ready';
    } catch (error) {
      if (!loggedIn) {
        loginError = friendlyErrorMessage(error);
      } else if (error instanceof ApiError && error.status === 401) {
        phase = 'login';
        loginError = '登录未生效，请重新输入 token。';
      } else {
        bootError = friendlyErrorMessage(error);
        phase = 'error';
      }
    } finally {
      loginBusy = false;
    }
  }

  async function handleLogout() {
    if (logoutBusy) {
      return;
    }
    logoutBusy = true;
    let notice: string | null = null;
    try {
      await logout();
      notice = '已退出登录。';
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) {
        notice =
          '未能通知 splitun-web 退出登录；已清除本地界面状态。若会话仍然有效，请刷新页面后重试。';
      }
    } finally {
      logoutBusy = false;
      clearSessionState();
      token = '';
      loginError = null;
      if (notice !== null) {
        loginNotice = notice;
      }
      phase = 'login';
    }
  }

  function connectionLabel(state: ConnectionState | null): string {
    return state === null ? '状态未知' : connectionStateLabel(state);
  }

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

  onMount(() => {
    setUnauthorizedHandler(handleUnauthorized);
    window.addEventListener('hashchange', syncPageFromLocation);
    window.addEventListener('popstate', syncPageFromLocation);
    syncPageFromLocation();
    void checkSession();
    return () => {
      setUnauthorizedHandler(null);
      window.removeEventListener('hashchange', syncPageFromLocation);
      window.removeEventListener('popstate', syncPageFromLocation);
      connectionStore.stopEvents();
    };
  });
</script>

{#if phase === 'checking'}
  <div class="screen-center" role="status" aria-live="polite">
    <div class="boot-card">
      <span class="brand-mark"><Icon name="shield" size={22} /></span>
      <span class="spinner" aria-hidden="true"></span>
      <span>正在检查会话…</span>
    </div>
  </div>
{:else if phase === 'login'}
  <div class="auth-screen">
    <div class="auth-card card">
      <div class="brand auth-brand">
        <span class="brand-mark"><Icon name="shield" size={22} /></span>
        <div class="brand-text">
          <span class="brand-name">SplitTun</span>
          <span class="brand-sub">本机管理界面</span>
        </div>
      </div>
      <h1 class="auth-title">输入启动 token</h1>
      <p class="auth-desc">
        启动 token 在 splitun-web 进程存续期间有效（重启服务后会重新生成）。systemd 部署可用
        <code>journalctl -u splitun-web -n 20</code> 查看启动日志中的 token，或直接打开日志里带
        <code>?token=</code> 的链接。token 只用于换取 HttpOnly 会话 cookie，不写入浏览器存储。
      </p>

      {#if loginNotice}
        <div class="banner banner-warning" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">{loginNotice}</span>
        </div>
      {/if}
      {#if loginError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{loginError}</span>
        </div>
      {/if}

      <form class="auth-form" onsubmit={submitLogin}>
        <label class="field" for="login-token">
          启动 token
          <input
            id="login-token"
            class="input"
            type="password"
            bind:value={token}
            placeholder="粘贴启动时打印的 token"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            disabled={loginBusy}
          />
        </label>
        <button
          class="btn btn-primary btn-block"
          type="submit"
          disabled={loginBusy || token.trim().length === 0}
        >
          {#if loginBusy}
            <span class="spinner spinner-sm"></span>
            验证中…
          {:else}
            登录
          {/if}
        </button>
      </form>
    </div>
  </div>
{:else if phase === 'error'}
  <div class="screen-center">
    <div class="card status-card">
      <span class="status-icon" aria-hidden="true"><Icon name="alert" size={24} /></span>
      <h1>无法加载系统状态</h1>
      <p class="status-message">{bootError}</p>
      <p class="muted small">请确认 splitun-web 正在运行，然后重试。</p>
      <button class="btn btn-primary" type="button" onclick={() => void checkSession()}>
        <Icon name="refresh" size={15} />
        重试
      </button>
    </div>
  </div>
{:else}
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-mark"><Icon name="shield" size={20} /></span>
        <div class="brand-text">
          <span class="brand-name">SplitTun</span>
          <span class="brand-sub">本机管理界面</span>
        </div>
      </div>

      <nav class="nav" aria-label="主导航">
        {#each NAV_ITEMS as item (item.id)}
          <a
            href={`#/${item.id}`}
            class="nav-item"
            class:active={page === item.id}
            aria-current={page === item.id ? 'page' : undefined}
          >
            <Icon name={item.icon} size={18} />
            <span>{item.label}</span>
          </a>
        {/each}
      </nav>

      <div class="sidebar-status" role="status" aria-live="polite">
        <span class="sidebar-status-label">连接状态</span>
        <span class="badge {stateBadgeClass(connectionStore.state)}">
          <span class="status-dot"></span>
          {connectionLabel(connectionStore.state)}
        </span>
      </div>

      <div class="sidebar-footer">
        {#if connectionStore.system}
          <span>SplitTun Web {connectionStore.system.web_version}</span>
          <span>daemon 协议 v{connectionStore.system.protocol_version}</span>
        {/if}
        <span>仅监听本机回环地址</span>
        <button
          type="button"
          class="btn btn-ghost btn-sm sidebar-logout"
          onclick={() => void handleLogout()}
          disabled={logoutBusy}
        >
          {#if logoutBusy}
            <span class="spinner spinner-sm"></span>
          {:else}
            <Icon name="power" size={14} />
          {/if}
          退出登录
        </button>
      </div>
    </aside>

    <main class="main">
      {#if page === 'overview'}
        <Overview />
      {:else if page === 'vpn'}
        <VpnProfiles />
      {:else if page === 'rules'}
        <Rules />
      {:else if page === 'apps'}
        <Apps />
      {:else if page === 'logs'}
        <Logs />
      {:else}
        <Settings />
      {/if}
    </main>
  </div>
{/if}

<style>
  .shell {
    display: grid;
    grid-template-columns: 248px minmax(0, 1fr);
    min-height: 100vh;
  }

  .sidebar {
    position: sticky;
    top: 0;
    height: 100vh;
    display: flex;
    flex-direction: column;
    gap: 24px;
    padding: 20px 14px 18px;
    background: var(--surface);
    border-right: 1px solid var(--border);
    overflow-y: auto;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 8px;
  }

  .brand-text {
    display: flex;
    flex-direction: column;
    line-height: 1.25;
  }

  .brand-name {
    font-size: 17px;
    font-weight: 700;
    letter-spacing: 0.01em;
  }

  .brand-sub {
    font-size: 11.5px;
    color: var(--text-muted);
  }

  .nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 9px 12px;
    border: 0;
    border-radius: 8px;
    background: transparent;
    color: var(--text-secondary);
    font: inherit;
    font-size: 14px;
    text-align: left;
    cursor: pointer;
    text-decoration: none;
    transition:
      background-color 0.15s ease,
      color 0.15s ease;
  }

  .nav-item:hover {
    background: var(--surface-2);
    color: var(--text);
  }

  .nav-item.active {
    background: var(--primary-soft);
    color: var(--primary);
    font-weight: 600;
  }

  .nav-item:focus-visible {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
  }

  .sidebar-status {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 0 10px;
  }

  .sidebar-status-label {
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .sidebar-footer {
    margin-top: auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 0 10px;
    font-size: 11.5px;
    line-height: 1.6;
    color: var(--text-muted);
  }

  .sidebar-logout {
    margin-top: 8px;
    align-self: flex-start;
  }

  .main {
    width: 100%;
    max-width: 1440px;
    margin: 0 auto;
    padding: 28px 32px 56px;
    min-width: 0;
  }

  .screen-center {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }

  .boot-card {
    display: flex;
    align-items: center;
    gap: 12px;
    color: var(--text-secondary);
    font-size: 14px;
  }

  .auth-screen {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background:
      radial-gradient(circle at 20% 15%, var(--auth-glow) 0, transparent 42%),
      var(--bg);
  }

  .auth-card {
    width: 100%;
    max-width: 440px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    padding: 28px;
    box-shadow: var(--shadow-lg);
  }

  .auth-brand {
    padding: 0;
    margin-bottom: 4px;
  }

  .auth-title {
    margin: 0;
    font-size: 21px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  .auth-desc {
    margin: 0;
    font-size: 13px;
    line-height: 1.65;
    color: var(--text-secondary);
  }

  .auth-desc code {
    padding: 1px 5px;
    border-radius: 5px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .auth-form {
    display: flex;
    flex-direction: column;
    gap: 14px;
    margin-top: 2px;
  }

  .status-card {
    width: 100%;
    max-width: 440px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    padding: 28px;
    text-align: center;
  }

  .status-card h1 {
    margin: 4px 0 0;
    font-size: 19px;
  }

  .status-icon {
    display: grid;
    place-items: center;
    width: 48px;
    height: 48px;
    border-radius: 50%;
    background: var(--danger-soft);
    color: var(--danger);
  }

  .status-message {
    margin: 0;
    font-size: 13.5px;
    line-height: 1.6;
    color: var(--text-secondary);
    overflow-wrap: anywhere;
  }

  .status-card .btn {
    margin-top: 8px;
  }

  @media (max-width: 900px) {
    .shell {
      grid-template-columns: minmax(0, 1fr);
    }

    .sidebar {
      position: sticky;
      top: 0;
      z-index: 30;
      height: auto;
      flex-direction: row;
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
      padding: 10px 12px;
      border-right: 0;
      border-bottom: 1px solid var(--border);
      overflow: visible;
    }

    .brand {
      padding: 0;
      flex-shrink: 0;
    }

    .brand-sub {
      display: none;
    }

    .nav {
      order: 3;
      flex: 1 0 100%;
      flex-direction: row;
      gap: 4px;
      max-width: 100%;
      overflow-x: auto;
    }

    .sidebar-status {
      order: 1;
      margin-left: auto;
      padding: 0;
    }

    .sidebar-status-label {
      display: none;
    }

    .nav-item {
      width: auto;
      padding: 7px 10px;
      white-space: nowrap;
      font-size: 13px;
    }

    .sidebar-footer {
      order: 2;
      display: flex;
      flex-direction: row;
      align-items: center;
      gap: 8px;
      margin-top: 0;
      padding: 0;
    }

    .sidebar-footer > span {
      display: none;
    }

    .sidebar-logout {
      margin-top: 0;
    }

    .main {
      padding: 20px 16px 40px;
    }
  }

  @media (max-width: 520px) {
    .brand-name {
      font-size: 15px;
    }

    .nav-item {
      gap: 6px;
      padding: 7px 8px;
    }

    .auth-card {
      padding: 22px;
    }
  }
</style>
