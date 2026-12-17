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
    errorMessage,
    getSystem,
    login,
    setUnauthorizedHandler,
    type SystemInfo,
  } from './lib/api';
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

  let phase = $state<Phase>('checking');
  let page = $state<PageId>('overview');
  let system = $state<SystemInfo | null>(null);
  let bootError = $state<string | null>(null);
  let token = $state('');
  let loginBusy = $state(false);
  let loginError = $state<string | null>(null);
  let loginNotice = $state<string | null>(null);

  function handleUnauthorized() {
    if (phase === 'ready') {
      loginNotice = '会话已失效，请重新输入启动 token。';
    }
    token = '';
    loginError = null;
    loginBusy = false;
    phase = 'login';
  }

  async function checkSession() {
    phase = 'checking';
    bootError = null;
    loginError = null;
    try {
      system = await getSystem();
      vault.applySystem(system);
      phase = 'ready';
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        phase = 'login';
      } else {
        bootError = errorMessage(error);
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
      // 登录成功后重试启动时的 GET /api/v1/system。
      system = await getSystem();
      vault.applySystem(system);
      phase = 'ready';
    } catch (error) {
      if (!loggedIn) {
        loginError = errorMessage(error);
      } else if (error instanceof ApiError && error.status === 401) {
        phase = 'login';
        loginError = '登录未生效，请重新输入 token。';
      } else {
        bootError = errorMessage(error);
        phase = 'error';
      }
    } finally {
      loginBusy = false;
    }
  }

  onMount(() => {
    setUnauthorizedHandler(handleUnauthorized);
    void checkSession();
    return () => {
      setUnauthorizedHandler(null);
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
        splitun-web 启动时会把一次性 token 打印到 stderr，也可以直接打开带
        <code>?token=</code> 的链接。token 只用于调用登录接口换取 HttpOnly 会话 cookie，不写入浏览器存储。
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
          <button
            type="button"
            class="nav-item"
            class:active={page === item.id}
            aria-current={page === item.id ? 'page' : undefined}
            onclick={() => (page = item.id)}
          >
            <Icon name={item.icon} size={18} />
            <span>{item.label}</span>
          </button>
        {/each}
      </nav>

      <div class="sidebar-footer">
        {#if system}
          <span>SplitTun Web {system.web_version}</span>
          <span>daemon 协议 v{system.protocol_version}</span>
        {/if}
        <span>仅监听本机回环地址</span>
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
      align-items: center;
      gap: 12px;
      padding: 10px 12px;
      border-right: 0;
      border-bottom: 1px solid var(--border);
      overflow-x: auto;
    }

    .brand {
      padding: 0;
      flex-shrink: 0;
    }

    .brand-sub {
      display: none;
    }

    .nav {
      flex-direction: row;
      gap: 4px;
    }

    .nav-item {
      width: auto;
      padding: 7px 10px;
      white-space: nowrap;
      font-size: 13px;
    }

    .sidebar-footer {
      display: none;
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
