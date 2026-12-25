<script lang="ts">
  import { onMount } from 'svelte';
  import {
    connectProfile,
    disconnect,
    getDns,
    getLogs,
    getProfiles,
    getRules,
    type ConnectionState,
    type DnsStatus,
    type LogEntry,
    type Profile,
    type Rule,
  } from '../lib/api';
  import { toast } from '../lib/toast.svelte';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import { connectionStore } from '../lib/connection.svelte';
  import { friendlyErrorMessage, isDisconnectCancellation } from '../lib/errors';
  import { connectionStateLabel, connectionToneClass, formatLogTime, logLevelBadgeClass } from '../lib/format';
  import { ConfirmController } from '../lib/confirm.svelte';
  import Icon from '../lib/Icon.svelte';

  /** 断开连接确认框控制器。 */
  const disconnectConfirm = new ConfirmController();

  type Section = 'profiles' | 'rules' | 'dns' | 'logs';
  type SectionErrors = Record<Section, string | null>;

  function emptyErrors(): SectionErrors {
    return { profiles: null, rules: null, dns: null, logs: null };
  }

  let profileList = $state<Profile[]>([]);
  let ruleList = $state<Rule[]>([]);
  let dns = $state<DnsStatus | null>(null);
  let logEntries = $state<LogEntry[]>([]);

  let loaded = $state(false);
  let loading = $state(false);
  let refreshing = $state(false);
  let errors = $state<SectionErrors>(emptyErrors());
  let connectionError = $state<string | null>(null);
  let connectProfileId = $state('');
  let connectPassword = $state('');
  let connectBusy = $state(false);
  let disconnectBusy = $state(false);

  const connection = $derived(connectionStore.connection);
  const connState = $derived<ConnectionState | null>(connectionStore.state);
  const killSwitch = $derived(connectionStore.killSwitch);
  const cleanupPending = $derived(connectionStore.cleanupPending);
  const cleanupErrors = $derived(connectionStore.cleanupErrors);
  const activeProfile = $derived.by(() => {
    const profileId = connectionStore.connection?.profile_id;
    if (!profileId) {
      return null;
    }
    return profileList.find((item) => item.id === profileId) ?? null;
  });
  const selectedProfile = $derived(
    profileList.find((item) => item.id === connectProfileId) ?? null,
  );
  const canUseSavedPassword = $derived(
    Boolean(selectedProfile?.remember_password && selectedProfile?.has_saved_password),
  );
  const isFirstRun = $derived(loaded && !errors.profiles && profileList.length === 0);
  const recentLogs = $derived([...logEntries].reverse());
  const enabledRules = $derived(ruleList.filter((rule) => rule.enabled).length);
  const domainRules = $derived(ruleList.filter((rule) => rule.match.type === 'domain').length);
  const appRules = $derived(
    ruleList.filter((rule) => rule.match.type === 'app' || rule.match.type === 'flatpak').length,
  );

  async function load() {
    if (loading || refreshing) {
      return;
    }
    if (loaded) {
      refreshing = true;
    } else {
      loading = true;
    }
    errors = emptyErrors();
    connectionError = null;

    const [connectionResult, profilesResult, rulesResult, dnsResult, logsResult] =
      await Promise.allSettled([
        connectionStore.refresh(),
        getProfiles(),
        getRules(),
        getDns(),
        getLogs(8),
      ]);

    if (connectionResult.status === 'rejected') {
      connectionError = friendlyErrorMessage(connectionResult.reason);
    }
    if (profilesResult.status === 'fulfilled') {
      profileList = profilesResult.value.profiles;
      const activeId = connectionStore.connection?.profile_id;
      if (!profileList.some((profile) => profile.id === connectProfileId)) {
        connectProfileId =
          activeId && profileList.some((profile) => profile.id === activeId)
            ? activeId
            : (profileList[0]?.id ?? '');
      }
    } else {
      errors.profiles = friendlyErrorMessage(profilesResult.reason);
    }
    if (rulesResult.status === 'fulfilled') {
      ruleList = rulesResult.value.rules;
    } else {
      errors.rules = friendlyErrorMessage(rulesResult.reason);
    }
    if (dnsResult.status === 'fulfilled') {
      dns = dnsResult.value;
    } else {
      errors.dns = friendlyErrorMessage(dnsResult.reason);
    }
    if (logsResult.status === 'fulfilled') {
      logEntries = logsResult.value.entries;
    } else {
      errors.logs = friendlyErrorMessage(logsResult.reason);
    }

    loaded = true;
    loading = false;
    refreshing = false;
  }

  onMount(() => {
    void load();
  });

  async function submitConnect(event: SubmitEvent) {
    event.preventDefault();
    if (connectBusy || disconnectBusy || !selectedProfile || connState !== 'idle') {
      return;
    }
    const password = connectPassword;
    if (!password && !canUseSavedPassword) {
      toast.error('请输入该 profile 的 VPN 密码，或先在 VPN 配置页保存密码。');
      return;
    }
    connectBusy = true;
    const profileName = selectedProfile.name;
    let settled = false;
    try {
      await connectProfile(selectedProfile.id, password || undefined);
      toast.success(`已连接：${profileName}`);
      connectPassword = '';
      settled = true;
    } catch (err) {
      if (isDisconnectCancellation(err)) {
        toast.info('连接已取消。');
        settled = true;
      } else {
        toast.error(friendlyErrorMessage(err));
      }
    } finally {
      connectBusy = false;
      if (settled) {
        // 连接/取消成功后刷新完整摘要（含连接状态、规则、DNS 与日志）。
        await load();
      } else {
        try {
          await connectionStore.refresh();
        } catch (err) {
          connectionError = friendlyErrorMessage(err);
        }
      }
    }
  }

  /** 弹出断开确认框；确认后执行 doDisconnect。 */
  function requestDisconnect() {
    if (
      disconnectBusy ||
      connState === null ||
      connState === 'idle' ||
      connState === 'disconnecting'
    ) {
      return;
    }
    const profileName = activeProfile?.name ?? connection?.profile_id ?? '当前 profile';
    disconnectConfirm.confirm(
      {
        title: '断开连接',
        message: `确定断开与“${profileName}”的 VPN 连接吗？断开期间未命中直连规则的流量会短暂中断。`,
        confirmLabel: '断开连接',
      },
      async () => {
        await doDisconnect();
      },
    );
  }

  async function doDisconnect() {
    disconnectBusy = true;
    let settled = false;
    try {
      await disconnect();
      toast.success('已断开连接。');
      settled = true;
    } finally {
      disconnectBusy = false;
      if (settled) {
        // 断开成功后刷新完整摘要（含连接状态、规则、DNS 与日志）。
        await load();
      } else {
        try {
          await connectionStore.refresh();
        } catch (err) {
          connectionError = friendlyErrorMessage(err);
        }
      }
    }
  }

  function heroTitle(current: ConnectionState | null): string {
    switch (current) {
      case 'connected':
        return 'VPN 已连接';
      case 'connecting':
        return '正在连接 VPN…';
      case 'reconnecting':
        return '正在重连 VPN…';
      case 'disconnecting':
        return '正在断开 VPN…';
      case 'idle':
        return '当前未连接';
      default:
        return '连接状态未知';
    }
  }

</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">概览</h1>
      <p class="page-subtitle">
        连接状态、Kill switch 与清理状态通过 /api/v1/events 事件流实时更新；profile、规则、DNS 与日志摘要只在打开本页、手动刷新或连接/断开连接完成后读取，不会空闲轮询。
      </p>
    </div>
    <div class="page-actions">
      <button class="btn" type="button" onclick={() => void load()} disabled={loading || refreshing}>
        {#if loading || refreshing}
          <span class="spinner spinner-sm"></span>
        {:else}
          <Icon name="refresh" size={15} />
        {/if}
        刷新
      </button>
    </div>
  </header>

  {#if !loaded}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载概览…
      </div>
    </div>
  {:else}
    <section class="card hero-card" aria-labelledby="connection-hero-title">
      {#if connectionError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">无法读取连接状态：{connectionError}</span>
          <button type="button" class="btn btn-sm btn-ghost" onclick={() => void load()}>重试</button>
        </div>
      {:else if connState === null}
        <div class="unknown-state">
          <span class="unknown-icon" aria-hidden="true">
            <Icon name="alert" size={20} />
          </span>
          <div class="unknown-copy">
            <h2 class="hero-title">连接状态未知</h2>
            <p class="hero-meta muted">暂时无法读取 daemon 的连接状态，重试后会重新加载连接与各项摘要。</p>
          </div>
          <button
            class="btn btn-sm"
            type="button"
            onclick={() => void load()}
            disabled={loading || refreshing}
          >
            {#if loading || refreshing}
              <span class="spinner spinner-sm"></span>
            {:else}
              <Icon name="refresh" size={14} />
            {/if}
            重试
          </button>
        </div>
      {:else}
        <div class="hero-main">
          <span class="hero-icon {connectionToneClass(connState)}" aria-hidden="true">
            <Icon name="power" size={24} />
          </span>
          <div class="hero-copy">
            <h2 class="hero-title" id="connection-hero-title">{heroTitle(connState)}</h2>
            {#if activeProfile}
              <p class="hero-profile">
                当前 profile：<strong>{activeProfile.name}</strong>
                <span class="mono muted">({activeProfile.id})</span>
              </p>
            {:else if connection?.profile_id}
              <p class="hero-profile">
                当前 profile：<strong class="mono">{connection.profile_id}</strong>
              </p>
            {/if}
            {#if connection?.server_url ?? activeProfile?.server_url}
              <p class="hero-meta mono break-all">
                {connection?.server_url ?? activeProfile?.server_url}
                {#if connection?.username ?? activeProfile?.username}
                  <span class="muted"> · {connection?.username ?? activeProfile?.username}</span>
                {/if}
              </p>
            {:else if connState === 'idle'}
              <p class="hero-meta muted">没有活动连接。选择下方 profile 即可启动连接。</p>
            {/if}
            {#if connState === 'idle'}
              {#if profileList.length === 0}
                <div class="hero-cta">
                  <a class="btn btn-primary btn-sm" href="#/vpn">创建 VPN 配置</a>
                  <a class="btn btn-sm" href="#/rules">配置分流规则</a>
                </div>
              {:else}
                <form class="overview-connect" onsubmit={submitConnect}>
                  <label class="overview-connect-field">
                    <span class="overview-connect-label">Profile</span>
                    <select
                      class="input"
                      bind:value={connectProfileId}
                      aria-label="选择 VPN profile"
                      disabled={connectBusy}
                      onchange={() => {
                        connectPassword = '';
                      }}
                    >
                      {#each profileList as profile (profile.id)}
                        <option value={profile.id}>{profile.name} ({profile.id})</option>
                      {/each}
                    </select>
                  </label>
                  <label class="overview-connect-field">
                    <span class="overview-connect-label">VPN 密码</span>
                    <input
                      class="input"
                      type="password"
                      bind:value={connectPassword}
                      placeholder={canUseSavedPassword
                        ? '留空使用已保存的密码'
                        : '输入本次连接密码'}
                      autocomplete="off"
                      disabled={connectBusy}
                    />
                  </label>
                  <button
                    class="btn btn-primary btn-sm"
                    type="submit"
                    disabled={connectBusy || disconnectBusy || !selectedProfile}
                  >
                    {#if connectBusy}
                      <span class="spinner spinner-sm"></span>
                      连接中…
                    {:else}
                      <Icon name="power" size={14} />
                      连接
                    {/if}
                  </button>
                </form>
                <p class="muted small overview-connect-hint">
                  {#if canUseSavedPassword}
                    该 profile 已保存密码，留空即可使用；输入密码则仅本次使用。
                  {:else}
                    该 profile 未保存密码，请输入本次连接密码。
                  {/if}
                </p>
                <div class="hero-cta">
                  <a class="btn btn-sm" href="#/vpn">管理 VPN 配置</a>
                  <a class="btn btn-sm" href="#/rules">配置分流规则</a>
                </div>
              {/if}
            {:else if connState !== null}
              <div class="hero-cta">
                <button
                  class="btn btn-danger btn-sm"
                  type="button"
                  onclick={() => requestDisconnect()}
                  disabled={disconnectBusy || connState === 'disconnecting'}
                >
                  {#if disconnectBusy}
                    <span class="spinner spinner-sm"></span>
                    处理中…
                  {:else}
                    <Icon name="power" size={14} />
                    {connState === 'connecting' ? '取消连接' : '断开连接'}
                  {/if}
                </button>
              </div>
            {/if}
            {#if errors.profiles && connection?.profile_id}
              <p class="hero-error">profile 列表读取失败，无法显示名称：{errors.profiles}</p>
            {/if}
            {#if cleanupPending}
              <p class="hero-error">清理挂起：上一次断开或规则变更的清理尚未完成，daemon 会自动重试。</p>
            {/if}
            {#if cleanupErrors.length > 0}
              <p class="hero-error">
                最近清理错误：{cleanupErrors[0]}
                {#if cleanupErrors.length > 1}（共 {cleanupErrors.length} 条，详见设置）{/if}
              </p>
            {/if}
          </div>
        </div>
        <div class="hero-side">
          <span class="badge {killSwitch ? 'badge-success' : 'badge-neutral'}">
            Kill switch {killSwitch ? '已开启' : '未开启'}
          </span>
          <span class="badge {connState === null || connState === 'idle' ? 'badge-neutral' : 'badge-info'}">
            <span class="status-dot"></span>
            {connState === null ? '状态未知' : connectionStateLabel(connState)}
          </span>
          <span class="badge {cleanupPending ? 'badge-warning' : 'badge-neutral'}">
            {cleanupPending ? '清理挂起' : '无清理挂起'}
          </span>
        </div>
      {/if}
    </section>

    {#if isFirstRun}
      <section class="card first-run" aria-labelledby="first-run-title">
        <div class="card-header">
          <div>
            <h2 class="card-title" id="first-run-title">首次使用清单</h2>
            <p class="card-subtitle">按顺序完成以下步骤即可开始分流；创建第一个 VPN 配置后此清单会自动消失。</p>
          </div>
        </div>
        <ol class="first-run-steps">
          <li>
            <span class="step-index" aria-hidden="true">1</span>
            <div class="step-copy">
              <strong>使用 SplitTun 密码登录</strong>
              <span class="muted small">
                SplitTun 密码用于登录并加密保存服务器地址、用户名、VPN 密码与服务器列表；密钥只在 splitun-web 内存中保留，5 分钟无操作后清零。
              </span>
            </div>
            <a class="btn btn-sm" href="#/settings">前往设置</a>
          </li>
          <li>
            <span class="step-index" aria-hidden="true">2</span>
            <div class="step-copy">
              <strong>创建 VPN 配置（profile）</strong>
              <span class="muted small">填写服务器地址、用户名，并决定是否开启“记住密码”。</span>
            </div>
            <a class="btn btn-sm" href="#/vpn">前往 VPN 配置</a>
          </li>
          <li>
            <span class="step-index" aria-hidden="true">3</span>
            <div class="step-copy">
              <strong>添加分流规则</strong>
              <span class="muted small">按域名、应用或 Flatpak 指定走 VPN 或直连；未命中时默认直连。</span>
            </div>
            <a class="btn btn-sm" href="#/rules">前往分流规则</a>
          </li>
          <li>
            <span class="step-index" aria-hidden="true">4</span>
            <div class="step-copy">
              <strong>连接 VPN</strong>
              <span class="muted small">在概览或 VPN 配置页选择 profile 并输入密码连接；连接状态会实时更新。</span>
            </div>
            <a class="btn btn-primary btn-sm" href="#/vpn">去连接</a>
          </li>
        </ol>
      </section>
    {/if}

    <div class="summary-grid">
      <section class="card" aria-labelledby="rules-summary-title">
        <div class="card-header">
          <div>
            <h2 class="card-title" id="rules-summary-title">分流规则</h2>
            <p class="card-subtitle">按 priority 升序匹配，未命中时默认直连</p>
          </div>
          {#if !errors.rules}
            <span class="badge badge-neutral">{ruleList.length} 条</span>
          {/if}
        </div>
        {#if errors.rules}
          <div class="banner banner-error" role="alert">
            <span class="banner-icon"><Icon name="alert" size={16} /></span>
            <span class="banner-text">读取规则失败：{errors.rules}</span>
          </div>
        {:else if ruleList.length === 0}
          <div class="mini-empty">
            尚无规则，所有流量默认直连。
            <a class="btn btn-sm" href="#/rules">添加规则</a>
          </div>
        {:else}
          <div class="metric-row">
            <span class="metric-value">{ruleList.length}</span>
            <span class="metric-label">条规则</span>
          </div>
          <dl class="metric-breakdown">
            <div><dt>启用</dt><dd>{enabledRules}</dd></div>
            <div><dt>禁用</dt><dd>{ruleList.length - enabledRules}</dd></div>
            <div><dt>域名</dt><dd>{domainRules}</dd></div>
            <div><dt>应用</dt><dd>{appRules}</dd></div>
          </dl>
        {/if}
      </section>

      <section class="card" aria-labelledby="dns-summary-title">
        <div class="card-header">
          <div>
            <h2 class="card-title" id="dns-summary-title">DNS 分流</h2>
            <p class="card-subtitle">本地 DNS 接管与缓存摘要</p>
          </div>
          {#if dns && !errors.dns}
            <span class="badge {dns.taken_over ? 'badge-success' : 'badge-neutral'}">
              {dns.taken_over ? '已接管' : '未接管'}
            </span>
          {/if}
        </div>
        {#if errors.dns}
          <div class="banner banner-error" role="alert">
            <span class="banner-icon"><Icon name="alert" size={16} /></span>
            <span class="banner-text">读取 DNS 状态失败：{errors.dns}</span>
          </div>
        {:else if dns}
          <div class="dns-status">
            <span class="muted small">
              监听地址：<span class="mono">{dns.listen_addr ?? '未监听'}</span>
            </span>
            <span class="muted small">缓存 {dns.entries.length} 条</span>
          </div>
          {#if !dns.taken_over}
            <div class="banner banner-warning">
              <span class="banner-icon"><Icon name="info" size={16} /></span>
              <span class="banner-text">DNS 尚未接管，按域名的分流可能不会生效。</span>
            </div>
          {/if}
          {#if dns.direct_dns.length > 0 || dns.vpn_dns.length > 0}
            <p class="dns-servers muted small">
              {#if dns.direct_dns.length > 0}
                直连 DNS：<span class="mono">{dns.direct_dns.join(', ')}</span>
              {/if}
              {#if dns.vpn_dns.length > 0}
                <span class="dns-server-sep"> · </span>
                走 VPN 的 DNS：<span class="mono">{dns.vpn_dns.join(', ')}</span>
              {/if}
            </p>
          {/if}
          {#if dns.entries.length === 0}
            <div class="mini-empty">DNS 缓存为空。</div>
          {:else}
            <ul class="dns-list">
              {#each dns.entries.slice(0, 4) as entry, index (index)}
                <li>
                  <div class="dns-line">
                    <span class="mono dns-domain break-all">{entry.domain}</span>
                    <span class="badge {entry.action === 'vpn' ? 'badge-info' : 'badge-neutral'}">
                      {entry.action === 'vpn' ? 'VPN' : '直连'}
                    </span>
                  </div>
                  <div class="dns-sub muted small">
                    <span>{entry.addresses.length} 个地址</span>
                    {#if entry.expires_in_seconds !== null}
                      <span> · 剩余 {entry.expires_in_seconds}s</span>
                    {/if}
                    {#if entry.addresses.length > 0}
                      <span class="dns-addr mono" title={entry.addresses.join(', ')}>
                        · {entry.addresses.join(', ')}
                      </span>
                    {/if}
                  </div>
                </li>
              {/each}
            </ul>
            {#if dns.entries.length > 4}
              <p class="muted small">…另有 {dns.entries.length - 4} 条缓存未显示。</p>
            {/if}
          {/if}
        {/if}
      </section>
    </div>

    <section class="card" aria-labelledby="recent-logs-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="recent-logs-title">最近日志</h2>
          <p class="card-subtitle">最近 8 条 daemon 日志（最旧在前，最新显示在最上方）</p>
        </div>
      </div>
      {#if errors.logs}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">读取日志失败：{errors.logs}</span>
        </div>
      {:else if recentLogs.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="terminal" size={20} /></span>
          <span class="empty-title">暂无日志</span>
          <span class="empty-text">daemon 产生日志后会在这里显示。</span>
        </div>
      {:else}
        <ul class="overview-logs">
          {#each recentLogs as entry (entry.seq)}
            <li>
              <span class="overview-log-time mono">{formatLogTime(entry.timestamp_ms)}</span>
              <span class="badge {logLevelBadgeClass(entry.level)}">{entry.level}</span>
              <span class="overview-log-target mono">{entry.target}</span>
              <span class="overview-log-message">{entry.message}</span>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
</div>

{#if disconnectConfirm.open}
  <ConfirmDialog
    title={disconnectConfirm.title}
    message={disconnectConfirm.message}
    confirmLabel={disconnectConfirm.confirmLabel}
    busy={disconnectConfirm.busy}
    error={disconnectConfirm.error}
    onconfirm={() => void disconnectConfirm.accept()}
    oncancel={() => disconnectConfirm.cancel()}
  />
{/if}

<style>
  .hero-card {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px 24px;
    flex-wrap: wrap;
    padding: 22px 24px;
  }

  .hero-main {
    display: flex;
    align-items: center;
    gap: 16px;
    min-width: 0;
  }

  .hero-icon {
    display: grid;
    place-items: center;
    width: 52px;
    height: 52px;
    flex-shrink: 0;
    border: 1px solid var(--border);
    border-radius: 14px;
    background: var(--surface-2);
    color: var(--text-muted);
  }

  .hero-icon.connected {
    border-color: var(--success-border);
    background: var(--success-soft);
    color: var(--success);
  }

  .hero-icon.busy {
    border-color: var(--info-border);
    background: var(--info-soft);
    color: var(--info);
  }

  .hero-icon.warn {
    border-color: var(--warning-border);
    background: var(--warning-soft);
    color: var(--warning);
  }

  .unknown-state {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    flex: 1;
    min-width: 0;
  }

  .unknown-icon {
    display: grid;
    place-items: center;
    width: 52px;
    height: 52px;
    flex-shrink: 0;
    border: 1px solid var(--border);
    border-radius: 14px;
    background: var(--surface-2);
    color: var(--text-muted);
  }

  .unknown-copy {
    flex: 1 1 240px;
    min-width: 0;
  }

  .hero-copy {
    min-width: 0;
  }

  .hero-title {
    font-size: 19px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  .hero-profile {
    margin-top: 5px;
    color: var(--text-secondary);
    font-size: 13.5px;
    overflow-wrap: anywhere;
  }

  .hero-profile strong {
    color: var(--text);
    font-weight: 600;
  }

  .hero-meta {
    margin-top: 3px;
    color: var(--text-secondary);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }

  .hero-error {
    margin-top: 6px;
    color: var(--danger);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }

  .hero-side {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .hero-cta {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 10px;
  }

  .overview-connect {
    display: flex;
    align-items: flex-end;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 10px;
  }

  .overview-connect-field {
    display: flex;
    flex-direction: column;
    gap: 3px;
    flex: 1 1 180px;
    min-width: 0;
  }

  .overview-connect-label {
    color: var(--text-muted);
    font-size: 11.5px;
    font-weight: 550;
  }

  .overview-connect-field .input {
    min-height: 34px;
    padding: 6px 10px;
    font-size: 13px;
  }

  .overview-connect-hint {
    margin-top: 6px;
    line-height: 1.5;
  }

  .first-run-steps {
    display: flex;
    flex-direction: column;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .first-run-steps li {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
  }

  .first-run-steps li:last-child {
    border-bottom: 0;
    padding-bottom: 0;
  }

  .step-index {
    display: inline-grid;
    place-items: center;
    width: 24px;
    height: 24px;
    flex-shrink: 0;
    border-radius: 50%;
    background: var(--primary-soft);
    color: var(--primary);
    font-size: 12px;
    font-weight: 700;
  }

  .step-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    flex: 1 1 220px;
    min-width: 0;
  }

  .step-copy strong {
    font-size: 13.5px;
  }

  .step-copy .small {
    line-height: 1.55;
  }

  .summary-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 20px;
  }

  .metric-row {
    display: flex;
    align-items: baseline;
    gap: 6px;
  }

  .metric-value {
    font-size: 34px;
    font-weight: 700;
    line-height: 1.1;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.02em;
  }

  .metric-label {
    color: var(--text-muted);
    font-size: 13px;
  }

  .metric-breakdown {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
    margin: 14px 0 0;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }

  .metric-breakdown div {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .metric-breakdown dt {
    color: var(--text-muted);
    font-size: 11.5px;
  }

  .metric-breakdown dd {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }

  .mini-empty {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 14px 0 6px;
    color: var(--text-muted);
    font-size: 13px;
  }

  .dns-status {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }

  .dns-servers {
    margin-bottom: 8px;
    line-height: 1.6;
  }

  .dns-list {
    display: flex;
    flex-direction: column;
    gap: 0;
    margin: 6px 0 0;
    padding: 0;
    list-style: none;
    border-top: 1px solid var(--border);
  }

  .dns-list li {
    padding: 9px 0;
    border-bottom: 1px solid var(--border);
  }

  .dns-list li:last-child {
    border-bottom: 0;
    padding-bottom: 0;
  }

  .dns-line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .dns-domain {
    font-size: 12.5px;
    min-width: 0;
  }

  .dns-sub {
    margin-top: 3px;
    line-height: 1.5;
    min-width: 0;
  }

  .dns-addr {
    display: inline-block;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    vertical-align: bottom;
  }

  .overview-logs {
    display: flex;
    flex-direction: column;
    gap: 0;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .overview-logs li {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 8px 0;
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
    font-size: 12.5px;
  }

  .overview-logs li:last-child {
    border-bottom: 0;
    padding-bottom: 0;
  }

  .overview-log-time {
    color: var(--text-muted);
    font-size: 11.5px;
    white-space: nowrap;
  }

  .overview-log-target {
    color: var(--text-secondary);
    font-size: 11.5px;
    white-space: nowrap;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .overview-log-message {
    flex: 1 1 240px;
    min-width: 0;
    color: var(--text);
    overflow-wrap: anywhere;
  }

  @media (max-width: 900px) {
    .summary-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 560px) {
    .hero-card {
      padding: 18px;
    }

    .hero-main {
      align-items: flex-start;
    }

    .hero-icon {
      width: 44px;
      height: 44px;
    }

    .metric-breakdown {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
