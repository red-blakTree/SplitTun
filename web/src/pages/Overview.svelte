<script lang="ts">
  import { onMount } from 'svelte';
  import {
    errorMessage,
    getConnection,
    getDns,
    getLogs,
    getProfiles,
    getRules,
    getSystem,
    type ConnectionInfo,
    type ConnectionState,
    type DnsStatus,
    type LogEntry,
    type Profile,
    type Rule,
    type SystemInfo,
  } from '../lib/api';
  import { connectionStateLabel, formatLogTime } from '../lib/format';
  import Icon from '../lib/Icon.svelte';

  type Section = 'system' | 'connection' | 'profiles' | 'rules' | 'dns' | 'logs';
  type SectionErrors = Record<Section, string | null>;

  function emptyErrors(): SectionErrors {
    return { system: null, connection: null, profiles: null, rules: null, dns: null, logs: null };
  }

  let system = $state<SystemInfo | null>(null);
  let connection = $state<ConnectionInfo | null>(null);
  let profileList = $state<Profile[]>([]);
  let ruleList = $state<Rule[]>([]);
  let dns = $state<DnsStatus | null>(null);
  let logEntries = $state<LogEntry[]>([]);

  let loaded = $state(false);
  let loading = $state(false);
  let refreshing = $state(false);
  let errors = $state<SectionErrors>(emptyErrors());

  const connState = $derived<ConnectionState | null>(connection?.state ?? system?.state ?? null);
  const activeProfile = $derived.by(() => {
    const profileId = connection?.profile_id;
    if (!profileId) {
      return null;
    }
    return profileList.find((item) => item.id === profileId) ?? null;
  });
  const recentLogs = $derived([...logEntries].reverse());
  const enabledRules = $derived(ruleList.filter((rule) => rule.enabled).length);
  const domainRules = $derived(ruleList.filter((rule) => rule.match.type === 'domain').length);
  const appRules = $derived(ruleList.filter((rule) => rule.match.type === 'app').length);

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

    const [systemResult, connectionResult, profilesResult, rulesResult, dnsResult, logsResult] =
      await Promise.allSettled([
        getSystem(),
        getConnection(),
        getProfiles(),
        getRules(),
        getDns(),
        getLogs(8),
      ]);

    if (systemResult.status === 'fulfilled') {
      system = systemResult.value;
    } else {
      errors.system = errorMessage(systemResult.reason);
    }
    if (connectionResult.status === 'fulfilled') {
      connection = connectionResult.value;
    } else {
      errors.connection = errorMessage(connectionResult.reason);
    }
    if (profilesResult.status === 'fulfilled') {
      profileList = profilesResult.value.profiles;
    } else {
      errors.profiles = errorMessage(profilesResult.reason);
    }
    if (rulesResult.status === 'fulfilled') {
      ruleList = rulesResult.value.rules;
    } else {
      errors.rules = errorMessage(rulesResult.reason);
    }
    if (dnsResult.status === 'fulfilled') {
      dns = dnsResult.value;
    } else {
      errors.dns = errorMessage(dnsResult.reason);
    }
    if (logsResult.status === 'fulfilled') {
      logEntries = logsResult.value.entries;
    } else {
      errors.logs = errorMessage(logsResult.reason);
    }

    loaded = true;
    loading = false;
    refreshing = false;
  }

  onMount(() => {
    void load();
  });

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

  function heroClass(current: ConnectionState | null): string {
    switch (current) {
      case 'connected':
        return 'connected';
      case 'connecting':
      case 'reconnecting':
        return 'busy';
      case 'disconnecting':
        return 'warn';
      default:
        return '';
    }
  }

  function levelClass(level: string): string {
    switch (level.toUpperCase()) {
      case 'ERROR':
        return 'badge-danger';
      case 'WARN':
        return 'badge-warning';
      case 'INFO':
        return 'badge-info';
      default:
        return 'badge-neutral';
    }
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">概览</h1>
      <p class="page-subtitle">
        连接状态、当前 profile、规则数量、DNS 接管与缓存摘要，以及最近日志。数据仅在打开本页或手动刷新时读取，不会空闲轮询。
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
      {#if errors.system && errors.connection}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">
            无法读取连接状态：{errors.system ?? errors.connection}
          </span>
          <button type="button" class="btn btn-sm btn-ghost" onclick={() => void load()}>重试</button>
        </div>
      {:else}
        <div class="hero-main">
          <span class="hero-icon {heroClass(connState)}" aria-hidden="true">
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
              <p class="hero-meta muted">没有活动连接。前往“VPN 配置”选择 profile 并连接。</p>
            {/if}
            {#if errors.system}
              <p class="hero-error">系统状态读取失败：{errors.system}</p>
            {:else if errors.connection}
              <p class="hero-error">连接详情读取失败：{errors.connection}</p>
            {:else if errors.profiles && connection?.profile_id}
              <p class="hero-error">profile 列表读取失败，无法显示名称：{errors.profiles}</p>
            {/if}
          </div>
        </div>
        {#if system}
          <div class="hero-side">
            <span class="badge {system.kill_switch ? 'badge-success' : 'badge-neutral'}">
              Kill switch {system.kill_switch ? '已开启' : '未开启'}
            </span>
            <span class="badge {connState === 'idle' ? 'badge-neutral' : 'badge-info'}">
              <span class="status-dot"></span>
              {connectionStateLabel(connState ?? 'idle')}
            </span>
          </div>
        {/if}
      {/if}
    </section>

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
          <div class="mini-empty">尚无规则，所有流量默认直连。</div>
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
              <span class="badge {levelClass(entry.level)}">{entry.level}</span>
              <span class="overview-log-target mono">{entry.target}</span>
              <span class="overview-log-message">{entry.message}</span>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
</div>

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
