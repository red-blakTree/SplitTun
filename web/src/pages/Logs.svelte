<script lang="ts">
  import { onMount } from 'svelte';
  import { HISTORY_LIMIT_OPTIONS, MAX_ENTRIES, logsStore } from '../lib/logs.svelte';
  import { connectionStore } from '../lib/connection.svelte';
  import { formatDateTime, formatLogTime, logLevelBadgeClass } from '../lib/format';
  import Icon from '../lib/Icon.svelte';

  // 日志状态全部提升到共享 store；页面只保留 UI 绑定与视口交互。
  const s = logsStore;

  const LEVEL_OPTIONS = ['ERROR', 'WARN', 'INFO', 'DEBUG', 'TRACE'];

  let logViewport = $state<HTMLDivElement>();

  // 行样式是页面级展示细节，保留在页面内；徽章配色用共享 logLevelBadgeClass。
  function levelRowClass(level: string): string {
    switch (level.toUpperCase()) {
      case 'ERROR':
        return 'level-error';
      case 'WARN':
        return 'level-warn';
      case 'INFO':
        return 'level-info';
      default:
        return 'level-debug';
    }
  }

  function handleScroll() {
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    const atBottom =
      viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 32;
    s.autoScroll = atBottom;
    if (atBottom && s.newLogCount > 0) {
      s.newLogCount = 0;
    }
  }

  function scrollToBottom() {
    s.autoScroll = true;
    s.newLogCount = 0;
    const viewport = logViewport;
    if (viewport) {
      viewport.scrollTop = viewport.scrollHeight;
    }
  }

  // 停留在底部时自动跟随最新日志。
  $effect(() => {
    const list = s.displayed;
    if (list.length === 0 || !s.autoScroll) {
      return;
    }
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    viewport.scrollTop = viewport.scrollHeight;
  });

  onMount(() => {
    s.setPageActive(true);
    return () => {
      // 离开页面（或登出导致页面卸载）时停止实时流，但保留日志与过滤状态。
      s.setPageActive(false);
    };
  });
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">日志</h1>
      <p class="page-subtitle">
        先按所选条数读取历史（<code>GET /api/v1/logs?limit=N</code>），再连接
        <code>/api/v1/logs</code> WebSocket 实时追加。实时流只在 daemon 活跃（连接 / 断开 / 清理）时保持；daemon 空闲时会退出，
        本页不轮询，变为活跃后自动连接并按退避重连。离开本页会停止实时流，但保留已加载的日志与过滤状态。
      </p>
    </div>
  </header>

  {#if !s.loadedOnce}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载历史日志…
      </div>
    </div>
  {:else}
    <section class="card logs-card" aria-label="日志查看器">
      {#if s.historyError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">无法加载历史日志：{s.historyError}</span>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void s.refreshLogs()}
            disabled={s.historyLoading}
          >
            {#if s.historyLoading}
              <span class="spinner spinner-sm"></span>
            {/if}
            刷新/重连
          </button>
        </div>
      {:else if !s.daemonActive && !s.historyLoading}
        <div class="banner banner-info" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">
            {connectionStore.state === null
              ? '当前无法读取 daemon 连接状态，实时日志流暂未开启。刷新页面或确认 SplitTun daemon 正在运行后重试。'
              : '当前没有活动的 VPN 连接，daemon 空闲时可能退出，因此未保持实时日志 WebSocket。连接 VPN 或 daemon 有活动任务后会自动开启实时流；也可以点击“刷新/重连”重新读取历史日志。'}
          </span>
        </div>
      {/if}

      {#if s.daemonActive && s.wsState === 'closed' && s.reconnectCount > 0 && !s.historyLoading}
        <div class="banner banner-warning" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">
            实时日志连接已断开{s.wsError ? `（${s.wsError}）` : ''}，正在自动重连（第 {s.reconnectCount} 次）…
            离开本页或 daemon 变为空闲后会停止重试。
          </span>
          <button type="button" class="btn btn-sm" onclick={() => s.retryNow()} disabled={s.historyLoading}>
            立即重连
          </button>
        </div>
      {/if}

      <div class="logs-status">
        {#if s.historyLoading}
          <span class="badge badge-info">
            <span class="spinner spinner-sm"></span>
            刷新中…
          </span>
        {:else if s.wsState === 'open'}
          <span class="badge badge-success">
            <span class="status-dot"></span>
            实时连接
          </span>
        {:else if s.wsState === 'connecting'}
          <span class="badge badge-info">
            <span class="spinner spinner-sm"></span>
            {s.reconnectCount > 0 ? `正在重连实时日志（第 ${s.reconnectCount} 次）…` : '正在连接实时日志…'}
          </span>
        {:else if !s.daemonActive}
          <span class="badge badge-neutral">
            <span class="status-dot"></span>
            {connectionStore.state === null ? 'daemon 状态未知' : 'daemon 空闲 · 实时流未开启'}
          </span>
        {:else if s.reconnectCount > 0}
          <span class="badge badge-warning">
            <span class="spinner spinner-sm"></span>
            实时连接中断，等待重连（第 {s.reconnectCount} 次）
          </span>
        {:else}
          <span class="badge badge-neutral">
            <span class="status-dot"></span>
            实时连接未建立
          </span>
        {/if}
        {#if s.paused}
          <span class="badge badge-warning">已暂停 · 缓冲 {s.buffered.length} 条</span>
        {/if}
        {#if s.invalidFrames > 0}
          <span class="badge badge-warning">已忽略 {s.invalidFrames} 个无法解析的日志帧</span>
        {/if}
        <span class="toolbar-count">
          显示 {s.displayed.length} / 已加载 {s.entries.length} 条（最多保留 {MAX_ENTRIES} 条）
        </span>
      </div>

      <div class="toolbar logs-toolbar">
        <div class="toolbar-filters">
          <label class="search-field">
            级别
            <select class="select" bind:value={s.levelFilter} aria-label="按日志级别过滤">
              <option value="ALL">全部级别</option>
              {#each LEVEL_OPTIONS as level (level)}
                <option value={level}>{level}</option>
              {/each}
            </select>
          </label>
          <label class="search-field">
            搜索
            <input
              class="input search-input"
              type="search"
              bind:value={s.keyword}
              placeholder="消息 / target / 级别"
              aria-label="按关键字搜索日志"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <label class="search-field">
            条数
            <select
              class="select"
              value={s.historyLimit}
              onchange={(e) => s.changeHistoryLimit(Number(e.currentTarget.value))}
              aria-label="历史日志拉取条数"
            >
              {#each HISTORY_LIMIT_OPTIONS as limit (limit)}
                <option value={limit}>{limit} 条</option>
              {/each}
            </select>
          </label>
        </div>
        <div class="toolbar-actions">
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void s.refreshLogs()}
            disabled={s.historyLoading}
            title="重新读取历史日志并重建实时连接"
          >
            {#if s.historyLoading}
              <span class="spinner spinner-sm"></span>
            {:else}
              <Icon name="refresh" size={14} />
            {/if}
            刷新/重连
          </button>
          <button type="button" class="btn btn-sm" onclick={() => s.togglePause()}>
            <Icon name={s.paused ? 'play' : 'pause'} size={14} />
            {s.paused ? '继续' : '暂停'}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            aria-pressed={s.autoWrap}
            title="切换日志消息是否自动换行"
            onclick={() => (s.autoWrap = !s.autoWrap)}
          >
            {s.autoWrap ? '自动换行：开' : '自动换行：关'}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void s.copyDisplayed()}
            disabled={s.displayed.length === 0}
            title="复制当前筛选后显示的日志"
          >
            复制
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => s.exportDisplayed()}
            disabled={s.displayed.length === 0}
            title="导出当前筛选后显示的日志为 .log 文件"
          >
            导出
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => s.clearLocal()}
            disabled={s.entries.length === 0 && s.buffered.length === 0}
          >
            <Icon name="trash" size={14} />
            清空显示
          </button>
        </div>
      </div>

      {#if s.paused}
        <div class="banner banner-info">
          <span class="banner-icon"><Icon name="pause" size={16} /></span>
          <span class="banner-text">
            已暂停追加：期间收到的 {s.buffered.length} 条日志会暂存在本地，点击“继续”后按顺序追加显示。
          </span>
        </div>
      {/if}

      {#if s.newLogCount > 0}
        <div class="new-logs-bar" role="status" aria-live="polite">
          <button type="button" class="btn btn-sm btn-primary" onclick={scrollToBottom}>
            <Icon name="down" size={14} />
            有 {s.newLogCount} 条新日志 · 回到底部
          </button>
        </div>
      {/if}

      <div
        class="log-viewport"
        class:no-wrap={!s.autoWrap}
        bind:this={logViewport}
        onscroll={handleScroll}
        role="log"
        aria-label="日志内容"
        aria-busy={s.historyLoading}
      >
        {#if s.displayed.length === 0}
          <div class="log-empty">
            <span class="empty-icon"><Icon name="terminal" size={20} /></span>
            <span class="empty-title">
              {s.entries.length === 0 ? '暂无日志' : '当前筛选条件下没有日志'}
            </span>
            <span class="empty-text">
              {s.entries.length === 0
                ? s.daemonActive
                  ? 'daemon 产生日志后会实时显示在这里。'
                  : '当前没有活动的 VPN 连接，daemon 可能已空闲退出；连接 VPN 后实时日志会自动开启，也可以点击“刷新/重连”重新读取历史。'
                : '调整级别筛选或清除搜索关键词即可查看其他日志。'}
            </span>
          </div>
        {:else}
          <ol class="log-lines">
            {#each s.displayed as entry (entry.seq)}
              <li class="log-line {levelRowClass(entry.level)}">
                <span class="log-time mono" title={formatDateTime(entry.timestamp_ms)}>
                  {formatLogTime(entry.timestamp_ms)}
                </span>
                <span class="badge {logLevelBadgeClass(entry.level)} log-level">{entry.level}</span>
                <span class="log-target mono" title={entry.target}>{entry.target}</span>
                <span class="log-message">{entry.message}</span>
              </li>
            {/each}
          </ol>
        {/if}
      </div>

      <p class="logs-footnote muted small">
        “清空显示”只清除本页面内存中的日志与去重记录，不会删除 daemon 的日志缓冲；页面最多保留最近
        {MAX_ENTRIES} 条日志。实时流仅在 daemon 活跃时连接，页面打开期间断线会自动退避重连，离开本页或登出时停止。
      </p>
    </section>
  {/if}
</div>

<style>
  .logs-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .logs-status {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  /* 共享 .toolbar 的间距对齐覆盖：卡片 gap 已提供留白，筛选区底对齐、两端分布。 */
  .logs-toolbar {
    align-items: flex-end;
    justify-content: space-between;
    margin-bottom: 0;
  }

  .toolbar-filters {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .search-field .select {
    width: auto;
    min-height: 32px;
    padding: 4px 30px 4px 10px;
    font-size: 13px;
  }

  .toolbar-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .new-logs-bar {
    display: flex;
    justify-content: center;
  }

  .log-viewport {
    height: min(66vh, 600px);
    min-height: 300px;
    overflow-y: auto;
    overflow-x: hidden;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }

  .log-viewport.no-wrap {
    overflow-x: auto;
  }

  .log-lines {
    display: flex;
    flex-direction: column;
    width: 100%;
    margin: 0;
    padding: 6px 0;
    list-style: none;
  }

  .log-line {
    display: grid;
    grid-template-columns: max-content max-content minmax(0, 170px) minmax(0, 1fr);
    gap: 10px;
    align-items: baseline;
    padding: 4px 12px;
    border-left: 2px solid transparent;
    font-size: 12.5px;
    line-height: 1.55;
  }

  .log-line:hover {
    background: var(--surface-3);
  }

  .log-line.level-error {
    border-left-color: var(--danger);
  }

  .log-line.level-warn {
    border-left-color: var(--warning);
  }

  .log-line.level-info {
    border-left-color: var(--info);
  }

  .log-time {
    color: var(--text-muted);
    font-size: 11.5px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .log-level {
    font-size: 10.5px;
    letter-spacing: 0.02em;
  }

  .log-target {
    overflow: hidden;
    color: var(--text-secondary);
    font-size: 11.5px;
    white-space: nowrap;
    text-overflow: ellipsis;
  }

  .log-message {
    color: var(--text);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .log-viewport.no-wrap .log-line {
    grid-template-columns: max-content max-content max-content max-content;
    width: max-content;
    min-width: 100%;
  }

  .log-viewport.no-wrap .log-target {
    overflow: visible;
    white-space: pre;
  }

  .log-viewport.no-wrap .log-message {
    white-space: pre;
    overflow-wrap: normal;
  }

  .log-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    min-height: 100%;
    padding: 24px 16px;
    text-align: center;
    color: var(--text-muted);
  }

  .logs-footnote {
    line-height: 1.6;
  }

  @media (max-width: 760px) {
    .log-line {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      gap: 4px 8px;
    }

    .log-message {
      flex-basis: 100%;
    }

    .log-target {
      max-width: 100%;
    }

    .log-viewport {
      height: min(62vh, 520px);
    }

    .log-viewport.no-wrap .log-line {
      flex-wrap: nowrap;
    }
  }
</style>
