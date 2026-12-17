<script lang="ts">
  import { onMount } from 'svelte';
  import { errorMessage, getLogs, openLogStream, type LogEntry } from '../lib/api';
  import { formatDateTime, formatLogTime } from '../lib/format';
  import Icon from '../lib/Icon.svelte';

  const LEVEL_OPTIONS = ['ERROR', 'WARN', 'INFO', 'DEBUG', 'TRACE'];

  let entries = $state<LogEntry[]>([]);
  let buffered = $state<LogEntry[]>([]);
  let levelFilter = $state('ALL');
  let paused = $state(false);
  let autoScroll = $state(true);

  let loadedOnce = $state(false);
  let historyLoading = $state(false);
  let historyError = $state<string | null>(null);
  let invalidFrames = $state(0);

  type WsState = 'connecting' | 'open' | 'closed';
  let wsState = $state<WsState>('closed');
  let wsError = $state<string | null>(null);

  let logViewport = $state<HTMLDivElement>();

  // 非响应式内部状态。
  let socket: WebSocket | null = null;
  let disposed = false;
  let refreshToken = 0;
  const seenSeqs = new Set<number>();

  const displayed = $derived(
    levelFilter === 'ALL'
      ? entries
      : entries.filter((entry) => entry.level.toUpperCase() === levelFilter),
  );

  function isLogEntry(value: unknown): value is LogEntry {
    if (!value || typeof value !== 'object') {
      return false;
    }
    const candidate = value as Record<string, unknown>;
    return (
      typeof candidate.seq === 'number' &&
      typeof candidate.timestamp_ms === 'number' &&
      typeof candidate.level === 'string' &&
      typeof candidate.target === 'string' &&
      typeof candidate.message === 'string'
    );
  }

  function closeSocket() {
    const current = socket;
    socket = null;
    if (!current) {
      return;
    }
    // 主动关闭时移除回调，避免旧连接的事件影响新连接或已销毁的页面。
    current.onopen = null;
    current.onmessage = null;
    current.onerror = null;
    current.onclose = null;
    if (
      current.readyState === WebSocket.OPEN ||
      current.readyState === WebSocket.CONNECTING
    ) {
      current.close();
    }
  }

  function appendEntries(incoming: LogEntry[]) {
    const accepted: LogEntry[] = [];
    for (const entry of incoming) {
      if (seenSeqs.has(entry.seq)) {
        continue;
      }
      seenSeqs.add(entry.seq);
      accepted.push(entry);
    }
    if (accepted.length === 0) {
      return;
    }
    if (paused) {
      buffered = [...buffered, ...accepted];
    } else {
      entries = [...entries, ...accepted];
    }
  }

  function openSocket() {
    closeSocket();
    wsState = 'connecting';
    wsError = null;
    let next: WebSocket;
    try {
      next = openLogStream();
    } catch (error) {
      wsState = 'closed';
      wsError = errorMessage(error);
      return;
    }
    socket = next;

    next.onopen = () => {
      if (socket !== next) {
        return;
      }
      wsState = 'open';
      wsError = null;
    };

    next.onmessage = (event: MessageEvent) => {
      if (socket !== next) {
        return;
      }
      if (typeof event.data !== 'string') {
        invalidFrames += 1;
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(event.data);
      } catch {
        invalidFrames += 1;
        return;
      }
      // 后端在订阅失败时可能先发送 {"error":"..."} 再关闭连接；保留该原因用于断开提示。
      if (
        parsed &&
        typeof parsed === 'object' &&
        'error' in parsed &&
        typeof (parsed as { error: unknown }).error === 'string'
      ) {
        wsError = (parsed as { error: string }).error;
        return;
      }
      if (!isLogEntry(parsed)) {
        invalidFrames += 1;
        return;
      }
      appendEntries([parsed]);
    };

    next.onerror = () => {
      if (socket !== next) {
        return;
      }
      // 浏览器随后会触发 close；这里先更新状态，提示用户可以手动刷新/重连。
      wsState = 'closed';
      wsError = '实时日志连接出错';
    };

    next.onclose = () => {
      if (socket !== next) {
        return;
      }
      socket = null;
      wsState = 'closed';
    };
  }

  /**
   * 读取历史日志（GET /api/v1/logs?limit=200），成功后连接 WebSocket。
   * 仅在页面加载或用户点击“刷新/重连”时调用，不做定时轮询或自动重连。
   */
  async function refreshLogs() {
    const token = ++refreshToken;
    closeSocket();
    wsState = 'closed';
    wsError = null;
    historyError = null;
    historyLoading = true;
    try {
      const response = await getLogs(200);
      if (token !== refreshToken || disposed) {
        return;
      }
      const history = response.entries.filter(isLogEntry);
      seenSeqs.clear();
      for (const entry of history) {
        seenSeqs.add(entry.seq);
      }
      entries = history;
      buffered = [];
      invalidFrames = 0;
    } catch (error) {
      if (token === refreshToken && !disposed) {
        historyError = errorMessage(error);
      }
      return;
    } finally {
      if (token === refreshToken) {
        loadedOnce = true;
        historyLoading = false;
      }
    }
    if (token !== refreshToken || disposed) {
      return;
    }
    openSocket();
  }

  function togglePause() {
    if (!paused) {
      paused = true;
      return;
    }
    paused = false;
    if (buffered.length > 0) {
      entries = [...entries, ...buffered];
      buffered = [];
    }
  }

  function clearLocal() {
    // 只清空本页面内存中的显示与暂停缓冲，不影响 daemon 的日志缓冲。
    entries = [];
    buffered = [];
    autoScroll = true;
  }

  function handleScroll() {
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    autoScroll = viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 32;
  }

  function levelBadgeClass(level: string): string {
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

  // 新日志追加后，仅在用户停留在底部时自动滚动。
  $effect(() => {
    const count = displayed.length;
    if (count === 0 || !autoScroll) {
      return;
    }
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    viewport.scrollTop = viewport.scrollHeight;
  });

  onMount(() => {
    void refreshLogs();
    return () => {
      // 页面销毁时关闭 WebSocket，并阻止迟到的历史响应再发起新连接。
      disposed = true;
      refreshToken += 1;
      closeSocket();
    };
  });
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">日志</h1>
      <p class="page-subtitle">
        先用 <code>GET /api/v1/logs?limit=200</code> 读取历史，再连接
        <code>/api/v1/logs</code> WebSocket 实时追加。空闲时不轮询 daemon，连接断开后也不会自动重连，
        由你手动刷新。
      </p>
    </div>
  </header>

  {#if !loadedOnce}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载历史日志…
      </div>
    </div>
  {:else}
    <section class="card logs-card" aria-label="日志查看器">
      {#if historyError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">无法加载历史日志：{historyError}</span>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void refreshLogs()}
            disabled={historyLoading}
          >
            {#if historyLoading}
              <span class="spinner spinner-sm"></span>
            {/if}
            刷新/重连
          </button>
        </div>
      {:else if !historyLoading && wsState === 'closed'}
        <div class="banner banner-warning" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">
            实时日志连接已断开{wsError ? `（${wsError}）` : ''}。空闲时 daemon 可能退出；本页不会自动轮询或重连，
            请点击“刷新/重连”重新读取历史并建立连接。
          </span>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void refreshLogs()}
            disabled={historyLoading}
          >
            刷新/重连
          </button>
        </div>
      {/if}

      <div class="logs-status">
        {#if wsState === 'open'}
          <span class="badge badge-success">
            <span class="status-dot"></span>
            实时连接
          </span>
        {:else if historyLoading || wsState === 'connecting'}
          <span class="badge badge-info">
            <span class="spinner spinner-sm"></span>
            {historyLoading ? '刷新中…' : '正在连接实时日志…'}
          </span>
        {:else}
          <span class="badge badge-neutral">
            <span class="status-dot"></span>
            实时连接未建立
          </span>
        {/if}
        {#if paused}
          <span class="badge badge-warning">已暂停 · 缓冲 {buffered.length} 条</span>
        {/if}
        {#if invalidFrames > 0}
          <span class="badge badge-warning">已忽略 {invalidFrames} 个无法解析的日志帧</span>
        {/if}
        <span class="logs-count muted small">
          显示 {displayed.length} / 已加载 {entries.length} 条
        </span>
      </div>

      <div class="logs-toolbar">
        <label class="filter-field">
          级别
          <select class="select" bind:value={levelFilter} aria-label="按日志级别过滤">
            <option value="ALL">全部级别</option>
            {#each LEVEL_OPTIONS as level (level)}
              <option value={level}>{level}</option>
            {/each}
          </select>
        </label>
        <div class="toolbar-actions">
          <button type="button" class="btn btn-sm" onclick={togglePause}>
            <Icon name={paused ? 'play' : 'pause'} size={14} />
            {paused ? '继续' : '暂停'}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={clearLocal}
            disabled={entries.length === 0 && buffered.length === 0}
          >
            <Icon name="trash" size={14} />
            清空显示
          </button>
        </div>
      </div>

      {#if paused}
        <div class="banner banner-info">
          <span class="banner-icon"><Icon name="pause" size={16} /></span>
          <span class="banner-text">
            已暂停追加：期间收到的 {buffered.length} 条日志会暂存在本地，点击“继续”后按顺序追加显示。
          </span>
        </div>
      {/if}

      <div
        class="log-viewport"
        bind:this={logViewport}
        onscroll={handleScroll}
        role="log"
        aria-label="日志内容"
      >
        {#if displayed.length === 0}
          <div class="log-empty">
            <span class="empty-icon"><Icon name="terminal" size={20} /></span>
            <span class="empty-title">
              {entries.length === 0 ? '暂无日志' : '当前级别过滤下没有日志'}
            </span>
            <span class="empty-text">
              {entries.length === 0
                ? 'daemon 产生日志后会实时显示在这里。'
                : '切换级别过滤条件即可查看其他日志。'}
            </span>
          </div>
        {:else}
          <ol class="log-lines">
            {#each displayed as entry (entry.seq)}
              <li class="log-line {levelRowClass(entry.level)}">
                <span class="log-time mono" title={formatDateTime(entry.timestamp_ms)}>
                  {formatLogTime(entry.timestamp_ms)}
                </span>
                <span class="badge {levelBadgeClass(entry.level)} log-level">{entry.level}</span>
                <span class="log-target mono" title={entry.target}>{entry.target}</span>
                <span class="log-message">{entry.message}</span>
              </li>
            {/each}
          </ol>
        {/if}
      </div>

      <p class="logs-footnote muted small">
        “清空显示”只清除本页面内存中的日志，不会删除 daemon 的日志缓冲；点击“刷新/重连”会重新读取最近 200 条历史。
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

  .logs-count {
    margin-left: auto;
  }

  .logs-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .filter-field {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary);
    font-size: 12.5px;
    font-weight: 600;
  }

  .filter-field .select {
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

  .log-viewport {
    height: min(66vh, 600px);
    min-height: 300px;
    overflow-y: auto;
    overflow-x: hidden;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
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
  }
</style>
