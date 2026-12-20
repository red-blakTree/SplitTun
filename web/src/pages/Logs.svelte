<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { getLogs, openLogStream, reportSessionExpired, type LogEntry } from '../lib/api';
  import { connectionStore } from '../lib/connection.svelte';
  import { friendlyErrorMessage } from '../lib/errors';
  import { formatDateTime, formatLogTime } from '../lib/format';
  import Icon from '../lib/Icon.svelte';

  const LEVEL_OPTIONS = ['ERROR', 'WARN', 'INFO', 'DEBUG', 'TRACE'];
  const MAX_ENTRIES = 2000;
  const MAX_BUFFERED = 2000;
  const RECONNECT_BASE_DELAY_MS = 1000;
  const RECONNECT_MAX_DELAY_MS = 15000;

  let entries = $state<LogEntry[]>([]);
  let buffered = $state<LogEntry[]>([]);
  let levelFilter = $state('ALL');
  let keyword = $state('');
  let paused = $state(false);
  let autoScroll = $state(true);
  let autoWrap = $state(true);
  let newLogCount = $state(0);

  let loadedOnce = $state(false);
  let historyLoading = $state(false);
  let historyError = $state<string | null>(null);
  let invalidFrames = $state(0);
  let actionError = $state<string | null>(null);
  let actionNotice = $state<string | null>(null);

  type WsState = 'connecting' | 'open' | 'closed';
  let wsState = $state<WsState>('closed');
  let wsError = $state<string | null>(null);
  let reconnectCount = $state(0);
  let pageActive = $state(false);

  let logViewport = $state<HTMLDivElement>();

  // 非响应式内部状态。
  let socket: WebSocket | null = null;
  let refreshToken = 0;
  let reconnectTimer: number | null = null;
  let reconnectAttempts = 0;
  let flushTimer: number | null = null;
  let pendingEntries: LogEntry[] = [];
  const seenSeqs = new Set<number>();

  // 实时日志流需要 daemon 存活；daemon 在空闲时会退出，因此只在连接/清理等活跃状态下保持 WebSocket。
  const daemonActive = $derived(
    connectionStore.state !== null && connectionStore.state !== 'idle',
  );
  const shouldStream = $derived(pageActive && daemonActive && !historyLoading);
  const displayed = $derived.by(() => {
    const needle = keyword.trim().toLowerCase();
    return entries.filter((entry) => {
      if (levelFilter !== 'ALL' && entry.level.toUpperCase() !== levelFilter) {
        return false;
      }
      if (!needle) {
        return true;
      }
      return (
        entry.message.toLowerCase().includes(needle) ||
        entry.target.toLowerCase().includes(needle) ||
        entry.level.toLowerCase().includes(needle)
      );
    });
  });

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

  function clearReconnectTimer() {
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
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

  function stopStream() {
    clearReconnectTimer();
    closeSocket();
    wsState = 'closed';
    wsError = null;
    reconnectAttempts = 0;
    reconnectCount = 0;
  }

  function scheduleReconnect() {
    if (reconnectTimer !== null || !shouldStream) {
      return;
    }
    const delay = Math.min(
      RECONNECT_MAX_DELAY_MS,
      RECONNECT_BASE_DELAY_MS * 2 ** reconnectAttempts,
    );
    reconnectAttempts += 1;
    reconnectCount = reconnectAttempts;
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      if (!shouldStream) {
        return;
      }
      connectSocket();
    }, delay);
  }

  function connectSocket() {
    closeSocket();
    wsState = 'connecting';
    wsError = null;
    let next: WebSocket;
    try {
      next = openLogStream();
    } catch (error) {
      wsState = 'closed';
      wsError = friendlyErrorMessage(error);
      scheduleReconnect();
      return;
    }
    socket = next;

    next.onopen = () => {
      if (socket !== next) {
        return;
      }
      wsState = 'open';
      wsError = null;
      reconnectAttempts = 0;
      reconnectCount = 0;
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
        wsError = friendlyErrorMessage((parsed as { error: string }).error);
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
      wsState = 'closed';
      if (!wsError) {
        wsError = '实时日志连接出错。';
      }
    };

    next.onclose = (event) => {
      if (socket !== next) {
        return;
      }
      socket = null;
      wsState = 'closed';
      if (event.code === 4401) {
        stopStream();
        reportSessionExpired();
        return;
      }
      if (shouldStream) {
        scheduleReconnect();
      }
    };
  }

  function retryNow() {
    if (!shouldStream) {
      return;
    }
    clearReconnectTimer();
    reconnectAttempts = 0;
    reconnectCount = 0;
    connectSocket();
  }

  function clearPendingFlush() {
    if (flushTimer !== null) {
      window.clearTimeout(flushTimer);
      flushTimer = null;
    }
    pendingEntries = [];
  }

  function pruneSeenSeqs() {
    const keep = new Set<number>();
    for (const entry of entries) {
      keep.add(entry.seq);
    }
    for (const entry of buffered) {
      keep.add(entry.seq);
    }
    for (const seq of seenSeqs) {
      if (!keep.has(seq)) {
        seenSeqs.delete(seq);
      }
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
    pendingEntries.push(...accepted);
    if (flushTimer !== null) {
      return;
    }
    // 批量合并同一时间窗口内收到的日志，避免每条日志都复制整个数组。
    flushTimer = window.setTimeout(() => {
      flushTimer = null;
      flushPending();
    }, 50);
  }

  function flushPending() {
    if (pendingEntries.length === 0) {
      return;
    }
    const batch = pendingEntries;
    pendingEntries = [];
    if (paused) {
      buffered = [...buffered, ...batch].slice(-MAX_BUFFERED);
    } else {
      entries = [...entries, ...batch].slice(-MAX_ENTRIES);
      if (!autoScroll) {
        newLogCount += batch.length;
      }
    }
    pruneSeenSeqs();
  }

  async function refreshLogs() {
    const token = ++refreshToken;
    clearPendingFlush();
    historyError = null;
    actionError = null;
    actionNotice = null;
    historyLoading = true;
    try {
      const response = await getLogs(200);
      if (token !== refreshToken) {
        return;
      }
      const history = response.entries.filter(isLogEntry).slice(-MAX_ENTRIES);
      seenSeqs.clear();
      for (const entry of history) {
        seenSeqs.add(entry.seq);
      }
      entries = history;
      buffered = [];
      invalidFrames = 0;
      newLogCount = 0;
      autoScroll = true;
    } catch (error) {
      if (token === refreshToken) {
        historyError = friendlyErrorMessage(error);
      }
      return;
    } finally {
      if (token === refreshToken) {
        loadedOnce = true;
        historyLoading = false;
      }
    }
  }

  function togglePause() {
    if (!paused) {
      paused = true;
      return;
    }
    paused = false;
    if (pendingEntries.length > 0) {
      buffered = [...buffered, ...pendingEntries].slice(-MAX_BUFFERED);
      pendingEntries = [];
    }
    if (buffered.length > 0) {
      const batch = buffered;
      buffered = [];
      entries = [...entries, ...batch].slice(-MAX_ENTRIES);
      if (!autoScroll) {
        newLogCount += batch.length;
      }
    }
    pruneSeenSeqs();
  }

  function clearLocal() {
    // 只清空本页面内存中的显示与暂停缓冲，不影响 daemon 的日志缓冲；同时清理去重集合。
    clearPendingFlush();
    entries = [];
    buffered = [];
    seenSeqs.clear();
    newLogCount = 0;
    autoScroll = true;
    actionError = null;
    actionNotice = null;
  }

  function handleScroll() {
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    const atBottom =
      viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 32;
    autoScroll = atBottom;
    if (atBottom && newLogCount > 0) {
      newLogCount = 0;
    }
  }

  function scrollToBottom() {
    autoScroll = true;
    newLogCount = 0;
    const viewport = logViewport;
    if (viewport) {
      viewport.scrollTop = viewport.scrollHeight;
    }
  }

  function formatEntry(entry: LogEntry): string {
    return `${formatDateTime(entry.timestamp_ms)} [${entry.level}] ${entry.target}: ${entry.message}`;
  }

  function formatEntries(list: LogEntry[]): string {
    return list.map(formatEntry).join('\n');
  }

  async function copyToClipboard(text: string): Promise<void> {
    if (window.isSecureContext && typeof navigator.clipboard?.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return;
    }
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    try {
      if (!document.execCommand('copy')) {
        throw new Error('当前浏览器不支持写入剪贴板');
      }
    } finally {
      textarea.remove();
    }
  }

  async function copyDisplayed() {
    actionError = null;
    actionNotice = null;
    if (displayed.length === 0) {
      return;
    }
    try {
      await copyToClipboard(formatEntries(displayed));
      actionNotice = `已复制当前显示的 ${displayed.length} 条日志。`;
    } catch (error) {
      actionError = `复制日志失败：${friendlyErrorMessage(error)}`;
    }
  }

  function exportDisplayed() {
    actionError = null;
    actionNotice = null;
    if (displayed.length === 0) {
      return;
    }
    const blob = new Blob([`${formatEntries(displayed)}\n`], {
      type: 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    link.href = url;
    link.download = `splitun-logs-${stamp}.log`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    actionNotice = `已导出当前显示的 ${displayed.length} 条日志。`;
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

  // 实时流生命周期：页面活跃且 daemon 处于活跃状态时才连接；历史刷新期间暂停连接。
  $effect(() => {
    if (!shouldStream) {
      untrack(() => stopStream());
      return;
    }
    untrack(() => connectSocket());
    return () => {
      stopStream();
    };
  });

  // 停留在底部时自动跟随最新日志。
  $effect(() => {
    const list = displayed;
    if (list.length === 0 || !autoScroll) {
      return;
    }
    const viewport = logViewport;
    if (!viewport) {
      return;
    }
    viewport.scrollTop = viewport.scrollHeight;
  });

  onMount(() => {
    pageActive = true;
    void refreshLogs();
    return () => {
      // 离开页面（或登出导致页面卸载）时停止 WebSocket 与重连定时器。
      pageActive = false;
      refreshToken += 1;
      stopStream();
      clearPendingFlush();
    };
  });
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">日志</h1>
      <p class="page-subtitle">
        先用 <code>GET /api/v1/logs?limit=200</code> 读取历史，再连接
        <code>/api/v1/logs</code> WebSocket 实时追加。实时流只在 daemon 活跃（连接 / 断开 / 清理）时保持；daemon 空闲时会退出，
        本页不轮询，变为活跃后自动连接并按退避重连。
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
      {:else if !daemonActive && !historyLoading}
        <div class="banner banner-info" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">
            {connectionStore.state === null
              ? '当前无法读取 daemon 连接状态，实时日志流暂未开启。刷新页面或确认 SplitTun daemon 正在运行后重试。'
              : '当前没有活动的 VPN 连接，daemon 空闲时可能退出，因此未保持实时日志 WebSocket。连接 VPN 或 daemon 有活动任务后会自动开启实时流；也可以点击“刷新/重连”重新读取历史日志。'}
          </span>
        </div>
      {/if}

      {#if daemonActive && wsState === 'closed' && reconnectCount > 0 && !historyLoading}
        <div class="banner banner-warning" role="status">
          <span class="banner-icon"><Icon name="info" size={16} /></span>
          <span class="banner-text">
            实时日志连接已断开{wsError ? `（${wsError}）` : ''}，正在自动重连（第 {reconnectCount} 次）…
            离开本页或 daemon 变为空闲后会停止重试。
          </span>
          <button type="button" class="btn btn-sm" onclick={retryNow} disabled={historyLoading}>
            立即重连
          </button>
        </div>
      {/if}

      {#if actionError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{actionError}</span>
        </div>
      {/if}
      {#if actionNotice}
        <div class="banner banner-success" role="status">
          <span class="banner-icon"><Icon name="check" size={16} /></span>
          <span class="banner-text">{actionNotice}</span>
        </div>
      {/if}

      <div class="logs-status">
        {#if historyLoading}
          <span class="badge badge-info">
            <span class="spinner spinner-sm"></span>
            刷新中…
          </span>
        {:else if wsState === 'open'}
          <span class="badge badge-success">
            <span class="status-dot"></span>
            实时连接
          </span>
        {:else if wsState === 'connecting'}
          <span class="badge badge-info">
            <span class="spinner spinner-sm"></span>
            {reconnectCount > 0 ? `正在重连实时日志（第 ${reconnectCount} 次）…` : '正在连接实时日志…'}
          </span>
        {:else if !daemonActive}
          <span class="badge badge-neutral">
            <span class="status-dot"></span>
            {connectionStore.state === null ? 'daemon 状态未知' : 'daemon 空闲 · 实时流未开启'}
          </span>
        {:else if reconnectCount > 0}
          <span class="badge badge-warning">
            <span class="spinner spinner-sm"></span>
            实时连接中断，等待重连（第 {reconnectCount} 次）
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
          显示 {displayed.length} / 已加载 {entries.length} 条（最多保留 {MAX_ENTRIES} 条）
        </span>
      </div>

      <div class="logs-toolbar">
        <div class="toolbar-filters">
          <label class="filter-field">
            级别
            <select class="select" bind:value={levelFilter} aria-label="按日志级别过滤">
              <option value="ALL">全部级别</option>
              {#each LEVEL_OPTIONS as level (level)}
                <option value={level}>{level}</option>
              {/each}
            </select>
          </label>
          <label class="filter-field">
            搜索
            <input
              class="input search-input"
              type="search"
              bind:value={keyword}
              placeholder="消息 / target / 级别"
              aria-label="按关键字搜索日志"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
        </div>
        <div class="toolbar-actions">
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void refreshLogs()}
            disabled={historyLoading}
            title="重新读取历史日志并重建实时连接"
          >
            {#if historyLoading}
              <span class="spinner spinner-sm"></span>
            {:else}
              <Icon name="refresh" size={14} />
            {/if}
            刷新/重连
          </button>
          <button type="button" class="btn btn-sm" onclick={togglePause}>
            <Icon name={paused ? 'play' : 'pause'} size={14} />
            {paused ? '继续' : '暂停'}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            aria-pressed={autoWrap}
            title="切换日志消息是否自动换行"
            onclick={() => (autoWrap = !autoWrap)}
          >
            {autoWrap ? '自动换行：开' : '自动换行：关'}
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => void copyDisplayed()}
            disabled={displayed.length === 0}
            title="复制当前筛选后显示的日志"
          >
            复制
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onclick={exportDisplayed}
            disabled={displayed.length === 0}
            title="导出当前筛选后显示的日志为 .log 文件"
          >
            导出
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

      {#if newLogCount > 0}
        <div class="new-logs-bar" role="status" aria-live="polite">
          <button type="button" class="btn btn-sm btn-primary" onclick={scrollToBottom}>
            <Icon name="down" size={14} />
            有 {newLogCount} 条新日志 · 回到底部
          </button>
        </div>
      {/if}

      <div
        class="log-viewport"
        class:no-wrap={!autoWrap}
        bind:this={logViewport}
        onscroll={handleScroll}
        role="log"
        aria-label="日志内容"
        aria-busy={historyLoading}
      >
        {#if displayed.length === 0}
          <div class="log-empty">
            <span class="empty-icon"><Icon name="terminal" size={20} /></span>
            <span class="empty-title">
              {entries.length === 0 ? '暂无日志' : '当前筛选条件下没有日志'}
            </span>
            <span class="empty-text">
              {entries.length === 0
                ? daemonActive
                  ? 'daemon 产生日志后会实时显示在这里。'
                  : '当前没有活动的 VPN 连接，daemon 可能已空闲退出；连接 VPN 后实时日志会自动开启，也可以点击“刷新/重连”重新读取历史。'
                : '调整级别筛选或清除搜索关键词即可查看其他日志。'}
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

  .logs-count {
    margin-left: auto;
  }

  .logs-toolbar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .toolbar-filters {
    display: flex;
    align-items: center;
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

  .filter-field .search-input {
    width: min(220px, 50vw);
    min-height: 32px;
    padding: 4px 10px;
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
