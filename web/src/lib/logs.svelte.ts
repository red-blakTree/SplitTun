// 全局日志查看状态：Entries、级别/关键词过滤、暂停缓冲与实时流连接。
// 提升为单例 store，离开日志页组件后仍保留（WS 停止但状态不清空），
// 回到页面时恢复显示并自动续上实时流。
import {
  getLogs,
  openLogStream,
  reportSessionExpired,
  type LogEntry,
} from './api';
import { copyToClipboard } from './clipboard';
import { connectionStore } from './connection.svelte';
import { friendlyErrorMessage } from './errors';
import { formatDateTime } from './format';
import { toast } from './toast.svelte';
import { ReconnectingSocket, type SocketState } from './ws';

export const MAX_ENTRIES = 2000;
const MAX_BUFFERED = 2000;
/** 历史拉取条数可选项；上限受 MAX_ENTRIES 约束。 */
export const HISTORY_LIMIT_OPTIONS = [200, 500, 1000, 2000];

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

function formatEntries(list: LogEntry[]): string {
  return list
    .map(
      (entry) =>
        `${formatDateTime(entry.timestamp_ms)} [${entry.level}] ${entry.target}: ${entry.message}`,
    )
    .join('\n');
}

class LogsStore {
  // ---- 显示与过滤状态（离开页面后保留） ----
  entries = $state<LogEntry[]>([]);
  buffered = $state<LogEntry[]>([]);
  levelFilter = $state('ALL');
  keyword = $state('');
  paused = $state(false);
  autoScroll = $state(true);
  autoWrap = $state(true);
  newLogCount = $state(0);

  // ---- 历史 / 流状态 ----
  loadedOnce = $state(false);
  historyLoading = $state(false);
  historyError = $state<string | null>(null);
  invalidFrames = $state(0);
  /** 历史拉取条数；改变后立即按新条数重新拉取。 */
  historyLimit = $state(200);
  /** 页面组件是否挂载；实时流仅在页面活跃时保持。 */
  pageActive = $state(false);
  wsState = $state<SocketState>('closed');
  wsError = $state<string | null>(null);
  reconnectCount = $state(0);

  // 非响应式内部状态。
  private refreshToken = 0;
  private flushTimer: number | null = null;
  private pendingEntries: LogEntry[] = [];
  private seenSeqs = new Set<number>();

  private socket = new ReconnectingSocket({
    open: () => openLogStream(),
    active: () => this.shouldStream,
    onStateChange: (state) => {
      this.wsState = state;
      // open 时归零；connecting 时展示当前重连轮次。
      this.reconnectCount = state === 'open' ? 0 : this.socket.attempts;
    },
    onMessage: (event: MessageEvent) => {
      if (typeof event.data !== 'string') {
        this.invalidFrames += 1;
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(event.data);
      } catch {
        this.invalidFrames += 1;
        return;
      }
      // 后端在订阅失败时可能先发送 {"error":"..."} 再关闭连接；保留该原因用于断开提示。
      if (parsed && typeof parsed === 'object' && 'error' in parsed) {
        const errorValue: unknown = parsed.error;
        if (typeof errorValue === 'string') {
          this.wsError = friendlyErrorMessage(errorValue);
          return;
        }
      }
      if (!isLogEntry(parsed)) {
        this.invalidFrames += 1;
        return;
      }
      this.appendEntries([parsed]);
    },
    onError: () => {
      if (!this.wsError) {
        this.wsError = '实时日志连接出错。';
      }
    },
    onCreateError: (error: unknown) => {
      this.wsError = friendlyErrorMessage(error);
    },
    // 4401 = 会话过期：终止实时流并回到登录页。
    onClose: (event: CloseEvent) => {
      if (event.code === 4401) {
        this.wsError = null;
        this.reconnectCount = 0;
        reportSessionExpired();
        return false;
      }
      return true;
    },
  });

  // 实时日志流需要 daemon 存活；daemon 在空闲时会退出，因此只在连接/清理等活跃状态下保持 WebSocket。
  get daemonActive(): boolean {
    return connectionStore.state !== null && connectionStore.state !== 'idle';
  }

  get shouldStream(): boolean {
    return this.pageActive && this.daemonActive && !this.historyLoading;
  }

  /** 按级别与关键词过滤后应显示的条目。 */
  get displayed(): LogEntry[] {
    const needle = this.keyword.trim().toLowerCase();
    return this.entries.filter((entry) => {
      if (this.levelFilter !== 'ALL' && entry.level.toUpperCase() !== this.levelFilter) {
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
  }

  constructor() {
    // 实时流生命周期：页面活跃且 daemon 处于活跃状态时才连接；历史刷新期间暂停连接。
    // 页面组件只需调用 setPageActive，这里响应式地跟随 shouldStream 启停。
    $effect.root(() => {
      $effect(() => {
        if (this.shouldStream) {
          this.socket.start();
        } else {
          this.socket.stop();
          this.wsState = 'closed';
          this.wsError = null;
          this.reconnectCount = 0;
        }
      });
    });
  }

  /** 页面挂载/卸载时调用：控制实时流与首次历史拉取，但保留日志与过滤状态。 */
  setPageActive(active: boolean): void {
    this.pageActive = active;
    if (active && !this.loadedOnce && !this.historyLoading) {
      void this.refreshLogs();
    }
    if (!active) {
      // 离开页面时把尚未批量写入的条目立即落盘，避免丢日志；WS 由上面的响应式控制自动停止。
      this.flushPending();
    }
  }

  /** 立即重连实时流（重置退避计数）。 */
  retryNow(): void {
    if (!this.shouldStream) {
      return;
    }
    this.socket.retry();
  }

  private clearPendingFlush() {
    if (this.flushTimer !== null) {
      window.clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    this.pendingEntries = [];
  }

  private pruneSeenSeqs() {
    const keep = new Set<number>();
    for (const entry of this.entries) {
      keep.add(entry.seq);
    }
    for (const entry of this.buffered) {
      keep.add(entry.seq);
    }
    for (const seq of this.seenSeqs) {
      if (!keep.has(seq)) {
        this.seenSeqs.delete(seq);
      }
    }
  }

  private appendEntries(incoming: LogEntry[]) {
    const accepted: LogEntry[] = [];
    for (const entry of incoming) {
      if (this.seenSeqs.has(entry.seq)) {
        continue;
      }
      this.seenSeqs.add(entry.seq);
      accepted.push(entry);
    }
    if (accepted.length === 0) {
      return;
    }
    this.pendingEntries.push(...accepted);
    if (this.flushTimer !== null) {
      return;
    }
    // 批量合并同一时间窗口内收到的日志，避免每条日志都复制整个数组。
    this.flushTimer = window.setTimeout(() => {
      this.flushTimer = null;
      this.flushPending();
    }, 50);
  }

  private flushPending() {
    if (this.pendingEntries.length === 0) {
      return;
    }
    const batch = this.pendingEntries;
    this.pendingEntries = [];
    if (this.paused) {
      this.buffered = [...this.buffered, ...batch].slice(-MAX_BUFFERED);
    } else {
      this.entries = [...this.entries, ...batch].slice(-MAX_ENTRIES);
      if (!this.autoScroll) {
        this.newLogCount += batch.length;
      }
    }
    this.pruneSeenSeqs();
  }

  async refreshLogs() {
    const token = ++this.refreshToken;
    this.clearPendingFlush();
    this.historyError = null;
    this.historyLoading = true;
    try {
      const response = await getLogs(this.historyLimit);
      if (token !== this.refreshToken) {
        return;
      }
      const history = response.entries.filter(isLogEntry).slice(-MAX_ENTRIES);
      this.seenSeqs.clear();
      for (const entry of history) {
        this.seenSeqs.add(entry.seq);
      }
      this.entries = history;
      this.buffered = [];
      this.invalidFrames = 0;
      this.newLogCount = 0;
      this.autoScroll = true;
    } catch (error) {
      if (token === this.refreshToken) {
        this.historyError = friendlyErrorMessage(error);
      }
      return;
    } finally {
      if (token === this.refreshToken) {
        this.loadedOnce = true;
        this.historyLoading = false;
      }
    }
  }

  /** 修改历史拉取条数并立即按新条数重新拉取历史。 */
  changeHistoryLimit(limit: number): void {
    if (!HISTORY_LIMIT_OPTIONS.includes(limit) || limit === this.historyLimit) {
      return;
    }
    this.historyLimit = limit;
    void this.refreshLogs();
  }

  togglePause() {
    if (!this.paused) {
      this.paused = true;
      return;
    }
    this.paused = false;
    if (this.pendingEntries.length > 0) {
      this.buffered = [...this.buffered, ...this.pendingEntries].slice(-MAX_BUFFERED);
      this.pendingEntries = [];
    }
    if (this.buffered.length > 0) {
      const batch = this.buffered;
      this.buffered = [];
      this.entries = [...this.entries, ...batch].slice(-MAX_ENTRIES);
      if (!this.autoScroll) {
        this.newLogCount += batch.length;
      }
    }
    this.pruneSeenSeqs();
  }

  clearLocal() {
    // 只清空本页面内存中的显示与暂停缓冲，不影响 daemon 的日志缓冲；同时清理去重集合。
    this.clearPendingFlush();
    this.entries = [];
    this.buffered = [];
    this.seenSeqs.clear();
    this.newLogCount = 0;
    this.autoScroll = true;
  }

  async copyDisplayed() {
    const list = this.displayed;
    if (list.length === 0) {
      return;
    }
    try {
      await copyToClipboard(formatEntries(list));
      toast.success(`已复制当前显示的 ${list.length} 条日志。`);
    } catch (error) {
      toast.error(`复制日志失败：${friendlyErrorMessage(error)}`);
    }
  }

  exportDisplayed() {
    const list = this.displayed;
    if (list.length === 0) {
      return;
    }
    const blob = new Blob([`${formatEntries(list)}\n`], {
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
    toast.success(`已导出当前显示的 ${list.length} 条日志。`);
  }
}

export const logsStore = new LogsStore();
