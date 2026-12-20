// 全局 daemon 连接状态。数据来源：GET /api/v1/system、GET /api/v1/connection，
// 以及 /api/v1/events WebSocket 的持续推送。前端不主动轮询 daemon，事件流断开时
// 保留最后一次已知的连接状态，不伪造为 idle。
import {
  errorMessage,
  getConnection,
  getSystem,
  openStateStream,
  reportSessionExpired,
  type ConnectionInfo,
  type ConnectionState,
  type DaemonState,
  type SystemInfo,
} from './api';

const RECONNECT_BASE_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 15000;

function isConnectionState(value: unknown): value is ConnectionState {
  return (
    value === 'idle' ||
    value === 'connecting' ||
    value === 'connected' ||
    value === 'disconnecting' ||
    value === 'reconnecting'
  );
}

function optionalString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function parseDaemonState(raw: unknown): DaemonState | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const value = raw as Record<string, unknown>;
  const connection = value.connection;
  if (!connection || typeof connection !== 'object') {
    return null;
  }
  const candidate = connection as Record<string, unknown>;
  if (!isConnectionState(candidate.state)) {
    return null;
  }
  if (
    typeof value.kill_switch !== 'boolean' ||
    typeof value.cleanup_pending !== 'boolean' ||
    !Array.isArray(value.cleanup_errors) ||
    !value.cleanup_errors.every((item) => typeof item === 'string')
  ) {
    return null;
  }
  return {
    connection: {
      state: candidate.state,
      profile_id: optionalString(candidate.profile_id),
      server_url: optionalString(candidate.server_url),
      username: optionalString(candidate.username),
    },
    kill_switch: value.kill_switch,
    cleanup_pending: value.cleanup_pending,
    cleanup_errors: value.cleanup_errors as string[],
  };
}

class ConnectionStore {
  /** 最近一次已知的 daemon 连接状态；尚未加载时为 null（未知）。 */
  state = $state<ConnectionState | null>(null);
  connection = $state<ConnectionInfo | null>(null);
  /** 全量 SystemInfo（版本、daemon socket、解锁状态等）；事件到达时同步其中的状态字段。 */
  system = $state<SystemInfo | null>(null);
  killSwitch = $state(false);
  cleanupPending = $state(false);
  cleanupErrors = $state<string[]>([]);
  loaded = $state(false);
  lastError = $state<string | null>(null);

  private socket: WebSocket | null = null;
  private reconnectTimer: number | null = null;
  private reconnectAttempt = 0;
  private eventsActive = false;
  private revision = 0;

  applySystem(system: SystemInfo): void {
    this.system = system;
    this.state = system.state;
    this.killSwitch = system.kill_switch;
    this.cleanupPending = system.cleanup_pending;
    this.cleanupErrors = [...system.cleanup_errors];
    this.loaded = true;
  }

  applyConnection(connection: ConnectionInfo): void {
    this.connection = connection;
    this.state = connection.state;
  }

  applyDaemonState(next: DaemonState): void {
    this.revision += 1;
    this.connection = next.connection;
    this.state = next.connection.state;
    this.killSwitch = next.kill_switch;
    this.cleanupPending = next.cleanup_pending;
    this.cleanupErrors = [...next.cleanup_errors];
    this.loaded = true;
    this.lastError = null;
    if (this.system) {
      this.system = {
        ...this.system,
        state: next.connection.state,
        kill_switch: next.kill_switch,
        cleanup_pending: next.cleanup_pending,
        cleanup_errors: [...next.cleanup_errors],
      };
    }
  }

  /** 拉取 system + connection 并更新共享状态。任一请求失败时记录 lastError 并抛出首个错误。 */
  async refresh(): Promise<void> {
    const revision = ++this.revision;
    const results = await Promise.allSettled([getSystem(), getConnection()]);
    const [systemResult, connectionResult] = results;
    let failure: unknown = null;
    if (this.revision !== revision) {
      if (systemResult.status === 'rejected') {
        failure = systemResult.reason;
      } else if (connectionResult.status === 'rejected') {
        failure = connectionResult.reason;
      }
      if (failure !== null) {
        this.lastError = errorMessage(failure);
        throw failure;
      }
      return;
    }
    if (systemResult.status === 'fulfilled') {
      this.applySystem(systemResult.value);
    } else {
      failure = systemResult.reason;
    }
    if (connectionResult.status === 'fulfilled') {
      this.applyConnection(connectionResult.value);
    } else if (failure === null) {
      failure = connectionResult.reason;
    }
    if (failure !== null) {
      this.lastError = errorMessage(failure);
      throw failure;
    }
    this.lastError = null;
  }

  /** 退出登录后清空本地状态，避免下一个会话看到旧数据。 */
  reset(): void {
    this.revision += 1;
    this.state = null;
    this.connection = null;
    this.system = null;
    this.killSwitch = false;
    this.cleanupPending = false;
    this.cleanupErrors = [];
    this.loaded = false;
    this.lastError = null;
  }

  /** 启动事件流；重复调用无副作用。 */
  startEvents(): void {
    if (this.eventsActive) {
      return;
    }
    this.eventsActive = true;
    this.reconnectAttempt = 0;
    this.connectEvents();
  }

  /** 停止事件流并取消待重连定时器；不修改当前连接状态。 */
  stopEvents(): void {
    this.eventsActive = false;
    this.clearReconnectTimer();
    const current = this.socket;
    this.socket = null;
    if (current) {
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
  }

  private connectEvents(): void {
    if (!this.eventsActive) {
      return;
    }
    let next: WebSocket;
    try {
      next = openStateStream();
    } catch (error) {
      this.lastError = errorMessage(error);
      this.scheduleReconnect();
      return;
    }
    this.socket = next;

    next.onopen = () => {
      if (this.socket !== next) {
        return;
      }
      this.reconnectAttempt = 0;
    };

    next.onmessage = (event: MessageEvent) => {
      if (this.socket !== next || typeof event.data !== 'string') {
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(event.data);
      } catch {
        // 忽略无法解析的帧，保持最后一次已知状态。
        return;
      }
      const state = parseDaemonState(parsed);
      if (state) {
        this.applyDaemonState(state);
      }
    };

    next.onerror = () => {
      if (this.socket !== next) {
        return;
      }
      // 浏览器随后会触发 close 并进入重连；这里不改动连接状态。
    };

    next.onclose = (event) => {
      if (this.socket !== next) {
        return;
      }
      this.socket = null;
      if (event.code === 4401) {
        this.eventsActive = false;
        this.clearReconnectTimer();
        reportSessionExpired();
        return;
      }
      this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    if (!this.eventsActive || this.reconnectTimer !== null) {
      return;
    }
    const delay = Math.min(
      RECONNECT_MAX_DELAY_MS,
      RECONNECT_BASE_DELAY_MS * 2 ** this.reconnectAttempt,
    );
    this.reconnectAttempt += 1;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      this.connectEvents();
    }, delay);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }
}

export const connectionStore = new ConnectionStore();
