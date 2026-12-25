/**
 * 带退避重连的 WebSocket 生命周期封装。
 * connection store（daemon 状态流）与 Logs（日志流）共用同一套
 * 身份守卫、指数退避与 4401 会话过期处理，避免两份并行实现。
 */
export type SocketState = 'connecting' | 'open' | 'closed';

export interface ReconnectingSocketOptions {
  /** 创建 WebSocket；同步抛出异常视为本次连接失败并进入退避重连。 */
  open: () => WebSocket;
  /** 是否应保持连接（调用方的活跃标志）；为 false 时不再重连。 */
  active: () => boolean;
  onOpen?: () => void;
  onMessage: (event: MessageEvent) => void;
  /** 连接关闭时调用；返回 false 表示终止并不再重连（例如 4401 会话过期）。 */
  onClose?: (event: CloseEvent) => boolean;
  /** socket 触发 error 事件时调用（close 事件随后到达）。 */
  onError?: () => void;
  /** open() 抛出异常时调用（如地址非法）。 */
  onCreateError?: (error: unknown) => void;
  /** 连接状态变化回调；调用方用于展示 connecting/open/closed。 */
  onStateChange?: (state: SocketState) => void;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

const DEFAULT_BASE_DELAY_MS = 1000;
const DEFAULT_MAX_DELAY_MS = 15000;

export class ReconnectingSocket {
  readonly #options: ReconnectingSocketOptions;
  readonly #baseDelayMs: number;
  readonly #maxDelayMs: number;

  #socket: WebSocket | null = null;
  #timer: number | null = null;
  #attempts = 0;
  #running = false;

  constructor(options: ReconnectingSocketOptions) {
    this.#options = options;
    this.#baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    this.#maxDelayMs = options.maxDelayMs ?? DEFAULT_MAX_DELAY_MS;
  }

  /** 当前重连次数；0 表示已连接或尚未开始。 */
  get attempts(): number {
    return this.#attempts;
  }

  /** 启动事件流；重复调用无副作用。 */
  start(): void {
    if (this.#running) {
      return;
    }
    this.#running = true;
    this.#attempts = 0;
    this.#connect();
  }

  /** 停止事件流并取消待重连定时器。 */
  stop(): void {
    this.#running = false;
    this.#clearTimer();
    this.#closeCurrent();
  }

  /** 立即重连（重置退避计数）。仅在 running 状态下有效。 */
  retry(): void {
    if (!this.#running) {
      return;
    }
    this.#clearTimer();
    this.#attempts = 0;
    this.#closeCurrent();
    this.#connect();
  }

  #closeCurrent(): void {
    const current = this.#socket;
    this.#socket = null;
    if (!current) {
      return;
    }
    // 主动关闭时移除回调，避免旧连接的事件影响新连接或已停止的流。
    current.onopen = null;
    current.onmessage = null;
    current.onerror = null;
    current.onclose = null;
    if (current.readyState === WebSocket.OPEN || current.readyState === WebSocket.CONNECTING) {
      current.close();
    }
  }

  #setState(state: SocketState): void {
    this.#options.onStateChange?.(state);
  }

  #connect(): void {
    if (!this.#running || !this.#options.active()) {
      return;
    }
    this.#setState('connecting');
    let next: WebSocket;
    try {
      next = this.#options.open();
    } catch (error) {
      this.#setState('closed');
      this.#options.onCreateError?.(error);
      this.#scheduleReconnect();
      return;
    }
    this.#socket = next;

    next.onopen = () => {
      if (this.#socket !== next) {
        return;
      }
      this.#attempts = 0;
      this.#setState('open');
      this.#options.onOpen?.();
    };

    next.onmessage = (event: MessageEvent) => {
      if (this.#socket !== next) {
        return;
      }
      this.#options.onMessage(event);
    };

    next.onerror = () => {
      if (this.#socket !== next) {
        return;
      }
      // 浏览器随后会触发 close 并进入重连；这里不改状态，交给 onclose。
      this.#options.onError?.();
    };

    next.onclose = (event: CloseEvent) => {
      if (this.#socket !== next) {
        return;
      }
      this.#socket = null;
      this.#setState('closed');
      if (this.#options.onClose?.(event) === false) {
        this.#running = false;
        this.#clearTimer();
        return;
      }
      this.#scheduleReconnect();
    };
  }

  #scheduleReconnect(): void {
    if (!this.#running || !this.#options.active() || this.#timer !== null) {
      return;
    }
    const delay = Math.min(this.#maxDelayMs, this.#baseDelayMs * 2 ** this.#attempts);
    this.#attempts += 1;
    this.#timer = window.setTimeout(() => {
      this.#timer = null;
      this.#connect();
    }, delay);
  }

  #clearTimer(): void {
    if (this.#timer !== null) {
      window.clearTimeout(this.#timer);
      this.#timer = null;
    }
  }
}
