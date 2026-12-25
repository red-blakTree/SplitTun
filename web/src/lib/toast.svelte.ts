/**
 * 全局 toast 通知：替代各页面自维护的页顶横幅。
 * 只承载“操作结果”类瞬时通知（保存/删除/复制成功、动作失败等）；
 * 与具体区块绑定的持续性错误（带重试按钮的数据加载失败、表单内校验）仍留在页面内展示。
 */
export type ToastKind = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
  /** 原始技术细节（如 daemon 错误原文），次要展示。 */
  detail?: string;
}

// 每种级别的自动消退时间；错误停留更久，给用户足够阅读时间。
const DURATION_MS: Record<ToastKind, number> = {
  success: 5000,
  info: 6000,
  warning: 8000,
  error: 10000,
};

const MAX_TOASTS = 5;

class ToastStore {
  items = $state<ToastItem[]>([]);

  #nextId = 1;
  #timers = new Map<number, number>();

  show(kind: ToastKind, message: string, detail?: string): void {
    const id = this.#nextId++;
    this.items = [...this.items.slice(-(MAX_TOASTS - 1)), { id, kind, message, detail }];
    this.#schedule(id, DURATION_MS[kind]);
  }

  success(message: string, detail?: string): void {
    this.show('success', message, detail);
  }

  error(message: string, detail?: string): void {
    this.show('error', message, detail);
  }

  warning(message: string, detail?: string): void {
    this.show('warning', message, detail);
  }

  info(message: string, detail?: string): void {
    this.show('info', message, detail);
  }

  dismiss(id: number): void {
    const timer = this.#timers.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      this.#timers.delete(id);
    }
    this.items = this.items.filter((item) => item.id !== id);
  }

  /** 会话失效/登出时清空所有通知，避免泄漏到下一个会话的界面。 */
  clear(): void {
    for (const timer of this.#timers.values()) {
      window.clearTimeout(timer);
    }
    this.#timers.clear();
    this.items = [];
  }

  #schedule(id: number, delay: number): void {
    const timer = window.setTimeout(() => {
      this.#timers.delete(id);
      this.items = this.items.filter((item) => item.id !== id);
    }, delay);
    this.#timers.set(id, timer);
  }
}

export const toast = new ToastStore();
