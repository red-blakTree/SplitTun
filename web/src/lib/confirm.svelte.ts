/**
 * 删除确认流控制器：统一 Rules / Apps / VpnProfiles 各页
 * “pendingDelete + deleteError + open/cancel/confirm”三份平行实现。
 * 用法：页面内放一个 <ConfirmDialog>，动作通过 confirm() 注册。
 */
import { friendlyErrorMessage } from './errors';

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel?: string;
}

export class ConfirmController {
  open = $state(false);
  busy = $state(false);
  error = $state<string | null>(null);

  #options: ConfirmOptions | null = null;
  #action: (() => Promise<void>) | null = null;

  get title(): string {
    return this.#options?.title ?? '';
  }

  get message(): string {
    return this.#options?.message ?? '';
  }

  get confirmLabel(): string {
    return this.#options?.confirmLabel ?? '确认';
  }

  /** 弹出确认框并注册确认后要执行的动作。 */
  confirm(options: ConfirmOptions, action: () => Promise<void>): void {
    this.#options = options;
    this.#action = action;
    this.error = null;
    this.open = true;
  }

  cancel(): void {
    if (this.busy) {
      return;
    }
    this.open = false;
    this.error = null;
    this.#options = null;
    this.#action = null;
  }

  /** 确认按钮回调：执行动作；成功后关闭，失败时把错误留在确认框内。 */
  async accept(): Promise<void> {
    const action = this.#action;
    if (!action || this.busy) {
      return;
    }
    this.busy = true;
    this.error = null;
    try {
      await action();
      this.open = false;
      this.#options = null;
      this.#action = null;
    } catch (error) {
      this.error = friendlyErrorMessage(error);
    } finally {
      this.busy = false;
    }
  }
}
