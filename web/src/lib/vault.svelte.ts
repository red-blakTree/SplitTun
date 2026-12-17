// Vault 共享状态。派生密钥只由 splitun-web 后端缓存，前端只保存解锁状态与
// 绝对过期时间（用于展示 300 秒倒计时），从不接触或保存密钥本身。
import { getVault, lockVault, unlockVault, type VaultStatus } from './api';

class VaultStore {
  locked = $state(true);
  initialized = $state(false);
  hasSecrets = $state(false);
  savedProfileIds = $state<string[]>([]);
  /** 剩余秒数；锁定后为 null。 */
  remaining = $state<number | null>(null);
  /** 本地绝对过期时间（毫秒时间戳），仅用于倒计时展示。 */
  expiresAt = $state<number | null>(null);
  loaded = $state(false);

  #timer: number | null = null;

  get unlocked(): boolean {
    return !this.locked;
  }

  applyStatus(status: VaultStatus): void {
    this.initialized = status.initialized;
    this.hasSecrets = status.has_secrets;
    this.savedProfileIds = [...status.saved_profile_ids];
    this.loaded = true;
    if (status.locked) {
      this.setLocked();
      return;
    }
    this.locked = false;
    if (typeof status.expires_in_seconds === 'number') {
      this.startCountdown(status.expires_in_seconds);
    } else {
      this.expiresAt = null;
      this.remaining = null;
      this.stopTimer();
    }
  }

  async refresh(): Promise<VaultStatus> {
    const status = await getVault();
    this.applyStatus(status);
    return status;
  }

  /** 用 GET /api/v1/system 中的 Vault 字段做一次轻量同步（启动 / 重新登录后）。 */
  applySystem(system: { vault_locked: boolean; vault_expires_in_seconds: number | null }): void {
    this.loaded = true;
    if (system.vault_locked) {
      this.setLocked();
      return;
    }
    this.locked = false;
    if (typeof system.vault_expires_in_seconds === 'number') {
      this.startCountdown(system.vault_expires_in_seconds);
    } else {
      this.expiresAt = null;
      this.remaining = null;
      this.stopTimer();
    }
  }

  async unlock(password: string, create = false): Promise<void> {
    const result = await unlockVault(password, create);
    this.loaded = true;
    this.initialized = true;
    if (result.locked) {
      this.setLocked();
      return;
    }
    this.locked = false;
    // 后端返回绝对剩余秒数（解锁成功时为 300）；以此建立本地截止时间。
    this.startCountdown(result.expires_in_seconds);
  }

  async lock(): Promise<void> {
    await lockVault();
    this.setLocked();
  }

  /** 后端返回 409（Vault 未解锁）时调用，校正本地状态。 */
  markLocked(): void {
    this.setLocked();
  }

  setLocked(): void {
    this.locked = true;
    this.remaining = null;
    this.expiresAt = null;
    this.stopTimer();
  }

  private startCountdown(seconds: number): void {
    const safeSeconds = Math.max(0, seconds);
    this.expiresAt = Date.now() + safeSeconds * 1000;
    this.remaining = safeSeconds;
    this.stopTimer();
    if (safeSeconds <= 0) {
      this.setLocked();
      return;
    }
    this.#timer = window.setInterval(() => this.tick(), 250);
  }

  private tick(): void {
    if (this.locked || this.expiresAt === null) {
      this.stopTimer();
      return;
    }
    const remainingMs = this.expiresAt - Date.now();
    if (remainingMs <= 0) {
      // 到达绝对 300 秒：前端状态立即变 locked；密钥由后端自行清零，
      // 之后不再发起任何依赖缓存密钥的密码请求。
      this.setLocked();
      return;
    }
    this.remaining = Math.ceil(remainingMs / 1000);
  }

  private stopTimer(): void {
    if (this.#timer !== null) {
      window.clearInterval(this.#timer);
      this.#timer = null;
    }
  }
}

export const vault = new VaultStore();
