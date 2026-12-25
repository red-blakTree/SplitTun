/**
 * 主题偏好：system（跟随系统）/ light / dark。
 * 实际配色由 app.css 的 light-dark() tokens 提供，这里只负责
 * 把偏好持久化到 localStorage 并写 data-theme 属性控制 color-scheme。
 */
export type ThemePreference = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'splitun-theme';

function readStored(): ThemePreference {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    return raw === 'light' || raw === 'dark' ? raw : 'system';
  } catch {
    return 'system';
  }
}

class ThemeStore {
  preference = $state<ThemePreference>(readStored());

  constructor() {
    this.apply();
  }

  set(preference: ThemePreference): void {
    this.preference = preference;
    try {
      window.localStorage.setItem(STORAGE_KEY, preference);
    } catch {
      // localStorage 不可用（隐私模式等）时仅本次会话生效。
    }
    this.apply();
  }

  /** 在 system → light → dark 间循环，供侧边栏单按钮切换。 */
  cycle(): void {
    const order: ThemePreference[] = ['system', 'light', 'dark'];
    this.set(order[(order.indexOf(this.preference) + 1) % order.length]);
  }

  apply(): void {
    const root = document.documentElement;
    if (this.preference === 'system') {
      delete root.dataset.theme;
    } else {
      root.dataset.theme = this.preference;
    }
  }
}

export const theme = new ThemeStore();
