// 共享的分流规则 store：Rules 与 Apps 页面共用同一份规则全表。
// 所有修改都遵循“先 GET 读取最新全表 → 计算新全表 → 单次 PUT 全表替换”，
// 尽量缩小基于过期快照写入的窗口；后端目前没有条件更新，跨标签页仍可能覆盖。
import { getRules, replaceRules, type AppInfo, type Rule } from './api';
import { friendlyErrorMessage } from './errors';

export const MAX_PRIORITY = 4_294_967_295;

export function sortRules(list: Rule[]): Rule[] {
  return [...list].sort((a, b) => a.priority - b.priority);
}

export function cloneRules(list: Rule[]): Rule[] {
  return list.map((rule) => ({ ...rule, match: { ...rule.match } }));
}

/** 新规则的默认 priority：现有最大值 + 10；超出上限时返回 null。 */
export function nextPriority(list: Rule[]): number | null {
  const max = list.reduce((value, rule) => Math.max(value, rule.priority), 0);
  return max > MAX_PRIORITY - 10 ? null : max + 10;
}

/**
 * 与 daemon 的应用规则语义一致：
 * - flatpak 规则匹配 Flatpak 应用 ID；
 * - app 规则带 / 匹配绝对路径，否则匹配可执行文件 basename；
 * - Flatpak 应用运行时由 `flatpak run` 启动，`app` 规则另按 flatpak 宿主可执行文件匹配，
 *   因此名单中的 Flatpak 条目只与 flatpak 规则对应。
 */
export function appRuleMatches(
  rule: Rule,
  app: Pick<AppInfo, 'exe_path' | 'flatpak_id'>,
): boolean {
  if (rule.match.type === 'flatpak') {
    return app.flatpak_id != null && rule.match.pattern === app.flatpak_id;
  }
  if (rule.match.type !== 'app' || app.flatpak_id != null) {
    return false;
  }
  const pattern = rule.match.pattern;
  if (pattern.includes('/')) {
    return pattern === app.exe_path;
  }
  return pattern === app.exe_path.slice(app.exe_path.lastIndexOf('/') + 1);
}

/** change 返回新规则表；返回 { error } 表示放弃本次修改（不发送 PUT）。 */
export type RuleChange = (latest: Rule[]) => Rule[] | { error: string };

export interface RuleEditResult {
  ok: boolean;
  error: string | null;
}

class RulesStore {
  rules = $state<Rule[]>([]);
  loaded = $state(false);
  loading = $state(false);
  busy = $state(false);
  loadError = $state<string | null>(null);

  #refreshPromise: Promise<string | null> | null = null;
  #revision = 0;

  /** 读取最新全表；返回中文错误文本，成功时为 null。并发调用共享同一次请求。 */
  async refresh(): Promise<string | null> {
    if (this.busy) {
      return null;
    }
    if (this.#refreshPromise) {
      return this.#refreshPromise;
    }
    const revision = this.#revision;
    this.loading = true;
    this.loadError = null;
    const request = (async () => {
      try {
        const response = await getRules();
        if (this.#revision !== revision) {
          return null;
        }
        this.rules = sortRules(response.rules);
        this.loaded = true;
        return null;
      } catch (err) {
        const message = friendlyErrorMessage(err);
        this.loadError = message;
        return message;
      }
    })();
    this.#refreshPromise = request;
    try {
      return await request;
    } finally {
      if (this.#refreshPromise === request) {
        this.#refreshPromise = null;
        this.loading = false;
      }
    }
  }

  /**
   * 读取 daemon 的最新全表并应用 change。界面先展示修改后的结果（乐观更新），
   * PUT 失败或 daemon 校验失败时回滚到本次读取到的最新全表并返回错误。
   */
  async mutate(change: RuleChange): Promise<RuleEditResult> {
    if (this.busy) {
      return { ok: false, error: '已有规则修改正在进行，请稍后重试。' };
    }
    this.busy = true;
    this.#revision += 1;
    try {
      let latest: Rule[];
      try {
        latest = sortRules((await getRules()).rules);
      } catch (err) {
        return { ok: false, error: friendlyErrorMessage(err) };
      }
      this.rules = latest;
      this.loaded = true;
      this.loadError = null;

      const outcome = change(cloneRules(latest));
      if (!Array.isArray(outcome)) {
        return { ok: false, error: outcome.error };
      }
      const next = sortRules(outcome);
      this.rules = next;
      try {
        const response = await replaceRules(next);
        this.rules = sortRules(response.rules);
        return { ok: true, error: null };
      } catch (err) {
        this.rules = latest;
        return { ok: false, error: friendlyErrorMessage(err) };
      }
    } finally {
      this.busy = false;
    }
  }
}

export const rulesStore = new RulesStore();
