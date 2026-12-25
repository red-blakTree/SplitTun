<script lang="ts">
  import { onMount } from 'svelte';
  import { getApps, type AppInfo, type Rule, type RuleAction } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import { copyToClipboard } from '../lib/clipboard';
  import { ConfirmController } from '../lib/confirm.svelte';
  import { friendlyErrorMessage } from '../lib/errors';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
  import { toast } from '../lib/toast.svelte';
  import { MAX_PRIORITY, appRuleMatches, nextPriority, rulesStore } from '../lib/rules.svelte';

  type AppFilter = 'all' | 'with-rule' | 'without-rule';

  const FILTER_OPTIONS: { value: AppFilter; label: string }[] = [
    { value: 'all', label: '全部' },
    { value: 'with-rule', label: '已有规则' },
    { value: 'without-rule', label: '未加规则' },
  ];

  interface RuleForm {
    action: RuleAction;
    priority: number | null;
    enabled: boolean;
  }

  let apps = $state<AppInfo[]>([]);
  let loaded = $state(false);
  let loading = $state(false);
  let appsError = $state<string | null>(null);
  let searchQuery = $state('');
  let filter = $state<AppFilter>('all');

  // 已勾选应用的标识（appIdentity），用于批量添加规则。
  let selected = $state<Set<string>>(new Set());

  // 添加规则弹窗；formApps 长度为 1 时是单应用模式，多个时是批量模式。
  let formOpen = $state(false);
  let formApps = $state<AppInfo[]>([]);
  let form = $state<RuleForm>({ action: 'vpn', priority: 10, enabled: true });
  let formError = $state<string | null>(null);
  let saving = $state(false);

  // 删除确认流由共享控制器管理；动作抛错时错误留在确认框内，成功自动关闭。
  const del = new ConfirmController();

  const rules = $derived(rulesStore.rules);
  const rulesLoaded = $derived(rulesStore.loaded);
  const rulesError = $derived(rulesStore.loadError);
  const busy = $derived(rulesStore.busy || saving);
  // 规则读取失败时只禁用“添加规则”相关入口，应用列表本身照常可用。
  const addDisabled = $derived(!rulesLoaded || rulesError !== null);

  const appRules = $derived(
    rules
      .filter((rule) => rule.match.type === 'app' || rule.match.type === 'flatpak')
      .slice()
      .sort((a, b) => a.priority - b.priority),
  );
  const withRuleCount = $derived(
    apps.filter((app) => appRules.some((rule) => appRuleMatches(rule, app))).length,
  );
  const filteredApps = $derived.by(() => {
    const keyword = searchQuery.trim().toLowerCase();
    return apps.filter((app) => {
      if (keyword && !`${app.name} ${appIdentity(app)}`.toLowerCase().includes(keyword)) {
        return false;
      }
      const hasRule = appRules.some((rule) => appRuleMatches(rule, app));
      if (filter === 'with-rule') {
        return hasRule;
      }
      if (filter === 'without-rule') {
        return !hasRule;
      }
      return true;
    });
  });
  const selectedApps = $derived(apps.filter((app) => selected.has(appIdentity(app))));
  const filteredSelectedCount = $derived(
    filteredApps.filter((app) => selected.has(appIdentity(app))).length,
  );
  const allSelected = $derived(
    filteredApps.length > 0 && filteredSelectedCount === filteredApps.length,
  );

  function sortApps(list: AppInfo[]): AppInfo[] {
    return [...list].sort(
      (a, b) => a.name.localeCompare(b.name) || appIdentity(a).localeCompare(appIdentity(b)),
    );
  }

  function appIdentity(app: AppInfo): string {
    return app.flatpak_id ? `flatpak:${app.flatpak_id}` : app.exe_path;
  }

  function quoteShell(value: string): string {
    return /^[A-Za-z0-9_./:@%+=,-]+$/.test(value)
      ? value
      : `'${value.replace(/'/g, "'\\''")}'`;
  }

  /** Flatpak 应用用 `flatpak run <id>` 启动；普通应用直接启动可执行文件。 */
  function launchCommand(app: AppInfo): string {
    if (app.flatpak_id) {
      return `splitun-launch flatpak run ${quoteShell(app.flatpak_id)}`;
    }
    return `splitun-launch ${quoteShell(app.exe_path)}`;
  }

  async function copyCommand(app: AppInfo) {
    const command = launchCommand(app);
    try {
      await copyToClipboard(command);
      toast.success(`已复制启动命令：${command}`);
    } catch (err) {
      toast.error('复制启动命令失败，请手动复制', `${command}（${friendlyErrorMessage(err)}）`);
    }
  }

  async function load() {
    if (loading) {
      return;
    }
    loading = true;
    appsError = null;
    try {
      const [appsResult] = await Promise.allSettled([getApps(), rulesStore.refresh()]);
      if (appsResult.status === 'fulfilled') {
        apps = sortApps(appsResult.value.apps);
      } else {
        appsError = friendlyErrorMessage(appsResult.reason);
      }
    } finally {
      loaded = true;
      loading = false;
    }
  }

  onMount(() => {
    void load();
  });

  function toggleApp(app: AppInfo, checked: boolean) {
    if (checked) {
      selected.add(appIdentity(app));
    } else {
      selected.delete(appIdentity(app));
    }
  }

  /** 全选当前筛选结果；取消全选时清空整个勾选集合。 */
  function toggleSelectAll() {
    if (allSelected) {
      selected = new Set();
    } else {
      selected = new Set([...selected, ...filteredApps.map(appIdentity)]);
    }
  }

  function openAddForm(targets: AppInfo[]) {
    if (busy || addDisabled || targets.length === 0) {
      return;
    }
    const priority = nextPriority(rules);
    if (priority === null) {
      toast.error('现有规则的最大 priority 过高，无法再按 +10 分配新优先级。');
      return;
    }
    formApps = targets;
    form = { action: 'vpn', priority, enabled: true };
    formError = null;
    formOpen = true;
  }

  function closeForm() {
    if (saving) {
      return;
    }
    formOpen = false;
    formError = null;
  }

  async function submitForm(event: SubmitEvent) {
    event.preventDefault();
    if (saving || busy) {
      return;
    }
    const priority = form.priority;
    if (
      priority === null ||
      !Number.isInteger(priority) ||
      priority < 0 ||
      priority > MAX_PRIORITY
    ) {
      formError = `priority 必须是 0 到 ${MAX_PRIORITY} 之间的整数。`;
      return;
    }

    const targets = formApps;
    const single = targets.length === 1;
    const { action, enabled } = form;
    // 按列表顺序分配：第 i 个应用的候选 priority 为起始值 + 10 * i。
    let addedCount = 0;
    let lastPriority: number | null = null;
    const skipped: string[] = [];

    saving = true;
    formError = null;
    try {
      // 写前由共享规则 store 重新读取最新全表，避免基于过期快照覆盖其他标签页的修改。
      const result = await rulesStore.mutate((latest) => {
        const next = [...latest];
        skipped.length = 0;
        addedCount = 0;
        lastPriority = null;
        for (let i = 0; i < targets.length; i += 1) {
          const app = targets[i];
          const assigned = priority + 10 * i;
          if (assigned > MAX_PRIORITY) {
            skipped.push(`“${app.name}”的候选 priority ${assigned} 超出上限`);
            continue;
          }
          if (next.some((rule) => appRuleMatches(rule, app))) {
            skipped.push(`“${app.name}”已有匹配 ${appIdentity(app)} 的应用规则`);
            continue;
          }
          if (next.some((rule) => rule.priority === assigned)) {
            skipped.push(`“${app.name}”的 priority ${assigned} 已被其他规则占用`);
            continue;
          }
          const newRule: Rule = app.flatpak_id
            ? {
                match: { type: 'flatpak', pattern: app.flatpak_id },
                action,
                priority: assigned,
                enabled,
              }
            : {
                match: { type: 'app', pattern: app.exe_path },
                action,
                priority: assigned,
                enabled,
              };
          next.push(newRule);
          addedCount += 1;
          lastPriority = assigned;
        }
        if (addedCount === 0) {
          return { error: `${skipped[0] ?? '未添加任何规则'}，未做任何修改。` };
        }
        return next;
      });
      if (!result.ok) {
        formError = result.error ?? '添加应用规则失败。';
        return;
      }
      formOpen = false;
      if (single) {
        const ruleLabel = `priority ${lastPriority ?? priority} · ${action === 'vpn' ? '走 VPN' : '直连'}`;
        toast.success(`已为“${targets[0].name}”添加应用规则（${ruleLabel}）。`);
      } else if (skipped.length === 0) {
        toast.success(`已为 ${addedCount} 个应用添加规则。`);
      } else {
        toast.success(
          `已添加 ${addedCount} 条规则，跳过 ${skipped.length} 个应用：${skipped.join('；')}。`,
        );
      }
      selected = new Set();
    } finally {
      saving = false;
    }
  }

  function openDelete(rule: Rule) {
    if (busy) {
      return;
    }
    del.confirm(
      {
        title: '删除应用规则',
        message: `确定删除应用规则“${rule.match.pattern}”（${rule.match.type}，priority ${rule.priority}）吗？删除后会立即写入 daemon。`,
        confirmLabel: '删除规则',
      },
      async () => {
        const result = await rulesStore.mutate((latest) => {
          const stillExists = latest.some(
            (item) =>
              item.priority === rule.priority &&
              item.match.type === rule.match.type &&
              item.match.pattern === rule.match.pattern,
          );
          if (!stillExists) {
            return { error: '该应用规则已发生变化或不存在，列表已刷新，请检查后重试。' };
          }
          return latest.filter((item) => item.priority !== rule.priority);
        });
        if (!result.ok) {
          throw new Error(result.error ?? '删除应用规则失败。');
        }
        toast.success(`已删除应用规则 ${rule.match.pattern}。`);
      },
    );
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">应用选择</h1>
      <p class="page-subtitle">
        展示 daemon 扫描 <code>/proc</code> 得到的当前运行可执行文件与 Flatpak 应用，可为单个或多个应用创建走
        VPN / 直连的 <code>app</code> / <code>flatpak</code> 规则（priority 默认取现有最大值 + 10）。
      </p>
    </div>
    <div class="page-actions">
      <button
        class="btn"
        type="button"
        onclick={() => void load()}
        disabled={loading || busy}
      >
        {#if loading}
          <span class="spinner spinner-sm"></span>
        {:else}
          <Icon name="refresh" size={15} />
        {/if}
        刷新
      </button>
    </div>
  </header>

  <div class="banner banner-info launch-hint" role="note">
    <span class="banner-icon"><Icon name="info" size={16} /></span>
    <span class="banner-text">
      <strong>应用规则仅对通过 <code>splitun-launch</code> 启动的进程生效</strong>：直接启动的程序即使命中
      规则也不会被分流。普通应用使用 <code>splitun-launch &lt;exe&gt;</code>，Flatpak 应用使用
      <code>splitun-launch flatpak run &lt;app-id&gt;</code>（下方每个应用都提供可复制的完整命令）。
      <strong>无需先连接 VPN</strong>：连接前或连接中使用均可，连接建立后自动生效；DNS 也按应用规则解析。
    </span>
  </div>

  {#if !loaded}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在读取运行中的应用与规则…
      </div>
    </div>
  {:else}
    <section class="card" aria-labelledby="running-apps-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="running-apps-title">运行中的应用</h2>
          <p class="card-subtitle">按可执行文件路径去重，列表为 daemon 读取时的快照。</p>
        </div>
        {#if !appsError}
          <span class="badge badge-neutral">{apps.length} 个</span>
        {/if}
      </div>

      {#if appsError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">读取运行应用失败：{appsError}</span>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => void load()}
            disabled={loading || busy}
          >
            重试
          </button>
        </div>
      {:else if apps.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="grid" size={20} /></span>
          <span class="empty-title">没有可显示的运行应用</span>
          <span class="empty-text">daemon 未返回可执行文件，可能读取 /proc 失败或当前环境受限。</span>
        </div>
      {:else}
        {#if rulesError}
          <div class="banner banner-warning card-banner" role="status">
            <span class="banner-icon"><Icon name="info" size={16} /></span>
            <span class="banner-text">无法读取现有规则，暂时不能添加应用规则，请重试加载规则。</span>
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onclick={() => void rulesStore.refresh()}
              disabled={rulesStore.loading}
            >
              重试
            </button>
          </div>
        {/if}

        <div class="toolbar">
          <label class="search-field">
            搜索
            <input
              class="input search-input"
              type="search"
              bind:value={searchQuery}
              placeholder="按应用名称或可执行文件路径搜索"
              aria-label="搜索应用名称或路径"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <div class="filter-group" role="group" aria-label="按规则状态过滤应用">
            {#each FILTER_OPTIONS as option (option.value)}
              <button
                type="button"
                class="btn btn-sm"
                class:btn-primary={filter === option.value}
                aria-pressed={filter === option.value}
                onclick={() => (filter = option.value)}
              >
                {option.label}
              </button>
            {/each}
          </div>
          {#if selectedApps.length > 0}
            <button
              type="button"
              class="btn btn-sm btn-primary"
              onclick={() => openAddForm(selectedApps)}
              disabled={busy || addDisabled}
            >
              <Icon name="plus" size={14} />
              为 {selectedApps.length} 个应用添加规则
            </button>
          {/if}
          <span class="toolbar-count">
            显示 {filteredApps.length} / {apps.length} 个 · 已有规则 {withRuleCount} 个
          </span>
        </div>

        {#if filteredApps.length === 0}
          <div class="empty-state">
            <span class="empty-icon"><Icon name="grid" size={20} /></span>
            <span class="empty-title">没有匹配的应用</span>
            <span class="empty-text">调整搜索关键词或规则状态过滤条件后重试。</span>
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => {
                searchQuery = '';
                filter = 'all';
              }}
            >
              清除筛选
            </button>
          </div>
        {:else}
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th class="col-check">
                    <input
                      type="checkbox"
                      aria-label="全选当前显示的应用"
                      checked={allSelected}
                      indeterminate={!allSelected && filteredSelectedCount > 0}
                      onchange={toggleSelectAll}
                    />
                  </th>
                  <th>应用</th>
                  <th>应用标识</th>
                  <th>启动命令（仅经此启动才会命中应用规则）</th>
                  <th class="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredApps as app (appIdentity(app))}
                  <tr>
                    <td class="col-check">
                      <input
                        type="checkbox"
                        aria-label={`选择 ${app.name}`}
                        checked={selected.has(appIdentity(app))}
                        onchange={(event) => toggleApp(app, event.currentTarget.checked)}
                      />
                    </td>
                    <td class="col-narrow">
                      <span class="app-name">{app.name}</span>
                    </td>
                    <td>
                      <span class="mono break-all">{appIdentity(app)}</span>
                    </td>
                    <td>
                      <div class="command-cell">
                        <code class="launch-command mono">{launchCommand(app)}</code>
                        <button
                          type="button"
                          class="btn btn-sm"
                          title="复制启动命令"
                          aria-label={`复制 ${app.name} 的启动命令`}
                          onclick={() => void copyCommand(app)}
                        >
                          复制
                        </button>
                      </div>
                    </td>
                    <td class="col-actions">
                      {#if appRules.some((rule) => appRuleMatches(rule, app))}
                        <span class="badge badge-success">
                          <Icon name="check" size={12} />
                          已有应用规则
                        </span>
                      {:else}
                        <button
                          type="button"
                          class="btn btn-sm btn-primary"
                          onclick={() => openAddForm([app])}
                          disabled={busy || addDisabled}
                        >
                          <Icon name="plus" size={14} />
                          添加规则
                        </button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {/if}
    </section>

    <section class="card" aria-labelledby="app-rules-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="app-rules-title">已有的应用规则</h2>
          <p class="card-subtitle">
            来自 <code>GET /api/v1/rules</code> 中 <code>match.type = "app"</code> 或
            <code>"flatpak"</code> 的规则；删除会通过 <code>PUT /api/v1/rules</code> 全表替换提交。
          </p>
        </div>
        {#if !rulesError}
          <span class="badge badge-neutral">{appRules.length} 条</span>
        {/if}
      </div>

      {#if rulesError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">读取规则失败：{rulesError}</span>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => void rulesStore.refresh()}
            disabled={rulesStore.loading}
          >
            重试
          </button>
        </div>
      {:else if appRules.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="shield" size={20} /></span>
          <span class="empty-title">还没有应用规则</span>
          <span class="empty-text">
            在上方列表中点击“添加规则”，即可为运行中的应用或 Flatpak 应用创建规则；之后用对应的
            <code>splitun-launch</code> 命令启动该应用才会生效。
          </span>
        </div>
      {:else}
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Priority</th>
                <th>匹配模式</th>
                <th>动作</th>
                <th>启用</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {#each appRules as rule (rule.priority)}
                <tr>
                  <td class="col-narrow">
                    <span class="priority-value mono">{rule.priority}</span>
                  </td>
                  <td>
                    <span class="badge badge-neutral">
                      {rule.match.type === 'flatpak' ? 'Flatpak' : '应用'}
                    </span>
                    <span class="mono break-all">{rule.match.pattern}</span>
                  </td>
                  <td class="col-narrow">
                    <span class="badge {rule.action === 'vpn' ? 'badge-info' : 'badge-neutral'}">
                      {rule.action === 'vpn' ? 'vpn · 走 VPN' : 'direct · 直连'}
                    </span>
                  </td>
                  <td class="col-narrow">
                    <span class="badge {rule.enabled ? 'badge-success' : 'badge-neutral'}">
                      {rule.enabled ? '启用' : '禁用'}
                    </span>
                  </td>
                  <td class="col-actions">
                    <button
                      type="button"
                      class="icon-btn danger"
                      title="删除该应用规则"
                      aria-label={`删除应用规则 ${rule.match.pattern}`}
                      onclick={() => openDelete(rule)}
                      disabled={busy}
                    >
                      <Icon name="trash" size={16} />
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</div>

{#if formOpen}
  <Modal
    title={formApps.length === 1
      ? `为“${formApps[0].name}”添加规则`
      : `为 ${formApps.length} 个应用添加规则`}
    onclose={closeForm}
    dismissible={!saving}
    width="520px"
  >
    <form class="rule-form" onsubmit={submitForm}>
      <div class="form-grid">
        <div class="field field-full">
          目标应用
          <div class="target-info">
            {#if formApps.length === 1}
              <span class="app-name">{formApps[0].name}</span>
              <span class="mono break-all">{appIdentity(formApps[0])}</span>
              <span class="hint">
                将创建 {formApps[0].flatpak_id ? 'flatpak（按应用 ID）' : 'app（按可执行文件路径）'} 规则。
              </span>
            {:else}
              已勾选 {formApps.length} 个应用，将按列表顺序依次分配起始 priority、起始值 +10、起始值
              +20……已有匹配规则或 priority 冲突的应用会被跳过。
            {/if}
          </div>
        </div>
        <label class="field">
          动作
          <select class="select" bind:value={form.action} disabled={saving} data-autofocus>
            <option value="vpn">走 VPN（vpn）</option>
            <option value="direct">直连（direct）</option>
          </select>
          <span class="hint">命中规则的应用流量走 VPN 或保持直连。</span>
        </label>
        <label class="field">
          Priority
          <input
            class="input"
            type="number"
            min="0"
            step="1"
            bind:value={form.priority}
            disabled={saving}
          />
          <span class="hint">数值越小越先匹配；全部规则中必须唯一。</span>
        </label>
        <div class="field">
          启用状态
          <label class="switch">
            <input
              type="checkbox"
              aria-label="启用状态"
              bind:checked={form.enabled}
              disabled={saving}
            />
            <span class="switch-track" aria-hidden="true"></span>
            <span>{form.enabled ? '启用' : '禁用'}</span>
          </label>
        </div>
      </div>
      {#if formError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{formError}</span>
        </div>
      {/if}
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick={closeForm} disabled={saving}>
          取消
        </button>
        <button type="submit" class="btn btn-primary" disabled={saving}>
          {#if saving}
            <span class="spinner spinner-sm"></span>
          {/if}
          {formApps.length === 1 ? '添加规则' : `为 ${formApps.length} 个应用添加规则`}
        </button>
      </div>
    </form>
  </Modal>
{/if}

{#if del.open}
  <ConfirmDialog
    title={del.title}
    message={del.message}
    confirmLabel={del.confirmLabel}
    busy={del.busy}
    error={del.error}
    onconfirm={() => void del.accept()}
    oncancel={() => del.cancel()}
  />
{/if}

<style>
  .launch-hint {
    align-items: flex-start;
  }

  .launch-hint code,
  .launch-command {
    padding: 1px 5px;
    border: 1px solid var(--border);
    border-radius: 5px;
    background: var(--surface-2);
    font-size: 12px;
  }

  .launch-command {
    display: inline-block;
    max-width: 100%;
    color: var(--text-secondary);
    overflow-wrap: anywhere;
  }

  .col-check {
    width: 36px;
    text-align: center;
  }

  .command-cell {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .app-name {
    font-weight: 600;
  }

  .rule-form {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .target-info {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-top: 4px;
  }
</style>
