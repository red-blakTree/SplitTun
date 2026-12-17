<script lang="ts">
  import { onMount } from 'svelte';
  import { getApps, type AppInfo, type Rule } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import { friendlyErrorMessage } from '../lib/errors';
  import Icon from '../lib/Icon.svelte';
  import { nextPriority, rulesStore } from '../lib/rules.svelte';

  type AppFilter = 'all' | 'with-rule' | 'without-rule';

  const FILTER_OPTIONS: { value: AppFilter; label: string }[] = [
    { value: 'all', label: '全部' },
    { value: 'with-rule', label: '已有规则' },
    { value: 'without-rule', label: '未加规则' },
  ];

  let apps = $state<AppInfo[]>([]);
  let loaded = $state(false);
  let loading = $state(false);
  let appsError = $state<string | null>(null);
  let actionError = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let addingPath = $state<string | null>(null);
  let searchQuery = $state('');
  let filter = $state<AppFilter>('all');

  let pendingDelete = $state<Rule | null>(null);
  let deleteError = $state<string | null>(null);

  const rules = $derived(rulesStore.rules);
  const rulesLoaded = $derived(rulesStore.loaded);
  const rulesError = $derived(rulesStore.loadError);
  const busy = $derived(rulesStore.busy || addingPath !== null);

  const appRules = $derived(
    rules.filter((rule) => rule.match.type === 'app').slice().sort((a, b) => a.priority - b.priority),
  );
  const appPatterns = $derived(new Set(appRules.map((rule) => rule.match.pattern)));
  const withRuleCount = $derived(apps.filter((app) => appPatterns.has(app.exe_path)).length);
  const filteredApps = $derived.by(() => {
    const keyword = searchQuery.trim().toLowerCase();
    return apps.filter((app) => {
      if (keyword && !`${app.name} ${app.exe_path}`.toLowerCase().includes(keyword)) {
        return false;
      }
      const hasRule = appPatterns.has(app.exe_path);
      if (filter === 'with-rule') {
        return hasRule;
      }
      if (filter === 'without-rule') {
        return !hasRule;
      }
      return true;
    });
  });

  function sortApps(list: AppInfo[]): AppInfo[] {
    return [...list].sort(
      (a, b) => a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path),
    );
  }

  /** app 规则按可执行文件绝对路径匹配；命令中的路径按 shell 规则加引号。 */
  function launchCommand(exePath: string): string {
    const quoted = /^[A-Za-z0-9_./:@%+=,-]+$/.test(exePath)
      ? exePath
      : `'${exePath.replace(/'/g, "'\\''")}'`;
    return `splitun-launch ${quoted}`;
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

  async function copyCommand(app: AppInfo) {
    actionError = null;
    notice = null;
    const command = launchCommand(app.exe_path);
    try {
      await copyToClipboard(command);
      notice = `已复制启动命令：${command}`;
    } catch (err) {
      actionError = `复制失败，请手动复制：${command}（${friendlyErrorMessage(err)}）`;
    }
  }

  async function load() {
    if (loading) {
      return;
    }
    loading = true;
    appsError = null;
    actionError = null;
    notice = null;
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

  async function addVpnRule(app: AppInfo) {
    if (busy || !rulesLoaded || rulesError !== null) {
      return;
    }
    actionError = null;
    notice = null;
    addingPath = app.exe_path;
    let addedPriority: number | null = null;
    try {
      // 写前由共享规则 store 重新读取最新全表，避免基于过期快照覆盖其他标签页的修改。
      const result = await rulesStore.mutate((latest) => {
        if (
          latest.some((rule) => rule.match.type === 'app' && rule.match.pattern === app.exe_path)
        ) {
          return { error: `“${app.name}”已有匹配 ${app.exe_path} 的 app 规则，未重复添加。` };
        }
        const priority = nextPriority(latest);
        if (priority === null) {
          return { error: '现有规则的最大 priority 过高，无法再按 +10 分配新优先级。' };
        }
        addedPriority = priority;
        const newRule: Rule = {
          match: { type: 'app', pattern: app.exe_path },
          action: 'vpn',
          priority,
          enabled: true,
        };
        return [...latest, newRule];
      });
      if (!result.ok) {
        actionError = result.error ?? '添加 app 规则失败。';
        return;
      }
      notice = `已为“${app.name}”添加 VPN 规则（app ${app.exe_path}${
        addedPriority === null ? '' : `，priority ${addedPriority}`
      }）。`;
    } finally {
      addingPath = null;
    }
  }

  function openDelete(rule: Rule) {
    if (busy) {
      return;
    }
    pendingDelete = rule;
    deleteError = null;
  }

  function cancelDelete() {
    if (busy) {
      return;
    }
    pendingDelete = null;
    deleteError = null;
  }

  async function confirmDelete() {
    if (!pendingDelete || busy) {
      return;
    }
    const target = pendingDelete;
    deleteError = null;
    actionError = null;
    notice = null;
    const result = await rulesStore.mutate((latest) => {
      const stillExists = latest.some(
        (rule) =>
          rule.priority === target.priority &&
          rule.match.type === 'app' &&
          rule.match.pattern === target.match.pattern,
      );
      if (!stillExists) {
        return { error: '该 app 规则已发生变化或不存在，列表已刷新，请检查后重试。' };
      }
      return latest.filter((rule) => rule.priority !== target.priority);
    });
    if (!result.ok) {
      deleteError = result.error ?? '删除 app 规则失败。';
      return;
    }
    pendingDelete = null;
    notice = `已删除 app 规则 ${target.match.pattern}。`;
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">应用选择</h1>
      <p class="page-subtitle">
        展示 daemon 扫描 <code>/proc</code> 得到的当前运行可执行文件，可一键为其创建走 VPN 的
        <code>app</code> 规则（按绝对路径匹配，priority 取现有最大值 + 10）。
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
      <strong>app 规则仅对通过 <code>splitun-launch</code> 启动的进程生效</strong>：直接启动的程序即使命中
      app 规则也不会被分流。请用 <code>splitun-launch &lt;exe&gt;</code> 启动目标程序（下方每个应用都提供可复制的完整命令）。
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
    {#if actionError}
      <div class="banner banner-error" role="alert">
        <span class="banner-icon"><Icon name="alert" size={16} /></span>
        <span class="banner-text">{actionError}</span>
      </div>
    {/if}
    {#if notice}
      <div class="banner banner-success" role="status">
        <span class="banner-icon"><Icon name="check" size={16} /></span>
        <span class="banner-text">{notice}</span>
      </div>
    {/if}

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
            <span class="banner-text">
              无法读取现有规则，暂时不能添加应用规则。请先刷新或重试加载规则。
            </span>
          </div>
        {/if}

        <div class="apps-toolbar">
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
          <span class="muted small apps-count">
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
                  <th>应用</th>
                  <th>可执行文件</th>
                  <th>启动命令（仅经此启动才会命中 app 规则）</th>
                  <th class="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredApps as app (app.exe_path)}
                  <tr>
                    <td class="col-narrow">
                      <span class="app-name">{app.name}</span>
                    </td>
                    <td>
                      <span class="mono break-all">{app.exe_path}</span>
                    </td>
                    <td>
                      <div class="command-cell">
                        <code class="launch-command mono">{launchCommand(app.exe_path)}</code>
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
                      {#if appPatterns.has(app.exe_path)}
                        <span class="badge badge-success">
                          <Icon name="check" size={12} />
                          已有 app 规则
                        </span>
                      {:else}
                        <button
                          type="button"
                          class="btn btn-sm btn-primary"
                          onclick={() => void addVpnRule(app)}
                          disabled={busy || !rulesLoaded || rulesError !== null}
                        >
                          {#if addingPath === app.exe_path}
                            <span class="spinner spinner-sm"></span>
                          {:else}
                            <Icon name="plus" size={14} />
                          {/if}
                          添加 VPN 规则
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
          <h2 class="card-title" id="app-rules-title">已有的应用（app）规则</h2>
          <p class="card-subtitle">
            来自 <code>GET /api/v1/rules</code> 中 <code>match.type = "app"</code> 的规则；删除会通过
            <code>PUT /api/v1/rules</code> 全表替换提交。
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
            onclick={() => void load()}
            disabled={loading || busy}
          >
            重试
          </button>
        </div>
      {:else if appRules.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="shield" size={20} /></span>
          <span class="empty-title">还没有应用规则</span>
          <span class="empty-text">
            在上方列表中点击“添加 VPN 规则”，即可为运行中的应用创建 app 规则；之后用对应的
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
                      title="删除该 app 规则"
                      aria-label={`删除 app 规则 ${rule.match.pattern}`}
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

{#if pendingDelete}
  <ConfirmDialog
    title="删除 app 规则"
    message={`确定删除 app 规则“${pendingDelete.match.pattern}”（priority ${pendingDelete.priority}）吗？删除后会立即写入 daemon。`}
    confirmLabel="删除规则"
    busy={busy}
    error={deleteError}
    onconfirm={() => void confirmDelete()}
    oncancel={cancelDelete}
  />
{/if}

<style>
  .card-banner {
    margin-bottom: 12px;
  }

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

  .apps-toolbar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 12px;
  }

  .search-field {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary);
    font-size: 12.5px;
    font-weight: 600;
  }

  .search-field .search-input {
    width: min(320px, 60vw);
    min-height: 32px;
    padding: 4px 10px;
    font-size: 13px;
  }

  .filter-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .apps-count {
    margin-left: auto;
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

  .priority-value {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 36px;
    padding: 2px 8px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface-2);
    font-size: 12.5px;
    font-variant-numeric: tabular-nums;
  }
</style>
