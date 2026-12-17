<script lang="ts">
  import { onMount } from 'svelte';
  import {
    errorMessage,
    getApps,
    getRules,
    replaceRules,
    type AppInfo,
    type Rule,
  } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import Icon from '../lib/Icon.svelte';

  const MAX_PRIORITY = 4_294_967_295;

  let apps = $state<AppInfo[]>([]);
  let rules = $state<Rule[]>([]);
  let loaded = $state(false);
  let loading = $state(false);
  let appsError = $state<string | null>(null);
  let rulesError = $state<string | null>(null);
  let rulesLoaded = $state(false);
  let actionError = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let busy = $state(false);
  let addingPath = $state<string | null>(null);

  let pendingDelete = $state<Rule | null>(null);
  let deleteError = $state<string | null>(null);

  const appRules = $derived(
    rules
      .filter((rule) => rule.match.type === 'app')
      .slice()
      .sort((a, b) => a.priority - b.priority),
  );
  const appPatterns = $derived(new Set(appRules.map((rule) => rule.match.pattern)));

  function sortApps(list: AppInfo[]): AppInfo[] {
    return [...list].sort(
      (a, b) => a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path),
    );
  }

  function sortRules(list: Rule[]): Rule[] {
    return [...list].sort((a, b) => a.priority - b.priority);
  }

  function cloneRules(list: Rule[]): Rule[] {
    return list.map((rule) => ({ ...rule, match: { ...rule.match } }));
  }

  async function load() {
    if (loading) {
      return;
    }
    loading = true;
    appsError = null;
    rulesError = null;
    try {
      const [appsResult, rulesResult] = await Promise.allSettled([getApps(), getRules()]);
      if (appsResult.status === 'fulfilled') {
        apps = sortApps(appsResult.value.apps);
      } else {
        appsError = errorMessage(appsResult.reason);
      }
      if (rulesResult.status === 'fulfilled') {
        rules = sortRules(rulesResult.value.rules);
        rulesLoaded = true;
      } else {
        rulesError = errorMessage(rulesResult.reason);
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
    if (busy || addingPath !== null) {
      return;
    }
    busy = true;
    addingPath = app.exe_path;
    actionError = null;
    notice = null;
    const previous = cloneRules(rules);
    try {
      // 先读取最新全表，再以最大 priority + 10 分配新规则，最后 PUT 全表替换。
      const latest = await getRules();
      const latestRules = sortRules(latest.rules);
      rules = latestRules;
      rulesLoaded = true;
      rulesError = null;

      if (
        latestRules.some(
          (rule) => rule.match.type === 'app' && rule.match.pattern === app.exe_path,
        )
      ) {
        actionError = `“${app.name}”已有匹配 ${app.exe_path} 的 app 规则，未重复添加。`;
        return;
      }

      const maxPriority = latestRules.reduce((max, rule) => Math.max(max, rule.priority), 0);
      if (maxPriority > MAX_PRIORITY - 10) {
        actionError = '现有规则的最大 priority 过高，无法再按 +10 分配新优先级。';
        return;
      }

      const newRule: Rule = {
        match: { type: 'app', pattern: app.exe_path },
        action: 'vpn',
        priority: maxPriority + 10,
        enabled: true,
      };
      const next = [...latestRules, newRule];
      rules = sortRules(next);
      const response = await replaceRules(next);
      rules = sortRules(response.rules);
      notice = `已为“${app.name}”添加 VPN 规则（app ${app.exe_path}，priority ${newRule.priority}）。`;
    } catch (err) {
      // 请求或 daemon 校验失败：回滚界面状态并显示错误。
      rules = previous;
      actionError = errorMessage(err);
    } finally {
      busy = false;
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
    busy = true;
    deleteError = null;
    actionError = null;
    notice = null;
    const previous = cloneRules(rules);
    try {
      const latest = await getRules();
      const latestRules = sortRules(latest.rules);
      rules = latestRules;
      rulesLoaded = true;
      rulesError = null;

      const stillExists = latestRules.some(
        (rule) =>
          rule.priority === target.priority &&
          rule.match.type === 'app' &&
          rule.match.pattern === target.match.pattern,
      );
      if (!stillExists) {
        deleteError = '该 app 规则已发生变化或不存在，列表已刷新，请检查后重试。';
        return;
      }

      const next = latestRules.filter((rule) => rule.priority !== target.priority);
      rules = sortRules(next);
      const response = await replaceRules(next);
      rules = sortRules(response.rules);
      pendingDelete = null;
      notice = `已删除 app 规则 ${target.match.pattern}。`;
    } catch (err) {
      rules = previous;
      deleteError = errorMessage(err);
    } finally {
      busy = false;
    }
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
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>应用</th>
                <th>可执行文件</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {#each apps as app (app.exe_path)}
                <tr>
                  <td class="col-narrow">
                    <span class="app-name">{app.name}</span>
                  </td>
                  <td>
                    <span class="mono break-all">{app.exe_path}</span>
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
          <span class="empty-text">在上方列表中点击“添加 VPN 规则”，即可为运行中的应用创建 app 规则。</span>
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
