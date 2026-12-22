<script lang="ts">
  import { onMount } from 'svelte';
  import type { Rule, RuleAction, RuleMatchType } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
  import { MAX_PRIORITY, nextPriority, rulesStore, sortRules } from '../lib/rules.svelte';

  interface RuleForm {
    matchType: RuleMatchType;
    pattern: string;
    action: RuleAction;
    priority: number | null;
    enabled: boolean;
  }

  function matchTypeLabel(type: RuleMatchType): string {
    if (type === 'domain') {
      return '域名';
    }
    if (type === 'flatpak') {
      return 'Flatpak';
    }
    return '应用';
  }

  const rules = $derived(rulesStore.rules);
  const loaded = $derived(rulesStore.loaded);
  const loading = $derived(rulesStore.loading);
  const busy = $derived(rulesStore.busy);
  const loadError = $derived(rulesStore.loadError);

  let searchQuery = $state('');
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  let formOpen = $state(false);
  let editingPriority = $state<number | null>(null);
  /** 打开编辑框时该规则的匹配标识，用于在最新全表中确认目标未被其他标签页替换。 */
  let editingMatch = $state<{ type: RuleMatchType; pattern: string } | null>(null);
  let form = $state<RuleForm>({
    matchType: 'domain',
    pattern: '',
    action: 'vpn',
    priority: 10,
    enabled: true,
  });
  let formError = $state<string | null>(null);
  let saving = $state(false);

  let pendingDelete = $state<Rule | null>(null);
  let deleteError = $state<string | null>(null);

  const indexByPriority = $derived(new Map(rules.map((rule, index) => [rule.priority, index])));
  const filteredRules = $derived.by(() => {
    const keyword = searchQuery.trim().toLowerCase();
    if (!keyword) {
      return rules;
    }
    return rules.filter((rule) => {
      const typeLabel = matchTypeLabel(rule.match.type);
      const actionLabel = rule.action === 'vpn' ? 'vpn 走vpn' : 'direct 直连';
      return `${rule.match.pattern} ${rule.match.type} ${typeLabel} ${rule.action} ${actionLabel} ${rule.priority}`
        .toLowerCase()
        .includes(keyword);
    });
  });

  async function load() {
    if (loading) {
      return;
    }
    error = null;
    notice = null;
    await rulesStore.refresh();
  }

  onMount(() => {
    void load();
  });

  async function toggleEnabled(rule: Rule, enabled: boolean) {
    if (busy) {
      return;
    }
    error = null;
    notice = null;
    const result = await rulesStore.mutate((latest) => {
      const target = latest.find(
        (item) =>
          item.priority === rule.priority &&
          item.match.type === rule.match.type &&
          item.match.pattern === rule.match.pattern,
      );
      if (!target) {
        return { error: '该规则已发生变化或不存在，规则列表已刷新，请检查后重试。' };
      }
      target.enabled = enabled;
      return latest;
    });
    if (!result.ok) {
      error = result.error ?? '更新规则启用状态失败。';
    }
  }

  async function moveRule(rule: Rule, direction: -1 | 1) {
    if (busy) {
      return;
    }
    error = null;
    notice = null;
    const result = await rulesStore.mutate((latest) => {
      const sorted = sortRules(latest);
      const index = sorted.findIndex(
        (item) =>
          item.priority === rule.priority &&
          item.match.type === rule.match.type &&
          item.match.pattern === rule.match.pattern,
      );
      if (index === -1) {
        return { error: '该规则已发生变化或不存在，规则列表已刷新，请检查后重试。' };
      }
      const targetIndex = index + direction;
      if (targetIndex < 0 || targetIndex >= sorted.length) {
        return { error: '规则已到达列表边界，规则列表已刷新。' };
      }
      const current = sorted[index];
      const neighbor = sorted[targetIndex];
      // 只交换相邻两条规则的 priority，保持全表 priority 唯一；本次操作只提交一次 PUT。
      [current.priority, neighbor.priority] = [neighbor.priority, current.priority];
      return sorted;
    });
    if (!result.ok) {
      error = result.error ?? '调整规则顺序失败。';
    }
  }

  function openCreate() {
    if (busy || !loaded) {
      return;
    }
    const priority = nextPriority(rules);
    if (priority === null) {
      error = '现有规则的最大 priority 过高，无法再按 +10 分配新优先级。请手动编辑优先级后重试。';
      return;
    }
    editingPriority = null;
    editingMatch = null;
    form = {
      matchType: 'domain',
      pattern: '',
      action: 'vpn',
      priority,
      enabled: true,
    };
    formError = null;
    formOpen = true;
  }

  function openEdit(rule: Rule) {
    if (busy) {
      return;
    }
    editingPriority = rule.priority;
    editingMatch = { type: rule.match.type, pattern: rule.match.pattern };
    form = {
      matchType: rule.match.type,
      pattern: rule.match.pattern,
      action: rule.action,
      priority: rule.priority,
      enabled: rule.enabled,
    };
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
    const pattern = form.pattern.trim();
    if (!pattern) {
      formError = '匹配模式不能为空。';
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

    const newRule: Rule = {
      match: { type: form.matchType, pattern },
      action: form.action,
      priority,
      enabled: form.enabled,
    };
    const editing = editingPriority;
    const editingSnapshot = editingMatch;

    saving = true;
    formError = null;
    error = null;
    notice = null;
    try {
      const result = await rulesStore.mutate((latest) => {
        if (editing === null) {
          if (latest.some((rule) => rule.priority === priority)) {
            return {
              error: `priority ${priority} 已被其他规则使用，全部规则中的 priority 必须唯一。`,
            };
          }
          return [...latest, newRule];
        }

        if (
          editingSnapshot === null ||
          !latest.some(
            (rule) =>
              rule.priority === editing &&
              rule.match.type === editingSnapshot.type &&
              rule.match.pattern === editingSnapshot.pattern,
          )
        ) {
          return { error: '要编辑的规则已不存在或已被其他修改替换，请关闭对话框后刷新列表。' };
        }
        if (
          latest.some(
            (rule) => rule.priority === priority && rule.priority !== editing,
          )
        ) {
          return {
            error: `priority ${priority} 已被其他规则使用，全部规则中的 priority 必须唯一。`,
          };
        }
        return latest.map((rule) => (rule.priority === editing ? newRule : rule));
      });
      if (!result.ok) {
        formError = result.error ?? '规则保存失败。';
        return;
      }
      notice = editing === null ? '规则已添加。' : '规则已更新。';
      formOpen = false;
    } finally {
      saving = false;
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
    error = null;
    notice = null;
    const result = await rulesStore.mutate((latest) => {
      if (
        !latest.some(
          (rule) =>
            rule.priority === target.priority &&
            rule.match.type === target.match.type &&
            rule.match.pattern === target.match.pattern,
        )
      ) {
        return { error: '该规则已发生变化或不存在，列表已刷新，请检查后重试。' };
      }
      return latest.filter((rule) => rule.priority !== target.priority);
    });
    if (!result.ok) {
      deleteError = result.error ?? '删除规则失败。';
      return;
    }
    pendingDelete = null;
    notice = '规则已删除。';
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">分流规则</h1>
      <p class="page-subtitle">
        按 priority 升序匹配，先命中先生效，未命中默认直连。所有修改都先读取最新全表、再通过
        <code>PUT /api/v1/rules</code> 全表替换提交；若 daemon 校验失败，界面会回滚并显示错误。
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
      <button
        class="btn btn-primary"
        type="button"
        onclick={openCreate}
        disabled={!loaded || loading || busy}
      >
        <Icon name="plus" size={16} />
        新增规则
      </button>
    </div>
  </header>

  <section class="card">
    {#if loading && !loaded}
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载规则…
      </div>
    {:else if !loaded}
      <div class="empty-state">
        <span class="empty-icon"><Icon name="alert" size={20} /></span>
        <span class="empty-title">无法加载规则</span>
        <span class="empty-text">{loadError ?? '未知错误'}</span>
        <button class="btn btn-sm" type="button" onclick={() => void load()}>重试</button>
      </div>
    {:else}
      {#if loadError}
        <div class="card-banner banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">读取规则失败：{loadError}</span>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => void load()}
            disabled={busy || loading}
          >
            重新读取
          </button>
        </div>
      {/if}
      {#if error}
        <div class="card-banner banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{error}（界面已回滚到本次修改前的状态）</span>
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => void load()}
            disabled={busy || loading}
          >
            重新读取
          </button>
        </div>
      {/if}
      {#if notice}
        <div class="card-banner banner banner-success" role="status">
          <span class="banner-icon"><Icon name="check" size={16} /></span>
          <span class="banner-text">{notice}</span>
        </div>
      {/if}

      {#if rules.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="list" size={20} /></span>
          <span class="empty-title">还没有分流规则</span>
          <span class="empty-text">
            默认所有流量直连。点击右上角“新增规则”添加域名、应用或 Flatpak 规则。
          </span>
        </div>
      {:else}
        <div class="rules-toolbar">
          <label class="search-field">
            搜索
            <input
              class="input search-input"
              type="search"
              bind:value={searchQuery}
              placeholder="按匹配模式、类型或动作搜索"
              aria-label="搜索分流规则"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          {#if searchQuery.trim()}
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onclick={() => (searchQuery = '')}
            >
              清除搜索
            </button>
          {/if}
          <span class="muted small rules-count">
            显示 {filteredRules.length} / 共 {rules.length} 条
          </span>
        </div>

        {#if filteredRules.length === 0}
          <div class="empty-state">
            <span class="empty-icon"><Icon name="list" size={20} /></span>
            <span class="empty-title">没有匹配的规则</span>
            <span class="empty-text">清除搜索关键词后即可查看全部规则。</span>
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => (searchQuery = '')}
            >
              清除搜索
            </button>
          </div>
        {:else}
          <p class="table-note muted small">
            共 {rules.length} 条规则，按 priority 升序显示。上移 / 下移会交换相邻两条规则的 priority；每次修改都会先读取最新全表，再以单次
            PUT 提交。
          </p>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Priority</th>
                  <th>类型</th>
                  <th>匹配模式</th>
                  <th>动作</th>
                  <th>启用</th>
                  <th class="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredRules as rule (rule.priority)}
                  <tr>
                    <td class="col-narrow">
                      <span class="priority-value mono">{rule.priority}</span>
                    </td>
                    <td class="col-narrow">
                      <span class="badge {rule.match.type === 'domain' ? 'badge-info' : 'badge-warning'}">
                        {matchTypeLabel(rule.match.type)}
                        <span class="mono">{rule.match.type}</span>
                      </span>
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
                      <label class="switch">
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onchange={(event) => void toggleEnabled(rule, event.currentTarget.checked)}
                          disabled={busy}
                          aria-label={`${rule.match.pattern} 的启用状态`}
                        />
                        <span class="switch-track" aria-hidden="true"></span>
                        <span>{rule.enabled ? '启用' : '禁用'}</span>
                      </label>
                    </td>
                    <td class="col-actions">
                      <div class="row-actions">
                        <button
                          type="button"
                          class="icon-btn"
                          title="上移（与上一条规则交换 priority）"
                          aria-label="上移"
                          onclick={() => void moveRule(rule, -1)}
                          disabled={busy || (indexByPriority.get(rule.priority) ?? 0) === 0}
                        >
                          <Icon name="up" size={16} />
                        </button>
                        <button
                          type="button"
                          class="icon-btn"
                          title="下移（与下一条规则交换 priority）"
                          aria-label="下移"
                          onclick={() => void moveRule(rule, 1)}
                          disabled={
                            busy ||
                            (indexByPriority.get(rule.priority) ?? 0) >= rules.length - 1
                          }
                        >
                          <Icon name="down" size={16} />
                        </button>
                        <button
                          type="button"
                          class="icon-btn"
                          title="编辑规则"
                          aria-label="编辑规则"
                          onclick={() => openEdit(rule)}
                          disabled={busy}
                        >
                          <Icon name="edit" size={16} />
                        </button>
                        <button
                          type="button"
                          class="icon-btn danger"
                          title="删除规则"
                          aria-label="删除规则"
                          onclick={() => openDelete(rule)}
                          disabled={busy}
                        >
                          <Icon name="trash" size={16} />
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {/if}
    {/if}
  </section>
</div>

{#if formOpen}
  <Modal
    title={editingPriority === null ? '新增分流规则' : '编辑分流规则'}
    onclose={closeForm}
    dismissible={!saving}
    width="520px"
  >
    <form class="rule-form" onsubmit={submitForm}>
      <div class="form-grid">
        <label class="field">
          匹配类型
          <select class="select" bind:value={form.matchType} disabled={saving}>
            <option value="domain">域名（domain）</option>
            <option value="app">应用（app）</option>
            <option value="flatpak">Flatpak 应用（flatpak）</option>
          </select>
        </label>
        <label class="field">
          动作
          <select class="select" bind:value={form.action} disabled={saving}>
            <option value="vpn">走 VPN（vpn）</option>
            <option value="direct">直连（direct）</option>
          </select>
        </label>
        <label class="field field-full">
          匹配模式
          <input
            class="input mono"
            type="text"
            bind:value={form.pattern}
            placeholder={form.matchType === 'domain'
              ? '正则表达式，例如 ^.+\\.example\\.com$'
              : form.matchType === 'flatpak'
                ? 'org.mozilla.firefox'
                : '/usr/bin/curl 或 curl'}
            autocomplete="off"
            spellcheck="false"
            disabled={saving}
            data-autofocus
          />
          <span class="hint">
            {#if form.matchType === 'domain'}
              domain：Rust 正则表达式，对规范化后的域名做整串匹配且忽略大小写；例如
              ^.+\\.example\\.com$ 匹配 example.com 的子域名（不含 example.com 本身）。
            {:else if form.matchType === 'flatpak'}
              flatpak：Flatpak 应用 ID（反向域名格式，例如 org.mozilla.firefox）；需通过
              splitun-launch flatpak run &lt;app-id&gt; 启动才会命中；无需先连接 VPN。
            {:else}
              app：不带斜杠匹配可执行文件名；以 / 开头按绝对路径匹配，且仅对经 splitun-launch
              启动的进程生效；无需先连接 VPN。
            {/if}
          </span>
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
          {editingPriority === null ? '添加规则' : '保存修改'}
        </button>
      </div>
    </form>
  </Modal>
{/if}

{#if pendingDelete}
  <ConfirmDialog
    title="删除分流规则"
    message={`确定删除 priority 为 ${pendingDelete.priority} 的规则“${pendingDelete.match.pattern}”吗？删除后会立即写入 daemon。`}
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

  .rules-toolbar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 10px;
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

  .rules-count {
    margin-left: auto;
  }

  .table-note {
    margin-bottom: 8px;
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

  .rule-form {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
</style>
