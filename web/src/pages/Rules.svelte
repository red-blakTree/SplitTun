<script lang="ts">
  import { onMount } from 'svelte';
  import {
    errorMessage,
    getRules,
    replaceRules,
    type Rule,
    type RuleAction,
    type RuleMatchType,
  } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';

  interface RuleForm {
    matchType: RuleMatchType;
    pattern: string;
    action: RuleAction;
    priority: number | null;
    enabled: boolean;
  }

  let rules = $state<Rule[]>([]);
  let loaded = $state(false);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let busy = $state(false);

  let formOpen = $state(false);
  let editingPriority = $state<number | null>(null);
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

  function sortRules(list: Rule[]): Rule[] {
    return [...list].sort((a, b) => a.priority - b.priority);
  }

  function cloneRules(list: Rule[]): Rule[] {
    return list.map((rule) => ({ ...rule, match: { ...rule.match } }));
  }

  async function load() {
    loading = true;
    error = null;
    notice = null;
    try {
      const response = await getRules();
      rules = sortRules(response.rules);
      loaded = true;
    } catch (err) {
      error = errorMessage(err);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
  });

  /**
   * 规则修改统一走“读取全表 → 修改 → PUT 全表替换”。
   * 先乐观更新界面，daemon 校验失败或请求失败时回滚到修改前的列表，
   * 并把错误文本返回给调用方显示。
   */
  async function persistRules(next: Rule[], successMessage?: string): Promise<string | null> {
    if (busy) {
      return '已有规则修改正在进行，请稍后重试。';
    }
    const previous = cloneRules(rules);
    const ordered = sortRules(next);
    rules = ordered;
    busy = true;
    error = null;
    notice = null;
    try {
      const response = await replaceRules(ordered);
      rules = sortRules(response.rules);
      if (successMessage) {
        notice = successMessage;
      }
      return null;
    } catch (err) {
      // 回滚界面状态，并以服务器返回的校验错误提示用户。
      rules = previous;
      return errorMessage(err);
    } finally {
      busy = false;
    }
  }

  async function toggleEnabled(rule: Rule, enabled: boolean) {
    if (busy) {
      return;
    }
    const next = cloneRules(rules);
    const target = next.find((item) => item.priority === rule.priority);
    if (!target) {
      return;
    }
    target.enabled = enabled;
    const failure = await persistRules(next);
    if (failure) {
      error = failure;
    }
  }

  async function moveRule(index: number, direction: -1 | 1) {
    if (busy) {
      return;
    }
    const sorted = sortRules(rules);
    const targetIndex = index + direction;
    if (targetIndex < 0 || targetIndex >= sorted.length) {
      return;
    }
    const next = cloneRules(sorted);
    const current = next[index];
    const neighbor = next[targetIndex];
    [current.priority, neighbor.priority] = [neighbor.priority, current.priority];
    const failure = await persistRules(next);
    if (failure) {
      error = failure;
    }
  }

  function openCreate() {
    if (busy || !loaded) {
      return;
    }
    const maxPriority = rules.reduce((max, rule) => Math.max(max, rule.priority), 0);
    editingPriority = null;
    form = {
      matchType: 'domain',
      pattern: '',
      action: 'vpn',
      priority: maxPriority + 10,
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
      priority > 4_294_967_295
    ) {
      formError = 'priority 必须是 0 到 4294967295 之间的整数。';
      return;
    }
    if (rules.some((rule) => rule.priority === priority && rule.priority !== editingPriority)) {
      formError = `priority ${priority} 已被其他规则使用，全部规则中的 priority 必须唯一。`;
      return;
    }

    const newRule: Rule = {
      match: { type: form.matchType, pattern },
      action: form.action,
      priority,
      enabled: form.enabled,
    };

    let next: Rule[];
    if (editingPriority === null) {
      next = [...cloneRules(rules), newRule];
    } else {
      if (!rules.some((rule) => rule.priority === editingPriority)) {
        formError = '要编辑的规则已不存在，请关闭对话框后刷新列表。';
        return;
      }
      next = cloneRules(rules).map((rule) =>
        rule.priority === editingPriority ? newRule : rule,
      );
    }

    saving = true;
    formError = null;
    try {
      const failure = await persistRules(
        next,
        editingPriority === null ? '规则已添加。' : '规则已更新。',
      );
      if (failure) {
        formError = failure;
        return;
      }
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
    const next = cloneRules(rules).filter((rule) => rule.priority !== target.priority);
    deleteError = null;
    const failure = await persistRules(next, '规则已删除。');
    if (failure) {
      deleteError = failure;
      return;
    }
    pendingDelete = null;
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">分流规则</h1>
      <p class="page-subtitle">
        按 priority 升序匹配，先命中先生效，未命中默认直连。所有修改都通过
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
        <span class="empty-text">{error ?? '未知错误'}</span>
        <button class="btn btn-sm" type="button" onclick={() => void load()}>重试</button>
      </div>
    {:else}
      {#if error}
        <div class="card-banner banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{error}（界面已回滚到修改前的状态）</span>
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
            默认所有流量直连。点击右上角“新增规则”添加域名或应用规则。
          </span>
        </div>
      {:else}
        <p class="table-note muted small">
          共 {rules.length} 条规则，按 priority 升序显示。上移 / 下移会交换相邻两条规则的 priority。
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
              {#each rules as rule, index (rule.priority)}
                <tr>
                  <td class="col-narrow">
                    <span class="priority-value mono">{rule.priority}</span>
                  </td>
                  <td class="col-narrow">
                    <span class="badge {rule.match.type === 'domain' ? 'badge-info' : 'badge-warning'}">
                      {rule.match.type === 'domain' ? '域名' : '应用'}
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
                        onclick={() => void moveRule(index, -1)}
                        disabled={busy || index === 0}
                      >
                        <Icon name="up" size={16} />
                      </button>
                      <button
                        type="button"
                        class="icon-btn"
                        title="下移（与下一条规则交换 priority）"
                        aria-label="下移"
                        onclick={() => void moveRule(index, 1)}
                        disabled={busy || index === rules.length - 1}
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
              ? 'example.com 或 .example.com'
              : '/usr/bin/curl 或 curl'}
            autocomplete="off"
            spellcheck="false"
            disabled={saving}
            data-autofocus
          />
          <span class="hint">
            {form.matchType === 'domain'
              ? 'domain：不带前导点匹配精确域名；带前导点匹配其子域名。'
              : 'app：不带斜杠匹配可执行文件名；以 / 开头按绝对路径匹配。'}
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
