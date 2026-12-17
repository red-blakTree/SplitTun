<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ApiError,
    connectProfile,
    createProfile,
    deleteProfile,
    deleteProfilePassword,
    disconnect,
    errorMessage,
    getConnection,
    getProfiles,
    getSystem,
    setProfilePassword,
    updateProfile,
    type ConnectionInfo,
    type ConnectionState,
    type Profile,
    type ProfileCreateInput,
    type ProfileFields,
    type SystemInfo,
  } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import { connectionStateLabel } from '../lib/format';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
  import { vault } from '../lib/vault.svelte';
  import VaultPanel from '../lib/VaultPanel.svelte';

  interface ProfileFormState {
    id: string;
    name: string;
    server_url: string;
    username: string;
    remember_password: boolean;
    /** 仅存在于组件内存中，绝不写入 localStorage / sessionStorage。 */
    password: string;
  }

  let profiles = $state<Profile[]>([]);
  let system = $state<SystemInfo | null>(null);
  let connection = $state<ConnectionInfo | null>(null);
  let profilesLoaded = $state(false);
  let profilesError = $state<string | null>(null);
  let statusError = $state<string | null>(null);
  let initialized = $state(false);
  let loading = $state(false);

  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  let formOpen = $state(false);
  let editingProfile = $state<Profile | null>(null);
  let form = $state<ProfileFormState>({
    id: '',
    name: '',
    server_url: '',
    username: '',
    remember_password: false,
    password: '',
  });
  let formError = $state<string | null>(null);
  let saving = $state(false);

  let connectTarget = $state<Profile | null>(null);
  let connectPassword = $state('');
  let connectError = $state<string | null>(null);
  let connecting = $state(false);

  let disconnecting = $state(false);

  let pendingDelete = $state<Profile | null>(null);
  let deleting = $state(false);
  let deleteError = $state<string | null>(null);
  let pendingPasswordDelete = $state<Profile | null>(null);
  let deletingPassword = $state(false);
  let deletePasswordError = $state<string | null>(null);

  const connState = $derived<ConnectionState | null>(connection?.state ?? system?.state ?? null);
  const currentProfile = $derived(
    connection?.profile_id
      ? (profiles.find((item) => item.id === connection?.profile_id) ?? null)
      : null,
  );
  const actionBusy = $derived(connecting || disconnecting || deleting || saving);
  const canUseSavedPassword = $derived(
    Boolean(
      connectTarget &&
        connectTarget.remember_password &&
        connectTarget.has_saved_password &&
        vault.unlocked,
    ),
  );

  const passwordHint = $derived.by(() => {
    if (!form.remember_password) {
      return '未开启“记住密码”：即使填写密码，保存 profile 时也不会提交或保存；连接时再单独输入密码。';
    }
    if (editingProfile?.has_saved_password && vault.unlocked) {
      return '该 profile 已保存密码：留空不修改；填写新密码并保存会覆盖已保存的密码。';
    }
    if (vault.locked) {
      return 'Vault 当前已锁定：profile 仍可保存，但填写的密码不会被保存，并会提示先解锁 Vault。';
    }
    return '填写密码后，保存 profile 时会再调用密码接口，把密码加密保存到 daemon；留空则不保存密码。';
  });

  const passwordPlaceholder = $derived(
    !form.remember_password
      ? '未开启记住密码（不会保存）'
      : editingProfile?.has_saved_password
        ? '已保存密码（留空不修改）'
        : 'VPN 密码（不写入浏览器存储）',
  );

  const connectHint = $derived.by(() => {
    const target = connectTarget;
    if (!target) {
      return '';
    }
    if (target.remember_password && target.has_saved_password && vault.unlocked) {
      return '该 profile 的密码已加密保存且 Vault 已解锁：留空即使用已保存的密码；输入密码则仅本次使用。';
    }
    if (target.remember_password && target.has_saved_password && vault.locked) {
      return 'Vault 已锁定，无法使用已保存的密码。请输入本次连接密码，或先解锁 Vault。';
    }
    if (!target.remember_password) {
      return '未开启“记住密码”：请输入本次连接密码（仅本次使用，不保存）。';
    }
    if (target.has_saved_password) {
      return '已保存的密码需要 profile 开启“记住密码”且 Vault 已解锁才能使用；请输入本次连接密码。';
    }
    return '此 profile 尚未保存密码；请输入本次连接密码，或先编辑 profile 保存密码。';
  });

  function stateTitle(current: ConnectionState | null): string {
    switch (current) {
      case 'connected':
        return 'VPN 已连接';
      case 'connecting':
        return '正在连接 VPN…';
      case 'reconnecting':
        return '正在重连 VPN…';
      case 'disconnecting':
        return '正在断开 VPN…';
      default:
        return '当前未连接';
    }
  }

  function stateBadgeClass(current: ConnectionState | null): string {
    switch (current) {
      case 'connected':
        return 'badge-success';
      case 'connecting':
      case 'reconnecting':
        return 'badge-info';
      case 'disconnecting':
        return 'badge-warning';
      default:
        return 'badge-neutral';
    }
  }

  function connectionIconClass(current: ConnectionState | null): string {
    switch (current) {
      case 'connected':
        return 'connected';
      case 'connecting':
      case 'reconnecting':
        return 'busy';
      case 'disconnecting':
        return 'warn';
      default:
        return '';
    }
  }

  async function loadAll() {
    if (loading) {
      return;
    }
    loading = true;
    profilesError = null;
    statusError = null;
    error = null;
    notice = null;
    try {
      const [profilesResult, systemResult, connectionResult] = await Promise.allSettled([
        getProfiles(),
        getSystem(),
        getConnection(),
      ]);
      if (profilesResult.status === 'fulfilled') {
        profiles = profilesResult.value.profiles;
        profilesLoaded = true;
      } else {
        profilesError = errorMessage(profilesResult.reason);
      }
      const statusMessages: string[] = [];
      if (systemResult.status === 'fulfilled') {
        system = systemResult.value;
      } else {
        statusMessages.push(`系统状态：${errorMessage(systemResult.reason)}`);
      }
      if (connectionResult.status === 'fulfilled') {
        connection = connectionResult.value;
      } else {
        statusMessages.push(`连接信息：${errorMessage(connectionResult.reason)}`);
      }
      statusError = statusMessages.length > 0 ? statusMessages.join('；') : null;
    } finally {
      loading = false;
      initialized = true;
    }
  }

  async function refreshStatus() {
    const [systemResult, connectionResult] = await Promise.allSettled([
      getSystem(),
      getConnection(),
    ]);
    const statusMessages: string[] = [];
    if (systemResult.status === 'fulfilled') {
      system = systemResult.value;
    } else {
      statusMessages.push(`系统状态：${errorMessage(systemResult.reason)}`);
    }
    if (connectionResult.status === 'fulfilled') {
      connection = connectionResult.value;
    } else {
      statusMessages.push(`连接信息：${errorMessage(connectionResult.reason)}`);
    }
    statusError = statusMessages.length > 0 ? statusMessages.join('；') : null;
  }

  onMount(() => {
    void loadAll();
  });

  function openConnect(profile: Profile) {
    if (actionBusy || connState !== 'idle') {
      return;
    }
    connectTarget = profile;
    connectPassword = '';
    connectError = null;
  }

  function closeConnect() {
    if (connecting) {
      return;
    }
    connectTarget = null;
    // 密码只存在于本次对话框内存中，关闭即丢弃。
    connectPassword = '';
    connectError = null;
  }

  async function submitConnect(event: SubmitEvent) {
    event.preventDefault();
    const target = connectTarget;
    if (!target || connecting) {
      return;
    }
    const password = connectPassword;
    if (!password && !canUseSavedPassword) {
      connectError =
        vault.locked && target.remember_password && target.has_saved_password
          ? 'Vault 已锁定且未输入密码。请先解锁 Vault，或输入本次连接密码。'
          : '请输入本次连接密码。';
      return;
    }
    connecting = true;
    connectError = null;
    error = null;
    notice = null;
    try {
      await connectProfile(target.id, password || undefined);
      connectTarget = null;
      connectPassword = '';
      notice = `已连接：${target.name}`;
      await refreshStatus();
    } catch (err) {
      connectError = errorMessage(err);
      if (err instanceof ApiError && err.status === 409) {
        void vault.refresh().catch(() => {});
      }
      await refreshStatus();
    } finally {
      connecting = false;
    }
  }

  async function handleDisconnect() {
    if (
      disconnecting ||
      connecting ||
      connState === null ||
      connState === 'idle' ||
      connState === 'disconnecting'
    ) {
      return;
    }
    disconnecting = true;
    error = null;
    notice = null;
    try {
      await disconnect();
      notice = '已断开连接。';
    } catch (err) {
      error = errorMessage(err);
      if (err instanceof ApiError && err.status === 409) {
        void vault.refresh().catch(() => {});
      }
    } finally {
      await refreshStatus();
      disconnecting = false;
    }
  }

  function openCreate() {
    if (actionBusy || !profilesLoaded) {
      return;
    }
    editingProfile = null;
    form = {
      id: '',
      name: '',
      server_url: '',
      username: '',
      remember_password: false,
      password: '',
    };
    formError = null;
    formOpen = true;
  }

  function openEdit(profile: Profile) {
    if (actionBusy) {
      return;
    }
    editingProfile = profile;
    form = {
      id: profile.id,
      name: profile.name,
      server_url: profile.server_url,
      username: profile.username,
      remember_password: profile.remember_password,
      password: '',
    };
    formError = null;
    formOpen = true;
  }

  function closeForm() {
    if (saving) {
      return;
    }
    formOpen = false;
    // 丢弃内存中的密码。
    form.password = '';
    formError = null;
  }

  async function submitProfile(event: SubmitEvent) {
    event.preventDefault();
    if (saving) {
      return;
    }
    formError = null;
    error = null;
    notice = null;

    const name = form.name.trim();
    const serverUrl = form.server_url.trim();
    const username = form.username.trim();
    const newId = form.id.trim();

    if (!name) {
      formError = '名称不能为空。';
      return;
    }
    if (!serverUrl) {
      formError = '服务器地址不能为空。';
      return;
    }
    try {
      const parsed = new URL(serverUrl);
      if (
        (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
        !parsed.hostname
      ) {
        throw new Error('invalid protocol');
      }
    } catch {
      formError = '服务器地址必须是有效的 http:// 或 https:// URL。';
      return;
    }
    if (!username) {
      formError = '用户名不能为空。';
      return;
    }
    if (!editingProfile && newId && !/^[A-Za-z0-9_-]{1,128}$/.test(newId)) {
      formError = 'profile ID 只能包含 ASCII 字母、数字、"-" 和 "_"，长度 1–128。';
      return;
    }

    const remember = form.remember_password;
    const typedPassword = form.password;
    const fields: ProfileFields = {
      name,
      server_url: serverUrl,
      username,
      remember_password: remember,
    };

    saving = true;
    let saved: Profile;
    try {
      if (editingProfile) {
        saved = await updateProfile(editingProfile.id, fields);
        profiles = profiles.map((item) => (item.id === saved.id ? saved : item));
      } else {
        const input: ProfileCreateInput = { ...fields };
        if (newId) {
          input.id = newId;
        }
        saved = await createProfile(input);
        profiles = [...profiles, saved];
        profilesLoaded = true;
      }
    } catch (err) {
      formError = errorMessage(err);
      saving = false;
      return;
    }

    // profile 已经保存成功：立即关闭表单，避免密码保存失败后再次提交造成重复创建。
    formOpen = false;
    form.password = '';
    editingProfile = null;
    notice = 'profile 已保存。';

    if (typedPassword && remember) {
      if (!vault.unlocked) {
        error =
          '密码未保存：Vault 已锁定。请先解锁 Vault，然后编辑此 profile 重新填写并保存密码。';
      } else {
        notice = 'profile 已保存，正在保存密码…';
        try {
          await setProfilePassword(saved.id, typedPassword);
          profiles = profiles.map((item) =>
            item.id === saved.id ? { ...item, has_saved_password: true } : item,
          );
          notice = 'profile 已保存，密码已加密保存到 daemon。';
        } catch (err) {
          notice = 'profile 已保存。';
          if (err instanceof ApiError && err.status === 409) {
            error =
              '密码保存失败：Vault 未解锁或状态冲突。请先解锁 Vault，然后编辑此 profile 重新保存密码。';
            void vault.refresh().catch(() => {});
          } else {
            error = `密码保存失败：${errorMessage(err)}`;
          }
        }
      }
    } else if (typedPassword) {
      // 未开启“记住密码”时绝不提交密码，仅给出明确提示。
      notice = 'profile 已保存；未开启“记住密码”，密码未提交或保存。';
    }
    saving = false;
  }

  function openDelete(profile: Profile) {
    if (actionBusy) {
      return;
    }
    pendingDelete = profile;
    deleteError = null;
  }

  function openDeletePassword(profile: Profile) {
    if (actionBusy) {
      return;
    }
    if (vault.locked) {
      error = 'Vault 已锁定，请先解锁后删除已保存密码。';
      return;
    }
    pendingPasswordDelete = profile;
    deletePasswordError = null;
  }

  function cancelDeletePassword() {
    if (deletingPassword) {
      return;
    }
    pendingPasswordDelete = null;
    deletePasswordError = null;
  }

  async function confirmDeletePassword() {
    if (!pendingPasswordDelete || deletingPassword) {
      return;
    }
    const target = pendingPasswordDelete;
    deletingPassword = true;
    deletePasswordError = null;
    error = null;
    notice = null;
    try {
      await deleteProfilePassword(target.id);
      profiles = profiles.map((item) =>
        item.id === target.id ? { ...item, has_saved_password: false } : item,
      );
      pendingPasswordDelete = null;
      notice = `已删除 profile“${target.name}”的已保存密码。`;
      void vault.refresh().catch(() => {});
    } catch (err) {
      deletePasswordError = errorMessage(err);
      if (err instanceof ApiError && err.status === 409) {
        vault.markLocked();
      }
    } finally {
      deletingPassword = false;
    }
  }

  function cancelDelete() {
    if (deleting) {
      return;
    }
    pendingDelete = null;
    deleteError = null;
  }

  async function confirmDelete() {
    if (!pendingDelete || deleting) {
      return;
    }
    const target = pendingDelete;
    deleting = true;
    deleteError = null;
    error = null;
    notice = null;
    try {
      await deleteProfile(target.id);
      profiles = profiles.filter((item) => item.id !== target.id);
      pendingDelete = null;
      notice = `已删除 profile：${target.name}`;
      await refreshStatus();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        deleteError =
          target.has_saved_password && vault.locked
            ? '无法删除：该 profile 存有已保存密码，但 Vault 当前已锁定。请先解锁 Vault 后重试。'
            : `删除失败：${errorMessage(err)}`;
        void vault.refresh().catch(() => {});
      } else {
        deleteError = errorMessage(err);
      }
    } finally {
      deleting = false;
    }
  }
</script>

<div class="page">
  <header class="page-header">
    <div class="page-header-main">
      <h1 class="page-title">VPN 配置</h1>
      <p class="page-subtitle">
        管理 VPN profile、记住密码与连接。profile 密码只在保存或连接时随请求提交，不写入浏览器存储；
        已保存的密码由 daemon 的 Vault 加密保管。
      </p>
    </div>
    <div class="page-actions">
      <button
        class="btn"
        type="button"
        onclick={() => void loadAll()}
        disabled={loading || actionBusy || !initialized}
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
        disabled={actionBusy || loading || !profilesLoaded}
      >
        <Icon name="plus" size={16} />
        新建 profile
      </button>
    </div>
  </header>

  {#if error}
    <div class="banner banner-error" role="alert">
      <span class="banner-icon"><Icon name="alert" size={16} /></span>
      <span class="banner-text">{error}</span>
    </div>
  {/if}
  {#if notice}
    <div class="banner banner-success" role="status">
      <span class="banner-icon"><Icon name="check" size={16} /></span>
      <span class="banner-text">{notice}</span>
    </div>
  {/if}

  <VaultPanel />

  {#if !initialized}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载 profile 与连接状态…
      </div>
    </div>
  {:else}
    {#if !system && !connection}
      <section class="card">
        <div class="empty-state">
          <span class="empty-icon"><Icon name="alert" size={20} /></span>
          <span class="empty-title">无法读取连接状态</span>
          <span class="empty-text">{statusError ?? '未知错误'}</span>
          <button
            class="btn btn-sm"
            type="button"
            onclick={() => void loadAll()}
            disabled={loading || actionBusy}
          >
            重试
          </button>
        </div>
      </section>
    {:else}
      <section class="card" aria-labelledby="connection-card-title">
        <div class="card-header">
          <div>
            <h2 class="card-title" id="connection-card-title">连接状态</h2>
            <p class="card-subtitle">连接与断开都由用户操作触发；页面不会自动刷新或轮询 daemon。</p>
          </div>
        </div>
        <div class="connection-main">
          <span class="connection-icon {connectionIconClass(connState)}" aria-hidden="true">
            <Icon name="power" size={24} />
          </span>
          <div class="connection-info">
            <div class="connection-title-row">
              <h3 class="connection-title">{stateTitle(connState)}</h3>
              <span class="badge {stateBadgeClass(connState)}">
                <span class="status-dot"></span>
                {connectionStateLabel(connState ?? 'idle')}
              </span>
            </div>
            {#if connState && connState !== 'idle'}
              {#if currentProfile}
                <p class="connection-line">
                  当前 profile：<strong>{currentProfile.name}</strong>
                  <span class="mono muted">({currentProfile.id})</span>
                </p>
              {:else if connection?.profile_id}
                <p class="connection-line">
                  当前 profile：<span class="mono">{connection.profile_id}</span>
                </p>
              {/if}
              {#if connection?.server_url ?? currentProfile?.server_url}
                <p class="connection-meta mono break-all">
                  {connection?.server_url ?? currentProfile?.server_url}
                  {#if connection?.username ?? currentProfile?.username}
                    <span class="muted"> · {connection?.username ?? currentProfile?.username}</span>
                  {/if}
                </p>
              {/if}
            {:else}
              <p class="connection-line muted">当前没有活动连接。从下方选择 profile 并点击“连接”。</p>
            {/if}
            {#if statusError}
              <p class="connection-error">状态刷新失败：{statusError}</p>
            {/if}
          </div>
          <div class="connection-actions">
            {#if connState && connState !== 'idle'}
              <button
                class="btn btn-danger"
                type="button"
                onclick={() => void handleDisconnect()}
                disabled={actionBusy || connState === 'disconnecting'}
              >
                {#if disconnecting}
                  <span class="spinner spinner-sm"></span>
                  正在断开…
                {:else}
                  <Icon name="power" size={15} />
                  断开连接
                {/if}
              </button>
            {/if}
          </div>
        </div>
      </section>
    {/if}

    <section class="card" aria-labelledby="profiles-card-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="profiles-card-title">VPN profiles</h2>
          <p class="card-subtitle">密码不会显示在界面中；仅显示是否开启了“记住密码”以及是否已保存密码。</p>
        </div>
        {#if profilesLoaded && !profilesError}
          <span class="badge badge-neutral">{profiles.length} 个</span>
        {/if}
      </div>

      {#if !profilesLoaded}
        {#if loading}
          <div class="loading-block" role="status">
            <span class="spinner"></span>
            正在加载 profile…
          </div>
        {:else}
          <div class="empty-state">
            <span class="empty-icon"><Icon name="alert" size={20} /></span>
            <span class="empty-title">无法加载 profile</span>
            <span class="empty-text">{profilesError ?? '未知错误'}</span>
            <button
              class="btn btn-sm"
              type="button"
              onclick={() => void loadAll()}
              disabled={loading || actionBusy}
            >
              重试
            </button>
          </div>
        {/if}
      {:else}
        {#if profilesError}
          <div class="banner banner-error card-banner" role="alert">
            <span class="banner-icon"><Icon name="alert" size={16} /></span>
            <span class="banner-text">刷新 profile 失败：{profilesError}</span>
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onclick={() => void loadAll()}
              disabled={loading || actionBusy}
            >
              重新读取
            </button>
          </div>
        {/if}

        {#if profiles.length === 0}
          <div class="empty-state">
            <span class="empty-icon"><Icon name="shield" size={20} /></span>
            <span class="empty-title">还没有 VPN profile</span>
            <span class="empty-text">新建一个 profile，填写服务器地址、用户名与可选的记住密码设置。</span>
            <button
              class="btn btn-primary btn-sm"
              type="button"
              onclick={openCreate}
              disabled={actionBusy || loading || !profilesLoaded}
            >
              <Icon name="plus" size={14} />
              新建 profile
            </button>
          </div>
        {:else}
          <p class="table-note muted small">
            当前没有活动连接时才能发起新的连接。已保存的密码需要 profile 开启“记住密码”且 Vault 已解锁才会被使用。
          </p>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Profile</th>
                  <th>服务器</th>
                  <th>用户名</th>
                  <th>记住密码 / 密码状态</th>
                  <th class="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {#each profiles as profile (profile.id)}
                  <tr>
                    <td>
                      <div class="profile-name">{profile.name}</div>
                      <div class="profile-id mono">{profile.id}</div>
                      {#if connection?.profile_id === profile.id && connState && connState !== 'idle'}
                        <span class="badge {connState === 'connected' ? 'badge-success' : 'badge-warning'} current-badge">
                          {connectionStateLabel(connState)}
                        </span>
                      {/if}
                    </td>
                    <td>
                      <span class="mono break-all">{profile.server_url}</span>
                    </td>
                    <td>
                      <span class="mono break-all">{profile.username}</span>
                    </td>
                    <td>
                      <div class="profile-flags">
                        <span class="badge {profile.remember_password ? 'badge-success' : 'badge-neutral'}">
                          {profile.remember_password ? '记住密码' : '不记住'}
                        </span>
                        <span class="badge {profile.has_saved_password ? 'badge-success' : 'badge-neutral'}">
                          {profile.has_saved_password ? '已保存密码' : '无已保存密码'}
                        </span>
                      </div>
                    </td>
                    <td class="col-actions">
                      <div class="row-actions">
                        <button
                          type="button"
                          class="btn btn-sm btn-primary"
                          onclick={() => openConnect(profile)}
                          disabled={actionBusy || connState !== 'idle'}
                          title={connState !== 'idle' ? '请先断开当前连接' : ''}
                        >
                          {#if connecting && connectTarget?.id === profile.id}
                            <span class="spinner spinner-sm"></span>
                          {:else}
                            <Icon name="power" size={14} />
                          {/if}
                          {connState === 'connected' && connection?.profile_id === profile.id
                            ? '已连接'
                            : '连接'}
                        </button>
                        <button
                          type="button"
                          class="icon-btn"
                          title="编辑 profile"
                          aria-label={`编辑 profile ${profile.name}`}
                          onclick={() => openEdit(profile)}
                          disabled={actionBusy}
                        >
                          <Icon name="edit" size={16} />
                        </button>
                        {#if profile.has_saved_password}
                          <button
                            type="button"
                            class="icon-btn"
                            title={vault.locked ? '解锁 Vault 后可删除已保存密码' : '删除已保存密码'}
                            aria-label={`删除 ${profile.name} 的已保存密码`}
                            onclick={() => openDeletePassword(profile)}
                            disabled={actionBusy || vault.locked}
                          >
                            <Icon name="lock" size={16} />
                          </button>
                        {/if}
                        <button
                          type="button"
                          class="icon-btn danger"
                          title="删除 profile"
                          aria-label={`删除 profile ${profile.name}`}
                          onclick={() => openDelete(profile)}
                          disabled={actionBusy}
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
  {/if}
</div>

{#if formOpen}
  <Modal
    title={editingProfile ? '编辑 VPN profile' : '新建 VPN profile'}
    onclose={closeForm}
    dismissible={!saving}
    width="600px"
  >
    <form class="profile-form" onsubmit={submitProfile}>
      <div class="form-grid">
        <label class="field">
          名称
          <input
            class="input"
            type="text"
            bind:value={form.name}
            placeholder="例如：work"
            autocomplete="off"
            disabled={saving}
            data-autofocus
          />
        </label>
        {#if editingProfile}
          <div class="field">
            Profile ID
            <div class="readonly-value mono break-all">{editingProfile.id}</div>
            <span class="hint">ID 不可修改；删除后重新创建可更换。</span>
          </div>
        {:else}
          <label class="field">
            Profile ID（可选）
            <input
              class="input mono"
              type="text"
              bind:value={form.id}
              placeholder="留空自动生成"
              autocomplete="off"
              spellcheck="false"
              disabled={saving}
            />
            <span class="hint">ASCII 字母、数字、"-"、"_"，最长 128 个字符。</span>
          </label>
        {/if}
        <label class="field field-full">
          服务器地址
          <input
            class="input mono"
            type="text"
            inputmode="url"
            bind:value={form.server_url}
            placeholder="https://vpn.example.com"
            autocomplete="off"
            spellcheck="false"
            disabled={saving}
          />
          <span class="hint">必须以 http:// 或 https:// 开头。</span>
        </label>
        <label class="field">
          用户名
          <input
            class="input"
            type="text"
            bind:value={form.username}
            placeholder="VPN 账号"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            disabled={saving}
          />
        </label>
        <div class="field">
          记住密码
          <label class="switch">
            <input
              type="checkbox"
              aria-label="记住密码"
              checked={form.remember_password}
              onchange={(event) => {
                form.remember_password = event.currentTarget.checked;
              }}
              disabled={saving}
            />
            <span class="switch-track" aria-hidden="true"></span>
            <span>{form.remember_password ? '开启' : '关闭'}</span>
          </label>
          <span class="hint">
            {vault.locked
              ? '当前 Vault 已锁定，需先解锁才能保存密码。'
              : '开启后，保存时填写的密码会加密保存到 daemon。'}
          </span>
        </div>
        <label class="field field-full">
          密码（仅随请求提交）
          <input
            class="input"
            type="password"
            bind:value={form.password}
            placeholder={passwordPlaceholder}
            autocomplete="new-password"
            disabled={saving}
          />
          <span class="hint">{passwordHint}</span>
        </label>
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
            保存中…
          {:else}
            {editingProfile ? '保存修改' : '创建 profile'}
          {/if}
        </button>
      </div>
    </form>
  </Modal>
{/if}

{#if connectTarget}
  <Modal title="连接 VPN" onclose={closeConnect} dismissible={!connecting} width="480px">
    <form class="connect-form" onsubmit={submitConnect}>
      <div class="connect-target">
        <div class="connect-target-head">
          <strong>{connectTarget.name}</strong>
          <span class="mono muted">({connectTarget.id})</span>
        </div>
        <p class="mono break-all muted small">{connectTarget.server_url}</p>
        <p class="muted small">
          用户名：<span class="mono">{connectTarget.username}</span>
        </p>
      </div>
      <label class="field field-full">
        密码（可选，仅本次使用）
        <input
          class="input"
          type="password"
          bind:value={connectPassword}
          placeholder={connectTarget.remember_password && connectTarget.has_saved_password
            ? '留空使用已保存的密码'
            : '输入本次连接密码'}
          autocomplete="off"
          disabled={connecting}
          data-autofocus
        />
        <span class="hint">{connectHint}</span>
      </label>
      {#if connectError}
        <div class="banner banner-error" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">{connectError}</span>
        </div>
      {/if}
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" onclick={closeConnect} disabled={connecting}>
          取消
        </button>
        <button
          type="submit"
          class="btn btn-primary"
          disabled={connecting || (!connectPassword && !canUseSavedPassword)}
        >
          {#if connecting}
            <span class="spinner spinner-sm"></span>
            连接中…
          {:else}
            <Icon name="power" size={15} />
            连接
          {/if}
        </button>
      </div>
    </form>
  </Modal>
{/if}

{#if pendingDelete}
  <ConfirmDialog
    title="删除 VPN profile"
    message={`确定删除 profile“${pendingDelete.name}”（${pendingDelete.id}）吗？删除后该 profile 的配置与已保存密码都会被移除，且无法恢复。`}
    confirmLabel="删除 profile"
    busy={deleting}
    error={deleteError}
    onconfirm={() => void confirmDelete()}
    oncancel={cancelDelete}
  />
{/if}

{#if pendingPasswordDelete}
  <ConfirmDialog
    title="删除已保存密码"
    message={`确定删除 profile“${pendingPasswordDelete.name}”的已保存密码吗？删除后下次连接需要重新输入密码。`}
    confirmLabel="删除已保存密码"
    busy={deletingPassword}
    error={deletePasswordError}
    onconfirm={() => void confirmDeletePassword()}
    oncancel={cancelDeletePassword}
  />
{/if}

<style>
  .card-banner {
    margin-bottom: 12px;
  }

  .table-note {
    margin-bottom: 8px;
  }

  .connection-main {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }

  .connection-icon {
    display: grid;
    place-items: center;
    width: 48px;
    height: 48px;
    flex-shrink: 0;
    border: 1px solid var(--border);
    border-radius: 13px;
    background: var(--surface-2);
    color: var(--text-muted);
  }

  .connection-icon.connected {
    border-color: var(--success-border);
    background: var(--success-soft);
    color: var(--success);
  }

  .connection-icon.busy {
    border-color: var(--info-border);
    background: var(--info-soft);
    color: var(--info);
  }

  .connection-icon.warn {
    border-color: var(--warning-border);
    background: var(--warning-soft);
    color: var(--warning);
  }

  .connection-info {
    flex: 1;
    min-width: 0;
  }

  .connection-title-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .connection-title {
    font-size: 17px;
    font-weight: 650;
  }

  .connection-line {
    margin-top: 4px;
    color: var(--text-secondary);
    font-size: 13.5px;
    overflow-wrap: anywhere;
  }

  .connection-line strong {
    color: var(--text);
    font-weight: 600;
  }

  .connection-meta {
    margin-top: 2px;
    color: var(--text-secondary);
    font-size: 12px;
    overflow-wrap: anywhere;
  }

  .connection-error {
    margin-top: 5px;
    color: var(--danger);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }

  .connection-actions {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .profile-form,
  .connect-form {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .readonly-value {
    display: flex;
    align-items: center;
    min-height: 38px;
    padding: 8px 11px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    color: var(--text-secondary);
    font-size: 13px;
    font-weight: 400;
  }

  .profile-name {
    font-weight: 600;
    overflow-wrap: anywhere;
  }

  .profile-id {
    margin-top: 1px;
    color: var(--text-muted);
    font-size: 11.5px;
    overflow-wrap: anywhere;
  }

  .current-badge {
    margin-top: 5px;
  }

  .profile-flags {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }

  .connect-target {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }

  .connect-target-head {
    display: flex;
    align-items: baseline;
    gap: 6px;
    flex-wrap: wrap;
  }

  .connect-target-head strong {
    font-weight: 600;
  }

  @media (max-width: 640px) {
    .connection-actions {
      margin-left: 0;
    }
  }
</style>
