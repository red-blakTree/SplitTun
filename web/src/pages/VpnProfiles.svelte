<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ApiError,
    connectProfile,
    createProfile,
    deleteProfile,
    deleteProfilePassword,
    disconnect,
    getProfiles,
    getServers,
    setProfilePassword,
    updateProfile,
    type ConnectionState,
    type Profile,
    type ProfileCreateInput,
    type ProfileFields,
    type ServerEntry,
  } from '../lib/api';
  import ConfirmDialog from '../lib/ConfirmDialog.svelte';
  import { ConfirmController } from '../lib/confirm.svelte';
  import { connectionStore } from '../lib/connection.svelte';
  import { friendlyErrorMessage, isDisconnectCancellation } from '../lib/errors';
  import { connectionStateLabel, connectionToneClass, stateBadgeClass } from '../lib/format';
  import Icon from '../lib/Icon.svelte';
  import Modal from '../lib/Modal.svelte';
  import { toast } from '../lib/toast.svelte';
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
  let profilesLoaded = $state(false);
  let profilesError = $state<string | null>(null);
  // 表格关键词过滤：匹配名称、ID 与服务器地址（Profile 上有 server_url 字段）。
  let profileSearch = $state('');
  const filteredProfiles = $derived.by(() => {
    const keyword = profileSearch.trim().toLowerCase();
    if (!keyword) {
      return profiles;
    }
    return profiles.filter(
      (profile) =>
        profile.name.toLowerCase().includes(keyword) ||
        profile.id.toLowerCase().includes(keyword) ||
        profile.server_url.toLowerCase().includes(keyword),
    );
  });
  let initialized = $state(false);
  let loading = $state(false);
  let servers = $state<ServerEntry[]>([]);
  let serversLoaded = $state(false);
  let serversError = $state<string | null>(null);

  // 操作结果（连接/断开/保存/删除等）统一走 toast；页面内只保留持续性数据加载错误。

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
  let connectInFlight = $state(false);
  let connectingProfileId = $state<string | null>(null);

  let disconnecting = $state(false);
  const disconnectConfirm = new ConfirmController();

  let pendingDelete = $state<Profile | null>(null);
  let deleting = $state(false);
  let deleteError = $state<string | null>(null);
  let pendingPasswordDelete = $state<Profile | null>(null);
  let deletingPassword = $state(false);
  let deletePasswordError = $state<string | null>(null);

  // 连接状态由全局 connectionStore（GET /system、GET /connection 与 /api/v1/events）维护。
  const connState = $derived<ConnectionState | null>(connectionStore.state);
  const connection = $derived(connectionStore.connection);
  const statusErrorText = $derived(
    connectionStore.lastError ? friendlyErrorMessage(connectionStore.lastError) : null,
  );
  // 提交连接请求后立即按“连接中”展示，直到事件流或刷新结果确认实际状态。
  const effectiveState = $derived.by<ConnectionState | null>(() => {
    if (connectInFlight && (connState === null || connState === 'idle')) {
      return 'connecting';
    }
    return connState;
  });
  const activeProfileId = $derived(connection?.profile_id ?? connectingProfileId);
  const currentProfile = $derived(
    activeProfileId ? (profiles.find((item) => item.id === activeProfileId) ?? null) : null,
  );
  const stateHeadline = $derived(
    effectiveState === null
      ? '连接状态未知'
      : effectiveState === 'idle'
        ? '当前未连接'
        : connectionStateLabel(effectiveState),
  );
  const profileBusy = $derived(saving || deleting || deletingPassword);
  const actionBusy = $derived(profileBusy || connectInFlight || disconnecting);
  const disconnectDisabled = $derived(profileBusy || disconnecting);
  const canUseSavedPassword = $derived(
    Boolean(
      connectTarget &&
        connectTarget.remember_password &&
        connectTarget.has_saved_password,
    ),
  );

  const passwordHint = $derived.by(() => {
    if (!form.remember_password) {
      return '未开启“记住密码”：即使填写密码，保存 profile 时也不会提交或保存；连接时再单独输入密码。';
    }
    if (editingProfile?.has_saved_password) {
      return '该 profile 已保存密码：留空不修改；填写新密码并保存会覆盖已保存的密码。';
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
    if (target.remember_password && target.has_saved_password) {
      return '该 profile 的密码已加密保存：留空即使用已保存的密码；输入密码则仅本次使用。';
    }
    if (!target.remember_password) {
      return '未开启“记住密码”：请输入本次连接密码（仅本次使用，不保存）。';
    }
    if (target.has_saved_password) {
      return '已保存的密码需要 profile 开启“记住密码”才能使用；请输入本次连接密码。';
    }
    return '此 profile 尚未保存密码；请输入本次连接密码，或先编辑 profile 保存密码。';
  });

  async function loadServers() {
    serversError = null;
    try {
      const result = await getServers();
      servers = result.servers;
      serversLoaded = true;
    } catch (err) {
      serversError = friendlyErrorMessage(err);
    }
  }

  async function loadAll() {
    if (loading) {
      return;
    }
    loading = true;
    profilesError = null;
    try {
      const [profilesResult, , serversResult] = await Promise.allSettled([
        getProfiles(),
        connectionStore.refresh(),
        getServers(),
      ]);
      if (profilesResult.status === 'fulfilled') {
        profiles = profilesResult.value.profiles;
        profilesLoaded = true;
      } else {
        profilesError = friendlyErrorMessage(profilesResult.reason);
      }
      if (serversResult.status === 'fulfilled') {
        servers = serversResult.value.servers;
        serversLoaded = true;
        serversError = null;
      } else {
        serversError = friendlyErrorMessage(serversResult.reason);
      }
      // 连接状态读取失败由 connectionStore.lastError 记录，并通过 statusErrorText 展示。
    } finally {
      loading = false;
      initialized = true;
    }
  }

  onMount(() => {
    void loadAll();
  });

  function openConnect(profile: Profile) {
    if (actionBusy || effectiveState !== 'idle') {
      return;
    }
    connectTarget = profile;
    connectPassword = '';
    connectError = null;
  }

  function closeConnect() {
    connectTarget = null;
    // 密码只存在于本次对话框内存中，关闭即丢弃。
    connectPassword = '';
    connectError = null;
  }

  async function submitConnect(event: SubmitEvent) {
    event.preventDefault();
    const target = connectTarget;
    if (!target || connectInFlight || disconnecting) {
      return;
    }
    const password = connectPassword;
    if (!password && !canUseSavedPassword) {
      connectError = '请输入本次连接密码。';
      return;
    }

    // 非阻塞：立即关闭弹窗并进入“连接中”，后台等待 daemon 回复；期间可随时取消/断开。
    connectTarget = null;
    connectPassword = '';
    connectError = null;
    connectInFlight = true;
    connectingProfileId = target.id;
    const profileName = target.name;

    void (async () => {
      try {
        await connectProfile(target.id, password || undefined);
        toast.success(`已连接：${profileName}`);
        await loadServers();
      } catch (err) {
        if (isDisconnectCancellation(err)) {
          // 用户主动断开导致的取消不是故障。
          toast.info('连接已取消。');
        } else {
          toast.error(friendlyErrorMessage(err));
          if (err instanceof ApiError && err.status === 409) {
            void vault.refresh().catch(() => {});
          }
        }
      } finally {
        connectInFlight = false;
        connectingProfileId = null;
        // 事件流可能尚未送达（或断线），主动同步一次连接状态。
        void connectionStore.refresh().catch(() => {});
      }
    })();
  }

  /** 打开断开确认框；确认后执行 performDisconnect。 */
  function handleDisconnect() {
    if (
      disconnecting ||
      profileBusy ||
      effectiveState === null ||
      effectiveState === 'idle' ||
      effectiveState === 'disconnecting'
    ) {
      return;
    }
    const connecting = effectiveState === 'connecting';
    disconnectConfirm.confirm(
      {
        title: connecting ? '取消连接' : '断开连接',
        message: connecting
          ? '确定取消正在建立的连接吗？'
          : currentProfile
            ? `确定断开当前连接吗？当前 profile：${currentProfile.name}。`
            : '确定断开当前连接吗？',
        confirmLabel: connecting ? '取消连接' : '断开连接',
      },
      async () => {
        await performDisconnect();
      },
    );
  }

  /** 实际断开动作：失败时抛出，由确认框把错误留在框内供重试。 */
  async function performDisconnect() {
    disconnecting = true;
    try {
      await disconnect();
      toast.success('已断开连接。');
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        void vault.refresh().catch(() => {});
      }
      throw err;
    } finally {
      try {
        await connectionStore.refresh();
      } catch {
        // connectionStore.lastError 已记录刷新失败，页面会展示状态错误提示。
      }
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

  function useServer(server: ServerEntry) {
    if (actionBusy || !profilesLoaded) {
      return;
    }
    editingProfile = null;
    form = {
      id: '',
      name: server.host_name,
      server_url: /^https?:\/\//.test(server.host_address)
        ? server.host_address
        : `https://${server.host_address}`,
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
    editingProfile = null;
  }

  async function submitProfile(event: SubmitEvent) {
    event.preventDefault();
    if (saving) {
      return;
    }
    formError = null;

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
      formError = friendlyErrorMessage(err);
      saving = false;
      return;
    }

    // profile 已保存。密码保存失败时保留弹窗与已填输入，并切换到编辑该 profile 后重试，避免重复创建。
    editingProfile = saved;
    if (typedPassword && remember) {
      try {
        await setProfilePassword(saved.id, typedPassword);
        profiles = profiles.map((item) =>
          item.id === saved.id ? { ...item, has_saved_password: true } : item,
        );
        toast.success('profile 已保存，密码已加密保存到 daemon。');
      } catch (err) {
        // profile 已保存但密码未保存：只留弹窗内一条一致的可操作提示，方便直接重试保存密码。
        formError = `profile 已保存，但密码保存失败：${friendlyErrorMessage(err)} 已填写的 profile 与密码输入会保留，请重试。`;
        if (err instanceof ApiError && err.status === 409) {
          void vault.refresh().catch(() => {});
        }
        saving = false;
        return;
      }
    } else if (typedPassword) {
      // 未开启“记住密码”时绝不提交密码，仅给出明确提示。
      toast.info('profile 已保存；未开启“记住密码”，密码未提交或保存。');
    } else {
      toast.success('profile 已保存。');
    }

    formOpen = false;
    form.password = '';
    editingProfile = null;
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
    try {
      await deleteProfilePassword(target.id);
      profiles = profiles.map((item) =>
        item.id === target.id ? { ...item, has_saved_password: false } : item,
      );
      pendingPasswordDelete = null;
      toast.success(`已删除 profile“${target.name}”的已保存密码。`);
      void vault.refresh().catch(() => {});
    } catch (err) {
      deletePasswordError = friendlyErrorMessage(err);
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
    try {
      await deleteProfile(target.id);
      profiles = profiles.filter((item) => item.id !== target.id);
      pendingDelete = null;
      toast.success(`已删除 profile：${target.name}`);
      void connectionStore.refresh().catch(() => {});
    } catch (err) {
      deleteError = friendlyErrorMessage(err);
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
        服务器地址、用户名与已保存的密码由 daemon 使用 SplitTun 密码加密保管；连接状态通过事件流实时更新。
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

  <VaultPanel />

  {#if !initialized}
    <div class="card">
      <div class="loading-block" role="status">
        <span class="spinner"></span>
        正在加载 profile 与连接状态…
      </div>
    </div>
  {:else}
    <section class="card" aria-labelledby="connection-card-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="connection-card-title">连接状态</h2>
          <p class="card-subtitle">
            连接状态通过 /api/v1/events 事件流实时更新；连接提交后不阻塞，可在隧道就绪前取消或断开。
          </p>
        </div>
      </div>
      <div class="connection-main">
        <span class="connection-icon {connectionToneClass(effectiveState)}" aria-hidden="true">
          <Icon name="power" size={24} />
        </span>
        <div class="connection-info">
          <div class="connection-title-row">
            <h3 class="connection-title">{stateHeadline}</h3>
            <span class="badge {stateBadgeClass(effectiveState)}">
              <span class="status-dot"></span>
              {effectiveState === null ? '状态未知' : connectionStateLabel(effectiveState)}
            </span>
          </div>
          {#if effectiveState && effectiveState !== 'idle'}
            {#if currentProfile}
              <p class="connection-line">
                当前 profile：<strong>{currentProfile.name}</strong>
                <span class="mono muted">({currentProfile.id})</span>
              </p>
            {:else if activeProfileId}
              <p class="connection-line">
                当前 profile：<span class="mono">{activeProfileId}</span>
              </p>
            {:else}
              <p class="connection-line muted">正在发起连接请求…</p>
            {/if}
            {#if connection?.server_url ?? currentProfile?.server_url}
              <p class="connection-meta mono break-all">
                {connection?.server_url ?? currentProfile?.server_url}
                {#if connection?.username ?? currentProfile?.username}
                  <span class="muted"> · {connection?.username ?? currentProfile?.username}</span>
                {/if}
              </p>
            {/if}
          {:else if effectiveState === null}
            <p class="connection-line muted">连接状态未知，请点击刷新重新读取连接状态。</p>
          {:else}
            <p class="connection-line muted">当前没有活动连接。从下方选择 profile 并点击“连接”。</p>
          {/if}
          {#if statusErrorText}
            <p class="connection-error">状态刷新失败：{statusErrorText}</p>
          {/if}
        </div>
        <div class="connection-actions">
          {#if effectiveState && effectiveState !== 'idle'}
            <button
              class="btn btn-danger"
              type="button"
              onclick={() => void handleDisconnect()}
              disabled={disconnectDisabled}
            >
              {#if disconnecting}
                <span class="spinner spinner-sm"></span>
                正在断开…
              {:else}
                <Icon name="power" size={15} />
                {effectiveState === 'connecting' ? '取消连接' : '断开连接'}
              {/if}
            </button>
          {/if}
        </div>
      </div>
    </section>

    <section class="card" aria-labelledby="servers-card-title">
      <div class="card-header">
        <div>
          <h2 class="card-title" id="servers-card-title">自动获取的服务器</h2>
          <p class="card-subtitle">
            每次连接成功后自动解析 VPN 服务器下发的 ServerList 并加密保存；解锁后在此显示，可一键填入新建 profile。
          </p>
        </div>
        {#if serversLoaded && servers.length > 0}
          <span class="badge badge-neutral">{servers.length} 个</span>
        {/if}
      </div>
      {#if serversError}
        <div class="banner banner-error card-banner" role="alert">
          <span class="banner-icon"><Icon name="alert" size={16} /></span>
          <span class="banner-text">读取服务器列表失败：{serversError}</span>
        </div>
      {/if}
      {#if servers.length === 0}
        <div class="empty-state">
          <span class="empty-icon"><Icon name="shield" size={20} /></span>
          <span class="empty-title">尚未获取到服务器列表</span>
          <span class="empty-text">连接任一 profile 成功后，VPN 服务器下发的服务器列表会自动更新到这里。</span>
        </div>
      {:else}
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>服务器地址</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {#each servers as server (server.host_name + server.host_address)}
                <tr>
                  <td>{server.host_name}</td>
                  <td><span class="mono break-all">{server.host_address}</span></td>
                  <td class="col-actions">
                    <button
                      type="button"
                      class="btn btn-sm"
                      onclick={() => useServer(server)}
                      disabled={actionBusy || !profilesLoaded || !initialized}
                    >
                      <Icon name="plus" size={14} />
                      新建 profile
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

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
          <div class="toolbar">
            <label class="search-field">
              搜索
              <input
                class="input search-input"
                type="search"
                bind:value={profileSearch}
                placeholder="按名称、ID 或服务器地址过滤"
              />
            </label>
            <span class="toolbar-count">共 {filteredProfiles.length} / {profiles.length}</span>
          </div>
          <p class="table-note muted small">
            连接请求提交后不会阻塞，可在连接中取消或断开。已保存的密码需要 profile 开启“记住密码”才会被使用。
          </p>
          {#if filteredProfiles.length === 0}
            <div class="empty-state">
              <span class="empty-icon"><Icon name="list" size={20} /></span>
              <span class="empty-title">没有匹配的 profile</span>
              <span class="empty-text">换个关键词，或清空搜索框查看全部 profile。</span>
            </div>
          {:else}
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
                {#each filteredProfiles as profile (profile.id)}
                  <tr>
                    <td>
                      <div class="profile-name">{profile.name}</div>
                      <div class="profile-id mono">{profile.id}</div>
                      {#if effectiveState && effectiveState !== 'idle' && activeProfileId === profile.id}
                        <span class="badge {effectiveState === 'connected' ? 'badge-success' : 'badge-warning'} current-badge">
                          {connectionStateLabel(effectiveState)}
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
                          disabled={actionBusy || effectiveState !== 'idle'}
                          title={effectiveState === null
                            ? '连接状态未知，请先刷新'
                            : effectiveState !== 'idle'
                              ? '请先断开当前连接'
                              : ''}
                        >
                          {#if connectingProfileId === profile.id}
                            <span class="spinner spinner-sm"></span>
                          {:else}
                            <Icon name="power" size={14} />
                          {/if}
                          {effectiveState === 'connected' && connection?.profile_id === profile.id
                            ? '已连接'
                            : effectiveState === 'connecting' && activeProfileId === profile.id
                              ? '连接中'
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
                            title="删除已保存密码"
                            aria-label={`删除 ${profile.name} 的已保存密码`}
                            onclick={() => openDeletePassword(profile)}
                            disabled={actionBusy}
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
          <span class="hint">开启后，保存时填写的密码会加密保存到 daemon。</span>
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
  <Modal
    title="连接 VPN"
    onclose={closeConnect}
    width="480px"
  >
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
        <button
          type="button"
          class="btn btn-ghost"
          onclick={closeConnect}
        >
          取消
        </button>
        <button
          type="submit"
          class="btn btn-primary"
          disabled={!connectPassword && !canUseSavedPassword}
        >
          <Icon name="power" size={15} />
          连接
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

{#if disconnectConfirm.open}
  <ConfirmDialog
    title={disconnectConfirm.title}
    message={disconnectConfirm.message}
    confirmLabel={disconnectConfirm.confirmLabel}
    busy={disconnectConfirm.busy}
    error={disconnectConfirm.error}
    onconfirm={() => void disconnectConfirm.accept()}
    oncancel={() => disconnectConfirm.cancel()}
  />
{/if}

<style>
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
