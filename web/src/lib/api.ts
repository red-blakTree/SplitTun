// SplitTun Web API 客户端：所有 HTTP 请求与类型定义都集中在这里。
// API 契约见 docs/web-api.md。

export const API_BASE = '/api/v1';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export type ConnectionState =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'reconnecting';

export interface SystemInfo {
  state: ConnectionState;
  kill_switch: boolean;
  cleanup_pending: boolean;
  cleanup_errors: string[];
  protocol_version: number;
  web_version: string;
  vault_locked: boolean;
  vault_expires_in_seconds: number | null;
  daemon_socket: string;
}

export interface VaultStatus {
  locked: boolean;
  expires_in_seconds: number | null;
  initialized: boolean;
  has_secrets: boolean;
  saved_profile_ids: string[];
}

export interface AuthStatus {
  initialized: boolean;
  has_secrets: boolean;
}

export interface LoginResult {
  ok: boolean;
  expires_in_seconds: number;
}

export interface TouchResult {
  ok: boolean;
  expires_in_seconds: number;
}

export interface ServerEntry {
  host_name: string;
  host_address: string;
}

export interface ServerList {
  servers: ServerEntry[];
}

export interface Profile {
  id: string;
  name: string;
  server_url: string;
  username: string;
  remember_password: boolean;
  has_saved_password: boolean;
}

export interface ProfileFields {
  name: string;
  server_url: string;
  username: string;
  remember_password: boolean;
}

export interface ProfileCreateInput extends ProfileFields {
  id?: string;
}

export interface ProfileList {
  profiles: Profile[];
}

export type RuleAction = 'vpn' | 'direct';
export type RuleMatchType = 'domain' | 'app' | 'flatpak';

export interface RuleMatch {
  type: RuleMatchType;
  pattern: string;
}

export interface Rule {
  match: RuleMatch;
  action: RuleAction;
  priority: number;
  enabled: boolean;
}

export interface RuleList {
  rules: Rule[];
}

export interface ConnectionInfo {
  state: ConnectionState;
  profile_id: string | null;
  server_url: string | null;
  username: string | null;
}

/** `GET /api/v1/events` WebSocket 持续推送的 daemon 状态快照。 */
export interface DaemonState {
  connection: ConnectionInfo;
  kill_switch: boolean;
  cleanup_pending: boolean;
  cleanup_errors: string[];
}

export interface AppInfo {
  name: string;
  exe_path: string;
  flatpak_id?: string | null;
}

export interface AppList {
  apps: AppInfo[];
}

export interface DnsEntry {
  domain: string;
  action: RuleAction;
  addresses: string[];
  expires_in_seconds: number | null;
}

export interface DnsStatus {
  taken_over: boolean;
  listen_addr: string | null;
  direct_dns: string[];
  vpn_dns: string[];
  entries: DnsEntry[];
}

export interface LogEntry {
  seq: number;
  timestamp_ms: number;
  level: string;
  target: string;
  message: string;
}

export interface LogList {
  entries: LogEntry[];
}

export interface OkResponse {
  ok: boolean;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  body?: unknown;
  skipAuthHandler?: boolean;
}

let sessionEpoch = 0;
type UnauthorizedHandler = (epoch: number) => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

/** 当前会话代次；登录、登出、自动锁定都会递增它，用于忽略迟到的 401。 */
export function currentSessionEpoch(): number {
  return sessionEpoch;
}

export function beginNewSession(): void {
  sessionEpoch += 1;
}

/** WebSocket 等非 HTTP 通道发现会话失效时，按当前代次触发全局处理。 */
export function reportSessionExpired(): void {
  unauthorizedHandler?.(sessionEpoch);
}

/** 注册全局 401 回调（用于会话失效时切回 SplitTun 密码登录页）。 */
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

async function readErrorMessage(response: Response): Promise<string> {
  const fallback = `请求失败（HTTP ${response.status}）`;
  let text: string;
  try {
    text = await response.text();
  } catch {
    return fallback;
  }
  if (!text.trim()) {
    return response.statusText ? `${response.statusText}（HTTP ${response.status}）` : fallback;
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && 'error' in parsed) {
      const error = (parsed as { error: unknown }).error;
      if (typeof error === 'string' && error.trim()) {
        return error;
      }
    }
  } catch {
    // 非 JSON 响应：回退为原始文本。
  }
  return text.trim() || fallback;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, skipAuthHandler = false } = options;
  const epoch = sessionEpoch;
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (error) {
    throw new ApiError(0, `无法连接 splitun-web：${errorMessage(error)}`);
  }

  if (!response.ok) {
    const message = await readErrorMessage(response);
    if (response.status === 401 && !skipAuthHandler) {
      unauthorizedHandler?.(epoch);
    }
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  const text = await response.text();
  if (!text) {
    return undefined as T;
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError(response.status, '服务器返回了无法解析的 JSON 响应');
  }
}

// ---- 认证 / 会话 ----

export function getAuthStatus(): Promise<AuthStatus> {
  return request<AuthStatus>(`${API_BASE}/auth/status`, { skipAuthHandler: true });
}

export function login(password: string, create = false): Promise<LoginResult> {
  return request<LoginResult>(`${API_BASE}/login`, {
    method: 'POST',
    body: create ? { password, create: true } : { password },
    skipAuthHandler: true,
  });
}

/** 退出当前会话：清除 splitun-web 内存中的会话与 HttpOnly cookie。 */
export function logout(): Promise<OkResponse> {
  return request<OkResponse>(`${API_BASE}/logout`, { method: 'POST', skipAuthHandler: true });
}

/** 记录一次用户操作，刷新服务端的会话/密码库空闲计时。 */
export function touchSession(): Promise<TouchResult> {
  return request<TouchResult>(`${API_BASE}/session/touch`, { method: 'POST' });
}

export function getSystem(): Promise<SystemInfo> {
  return request<SystemInfo>(`${API_BASE}/system`);
}

// ---- Vault ----

export function getVault(): Promise<VaultStatus> {
  return request<VaultStatus>(`${API_BASE}/vault`);
}

// ---- Profiles ----

export function getProfiles(): Promise<ProfileList> {
  return request<ProfileList>(`${API_BASE}/profiles`);
}

export function createProfile(input: ProfileCreateInput): Promise<Profile> {
  return request<Profile>(`${API_BASE}/profiles`, { method: 'POST', body: input });
}

export function updateProfile(id: string, input: ProfileFields): Promise<Profile> {
  return request<Profile>(`${API_BASE}/profiles/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: input,
  });
}

export function deleteProfile(id: string): Promise<OkResponse> {
  return request<OkResponse>(`${API_BASE}/profiles/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function setProfilePassword(id: string, password: string): Promise<OkResponse> {
  return request<OkResponse>(`${API_BASE}/profiles/${encodeURIComponent(id)}/password`, {
    method: 'POST',
    body: { password },
  });
}

export function deleteProfilePassword(id: string): Promise<OkResponse> {
  return request<OkResponse>(`${API_BASE}/profiles/${encodeURIComponent(id)}/password`, {
    method: 'DELETE',
  });
}

// ---- 服务器列表 ----

export function getServers(): Promise<ServerList> {
  return request<ServerList>(`${API_BASE}/servers`);
}

// ---- 连接 ----

export function getConnection(): Promise<ConnectionInfo> {
  return request<ConnectionInfo>(`${API_BASE}/connection`);
}

export function connectProfile(profileId: string, password?: string): Promise<OkResponse> {
  const body: { profile_id: string; password?: string } = { profile_id: profileId };
  if (password) {
    body.password = password;
  }
  return request<OkResponse>(`${API_BASE}/connection`, { method: 'POST', body });
}

export function disconnect(): Promise<OkResponse> {
  return request<OkResponse>(`${API_BASE}/connection`, { method: 'DELETE' });
}

// ---- 分流规则 ----

export function getRules(): Promise<RuleList> {
  return request<RuleList>(`${API_BASE}/rules`);
}

/** 规则 CRUD 统一走“读取全表 → 修改 → PUT 全表替换”。 */
export function replaceRules(rules: Rule[]): Promise<RuleList> {
  return request<RuleList>(`${API_BASE}/rules`, { method: 'PUT', body: { rules } });
}

// ---- 应用 / DNS / 日志 ----

export function getApps(): Promise<AppList> {
  return request<AppList>(`${API_BASE}/apps`);
}

export function getDns(): Promise<DnsStatus> {
  return request<DnsStatus>(`${API_BASE}/dns`);
}

export function getLogs(limit = 200): Promise<LogList> {
  return request<LogList>(`${API_BASE}/logs?limit=${encodeURIComponent(String(limit))}`);
}

/** 当前 origin 下的日志 WebSocket 地址（ws:// 或 wss://）。 */
export function logStreamUrl(): string {
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${window.location.host}${API_BASE}/logs`;
}

/** 打开当前 origin 下的日志 WebSocket（由调用方管理关闭与重连时机）。 */
export function openLogStream(): WebSocket {
  return new WebSocket(logStreamUrl());
}

/** 当前 origin 下的 daemon 状态 WebSocket 地址（ws:// 或 wss://）。 */
export function stateStreamUrl(): string {
  const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${window.location.host}${API_BASE}/events`;
}

/** 打开当前 origin 下的 daemon 状态 WebSocket（由调用方管理关闭与重连时机）。 */
export function openStateStream(): WebSocket {
  return new WebSocket(stateStreamUrl());
}
