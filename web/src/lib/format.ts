const STATE_LABELS: Record<string, string> = {
  idle: '空闲',
  connecting: '连接中',
  connected: '已连接',
  disconnecting: '断开中',
  reconnecting: '重连中',
};

export function connectionStateLabel(state: string): string {
  return STATE_LABELS[state] ?? state;
}

/** 连接状态 → 徽章配色类（App 侧边栏、Settings、VpnProfiles 共用）。 */
export function stateBadgeClass(state: string | null): string {
  switch (state) {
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

/** 连接状态 → 强调图标的色调类（Overview hero 与 VpnProfiles 图标容器共用，页面内各自定义样式）。 */
export function connectionToneClass(state: string | null): string {
  switch (state) {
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

/** 日志级别 → 徽章配色类（Overview 最近日志与 Logs 页共用）。 */
export function logLevelBadgeClass(level: string): string {
  switch (level.toUpperCase()) {
    case 'ERROR':
      return 'badge-danger';
    case 'WARN':
      return 'badge-warning';
    case 'INFO':
      return 'badge-info';
    default:
      return 'badge-neutral';
  }
}

function pad(value: number, width = 2): string {
  return String(value).padStart(width, '0');
}

/** 日志时间：MM-DD HH:mm:ss.SSS（本地时区）。 */
export function formatLogTime(timestampMs: number): string {
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) {
    return '--';
  }
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(
    date.getMinutes(),
  )}:${pad(date.getSeconds())}.${pad(date.getMilliseconds(), 3)}`;
}

/** 完整日期时间：YYYY-MM-DD HH:mm:ss（本地时区）。 */
export function formatDateTime(timestampMs: number): string {
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) {
    return '--';
  }
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours(),
  )}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** 倒计时显示：mm:ss。 */
export function formatRemaining(seconds: number | null): string {
  if (seconds === null) {
    return '--:--';
  }
  const total = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(total / 60)}:${pad(total % 60)}`;
}
