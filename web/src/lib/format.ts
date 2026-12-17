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
