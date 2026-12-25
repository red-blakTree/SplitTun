// 错误文案辅助：把 daemon / splitun-web 返回的常见英文错误映射为中文可操作提示，
// 同时保留原始技术细节供界面展开或附在提示末尾。
import { ApiError, errorMessage } from './api';

export interface FriendlyError {
  /** 面向用户的中文可操作提示。 */
  message: string;
  /** 原始错误文本（daemon / HTTP 原文），用于展开查看技术细节。 */
  detail: string;
}

interface ErrorMapping {
  pattern: RegExp;
  message: string;
}

// 顺序有意义：更具体的规则放前面。
const MAPPINGS: ErrorMapping[] = [
  {
    pattern: /origin not allowed/i,
    message: '请求来源不被 splitun-web 接受。请通过 http://127.0.0.1:8787 打开管理界面后重试。',
  },
  {
    pattern: /invalid SplitTun password|invalid master password/i,
    message:
      'SplitTun 密码不正确。请重新输入；如果已忘记密码，需要按“忘记 SplitTun 密码”说明重置（加密保存的服务器地址、用户名与 VPN 密码会丢失）。',
  },
  {
    pattern: /SplitTun password is not set|master password is not set/i,
    message: '尚未设置 SplitTun 密码。请刷新页面并设置密码后重试。',
  },
  {
    pattern: /unlock the vault before deleting this profile/i,
    message: '无法删除该 VPN 配置：会话已锁定，请重新输入 SplitTun 密码登录后重试。',
  },
  {
    pattern: /unlock the vault before disabling remember_password/i,
    message: '无法修改该 VPN 配置：会话已锁定，请重新输入 SplitTun 密码登录后重试。',
  },
  {
    pattern:
      /vault is locked|vault locked|a password or an unlocked vault key is required|unlock the vault before/i,
    message: 'SplitTun 已锁定或会话已超时。请重新输入 SplitTun 密码登录。',
  },
  {
    pattern: /failed to apply rules|failed to restore saved rules/i,
    message:
      '分流规则应用失败。请检查规则内容（例如 priority 是否唯一、匹配模式是否合法），并确认 SplitTun daemon 正在运行；详见技术细节。',
  },
  {
    pattern: /failed to save rules/i,
    message: '分流规则保存失败。请确认 SplitTun daemon 正在运行，然后重试；详见技术细节。',
  },
  {
    pattern: /rule priority .* is used more than once/i,
    message: '分流规则的 priority 重复了：每条规则的 priority 必须唯一。请修改后重试。',
  },
  {
    pattern: /invalid (domain|app) pattern|invalid flatpak app id/i,
    message: '分流规则中的域名、应用或 Flatpak 匹配模式无效。请检查 pattern 的格式后重试。',
  },
  {
    pattern: /rule with priority .* not found/i,
    message: '找不到对应的分流规则（可能已被删除或修改）。请刷新规则列表后重试。',
  },
  {
    pattern: /no (dns )?(usable )?upstream|no-upstream/i,
    message:
      '找不到可用的 DNS 上游服务器，无法接管 DNS。请检查 /etc/resolv.conf 中至少配置一个可用 DNS 服务器后重试。',
  },
  {
    pattern: /unknown profile|profile .* not found/i,
    message: '找不到该 VPN 配置（profile）。请刷新页面；如果该配置已被删除，请重新选择。',
  },
  {
    pattern: /profile does not remember its password|does not remember its password/i,
    message:
      '该 VPN 配置未开启“记住密码”。请在 profile 中开启并保存密码，或在连接时手动输入密码。',
  },
  {
    pattern: /no saved password/i,
    message: '该 VPN 配置还没有保存密码。请先保存密码，或在连接时手动输入。',
  },
  {
    pattern: /duplicate profile id|duplicate profile name|already exists/i,
    message: '已存在相同 ID 或名称的 VPN 配置（profile）。请换一个名称或 ID 后重试。',
  },
  {
    pattern: /profile name must not be empty/i,
    message: 'VPN 配置名称不能为空。请填写名称后重试。',
  },
  {
    pattern: /server_url must not contain userinfo/i,
    message: '服务器地址中不能包含用户名/密码。请把凭据填写到账号和密码字段中。',
  },
  {
    pattern: /server_url must be an http\(s\) url/i,
    message: '服务器地址必须是 http:// 或 https:// 开头的 URL，且不能包含空白字符。',
  },
  {
    pattern: /tunnel is already active/i,
    message: '已有 VPN 连接处于活动状态。请先断开当前连接后再操作。',
  },
  {
    pattern: /cannot connect while/i,
    message: '当前连接状态不允许建立新连接。请等待当前操作完成或先断开连接。',
  },
  {
    pattern: /connection cancelled by disconnect request/i,
    message: '连接已被断开请求取消。',
  },
  {
    pattern: /server did not provide an ipv4 address/i,
    message: 'VPN 服务器未提供 IPv4 地址，无法建立隧道。请检查服务器配置或选择其他 profile。',
  },
  {
    pattern:
      /failed to connect to control socket|control socket .* is not available|connection refused|daemon (is )?(not running|unavailable)/i,
    message:
      '无法连接 SplitTun daemon。请确认 splitun.socket 与 splitun.service 正在运行，然后重试。',
  },
  {
    pattern: /daemon closed the control connection|control connection ended|unexpected daemon response/i,
    message: '与 SplitTun daemon 的通信中断。请确认 daemon 正在运行，然后重试。',
  },
  {
    pattern: /failed to derive vault key|vault error:|corrupted vault|invalid vault kdf/i,
    message: 'SplitTun 密码操作失败（密钥派生或数据校验出错）。请确认密码正确；如果数据损坏，可能需要按“忘记 SplitTun 密码”说明重置。',
  },
];

/** 连接被断开请求取消（连接与断开并发时的正常结果，不应作为错误提示）。 */
export function isDisconnectCancellation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /connection cancelled by disconnect request/i.test(message);
}

function statusMessage(error: unknown): string | null {
  if (!(error instanceof ApiError)) {
    return null;
  }
  switch (error.status) {
    case 401:
      return 'SplitTun 已锁定或会话已失效。请重新输入 SplitTun 密码登录。';
    case 502:
    case 503:
      return '无法连接 SplitTun daemon（或 daemon 暂不可用）。请确认 splitun.socket 与服务状态后重试。';
    case 0:
      return '无法连接 splitun-web。请确认服务正在运行，然后重试。';
    default:
      return null;
  }
}

/**
 * 将任意错误转为中文可操作提示，并保留原始技术细节。
 * 未命中映射时 message 即原始错误文本。
 */
export function friendlyError(error: unknown): FriendlyError {
  const detail = errorMessage(error);
  for (const mapping of MAPPINGS) {
    if (mapping.pattern.test(detail)) {
      return { message: mapping.message, detail };
    }
  }
  const byStatus = statusMessage(error);
  if (byStatus !== null) {
    return { message: byStatus, detail };
  }
  return { message: detail || '操作失败，请稍后重试。', detail };
}

/** 单行版本：中文提示 + 原始技术细节，适合标题或 toast 等不适于展开的场景。 */
export function friendlyErrorMessage(error: unknown): string {
  const { message, detail } = friendlyError(error);
  if (!detail || message === detail) {
    return message;
  }
  return `${message}（${detail}）`;
}
