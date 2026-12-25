/**
 * 剪贴板写入：优先 async Clipboard API，非安全上下文（http://127.0.0.1 例外场景）
 * 或 API 不可用时回退到临时 textarea + execCommand。
 * 失败时抛出异常，由调用方决定提示方式。
 */
export async function copyToClipboard(text: string): Promise<void> {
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
