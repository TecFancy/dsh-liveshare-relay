/**
 * 站内相对路径校验，防止开放重定向。
 *
 * owner 登录和 viewer 登录都会把 `returnTo` 回显到表单、并在登录成功后 302 跳过去。
 * 两边必须用同一套规则：只查字面 `//` 和反斜杠是不够的——URL 解析会先删掉 TAB/CR/LF
 * 等控制字符，`/\t/evil` 于是变成 `//evil`（协议相对地址，跳到外站）；反斜杠在部分
 * 浏览器里也等价于 `/`。所以先拒绝控制字符、空白和反斜杠，再放进固定 origin 里解析
 * 一次，确认没有跑出站外。
 *
 * 放在 `auth/` 而不是某个登录模块里，是为了避免再出现「修了 viewer 忘了 owner」。
 */

const FIXED_ORIGIN = 'https://relay.invalid/';

/**
 * 校验一个 `returnTo` 是否是可安全跳转的站内路径。
 * @param value - 待校验的路径。
 * @returns 安全的路径，非法时返回 `/`。
 */
export function safeReturnTo(value: string): string {
  if (/[\u0000-\u001f\u007f-\u009f\s\\]/u.test(value)) return '/';
  if (!value.startsWith('/') || value.startsWith('//')) return '/';
  try {
    const resolved = new URL(value, FIXED_ORIGIN);
    if (resolved.origin !== new URL(FIXED_ORIGIN).origin) return '/';
  } catch {
    return '/';
  }
  return value;
}
