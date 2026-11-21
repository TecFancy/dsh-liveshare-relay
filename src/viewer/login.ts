/**
 * viewer 登录：让访客通过 users.yaml 认证，拿到 viewer session。
 *
 * 与 owner 登录分开：不同的 cookie 名、不同的 scope、不同的角色要求。
 * 这是 session 分域的实现。
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import { readForm, sendHtml, sendRedirect, isSecureRequest, clientIp } from '../http/index.js';
import { COOKIE_NAMES, buildSetCookie, readCookie, type SessionService } from '../auth/session.js';
import { verifyPassword, type UserDirectory } from '../auth/users.js';
import type { RateLimiter } from '../auth/rate-limit.js';

/** viewer 登录的依赖。 */
export interface ViewerLoginDeps {
  readonly users: UserDirectory;
  readonly sessions: SessionService;
  readonly limiter: RateLimiter;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly now: () => number;
}

/** 渲染 viewer 登录页。 */
function renderViewerLogin(options: { error?: string; returnTo: string }): string {
  const error = options.error === undefined ? '' : `<p class="error">${escapeHtml(options.error)}</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to view this session</title>
<style>
body{font-family:system-ui,sans-serif;max-width:24rem;margin:10vh auto;padding:0 1.25rem;color:#222}
h1{font-size:1.3rem;margin-bottom:.5rem}
p.lede{color:#666;font-size:.9rem;margin-bottom:1.5rem}
label{display:block;margin:.8rem 0 .3rem;font-size:.9rem;color:#555}
input{width:100%;padding:.55rem;font-size:1rem;border:1px solid #ccc;border-radius:.3rem;box-sizing:border-box}
button{margin-top:1.5rem;width:100%;padding:.65rem;font-size:1rem;cursor:pointer;border:0;border-radius:.3rem;background:#222;color:#fff}
.error{color:#b00020;font-size:.9rem}
</style></head>
<body>
<h1>Sign in to view this session</h1>
<p class="lede">The owner shared a Harness session with you. Sign in to open it.</p>
${error}
<form method="post" action="/__liveshare/viewer-login">
  <input type="hidden" name="returnTo" value="${escapeHtml(options.returnTo)}">
  <label for="user">User</label>
  <input id="user" name="user" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
</body></html>`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;')
    .replace(/'/gu, '&#39;');
}

/**
 * 只接受站内相对路径，防止开放重定向。
 *
 * 不能只查字面 `//` 和反斜杠：URL 解析会先删掉 TAB/CR/LF 等控制字符，`/\t/evil`
 * 于是变成 `//evil`（协议相对地址，跳到外站）；反斜杠在部分浏览器里也等价于 `/`。
 * 所以先拒绝控制字符、空白和反斜杠，再放进固定 origin 里解析一次，确认没有跑出站外。
 * @param value - 待校验的路径。
 * @returns 安全的路径。
 */
export function safeReturnTo(value: string): string {
  if (/[\u0000-\u001f\u007f-\u009f\s\\]/u.test(value)) return '/';
  if (!value.startsWith('/') || value.startsWith('//')) return '/';
  try {
    const resolved = new URL(value, 'https://relay.invalid/');
    if (resolved.origin !== 'https://relay.invalid') return '/';
  } catch {
    return '/';
  }
  return value;
}

/**
 * 从请求里解析当前 viewer session 的 userId。
 * @param req - 请求。
 * @param deps - 依赖。
 * @returns userId，或 undefined。
 */
export function currentViewerId(req: IncomingMessage, deps: ViewerLoginDeps): string | undefined {
  const token = readCookie(req.headers.cookie, COOKIE_NAMES.viewer);
  if (token === '') return undefined;
  const record = deps.sessions.verify(token, 'viewer', deps.now());
  return record?.userId;
}

/**
 * 处理 `GET /__liveshare/viewer-login`：渲染登录页。
 */
export function handleViewerLoginPage(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: ViewerLoginDeps,
): void {
  const returnTo = safeReturnTo(url.searchParams.get('returnTo') ?? '/');
  if (currentViewerId(req, deps) !== undefined) {
    sendRedirect(res, 302, returnTo);
    return;
  }
  sendHtml(res, 200, renderViewerLogin({ returnTo }));
}

/**
 * 处理 `POST /__liveshare/viewer-login`：校验密码、签发 viewer session。
 */
export async function handleViewerLoginSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ViewerLoginDeps,
  maxBodyBytes: number,
): Promise<void> {
  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();

  if (deps.limiter.isBlocked(ip, now)) {
    const retryAfter = Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000);
    res.setHeader('retry-after', String(retryAfter));
    sendHtml(res, 429, renderViewerLogin({ error: 'Too many attempts. Try again later.', returnTo: '/' }));
    return;
  }

  let form: Record<string, string>;
  try {
    form = await readForm(req, maxBodyBytes);
  } catch {
    sendHtml(res, 400, renderViewerLogin({ error: 'The form could not be read.', returnTo: '/' }));
    return;
  }

  const userId = form['user'] ?? '';
  const password = form['password'] ?? '';
  const returnTo = safeReturnTo(form['returnTo'] ?? '/');

  const user = deps.users.find(userId);
  const ok = user === undefined ? false : await verifyPassword(password, user.passwordHash);
  if (!ok || user === undefined) {
    deps.limiter.recordFailure(ip, now);
    sendHtml(res, 401, renderViewerLogin({ error: 'Invalid user or password.', returnTo }));
    return;
  }
  // viewer 角色：owner 也可以当 viewer 用（owner 通常也要能看自己的分享）
  if (!user.roles.includes('viewer') && !user.roles.includes('owner')) {
    deps.limiter.recordFailure(ip, now);
    sendHtml(res, 403, renderViewerLogin({ error: 'This account cannot view sessions.', returnTo }));
    return;
  }

  deps.limiter.recordSuccess(ip);
  const issued = deps.sessions.issue(user.userId, 'viewer', now);
  const secure = isSecureRequest(req, deps.trustProxy, deps.publicUrl);
  res.setHeader(
    'set-cookie',
    buildSetCookie(COOKIE_NAMES.viewer, issued.token, {
      maxAgeSeconds: Math.floor((issued.expiresAt - now) / 1000),
      secure,
    }),
  );
  sendRedirect(res, 302, returnTo);
}
