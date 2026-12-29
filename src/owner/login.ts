/**
 * owner 登录：让 owner 通过 users.yaml 认证，拿到 owner session。
 *
 * 这是堵住第三方漏洞的最后一环：`POST /__liveshare/owner-authorize`
 * 要求 `sessionOwnerId`，而它只能从这里的登录流程获得。
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  readForm,
  sendHtml,
  sendRedirect,
  isSecureRequest,
  clientIp,
} from "../http/index.js";
import {
  COOKIE_NAMES,
  buildSetCookie,
  buildClearCookie,
  readCookie,
  type SessionService,
} from "../auth/session.js";
import type { UserDirectory } from "../auth/users.js";
import type { AuthRegistry } from "../auth/providers/registry.js";
import type { RateLimiter } from "../auth/rate-limit.js";
import { safeReturnTo } from "../auth/redirect.js";
import {
  RELAY_IDENTITY_PROVIDER,
  RELAY_IDENTITY_TENANT,
} from "../auth/identity.js";

/** 登录端点的依赖。 */
export interface LoginDeps {
  readonly users: UserDirectory;
  readonly auth: AuthRegistry;
  readonly sessions: SessionService;
  readonly limiter: RateLimiter;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly now: () => number;
}

/**
 * 从请求里解析当前 owner session 的 ownerId。
 *
 * 注意：session 里存的是 `userId`（users.yaml 的键），而 `owners` 表的主键是 `ownerId`。
 * 这里返回 `userId`，调用方负责确保对应的 owner 记录已存在（见 `ensureOwnerRecord`）。
 * @param req - 请求。
 * @param deps - 依赖。
 * @returns userId，或 undefined。
 */
export function currentOwnerId(
  req: IncomingMessage,
  deps: LoginDeps,
): string | undefined {
  const token = readCookie(req.headers.cookie, COOKIE_NAMES.owner);
  if (token === "") return undefined;
  const record = deps.sessions.verify(token, "owner", deps.now());
  if (record === undefined) return undefined;
  // 必须是 owner-способный аккаунт (capability выводится из ролей).
  // Отключённый или удалённый пользователь прав не имеет: `capabilitiesOf`
  // отдаёт пустую матрицу, поэтому живая строка сессии его не выручает.
  if (!deps.users.capabilitiesOf(record.userId).canAuthorizeHost)
    return undefined;
  return record.userId;
}

/**
 * 确保 users.yaml 里的 owner 在 `owners` 表里有对应记录。
 *
 * `owners` 表是授权码和分享的外键目标，所以必须在签发授权码之前存在。
 * 用 `userId` 作为 `ownerId`，`subjectId` 从 users.yaml 取——这样身份键
 * （`providerId:tenantId:subjectId`）与 owner 侧注册时声明的一致。
 * @param userId - users.yaml 里的用户 id。
 * @param deps - 依赖。
 * @returns ownerId，或 undefined 表示用户不存在或不是 owner。
 */
export function ensureOwnerRecord(
  userId: string,
  deps: LoginDeps & { readonly owners: import("../store/index.js").OwnerStore },
): string | undefined {
  const user = deps.users.find(userId);
  // Отключённый аккаунт — не owner: проверяем явно, а не только через
  // capability, чтобы `owners` не получил запись-цель для авторизации хоста.
  if (
    user === undefined ||
    user.disabled ||
    !deps.users.capabilitiesOf(userId).canAuthorizeHost
  )
    return undefined;
  deps.owners.upsert({
    ownerId: user.userId,
    subjectId: user.subjectId,
    displayName: user.displayName,
    providerId: RELAY_IDENTITY_PROVIDER,
    tenantId: RELAY_IDENTITY_TENANT,
  });
  return user.userId;
}

/** 渲染登录页。 */
function renderLoginPage(options: {
  error?: string;
  returnTo: string;
}): string {
  const error =
    options.error === undefined
      ? ""
      : `<p class="error">${escapeHtml(options.error)}</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to the relay</title>
<style>
body{font-family:system-ui,sans-serif;max-width:24rem;margin:10vh auto;padding:0 1.25rem;color:#222}
h1{font-size:1.3rem;margin-bottom:1.5rem}
label{display:block;margin:.8rem 0 .3rem;font-size:.9rem;color:#555}
input{width:100%;padding:.55rem;font-size:1rem;border:1px solid #ccc;border-radius:.3rem;box-sizing:border-box}
button{margin-top:1.5rem;width:100%;padding:.65rem;font-size:1rem;cursor:pointer;border:0;border-radius:.3rem;background:#222;color:#fff}
.error{color:#b00020;font-size:.9rem}
</style></head>
<body>
<h1>Sign in to the relay</h1>
${error}
<form method="post" action="/__liveshare/owner-login">
  <input type="hidden" name="returnTo" value="${escapeHtml(options.returnTo)}">
  <label for="user">User</label>
  <input id="user" name="user" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
<p class="lede"><a href="/__liveshare/profile">Profile</a></p>
</body></html>`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

/**
 * 处理 `GET /__liveshare/owner-login`：渲染登录页。
 */
export function handleLoginPage(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: LoginDeps,
): void {
  const existing = currentOwnerId(req, deps);
  const returnTo = safeReturnTo(url.searchParams.get("returnTo") ?? "/");
  if (existing !== undefined) {
    sendRedirect(res, 302, returnTo);
    return;
  }
  sendHtml(res, 200, renderLoginPage({ returnTo }));
}

/**
 * 处理 `POST /__liveshare/owner-login`：校验密码、签发 session。
 */
export async function handleLoginSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: LoginDeps,
  maxBodyBytes: number,
): Promise<void> {
  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();

  if (deps.limiter.isBlocked(ip, now)) {
    const retryAfter = Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000);
    res.setHeader("retry-after", String(retryAfter));
    sendHtml(
      res,
      429,
      renderLoginPage({
        error: "Too many attempts. Try again later.",
        returnTo: "/",
      }),
    );
    return;
  }

  let form: Record<string, string>;
  try {
    form = await readForm(req, maxBodyBytes);
  } catch {
    sendHtml(
      res,
      400,
      renderLoginPage({ error: "The form could not be read.", returnTo: "/" }),
    );
    return;
  }

  const userId = form["user"] ?? "";
  const password = form["password"] ?? "";
  const returnTo = safeReturnTo(form["returnTo"] ?? "/");

  // 认证走 провайдер: он сам выравнивает время ответа для неизвестного
  // пользователя, чтобы нельзя было перечислять логины.
  const result = await deps.auth.authenticate("local-password", {
    userId,
    secret: password,
    ip,
    now,
  });
  if (!result.ok) {
    deps.limiter.recordFailure(ip, now);
    sendHtml(
      res,
      401,
      renderLoginPage({ error: "Invalid user or password.", returnTo }),
    );
    return;
  }
  if (!deps.users.capabilitiesOf(result.userId).canAuthorizeHost) {
    deps.limiter.recordFailure(ip, now);
    sendHtml(
      res,
      403,
      renderLoginPage({
        error: "This account cannot authorize a Harness host.",
        returnTo,
      }),
    );
    return;
  }

  deps.limiter.recordSuccess(ip);
  const issued = deps.sessions.issue(result.userId, "owner", now);
  const secure = isSecureRequest(req, deps.trustProxy, deps.publicUrl);
  res.setHeader(
    "set-cookie",
    buildSetCookie(COOKIE_NAMES.owner, issued.token, {
      maxAgeSeconds: Math.floor((issued.expiresAt - now) / 1000),
      secure,
    }),
  );
  sendRedirect(res, 302, returnTo);
}

/**
 * 处理 `POST /__liveshare/owner-logout`：清除 session。
 */
export function handleLogout(
  req: IncomingMessage,
  res: ServerResponse,
  deps: LoginDeps,
): void {
  const token = readCookie(req.headers.cookie, COOKIE_NAMES.owner);
  if (token !== "") deps.sessions.revoke(token);
  const secure = isSecureRequest(req, deps.trustProxy, deps.publicUrl);
  res.setHeader("set-cookie", buildClearCookie(COOKIE_NAMES.owner, { secure }));
  sendRedirect(res, 302, "/__liveshare/owner-login");
}
