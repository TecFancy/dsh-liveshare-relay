/**
 * Сессия и гард админ-панели: резолвер admin-cookie, вход и выход (§1.2, §7.2).
 *
 * Панель — отдельный контур: единственный пропуск — валидная сессия области
 * `admin` с ролью `admin` у активного пользователя. Права перепроверяются на
 * каждом запросе, поэтому снятие роли, бан и отключение действуют немедленно,
 * даже если cookie ещё жива.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  clientIp,
  isSecureRequest,
  readForm,
  sendHtml,
  sendRedirect,
  sendText,
} from "../../http/index.js";
import type { AuthRegistry } from "../../auth/providers/registry.js";
import type { RateLimiter } from "../../auth/rate-limit.js";
import { safeReturnTo } from "../../auth/redirect.js";
import {
  COOKIE_NAMES,
  buildClearCookie,
  buildSetCookie,
  readCookie,
  type SessionService,
} from "../../auth/session.js";
import type {
  AuditStore,
  SessionRecord,
  StoredUser,
  UserStore,
} from "../../store/index.js";
import type { AdminService } from "../service.js";
import {
  ADMIN_UI_LOGIN,
  ADMIN_UI_ROOT,
  renderAccessDenied,
  renderAdminLoginPage,
  renderForbiddenPage,
} from "./pages.js";

/**
 * Зависимости админ-панели.
 *
 * `users` — хранилище, а не `UserDirectory`: гард перепроверяет `canAdmin` и
 * активность на каждом запросе (§1.2).
 */
export interface AdminUiDeps {
  /** `RELAY_ADMIN_UI_ENABLED`: при `false` весь контур отвечает 404 (§1.2). */
  readonly enabled: boolean;
  readonly service: AdminService;
  readonly users: UserStore;
  /** Аудит: страница `/__liveshare/admin-ui/audit` читает последние события. */
  readonly audit: AuditStore;
  readonly auth: AuthRegistry;
  readonly sessions: SessionService;
  readonly limiter: RateLimiter;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

/** Итог проверки admin-сессии (§1.2). */
export type AdminSessionState =
  | {
      readonly kind: "ok";
      readonly token: string;
      readonly record: SessionRecord;
      readonly user: StoredUser;
    }
  | { readonly kind: "anonymous" }
  | { readonly kind: "denied"; readonly token: string };

/**
 * Ответ HTML панели: то же, что `sendHtml`, плюс `x-frame-options: DENY` (§9).
 *
 * Общий `sendHtml` не трогаем: viewer-страницы встраиваются фреймом, а панель
 * администратора — нет.
 * @param res - ответ.
 * @param status - HTTP-статус.
 * @param body - HTML.
 */
export function sendAdminHtml(
  res: ServerResponse,
  status: number,
  body: string,
): void {
  res.setHeader("x-frame-options", "DENY");
  sendHtml(res, status, body);
}

/**
 * Очистить cookie admin-сессии.
 * @param req - запрос (для признака HTTPS).
 * @param res - ответ.
 * @param deps - зависимости.
 */
export function clearAdminCookie(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
): void {
  res.setHeader(
    "set-cookie",
    buildClearCookie(COOKIE_NAMES.admin, {
      secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
    }),
  );
}

/**
 * Проверить admin-сессию по cookie (§1.2).
 *
 * `anonymous` — нет cookie, сессия истекла или аккаунт удалён; `denied` —
 * сессия валидна, но у аккаунта нет `canAdmin` (или он отключён/забанен).
 * @param req - запрос.
 * @param deps - зависимости.
 * @returns состояние проверки.
 */
export function resolveAdminSession(
  req: IncomingMessage,
  deps: AdminUiDeps,
): AdminSessionState {
  const token = readCookie(req.headers.cookie, COOKIE_NAMES.admin);
  if (token === "") return { kind: "anonymous" };
  const record = deps.sessions.verify(token, "admin", deps.now());
  if (record === undefined) return { kind: "anonymous" };
  const user = deps.users.find(record.userId);
  // Удалённый или исчезнувший аккаунт — аноним: сессия ни к чему не ведёт.
  if (user === undefined) return { kind: "anonymous" };
  // `capabilitiesOf` уже гасит права отключённого и забаненного аккаунта.
  if (user.disabled || !deps.users.capabilitiesOf(user.userId).canAdmin) {
    return { kind: "denied", token };
  }
  return { kind: "ok", token, record, user };
}

/**
 * Адрес страницы входа с `returnTo` на текущий запрос.
 * @param url - разобранный URL запроса.
 * @returns путь входа с query.
 */
function loginUrlFor(url: URL): string {
  const returnTo = safeReturnTo(`${url.pathname}${url.search}`);
  return `${ADMIN_UI_LOGIN}?returnTo=${encodeURIComponent(returnTo)}`;
}

/**
 * Гард страниц панели (§1.2): аноним → `303` на вход с `returnTo`, сессия без
 * прав → `403` (сессия и cookie очищаются), иначе — сессия и пользователь.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @returns запись сессии и пользователь либо `undefined` (ответ уже отправлен).
 */
export function requireAdminUi(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
): { readonly record: SessionRecord; readonly user: StoredUser } | undefined {
  const state = resolveAdminSession(req, deps);
  if (state.kind === "ok") return { record: state.record, user: state.user };
  clearAdminCookie(req, res, deps);
  if (state.kind === "denied") {
    deps.sessions.revoke(state.token);
    sendAdminHtml(res, 403, renderAccessDenied());
    return undefined;
  }
  sendRedirect(res, 303, loginUrlFor(url));
  return undefined;
}

/**
 * `GET /__liveshare/admin-ui/login`: страница входа (§7.2).
 * Валидная admin-сессия сразу уходит в `returnTo`.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 */
export function handleAdminLoginPage(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
): void {
  const returnTo = safeReturnTo(
    url.searchParams.get("returnTo") ?? ADMIN_UI_ROOT,
  );
  if (resolveAdminSession(req, deps).kind === "ok") {
    sendRedirect(res, 303, returnTo);
    return;
  }
  sendAdminHtml(res, 200, renderAdminLoginPage({ returnTo }));
}

/**
 * `POST /__liveshare/admin-ui/login`: вход по логину и паролю (§1.2, §7.2).
 *
 * Тот же `local-password` и тот же лимитер, что у owner/viewer-входа. Верные
 * учётные данные без роли `admin` сессии не дают: ответ `403` без cookie.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
export async function handleAdminLoginSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
): Promise<void> {
  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();
  if (deps.limiter.isBlocked(ip, now)) {
    res.setHeader(
      "retry-after",
      String(Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000)),
    );
    sendAdminHtml(
      res,
      429,
      renderAdminLoginPage({
        error: "Too many attempts. Try again later.",
        returnTo: ADMIN_UI_ROOT,
      }),
    );
    return;
  }
  let form: Record<string, string>;
  try {
    form = await readForm(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendText(res, 413, "request body too large");
      return;
    }
    sendAdminHtml(
      res,
      400,
      renderAdminLoginPage({
        error: "The form could not be read.",
        returnTo: ADMIN_UI_ROOT,
      }),
    );
    return;
  }
  const userId = form["user"] ?? "";
  const password = form["password"] ?? "";
  const returnTo = safeReturnTo(form["returnTo"] ?? ADMIN_UI_ROOT);

  const result = await deps.auth.authenticate("local-password", {
    userId,
    secret: password,
    ip,
    now,
  });
  if (!result.ok) {
    deps.limiter.recordFailure(ip, now);
    sendAdminHtml(
      res,
      401,
      renderAdminLoginPage({ error: "Invalid user or password.", returnTo }),
    );
    return;
  }
  // Верные учётные данные, но роль `admin` не выдана — сессии нет (§1.2).
  if (!deps.users.capabilitiesOf(result.userId).canAdmin) {
    deps.limiter.recordFailure(ip, now);
    sendAdminHtml(
      res,
      403,
      renderAdminLoginPage({
        error: "Access denied — administrator privileges are required.",
        returnTo,
      }),
    );
    return;
  }

  deps.limiter.recordSuccess(ip);
  const issued = deps.sessions.issue(result.userId, "admin", now);
  res.setHeader(
    "set-cookie",
    buildSetCookie(COOKIE_NAMES.admin, issued.token, {
      maxAgeSeconds: Math.floor((issued.expiresAt - now) / 1000),
      secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
    }),
  );
  sendRedirect(res, 303, returnTo);
}

/**
 * `POST /__liveshare/admin-ui/logout`: выход из панели.
 *
 * Требует валидной admin-сессии и CSRF-токена этой сессии; без сессии — просто
 * `303` на страницу входа с очисткой cookie (§1.2, §7.1).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
export async function handleAdminLogout(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
): Promise<void> {
  const state = resolveAdminSession(req, deps);
  if (state.kind !== "ok") {
    if (state.kind === "denied") deps.sessions.revoke(state.token);
    clearAdminCookie(req, res, deps);
    sendRedirect(res, 303, ADMIN_UI_LOGIN);
    return;
  }
  let form: Record<string, string>;
  try {
    form = await readForm(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendText(res, 413, "request body too large");
      return;
    }
    sendAdminHtml(res, 403, renderForbiddenPage());
    return;
  }
  if (!deps.sessions.verifyCsrf(state.record, form["csrf"] ?? "")) {
    sendAdminHtml(res, 403, renderForbiddenPage());
    return;
  }
  deps.sessions.revoke(state.token);
  clearAdminCookie(req, res, deps);
  sendRedirect(res, 303, ADMIN_UI_LOGIN);
}
