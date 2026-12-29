/**
 * Самообслуживание: `/__liveshare/profile` (§6).
 *
 * Страница доступна любому валидному веб-сеансу — admin, owner или viewer (§6.1)
 * — и не зависит от `RELAY_ADMIN_UI_ENABLED`. Пользователь меняет своё
 * отображаемое имя, пароль и роли `owner`/`viewer`, выходит из всех сессий;
 * чужие данные страница не показывает. Каждое действие пишется в аудит с
 * `actorKey` самого пользователя (`relay:default:<subjectId>`, §6.3).
 *
 * Роли меняются напрямую через `UserStore.setRoles`, а не через
 * `AdminService.setRoles`: guard «последнего owner» в самообслуживании не
 * применяется — владелец сам решает, нужна ли ему публикация шаров (§6.2).
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  clientIp,
  isSecureRequest,
  readFormAll,
  sendHtml,
  sendRedirect,
  sendText,
} from "../http/index.js";
import type { AuthRegistry } from "../auth/providers/registry.js";
import type { RateLimiter } from "../auth/rate-limit.js";
import { USER_ROLES, type UserRole } from "../auth/roles.js";
import {
  COOKIE_NAMES,
  buildClearCookie,
  buildSetCookie,
  readCookie,
  type SessionScope,
  type SessionService,
} from "../auth/session.js";
import { hashPassword } from "../auth/users.js";
import type {
  AuditStore,
  SessionRecord,
  StoredUser,
  UserStore,
} from "../store/index.js";
import { renderDshSetupInstructions } from "./dsh-setup.js";
import { MIN_PASSWORD_LENGTH, relayActorKey } from "./service.js";
import {
  escapeHtml,
  renderCheckbox,
  renderDocument,
  renderError,
  renderNotice,
} from "./ui/html.js";

/** Путь страницы профиля. */
export const PROFILE_PATH = "/__liveshare/profile";

/** Путь выхода из всех сессий. */
export const PROFILE_LOGOUT_PATH = "/__liveshare/profile/logout";

/** Куда уходит посетитель без валидного сеанса (§6.1). */
export const PROFILE_LOGIN_URL =
  "/__liveshare/viewer-login?returnTo=%2F__liveshare%2Fprofile";

/** Предел длины displayName — та же граница, что в сервисе. */
const MAX_DISPLAY_NAME_LENGTH = 120;

/** Порядок поиска сеанса по cookie (§6.1). */
const SCOPE_ORDER: readonly SessionScope[] = ["admin", "owner", "viewer"];

/** Роли, которые пользователь выбирает в профиле (§6.2). */
const PROFILE_ROLES: readonly UserRole[] = ["owner", "viewer"];

/** Роли, которые профиль сохраняет как есть: не показывает и не меняет. */
const PRESERVED_ROLES: readonly UserRole[] = ["watch-only", "banned", "admin"];

/** Зависимости страницы профиля. */
export interface ProfileDeps {
  readonly users: UserStore;
  readonly auth: AuthRegistry;
  readonly sessions: SessionService;
  readonly limiter: RateLimiter;
  readonly audit: AuditStore;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

/** Найденный веб-сеанс: его область и запись (нужен `csrfToken`). */
interface FoundSession {
  readonly scope: SessionScope;
  readonly record: SessionRecord;
}

/** Текущий пользователь страницы: сеанс и строка `users`. */
interface ActiveProfile {
  readonly scope: SessionScope;
  readonly record: SessionRecord;
  readonly user: StoredUser;
}

/**
 * Найти первый валидный сеанс среди трёх cookie: admin → owner → viewer.
 * @param req - запрос.
 * @param deps - зависимости.
 * @returns область и запись сеанса или undefined.
 */
function findSession(
  req: IncomingMessage,
  deps: ProfileDeps,
): FoundSession | undefined {
  const now = deps.now();
  for (const scope of SCOPE_ORDER) {
    const token = readCookie(req.headers.cookie, COOKIE_NAMES[scope]);
    if (token === "") continue;
    const record = deps.sessions.verify(token, scope, now);
    if (record !== undefined) return { scope, record };
  }
  return undefined;
}

/**
 * Очистить все три cookie сеанса (выход, протухший сеанс, удалённый аккаунт).
 * @param req - запрос (для признака HTTPS).
 * @param res - ответ.
 * @param deps - зависимости.
 */
function clearSessionCookies(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): void {
  const secure = isSecureRequest(req, deps.trustProxy, deps.publicUrl);
  res.setHeader(
    "set-cookie",
    SCOPE_ORDER.map((scope) => buildClearCookie(COOKIE_NAMES[scope], { secure })),
  );
}

/**
 * Выдать cookie сеанса в его области.
 * @param req - запрос (для признака HTTPS).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param scope - область сеанса.
 * @param token - токен сеанса (показывается один раз).
 * @param expiresAt - срок действия (мс).
 */
function setSessionCookie(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
  scope: SessionScope,
  token: string,
  expiresAt: number,
): void {
  res.setHeader(
    "set-cookie",
    buildSetCookie(COOKIE_NAMES[scope], token, {
      maxAgeSeconds: Math.max(0, Math.floor((expiresAt - deps.now()) / 1000)),
      secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
    }),
  );
}

/**
 * Требовать вход: нет сеанса или аккаунт удалён → cookie долой и 303 на вход.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @returns сеанс и пользователь либо undefined (ответ уже отправлен).
 */
function requireActive(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): ActiveProfile | undefined {
  const session = findSession(req, deps);
  const user =
    session === undefined ? undefined : deps.users.find(session.record.userId);
  if (session === undefined || user === undefined) {
    clearSessionCookies(req, res, deps);
    sendRedirect(res, 303, PROFILE_LOGIN_URL);
    return undefined;
  }
  return { scope: session.scope, record: session.record, user };
}

/**
 * Аккаунт отключён или забанен: формам не место, только 403 (§6.1).
 * @param user - пользователь.
 * @param deps - зависимости.
 * @returns блокирован ли вход.
 */
function isBlocked(user: StoredUser, deps: ProfileDeps): boolean {
  return user.disabled || deps.users.capabilitiesOf(user.userId).banned;
}

/**
 * Записать событие профиля в аудит с `actorKey` самого пользователя (§6.3).
 * @param deps - зависимости.
 * @param event - имя события.
 * @param detail - детали (без паролей).
 * @param user - кто выполнил.
 */
function recordAudit(
  deps: ProfileDeps,
  event: string,
  detail: string,
  user: StoredUser,
): void {
  deps.audit.record({
    at: deps.now(),
    event,
    actorKey: relayActorKey(user),
    outcome: "ok",
    detail,
  });
}

/**
 * Первое значение поля формы.
 * @param form - разобранная форма.
 * @param name - имя поля.
 * @returns значение или пустая строка.
 */
function firstValue(form: Readonly<Record<string, string[]>>, name: string): string {
  return form[name]?.[0] ?? "";
}

/** Сохранённое действие — флеш после редиректа (PRG). */
type SavedAction = "profile" | "password" | "roles";

/** Ошибка формы: какую секцию подсветить и что сказать. */
interface FormError {
  readonly action: SavedAction;
  readonly message: string;
}

/** Состояние страницы: флеши, ошибка и сохранённые значения полей. */
interface PageState {
  readonly welcome?: boolean;
  readonly saved?: SavedAction;
  readonly error?: FormError;
  /** Значение поля displayName (при ошибке формы). */
  readonly displayName?: string;
  /** Отмеченные роли (при ошибке формы). */
  readonly roles?: readonly UserRole[];
}

/**
 * Текст флеш-сообщения после успешного действия.
 * @param saved - какое действие сохранено.
 * @returns текст или undefined.
 */
function savedMessage(saved: SavedAction | undefined): string | undefined {
  if (saved === "profile") return "Profile saved.";
  if (saved === "password") {
    return "Password changed. Other devices were signed out.";
  }
  if (saved === "roles") return "Roles updated.";
  return undefined;
}

/**
 * Ошибка конкретной секции страницы.
 * @param state - состояние страницы.
 * @param action - секция (`profile`, `password`, `roles`).
 * @returns текст ошибки или undefined.
 */
function sectionError(
  state: PageState,
  action: SavedAction,
): string | undefined {
  return state.error !== undefined && state.error.action === action
    ? state.error.message
    : undefined;
}

/**
 * Бейджи ролей в шапке страницы.
 * @param roles - роли пользователя.
 * @returns HTML.
 */
function renderRoleBadges(roles: readonly UserRole[]): string {
  return roles
    .map((role) => `<span class="badge">${escapeHtml(role)}</span>`)
    .join("");
}

/**
 * 403 для отключённого или забаненного аккаунта: форм нет (§6.1).
 * @returns HTML.
 */
export function renderProfileBlocked(): string {
  return renderDocument({
    title: "This account cannot sign in",
    body: `<main>
<h1>This account cannot sign in</h1>
<p class="lede">This account cannot sign in. Contact your administrator.</p>
</main>`,
  });
}

/**
 * 403 для формы без валидного CSRF-токена (§6.1).
 * @returns HTML.
 */
function renderForbidden(): string {
  return renderDocument({
    title: "Forbidden",
    body: `<main>
<h1>Forbidden</h1>
<p class="lede">The security token of this form is missing or stale. Reload the page and try again.</p>
</main>`,
  });
}

/**
 * Страница профиля целиком (§6.2).
 *
 * Секции: шапка с логином/ролями/выходом, баннеры, Profile, Password, Roles и
 * блок «Connect your DSH» для роли `owner`. Парольные поля при ошибке не
 * сохраняются; displayName и отмеченные роли — сохраняются.
 * @param options - пользователь, CSRF-токен его сеанса, публичный URL, состояние.
 * @returns HTML.
 */
export function renderProfilePage(options: {
  readonly user: StoredUser;
  readonly csrf: string;
  readonly publicUrl: string;
  readonly state?: PageState;
}): string {
  const { user, csrf } = options;
  const state = options.state ?? {};
  const displayNameValue = state.displayName ?? user.displayName;
  const selected =
    state.roles ??
    user.roles.filter((role) => PROFILE_ROLES.includes(role));

  const banners = [
    renderNotice(state.welcome === true ? "Account created" : undefined),
    renderNotice(savedMessage(state.saved)),
  ].join("");

  const header = `<header>
<h1>${escapeHtml(user.displayName)}</h1>
<p class="lede">Signed in as <strong>${escapeHtml(user.userId)}</strong> ${renderRoleBadges(user.roles)}</p>
<form method="post" action="${PROFILE_LOGOUT_PATH}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <button class="secondary" type="submit">Sign out</button>
</form>
</header>`;

  const profileSection = `<section id="profile">
<h2>Profile</h2>
${renderError(sectionError(state, "profile"))}
<form method="post" action="${PROFILE_PATH}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <input type="hidden" name="action" value="profile">
  <label for="displayName">Display name</label>
  <input id="displayName" name="displayName" value="${escapeHtml(displayNameValue)}" maxlength="${String(MAX_DISPLAY_NAME_LENGTH)}" required>
  <button type="submit">Save profile</button>
</form>
</section>`;

  const passwordSection =
    user.passwordHash === undefined
      ? `<section id="password">
<h2>Password</h2>
${renderError(sectionError(state, "password"))}
<p class="lede">You sign in with a key. Ask your administrator to set a password.</p>
</section>`
      : `<section id="password">
<h2>Password</h2>
${renderError(sectionError(state, "password"))}
<form method="post" action="${PROFILE_PATH}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <input type="hidden" name="action" value="password">
  <label for="current">Current password</label>
  <input id="current" name="current" type="password" autocomplete="current-password" required>
  <label for="newPassword">New password</label>
  <input id="newPassword" name="password" type="password" autocomplete="new-password" minlength="${String(MIN_PASSWORD_LENGTH)}" required>
  <label for="confirm">Confirm new password</label>
  <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="${String(MIN_PASSWORD_LENGTH)}" required>
  <button type="submit">Change password</button>
</form>
</section>`;

  const ownerWarning = user.roles.includes("owner")
    ? renderCheckbox(
        "confirmRemoveOwner",
        "1",
        "Removing the owner role stops you from sharing new sessions, and links you already sent to viewers may stop working",
        false,
      )
    : "";

  const watchOnlyForm = user.roles.includes("watch-only")
    ? user.roles.length > 1
      ? `
<form method="post" action="${PROFILE_PATH}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <input type="hidden" name="action" value="remove-watch-only">
  <p>watch-only (deprecated) <button class="secondary" type="submit">Remove</button></p>
</form>`
      : "\n<p>watch-only (deprecated)</p>"
    : "";

  const rolesSection = `<section id="roles">
<h2>Roles</h2>
${renderError(sectionError(state, "roles"))}
<form method="post" action="${PROFILE_PATH}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <input type="hidden" name="action" value="roles">
  ${renderCheckbox("roles", "viewer", "Viewer — watch shares on this relay", selected.includes("viewer"))}
  ${renderCheckbox("roles", "owner", "Use this account to sign in to a Harness host (owner)", selected.includes("owner"))}
  ${ownerWarning}
  <button type="submit">Save roles</button>
</form>${watchOnlyForm}
</section>`;

  const dshSection = user.roles.includes("owner")
    ? renderDshSetupInstructions(user, { publicUrl: options.publicUrl })
    : "";

  const body = `<main>
${header}
${banners}
${profileSection}
${passwordSection}
${rolesSection}
${dshSection}
</main>`;
  return renderDocument({ title: "Your profile", body });
}

/**
 * Обработать `/__liveshare/profile` и `/__liveshare/profile/logout`.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @returns `true`, если маршрут обработан.
 */
export async function routeProfile(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: ProfileDeps,
): Promise<boolean> {
  if (url.pathname === PROFILE_LOGOUT_PATH) {
    if (req.method !== "POST") {
      res.setHeader("allow", "POST");
      sendText(res, 405, "method not allowed");
      return true;
    }
    await handleLogout(req, res, deps);
    return true;
  }
  if (url.pathname !== PROFILE_PATH) return false;
  if (req.method === "GET" || req.method === "HEAD") {
    handlePage(req, res, url, deps);
    return true;
  }
  if (req.method === "POST") {
    await handleSubmit(req, res, deps);
    return true;
  }
  res.setHeader("allow", "GET, POST");
  sendText(res, 405, "method not allowed");
  return true;
}

/**
 * `GET /__liveshare/profile`: страница профиля.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL (флеши `welcome`/`saved`).
 * @param deps - зависимости.
 */
function handlePage(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: ProfileDeps,
): void {
  const active = requireActive(req, res, deps);
  if (active === undefined) return;
  if (isBlocked(active.user, deps)) {
    sendHtml(res, 403, renderProfileBlocked());
    return;
  }
  const saved = url.searchParams.get("saved");
  const state: PageState = {
    welcome: url.searchParams.get("welcome") === "1",
    ...(saved === "profile" || saved === "password" || saved === "roles"
      ? { saved }
      : {}),
  };
  sendHtml(
    res,
    200,
    renderProfilePage({
      user: active.user,
      csrf: active.record.csrfToken,
      publicUrl: deps.publicUrl,
      state,
    }),
  );
}

/**
 * Прочитать форму; слишком большое тело — 413, нечитаемое — 400.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @returns поля формы либо undefined (ответ уже отправлен).
 */
async function readFormSafely(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): Promise<Record<string, string[]> | undefined> {
  try {
    return await readFormAll(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendText(res, 413, "request body too large");
      return undefined;
    }
    sendText(res, 400, "bad request");
    return undefined;
  }
}

/**
 * Перерисовать страницу профиля с ошибкой формы.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сеанс и пользователь.
 * @param state - состояние (ошибка и сохранённые значения).
 * @param status - HTTP-статус (400, 429).
 */
function sendFormError(
  res: ServerResponse,
  deps: ProfileDeps,
  active: ActiveProfile,
  state: PageState,
  status = 400,
): void {
  sendHtml(
    res,
    status,
    renderProfilePage({
      user: active.user,
      csrf: active.record.csrfToken,
      publicUrl: deps.publicUrl,
      state,
    }),
  );
}

/**
 * Сеанс протух, пока пользователь заполнял форму: cookie долой и на вход.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
function redirectToLogin(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): void {
  clearSessionCookies(req, res, deps);
  sendRedirect(res, 303, PROFILE_LOGIN_URL);
}

/**
 * `POST /__liveshare/profile`: диспетчер действий формы (`action`).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
async function handleSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): Promise<void> {
  const active = requireActive(req, res, deps);
  if (active === undefined) return;
  if (isBlocked(active.user, deps)) {
    sendHtml(res, 403, renderProfileBlocked());
    return;
  }
  const form = await readFormSafely(req, res, deps);
  if (form === undefined) return;
  // CSRF проверяется до любого действия: форма без токена сеанса — 403 (§6.1).
  if (!deps.sessions.verifyCsrf(active.record, firstValue(form, "csrf"))) {
    sendHtml(res, 403, renderForbidden());
    return;
  }
  const action = firstValue(form, "action");
  if (action === "profile") {
    saveProfile(req, res, deps, active, form);
    return;
  }
  if (action === "password") {
    await changePassword(req, res, deps, active, form);
    return;
  }
  if (action === "roles") {
    saveRoles(req, res, deps, active, form);
    return;
  }
  if (action === "remove-watch-only") {
    removeWatchOnly(req, res, deps, active);
    return;
  }
  sendFormError(res, deps, active, {});
}

/**
 * Сохранить displayName: trim, не пусто, не длиннее 120 символов (§6.2).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сеанс и пользователь.
 * @param form - поля формы.
 */
function saveProfile(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
  active: ActiveProfile,
  form: Readonly<Record<string, string[]>>,
): void {
  const displayName = firstValue(form, "displayName").trim();
  const fail = (message: string): void => {
    sendFormError(res, deps, active, {
      error: { action: "profile", message },
      displayName,
    });
  };
  if (displayName === "") {
    fail("Display name must not be empty.");
    return;
  }
  if (displayName.length > MAX_DISPLAY_NAME_LENGTH) {
    fail(
      `Display name must be at most ${String(MAX_DISPLAY_NAME_LENGTH)} characters.`,
    );
    return;
  }
  // Аккаунт могли удалить, пока форма отправлялась: `updateProfile` вернёт false.
  if (
    !deps.users.updateProfile(active.user.userId, { displayName }, deps.now())
  ) {
    redirectToLogin(req, res, deps);
    return;
  }
  recordAudit(
    deps,
    "user.profile.update",
    `user=${active.user.userId}`,
    active.user,
  );
  sendRedirect(res, 303, `${PROFILE_PATH}?saved=profile`);
}

/**
 * Сменить пароль (§6.2).
 *
 * Текущий пароль проверяется тем же `local-password` и тем же лимитером, что и
 * вход: иначе профиль стал бы обходным путём перебора. После смены остальные
 * сеансы отзываются, а текущий перевыпускается в той же области — пользователь
 * остаётся в системе, другие устройства разлогинены.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сеанс и пользователь.
 * @param form - поля формы.
 */
async function changePassword(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
  active: ActiveProfile,
  form: Readonly<Record<string, string[]>>,
): Promise<void> {
  const user = active.user;
  const fail = (message: string, status = 400): void => {
    sendFormError(
      res,
      deps,
      active,
      { error: { action: "password", message } },
      status,
    );
  };
  if (user.passwordHash === undefined) {
    fail("You sign in with a key. Ask your administrator to set a password.");
    return;
  }
  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();
  if (deps.limiter.isBlocked(ip, now)) {
    res.setHeader(
      "retry-after",
      String(Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000)),
    );
    fail("Too many attempts. Try again later.", 429);
    return;
  }
  const next = firstValue(form, "password");
  const confirm = firstValue(form, "confirm");
  if (next.length < MIN_PASSWORD_LENGTH) {
    fail(
      `Password must be at least ${String(MIN_PASSWORD_LENGTH)} characters.`,
    );
    return;
  }
  if (next !== confirm) {
    fail("Passwords do not match.");
    return;
  }
  const current = firstValue(form, "current");
  const authenticated = await deps.auth.authenticate("local-password", {
    userId: user.userId,
    secret: current,
    ip,
    now,
  });
  if (!authenticated.ok) {
    deps.limiter.recordFailure(ip, now);
    fail("Current password is not correct.");
    return;
  }
  deps.limiter.recordSuccess(ip);
  // Аккаунт могли удалить, пока форма отправлялась: `setPasswordHash` вернёт false.
  if (
    !deps.users.setPasswordHash(user.userId, await hashPassword(next), now)
  ) {
    redirectToLogin(req, res, deps);
    return;
  }
  deps.sessions.revokeUser(user.userId);
  const issued = deps.sessions.issue(user.userId, active.scope, now);
  setSessionCookie(req, res, deps, active.scope, issued.token, issued.expiresAt);
  recordAudit(deps, "user.password.changed", `user=${user.userId}`, user);
  sendRedirect(res, 303, `${PROFILE_PATH}?saved=password`);
}

/**
 * Сохранить роли `owner`/`viewer` (§6.2).
 *
 * Guard «последнего owner» не применяется: владелец сам решает, нужна ли ему
 * публикация шаров, — поэтому запись идёт напрямую в `UserStore.setRoles`, а не
 * через `AdminService.setRoles`. `admin`/`banned`/`watch-only` не показываются и
 * сохраняются как есть; набор ролей не может стать пустым; снятие `owner`
 * требует подтверждения чекбоксом.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сеанс и пользователь.
 * @param form - поля формы.
 */
function saveRoles(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
  active: ActiveProfile,
  form: Readonly<Record<string, string[]>>,
): void {
  const user = active.user;
  const posted = form["roles"] ?? [];
  const selected = PROFILE_ROLES.filter((role) => posted.includes(role));
  const preserved = user.roles.filter((role) =>
    PRESERVED_ROLES.includes(role),
  );
  // Порядок ролей канонический (`USER_ROLES`), чтобы аудит и панель не зависели
  // от порядка чекбоксов в форме.
  const next = USER_ROLES.filter(
    (role) => selected.includes(role) || preserved.includes(role),
  );
  const fail = (message: string): void => {
    sendFormError(res, deps, active, {
      error: { action: "roles", message },
      roles: next,
    });
  };
  if (next.length === 0) {
    fail("Choose at least one role.");
    return;
  }
  const removingOwner =
    user.roles.includes("owner") && !selected.includes("owner");
  if (removingOwner && (form["confirmRemoveOwner"] ?? []).length === 0) {
    fail("Confirm that you want to remove the owner role.");
    return;
  }
  if (!deps.users.setRoles(user.userId, next, deps.now())) {
    redirectToLogin(req, res, deps);
    return;
  }
  // Сессии не отзываются: роли `owner`/`viewer` не меняют право входа (§6.2).
  recordAudit(
    deps,
    "user.profile.roles",
    `user=${user.userId} roles=${next.join(",")}`,
    user,
  );
  sendRedirect(res, 303, `${PROFILE_PATH}?saved=roles`);
}

/**
 * Убрать устаревшую роль `watch-only` (§6.2, §7.3).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сеанс и пользователь.
 */
function removeWatchOnly(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
  active: ActiveProfile,
): void {
  const user = active.user;
  const next = user.roles.filter((role) => role !== "watch-only");
  if (next.length === 0) {
    // Единственная роль: снятие оставило бы набор пустым (§6.2).
    sendFormError(res, deps, active, {
      error: { action: "roles", message: "Choose at least one role." },
      roles: next,
    });
    return;
  }
  if (!deps.users.setRoles(user.userId, next, deps.now())) {
    redirectToLogin(req, res, deps);
    return;
  }
  recordAudit(
    deps,
    "user.profile.roles",
    `user=${user.userId} roles=${next.join(",")}`,
    user,
  );
  sendRedirect(res, 303, `${PROFILE_PATH}?saved=roles`);
}

/**
 * `POST /__liveshare/profile/logout`: выход из всех сессий (§6.2).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
async function handleLogout(
  req: IncomingMessage,
  res: ServerResponse,
  deps: ProfileDeps,
): Promise<void> {
  const active = requireActive(req, res, deps);
  if (active === undefined) return;
  const form = await readFormSafely(req, res, deps);
  if (form === undefined) return;
  if (!deps.sessions.verifyCsrf(active.record, firstValue(form, "csrf"))) {
    sendHtml(res, 403, renderForbidden());
    return;
  }
  // `revokeUser`, а не только `revoke`: выход должен погасить сессии на всех
  // устройствах и во всех областях.
  deps.sessions.revokeUser(active.user.userId);
  recordAudit(
    deps,
    "user.sessions.revoked",
    `user=${active.user.userId}`,
    active.user,
  );
  clearSessionCookies(req, res, deps);
  sendRedirect(res, 303, "/__liveshare/viewer-login");
}


