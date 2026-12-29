/**
 * Маршрутизация админ-панели: `/__liveshare/admin-ui/*` (§7.1).
 *
 * Контур включается только `RELAY_ADMIN_UI_ENABLED=true`: при `false` маршруты
 * не обрабатываются и запрос уходит в общий 404. Аккаунты панель не создаёт —
 * маршрутов `…/users/new` и `POST …/users` нет (§7.1). Все мутации — `POST` с
 * CSRF-токеном admin-сессии; успешные отвечают `303` (PRG), кроме выпуска
 * приглашения: ссылка показывается один раз и рендерится сразу (`200`).
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  readFormAll,
  sendRedirect,
  sendText,
} from "../../http/index.js";
import { isUserRole, type UserRole } from "../../auth/roles.js";
import type { SessionRecord, StoredUser } from "../../store/index.js";
import { statusForAdminError } from "../endpoints.js";
import type { InviteStatus } from "../invites.js";
import { relayActorKey } from "../service.js";
import {
  ADMIN_UI_ROOT,
  INVITE_TABS,
  errorMessage,
  renderAuditPage,
  renderForbiddenPage,
  renderInvitationsPage,
  renderInviteCreatedPage,
  renderNotFoundPage,
  renderUserCardPage,
  renderUsersPage,
  userCardHref,
  type UserCardAction,
} from "./pages.js";
import {
  handleAdminLoginPage,
  handleAdminLoginSubmit,
  handleAdminLogout,
  requireAdminUi,
  sendAdminHtml,
  type AdminUiDeps,
} from "./session.js";

/** Префикс панели (не конфликтует с `/__liveshare/admin`, §1.2). */
const PREFIX = "/__liveshare/admin-ui";

/** Длительность суток: поле «Valid for (days)» панели. */
const DAY_MS = 24 * 3600_000;

/** Предел длины displayName — та же граница, что в сервисе. */
const MAX_DISPLAY_NAME_LENGTH = 120;

/** Пропущенный гардом админ: запись сессии (нужен CSRF) и пользователь. */
interface ActiveAdmin {
  readonly record: SessionRecord;
  readonly user: StoredUser;
}

/**
 * Обработать запрос к админ-панели.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости панели.
 * @returns `true`, если запрос обработан панелью.
 */
export async function routeAdminUi(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
): Promise<boolean> {
  const path = url.pathname;
  if (path !== PREFIX && !path.startsWith(`${PREFIX}/`)) return false;
  // Контур выключен: 404 для всех, включая админов (§1.2).
  if (!deps.enabled) return false;

  // Без завершающего слэша — канонический адрес списка пользователей.
  if (path === PREFIX) {
    sendRedirect(res, 303, `${ADMIN_UI_ROOT}${url.search}`);
    return true;
  }
  const rest = path.slice(PREFIX.length);

  if (rest === "/login") {
    if (isReadMethod(req)) {
      handleAdminLoginPage(req, res, url, deps);
      return true;
    }
    if (req.method === "POST") {
      await handleAdminLoginSubmit(req, res, deps);
      return true;
    }
    return methodNotAllowed(res, "GET, POST");
  }
  if (rest === "/logout") {
    if (req.method !== "POST") return methodNotAllowed(res, "POST");
    await handleAdminLogout(req, res, deps);
    return true;
  }

  // Всё остальное — только с валидной admin-сессией и ролью admin (§1.2).
  const active = requireAdminUi(req, res, url, deps);
  if (active === undefined) return true;

  if (rest === "/") {
    if (!isReadMethod(req)) return methodNotAllowed(res, "GET");
    handleUsersPage(res, url, deps, active.record.csrfToken);
    return true;
  }
  if (rest === "/invitations") {
    if (isReadMethod(req)) {
      handleInvitationsPage(res, url, deps, active.record.csrfToken);
      return true;
    }
    if (req.method === "POST") {
      await createInvite(req, res, deps, active);
      return true;
    }
    return methodNotAllowed(res, "GET, POST");
  }
  if (rest.startsWith("/invitations/")) {
    const match = /^\/invitations\/([^/]+)\/revoke$/u.exec(rest);
    if (match === null) {
      sendNotFound(res);
      return true;
    }
    if (req.method !== "POST") return methodNotAllowed(res, "POST");
    const inviteId = decodeSegment(match[1] ?? "");
    if (inviteId === undefined) {
      sendNotFound(res);
      return true;
    }
    await revokeInvite(req, res, deps, active, inviteId);
    return true;
  }
  if (rest === "/audit") {
    if (!isReadMethod(req)) return methodNotAllowed(res, "GET");
    handleAuditPage(res, url, deps, active.record.csrfToken);
    return true;
  }
  if (rest.startsWith("/users/")) {
    await handleUserRoute(req, res, rest, deps, active);
    return true;
  }
  sendNotFound(res);
  return true;
}

/** Запрос только читает (GET/HEAD). */
function isReadMethod(req: IncomingMessage): boolean {
  return req.method === "GET" || req.method === "HEAD";
}

/** Ответ 405 с заголовком `allow`. */
function methodNotAllowed(res: ServerResponse, allow: string): true {
  res.setHeader("allow", allow);
  sendText(res, 405, "method not allowed");
  return true;
}

/** 404 HTML панели. */
function sendNotFound(res: ServerResponse, message?: string): void {
  sendAdminHtml(
    res,
    404,
    message === undefined ? renderNotFoundPage() : renderNotFoundPage(message),
  );
}

/**
 * Декодировать сегмент пути (`:id` пользователя или приглашения).
 *
 * Legacy-идентификаторы (§1.6) открываются как есть: шаблон применяется только
 * к созданию и изменению значения, не к поиску (§7.5).
 * @param segment - закодированный сегмент.
 * @returns значение или undefined при битом кодировании.
 */
function decodeSegment(segment: string): string | undefined {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

/**
 * Первое значение поля формы.
 * @param form - разобранная форма.
 * @param name - имя поля.
 * @returns значение или пустая строка.
 */
function firstValue(
  form: Readonly<Record<string, string[]>>,
  name: string,
): string {
  return form[name]?.[0] ?? "";
}

/**
 * Прочитать форму; слишком большое тело — `413`, нечитаемое — `400`.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @returns поля формы либо undefined (ответ уже отправлен).
 */
async function readFormSafely(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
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
 * Проверить CSRF-токен формы; при несовпадении ответ `403` уже отправлен.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param form - поля формы.
 * @returns валиден ли токен.
 */
function csrfValid(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  form: Readonly<Record<string, string[]>>,
): boolean {
  if (deps.sessions.verifyCsrf(active.record, firstValue(form, "csrf"))) {
    return true;
  }
  sendAdminHtml(res, 403, renderForbiddenPage());
  return false;
}

/**
 * `actorKey` панели в аудите: ключ идентичности самого администратора (§1.3).
 * @param active - сессия и админ.
 * @returns ключ вида `relay:default:<subjectId>`.
 */
function panelActor(active: ActiveAdmin): string {
  return relayActorKey(active.user);
}

/**
 * Вкладка приглашений из query (`pending` по умолчанию).
 * @param url - разобранный URL.
 * @returns известный статус приглашения.
 */
function inviteTabFromQuery(url: URL): InviteStatus {
  const raw = url.searchParams.get("tab") ?? "pending";
  return INVITE_TABS.find((tab) => tab === raw) ?? "pending";
}

/**
 * `GET /__liveshare/admin-ui/`: список пользователей с вкладкой и поиском (§7.2).
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @param csrf - CSRF-токен admin-сессии.
 */
function handleUsersPage(
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
  csrf: string,
): void {
  const tab =
    url.searchParams.get("tab") === "deleted" ? "deleted" : "active";
  const query = (url.searchParams.get("q") ?? "").trim();
  const all =
    tab === "deleted"
      ? deps.service.listDeletedUsers()
      : deps.service.listUsers();
  const needle = query.toLowerCase();
  // Поиск — подстрока по логину, subjectId и displayName, регистронезависимо.
  const users =
    needle === ""
      ? all
      : all.filter(
          (user) =>
            user.userId.toLowerCase().includes(needle) ||
            user.subjectId.toLowerCase().includes(needle) ||
            user.displayName.toLowerCase().includes(needle),
        );
  sendAdminHtml(res, 200, renderUsersPage({ users, tab, query, csrf }));
}

/**
 * Перерисовать страницу приглашений с сообщением об ошибке (§7.1).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param csrf - CSRF-токен admin-сессии.
 * @param tab - вкладка для показа.
 * @param options - статус, текст ошибки и сохранённое значение срока.
 */
function sendInvitationsPage(
  res: ServerResponse,
  deps: AdminUiDeps,
  csrf: string,
  tab: InviteStatus,
  options: {
    readonly status?: number;
    readonly error?: string;
    readonly ttlDaysValue?: string;
  } = {},
): void {
  const invites = deps.service
    .listInvites()
    .filter((invite) => invite.status === tab);
  sendAdminHtml(
    res,
    options.status ?? 200,
    renderInvitationsPage({
      invites,
      tab,
      csrf,
      ...(options.error === undefined ? {} : { error: options.error }),
      ...(options.ttlDaysValue === undefined
        ? {}
        : { ttlDaysValue: options.ttlDaysValue }),
    }),
  );
}

/**
 * `GET /__liveshare/admin-ui/invitations`: страница приглашений.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @param csrf - CSRF-токен admin-сессии.
 */
function handleInvitationsPage(
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
  csrf: string,
): void {
  sendInvitationsPage(res, deps, csrf, inviteTabFromQuery(url));
}

/**
 * `POST /__liveshare/admin-ui/invitations`: выпуск приглашения (§7.1, §7.2).
 *
 * Ссылка с токеном показывается один раз, поэтому ответ рендерится сразу
 * (`200`), без PRG: повторная отправка создаст ещё одно приглашение —
 * ссылки независимы, это безопасно.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 */
async function createInvite(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
): Promise<void> {
  const form = await readFormSafely(req, res, deps);
  if (form === undefined) return;
  if (!csrfValid(res, deps, active, form)) return;
  const ttlDaysRaw = firstValue(form, "ttlDays").trim();
  let ttlMs: number | undefined;
  if (ttlDaysRaw !== "") {
    // «Valid for (days)»: целое 1–365; пустое поле — TTL по умолчанию (§7.2).
    const days = Number(ttlDaysRaw);
    if (!Number.isSafeInteger(days) || days < 1 || days > 365) {
      sendInvitationsPage(res, deps, active.record.csrfToken, "pending", {
        status: 400,
        error: "Valid for (days) must be a whole number between 1 and 365.",
        ttlDaysValue: ttlDaysRaw,
      });
      return;
    }
    ttlMs = days * DAY_MS;
  }
  const outcome = deps.service.issueInvite({
    ...(ttlMs === undefined ? {} : { ttlMs }),
    actorKey: panelActor(active),
  });
  if (!outcome.ok) {
    // `public-url-not-configured` / `invalid-ttl`: та же страница с подсказкой.
    sendInvitationsPage(res, deps, active.record.csrfToken, "pending", {
      status: statusForAdminError(outcome.error),
      error: errorMessage(outcome.error),
      ttlDaysValue: ttlDaysRaw,
    });
    return;
  }
  sendAdminHtml(
    res,
    200,
    renderInviteCreatedPage({
      url: outcome.value.url,
      expiresAt: outcome.value.expiresAt,
      csrf: active.record.csrfToken,
    }),
  );
}

/**
 * `POST /__liveshare/admin-ui/invitations/:inviteId/revoke`: отзыв приглашения (§7.1).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param inviteId - id приглашения.
 */
async function revokeInvite(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  inviteId: string,
): Promise<void> {
  const form = await readFormSafely(req, res, deps);
  if (form === undefined) return;
  if (!csrfValid(res, deps, active, form)) return;
  const outcome = deps.service.revokeInvite(inviteId, panelActor(active));
  if (!outcome.ok) {
    sendNotFound(res, errorMessage(outcome.error));
    return;
  }
  // `revoked: false` (уже used/revoked/expired) — не ошибка: история остаётся
  // фактом, а ссылка и до этого не работала.
  sendRedirect(res, 303, `${ADMIN_UI_ROOT}invitations`);
}

/**
 * `GET /__liveshare/admin-ui/audit`: последние 100 событий аудита (§7.2).
 * @param res - ответ.
 * @param url - разобранный URL (`?user=` — фильтр по подстроке в `detail`).
 * @param deps - зависимости.
 * @param csrf - CSRF-токен admin-сессии.
 */
function handleAuditPage(
  res: ServerResponse,
  url: URL,
  deps: AdminUiDeps,
  csrf: string,
): void {
  const filter = (url.searchParams.get("user") ?? "").trim();
  const events = deps.audit.listRecent(100);
  const filtered =
    filter === ""
      ? events
      : events.filter((event) =>
          String(event["detail"] ?? "").includes(`user=${filter}`),
        );
  sendAdminHtml(res, 200, renderAuditPage({ events: filtered, filter, csrf }));
}

/** Доп. параметры перерисовки карточки при ошибке формы. */
interface CardExtra {
  readonly status?: number;
  readonly error?: {
    readonly action: UserCardAction;
    readonly message: string;
  };
  readonly displayName?: string;
  readonly roles?: readonly UserRole[];
}

/**
 * Отправить карточку пользователя (200 или ошибка формы), §7.1.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param extra - статус и сохранённые значения форм.
 */
function sendCardFor(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  extra: CardExtra = {},
): void {
  const outcome = deps.service.getUser(userId);
  if (!outcome.ok) {
    sendNotFound(res, errorMessage(outcome.error));
    return;
  }
  sendAdminHtml(
    res,
    extra.status ?? 200,
    renderUserCardPage({
      user: outcome.value,
      csrf: active.record.csrfToken,
      publicUrl: deps.publicUrl,
      ...(extra.error === undefined ? {} : { error: extra.error }),
      ...(extra.displayName === undefined
        ? {}
        : { displayName: extra.displayName }),
      ...(extra.roles === undefined ? {} : { roles: extra.roles }),
    }),
  );
}

/**
 * Маршруты карточки: `GET /users/:id` и `POST /users/:id/<action>` (§7.1).
 * @param req - запрос.
 * @param res - ответ.
 * @param rest - путь после префикса панели (начинается с `/users/`).
 * @param deps - зависимости.
 * @param active - сессия и админ.
 */
async function handleUserRoute(
  req: IncomingMessage,
  res: ServerResponse,
  rest: string,
  deps: AdminUiDeps,
  active: ActiveAdmin,
): Promise<void> {
  const parts = rest.split("/").filter((part) => part !== "");
  // parts[0] — "users"; `…/users` без id сюда не попадает (см. routeAdminUi).
  const rawId = parts[1];
  if (rawId === undefined || parts.length > 3) {
    sendNotFound(res);
    return;
  }
  const userId = decodeSegment(rawId);
  if (userId === undefined) {
    sendNotFound(res);
    return;
  }
  const action = parts[2];
  if (action === undefined) {
    if (!isReadMethod(req)) {
      methodNotAllowed(res, "GET");
      return;
    }
    sendCardFor(res, deps, active, userId);
    return;
  }
  if (req.method !== "POST") {
    methodNotAllowed(res, "POST");
    return;
  }
  await handleUserAction(req, res, deps, active, userId, action);
}

/**
 * Мутации карточки пользователя (§7.1): `profile`, `password`, `roles`,
 * `disable`, `enable`, `delete`, `restore`.
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param action - имя действия из пути.
 */
async function handleUserAction(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  action: string,
): Promise<void> {
  const form = await readFormSafely(req, res, deps);
  if (form === undefined) return;
  if (!csrfValid(res, deps, active, form)) return;
  if (action === "profile") {
    saveProfile(res, deps, active, userId, form);
    return;
  }
  if (action === "password") {
    await savePassword(res, deps, active, userId, form);
    return;
  }
  if (action === "roles") {
    saveRoles(res, deps, active, userId, form);
    return;
  }
  if (action === "disable" || action === "enable") {
    setDisabled(res, deps, active, userId, action === "disable");
    return;
  }
  if (action === "delete") {
    deleteUser(res, deps, active, userId, form);
    return;
  }
  if (action === "restore") {
    restoreUser(res, deps, active, userId);
    return;
  }
  sendNotFound(res);
}

/**
 * `POST …/profile`: сохранить displayName (§7.1, §7.2).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param form - поля формы.
 */
function saveProfile(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  form: Readonly<Record<string, string[]>>,
): void {
  const displayName = firstValue(form, "displayName").trim();
  if (displayName === "") {
    sendCardFor(res, deps, active, userId, {
      status: 400,
      error: { action: "profile", message: "Display name must not be empty." },
      displayName,
    });
    return;
  }
  if (displayName.length > MAX_DISPLAY_NAME_LENGTH) {
    sendCardFor(res, deps, active, userId, {
      status: 400,
      error: {
        action: "profile",
        message: `Display name must be at most ${String(MAX_DISPLAY_NAME_LENGTH)} characters.`,
      },
      displayName,
    });
    return;
  }
  const outcome = deps.service.updateUser(
    userId,
    { displayName },
    panelActor(active),
  );
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "profile", message: errorMessage(outcome.error) },
      displayName,
    });
    return;
  }
  sendRedirect(res, 303, userCardHref(userId));
}

/**
 * `POST …/password`: сброс или установка пароля; сессии отзываются (§7.2).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param form - поля формы.
 */
async function savePassword(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  form: Readonly<Record<string, string[]>>,
): Promise<void> {
  const outcome = await deps.service.resetPassword(
    userId,
    firstValue(form, "password"),
    panelActor(active),
  );
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "password", message: errorMessage(outcome.error) },
    });
    return;
  }
  sendRedirect(res, 303, userCardHref(userId));
}

/**
 * `POST …/roles`: набор ролей; ошибки guard (`last-owner`/`last-admin`)
 * показываются на карточке с сохранённым выбором (§7.2).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param form - поля формы.
 */
function saveRoles(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  form: Readonly<Record<string, string[]>>,
): void {
  const posted = (form["roles"] ?? []).filter(isUserRole);
  const outcome = deps.service.setRoles(userId, posted, panelActor(active));
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "roles", message: errorMessage(outcome.error) },
      roles: posted,
    });
    return;
  }
  sendRedirect(res, 303, userCardHref(userId));
}

/**
 * `POST …/disable` и `…/enable`: отключение и включение аккаунта (§7.1).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param disabled - новое состояние.
 */
function setDisabled(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  disabled: boolean,
): void {
  const outcome = deps.service.updateUser(
    userId,
    { disabled },
    panelActor(active),
  );
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "state", message: errorMessage(outcome.error) },
    });
    return;
  }
  sendRedirect(res, 303, userCardHref(userId));
}

/**
 * `POST …/delete`: мягкое удаление с подтверждающим чекбоксом (§7.2).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 * @param form - поля формы.
 */
function deleteUser(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
  form: Readonly<Record<string, string[]>>,
): void {
  if ((form["confirmDelete"] ?? []).length === 0) {
    sendCardFor(res, deps, active, userId, {
      status: 400,
      error: {
        action: "delete",
        message: "Confirm that you want to delete this user.",
      },
    });
    return;
  }
  const outcome = deps.service.deleteUser(userId, panelActor(active));
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "delete", message: errorMessage(outcome.error) },
    });
    return;
  }
  // Удалённый уходит на вкладку Deleted (§7.1).
  sendRedirect(res, 303, `${ADMIN_UI_ROOT}?tab=deleted`);
}

/**
 * `POST …/restore`: восстановление мягко удалённого пользователя (§7.1).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param active - сессия и админ.
 * @param userId - логин.
 */
function restoreUser(
  res: ServerResponse,
  deps: AdminUiDeps,
  active: ActiveAdmin,
  userId: string,
): void {
  const outcome = deps.service.restoreUser(userId, panelActor(active));
  if (!outcome.ok) {
    sendCardFor(res, deps, active, userId, {
      status: statusForAdminError(outcome.error),
      error: { action: "state", message: errorMessage(outcome.error) },
    });
    return;
  }
  sendRedirect(res, 303, userCardHref(userId));
}
