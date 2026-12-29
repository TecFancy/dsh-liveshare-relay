/**
 * HTTP-эндпоинты админ-контура: `/__liveshare/admin/*`.
 *
 * Контур выключен, если `RELAY_ADMIN_TOKEN` пуст (404). При включённом токене
 * дополнительно можно ограничить доступ loopback-адресами. Каждое действие
 * пишется в аудит.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  readJson,
  sendJson,
  sendText,
  clientIp,
} from "../http/index.js";
import type { AuditStore, StoredUser } from "../store/index.js";
import type { RateLimiter } from "../auth/rate-limit.js";
import {
  ADMIN_API_ACTOR,
  type AdminErrorCode,
  type AdminService,
  type CreateUserRequest,
} from "./service.js";
import {
  extractAdminToken,
  isLocalAdminRequest,
  verifyAdminToken,
} from "./token.js";

/** Зависимости админ-эндпоинтов. */
export interface AdminDeps {
  readonly service: AdminService;
  readonly audit: AuditStore;
  readonly limiter: RateLimiter;
  readonly token: string;
  readonly localhostOnly: boolean;
  readonly trustProxy: boolean;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

const PREFIX = "/__liveshare/admin";

/** Публичное представление пользователя (без хеша пароля). */
function toUserView(user: StoredUser): Record<string, unknown> {
  return {
    userId: user.userId,
    subjectId: user.subjectId,
    displayName: user.displayName,
    roles: user.roles,
    disabled: user.disabled,
    providerId: user.providerId,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    ...(user.deletedAt === undefined ? {} : { deletedAt: user.deletedAt }),
    // Аккаунт «ожидает активации», пока у него нет ни пароля, ни привязанного
    // внешнего ключа: сейчас единственный способ входа — пароль.
    pendingActivation: user.passwordHash === undefined,
  };
}

/** Гарантия полноты покрытия: новый код ошибки не скомпилируется без статуса. */
function assertNever(value: never): never {
  throw new Error(`unhandled admin error code: ${String(value)}`);
}

/** HTTP-статус для кода ошибки админ-операции. */
export function statusForAdminError(code: AdminErrorCode): number {
  switch (code) {
    case "user-not-found":
    case "share-not-found":
    case "invite-not-found":
      return 404;
    case "user-exists":
    case "subject-exists":
    case "last-owner":
    case "last-admin":
    case "public-url-not-configured":
      return 409;
    case "invalid-user-id":
    case "invalid-subject-id":
    case "invalid-ttl":
    case "invalid-password":
    case "invalid-role":
    case "invalid-policy":
    case "invite-invalid":
      return 400;
    default:
      return assertNever(code);
  }
}

type JsonObjectResult =
  | { readonly ok: true; readonly body: Record<string, unknown> }
  | { readonly ok: false; readonly status: number };

/** Прочитать JSON-тело как объект. */
async function readJsonObject(
  req: IncomingMessage,
  deps: AdminDeps,
): Promise<JsonObjectResult> {
  let raw: unknown;
  try {
    raw = await readJson(req, deps.maxBodyBytes);
  } catch (error) {
    return {
      ok: false,
      status: error instanceof BodyTooLargeError ? 413 : 400,
    };
  }
  if (typeof raw !== "object" || raw === null)
    return { ok: false, status: 400 };
  return { ok: true, body: raw as Record<string, unknown> };
}

/** Извлечь строковый массив из значения. */
function stringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function methodNotAllowed(res: ServerResponse): boolean {
  sendText(res, 405, "method not allowed");
  return true;
}

/** `GET /__liveshare/admin/users`. */
function listUsers(
  res: ServerResponse,
  deps: AdminDeps,
  deleted: boolean,
): void {
  const users = deleted
    ? deps.service.listDeletedUsers()
    : deps.service.listUsers();
  sendJson(res, 200, { users: users.map(toUserView) });
}

/** `GET /__liveshare/admin/users/:id`. */
function getUser(res: ServerResponse, deps: AdminDeps, userId: string): void {
  const outcome = deps.service.getUser(userId);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { user: toUserView(outcome.value) });
}

/** `POST /__liveshare/admin/users`. */
async function createUser(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const body = parsed.body;
  const request: CreateUserRequest = {
    userId: typeof body["userId"] === "string" ? body["userId"] : "",
    roles: stringArray(body["roles"]),
    ...(typeof body["subjectId"] === "string"
      ? { subjectId: body["subjectId"] }
      : {}),
    ...(typeof body["displayName"] === "string"
      ? { displayName: body["displayName"] }
      : {}),
    ...(typeof body["password"] === "string"
      ? { password: body["password"] }
      : {}),
  };
  const outcome = await deps.service.createUser(request, ADMIN_API_ACTOR);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 201, { user: toUserView(outcome.value) });
}

/** `PATCH /__liveshare/admin/users/:id`. */
async function updateUser(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
  userId: string,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const body = parsed.body;
  // subjectId задаётся один раз при создании: смена ключа ACL молча лишила бы
  // пользователя доступа к его шарам, поэтому запрос отклоняется целиком.
  if ("subjectId" in body) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  const patch: { displayName?: string; disabled?: boolean } = {};
  if (typeof body["displayName"] === "string")
    patch.displayName = body["displayName"];
  if (typeof body["disabled"] === "boolean") patch.disabled = body["disabled"];
  const outcome = deps.service.updateUser(userId, patch, ADMIN_API_ACTOR);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { user: toUserView(outcome.value) });
}

/** `DELETE /__liveshare/admin/users/:id` (мягкое удаление). */
function deleteUser(
  res: ServerResponse,
  deps: AdminDeps,
  userId: string,
): void {
  const outcome = deps.service.deleteUser(userId, ADMIN_API_ACTOR);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { deleted: true });
}

/** `POST /__liveshare/admin/users/:id/restore`. */
function restoreUser(
  res: ServerResponse,
  deps: AdminDeps,
  userId: string,
): void {
  const outcome = deps.service.restoreUser(userId, ADMIN_API_ACTOR);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { user: toUserView(outcome.value) });
}

/** `POST /__liveshare/admin/users/:id/password`. */
async function resetPassword(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
  userId: string,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const password =
    typeof parsed.body["password"] === "string" ? parsed.body["password"] : "";
  const outcome = await deps.service.resetPassword(
    userId,
    password,
    ADMIN_API_ACTOR,
  );
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { updated: true });
}

/** `PUT /__liveshare/admin/users/:id/roles`. */
async function setRoles(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
  userId: string,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const outcome = deps.service.setRoles(
    userId,
    stringArray(parsed.body["roles"]),
    ADMIN_API_ACTOR,
  );
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { user: toUserView(outcome.value) });
}

/** `POST /__liveshare/admin/invites` (выпуск ссылки). */
async function createInvite(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const rawTtl = parsed.body["ttlMs"];
  // Нечисловой ttlMs не игнорируется: он превращается в NaN и отклоняется
  // проверкой диапазона в сервисе (`invalid-ttl`), а не тихо подменяется дефолтом.
  const ttlMs =
    rawTtl === undefined
      ? undefined
      : typeof rawTtl === "number"
        ? rawTtl
        : Number.NaN;
  const outcome = deps.service.issueInvite({
    ...(ttlMs === undefined ? {} : { ttlMs }),
    actorKey: ADMIN_API_ACTOR,
  });
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  // URL с токеном показывается один раз и в аудит не попадает.
  sendJson(res, 201, {
    inviteId: outcome.value.inviteId,
    url: outcome.value.url,
    expiresAt: outcome.value.expiresAt,
  });
}

/** `GET /__liveshare/admin/invites` (без токенов). */
function listInvites(res: ServerResponse, deps: AdminDeps): void {
  sendJson(res, 200, { invites: deps.service.listInvites() });
}

/** `DELETE /__liveshare/admin/invites/:inviteId`. */
function revokeInvite(
  res: ServerResponse,
  deps: AdminDeps,
  inviteId: string,
): void {
  const outcome = deps.service.revokeInvite(inviteId, ADMIN_API_ACTOR);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, { revoked: outcome.value.revoked });
}

/**
 * `PUT /__liveshare/admin/shares/:id/policy`.
 *
 * Аудит пишет сам сервис (`share.policy.changed`), поэтому здесь он
 * не дублируется.
 */
async function setSharePolicy(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
  shareId: string,
): Promise<void> {
  const parsed = await readJsonObject(req, deps);
  if (!parsed.ok) {
    sendJson(res, parsed.status, { error: "invalid-request" });
    return;
  }
  const policy =
    typeof parsed.body["policy"] === "string" ? parsed.body["policy"] : "";
  const outcome = deps.service.setSharePolicy(shareId, policy);
  if (!outcome.ok) {
    sendJson(res, statusForAdminError(outcome.error), { error: outcome.error });
    return;
  }
  sendJson(res, 200, {
    shareId: outcome.value.shareId,
    policy: outcome.value.policy,
  });
}

/**
 * Маршрутизировать админ-запрос.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - URL запроса.
 * @param deps - зависимости.
 * @returns true, если запрос обработан админ-контуром.
 */
export async function routeAdmin(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AdminDeps,
): Promise<boolean> {
  const path = url.pathname;
  if (path !== PREFIX && !path.startsWith(`${PREFIX}/`)) return false;

  // Контур выключен, пока не задан токен: наружу не выдаём даже факт его наличия.
  if (deps.token === "") {
    sendJson(res, 404, { error: "not-found" });
    return true;
  }
  // Граница контура: loopback проверяется и по сокету, и (при `trustProxy`) по
  // реальному клиенту из заголовков, иначе прокси на этой же машине открывал бы
  // админ-API кому угодно.
  if (deps.localhostOnly && !isLocalAdminRequest(req, deps.trustProxy)) {
    sendJson(res, 403, { error: "forbidden" });
    return true;
  }

  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();
  if (deps.limiter.isBlocked(ip, now)) {
    const retryAfter = Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000);
    res.setHeader("retry-after", String(retryAfter));
    sendJson(res, 429, { error: "too-many-requests" });
    return true;
  }
  if (!verifyAdminToken(extractAdminToken(req), deps.token)) {
    deps.limiter.recordFailure(ip, now);
    sendJson(res, 401, { error: "unauthorized" });
    return true;
  }
  deps.limiter.recordSuccess(ip);

  const method = req.method ?? "GET";
  const segments = path
    .slice(PREFIX.length)
    .split("/")
    .filter((segment) => segment !== "");

  if (segments.length === 1 && segments[0] === "health") {
    if (method !== "GET") return methodNotAllowed(res);
    sendJson(res, 200, { ok: true });
    return true;
  }

  if (segments.length === 1 && segments[0] === "audit") {
    if (method !== "GET") return methodNotAllowed(res);
    sendJson(res, 200, { events: deps.audit.listRecent(100) });
    return true;
  }

  if (segments.length === 1 && segments[0] === "users") {
    if (method === "GET") {
      // По умолчанию только активные; `?deleted=1` — мягко удалённые.
      listUsers(res, deps, url.searchParams.get("deleted") === "1");
      return true;
    }
    if (method === "POST") {
      await createUser(req, res, deps);
      return true;
    }
    return methodNotAllowed(res);
  }

  if (segments.length === 2 && segments[0] === "users") {
    const userId = decodeURIComponent(segments[1] ?? "");
    if (userId === "") return methodNotAllowed(res);
    if (method === "GET") {
      getUser(res, deps, userId);
      return true;
    }
    if (method === "PATCH") {
      await updateUser(req, res, deps, userId);
      return true;
    }
    if (method === "DELETE") {
      deleteUser(res, deps, userId);
      return true;
    }
    return methodNotAllowed(res);
  }

  if (segments.length === 3 && segments[0] === "users") {
    const userId = decodeURIComponent(segments[1] ?? "");
    const action = segments[2];
    if (action === "password" && method === "POST") {
      await resetPassword(req, res, deps, userId);
      return true;
    }
    if (action === "roles" && method === "PUT") {
      await setRoles(req, res, deps, userId);
      return true;
    }
    if (action === "restore" && method === "POST") {
      restoreUser(res, deps, userId);
      return true;
    }
    return methodNotAllowed(res);
  }

  if (segments.length === 1 && segments[0] === "invites") {
    if (method === "GET") {
      listInvites(res, deps);
      return true;
    }
    if (method === "POST") {
      await createInvite(req, res, deps);
      return true;
    }
    return methodNotAllowed(res);
  }

  if (segments.length === 2 && segments[0] === "invites") {
    const inviteId = decodeURIComponent(segments[1] ?? "");
    if (inviteId === "") return methodNotAllowed(res);
    if (method === "DELETE") {
      revokeInvite(res, deps, inviteId);
      return true;
    }
    return methodNotAllowed(res);
  }

  if (
    segments.length === 3 &&
    segments[0] === "shares" &&
    segments[2] === "policy"
  ) {
    const shareId = decodeURIComponent(segments[1] ?? "");
    if (shareId === "") return methodNotAllowed(res);
    if (method === "PUT") {
      await setSharePolicy(req, res, deps, shareId);
      return true;
    }
    return methodNotAllowed(res);
  }

  sendJson(res, 404, { error: "not-found" });
  return true;
}
