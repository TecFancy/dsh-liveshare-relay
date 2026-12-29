/**
 * Админ-сервис: операции над пользователями и приглашениями с защитой от
 * блокировки системы.
 *
 * Сервис не знает про HTTP и токен — это чистые операции над хранилищами.
 * Защита «последнего owner/admin» живёт здесь, чтобы её нельзя было обойти
 * ни через API, ни через CLI. Считаются не роли, а capabilities активных
 * аккаунтов: отключённый или забаненный носитель прав не даёт, поэтому
 * «последний» — это последний рабочий аккаунт, которым можно управлять.
 *
 * Аудит пишется здесь же: одно и то же действие из панели, JSON-API и CLI
 * должно давать одинаковую запись, различается только `actorKey` вызывающего
 * (панель — ключ админа `relay:default:<subjectId>`, JSON-API — `admin`,
 * CLI — `cli`).
 */

import { hashPassword } from "../auth/users.js";
import {
  capabilitiesOf,
  isUserRole,
  NO_CAPABILITIES,
  type RoleCapabilities,
  type UserRole,
} from "../auth/roles.js";
import type { SessionService } from "../auth/session.js";
import { randomToken, toIsoString } from "../shared/crypto.js";
import {
  hashToken,
  type AuditStore,
  type InviteRecord,
  type InviteStore,
  type ShareStore,
  type StoredUser,
  type UserStore,
} from "../store/index.js";
import { parseSharePolicy } from "../viewer/policy.js";
import { isValidIdentifier, isValidSubjectId } from "./identifiers.js";
import {
  inviteStatusOf,
  MAX_INVITE_TTL_MS,
  MIN_INVITE_TTL_MS,
  type InviteStatus,
} from "./invites.js";

/** Код ошибки админ-операции. */
export type AdminErrorCode =
  | "invalid-user-id"
  | "invalid-subject-id"
  | "invalid-password"
  | "invalid-role"
  | "invalid-ttl"
  | "user-exists"
  | "subject-exists"
  | "user-not-found"
  | "last-owner"
  | "last-admin"
  | "share-not-found"
  | "invalid-policy"
  | "invite-invalid"
  | "invite-not-found"
  | "public-url-not-configured";

/** Результат админ-операции. */
export type AdminOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: AdminErrorCode };

/** Зависимости сервиса. */
export interface AdminServiceDeps {
  readonly users: UserStore;
  readonly shares: ShareStore;
  readonly audit: AuditStore;
  readonly invites: InviteStore;
  /** Отзыв сессий при бане, снятии `admin`, сбросе пароля и удалении. */
  readonly sessions: SessionService;
  /** Публичный URL релея: из него собирается ссылка приглашения. */
  readonly publicUrl: string;
  /** TTL приглашения по умолчанию (`RELAY_INVITE_TTL_MS`). */
  readonly inviteTtlMs: number;
  readonly now: () => number;
}

/** Входные данные для создания пользователя. */
export interface CreateUserRequest {
  readonly userId: string;
  readonly subjectId?: string;
  readonly displayName?: string;
  readonly password?: string;
  readonly roles: readonly string[];
}

/** Входные данные для выпуска приглашения. */
export interface IssueInviteRequest {
  /** Свой TTL (мс); вне 1 ч…365 сут → `invalid-ttl`. */
  readonly ttlMs?: number;
  /** Кто выпустил (`actorKey` из аудита). */
  readonly actorKey?: string;
}

/** Выпущенное приглашение: токен и URL показываются один раз. */
export interface IssuedInvite {
  readonly inviteId: string;
  readonly token: string;
  readonly url: string;
  readonly expiresAt: number;
}

/** Приглашение для списка (токен и хеш не возвращаются). */
export interface InviteView {
  readonly inviteId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly status: InviteStatus;
  readonly usedAt?: number;
  readonly usedBy?: string;
  readonly revokedAt?: number;
}

/** Входные данные регистрации по приглашению (парольный путь). */
export interface RegisterFromInviteRequest {
  readonly login: string;
  readonly password: string;
  readonly roles: readonly string[];
  readonly displayName?: string;
}

/** Итог успешной регистрации по приглашению. */
export interface RegisterResult {
  readonly userId: string;
  readonly roles: readonly UserRole[];
}

/** Минимальная длина пароля при админ-установке. */
export const MIN_PASSWORD_LENGTH = 8;

/** Предел длины displayName: форма длиннее не пропускает, сервис обрезает. */
const MAX_DISPLAY_NAME_LENGTH = 120;

/** `actorKey` по умолчанию: JSON-API аутентифицируется токеном без личности. */
export const ADMIN_API_ACTOR = "admin";

/** Роли, которые пользователь может взять себе при регистрации. */
const REGISTRATION_ROLES: readonly UserRole[] = ["owner", "viewer"];

function ok<T>(value: T): AdminOutcome<T> {
  return { ok: true, value };
}

function err<T>(error: AdminErrorCode): AdminOutcome<T> {
  return { ok: false, error };
}

/**
 * Идентификационная строка пользователя релея: `relay:<tenantId>:<subjectId>`.
 *
 * В этом виде relay называет актора в ACL шаров и в аудите; панель передаёт его
 * как `actorKey` администратора.
 * @param user - пользователь (нужны `subjectId` и `tenantId`).
 * @returns ключ актора.
 */
export function relayActorKey(
  user: Pick<StoredUser, "subjectId" | "tenantId">,
): string {
  return `relay:${user.tenantId}:${user.subjectId}`;
}

/** Нормализовать и проверить набор ролей. */
function normalizeRoles(roles: readonly string[]): UserRole[] | undefined {
  const out: UserRole[] = [];
  for (const role of roles) {
    if (!isUserRole(role)) return undefined;
    if (!out.includes(role)) out.push(role);
  }
  return out.length === 0 ? undefined : out;
}

/**
 * Набор ролей для регистрации по приглашению: только `owner`/`viewer`,
 * минимум одна; порядок канонический (`owner`, затем `viewer`).
 */
function normalizeRegistrationRoles(
  roles: readonly string[],
): UserRole[] | undefined {
  for (const role of roles) {
    if (role !== "owner" && role !== "viewer") return undefined;
  }
  const out = REGISTRATION_ROLES.filter((role) => roles.includes(role));
  return out.length === 0 ? undefined : out;
}

/**
 * Конфликт уникальности `users` (логин или `subject_id` занят параллельной
 * регистрацией) — в отличие от прочих сбоев БД это не ошибка, а `user-exists`.
 */
function isUniqueUserConflict(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return error.message.includes("UNIQUE constraint failed: users.");
}

/** Админ-сервис. */
export class AdminService {
  constructor(private readonly deps: AdminServiceDeps) {}

  /** Активные пользователи. */
  listUsers(): StoredUser[] {
    return this.deps.users.list();
  }

  /** Мягко удалённые пользователи (вкладка Deleted в панели). */
  listDeletedUsers(): StoredUser[] {
    return this.deps.users.listDeleted();
  }

  /** Один пользователь, в том числе мягко удалённый (карточка в панели). */
  getUser(userId: string): AdminOutcome<StoredUser> {
    const user = this.deps.users.find(userId);
    return user === undefined ? err("user-not-found") : ok(user);
  }

  /** Создать пользователя. */
  async createUser(
    input: CreateUserRequest,
    actorKey: string = ADMIN_API_ACTOR,
  ): Promise<AdminOutcome<StoredUser>> {
    const userId = input.userId.trim();
    if (!isValidIdentifier(userId)) return err("invalid-user-id");
    const subjectId = (input.subjectId ?? userId).trim();
    if (!isValidSubjectId(subjectId)) return err("invalid-subject-id");
    const roles = normalizeRoles(input.roles);
    if (roles === undefined) return err("invalid-role");
    // Логин и subjectId заняты по всей таблице, включая мягко удалённых:
    // «освободить» идентификатор удалением нельзя.
    if (this.deps.users.find(userId) !== undefined) return err("user-exists");
    if (this.deps.users.findBySubjectId(subjectId) !== undefined) {
      return err("subject-exists");
    }

    let passwordHash: string | undefined;
    if (input.password !== undefined && input.password !== "") {
      if (input.password.length < MIN_PASSWORD_LENGTH)
        return err("invalid-password");
      passwordHash = await hashPassword(input.password);
    }

    this.deps.users.create({
      userId,
      subjectId,
      displayName: input.displayName ?? userId,
      passwordHash,
      roles,
      now: this.deps.now(),
    });
    this.recordAudit("admin.user.create", `user=${userId}`, actorKey);
    const created = this.deps.users.get(userId);
    return created === undefined ? err("user-not-found") : ok(created);
  }

  /** Обновить профиль (displayName, disabled). */
  updateUser(
    userId: string,
    patch: { displayName?: string; disabled?: boolean },
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<StoredUser> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    // Отключение последнего активного owner заблокировало бы авторизацию хостов.
    if (patch.disabled === true) {
      const guard = this.capabilityGuard(userId, user.roles, true);
      if (guard !== undefined) return err(guard);
    }
    const applied: { displayName?: string; disabled?: boolean } = {};
    if (patch.displayName !== undefined)
      applied.displayName = patch.displayName;
    if (patch.disabled !== undefined) applied.disabled = patch.disabled;
    // Отключение само гасит веб-сессии пользователя в той же транзакции
    // (`UserStore.updateProfile`), поэтому отдельный отзыв здесь не нужен.
    if (!this.deps.users.updateProfile(userId, applied, this.deps.now())) {
      return err("user-not-found");
    }
    this.recordAudit("admin.user.update", `user=${userId}`, actorKey);
    const updated = this.deps.users.get(userId);
    return updated === undefined ? err("user-not-found") : ok(updated);
  }

  /** Мягко удалить пользователя (строка и роли сохраняются). */
  deleteUser(
    userId: string,
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<{ readonly userId: string }> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    const guard = this.capabilityGuard(userId, [], false);
    if (guard !== undefined) return err(guard);
    // Сессии уходят в той же транзакции (`UserStore.softDelete`).
    if (!this.deps.users.softDelete(userId, this.deps.now())) {
      return err("user-not-found");
    }
    this.recordAudit("admin.user.delete", `user=${userId}`, actorKey);
    return ok({ userId });
  }

  /**
   * Восстановить мягко удалённого пользователя.
   *
   * Идемпотентно: активный аккаунт возвращается как есть, без записи в аудит.
   * Пароль и роли сохраняются, сессий после восстановления нет — нужен вход.
   */
  restoreUser(
    userId: string,
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<StoredUser> {
    const user = this.deps.users.find(userId);
    if (user === undefined) return err("user-not-found");
    if (user.deletedAt === undefined) return ok(user);
    if (!this.deps.users.restore(userId, this.deps.now())) {
      return err("user-not-found");
    }
    this.recordAudit("admin.user.restore", `user=${userId}`, actorKey);
    const restored = this.deps.users.get(userId);
    return restored === undefined ? err("user-not-found") : ok(restored);
  }

  /**
   * Жёстко удалить пользователя (необратимо; роли уходят каскадом).
   *
   * Штатный путь удаления — мягкое удаление ({@link AdminService.deleteUser});
   * `purge` нужен только для CLI-команды `user purge` и в веб-панели не
   * выставляется. Guard «последней возможности» действует и здесь: жёсткое
   * удаление последнего активного owner/admin необратимо, в отличие от мягкого.
   * Уже мягко удалённый аккаунт прав не имеет (`capabilitiesOf` →
   * `NO_CAPABILITIES`), поэтому guard пропускает его автоматически.
   * @param userId - id пользователя.
   * @param actorKey - кто удалил.
   * @returns id удалённого пользователя.
   */
  purgeUser(
    userId: string,
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<{ readonly userId: string }> {
    if (this.deps.users.find(userId) === undefined) {
      return err("user-not-found");
    }
    const guard = this.capabilityGuard(userId, [], false);
    if (guard !== undefined) return err(guard);
    // Сессии уходят в той же транзакции (`UserStore.purge`).
    if (!this.deps.users.purge(userId)) return err("user-not-found");
    this.recordAudit("admin.user.purge", `user=${userId}`, actorKey);
    return ok({ userId });
  }

  /** Сбросить пароль. */
  async resetPassword(
    userId: string,
    password: string,
    actorKey: string = ADMIN_API_ACTOR,
  ): Promise<AdminOutcome<{ readonly userId: string }>> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    if (password.length < MIN_PASSWORD_LENGTH) return err("invalid-password");
    // Хеш пишется по существующей строке: если пользователя успели удалить,
    // UPDATE меняет 0 строк — возвращаем честный user-not-found, а не ok.
    if (
      !this.deps.users.setPasswordHash(
        userId,
        await hashPassword(password),
        this.deps.now(),
      )
    ) {
      return err("user-not-found");
    }
    // Старые cookie не должны переживать смену пароля.
    this.deps.sessions.revokeUser(userId);
    this.recordAudit("admin.user.reset-password", `user=${userId}`, actorKey);
    return ok({ userId });
  }

  /** Заменить набор ролей. */
  setRoles(
    userId: string,
    rolesInput: readonly string[],
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<StoredUser> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    const roles = normalizeRoles(rolesInput);
    if (roles === undefined) return err("invalid-role");
    const guard = this.capabilityGuard(userId, roles, false);
    if (guard !== undefined) return err(guard);
    if (!this.deps.users.setRoles(userId, roles, this.deps.now())) {
      return err("user-not-found");
    }
    // Бан и снятие роли `admin` закрывают доступ и на следующем запросе
    // (`capabilitiesOf`), но старые сессии должны умереть сразу — как при disable.
    if (
      roles.includes("banned") ||
      (user.roles.includes("admin") && !roles.includes("admin"))
    ) {
      this.deps.sessions.revokeUser(userId);
    }
    this.recordAudit("admin.user.set-roles", `user=${userId}`, actorKey);
    const updated = this.deps.users.get(userId);
    return updated === undefined ? err("user-not-found") : ok(updated);
  }

  /**
   * Выпустить приглашение на регистрацию.
   *
   * Логин, пароль и роли админ не задаёт — приглашение лишь разрешает создать
   * аккаунт (§3.1). Токен и URL возвращаются один раз: в БД хранится только
   * SHA-256 токена, в аудит он не пишется.
   * @param input - TTL и `actorKey` выпустившего.
   * @returns id, токен, ссылка и срок действия.
   */
  issueInvite(input: IssueInviteRequest = {}): AdminOutcome<IssuedInvite> {
    const actorKey = input.actorKey ?? ADMIN_API_ACTOR;
    const ttlMs = input.ttlMs ?? this.deps.inviteTtlMs;
    if (
      !Number.isSafeInteger(ttlMs) ||
      ttlMs < MIN_INVITE_TTL_MS ||
      ttlMs > MAX_INVITE_TTL_MS
    ) {
      return err("invalid-ttl");
    }
    // Без публичного URL абсолютной ссылки не собрать, а относительную
    // получателю не отдать — приглашение не выпускается вовсе.
    if (this.deps.publicUrl === "") return err("public-url-not-configured");
    const now = this.deps.now();
    const inviteId = randomToken(8);
    const token = randomToken(32);
    const expiresAt = now + ttlMs;
    this.deps.invites.create({
      inviteId,
      tokenHash: hashToken(token),
      createdBy: actorKey,
      createdAt: now,
      expiresAt,
    });
    this.recordAudit(
      "admin.invite.create",
      `invite=${inviteId} expiresAt=${toIsoString(expiresAt)}`,
      actorKey,
    );
    return ok({
      inviteId,
      token,
      url: `${this.deps.publicUrl}/__liveshare/register?token=${token}`,
      expiresAt,
    });
  }

  /** Все приглашения со статусом; токены и хеши не возвращаются. */
  listInvites(): InviteView[] {
    const now = this.deps.now();
    return this.deps.invites.list().map((invite) => ({
      inviteId: invite.inviteId,
      createdAt: invite.createdAt,
      expiresAt: invite.expiresAt,
      status: inviteStatusOf(invite, now),
      ...(invite.usedAt === undefined ? {} : { usedAt: invite.usedAt }),
      ...(invite.usedBy === undefined ? {} : { usedBy: invite.usedBy }),
      ...(invite.revokedAt === undefined
        ? {}
        : { revokedAt: invite.revokedAt }),
    }));
  }

  /**
   * Отозвать приглашение.
   *
   * `revoked: false` — приглашение уже терминальное (`used`/`revoked`/`expired`):
   * история остаётся фактом, ошибкой это не считается.
   * @param inviteId - id приглашения.
   * @param actorKey - кто отозвал.
   * @returns был ли отзыв применён.
   */
  revokeInvite(
    inviteId: string,
    actorKey: string = ADMIN_API_ACTOR,
  ): AdminOutcome<{ readonly revoked: boolean }> {
    const invite = this.deps.invites.getById(inviteId);
    if (invite === undefined) return err("invite-not-found");
    const revoked = this.deps.invites.revoke(inviteId, this.deps.now());
    if (revoked) {
      this.recordAudit("admin.invite.revoke", `invite=${inviteId}`, actorKey);
    }
    return ok({ revoked });
  }

  /**
   * Проверить ссылку приглашения, не расходуя его.
   *
   * Тот же шаг 2 §3.2, что и в `registerFromInvite`, но только чтение: странице
   * регистрации нужно отличить живую ссылку от заглушки (§4.1) до того, как
   * пользователь заполнит форму.
   * @param token - токен из ссылки приглашения.
   * @returns id и срок действия, либо `invite-invalid` для любого несоответствия
   *   (нет токена, мусор, истёк, использован, отозван — без деталей).
   */
  checkInvite(
    token: string,
  ): AdminOutcome<{ readonly inviteId: string; readonly expiresAt: number }> {
    const invite = this.pendingInvite(token);
    if (invite === undefined) return err("invite-invalid");
    return ok({ inviteId: invite.inviteId, expiresAt: invite.expiresAt });
  }

  /**
   * Найти приглашение по токену ссылки, если оно ещё действительно.
   *
   * Единая проверка для `checkInvite` и `registerFromInvite`: токен не пуст,
   * запись есть, приглашение не использовано, не отозвано и не истекло.
   * @param token - токен из ссылки.
   * @returns запись приглашения или undefined.
   */
  private pendingInvite(token: string): InviteRecord | undefined {
    if (token === "") return undefined;
    const invite = this.deps.invites.getByTokenHash(hashToken(token));
    if (
      invite === undefined ||
      invite.usedAt !== undefined ||
      invite.revokedAt !== undefined ||
      invite.expiresAt <= this.deps.now()
    ) {
      return undefined;
    }
    return invite;
  }

  /**
   * Зарегистрировать аккаунт по приглашению.
   *
   * Порядок проверок (§3.2): токен → логин → роли → пароль → занятость логина.
   * Любая ошибка оставляет приглашение `pending` — пользователь исправляет форму
   * и отправляет снова. Аккаунт создаётся в транзакции `invites.consume`, поэтому
   * гонка двух регистраций с одним токеном даёт ровно одного победителя.
   * @param token - токен из ссылки приглашения.
   * @param input - логин, пароль, роли и отображаемое имя.
   * @param actorKey - кто выполнил (по умолчанию — ключ самого пользователя).
   * @returns созданный аккаунт и его роли.
   */
  async registerFromInvite(
    token: string,
    input: RegisterFromInviteRequest,
    actorKey?: string,
  ): Promise<AdminOutcome<RegisterResult>> {
    const tokenHash = hashToken(token);
    const now = this.deps.now();
    if (this.pendingInvite(token) === undefined) return err("invite-invalid");
    const login = input.login.trim();
    if (!isValidIdentifier(login)) return err("invalid-user-id");
    const roles = normalizeRegistrationRoles(input.roles);
    if (roles === undefined) return err("invalid-role");
    if (input.password.length < MIN_PASSWORD_LENGTH) {
      return err("invalid-password");
    }
    // Занятость проверяется по всей таблице, включая мягко удалённых.
    if (this.deps.users.find(login) !== undefined) return err("user-exists");
    const trimmedName = (input.displayName ?? "").trim();
    const displayName = (trimmedName === "" ? login : trimmedName).slice(
      0,
      MAX_DISPLAY_NAME_LENGTH,
    );
    // scrypt считается до транзакции: она синхронная и не должна ждать.
    const passwordHash = await hashPassword(input.password);

    let conflict: AdminErrorCode | undefined;
    let unexpected: unknown;
    const created = this.deps.invites.consume(tokenHash, now, () => {
      // Повторная проверка внутри транзакции: логин мог занять параллельный запрос.
      if (this.deps.users.find(login) !== undefined) {
        conflict = "user-exists";
        throw new Error("registration-conflict");
      }
      try {
        this.deps.users.create({
          userId: login,
          subjectId: login,
          displayName,
          passwordHash,
          roles,
          now,
        });
      } catch (error) {
        if (isUniqueUserConflict(error)) {
          conflict = "user-exists";
          throw error;
        }
        unexpected = error;
        throw error;
      }
      return login;
    });
    if (unexpected !== undefined) throw unexpected;
    if (created === undefined) return err(conflict ?? "invite-invalid");

    const user = this.deps.users.get(login);
    this.recordAudit(
      "user.register.completed",
      `user=${login} roles=${roles.join(",")} method=password`,
      actorKey ?? (user === undefined ? login : relayActorKey(user)),
    );
    return ok({ userId: login, roles });
  }

  /**
   * Сменить политику шара (админ-fallback, когда owner политику не передал).
   *
   * Валидация значения и запись в аудит живут здесь, чтобы CLI и админ-API
   * вели себя одинаково.
   * @param shareId - id шара.
   * @param policyInput - `interactive` или `watch-only`.
   * @returns Результат операции.
   */
  setSharePolicy(
    shareId: string,
    policyInput: string,
  ): AdminOutcome<{ readonly shareId: string; readonly policy: string }> {
    const policy = parseSharePolicy(policyInput);
    if (policy === undefined) return err("invalid-policy");
    const share = this.deps.shares.get(shareId);
    if (share === undefined) return err("share-not-found");
    this.deps.shares.setPolicy(shareId, policy);
    this.deps.audit.record({
      at: this.deps.now(),
      event: "share.policy.changed",
      shareId,
      ownerId: share.ownerId,
      actorKey: "admin",
      outcome: "ok",
      detail: `policy=${policy}`,
    });
    return ok({ shareId, policy });
  }

  /**
   * Прочитать политику шара (паритет с owner-эндпоинтом для CLI).
   *
   * Операция только читает, поэтому аудит не пишется. Возвращает `share-not-found`
   * для неизвестного шара — та же семантика, что и у `setSharePolicy`.
   * @param shareId - id шара.
   * @returns Политика шара и версия ACL.
   */
  getSharePolicy(shareId: string): AdminOutcome<{
    readonly shareId: string;
    readonly policy: string;
    readonly accessVersion: number;
  }> {
    const share = this.deps.shares.get(shareId);
    if (share === undefined) return err("share-not-found");
    return ok({
      shareId,
      policy: share.policy,
      accessVersion: share.accessVersion,
    });
  }

  /**
   * Записать действие администратора в аудит.
   *
   * Живёт в сервисе, а не в HTTP-слое: иначе одно и то же действие из панели,
   * JSON-API и CLI давало бы разный аудит (или не давало бы вовсе).
   * @param event - имя события.
   * @param detail - детали (без паролей и токенов).
   * @param actorKey - ключ актора: `relay:default:<subjectId>`, `admin` или `cli`.
   */
  private recordAudit(event: string, detail: string, actorKey: string): void {
    this.deps.audit.record({
      at: this.deps.now(),
      event,
      actorKey,
      outcome: "ok",
      detail,
    });
  }

  /**
   * Проверить, не снимаем ли мы последнюю критичную возможность аккаунта.
   *
   * Сравниваются capability до и после операции (`canAuthorizeHost` — «может
   * публиковать шары», `canAdmin` — «администратор»), а носители считаются среди
   * **активных** аккаунтов. Так отключение, бан, удаление и снятие роли ловятся
   * одним правилом: забаненный или disabled аккаунт прав не даёт, поэтому
   * операция, оставляющая релей без единственного рабочего администратора или
   * без единственного, кто может авторизовать хост, отклоняется.
   * @param userId - id изменяемого пользователя.
   * @param nextRoles - будущий набор ролей.
   * @param nextDisabled - будет ли аккаунт отключён после операции.
   * @returns код ошибки или undefined, если операция допустима.
   */
  private capabilityGuard(
    userId: string,
    nextRoles: readonly UserRole[],
    nextDisabled: boolean,
  ): AdminErrorCode | undefined {
    const before: RoleCapabilities = this.deps.users.capabilitiesOf(userId);
    const after: RoleCapabilities = nextDisabled
      ? { ...NO_CAPABILITIES, banned: true }
      : capabilitiesOf(nextRoles);
    const lost = (capability: "canAuthorizeHost" | "canAdmin"): boolean =>
      before[capability] && !after[capability];
    if (
      lost("canAuthorizeHost") &&
      this.deps.users.countActiveWithCapability("canAuthorizeHost") <= 1
    ) {
      return "last-owner";
    }
    if (
      lost("canAdmin") &&
      this.deps.users.countActiveWithCapability("canAdmin") <= 1
    ) {
      return "last-admin";
    }
    return undefined;
  }
}
