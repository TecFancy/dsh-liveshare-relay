/**
 * Админ-сервис: операции над пользователями с защитой от блокировки системы.
 *
 * Сервис не знает про HTTP и токен — это чистые операции над `UserStore`.
 * Защита «последнего owner/admin» живёт здесь, чтобы её нельзя было обойти
 * ни через API, ни через CLI. Считаются не роли, а capabilities активных
 * аккаунтов: отключённый или забаненный носитель прав не даёт, поэтому
 * «последний» — это последний рабочий аккаунт, которым можно управлять.
 */

import { hashPassword } from "../auth/users.js";
import {
  capabilitiesOf,
  isUserRole,
  NO_CAPABILITIES,
  type RoleCapabilities,
  type UserRole,
} from "../auth/roles.js";
import type {
  AuditStore,
  ShareStore,
  StoredUser,
  UserStore,
} from "../store/index.js";
import { parseSharePolicy } from "../viewer/policy.js";

/** Код ошибки админ-операции. */
export type AdminErrorCode =
  | "invalid-user-id"
  | "invalid-password"
  | "invalid-role"
  | "user-exists"
  | "user-not-found"
  | "last-owner"
  | "last-admin"
  | "share-not-found"
  | "invalid-policy";

/** Результат админ-операции. */
export type AdminOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: AdminErrorCode };

/** Зависимости сервиса. */
export interface AdminServiceDeps {
  readonly users: UserStore;
  readonly shares: ShareStore;
  readonly audit: AuditStore;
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

/** Минимальная длина пароля при админ-установке. */
export const MIN_PASSWORD_LENGTH = 8;

/** Допустимый id пользователя. */
const USER_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/u;

function ok<T>(value: T): AdminOutcome<T> {
  return { ok: true, value };
}

function err<T>(error: AdminErrorCode): AdminOutcome<T> {
  return { ok: false, error };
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

/** Админ-сервис. */
export class AdminService {
  constructor(private readonly deps: AdminServiceDeps) {}

  /** Все пользователи. */
  listUsers(): StoredUser[] {
    return this.deps.users.list();
  }

  /** Один пользователь. */
  getUser(userId: string): AdminOutcome<StoredUser> {
    const user = this.deps.users.get(userId);
    return user === undefined ? err("user-not-found") : ok(user);
  }

  /** Создать пользователя. */
  async createUser(
    input: CreateUserRequest,
  ): Promise<AdminOutcome<StoredUser>> {
    const userId = input.userId.trim();
    if (!USER_ID_PATTERN.test(userId)) return err("invalid-user-id");
    const roles = normalizeRoles(input.roles);
    if (roles === undefined) return err("invalid-role");
    if (this.deps.users.find(userId) !== undefined) return err("user-exists");

    let passwordHash: string | undefined;
    if (input.password !== undefined && input.password !== "") {
      if (input.password.length < MIN_PASSWORD_LENGTH)
        return err("invalid-password");
      passwordHash = await hashPassword(input.password);
    }

    this.deps.users.create({
      userId,
      subjectId: input.subjectId ?? userId,
      displayName: input.displayName ?? userId,
      passwordHash,
      roles,
      now: this.deps.now(),
    });
    const created = this.deps.users.get(userId);
    return created === undefined ? err("user-not-found") : ok(created);
  }

  /** Обновить профиль (displayName, disabled). */
  updateUser(
    userId: string,
    patch: { displayName?: string; disabled?: boolean },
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
    if (!this.deps.users.updateProfile(userId, applied, this.deps.now())) {
      return err("user-not-found");
    }
    const updated = this.deps.users.get(userId);
    return updated === undefined ? err("user-not-found") : ok(updated);
  }

  /** Мягко удалить пользователя. */
  deleteUser(userId: string): AdminOutcome<{ readonly userId: string }> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    const guard = this.capabilityGuard(userId, [], false);
    if (guard !== undefined) return err(guard);
    this.deps.users.softDelete(userId, this.deps.now());
    return ok({ userId });
  }

  /** Сбросить пароль. */
  async resetPassword(
    userId: string,
    password: string,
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
    return ok({ userId });
  }

  /** Заменить набор ролей. */
  setRoles(
    userId: string,
    rolesInput: readonly string[],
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
    const updated = this.deps.users.get(userId);
    return updated === undefined ? err("user-not-found") : ok(updated);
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
