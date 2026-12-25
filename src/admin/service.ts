/**
 * Админ-сервис: операции над пользователями с защитой от блокировки системы.
 *
 * Сервис не знает про HTTP и токен — это чистые операции над `UserStore`.
 * Защита «последнего owner/admin» живёт здесь, чтобы её нельзя было обойти
 * ни через API, ни через CLI.
 */

import { hashPassword } from "../auth/users.js";
import { isUserRole, type UserRole } from "../auth/roles.js";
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
    if (this.deps.users.get(userId) !== undefined) return err("user-exists");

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
    // Отключение последнего owner заблокировало бы авторизацию хостов.
    if (
      patch.disabled === true &&
      user.roles.includes("owner") &&
      this.deps.users.countWithRole("owner") <= 1
    ) {
      return err("last-owner");
    }
    const applied: { displayName?: string; disabled?: boolean } = {};
    if (patch.displayName !== undefined)
      applied.displayName = patch.displayName;
    if (patch.disabled !== undefined) applied.disabled = patch.disabled;
    this.deps.users.updateProfile(userId, applied, this.deps.now());
    const updated = this.deps.users.get(userId);
    return updated === undefined ? err("user-not-found") : ok(updated);
  }

  /** Удалить пользователя. */
  deleteUser(userId: string): AdminOutcome<{ readonly userId: string }> {
    const user = this.deps.users.get(userId);
    if (user === undefined) return err("user-not-found");
    const guard = this.guardRoleRemoval(user, []);
    if (guard !== undefined) return err(guard);
    this.deps.users.delete(userId);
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
    this.deps.users.setPasswordHash(
      userId,
      await hashPassword(password),
      this.deps.now(),
    );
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
    const guard = this.guardRoleRemoval(user, roles);
    if (guard !== undefined) return err(guard);
    this.deps.users.setRoles(userId, roles, this.deps.now());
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
   * Проверить, не снимаем ли мы последнюю критичную роль.
   * @param user - текущее состояние пользователя.
   * @param nextRoles - будущий набор ролей.
   * @returns код ошибки или undefined, если операция допустима.
   */
  private guardRoleRemoval(
    user: StoredUser,
    nextRoles: readonly UserRole[],
  ): AdminErrorCode | undefined {
    const loses = (role: UserRole): boolean =>
      user.roles.includes(role) && !nextRoles.includes(role);
    if (loses("owner") && this.deps.users.countWithRole("owner") <= 1)
      return "last-owner";
    if (loses("admin") && this.deps.users.countWithRole("admin") <= 1)
      return "last-admin";
    return undefined;
  }
}
