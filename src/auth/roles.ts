/**
 * Роли и capabilities: единый источник истины для проверок прав.
 *
 * Раньше роли были строковым объединением в users.ts и проверялись по месту
 * (`roles.includes('owner')`). Это плохо масштабируется: добавление роли требует
 * правок во всех обработчиках. Здесь роли объявлены один раз, а из них выводится
 * capability-матрица, которой пользуются login- и access-проверки.
 *
 * `banned` — терминальная роль: она подавляет все остальные capability, даже если
 * выдана вместе с `owner`.
 */

/** Полный список поддерживаемых ролей. */
export const USER_ROLES = [
  "owner",
  "viewer",
  "watch-only",
  "banned",
  "admin",
] as const;

/** Роль пользователя. */
export type UserRole = (typeof USER_ROLES)[number];

/**
 * Роли, которые не удаляются из модели, но помечены deprecated.
 *
 * `watch-only` как роль дублирует пер-шаровую политику (`shares.policy`),
 * которая и остаётся рабочим механизмом: веб-формы deprecated-роли не
 * предлагают, CLI при назначении печатает предупреждение, существующие носители
 * продолжают работать (`canInteract = false`).
 */
export const DEPRECATED_ROLES: readonly UserRole[] = ["watch-only"];

/**
 * Возможности, выведенные из набора ролей.
 *
 * Обработчики проверяют именно capabilities, а не роли напрямую: так добавление
 * новой роли сводится к правке одной функции.
 */
export interface RoleCapabilities {
  /** Может авторизовать DSH-хост и публиковать шары. */
  readonly canAuthorizeHost: boolean;
  /** Может читать шары. */
  readonly canView: boolean;
  /** Может отправлять write-действия внутри шара. */
  readonly canInteract: boolean;
  /**
   * Зарезервированный маркер роли `admin`.
   *
   * Админ-API эта capability **не открывает**: его единственный credential —
   * `RELAY_ADMIN_TOKEN`, и никакая роль в базе его не заменяет. Capability
   * осталась, чтобы матрица ролей была полной и чтобы отчёт/аудит показывали
   * «администраторов» релея.
   */
  readonly canAdmin: boolean;
  /** Заблокирован: аутентификация запрещена полностью. */
  readonly banned: boolean;
}

const ROLE_SET: ReadonlySet<string> = new Set(USER_ROLES);

/** Проверка, что строка — известная роль. */
export function isUserRole(value: string): value is UserRole {
  return ROLE_SET.has(value);
}

/** Нормализация строки в роль; неизвестное значение — undefined. */
export function parseUserRole(value: string): UserRole | undefined {
  return isUserRole(value) ? value : undefined;
}

/** Capabilities пользователя без ролей (неизвестный пользователь). */
export const NO_CAPABILITIES: RoleCapabilities = {
  canAuthorizeHost: false,
  canView: false,
  canInteract: false,
  canAdmin: false,
  banned: false,
};

/**
 * Вывести capabilities из набора ролей.
 * @param roles - роли пользователя.
 * @returns capability-матрица; `banned` подавляет все положительные права.
 */
export function capabilitiesOf(roles: readonly UserRole[]): RoleCapabilities {
  const has = (role: UserRole): boolean => roles.includes(role);
  const banned = has("banned");
  return {
    canAuthorizeHost: !banned && has("owner"),
    canView: !banned && (has("owner") || has("viewer") || has("watch-only")),
    canInteract: !banned && (has("owner") || has("viewer")),
    canAdmin: !banned && has("admin"),
    banned,
  };
}
