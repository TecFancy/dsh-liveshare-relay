/**
 * 用户目录：读取 users.yaml，校验密码。
 *
 * 复用 auth-gate 的 users.yaml 格式和 scrypt 参数，但**不共享运行时文件**——
 * relay 有自己的用户库，因为它的授权模型（owner/viewer 角色）和 auth-gate
 * 的「过门即全权限」不同。
 */

import { readFileSync } from "node:fs";
import {
  scrypt,
  timingSafeEqual,
  randomBytes,
  type ScryptOptions,
} from "node:crypto";
import { isUserRole, type RoleCapabilities, type UserRole } from "./roles.js";
import type { StoredUser, UserStore } from "../store/index.js";

// Реэкспорт для совместимости с существующими импортёрами (`UserRole`).
export type { RoleCapabilities, UserRole } from "./roles.js";

/**
 * scrypt 的 Promise 包装。
 *
 * 不用 `promisify(scrypt)`：它的类型签名只接受三个参数，丢掉 options，
 * 导致 N/r/p 参数无法传入。这里显式包装。
 */
function scryptAsync(
  password: string,
  salt: Buffer,
  keylen: number,
  options: ScryptOptions,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keylen, options, (error, derived) => {
      if (error !== null) reject(error);
      else resolve(derived);
    });
  });
}

/** scrypt 参数，与 auth-gate 保持一致。 */
const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

/** 用户目录里的一个用户 (YAML-форма). */
export interface UserRecord {
  readonly userId: string;
  readonly subjectId: string;
  readonly displayName: string;
  readonly roles: readonly UserRole[];
  /** scrypt 哈希，格式 `scrypt$<salt-base64url>$<hash-base64url>`。 */
  readonly passwordHash: string;
  /** Отключённый аккаунт не имеет прав; `undefined`/`false` — активен. */
  readonly disabled?: boolean;
}

/** Простая строка, которую можно писать в YAML без кавычек. */
const PLAIN_YAML_SCALAR = /^[A-Za-z0-9._@/+$-]+$/u;

/**
 * Записать скаляр в YAML: простое значение — как есть, остальное — JSON-строкой.
 *
 * Иначе `displayName: Иван Петров` или пароль с `#` ломают разбор (наш парсер
 * читает значение до конца строки без кавычек и без снятия комментариев), и
 * экспорт перестаёт round-trip'иться. JSON-строка — валидный YAML-скаляр и
 * разворачивается тем же `unquoteYamlScalar`.
 * @param value - значение.
 * @returns YAML-скаляр.
 */
function quoteYamlScalar(value: string): string {
  return PLAIN_YAML_SCALAR.test(value) ? value : JSON.stringify(value);
}

/**
 * Прочитать скаляр: JSON-строка разворачивается, простое значение — как есть.
 * @param value - сырое значение из строки `key: value`.
 * @returns значение.
 */
function unquoteYamlScalar(value: string): string {
  if (!value.startsWith("\"")) return value;
  try {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed === "string") return parsed;
  } catch {
    // Не JSON (например, значение просто начинается с кавычки) — как есть.
  }
  return value;
}

/**
 * Разобрать YAML-булево.
 * @param value - сырое значение.
 * @param key - имя поля (для сообщения об ошибке).
 * @returns булево значение.
 * @throws {UsersFileError} значение не `true`/`false`.
 */
function parseYamlBool(value: string, key: string): boolean {
  if (value === "true") return true;
  if (value === "false") return false;
  throw new UsersFileError(`${key} must be true or false, got: ${value}`);
}

/** 用户目录加载失败。 */
export class UsersFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsersFileError";
  }
}

/**
 * 解析一行 `key: value` 的极简 YAML 子集。
 *
 * 不引入 YAML 库是刻意的：users.yaml 的结构是固定的，一个完整 YAML 解析器
 * 会带来不必要的攻击面（锚点展开、别名循环等）。这里只支持需要的子集，
 * 遇到不认识的语法直接报错而不是猜。
 */
function parseUsersYaml(text: string): UserRecord[] {
  const users: UserRecord[] = [];
  // 解析中的可变形状：UserRecord 的字段是 readonly，这里用独立的可变类型累积。
  interface Draft {
    userId?: string;
    subjectId?: string;
    displayName?: string;
    passwordHash?: string;
    roles?: string[];
    disabled?: boolean;
  }
  let current: Draft = {};
  let inUsers = false;
  let inRoles = false;

  const flush = (): void => {
    if (current.userId === undefined) return;
    if (current.passwordHash === undefined) {
      throw new UsersFileError(`user ${current.userId} has no password hash`);
    }
    const roles = (current.roles ?? []).filter(isUserRole);
    if (roles.length === 0) {
      throw new UsersFileError(
        `user ${current.userId} has no valid role (${USER_ROLES_HINT})`,
      );
    }
    const record: UserRecord = {
      userId: current.userId,
      subjectId: current.subjectId ?? current.userId,
      displayName: current.displayName ?? current.userId,
      roles,
      passwordHash: current.passwordHash,
    };
    users.push(
      current.disabled === true ? { ...record, disabled: true } : record,
    );
    current = {};
  };

  for (const rawLine of text.split("\n")) {
    const line = rawLine.replace(/\r$/u, "");
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    const trimmed = line.trim();

    if (indent === 0) {
      inRoles = false;
      if (trimmed === "users:") {
        inUsers = true;
        continue;
      }
      throw new UsersFileError(`unexpected top-level key: ${trimmed}`);
    }
    if (!inUsers) continue;

    // 用户 id 行：两个空格缩进 + `id:`
    if (indent === 2 && trimmed.endsWith(":")) {
      flush();
      current = { userId: unquoteYamlScalar(trimmed.slice(0, -1)) };
      continue;
    }
    // 用户属性：四个空格缩进
    if (indent === 4) {
      const colon = trimmed.indexOf(":");
      if (colon === -1) throw new UsersFileError(`malformed line: ${trimmed}`);
      const key = trimmed.slice(0, colon).trim();
      const value = trimmed.slice(colon + 1).trim();
      if (key === "roles") {
        inRoles = true;
        current.roles = [];
        continue;
      }
      inRoles = false;
      if (key === "subjectId") current.subjectId = unquoteYamlScalar(value);
      else if (key === "displayName")
        current.displayName = unquoteYamlScalar(value);
      else if (key === "password")
        current.passwordHash = unquoteYamlScalar(value);
      else if (key === "disabled")
        current.disabled = parseYamlBool(value, "disabled");
      else throw new UsersFileError(`unknown user field: ${key}`);
      continue;
    }
    // 角色列表项：六个空格缩进 + `- owner`
    if (indent === 6 && inRoles && trimmed.startsWith("- ")) {
      current.roles?.push(trimmed.slice(2).trim());
      continue;
    }
    throw new UsersFileError(`unexpected indentation at: ${trimmed}`);
  }
  flush();
  return users;
}

/**
 * 加载用户目录。
 * @param path - users.yaml 路径。
 * @returns 用户列表。
 * @throws {UsersFileError} 文件不可读或格式非法。
 */
export function loadUsers(path: string): UserRecord[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new UsersFileError(
      `cannot read users file ${path}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const users = parseUsersYaml(text);
  if (users.length === 0) {
    throw new UsersFileError(`users file ${path} defines no users`);
  }
  const ids = new Set<string>();
  for (const user of users) {
    if (ids.has(user.userId))
      throw new UsersFileError(`duplicate user id: ${user.userId}`);
    ids.add(user.userId);
  }
  return users;
}

/**
 * Сериализовать пользователей обратно в users.yaml.
 *
 * Минимальный сериализатор без YAML-библиотеки; значения-скаляры квотируются
 * JSON-строкой, если не являются простыми (см. `quoteYamlScalar`), поэтому
 * экспорт → импорт возвращает те же значения.
 * @param users - записи пользователей.
 * @returns текст users.yaml.
 * @throws {UsersFileError} id пользователя содержит перевод строки.
 */
export function exportUsersYaml(users: readonly UserRecord[]): string {
  const lines: string[] = ["users:"];
  for (const user of users) {
    if (/[\r\n]/u.test(user.userId)) {
      throw new UsersFileError(
        `user id contains a newline: ${JSON.stringify(user.userId)}`,
      );
    }
    lines.push(`  ${quoteYamlScalar(user.userId)}:`);
    lines.push(`    subjectId: ${quoteYamlScalar(user.subjectId)}`);
    lines.push(`    displayName: ${quoteYamlScalar(user.displayName)}`);
    lines.push(`    password: ${quoteYamlScalar(user.passwordHash)}`);
    if (user.disabled === true) lines.push("    disabled: true");
    lines.push("    roles:");
    for (const role of user.roles) lines.push(`      - ${role}`);
  }
  return `${lines.join("\n")}\n`;
}

/**
 * 生成一个 scrypt 密码哈希。
 * @param password - 明文密码。
 * @returns `scrypt$<salt>$<hash>` 格式的字符串。
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = (await scryptAsync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  })) as Buffer;
  return `scrypt$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

/**
 * 未知用户时用来「陪跑」一次 scrypt 的哈希。
 *
 * 登录失败分支如果对未知用户直接返回，响应时间会比重算一次 scrypt 的「密码错误」
 * 快一个数量级，攻击者据此可以枚举用户名。两边都跑一次 scrypt 就没有这个差值。
 * 值由 `hashPassword('dsh-liveshare-relay-dummy-password')` 生成，密码本身无意义。
 */
export const DUMMY_PASSWORD_HASH =
  "scrypt$Cv3vntarZzhajNYGyc0Tpw$FG9x5D6AIcFMUqATTIejRcHpYd0pg6cDL5ZuOZiKppI8rIt2LUQQ7xi5uWr0qIAPTJFI0kA4JyXpFqeFXtYoXA";

/**
 * 校验密码。
 *
 * 任何解析失败都返回 false，不抛错——调用方不应该能从异常里区分
 * 「用户不存在」和「密码错误」。
 * @param password - 明文密码。
 * @param stored - 存储的哈希。
 * @returns 是否匹配。
 */
export async function verifyPassword(
  password: string,
  stored: string,
): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const salt = Buffer.from(parts[1] ?? "", "base64url");
  const expected = Buffer.from(parts[2] ?? "", "base64url");
  if (salt.length === 0 || expected.length === 0) return false;
  let derived: Buffer;
  try {
    derived = (await scryptAsync(password, salt, expected.length, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
    })) as Buffer;
  } catch {
    return false;
  }
  if (derived.length !== expected.length) return false;
  return timingSafeEqual(derived, expected);
}

/** Подсказка допустимых ролей для сообщений об ошибках. */
const USER_ROLES_HINT = "owner, viewer, watch-only, banned, admin";

/**
 * 用户目录: тонкая обёртка над `UserStore` в SQLite.
 *
 * Сигнатуры (`find`, `hasRole`, `all`) сохранены, чтобы обработчики входа не
 * менялись. `node:sqlite` синхронный, поэтому прямой запрос на каждый вызов
 * допустим: пользователей мало, а `hasRole` вызывается раз на запрос.
 */
export class UserDirectory {
  constructor(private readonly store: UserStore) {}

  /** 按 id 查找. */
  find(userId: string): StoredUser | undefined {
    return this.store.get(userId);
  }

  /** 判断用户是否有某个角色. */
  hasRole(userId: string, role: UserRole): boolean {
    return this.store.hasRole(userId, role);
  }

  /** Capabilities пользователя. */
  capabilitiesOf(userId: string): RoleCapabilities {
    return this.store.capabilitiesOf(userId);
  }

  /** 全部用户. */
  all(): StoredUser[] {
    return this.store.list();
  }
}
