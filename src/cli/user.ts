/**
 * CLI-команды управления пользователями (`dsh-liveshare-relay user ...`).
 *
 * Команды работают напрямую с SQLite (без поднятия HTTP-сервера) и переиспользуют
 * `AdminService`, поэтому защита «последнего owner/admin» действует и здесь.
 */

import { writeFileSync } from "node:fs";
import {
  DEFAULT_INVITE_TTL_MS,
  formatDuration,
  parseDuration,
} from "../admin/invites.js";
import {
  AdminService,
  MIN_PASSWORD_LENGTH,
  type AdminErrorCode,
  type InviteView,
} from "../admin/service.js";
import { importUsersFromRecords, type ImportLogger } from "../auth/import.js";
import { DEPRECATED_ROLES, type UserRole } from "../auth/roles.js";
import { SessionService } from "../auth/session.js";
import {
  exportUsersYaml,
  loadUsers,
  UsersFileError,
  type UserRecord,
} from "../auth/users.js";
import { randomToken, toIsoString } from "../shared/crypto.js";
import type { StoredUser, Stores } from "../store/index.js";

/** `actorKey` CLI-команд в аудите. */
const CLI_ACTOR = "cli";

/** Результат разбора аргументов. */
interface ParsedArgs {
  readonly positional: readonly string[];
  readonly flags: ReadonlyMap<string, readonly string[]>;
}

/** Разобрать `--flag value` и позиционные аргументы. */
function parseArgs(args: readonly string[]): ParsedArgs {
  const positional: string[] = [];
  const flags = new Map<string, string[]>();
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) continue;
    if (arg.startsWith("--")) {
      const name = arg.slice(2);
      const next = args[i + 1];
      const list = flags.get(name) ?? [];
      if (next !== undefined && !next.startsWith("--")) {
        list.push(next);
        i += 1;
      } else {
        list.push("true");
      }
      flags.set(name, list);
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function firstFlag(parsed: ParsedArgs, name: string): string | undefined {
  return parsed.flags.get(name)?.[0];
}

function out(line: string): void {
  process.stdout.write(`${line}\n`);
}

function fail(line: string): void {
  process.stderr.write(`${line}\n`);
}

/**
 * Напечатать ошибку сервиса.
 *
 * Для `public-url-not-configured` печатается та же подсказка, что и в панели
 * (§3.1): без публичного URL ссылку приглашения собрать не из чего.
 * @param error - код ошибки `AdminService`.
 */
function failOutcome(error: AdminErrorCode): void {
  if (error === "public-url-not-configured") {
    fail(
      "error: public-url-not-configured: Set RELAY_PUBLIC_URL to issue invite links",
    );
    return;
  }
  fail(`error: ${error}`);
}

/**
 * TTL приглашения по умолчанию для CLI: `RELAY_INVITE_TTL_MS` из окружения,
 * иначе 7 суток. Диапазон проверяет сервис (`invalid-ttl`) — чтобы CLI и
 * JSON-API отвечали одинаково.
 * @returns TTL в миллисекундах.
 */
function inviteTtlFromEnv(): number {
  const raw = process.env["RELAY_INVITE_TTL_MS"];
  if (raw === undefined || raw.trim() === "") return DEFAULT_INVITE_TTL_MS;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : DEFAULT_INVITE_TTL_MS;
}

/**
 * Предупредить о назначении deprecated-роли (`watch-only`, §7.3).
 *
 * CLI — служебный путь, поэтому роль допустима, но с предупреждением: рабочий
 * механизм ограничения доступа — пер-шаровая политика.
 * @param roles - назначаемый набор ролей.
 */
function warnDeprecatedRoles(roles: readonly string[]): void {
  for (const role of DEPRECATED_ROLES) {
    if (roles.includes(role)) {
      fail(`warning: ${role} is deprecated; prefer per-share policy`);
    }
  }
}

/** Логгер CLI-импорта: пропуски записей печатаются в stderr. */
const cliImportLogger: ImportLogger = {
  info: () => undefined,
  warn: (_event, message) =>
    fail(`warning: ${message ?? "record skipped"}`),
};

/**
 * Строка таблицы пользователей: логин, subjectId, состояние, роли, имя.
 * @param user - пользователь.
 * @param deleted - строка из `list --deleted` (состояние `deleted`).
 * @returns строка для stdout.
 */
function formatUser(user: StoredUser, deleted = false): string {
  const roles = user.roles.join(",");
  const state = deleted ? "deleted" : user.disabled ? "disabled" : "active";
  return `${user.userId}\t${user.subjectId}\t${state}\t${roles}\t${user.displayName}`;
}

/**
 * Строка таблицы приглашений: id, создано, истекает, статус, `usedBy`.
 * @param invite - приглашение из `AdminService.listInvites`.
 * @returns строка для stdout.
 */
function formatInvite(invite: InviteView): string {
  return [
    invite.inviteId,
    toIsoString(invite.createdAt),
    toIsoString(invite.expiresAt),
    invite.status,
    invite.usedBy ?? "-",
  ].join("\t");
}

/**
 * Экспортировать активных пользователей в YAML.
 *
 * Удалённые в панели не выгружаются (`list()` возвращает только активных), а
 * аккаунты без локального пароля пропускаются: в `users.yaml` им нечего записать.
 * @param stores - открытые хранилища.
 * @param path - путь к выходному файлу.
 * @returns число выгруженных записей.
 */
function exportUsers(stores: Stores, path: string): number {
  const records: UserRecord[] = [];
  let skipped = 0;
  for (const user of stores.users.list()) {
    if (user.passwordHash === undefined) {
      skipped += 1;
      continue;
    }
    records.push({
      userId: user.userId,
      subjectId: user.subjectId,
      displayName: user.displayName,
      passwordHash: user.passwordHash,
      roles: [...user.roles],
      disabled: user.disabled,
    });
  }
  writeFileSync(path, exportUsersYaml(records), "utf8");
  if (skipped > 0) {
    fail(
      `warning: ${String(skipped)} user(s) without a local password were skipped`,
    );
  }
  return records.length;
}

/**
 * Выполнить команду группы `user`.
 *
 * `remove` — мягкое удаление (строка и роли сохраняются), `restore` — возврат,
 * `purge --force` — необратимое жёсткое удаление, `list --deleted` — удалённые.
 * Приглашения (`invite`, `invites`, `invite-revoke`) идут через `AdminService`,
 * поэтому аудит и «последняя возможность» действуют так же, как в панели.
 * @param command - подкоманда (add/remove/restore/purge/list/invite/...).
 * @param args - остальные аргументы.
 * @param stores - открытые хранилища.
 * @returns код выхода.
 */
export async function runUserCommand(
  command: string | undefined,
  args: readonly string[],
  stores: Stores,
): Promise<number> {
  const parsed = parseArgs(args);
  const inviteTtlMs = inviteTtlFromEnv();
  const service = new AdminService({
    users: stores.users,
    shares: stores.shares,
    audit: stores.audit,
    invites: stores.invites,
    // TTL не используется: CLI только отзывает сессии, не выпускает их.
    sessions: new SessionService(stores.sessions, 0),
    publicUrl: process.env["RELAY_PUBLIC_URL"] ?? "",
    inviteTtlMs,
    now: () => Date.now(),
  });
  const now = Date.now();

  switch (command) {
    case "add": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail(
          "usage: user add <id> [--password <p>] [--no-password] [--display-name <n>] [--role <role>...]",
        );
        return 2;
      }
      const passwordFlag = firstFlag(parsed, "password");
      const noPassword = firstFlag(parsed, "no-password") !== undefined;
      if (noPassword && passwordFlag !== undefined) {
        fail("error: --password and --no-password are mutually exclusive");
        return 2;
      }
      const generated = !noPassword && passwordFlag === undefined;
      const password = noPassword ? undefined : (passwordFlag ?? randomToken(16));
      if (password !== undefined && password.length < MIN_PASSWORD_LENGTH) {
        fail(
          `password must be at least ${String(MIN_PASSWORD_LENGTH)} characters`,
        );
        return 1;
      }
      const roles = parsed.flags.get("role") ?? ["viewer"];
      warnDeprecatedRoles(roles);
      const displayName = firstFlag(parsed, "display-name");
      const outcome = await service.createUser(
        {
          userId,
          roles: [...roles],
          ...(password === undefined ? {} : { password }),
          ...(displayName === undefined ? {} : { displayName }),
        },
        CLI_ACTOR,
      );
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`created ${outcome.value.userId} (${outcome.value.roles.join(",")})`);
      if (generated && password !== undefined) {
        out(`generated password: ${password}`);
      }
      if (noPassword) {
        out(
          "no password set: the account waits for activation (assign one with `user reset-password`)",
        );
      }
      return 0;
    }
    case "remove": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail("usage: user remove <id>");
        return 2;
      }
      // Мягкое удаление: строка, роли и пароль сохраняются для restore.
      const outcome = service.deleteUser(userId, CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`removed ${userId} (soft-deleted; see \`user list --deleted\`)`);
      return 0;
    }
    case "restore": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail("usage: user restore <id>");
        return 2;
      }
      const outcome = service.restoreUser(userId, CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`restored ${userId}`);
      return 0;
    }
    case "purge": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail("usage: user purge <id> --force");
        return 2;
      }
      // Жёсткое удаление необратимо: без явного --force не выполняется.
      if (firstFlag(parsed, "force") === undefined) {
        fail(
          "error: purge permanently deletes the user; pass --force to confirm",
        );
        return 1;
      }
      const outcome = service.purgeUser(userId, CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`purged ${userId}`);
      return 0;
    }
    case "list": {
      const deleted = firstFlag(parsed, "deleted") !== undefined;
      const users = deleted
        ? service.listDeletedUsers()
        : service.listUsers();
      if (users.length === 0) {
        out(deleted ? "no deleted users" : "no users");
        return 0;
      }
      for (const user of users) out(formatUser(user, deleted));
      return 0;
    }
    case "reset-password": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail("usage: user reset-password <id> [--password <p>]");
        return 2;
      }
      const generated = firstFlag(parsed, "password") === undefined;
      const password = firstFlag(parsed, "password") ?? randomToken(16);
      const outcome = await service.resetPassword(userId, password, CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`password reset for ${userId}`);
      if (generated) out(`generated password: ${password}`);
      return 0;
    }
    case "set-role": {
      const userId = parsed.positional[0];
      const roles = parsed.flags.get("role");
      if (userId === undefined || roles === undefined || roles.length === 0) {
        fail("usage: user set-role <id> --role <role> [--remove]");
        return 2;
      }
      const user = stores.users.get(userId);
      if (user === undefined) {
        failOutcome("user-not-found");
        return 1;
      }
      const remove = firstFlag(parsed, "remove") !== undefined;
      const current = new Set<UserRole>(user.roles);
      for (const role of roles) {
        if (remove) current.delete(role as UserRole);
        else current.add(role as UserRole);
      }
      const outcome = service.setRoles(userId, [...current], CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      // Предупреждаем по итоговому набору: снятие watch-only молчит.
      warnDeprecatedRoles(outcome.value.roles);
      out(`${userId}: ${outcome.value.roles.join(",")}`);
      return 0;
    }
    case "disable":
    case "enable": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail(`usage: user ${command} <id>`);
        return 2;
      }
      const outcome = service.updateUser(
        userId,
        { disabled: command === "disable" },
        CLI_ACTOR,
      );
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      out(`${userId}: ${command === "disable" ? "disabled" : "enabled"}`);
      return 0;
    }
    case "invite": {
      const ttlFlag = firstFlag(parsed, "ttl");
      let ttlMs: number | undefined;
      if (ttlFlag !== undefined) {
        ttlMs = parseDuration(ttlFlag);
        if (ttlMs === undefined) {
          fail(
            `error: invalid --ttl ${ttlFlag} (expected <n>m|<n>h|<n>d, e.g. 30m, 12h, 7d)`,
          );
          return 2;
        }
      }
      const outcome = service.issueInvite({
        ...(ttlMs === undefined ? {} : { ttlMs }),
        actorKey: CLI_ACTOR,
      });
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      const issued = outcome.value;
      // Токен и ссылка показываются один раз: в БД хранится только хеш.
      out(`invite ${issued.inviteId}`);
      out(
        `expires ${toIsoString(issued.expiresAt)} (${formatDuration(ttlMs ?? inviteTtlMs)})`,
      );
      out(issued.url);
      return 0;
    }
    case "invites": {
      const invites = service.listInvites();
      if (invites.length === 0) {
        out("no invites");
        return 0;
      }
      for (const invite of invites) out(formatInvite(invite));
      return 0;
    }
    case "invite-revoke": {
      const inviteId = parsed.positional[0];
      if (inviteId === undefined) {
        fail("usage: user invite-revoke <inviteId>");
        return 2;
      }
      // Статус до отзыва: после успешного отзыва он уже `revoked`.
      const before = service
        .listInvites()
        .find((invite) => invite.inviteId === inviteId)?.status;
      const outcome = service.revokeInvite(inviteId, CLI_ACTOR);
      if (!outcome.ok) {
        failOutcome(outcome.error);
        return 1;
      }
      if (!outcome.value.revoked) {
        // Идемпотентно: уже used/revoked/expired — не ошибка.
        out(`not revoked: ${inviteId} is ${before ?? "not pending"}`);
        return 0;
      }
      out(`revoked ${inviteId}`);
      return 0;
    }
    case "import": {
      const path = parsed.positional[0];
      if (path === undefined) {
        fail("usage: user import <path>");
        return 2;
      }
      try {
        const records = loadUsers(path);
        const { added, skipped } = importUsersFromRecords(
          stores.users,
          records,
          now,
          cliImportLogger,
        );
        out(`imported ${String(added)}, skipped ${String(skipped)}`);
      } catch (error) {
        if (!(error instanceof UsersFileError)) throw error;
        fail(`error: ${error.message}`);
        return 1;
      }
      return 0;
    }
    case "export": {
      const path = parsed.positional[0];
      if (path === undefined) {
        fail("usage: user export <path>");
        return 2;
      }
      const count = exportUsers(stores, path);
      out(`exported ${String(count)} user(s) to ${path}`);
      return 0;
    }
    default:
      fail(
        "usage: user add|remove|restore|purge|list|reset-password|set-role|disable|enable|invite|invites|invite-revoke|import|export",
      );
      return 2;
  }
}
