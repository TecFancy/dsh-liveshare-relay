/**
 * CLI-команды управления пользователями (`dsh-liveshare-relay user ...`).
 *
 * Команды работают напрямую с SQLite (без поднятия HTTP-сервера) и переиспользуют
 * `AdminService`, поэтому защита «последнего owner/admin» действует и здесь.
 */

import { writeFileSync } from "node:fs";
import { AdminService, MIN_PASSWORD_LENGTH } from "../admin/service.js";
import { DEFAULT_INVITE_TTL_MS } from "../admin/invites.js";
import { exportUsersYaml, loadUsers, type UserRecord } from "../auth/users.js";
import type { UserRole } from "../auth/roles.js";
import { SessionService } from "../auth/session.js";
import { randomToken } from "../shared/crypto.js";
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

function formatUser(user: StoredUser): string {
  const roles = user.roles.join(",");
  const state = user.disabled ? "disabled" : "active";
  return `${user.userId}\t${state}\t${roles}\t${user.displayName}`;
}

/** Экспортировать пользователей в YAML (пропуская без локального пароля). */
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
 * @param command - подкоманда (add/remove/list/...).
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
  const service = new AdminService({
    users: stores.users,
    shares: stores.shares,
    audit: stores.audit,
    invites: stores.invites,
    // TTL не используется: CLI только отзывает сессии, не выпускает их.
    sessions: new SessionService(stores.sessions, 0),
    publicUrl: process.env["RELAY_PUBLIC_URL"] ?? "",
    inviteTtlMs: DEFAULT_INVITE_TTL_MS,
    now: () => Date.now(),
  });
  const now = Date.now();

  switch (command) {
    case "add": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail(
          "usage: user add <id> [--password <p>] [--display-name <n>] [--role <role>...]",
        );
        return 2;
      }
      const generated = firstFlag(parsed, "password") === undefined;
      const password = firstFlag(parsed, "password") ?? randomToken(16);
      if (password.length < MIN_PASSWORD_LENGTH) {
        fail(
          `password must be at least ${String(MIN_PASSWORD_LENGTH)} characters`,
        );
        return 1;
      }
      const roles = parsed.flags.get("role") ?? ["viewer"];
      const displayName = firstFlag(parsed, "display-name");
      const outcome = await service.createUser(
        {
          userId,
          roles: [...roles],
          password,
          ...(displayName === undefined ? {} : { displayName }),
        },
        CLI_ACTOR,
      );
      if (!outcome.ok) {
        fail(`error: ${outcome.error}`);
        return 1;
      }
      out(`created ${outcome.value.userId} (${outcome.value.roles.join(",")})`);
      if (generated) out(`generated password: ${password}`);
      return 0;
    }
    case "remove": {
      const userId = parsed.positional[0];
      if (userId === undefined) {
        fail("usage: user remove <id>");
        return 2;
      }
      const outcome = service.deleteUser(userId, CLI_ACTOR);
      if (!outcome.ok) {
        fail(`error: ${outcome.error}`);
        return 1;
      }
      out(`removed ${userId}`);
      return 0;
    }
    case "list": {
      const users = service.listUsers();
      if (users.length === 0) {
        out("no users");
        return 0;
      }
      for (const user of users) out(formatUser(user));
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
        fail(`error: ${outcome.error}`);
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
        fail(`error: user-not-found`);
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
        fail(`error: ${outcome.error}`);
        return 1;
      }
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
        fail(`error: ${outcome.error}`);
        return 1;
      }
      out(`${userId}: ${command === "disable" ? "disabled" : "enabled"}`);
      return 0;
    }
    case "import": {
      const path = parsed.positional[0];
      if (path === undefined) {
        fail("usage: user import <path>");
        return 2;
      }
      const records = loadUsers(path);
      const { added, skipped } = stores.users.importUsers(records, now);
      out(`imported ${String(added)}, skipped ${String(skipped)}`);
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
        "usage: user add|remove|list|reset-password|set-role|disable|enable|import|export",
      );
      return 2;
  }
}
