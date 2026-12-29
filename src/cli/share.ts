/**
 * CLI-команды управления политикой шаров (`dsh-liveshare-relay share ...`).
 *
 * Работает напрямую с SQLite (без поднятия HTTP-сервера) и переиспользует
 * `AdminService`, поэтому валидация политики и запись в аудит совпадают с
 * админ-API. Это админ-fallback на случай, когда owner не передаёт политику
 * при регистрации шара.
 */

import { AdminService } from "../admin/service.js";
import { DEFAULT_INVITE_TTL_MS } from "../admin/invites.js";
import { SessionService } from "../auth/session.js";
import type { Stores } from "../store/index.js";

/** Записать строку в stdout. */
function out(line: string): void {
  process.stdout.write(`${line}\n`);
}

/** Записать строку в stderr. */
function fail(line: string): void {
  process.stderr.write(`${line}\n`);
}

/**
 * Выполнить команду группы `share`.
 * @param command - подкоманда: `set-policy` (запись) или `show-policy` (чтение).
 * @param args - остальные аргументы.
 * @param stores - открытые хранилища.
 * @returns код выхода.
 */
export async function runShareCommand(
  command: string | undefined,
  args: readonly string[],
  stores: Stores,
): Promise<number> {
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

  switch (command) {
    case "set-policy": {
      const shareId = args[0];
      const policy = args[1];
      if (shareId === undefined || policy === undefined) {
        fail("usage: share set-policy <shareId> watch-only|interactive");
        return 2;
      }
      const outcome = service.setSharePolicy(shareId, policy);
      if (!outcome.ok) {
        fail(`error: ${outcome.error}`);
        return 1;
      }
      out(`share ${outcome.value.shareId} policy=${outcome.value.policy}`);
      return 0;
    }
    case "show-policy": {
      const shareId = args[0];
      if (shareId === undefined) {
        fail("usage: share show-policy <shareId>");
        return 2;
      }
      const outcome = service.getSharePolicy(shareId);
      if (!outcome.ok) {
        fail(`error: ${outcome.error}`);
        return 1;
      }
      out(
        `share ${outcome.value.shareId} policy=${outcome.value.policy} accessVersion=${String(outcome.value.accessVersion)}`,
      );
      return 0;
    }
    default:
      fail(
        "usage: share set-policy <shareId> watch-only|interactive | share show-policy <shareId>",
      );
      return 2;
  }
}
