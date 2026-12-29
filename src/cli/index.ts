/**
 * CLI релея: локальное управление пользователями и политикой шаров без поднятия сервера.
 *
 * Использует `RELAY_DATABASE_PATH` (по умолчанию `./data/relay.db`).
 */

import { openStores } from "../store/index.js";
import { runUserCommand } from "./user.js";
import { runShareCommand } from "./share.js";

const USAGE =
  "usage: relay user <add|remove|restore|purge|list|reset-password|set-role|disable|enable|invite|invites|invite-revoke|import|export>\n" +
  "       relay user list [--deleted]\n" +
  "       relay user invite [--ttl 30m|12h|7d]\n" +
  "       relay share set-policy <shareId> watch-only|interactive\n" +
  "       relay share show-policy <shareId>\n";

/**
 * Выполнить CLI-команду.
 * @param argv - аргументы после имени бинарника (например `['user','add','alice',...]`).
 * @returns код выхода процесса.
 */
export async function runCli(argv: readonly string[]): Promise<number> {
  const group = argv[0];
  if (group !== "user" && group !== "share") {
    process.stderr.write(USAGE);
    return 2;
  }
  const command = argv[1];
  const rest = argv.slice(2);
  const dbPath = process.env["RELAY_DATABASE_PATH"] ?? "./data/relay.db";
  const stores = openStores(dbPath);
  try {
    if (group === "share") return await runShareCommand(command, rest, stores);
    return await runUserCommand(command, rest, stores);
  } finally {
    stores.db.close();
  }
}
