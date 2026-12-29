/**
 * Импорт пользователей из users.yaml в SQLite при первом запуске.
 *
 * YAML остаётся источником импорта/экспорта, а рабочим хранилищем становится БД.
 * Импорт идемпотентен: выполняется только если таблица users пуста, и пропускает
 * уже существующих пользователей. Запись идёт одной транзакцией
 * ({@link UserStore.importUsers}): прерванный импорт откатывается целиком, поэтому
 * «таблица непуста, но недогружена» — состояние, из которого импорт уже никогда не
 * повторится, — недостижимо.
 */

import { existsSync } from "node:fs";
import { loadUsers } from "./users.js";
import type { UserStore } from "../store/index.js";

/**
 * Импортировать пользователей из YAML, если хранилище пусто.
 * @param users - хранилище пользователей.
 * @param usersFile - путь к users.yaml (пустая строка — импорт не нужен).
 * @param now - текущее время.
 * @returns сколько пользователей добавлено.
 * @throws {UsersFileError} файл существует, но формат невалиден.
 */
export function bootstrapUsersFromYaml(
  users: UserStore,
  usersFile: string,
  now: number,
): number {
  if (!users.isEmpty()) return 0;
  if (usersFile === "" || !existsSync(usersFile)) return 0;
  const records = loadUsers(usersFile);
  return users.importUsers(records, now).added;
}
