/**
 * Импорт пользователей из users.yaml в SQLite.
 *
 * YAML остаётся источником первичного сида и доливки новых аккаунтов: импорт
 * выполняется на каждом старте, новые пользователи добавляются, уже существующие
 * (по `user_id`, включая мягко удалённых) игнорируются — роли, пароль, `disabled`
 * и `deleted_at` из БД файлом не перетираются. Поэтому понижённый, забаненный или
 * удалённый в панели админ не «воскресает» от рестарта: восстановление — только
 * явным `Restore`/`relay user restore`.
 *
 * Запись идёт одной транзакцией ({@link UserStore.importUsers}): прерванный
 * импорт откатывается целиком. Ошибка формата файла при пустой таблице роняет
 * старт (`UsersFileError`) — поднимать релей без единого пользователя не из чего;
 * при непустой таблице та же ошибка становится предупреждением в лог: опечатка в
 * YAML не должна ронять рабочий релей.
 */

import { existsSync } from "node:fs";
import { isValidIdentifier, isValidSubjectId } from "../admin/identifiers.js";
import type { Logger } from "../log/index.js";
import type { ImportUsersResult, UserStore } from "../store/index.js";
import { loadUsers, UsersFileError, type UserRecord } from "./users.js";

/** Логгер импорта: достаточно `info` и `warn` (в тестах — заглушка). */
export type ImportLogger = Pick<Logger, "info" | "warn">;

/** Причина, по которой запись из файла не импортируется. */
export type ImportSkipReason =
  | "invalid-user-id"
  | "invalid-subject-id"
  | "duplicate-subject";

/** Найденная проблема записи (для fail-fast и предупреждения). */
interface ImportProblem {
  readonly reason: ImportSkipReason;
  readonly message: string;
  /** Занявший идентификатор `userId` (только для `duplicate-subject`). */
  readonly ownerId?: string;
}

/**
 * Проверить новую запись по правилам §1.4/§1.6.
 *
 * Уже существующие в БД записи проверяются вызывающим кодом и пропускаются
 * молча, ещё до валидации: legacy-значения (`Alice`, `user@example.com`)
 * продолжают жить в таблице и не должны давать предупреждений на каждом старте.
 * @param users - хранилище пользователей.
 * @param record - запись из файла.
 * @param pendingSubjects - `subjectId` уже принятых в этом проходе записей.
 * @returns проблема или undefined, если запись можно импортировать.
 */
function checkRecord(
  users: UserStore,
  record: UserRecord,
  pendingSubjects: ReadonlyMap<string, string>,
): ImportProblem | undefined {
  if (!isValidIdentifier(record.userId)) {
    return {
      reason: "invalid-user-id",
      message: `user ${record.userId}: invalid user id (expected [A-Za-z0-9][A-Za-z0-9_.-]{0,63})`,
    };
  }
  if (!isValidSubjectId(record.subjectId)) {
    return {
      reason: "invalid-subject-id",
      message: `user ${record.userId}: invalid subject id ${record.subjectId} (expected [A-Za-z0-9][A-Za-z0-9_.-]{0,63})`,
    };
  }
  const owner =
    users.findBySubjectId(record.subjectId)?.userId ??
    pendingSubjects.get(record.subjectId);
  if (owner !== undefined) {
    return {
      reason: "duplicate-subject",
      message: `user ${record.userId}: subject id ${record.subjectId} is already used by ${owner}`,
      ownerId: owner,
    };
  }
  return undefined;
}

/**
 * Импортировать записи в таблицу пользователей.
 *
 * Существующие пользователи (в том числе мягко удалённые) пропускаются: файл
 * читается на каждом старте, и его наличие не должно ничего перетирать. Новые
 * записи проверяются по правилам §1.4/§1.6: при пустой таблице проблема записи —
 * это `UsersFileError` (релей не должен подняться с усечённым списком), при
 * непустой — пропуск с предупреждением `users.import.skipped`.
 * @param users - хранилище пользователей.
 * @param records - записи из файла.
 * @param now - текущее время.
 * @param logger - логгер (`users.imported`, `users.import.skipped`).
 * @returns сколько записей добавлено и сколько пропущено.
 * @throws {UsersFileError} таблица пуста, а запись не проходит проверку.
 */
export function importUsersFromRecords(
  users: UserStore,
  records: readonly UserRecord[],
  now: number,
  logger?: ImportLogger,
): ImportUsersResult {
  const failFast = users.isEmpty();
  const accepted: UserRecord[] = [];
  const pendingSubjects = new Map<string, string>();
  let skipped = 0;
  for (const record of records) {
    // Штатный пропуск: пользователь уже есть (в том числе мягко удалён).
    if (users.find(record.userId) !== undefined) {
      skipped += 1;
      continue;
    }
    const problem = checkRecord(users, record, pendingSubjects);
    if (problem !== undefined) {
      if (failFast) throw new UsersFileError(problem.message);
      skipped += 1;
      logger?.warn("users.import.skipped", problem.message, {
        detail: {
          reason: problem.reason,
          userId: record.userId,
          subjectId: record.subjectId,
          ...(problem.ownerId === undefined ? {} : { ownerId: problem.ownerId }),
        },
      });
      continue;
    }
    pendingSubjects.set(record.subjectId, record.userId);
    accepted.push(record);
  }
  const imported = users.importUsers(accepted, now);
  const result: ImportUsersResult = {
    added: imported.added,
    skipped: skipped + imported.skipped,
  };
  if (result.added > 0 || result.skipped > 0) {
    logger?.info(
      "users.imported",
      `imported ${String(result.added)}, skipped ${String(result.skipped)}`,
      { detail: { added: result.added, skipped: result.skipped } },
    );
  }
  return result;
}

/**
 * Импортировать пользователей из YAML при старте релея.
 *
 * Файл читается на каждом старте: новые записи добавляются, существующие
 * (включая мягко удалённых) не трогаются. Отсутствующий файл — не ошибка.
 * @param users - хранилище пользователей.
 * @param usersFile - путь к users.yaml (пустая строка — импорт не нужен).
 * @param now - текущее время.
 * @param logger - логгер (`users.imported`, `users.import.skipped`,
 *   `users.import.failed`).
 * @returns сколько пользователей добавлено.
 * @throws {UsersFileError} таблица пуста, а файл невалиден (fail-fast).
 */
export function bootstrapUsersFromYaml(
  users: UserStore,
  usersFile: string,
  now: number,
  logger?: ImportLogger,
): number {
  if (usersFile === "" || !existsSync(usersFile)) return 0;
  const failFast = users.isEmpty();
  let records: UserRecord[];
  try {
    records = loadUsers(usersFile);
  } catch (error) {
    // Пустая таблица: поднимать релей не с кем — ошибка файла роняет старт.
    if (failFast || !(error instanceof UsersFileError)) throw error;
    logger?.warn("users.import.failed", `${usersFile}: ${error.message}`, {
      detail: { path: usersFile },
    });
    return 0;
  }
  return importUsersFromRecords(users, records, now, logger).added;
}
