/**
 * Политика шара `interactive`/`watch-only` и классификация viewer→host каналов.
 *
 * Релей видит viewer→host трафик как непрозрачные RPC-op'ы (`call`/`stream-*`,
 * см. [`handleViewerRpc()`](rpc.ts:38)), поэтому фильтрация в `watch-only` работает
 * на уровне `op`, а не на уровне кадров wire-протокола. Классификация вынесена
 * сюда, чтобы правило «что читает зритель» правилось в одном месте.
 *
 * ВАЖНО: политика релея — отдельная сущность от DSH-`sessionMode` (`view`/`write`).
 * DSH-`view` не запрещает зрителю отправить промпт на уровне релея (клиент лишь
 * прячет композер); `watch-only` релея действительно дропает такие ops. Не выводить
 * одно из другого.
 */

import type { SharePolicy } from "../store/index.js";

export type { SharePolicy };

/** Допустимые значения политики (для парсинга и валидации). */
const POLICIES: readonly SharePolicy[] = ["interactive", "watch-only"];

/**
 * Разобрать строку в политику шара.
 * @param value - исходная строка (например, из query-параметра регистрации).
 * @returns Политика или undefined, если значение неизвестно.
 */
export function parseSharePolicy(value: string): SharePolicy | undefined {
  return (POLICIES as readonly string[]).includes(value)
    ? (value as SharePolicy)
    : undefined;
}

/**
 * viewer→host ops, которые остаются доступны в `watch-only`.
 *
 * Чтение вывода идёт потоками (`stream-open`/`stream-next`/`stream-cancel`);
 * интерактивные действия идут через `call`. Всё, что не входит в этот набор,
 * в `watch-only` дропается до форварда. Набор — единственное место, где задаётся
 * «что разрешено только-читающему зрителю»; расширять осторожно.
 *
 * Замечание из этапа разведки (см. `docs/protocol-notes.md`): предполагается, что
 * просмотр не использует `call`. Если стенд покажет обратное — правило придётся
 * уточнить, и это единственная точка правки.
 */
const READ_ONLY_VIEWER_OPS: ReadonlySet<string> = new Set([
  "stream-open",
  "stream-next",
  "stream-cancel",
]);

/**
 * Является ли op каналом чтения (разрешён в `watch-only`).
 * @param op - имя операции viewer RPC.
 * @returns true, если операцию можно пропустить только-читающему зрителю.
 */
export function isReadOnlyViewerOp(op: string): boolean {
  return READ_ONLY_VIEWER_OPS.has(op);
}

/**
 * Эффективный режим «только чтение».
 *
 * Интерактивные ops дропаются, если шар в `watch-only` **или** у пользователя нет
 * capability `canInteract` (роли `watch-only`/`banned`; `banned` подавляет все
 * положительные права, поэтому тоже попадает сюда). Политику вызывающий перечитывает
 * на каждый запрос, поэтому смена на лету применяется без разрыва соединения.
 * @param policy - политика шара.
 * @param canInteract - capability пользователя `canInteract`.
 * @returns Нужно ли фильтровать интерактивные каналы.
 */
export function effectiveWatchOnly(
  policy: SharePolicy,
  canInteract: boolean,
): boolean {
  return policy === "watch-only" || !canInteract;
}
