/**
 * Политика шара `interactive`/`watch-only` и классификация viewer→host каналов.
 *
 * Релей видит viewer→host трафик как непрозрачные RPC-op'ы (`call`/`stream-*`,
 * см. [`handleViewerRpc()`](rpc.ts:38)), поэтому фильтрация в `watch-only` работает
 * на уровне `op` (а для `call` — ещё и по `path`/эндпоинту, потому что через `call`
 * идёт не только ввод, но и просмотр). Классификация вынесена сюда, чтобы правило
 * «что читает зритель» правилось в одном месте.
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
 * viewer→host ops, которые остаются доступны в `watch-only` независимо от полезной
 * нагрузки.
 *
 * Чтение вывода идёт потоками (`stream-open`/`stream-next`/`stream-cancel`).
 * Остальной просмотр — включая список сессий, их состояние и страницы истории —
 * идёт через `call` (`/api/session/list`, `/api/session/state`, `/api/session/page`, …),
 * поэтому `call` целиком запрещать нельзя: это ломает просмотр (проверено на стенде
 * DSH 0.3.0-rc.4, см. `docs/protocol-notes.md`). Для `call` правило ниже смотрит на
 * эндпоинт.
 */
const READ_ONLY_VIEWER_OPS: ReadonlySet<string> = new Set([
  "stream-open",
  "stream-next",
  "stream-cancel",
]);

/**
 * Эндпоинты `call`, которые являются вводом в сессию: отправка промпта и отмена
 * хода. Совпадает с классом `reader-session-input` в таблице хоста
 * (`VIEWER_ENDPOINT_CLASSES` пакета `@deepseek-ai/dsh-experimental-liveshare`).
 *
 * Только они дропаются в `watch-only`. Остальное (`session/fork`, `session/rename`,
 * `userQuestions/answer`, …) релеем не фильтруется: этим управляет сам хост
 * (capability `fork`, переименование только своего child-fork, `share-viewer` ACL).
 */
const INTERACTIVE_VIEWER_CALL_ENDPOINTS: ReadonlySet<string> = new Set([
  "session/prompt",
  "session/cancel",
]);

/**
 * Эндпоинт `call` из его `path`.
 *
 * Carrier зрительской страницы строит `path` как хвост от последнего `/api/`
 * (`/api/<namespace>/<method>`), но сюда может прийти и путь с query-строкой,
 * и page-origin маршрут без `/api/` (`/open-in-app/apps`). Метод хоста считает
 * эндпоинт как `pathname.slice("/api/".length)` для путей, начинающихся с `/api/`,
 * поэтому и здесь разбираем URL и отрезаем `/api/`. Лишние и хвостовые слэши
 * снимаются: так `/api//session/prompt` и `/api/session/prompt/` тоже попадают
 * в запрет, а не проскакивают мимо сравнения.
 * @param path - `path` из тела `call`.
 * @returns Эндпоинт (`session/prompt`) или undefined, если `/api/` в пути нет.
 */
export function callEndpointOf(path: string): string | undefined {
  let pathname: string;
  try {
    pathname = new URL(path, "http://liveshare.invalid").pathname;
  } catch {
    return undefined;
  }
  const marker = pathname.lastIndexOf("/api/");
  if (marker === -1) return undefined;
  return pathname.slice(marker + "/api/".length).replace(/^\/+|\/+$/g, "");
}

/**
 * Является ли `call` вводом в сессию (запрещён в `watch-only`).
 * @param path - `path` из тела `call`.
 * @returns true, если это отправка промпта или отмена хода.
 */
export function isInteractiveViewerCall(path: string): boolean {
  const endpoint = callEndpointOf(path);
  return (
    endpoint !== undefined && INTERACTIVE_VIEWER_CALL_ENDPOINTS.has(endpoint)
  );
}

/**
 * Является ли запрос viewer RPC каналом чтения (разрешён в `watch-only`).
 *
 * `stream-*` — всегда чтение. `call` — чтение, кроме интерактивных эндпоинтов
 * (`session/prompt`, `session/cancel`). Всё остальное (включая `asset` и
 * неизвестные op) — не чтение: fail closed.
 * @param op - имя операции viewer RPC.
 * @param path - `path` из тела запроса (используется только для `call`).
 * @returns true, если запрос можно пропустить только-читающему зрителю.
 */
export function isReadOnlyViewerRequest(op: string, path: string): boolean {
  if (READ_ONLY_VIEWER_OPS.has(op)) return true;
  if (op !== "call") return false;
  return !isInteractiveViewerCall(path);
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
