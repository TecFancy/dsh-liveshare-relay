/**
 * Идентификаторы пользователя: логин (`userId`) и `subjectId`.
 *
 * Единое правило для обоих полей: начинается с латинской буквы или цифры, далее
 * латинские буквы, цифры, `_`, `.`, `-`; длина 1–64. Дефис, подчёркивание и точка
 * **внутри** разрешены — иначе перестали бы импортироваться существующие данные
 * (`owner-1`, `alice-sub`). Ведущие `._-`, пробелы, `:`, `/`, `%`, не-ASCII и `@`
 * запрещены: из них собирается ключ идентичности `relay:default:<subjectId>`, и
 * разделители в пользовательских идентификаторах делали бы его неоднозначным.
 *
 * Правило применяется только к новым и изменяемым значениям (создание, `PATCH`,
 * приглашения, регистрация): уже существующие в БД `user@example.com` или `Alice`
 * продолжают работать и лишь помечаются в панели как `non-standard identifier`.
 */

/** Допустимый логин (`userId`). */
export const USER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/u;

/** Допустимый `subjectId`: то же правило, что и у логина. */
export const SUBJECT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/u;

/**
 * Проверить логин.
 * @param value - значение `userId`.
 * @returns подходит ли под шаблон.
 */
export function isValidIdentifier(value: string): boolean {
  return USER_ID_PATTERN.test(value);
}

/**
 * Проверить `subjectId`.
 * @param value - значение `subjectId`.
 * @returns подходит ли под шаблон.
 */
export function isValidSubjectId(value: string): boolean {
  return SUBJECT_ID_PATTERN.test(value);
}
