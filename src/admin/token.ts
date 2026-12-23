/**
 * Проверка специального admin-токена.
 *
 * Токен передаётся заголовком `Authorization: Bearer <token>` или
 * `X-Relay-Admin-Token`. Сравнение — константное по времени. Пустой ожидаемый
 * токен означает, что админ-контур выключен (решение принимает вызывающий код).
 */

import type { IncomingMessage } from "node:http";
import { safeEqual } from "../shared/crypto.js";

/** Извлечь admin-токен из заголовков запроса. */
export function extractAdminToken(req: IncomingMessage): string {
  const auth = req.headers["authorization"];
  const authValue = Array.isArray(auth) ? auth[0] : auth;
  if (authValue !== undefined) {
    const match = /^Bearer (.+)$/u.exec(authValue.trim());
    if (match?.[1] !== undefined) return match[1];
  }
  const direct = req.headers["x-relay-admin-token"];
  const raw = Array.isArray(direct) ? direct[0] : direct;
  return raw ?? "";
}

/**
 * Сравнить предъявленный токен с ожидаемым.
 * @param presented - токен из запроса.
 * @param expected - настроенный токен.
 * @returns совпадают ли; пустые значения всегда false.
 */
export function verifyAdminToken(presented: string, expected: string): boolean {
  if (expected === "" || presented === "") return false;
  return safeEqual(presented, expected);
}

/**
 * Проверить, что запрос пришёл с loopback-адреса.
 *
 * Читаем именно socket-адрес, а не `X-Forwarded-For`: последний подделывается
 * клиентом, и опираться на него для ограничения доступа нельзя.
 * @param req - запрос.
 * @returns true для 127.0.0.1 / ::1 / ::ffff:127.0.0.1.
 */
export function isLoopbackRequest(req: IncomingMessage): boolean {
  const address = req.socket.remoteAddress ?? "";
  return (
    address === "127.0.0.1" ||
    address === "::1" ||
    address === "::ffff:127.0.0.1"
  );
}
