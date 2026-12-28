/**
 * Проверка специального admin-токена.
 *
 * Токен передаётся заголовком `Authorization: Bearer <token>` или
 * `X-Relay-Admin-Token`. Сравнение — константное по времени. Пустой ожидаемый
 * токен означает, что админ-контур выключен (решение принимает вызывающий код).
 */

import type { IncomingMessage } from "node:http";
import { safeEqual } from "../shared/crypto.js";
import { clientIp } from "../http/index.js";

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
 * Loopback ли это адрес.
 *
 * `127.0.0.0/8` — весь диапазон loopback (не только `127.0.0.1`), а IPv4,
 * пришедший в IPv6-сокет, выглядит как `::ffff:127.x.x.x`.
 * @param address - IP-строка.
 * @returns true для loopback-адресов.
 */
export function isLoopbackAddress(address: string): boolean {
  return (
    address === "::1" ||
    address.startsWith("127.") ||
    address.startsWith("::ffff:127.")
  );
}

/**
 * Проверить, что запрос пришёл с loopback-адреса.
 *
 * Читаем именно socket-адрес, а не `X-Forwarded-For`: последний подделывается
 * клиентом, и опираться на него для ограничения доступа нельзя.
 * @param req - запрос.
 * @returns true для 127.0.0.0/8 / ::1 / ::ffff:127.x.x.x.
 */
export function isLoopbackRequest(req: IncomingMessage): boolean {
  return isLoopbackAddress(req.socket.remoteAddress ?? "");
}

/**
 * Граница админ-контура: запрос действительно пришёл с этой машины.
 *
 * Одного socket-адреса мало, когда перед релеем стоит прокси на той же машине
 * (`RELAY_TRUST_PROXY=true`): сокет тогда всегда loopback, и проверка пропустила
 * бы кого угодно. При доверии к заголовкам берём реального клиента из них и
 * требуем loopback **для обоих** адресов — fail-closed.
 * @param req - запрос.
 * @param trustProxy - доверяем ли `X-Forwarded-For`.
 * @returns true, только если запрос локальный.
 */
export function isLocalAdminRequest(
  req: IncomingMessage,
  trustProxy: boolean,
): boolean {
  if (!isLoopbackRequest(req)) return false;
  if (!trustProxy) return true;
  return isLoopbackAddress(clientIp(req, trustProxy));
}
