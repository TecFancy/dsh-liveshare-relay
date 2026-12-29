/**
 * HTTP 工具：请求体读取、JSON 响应、错误响应。
 *
 * 所有读取都有上限，防止第三方 relay 那种「4MB 上限但无其他限制」的问题。
 */

import type { IncomingMessage, ServerResponse } from 'node:http';

/** 请求体过大。 */
export class BodyTooLargeError extends Error {
  constructor(limit: number) {
    super(`request body exceeds ${String(limit)} bytes`);
    this.name = 'BodyTooLargeError';
  }
}

/**
 * 读取请求体。
 * @param req - 请求。
 * @param limit - 字节上限。
 * @returns 原始字节。
 * @throws {BodyTooLargeError} 超过上限时。
 */
export async function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    size += buf.length;
    if (size > limit) throw new BodyTooLargeError(limit);
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

/**
 * 读取 JSON 请求体。
 * @param req - 请求。
 * @param limit - 字节上限。
 * @returns 解析后的值，空体返回 `{}`。
 * @throws {BodyTooLargeError} 超过上限时。
 * @throws {SyntaxError} JSON 非法时。
 */
export async function readJson(req: IncomingMessage, limit: number): Promise<unknown> {
  const raw = await readBody(req, limit);
  if (raw.length === 0) return {};
  return JSON.parse(raw.toString('utf8')) as unknown;
}

/**
 * 读取表单请求体（`application/x-www-form-urlencoded`）。
 * @param req - 请求。
 * @param limit - 字节上限。
 * @returns 字段映射。
 */
export async function readForm(req: IncomingMessage, limit: number): Promise<Record<string, string>> {
  const raw = await readBody(req, limit);
  const params = new URLSearchParams(raw.toString('utf8'));
  const result: Record<string, string> = {};
  for (const [key, value] of params) result[key] = value;
  return result;
}

/**
 * Прочитать форму с повторяющимися полями (`roles=viewer&roles=owner`).
 *
 * `readForm` схлопывает одноимённые поля в последнее значение, а чекбоксы ролей
 * на странице регистрации и в профиле приходят именно списком (§4.2, §6.2).
 * @param req - запрос.
 * @param limit - байтовый лимит.
 * @returns поля формы: имя → все присланные значения в порядке появления.
 */
export async function readFormAll(
  req: IncomingMessage,
  limit: number,
): Promise<Record<string, string[]>> {
  const raw = await readBody(req, limit);
  const params = new URLSearchParams(raw.toString('utf8'));
  const result: Record<string, string[]> = {};
  for (const [key, value] of params) {
    const list = result[key];
    if (list === undefined) result[key] = [value];
    else list.push(value);
  }
  return result;
}

/** 写一个 JSON 响应。 */
export function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(payload)),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(payload);
}

/** 写一个纯文本响应。 */
export function sendText(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

/** 写一个 HTML 响应。 */
export function sendHtml(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  });
  res.end(body);
}

/** 写一个重定向响应。 */
export function sendRedirect(res: ServerResponse, status: number, location: string): void {
  res.writeHead(status, {
    location,
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  });
  res.end();
}

/**
 * 从请求里取客户端 IP。
 *
 * 只有显式信任反代时才读 `X-Forwarded-For`，否则用 socket 地址。
 * 无条件信任这个头等于让任何人都能伪造 IP 绕过限速。
 * @param req - 请求。
 * @param trustProxy - 是否信任反代头。
 * @returns IP 字符串。
 */
export function clientIp(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    const raw = Array.isArray(forwarded) ? forwarded[0] : forwarded;
    if (raw !== undefined && raw !== '') {
      const first = raw.split(',')[0]?.trim();
      if (first !== undefined && first !== '') return first;
    }
  }
  return req.socket.remoteAddress ?? 'unknown';
}

/**
 * 判断请求是否走 HTTPS。
 *
 * 用于决定 cookie 是否带 `Secure`。信任反代时读 `X-Forwarded-Proto`。
 * @param req - 请求。
 * @param trustProxy - 是否信任反代头。
 * @param publicUrl - 配置的公开 URL。
 * @returns 是否 HTTPS。
 */
export function isSecureRequest(req: IncomingMessage, trustProxy: boolean, publicUrl: string): boolean {
  if (publicUrl.startsWith('https://')) return true;
  if (trustProxy) {
    const proto = req.headers['x-forwarded-proto'];
    const raw = Array.isArray(proto) ? proto[0] : proto;
    if (raw === 'https') return true;
  }
  return false;
}

/**
 * 解析请求 URL。
 * @param req - 请求。
 * @returns URL 对象。
 */
export function requestUrl(req: IncomingMessage): URL {
  return new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
}
