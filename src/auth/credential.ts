/**
 * owner credential：签发、解析、校验。
 *
 * 格式必须是 `<base64url(JSON payload)>.<base64url(HMAC-SHA256)>`，按**最后一个点**分割。
 * 这不是自选设计，是 owner 侧 `decodeOwnerCredential` 的硬契约：
 *
 *   const dot = credential.lastIndexOf('.')
 *   payload = JSON.parse(fromBase64Url(credential.slice(0, dot)))
 *   const expiresAt = typeof value.expiresAt === 'number' ? new Date(value.expiresAt).toISOString() : undefined
 *
 * 所以 payload 里 `expiresAt` 必须是**数字毫秒时间戳**，不是 ISO 字符串。
 * 发 opaque token 会让 owner UI 显示不出登录状态。
 *
 * 双轨校验：
 * - 签名：owner 侧解析展示用，relay 侧也验（防止伪造）
 * - 哈希：relay 侧撤销用，数据库只存哈希
 * 两者不可互相替代——只验签名无法撤销，只查哈希无法让 owner 展示。
 */

import { createHmac } from 'node:crypto';
import { toBase64Url, fromBase64Url, safeEqual } from '../shared/crypto.js';

/** credential payload 的形状，必须与 owner 侧的解析逻辑对齐。 */
export interface CredentialPayload {
  /** 过期时间，**数字毫秒时间戳**（owner 侧要求 number）。 */
  readonly expiresAt: number;
  /** 主体 id，非空字符串。 */
  readonly subjectId: string;
  /** 展示名，可选。 */
  readonly displayName?: string;
  /** 头像 URL，可选。 */
  readonly avatarUrl?: string;
}

/** 签发参数。 */
export interface IssueCredentialInput {
  readonly payload: CredentialPayload;
  readonly secret: Buffer;
}

/**
 * 签发一个 owner credential。
 * @param input - payload 和签名密钥。
 * @returns `<payload>.<signature>` 格式的字符串。
 */
export function issueCredential(input: IssueCredentialInput): string {
  const body = toBase64Url(Buffer.from(JSON.stringify(input.payload), 'utf8'));
  const signature = toBase64Url(createHmac('sha256', input.secret).update(body, 'utf8').digest());
  return `${body}.${signature}`;
}

/**
 * 解析 credential 的 payload，**不验签**。
 *
 * 与 owner 侧 `decodeOwnerCredential` 行为一致：只取展示字段，不做安全判断。
 * 任何解析失败返回 undefined。
 * @param credential - credential 字符串。
 * @returns payload，或 undefined。
 */
export function decodeCredential(credential: string): CredentialPayload | undefined {
  const dot = credential.lastIndexOf('.');
  if (dot <= 0) return undefined;
  const decoded = fromBase64Url(credential.slice(0, dot));
  if (decoded === undefined) return undefined;
  let value: unknown;
  try {
    value = JSON.parse(decoded.toString('utf8')) as unknown;
  } catch {
    return undefined;
  }
  if (typeof value !== 'object' || value === null) return undefined;
  const record = value as Record<string, unknown>;
  // owner 侧要求 expiresAt 是有限数字，这里保持一致
  if (typeof record['expiresAt'] !== 'number' || !Number.isFinite(record['expiresAt'])) return undefined;
  if (typeof record['subjectId'] !== 'string' || record['subjectId'] === '') return undefined;
  return {
    expiresAt: record['expiresAt'],
    subjectId: record['subjectId'],
    ...(typeof record['displayName'] === 'string' && record['displayName'] !== ''
      ? { displayName: record['displayName'] }
      : {}),
    ...(typeof record['avatarUrl'] === 'string' && record['avatarUrl'] !== ''
      ? { avatarUrl: record['avatarUrl'] }
      : {}),
  };
}

/**
 * 验证 credential 的签名。
 * @param credential - credential 字符串。
 * @param secret - 签名密钥。
 * @returns 签名是否有效。
 */
export function verifyCredentialSignature(credential: string, secret: Buffer): boolean {
  const dot = credential.lastIndexOf('.');
  if (dot <= 0) return false;
  const body = credential.slice(0, dot);
  const presented = credential.slice(dot + 1);
  if (presented === '') return false;
  const expected = toBase64Url(createHmac('sha256', secret).update(body, 'utf8').digest());
  return safeEqual(presented, expected);
}

/**
 * 完整校验：签名有效 + 未过期。
 *
 * 注意这只做「密码学层面」的校验。**是否被撤销必须另外查数据库**——
 * 签名有效不代表 credential 仍然有效，撤销是服务端状态。
 * @param credential - credential 字符串。
 * @param secret - 签名密钥。
 * @param now - 当前时间。
 * @returns payload，或 undefined。
 */
export function verifyCredential(credential: string, secret: Buffer, now: number): CredentialPayload | undefined {
  if (!verifyCredentialSignature(credential, secret)) return undefined;
  const payload = decodeCredential(credential);
  if (payload === undefined) return undefined;
  if (payload.expiresAt <= now) return undefined;
  return payload;
}
