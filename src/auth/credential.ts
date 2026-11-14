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
 * 密码学校验：签名有效 + 未过期。
 *
 * **这不是完整的授权判断。** 它只回答「这个 credential 是不是我们签发的、有没有过期」，
 * 不回答「它是否已被撤销」。撤销是服务端状态，必须查数据库。
 *
 * 单独使用这个函数做授权判断是**错误**的：一个已撤销的 credential 在这里仍然通过。
 * 业务代码应该用 `authenticateCredential()`，它把两轨合在一起。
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

/** 撤销查询的最小接口，避免 credential 模块依赖整个 store。 */
export interface RevocationLookup {
  /**
   * 查询一个 credential 哈希是否仍然有效（未撤销、未过期）。
   * @param credentialHash - 明文 credential 的哈希。
   * @param now - 当前时间。
   * @returns 有效时返回记录，否则 undefined。
   */
  verifyCredential(credentialHash: string, now: number): { readonly ownerId: string } | undefined;
}

/** 完整认证的结果。 */
export type AuthenticateResult =
  | { readonly ok: true; readonly ownerId: string; readonly payload: CredentialPayload }
  | { readonly ok: false; readonly reason: 'invalid-signature' | 'expired' | 'revoked' };

/**
 * 完整认证：签名 + 过期 + 撤销，三轨合一。
 *
 * **这是业务代码唯一应该调用的入口。** 它保证：
 * 1. credential 是我们签发的（签名）
 * 2. 没有过期（payload.expiresAt）
 * 3. 没有被撤销（数据库）
 *
 * 任何一轨失败都拒绝，且不区分「签名错」和「已撤销」对外暴露的细节——
 * 但内部返回 reason 便于审计。
 * @param credential - credential 字符串。
 * @param secret - 签名密钥。
 * @param lookup - 撤销查询。
 * @param hash - 把明文 credential 哈希成存储键的函数。
 * @param now - 当前时间。
 * @returns 认证结果。
 */
export function authenticateCredential(
  credential: string,
  secret: Buffer,
  lookup: RevocationLookup,
  hash: (value: string) => string,
  now: number,
): AuthenticateResult {
  if (!verifyCredentialSignature(credential, secret)) return { ok: false, reason: 'invalid-signature' };
  const payload = decodeCredential(credential);
  if (payload === undefined) return { ok: false, reason: 'invalid-signature' };
  if (payload.expiresAt <= now) return { ok: false, reason: 'expired' };
  const record = lookup.verifyCredential(hash(credential), now);
  if (record === undefined) return { ok: false, reason: 'revoked' };
  return { ok: true, ownerId: record.ownerId, payload };
}
