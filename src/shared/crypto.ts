/**
 * 共享工具：base64url、常量时间比较、身份键。
 *
 * 身份键的格式必须与官方协议包一致（`providerId:tenantId:subjectId`），
 * 否则 ACL 比较会静默失效——这是最危险的一类 bug，因为它不报错，只是放行或拒绝错人。
 */

import { timingSafeEqual } from 'node:crypto';
import { identityKeyOf, normalizeIdentity, type ShareRpcActor } from '@deepseek-ai/dsh-experimental-liveshare-protocol';

/** 把 Buffer 编码成 base64url（无填充）。 */
export function toBase64Url(value: Buffer): string {
  return value.toString('base64url');
}

/** 把 base64url 解码成 Buffer；非法输入返回 undefined 而不是抛错。 */
export function fromBase64Url(value: string): Buffer | undefined {
  try {
    return Buffer.from(value, 'base64url');
  } catch {
    return undefined;
  }
}

/**
 * 常量时间比较两个字符串。
 *
 * 长度不同时直接返回 false：长度本身不是秘密，而 `timingSafeEqual` 要求等长。
 * @param left - 第一个值。
 * @param right - 第二个值。
 * @returns 是否相等。
 */
export function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * 构造一个 actor 的身份键。
 *
 * 用官方 `normalizeIdentity` 补默认 tenant、用官方 `identityKeyOf` 生成键，
 * 不自己拼字符串——官方实现变了这里自动跟随。
 *
 * `normalizeIdentity` 在 providerId 或 subjectId 为空时返回 undefined，这是官方的
 * 失败关闭语义：一个没有 provider 或没有 subject 的身份不能被授权。这里保留该语义，
 * 返回 undefined 而不是伪造一个键。
 * @param actor - 原始身份三元组。
 * @returns 归一化后的身份键，或 undefined 表示该身份不可用。
 */
export function actorKey(actor: ShareRpcActor): string | undefined {
  const normalized = normalizeIdentity(actor);
  return normalized === undefined ? undefined : identityKeyOf(normalized);
}

/**
 * 判断一个 actor 是否在 ACL 里。
 *
 * 身份不可用（`actorKey` 返回 undefined）时一律拒绝，不放行。
 * @param actor - 待判断的身份。
 * @param allowedSubjectIds - ACL 里的身份键列表。
 * @returns 是否允许。
 */
export function actorAllowed(actor: ShareRpcActor, allowedSubjectIds: readonly string[]): boolean {
  const key = actorKey(actor);
  if (key === undefined) return false;
  return allowedSubjectIds.some((allowed) => safeEqual(allowed, key));
}

/** 生成一个高熵随机 token（base64url）。 */
export function randomToken(bytes = 32): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString('base64url');
}

/** 把毫秒时间戳格式化成 ISO 字符串，供 owner 侧展示。 */
export function toIsoString(epochMs: number): string {
  return new Date(epochMs).toISOString();
}
