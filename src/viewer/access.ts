/**
 * viewer 访问控制：判断一个访客能否访问某个分享。
 *
 * 每次请求都重新检查，不缓存结果——owner 撤销访客后必须立即生效。
 */

import type { ShareRpcActor } from '@deepseek-ai/dsh-experimental-liveshare-protocol';
import { actorAllowed } from '../shared/crypto.js';
import type { ShareRecord } from '../store/index.js';

/** 访问检查的结果。 */
export type AccessResult =
  | { readonly ok: true; readonly share: ShareRecord }
  | { readonly ok: false; readonly reason: 'share-not-found' | 'share-stopped' | 'share-expired' | 'access-denied' };

/**
 * 检查访客能否访问一个分享。
 *
 * 顺序：存在 → 未停止 → 未过期 → ACL。
 * 每一步失败都返回具体原因，让页面能显示准确的提示。
 * @param share - 分享记录，undefined 表示不存在。
 * @param actor - 访客身份。
 * @param now - 当前时间。
 * @returns 检查结果。
 */
export function checkAccess(share: ShareRecord | undefined, actor: ShareRpcActor, now: number): AccessResult {
  if (share === undefined) return { ok: false, reason: 'share-not-found' };
  if (share.stopped) return { ok: false, reason: 'share-stopped' };
  if (share.expiresAt !== undefined && share.expiresAt <= now) return { ok: false, reason: 'share-expired' };
  // open 模式：任何已认证的 relay 用户都能访问
  if (share.accessMode === 'open') return { ok: true, share };
  // selected 模式：必须在白名单里
  if (!actorAllowed(actor, share.allowedSubjectIds)) return { ok: false, reason: 'access-denied' };
  return { ok: true, share };
}

/**
 * 把访问拒绝原因映射成 HTTP 状态码。
 *
 * 与协议的状态词汇表对齐（`viewer-states.ts`）：
 * - `share-not-found` → 404
 * - `share-stopped` / `share-expired` → 410
 * - `access-denied` → 403
 * @param reason - 拒绝原因。
 * @returns HTTP 状态码。
 */
export function statusForReason(reason: 'share-not-found' | 'share-stopped' | 'share-expired' | 'access-denied'): number {
  switch (reason) {
    case 'share-not-found':
      return 404;
    case 'share-stopped':
    case 'share-expired':
      return 410;
    case 'access-denied':
      return 403;
  }
}
