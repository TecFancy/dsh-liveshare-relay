/**
 * viewer 上下文：`GET /__liveshare/context`。
 *
 * DSH 0.2.2-rc.5 的 viewer 页面加载后先读这个端点，再决定页面状态。它不是协议包里的
 * 帧，而是 relay 必须自己回答的一次 HTTP 读：页面的 mode、原因、分享者和读者身份都在
 * 这一个 JSON 里（`dsh-experimental-liveshare/src/client/viewer-context.ts`）。
 *
 * 状态语义由客户端固定：
 * - HTTP 404 → 页面判定「链接无效」（`viewer.status.invalid`），这是唯一映射成无效链接的状态码；
 * - HTTP 401 → 页面要求重新登录（`viewer.status.reauthenticate`）；
 * - 其余非 200 → 页面停在「正在连接」，读不到任何结论。
 *
 * 因此「分享已停止 / 已过期 / 拒绝该读者」不能靠 410/403：客户端不会把它们映射成
 * 对应提示。它们以 HTTP 200 + `capabilities.sessionModeReason` 告知——客户端把
 * `share-stopped` / `share-expired` 读成停止/过期（`viewer-status.ts` 的
 * `SHARE_END_STATES`），把 `viewer-not-authorized` 交给 composer 说明无权
 * （`viewer-capabilities.ts` 的 `PAGE_WIDE_REFUSALS`）。
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ShareRpcActor } from '@deepseek-ai/dsh-experimental-liveshare-protocol';
import { sendJson, sendText } from '../http/index.js';
import type { ShareRecord } from '../store/index.js';
import { checkAccess, type AccessResult } from './access.js';
import { effectiveWatchOnly } from './policy.js';

/** 页面级原因码：分享的结束，或读者失去访问权。 */
export type ViewerReasonCode = 'share-stopped' | 'share-expired' | 'viewer-not-authorized';

/** 已认证读者：relay 断言的读者身份和展示名。 */
export interface ViewerPrincipal {
  readonly actor: ShareRpcActor;
  readonly displayName: string;
  /** relay 内部用户 id（用于读 capability `canInteract`，不发给客户端）。 */
  readonly userId: string;
}

/** 组装一次 context 回答所需的全部事实。 */
export interface ViewerContextFacts {
  /** 分享记录。 */
  readonly share: ShareRecord;
  /** ACL 检查结果；`ok: false` 时把原因翻译成页面级原因码。 */
  readonly access: AccessResult;
  /** owner 隧道的当前连接状态（每次读都重算，不缓存）。 */
  readonly online: boolean;
  /** 分享者展示名；owner 在线时取注册值，离线时退回 owner 记录。 */
  readonly ownerDisplayName: string;
  /** 分享者的 relay 主体 id。 */
  readonly ownerSubjectId: string;
  /** 分享者 DSH 版本；只有 owner 在线时才可能知道。 */
  readonly dshVersion: string | undefined;
  /** 读者身份。 */
  readonly viewer: ViewerPrincipal;
  /**
   * 该读者此刻是否被强制「只读」：分享是 `watch-only`，或读者没有 `canInteract`。
   * 与 RPC 过滤用同一个函数（`effectiveWatchOnly`），否则页面提示和实际行为会不一致。
   */
  readonly watchOnly: boolean;
}

/**
 * 把 ACL 拒绝原因翻译成客户端能读懂的页面级原因码。
 *
 * `share-not-found` 不会到这里：handler 在 ACL 之前已经把不存在的分享答成 404。
 * @param access - ACL 检查结果。
 * @returns 原因码；分享可读时为 undefined。
 */
function reasonCodeOf(access: AccessResult): ViewerReasonCode | undefined {
  if (access.ok) return undefined;
  switch (access.reason) {
    case 'share-stopped':
      return 'share-stopped';
    case 'share-expired':
      return 'share-expired';
    case 'access-denied':
      return 'viewer-not-authorized';
    case 'share-not-found':
      return undefined;
  }
}

/**
 * 构造 context 回答体。
 *
 * 字段与客户端读取一一对应（空字符串会被客户端当作「没有该字段」，所以只在有值时写出）：
 * - `capabilities.online`：owner 是否在线，决定 `offline` 状态；
 * - `capabilities.sessionMode`：`view` / `write`，决定页面档位；
 * - `capabilities.sessionModeReason`：结束原因或无权原因；
 * - `capabilities.fork`：旧版客户端的布尔分叉开关（新版从访问快照读，不读这里）；
 * - `capabilities.policy` / `capabilities.watchOnly`：relay 自己的加法扩展，只为
 *   viewer 页面的提示脚本（`policy-notice.ts`）；DSH 客户端不读这两个字段；
 * - `ownerDisplayName` / `ownerSubjectId` / `dshVersion` / `viewer`：纯展示事实。
 * @param facts - 组装事实。
 * @returns 可直接 JSON 序列化的回答体。
 */
export function buildViewerContext(facts: ViewerContextFacts): Record<string, unknown> {
  const reason = reasonCodeOf(facts.access);
  // 无权（停止/过期/白名单拒绝）的读者只拿得到「为什么不能看」和读者自己的身份：
  // 分享者的名字、DSH 版本、在线状态、分叉开关对这些读者没有用处，少给一份就少泄露一份。
  if (!facts.access.ok) {
    return {
      capabilities: {
        sessionMode: facts.share.sessionMode,
        ...(reason === undefined ? {} : { sessionModeReason: reason }),
      },
      viewer: { subjectId: facts.viewer.actor.subjectId, displayName: facts.viewer.displayName },
    };
  }
  const capabilities: Record<string, unknown> = {
    online: facts.online,
    sessionMode: facts.share.sessionMode,
    // 旧版分支开关；新版客户端只在 sessionMode 缺失时才读它，保留只为兼容
    fork: facts.share.allowsFork,
    // relay 的加法扩展（DSH 客户端不读，viewer 页面自己的提示脚本读）：
    // 分享的访问策略和「该读者此刻是否被强制只读」。`watchOnly` 已经在 relay 里
    // 真正生效（rpc 丢弃交互 op），这里只是把同一个判定告诉页面，让它提前提示。
    policy: facts.share.policy,
    watchOnly: facts.watchOnly,
    ...(facts.ownerDisplayName === '' ? {} : { ownerDisplayName: facts.ownerDisplayName }),
    ...(reason === undefined ? {} : { sessionModeReason: reason }),
  };
  return {
    capabilities,
    ...(facts.ownerDisplayName === '' ? {} : { ownerDisplayName: facts.ownerDisplayName }),
    ...(facts.ownerSubjectId === '' ? {} : { ownerSubjectId: facts.ownerSubjectId }),
    ...(facts.dshVersion === undefined ? {} : { dshVersion: facts.dshVersion }),
    viewer: { subjectId: facts.viewer.actor.subjectId, displayName: facts.viewer.displayName },
  };
}

/** context 处理函数依赖。 */
export interface ViewerContextDeps {
  /** 按 shareId 读分享记录。 */
  readonly shareOf: (shareId: string) => ShareRecord | undefined;
  /** 按 ownerId 读 owner 记录。 */
  readonly ownerOf: (ownerId: string) => { displayName: string; subjectId: string } | undefined;
  /** owner 当前是否连着这条分享的隧道。 */
  readonly onlineOf: (shareId: string) => boolean;
  /** owner 注册时带来的展示事实；离线时返回 undefined。 */
  readonly registrationOf: (shareId: string) =>
    | { readonly ownerDisplayName: string; readonly dshVersion: string | undefined }
    | undefined;
  /** 当前时间（毫秒）。 */
  readonly now: () => number;
  /** 读者的 capability `canInteract`（`Users.capabilitiesOf(userId).canInteract`）。 */
  readonly canInteractOf: (userId: string) => boolean;
}

/**
 * 处理 `GET /__liveshare/context`。
 *
 * 认证由调用方完成（未登录已经答成 401 JSON，而不是 302——`fetch` 会跟随 302，
 * 跟随后的登录页 HTML 解析失败会被客户端当成「服务不可用」而不是「需要重新登录」）。
 * ACL 与 viewer 页面共用 `checkAccess`，不在这里另做一套判断。
 * @param req - 请求。
 * @param res - 响应。
 * @param url - 请求 URL（`shareId` 在查询串里）。
 * @param principal - 已认证读者。
 * @param deps - 依赖。
 */
export function handleViewerContext(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  principal: ViewerPrincipal,
  deps: ViewerContextDeps,
): void {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('allow', 'GET, HEAD');
    sendText(res, 405, 'method not allowed');
    return;
  }
  const shareId = url.searchParams.get('shareId') ?? '';
  const share = deps.shareOf(shareId);
  // 不存在的分享是唯一允许答 404 的情形：客户端把它显示成「链接无效」
  if (share === undefined) {
    sendJson(res, 404, { error: 'share-not-found' });
    return;
  }
  const access = checkAccess(share, principal.actor, deps.now());
  const owner = deps.ownerOf(share.ownerId);
  const registration = deps.registrationOf(shareId);
  // 名字/版本优先取当前注册（实时、最准），其次取持久化的注册事实（owner 离线时
  // 仍能显示分享者），最后退回 relay 自己的 owner 记录。
  const registeredName = registration?.ownerDisplayName ?? '';
  const persistedName = share.ownerDisplayName ?? '';
  const ownerDisplayName =
    registeredName !== '' ? registeredName : persistedName !== '' ? persistedName : (owner?.displayName ?? '');
  sendJson(
    res,
    200,
    buildViewerContext({
      share,
      access,
      // 每次读都重算隧道状态：owner 掉线后页面必须马上显示离线
      online: deps.onlineOf(shareId),
      ownerDisplayName,
      ownerSubjectId: owner?.subjectId ?? '',
      dshVersion: registration?.dshVersion ?? share.dshVersion,
      viewer: principal,
      // 与 RPC 过滤用同一个判定（`main.ts` 的 `__share/rpc` 分支）：页面提示
      // 必须和真实过滤一致，否则要么提前吓到读者，要么承诺一个会被丢弃的输入。
      watchOnly: effectiveWatchOnly(
        share.policy,
        deps.canInteractOf(principal.userId),
      ),
    }),
  );
}
