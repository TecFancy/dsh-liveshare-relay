/**
 * 分享目录：`GET /`（不带 `shareId` 时）。
 *
 * DSH viewer 页面的「回到分享列表」和品牌链接都指向 relay 的 `/`。自研 relay 没有
 * owner 端的分享管理界面，所以这里提供一个最小目录：只列**当前登录账号自己**的、
 * 仍然可用的分享。别的账号的分享不出现在列表里，避免目录本身变成信息泄露面。
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import { sendHtml, sendText, sendRedirect } from '../http/index.js';
import type { SharePolicy, ShareRecord } from '../store/index.js';
import {
  directoryPolicyTexts,
  viewerLocaleFromAcceptLanguage,
  type ViewerLocale,
} from './messages.js';

/** 目录页依赖。 */
export interface ShareDirectoryDeps {
  /** 按 ownerId 列出该账号的分享。 */
  readonly sharesOf: (ownerId: string) => readonly ShareRecord[];
  /** owner 当前是否在线（决定状态点）。 */
  readonly onlineOf: (shareId: string) => boolean;
  /** 当前时间（毫秒），用于过滤已过期分享。 */
  readonly now: () => number;
}

/** 目录页里展示一个分享所需的最小投影。 */
interface DirectoryEntry {
  readonly shareId: string;
  readonly title: string;
  readonly online: boolean;
  readonly createdAt: number;
  /** 分享的访问策略：`watch-only` 时在条目上显示「只读」徽标。 */
  readonly policy: SharePolicy;
}

/** HTML 转义：目录里所有文本都来自分享记录，必须转义。 */
function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;')
    .replace(/'/gu, '&#39;');
}

/**
 * 从分享记录投影出目录条目：过滤停止和过期的分享，标题为空时退回会话标题。
 * @param shares - 该账号的分享。
 * @param onlineOf - 在线判断。
 * @param now - 当前时间。
 * @returns 可展示的条目。
 */
function entriesOf(
  shares: readonly ShareRecord[],
  onlineOf: (shareId: string) => boolean,
  now: number,
): DirectoryEntry[] {
  const entries: DirectoryEntry[] = [];
  for (const share of shares) {
    if (share.stopped) continue;
    if (share.expiresAt !== undefined && share.expiresAt <= now) continue;
    // DSH 创建分享前会先发一条探测分享（shareId 形如 test-*，sessionTitle 直接是
    // sessionId）。它不是给人用的链接，出现在目录里只会是噪音。
    if (share.sessionTitle === share.sessionId) continue;
    const title = share.sessionTitle !== '' ? share.sessionTitle : '未命名会话';
    entries.push({
      shareId: share.shareId,
      title,
      online: onlineOf(share.shareId),
      createdAt: share.createdAt,
      policy: share.policy,
    });
  }
  return entries;
}

/**
 * 渲染目录页。
 * @param displayName - 当前账号展示名。
 * @param entries - 分享条目。
 * @param locale - 文案语言（按请求的 `Accept-Language`；页面本身是 `zh-CN`，兜底 `zh`）。
 * @returns 完整 HTML。
 */
export function renderShareDirectory(
  displayName: string,
  entries: readonly DirectoryEntry[],
  locale: ViewerLocale = 'zh',
): string {
  const policyTexts = directoryPolicyTexts(locale);
  const rows =
    entries.length === 0
      ? '<p class="empty">这个账号还没有可用的分享。</p>'
      : `<ul class="list">${entries
          .map((entry) => {
            const href = `/?shareId=${encodeURIComponent(entry.shareId)}`;
            const when = new Date(entry.createdAt).toLocaleString('zh-CN', { hour12: false });
            const state = entry.online ? '<span class="dot online"></span>在线' : '<span class="dot"></span>离线';
            // 分享策略直接标在条目上：所有者一眼看到哪些链接是「只能看」。
            const policy =
              entry.policy === 'watch-only'
                ? `<span class="policy" title="${escapeHtml(policyTexts.title)}">${escapeHtml(policyTexts.badge)}</span>`
                : '';
            return `<li><a href="${escapeHtml(href)}">${escapeHtml(entry.title)}</a>`
              + `<span class="meta">${policy}${state} · ${escapeHtml(when)}</span></li>`;
          })
          .join('')}</ul>`;
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LiveShare 分享列表</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
         font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
         background: #0b0d12; color: #e8ecf4; }
  main { width: min(42rem, calc(100vw - 3rem)); padding: 2rem; border-radius: 14px;
         background: #141821; border: 1px solid #232a38; }
  h1 { font-size: 1.2rem; margin: 0 0 .4rem; }
  p.lede { margin: 0 0 1.2rem; color: #9aa6bd; }
  ul.list { list-style: none; margin: 0; padding: 0; display: grid; gap: .6rem; }
  li { display: grid; gap: .15rem; padding: .7rem .9rem; border-radius: 10px;
       background: #10141c; border: 1px solid #202634; }
  a { color: #8ab4ff; text-decoration: none; font-weight: 600; overflow-wrap: anywhere; }
  a:hover { text-decoration: underline; }
  .meta { color: #7d8aa3; font-size: .82rem; display: flex; align-items: center; gap: .35rem; }
  .dot { width: .5rem; height: .5rem; border-radius: 50%; background: #5b6472; display: inline-block; }
  .dot.online { background: #3ddc84; }
  .policy { padding: .05rem .45rem; border-radius: 999px; background: #2a3346; color: #cbd5e8;
            font-size: .78rem; white-space: nowrap; }
  .empty { color: #9aa6bd; margin: .4rem 0 0; }
</style>
</head>
<body>
<main>
  <h1>LiveShare 分享列表</h1>
  <p class="lede">${escapeHtml(displayName)} 的分享（只显示本账号自己的、未停止且未过期的链接）</p>
  ${rows}
  <p class="meta"><a href="/__liveshare/profile">Profile</a></p>
</main>
</body>
</html>`;
}

/**
 * 处理分享目录请求。
 *
 * 未登录由调用方重定向到登录页；这里只处理已登录账号。
 * @param req - 请求。
 * @param res - 响应。
 * @param principal - 当前登录账号（ownerId 用于筛分享，displayName 用于显示）。
 * @param deps - 依赖。
 */
export function handleShareDirectory(
  req: IncomingMessage,
  res: ServerResponse,
  principal: { readonly ownerId: string; readonly displayName: string },
  deps: ShareDirectoryDeps,
): void {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('allow', 'GET, HEAD');
    sendText(res, 405, 'method not allowed');
    return;
  }
  const entries = entriesOf(deps.sharesOf(principal.ownerId), deps.onlineOf, deps.now());
  // 页面本身固定 zh-CN：Accept-Language 没给出可用语言（含 undici 的 `*`）时沿用中文。
  const locale: ViewerLocale = viewerLocaleFromAcceptLanguage(
    req.headers['accept-language'],
    'zh',
  );
  sendHtml(res, 200, renderShareDirectory(principal.displayName, entries, locale));
}

/**
 * 未登录访问目录时跳转登录页，并回到目录。
 * @param res - 响应。
 */
export function redirectToViewerLogin(res: ServerResponse): void {
  sendRedirect(res, 302, '/__liveshare/viewer-login?returnTo=%2F');
}
