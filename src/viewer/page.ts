/**
 * viewer 页面：从 owner 取回 HTML，注入 carrier，返回给浏览器。
 *
 * relay 不渲染自己的 UI——它取回 owner 的 DSH 页面，在前面插一段 carrier 脚本，
 * 让浏览器的请求能通过 relay 转发回 owner。这是协议规定的做法。
 */

import type { IncomingMessage, ServerResponse } from 'node:http';
import { viewerCarrierScript, type ViewerCarrierOptions } from '@deepseek-ai/dsh-experimental-liveshare-protocol';
import { sendHtml, sendText } from '../http/index.js';
import type { TunnelManager } from '../owner/tunnel.js';
import {
  viewerPolicyNoticeScript,
  type ViewerPolicyState,
} from './policy-notice.js';

/** 允许的页面资源路径前缀。 */
const ASSET_PREFIXES = ['assets/', 'plugins/'] as const;

/** 允许的顶层文件（精确匹配）。 */
const TOP_LEVEL_FILES = ['manifest.webmanifest', 'favicon.svg', 'favicon-dark.svg'] as const;

/** 源映射后缀：绝不能发给访客，否则会泄露 owner 的原始源码。 */
const SOURCE_MAP_PATTERN = /\.map(?:[?&]|$)/u;

/**
 * 判断一个路径是否是允许的页面资源。
 *
 * 与 owner 侧 `viewer-dispatch.ts:704` 的 `isViewerAssetPath` 保持一致。
 * 两边必须用同一套规则，否则会出现「relay 放行、owner 拒绝」或反过来的不一致。
 * @param path - 页面相对路径。
 * @returns 是否允许。
 */
export function isViewerAssetPath(path: string): boolean {
  if (path === '') return true;
  if (path === 'index.html') return true;
  // 源映射检查要在解码前后都做，防止 `%2e%6dap` 这类绕过
  if (SOURCE_MAP_PATTERN.test(path)) return false;
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return false;
  }
  if (SOURCE_MAP_PATTERN.test(decoded)) return false;
  // 路径穿越检查：解码后任何 `..` 段都拒绝。
  // owner 侧也会检查，但 relay 不该把明显恶意的路径转发过去。
  const pathname = decoded.split('?')[0] ?? '';
  if (pathname.split('/').some((segment) => segment === '..')) return false;
  if (pathname.includes('\\')) return false;
  if (ASSET_PREFIXES.some((prefix) => pathname.startsWith(prefix))) return true;
  return TOP_LEVEL_FILES.some((name) => pathname === name);
}

/** viewer 页面的依赖。 */
export interface ViewerPageDeps {
  readonly tunnel: TunnelManager;
  readonly basePath: string;
  /** 读超时，必须小于 owner 的 10 秒读预算。 */
  readonly readTimeoutMs: number;
  /** asset 缓存，按字节数限制。 */
  readonly cache: import('./cache.js').AssetCache;
  readonly now: () => number;
}

/** 从 owner 取回一个资源的结果。 */
interface AssetResult {
  readonly status: number;
  readonly contentType: string;
  readonly bytes: Buffer;
}

/**
 * 从 owner 取回一个页面资源。
 * @param shareId - 分享 id。
 * @param path - 页面相对路径（空串表示文档本身）。
 * @param actor - 访客身份。
 * @param deps - 依赖。
 * @returns 资源，或 undefined 表示取不到。
 */
async function fetchAsset(
  shareId: string,
  path: string,
  actor: { providerId: string; tenantId: string; subjectId: string },
  deps: ViewerPageDeps,
): Promise<AssetResult | undefined> {
  // 先查缓存
  const cached = deps.cache.get(shareId, path, deps.now());
  if (cached !== undefined) {
    return { status: 200, contentType: cached.contentType, bytes: cached.bytes };
  }
  try {
    const answer = await deps.tunnel.forward(shareId, { op: 'asset', path }, actor);
    if (answer.status !== 200) {
      // 记录 owner 的拒绝原因，否则页面只显示「host is offline」，无法定位
      process.stderr.write(
        `relay: asset refused share=${shareId} path=${JSON.stringify(path)} status=${String(answer.status)} body=${JSON.stringify(answer.body)?.slice(0, 300)}\n`,
      );
      return undefined;
    }
    const body = answer.body;
    if (typeof body !== 'object' || body === null) {
      process.stderr.write(`relay: asset body not an object share=${shareId} path=${JSON.stringify(path)}\n`);
      return undefined;
    }
    const record = body as Record<string, unknown>;
    if (typeof record['base64'] !== 'string') {
      process.stderr.write(
        `relay: asset body has no base64 share=${shareId} path=${JSON.stringify(path)} keys=${Object.keys(record).join(',')}\n`,
      );
      return undefined;
    }
    const bytes = Buffer.from(record['base64'], 'base64');
    const contentType =
      typeof record['contentType'] === 'string' ? record['contentType'] : 'application/octet-stream';
    // 写入缓存（超过上限的会被自动丢弃）
    deps.cache.set(shareId, path, bytes, contentType, deps.now());
    return { status: 200, contentType, bytes };
  } catch (error) {
    process.stderr.write(
      `relay: asset forward failed share=${shareId} path=${JSON.stringify(path)} error=${error instanceof Error ? error.message : String(error)}\n`,
    );
    return undefined;
  }
}

/**
 * 把脚本注入 HTML 的 `<head>` 最前面，按数组顺序拼接。
 *
 * carrier 必须排在最前：它在 shell 入口之前执行，否则 Connection 插件找不到
 * `__DSH_TRANSPORT__`。提示脚本排在后面，但仍在 head 里，保证它先于页面代码注册。
 * @param html - owner 的页面。
 * @param scripts - 脚本内容（不含 `<script>` 标签）。
 * @returns 注入后的页面。
 */
export function injectHeadScripts(
  html: string,
  scripts: readonly string[],
): string {
  // 每个脚本都转义 `</script` 防止提前闭合（数据里出现 `</script>` 也不能逃出标签）
  const tags = scripts
    .map((script) => `<script>${script.replace(/<\/script/giu, '<\\/script')}</script>`)
    .join('');
  const headMatch = /<head\b[^>]*>/iu.exec(html);
  if (headMatch === null) {
    // 没有 head 就放在最前面
    return tags + html;
  }
  const insertAt = headMatch.index + headMatch[0].length;
  return html.slice(0, insertAt) + tags + html.slice(insertAt);
}

/**
 * 处理 viewer 页面请求。
 *
 * 除了 carrier，还会注入「策略提示」脚本：DSH 自己不知道分享策略，只有 relay 能提前
 * 告诉访客「只能看」。两个脚本都进 `<head>`，carrier 在前。
 * @param req - 请求。
 * @param res - 响应。
 * @param shareId - 分享 id。
 * @param sessionId - 会话 id（来自 owner 的注册信息）。
 * @param actor - 访客身份。
 * @param policy - 该访客此刻生效的策略状态（决定是否显示提示）。
 * @param deps - 依赖。
 */
export async function handleViewerPage(
  req: IncomingMessage,
  res: ServerResponse,
  shareId: string,
  sessionId: string,
  actor: { providerId: string; tenantId: string; subjectId: string },
  policy: ViewerPolicyState,
  deps: ViewerPageDeps,
): Promise<void> {
  const document = await fetchAsset(shareId, '', actor, deps);
  if (document === undefined) {
    sendText(res, 503, 'the host is offline or the page could not be loaded');
    return;
  }
  const html = document.bytes.toString('utf8');
  const carrierOptions: ViewerCarrierOptions = {
    basePath: deps.basePath,
    shareId,
    // sessionId 来自 owner 的注册信息，页面用它打开正确的会话
    sessionId,
    readTimeoutMs: deps.readTimeoutMs,
  };
  const carrier = viewerCarrierScript(carrierOptions);
  const notice = viewerPolicyNoticeScript({
    basePath: deps.basePath,
    shareId,
    policy: policy.policy,
    watchOnly: policy.watchOnly,
  });
  sendHtml(res, 200, injectHeadScripts(html, [carrier, notice]));
}

/**
 * 处理 viewer 资源请求。
 * @param req - 请求。
 * @param res - 响应。
 * @param shareId - 分享 id。
 * @param path - 页面相对路径。
 * @param actor - 访客身份。
 * @param deps - 依赖。
 */
export async function handleViewerAsset(
  req: IncomingMessage,
  res: ServerResponse,
  shareId: string,
  path: string,
  actor: { providerId: string; tenantId: string; subjectId: string },
  deps: ViewerPageDeps,
): Promise<void> {
  if (!isViewerAssetPath(path)) {
    sendText(res, 404, 'not found');
    return;
  }
  const asset = await fetchAsset(shareId, path, actor, deps);
  if (asset === undefined) {
    sendText(res, 404, 'not found');
    return;
  }
  res.writeHead(200, {
    'content-type': asset.contentType,
    'content-length': String(asset.bytes.byteLength),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(req.method === 'HEAD' ? undefined : asset.bytes);
}
