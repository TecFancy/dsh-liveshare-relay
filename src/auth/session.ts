/**
 * Web session：owner、viewer 和 admin 三类会话，严格分域。
 *
 * 分域是安全边界：viewer 的 cookie 不能兑换 owner credential，
 * owner 的 cookie 不能访问访客页面，管理面板的 cookie 也不能打开
 * owner/viewer 的入口。三类会话用不同的 cookie 名和不同的 scope 值。
 */

import { randomToken, safeEqual } from '../shared/crypto.js';
import { hashToken, type SessionStore, type SessionRecord } from '../store/index.js';

/** session 的作用域。 */
export type SessionScope = 'owner' | 'viewer' | 'admin';

/** 各类 session 的 cookie 名，刻意不同。 */
export const COOKIE_NAMES: Readonly<Record<SessionScope, string>> = {
  owner: 'relay_owner_session',
  viewer: 'relay_viewer_session',
  admin: 'relay_admin_session',
};

/** 一个已签发的 session。 */
export interface IssuedSession {
  /** 明文 session token，只返回给调用方一次，之后只存哈希。 */
  readonly token: string;
  /** CSRF token，写进表单或响应头。 */
  readonly csrfToken: string;
  /** 过期时间（毫秒时间戳）。 */
  readonly expiresAt: number;
}

/** session 服务。 */
export class SessionService {
  constructor(
    private readonly store: SessionStore,
    private readonly ttlMs: number,
  ) {}

  /**
   * 签发一个新 session。
   * @param userId - 用户 id。
   * @param scope - 作用域。
   * @param now - 当前时间。
   * @returns 明文 token 和 CSRF token。
   */
  issue(userId: string, scope: SessionScope, now: number): IssuedSession {
    const token = randomToken(32);
    const csrfToken = randomToken(24);
    const expiresAt = now + this.ttlMs;
    this.store.save({
      sessionHash: hashToken(token),
      userId,
      scope,
      csrfToken,
      expiresAt,
    });
    return { token, csrfToken, expiresAt };
  }

  /**
   * 校验一个 session token。
   *
   * scope 必须精确匹配：一个 viewer session 不能当 owner session 用。
   * @param token - 明文 token。
   * @param scope - 期望的作用域。
   * @param now - 当前时间。
   * @returns session 记录，或 undefined。
   */
  verify(token: string, scope: SessionScope, now: number): SessionRecord | undefined {
    if (token === '') return undefined;
    const record = this.store.get(hashToken(token), now);
    if (record === undefined) return undefined;
    if (record.scope !== scope) return undefined;
    return record;
  }

  /**
   * 校验 CSRF token。
   * @param record - session 记录。
   * @param presented - 请求带来的 CSRF token。
   * @returns 是否匹配。
   */
  verifyCsrf(record: SessionRecord, presented: string): boolean {
    if (presented === '') return false;
    return safeEqual(record.csrfToken, presented);
  }

  /** 登出：删除 session。 */
  revoke(token: string): void {
    this.store.delete(hashToken(token));
  }

  /**
   * 撤销某个用户的全部 session。
   *
   * 用于 `disable`、`banned`、撤销 `admin` 角色、重置密码、删除账号以及
   * 个人资料页的「退出所有会话」：权限或密码变化后，旧的 cookie 不应继续有效。
   * @param userId - id 用户。
   */
  revokeUser(userId: string): void {
    this.store.deleteByUser(userId);
  }

  /** 清理过期 session。 */
  prune(now: number): void {
    this.store.prune(now);
  }
}

/**
 * 从 Cookie 头里取出指定名字的值。
 * @param header - `Cookie` 请求头。
 * @param name - cookie 名。
 * @returns 值，或空字符串。
 */
export function readCookie(header: string | undefined, name: string): string {
  if (header === undefined || header === '') return '';
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(eq + 1).trim());
    } catch {
      return '';
    }
  }
  return '';
}

/**
 * 构造一个 Set-Cookie 头。
 * @param name - cookie 名。
 * @param value - 值。
 * @param options - 过期秒数、是否 Secure、Path。
 * @returns 可直接写进响应头的字符串。
 */
export function buildSetCookie(
  name: string,
  value: string,
  options: { maxAgeSeconds: number; secure: boolean; path?: string },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path ?? '/'}`,
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${String(options.maxAgeSeconds)}`,
  ];
  if (options.secure) parts.push('Secure');
  return parts.join('; ');
}

/** 构造一个清除 cookie 的头。 */
export function buildClearCookie(name: string, options: { secure: boolean; path?: string }): string {
  return buildSetCookie(name, '', { maxAgeSeconds: 0, secure: options.secure, ...(options.path === undefined ? {} : { path: options.path }) });
}
