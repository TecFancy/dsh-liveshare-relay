/**
 * session 与限速测试：分域隔离、CSRF、限速窗口。
 */

import { describe, expect, it, beforeEach } from 'vitest';
import { openStores, type Stores } from '../src/store/index.js';
import { SessionService, readCookie, buildSetCookie, buildClearCookie, COOKIE_NAMES } from '../src/auth/session.js';
import { RateLimiter } from '../src/auth/rate-limit.js';

let stores: Stores;
let sessions: SessionService;

beforeEach(() => {
  stores = openStores(':memory:');
  sessions = new SessionService(stores.sessions, 3_600_000);
});

describe('SessionService', () => {
  it('签发并校验 viewer session', () => {
    const issued = sessions.issue('user-1', 'viewer', 1_000);
    const record = sessions.verify(issued.token, 'viewer', 2_000);
    expect(record?.userId).toBe('user-1');
    expect(record?.scope).toBe('viewer');
  });

  it('viewer session 不能当 owner session 用', () => {
    const issued = sessions.issue('user-1', 'viewer', 1_000);
    expect(sessions.verify(issued.token, 'owner', 2_000)).toBeUndefined();
  });

  it('owner session 不能当 viewer session 用', () => {
    const issued = sessions.issue('user-1', 'owner', 1_000);
    expect(sessions.verify(issued.token, 'viewer', 2_000)).toBeUndefined();
  });

  it('过期 session 校验失败', () => {
    const issued = sessions.issue('user-1', 'viewer', 1_000);
    expect(sessions.verify(issued.token, 'viewer', 1_000 + 3_600_000)).toBeUndefined();
  });

  it('空 token 校验失败', () => {
    expect(sessions.verify('', 'viewer', 1_000)).toBeUndefined();
  });

  it('伪造 token 校验失败', () => {
    sessions.issue('user-1', 'viewer', 1_000);
    expect(sessions.verify('forged-token', 'viewer', 2_000)).toBeUndefined();
  });

  it('CSRF 校验', () => {
    const issued = sessions.issue('user-1', 'viewer', 1_000);
    const record = sessions.verify(issued.token, 'viewer', 2_000);
    expect(record).toBeDefined();
    if (record === undefined) return;
    expect(sessions.verifyCsrf(record, issued.csrfToken)).toBe(true);
    expect(sessions.verifyCsrf(record, 'wrong')).toBe(false);
    expect(sessions.verifyCsrf(record, '')).toBe(false);
  });

  it('登出后 session 失效', () => {
    const issued = sessions.issue('user-1', 'viewer', 1_000);
    sessions.revoke(issued.token);
    expect(sessions.verify(issued.token, 'viewer', 2_000)).toBeUndefined();
  });

  it('每次签发的 token 都不同', () => {
    const a = sessions.issue('user-1', 'viewer', 1_000);
    const b = sessions.issue('user-1', 'viewer', 1_000);
    expect(a.token).not.toBe(b.token);
    expect(a.csrfToken).not.toBe(b.csrfToken);
  });
});

describe('cookie 工具', () => {
  it('从 Cookie 头读取', () => {
    expect(readCookie('a=1; relay_viewer_session=abc; b=2', 'relay_viewer_session')).toBe('abc');
  });

  it('读取不存在的 cookie 返回空串', () => {
    expect(readCookie('a=1', 'missing')).toBe('');
    expect(readCookie(undefined, 'x')).toBe('');
  });

  it('解码 URL 编码的值', () => {
    expect(readCookie('x=a%20b', 'x')).toBe('a b');
  });

  it('构造 Set-Cookie 带安全属性', () => {
    const cookie = buildSetCookie('sess', 'value', { maxAgeSeconds: 3600, secure: true });
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('Max-Age=3600');
    expect(cookie).toContain('Path=/');
  });

  it('非 Secure 环境不带 Secure 属性', () => {
    const cookie = buildSetCookie('sess', 'value', { maxAgeSeconds: 3600, secure: false });
    expect(cookie).not.toContain('Secure');
  });

  it('清除 cookie 用 Max-Age=0', () => {
    expect(buildClearCookie('sess', { secure: true })).toContain('Max-Age=0');
  });

  it('两类 session 的 cookie 名不同', () => {
    expect(COOKIE_NAMES.owner).not.toBe(COOKIE_NAMES.viewer);
  });
});

describe('RateLimiter', () => {
  it('未达阈值不锁定', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.recordFailure('user', 2_000);
    expect(limiter.isBlocked('user', 3_000)).toBe(false);
  });

  it('达到阈值后锁定', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.recordFailure('user', 2_000);
    limiter.recordFailure('user', 3_000);
    expect(limiter.isBlocked('user', 4_000)).toBe(true);
  });

  it('窗口过期后解锁', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.recordFailure('user', 2_000);
    limiter.recordFailure('user', 3_000);
    expect(limiter.isBlocked('user', 61_001)).toBe(false);
  });

  it('成功后清空失败记录', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.recordFailure('user', 2_000);
    limiter.recordSuccess('user');
    expect(limiter.isBlocked('user', 3_000)).toBe(false);
  });

  it('不同 key 互不影响', () => {
    const limiter = new RateLimiter(2, 60_000);
    limiter.recordFailure('a', 1_000);
    limiter.recordFailure('a', 2_000);
    expect(limiter.isBlocked('a', 3_000)).toBe(true);
    expect(limiter.isBlocked('b', 3_000)).toBe(false);
  });

  it('retryAfterMs 给出剩余等待时间', () => {
    const limiter = new RateLimiter(2, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.recordFailure('user', 2_000);
    expect(limiter.retryAfterMs('user', 3_000)).toBe(58_000);
    expect(limiter.retryAfterMs('user', 61_000)).toBe(0);
  });

  it('prune 清理空桶', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('user', 1_000);
    limiter.prune(100_000);
    expect(limiter.isBlocked('user', 100_000)).toBe(false);
  });
});

describe('RateLimiter 内存管理', () => {
  it('prune 后空桶被删除，size 归零', () => {
    const limiter = new RateLimiter(3, 60_000);
    for (let i = 0; i < 100; i++) limiter.recordFailure(`ip-${String(i)}`, 1_000);
    expect(limiter.size).toBe(100);
    limiter.prune(100_000);
    expect(limiter.size).toBe(0);
  });

  it('未过期的桶在 prune 后保留', () => {
    const limiter = new RateLimiter(3, 60_000);
    limiter.recordFailure('active', 50_000);
    limiter.prune(51_000);
    expect(limiter.size).toBe(1);
  });
});
