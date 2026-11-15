/**
 * 真实 HTTP 与 WebSocket 测试。
 *
 * 这些测试启动真实服务、发真实请求——单元测试无法覆盖认证链路的完整性。
 * Kimi 的 P2 复核指出「没有任何真实 HTTP/upgrade 测试」是最大缺口，这个文件补上。
 */

import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { WebSocket } from 'ws';
import { createRelay, type Relay } from '../src/main.js';
import { loadConfig } from '../src/config/index.js';
import { hashPassword } from '../src/auth/users.js';

let relay: Relay;
let baseUrl: string;
let dir: string;
let ownerCookie: string;
let viewerCookie: string;
let credential: string;

const OWNER_PASSWORD = 'owner-password-123';
const VIEWER_PASSWORD = 'viewer-password-456';

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'relay-http-'));
  const usersFile = join(dir, 'users.yaml');
  const ownerHash = await hashPassword(OWNER_PASSWORD);
  const viewerHash = await hashPassword(VIEWER_PASSWORD);
  writeFileSync(
    usersFile,
    `users:
  alice:
    subjectId: alice
    displayName: Alice
    password: ${ownerHash}
    roles:
      - owner
      - viewer
  bob:
    subjectId: bob
    displayName: Bob
    password: ${viewerHash}
    roles:
      - viewer
`,
    'utf8',
  );

  const config = loadConfig({
    RELAY_SIGNING_SECRET: randomBytes(32).toString('base64url'),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, 'relay.db'),
    // 用高位随机端口，避免和真实服务冲突
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: '127.0.0.1',
  } as NodeJS.ProcessEnv);

  relay = createRelay(config);
  const { port } = await relay.listen();
  baseUrl = `http://127.0.0.1:${String(port)}`;

  // 登录 owner
  const loginRes = await fetch(`${baseUrl}/__liveshare/owner-login`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ user: 'alice', password: OWNER_PASSWORD, returnTo: '/' }),
    redirect: 'manual',
  });
  ownerCookie = extractCookie(loginRes, 'relay_owner_session');

  // 登录 viewer
  const viewerRes = await fetch(`${baseUrl}/__liveshare/viewer-login`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ user: 'bob', password: VIEWER_PASSWORD, returnTo: '/' }),
    redirect: 'manual',
  });
  viewerCookie = extractCookie(viewerRes, 'relay_viewer_session');

  // 走完整授权链路拿 credential
  const verifier = randomBytes(32).toString('base64url');
  const challenge = (await import('node:crypto')).createHash('sha256').update(verifier).digest('base64url');

  // 先 GET 授权页拿 CSRF token
  const pageRes = await fetch(
    `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent('http://127.0.0.1:3080')}`,
    { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
  );
  const pageHtml = await pageRes.text();
  const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
  const csrf = csrfMatch?.[1] ?? '';

  const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `relay_owner_session=${ownerCookie}` },
    body: new URLSearchParams({
      state: 's1',
      code_challenge: challenge,
      instance: 'inst1',
      origin: 'http://127.0.0.1:3080',
      csrf,
    }),
  });
  const authHtml = await authRes.text();
  const codeMatch = /"code":"([^"]+)"/u.exec(authHtml);
  const code = codeMatch?.[1] ?? '';

  const credRes = await fetch(`${baseUrl}/__liveshare/owner-credential`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ code, code_verifier: verifier, instanceKey: 'inst1' }),
  });
  const credBody = (await credRes.json()) as { credential?: string };
  credential = credBody.credential ?? '';
});

afterAll(async () => {
  await relay.close();
  rmSync(dir, { recursive: true, force: true });
});

function extractCookie(res: Response, name: string): string {
  const raw = res.headers.get('set-cookie') ?? '';
  const match = new RegExp(`${name}=([^;]+)`, 'u').exec(raw);
  return match?.[1] ?? '';
}

describe('匿名攻击（第三方漏洞）', () => {
  it('匿名 POST owner-authorize 返回 401', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        state: 's',
        code_challenge: 'c',
        instance: 'i',
        origin: 'http://a.com',
      }),
    });
    expect(res.status).toBe(401);
  });

  it('匿名 GET owner-credential 只返回 supported，不签发', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-credential`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { supported?: unknown; credential?: unknown };
    expect(body.supported).toBe(true);
    expect(body.credential).toBeUndefined();
  });

  it('匿名 GET requests 返回 401', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/requests?shareId=x`, {
      headers: { authorization: 'Bearer anything' },
    });
    expect(res.status).toBe(401);
  });

  it('匿名 DELETE 不存在的分享返回 404（幂等语义，不泄露存在性）', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=x`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer anything' },
    });
    // 不存在的分享返回 404 是幂等删除语义；对存在的分享才需要 403
    expect(res.status).toBe(404);
  });

  it('匿名 DELETE 存在的分享返回 403', async () => {
    // 先由合法 owner 创建一个分享
    await fetch(`${baseUrl}/__liveshare/share/claim?shareId=delete-target`, {
      method: 'POST',
      headers: { authorization: 'Bearer t', 'x-liveshare-owner-credential': credential },
    });
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=delete-target`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer anything' },
    });
    expect(res.status).toBe(403);
  });

  it('匿名 POST claim 返回 401', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share/claim?shareId=x`, {
      method: 'POST',
      headers: { authorization: 'Bearer anything' },
    });
    expect(res.status).toBe(401);
  });
});

describe('授权链路', () => {
  it('credential 能被 owner 侧解析', () => {
    expect(credential).not.toBe('');
    const dot = credential.lastIndexOf('.');
    const payload = JSON.parse(Buffer.from(credential.slice(0, dot), 'base64url').toString('utf8')) as {
      subjectId?: string;
      expiresAt?: number;
    };
    expect(payload.subjectId).toBe('alice');
    expect(typeof payload.expiresAt).toBe('number');
  });

  it('带 credential 的 GET requests 成功', async () => {
    // 先 claim 一个分享
    await fetch(`${baseUrl}/__liveshare/share/claim?shareId=share-a`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-a', 'x-liveshare-owner-credential': credential },
    });
    const res = await fetch(`${baseUrl}/__liveshare/requests?shareId=share-a`, {
      headers: { authorization: 'Bearer token-a', 'x-liveshare-owner-credential': credential },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { accessMode?: string; version?: number };
    expect(body.accessMode).toBe('open');
    expect(typeof body.version).toBe('number');
  });

  it('claim 返回 claimed: true', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share/claim?shareId=share-b`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-b', 'x-liveshare-owner-credential': credential },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { claimed?: unknown };
    expect(body.claimed).toBe(true);
  });

  it('DELETE 不存在的分享返回 404（幂等成功）', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=never-existed`, {
      method: 'DELETE',
      headers: { authorization: 'Bearer token-c', 'x-liveshare-owner-credential': credential },
    });
    expect(res.status).toBe(404);
  });
});

describe('WebSocket upgrade 认证', () => {
  function upgradeUrl(shareId: string): string {
    const url = new URL(`${baseUrl.replace('http', 'ws')}/__tunnel_gateway__`);
    url.searchParams.set('shareId', shareId);
    url.searchParams.set('sessionId', 'sess-1');
    url.searchParams.set('protocolVersion', '1');
    url.searchParams.set('accessMode', 'open');
    return url.href;
  }

  async function tryConnect(url: string, headers: Record<string, string>): Promise<number> {
    return new Promise((resolve) => {
      const ws = new WebSocket(url, { headers });
      const timer = setTimeout(() => {
        ws.terminate();
        resolve(-1);
      }, 3_000);
      ws.on('open', () => {
        clearTimeout(timer);
        ws.close();
        resolve(101);
      });
      ws.on('unexpected-response', (_req, res) => {
        clearTimeout(timer);
        resolve(res.statusCode ?? -2);
      });
      ws.on('error', () => {
        clearTimeout(timer);
        resolve(-3);
      });
    });
  }

  it('无 credential 的 upgrade 被拒绝', async () => {
    const status = await tryConnect(upgradeUrl('ws-share-1'), { authorization: 'Bearer anything' });
    expect(status).toBe(401);
  });

  it('无 Bearer 的 upgrade 被拒绝', async () => {
    const status = await tryConnect(upgradeUrl('ws-share-2'), {
      'x-liveshare-owner-credential': credential,
    });
    expect(status).toBe(401);
  });

  it('伪造 credential 的 upgrade 被拒绝', async () => {
    const status = await tryConnect(upgradeUrl('ws-share-3'), {
      authorization: 'Bearer anything',
      'x-liveshare-owner-credential': 'forged.credential',
    });
    expect(status).toBe(401);
  });

  it('有效 credential 的 upgrade 成功', async () => {
    const status = await tryConnect(upgradeUrl('ws-share-4'), {
      authorization: 'Bearer valid-token',
      'x-liveshare-owner-credential': credential,
    });
    expect(status).toBe(101);
  });

  it('协议版本不匹配返回 426', async () => {
    const url = new URL(upgradeUrl('ws-share-5'));
    url.searchParams.set('protocolVersion', '2');
    const status = await tryConnect(url.href, {
      authorization: 'Bearer valid-token',
      'x-liveshare-owner-credential': credential,
    });
    expect(status).toBe(426);
  });
});

describe('viewer 访问控制', () => {
  it('未登录访问 viewer 页面返回 302', async () => {
    const res = await fetch(`${baseUrl}/?shareId=share-a`, { redirect: 'manual' });
    expect(res.status).toBe(302);
  });

  it('未登录访问 RPC 返回 401', async () => {
    const res = await fetch(`${baseUrl}/__share/rpc?shareId=share-a`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ op: 'call', path: '/x' }),
    });
    expect(res.status).toBe(401);
  });

  it('已登录 viewer 访问不存在的分享返回 404', async () => {
    const res = await fetch(`${baseUrl}/?shareId=nonexistent`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
      redirect: 'manual',
    });
    expect(res.status).toBe(404);
  });

  it('owner cookie 不能当 viewer cookie 用', async () => {
    const res = await fetch(`${baseUrl}/?shareId=share-a`, {
      headers: { cookie: `relay_owner_session=${ownerCookie}` },
      redirect: 'manual',
    });
    // owner session 不是 viewer session，应该跳转到 viewer 登录
    expect(res.status).toBe(302);
  });
});

describe('CSRF 防护', () => {
  it('缺 CSRF token 的授权提交被拒绝', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `relay_owner_session=${ownerCookie}` },
      body: new URLSearchParams({
        state: 's',
        code_challenge: 'c',
        instance: 'i',
        origin: 'http://a.com',
      }),
    });
    expect(res.status).toBe(403);
  });

  it('错误 CSRF token 的授权提交被拒绝', async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `relay_owner_session=${ownerCookie}` },
      body: new URLSearchParams({
        state: 's',
        code_challenge: 'c',
        instance: 'i',
        origin: 'http://a.com',
        csrf: 'wrong-token',
      }),
    });
    expect(res.status).toBe(403);
  });
});

describe('授权页未登录时跳转（修复 Sign in required）', () => {
  it('未登录访问授权页返回 302 到登录页', async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent('http://a.com')}`,
      { redirect: 'manual' },
    );
    expect(res.status).toBe(302);
    const location = res.headers.get('location') ?? '';
    expect(location).toContain('/__liveshare/owner-login');
    expect(location).toContain('returnTo=');
  });

  it('登录后访问授权页返回 200', async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent('http://a.com')}`,
      { headers: { cookie: `relay_owner_session=${ownerCookie}` }, redirect: 'manual' },
    );
    expect(res.status).toBe(200);
  });

  it('登录页的 returnTo 指向授权页', async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent('http://a.com')}`,
      { redirect: 'manual' },
    );
    const location = res.headers.get('location') ?? '';
    const returnTo = new URL(location, baseUrl).searchParams.get('returnTo') ?? '';
    expect(returnTo).toContain('/__liveshare/owner-authorize');
    expect(returnTo).toContain('state=s');
  });
});

describe('授权完成页的 postMessage 目标（修复 DSH 收不到码）', () => {
  it('postMessage 的 targetOrigin 是 relay 自己的 origin，不是 DSH 的 origin', async () => {
    // 走完整授权，拿到完成页 HTML
    const verifier = randomBytes(32).toString('base64url');
    const challenge = (await import('node:crypto')).createHash('sha256').update(verifier).digest('base64url');
    const pageRes = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent('http://127.0.0.1:3080')}`,
      { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
    );
    const pageHtml = await pageRes.text();
    const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
    const csrf = csrfMatch?.[1] ?? '';

    const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `relay_owner_session=${ownerCookie}` },
      body: new URLSearchParams({
        state: 's1',
        code_challenge: challenge,
        instance: 'inst1',
        origin: 'http://127.0.0.1:3080',
        csrf,
      }),
    });
    const html = await authRes.text();

    // 完成页里 `var target = "..."` 应该是 relay 的 origin
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    const target = targetMatch?.[1] ?? '';
    // 测试配置里 publicUrl 为空，所以回退到请求头推导的 origin
    expect(target).toContain('127.0.0.1');
    // 关键：不能是 DSH 的 origin（3080 端口）
    expect(target).not.toContain(':3080');
  });
});

describe('授权完成页的 ACK 监听（修复窗口不关闭）', () => {
  it('完成页同时包含 relay origin 和 opener origin', async () => {
    const verifier = randomBytes(32).toString('base64url');
    const challenge = (await import('node:crypto')).createHash('sha256').update(verifier).digest('base64url');
    const pageRes = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent('http://127.0.0.1:3080')}`,
      { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
    );
    const pageHtml = await pageRes.text();
    const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
    const csrf = csrfMatch?.[1] ?? '';

    const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `relay_owner_session=${ownerCookie}` },
      body: new URLSearchParams({
        state: 's1',
        code_challenge: challenge,
        instance: 'inst1',
        origin: 'http://127.0.0.1:3080',
        csrf,
      }),
    });
    const html = await authRes.text();

    // postMessage 的 target 是 relay 的 origin
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    expect(targetMatch?.[1]).toBeTruthy();
    // ACK 监听的 openerOrigin 是 DSH 的 origin
    const openerMatch = /var openerOrigin = "([^"]*)"/u.exec(html);
    expect(openerMatch?.[1]).toBe('http://127.0.0.1:3080');
    // 两者必须不同，否则 ACK 永远收不到
    expect(targetMatch?.[1]).not.toBe(openerMatch?.[1]);
    // 监听器必须用 openerOrigin 校验，不是 target
    expect(html).toContain('event.origin !== openerOrigin');
    expect(html).not.toContain('event.origin !== target');
  });
});
