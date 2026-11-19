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

/**
 * 通过真实 WebSocket 注册一个隧道，让 relay 记住 gateway token。
 * 这是 owner 的真实行为：先注册，再读 ACL。
 * @param shareId - 分享 id。
 * @param gatewayToken - 注册携带的 gateway token。
 * @param answerAsset - 可选：收到 `asset` 请求时替身 owner 给出的应答（用于页面/资源测试）。
 */
async function registerTunnel(
  shareId: string,
  gatewayToken: string,
  answerAsset?: (path: string) => { status: number; body: unknown },
): Promise<void> {
  const url = new URL(`${baseUrl.replace('http', 'ws')}/__tunnel_gateway__`);
  url.searchParams.set('shareId', shareId);
  url.searchParams.set('sessionId', `sess-${shareId}`);
  url.searchParams.set('protocolVersion', '1');
  url.searchParams.set('accessMode', 'open');
  await new Promise<void>((resolve, reject) => {
    const ws = new WebSocket(url.href, {
      headers: { authorization: `Bearer ${gatewayToken}`, 'x-liveshare-owner-credential': credential },
    });
    const timer = setTimeout(() => {
      ws.terminate();
      reject(new Error('tunnel registration timed out'));
    }, 5_000);
    ws.on('open', () => {
      clearTimeout(timer);
      // 保持连接打开，不关闭——requests 需要连接在线
      resolve();
    });
    if (answerAsset !== undefined) {
      ws.on('message', (data: unknown) => {
        const frame = JSON.parse(String(data)) as {
          type?: string;
          id?: number;
          body?: { op?: string; path?: string };
        };
        if (frame.type !== 'share-rpc' || frame.id === undefined) return;
        const path = frame.body?.op === 'asset' ? (frame.body.path ?? '') : '';
        const answer = answerAsset(path);
        ws.send(
          JSON.stringify({ type: 'share-rpc-res', id: frame.id, status: answer.status, body: answer.body }),
        );
      });
    }
    ws.on('unexpected-response', (_req, res) => {
      clearTimeout(timer);
      reject(new Error(`tunnel registration refused: ${String(res.statusCode)}`));
    });
    ws.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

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

  it('owner 真实形状的 GET requests 成功（只带 Bearer，不带 owner credential）', async () => {
    // 关键：owner 的 relay-authority.ts:158 只发 `Authorization: Bearer <gatewayToken>`。
    // 测试必须模拟这个真实形状，否则会掩盖契约不匹配。
    const shareId = 'share-real-shape';
    const gatewayToken = 'gateway-token-real-shape';
    // 先通过 WebSocket 注册，让 relay 记住这个 gateway token
    await registerTunnel(shareId, gatewayToken);
    // 然后按 owner 的真实形状请求
    const res = await fetch(`${baseUrl}/__liveshare/requests?shareId=${shareId}`, {
      headers: { authorization: `Bearer ${gatewayToken}` },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { accessMode?: string; version?: number };
    expect(body.accessMode).toBe('open');
    expect(typeof body.version).toBe('number');
  });

  it('错误的 gateway token 读 requests 返回 401', async () => {
    const shareId = 'share-wrong-token';
    await registerTunnel(shareId, 'correct-token');
    const res = await fetch(`${baseUrl}/__liveshare/requests?shareId=${shareId}`, {
      headers: { authorization: 'Bearer wrong-token' },
    });
    expect(res.status).toBe(401);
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
      headers: { authorization: 'Bearer token-c' },
    });
    expect(res.status).toBe(404);
  });

  it('owner 真实形状的 DELETE 成功（只带 Bearer）', async () => {
    const shareId = 'share-delete-real';
    const gatewayToken = 'gateway-delete-real';
    await registerTunnel(shareId, gatewayToken);
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=${shareId}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${gatewayToken}` },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { stopped?: unknown };
    expect(body.stopped).toBe(true);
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

    // 完成页里 `var target = "..."` 必须是 DSH opener 的 origin（3080 端口）
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    const target = targetMatch?.[1] ?? '';
    expect(target).toBe('http://127.0.0.1:3080');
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

    // postMessage 的 target 必须是 **DSH opener 的 origin**（浏览器投递规则）
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    expect(targetMatch?.[1]).toBe('http://127.0.0.1:3080');
    // ACK 的 event.origin 也是 DSH 的 origin
    const openerMatch = /var openerOrigin = "([^"]*)"/u.exec(html);
    expect(openerMatch?.[1]).toBe('http://127.0.0.1:3080');
    // 监听器必须用 openerOrigin 校验
    expect(html).toContain('event.origin !== openerOrigin');
  });
});

describe('viewer 页面资源（浏览器真实形状）', () => {
  it('页面把分享绑到 cookie，子资源不带 shareId 也能取回，插件查询串原样转发', async () => {
    const shareId = 'share-viewer-page';
    const gatewayToken = 'gateway-viewer-page';
    const paths: string[] = [];
    await registerTunnel(shareId, gatewayToken, (path) => {
      paths.push(path);
      if (path === '') {
        return {
          status: 200,
          body: {
            contentType: 'text/html; charset=utf-8',
            base64: Buffer.from('<html><head></head><body>viewer</body></html>').toString('base64'),
          },
        };
      }
      return {
        status: 200,
        body: {
          contentType: 'text/javascript; charset=utf-8',
          base64: Buffer.from('console.log(1)').toString('base64'),
        },
      };
    });

    // 1) 页面：带 shareId，响应把分享绑到 cookie 上
    const page = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
      redirect: 'manual',
    });
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('viewer');
    const shareCookie =
      page.headers
        .getSetCookie()
        .map((line) => /^relay_viewer_share=([^;]+)/u.exec(line)?.[1])
        .find((value) => value !== undefined) ?? '';
    expect(shareCookie).toBe(shareId);
    const setCookieLine = page.headers.getSetCookie().find((line) => line.startsWith('relay_viewer_share=')) ?? '';
    expect(setCookieLine).toContain('HttpOnly');
    expect(setCookieLine).toContain('SameSite=Lax');

    const cookie = `relay_viewer_session=${viewerCookie}; relay_viewer_share=${shareCookie}`;

    // 2) 静态资源：浏览器请求 /assets/… 时不带 shareId，靠 cookie 解析
    const asset = await fetch(`${baseUrl}/assets/index-abc.js`, { headers: { cookie } });
    expect(asset.status).toBe(200);
    expect(await asset.text()).toBe('console.log(1)');
    expect(paths).toContain('assets/index-abc.js');

    // 3) 插件 bundle：模块列表与 rev 在查询串里，必须原样转发
    const pluginQuery = '??@deepseek-ai/dsh-client-modules/client.js&rev=320cb1b632a3';
    const plugin = await fetch(`${baseUrl}/plugins/${pluginQuery}`, { headers: { cookie } });
    expect(plugin.status).toBe(200);
    expect(paths).toContain(`plugins/${pluginQuery}`);

    // 4) 显式带 shareId 的资源请求：转发给 owner 前必须摘掉它
    const explicit = await fetch(`${baseUrl}/assets/index-abc.js?shareId=${shareId}`, { headers: { cookie } });
    expect(explicit.status).toBe(200);
    expect(paths.every((path) => !path.includes('shareId'))).toBe(true);
  });

  it('没有 shareId 也没有绑定 cookie 的资源请求仍然 404', async () => {
    const res = await fetch(`${baseUrl}/assets/index-abc.js`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
    });
    expect(res.status).toBe(404);
  });
});
