/**
 * 真实 HTTP 与 WebSocket 测试。
 *
 * 这些测试启动真实服务、发真实请求——单元测试无法覆盖认证链路的完整性。
 * Kimi 的 P2 复核指出「没有任何真实 HTTP/upgrade 测试」是最大缺口，这个文件补上。
 */

import { describe, expect, it, beforeAll, afterAll } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { WebSocket } from "ws";
import { createRelay, type Relay } from "../src/main.js";
import { loadConfig } from "../src/config/index.js";
import { hashPassword } from "../src/auth/users.js";
import { issueCredential } from "../src/auth/credential.js";
import { hashToken } from "../src/store/index.js";
import {
  denyTexts,
  directoryPolicyTexts,
  VIEWER_POLICY_NOTICE_ID,
  WATCH_ONLY_DENIED_CODE,
} from "../src/viewer/messages.js";

let relay: Relay;
let baseUrl: string;
let dir: string;
let ownerCookie: string;
let viewerCookie: string;
let aliceViewerCookie: string;
let carolViewerCookie: string;
let credential: string;

const OWNER_PASSWORD = "owner-password-123";
const VIEWER_PASSWORD = "viewer-password-456";

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "relay-http-"));
  const usersFile = join(dir, "users.yaml");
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
  carol:
    subjectId: carol
    displayName: Carol
    password: ${viewerHash}
    roles:
      - watch-only
`,
    "utf8",
  );

  const config = loadConfig({
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, "relay.db"),
    // 用高位随机端口，避免和真实服务冲突
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: "127.0.0.1",
    // 流淘汰测试只需要 2 个名额；默认 64 不便在测试里开满
    RELAY_MAX_STREAMS_PER_VIEWER: "2",
  } as NodeJS.ProcessEnv);

  relay = createRelay(config);
  const { port } = await relay.listen();
  baseUrl = `http://127.0.0.1:${String(port)}`;

  // 登录 owner
  const loginRes = await fetch(`${baseUrl}/__liveshare/owner-login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      user: "alice",
      password: OWNER_PASSWORD,
      returnTo: "/",
    }),
    redirect: "manual",
  });
  ownerCookie = extractCookie(loginRes, "relay_owner_session");

  // 登录 viewer
  const viewerRes = await fetch(`${baseUrl}/__liveshare/viewer-login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      user: "bob",
      password: VIEWER_PASSWORD,
      returnTo: "/",
    }),
    redirect: "manual",
  });
  viewerCookie = extractCookie(viewerRes, "relay_viewer_session");

  // alice 也能当 viewer 用：用于「两个访客抢同一个流 id」的隔离测试
  const aliceViewerRes = await fetch(`${baseUrl}/__liveshare/viewer-login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      user: "alice",
      password: OWNER_PASSWORD,
      returnTo: "/",
    }),
    redirect: "manual",
  });
  aliceViewerCookie = extractCookie(aliceViewerRes, "relay_viewer_session");

  // carol — роль watch-only: просмотр разрешён, интерактив запрещён на уровне релея
  const carolViewerRes = await fetch(`${baseUrl}/__liveshare/viewer-login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      user: "carol",
      password: VIEWER_PASSWORD,
      returnTo: "/",
    }),
    redirect: "manual",
  });
  carolViewerCookie = extractCookie(carolViewerRes, "relay_viewer_session");

  // 走完整授权链路拿 credential
  const verifier = randomBytes(32).toString("base64url");
  const challenge = (await import("node:crypto"))
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  // 先 GET 授权页拿 CSRF token
  const pageRes = await fetch(
    `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent("http://127.0.0.1:3080")}`,
    { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
  );
  const pageHtml = await pageRes.text();
  const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
  const csrf = csrfMatch?.[1] ?? "";

  const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: `relay_owner_session=${ownerCookie}`,
    },
    body: new URLSearchParams({
      state: "s1",
      code_challenge: challenge,
      instance: "inst1",
      origin: "http://127.0.0.1:3080",
      csrf,
    }),
  });
  const authHtml = await authRes.text();
  const codeMatch = /"code":"([^"]+)"/u.exec(authHtml);
  const code = codeMatch?.[1] ?? "";

  const credRes = await fetch(`${baseUrl}/__liveshare/owner-credential`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      code,
      code_verifier: verifier,
      instanceKey: "inst1",
    }),
  });
  const credBody = (await credRes.json()) as { credential?: string };
  credential = credBody.credential ?? "";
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
 * @param answerFrame - 可选：收到任意 `share-rpc` 帧时替身 owner 的应答（用于流测试）。
 */
async function registerTunnel(
  shareId: string,
  gatewayToken: string,
  answerAsset?: (path: string) => { status: number; body: unknown },
  extraParams?: Readonly<Record<string, string | readonly string[]>>,
  answerFrame?: (frame: {
    type?: string;
    id?: number;
    body?: { op?: string; path?: string; id?: number };
  }) => {
    status: number;
    body: unknown;
  },
): Promise<() => void> {
  const url = new URL(`${baseUrl.replace("http", "ws")}/__tunnel_gateway__`);
  url.searchParams.set("shareId", shareId);
  url.searchParams.set("sessionId", `sess-${shareId}`);
  url.searchParams.set("protocolVersion", "1");
  url.searchParams.set("accessMode", "open");
  for (const [key, value] of Object.entries(extraParams ?? {})) {
    url.searchParams.delete(key);
    if (Array.isArray(value))
      for (const item of value) url.searchParams.append(key, item);
    else url.searchParams.set(key, value as string);
  }
  return await new Promise<() => void>((resolve, reject) => {
    const ws = new WebSocket(url.href, {
      headers: {
        authorization: `Bearer ${gatewayToken}`,
        "x-liveshare-owner-credential": credential,
      },
    });
    const timer = setTimeout(() => {
      ws.terminate();
      reject(new Error("tunnel registration timed out"));
    }, 5_000);
    ws.on("open", () => {
      clearTimeout(timer);
      // 保持连接打开——requests 需要连接在线；返回一个关闭句柄给「离线」测试用
      resolve(() => {
        ws.close();
      });
    });
    if (answerAsset !== undefined || answerFrame !== undefined) {
      ws.on("message", (data: unknown) => {
        const frame = JSON.parse(String(data)) as {
          type?: string;
          id?: number;
          body?: { op?: string; path?: string; id?: number };
        };
        if (frame.type !== "share-rpc" || frame.id === undefined) return;
        const custom = answerFrame?.(frame);
        if (custom !== undefined) {
          ws.send(
            JSON.stringify({
              type: "share-rpc-res",
              id: frame.id,
              status: custom.status,
              body: custom.body,
            }),
          );
          return;
        }
        if (answerAsset === undefined || frame.body?.op !== "asset") return;
        const answer = answerAsset(frame.body.path ?? "");
        ws.send(
          JSON.stringify({
            type: "share-rpc-res",
            id: frame.id,
            status: answer.status,
            body: answer.body,
          }),
        );
      });
    }
    ws.on("unexpected-response", (_req, res) => {
      clearTimeout(timer);
      reject(
        new Error(`tunnel registration refused: ${String(res.statusCode)}`),
      );
    });
    ws.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function extractCookie(res: Response, name: string): string {
  const raw = res.headers.get("set-cookie") ?? "";
  const match = new RegExp(`${name}=([^;]+)`, "u").exec(raw);
  return match?.[1] ?? "";
}

describe("匿名攻击（第三方漏洞）", () => {
  it("匿名 POST owner-authorize 返回 401", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        state: "s",
        code_challenge: "c",
        instance: "i",
        origin: "http://a.com",
      }),
    });
    expect(res.status).toBe(401);
  });

  it("匿名 GET owner-credential 只返回 supported，不签发", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-credential`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      supported?: unknown;
      credential?: unknown;
    };
    expect(body.supported).toBe(true);
    expect(body.credential).toBeUndefined();
  });

  it("匿名 GET requests 返回 401", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/requests?shareId=x`, {
      headers: { authorization: "Bearer anything" },
    });
    expect(res.status).toBe(401);
  });

  it("匿名 DELETE 不存在的分享返回 404（幂等语义，不泄露存在性）", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=x`, {
      method: "DELETE",
      headers: { authorization: "Bearer anything" },
    });
    // 不存在的分享返回 404 是幂等删除语义；对存在的分享才需要 403
    expect(res.status).toBe(404);
  });

  it("匿名 DELETE 存在的分享返回 403", async () => {
    // 先由合法 owner 创建一个分享
    await fetch(`${baseUrl}/__liveshare/share/claim?shareId=delete-target`, {
      method: "POST",
      headers: {
        authorization: "Bearer t",
        "x-liveshare-owner-credential": credential,
      },
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/share?shareId=delete-target`,
      {
        method: "DELETE",
        headers: { authorization: "Bearer anything" },
      },
    );
    expect(res.status).toBe(403);
  });

  it("匿名 POST claim 返回 401", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/share/claim?shareId=x`, {
      method: "POST",
      headers: { authorization: "Bearer anything" },
    });
    expect(res.status).toBe(401);
  });
});

describe("授权链路", () => {
  it("credential 能被 owner 侧解析", () => {
    expect(credential).not.toBe("");
    const dot = credential.lastIndexOf(".");
    const payload = JSON.parse(
      Buffer.from(credential.slice(0, dot), "base64url").toString("utf8"),
    ) as {
      subjectId?: string;
      expiresAt?: number;
    };
    expect(payload.subjectId).toBe("alice");
    expect(typeof payload.expiresAt).toBe("number");
  });

  it("owner 真实形状的 GET requests 成功（只带 Bearer，不带 owner credential）", async () => {
    // 关键：owner 的 relay-authority.ts:158 只发 `Authorization: Bearer <gatewayToken>`。
    // 测试必须模拟这个真实形状，否则会掩盖契约不匹配。
    const shareId = "share-real-shape";
    const gatewayToken = "gateway-token-real-shape";
    // 先通过 WebSocket 注册，让 relay 记住这个 gateway token
    await registerTunnel(shareId, gatewayToken);
    // 然后按 owner 的真实形状请求
    const res = await fetch(
      `${baseUrl}/__liveshare/requests?shareId=${shareId}`,
      {
        headers: { authorization: `Bearer ${gatewayToken}` },
      },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      accessMode?: string;
      version?: number;
    };
    expect(body.accessMode).toBe("open");
    expect(typeof body.version).toBe("number");
  });

  it("错误的 gateway token 读 requests 返回 401", async () => {
    const shareId = "share-wrong-token";
    await registerTunnel(shareId, "correct-token");
    const res = await fetch(
      `${baseUrl}/__liveshare/requests?shareId=${shareId}`,
      {
        headers: { authorization: "Bearer wrong-token" },
      },
    );
    expect(res.status).toBe(401);
  });

  it("claim 返回 claimed: true", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/share/claim?shareId=share-b`,
      {
        method: "POST",
        headers: {
          authorization: "Bearer token-b",
          "x-liveshare-owner-credential": credential,
        },
      },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { claimed?: unknown };
    expect(body.claimed).toBe(true);
  });

  it("DELETE 不存在的分享返回 404（幂等成功）", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/share?shareId=never-existed`,
      {
        method: "DELETE",
        headers: { authorization: "Bearer token-c" },
      },
    );
    expect(res.status).toBe(404);
  });

  it("owner 真实形状的 DELETE 成功（只带 Bearer）", async () => {
    const shareId = "share-delete-real";
    const gatewayToken = "gateway-delete-real";
    await registerTunnel(shareId, gatewayToken);
    const res = await fetch(`${baseUrl}/__liveshare/share?shareId=${shareId}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${gatewayToken}` },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { stopped?: unknown };
    expect(body.stopped).toBe(true);
  });
});

describe("WebSocket upgrade 认证", () => {
  function upgradeUrl(shareId: string): string {
    const url = new URL(`${baseUrl.replace("http", "ws")}/__tunnel_gateway__`);
    url.searchParams.set("shareId", shareId);
    url.searchParams.set("sessionId", "sess-1");
    url.searchParams.set("protocolVersion", "1");
    url.searchParams.set("accessMode", "open");
    return url.href;
  }

  async function tryConnect(
    url: string,
    headers: Record<string, string>,
  ): Promise<number> {
    return new Promise((resolve) => {
      const ws = new WebSocket(url, { headers });
      const timer = setTimeout(() => {
        ws.terminate();
        resolve(-1);
      }, 3_000);
      ws.on("open", () => {
        clearTimeout(timer);
        ws.close();
        resolve(101);
      });
      ws.on("unexpected-response", (_req, res) => {
        clearTimeout(timer);
        resolve(res.statusCode ?? -2);
      });
      ws.on("error", () => {
        clearTimeout(timer);
        resolve(-3);
      });
    });
  }

  it("无 credential 的 upgrade 被拒绝", async () => {
    const status = await tryConnect(upgradeUrl("ws-share-1"), {
      authorization: "Bearer anything",
    });
    expect(status).toBe(401);
  });

  it("无 Bearer 的 upgrade 被拒绝", async () => {
    const status = await tryConnect(upgradeUrl("ws-share-2"), {
      "x-liveshare-owner-credential": credential,
    });
    expect(status).toBe(401);
  });

  it("伪造 credential 的 upgrade 被拒绝", async () => {
    const status = await tryConnect(upgradeUrl("ws-share-3"), {
      authorization: "Bearer anything",
      "x-liveshare-owner-credential": "forged.credential",
    });
    expect(status).toBe(401);
  });

  it("有效 credential 的 upgrade 成功", async () => {
    const status = await tryConnect(upgradeUrl("ws-share-4"), {
      authorization: "Bearer valid-token",
      "x-liveshare-owner-credential": credential,
    });
    expect(status).toBe(101);
  });

  it("协议版本不匹配返回 426", async () => {
    const url = new URL(upgradeUrl("ws-share-5"));
    url.searchParams.set("protocolVersion", "2");
    const status = await tryConnect(url.href, {
      authorization: "Bearer valid-token",
      "x-liveshare-owner-credential": credential,
    });
    expect(status).toBe(426);
  });
});

describe("viewer 访问控制", () => {
  it("未登录访问 viewer 页面返回 302", async () => {
    const res = await fetch(`${baseUrl}/?shareId=share-a`, {
      redirect: "manual",
    });
    expect(res.status).toBe(302);
  });

  it("未登录访问 RPC 返回 401", async () => {
    const res = await fetch(`${baseUrl}/__share/rpc?shareId=share-a`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "call", path: "/x" }),
    });
    expect(res.status).toBe(401);
  });

  it("已登录 viewer 访问不存在的分享返回 404", async () => {
    const res = await fetch(`${baseUrl}/?shareId=nonexistent`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
      redirect: "manual",
    });
    expect(res.status).toBe(404);
  });

  it("owner cookie 不能当 viewer cookie 用", async () => {
    const res = await fetch(`${baseUrl}/?shareId=share-a`, {
      headers: { cookie: `relay_owner_session=${ownerCookie}` },
      redirect: "manual",
    });
    // owner session 不是 viewer session，应该跳转到 viewer 登录
    expect(res.status).toBe(302);
  });
});

/**
 * viewer 上下文端点。
 *
 * DSH 0.2.2-rc.5 的页面加载后先读 `/__liveshare/context?shareId=…`；只有 404 会被判成
 * 「链接无效」，401 判成「重新登录」，其余状态码停在「正在连接」。所以这里断言状态码
 * 和状态码之外的表达方式（`capabilities.sessionModeReason`）都要对。
 */
describe("viewer context（GET /__liveshare/context）", () => {
  const viewerHeaders = (): Record<string, string> => ({
    cookie: `relay_viewer_session=${viewerCookie}`,
  });

  it("未登录返回 401 JSON（不是 302）", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/context?shareId=share-a`, {
      redirect: "manual",
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "sign-in-expired" });
  });

  it("不存在的分享返回 404 share-not-found", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=no-such-share`,
      {
        headers: viewerHeaders(),
      },
    );
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "share-not-found" });
  });

  it("在线分享返回 200：online=true、档位、注册带来的分享者事实和读者身份", async () => {
    const shareId = "share-context-live";
    await registerTunnel(shareId, "gateway-context-live", undefined, {
      ownerDisplayName: "Alice",
      dshVersion: "0.2.2-rc.5",
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
      ownerDisplayName?: unknown;
      ownerSubjectId?: unknown;
      dshVersion?: unknown;
      viewer?: { subjectId?: unknown; displayName?: unknown };
    };
    expect(body.capabilities?.["online"]).toBe(true);
    expect(body.capabilities?.["sessionMode"]).toBe("view");
    expect(body.capabilities?.["sessionModeReason"]).toBeUndefined();
    expect(body.ownerDisplayName).toBe("Alice");
    expect(body.ownerSubjectId).toBe("alice");
    expect(body.dshVersion).toBe("0.2.2-rc.5");
    expect(body.viewer).toEqual({ subjectId: "bob", displayName: "Bob" });
  });

  it("политика watch-only: capabilities.watchOnly=true и policy=watch-only (страница предупредит заранее)", async () => {
    const shareId = "share-context-watch-only";
    await registerTunnel(shareId, "gateway-context-watch-only", undefined, {
      policy: "watch-only",
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["policy"]).toBe("watch-only");
    expect(body.capabilities?.["watchOnly"]).toBe(true);
  });

  it("роль watch-only на интерактивном шаре: policy=interactive, но watchOnly=true", async () => {
    const shareId = "share-context-role-watch-only";
    await registerTunnel(shareId, "gateway-context-role-watch-only");
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: { cookie: `relay_viewer_session=${carolViewerCookie}` } },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    // Политика шара остаётся интерактивной — тексты для зрителя будут про учётную запись
    expect(body.capabilities?.["policy"]).toBe("interactive");
    expect(body.capabilities?.["watchOnly"]).toBe(true);
  });

  it("интерактивный шар и обычный зритель: watchOnly=false", async () => {
    const shareId = "share-context-watch-only-false";
    await registerTunnel(shareId, "gateway-context-watch-only-false");
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["policy"]).toBe("interactive");
    expect(body.capabilities?.["watchOnly"]).toBe(false);
  });

  it("已停止的分享返回 200 + sessionModeReason=share-stopped（客户端只认这个）", async () => {
    const shareId = "share-context-stopped";
    const gatewayToken = "gateway-context-stopped";
    await registerTunnel(shareId, gatewayToken);
    // owner 按真实形状停止分享：DELETE 只带 Bearer
    const stop = await fetch(
      `${baseUrl}/__liveshare/share?shareId=${shareId}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${gatewayToken}` },
      },
    );
    expect(stop.status).toBe(200);
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["sessionModeReason"]).toBe("share-stopped");
  });

  it("已过期的分享返回 200 + sessionModeReason=share-expired", async () => {
    const shareId = "share-context-expired";
    await registerTunnel(shareId, "gateway-context-expired", undefined, {
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["sessionModeReason"]).toBe("share-expired");
  });

  it("selected 模式未授权返回 200 + sessionModeReason=viewer-not-authorized", async () => {
    const shareId = "share-context-selected";
    await registerTunnel(shareId, "gateway-context-selected", undefined, {
      accessMode: "selected",
      allowedSubjectId: ["alice"],
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["sessionModeReason"]).toBe(
      "viewer-not-authorized",
    );
  });

  it("非 GET 方法返回 405，并声明 Allow: GET, HEAD", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/context?shareId=share-a`, {
      method: "POST",
      headers: viewerHeaders(),
    });
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("GET, HEAD");
  });

  it("context 不再落到资源兜底：不存在的资源仍然 404", async () => {
    const res = await fetch(`${baseUrl}/package.json`, {
      headers: viewerHeaders(),
    });
    expect(res.status).toBe(404);
  });

  it("HEAD 与 GET 等价（页面可能预检）", async () => {
    const shareId = "share-context-head";
    await registerTunnel(shareId, "gateway-context-head");
    const get = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    const head = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      {
        method: "HEAD",
        headers: viewerHeaders(),
      },
    );
    expect(get.status).toBe(200);
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toBe(
      get.headers.get("content-type"),
    );
    expect(head.headers.get("cache-control")).toBe("no-store");
    expect(await head.text()).toBe("");
  });

  it("缺 shareId 时不吃页面绑定的 cookie（不返回别的分享的上下文）", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/context`, {
      headers: {
        cookie: `relay_viewer_session=${viewerCookie}; relay_viewer_share=share-context-live`,
      },
    });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "share-not-found" });
  });

  it("context 只读 relay 自己的事实，不向 owner 发任何帧（回归：无 /__share/context 转发）", async () => {
    const shareId = "share-context-no-forward";
    const forwarded: string[] = [];
    await registerTunnel(shareId, "gateway-context-no-forward", (path) => {
      forwarded.push(path);
      return { status: 404, body: { error: "asset-not-found" } };
    });
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    expect(forwarded).toEqual([]);
  });

  it("已认领但 owner 离线的分享返回 200 online=false（页面显示离线而不是无效链接）", async () => {
    const shareId = "share-context-offline";
    const claim = await fetch(
      `${baseUrl}/__liveshare/share/claim?shareId=${shareId}`,
      {
        method: "POST",
        headers: {
          authorization: "Bearer offline-token",
          "x-liveshare-owner-credential": credential,
        },
      },
    );
    expect(claim.status).toBe(200);
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["online"]).toBe(false);
    expect(body.capabilities?.["sessionModeReason"]).toBeUndefined();
  });

  it("HEAD 的 401 / 404 与 GET 一致", async () => {
    const anonymous = await fetch(`${baseUrl}/__liveshare/context?shareId=x`, {
      method: "HEAD",
      redirect: "manual",
    });
    expect(anonymous.status).toBe(401);
    const missing = await fetch(
      `${baseUrl}/__liveshare/context?shareId=no-such-head`,
      {
        method: "HEAD",
        headers: viewerHeaders(),
      },
    );
    expect(missing.status).toBe(404);
  });

  it("已停止的分享不会被 owner 重连复活", async () => {
    const shareId = "share-context-no-resurrect";
    const gatewayToken = "gateway-context-no-resurrect";
    await registerTunnel(shareId, gatewayToken);
    const stop = await fetch(
      `${baseUrl}/__liveshare/share?shareId=${shareId}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${gatewayToken}` },
      },
    );
    expect(stop.status).toBe(200);
    // owner 重连：同一 shareId 再次注册会更新同一条记录
    await registerTunnel(shareId, gatewayToken);
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["sessionModeReason"]).toBe("share-stopped");
  });
});

describe("viewer 流配额（刷新页面不出现空壳）", () => {
  it("名额满时淘汰最旧的流，并给 owner 发 stream-cancel 回收", async () => {
    const shareId = "share-stream-evict";
    const frames: { op: string | undefined; id: number | undefined }[] = [];
    await registerTunnel(
      shareId,
      "gateway-stream-evict",
      undefined,
      undefined,
      (frame) => {
        frames.push({ op: frame.body?.op, id: frame.body?.id });
        return { status: 200, body: { ok: true } };
      },
    );
    const open = (id: number) =>
      fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
        method: "POST",
        headers: {
          cookie: `relay_viewer_session=${viewerCookie}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          op: "stream-open",
          id,
          endpoint: "session/events",
          payload: {},
        }),
      });
    expect((await open(1)).status).toBe(200);
    expect((await open(2)).status).toBe(200);
    // 第 3 条触发淘汰：旧页面留下的 1 号流让位，并通知 owner 回收
    expect((await open(3)).status).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(
      frames
        .filter((frame) => frame.op === "stream-open")
        .map((frame) => frame.id),
    ).toEqual([1, 2, 3]);
    expect(frames).toContainEqual({ op: "stream-cancel", id: 1 });
  });
});

describe("viewer 流归属与生命周期", () => {
  const viewerHeaders = (): Record<string, string> => ({
    cookie: `relay_viewer_session=${viewerCookie}`,
  });

  it("两个访客抢同一个流 id：第二个 409，第一个的流不被抢走", async () => {
    const shareId = "share-stream-conflict";
    await registerTunnel(
      shareId,
      "gateway-stream-conflict",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const openAs = (cookie: string, id: number) =>
      fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
        method: "POST",
        headers: {
          cookie: `relay_viewer_session=${cookie}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          op: "stream-open",
          id,
          endpoint: "x",
          payload: {},
        }),
      });
    expect((await openAs(viewerCookie, 5)).status).toBe(200);
    expect((await openAs(aliceViewerCookie, 5)).status).toBe(409);
    // bob 的流仍然可轮询：说明归属没有被 alice 的 409 抢走
    const next = await fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
      method: "POST",
      headers: {
        cookie: `relay_viewer_session=${viewerCookie}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ op: "stream-next", id: 5 }),
    });
    expect(next.status).toBe(200);
  });

  it("同一访客重开同一 id 是替换，不是冲突", async () => {
    const shareId = "share-stream-replace";
    await registerTunnel(
      shareId,
      "gateway-stream-replace",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const open = () =>
      fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
        method: "POST",
        headers: {
          cookie: `relay_viewer_session=${viewerCookie}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          op: "stream-open",
          id: 9,
          endpoint: "x",
          payload: {},
        }),
      });
    expect((await open()).status).toBe(200);
    expect((await open()).status).toBe(200);
  });

  it("selected 模式：白名单里的读者拿到完整上下文，名单外的只拿到 redacted 原因", async () => {
    const shareId = "share-context-selected-admitted";
    await registerTunnel(
      shareId,
      "gateway-context-selected-admitted",
      undefined,
      {
        accessMode: "selected",
        allowedSubjectId: ["relay:default:bob"],
      },
    );
    const admitted = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(admitted.status).toBe(200);
    const admittedBody = (await admitted.json()) as {
      capabilities?: Record<string, unknown>;
      ownerDisplayName?: unknown;
    };
    expect(admittedBody.capabilities?.["sessionModeReason"]).toBeUndefined();
    expect(admittedBody.capabilities?.["online"]).toBe(true);
    expect(admittedBody.ownerDisplayName).toBeDefined();

    const denied = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      {
        headers: { cookie: `relay_viewer_session=${aliceViewerCookie}` },
      },
    );
    expect(denied.status).toBe(200);
    const deniedBody = (await denied.json()) as {
      capabilities?: Record<string, unknown>;
      ownerDisplayName?: unknown;
      dshVersion?: unknown;
    };
    expect(deniedBody.capabilities?.["sessionModeReason"]).toBe(
      "viewer-not-authorized",
    );
    expect(deniedBody.capabilities?.["online"]).toBeUndefined();
    expect(deniedBody.ownerDisplayName).toBeUndefined();
    expect(deniedBody.dshVersion).toBeUndefined();
  });

  it("owner 掉线后 context 立刻读到离线（每次读都重算隧道状态）", async () => {
    const shareId = "share-context-offline-transition";
    const closeTunnel = await registerTunnel(
      shareId,
      "gateway-context-offline-transition",
    );
    const online = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(
      ((await online.json()) as { capabilities?: Record<string, unknown> })
        .capabilities?.["online"],
    ).toBe(true);
    closeTunnel();
    await new Promise((resolve) => setTimeout(resolve, 150));
    const offline = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: viewerHeaders() },
    );
    expect(offline.status).toBe(200);
    const body = (await offline.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["online"]).toBe(false);
  });

  it("owner 重连后 asset 缓存被清掉，页面拿到新 index", async () => {
    const shareId = "share-cache-reconnect";
    const pageAnswer = (html: string) => (path: string) =>
      path === ""
        ? {
            status: 200,
            body: {
              contentType: "text/html; charset=utf-8",
              base64: Buffer.from(html).toString("base64"),
            },
          }
        : { status: 404, body: { error: "asset-not-found" } };
    await registerTunnel(
      shareId,
      "gateway-cache-reconnect",
      pageAnswer("<html><head></head><body>OLD</body></html>"),
    );
    const first = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: viewerHeaders(),
    });
    expect(await first.text()).toContain("OLD");
    // owner 重连（升级后 index 变了）
    await registerTunnel(
      shareId,
      "gateway-cache-reconnect",
      pageAnswer("<html><head></head><body>NEW</body></html>"),
    );
    const second = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: viewerHeaders(),
    });
    expect(await second.text()).toContain("NEW");
  });
});

describe("分享目录与 health", () => {
  it("health 带上客户端要读的 release_id", async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok?: unknown;
      protocolVersion?: unknown;
      release_id?: unknown;
    };
    expect(body.ok).toBe(true);
    expect(body.protocolVersion).toBe(1);
    expect(typeof body.release_id).toBe("string");
    expect((body.release_id as string).length).toBeGreaterThan(0);
  });

  it("未登录访问 / 跳登录页并回到目录", async () => {
    const res = await fetch(`${baseUrl}/`, { redirect: "manual" });
    expect(res.status).toBe(302);
    const location = res.headers.get("location") ?? "";
    expect(location).toContain("/__liveshare/viewer-login");
    expect(decodeURIComponent(location.split("returnTo=")[1] ?? "")).toBe("/");
  });

  it("没有分享的账号看到空目录提示", async () => {
    const res = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
    });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("还没有可用的分享");
  });

  it("目录只列当前账号自己的可用分享，停止后消失", async () => {
    const shareId = "share-directory-owned";
    const gatewayToken = "gateway-directory-owned";
    await registerTunnel(shareId, gatewayToken, undefined, {
      sessionTitle: "目录测试分享",
      ownerDisplayName: "Alice",
    });
    const listed = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${aliceViewerCookie}` },
    });
    expect(listed.status).toBe(200);
    const html = await listed.text();
    expect(html).toContain("目录测试分享");
    expect(html).toContain(`/?shareId=${shareId}`);
    // 另一个账号看不到 it
    const bob = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
    });
    expect(await bob.text()).not.toContain(shareId);
    // 停止后从目录消失
    const stop = await fetch(
      `${baseUrl}/__liveshare/share?shareId=${shareId}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${gatewayToken}` },
      },
    );
    expect(stop.status).toBe(200);
    const afterStop = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${aliceViewerCookie}` },
    });
    expect(await afterStop.text()).not.toContain(shareId);
  });

  it("каталог помечает watch-only share бейджем «Только просмотр» (язык по Accept-Language)", async () => {
    const shareId = "share-directory-watch-only";
    await registerTunnel(shareId, "gateway-directory-watch-only", undefined, {
      sessionTitle: "只读分享",
      ownerDisplayName: "Alice",
      policy: "watch-only",
    });
    const raw = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${aliceViewerCookie}` },
    });
    const html = await raw.text();
    expect(html).toContain(`/?shareId=${shareId}`);
    // Без Accept-Language страница остаётся китайской (она сама lang="zh-CN")
    expect(html).toContain(directoryPolicyTexts("zh").badge);

    const ru = await fetch(`${baseUrl}/`, {
      headers: {
        cookie: `relay_viewer_session=${aliceViewerCookie}`,
        "accept-language": "ru-RU,ru;q=0.9,en;q=0.8",
      },
    });
    expect(await ru.text()).toContain(directoryPolicyTexts("ru").badge);
  });

  it("目录过滤探测分享（sessionTitle 等于 sessionId 的 test-* 记录）", async () => {
    const probeId = "test-directory-probe";
    await registerTunnel(probeId, "gateway-directory-probe", undefined, {
      sessionTitle: `sess-${probeId}`,
      ownerDisplayName: "Alice",
    });
    const res = await fetch(`${baseUrl}/`, {
      headers: { cookie: `relay_viewer_session=${aliceViewerCookie}` },
    });
    const html = await res.text();
    expect(html).not.toContain(probeId);
  });

  it("owner 离线后 context 仍能报出持久化的分享者名字与 DSH 版本", async () => {
    const shareId = "share-context-persisted";
    const closeTunnel = await registerTunnel(
      shareId,
      "gateway-context-persisted",
      undefined,
      {
        ownerDisplayName: "Persistent Name",
        dshVersion: "9.9.9",
      },
    );
    closeTunnel();
    await new Promise((resolve) => setTimeout(resolve, 150));
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: { cookie: `relay_viewer_session=${viewerCookie}` } },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
      ownerDisplayName?: unknown;
      dshVersion?: unknown;
    };
    expect(body.capabilities?.["online"]).toBe(false);
    expect(body.ownerDisplayName).toBe("Persistent Name");
    expect(body.dshVersion).toBe("9.9.9");
  });
});

describe("viewer 重新登录入口（/__liveshare/auth/start）", () => {
  it("跳转到 relay 的 viewer 登录页并保留 returnTo", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/auth/start?returnTo=%2F%3FshareId%3Dabc`,
      {
        redirect: "manual",
      },
    );
    expect(res.status).toBe(302);
    const location = res.headers.get("location") ?? "";
    expect(location.startsWith("/__liveshare/viewer-login?returnTo=")).toBe(
      true,
    );
    expect(decodeURIComponent(location.split("returnTo=")[1] ?? "")).toBe(
      "/?shareId=abc",
    );
  });

  it("拒绝协议相对 returnTo（//evil）", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/auth/start?returnTo=%2F%2Fevil.example`,
      { redirect: "manual" },
    );
    expect(res.status).toBe(302);
    expect(decodeURIComponent(res.headers.get("location") ?? "")).toContain(
      "returnTo=/",
    );
  });

  it("拒绝控制字符/空白/反斜杠构造的跨站 returnTo（URL 解析会删掉它们）", async () => {
    for (const raw of [
      "%2F%09%2Fevil.example",
      "%2F%0A%2Fevil.example",
      "%2F%0D%2Fevil.example",
      "%2F%5Cevil.example",
    ]) {
      const res = await fetch(
        `${baseUrl}/__liveshare/auth/start?returnTo=${raw}`,
        { redirect: "manual" },
      );
      expect(res.status).toBe(302);
      const returnTo = decodeURIComponent(
        (res.headers.get("location") ?? "").split("returnTo=")[1] ?? "",
      );
      expect(returnTo).toBe("/");
    }
  });

  it("已登录的 viewer 打开 viewer-login 时，坏 returnTo 也不会造成跨站跳转", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/viewer-login?returnTo=%2F%09%2Fevil.example`,
      {
        headers: { cookie: `relay_viewer_session=${viewerCookie}` },
        redirect: "manual",
      },
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/");
  });

  it("拒绝站外 returnTo，退回首页", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/auth/start?returnTo=https%3A%2F%2Fevil.example`,
      {
        redirect: "manual",
      },
    );
    expect(res.status).toBe(302);
    expect(decodeURIComponent(res.headers.get("location") ?? "")).toContain(
      "returnTo=/",
    );
  });
});

describe("owner 登录的 returnTo 校验", () => {
  it("已登录 owner 打开 owner-login 时，控制字符构造的 returnTo 不会跨站跳转", async () => {
    for (const raw of [
      "%2F%09%2Fevil.example",
      "%2F%0A%2Fevil.example",
      "%2F%0D%2Fevil.example",
      "%2F%5Cevil.example",
    ]) {
      const res = await fetch(
        `${baseUrl}/__liveshare/owner-login?returnTo=${raw}`,
        {
          headers: { cookie: `relay_owner_session=${ownerCookie}` },
          redirect: "manual",
        },
      );
      expect(res.status).toBe(302);
      expect(res.headers.get("location")).toBe("/");
    }
  });

  it("登录失败时回显的 returnTo 已被清洗（表单回填不藏外站地址）", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        user: "alice",
        password: "wrong",
        returnTo: "/\t/evil.example",
      }),
      redirect: "manual",
    });
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('name="returnTo" value="/"');
  });
});

describe("CSRF 防护", () => {
  it("缺 CSRF token 的授权提交被拒绝", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `relay_owner_session=${ownerCookie}`,
      },
      body: new URLSearchParams({
        state: "s",
        code_challenge: "c",
        instance: "i",
        origin: "http://a.com",
      }),
    });
    expect(res.status).toBe(403);
  });

  it("错误 CSRF token 的授权提交被拒绝", async () => {
    const res = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `relay_owner_session=${ownerCookie}`,
      },
      body: new URLSearchParams({
        state: "s",
        code_challenge: "c",
        instance: "i",
        origin: "http://a.com",
        csrf: "wrong-token",
      }),
    });
    expect(res.status).toBe(403);
  });
});

describe("授权页未登录时跳转（修复 Sign in required）", () => {
  it("未登录访问授权页返回 302 到登录页", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent("http://a.com")}`,
      { redirect: "manual" },
    );
    expect(res.status).toBe(302);
    const location = res.headers.get("location") ?? "";
    expect(location).toContain("/__liveshare/owner-login");
    expect(location).toContain("returnTo=");
  });

  it("登录后访问授权页返回 200", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent("http://a.com")}`,
      {
        headers: { cookie: `relay_owner_session=${ownerCookie}` },
        redirect: "manual",
      },
    );
    expect(res.status).toBe(200);
  });

  it("登录页的 returnTo 指向授权页", async () => {
    const res = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s&code_challenge=c&instance=i&origin=${encodeURIComponent("http://a.com")}`,
      { redirect: "manual" },
    );
    const location = res.headers.get("location") ?? "";
    const returnTo =
      new URL(location, baseUrl).searchParams.get("returnTo") ?? "";
    expect(returnTo).toContain("/__liveshare/owner-authorize");
    expect(returnTo).toContain("state=s");
  });
});

describe("授权完成页的 postMessage 目标（修复 DSH 收不到码）", () => {
  it("postMessage 的 targetOrigin 是 relay 自己的 origin，不是 DSH 的 origin", async () => {
    // 走完整授权，拿到完成页 HTML
    const verifier = randomBytes(32).toString("base64url");
    const challenge = (await import("node:crypto"))
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");
    const pageRes = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent("http://127.0.0.1:3080")}`,
      { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
    );
    const pageHtml = await pageRes.text();
    const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
    const csrf = csrfMatch?.[1] ?? "";

    const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `relay_owner_session=${ownerCookie}`,
      },
      body: new URLSearchParams({
        state: "s1",
        code_challenge: challenge,
        instance: "inst1",
        origin: "http://127.0.0.1:3080",
        csrf,
      }),
    });
    const html = await authRes.text();

    // 完成页里 `var target = "..."` 必须是 DSH opener 的 origin（3080 端口）
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    const target = targetMatch?.[1] ?? "";
    expect(target).toBe("http://127.0.0.1:3080");
  });
});

describe("授权完成页的 ACK 监听（修复窗口不关闭）", () => {
  it("完成页同时包含 relay origin 和 opener origin", async () => {
    const verifier = randomBytes(32).toString("base64url");
    const challenge = (await import("node:crypto"))
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");
    const pageRes = await fetch(
      `${baseUrl}/__liveshare/owner-authorize?state=s1&code_challenge=${challenge}&instance=inst1&origin=${encodeURIComponent("http://127.0.0.1:3080")}`,
      { headers: { cookie: `relay_owner_session=${ownerCookie}` } },
    );
    const pageHtml = await pageRes.text();
    const csrfMatch = /name="csrf" value="([^"]*)"/u.exec(pageHtml);
    const csrf = csrfMatch?.[1] ?? "";

    const authRes = await fetch(`${baseUrl}/__liveshare/owner-authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `relay_owner_session=${ownerCookie}`,
      },
      body: new URLSearchParams({
        state: "s1",
        code_challenge: challenge,
        instance: "inst1",
        origin: "http://127.0.0.1:3080",
        csrf,
      }),
    });
    const html = await authRes.text();

    // postMessage 的 target 必须是 **DSH opener 的 origin**（浏览器投递规则）
    const targetMatch = /var target = "([^"]*)"/u.exec(html);
    expect(targetMatch?.[1]).toBe("http://127.0.0.1:3080");
    // ACK 的 event.origin 也是 DSH 的 origin
    const openerMatch = /var openerOrigin = "([^"]*)"/u.exec(html);
    expect(openerMatch?.[1]).toBe("http://127.0.0.1:3080");
    // 监听器必须用 openerOrigin 校验
    expect(html).toContain("event.origin !== openerOrigin");
  });
});

describe("viewer 页面资源（浏览器真实形状）", () => {
  it("页面把分享绑到 cookie，子资源不带 shareId 也能取回，插件查询串原样转发", async () => {
    const shareId = "share-viewer-page";
    const gatewayToken = "gateway-viewer-page";
    const paths: string[] = [];
    await registerTunnel(shareId, gatewayToken, (path) => {
      paths.push(path);
      if (path === "") {
        return {
          status: 200,
          body: {
            contentType: "text/html; charset=utf-8",
            base64: Buffer.from(
              "<html><head></head><body>viewer</body></html>",
            ).toString("base64"),
          },
        };
      }
      return {
        status: 200,
        body: {
          contentType: "text/javascript; charset=utf-8",
          base64: Buffer.from("console.log(1)").toString("base64"),
        },
      };
    });

    // 1) 页面：带 shareId，响应把分享绑到 cookie 上
    const page = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
      redirect: "manual",
    });
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("viewer");
    const shareCookie =
      page.headers
        .getSetCookie()
        .map((line) => /^relay_viewer_share=([^;]+)/u.exec(line)?.[1])
        .find((value) => value !== undefined) ?? "";
    expect(shareCookie).toBe(shareId);
    const setCookieLine =
      page.headers
        .getSetCookie()
        .find((line) => line.startsWith("relay_viewer_share=")) ?? "";
    expect(setCookieLine).toContain("HttpOnly");
    expect(setCookieLine).toContain("SameSite=Lax");

    const cookie = `relay_viewer_session=${viewerCookie}; relay_viewer_share=${shareCookie}`;

    // 2) 静态资源：浏览器请求 /assets/… 时不带 shareId，靠 cookie 解析
    const asset = await fetch(`${baseUrl}/assets/index-abc.js`, {
      headers: { cookie },
    });
    expect(asset.status).toBe(200);
    expect(await asset.text()).toBe("console.log(1)");
    expect(paths).toContain("assets/index-abc.js");

    // 3) 插件 bundle：模块列表与 rev 在查询串里，必须原样转发
    const pluginQuery =
      "??@deepseek-ai/dsh-client-modules/client.js&rev=320cb1b632a3";
    const plugin = await fetch(`${baseUrl}/plugins/${pluginQuery}`, {
      headers: { cookie },
    });
    expect(plugin.status).toBe(200);
    expect(paths).toContain(`plugins/${pluginQuery}`);

    // 4) 显式带 shareId 的资源请求：转发给 owner 前必须摘掉它
    const explicit = await fetch(
      `${baseUrl}/assets/index-abc.js?shareId=${shareId}`,
      { headers: { cookie } },
    );
    expect(explicit.status).toBe(200);
    expect(paths.every((path) => !path.includes("shareId"))).toBe(true);
  });

  it("没有 shareId 也没有绑定 cookie 的资源请求仍然 404", async () => {
    const res = await fetch(`${baseUrl}/assets/index-abc.js`, {
      headers: { cookie: `relay_viewer_session=${viewerCookie}` },
    });
    expect(res.status).toBe(404);
  });
});

describe("watch-only 过滤（политика шара и роль пользователя）", () => {
  const rpc = (shareId: string, cookie: string, body: unknown) =>
    fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
      method: "POST",
      headers: {
        cookie: `relay_viewer_session=${cookie}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(body),
    });

  it("watch-only: отправка промпта (call session/prompt) дропается с watch_only_denied, и хост его не получает", async () => {
    const shareId = "share-wo-deny";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-wo-deny",
      undefined,
      { policy: "watch-only" },
      (frame) => {
        frames.push(frame.body?.op ?? "");
        return { status: 200, body: { ok: true } };
      },
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    expect(res.status).toBe(403);
    // Форма ошибки, которую понимает carrier: `error.code` проходит его `codeShaped`,
    // `error.message` показывается в тосте вместо «Relay answered HTTP 403».
    // Без `Accept-Language` (undici шлёт `*`) — английский текст.
    expect(await res.json()).toEqual({
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: denyTexts("en").policy,
      },
    });
    // 关键：кадр не переслан хосту (drop, а не «переслать и пометить»)
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(frames).toEqual([]);

    // аудит: только метаданные (op и путь), без тела
    const denied = relay.stores.audit
      .listByShare(shareId)
      .find((event) => event["event"] === "viewer.frame.denied");
    expect(denied?.["detail"]).toBe("op=call path=/api/session/prompt");
    expect(denied?.["outcome"]).toBe("denied");
  });

  it("отказ с огромным query в path: в аудит попадает только эндпоинт", async () => {
    const shareId = "share-wo-deny-path-audit";
    await registerTunnel(
      shareId,
      "gateway-wo-deny-path-audit",
      undefined,
      { policy: "watch-only" },
      () => ({ status: 200, body: { ok: true } }),
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "call",
      // `path` — поле JSON-тела, а не строка запроса: лимиты request-target его
      // не ограничивают, поэтому в аудит не должно уходить ничего, кроме эндпоинта.
      path: `/api/session/prompt?x=${"a".repeat(1_000_000)}#frag`,
      body: {},
    });
    expect(res.status).toBe(403);
    const detail = relay.stores.audit
      .listByShare(shareId)
      .find((event) => event["event"] === "viewer.frame.denied")?.["detail"];
    expect(detail).toBe("op=call path=/api/session/prompt");
  });

  it("watch-only: отмена хода (call session/cancel) тоже дропается", async () => {
    const shareId = "share-wo-deny-cancel";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-wo-deny-cancel",
      undefined,
      { policy: "watch-only" },
      (frame) => {
        frames.push(frame.body?.op ?? "");
        return { status: 200, body: { ok: true } };
      },
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "call",
      path: "/api/session/cancel",
      body: {},
    });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: denyTexts("en").policy,
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(frames).toEqual([]);
  });

  it("watch-only: чтение сессий через call (/api/session/list) проходит и доходит до хоста", async () => {
    const shareId = "share-wo-read-call";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-wo-read-call",
      undefined,
      { policy: "watch-only" },
      (frame) => {
        frames.push(`${frame.body?.op ?? ""} ${frame.body?.path ?? ""}`);
        return { status: 200, body: { ok: true } };
      },
    );
    for (const path of [
      "/api/session/list",
      "/api/session/state",
      "/api/session/page",
    ]) {
      const res = await rpc(shareId, viewerCookie, {
        op: "call",
        path,
        body: {},
      });
      expect(res.status).toBe(200);
    }
    expect(frames).toContain("call /api/session/list");
    expect(frames).toContain("call /api/session/page");
  });

  it("watch-only: чтение потока (stream-open) проходит", async () => {
    const shareId = "share-wo-read";
    await registerTunnel(
      shareId,
      "gateway-wo-read",
      undefined,
      { policy: "watch-only" },
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "stream-open",
      id: 1,
      endpoint: "x",
      payload: {},
    });
    expect(res.status).toBe(200);
  });

  it("interactive: call проходит как раньше", async () => {
    const shareId = "share-interactive-call";
    await registerTunnel(
      shareId,
      "gateway-interactive-call",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    expect(res.status).toBe(200);
  });

  it("роль watch-only: отправка промпта дропается даже на interactive-шаре", async () => {
    const shareId = "share-role-wo";
    await registerTunnel(
      shareId,
      "gateway-role-wo",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, carolViewerCookie, {
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    expect(res.status).toBe(403);
    // Роль без canInteract: текст про учётную запись, а не про политику шара.
    expect(await res.json()).toEqual({
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: denyTexts("en").account,
      },
    });
  });

  it("язык отказа выбирается по Accept-Language (ru/zh)", async () => {
    const shareId = "share-wo-deny-locale";
    await registerTunnel(shareId, "gateway-wo-deny-locale", undefined, {
      policy: "watch-only",
    });
    for (const [header, locale] of [
      ["ru-RU,ru;q=0.9,en;q=0.8", "ru"],
      ["zh-CN,zh;q=0.9", "zh"],
    ] as const) {
      const res = await fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
        method: "POST",
        headers: {
          cookie: `relay_viewer_session=${viewerCookie}`,
          "content-type": "application/json",
          "accept-language": header,
        },
        body: JSON.stringify({ op: "call", path: "/api/session/prompt", body: {} }),
      });
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({
        error: {
          code: WATCH_ONLY_DENIED_CODE,
          message: denyTexts(locale).policy,
        },
      });
    }
  });

  it("роль watch-only: чтение сессий через call проходит", async () => {
    const shareId = "share-role-wo-read-call";
    await registerTunnel(
      shareId,
      "gateway-role-wo-read-call",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, carolViewerCookie, {
      op: "call",
      path: "/api/session/list",
      body: {},
    });
    expect(res.status).toBe(200);
  });

  it("роль watch-only: чтение потока проходит", async () => {
    const shareId = "share-role-wo-read";
    await registerTunnel(
      shareId,
      "gateway-role-wo-read",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, carolViewerCookie, {
      op: "stream-open",
      id: 2,
      endpoint: "x",
      payload: {},
    });
    expect(res.status).toBe(200);
  });

  it("совместимость: шар без policy ведёт себя как interactive", async () => {
    const shareId = "share-default-interactive";
    await registerTunnel(
      shareId,
      "gateway-default-interactive",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );
    const res = await rpc(shareId, viewerCookie, {
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    expect(res.status).toBe(200);
  });
});

/**
 * Баннер «политика доступа к сеансу» на зрительской странице.
 *
 * Релей не рисует UI: он вклеивает в `<head>` второй скрипт, который читает
 * `capabilities.watchOnly` из `/__liveshare/context`. Здесь проверяем, что скрипт
 * действительно попадает в страницу с правильными стартовыми флагами и что carrier
 * остаётся первым (иначе shell-бандл не найдёт `__DSH_TRANSPORT__`).
 */
describe("баннер политики доступа к сеансу на viewer-странице", () => {
  const pageAnswer =
    (html: string) =>
    (path: string): { status: number; body: unknown } =>
      path === ""
        ? {
            status: 200,
            body: {
              contentType: "text/html; charset=utf-8",
              base64: Buffer.from(html).toString("base64"),
            },
          }
        : { status: 404, body: { error: "asset-not-found" } };

  const viewerHeaders = (): Record<string, string> => ({
    cookie: `relay_viewer_session=${viewerCookie}`,
  });

  it("watch-only: в страницу попадает скрипт баннера с watchOnly=true и policy=watch-only", async () => {
    const shareId = "share-page-watch-only";
    await registerTunnel(
      shareId,
      "gateway-page-watch-only",
      pageAnswer("<html><head></head><body>viewer</body></html>"),
      { policy: "watch-only" },
    );
    const res = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: viewerHeaders(),
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(VIEWER_POLICY_NOTICE_ID);
    expect(html).toContain('"watchOnly":true');
    expect(html).toContain('"policy":"watch-only"');
    // carrier идёт первым: shell-бандл должен увидеть __DSH_TRANSPORT__
    const carrierAt = html.indexOf("__DSH_TRANSPORT__");
    expect(carrierAt).toBeGreaterThan(-1);
    expect(carrierAt).toBeLessThan(html.indexOf(VIEWER_POLICY_NOTICE_ID));
  });

  it("интерактивный шар: стартовые флаги watchOnly=false", async () => {
    const shareId = "share-page-interactive";
    await registerTunnel(
      shareId,
      "gateway-page-interactive",
      pageAnswer("<html><head></head><body>viewer</body></html>"),
    );
    const res = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: viewerHeaders(),
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(VIEWER_POLICY_NOTICE_ID);
    expect(html).toContain('"watchOnly":false');
    expect(html).toContain('"policy":"interactive"');
  });

  it("роль watch-only: стартовые флаги policy=interactive, watchOnly=true", async () => {
    const shareId = "share-page-role-watch-only";
    await registerTunnel(
      shareId,
      "gateway-page-role-watch-only",
      pageAnswer("<html><head></head><body>viewer</body></html>"),
    );
    const res = await fetch(`${baseUrl}/?shareId=${shareId}`, {
      headers: { cookie: `relay_viewer_session=${carolViewerCookie}` },
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('"policy":"interactive"');
    expect(html).toContain('"watchOnly":true');
  });
});

describe("owner 管理 политики share（owner-credential, без статического токена）", () => {
  const policyUrl = (shareId: string): string =>
    `${baseUrl}/__liveshare/share/policy?shareId=${encodeURIComponent(shareId)}`;

  const ownerHeaders = (): Record<string, string> => ({
    "x-liveshare-owner-credential": credential,
  });

  async function claimShare(shareId: string): Promise<void> {
    const res = await fetch(
      `${baseUrl}/__liveshare/share/claim?shareId=${encodeURIComponent(shareId)}`,
      {
        method: "POST",
        headers: {
          authorization: "Bearer gateway-token",
          "x-liveshare-owner-credential": credential,
        },
      },
    );
    expect(res.status).toBe(200);
  }

  it("owner читает политику своего шара (по умолчанию interactive)", async () => {
    const shareId = "owner-policy-read";
    await claimShare(shareId);
    const res = await fetch(policyUrl(shareId), { headers: ownerHeaders() });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { shareId?: string; policy?: string };
    expect(body.shareId).toBe(shareId);
    expect(body.policy).toBe("interactive");
  });

  it("owner меняет политику, enforcement применяется, аудит записан", async () => {
    const shareId = "owner-policy-write";
    await registerTunnel(
      shareId,
      "gateway-owner-policy-write",
      undefined,
      undefined,
      () => ({
        status: 200,
        body: { ok: true },
      }),
    );

    // исходная версия ACL до изменения
    const beforeRes = await fetch(policyUrl(shareId), {
      headers: ownerHeaders(),
    });
    expect(beforeRes.status).toBe(200);
    const before = (await beforeRes.json()) as {
      policy?: string;
      accessVersion?: number;
    };
    expect(before.policy).toBe("interactive");
    const beforeVersion = before.accessVersion ?? 0;

    const setRes = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(setRes.status).toBe(200);
    const setBody = (await setRes.json()) as {
      policy?: string;
      accessVersion?: number;
    };
    expect(setBody.policy).toBe("watch-only");
    expect(setBody.accessVersion).toBeGreaterThan(beforeVersion);

    // повторное чтение отдаёт новое значение и выросшую версию ACL
    const readRes = await fetch(policyUrl(shareId), {
      headers: ownerHeaders(),
    });
    const readBody = (await readRes.json()) as {
      policy?: string;
      accessVersion?: number;
    };
    expect(readBody.policy).toBe("watch-only");
    expect(readBody.accessVersion).toBe(setBody.accessVersion);

    // enforcement: интерактивный op дропается, чтение потока проходит
    const rpcRes = await fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
      method: "POST",
      headers: {
        cookie: `relay_viewer_session=${viewerCookie}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ op: "call", path: "/api/session/prompt", body: {} }),
    });
    expect(rpcRes.status).toBe(403);
    expect(await rpcRes.json()).toEqual({
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: denyTexts("en").policy,
      },
    });

    const streamRes = await fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
      method: "POST",
      headers: {
        cookie: `relay_viewer_session=${viewerCookie}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        op: "stream-open",
        id: 1,
        endpoint: "session/events",
        payload: {},
      }),
    });
    expect(streamRes.status).toBe(200);

    // аудит с атрибуцией инициатора (owner)
    const events = relay.stores.audit.listByShare(shareId);
    const changed = events.find(
      (event) => event["event"] === "share.policy.changed",
    );
    expect(changed).toBeDefined();
    expect(changed?.["actor_key"]).toBe("alice");
  });

  it("owner возвращает политику обратно в interactive", async () => {
    const shareId = "owner-policy-revert";
    await claimShare(shareId);
    await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    const back = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "interactive" }),
    });
    expect(back.status).toBe(200);
    const read = await fetch(policyUrl(shareId), { headers: ownerHeaders() });
    expect(((await read.json()) as { policy?: string }).policy).toBe(
      "interactive",
    );
  });

  it("чужой owner не может менять политику (403)", async () => {
    const shareId = "owner-policy-other";
    // у mallory должен быть owner-рекорд: shares.owner_id — внешний ключ на owners
    relay.stores.owners.upsert({
      ownerId: "mallory",
      subjectId: "mallory",
      displayName: "Mallory",
      providerId: "relay",
      tenantId: "default",
    });
    relay.stores.shares.claim(shareId, "mallory", Date.now());
    const res = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "not-share-owner" });
  });

  it("без owner-credential — 401", async () => {
    const res = await fetch(policyUrl("any-share"), {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "owner-credential-required" });
  });

  it("невалидная политика — 400, неизвестный шар — 404", async () => {
    const shareId = "owner-policy-invalid";
    await claimShare(shareId);
    const bad = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "read-only" }),
    });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "invalid-policy" });

    const missing = await fetch(policyUrl("does-not-exist"), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(missing.status).toBe(404);
  });

  it("GET без credential — 401, GET чужим owner — 403", async () => {
    const shareId = "owner-policy-read-other";
    relay.stores.owners.upsert({
      ownerId: "mallory",
      subjectId: "mallory",
      displayName: "Mallory",
      providerId: "relay",
      tenantId: "default",
    });
    relay.stores.shares.claim(shareId, "mallory", Date.now());

    const noCred = await fetch(policyUrl(shareId));
    expect(noCred.status).toBe(401);
    expect(await noCred.json()).toEqual({ error: "owner-credential-required" });

    const foreign = await fetch(policyUrl(shareId), {
      headers: ownerHeaders(),
    });
    expect(foreign.status).toBe(403);
    expect(await foreign.json()).toEqual({ error: "not-share-owner" });
  });

  it("просроченный owner-credential — 401 на чтении и записи", async () => {
    const expiresAt = Date.now() - 60_000;
    const expired = issueCredential({
      payload: { subjectId: "alice", displayName: "Alice", expiresAt },
      secret: relay.config.signingSecret,
    });
    relay.stores.owners.saveCredential({
      credentialHash: hashToken(expired),
      ownerId: "alice",
      expiresAt,
      revoked: false,
    });
    const headers = {
      "x-liveshare-owner-credential": expired,
      "content-type": "application/json",
    };
    const put = await fetch(policyUrl("any-share"), {
      method: "PUT",
      headers,
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(401);
    expect(await put.json()).toEqual({ error: "owner-credential-required" });
    const get = await fetch(policyUrl("any-share"), { headers });
    expect(get.status).toBe(401);
  });

  it("отозванный owner-credential — 401 на чтении и записи", async () => {
    const expiresAt = Date.now() + 3_600_000;
    const revoked = issueCredential({
      payload: { subjectId: "alice", displayName: "Alice", expiresAt },
      secret: relay.config.signingSecret,
    });
    relay.stores.owners.saveCredential({
      credentialHash: hashToken(revoked),
      ownerId: "alice",
      expiresAt,
      revoked: false,
    });
    relay.stores.owners.revokeCredential(hashToken(revoked));
    const headers = {
      "x-liveshare-owner-credential": revoked,
      "content-type": "application/json",
    };
    const put = await fetch(policyUrl("any-share"), {
      method: "PUT",
      headers,
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(401);
    const get = await fetch(policyUrl("any-share"), { headers });
    expect(get.status).toBe(401);
  });

  it("viewer-cookie без owner-credential — 401 на чтении и записи", async () => {
    const headers = {
      cookie: `relay_viewer_session=${viewerCookie}`,
      "content-type": "application/json",
    };
    const put = await fetch(policyUrl("any-share"), {
      method: "PUT",
      headers,
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(401);
    expect(await put.json()).toEqual({ error: "owner-credential-required" });
    const get = await fetch(policyUrl("any-share"), { headers });
    expect(get.status).toBe(401);
  });

  it("чужой stopped/expired шар — 403 (владение проверяется раньше статуса)", async () => {
    relay.stores.owners.upsert({
      ownerId: "mallory",
      subjectId: "mallory",
      displayName: "Mallory",
      providerId: "relay",
      tenantId: "default",
    });

    const stoppedId = "owner-policy-foreign-stopped";
    relay.stores.shares.claim(stoppedId, "mallory", Date.now());
    expect(relay.stores.shares.stop(stoppedId, "mallory")).toBe(true);
    const stoppedPut = await fetch(policyUrl(stoppedId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(stoppedPut.status).toBe(403);
    expect(await stoppedPut.json()).toEqual({ error: "not-share-owner" });

    const expiredId = "owner-policy-foreign-expired";
    relay.stores.shares.claim(expiredId, "mallory", Date.now());
    relay.stores.shares.create({
      shareId: expiredId,
      ownerId: "mallory",
      sessionId: "s-exp",
      sessionTitle: "Expired",
      accessMode: "open",
      sessionMode: "view",
      policy: "interactive",
      allowsFork: false,
      allowedSubjectIds: [],
      expiresAt: Date.now() - 60_000,
      stopped: false,
      createdAt: Date.now(),
      accessVersion: 1,
    });
    const expiredPut = await fetch(policyUrl(expiredId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(expiredPut.status).toBe(403);
    expect(await expiredPut.json()).toEqual({ error: "not-share-owner" });
  });

  it("свой stopped шар — PUT 410, GET 200", async () => {
    const shareId = "owner-policy-own-stopped";
    const gatewayToken = "gateway-owner-policy-own-stopped";
    await registerTunnel(shareId, gatewayToken);
    const stop = await fetch(
      `${baseUrl}/__liveshare/share?shareId=${shareId}`,
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${gatewayToken}` },
      },
    );
    expect(stop.status).toBe(200);

    const put = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(410);
    expect(await put.json()).toEqual({ error: "share-stopped" });

    const get = await fetch(policyUrl(shareId), { headers: ownerHeaders() });
    expect(get.status).toBe(200);
    const body = (await get.json()) as {
      shareId?: string;
      policy?: string;
      accessVersion?: number;
    };
    expect(body.shareId).toBe(shareId);
    expect(body.policy).toBe("interactive");
    expect(typeof body.accessVersion).toBe("number");
  });

  it("свой expired шар — PUT 410, GET 200", async () => {
    const shareId = "owner-policy-own-expired";
    await registerTunnel(
      shareId,
      "gateway-owner-policy-own-expired",
      undefined,
      { expiresAt: new Date(Date.now() - 60_000).toISOString() },
    );
    const put = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(410);
    expect(await put.json()).toEqual({ error: "share-expired" });

    const get = await fetch(policyUrl(shareId), { headers: ownerHeaders() });
    expect(get.status).toBe(200);
    expect(((await get.json()) as { policy?: string }).policy).toBe(
      "interactive",
    );
  });

  it("неподдерживаемый метод — 405", async () => {
    const post = await fetch(policyUrl("any-share"), {
      method: "POST",
      headers: ownerHeaders(),
    });
    expect(post.status).toBe(405);
    const del = await fetch(policyUrl("any-share"), {
      method: "DELETE",
      headers: ownerHeaders(),
    });
    expect(del.status).toBe(405);
  });

  it("ACL-снимок /__liveshare/requests содержит policy (additive)", async () => {
    const shareId = "owner-policy-acl";
    const gatewayToken = "gateway-policy-acl";
    await registerTunnel(shareId, gatewayToken);
    const setRes = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(setRes.status).toBe(200);
    const res = await fetch(
      `${baseUrl}/__liveshare/requests?shareId=${encodeURIComponent(shareId)}`,
      { headers: { authorization: `Bearer ${gatewayToken}` } },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { policy?: string; version?: number };
    expect(body.policy).toBe("watch-only");
    expect(typeof body.version).toBe("number");
  });

  it("watch-only переживает повторную регистрацию без policy (перезапуск DSH / реконнект туннеля)", async () => {
    const shareId = "owner-policy-sticky";
    const gatewayToken = "gateway-owner-policy-sticky";
    const close = await registerTunnel(shareId, gatewayToken);
    const put = await fetch(policyUrl(shareId), {
      method: "PUT",
      headers: { ...ownerHeaders(), "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(put.status).toBe(200);
    close();
    await new Promise((resolve) => setTimeout(resolve, 150));

    // «Перезапуск DSH»: тот же shareId, параметра policy нет — DSH его не шлёт
    await registerTunnel(shareId, gatewayToken);
    expect(relay.stores.shares.get(shareId)?.policy).toBe("watch-only");
    const res = await fetch(
      `${baseUrl}/__liveshare/context?shareId=${shareId}`,
      { headers: { cookie: `relay_viewer_session=${viewerCookie}` } },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      capabilities?: Record<string, unknown>;
    };
    expect(body.capabilities?.["policy"]).toBe("watch-only");
    expect(body.capabilities?.["watchOnly"]).toBe(true);
    // ложной смены политики повторная регистрация не пишет
    const changed = relay.stores.audit
      .listByShare(shareId)
      .filter((event) => event["event"] === "share.policy.changed");
    expect(changed).toHaveLength(1); // только PUT владельца
  });

  it("явный policy в регистрации применяется и аудируется как via=register", async () => {
    const shareId = "owner-policy-register-explicit";
    const gatewayToken = "gateway-owner-policy-register-explicit";
    const closeFirst = await registerTunnel(shareId, gatewayToken);
    closeFirst();
    await new Promise((resolve) => setTimeout(resolve, 150));

    await registerTunnel(shareId, gatewayToken, undefined, {
      policy: "watch-only",
    });
    expect(relay.stores.shares.get(shareId)?.policy).toBe("watch-only");
    const policyChanges = (): Record<string, unknown>[] =>
      relay.stores.audit
        .listByShare(shareId)
        .filter((event) => event["event"] === "share.policy.changed");
    const registered = policyChanges().find((event) =>
      String(event["detail"]).includes("via=register"),
    );
    expect(registered).toBeDefined();
    expect(registered?.["actor_key"]).toBe("alice");
    expect(registered?.["detail"]).toBe("policy=watch-only via=register");

    // повтор с тем же значением — новой записи о смене политики не добавляет
    const before = policyChanges().length;
    await registerTunnel(shareId, gatewayToken, undefined, {
      policy: "watch-only",
    });
    expect(policyChanges()).toHaveLength(before);
  });
});

describe("owner login polling", () => {
  it("delivers the code only to the polling host and exchanges it once", async () => {
    const root = baseUrl + "/__liveshare/owner-";
    const verifier = randomBytes(32).toString("base64url");
    const challenge = (await import("node:crypto"))
      .createHash("sha256")
      .update(verifier)
      .digest("base64url");
    const state = randomBytes(16).toString("base64url");
    const instance = "poll-host";
    const params = new URLSearchParams({
      mode: "poll",
      state,
      instance,
      code_challenge: challenge,
      origin: "http://localhost:3080",
    });
    const headers = { cookie: "relay_owner_session=" + ownerCookie };
    const post = (path: string, data: object) =>
      fetch(root + path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(data),
      });
    const poll = async (instanceKey = instance) => {
      const res = await post("login-poll", { state, instanceKey });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      return (await res.json()) as { status: string; code?: string };
    };

    expect(await poll()).toEqual({ status: "expired" });
    const url = root + "authorize?" + params.toString();
    const redirect = await fetch(url, { redirect: "manual" });
    expect(
      decodeURIComponent(redirect.headers.get("location") ?? ""),
    ).toContain("mode=poll");
    const html = await (await fetch(url, { headers })).text();
    const fields = Object.fromEntries(
      [...html.matchAll(/name="([^"]+)" value="([^"]*)"/gu)].map((m) => [
        m[1],
        m[2],
      ]),
    );
    expect(fields.mode).toBe("poll");
    expect(await poll()).toEqual({ status: "pending" });
    const approve = (changes = {}) =>
      fetch(root + "authorize", {
        method: "POST",
        headers,
        body: new URLSearchParams({ ...fields, ...changes }),
      });
    expect((await approve({ csrf: "invalid" })).status).toBe(403);
    expect((await approve({ code_challenge: "changed" })).status).toBe(409);
    const confirmed = await approve();
    expect(confirmed.status).toBe(200);
    const page = await confirmed.text();
    expect(page).not.toContain("postMessage");
    expect(await poll("different")).toEqual({ status: "expired" });
    const issued = await poll();
    expect(issued).toEqual({ status: "issued", code: expect.any(String) });
    expect(page).not.toContain(issued.code);
    expect((await approve()).status).toBe(200);
    expect(await poll()).toEqual(issued);
    const redeem = () =>
      post("credential", {
        code: issued.code,
        code_verifier: verifier,
        instanceKey: instance,
      });
    const answers = await Promise.all([redeem(), redeem()]);
    expect(answers.map((r) => r.status).sort()).toEqual([200, 400]);
    expect(await answers.find((r) => r.ok)?.json()).toMatchObject({
      credential: expect.any(String),
    });
    expect(await answers.find((r) => !r.ok)?.json()).toEqual({
      error: "code-replayed",
    });
    expect(await poll()).toEqual({ status: "expired" });
    expect((await approve()).status).toBe(409);
  });
});

describe("отзыв доступа на лету: capability и снимок политики", () => {
  const rpc = (shareId: string, cookie: string, body: unknown) =>
    fetch(`${baseUrl}/__share/rpc?shareId=${shareId}`, {
      method: "POST",
      headers: {
        cookie: `relay_viewer_session=${cookie}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(body),
    });

  /** Создать зрителя с паролем и получить его viewer-cookie. */
  const createViewer = async (
    userId: string,
    password: string,
  ): Promise<string> => {
    relay.stores.users.create({
      userId,
      subjectId: userId,
      displayName: userId,
      passwordHash: await hashPassword(password),
      roles: ["viewer"],
      now: Date.now(),
    });
    const res = await fetch(`${baseUrl}/__liveshare/viewer-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ user: userId, password, returnTo: "/" }),
      redirect: "manual",
    });
    return extractCookie(res, "relay_viewer_session");
  };

  it("disabled: живая сессия гаснет, rpc отвечает 401", async () => {
    const cookie = await createViewer("dave", "dave-password-789");
    const shareId = "share-revoke-disabled";
    await registerTunnel(
      shareId,
      "gateway-revoke-disabled",
      undefined,
      undefined,
      () => ({ status: 200, body: { ok: true } }),
    );
    const call = { op: "call", path: "/api/session/list", body: {} };
    expect((await rpc(shareId, cookie, call)).status).toBe(200);

    expect(
      relay.stores.users.updateProfile("dave", { disabled: true }, Date.now()),
    ).toBe(true);
    const after = await rpc(shareId, cookie, call);
    expect(after.status).toBe(401);
    expect(await after.json()).toEqual({ error: "sign-in-expired" });
  });

  it("banned: сессия жива в БД, но прав нет — 401", async () => {
    const cookie = await createViewer("erin", "erin-password-789");
    const shareId = "share-revoke-banned";
    await registerTunnel(
      shareId,
      "gateway-revoke-banned",
      undefined,
      undefined,
      () => ({ status: 200, body: { ok: true } }),
    );
    const call = { op: "call", path: "/api/session/list", body: {} };
    expect(relay.stores.users.setRoles("erin", ["banned"], Date.now())).toBe(
      true,
    );
    // Cookie не удалена: 401 даёт именно проверка capability, а не пропавшая сессия.
    expect(relay.sessions.verify(cookie, "viewer", Date.now())).toBeDefined();
    expect((await rpc(shareId, cookie, call)).status).toBe(401);
    // Роль вернули — доступ вернулся вместе с ней.
    expect(relay.stores.users.setRoles("erin", ["viewer"], Date.now())).toBe(
      true,
    );
    expect((await rpc(shareId, cookie, call)).status).toBe(200);
  });

  /** Послать тело двумя частями и поменять политику между ними. */
  const rpcSplit = (
    shareId: string,
    cookie: string,
    payload: string,
    mutate: () => void,
  ): Promise<{ status: number; body: string }> =>
    new Promise((resolve, reject) => {
      const url = new URL(`${baseUrl}/__share/rpc?shareId=${shareId}`);
      const req = httpRequest(
        {
          hostname: url.hostname,
          port: url.port,
          path: `${url.pathname}${url.search}`,
          method: "POST",
          headers: {
            cookie: `relay_viewer_session=${cookie}`,
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(payload)),
          },
        },
        (res) => {
          let body = "";
          res.setEncoding("utf8");
          res.on("data", (chunk: string) => {
            body += chunk;
          });
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
        },
      );
      req.on("error", reject);
      const half = Math.floor(payload.length / 2);
      req.write(payload.slice(0, half));
      // К этому моменту релей уже принял запрос (checkAccess прошёл), а тело ещё
      // читается — окно, в котором политика успевает измениться.
      setTimeout(() => {
        mutate();
        req.end(payload.slice(half));
      }, 60);
    });

  it("watch-only → interactive на середине чтения тела: кадр проходит", async () => {
    const shareId = "share-policy-mid-interactive";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-policy-mid-interactive",
      undefined,
      { policy: "watch-only" },
      (frame) => {
        frames.push(`${frame.body?.op ?? ""} ${frame.body?.path ?? ""}`);
        return { status: 200, body: { ok: true } };
      },
    );
    const payload = JSON.stringify({
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    const res = await rpcSplit(shareId, viewerCookie, payload, () => {
      relay.stores.shares.setPolicy(shareId, "interactive");
    });
    expect(res.status).toBe(200);
    expect(frames).toEqual(["call /api/session/prompt"]);
  });

  it("interactive → watch-only на середине чтения тела: кадр дропается", async () => {
    const shareId = "share-policy-mid-watchonly";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-policy-mid-watchonly",
      undefined,
      undefined,
      (frame) => {
        frames.push(`${frame.body?.op ?? ""} ${frame.body?.path ?? ""}`);
        return { status: 200, body: { ok: true } };
      },
    );
    const payload = JSON.stringify({
      op: "call",
      path: "/api/session/prompt",
      body: {},
    });
    const res = await rpcSplit(shareId, viewerCookie, payload, () => {
      relay.stores.shares.setPolicy(shareId, "watch-only");
    });
    expect(res.status).toBe(403);
    expect(JSON.parse(res.body)).toEqual({
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: denyTexts("en").policy,
      },
    });
    expect(frames).toEqual([]);
  });

  it("ban на середине чтения тела: read-only call не доходит до владельца", async () => {
    const cookie = await createViewer("frank", "frank-password-789");
    const shareId = "share-ban-mid-body";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-ban-mid-body",
      undefined,
      undefined,
      (frame) => {
        frames.push(`${frame.body?.op ?? ""} ${frame.body?.path ?? ""}`);
        return { status: 200, body: { ok: true } };
      },
    );
    // Чтение сессии разрешено даже в watch-only, поэтому одного `watchOnly` от
    // забаненного мало: право смотреть (`canView`) проверяется заново.
    const payload = JSON.stringify({
      op: "call",
      path: "/api/session/state",
      body: {},
    });
    const res = await rpcSplit(shareId, cookie, payload, () => {
      relay.stores.users.setRoles("frank", ["banned"], Date.now());
    });
    expect(res.status).toBe(403);
    expect(JSON.parse(res.body)).toEqual({ error: "access-revoked" });
    expect(frames).toEqual([]);
  });

  it("disable на середине чтения тела: сессия гаснет, read-only call отклоняется", async () => {
    const cookie = await createViewer("gina", "gina-password-789");
    const shareId = "share-disable-mid-body";
    const frames: string[] = [];
    await registerTunnel(
      shareId,
      "gateway-disable-mid-body",
      undefined,
      undefined,
      (frame) => {
        frames.push(`${frame.body?.op ?? ""} ${frame.body?.path ?? ""}`);
        return { status: 200, body: { ok: true } };
      },
    );
    const payload = JSON.stringify({
      op: "call",
      path: "/api/session/state",
      body: {},
    });
    const res = await rpcSplit(shareId, cookie, payload, () => {
      relay.stores.users.updateProfile("gina", { disabled: true }, Date.now());
    });
    expect(res.status).toBe(403);
    expect(JSON.parse(res.body)).toEqual({ error: "access-revoked" });
    expect(frames).toEqual([]);
  });
});
