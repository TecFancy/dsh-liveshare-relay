/**
 * 隧道测试：连接代次、断线失败关闭、请求路由。
 *
 * 用假的 WebSocket 对象测试，不启动真实网络。
 */

import { describe, expect, it, beforeEach, vi } from "vitest";
import { EventEmitter } from "node:events";
import { TunnelManager } from "../src/owner/tunnel.js";
import type { RegistrationRequest } from "../src/owner/registration.js";

/** 一个假的 WebSocket，记录发出的帧。 */
class FakeSocket extends EventEmitter {
  readyState = 1;
  readonly sent: string[] = [];
  closed: { code: number; reason: string } | undefined;

  send(data: string): void {
    this.sent.push(data);
  }

  close(code: number, reason: string): void {
    this.closed = { code, reason };
    this.readyState = 3;
    this.emit("close");
  }

  /** 模拟收到一帧。 */
  receive(frame: unknown): void {
    this.emit("message", Buffer.from(JSON.stringify(frame), "utf8"));
  }
}

const registration: RegistrationRequest = {
  shareId: "share-1",
  sessionId: "session-1",
  sessionTitle: "Test",
  accessMode: "open",
  sessionMode: "view",
  policy: "interactive",
  allowsFork: false,
  allowedSubjectIds: [],
  expiresAt: undefined,
  ownerDisplayName: "Owner",
  ownerProviderId: "relay",
  ownerTenantId: "default",
  ownerInstanceId: "inst-1",
  dshVersion: "0.2.2-rc.2",
  capabilities: ["session-mode"],
};

const actor = {
  providerId: "relay",
  tenantId: "default",
  subjectId: "viewer-1",
};

let tunnel: TunnelManager;

beforeEach(() => {
  tunnel = new TunnelManager();
});

describe("注册与在线状态", () => {
  it("注册后分享在线", () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    expect(tunnel.isOnline("share-1")).toBe(true);
  });

  it("未注册的分享不在线", () => {
    expect(tunnel.isOnline("nope")).toBe(false);
  });

  it("能取回注册信息", () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    expect(tunnel.registrationOf("share-1")?.sessionId).toBe("session-1");
  });

  it("重连时代次递增", () => {
    const s1 = new FakeSocket();
    const e1 = tunnel.register(s1 as never, registration, "token-1");
    const s2 = new FakeSocket();
    const e2 = tunnel.register(s2 as never, registration, "token-2");
    expect(e2).toBeGreaterThan(e1);
  });

  it("重连时旧连接被关闭", () => {
    const s1 = new FakeSocket();
    tunnel.register(s1 as never, registration, "token-1");
    const s2 = new FakeSocket();
    tunnel.register(s2 as never, registration, "token-2");
    expect(s1.closed?.code).toBe(4000);
  });
});

describe("请求转发", () => {
  it("转发请求并收到应答", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");

    const promise = tunnel.forward(
      "share-1",
      { op: "call", path: "/test" },
      actor,
    );
    // 从发出的帧里取出 id
    expect(socket.sent).toHaveLength(1);
    const sent = JSON.parse(socket.sent[0] ?? "{}") as { id: number };
    socket.receive({
      type: "share-rpc-res",
      id: sent.id,
      status: 200,
      body: { ok: true },
    });

    const result = await promise;
    expect(result.status).toBe(200);
    expect(result.body).toEqual({ ok: true });
  });

  it("请求体原样转发不解析", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    const opaqueBody = {
      op: "call",
      path: "/x",
      body: { nested: { deep: [1, 2, 3] } },
    };
    void tunnel.forward("share-1", opaqueBody, actor).catch(() => undefined);
    const sent = JSON.parse(socket.sent[0] ?? "{}") as { body: unknown };
    expect(sent.body).toEqual(opaqueBody);
  });

  it("actor 由调用方提供，不来自请求体", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    void tunnel
      .forward("share-1", { op: "call", actor: { subjectId: "fake" } }, actor)
      .catch(() => undefined);
    const sent = JSON.parse(socket.sent[0] ?? "{}") as { actor: unknown };
    expect(sent.actor).toEqual(actor);
  });

  it("分享不在线时转发失败", async () => {
    await expect(tunnel.forward("nope", {}, actor)).rejects.toThrow(
      "owner-offline",
    );
  });

  it("断线时在途请求失败", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    const promise = tunnel.forward("share-1", {}, actor);
    socket.emit("close");
    await expect(promise).rejects.toThrow("owner-disconnected");
  });

  it("重连时旧连接的在途请求失败", async () => {
    const s1 = new FakeSocket();
    tunnel.register(s1 as never, registration, "token-1");
    const promise = tunnel.forward("share-1", {}, actor);
    const s2 = new FakeSocket();
    tunnel.register(s2 as never, registration, "token-2");
    await expect(promise).rejects.toThrow("owner reconnected");
  });

  it("旧连接的迟到应答被丢弃", async () => {
    const s1 = new FakeSocket();
    tunnel.register(s1 as never, registration, "token-1");
    const s2 = new FakeSocket();
    tunnel.register(s2 as never, registration, "token-2");

    // 新连接发一个请求
    const promise = tunnel.forward("share-1", {}, actor);
    const sent = JSON.parse(s2.sent[0] ?? "{}") as { id: number };

    // 旧连接发一个同 id 的应答——应该被忽略
    s1.receive({ type: "share-rpc-res", id: sent.id, status: 500 });

    // 新连接发正确应答
    s2.receive({
      type: "share-rpc-res",
      id: sent.id,
      status: 200,
      body: { ok: true },
    });
    const result = await promise;
    expect(result.status).toBe(200);
  });

  it("未知 id 的应答被忽略", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    // 不应抛错
    socket.receive({ type: "share-rpc-res", id: 999, status: 200 });
    expect(tunnel.isOnline("share-1")).toBe(true);
  });

  it("非法帧被忽略", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    socket.emit("message", Buffer.from("not json", "utf8"));
    socket.receive({ type: "unknown-type", id: 1 });
    expect(tunnel.isOnline("share-1")).toBe(true);
  });
});

describe("取消与断开", () => {
  it("取消在途请求", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    const promise = tunnel.forward("share-1", {}, actor);
    const sent = JSON.parse(socket.sent[0] ?? "{}") as { id: number };
    tunnel.cancel("share-1", sent.id);
    await expect(promise).rejects.toThrow("cancelled");
    // 应该发出了 cancel 帧
    expect(socket.sent.some((s) => s.includes("share-rpc-cancel"))).toBe(true);
  });

  it("disconnect 关闭连接并失败在途请求", async () => {
    const socket = new FakeSocket();
    tunnel.register(socket as never, registration, "token-1");
    const promise = tunnel.forward("share-1", {}, actor);
    tunnel.disconnect("share-1");
    await expect(promise).rejects.toThrow("share stopped");
    expect(tunnel.isOnline("share-1")).toBe(false);
    expect(socket.closed?.code).toBe(4001);
  });

  it("closeAll 关闭全部连接", () => {
    const s1 = new FakeSocket();
    const s2 = new FakeSocket();
    tunnel.register(s1 as never, registration, "token-1");
    tunnel.register(
      s2 as never,
      { ...registration, shareId: "share-2" },
      "token-2",
    );
    tunnel.closeAll();
    expect(tunnel.isOnline("share-1")).toBe(false);
    expect(tunnel.isOnline("share-2")).toBe(false);
  });
});

describe("请求超时", () => {
  it("超时后请求失败", async () => {
    vi.useFakeTimers();
    try {
      const socket = new FakeSocket();
      tunnel.register(socket as never, registration, "token-1");
      const promise = tunnel.forward("share-1", {}, actor);
      vi.advanceTimersByTime(31_000);
      await expect(promise).rejects.toThrow("request-timeout");
    } finally {
      vi.useRealTimers();
    }
  });
});
