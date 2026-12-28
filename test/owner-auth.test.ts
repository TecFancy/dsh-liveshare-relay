/**
 * owner 注册与授权测试：重点验证第三方漏洞已被堵住。
 *
 * 这些测试直接对应第三方 relay 的三个缺陷：
 * 1. 匿名者能拿 owner 凭据
 * 2. 身份可自选
 * 3. 授权码可重放
 */

import { describe, expect, it, beforeEach } from "vitest";
import { randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { openStores, type Stores } from "../src/store/index.js";
import { OwnerAuthService, pkceChallenge } from "../src/owner/auth-code.js";
import {
  parseRegistration,
  buildRegistrationUrl,
  RegistrationRejected,
} from "../src/owner/registration.js";
import { verifyCredential, decodeCredential } from "../src/auth/credential.js";
import {
  currentOwnerId,
  ensureOwnerRecord,
  type LoginDeps,
} from "../src/owner/login.js";
import { UserDirectory, type UserRole } from "../src/auth/users.js";
import { SessionService, COOKIE_NAMES } from "../src/auth/session.js";
import { AuthRegistry } from "../src/auth/providers/registry.js";
import { RateLimiter } from "../src/auth/rate-limit.js";

const secret = randomBytes(32);
let stores: Stores;
let service: OwnerAuthService;

const owner = {
  ownerId: "owner-1",
  subjectId: "owner-subject",
  displayName: "Owner Name",
  providerId: "relay",
  tenantId: "default",
};

beforeEach(() => {
  stores = openStores(":memory:");
  stores.owners.upsert(owner);
  service = new OwnerAuthService(
    stores.authCodes,
    stores.owners,
    secret,
    60_000,
    7 * 24 * 3600_000,
  );
});

describe("授权码兑换（堵第三方漏洞）", () => {
  it("正确的 code + verifier 能换到 credential", () => {
    const verifier = "test-verifier-abcdefghijklmnopqrstuvwxyz";
    const challenge = pkceChallenge(verifier);
    const { code } = service.issueCode(
      "owner-1",
      challenge,
      "instance-1",
      1_000,
    );
    const result = service.redeem(code, verifier, "instance-1", 2_000);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.owner.ownerId).toBe("owner-1");
    // credential 能被验签
    expect(verifyCredential(result.credential, secret, 2_000)).toBeDefined();
  });

  it("credential 的身份来自授权码绑定值，不是调用者自报", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    const result = service.redeem(code, verifier, "instance-1", 2_000);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const payload = decodeCredential(result.credential);
    // 身份必须是 owner-1 的 subjectId，不能是别的
    expect(payload?.subjectId).toBe("owner-subject");
    expect(payload?.displayName).toBe("Owner Name");
  });

  it("错误的 verifier 兑换失败", () => {
    const verifier = "correct-verifier";
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    const result = service.redeem(code, "wrong-verifier", "instance-1", 2_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toBe("invalid-code-verifier");
  });

  it("授权码重放失败（第二次兑换）", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    expect(service.redeem(code, verifier, "instance-1", 2_000).ok).toBe(true);
    const second = service.redeem(code, verifier, "instance-1", 2_000);
    expect(second.ok).toBe(false);
  });

  it("过期授权码兑换失败", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    expect(service.redeem(code, verifier, "instance-1", 61_000).ok).toBe(false);
  });

  it("不存在的授权码兑换失败", () => {
    expect(
      service.redeem("nonexistent-code", "v".repeat(43), "instance-1", 2_000)
        .ok,
    ).toBe(false);
  });

  it("PKCE 错误时授权码已被消费，无法重试", () => {
    const verifier = "correct";
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    // 先用错误 verifier 尝试
    expect(service.redeem(code, "wrong", "instance-1", 2_000).ok).toBe(false);
    // 再用正确 verifier 也失败——码已被消费
    expect(service.redeem(code, verifier, "instance-1", 2_000).ok).toBe(false);
  });

  it("PKCE 只接受 S256，不接受 plain", () => {
    const verifier = "my-verifier";
    // 用 plain 方式构造 challenge（即 challenge === verifier）
    const { code } = service.issueCode(
      "owner-1",
      verifier,
      "instance-1",
      1_000,
    );
    // 用 plain 兑换应该失败，因为服务端算的是 S256
    expect(service.redeem(code, verifier, "instance-1", 2_000).ok).toBe(false);
  });

  it("owner 不存在时无法签发授权码（外键约束）", () => {
    const verifier = "v".repeat(43);
    // 外键约束保证不能给不存在的 owner 签发授权码——这是比「兑换时才发现」更早的失败
    expect(() =>
      service.issueCode(
        "nonexistent-owner",
        pkceChallenge(verifier),
        "instance-1",
        1_000,
      ),
    ).toThrow(/FOREIGN KEY/);
  });

  it("owner 被删除后兑换失败", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-1",
      1_000,
    );
    // 删除 owner 会级联删除授权码，所以兑换失败
    stores.db.prepare("DELETE FROM owners WHERE owner_id = ?").run("owner-1");
    expect(service.redeem(code, verifier, "instance-1", 2_000).ok).toBe(false);
  });
});

describe("注册参数解析", () => {
  function makeUrl(params: Record<string, string | string[]>): URL {
    const url = new URL("http://relay.test/__tunnel_gateway__");
    for (const [key, value] of Object.entries(params)) {
      if (Array.isArray(value)) {
        for (const v of value) url.searchParams.append(key, v);
      } else {
        url.searchParams.set(key, value);
      }
    }
    return url;
  }

  it("解析最小合法注册", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
    });
    const reg = parseRegistration(url);
    expect(reg.shareId).toBe("s1");
    expect(reg.sessionId).toBe("sess1");
    expect(reg.accessMode).toBe("open");
    expect(reg.sessionMode).toBe("view");
    expect(reg.allowsFork).toBe(false);
    // «не заявлена» ≠ interactive: иначе перезапуск DSH сбрасывал бы watch-only
    expect(reg.policy).toBeUndefined();
  });

  it("policy в регистрации: явный читается, отсутствие — undefined, мусор — 403", () => {
    const explicit = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      policy: "watch-only",
    });
    expect(parseRegistration(explicit).policy).toBe("watch-only");

    const absent = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
    });
    expect(parseRegistration(absent).policy).toBeUndefined();

    const bogus = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      policy: "bogus",
    });
    try {
      parseRegistration(bogus);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(403);
    }
  });

  it("协议版本不匹配返回 426", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "2",
    });
    expect(() => parseRegistration(url)).toThrow(RegistrationRejected);
    try {
      parseRegistration(url);
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(426);
    }
  });

  it("缺 shareId 返回 400", () => {
    const url = makeUrl({ sessionId: "sess1", protocolVersion: "1" });
    try {
      parseRegistration(url);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(400);
    }
  });

  it("缺 sessionId 返回 400", () => {
    const url = makeUrl({ shareId: "s1", protocolVersion: "1" });
    try {
      parseRegistration(url);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(400);
    }
  });

  it("approval 归一化成 selected", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      accessMode: "approval",
      allowedSubjectId: "relay:default:viewer",
    });
    expect(parseRegistration(url).accessMode).toBe("selected");
  });

  it("未知 accessMode 返回 403", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      accessMode: "bogus",
    });
    try {
      parseRegistration(url);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(403);
    }
  });

  it("selected 模式无白名单返回 403（失败关闭）", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      accessMode: "selected",
    });
    try {
      parseRegistration(url);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(403);
      expect((error as RegistrationRejected).message).toContain(
        "allowedSubjectId",
      );
    }
  });

  it("重复的 allowedSubjectId 全部保留", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      accessMode: "selected",
      allowedSubjectId: ["relay:default:a", "relay:default:b"],
    });
    expect(parseRegistration(url).allowedSubjectIds).toEqual([
      "relay:default:a",
      "relay:default:b",
    ]);
  });

  it("非法 expiresAt 返回 400", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      expiresAt: "not-a-date",
    });
    try {
      parseRegistration(url);
      expect.fail("should throw");
    } catch (error) {
      expect((error as RegistrationRejected).status).toBe(400);
    }
  });

  it("capabilities 逗号分隔解析", () => {
    const url = makeUrl({
      shareId: "s1",
      sessionId: "sess1",
      protocolVersion: "1",
      capabilities: "session-mode,fork,expiry",
    });
    expect(parseRegistration(url).capabilities).toEqual([
      "session-mode",
      "fork",
      "expiry",
    ]);
  });

  it("buildRegistrationUrl 与 parseRegistration 往返一致", () => {
    const original = {
      shareId: "s1",
      sessionId: "sess1",
      sessionTitle: "Title",
      accessMode: "selected" as const,
      sessionMode: "write" as const,
      policy: "watch-only" as const,
      allowsFork: true,
      allowedSubjectIds: ["relay:default:a"],
      expiresAt: "2026-12-01T00:00:00.000Z",
      ownerDisplayName: "Owner",
      ownerProviderId: "relay",
      ownerTenantId: "default",
      ownerInstanceId: "inst-1",
      dshVersion: "0.2.2-rc.2",
      capabilities: ["session-mode", "fork"],
    };
    const url = buildRegistrationUrl("http://relay.test", original);
    const parsed = parseRegistration(url);
    expect(parsed.shareId).toBe(original.shareId);
    expect(parsed.accessMode).toBe(original.accessMode);
    expect(parsed.sessionMode).toBe(original.sessionMode);
    expect(parsed.policy).toBe("watch-only");
    expect(parsed.allowsFork).toBe(true);
    expect(parsed.allowedSubjectIds).toEqual(original.allowedSubjectIds);
    expect(parsed.capabilities).toEqual(original.capabilities);

    // Политика не заявлена — параметра в URL нет вовсе (DSH его не шлёт)
    const urlWithout = buildRegistrationUrl("http://relay.test", {
      ...original,
      policy: undefined,
    });
    expect(urlWithout.searchParams.has("policy")).toBe(false);
    expect(parseRegistration(urlWithout).policy).toBeUndefined();
  });
});

describe("instanceKey 校验（复核发现的问题）", () => {
  it("错误的 instanceKey 兑换失败", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-A",
      1_000,
    );
    // 用另一个实例的 key 兑换
    const result = service.redeem(code, verifier, "instance-B", 2_000);
    expect(result.ok).toBe(false);
  });

  it("正确的 instanceKey 兑换成功", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-A",
      1_000,
    );
    expect(service.redeem(code, verifier, "instance-A", 2_000).ok).toBe(true);
  });

  it("空 instanceKey 兑换失败", () => {
    const verifier = "v".repeat(43);
    const { code } = service.issueCode(
      "owner-1",
      pkceChallenge(verifier),
      "instance-A",
      1_000,
    );
    expect(service.redeem(code, verifier, "", 2_000).ok).toBe(false);
  });
});

describe("owner login polling", () => {
  const request = {
    state: "first",
    ownerId: owner.ownerId,
    instance: "host",
    challenge: pkceChallenge("verifier"),
    origin: "https://host.example",
  };

  it("keeps parallel attempts separate and rejects changes to active bindings", () => {
    const other = { ...request, state: "second" };
    service.beginPoll(request, 0);
    service.beginPoll(other, 0);
    for (const change of [
      { ownerId: "other" },
      { origin: "other" },
      { instance: "other" },
      { challenge: "other" },
    ]) {
      expect(service.beginPoll({ ...request, ...change }, 1)).toBe(false);
      expect(service.approvePoll({ ...request, ...change }, 1)).toBe(false);
    }
    service.approvePoll(request, 2);
    expect(service.poll(other.state, other.instance, 3)).toEqual({
      status: "pending",
    });
    const issued = service.poll(request.state, request.instance, 3);
    if (issued?.status !== "issued") throw new Error("Expected an issued code");
    expect(service.redeem(issued.code, "wrong", request.instance, 4).ok).toBe(
      false,
    );
    expect(service.poll(request.state, request.instance, 5)).toEqual({
      status: "expired",
    });
  });

  it("expires pending forms and issued codes on their respective deadlines", () => {
    service.beginPoll(request, 0);
    expect(service.approvePoll(request, 300_000)).toBe(false);
    service.beginPoll(request, 300_001);
    service.approvePoll(request, 300_002);
    expect(service.poll(request.state, request.instance, 360_001)?.status).toBe(
      "issued",
    );
    expect(service.poll(request.state, request.instance, 360_002)?.status).toBe(
      "expired",
    );
  });

  it("allows retries after a burst without invalidating the attempt", () => {
    service.beginPoll(request, 0);
    for (let i = 0; i < 10; i++)
      expect(service.poll(request.state, request.instance, i)?.status).toBe(
        "pending",
      );
    expect(service.poll(request.state, request.instance, 10)).toBeUndefined();
    expect(service.poll(request.state, request.instance, 1000)?.status).toBe(
      "pending",
    );
  });

  it("bounds polling per owner across parallel attempts", () => {
    const second = { ...request, state: "second-budget" };
    const foreign = { ...request, state: "third-budget", ownerId: "other-owner" };
    service.beginPoll(request, 0);
    service.beginPoll(second, 0);
    service.beginPoll(foreign, 0);
    // 10 поллингов в секунду суммарно на owner'а, а не на попытку.
    for (let i = 0; i < 5; i++) {
      expect(service.poll(request.state, request.instance, 1)).toEqual({
        status: "pending",
      });
      expect(service.poll(second.state, second.instance, 1)).toEqual({
        status: "pending",
      });
    }
    // 11-й в том же окне — transient-отказ; попытки при этом живы.
    expect(service.poll(request.state, request.instance, 1)).toBeUndefined();
    expect(service.poll(second.state, second.instance, 1)).toBeUndefined();
    // Чужой owner бюджетом не делится.
    expect(service.poll(foreign.state, foreign.instance, 1)).toEqual({
      status: "pending",
    });
    // Следующее окно снова открыто.
    expect(service.poll(request.state, request.instance, 2000)).toEqual({
      status: "pending",
    });
  });

  it("не даёт одному owner'у занять весь пул попыток", () => {
    let allocated = 0;
    for (let i = 0; i < 1024; i++) {
      if (!service.beginPoll({ ...request, state: `fill-${i}` }, 0)) break;
      allocated++;
    }
    // Квота срабатывает раньше общего потолка, иначе один аккаунт отказывал бы
    // в авторизации всем остальным.
    expect(allocated).toBeGreaterThan(0);
    expect(allocated).toBeLessThan(1024);
    expect(service.beginPoll({ ...request, state: "fill-next" }, 0)).toBe(false);
    // Отказанная попытка не появилась в пуле.
    expect(service.poll("fill-next", request.instance, 1)).toEqual({
      status: "expired",
    });
    // Чужой owner по-прежнему получает слоты.
    const foreign = { ...request, state: "foreign-slot", ownerId: "other-owner" };
    expect(service.beginPoll(foreign, 0)).toBe(true);
    expect(service.poll(foreign.state, foreign.instance, 1)).toEqual({
      status: "pending",
    });
    // Просроченные попытки квоту не держат: через пять минут слоты снова есть.
    expect(service.beginPoll({ ...request, state: "later" }, 300_001)).toBe(true);
  });
});

describe("owner session и запись owner'а", () => {
  const now = 5_000;

  function ownerRequest(token: string | undefined): IncomingMessage {
    const cookie =
      token === undefined ? undefined : `${COOKIE_NAMES.owner}=${token}`;
    return {
      headers: cookie === undefined ? {} : { cookie },
    } as unknown as IncomingMessage;
  }

  function loginDeps(): LoginDeps & { readonly owners: Stores["owners"] } {
    return {
      users: new UserDirectory(stores.users),
      auth: new AuthRegistry([]),
      sessions: new SessionService(stores.sessions, 3_600_000),
      limiter: new RateLimiter(10, 60_000),
      trustProxy: false,
      publicUrl: "https://relay.example",
      now: () => now,
      owners: stores.owners,
    };
  }

  function addUser(
    userId: string,
    roles: readonly UserRole[],
    disabled = false,
  ): void {
    stores.users.create({
      userId,
      subjectId: `${userId}-subject`,
      displayName: userId,
      passwordHash: undefined,
      roles,
      disabled,
      now,
    });
  }

  it("действующая owner-сессия даёт userId, чужая или пустая — нет", () => {
    addUser("real-owner", ["owner"]);
    const login = loginDeps();
    const session = login.sessions.issue("real-owner", "owner", now);
    expect(currentOwnerId(ownerRequest(session.token), login)).toBe(
      "real-owner",
    );
    expect(currentOwnerId(ownerRequest(undefined), login)).toBeUndefined();
    expect(currentOwnerId(ownerRequest("not-a-session"), login)).toBeUndefined();
  });

  it("отключённый, забаненный, разжалованный и удалённый owner сессии не имеют", () => {
    addUser("off-owner", ["owner"], true);
    addUser("banned-owner", ["owner", "banned"]);
    addUser("demoted-owner", ["viewer"]);
    const login = loginDeps();
    // Строки сессий живые (issue их не проверяет) — отказ идёт по capability,
    // а не только по чистке сессий в store.
    for (const userId of ["off-owner", "banned-owner", "demoted-owner", "ghost"]) {
      const session = login.sessions.issue(userId, "owner", now);
      expect(currentOwnerId(ownerRequest(session.token), login)).toBeUndefined();
    }
  });

  it("ensureOwnerRecord не заводит запись owner'а для отключённого и забаненного", () => {
    addUser("off-owner", ["owner"], true);
    addUser("banned-owner", ["owner", "banned"]);
    addUser("real-owner", ["owner"]);
    const login = loginDeps();
    expect(ensureOwnerRecord("off-owner", login)).toBeUndefined();
    expect(ensureOwnerRecord("banned-owner", login)).toBeUndefined();
    expect(ensureOwnerRecord("nobody", login)).toBeUndefined();
    expect(stores.owners.get("off-owner")).toBeUndefined();
    expect(stores.owners.get("banned-owner")).toBeUndefined();
    // Рабочий owner запись получает.
    expect(ensureOwnerRecord("real-owner", login)).toBe("real-owner");
    expect(stores.owners.get("real-owner")?.ownerId).toBe("real-owner");
  });
});
