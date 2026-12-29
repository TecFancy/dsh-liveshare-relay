/**
 * Тесты админ-контура: сервис операций, проверка токена и HTTP-эндпоинты.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { hashToken, openStores, type Stores } from "../src/store/index.js";
import { AdminService, type AdminServiceDeps } from "../src/admin/service.js";
import {
  DEFAULT_INVITE_TTL_MS,
  MAX_INVITE_TTL_MS,
  MIN_INVITE_TTL_MS,
  formatDuration,
  parseDuration,
} from "../src/admin/invites.js";
import { SessionService } from "../src/auth/session.js";
import {
  extractAdminToken,
  verifyAdminToken,
  isLoopbackAddress,
  isLoopbackRequest,
  isLocalAdminRequest,
} from "../src/admin/token.js";
import { hashPassword } from "../src/auth/users.js";
import { createRelay, type Relay } from "../src/main.js";
import { ConfigError, loadConfig } from "../src/config/index.js";

const ADMIN_TOKEN = "admin-token-abcdefghijklmnop";

describe("AdminService", () => {
  let stores: Stores;
  let sessions: SessionService;
  let service: AdminService;

  beforeEach(() => {
    stores = openStores(":memory:");
    sessions = new SessionService(stores.sessions, 3_600_000);
    service = new AdminService({
      users: stores.users,
      shares: stores.shares,
      audit: stores.audit,
      invites: stores.invites,
      sessions,
      publicUrl: "https://relay.example.test",
      inviteTtlMs: DEFAULT_INVITE_TTL_MS,
      now: () => 1000,
    });
  });

  afterEach(() => {
    stores.db.close();
  });

  it("создаёт и читает пользователя", async () => {
    const outcome = await service.createUser({
      userId: "alice",
      roles: ["owner"],
      password: "password123",
    });
    expect(outcome.ok).toBe(true);
    if (outcome.ok) expect(outcome.value.roles).toEqual(["owner"]);
    expect(service.listUsers()).toHaveLength(1);
  });

  it("отвергает невалидный id, роль и пароль", async () => {
    expect(
      (
        await service.createUser({
          userId: "bad id",
          roles: ["viewer"],
          password: "password123",
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await service.createUser({
          userId: "ok",
          roles: ["nope"],
          password: "password123",
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await service.createUser({
          userId: "ok",
          roles: ["viewer"],
          password: "short",
        })
      ).ok,
    ).toBe(false);
  });

  it("отвергает дубликат id", async () => {
    await service.createUser({
      userId: "alice",
      roles: ["viewer"],
      password: "password123",
    });
    const again = await service.createUser({
      userId: "alice",
      roles: ["viewer"],
      password: "password123",
    });
    expect(again.ok).toBe(false);
    if (!again.ok) expect(again.error).toBe("user-exists");
  });

  it("не удаляет последнего owner", async () => {
    await service.createUser({
      userId: "owner1",
      roles: ["owner"],
      password: "password123",
    });
    const del = service.deleteUser("owner1");
    expect(del.ok).toBe(false);
    if (!del.ok) expect(del.error).toBe("last-owner");
  });

  it("не снимает последнюю роль owner", async () => {
    await service.createUser({
      userId: "owner1",
      roles: ["owner"],
      password: "password123",
    });
    const res = service.setRoles("owner1", ["viewer"]);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe("last-owner");
  });

  it("разрешает удалить owner, когда есть второй", async () => {
    await service.createUser({
      userId: "o1",
      roles: ["owner"],
      password: "password123",
    });
    await service.createUser({
      userId: "o2",
      roles: ["owner"],
      password: "password123",
    });
    expect(service.deleteUser("o1").ok).toBe(true);
  });

  it("не отключает последнего owner", async () => {
    await service.createUser({
      userId: "owner1",
      roles: ["owner"],
      password: "password123",
    });
    const res = service.updateUser("owner1", { disabled: true });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toBe("last-owner");
  });

  it("сбрасывает пароль", async () => {
    await service.createUser({
      userId: "alice",
      roles: ["viewer"],
      password: "password123",
    });
    const res = await service.resetPassword("alice", "newpassword123");
    expect(res.ok).toBe(true);
    expect((await service.resetPassword("alice", "short")).ok).toBe(false);
  });

  it("защищает последнего активного owner'а: disable, ban, разжалование, удаление", async () => {
    await service.createUser({
      userId: "o1",
      roles: ["owner"],
      password: "password123",
    });
    await service.createUser({
      userId: "o2",
      roles: ["owner"],
      password: "password123",
    });
    // Второй owner отключён — рабочим носителем остаётся только o1.
    expect(service.updateUser("o2", { disabled: true }).ok).toBe(true);
    expect(service.updateUser("o1", { disabled: true })).toEqual({
      ok: false,
      error: "last-owner",
    });
    expect(service.setRoles("o1", ["owner", "banned"])).toEqual({
      ok: false,
      error: "last-owner",
    });
    expect(service.setRoles("o1", ["viewer"])).toEqual({
      ok: false,
      error: "last-owner",
    });
    expect(service.deleteUser("o1")).toEqual({
      ok: false,
      error: "last-owner",
    });
    // Включённый обратно o2 снова считается носителем capability.
    expect(service.updateUser("o2", { disabled: false }).ok).toBe(true);
    expect(service.deleteUser("o1").ok).toBe(true);
  });

  it("защищает последнего активного admin'а (disabled не считается)", async () => {
    await service.createUser({
      userId: "a1",
      roles: ["admin"],
      password: "password123",
    });
    await service.createUser({
      userId: "a2",
      roles: ["admin"],
      password: "password123",
    });
    expect(service.updateUser("a2", { disabled: true }).ok).toBe(true);
    expect(service.setRoles("a1", ["viewer"])).toEqual({
      ok: false,
      error: "last-admin",
    });
    expect(service.deleteUser("a1")).toEqual({
      ok: false,
      error: "last-admin",
    });
    expect(service.updateUser("a2", { disabled: false }).ok).toBe(true);
    expect(service.setRoles("a1", ["viewer"]).ok).toBe(true);
  });

  it("владелец с ролями owner+banned не считается носителем прав", async () => {
    await service.createUser({
      userId: "o1",
      roles: ["owner"],
      password: "password123",
    });
    await service.createUser({
      userId: "o2",
      roles: ["owner", "banned"],
      password: "password123",
    });
    // o2 забанен → не носитель, поэтому o1 последний.
    expect(service.updateUser("o1", { disabled: true })).toEqual({
      ok: false,
      error: "last-owner",
    });
  });
});

describe("admin token helpers", () => {
  it("verifyAdminToken сравнивает константно", () => {
    expect(verifyAdminToken("a", "a")).toBe(true);
    expect(verifyAdminToken("a", "b")).toBe(false);
    expect(verifyAdminToken("", "a")).toBe(false);
    expect(verifyAdminToken("a", "")).toBe(false);
  });

  it("isLoopbackRequest распознаёт 127.0.0.1 и ::1", () => {
    expect(
      isLoopbackRequest({ socket: { remoteAddress: "127.0.0.1" } } as never),
    ).toBe(true);
    expect(
      isLoopbackRequest({ socket: { remoteAddress: "::1" } } as never),
    ).toBe(true);
    expect(
      isLoopbackRequest({ socket: { remoteAddress: "10.0.0.5" } } as never),
    ).toBe(false);
  });

  it("isLoopbackAddress покрывает весь 127.0.0.0/8 и ::ffff:127.x.x.x", () => {
    expect(isLoopbackAddress("127.0.0.1")).toBe(true);
    expect(isLoopbackAddress("127.1.2.3")).toBe(true);
    expect(isLoopbackAddress("::ffff:127.0.0.1")).toBe(true);
    expect(isLoopbackAddress("::1")).toBe(true);
    expect(isLoopbackAddress("192.168.1.1")).toBe(false);
    expect(isLoopbackAddress("unknown")).toBe(false);
  });

  it("isLocalAdminRequest fail-closed: при trustProxy нужен loopback и в X-Forwarded-For", () => {
    const withForwarded = (forwarded: string) =>
      ({
        socket: { remoteAddress: "127.0.0.1" },
        headers: { "x-forwarded-for": forwarded },
      }) as never;
    // Без trustProxy заголовок не читается вовсе.
    expect(isLocalAdminRequest(withForwarded("203.0.113.9"), false)).toBe(true);
    // С trustProxy удалённый клиент за локальным прокси не считается локальным.
    expect(isLocalAdminRequest(withForwarded("203.0.113.9"), true)).toBe(false);
    expect(isLocalAdminRequest(withForwarded("127.0.0.1"), true)).toBe(true);
    expect(isLocalAdminRequest(withForwarded("::1, 127.0.0.1"), true)).toBe(true);
    // Не-loopback сокет отклоняется в любом случае.
    expect(
      isLocalAdminRequest(
        {
          socket: { remoteAddress: "10.0.0.5" },
          headers: { "x-forwarded-for": "127.0.0.1" },
        } as never,
        true,
      ),
    ).toBe(false);
  });

  it("extractAdminToken читает Bearer и X-Relay-Admin-Token", () => {
    expect(
      extractAdminToken({ headers: { authorization: "Bearer abc" } } as never),
    ).toBe("abc");
    expect(
      extractAdminToken({ headers: { "x-relay-admin-token": "xyz" } } as never),
    ).toBe("xyz");
    expect(extractAdminToken({ headers: {} } as never)).toBe("");
  });
});

interface RunningRelay {
  readonly relay: Relay;
  readonly baseUrl: string;
  readonly dir: string;
}

async function startRelay(
  adminToken: string | undefined,
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<RunningRelay> {
  const dir = mkdtempSync(join(tmpdir(), "relay-admin-"));
  const usersFile = join(dir, "users.yaml");
  const hash = await hashPassword("owner-password-123");
  writeFileSync(
    usersFile,
    `users:
  owner1:
    subjectId: owner1
    displayName: Owner
    password: ${hash}
    roles:
      - owner
      - admin
`,
    "utf8",
  );
  const env: NodeJS.ProcessEnv = {
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, "relay.db"),
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: "127.0.0.1",
  };
  if (adminToken !== undefined) env["RELAY_ADMIN_TOKEN"] = adminToken;
  Object.assign(env, extraEnv);
  const relay = createRelay(loadConfig(env));
  const { port } = await relay.listen();
  return { relay, baseUrl: `http://127.0.0.1:${String(port)}`, dir };
}

describe("admin HTTP API", () => {
  let running: RunningRelay;

  beforeEach(async () => {
    running = await startRelay(ADMIN_TOKEN);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  const authHeader = { authorization: `Bearer ${ADMIN_TOKEN}` };

  it("без токена — 401", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`);
    expect(res.status).toBe(401);
  });

  it("с неверным токеном — 401", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      headers: { authorization: "Bearer wrong-token" },
    });
    expect(res.status).toBe(401);
  });

  it("с токеном возвращает список (включая owner из YAML)", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      headers: authHeader,
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { users: { userId: string }[] };
    expect(body.users.some((user) => user.userId === "owner1")).toBe(true);
  });

  it("создаёт пользователя", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({
        userId: "viewer1",
        roles: ["viewer"],
        password: "password123",
      }),
    });
    expect(res.status).toBe(201);
  });

  it("не удаляет последнего owner — 409", async () => {
    const res = await fetch(
      `${running.baseUrl}/__liveshare/admin/users/owner1`,
      {
        method: "DELETE",
        headers: authHeader,
      },
    );
    expect(res.status).toBe(409);
  });

  it("health отвечает ok", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/health`, {
      headers: authHeader,
    });
    expect(res.status).toBe(200);
  });

  /** Создать шар в БД запущенного релея (owner-рекорд + shares.create). */
  const seedShare = (shareId: string): void => {
    const { stores } = running.relay;
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "owner-1",
      displayName: "Owner",
      providerId: "relay",
      tenantId: "default",
    });
    stores.shares.create({
      shareId,
      ownerId: "owner-1",
      sessionId: "s1",
      sessionTitle: "T",
      accessMode: "open",
      sessionMode: "view",
      policy: "interactive",
      allowsFork: false,
      allowedSubjectIds: [],
      expiresAt: undefined,
      stopped: false,
      createdAt: 1_000,
      accessVersion: 1,
    });
  };

  it("PUT /shares/:id/policy меняет политику и атрибутирует аудит owner-ом", async () => {
    const shareId = "admin-policy-1";
    seedShare(shareId);
    const res = await fetch(
      `${running.baseUrl}/__liveshare/admin/shares/${shareId}/policy`,
      {
        method: "PUT",
        headers: { ...authHeader, "content-type": "application/json" },
        body: JSON.stringify({ policy: "watch-only" }),
      },
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      shareId,
      policy: "watch-only",
    });
    expect(running.relay.stores.shares.get(shareId)?.policy).toBe("watch-only");

    const changed = running.relay.stores.audit
      .listByShare(shareId)
      .find((event) => event["event"] === "share.policy.changed");
    expect(changed?.["actor_key"]).toBe("admin");
    expect(changed?.["owner_id"]).toBe("owner-1");
  });

  it("PUT /shares/:id/policy: без токена 401, неизвестный шар 404, невалидная политика 400", async () => {
    const shareId = "admin-policy-2";
    seedShare(shareId);
    const url = `${running.baseUrl}/__liveshare/admin/shares/${shareId}/policy`;
    const noToken = await fetch(url, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ policy: "watch-only" }),
    });
    expect(noToken.status).toBe(401);

    const missing = await fetch(
      `${running.baseUrl}/__liveshare/admin/shares/nope/policy`,
      {
        method: "PUT",
        headers: { ...authHeader, "content-type": "application/json" },
        body: JSON.stringify({ policy: "watch-only" }),
      },
    );
    expect(missing.status).toBe(404);
    expect(await missing.json()).toEqual({ error: "share-not-found" });

    const bad = await fetch(url, {
      method: "PUT",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({ policy: "read-only" }),
    });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "invalid-policy" });
  });

  it("роль admin и сессия owner'а не заменяют токен", async () => {
    // owner1 из users.yaml несёт роли owner + admin — этого мало.
    const login = await fetch(`${running.baseUrl}/__liveshare/owner-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        user: "owner1",
        password: "owner-password-123",
        returnTo: "/",
      }),
      redirect: "manual",
    });
    const raw = login.headers.get("set-cookie") ?? "";
    const session = /relay_owner_session=([^;]+)/u.exec(raw)?.[1] ?? "";
    expect(session).not.toBe("");
    const cookieOnly = await fetch(
      `${running.baseUrl}/__liveshare/admin/users`,
      { headers: { cookie: `relay_owner_session=${session}` } },
    );
    expect(cookieOnly.status).toBe(401);
    const withToken = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      headers: { cookie: `relay_owner_session=${session}`, ...authHeader },
    });
    expect(withToken.status).toBe(200);
  });
});

describe("admin HTTP API: loopback-граница за прокси", () => {
  it("trustProxy: удалённый клиент из X-Forwarded-For получает 403 даже с токеном", async () => {
    const running = await startRelay(ADMIN_TOKEN, {
      RELAY_TRUST_PROXY: "true",
    });
    try {
      const remote = await fetch(`${running.baseUrl}/__liveshare/admin/health`, {
        headers: {
          authorization: `Bearer ${ADMIN_TOKEN}`,
          "x-forwarded-for": "203.0.113.9",
        },
      });
      expect(remote.status).toBe(403);
      expect(await remote.json()).toEqual({ error: "forbidden" });

      const local = await fetch(`${running.baseUrl}/__liveshare/admin/health`, {
        headers: {
          authorization: `Bearer ${ADMIN_TOKEN}`,
          "x-forwarded-for": "127.0.0.1",
        },
      });
      expect(local.status).toBe(200);
    } finally {
      await running.relay.close();
      rmSync(running.dir, { recursive: true, force: true });
    }
  });
});

describe("admin HTTP API без токена", () => {
  it("пустой RELAY_ADMIN_TOKEN выключает контур (404)", async () => {
    const running = await startRelay(undefined);
    try {
      const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`);
      expect(res.status).toBe(404);
    } finally {
      await running.relay.close();
      rmSync(running.dir, { recursive: true, force: true });
    }
  });
});

describe("AdminService.setSharePolicy", () => {
  let stores: Stores;
  let service: AdminService;

  beforeEach(() => {
    stores = openStores(":memory:");
    service = new AdminService({
      users: stores.users,
      shares: stores.shares,
      audit: stores.audit,
      invites: stores.invites,
      sessions: new SessionService(stores.sessions, 3_600_000),
      publicUrl: "https://relay.example.test",
      inviteTtlMs: DEFAULT_INVITE_TTL_MS,
      now: () => 1000,
    });
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "sub-1",
      displayName: "Owner",
      providerId: "relay",
      tenantId: "default",
    });
    stores.shares.create({
      shareId: "share-1",
      ownerId: "owner-1",
      sessionId: "s1",
      sessionTitle: "T",
      accessMode: "open",
      sessionMode: "view",
      policy: "interactive",
      allowsFork: false,
      allowedSubjectIds: [],
      expiresAt: undefined,
      stopped: false,
      createdAt: 1_000,
      accessVersion: 1,
    });
  });

  afterEach(() => {
    stores.db.close();
  });

  it("меняет политику и пишет аудит", () => {
    const outcome = service.setSharePolicy("share-1", "watch-only");
    expect(outcome.ok).toBe(true);
    expect(stores.shares.get("share-1")?.policy).toBe("watch-only");
    const events = stores.audit.listByShare("share-1");
    expect(
      events.some((event) => event["event"] === "share.policy.changed"),
    ).toBe(true);
  });

  it("отвергает неизвестную политику", () => {
    const outcome = service.setSharePolicy("share-1", "bogus");
    expect(outcome.ok).toBe(false);
    expect(stores.shares.get("share-1")?.policy).toBe("interactive");
  });

  it("отвергает несуществующий шар", () => {
    const outcome = service.setSharePolicy("nope", "watch-only");
    expect(outcome.ok).toBe(false);
  });
});

interface AdminFixture {
  readonly stores: Stores;
  readonly sessions: SessionService;
  readonly service: AdminService;
  setNow(value: number): void;
}

/** Сервис с управляемыми часами: `setNow` двигает время для TTL и аудита. */
function createAdminFixture(
  overrides: Partial<AdminServiceDeps> = {},
): AdminFixture {
  let now = 1_000;
  const stores = openStores(":memory:");
  const sessions = new SessionService(stores.sessions, 3_600_000);
  const service = new AdminService({
    users: stores.users,
    shares: stores.shares,
    audit: stores.audit,
    invites: stores.invites,
    sessions,
    publicUrl: "https://relay.example.test",
    inviteTtlMs: DEFAULT_INVITE_TTL_MS,
    now: () => now,
    ...overrides,
  });
  return {
    stores,
    sessions,
    service,
    setNow: (value: number) => {
      now = value;
    },
  };
}

describe("AdminService: идентификаторы и subjectId", () => {
  let fx: AdminFixture;

  beforeEach(() => {
    fx = createAdminFixture();
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  it("принимает owner-1, alice.sub, A_0-9 и 64 символа", async () => {
    for (const userId of ["owner-1", "alice.sub", "A_0-9", "a".repeat(64)]) {
      const outcome = await fx.service.createUser({
        userId,
        roles: ["viewer"],
      });
      expect(outcome.ok).toBe(true);
    }
  });

  it("отвергает невалидные логины", async () => {
    for (const userId of [
      "-bad",
      ".bad",
      "_bad",
      "bad id",
      "a".repeat(65),
      "a:b",
      "a/b",
      "a@b",
      "алиса",
    ]) {
      const outcome = await fx.service.createUser({
        userId,
        roles: ["viewer"],
      });
      expect(outcome).toEqual({ ok: false, error: "invalid-user-id" });
    }
  });

  it("отвергает невалидный subjectId", async () => {
    const outcome = await fx.service.createUser({
      userId: "alice",
      subjectId: "-bad",
      roles: ["viewer"],
    });
    expect(outcome).toEqual({ ok: false, error: "invalid-subject-id" });
    expect(fx.stores.users.find("alice")).toBeUndefined();
  });

  it("subjectId по умолчанию равен логину", async () => {
    const outcome = await fx.service.createUser({
      userId: "alice",
      roles: ["viewer"],
    });
    expect(outcome.ok).toBe(true);
    if (outcome.ok) expect(outcome.value.subjectId).toBe("alice");
  });

  it("коллизия subjectId с другим пользователем → subject-exists", async () => {
    await fx.service.createUser({
      userId: "alice",
      subjectId: "shared",
      roles: ["viewer"],
    });
    const outcome = await fx.service.createUser({
      userId: "bob",
      subjectId: "shared",
      roles: ["viewer"],
    });
    expect(outcome).toEqual({ ok: false, error: "subject-exists" });
  });

  it("subjectId мягко удалённого тоже занят → subject-exists", async () => {
    await fx.service.createUser({
      userId: "alice",
      subjectId: "shared",
      roles: ["viewer"],
    });
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    const outcome = await fx.service.createUser({
      userId: "bob",
      subjectId: "shared",
      roles: ["viewer"],
    });
    expect(outcome).toEqual({ ok: false, error: "subject-exists" });
  });

  it("занятый логин (включая удалённого) → user-exists", async () => {
    await fx.service.createUser({ userId: "alice", roles: ["viewer"] });
    expect(
      await fx.service.createUser({ userId: "alice", roles: ["viewer"] }),
    ).toEqual({ ok: false, error: "user-exists" });
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    expect(
      await fx.service.createUser({ userId: "alice", roles: ["viewer"] }),
    ).toEqual({ ok: false, error: "user-exists" });
  });

  it("аудит пишется сервисом с переданным actorKey", async () => {
    await fx.service.createUser(
      { userId: "alice", roles: ["viewer"] },
      "relay:default:admin-1",
    );
    fx.service.updateUser(
      "alice",
      { displayName: "Alice" },
      "relay:default:admin-1",
    );
    const events = fx.stores.audit.listRecent(50);
    const created = events.find((e) => e["event"] === "admin.user.create");
    expect(created?.["actor_key"]).toBe("relay:default:admin-1");
    expect(created?.["detail"]).toBe("user=alice");
    const updated = events.find((e) => e["event"] === "admin.user.update");
    expect(updated?.["actor_key"]).toBe("relay:default:admin-1");
  });

  it("по умолчанию actorKey = admin (JSON-API)", async () => {
    await fx.service.createUser({ userId: "alice", roles: ["viewer"] });
    const created = fx.stores.audit
      .listRecent(50)
      .find((e) => e["event"] === "admin.user.create");
    expect(created?.["actor_key"]).toBe("admin");
  });
});

describe("AdminService: отзыв сессий", () => {
  let fx: AdminFixture;

  beforeEach(async () => {
    fx = createAdminFixture();
    await fx.service.createUser({
      userId: "alice",
      roles: ["viewer"],
      password: "password123",
    });
    await fx.service.createUser({
      userId: "admin-1",
      roles: ["admin"],
      password: "password123",
    });
    await fx.service.createUser({
      userId: "admin-2",
      roles: ["admin"],
      password: "password123",
    });
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  it("disable отзывает сессии пользователя", () => {
    const issued = fx.sessions.issue("alice", "viewer", 1_000);
    expect(fx.service.updateUser("alice", { disabled: true }).ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "viewer", 2_000)).toBeUndefined();
  });

  it("роль banned отзывает сессии", () => {
    const issued = fx.sessions.issue("alice", "viewer", 1_000);
    expect(fx.service.setRoles("alice", ["viewer", "banned"]).ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "viewer", 2_000)).toBeUndefined();
  });

  it("снятие роли admin отзывает сессии", () => {
    const issued = fx.sessions.issue("admin-1", "admin", 1_000);
    const other = fx.sessions.issue("admin-2", "admin", 1_000);
    expect(fx.service.setRoles("admin-1", ["viewer"]).ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "admin", 2_000)).toBeUndefined();
    // Второй админ не затронут.
    expect(fx.sessions.verify(other.token, "admin", 2_000)?.userId).toBe(
      "admin-2",
    );
  });

  it("смена ролей без бана и без снятия admin сессии не трогает", () => {
    const issued = fx.sessions.issue("alice", "viewer", 1_000);
    expect(fx.service.setRoles("alice", ["viewer", "owner"]).ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "viewer", 2_000)).toBeDefined();
  });

  it("resetPassword отзывает сессии", async () => {
    const issued = fx.sessions.issue("alice", "viewer", 1_000);
    const outcome = await fx.service.resetPassword("alice", "newpassword123");
    expect(outcome.ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "viewer", 2_000)).toBeUndefined();
  });

  it("deleteUser отзывает сессии", () => {
    const issued = fx.sessions.issue("alice", "viewer", 1_000);
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    expect(fx.sessions.verify(issued.token, "viewer", 2_000)).toBeUndefined();
  });
});

describe("AdminService: мягкое удаление и restore", () => {
  let fx: AdminFixture;

  beforeEach(() => {
    fx = createAdminFixture();
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  it("удалённый уходит из list, остаётся в listDeleted и читается getUser", async () => {
    await fx.service.createUser({ userId: "alice", roles: ["viewer"] });
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    expect(fx.service.listUsers()).toHaveLength(0);
    expect(fx.service.listDeletedUsers().map((u) => u.userId)).toEqual([
      "alice",
    ]);
    const got = fx.service.getUser("alice");
    expect(got.ok).toBe(true);
    if (got.ok) expect(got.value.deletedAt).toBe(1_000);
  });

  it("restoreUser возвращает аккаунт и идемпотентен на активном", async () => {
    await fx.service.createUser({ userId: "alice", roles: ["viewer"] });
    // Активный: ok без изменений и без записи в аудит.
    expect(fx.service.restoreUser("alice").ok).toBe(true);
    expect(
      fx.stores.audit
        .listRecent(50)
        .some((e) => e["event"] === "admin.user.restore"),
    ).toBe(false);

    expect(fx.service.deleteUser("alice").ok).toBe(true);
    const restored = fx.service.restoreUser("alice");
    expect(restored.ok).toBe(true);
    if (restored.ok) expect(restored.value.deletedAt).toBeUndefined();
    expect(fx.service.listUsers().map((u) => u.userId)).toEqual(["alice"]);
    expect(
      fx.stores.audit
        .listRecent(50)
        .some((e) => e["event"] === "admin.user.restore"),
    ).toBe(true);
  });

  it("restoreUser для неизвестного id → user-not-found", () => {
    expect(fx.service.restoreUser("nope")).toEqual({
      ok: false,
      error: "user-not-found",
    });
  });

  it("мутации над удалённым → user-not-found", async () => {
    await fx.service.createUser({
      userId: "alice",
      roles: ["viewer"],
      password: "password123",
    });
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    expect(fx.service.getUser("alice").ok).toBe(true);
    expect(fx.service.updateUser("alice", { displayName: "X" })).toEqual({
      ok: false,
      error: "user-not-found",
    });
    expect(fx.service.setRoles("alice", ["owner"])).toEqual({
      ok: false,
      error: "user-not-found",
    });
    expect(await fx.service.resetPassword("alice", "newpassword123")).toEqual({
      ok: false,
      error: "user-not-found",
    });
    expect(fx.service.deleteUser("alice")).toEqual({
      ok: false,
      error: "user-not-found",
    });
  });

  it("guard последней возможности не считает удалённых", async () => {
    await fx.service.createUser({ userId: "o1", roles: ["owner"] });
    await fx.service.createUser({ userId: "o2", roles: ["owner"] });
    expect(fx.service.deleteUser("o1").ok).toBe(true);
    expect(fx.service.deleteUser("o2")).toEqual({
      ok: false,
      error: "last-owner",
    });
  });
});

describe("AdminService: приглашения", () => {
  let fx: AdminFixture;

  beforeEach(() => {
    fx = createAdminFixture();
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  it("issueInvite возвращает URL и expiresAt, в БД только хеш токена", () => {
    const outcome = fx.service.issueInvite();
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.value.url).toBe(
      `https://relay.example.test/__liveshare/register?token=${outcome.value.token}`,
    );
    expect(outcome.value.expiresAt).toBe(1_000 + DEFAULT_INVITE_TTL_MS);
    const invite = fx.stores.invites.getByTokenHash(
      hashToken(outcome.value.token),
    );
    expect(invite?.inviteId).toBe(outcome.value.inviteId);
    expect(invite?.expiresAt).toBe(outcome.value.expiresAt);
    expect(invite?.createdBy).toBe("admin");
    const rows = fx.stores.db
      .prepare("SELECT * FROM user_invites")
      .all() as Record<string, unknown>[];
    expect(JSON.stringify(rows)).not.toContain(outcome.value.token);
  });

  it("issueInvite: границы TTL 1 ч…365 сут", () => {
    expect(fx.service.issueInvite({ ttlMs: MIN_INVITE_TTL_MS }).ok).toBe(true);
    expect(fx.service.issueInvite({ ttlMs: MAX_INVITE_TTL_MS }).ok).toBe(true);
    expect(fx.service.issueInvite({ ttlMs: MIN_INVITE_TTL_MS - 1 })).toEqual({
      ok: false,
      error: "invalid-ttl",
    });
    expect(fx.service.issueInvite({ ttlMs: MAX_INVITE_TTL_MS + 1 })).toEqual({
      ok: false,
      error: "invalid-ttl",
    });
    expect(fx.service.issueInvite({ ttlMs: Number.NaN })).toEqual({
      ok: false,
      error: "invalid-ttl",
    });
  });

  it("issueInvite без RELAY_PUBLIC_URL → public-url-not-configured", () => {
    const noUrl = createAdminFixture({ publicUrl: "" });
    try {
      expect(noUrl.service.issueInvite()).toEqual({
        ok: false,
        error: "public-url-not-configured",
      });
      expect(noUrl.stores.invites.list()).toHaveLength(0);
    } finally {
      noUrl.stores.db.close();
    }
  });

  it("issueInvite пишет аудит admin.invite.create без токена", () => {
    const outcome = fx.service.issueInvite({
      actorKey: "relay:default:admin-1",
    });
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    const events = fx.stores.audit.listRecent(50);
    const created = events.find((e) => e["event"] === "admin.invite.create");
    expect(created?.["actor_key"]).toBe("relay:default:admin-1");
    expect(created?.["detail"]).toBe(
      `invite=${outcome.value.inviteId} expiresAt=${new Date(outcome.value.expiresAt).toISOString()}`,
    );
    expect(String(created?.["detail"])).not.toContain(outcome.value.token);
  });
});

describe("AdminService: список и отзыв приглашений", () => {
  let fx: AdminFixture;

  beforeEach(() => {
    fx = createAdminFixture();
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  it("listInvites отдаёт статусы и usedBy, но не токены", async () => {
    const pending = fx.service.issueInvite();
    const revokedIssue = fx.service.issueInvite();
    const usedIssue = fx.service.issueInvite();
    const expiredIssue = fx.service.issueInvite({ ttlMs: MIN_INVITE_TTL_MS });
    if (!pending.ok || !revokedIssue.ok || !usedIssue.ok || !expiredIssue.ok) {
      throw new Error("issueInvite failed");
    }
    expect(fx.service.revokeInvite(revokedIssue.value.inviteId).ok).toBe(true);
    const registered = await fx.service.registerFromInvite(
      usedIssue.value.token,
      { login: "alice", password: "password123", roles: ["viewer"] },
    );
    expect(registered.ok).toBe(true);

    fx.setNow(1_000 + MIN_INVITE_TTL_MS + 1);
    const invites = fx.service.listInvites();
    const byId = new Map(invites.map((invite) => [invite.inviteId, invite]));
    expect(byId.get(pending.value.inviteId)?.status).toBe("pending");
    expect(byId.get(pending.value.inviteId)?.usedBy).toBeUndefined();
    expect(byId.get(revokedIssue.value.inviteId)?.status).toBe("revoked");
    expect(byId.get(revokedIssue.value.inviteId)?.revokedAt).toBe(1_000);
    expect(byId.get(usedIssue.value.inviteId)?.status).toBe("used");
    expect(byId.get(usedIssue.value.inviteId)?.usedBy).toBe("alice");
    expect(byId.get(usedIssue.value.inviteId)?.usedAt).toBe(1_000);
    expect(byId.get(expiredIssue.value.inviteId)?.status).toBe("expired");
    expect(JSON.stringify(invites)).not.toContain(pending.value.token);
  });

  it("revokeInvite: true только для pending, invite-not-found для неизвестного", () => {
    const issue = fx.service.issueInvite();
    if (!issue.ok) throw new Error("issueInvite failed");
    expect(fx.service.revokeInvite(issue.value.inviteId)).toEqual({
      ok: true,
      value: { revoked: true },
    });
    expect(fx.service.revokeInvite(issue.value.inviteId)).toEqual({
      ok: true,
      value: { revoked: false },
    });
    expect(fx.service.revokeInvite("nope")).toEqual({
      ok: false,
      error: "invite-not-found",
    });
  });

  it("revokeInvite для used и expired → revoked:false без ошибки", async () => {
    const usedIssue = fx.service.issueInvite();
    const expiredIssue = fx.service.issueInvite({ ttlMs: MIN_INVITE_TTL_MS });
    if (!usedIssue.ok || !expiredIssue.ok) {
      throw new Error("issueInvite failed");
    }
    await fx.service.registerFromInvite(usedIssue.value.token, {
      login: "alice",
      password: "password123",
      roles: ["viewer"],
    });
    expect(fx.service.revokeInvite(usedIssue.value.inviteId)).toEqual({
      ok: true,
      value: { revoked: false },
    });
    fx.setNow(1_000 + MIN_INVITE_TTL_MS + 1);
    expect(fx.service.revokeInvite(expiredIssue.value.inviteId)).toEqual({
      ok: true,
      value: { revoked: false },
    });
  });

  it("revokeInvite пишет аудит только при фактическом отзыве", () => {
    const issue = fx.service.issueInvite();
    if (!issue.ok) throw new Error("issueInvite failed");
    fx.service.revokeInvite(issue.value.inviteId, "relay:default:admin-1");
    fx.service.revokeInvite(issue.value.inviteId, "relay:default:admin-1");
    const events = fx.stores.audit
      .listRecent(50)
      .filter((e) => e["event"] === "admin.invite.revoke");
    expect(events).toHaveLength(1);
    expect(events[0]?.["detail"]).toBe(`invite=${issue.value.inviteId}`);
    expect(events[0]?.["actor_key"]).toBe("relay:default:admin-1");
  });
});

describe("AdminService: регистрация по приглашению", () => {
  let fx: AdminFixture;

  beforeEach(() => {
    fx = createAdminFixture();
  });

  afterEach(() => {
    fx.stores.db.close();
  });

  const issueToken = (): string => {
    const outcome = fx.service.issueInvite();
    if (!outcome.ok) throw new Error(`issueInvite failed: ${outcome.error}`);
    return outcome.value.token;
  };

  it("создаёт аккаунт с логином, ролями и расходует приглашение", async () => {
    const token = issueToken();
    const outcome = await fx.service.registerFromInvite(token, {
      login: "alice",
      password: "password123",
      roles: ["viewer", "owner"],
    });
    expect(outcome).toEqual({
      ok: true,
      value: { userId: "alice", roles: ["owner", "viewer"] },
    });
    const user = fx.stores.users.get("alice");
    expect(user?.subjectId).toBe("alice");
    expect(user?.displayName).toBe("alice");
    expect(user?.passwordHash).toBeDefined();
    const invite = fx.stores.invites.getByTokenHash(hashToken(token));
    expect(invite?.usedAt).toBe(1_000);
    expect(invite?.usedBy).toBe("alice");
    // Повторная активация по той же ссылке невозможна.
    expect(
      await fx.service.registerFromInvite(token, {
        login: "bob",
        password: "password123",
        roles: ["viewer"],
      }),
    ).toEqual({ ok: false, error: "invite-invalid" });
  });

  it("логин тримится, displayName из формы, по умолчанию — логин", async () => {
    const token = issueToken();
    const outcome = await fx.service.registerFromInvite(token, {
      login: " alice ",
      password: "password123",
      roles: ["viewer"],
      displayName: "  Alice Smith  ",
    });
    expect(outcome.ok).toBe(true);
    expect(fx.stores.users.get("alice")?.displayName).toBe("Alice Smith");
  });

  it("аудит user.register.completed с ключом пользователя", async () => {
    const token = issueToken();
    await fx.service.registerFromInvite(token, {
      login: "alice",
      password: "password123",
      roles: ["viewer"],
    });
    const event = fx.stores.audit
      .listRecent(50)
      .find((e) => e["event"] === "user.register.completed");
    expect(event?.["actor_key"]).toBe("relay:default:alice");
    expect(event?.["detail"]).toBe("user=alice roles=viewer method=password");
  });

  it("ошибки формы не расходуют приглашение", async () => {
    const token = issueToken();
    const base = {
      login: "alice",
      password: "password123",
      roles: ["viewer"],
    };
    expect(
      await fx.service.registerFromInvite(token, {
        ...base,
        password: "short",
      }),
    ).toEqual({ ok: false, error: "invalid-password" });
    expect(
      await fx.service.registerFromInvite(token, { ...base, roles: [] }),
    ).toEqual({ ok: false, error: "invalid-role" });
    expect(
      await fx.service.registerFromInvite(token, {
        ...base,
        roles: ["admin"],
      }),
    ).toEqual({ ok: false, error: "invalid-role" });
    expect(
      await fx.service.registerFromInvite(token, { ...base, login: "-bad" }),
    ).toEqual({ ok: false, error: "invalid-user-id" });
    await fx.service.createUser({ userId: "bob", roles: ["viewer"] });
    expect(
      await fx.service.registerFromInvite(token, { ...base, login: "bob" }),
    ).toEqual({ ok: false, error: "user-exists" });
    // Приглашение всё ещё действительно.
    expect(
      fx.stores.invites.getByTokenHash(hashToken(token))?.usedAt,
    ).toBeUndefined();
    expect(await fx.service.registerFromInvite(token, base)).toEqual({
      ok: true,
      value: { userId: "alice", roles: ["viewer"] },
    });
  });

  it("логин мягко удалённого занят → user-exists, приглашение остаётся pending", async () => {
    await fx.service.createUser({ userId: "alice", roles: ["viewer"] });
    expect(fx.service.deleteUser("alice").ok).toBe(true);
    const token = issueToken();
    expect(
      await fx.service.registerFromInvite(token, {
        login: "alice",
        password: "password123",
        roles: ["viewer"],
      }),
    ).toEqual({ ok: false, error: "user-exists" });
    expect(
      fx.stores.invites.getByTokenHash(hashToken(token))?.usedAt,
    ).toBeUndefined();
  });

  it("негодные токены → invite-invalid", async () => {
    const input = {
      login: "alice",
      password: "password123",
      roles: ["viewer"],
    };
    expect(await fx.service.registerFromInvite("", input)).toEqual({
      ok: false,
      error: "invite-invalid",
    });
    expect(await fx.service.registerFromInvite("garbage", input)).toEqual({
      ok: false,
      error: "invite-invalid",
    });

    const revokedToken = issueToken();
    const revoked = fx.stores.invites.getByTokenHash(hashToken(revokedToken));
    if (revoked === undefined) throw new Error("invite missing");
    expect(fx.service.revokeInvite(revoked.inviteId).ok).toBe(true);
    expect(await fx.service.registerFromInvite(revokedToken, input)).toEqual({
      ok: false,
      error: "invite-invalid",
    });

    const expiredToken = issueToken();
    fx.setNow(1_000 + DEFAULT_INVITE_TTL_MS);
    expect(await fx.service.registerFromInvite(expiredToken, input)).toEqual({
      ok: false,
      error: "invite-invalid",
    });
  });

  it("два параллельных registerFromInvite с одним токеном → ровно один успех", async () => {
    const token = issueToken();
    const results = await Promise.all([
      fx.service.registerFromInvite(token, {
        login: "alice",
        password: "password123",
        roles: ["viewer"],
      }),
      fx.service.registerFromInvite(token, {
        login: "bob",
        password: "password123",
        roles: ["viewer"],
      }),
    ]);
    expect(results.filter((result) => result.ok)).toHaveLength(1);
    const failures = results.filter((result) => !result.ok);
    expect(failures).toHaveLength(1);
    const failure = failures[0];
    if (failure !== undefined && !failure.ok) {
      expect(failure.error).toBe("invite-invalid");
    }
    expect(fx.stores.users.list()).toHaveLength(1);
    const invite = fx.stores.invites.getByTokenHash(hashToken(token));
    expect(invite?.usedAt).toBe(1_000);
    expect(invite?.usedBy).toBeDefined();
  });
});

describe("config: RELAY_ADMIN_UI_ENABLED и RELAY_INVITE_TTL_MS", () => {
  const baseEnv = (): NodeJS.ProcessEnv => ({
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
  });

  it("по умолчанию панель выключена, TTL приглашения — 7 суток", () => {
    const config = loadConfig(baseEnv());
    expect(config.adminUiEnabled).toBe(false);
    expect(config.inviteTtlMs).toBe(DEFAULT_INVITE_TTL_MS);
  });

  it("RELAY_ADMIN_UI_ENABLED=true включает панель", () => {
    expect(
      loadConfig({ ...baseEnv(), RELAY_ADMIN_UI_ENABLED: "true" })
        .adminUiEnabled,
    ).toBe(true);
    expect(
      loadConfig({ ...baseEnv(), RELAY_ADMIN_UI_ENABLED: "false" })
        .adminUiEnabled,
    ).toBe(false);
  });

  it("RELAY_ADMIN_UI_ENABLED принимает только true/false/1/0", () => {
    expect(() =>
      loadConfig({ ...baseEnv(), RELAY_ADMIN_UI_ENABLED: "yes" }),
    ).toThrow(ConfigError);
  });

  it("RELAY_INVITE_TTL_MS допускает 1 ч…365 сут", () => {
    expect(
      loadConfig({
        ...baseEnv(),
        RELAY_INVITE_TTL_MS: String(MIN_INVITE_TTL_MS),
      }).inviteTtlMs,
    ).toBe(MIN_INVITE_TTL_MS);
    expect(
      loadConfig({
        ...baseEnv(),
        RELAY_INVITE_TTL_MS: String(MAX_INVITE_TTL_MS),
      }).inviteTtlMs,
    ).toBe(MAX_INVITE_TTL_MS);
  });

  it("RELAY_INVITE_TTL_MS вне диапазона → ConfigError", () => {
    expect(() =>
      loadConfig({
        ...baseEnv(),
        RELAY_INVITE_TTL_MS: String(MIN_INVITE_TTL_MS - 1),
      }),
    ).toThrow(ConfigError);
    expect(() =>
      loadConfig({
        ...baseEnv(),
        RELAY_INVITE_TTL_MS: String(MAX_INVITE_TTL_MS + 1),
      }),
    ).toThrow(ConfigError);
  });
});

describe("admin invites helpers", () => {
  it("parseDuration разбирает 30m, 12h, 7d", () => {
    expect(parseDuration("30m")).toBe(30 * 60_000);
    expect(parseDuration("12h")).toBe(12 * 3_600_000);
    expect(parseDuration("7d")).toBe(7 * 24 * 3_600_000);
    expect(parseDuration(" 1d ")).toBe(24 * 3_600_000);
  });

  it("parseDuration отвергает мусор и ноль", () => {
    for (const input of ["", "7", "0d", "-1d", "1w", "7 d", "abc"]) {
      expect(parseDuration(input)).toBeUndefined();
    }
  });

  it("formatDuration сворачивает в крупную единицу", () => {
    expect(formatDuration(7 * 24 * 3_600_000)).toBe("7d");
    expect(formatDuration(12 * 3_600_000)).toBe("12h");
    expect(formatDuration(30 * 60_000)).toBe("30m");
    expect(formatDuration(90_000)).toBe("90000ms");
  });
});

describe("admin HTTP API: приглашения, deleted и restore", () => {
  let running: RunningRelay;
  const authHeader = { authorization: `Bearer ${ADMIN_TOKEN}` };

  beforeEach(async () => {
    running = await startRelay(ADMIN_TOKEN, {
      RELAY_PUBLIC_URL: "https://relay.example.test",
    });
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("POST /invites → 201, GET /invites → статусы, DELETE → revoked", async () => {
    const created = await fetch(`${running.baseUrl}/__liveshare/admin/invites`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({ ttlMs: 3_600_000 }),
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as {
      inviteId: string;
      url: string;
      expiresAt: number;
    };
    expect(body.url.startsWith("https://relay.example.test/__liveshare/register?token=")).toBe(true);
    expect(body).not.toHaveProperty("token");
    const token = new URL(body.url).searchParams.get("token") ?? "";
    expect(token).not.toBe("");

    const list = await fetch(`${running.baseUrl}/__liveshare/admin/invites`, {
      headers: authHeader,
    });
    expect(list.status).toBe(200);
    const listed = (await list.json()) as {
      invites: { inviteId: string; status: string }[];
    };
    const found = listed.invites.find((invite) => invite.inviteId === body.inviteId);
    expect(found?.status).toBe("pending");
    expect(JSON.stringify(listed)).not.toContain(token);

    const revoked = await fetch(
      `${running.baseUrl}/__liveshare/admin/invites/${body.inviteId}`,
      { method: "DELETE", headers: authHeader },
    );
    expect(revoked.status).toBe(200);
    expect(await revoked.json()).toEqual({ revoked: true });

    const again = await fetch(
      `${running.baseUrl}/__liveshare/admin/invites/${body.inviteId}`,
      { method: "DELETE", headers: authHeader },
    );
    expect(await again.json()).toEqual({ revoked: false });

    const unknown = await fetch(
      `${running.baseUrl}/__liveshare/admin/invites/nope`,
      { method: "DELETE", headers: authHeader },
    );
    expect(unknown.status).toBe(404);
    expect(await unknown.json()).toEqual({ error: "invite-not-found" });
  });

  it("POST /invites с невалидным ttl → 400 invalid-ttl", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/invites`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({ ttlMs: 1 }),
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid-ttl" });
  });

  it("POST /invites без RELAY_PUBLIC_URL → 409 public-url-not-configured", async () => {
    const noUrl = await startRelay(ADMIN_TOKEN);
    try {
      const res = await fetch(`${noUrl.baseUrl}/__liveshare/admin/invites`, {
        method: "POST",
        headers: { ...authHeader, "content-type": "application/json" },
        body: "{}",
      });
      expect(res.status).toBe(409);
      expect(await res.json()).toEqual({ error: "public-url-not-configured" });
    } finally {
      await noUrl.relay.close();
      rmSync(noUrl.dir, { recursive: true, force: true });
    }
  });

  it("DELETE /users/:id мягко удаляет, ?deleted=1 показывает, restore возвращает", async () => {
    const created = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({
        userId: "viewer1",
        roles: ["viewer"],
        password: "password123",
      }),
    });
    expect(created.status).toBe(201);
    const createdBody = (await created.json()) as {
      user: Record<string, unknown>;
    };
    expect(createdBody.user["pendingActivation"]).toBe(false);
    expect(createdBody.user).not.toHaveProperty("passwordHash");
    expect(createdBody.user).not.toHaveProperty("deletedAt");

    const deleted = await fetch(
      `${running.baseUrl}/__liveshare/admin/users/viewer1`,
      { method: "DELETE", headers: authHeader },
    );
    expect(deleted.status).toBe(200);
    expect(await deleted.json()).toEqual({ deleted: true });

    const active = (await (
      await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
        headers: authHeader,
      })
    ).json()) as { users: { userId: string }[] };
    expect(active.users.some((user) => user.userId === "viewer1")).toBe(false);

    const removed = (await (
      await fetch(`${running.baseUrl}/__liveshare/admin/users?deleted=1`, {
        headers: authHeader,
      })
    ).json()) as { users: { userId: string; deletedAt?: number }[] };
    const row = removed.users.find((user) => user.userId === "viewer1");
    expect(typeof row?.deletedAt).toBe("number");

    const restored = await fetch(
      `${running.baseUrl}/__liveshare/admin/users/viewer1/restore`,
      { method: "POST", headers: authHeader },
    );
    expect(restored.status).toBe(200);
    const restoredBody = (await restored.json()) as {
      user: Record<string, unknown>;
    };
    expect(restoredBody.user["userId"]).toBe("viewer1");
    expect(restoredBody.user).not.toHaveProperty("deletedAt");
  });

  it("POST /users без пароля → pendingActivation=true", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({ userId: "waiting1", roles: ["viewer"] }),
    });
    expect(res.status).toBe(201);
    const body = (await res.json()) as { user: Record<string, unknown> };
    expect(body.user["pendingActivation"]).toBe(true);
  });

  it("PATCH с subjectId отклоняется, изменения не применяются", async () => {
    await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({
        userId: "viewer2",
        roles: ["viewer"],
        password: "password123",
      }),
    });
    const res = await fetch(
      `${running.baseUrl}/__liveshare/admin/users/viewer2`,
      {
        method: "PATCH",
        headers: { ...authHeader, "content-type": "application/json" },
        body: JSON.stringify({ subjectId: "other", displayName: "New" }),
      },
    );
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid-request" });
    expect(running.relay.stores.users.get("viewer2")?.subjectId).toBe("viewer2");
    expect(running.relay.stores.users.get("viewer2")?.displayName).toBe(
      "viewer2",
    );
  });

  it("POST /users с занятым subjectId → 409 subject-exists", async () => {
    const first = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({
        userId: "user-a",
        subjectId: "shared",
        roles: ["viewer"],
        password: "password123",
      }),
    });
    expect(first.status).toBe(201);
    const second = await fetch(`${running.baseUrl}/__liveshare/admin/users`, {
      method: "POST",
      headers: { ...authHeader, "content-type": "application/json" },
      body: JSON.stringify({
        userId: "user-b",
        subjectId: "shared",
        roles: ["viewer"],
        password: "password123",
      }),
    });
    expect(second.status).toBe(409);
    expect(await second.json()).toEqual({ error: "subject-exists" });
  });
});
