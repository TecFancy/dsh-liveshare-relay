/**
 * Тесты админ-контура: сервис операций, проверка токена и HTTP-эндпоинты.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { openStores, type Stores } from "../src/store/index.js";
import { AdminService } from "../src/admin/service.js";
import {
  extractAdminToken,
  verifyAdminToken,
  isLoopbackRequest,
} from "../src/admin/token.js";
import { hashPassword } from "../src/auth/users.js";
import { createRelay, type Relay } from "../src/main.js";
import { loadConfig } from "../src/config/index.js";

const ADMIN_TOKEN = "admin-token-abcdefghijklmnop";

describe("AdminService", () => {
  let stores: Stores;
  let service: AdminService;

  beforeEach(() => {
    stores = openStores(":memory:");
    service = new AdminService({
      users: stores.users,
      shares: stores.shares,
      audit: stores.audit,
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
