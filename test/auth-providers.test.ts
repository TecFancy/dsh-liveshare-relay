/**
 * Тесты реестра провайдеров аутентификации.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { openStores, type Stores } from "../src/store/index.js";
import { UserDirectory, hashPassword } from "../src/auth/users.js";
import { buildAuthRegistry } from "../src/auth/providers/index.js";

const PASSWORD = "correct horse battery staple";

describe("AuthRegistry", () => {
  let stores: Stores;
  let users: UserDirectory;

  beforeEach(async () => {
    stores = openStores(":memory:");
    stores.users.create({
      userId: "alice",
      subjectId: "alice-sub",
      displayName: "Alice",
      passwordHash: await hashPassword(PASSWORD),
      roles: ["owner", "viewer"],
      now: 0,
    });
    stores.users.create({
      userId: "bob",
      subjectId: "bob-sub",
      displayName: "Bob",
      passwordHash: await hashPassword(PASSWORD),
      roles: ["viewer"],
      now: 0,
    });
    stores.users.create({
      userId: "carol",
      subjectId: "carol-sub",
      displayName: "Carol",
      passwordHash: await hashPassword(PASSWORD),
      roles: ["viewer"],
      disabled: true,
      now: 0,
    });
    users = new UserDirectory(stores.users);
  });

  afterEach(() => {
    stores.db.close();
  });

  it("локальный провайдер принимает верный пароль", async () => {
    const registry = buildAuthRegistry(users, []);
    const result = await registry.authenticate("local-password", {
      userId: "alice",
      secret: PASSWORD,
      ip: "127.0.0.1",
      now: 0,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.userId).toBe("alice");
      expect(result.subjectId).toBe("alice-sub");
      expect(result.providerId).toBe("local-password");
    }
  });

  it("локальный провайдер отвергает неверный пароль", async () => {
    const registry = buildAuthRegistry(users, []);
    const result = await registry.authenticate("local-password", {
      userId: "alice",
      secret: "wrong",
      ip: "127.0.0.1",
      now: 0,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("invalid-credentials");
  });

  it("отключённый пользователь не проходит", async () => {
    const registry = buildAuthRegistry(users, []);
    const result = await registry.authenticate("local-password", {
      userId: "carol",
      secret: PASSWORD,
      ip: "127.0.0.1",
      now: 0,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("user-disabled");
  });

  it("неизвестный провайдер — provider-unavailable", async () => {
    const registry = buildAuthRegistry(users, []);
    const result = await registry.authenticate("nope", {
      userId: "alice",
      secret: PASSWORD,
      ip: "127.0.0.1",
      now: 0,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("provider-unavailable");
  });

  it("buildAuthRegistry добавляет включённые заглушки", () => {
    const registry = buildAuthRegistry(users, ["oidc", "webauthn"]);
    expect(registry.has("local-password")).toBe(true);
    expect(registry.has("oidc")).toBe(true);
    expect(registry.has("webauthn")).toBe(true);
    expect(registry.has("mtls")).toBe(false);
  });
});
