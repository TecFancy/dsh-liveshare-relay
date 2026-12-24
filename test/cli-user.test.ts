/**
 * Тесты CLI управления пользователями и bootstrap-импорта из YAML.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStores, type Stores } from "../src/store/index.js";
import { runUserCommand } from "../src/cli/user.js";
import { runShareCommand } from "../src/cli/share.js";
import { bootstrapUsersFromYaml } from "../src/auth/import.js";

describe("runUserCommand", () => {
  let stores: Stores;

  beforeEach(() => {
    stores = openStores(":memory:");
  });

  afterEach(() => {
    stores.db.close();
  });

  it("add создаёт пользователя с ролью", async () => {
    const code = await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    expect(code).toBe(0);
    expect(stores.users.get("alice")?.roles).toEqual(["owner"]);
  });

  it("add отвергает невалидную роль", async () => {
    const code = await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "nope"],
      stores,
    );
    expect(code).toBe(1);
    expect(stores.users.get("alice")).toBeUndefined();
  });

  it("set-role не снимает последнюю роль owner", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    const code = await runUserCommand(
      "set-role",
      ["owner1", "--role", "owner", "--remove"],
      stores,
    );
    expect(code).toBe(1);
    expect(stores.users.get("owner1")?.roles).toEqual(["owner"]);
  });

  it("remove не удаляет последнего owner", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    const code = await runUserCommand("remove", ["owner1"], stores);
    expect(code).toBe(1);
    expect(stores.users.get("owner1")).toBeDefined();
  });

  it("import и export работают с файлами", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-cli-"));
    try {
      const importPath = join(dir, "in.yaml");
      writeFileSync(
        importPath,
        `users:
  bob:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
        "utf8",
      );
      expect(await runUserCommand("import", [importPath], stores)).toBe(0);
      expect(stores.users.get("bob")).toBeDefined();

      const exportPath = join(dir, "out.yaml");
      expect(await runUserCommand("export", [exportPath], stores)).toBe(0);
      const text = readFileSync(exportPath, "utf8");
      expect(text).toContain("bob:");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("bootstrapUsersFromYaml", () => {
  let stores: Stores;

  beforeEach(() => {
    stores = openStores(":memory:");
  });

  afterEach(() => {
    stores.db.close();
  });

  it("импортирует YAML в пустое хранилище и идемпотентен", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-import-"));
    try {
      const path = join(dir, "users.yaml");
      writeFileSync(
        path,
        `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
        "utf8",
      );
      expect(bootstrapUsersFromYaml(stores.users, path, 0)).toBe(1);
      expect(stores.users.get("alice")).toBeDefined();
      // повторный импорт ничего не добавляет
      expect(bootstrapUsersFromYaml(stores.users, path, 0)).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("пропускает отсутствующий файл", () => {
    expect(
      bootstrapUsersFromYaml(stores.users, "/nonexistent/users.yaml", 0),
    ).toBe(0);
  });
});

describe("runShareCommand", () => {
  let stores: Stores;

  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner",
    providerId: "relay",
    tenantId: "default",
  };

  const share = {
    shareId: "share-1",
    ownerId: "owner-1",
    sessionId: "s1",
    sessionTitle: "T",
    accessMode: "open" as const,
    sessionMode: "view" as const,
    policy: "interactive" as const,
    allowsFork: false,
    allowedSubjectIds: [],
    expiresAt: undefined,
    stopped: false,
    createdAt: 1_000,
    accessVersion: 1,
  };

  beforeEach(() => {
    stores = openStores(":memory:");
    stores.owners.upsert(owner);
    stores.shares.create(share);
  });

  afterEach(() => {
    stores.db.close();
  });

  it("set-policy меняет политику шара", async () => {
    expect(
      await runShareCommand("set-policy", ["share-1", "watch-only"], stores),
    ).toBe(0);
    expect(stores.shares.get("share-1")?.policy).toBe("watch-only");
  });

  it("set-policy отвергает неизвестную политику", async () => {
    expect(
      await runShareCommand("set-policy", ["share-1", "bogus"], stores),
    ).toBe(1);
    expect(stores.shares.get("share-1")?.policy).toBe("interactive");
  });

  it("set-policy на несуществующем шаре возвращает ошибку", async () => {
    expect(
      await runShareCommand("set-policy", ["nope", "watch-only"], stores),
    ).toBe(1);
  });

  it("без аргументов возвращает код 2 (usage)", async () => {
    expect(await runShareCommand("set-policy", [], stores)).toBe(2);
  });

  it("show-policy читает политику шара", async () => {
    await runShareCommand("set-policy", ["share-1", "watch-only"], stores);
    expect(await runShareCommand("show-policy", ["share-1"], stores)).toBe(0);
    expect(stores.shares.get("share-1")?.policy).toBe("watch-only");
  });

  it("show-policy на несуществующем шаре возвращает ошибку", async () => {
    expect(await runShareCommand("show-policy", ["nope"], stores)).toBe(1);
  });

  it("show-policy без аргументов возвращает код 2 (usage)", async () => {
    expect(await runShareCommand("show-policy", [], stores)).toBe(2);
  });
});
