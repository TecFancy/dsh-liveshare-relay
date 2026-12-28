/**
 * 用户目录测试：YAML 解析、密码校验、失败关闭。
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadUsers,
  hashPassword,
  verifyPassword,
  UserDirectory,
  UsersFileError,
  exportUsersYaml,
} from "../src/auth/users.js";
import { openStores, type Stores } from "../src/store/index.js";

function withUsersFile(content: string, fn: (path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "relay-users-"));
  const path = join(dir, "users.yaml");
  try {
    writeFileSync(path, content, "utf8");
    fn(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("loadUsers", () => {
  it("понимает disabled и скаляры в JSON-кавычках", () => {
    withUsersFile(
      `users:
  "иван петров":
    subjectId: "sub 1"
    displayName: "Иван Петров"
    password: "scrypt$c2FsdA$aGFzaA"
    disabled: true
    roles:
      - viewer
`,
      (path) => {
        const users = loadUsers(path);
        expect(users).toHaveLength(1);
        expect(users[0]).toEqual({
          userId: "иван петров",
          subjectId: "sub 1",
          displayName: "Иван Петров",
          passwordHash: "scrypt$c2FsdA$aGFzaA",
          roles: ["viewer"],
          disabled: true,
        });
      },
    );
  });

  it("отклоняет не-булево disabled", () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    disabled: yes
    roles:
      - viewer
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/disabled must be true or false/);
      },
    );
  });

  it("解析一个 owner 和一个 viewer", () => {
    withUsersFile(
      `users:
  alice:
    subjectId: alice-sub
    displayName: Alice
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - owner
  bob:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        const users = loadUsers(path);
        expect(users).toHaveLength(2);
        expect(users[0]?.userId).toBe("alice");
        expect(users[0]?.subjectId).toBe("alice-sub");
        expect(users[0]?.roles).toEqual(["owner"]);
        expect(users[1]?.userId).toBe("bob");
        // subjectId 缺省时回退到 userId
        expect(users[1]?.subjectId).toBe("bob");
      },
    );
  });

  it("忽略注释和空行", () => {
    withUsersFile(
      `# 这是注释
users:
  # 另一个注释

  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        expect(loadUsers(path)).toHaveLength(1);
      },
    );
  });

  it("拒绝没有密码的用户", () => {
    withUsersFile(
      `users:
  alice:
    roles:
      - viewer
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(UsersFileError);
      },
    );
  });

  it("拒绝没有有效角色的用户", () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - superuser
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/no valid role/);
      },
    );
  });

  it("принимает новые роли watch-only/banned/admin", () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - watch-only
  bob:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - banned
      - admin
`,
      (path) => {
        const users = loadUsers(path);
        expect(users[0]?.roles).toEqual(["watch-only"]);
        // порядок сохраняется как в файле
        expect(users[1]?.roles).toEqual(["banned", "admin"]);
      },
    );
  });

  it("拒绝重复用户 id", () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/duplicate user id/);
      },
    );
  });

  it("拒绝空用户列表", () => {
    withUsersFile("users:\n", (path) => {
      expect(() => loadUsers(path)).toThrow(/defines no users/);
    });
  });

  it("拒绝不存在的文件", () => {
    expect(() => loadUsers("/nonexistent/users.yaml")).toThrow(UsersFileError);
  });

  it("拒绝未知字段", () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
    nickname: Al
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/unknown user field/);
      },
    );
  });
});

describe("密码哈希", () => {
  it("哈希后能校验通过", async () => {
    const hash = await hashPassword("correct horse battery staple");
    expect(await verifyPassword("correct horse battery staple", hash)).toBe(
      true,
    );
  });

  it("错误密码校验失败", async () => {
    const hash = await hashPassword("correct horse battery staple");
    expect(await verifyPassword("wrong password", hash)).toBe(false);
  });

  it("同一密码两次哈希不同（有盐）", async () => {
    const a = await hashPassword("same");
    const b = await hashPassword("same");
    expect(a).not.toBe(b);
    expect(await verifyPassword("same", a)).toBe(true);
    expect(await verifyPassword("same", b)).toBe(true);
  });

  it("格式非法的哈希校验失败而不是抛错", async () => {
    expect(await verifyPassword("x", "not-a-hash")).toBe(false);
    expect(await verifyPassword("x", "scrypt$bad")).toBe(false);
    expect(await verifyPassword("x", "bcrypt$c2FsdA$aGFzaA")).toBe(false);
    expect(await verifyPassword("x", "scrypt$$")).toBe(false);
  });
});

describe("UserDirectory", () => {
  let stores: Stores;
  let dir: UserDirectory;

  beforeEach(() => {
    stores = openStores(":memory:");
    stores.users.create({
      userId: "alice",
      subjectId: "alice-sub",
      displayName: "Alice",
      passwordHash: "scrypt$c2FsdA$aGFzaA",
      roles: ["owner"],
      now: 0,
    });
    stores.users.create({
      userId: "bob",
      subjectId: "bob-sub",
      displayName: "Bob",
      passwordHash: "scrypt$c2FsdA$aGFzaA",
      roles: ["viewer"],
      now: 0,
    });
    dir = new UserDirectory(stores.users);
  });

  afterEach(() => {
    stores.db.close();
  });

  it("按 id 查找", () => {
    expect(dir.find("alice")?.displayName).toBe("Alice");
    expect(dir.find("nobody")).toBeUndefined();
  });

  it("角色判断", () => {
    expect(dir.hasRole("alice", "owner")).toBe(true);
    expect(dir.hasRole("alice", "viewer")).toBe(false);
    expect(dir.hasRole("bob", "viewer")).toBe(true);
    expect(dir.hasRole("nobody", "viewer")).toBe(false);
  });

  it("capabilities выводятся из ролей", () => {
    expect(dir.capabilitiesOf("alice").canAuthorizeHost).toBe(true);
    expect(dir.capabilitiesOf("bob").canAuthorizeHost).toBe(false);
    expect(dir.capabilitiesOf("bob").canView).toBe(true);
    expect(dir.capabilitiesOf("nobody").canView).toBe(false);
  });
});

describe("exportUsersYaml", () => {
  it("сериализует пользователей в формате users.yaml", () => {
    const text = exportUsersYaml([
      {
        userId: "alice",
        subjectId: "alice-sub",
        displayName: "Alice",
        passwordHash: "scrypt$c2FsdA$aGFzaA",
        roles: ["owner", "viewer"],
      },
    ]);
    withUsersFile(text, (path) => {
      const parsed = loadUsers(path);
      expect(parsed).toHaveLength(1);
      expect(parsed[0]?.userId).toBe("alice");
      expect(parsed[0]?.roles).toEqual(["owner", "viewer"]);
    });
  });

  it("round-trip: не-простые скаляры квотируются, disabled сохраняется", () => {
    const text = exportUsersYaml([
      {
        userId: "alice",
        subjectId: "sub:1",
        displayName: "Alice Smith #1",
        passwordHash: "scrypt$c2FsdA$aGFzaA",
        roles: ["owner", "viewer"],
        disabled: true,
      },
    ]);
    expect(text).toContain('displayName: "Alice Smith #1"');
    expect(text).toContain("disabled: true");
    withUsersFile(text, (path) => {
      expect(loadUsers(path)[0]).toEqual({
        userId: "alice",
        subjectId: "sub:1",
        displayName: "Alice Smith #1",
        passwordHash: "scrypt$c2FsdA$aGFzaA",
        roles: ["owner", "viewer"],
        disabled: true,
      });
    });
  });

  it("disabled: false не пишется, активный пользователь остаётся активным", () => {
    const text = exportUsersYaml([
      {
        userId: "bob",
        subjectId: "bob",
        displayName: "Bob",
        passwordHash: "scrypt$c2FsdA$aGFzaA",
        roles: ["viewer"],
      },
    ]);
    expect(text).not.toContain("disabled");
    withUsersFile(text, (path) => {
      expect(loadUsers(path)[0]).not.toHaveProperty("disabled");
    });
  });
});
