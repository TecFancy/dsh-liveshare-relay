/**
 * 存储层测试：重点验证原子性、归属隔离和失败关闭。
 *
 * 这些不变量如果错了，后果是「静默放行」或「静默拒绝」，都不会报错，
 * 所以必须有测试盯着。
 */

import { describe, expect, it, beforeEach } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  openStores,
  hashToken,
  INVITE_RETENTION_MS,
  type Stores,
} from "../src/store/index.js";
import type { UserRole } from "../src/auth/roles.js";

let stores: Stores;

beforeEach(() => {
  stores = openStores(":memory:");
});

describe("schema", () => {
  it("开启外键约束", () => {
    const row = stores.db.prepare("PRAGMA foreign_keys").get() as {
      foreign_keys: number;
    };
    expect(row.foreign_keys).toBe(1);
  });

  it("文件数据库使用 WAL 模式", () => {
    // `:memory:` 数据库不支持 WAL（SQLite 会静默保持 memory 模式），
    // 所以这条必须用真实文件验证。
    const dir = mkdtempSync(join(tmpdir(), "relay-wal-"));
    const path = join(dir, "test.db");
    try {
      const fileStores = openStores(path);
      const row = fileStores.db.prepare("PRAGMA journal_mode").get() as {
        journal_mode: string;
      };
      expect(row.journal_mode).toBe("wal");
      fileStores.db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("ShareStore", () => {
  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner One",
    providerId: "relay",
    tenantId: "default",
  };

  const share = {
    shareId: "share-1",
    ownerId: "owner-1",
    sessionId: "session-1",
    sessionTitle: "Test Session",
    accessMode: "selected" as const,
    sessionMode: "view" as const,
    policy: "interactive" as const,
    allowsFork: false,
    allowedSubjectIds: ["relay:default:viewer-1"],
    expiresAt: undefined,
    stopped: false,
    createdAt: 1_000,
    accessVersion: 1,
  };

  beforeEach(() => {
    stores.owners.upsert(owner);
  });

  it("创建并读回分享", () => {
    stores.shares.create(share);
    const read = stores.shares.get("share-1");
    expect(read).toBeDefined();
    expect(read?.shareId).toBe("share-1");
    expect(read?.allowedSubjectIds).toEqual(["relay:default:viewer-1"]);
    expect(read?.accessMode).toBe("selected");
  });

  it("拒绝另一个 owner 抢占同一 shareId", () => {
    stores.owners.upsert({ ...owner, ownerId: "owner-2", subjectId: "sub-2" });
    stores.shares.create(share);
    expect(() => {
      stores.shares.create({ ...share, ownerId: "owner-2" });
    }).toThrow(/already belongs to another owner/);
  });

  it("同一 owner 重复创建视为更新且 ACL 版本递增", () => {
    stores.shares.create(share);
    stores.shares.create({ ...share, sessionTitle: "Renamed" });
    const read = stores.shares.get("share-1");
    expect(read?.sessionTitle).toBe("Renamed");
    expect(read?.accessVersion).toBe(2);
  });

  it("重复创建不重置 createdAt（owner 重连不改首次创建时间）", () => {
    stores.shares.create(share);
    stores.shares.create({
      ...share,
      createdAt: 9_999,
      sessionTitle: "Renamed",
    });
    const read = stores.shares.get("share-1");
    expect(read?.createdAt).toBe(1_000);
    expect(read?.accessVersion).toBe(2);
  });

  it("stop 只对匹配的 owner 生效", () => {
    stores.owners.upsert({ ...owner, ownerId: "owner-2", subjectId: "sub-2" });
    stores.shares.create(share);
    expect(stores.shares.stop("share-1", "owner-2")).toBe(false);
    expect(stores.shares.get("share-1")?.stopped).toBe(false);
    expect(stores.shares.stop("share-1", "owner-1")).toBe(true);
    expect(stores.shares.get("share-1")?.stopped).toBe(true);
  });

  it("isServable 拒绝已停止的分享", () => {
    stores.shares.create(share);
    expect(stores.shares.isServable("share-1", 2_000)).toBe(true);
    stores.shares.stop("share-1", "owner-1");
    expect(stores.shares.isServable("share-1", 2_000)).toBe(false);
  });

  it("isServable 拒绝已过期的分享", () => {
    stores.shares.create({ ...share, expiresAt: 5_000 });
    expect(stores.shares.isServable("share-1", 4_999)).toBe(true);
    expect(stores.shares.isServable("share-1", 5_000)).toBe(false);
  });

  it("删除 owner 时级联删除它的分享", () => {
    stores.shares.create(share);
    stores.db.prepare("DELETE FROM owners WHERE owner_id = ?").run("owner-1");
    expect(stores.shares.get("share-1")).toBeUndefined();
  });
});

describe("AuthCodeStore", () => {
  beforeEach(() => {
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "sub-1",
      displayName: "Owner One",
      providerId: "relay",
      tenantId: "default",
    });
  });

  const code = {
    codeHash: hashToken("plain-code"),
    ownerId: "owner-1",
    challenge: "challenge-value",
    instanceKey: "instance-1",
    expiresAt: 10_000,
    usedAt: undefined,
  };

  it("首次消费成功", () => {
    stores.authCodes.save(code);
    const consumed = stores.authCodes.consume(code.codeHash, 5_000);
    expect(consumed.kind).toBe("ok");
    if (consumed.kind !== "ok") return;
    expect(consumed.record.ownerId).toBe("owner-1");
  });

  it("第二次消费返回 replayed（不是 invalid）", () => {
    stores.authCodes.save(code);
    expect(stores.authCodes.consume(code.codeHash, 5_000).kind).toBe("ok");
    // 已用过的码必须区分出来，owner 侧要据此返回 code-replayed
    expect(stores.authCodes.consume(code.codeHash, 5_000).kind).toBe(
      "replayed",
    );
  });

  it("过期码消费返回 invalid", () => {
    stores.authCodes.save(code);
    expect(stores.authCodes.consume(code.codeHash, 10_000).kind).toBe(
      "invalid",
    );
  });

  it("不存在的码消费返回 invalid", () => {
    expect(stores.authCodes.consume(hashToken("nope"), 5_000).kind).toBe(
      "invalid",
    );
  });

  it("并发消费只有一个成功，其余 replayed", () => {
    stores.authCodes.save(code);
    const results = [
      stores.authCodes.consume(code.codeHash, 5_000),
      stores.authCodes.consume(code.codeHash, 5_000),
      stores.authCodes.consume(code.codeHash, 5_000),
    ];
    expect(results.filter((r) => r.kind === "ok")).toHaveLength(1);
    expect(results.filter((r) => r.kind === "replayed")).toHaveLength(2);
  });
});

describe("OwnerStore", () => {
  it("保存并校验 credential", () => {
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "sub-1",
      displayName: "Owner One",
      providerId: "relay",
      tenantId: "default",
    });
    const hash = hashToken("credential-plain");
    stores.owners.saveCredential({
      credentialHash: hash,
      ownerId: "owner-1",
      expiresAt: 10_000,
      revoked: false,
    });
    expect(stores.owners.verifyCredential(hash, 5_000)).toBeDefined();
  });

  it("过期 credential 校验失败", () => {
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "sub-1",
      displayName: "Owner One",
      providerId: "relay",
      tenantId: "default",
    });
    const hash = hashToken("credential-plain");
    stores.owners.saveCredential({
      credentialHash: hash,
      ownerId: "owner-1",
      expiresAt: 10_000,
      revoked: false,
    });
    expect(stores.owners.verifyCredential(hash, 10_000)).toBeUndefined();
  });

  it("撤销后校验失败", () => {
    stores.owners.upsert({
      ownerId: "owner-1",
      subjectId: "sub-1",
      displayName: "Owner One",
      providerId: "relay",
      tenantId: "default",
    });
    const hash = hashToken("credential-plain");
    stores.owners.saveCredential({
      credentialHash: hash,
      ownerId: "owner-1",
      expiresAt: 10_000,
      revoked: false,
    });
    stores.owners.revokeCredential(hash);
    expect(stores.owners.verifyCredential(hash, 5_000)).toBeUndefined();
  });
});

describe("SessionStore", () => {
  it("保存并读取 session", () => {
    const hash = hashToken("session-plain");
    stores.sessions.save({
      sessionHash: hash,
      userId: "user-1",
      scope: "viewer",
      csrfToken: "csrf",
      expiresAt: 10_000,
    });
    const read = stores.sessions.get(hash, 5_000);
    expect(read?.userId).toBe("user-1");
    expect(read?.scope).toBe("viewer");
  });

  it("过期 session 读取失败", () => {
    const hash = hashToken("session-plain");
    stores.sessions.save({
      sessionHash: hash,
      userId: "user-1",
      scope: "viewer",
      csrfToken: "csrf",
      expiresAt: 10_000,
    });
    expect(stores.sessions.get(hash, 10_000)).toBeUndefined();
  });

  it("按用户删除全部 session", () => {
    const h1 = hashToken("s1");
    const h2 = hashToken("s2");
    stores.sessions.save({
      sessionHash: h1,
      userId: "user-1",
      scope: "viewer",
      csrfToken: "c1",
      expiresAt: 10_000,
    });
    stores.sessions.save({
      sessionHash: h2,
      userId: "user-1",
      scope: "owner",
      csrfToken: "c2",
      expiresAt: 10_000,
    });
    stores.sessions.deleteByUser("user-1");
    expect(stores.sessions.get(h1, 5_000)).toBeUndefined();
    expect(stores.sessions.get(h2, 5_000)).toBeUndefined();
  });
});

describe("AuditStore", () => {
  it("记录并读取审计事件", () => {
    stores.audit.record({
      at: 1_000,
      event: "share.created",
      shareId: "share-1",
      outcome: "ok",
    });
    const events = stores.audit.listByShare("share-1");
    expect(events).toHaveLength(1);
    expect(events[0]?.["event"]).toBe("share.created");
  });

  it("按保留期清理", () => {
    stores.audit.record({ at: 1_000, event: "old", outcome: "ok" });
    stores.audit.record({ at: 5_000, event: "new", outcome: "ok" });
    stores.audit.prune(3_000);
    const events = stores.audit.listByShare("share-1");
    expect(events).toHaveLength(0);
  });

  it("усекает слишком длинный detail: клиентский текст не раздувает БД", () => {
    const long = "op=call path=/api/session/prompt?x=" + "я".repeat(2_000);
    stores.audit.record({
      at: 2_000,
      event: "viewer.frame.denied",
      shareId: "share-detail-long",
      outcome: "denied",
      detail: long,
    });
    const detail = stores.audit.listByShare("share-detail-long")[0]?.["detail"];
    expect(typeof detail).toBe("string");
    const text = detail as string;
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(256);
    // Маркер усечения на месте, а префикс — целые символы исходной строки:
    // многобайтовый символ не разрезан пополам.
    expect(text.endsWith("…")).toBe(true);
    expect(long.startsWith(text.slice(0, -1))).toBe(true);
  });

  it("короткий detail сохраняется как есть", () => {
    stores.audit.record({
      at: 2_000,
      event: "viewer.frame.denied",
      shareId: "share-detail-short",
      outcome: "denied",
      detail: "op=call path=/api/session/prompt",
    });
    expect(
      stores.audit.listByShare("share-detail-short")[0]?.["detail"],
    ).toBe("op=call path=/api/session/prompt");
  });
});

describe("ShareStore.claim（并发安全）", () => {
  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner One",
    providerId: "relay",
    tenantId: "default",
  };
  const share = {
    shareId: "share-claim",
    ownerId: "owner-1",
    sessionId: "session-1",
    sessionTitle: "Test",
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
    stores.owners.upsert(owner);
    stores.owners.upsert({ ...owner, ownerId: "owner-2", subjectId: "sub-2" });
    stores.shares.create(share);
  });

  it("同一 owner 认领返回 already-owned", () => {
    expect(stores.shares.claim("share-claim", "owner-1", 2_000)).toBe(
      "already-owned",
    );
  });

  it("另一个 owner 认领被拒绝", () => {
    expect(stores.shares.claim("share-claim", "owner-2", 2_000)).toBe(
      "owned-by-another",
    );
  });

  it("不存在的分享被 claim 时创建占位记录", () => {
    // claim 是 owner 首次认领的入口，分享还不存在时创建占位
    expect(stores.shares.claim("brand-new", "owner-1", 2_000)).toBe("claimed");
    const created = stores.shares.get("brand-new");
    expect(created?.ownerId).toBe("owner-1");
    expect(created?.stopped).toBe(false);
  });

  it("claim 创建的占位记录可被后续注册补全", () => {
    stores.shares.claim("to-fill", "owner-1", 2_000);
    stores.shares.create({
      shareId: "to-fill",
      ownerId: "owner-1",
      sessionId: "sess-real",
      sessionTitle: "Real Title",
      accessMode: "selected",
      sessionMode: "write",
      policy: "interactive",
      allowsFork: true,
      allowedSubjectIds: ["relay:default:v1"],
      expiresAt: undefined,
      stopped: false,
      createdAt: 3_000,
      accessVersion: 1,
    });
    const filled = stores.shares.get("to-fill");
    expect(filled?.sessionId).toBe("sess-real");
    expect(filled?.accessMode).toBe("selected");
    expect(filled?.allowsFork).toBe(true);
  });

  it("并发认领只有一个成功，其余 already-owned", () => {
    const results = [
      stores.shares.claim("share-claim", "owner-1", 2_000),
      stores.shares.claim("share-claim", "owner-1", 2_000),
      stores.shares.claim("share-claim", "owner-1", 2_000),
    ];
    // 全部是 already-owned（因为创建时已绑定），没有抛错
    expect(results.every((r) => r === "already-owned")).toBe(true);
  });

  it("认领不会改变归属", () => {
    stores.shares.claim("share-claim", "owner-2", 2_000);
    expect(stores.shares.get("share-claim")?.ownerId).toBe("owner-1");
  });
});

describe("share 分享者展示事实持久化（schema v2）", () => {
  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner",
    providerId: "relay",
    tenantId: "default",
  };

  it("create 持久化 ownerDisplayName / dshVersion，重连更新时不被空值覆盖", () => {
    stores.owners.upsert(owner);
    stores.shares.create({
      shareId: "share-persist",
      ownerId: "owner-1",
      sessionId: "session-1",
      sessionTitle: "Persist",
      accessMode: "open",
      sessionMode: "view",
      policy: "interactive",
      allowsFork: false,
      allowedSubjectIds: [],
      expiresAt: undefined,
      stopped: false,
      createdAt: 1_000,
      accessVersion: 1,
      ownerDisplayName: "Alice",
      dshVersion: "0.2.2-rc.5",
    });
    const first = stores.shares.get("share-persist");
    expect(first?.ownerDisplayName).toBe("Alice");
    expect(first?.dshVersion).toBe("0.2.2-rc.5");
    // owner 重连时注册参数可能缺这两项：COALESCE 保旧值，不能被空串清掉
    stores.shares.create({
      shareId: "share-persist",
      ownerId: "owner-1",
      sessionId: "session-1",
      sessionTitle: "Persist",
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
    const second = stores.shares.get("share-persist");
    expect(second?.ownerDisplayName).toBe("Alice");
    expect(second?.dshVersion).toBe("0.2.2-rc.5");
  });

  it("v1 数据库升级：补出两列并保留既有分享", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-v1-"));
    const path = join(dir, "legacy.db");
    try {
      // 手写 v1 的全部表，模拟上一次发布留下的数据库
      const legacy = new DatabaseSync(path);
      legacy.exec(`
        CREATE TABLE owners (
          owner_id TEXT PRIMARY KEY,
          subject_id TEXT NOT NULL,
          display_name TEXT NOT NULL,
          provider_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL
        );
        CREATE TABLE owner_credentials (
          credential_hash TEXT PRIMARY KEY,
          owner_id TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
          expires_at INTEGER NOT NULL,
          revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE owner_auth_codes (
          code_hash TEXT PRIMARY KEY,
          owner_id TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
          challenge TEXT NOT NULL,
          instance_key TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          used_at INTEGER
        );
        CREATE TABLE web_sessions (
          session_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          scope TEXT NOT NULL CHECK (scope IN ('owner', 'viewer')),
          csrf_token TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE shares (
          share_id TEXT PRIMARY KEY,
          owner_id TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
          session_id TEXT NOT NULL,
          session_title TEXT NOT NULL,
          access_mode TEXT NOT NULL CHECK (access_mode IN ('open', 'selected')),
          session_mode TEXT NOT NULL CHECK (session_mode IN ('view', 'write')),
          allows_fork INTEGER NOT NULL DEFAULT 0,
          allowed_subject_ids TEXT NOT NULL DEFAULT '[]',
          expires_at INTEGER,
          stopped INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL,
          access_version INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE audit_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          at INTEGER NOT NULL,
          event TEXT NOT NULL,
          owner_id TEXT,
          share_id TEXT,
          actor_key TEXT,
          outcome TEXT NOT NULL,
          detail TEXT
        );
        INSERT INTO owners VALUES ('owner-1', 'sub-1', 'Owner', 'relay', 'default');
        INSERT INTO shares VALUES ('legacy-share', 'owner-1', 'session-1', 'Legacy',
          'open', 'view', 0, '[]', NULL, 0, 1000, 1);
        PRAGMA user_version = 1;
      `);
      legacy.close();

      const migrated = openStores(path);
      const row = migrated.db.prepare("PRAGMA user_version").get() as {
        user_version: number;
      };
      // Догоняем до текущей версии: v2 (shares.owner_display_name/dsh_version),
      // v3 (users/user_roles), v4 (shares.policy), v5 (deleted_at/user_invites).
      expect(row.user_version).toBe(5);
      const read = migrated.shares.get("legacy-share");
      expect(read?.sessionTitle).toBe("Legacy");
      expect(read?.ownerDisplayName).toBeUndefined();
      // 升级后的表可以写新字段
      migrated.shares.create({
        ...read!,
        ownerDisplayName: "Alice",
        dshVersion: "0.2.2-rc.5",
      });
      const updated = migrated.shares.get("legacy-share");
      expect(updated?.ownerDisplayName).toBe("Alice");
      expect(updated?.dshVersion).toBe("0.2.2-rc.5");
      migrated.db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("политика шара (schema v4)", () => {
  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner",
    providerId: "relay",
    tenantId: "default",
  };

  const base = {
    shareId: "share-policy",
    ownerId: "owner-1",
    sessionId: "session-1",
    sessionTitle: "Policy",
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

  it("политика по умолчанию — interactive", () => {
    stores.owners.upsert(owner);
    stores.shares.create(base);
    expect(stores.shares.get("share-policy")?.policy).toBe("interactive");
  });

  it("create сохраняет watch-only", () => {
    stores.owners.upsert(owner);
    stores.shares.create({ ...base, policy: "watch-only" });
    expect(stores.shares.get("share-policy")?.policy).toBe("watch-only");
  });

  it("setPolicy меняет политику и увеличивает access_version", () => {
    stores.owners.upsert(owner);
    stores.shares.create(base);
    expect(stores.shares.setPolicy("share-policy", "watch-only")).toBe(true);
    const read = stores.shares.get("share-policy");
    expect(read?.policy).toBe("watch-only");
    expect(read?.accessVersion).toBe(2);
  });

  it("setPolicy на несуществующем шаре возвращает false", () => {
    expect(stores.shares.setPolicy("nope", "watch-only")).toBe(false);
  });

  it("claim создаёт placeholder с interactive", () => {
    stores.owners.upsert(owner);
    expect(stores.shares.claim("share-claim-policy", "owner-1", 2_000)).toBe(
      "claimed",
    );
    expect(stores.shares.get("share-claim-policy")?.policy).toBe("interactive");
  });
});

describe("ShareStore.setPolicyByOwner", () => {
  const owner = {
    ownerId: "owner-1",
    subjectId: "sub-1",
    displayName: "Owner",
    providerId: "relay",
    tenantId: "default",
  };

  const base = {
    shareId: "share-policy-owner",
    ownerId: "owner-1",
    sessionId: "session-1",
    sessionTitle: "Policy",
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
    stores.owners.upsert(owner);
    stores.shares.create(base);
  });

  it("owner совпал: политика обновляется, access_version растёт", () => {
    expect(
      stores.shares.setPolicyByOwner(
        "share-policy-owner",
        "owner-1",
        "watch-only",
      ),
    ).toBe(true);
    const read = stores.shares.get("share-policy-owner");
    expect(read?.policy).toBe("watch-only");
    expect(read?.accessVersion).toBe(2);
  });

  it("чужой owner: false, политика и access_version не меняются", () => {
    expect(
      stores.shares.setPolicyByOwner(
        "share-policy-owner",
        "owner-2",
        "watch-only",
      ),
    ).toBe(false);
    const read = stores.shares.get("share-policy-owner");
    expect(read?.policy).toBe("interactive");
    expect(read?.accessVersion).toBe(1);
  });

  it("несуществующий шар: false", () => {
    expect(
      stores.shares.setPolicyByOwner("nope", "owner-1", "watch-only"),
    ).toBe(false);
  });
});

describe("migration 幂等性", () => {
  it("重复打开同一数据库不报错", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-mig-"));
    const path = join(dir, "test.db");
    try {
      const first = openStores(path);
      first.db.close();
      // 第二次打开应该成功（migration 幂等）
      const second = openStores(path);
      const row = second.db.prepare("PRAGMA user_version").get() as {
        user_version: number;
      };
      // 当前 schema 版本（v5：users.deleted_at + idx_users_subject + user_invites）
      expect(row.user_version).toBe(5);
      second.db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("UserStore: жизненный цикл аккаунта", () => {
  const saveSession = (userId: string, token: string): string => {
    const hash = hashToken(token);
    stores.sessions.save({
      sessionHash: hash,
      userId,
      scope: "viewer",
      csrfToken: "csrf",
      expiresAt: 10_000,
    });
    return hash;
  };

  it("purge() гасит веб-сессии пользователя", () => {
    stores.users.create({
      userId: "u1",
      subjectId: "u1",
      displayName: "U1",
      passwordHash: undefined,
      roles: ["viewer"],
      now: 1,
    });
    const hash = saveSession("u1", "token-delete");
    expect(stores.users.purge("u1")).toBe(true);
    expect(stores.sessions.get(hash, 5_000)).toBeUndefined();
    // Чужие сессии не задеты.
    stores.users.create({
      userId: "u2",
      subjectId: "u2",
      displayName: "U2",
      passwordHash: undefined,
      roles: ["viewer"],
      now: 1,
    });
    const other = saveSession("u2", "token-other");
    expect(stores.users.purge("u1")).toBe(false);
    expect(stores.sessions.get(other, 5_000)).toBeDefined();
  });

  it("updateProfile(disabled: true) гасит веб-сессии, enable обратно их не воскрешает", () => {
    stores.users.create({
      userId: "u1",
      subjectId: "u1",
      displayName: "U1",
      passwordHash: undefined,
      roles: ["owner"],
      now: 1,
    });
    const hash = saveSession("u1", "token-disable");
    expect(stores.users.updateProfile("u1", { disabled: true }, 2)).toBe(true);
    expect(stores.sessions.get(hash, 5_000)).toBeUndefined();
    expect(stores.users.updateProfile("u1", { disabled: false }, 3)).toBe(true);
    expect(stores.sessions.get(hash, 5_000)).toBeUndefined();
  });

  it("отключённый аккаунт не имеет capability (banned: true)", () => {
    stores.users.create({
      userId: "u1",
      subjectId: "u1",
      displayName: "U1",
      passwordHash: undefined,
      roles: ["owner"],
      now: 1,
    });
    expect(stores.users.capabilitiesOf("u1").canAuthorizeHost).toBe(true);
    stores.users.updateProfile("u1", { disabled: true }, 2);
    const caps = stores.users.capabilitiesOf("u1");
    expect(caps.canAuthorizeHost).toBe(false);
    expect(caps.canView).toBe(false);
    expect(caps.canInteract).toBe(false);
    expect(caps.banned).toBe(true);
    // Неизвестный пользователь — вообще без прав, но и не banned.
    expect(stores.users.capabilitiesOf("nobody")).toEqual({
      canAuthorizeHost: false,
      canView: false,
      canInteract: false,
      canAdmin: false,
      banned: false,
    });
  });

  it("countActiveWithCapability игнорирует disabled и banned", () => {
    for (const userId of ["o1", "o2", "o3"]) {
      stores.users.create({
        userId,
        subjectId: userId,
        displayName: userId,
        passwordHash: undefined,
        roles: ["owner"],
        now: 1,
      });
    }
    expect(stores.users.countActiveWithCapability("canAuthorizeHost")).toBe(3);
    stores.users.updateProfile("o2", { disabled: true }, 2);
    stores.users.setRoles("o3", ["owner", "banned"], 3);
    expect(stores.users.countActiveWithCapability("canAuthorizeHost")).toBe(1);
    // Счётчик по роли (для отчётов) по-прежнему видит все строки.
    expect(stores.users.countWithRole("owner")).toBe(3);
  });

  it("importUsers атомарен: ошибка на середине откатывает весь импорт", () => {
    stores.db.exec(`
      CREATE TRIGGER fail_on_boom BEFORE INSERT ON users
      WHEN NEW.user_id = 'boom'
      BEGIN SELECT RAISE(ABORT, 'boom'); END;
    `);
    expect(() =>
      stores.users.importUsers(
        [
          {
            userId: "first",
            subjectId: "first",
            displayName: "First",
            passwordHash: undefined,
            roles: ["viewer"],
          },
          {
            userId: "boom",
            subjectId: "boom",
            displayName: "Boom",
            passwordHash: undefined,
            roles: ["viewer"],
          },
        ],
        1,
      ),
    ).toThrow(/boom/u);
    // Именно это и важно: недогруженный импорт не оставляет таблицу непустой,
    // иначе следующий старт уже не вернулся бы к users.yaml.
    expect(stores.users.isEmpty()).toBe(true);
    expect(stores.users.get("first")).toBeUndefined();
    stores.db.exec("DROP TRIGGER fail_on_boom");
    expect(
      stores.users.importUsers(
        [
          {
            userId: "first",
            subjectId: "first",
            displayName: "First",
            passwordHash: undefined,
            roles: ["viewer"],
          },
        ],
        1,
      ),
    ).toEqual({ added: 1, skipped: 0 });
    expect(stores.users.get("first")?.displayName).toBe("First");
  });

  it("importUsers пропускает существующих и переносит disabled", () => {
    stores.users.create({
      userId: "keep",
      subjectId: "keep",
      displayName: "Original",
      passwordHash: undefined,
      roles: ["viewer"],
      now: 1,
    });
    const imported = stores.users.importUsers(
      [
        {
          userId: "keep",
          subjectId: "keep",
          displayName: "Changed",
          passwordHash: undefined,
          roles: ["owner"],
        },
        {
          userId: "new",
          subjectId: "new",
          displayName: "New",
          passwordHash: undefined,
          roles: ["viewer"],
          disabled: true,
        },
      ],
      2,
    );
    expect(imported).toEqual({ added: 1, skipped: 1 });
    expect(stores.users.get("keep")?.displayName).toBe("Original");
    expect(stores.users.get("keep")?.roles).toEqual(["viewer"]);
    expect(stores.users.get("new")?.disabled).toBe(true);
  });

  it("importUsers не восстанавливает мягко удалённых и пропускает занятый subject_id", () => {
    stores.users.create({
      userId: "alice",
      subjectId: "alice",
      displayName: "Alice",
      passwordHash: undefined,
      roles: ["viewer"],
      now: 1,
    });
    expect(stores.users.softDelete("alice", 100)).toBe(true);
    const imported = stores.users.importUsers(
      [
        {
          userId: "alice",
          subjectId: "alice",
          displayName: "Alice again",
          passwordHash: undefined,
          roles: ["owner"],
        },
        {
          userId: "bob",
          subjectId: "alice",
          displayName: "Bob",
          passwordHash: undefined,
          roles: ["viewer"],
        },
        {
          userId: "carol",
          subjectId: "carol",
          displayName: "Carol",
          passwordHash: undefined,
          roles: ["viewer"],
        },
      ],
      200,
    );
    // alice — мягко удалена (пропуск по user_id), bob — занят subject_id.
    expect(imported).toEqual({ added: 1, skipped: 2 });
    expect(stores.users.get("alice")).toBeUndefined();
    expect(stores.users.find("alice")?.displayName).toBe("Alice");
    expect(stores.users.find("alice")?.roles).toEqual(["viewer"]);
    expect(stores.users.get("bob")).toBeUndefined();
    expect(stores.users.get("carol")?.subjectId).toBe("carol");
  });
});

describe("ShareStore.saveRegistration: чужими полями владеет релей", () => {
  const ownerA = {
    ownerId: "owner-a",
    subjectId: "sub-a",
    displayName: "Owner A",
    providerId: "relay",
    tenantId: "default",
  };
  const ownerB = {
    ownerId: "owner-b",
    subjectId: "sub-b",
    displayName: "Owner B",
    providerId: "relay",
    tenantId: "default",
  };
  const input = {
    shareId: "share-reg",
    ownerId: "owner-a",
    sessionId: "session-1",
    sessionTitle: "Session One",
    accessMode: "open" as const,
    sessionMode: "view" as const,
    allowsFork: false,
    allowedSubjectIds: [] as string[],
    expiresAt: undefined,
    ownerDisplayName: "Owner A",
    dshVersion: "0.3.0-rc.5",
  };

  beforeEach(() => {
    stores.owners.upsert(ownerA);
    stores.owners.upsert(ownerB);
  });

  it("создаёт шар; без заявленной политики — interactive", () => {
    const saved = stores.shares.saveRegistration(input, undefined, 1_000);
    expect(saved).toEqual({
      created: true,
      policy: "interactive",
      previousPolicy: undefined,
    });
    const share = stores.shares.get("share-reg");
    expect(share?.policy).toBe("interactive");
    expect(share?.createdAt).toBe(1_000);
    expect(share?.accessVersion).toBe(1);
    expect(share?.stopped).toBe(false);
  });

  it("обновление без заявленной политики сохраняет watch-only, stopped и createdAt", () => {
    stores.shares.saveRegistration(input, "watch-only", 1_000);
    expect(stores.shares.stop("share-reg", "owner-a")).toBe(true);
    const saved = stores.shares.saveRegistration(
      { ...input, sessionTitle: "Renamed" },
      undefined,
      2_000,
    );
    expect(saved).toEqual({
      created: false,
      policy: "watch-only",
      previousPolicy: "watch-only",
    });
    const share = stores.shares.get("share-reg");
    expect(share?.sessionTitle).toBe("Renamed");
    expect(share?.createdAt).toBe(1_000);
    expect(share?.stopped).toBe(true);
    expect(share?.accessVersion).toBe(3);
  });

  it("явно заявленная политика применяется и отдаётся как previousPolicy", () => {
    stores.shares.saveRegistration(input, "watch-only", 1_000);
    const saved = stores.shares.saveRegistration(input, "interactive", 2_000);
    expect(saved).toEqual({
      created: false,
      policy: "interactive",
      previousPolicy: "watch-only",
    });
    expect(stores.shares.get("share-reg")?.policy).toBe("interactive");
  });

  it("чужой shareId — ошибка, строка не тронута", () => {
    stores.shares.saveRegistration(input, "watch-only", 1_000);
    expect(() =>
      stores.shares.saveRegistration(
        { ...input, ownerId: "owner-b" },
        "interactive",
        2_000,
      ),
    ).toThrow(/another owner/u);
    const share = stores.shares.get("share-reg");
    expect(share?.ownerId).toBe("owner-a");
    expect(share?.policy).toBe("watch-only");
    expect(share?.accessVersion).toBe(1);
  });

  it("пустой ownerDisplayName не стирает сохранённое имя", () => {
    stores.shares.saveRegistration(input, undefined, 1_000);
    stores.shares.saveRegistration(
      { ...input, ownerDisplayName: "", dshVersion: undefined },
      undefined,
      2_000,
    );
    const share = stores.shares.get("share-reg");
    expect(share?.ownerDisplayName).toBe("Owner A");
    expect(share?.dshVersion).toBe("0.3.0-rc.5");
  });
});

/** Создать пользователя для тестов мягкого удаления. */
function createTestUser(userId: string, roles: readonly UserRole[]): void {
  stores.users.create({
    userId,
    subjectId: userId,
    displayName: userId,
    passwordHash: undefined,
    roles,
    now: 1,
  });
}

/** Сохранить viewer-сессию пользователя и вернуть её хеш. */
function saveTestSession(userId: string, token: string): string {
  const hash = hashToken(token);
  stores.sessions.save({
    sessionHash: hash,
    userId,
    scope: "viewer",
    csrfToken: "csrf",
    expiresAt: 10_000,
  });
  return hash;
}

const SCHEMA_V4_SQL = readFileSync(
  join(import.meta.dirname, "fixtures", "schema-v4.sql"),
  "utf8",
);

/**
 * Создать файл БД версии 4 — такую, какой её оставляет релей до апгрейда на v5.
 * @param path - путь к файлу базы.
 * @returns открытое соединение; вызывающий наполняет базу и закрывает его.
 */
function createV4Database(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  db.exec(SCHEMA_V4_SQL);
  db.exec("PRAGMA user_version = 4");
  return db;
}

describe("миграция v4 → v5", () => {
  const insertUserV4 = (
    db: DatabaseSync,
    userId: string,
    subjectId: string,
  ): void => {
    db.prepare(
      `INSERT INTO users (user_id, subject_id, display_name, password_hash, provider_id, tenant_id, disabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(userId, subjectId, userId, null, "local", "default", 0, 1, 1);
  };

  const insertSessionV4 = (
    db: DatabaseSync,
    sessionHash: string,
    userId: string,
    scope: string,
  ): void => {
    db.prepare(
      "INSERT INTO web_sessions (session_hash, user_id, scope, csrf_token, expires_at) VALUES (?, ?, ?, ?, ?)",
    ).run(sessionHash, userId, scope, "csrf", 10_000);
  };

  it("добавляет deleted_at, уникальный subject_id, user_invites и scope admin", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-mig-v5-"));
    const path = join(dir, "test.db");
    try {
      const v4 = createV4Database(path);
      insertUserV4(v4, "alice", "alice-sub");
      v4.prepare("INSERT INTO user_roles (user_id, role) VALUES (?, ?)").run(
        "alice",
        "owner",
      );
      insertSessionV4(v4, "hash-owner", "alice", "owner");
      insertSessionV4(v4, "hash-viewer", "alice", "viewer");
      v4.close();

      const upgraded = openStores(path);
      try {
        const version = upgraded.db.prepare("PRAGMA user_version").get() as {
          user_version: number;
        };
        expect(version.user_version).toBe(5);

        const columns = upgraded.db
          .prepare("PRAGMA table_info(users)")
          .all() as { name: string }[];
        expect(columns.map((column) => column.name)).toContain("deleted_at");

        const indexes = upgraded.db
          .prepare("PRAGMA index_list(users)")
          .all() as { name: string; unique: number }[];
        const subjectIndex = indexes.find(
          (index) => index.name === "idx_users_subject",
        );
        expect(subjectIndex?.unique).toBe(1);

        const tables = upgraded.db
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as { name: string }[];
        expect(tables.map((table) => table.name)).toContain("user_invites");
        // Пересборка web_sessions не оставила промежуточной таблицы.
        expect(tables.map((table) => table.name)).not.toContain(
          "web_sessions_v5",
        );

        // Существующие данные и живые сессии на месте.
        expect(upgraded.users.get("alice")?.roles).toEqual(["owner"]);
        expect(upgraded.users.find("alice")?.deletedAt).toBeUndefined();
        expect(upgraded.sessions.get("hash-owner", 5_000)?.scope).toBe("owner");
        expect(upgraded.sessions.get("hash-viewer", 5_000)?.scope).toBe(
          "viewer",
        );

        // Новая область admin проходит CHECK.
        upgraded.sessions.save({
          sessionHash: "hash-admin",
          userId: "alice",
          scope: "admin",
          csrfToken: "csrf",
          expiresAt: 10_000,
        });
        expect(upgraded.sessions.get("hash-admin", 5_000)?.scope).toBe("admin");

        // Приглашения пишутся в новую таблицу: самостоятельные заготовки без
        // привязки к строке users.
        const inviteColumns = upgraded.db
          .prepare("PRAGMA table_info(user_invites)")
          .all() as { name: string }[];
        const inviteColumnNames = inviteColumns.map((column) => column.name);
        expect(inviteColumnNames).toContain("used_by");
        expect(inviteColumnNames).not.toContain("user_id");
      } finally {
        upgraded.db.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("миграция v4 → v5: откат при дубликате subject_id", () => {
  it("перечисляет id в ошибке и оставляет базу на версии 4", () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-mig-v5-dup-"));
    const path = join(dir, "test.db");
    try {
      const v4 = createV4Database(path);
      const insert = v4.prepare(
        `INSERT INTO users (user_id, subject_id, display_name, password_hash, provider_id, tenant_id, disabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      insert.run("alice", "shared-sub", "Alice", null, "local", "default", 0, 1, 1);
      insert.run("bob", "shared-sub", "Bob", null, "local", "default", 0, 1, 1);
      v4.prepare(
        "INSERT INTO web_sessions (session_hash, user_id, scope, csrf_token, expires_at) VALUES (?, ?, ?, ?, ?)",
      ).run("hash-owner", "alice", "owner", "csrf", 10_000);
      v4.close();

      expect(() => openStores(path)).toThrow(
        /duplicate subject_id "shared-sub" in users: alice, bob/u,
      );

      // Транзакция миграции откатилась целиком: ни колонки, ни индекса, ни новых
      // таблиц, ни потерянных сессий.
      const check = new DatabaseSync(path);
      try {
        const version = check.prepare("PRAGMA user_version").get() as {
          user_version: number;
        };
        expect(version.user_version).toBe(4);
        const columns = check.prepare("PRAGMA table_info(users)").all() as {
          name: string;
        }[];
        expect(columns.map((column) => column.name)).not.toContain("deleted_at");
        const tables = check
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
          .all() as { name: string }[];
        expect(tables.map((table) => table.name)).not.toContain("user_invites");
        expect(tables.map((table) => table.name)).not.toContain(
          "web_sessions_v5",
        );
        const session = check
          .prepare("SELECT scope FROM web_sessions WHERE session_hash = ?")
          .get("hash-owner") as { scope: string } | undefined;
        expect(session?.scope).toBe("owner");
      } finally {
        check.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("UserStore: мягкое удаление", () => {
  it("softDelete скрывает пользователя, сохраняет роли и гасит сессии", () => {
    createTestUser("u1", ["owner"]);
    const hash = saveTestSession("u1", "token-soft");
    expect(stores.users.softDelete("u1", 100)).toBe(true);

    // Активные списки и пути аутентификации его больше не видят.
    expect(stores.users.get("u1")).toBeUndefined();
    expect(stores.users.list().map((user) => user.userId)).toEqual([]);
    expect(stores.users.listDeleted().map((user) => user.userId)).toEqual([
      "u1",
    ]);
    expect(stores.users.hasRole("u1", "owner")).toBe(false);
    expect(stores.users.capabilitiesOf("u1")).toEqual({
      canAuthorizeHost: false,
      canView: false,
      canInteract: false,
      canAdmin: false,
      banned: false,
    });
    expect(stores.sessions.get(hash, 5_000)).toBeUndefined();

    // Строка и роли на месте, deleted_at проставлен.
    const deleted = stores.users.find("u1");
    expect(deleted?.deletedAt).toBe(100);
    expect(deleted?.updatedAt).toBe(100);
    expect(deleted?.roles).toEqual(["owner"]);

    // Повторное удаление — false, мутации удалённого — false.
    expect(stores.users.softDelete("u1", 200)).toBe(false);
    expect(stores.users.updateProfile("u1", { displayName: "X" }, 200)).toBe(
      false,
    );
    expect(stores.users.setPasswordHash("u1", "scrypt$a$b", 200)).toBe(false);
    expect(stores.users.setRoles("u1", ["viewer"], 200)).toBe(false);
  });

  it("restore возвращает роли и пароль, но не сессии", () => {
    stores.users.create({
      userId: "u1",
      subjectId: "u1",
      displayName: "U1",
      passwordHash: "scrypt$c2FsdA$aGFzaA",
      roles: ["owner"],
      now: 1,
    });
    const hash = saveTestSession("u1", "token-restore");
    expect(stores.users.softDelete("u1", 100)).toBe(true);
    expect(stores.users.restore("u1", 200)).toBe(true);

    const restored = stores.users.get("u1");
    expect(restored?.deletedAt).toBeUndefined();
    expect(restored?.roles).toEqual(["owner"]);
    expect(restored?.passwordHash).toBe("scrypt$c2FsdA$aGFzaA");
    expect(stores.users.list().map((user) => user.userId)).toEqual(["u1"]);
    expect(stores.users.listDeleted()).toEqual([]);
    expect(stores.sessions.get(hash, 5_000)).toBeUndefined();

    // Идемпотентно: активный и несуществующий — false.
    expect(stores.users.restore("u1", 300)).toBe(false);
    expect(stores.users.restore("nobody", 300)).toBe(false);
  });

  it("subject_id удалённого остаётся занятым", () => {
    createTestUser("alice", ["viewer"]);
    expect(stores.users.softDelete("alice", 100)).toBe(true);
    // Уникальный индекс сквозной: иначе ACL-ключ relay:default:alice «ожил» бы
    // на другом человеке.
    expect(() =>
      stores.users.create({
        userId: "bob",
        subjectId: "alice",
        displayName: "Bob",
        passwordHash: undefined,
        roles: ["viewer"],
        now: 200,
      }),
    ).toThrow(/UNIQUE/u);
    expect(stores.users.findBySubjectId("alice")?.userId).toBe("alice");
  });
});

describe("UserStore: guard и purge после мягкого удаления", () => {
  it("countActiveWithCapability не считает удалённых", () => {
    createTestUser("o1", ["owner"]);
    createTestUser("o2", ["owner"]);
    expect(stores.users.countActiveWithCapability("canAuthorizeHost")).toBe(2);
    expect(stores.users.softDelete("o2", 100)).toBe(true);
    // «Последний owner» считается по активным: удалённый носителем не является.
    expect(stores.users.countActiveWithCapability("canAuthorizeHost")).toBe(1);
    // Отчётный счётчик по роли видит и удалённых.
    expect(stores.users.countWithRole("owner")).toBe(2);
  });

  it("purge удаляет строку и роли каскадом, приглашения не трогает", () => {
    createTestUser("u1", ["owner"]);
    stores.invites.create({
      inviteId: "inv-1",
      tokenHash: hashToken("token-purge"),
      createdBy: "admin",
      createdAt: 1,
      expiresAt: 2,
    });
    expect(stores.users.purge("u1")).toBe(true);
    expect(stores.users.find("u1")).toBeUndefined();
    expect(stores.users.countWithRole("owner")).toBe(0);
    // Приглашение — самостоятельная запись без FK на users: purge его не уносит.
    expect(stores.invites.getById("inv-1")).toBeDefined();
    expect(stores.users.purge("u1")).toBe(false);
  });
});

/** Базовое приглашение для тестов InviteStore. */
const INVITE_BASE = {
  inviteId: "inv-1",
  tokenHash: hashToken("token-1"),
  createdBy: "admin",
  createdAt: 1_000,
  expiresAt: 5_000,
};

describe("InviteStore: чтение и отзыв", () => {
  it("create/getByTokenHash/getById отдают запись без токена", () => {
    stores.invites.create(INVITE_BASE);
    const byHash = stores.invites.getByTokenHash(hashToken("token-1"));
    expect(byHash).toEqual({
      inviteId: "inv-1",
      createdBy: "admin",
      createdAt: 1_000,
      expiresAt: 5_000,
      usedAt: undefined,
      usedBy: undefined,
      revokedAt: undefined,
    });
    expect(stores.invites.getById("inv-1")).toEqual(byHash);
    expect(stores.invites.getByTokenHash(hashToken("other"))).toBeUndefined();
    expect(stores.invites.getById("nope")).toBeUndefined();
  });

  it("приглашение не требует аккаунта: оно самостоятельная заготовка", () => {
    expect(stores.users.list()).toEqual([]);
    stores.invites.create(INVITE_BASE);
    expect(stores.invites.getById("inv-1")?.usedBy).toBeUndefined();
    expect(stores.invites.list().map((invite) => invite.inviteId)).toEqual([
      "inv-1",
    ]);
  });

  it("list отдаёт все приглашения, новые сверху", () => {
    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-1",
      tokenHash: hashToken("t1"),
      createdAt: 1_000,
    });
    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-3",
      tokenHash: hashToken("t3"),
      createdAt: 2_000,
    });
    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-2",
      tokenHash: hashToken("t2"),
      createdAt: 3_000,
    });
    // Тот же `created_at` — порядок решает более поздняя вставка.
    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-4",
      tokenHash: hashToken("t4"),
      createdAt: 3_000,
    });
    expect(stores.invites.list().map((invite) => invite.inviteId)).toEqual([
      "inv-4",
      "inv-2",
      "inv-3",
      "inv-1",
    ]);
  });

  it("revoke отзывает только pending и идемпотентен", () => {
    for (const id of ["inv-1", "inv-2", "inv-expired", "inv-used"]) {
      stores.invites.create({
        ...INVITE_BASE,
        inviteId: id,
        tokenHash: hashToken(`t-${id}`),
        expiresAt: id === "inv-expired" ? 1_500 : 5_000,
      });
    }
    expect(
      stores.invites.consume(hashToken("t-inv-used"), 2_000, () => "alice"),
    ).toBe("alice");

    // Использованное и истёкшее не отзываются: их статус — факт, а не решение.
    expect(stores.invites.revoke("inv-used", 3_000)).toBe(false);
    expect(stores.invites.revoke("inv-expired", 3_000)).toBe(false);
    expect(stores.invites.getById("inv-expired")?.revokedAt).toBeUndefined();

    expect(stores.invites.revoke("inv-2", 3_000)).toBe(true);
    expect(stores.invites.getById("inv-2")?.revokedAt).toBe(3_000);
    // Повторный отзыв — `false`, время первого отзыва не перетирается.
    expect(stores.invites.revoke("inv-2", 4_000)).toBe(false);
    expect(stores.invites.getById("inv-2")?.revokedAt).toBe(3_000);
    // Неизвестный id — тоже `false` (решение «invite-not-found» принимает сервис).
    expect(stores.invites.revoke("nope", 4_000)).toBe(false);
    expect(stores.invites.getById("inv-1")?.revokedAt).toBeUndefined();
  });

  it("prune удаляет только терминальные приглашения старше ретеншена", () => {
    const now = INVITE_RETENTION_MS * 2;
    stores.invites.create({
      inviteId: "inv-used",
      tokenHash: hashToken("t-used"),
      createdBy: "admin",
      createdAt: 0,
      expiresAt: 2_000,
    });
    expect(stores.invites.consume(hashToken("t-used"), 1_000, () => "alice")).toBe(
      "alice",
    );
    stores.invites.create({
      inviteId: "inv-expired",
      tokenHash: hashToken("t-expired"),
      createdBy: "admin",
      createdAt: 0,
      expiresAt: 500,
    });
    // Истёк только что — история ещё нужна панели.
    stores.invites.create({
      inviteId: "inv-just-expired",
      tokenHash: hashToken("t-just-expired"),
      createdBy: "admin",
      createdAt: now - 10,
      expiresAt: now - 5,
    });
    stores.invites.create({
      inviteId: "inv-revoked",
      tokenHash: hashToken("t-revoked"),
      createdBy: "admin",
      createdAt: now - 20,
      expiresAt: now + 1_000,
    });
    expect(stores.invites.revoke("inv-revoked", now - 10)).toBe(true);
    stores.invites.create({
      inviteId: "inv-pending",
      tokenHash: hashToken("t-pending"),
      createdBy: "admin",
      createdAt: now,
      expiresAt: now + 1_000,
    });

    expect(stores.invites.prune(now)).toBe(2);
    expect(stores.invites.list().map((invite) => invite.inviteId).sort()).toEqual([
      "inv-just-expired",
      "inv-pending",
      "inv-revoked",
    ]);
    // Повторная чистка ничего не находит.
    expect(stores.invites.prune(now)).toBe(0);
  });
});

describe("InviteStore: consume", () => {
  it("активирует приглашение один раз и проставляет used_at и used_by", () => {
    stores.invites.create(INVITE_BASE);
    let activations = 0;
    const onValid = (): string => {
      activations += 1;
      return "alice";
    };
    expect(stores.invites.consume(hashToken("token-1"), 2_000, onValid)).toBe(
      "alice",
    );
    expect(activations).toBe(1);
    const used = stores.invites.getById("inv-1");
    expect(used?.usedAt).toBe(2_000);
    expect(used?.usedBy).toBe("alice");
    // Повторный ввод той же ссылки не срабатывает.
    expect(
      stores.invites.consume(hashToken("token-1"), 2_100, onValid),
    ).toBeUndefined();
    expect(activations).toBe(1);
  });

  it("отказывает для истёкшего, отозванного и неизвестного токена", () => {
    let activations = 0;
    const onValid = (): string => {
      activations += 1;
      return "alice";
    };
    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-expired",
      tokenHash: hashToken("t-expired"),
      expiresAt: 1_500,
    });
    expect(
      stores.invites.consume(hashToken("t-expired"), 2_000, onValid),
    ).toBeUndefined();
    expect(stores.invites.getById("inv-expired")?.usedAt).toBeUndefined();

    stores.invites.create({
      ...INVITE_BASE,
      inviteId: "inv-revoked",
      tokenHash: hashToken("t-revoked"),
    });
    expect(stores.invites.revoke("inv-revoked", 1_800)).toBe(true);
    expect(
      stores.invites.consume(hashToken("t-revoked"), 2_000, onValid),
    ).toBeUndefined();
    expect(
      stores.invites.consume(hashToken("no-such"), 2_000, onValid),
    ).toBeUndefined();
    expect(activations).toBe(0);
  });

  it("откатывает транзакцию вместе с аккаунтом, если onValid бросил", () => {
    stores.invites.create(INVITE_BASE);
    const result = stores.invites.consume(hashToken("token-1"), 2_000, () => {
      stores.users.create({
        userId: "alice",
        subjectId: "alice",
        displayName: "Alice",
        passwordHash: "scrypt$a$b",
        roles: ["viewer"],
        now: 2_000,
      });
      throw new Error("boom");
    });
    expect(result).toBeUndefined();
    expect(stores.invites.getById("inv-1")?.usedAt).toBeUndefined();
    expect(stores.invites.getById("inv-1")?.usedBy).toBeUndefined();
    // Созданная внутри onValid строка откатилась вместе с приглашением.
    expect(stores.users.find("alice")).toBeUndefined();
    // Транзакция не осталась открытой: приглашение активируется следующей попыткой.
    expect(
      stores.invites.consume(hashToken("token-1"), 2_100, () => "alice"),
    ).toBe("alice");
    expect(stores.invites.getById("inv-1")?.usedAt).toBe(2_100);
  });

  it("позволяет создать аккаунт через UserStore в своей транзакции", () => {
    stores.invites.create(INVITE_BASE);
    const consumed = stores.invites.consume(hashToken("token-1"), 2_000, () => {
      stores.users.create({
        userId: "alice",
        subjectId: "alice",
        displayName: "Alice",
        passwordHash: "scrypt$a$b",
        roles: ["owner", "viewer"],
        now: 2_000,
      });
      return "alice";
    });
    expect(consumed).toBe("alice");
    const user = stores.users.get("alice");
    expect(user?.passwordHash).toBe("scrypt$a$b");
    expect(user?.roles).toEqual(["owner", "viewer"]);
    expect(user?.updatedAt).toBe(2_000);
    expect(stores.invites.getById("inv-1")?.usedBy).toBe("alice");
  });
});
