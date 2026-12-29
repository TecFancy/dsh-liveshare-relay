/**
 * SQLite 存储层：schema、migration、以及各表的读写。
 *
 * 设计要点：
 * - 所有授权码、session、credential 只存哈希，不存明文。
 * - 授权码消费和 share claim 都在事务里，保证原子性。
 * - 外键开启，删除 owner 时级联清理它的分享。
 */

import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import {
  capabilitiesOf,
  NO_CAPABILITIES,
  isUserRole,
  type RoleCapabilities,
  type UserRole,
} from "../auth/roles.js";

/** 当前 schema 版本。每次改表结构都要 +1 并加一段 migration。 */
const SCHEMA_VERSION = 5;

/**
 * 策略分享：`interactive` (по умолчанию) или `watch-only`.
 *
 * Отдельно от DSH-`sessionMode` (`view`/`write`): `sessionMode` — флаг DSH, который
 * клиент показывает сам; `watch-only` — политика релея, которую он реально применяет.
 */
export type SharePolicy = "interactive" | "watch-only";

/** 一个 owner 的持久化记录。 */
export interface OwnerRecord {
  readonly ownerId: string;
  readonly subjectId: string;
  readonly displayName: string;
  readonly providerId: string;
  readonly tenantId: string;
}

/** 一个 owner credential 的持久化记录（只存哈希）。 */
export interface OwnerCredentialRecord {
  readonly credentialHash: string;
  readonly ownerId: string;
  readonly expiresAt: number;
  readonly revoked: boolean;
}

/** 一个分享的持久化记录。 */
export interface ShareRecord {
  readonly shareId: string;
  readonly ownerId: string;
  readonly sessionId: string;
  readonly sessionTitle: string;
  readonly accessMode: "open" | "selected";
  readonly sessionMode: "view" | "write";
  /** Политика релея: `interactive` пропускает все ops, `watch-only` — только чтение. */
  readonly policy: SharePolicy;
  readonly allowsFork: boolean;
  readonly allowedSubjectIds: readonly string[];
  readonly expiresAt: number | undefined;
  readonly stopped: boolean;
  readonly createdAt: number;
  /** ACL 版本，每次变更 +1，用于 owner 侧判断快照是否过期。 */
  readonly accessVersion: number;
  /** owner 注册时声明的展示名；持久化下来，owner 离线时页面仍能显示分享者名字。 */
  readonly ownerDisplayName?: string | undefined;
  /** owner 注册时声明的 DSH 版本；持久化原因同上，离线时仍可显示。 */
  readonly dshVersion?: string | undefined;
}

/** Область действия веб-сессии: `owner`, `viewer` или `admin` (веб-панель). */
export type WebSessionScope = "owner" | "viewer" | "admin";

/** Белый список значений `web_sessions.scope`, которые вообще читаются. */
const SESSION_SCOPES: readonly WebSessionScope[] = ["owner", "viewer", "admin"];

/**
 * Разобрать `scope` строки `web_sessions`.
 *
 * Неизвестное значение → `undefined` (fail-closed): «схлопнуть» его в `viewer`
 * нельзя, иначе испорченная строка превратилась бы в валидную viewer-сессию.
 */
function parseSessionScope(value: unknown): WebSessionScope | undefined {
  for (const scope of SESSION_SCOPES) {
    if (scope === value) return scope;
  }
  return undefined;
}

/** 一个 Web session 的持久化记录（只存哈希）。 */
export interface SessionRecord {
  readonly sessionHash: string;
  readonly userId: string;
  readonly scope: WebSessionScope;
  readonly csrfToken: string;
  readonly expiresAt: number;
}

/** 一个 owner 授权码的持久化记录（只存哈希）。 */
export interface AuthCodeRecord {
  readonly codeHash: string;
  readonly ownerId: string;
  readonly challenge: string;
  readonly instanceKey: string;
  readonly expiresAt: number;
  readonly usedAt: number | undefined;
}

/** 把明文 token 哈希成存储用的键。 */
export function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

/**
 * 打开数据库并执行 migration。
 * @param path - 数据库文件路径，`':memory:'` 用于测试。
 * @returns 已就绪的数据库句柄。
 */
export function openDatabase(path: string): DatabaseSync {
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL");
  db.exec("PRAGMA foreign_keys = ON");
  db.exec("PRAGMA busy_timeout = 5000");
  migrate(db);
  return db;
}

function migrate(db: DatabaseSync): void {
  const row = db.prepare("PRAGMA user_version").get() as
    | { user_version: number }
    | undefined;
  const current = row?.user_version ?? 0;
  if (current >= SCHEMA_VERSION) return;

  // migration 必须原子：中途失败要整体回滚，否则重启会撞上「表已存在」。
  // SQLite 的 DDL 在事务里是可回滚的，所以用 BEGIN IMMEDIATE 包住。
  db.exec("BEGIN IMMEDIATE");
  try {
    applyMigrations(db, current);
    db.exec(`PRAGMA user_version = ${String(SCHEMA_VERSION)}`);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

function applyMigrations(db: DatabaseSync, current: number): void {
  if (current < 1) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS owners (
        owner_id    TEXT PRIMARY KEY,
        subject_id  TEXT NOT NULL,
        display_name TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        tenant_id   TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS owner_credentials (
        credential_hash TEXT PRIMARY KEY,
        owner_id        TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
        expires_at      INTEGER NOT NULL,
        revoked         INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_owner_credentials_owner ON owner_credentials(owner_id);

      CREATE TABLE IF NOT EXISTS owner_auth_codes (
        code_hash    TEXT PRIMARY KEY,
        owner_id     TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
        challenge    TEXT NOT NULL,
        instance_key TEXT NOT NULL,
        expires_at   INTEGER NOT NULL,
        used_at      INTEGER
      );

      CREATE TABLE IF NOT EXISTS web_sessions (
        session_hash TEXT PRIMARY KEY,
        user_id      TEXT NOT NULL,
        scope        TEXT NOT NULL CHECK (scope IN ('owner', 'viewer')),
        csrf_token   TEXT NOT NULL,
        expires_at   INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id);

      CREATE TABLE IF NOT EXISTS shares (
        share_id            TEXT PRIMARY KEY,
        owner_id            TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
        session_id          TEXT NOT NULL,
        session_title       TEXT NOT NULL,
        access_mode         TEXT NOT NULL CHECK (access_mode IN ('open', 'selected')),
        session_mode        TEXT NOT NULL CHECK (session_mode IN ('view', 'write')),
        allows_fork         INTEGER NOT NULL DEFAULT 0,
        allowed_subject_ids TEXT NOT NULL DEFAULT '[]',
        expires_at          INTEGER,
        stopped             INTEGER NOT NULL DEFAULT 0,
        created_at          INTEGER NOT NULL,
        access_version      INTEGER NOT NULL DEFAULT 1
      );
      CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_id);

      CREATE TABLE IF NOT EXISTS audit_events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        at         INTEGER NOT NULL,
        event      TEXT NOT NULL,
        owner_id   TEXT,
        share_id   TEXT,
        actor_key  TEXT,
        outcome    TEXT NOT NULL,
        detail     TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_audit_owner ON audit_events(owner_id, at);
      CREATE INDEX IF NOT EXISTS idx_audit_share ON audit_events(share_id, at);
    `);
  }
  if (current < 2) {
    // v2：把分享者的展示事实固化到分享记录里。owner 掉线后 context 仍要能报出
    // 分享者名字和 DSH 版本，不能只依赖注册时的内存连接。
    db.exec(`
      ALTER TABLE shares ADD COLUMN owner_display_name TEXT NOT NULL DEFAULT '';
      ALTER TABLE shares ADD COLUMN dsh_version TEXT;
    `);
  }
  if (current < 3) {
    // v3：пользователи и роли переезжают в SQLite. users.yaml становится источником
    // импорта/экспорта, а не рабочим хранилищем. password_hash допускает NULL:
    // у внешних провайдеров (OIDC/WebAuthn) локального пароля может не быть.
    db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        user_id       TEXT PRIMARY KEY,
        subject_id    TEXT NOT NULL,
        display_name  TEXT NOT NULL,
        password_hash TEXT,
        provider_id   TEXT NOT NULL DEFAULT 'local',
        tenant_id     TEXT NOT NULL DEFAULT 'default',
        disabled      INTEGER NOT NULL DEFAULT 0,
        created_at    INTEGER NOT NULL,
        updated_at    INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_roles (
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        role    TEXT NOT NULL CHECK (role IN ('owner','viewer','watch-only','banned','admin')),
        PRIMARY KEY (user_id, role)
      );
      CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role);
    `);
  }
  if (current < 4) {
    // v4：политика шара interactive/watch-only. Существующие шары получают
    // `interactive` — обратная совместимость: раньше owner политику не передавал.
    db.exec(`
      ALTER TABLE shares ADD COLUMN policy TEXT NOT NULL DEFAULT 'interactive'
        CHECK (policy IN ('interactive', 'watch-only'));
    `);
  }
  if (current < 5) {
    migrateToV5(db);
  }
}

/**
 * Проверить, что `subject_id` в `users` уникальны, перед созданием индекса.
 *
 * Автоматически переименовывать `subject_id` нельзя: это ключ ACL
 * `relay:default:<subjectId>`, и молчаливая смена лишила бы пользователя доступа
 * к его шарам. Поэтому миграция останавливается с понятной ошибкой.
 * @param db - открытая база внутри транзакции миграции.
 * @throws {Error} если найдены дубликаты `subject_id`.
 */
function assertUniqueSubjectIds(db: DatabaseSync): void {
  const rows = db
    .prepare(
      `SELECT subject_id, user_id
         FROM users
        WHERE subject_id IN (
          SELECT subject_id FROM users GROUP BY subject_id HAVING COUNT(*) > 1
        )
        ORDER BY subject_id, user_id`,
    )
    .all() as { subject_id: string; user_id: string }[];
  const duplicate = rows[0];
  if (duplicate === undefined) return;
  // Список id сортируется запросом, поэтому текст ошибки детерминирован.
  const ids = rows
    .filter((row) => row.subject_id === duplicate.subject_id)
    .map((row) => row.user_id);
  throw new Error(
    `migration 5 failed: duplicate subject_id ${JSON.stringify(duplicate.subject_id)} in users: ${ids.join(", ")}; merge or rename one of them`,
  );
}

/**
 * v5: мягкое удаление пользователей, сквозная уникальность `subject_id`
 * (включая удалённых), область сессии `admin` и приглашения.
 *
 * `web_sessions` пересобирается целиком: SQLite не умеет менять `CHECK`, а
 * ослабить его до `('owner', 'viewer', 'admin')` нужно без потери живых сессий —
 * строки переносятся `INSERT ... SELECT`, поэтому после апгрейда никто не слетает.
 * `user_invites` — самостоятельные записи-«заготовки» аккаунтов: внешних ключей
 * на `users` нет, `used_by` лишь текстовая ссылка на созданный аккаунт для
 * аудита, поэтому `purge` пользователя приглашения не каскадирует.
 * @param db - открытая база внутри транзакции миграции.
 */
function migrateToV5(db: DatabaseSync): void {
  assertUniqueSubjectIds(db);
  db.exec(`
    ALTER TABLE users ADD COLUMN deleted_at INTEGER;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_subject ON users(subject_id);

    CREATE TABLE web_sessions_v5 (
      session_hash TEXT PRIMARY KEY,
      user_id      TEXT NOT NULL,
      scope        TEXT NOT NULL CHECK (scope IN ('owner', 'viewer', 'admin')),
      csrf_token   TEXT NOT NULL,
      expires_at   INTEGER NOT NULL
    );
    INSERT INTO web_sessions_v5 (session_hash, user_id, scope, csrf_token, expires_at)
      SELECT session_hash, user_id, scope, csrf_token, expires_at FROM web_sessions;
    DROP TABLE web_sessions;
    ALTER TABLE web_sessions_v5 RENAME TO web_sessions;
    CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id);

    CREATE TABLE IF NOT EXISTS user_invites (
      invite_id  TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      created_by TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      used_at    INTEGER,
      used_by    TEXT,
      revoked_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_user_invites_created ON user_invites(created_at);
  `);
}

/** 空字符串按「没有该值」存 NULL，避免用空串覆盖已持久化的展示事实。 */
function emptyToNull(value: string | undefined): string | null {
  return value === undefined || value === "" ? null : value;
}

/** 把数据库行转成 `ShareRecord`。 */
function toShareRecord(row: Record<string, unknown>): ShareRecord {
  return {
    shareId: String(row["share_id"]),
    ownerId: String(row["owner_id"]),
    sessionId: String(row["session_id"]),
    sessionTitle: String(row["session_title"]),
    accessMode: row["access_mode"] === "selected" ? "selected" : "open",
    sessionMode: row["session_mode"] === "write" ? "write" : "view",
    policy: row["policy"] === "watch-only" ? "watch-only" : "interactive",
    allowsFork: Number(row["allows_fork"]) === 1,
    allowedSubjectIds: JSON.parse(
      String(row["allowed_subject_ids"]),
    ) as string[],
    expiresAt:
      row["expires_at"] === null ? undefined : Number(row["expires_at"]),
    stopped: Number(row["stopped"]) === 1,
    createdAt: Number(row["created_at"]),
    accessVersion: Number(row["access_version"]),
    ownerDisplayName:
      typeof row["owner_display_name"] === "string" &&
      row["owner_display_name"] !== ""
        ? row["owner_display_name"]
        : undefined,
    dshVersion:
      typeof row["dsh_version"] === "string" && row["dsh_version"] !== ""
        ? row["dsh_version"]
        : undefined,
  };
}

/**
 * Поля шара, которые приносит регистрация owner.
 *
 * Намеренно без `policy`, `stopped` и `createdAt`: ими владеет релей, и
 * регистрация не должна их перетирать (см. {@link ShareStore.saveRegistration}).
 */
export interface ShareRegistrationInput {
  readonly shareId: string;
  readonly ownerId: string;
  readonly sessionId: string;
  readonly sessionTitle: string;
  readonly accessMode: "open" | "selected";
  readonly sessionMode: "view" | "write";
  readonly allowsFork: boolean;
  readonly allowedSubjectIds: readonly string[];
  readonly expiresAt: number | undefined;
  readonly ownerDisplayName: string;
  readonly dshVersion: string | undefined;
}

/** Итог записи шара по регистрации. */
export interface ShareRegistrationResult {
  /** Создан ли шар заново (`false` — обновлён существующий). */
  readonly created: boolean;
  /** Политика после записи. */
  readonly policy: SharePolicy;
  /** Политика до записи; `undefined` для нового шара. */
  readonly previousPolicy: SharePolicy | undefined;
}

/** 分享表的读写。 */
export class ShareStore {
  constructor(private readonly db: DatabaseSync) {}

  /**
   * 创建一个分享并绑定到 owner。
   *
   * 如果 shareId 已存在且属于另一个 owner，抛错而不是覆盖——这是防「抢占他人分享」的关键。
   * @param record - 分享记录。
   * @throws {Error} shareId 已被其他 owner 占用时。
   */
  create(record: ShareRecord): void {
    const existing = this.get(record.shareId);
    if (existing !== undefined) {
      if (existing.ownerId !== record.ownerId) {
        throw new Error(
          `share ${record.shareId} already belongs to another owner`,
        );
      }
      // 同一 owner 重复创建视为更新（owner 重连场景）。
      this.update(record);
      return;
    }
    this.db
      .prepare(
        `INSERT INTO shares (share_id, owner_id, session_id, session_title, access_mode, session_mode, policy,
           allows_fork, allowed_subject_ids, expires_at, stopped, created_at, access_version,
           owner_display_name, dsh_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.shareId,
        record.ownerId,
        record.sessionId,
        record.sessionTitle,
        record.accessMode,
        record.sessionMode,
        record.policy,
        record.allowsFork ? 1 : 0,
        JSON.stringify(record.allowedSubjectIds),
        record.expiresAt ?? null,
        record.stopped ? 1 : 0,
        record.createdAt,
        record.accessVersion,
        emptyToNull(record.ownerDisplayName) ?? "",
        emptyToNull(record.dshVersion),
      );
  }

  /** 更新一个已存在的分享，ACL 版本 +1。 */
  update(record: ShareRecord): void {
    this.db
      .prepare(
        `UPDATE shares SET session_id = ?, session_title = ?, access_mode = ?, session_mode = ?, policy = ?,
           allows_fork = ?, allowed_subject_ids = ?, expires_at = ?, stopped = ?,
           owner_display_name = COALESCE(?, owner_display_name), dsh_version = COALESCE(?, dsh_version),
           access_version = access_version + 1
         WHERE share_id = ? AND owner_id = ?`,
      )
      .run(
        record.sessionId,
        record.sessionTitle,
        record.accessMode,
        record.sessionMode,
        record.policy,
        record.allowsFork ? 1 : 0,
        JSON.stringify(record.allowedSubjectIds),
        record.expiresAt ?? null,
        record.stopped ? 1 : 0,
        emptyToNull(record.ownerDisplayName),
        emptyToNull(record.dshVersion),
        record.shareId,
        record.ownerId,
      );
  }

  /**
   * Записать шар по регистрации owner, не перетирая то, чем владеет релей.
   *
   * Политику нельзя читать и писать раздельно: `share set-policy` из CLI и админ-API
   * работают в другом процессе и успевают изменить строку между `get` и `update` —
   * тогда реконнект DSH молча возвращал бы старое значение. Здесь всё в одной
   * транзакции, а `declaredPolicy === undefined` значит «не менять»: DSH политику не
   * заявляет, так что `watch-only` переживает рестарт хоста. Поля `stopped` и
   * `created_at` принадлежат релею и при обновлении не трогаются.
   * @param input - поля регистрации (без policy/stopped/createdAt).
   * @param declaredPolicy - политика, заявленная хостом, или undefined.
   * @param now - текущее время (для нового шара).
   * @returns признак создания и политика до/после записи.
   * @throws {Error} если shareId уже принадлежит другому owner.
   */
  saveRegistration(
    input: ShareRegistrationInput,
    declaredPolicy: SharePolicy | undefined,
    now: number,
  ): ShareRegistrationResult {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT owner_id, policy FROM shares WHERE share_id = ?")
        .get(input.shareId) as
        | { owner_id: string; policy: string }
        | undefined;
      if (row === undefined) {
        const policy: SharePolicy = declaredPolicy ?? "interactive";
        this.db
          .prepare(
            `INSERT INTO shares (share_id, owner_id, session_id, session_title, access_mode, session_mode, policy,
               allows_fork, allowed_subject_ids, expires_at, stopped, created_at, access_version,
               owner_display_name, dsh_version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, ?)`,
          )
          .run(
            input.shareId,
            input.ownerId,
            input.sessionId,
            input.sessionTitle,
            input.accessMode,
            input.sessionMode,
            policy,
            input.allowsFork ? 1 : 0,
            JSON.stringify(input.allowedSubjectIds),
            input.expiresAt ?? null,
            now,
            input.ownerDisplayName,
            emptyToNull(input.dshVersion),
          );
        this.db.exec("COMMIT");
        return { created: true, policy, previousPolicy: undefined };
      }
      if (row.owner_id !== input.ownerId) {
        throw new Error(
          `share ${input.shareId} already belongs to another owner`,
        );
      }
      const previousPolicy: SharePolicy =
        row.policy === "watch-only" ? "watch-only" : "interactive";
      const policy: SharePolicy = declaredPolicy ?? previousPolicy;
      this.db
        .prepare(
          `UPDATE shares SET session_id = ?, session_title = ?, access_mode = ?, session_mode = ?,
             policy = ?, allows_fork = ?, allowed_subject_ids = ?, expires_at = ?,
             owner_display_name = COALESCE(NULLIF(?, ''), owner_display_name),
             dsh_version = COALESCE(?, dsh_version),
             access_version = access_version + 1
           WHERE share_id = ? AND owner_id = ?`,
        )
        .run(
          input.sessionId,
          input.sessionTitle,
          input.accessMode,
          input.sessionMode,
          policy,
          input.allowsFork ? 1 : 0,
          JSON.stringify(input.allowedSubjectIds),
          input.expiresAt ?? null,
          emptyToNull(input.ownerDisplayName),
          emptyToNull(input.dshVersion),
          input.shareId,
          input.ownerId,
        );
      this.db.exec("COMMIT");
      return { created: false, policy, previousPolicy };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /** 按 shareId 读取。 */
  get(shareId: string): ShareRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM shares WHERE share_id = ?")
      .get(shareId) as Record<string, unknown> | undefined;
    return row === undefined ? undefined : toShareRecord(row);
  }

  /** 列出某个 owner 的全部分享。 */
  listByOwner(ownerId: string): ShareRecord[] {
    const rows = this.db
      .prepare(
        "SELECT * FROM shares WHERE owner_id = ? ORDER BY created_at DESC",
      )
      .all(ownerId) as Record<string, unknown>[];
    return rows.map(toShareRecord);
  }

  /** 列出全部未停止的分享（启动恢复用）。 */
  listActive(): ShareRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM shares WHERE stopped = 0")
      .all() as Record<string, unknown>[];
    return rows.map(toShareRecord);
  }

  /**
   * 原子地认领一个分享：绑定 shareId → ownerId。
   *
   * 在一个事务里「读取 → 校验归属 → 绑定」，保证并发 claim 只有一个成功。
   * 这是防「两个 owner 抢同一分享」的关键。
   * @param shareId - 分享 id。
   * @param ownerId - 认领者。
   * @param now - 当前时间。
   * @returns 认领结果。
   */
  claim(
    shareId: string,
    ownerId: string,
    now: number,
  ): "claimed" | "already-owned" | "owned-by-another" {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT owner_id FROM shares WHERE share_id = ?")
        .get(shareId) as { owner_id: string } | undefined;
      if (row === undefined) {
        // 分享还不存在：这是 owner 首次 claim，创建一条占位记录。
        // 真正的注册信息（sessionId 等）由 WebSocket 注册时补全。
        this.db
          .prepare(
            `INSERT INTO shares (share_id, owner_id, session_id, session_title, access_mode, session_mode, policy,
               allows_fork, allowed_subject_ids, expires_at, stopped, created_at, access_version)
             VALUES (?, ?, '', '', 'open', 'view', 'interactive', 0, '[]', NULL, 0, ?, 1)`,
          )
          .run(shareId, ownerId, now);
        this.db.exec("COMMIT");
        return "claimed";
      }
      if (row.owner_id === ownerId) {
        this.db.exec("COMMIT");
        return "already-owned";
      }
      // 分享已属于另一个 owner——拒绝，不覆盖
      this.db.exec("ROLLBACK");
      return "owned-by-another";
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * 停止一个分享。
   * @param shareId - 分享 id。
   * @param ownerId - 要求匹配的 owner，防止越权停止。
   * @returns 是否真的停止了一个存在的分享。
   */
  stop(shareId: string, ownerId: string): boolean {
    const result = this.db
      .prepare(
        "UPDATE shares SET stopped = 1, access_version = access_version + 1 WHERE share_id = ? AND owner_id = ? AND stopped = 0",
      )
      .run(shareId, ownerId);
    return Number(result.changes) > 0;
  }

  /**
   * Сменить политику шара (админ-fallback, когда owner политику не передал).
   *
   * Не привязано к owner: это админская операция релея. Версию ACL увеличиваем,
   * чтобы owner при следующем чтении ACL увидел изменение.
   * @param shareId - id шара.
   * @param policy - новая политика.
   * @returns true, если шар существует и обновлён.
   */
  setPolicy(shareId: string, policy: SharePolicy): boolean {
    const result = this.db
      .prepare(
        "UPDATE shares SET policy = ?, access_version = access_version + 1 WHERE share_id = ?",
      )
      .run(policy, shareId);
    return Number(result.changes) > 0;
  }

  /**
   * Сменить политику шара от имени owner.
   *
   * Владение проверяется атомарно в самом `UPDATE` (`WHERE share_id = ? AND owner_id = ?`),
   * поэтому между «прочитали шар» и «записали политику» нельзя подменить владельца.
   * Версию ACL увеличиваем, чтобы owner при следующем чтении увидел изменение.
   * @param shareId - id шара.
   * @param ownerId - вызывающий владелец; должен совпадать с `shares.owner_id`.
   * @param policy - новая политика.
   * @returns true, если шар существует и принадлежит этому owner.
   */
  setPolicyByOwner(
    shareId: string,
    ownerId: string,
    policy: SharePolicy,
  ): boolean {
    const result = this.db
      .prepare(
        "UPDATE shares SET policy = ?, access_version = access_version + 1 WHERE share_id = ? AND owner_id = ?",
      )
      .run(policy, shareId, ownerId);
    return Number(result.changes) > 0;
  }

  /** 判断一个分享是否仍然可服务（未停止、未过期）。 */
  isServable(shareId: string, now: number): boolean {
    const share = this.get(shareId);
    if (share === undefined) return false;
    if (share.stopped) return false;
    if (share.expiresAt !== undefined && share.expiresAt <= now) return false;
    return true;
  }
}

/** owner 与 credential 的读写。 */
export class OwnerStore {
  constructor(private readonly db: DatabaseSync) {}

  /** 插入或更新一个 owner。 */
  upsert(record: OwnerRecord): void {
    this.db
      .prepare(
        `INSERT INTO owners (owner_id, subject_id, display_name, provider_id, tenant_id)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(owner_id) DO UPDATE SET
           subject_id = excluded.subject_id,
           display_name = excluded.display_name,
           provider_id = excluded.provider_id,
           tenant_id = excluded.tenant_id`,
      )
      .run(
        record.ownerId,
        record.subjectId,
        record.displayName,
        record.providerId,
        record.tenantId,
      );
  }

  /** 按 ownerId 读取。 */
  get(ownerId: string): OwnerRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM owners WHERE owner_id = ?")
      .get(ownerId) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    return {
      ownerId: String(row["owner_id"]),
      subjectId: String(row["subject_id"]),
      displayName: String(row["display_name"]),
      providerId: String(row["provider_id"]),
      tenantId: String(row["tenant_id"]),
    };
  }

  /** 保存一个 credential 的哈希。 */
  saveCredential(record: OwnerCredentialRecord): void {
    this.db
      .prepare(
        `INSERT INTO owner_credentials (credential_hash, owner_id, expires_at, revoked)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(credential_hash) DO UPDATE SET
           expires_at = excluded.expires_at,
           revoked = excluded.revoked`,
      )
      .run(
        record.credentialHash,
        record.ownerId,
        record.expiresAt,
        record.revoked ? 1 : 0,
      );
  }

  /**
   * 校验一个 credential 哈希是否有效。
   * @param credentialHash - 明文 credential 的哈希。
   * @param now - 当前时间。
   * @returns 有效的记录，或 undefined。
   */
  verifyCredential(
    credentialHash: string,
    now: number,
  ): OwnerCredentialRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM owner_credentials WHERE credential_hash = ?")
      .get(credentialHash) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    const record: OwnerCredentialRecord = {
      credentialHash: String(row["credential_hash"]),
      ownerId: String(row["owner_id"]),
      expiresAt: Number(row["expires_at"]),
      revoked: Number(row["revoked"]) === 1,
    };
    if (record.revoked) return undefined;
    if (record.expiresAt <= now) return undefined;
    return record;
  }

  /** 撤销一个 credential。 */
  revokeCredential(credentialHash: string): void {
    this.db
      .prepare(
        "UPDATE owner_credentials SET revoked = 1 WHERE credential_hash = ?",
      )
      .run(credentialHash);
  }
}

/** 授权码的读写。 */
export class AuthCodeStore {
  constructor(private readonly db: DatabaseSync) {}

  /** 保存一个授权码的哈希。 */
  save(record: AuthCodeRecord): void {
    this.db
      .prepare(
        `INSERT INTO owner_auth_codes (code_hash, owner_id, challenge, instance_key, expires_at, used_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.codeHash,
        record.ownerId,
        record.challenge,
        record.instanceKey,
        record.expiresAt,
        record.usedAt ?? null,
      );
  }

  /**
   * 原子消费一个授权码。
   *
   * 在一个事务里「读取 → 校验 → 标记已用」，保证同一个码只能被兑换一次。
   * 这是防重放的核心，不能用「先查再改」两步实现。
   *
   * 返回值区分三种情况，因为 owner 侧需要区分：
   * - `ok`：消费成功
   * - `replayed`：码存在但已用过（owner 需要 `code-replayed`）
   * - `invalid`：不存在或已过期
   * @param codeHash - 授权码哈希。
   * @param now - 当前时间。
   * @returns 消费结果。
   */
  consume(
    codeHash: string,
    now: number,
  ):
    | { readonly kind: "ok"; readonly record: AuthCodeRecord }
    | { readonly kind: "replayed" }
    | { readonly kind: "invalid" } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT * FROM owner_auth_codes WHERE code_hash = ?")
        .get(codeHash) as Record<string, unknown> | undefined;
      if (row === undefined) {
        this.db.exec("ROLLBACK");
        return { kind: "invalid" };
      }
      const record: AuthCodeRecord = {
        codeHash: String(row["code_hash"]),
        ownerId: String(row["owner_id"]),
        challenge: String(row["challenge"]),
        instanceKey: String(row["instance_key"]),
        expiresAt: Number(row["expires_at"]),
        usedAt: row["used_at"] === null ? undefined : Number(row["used_at"]),
      };
      if (record.usedAt !== undefined) {
        this.db.exec("ROLLBACK");
        return { kind: "replayed" };
      }
      if (record.expiresAt <= now) {
        this.db.exec("ROLLBACK");
        return { kind: "invalid" };
      }
      this.db
        .prepare("UPDATE owner_auth_codes SET used_at = ? WHERE code_hash = ?")
        .run(now, codeHash);
      this.db.exec("COMMIT");
      return { kind: "ok", record };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /** 清理过期或已用的授权码。 */
  prune(now: number): void {
    this.db
      .prepare(
        "DELETE FROM owner_auth_codes WHERE expires_at <= ? OR used_at IS NOT NULL",
      )
      .run(now);
  }
}

/** Web session 的读写。 */
export class SessionStore {
  constructor(private readonly db: DatabaseSync) {}

  /** 保存一个 session 的哈希。 */
  save(record: SessionRecord): void {
    this.db
      .prepare(
        `INSERT INTO web_sessions (session_hash, user_id, scope, csrf_token, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        record.sessionHash,
        record.userId,
        record.scope,
        record.csrfToken,
        record.expiresAt,
      );
  }

  /**
   * 按哈希读取一个未过期的 session.
   *
   * `scope` разбирается по белому списку: строка с неизвестным значением не
   * читается вовсе (fail-closed), а не превращается в `viewer`.
   */
  get(sessionHash: string, now: number): SessionRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM web_sessions WHERE session_hash = ?")
      .get(sessionHash) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    const scope = parseSessionScope(row["scope"]);
    if (scope === undefined) return undefined;
    const record: SessionRecord = {
      sessionHash: String(row["session_hash"]),
      userId: String(row["user_id"]),
      scope,
      csrfToken: String(row["csrf_token"]),
      expiresAt: Number(row["expires_at"]),
    };
    if (record.expiresAt <= now) return undefined;
    return record;
  }

  /** 删除一个 session（登出）。 */
  delete(sessionHash: string): void {
    this.db
      .prepare("DELETE FROM web_sessions WHERE session_hash = ?")
      .run(sessionHash);
  }

  /** 删除某个用户的全部 session（禁用用户时）。 */
  deleteByUser(userId: string): void {
    this.db.prepare("DELETE FROM web_sessions WHERE user_id = ?").run(userId);
  }

  /** 清理过期 session。 */
  prune(now: number): void {
    this.db.prepare("DELETE FROM web_sessions WHERE expires_at <= ?").run(now);
  }
}

/**
 * Предел длины `detail` в аудите, байт UTF-8.
 *
 * `detail` собирается из данных запроса (например, `path` из тела viewer-кадра),
 * а не из строки запроса, поэтому лимиты HTTP request-target его не ограничивают:
 * одна строка могла бы занимать мегабайты, а живут строки аудита 90 дней.
 */
const MAX_AUDIT_DETAIL_BYTES = 256;

/** Маркер усечения `detail`. */
const AUDIT_DETAIL_ELLIPSIS = "…";

/**
 * Обрезать `detail` до лимита в байтах UTF-8, не разрывая многобайтовый символ.
 * @param detail - исходная строка (или undefined).
 * @returns Усечённая строка с маркером `…` либо undefined.
 */
function clampAuditDetail(detail: string | undefined): string | undefined {
  if (detail === undefined) return undefined;
  if (Buffer.byteLength(detail, "utf8") <= MAX_AUDIT_DETAIL_BYTES) return detail;
  const budget =
    MAX_AUDIT_DETAIL_BYTES - Buffer.byteLength(AUDIT_DETAIL_ELLIPSIS, "utf8");
  let out = "";
  let used = 0;
  // Идём по code point'ам: суррогатная пара и многобайтовый символ не рвутся.
  for (const char of detail) {
    const size = Buffer.byteLength(char, "utf8");
    if (used + size > budget) break;
    out += char;
    used += size;
  }
  return `${out}${AUDIT_DETAIL_ELLIPSIS}`;
}

/** 审计日志。 */
export class AuditStore {
  constructor(private readonly db: DatabaseSync) {}

  /** 追加一条审计事件。 */
  record(event: {
    at: number;
    event: string;
    ownerId?: string;
    shareId?: string;
    actorKey?: string;
    outcome: string;
    detail?: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO audit_events (at, event, owner_id, share_id, actor_key, outcome, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        event.at,
        event.event,
        event.ownerId ?? null,
        event.shareId ?? null,
        event.actorKey ?? null,
        event.outcome,
        clampAuditDetail(event.detail) ?? null,
      );
  }

  /** 读取某个分享的审计事件。 */
  listByShare(shareId: string, limit = 100): Record<string, unknown>[] {
    return this.db
      .prepare(
        "SELECT * FROM audit_events WHERE share_id = ? ORDER BY at DESC LIMIT ?",
      )
      .all(shareId, limit) as Record<string, unknown>[];
  }

  /** Последние события аудита (для админ-контура). */
  listRecent(limit = 100): Record<string, unknown>[] {
    return this.db
      .prepare("SELECT * FROM audit_events ORDER BY at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[];
  }

  /** 清理超过保留期的审计事件。 */
  prune(before: number): void {
    this.db.prepare("DELETE FROM audit_events WHERE at < ?").run(before);
  }
}

/** Пользователь из таблицы users вместе с его ролями. */
export interface StoredUser {
  readonly userId: string;
  readonly subjectId: string;
  readonly displayName: string;
  readonly roles: readonly UserRole[];
  readonly passwordHash: string | undefined;
  readonly providerId: string;
  readonly tenantId: string;
  readonly disabled: boolean;
  /** Момент мягкого удаления; `undefined` — аккаунт активен. */
  readonly deletedAt?: number | undefined;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** Входные данные для создания пользователя. */
export interface CreateUserInput {
  readonly userId: string;
  readonly subjectId: string;
  readonly displayName: string;
  readonly passwordHash: string | undefined;
  readonly roles: readonly UserRole[];
  readonly providerId?: string;
  readonly tenantId?: string;
  readonly disabled?: boolean;
  readonly now: number;
}

/** Патч профиля пользователя. */
export interface UserProfilePatch {
  readonly displayName?: string;
  readonly disabled?: boolean;
}

/** Итог импорта пользователей из users.yaml. */
export interface ImportUsersResult {
  /** Сколько записей добавлено. */
  readonly added: number;
  /** Сколько записей пропущено (id или subject_id уже заняты). */
  readonly skipped: number;
}

/** Расширенный код ошибки SQLite «UNIQUE constraint failed» (SQLITE_CONSTRAINT_UNIQUE). */
const SQLITE_CONSTRAINT_UNIQUE = 2067;

/**
 * Нарушение уникальности `users.subject_id` (а не любая ошибка SQLite).
 *
 * Отличать важно: ошибка триггера или сбоя диска должна ронять весь импорт (с
 * откатом транзакции), а занятый `subject_id` — только пропускать одну запись.
 */
function isUniqueSubjectError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const errcode = (error as { errcode?: unknown }).errcode;
  return (
    errcode === SQLITE_CONSTRAINT_UNIQUE &&
    error.message.includes("users.subject_id")
  );
}

/** Пользователи и их роли в SQLite. */
export class UserStore {
  constructor(private readonly db: DatabaseSync) {}

  /**
   * Создать пользователя вместе с ролями.
   * @param input - данные пользователя.
   * @throws {Error} если пользователь с таким id уже существует.
   * @throws {Error} если `subject_id` уже занят (уникальность сквозная, включая
   *   мягко удалённых пользователей).
   */
  create(input: CreateUserInput): void {
    this.transaction(() => {
      this.createInternal(input);
    });
  }

  /**
   * Выполнить синхронную работу в транзакции.
   *
   * Если транзакция уже открыта вызывающим кодом (например, `InviteStore.consume`
   * внутри своей транзакции активирует аккаунт и зовёт `setRoles`), вложенный
   * `BEGIN` невозможен: тогда работа идёт в чужой транзакции, а её откат остаётся
   * на ответственности внешнего вызова.
   * @param work - синхронная работа.
   * @returns результат работы.
   */
  private transaction<T>(work: () => T): T {
    if (this.db.isTransaction) return work();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Вставка пользователя с ролями без своей транзакции.
   * @param input - данные пользователя.
   */
  private createInternal(input: CreateUserInput): void {
    this.db
      .prepare(
        `INSERT INTO users (user_id, subject_id, display_name, password_hash, provider_id, tenant_id, disabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.userId,
        input.subjectId,
        input.displayName,
        input.passwordHash ?? null,
        input.providerId ?? "local",
        input.tenantId ?? "default",
        input.disabled === true ? 1 : 0,
        input.now,
        input.now,
      );
    this.setRolesInternal(input.userId, input.roles);
  }

  /**
   * Найти активного пользователя по id.
   *
   * Мягко удалённые аккаунты не видны: через `get` идут все пути аутентификации
   * (`UserDirectory.find`, `viewerPrincipalOf`), поэтому удалённый не может войти
   * и не получает прав (`capabilitiesOf` → `NO_CAPABILITIES`). Для админ-контура
   * есть {@link UserStore.find}.
   */
  get(userId: string): StoredUser | undefined {
    const row = this.db
      .prepare("SELECT * FROM users WHERE user_id = ? AND deleted_at IS NULL")
      .get(userId) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    return this.toStoredUser(row);
  }

  /** Найти пользователя по id в любом состоянии, включая мягко удалённых. */
  find(userId: string): StoredUser | undefined {
    const row = this.db
      .prepare("SELECT * FROM users WHERE user_id = ?")
      .get(userId) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    return this.toStoredUser(row);
  }

  /**
   * Найти пользователя по `subject_id` в любом состоянии.
   *
   * Нужен для проверки уникальности: `subject_id` занимается и удалённым
   * аккаунтом, поэтому коллизию нельзя определять через {@link UserStore.get}.
   */
  findBySubjectId(subjectId: string): StoredUser | undefined {
    const row = this.db
      .prepare("SELECT * FROM users WHERE subject_id = ?")
      .get(subjectId) as Record<string, unknown> | undefined;
    if (row === undefined) return undefined;
    return this.toStoredUser(row);
  }

  /** Активные пользователи, отсортированные по id. */
  list(): StoredUser[] {
    const rows = this.db
      .prepare("SELECT * FROM users WHERE deleted_at IS NULL ORDER BY user_id")
      .all() as Record<string, unknown>[];
    return rows.map((row) => this.toStoredUser(row));
  }

  /** Мягко удалённые пользователи, отсортированные по id. */
  listDeleted(): StoredUser[] {
    const rows = this.db
      .prepare(
        "SELECT * FROM users WHERE deleted_at IS NOT NULL ORDER BY user_id",
      )
      .all() as Record<string, unknown>[];
    return rows.map((row) => this.toStoredUser(row));
  }

  /**
   * Есть ли у активного пользователя роль.
   *
   * Удалённый аккаунт для проверок не существует — его роли не видны, как и он
   * сам в `get`. `countWithRole` при этом по-прежнему считает строки `user_roles`
   * целиком (отчётный счётчик); guard опирается на `countActiveWithCapability`.
   */
  hasRole(userId: string, role: UserRole): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 AS present
           FROM user_roles r
           JOIN users u ON u.user_id = r.user_id
          WHERE r.user_id = ? AND r.role = ? AND u.deleted_at IS NULL`,
      )
      .get(userId, role) as { present: number } | undefined;
    return row !== undefined;
  }

  /**
   * Capabilities пользователя, выведенные из его ролей.
   *
   * Отключённый аккаунт прав не имеет вовсе (`banned: true` — «аутентификация
   * запрещена полностью»), даже если роли в таблице остались: иначе disable был бы
   * косметикой, а живая сессия продолжала бы работать. Мягко удалённый аккаунт не
   * виден `get` и получает `NO_CAPABILITIES` — как несуществующий.
   * @param userId - id пользователя.
   * @returns capability-матрица; `NO_CAPABILITIES` для неизвестного/удалённого/
   *   отключённого.
   */
  capabilitiesOf(userId: string): RoleCapabilities {
    const user = this.get(userId);
    if (user === undefined) return NO_CAPABILITIES;
    if (user.disabled) return { ...NO_CAPABILITIES, banned: true };
    return capabilitiesOf(user.roles);
  }

  /**
   * Сколько строк `user_roles` имеют данную роль (отчётный счётчик).
   *
   * Считает все строки, включая отключённых и мягко удалённых пользователей: это
   * счётчик для отчётов, а не guard. «Последний носитель» считается через
   * {@link UserStore.countActiveWithCapability}.
   */
  countWithRole(role: UserRole): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS n FROM user_roles WHERE role = ?")
      .get(role) as {
      n: number;
    };
    return Number(row.n);
  }

  /**
   * Сколько **активных** пользователей обладают capability.
   *
   * Носители считаются по capability, а не по имени роли: «последний owner» — это
   * последний, кто может авторизовать хост, а отключённые и забаненные аккаунты
   * считать нельзя (иначе disable последнего owner'а прошёл бы как «владелец ещё
   * есть», и управлять релеем стало бы некем). Мягко удалённых в `list()` нет
   * вовсе, поэтому они тоже не считаются.
   * @param capability - имя capability из матрицы ролей.
   * @returns число активных носителей.
   */
  countActiveWithCapability(
    capability: Exclude<keyof RoleCapabilities, "banned">,
  ): number {
    let count = 0;
    for (const user of this.list()) {
      if (user.disabled) continue;
      if (capabilitiesOf(user.roles)[capability]) count += 1;
    }
    return count;
  }

  /** Пусто ли хранилище пользователей (для решения об импорте YAML). */
  isEmpty(): boolean {
    const row = this.db.prepare("SELECT COUNT(*) AS n FROM users").get() as {
      n: number;
    };
    return Number(row.n) === 0;
  }

  /**
   * Обновить профиль (displayName, disabled).
   *
   * Отключение гасит и веб-сессии пользователя в той же транзакции: иначе после
   * `enable` старые cookie оживали бы, а до `enable` их всё равно отсекает
   * `capabilitiesOf()` (disabled → без прав). Включение обратно требует нового входа.
   * Мягко удалённый аккаунт не обновляется (`deleted_at IS NULL` в `WHERE`).
   * @param userId - id пользователя.
   * @param patch - изменения.
   * @param now - текущее время.
   * @returns был ли обновлён пользователь.
   */
  updateProfile(userId: string, patch: UserProfilePatch, now: number): boolean {
    const fields: string[] = ["updated_at = ?"];
    const values: (string | number)[] = [now];
    if (patch.displayName !== undefined) {
      fields.push("display_name = ?");
      values.push(patch.displayName);
    }
    if (patch.disabled !== undefined) {
      fields.push("disabled = ?");
      values.push(patch.disabled ? 1 : 0);
    }
    values.push(userId);
    return this.transaction(() => {
      const result = this.db
        .prepare(
          `UPDATE users SET ${fields.join(", ")} WHERE user_id = ? AND deleted_at IS NULL`,
        )
        .run(...values);
      if (patch.disabled === true) {
        this.db
          .prepare("DELETE FROM web_sessions WHERE user_id = ?")
          .run(userId);
      }
      return Number(result.changes) > 0;
    });
  }

  /**
   * Заменить хеш пароля.
   *
   * Мягко удалённый аккаунт не меняется: `false`, как у несуществующего.
   */
  setPasswordHash(userId: string, hash: string, now: number): boolean {
    const result = this.db
      .prepare(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ? AND deleted_at IS NULL",
      )
      .run(hash, now, userId);
    return Number(result.changes) > 0;
  }

  /**
   * Заменить набор ролей целиком.
   *
   * Удалённый аккаунт ролей не меняет: `false`, как у несуществующего.
   */
  setRoles(userId: string, roles: readonly UserRole[], now: number): boolean {
    if (this.get(userId) === undefined) return false;
    return this.transaction(() => {
      this.setRolesInternal(userId, roles);
      this.db
        .prepare("UPDATE users SET updated_at = ? WHERE user_id = ?")
        .run(now, userId);
      return true;
    });
  }

  /**
   * Мягко удалить пользователя: строка остаётся, роли сохраняются.
   *
   * `deleted_at` скрывает аккаунт от `get`/`list`/`capabilitiesOf` и от импорта
   * YAML, но `subject_id` остаётся занятым (уникальный индекс), а восстановление
   * возвращает пользователя с прежними ролями и паролем.
   *
   * Веб-сессии уходят в той же транзакции. У `web_sessions` нет FK на `users`
   * (сессии переживают перезапуск и не должны зависеть от PRAGMA), поэтому
   * удалять их нужно здесь явно — иначе cookie удалённого аккаунта оставалась бы
   * валидной для проверок, которые смотрят только в `web_sessions`.
   * @param userId - id пользователя.
   * @param now - текущее время.
   * @returns был ли пользователь активен (повторное удаление → `false`).
   */
  softDelete(userId: string, now: number): boolean {
    return this.transaction(() => {
      const result = this.db
        .prepare(
          "UPDATE users SET deleted_at = ?, updated_at = ? WHERE user_id = ? AND deleted_at IS NULL",
        )
        .run(now, now, userId);
      if (Number(result.changes) === 0) return false;
      this.db
        .prepare("DELETE FROM web_sessions WHERE user_id = ?")
        .run(userId);
      return true;
    });
  }

  /**
   * Восстановить мягко удалённого пользователя.
   *
   * Сессии не возвращаются (они отозваны при удалении) — нужен новый вход.
   * @param userId - id пользователя.
   * @param now - текущее время.
   * @returns был ли пользователь удалён (идемпотентно: активный → `false`).
   */
  restore(userId: string, now: number): boolean {
    const result = this.db
      .prepare(
        "UPDATE users SET deleted_at = NULL, updated_at = ? WHERE user_id = ? AND deleted_at IS NOT NULL",
      )
      .run(now, userId);
    return Number(result.changes) > 0;
  }

  /**
   * Жёстко удалить пользователя (необратимо; роли уходят каскадом).
   *
   * Приглашения не затрагиваются: `user_invites` — самостоятельные записи без FK
   * на `users`, поэтому `used_by` может указывать и на удалённого аккаунта.
   *
   * Штатный путь удаления — {@link UserStore.softDelete}; `purge` нужен только
   * для CLI-команды `user purge` и в веб-панели не выставляется.
   *
   * Веб-сессии уходят вместе с ним в той же транзакции. У `web_sessions` нет FK на
   * `users` (сессии переживают перезапуск и не должны зависеть от PRAGMA), поэтому
   * удалять их нужно здесь явно — иначе cookie удалённого аккаунта оставалась бы
   * валидной для проверок, которые смотрят только в `web_sessions`.
   * @param userId - id пользователя.
   * @returns был ли пользователь.
   */
  purge(userId: string): boolean {
    return this.transaction(() => {
      this.db
        .prepare("DELETE FROM web_sessions WHERE user_id = ?")
        .run(userId);
      const result = this.db
        .prepare("DELETE FROM users WHERE user_id = ?")
        .run(userId);
      return Number(result.changes) > 0;
    });
  }

  /**
   * Импортировать пользователей, пропуская уже существующие.
   *
   * «Уже существует» проверяется через {@link UserStore.find}, то есть с учётом
   * мягко удалённых: удалённый в панели аккаунт из users.yaml не воскресает и не
   * перетирается. Запись с занятым `subject_id` тоже пропускается — иначе
   * импорт падал бы на уникальном индексе.
   *
   * Импорт атомарный: половинчатая загрузка оставила бы таблицу неполной, а
   * ошибка (например, сработавший триггер) откатывает всё и пробрасывается
   * дальше — недогруженный users.yaml нельзя считать применённым. Пропуск
   * duplicate-subject — не ошибка, а штатный исход.
   * @param records - импортируемые записи.
   * @param now - текущее время.
   * @returns сколько пользователей добавлено и сколько пропущено.
   */
  importUsers(
    records: readonly Omit<CreateUserInput, "now">[],
    now: number,
  ): ImportUsersResult {
    if (records.length === 0) return { added: 0, skipped: 0 };
    return this.transaction(() => {
      let added = 0;
      let skipped = 0;
      for (const record of records) {
        if (
          this.find(record.userId) !== undefined ||
          this.findBySubjectId(record.subjectId) !== undefined
        ) {
          skipped += 1;
          continue;
        }
        try {
          this.createInternal({ ...record, now });
          added += 1;
        } catch (error) {
          if (!isUniqueSubjectError(error)) throw error;
          skipped += 1;
        }
      }
      return { added, skipped };
    });
  }

  private toStoredUser(row: Record<string, unknown>): StoredUser {
    const userId = String(row["user_id"]);
    return {
      userId,
      subjectId: String(row["subject_id"]),
      displayName: String(row["display_name"]),
      roles: this.rolesOf(userId),
      passwordHash:
        row["password_hash"] === null
          ? undefined
          : String(row["password_hash"]),
      providerId: String(row["provider_id"]),
      tenantId: String(row["tenant_id"]),
      disabled: Number(row["disabled"]) === 1,
      deletedAt:
        row["deleted_at"] === null || row["deleted_at"] === undefined
          ? undefined
          : Number(row["deleted_at"]),
      createdAt: Number(row["created_at"]),
      updatedAt: Number(row["updated_at"]),
    };
  }

  private rolesOf(userId: string): UserRole[] {
    const rows = this.db
      .prepare("SELECT role FROM user_roles WHERE user_id = ? ORDER BY role")
      .all(userId) as { role: string }[];
    return rows.map((row) => row.role).filter(isUserRole);
  }

  private setRolesInternal(userId: string, roles: readonly UserRole[]): void {
    this.db.prepare("DELETE FROM user_roles WHERE user_id = ?").run(userId);
    const stmt = this.db.prepare(
      "INSERT OR IGNORE INTO user_roles (user_id, role) VALUES (?, ?)",
    );
    for (const role of new Set(roles)) stmt.run(userId, role);
  }
}

/**
 * Приглашение — самостоятельная запись-«заготовка» аккаунта.
 *
 * Ни логина, ни ролей, ни пароля в ней нет: их пользователь выбирает сам при
 * регистрации. `usedBy` — логин аккаунта, созданного по этой ссылке; ссылка
 * текстовая, поэтому приглашение переживает `purge` пользователя.
 */
export interface InviteRecord {
  readonly inviteId: string;
  readonly createdBy: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly usedAt?: number | undefined;
  readonly usedBy?: string | undefined;
  readonly revokedAt?: number | undefined;
}

/**
 * Данные нового приглашения: запись и хеш токена.
 *
 * `tokenHash` — SHA-256 от токена ссылки (`hashToken`); сам токен нигде не
 * хранится и в чтении не возвращается.
 */
export interface NewInviteRecord {
  readonly inviteId: string;
  readonly tokenHash: string;
  readonly createdBy: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** Сколько живёт терминальное приглашение до чистки — 90 суток, как у аудита. */
export const INVITE_RETENTION_MS = 90 * 24 * 3600_000;

function toInviteRecord(row: Record<string, unknown>): InviteRecord {
  return {
    inviteId: String(row["invite_id"]),
    createdBy: String(row["created_by"]),
    createdAt: Number(row["created_at"]),
    expiresAt: Number(row["expires_at"]),
    usedAt:
      row["used_at"] === null || row["used_at"] === undefined
        ? undefined
        : Number(row["used_at"]),
    usedBy:
      typeof row["used_by"] === "string" && row["used_by"] !== ""
        ? row["used_by"]
        : undefined,
    revokedAt:
      row["revoked_at"] === null || row["revoked_at"] === undefined
        ? undefined
        : Number(row["revoked_at"]),
  };
}

/**
 * Приглашения на регистрацию.
 *
 * Хранится только SHA-256 токена (как и у сессий): утечка БД не даёт готовых
 * ссылок. Статус приглашения не хранится, а выводится из `used_at`,
 * `revoked_at` и `expires_at` — так он не может разойтись с фактами.
 * Приглашение — самостоятельная заготовка аккаунта: логин, пароль и роли
 * пользователь выбирает сам при регистрации, поэтому записи не привязаны к
 * строке `users` (внешних ключей нет).
 */
export class InviteStore {
  constructor(private readonly db: DatabaseSync) {}

  /** Сохранить новое приглашение. */
  create(input: NewInviteRecord): void {
    this.db
      .prepare(
        `INSERT INTO user_invites (invite_id, token_hash, created_by, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        input.inviteId,
        input.tokenHash,
        input.createdBy,
        input.createdAt,
        input.expiresAt,
      );
  }

  /** Найти приглашение по хешу токена из ссылки. */
  getByTokenHash(tokenHash: string): InviteRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM user_invites WHERE token_hash = ?")
      .get(tokenHash) as Record<string, unknown> | undefined;
    return row === undefined ? undefined : toInviteRecord(row);
  }

  /** Найти приглашение по id. */
  getById(inviteId: string): InviteRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM user_invites WHERE invite_id = ?")
      .get(inviteId) as Record<string, unknown> | undefined;
    return row === undefined ? undefined : toInviteRecord(row);
  }

  /** Все приглашения, новые сверху (панель, CLI). */
  list(): InviteRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM user_invites
          ORDER BY created_at DESC, rowid DESC`,
      )
      .all() as Record<string, unknown>[];
    return rows.map(toInviteRecord);
  }

  /**
   * Отозвать приглашение.
   *
   * Отзывается только `pending`: уже использованное, отозванное или истёкшее
   * менять нельзя — история должна остаться фактом.
   * @param inviteId - id приглашения.
   * @param now - текущее время.
   * @returns `true`, если приглашение было `pending` и отозвано.
   */
  revoke(inviteId: string, now: number): boolean {
    const result = this.db
      .prepare(
        `UPDATE user_invites SET revoked_at = ?
          WHERE invite_id = ?
            AND used_at IS NULL
            AND revoked_at IS NULL
            AND expires_at > ?`,
      )
      .run(now, inviteId, now);
    return Number(result.changes) === 1;
  }

  /**
   * Удалить терминальные приглашения старше {@link INVITE_RETENTION_MS}.
   *
   * Терминальным считается `used`, `revoked` или `expired`; момент наступления
   * терминального состояния — `COALESCE(used_at, revoked_at, expires_at)`.
   * @param now - текущее время.
   * @returns сколько приглашений удалено.
   */
  prune(now: number): number {
    const result = this.db
      .prepare(
        `DELETE FROM user_invites
          WHERE COALESCE(used_at, revoked_at, expires_at) <= ?`,
      )
      .run(now - INVITE_RETENTION_MS);
    return Number(result.changes);
  }

  /**
   * Атомарно активировать приглашение.
   *
   * `BEGIN IMMEDIATE` берёт блокировку записи с самого начала: между проверкой
   * «ещё не использовано» и простановкой `used_at` не может вклиниться ни второй
   * процесс релея, ни параллельный CLI. `onValid` выполняется в этой же
   * транзакции и обязан быть синхронным: он создаёт аккаунт и возвращает его
   * `userId`, который пишется в `used_by`. Если `onValid` бросит, откатится всё —
   * и приглашение останется `pending`, и созданная строка пользователя.
   * @param tokenHash - хеш токена из ссылки.
   * @param now - текущее время.
   * @param onValid - синхронное создание аккаунта; возвращает его `userId`.
   * @returns `userId` созданного аккаунта, если приглашение было валидно и
   *   использовано; иначе (нет записи, истекло, отозвано, использовано, ошибка
   *   `onValid`) — `undefined`.
   */
  consume(
    tokenHash: string,
    now: number,
    onValid: () => string,
  ): string | undefined {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const invite = this.getByTokenHash(tokenHash);
      if (
        invite === undefined ||
        invite.usedAt !== undefined ||
        invite.revokedAt !== undefined ||
        invite.expiresAt <= now
      ) {
        this.db.exec("ROLLBACK");
        return undefined;
      }
      const userId = onValid();
      this.db
        .prepare(
          "UPDATE user_invites SET used_at = ?, used_by = ? WHERE invite_id = ?",
        )
        .run(now, userId, invite.inviteId);
      this.db.exec("COMMIT");
      return userId;
    } catch {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
      return undefined;
    }
  }
}

/** 一个 Relay 实例的全部存储句柄。 */
export interface Stores {
  readonly db: DatabaseSync;
  readonly shares: ShareStore;
  readonly owners: OwnerStore;
  readonly authCodes: AuthCodeStore;
  readonly sessions: SessionStore;
  readonly audit: AuditStore;
  readonly users: UserStore;
  readonly invites: InviteStore;
}

/**
 * 打开全部存储。
 * @param path - 数据库路径。
 * @returns 存储句柄集合。
 */
export function openStores(path: string): Stores {
  const db = openDatabase(path);
  return {
    db,
    shares: new ShareStore(db),
    owners: new OwnerStore(db),
    authCodes: new AuthCodeStore(db),
    sessions: new SessionStore(db),
    audit: new AuditStore(db),
    users: new UserStore(db),
    invites: new InviteStore(db),
  };
}
